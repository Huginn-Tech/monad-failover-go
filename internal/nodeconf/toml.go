package nodeconf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/s0urledd/monad-failover-go/internal/safefile"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// Editing is line based and restricted to the requested table. node.toml is
// a small, flat file the tool also writes, so a full TOML implementation is
// not needed and would be one more dependency to audit. Unrelated tables are
// passed through untouched.

var headerRe = regexp.MustCompile(`^\s*\[`)

func tableHeader(line string) string {
	h, _, _ := strings.Cut(line, "#")
	return strings.TrimSpace(h)
}

// assignment matches a line that sets key.
func assignment(key string) *regexp.Regexp {
	return regexp.MustCompile(`^\s*` + regexp.QuoteMeta(key) + `\s*=`)
}

// SetTomlValue sets key = value inside [section] (or at the root when
// section is ""). The value is written verbatim, so quote strings yourself.
// The key must occur at most once in that table; a missing key is appended
// to the table (never to the root). Anything else is refused: the file is
// rewritten only when the edit is unambiguous.
func SetTomlValue(file, key, value, section string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return ui.Die("Cannot read " + file)
	}
	keyRe := assignment(key)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	repl := key + " = " + value

	active := section == ""
	seen := active
	found := 0
	var out []string
	// A key its table does not have is added where the table ends.
	endTable := func() {
		if active && found == 0 && section != "" {
			out = append(out, repl)
			found = 1
		}
	}
	for _, line := range lines {
		if headerRe.MatchString(line) {
			endTable()
			active = section != "" && tableHeader(line) == "["+section+"]"
			if active {
				seen = true
			}
			out = append(out, line)
			continue
		}
		if active && keyRe.MatchString(line) {
			out = append(out, repl)
			found++
			continue
		}
		out = append(out, line)
	}
	endTable()
	if !seen || found != 1 {
		label := section
		if label == "" {
			label = "root"
		}
		return ui.Die("Cannot uniquely set '" + key + "' in " + label + " of " + file + ".")
	}
	return writeAtomic(file, strings.Join(out, "\n")+"\n")
}

// writeAtomic replaces file through a temporary sibling and rename, keeping
// the original mode. Used only on staging copies the tool created itself.
func writeAtomic(file, content string) error {
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(file); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), filepath.Base(file)+".edit.*")
	if err != nil {
		return ui.Die("Cannot write " + file)
	}
	name := tmp.Name()
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		os.Remove(name)
		return ui.Die("Cannot write " + file)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return ui.Die("Cannot write " + file)
	}
	_ = os.Chmod(name, mode)
	if err := os.Rename(name, file); err != nil {
		os.Remove(name)
		return ui.Die("Cannot write " + file)
	}
	return nil
}

// literal is the value of a TOML assignment, unquoted: both TOML string quote
// forms, with a comment after the value left out.
func literal(value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", fmt.Errorf("empty TOML value")
	}
	if v[0] == '"' || v[0] == '\'' {
		quote := v[0]
		escaped := false
		for i := 1; i < len(v); i++ {
			if quote == '"' && !escaped && v[i] == '\\' {
				escaped = true
				continue
			}
			if v[i] == quote && !escaped {
				tail := strings.TrimSpace(v[i+1:])
				if tail != "" && !strings.HasPrefix(tail, "#") {
					return "", fmt.Errorf("unexpected text after TOML string")
				}
				if quote == '\'' {
					return v[1:i], nil
				}
				return strconv.Unquote(v[:i+1])
			}
			escaped = false
		}
		return "", fmt.Errorf("unterminated TOML string")
	}
	v, _, _ = strings.Cut(v, "#")
	return strings.TrimSpace(v), nil
}

// ErrMissing is what ReadValue returns for a key its table does not have.
var ErrMissing = errors.New("key not present")

// ReadValue requires exactly one field in its own table. It is also used on
// the live node.toml, which the monad account owns: see safefile.
func ReadValue(file, key, section string) (string, error) {
	data, err := safefile.Read(file)
	if err != nil {
		return "", err
	}
	active := section == ""
	count := 0
	value := ""
	keyRe := assignment(key)
	for _, line := range strings.Split(string(data), "\n") {
		if headerRe.MatchString(line) {
			active = section != "" && tableHeader(line) == "["+section+"]"
			continue
		}
		if active && keyRe.MatchString(line) {
			count++
			value, err = literal(line[strings.Index(line, "=")+1:])
			if err != nil {
				return "", err
			}
		}
	}
	switch count {
	case 0:
		return "", ErrMissing
	case 1:
		return value, nil
	default:
		return "", fmt.Errorf("%s appears %d times in [%s]", key, count, section)
	}
}

// TomlGet returns the first `key = value` anywhere in the file, unquoted, ""
// when absent. ReadValue is the strict reading of one table.
func TomlGet(file, key string) string {
	data, err := safefile.Read(file)
	if err != nil {
		return ""
	}
	keyRe := assignment(key)
	for _, line := range strings.Split(string(data), "\n") {
		if keyRe.MatchString(line) {
			v, _ := literal(line[strings.Index(line, "=")+1:])
			return v
		}
	}
	return ""
}

var (
	phAddrRe = regexp.MustCompile(`^self_address\s*=\s*"<`)
	phSeqRe  = regexp.MustCompile(`^self_record_seq_num\s*=\s*[^0-9]`)
	phSigRe  = regexp.MustCompile(`^self_name_record_sig\s*=\s*"(<|[^0-9a-fA-F])`)
)

// SanitizePlaceholders replaces install-time placeholders so the signer's
// output can be patched over well-formed values.
func SanitizePlaceholders(file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return ui.Die("Cannot read " + file)
	}
	zeroSig := strings.Repeat("0", 130)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	changed := false
	for i, line := range lines {
		switch {
		case phAddrRe.MatchString(line):
			// Keep the layout the placeholder had: "<IP>" belongs to the
			// split layout (self_tcp_port holds the port), "<IP>:<PORT>" to
			// the combined one. Mixing them would be refused on a resume.
			lines[i] = `self_address = "0.0.0.0"`
			if parts := strings.Split(line, `"`); len(parts) >= 2 && strings.Contains(parts[1], ":") {
				lines[i] = `self_address = "0.0.0.0:8000"`
			}
			changed = true
		case phSeqRe.MatchString(line):
			lines[i] = `self_record_seq_num = 0`
			changed = true
		case phSigRe.MatchString(line):
			lines[i] = `self_name_record_sig = "` + zeroSig + `"`
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return writeAtomic(file, strings.Join(lines, "\n")+"\n")
}

// MissingConfigFlags lists which of the three migration flags are not set to
// true at the start of a line, in the order the docs name them.
func MissingConfigFlags(file string) []string {
	data, _ := safefile.Read(file)
	text := string(data)
	var missing []string
	for _, k := range []string{"enable_publisher", "enable_client", "expand_to_group"} {
		if !strings.Contains("\n"+text, "\n"+k+" = true") {
			missing = append(missing, k)
		}
	}
	return missing
}

// Beneficiary and node_name shapes.
var (
	BeneficiaryRe = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	ZeroAddressRe = regexp.MustCompile(`^0x0{40}$`)
	NodeNameRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)
