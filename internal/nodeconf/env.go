// Package nodeconf reads and edits the node's own configuration files:
// the .env holding the keystore password, node.toml, and the official key
// backup format.
package nodeconf

import (
	"bytes"
	"errors"
	"io/fs"

	"github.com/s0urledd/monad-failover-go/internal/safefile"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

var passwordKey = []byte("KEYSTORE_PASSWORD=")

// LoadKeystorePassword reads KEYSTORE_PASSWORD from the .env file without
// executing it. The file is owned by the monad account; executing it as
// root would run anything a compromised account placed there. Only the one
// value is needed. The file buffer is zeroed before returning; the caller
// zeroes the result when done. nil when the variable is absent, and when
// the line is one the node's services could read differently than this
// code does: KeystorePasswordProblem says which.
func LoadKeystorePassword(envFile string) []byte {
	pw, _ := readKeystorePassword(envFile)
	return pw
}

// KeystorePasswordProblem says why LoadKeystorePassword refused a file that
// does set the variable; "" when the value is usable or simply absent.
func KeystorePasswordProblem(envFile string) string {
	pw, problem := readKeystorePassword(envFile)
	ui.Zero(pw)
	return problem
}

// EnvFileProblem says why the .env file itself cannot be read: a symbolic
// link, anything else that is not a regular file, a file over the size
// limit. "" when it can be read, and when it is not there.
func EnvFileProblem(envFile string) string {
	data, err := safefile.Read(envFile)
	ui.Zero(data)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	return ui.PrintableN(err.Error(), 200)
}

// readKeystorePassword takes the value of the one KEYSTORE_PASSWORD line. A
// shell and a systemd EnvironmentFile take the last of several assignments
// and drop blanks after the value; this code would take the first and keep
// them. The validator keys are stored under what is read here, so a file
// that can be read two ways is refused instead of guessed at. The file is
// the monad account's and is read here as root, so it has to be a small
// regular file: EnvFileProblem says when it is not.
func readKeystorePassword(envFile string) (pw []byte, problem string) {
	data, err := safefile.Read(envFile)
	if err != nil {
		return nil, ""
	}
	defer ui.Zero(data)
	var val []byte
	found, assignments := false, 0
	for _, line := range bytes.Split(data, []byte("\n")) {
		if assignsPassword(line) {
			assignments++
		}
		if found || !bytes.HasPrefix(line, passwordKey) {
			continue
		}
		found = true
		val = bytes.TrimPrefix(line, passwordKey)
	}
	switch {
	case assignments > 1:
		return nil, "the file has more than one KEYSTORE_PASSWORD line"
	case !found && assignments == 1:
		return nil, "the KEYSTORE_PASSWORD line is indented or starts with export"
	case !found:
		return nil, ""
	}
	// A .env saved with CRLF endings carries a trailing \r that would
	// defeat the quote strip and end up inside the password.
	val = bytes.TrimSuffix(val, []byte("\r"))
	if n := len(val); n > 0 && (val[n-1] == ' ' || val[n-1] == '\t') {
		return nil, "the value ends in a space or tab outside quotes"
	}
	switch {
	case len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'':
		val = val[1 : len(val)-1]
	case len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"':
		val = val[1 : len(val)-1]
	}
	if len(val) == 0 {
		return nil, ""
	}
	out := make([]byte, len(val))
	copy(out, val)
	return out, ""
}

// assignsPassword reports whether a shell or systemd would take the line as
// an assignment of the variable. Both accept blanks in front, and a shell
// an "export" too, which the strict reading above does not.
func assignsPassword(line []byte) bool {
	line = bytes.TrimLeft(line, " \t")
	if rest, ok := bytes.CutPrefix(line, []byte("export")); ok && len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		line = bytes.TrimLeft(rest, " \t")
	}
	return bytes.HasPrefix(line, passwordKey)
}
