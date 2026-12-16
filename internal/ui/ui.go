// Package ui is the terminal surface of monad-failover: coloured output,
// phase banners, prompts and the fatal-error type every other package returns.
//
// Wording is stable: the recovery document and the test suite depend on it.
package ui

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unsafe"
)

// ANSI sequences. They are always emitted; the run log carries them too.
const (
	Bold   = "\033[1m"
	Dim    = "\033[2m"
	Red    = "\033[31m"
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Cyan   = "\033[36m"
	Reset  = "\033[0m"
)

// Fatal is the error every step returns when the run must stop. Msg is the
// headline; Lines are the indented recovery instructions printed under it.
type Fatal struct {
	Msg   string
	Lines []string
}

func (f *Fatal) Error() string { return f.Msg }

// Die builds a Fatal. Callers return it; main prints it and exits 1.
func Die(msg string, lines ...string) error {
	return &Fatal{Msg: msg, Lines: lines}
}

// Console owns the two output streams and the input the prompts read from.
type Console struct {
	Out io.Writer
	Err io.Writer

	in    *lineReader
	inFd  int
	isTTY bool

	// restore puts the terminal back while echo is off, so an interrupt
	// during hidden input does not leave the shell without echo.
	mu      sync.Mutex
	restore func()
}

// New wires a console to the given streams. stdin may be nil when no prompt
// will ever be answered (the dry run); a prompt then fails cleanly.
func New(stdout, stderr io.Writer, stdin *os.File) *Console {
	c := &Console{Out: stdout, Err: stderr, inFd: -1}
	if stdin != nil {
		c.in = newLineReader(stdin)
		c.inFd = int(stdin.Fd())
		c.isTTY = isTerminal(c.inFd)
	}
	return c
}

// lineReader reads stdin line by line through one fixed buffer this code
// owns. A consumed line is zeroed out of that buffer as soon as it has been
// handed to the caller, so a typed secret does not linger in read-ahead. The
// buffer never grows, so no discarded copy is left for the collector.
type lineReader struct {
	f   *os.File
	buf []byte
	eof bool
}

const maxLine = 64 * 1024

func newLineReader(f *os.File) *lineReader {
	return &lineReader{f: f, buf: make([]byte, 0, maxLine)}
}

// readLine returns the next line without its terminator, as a fresh slice
// the caller owns. io.EOF when nothing is left.
func (l *lineReader) readLine() ([]byte, error) {
	for {
		if i := bytes.IndexByte(l.buf, '\n'); i >= 0 {
			return l.take(i, i+1), nil
		}
		if l.eof {
			if len(l.buf) == 0 {
				return nil, io.EOF
			}
			return l.take(len(l.buf), len(l.buf)), nil
		}
		if len(l.buf) == cap(l.buf) {
			return nil, errors.New("input line too long")
		}
		n, err := l.f.Read(l.buf[len(l.buf):cap(l.buf)])
		l.buf = l.buf[:len(l.buf)+n]
		l.eof = err != nil
	}
}

// take copies out the first n bytes and drops the first used ones from the
// buffer, zeroing what they held.
func (l *lineReader) take(n, used int) []byte {
	line := bytes.Clone(l.buf[:n])
	rest := copy(l.buf, l.buf[used:])
	Zero(l.buf[rest:])
	l.buf = l.buf[:rest]
	return bytes.TrimSuffix(line, []byte("\r"))
}

// Tee adds w as a second destination for both streams. Used once the run log
// is open, so everything the operator sees is also on disk.
func (c *Console) Tee(w io.Writer) {
	c.Out = io.MultiWriter(c.Out, w)
	c.Err = io.MultiWriter(c.Err, w)
}

func (c *Console) Printf(format string, a ...any) { fmt.Fprintf(c.Out, format, a...) }
func (c *Console) Println(a ...any)               { fmt.Fprintln(c.Out, a...) }
func (c *Console) Blank()                         { fmt.Fprintln(c.Out) }

// Header prints the boxed banner with hostname and timestamp.
func (c *Console) Header(version string) {
	host, _ := os.Hostname()
	fmt.Fprintln(c.Out)
	fmt.Fprintln(c.Out, "┌───────────────────────────────────────────────────────────")
	fmt.Fprintf(c.Out, "│  %s%-44s%s%12s\n", Bold, "MONAD VALIDATOR FAILOVER", Reset, "v"+version)
	fmt.Fprintf(c.Out, "│  %s · %s\n", Printable(host), time.Now().Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintln(c.Out, "└───────────────────────────────────────────────────────────")
}

// Phase prints the full-width step banner, e.g. "━━ [4/8] KEY IMPORT ━━━…".
func (c *Console) Phase(n, total int, title string) {
	ascii := fmt.Sprintf("-- [%d/%d] %s ", n, total, title)
	fill := 60 - len(ascii)
	fmt.Fprintln(c.Out)
	fmt.Fprintf(c.Out, "%s━━ [%d/%d] %s ", Cyan, n, total, title)
	if fill > 0 {
		fmt.Fprint(c.Out, strings.Repeat("━", fill))
	}
	fmt.Fprintf(c.Out, "%s\n", Reset)
}

func (c *Console) Bar() {
	fmt.Fprintf(c.Out, "%s──────────────────────────────────────────────%s\n", Dim, Reset)
}

func (c *Console) Step(text string) {
	fmt.Fprintln(c.Out)
	fmt.Fprintf(c.Out, "%s▸%s %s%s%s\n", Cyan, Reset, Bold, text, Reset)
}

func (c *Console) OK(text string)   { fmt.Fprintf(c.Out, "%s✔%s %s\n", Green, Reset, text) }
func (c *Console) Warn(text string) { fmt.Fprintf(c.Out, "%s⚠%s %s\n", Yellow, Reset, text) }

// Cross prints a red ✗ line on stdout; the dry run uses it for failed checks.
func (c *Console) Cross(text string) { fmt.Fprintf(c.Out, "%s✗%s %s\n", Red, Reset, text) }

// Report prints a Fatal (or any error) on the error stream: "✗ headline"
// followed by indented instruction lines.
func (c *Console) Report(err error) {
	var f *Fatal
	if !errors.As(err, &f) {
		f = &Fatal{Msg: err.Error()}
	}
	msg := f.Msg
	if msg == "" {
		msg = "Aborted."
	}
	fmt.Fprintf(c.Err, "%s✗%s %s\n", Red, Reset, msg)
	for _, l := range f.Lines {
		fmt.Fprintf(c.Err, "   %s\n", l)
	}
}

func (c *Console) readLine() ([]byte, error) {
	if c.in == nil {
		return nil, io.EOF
	}
	return c.in.readLine()
}

// question is how every prompt but AskRaw's looks: "  ? text › ".
func question(text string) string { return "  " + Cyan + "?" + Reset + " " + text + " › " }

// ask prints prompt and returns the line typed. End of input is an error that
// names label: a required answer cannot be defaulted silently.
func (c *Console) ask(prompt, label string) (string, error) {
	fmt.Fprint(c.Out, prompt)
	line, err := c.readLine()
	if err != nil {
		fmt.Fprintln(c.Out)
		return "", Die("Input ended while waiting for: " + label)
	}
	return string(line), nil
}

// Ask prints "  ? label › " and returns the line typed.
func (c *Console) Ask(label string) (string, error) { return c.ask(question(label), label) }

// AskRaw prints the label verbatim and returns the line typed.
func (c *Console) AskRaw(label string) (string, error) {
	return c.ask(label, strings.TrimSpace(label))
}

// ConfirmYN prints "  ? prompt (y/N) › " and returns true for y/yes.
// End of input counts as "no".
func (c *Console) ConfirmYN(prompt string) bool {
	ans, err := c.Ask(prompt + " (y/N)")
	ans = strings.ToLower(strings.TrimSpace(ans))
	return err == nil && (ans == "y" || ans == "yes")
}

// InputIsTerminal reports whether the prompts read from a terminal. Only
// there can AskHidden turn the echo off.
func (c *Console) InputIsTerminal() bool { return c.isTTY }

// AskHidden reads a secret with terminal echo disabled. When stdin is not a
// terminal (a pipe in the test suite) it reads a plain line and hides
// nothing: a live run asks InputIsTerminal first and refuses. The value is
// returned as bytes so the caller can zero it after use.
func (c *Console) AskHidden(label string) ([]byte, error) {
	fmt.Fprint(c.Out, question(label))
	if c.isTTY {
		r, err := disableEcho(c.inFd)
		if err != nil {
			return nil, Die("Cannot disable terminal echo; use key backup files instead.")
		}
		c.mu.Lock()
		c.restore = r
		c.mu.Unlock()
	}
	ans, err := c.readLine()
	c.RestoreTerminal()
	fmt.Fprintln(c.Out)
	if err != nil {
		return nil, Die("Input ended while waiting for: " + label)
	}
	return ans, nil
}

// RestoreTerminal re-enables echo if a hidden prompt turned it off. Safe
// to call from a signal handler and more than once.
func (c *Console) RestoreTerminal() {
	c.mu.Lock()
	r := c.restore
	c.restore = nil
	c.mu.Unlock()
	if r != nil {
		r()
	}
}

// ── terminal echo control (linux) ────────────────────────────────────

// termios gets (TCGETS) or sets (TCSETS) the terminal attributes of fd.
func termios(fd int, request uintptr, t *syscall.Termios) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(t))); e != 0 {
		return e
	}
	return nil
}

func isTerminal(fd int) bool {
	var t syscall.Termios
	return termios(fd, syscall.TCGETS, &t) == nil
}

// The ioctl that discards terminal input not yet read, and its argument for
// the input queue: TCFLSH and TCIFLUSH, by their Linux values (the same on
// amd64 and arm64).
const (
	ioctlFlush = 0x540b
	flushInput = 0
)

func disableEcho(fd int) (func(), error) {
	var old syscall.Termios
	if err := termios(fd, syscall.TCGETS, &old); err != nil {
		return nil, err
	}
	cur := old
	cur.Lflag &^= syscall.ECHO
	if err := termios(fd, syscall.TCSETS, &cur); err != nil {
		return nil, err
	}
	return func() {
		_ = termios(fd, syscall.TCSETS, &old)
		// Whatever was pasted after the line just read is still queued in
		// the terminal. If the run stops now, say on a rejected IKM, those
		// lines would be typed into root's shell, echoed and kept in its
		// history. A separate call, not TCSETSF: that one first waits for
		// pending output, and a restore must not block.
		syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(ioctlFlush), uintptr(flushInput))
	}, nil
}

// Zero overwrites a secret buffer. Go cannot promise no copy exists elsewhere
// (SECURITY.md says so plainly); this removes the one we hold.
func Zero(b []byte) { clear(b) }

// Printable makes a string from an external source (a snapshot, a config
// file) safe to print: control characters and anything unprintable are
// dropped and the result is capped at 64 runes, so no terminal escape
// sequence reaches the operator's screen through a value the tool shows.
func Printable(s string) string { return PrintableN(s, 64) }

// PrintableN is Printable with the cap chosen by the caller, for a value
// that is longer than a name (an error text, a path) or should be shorter.
// What is kept is letters, marks, digits, punctuation, symbols and the
// plain space: ESC, the C0 and C1 controls, DEL, the bidirectional and
// other format characters and the line separators are all dropped, and a
// byte that is not UTF-8 becomes U+FFFD.
func PrintableN(s string, limit int) string {
	var out []rune
	for _, r := range s {
		if len(out) >= limit {
			break
		}
		if !unicode.IsPrint(r) {
			continue
		}
		out = append(out, r)
	}
	return strings.TrimSpace(string(out))
}
