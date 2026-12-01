package main

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// headTail keeps the first and last max/2 bytes of a stream.
type headTail struct {
	mu    sync.Mutex
	max   int
	head  []byte
	tail  []byte
	total int64
}

func (h *headTail) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	written := len(p) // report the full length even though we may discard bytes
	h.total += int64(len(p))
	half := h.max / 2
	if len(h.head) < half {
		n := half - len(h.head)
		if n > len(p) {
			n = len(p)
		}
		h.head = append(h.head, p[:n]...)
		p = p[n:]
	}
	if len(p) > 0 {
		h.tail = append(h.tail, p...)
		if len(h.tail) > half {
			h.tail = append([]byte{}, h.tail[len(h.tail)-half:]...)
		}
	}
	return written, nil
}

func (h *headTail) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	kept := int64(len(h.head) + len(h.tail))
	if kept >= h.total {
		return string(h.head) + string(h.tail)
	}
	return fmt.Sprintf("%s\n\n[... %d bytes omitted ...]\n\n%s", h.head, h.total-kept, h.tail)
}

func (h *headTail) Truncated() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return int64(len(h.head)+len(h.tail)) < h.total
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type execOptions struct {
	Command      string
	Cwd          string
	Env          map[string]string
	Stdin        string
	Timeout      time.Duration
	Sudo         bool
	SudoPassword string
	PTY          bool
	MaxOutput    int
}

type execResult struct {
	ExitCode  int
	Signal    string
	Stdout    *headTail
	Stderr    *headTail
	Duration  time.Duration
	TimedOut  bool
	Truncated bool
}

func buildCommand(o execOptions) string {
	var b strings.Builder
	if len(o.Env) > 0 {
		keys := make([]string, 0, len(o.Env))
		for k := range o.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "export %s=%s; ", k, shQuote(o.Env[k]))
		}
	}
	if o.Cwd != "" {
		fmt.Fprintf(&b, "cd %s && ", shQuote(o.Cwd))
	}
	b.WriteString(o.Command)
	cmd := b.String()
	if o.Sudo {
		if o.SudoPassword != "" {
			cmd = "sudo -S -p '' sh -c " + shQuote(cmd)
		} else {
			cmd = "sudo -n sh -c " + shQuote(cmd)
		}
	}
	return cmd
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// sudoNeedsPassword reports whether sudo on the remote host would prompt for a
// password. Without this check, a NOPASSWD rule (or cached credentials) means
// sudo never reads the password and the command receives it on stdin instead.
func (s *Session) sudoNeedsPassword() (bool, error) {
	ss, err := s.NewSSHSession()
	if err != nil {
		return false, err
	}
	defer ss.Close()
	err = ss.Run("sudo -n true >/dev/null 2>&1")
	if err == nil {
		return false, nil
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return true, nil
	}
	return false, err
}

func (s *Session) Exec(o execOptions) (*execResult, error) {
	for k := range o.Env {
		if !envNameRe.MatchString(k) {
			return nil, fmt.Errorf("invalid environment variable name %q", k)
		}
	}
	if o.Sudo && o.SudoPassword != "" {
		need, err := s.sudoNeedsPassword()
		if err != nil {
			return nil, err
		}
		if !need {
			o.SudoPassword = "" // buildCommand then uses sudo -n and nothing extra goes to stdin
		}
	}
	ss, err := s.NewSSHSession()
	if err != nil {
		return nil, err
	}
	defer ss.Close()

	res := &execResult{Stdout: &headTail{max: o.MaxOutput}, Stderr: &headTail{max: o.MaxOutput}}
	ss.Stdout = res.Stdout
	ss.Stderr = res.Stderr
	stdin := o.Stdin
	if o.Sudo && o.SudoPassword != "" {
		stdin = o.SudoPassword + "\n" + stdin
	}
	if stdin != "" {
		ss.Stdin = strings.NewReader(stdin)
	}
	if o.PTY {
		if err := ss.RequestPty("xterm-256color", 50, 200, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
			return nil, fmt.Errorf("requesting pty: %w", err)
		}
	}

	start := time.Now()
	if err := ss.Start(buildCommand(o)); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- ss.Wait() }()

	var werr error
	select {
	case werr = <-done:
	case <-time.After(o.Timeout):
		res.TimedOut = true
		_ = ss.Signal(ssh.SIGKILL) // most servers ignore this; closing the channel is what counts
		ss.Close()
		select {
		case werr = <-done:
		case <-time.After(2 * time.Second):
		}
	}
	res.Duration = time.Since(start)
	res.ExitCode = 0
	if werr != nil {
		switch e := werr.(type) {
		case *ssh.ExitError:
			res.ExitCode = e.ExitStatus()
			res.Signal = e.Signal()
		case *ssh.ExitMissingError:
			res.ExitCode = -1
		default:
			if !res.TimedOut {
				return nil, werr
			}
			res.ExitCode = -1
		}
	}
	if res.TimedOut {
		res.ExitCode = -1
	}
	res.Truncated = res.Stdout.Truncated() || res.Stderr.Truncated()
	return res, nil
}

func (r *execResult) Format() string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "exit_code: %d", r.ExitCode)
	if r.Signal != "" {
		fmt.Fprintf(&b, " (signal %s)", r.Signal)
	}
	fmt.Fprintf(&b, "  duration: %s", r.Duration.Round(time.Millisecond))
	if r.TimedOut {
		b.WriteString("  TIMED OUT (command killed; use a longer timeout or ssh_shell_open for long-running work)")
	}
	if r.Truncated {
		b.WriteString("  (output truncated; raise max_output_bytes or redirect to a file)")
	}
	b.WriteString("\n")
	out, errOut := r.Stdout.String(), r.Stderr.String()
	if out != "" {
		b.WriteString("--- stdout ---\n")
		b.WriteString(out)
		if !strings.HasSuffix(out, "\n") {
			b.WriteString("\n")
		}
	}
	if errOut != "" {
		b.WriteString("--- stderr ---\n")
		b.WriteString(errOut)
		if !strings.HasSuffix(errOut, "\n") {
			b.WriteString("\n")
		}
	}
	if out == "" && errOut == "" {
		b.WriteString("(no output)\n")
	}
	return b.String()
}
