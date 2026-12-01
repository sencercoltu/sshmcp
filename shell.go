package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const shellBufMax = 4 << 20 // unread output kept per shell

type Shell struct {
	ID      string
	Command string
	Created time.Time

	sess  *ssh.Session
	stdin io.WriteCloser

	mu        sync.Mutex
	buf       []byte
	dropped   int64
	total     int64
	lastWrite time.Time
	sig       chan struct{} // closed & replaced whenever buf/state changes
	closed    bool
	exitInfo  string
	cols      int
	rows      int
}

// renderTerminal turns raw PTY output into plain text by emulating the line
// editing subset of a terminal: CR, BS, tabs, cursor left/right/column, erase
// in line, delete/insert chars. Other escape sequences (colors, modes, OSC,
// cursor addressing) are dropped. Full-screen apps won't render faithfully;
// use strip_ansi=false for raw bytes.
func renderTerminal(s string) string {
	var out strings.Builder
	line := []rune{}
	col := 0
	put := func(r rune) {
		for len(line) < col {
			line = append(line, ' ')
		}
		if col < len(line) {
			line[col] = r
		} else {
			line = append(line, r)
		}
		col++
	}
	commit := func(nl bool) {
		if nl {
			out.WriteString(strings.TrimRight(string(line), " "))
		} else {
			out.WriteString(string(line)) // keep "$ " so prompt regexes match
		}
		if nl {
			out.WriteByte('\n')
		}
		line, col = line[:0], 0
	}
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == '\n':
			commit(true)
		case r == '\r':
			col = 0
		case r == '\b':
			if col > 0 {
				col--
			}
		case r == '\t':
			col = (col/8 + 1) * 8
		case r == 0x1b && i+1 < len(rs):
			i++
			switch rs[i] {
			case '[': // CSI: params, intermediates, final
				j := i + 1
				for j < len(rs) && rs[j] >= 0x30 && rs[j] <= 0x3f {
					j++
				}
				params := string(rs[i+1 : j])
				for j < len(rs) && rs[j] >= 0x20 && rs[j] <= 0x2f {
					j++
				}
				if j >= len(rs) {
					i = len(rs)
					break
				}
				n := 1
				if p := strings.Split(params, ";")[0]; p != "" && p[0] >= '0' && p[0] <= '9' {
					if v, err := strconv.Atoi(p); err == nil {
						n = v
					}
				}
				switch rs[j] {
				case 'D':
					col -= n
					if col < 0 {
						col = 0
					}
				case 'C':
					col += n
				case 'G', '`':
					col = n - 1
					if col < 0 {
						col = 0
					}
				case 'K':
					mode := 0
					if params != "" {
						mode, _ = strconv.Atoi(params)
					}
					switch mode {
					case 0:
						if col < len(line) {
							line = line[:col]
						}
					case 1:
						for k := 0; k < col && k < len(line); k++ {
							line[k] = ' '
						}
					case 2:
						line = line[:0]
					}
				case 'P':
					if col < len(line) {
						e := col + n
						if e > len(line) {
							e = len(line)
						}
						line = append(line[:col], line[e:]...)
					}
				case 'X':
					for k := col; k < col+n && k < len(line); k++ {
						line[k] = ' '
					}
				case '@':
					if col < len(line) {
						pad := make([]rune, n)
						for k := range pad {
							pad[k] = ' '
						}
						line = append(line[:col], append(pad, line[col:]...)...)
					}
				}
				i = j
			case ']', 'P', 'X', '^', '_': // OSC / DCS / SOS / PM / APC: skip to BEL or ST
				for i+1 < len(rs) {
					i++
					if rs[i] == 0x07 {
						break
					}
					if rs[i] == 0x1b && i+1 < len(rs) && rs[i+1] == '\\' {
						i++
						break
					}
				}
			case '(', ')', '*', '+', '#', '%': // charset selection etc: one more byte
				i++
			default: // ESC =, ESC >, ESC 7, ESC 8, ESC M ...
			}
		case r < 0x20 || r == 0x7f:
			// other control characters (BEL, ...) are dropped
		default:
			put(r)
		}
	}
	if len(line) > 0 {
		commit(false)
	}
	return out.String()
}

func stripANSI(s string) string { return renderTerminal(s) }

type shellOpenOptions struct {
	ID      string
	Command string
	Term    string
	Cols    int
	Rows    int
	Env     map[string]string
}

func (s *Session) OpenShell(o shellOpenOptions) (*Shell, error) {
	s.mu.Lock()
	if o.ID == "" {
		for {
			s.shellSeq++
			o.ID = fmt.Sprintf("sh%d", s.shellSeq)
			if _, ok := s.shells[o.ID]; !ok {
				break
			}
		}
		// [2026-12-01 21:31 UTC] OLD — a lost/exited shell blocked its own id forever. Safe to delete this commented block:
		// 	} else if _, ok := s.shells[o.ID]; ok {
		// 		s.mu.Unlock()
		// 		return nil, fmt.Errorf("shell %q already exists in session %q", o.ID, s.ID)
		// 	}
		// 	s.mu.Unlock()
	} else if old, ok := s.shells[o.ID]; ok {
		if !old.isClosed() {
			s.mu.Unlock()
			return nil, fmt.Errorf("shell %q already exists in session %q", o.ID, s.ID)
		}
		delete(s.shells, o.ID) // replace a lost/exited shell with the same id
	}
	s.mu.Unlock()

	ss, err := s.NewSSHSession()
	if err != nil {
		return nil, err
	}
	for k, v := range o.Env {
		_ = ss.Setenv(k, v) // usually refused unless sshd AcceptEnv allows it
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	if err := ss.RequestPty(o.Term, o.Rows, o.Cols, modes); err != nil {
		ss.Close()
		return nil, fmt.Errorf("requesting pty: %w", err)
	}
	stdin, err := ss.StdinPipe()
	if err != nil {
		ss.Close()
		return nil, err
	}
	stdout, err := ss.StdoutPipe()
	if err != nil {
		ss.Close()
		return nil, err
	}
	if o.Command != "" {
		err = ss.Start(o.Command)
	} else {
		err = ss.Shell()
	}
	if err != nil {
		ss.Close()
		return nil, err
	}
	sh := &Shell{ID: o.ID, Command: o.Command, Created: time.Now(), sess: ss, stdin: stdin,
		sig: make(chan struct{}), cols: o.Cols, rows: o.Rows, lastWrite: time.Now()}

	// [2026-12-01 21:31 UTC] OLD — no re-check at insert: two concurrent opens with the same id overwrote each other. Safe to delete this commented block:
	// 	s.mu.Lock()
	// 	if s.state == stateClosed {
	// 		s.mu.Unlock()
	// 		ss.Close()
	// 		return nil, errors.New("session closed")
	// 	}
	// 	s.shells[sh.ID] = sh
	// 	s.mu.Unlock()
	s.mu.Lock()
	if s.state == stateClosed {
		s.mu.Unlock()
		ss.Close()
		return nil, errors.New("session closed")
	}
	if other, ok := s.shells[sh.ID]; ok && !other.isClosed() {
		s.mu.Unlock()
		ss.Close()
		return nil, fmt.Errorf("shell %q already exists in session %q", sh.ID, s.ID)
	}
	s.shells[sh.ID] = sh
	s.mu.Unlock()

	go sh.pump(stdout)
	go func() {
		err := ss.Wait()
		// [2026-12-01 21:31 UTC] OLD — a dropped connection showed 'ended: wait: remote command exited without exit status'. Safe to delete this commented block:
		// info := "exited (code 0)"
		// var ee *ssh.ExitError
		// if errors.As(err, &ee) {
		// info = fmt.Sprintf("exited (code %d)", ee.ExitStatus())
		// } else if err != nil {
		// info = "ended: " + err.Error()
		// }
		info := "exited (code 0)"
		var ee *ssh.ExitError
		var missing *ssh.ExitMissingError
		if errors.As(err, &ee) {
			info = fmt.Sprintf("exited (code %d)", ee.ExitStatus())
		} else if errors.As(err, &missing) || isConnErr(err) {
			info = "lost: connection closed (open a new shell with the same shell_id)"
		} else if err != nil {
			info = "ended: " + err.Error()
		}
		sh.finish(info)
	}()
	return sh, nil
}

func (sh *Shell) pump(r io.Reader) {
	b := make([]byte, 32*1024)
	for {
		n, err := r.Read(b)
		if n > 0 {
			sh.mu.Lock()
			sh.buf = append(sh.buf, b[:n]...)
			sh.total += int64(n)
			if over := len(sh.buf) - shellBufMax; over > 0 {
				sh.buf = append([]byte{}, sh.buf[over:]...)
				sh.dropped += int64(over)
			}
			sh.lastWrite = time.Now()
			sh.broadcastLocked()
			sh.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (sh *Shell) broadcastLocked() {
	close(sh.sig)
	sh.sig = make(chan struct{})
}

func (sh *Shell) finish(info string) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.closed {
		return
	}
	sh.closed = true
	sh.exitInfo = info
	sh.broadcastLocked()
}

func (sh *Shell) isClosed() bool {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.closed
}

// safeCut lowers n so buf[:n] does not end inside a UTF-8 rune or an
// unterminated escape sequence (the remainder stays buffered for the next read).
func safeCut(buf []byte, n int) int {
	if n >= len(buf) {
		return len(buf)
	}
	for n > 0 && !utf8.RuneStart(buf[n]) {
		n--
	}
	lo := n - 64
	if lo < 0 {
		lo = 0
	}
	if i := bytes.LastIndexByte(buf[lo:n], 0x1b); i >= 0 {
		esc := lo + i
		seq := buf[esc:n]
		complete := false
		if len(seq) >= 2 {
			switch seq[1] {
			case '[':
				for _, c := range seq[2:] {
					if c >= 0x40 && c <= 0x7e {
						complete = true
						break
					}
				}
			case ']', 'P', 'X', '^', '_':
				complete = bytes.IndexByte(seq, 0x07) >= 0 || bytes.Contains(seq[1:], []byte{0x1b, '\\'})
			default:
				complete = true
			}
		}
		if !complete && esc > 0 {
			n = esc
		}
	}
	return n
}

func (sh *Shell) markLost(reason string) {
	sh.finish("lost: " + reason)
	sh.sess.Close()
}

func (sh *Shell) Close() {
	sh.finish("closed")
	_ = sh.stdin.Close()
	_ = sh.sess.Close()
}

func (sh *Shell) Write(data string) error {
	sh.mu.Lock()
	closed, info := sh.closed, sh.exitInfo
	sh.mu.Unlock()
	if closed {
		return fmt.Errorf("shell %s has %s", sh.ID, info)
	}
	_, err := io.WriteString(sh.stdin, data)
	return err
}

func (sh *Shell) Resize(cols, rows int) error {
	if err := sh.sess.WindowChange(rows, cols); err != nil {
		return err
	}
	sh.mu.Lock()
	sh.cols, sh.rows = cols, rows
	sh.mu.Unlock()
	return nil
}

type shellReadOptions struct {
	Wait      time.Duration
	Settle    time.Duration
	WaitFor   *regexp.Regexp
	MaxBytes  int
	StripANSI bool
}

// Read returns unread output. Without WaitFor it returns once output has been
// quiet for Settle (or Wait elapses); with WaitFor it waits for a match.
func (sh *Shell) Read(o shellReadOptions) (string, string) {
	deadline := time.Now().Add(o.Wait)
	matched := false
	for {
		sh.mu.Lock()
		now := time.Now()
		ready := sh.closed || !now.Before(deadline)
		if !ready {
			if o.WaitFor != nil {
				text := string(sh.buf)
				if o.StripANSI {
					text = stripANSI(text)
				}
				if o.WaitFor.MatchString(text) {
					ready, matched = true, true
				}
			} else if len(sh.buf) > 0 && now.Sub(sh.lastWrite) >= o.Settle {
				ready = true
			}
		}
		if ready {
			out, status := sh.takeLocked(o)
			sh.mu.Unlock()
			if o.WaitFor != nil && !matched {
				status += fmt.Sprintf("; wait_for %q not matched", o.WaitFor.String())
			}
			return out, status
		}
		sig := sh.sig
		sh.mu.Unlock()

		wait := time.Until(deadline)
		if o.WaitFor == nil && o.Settle < wait {
			wait = o.Settle
		}
		select {
		case <-sig:
		case <-time.After(wait):
		}
	}
}

func (sh *Shell) takeLocked(o shellReadOptions) (string, string) {
	// [2026-12-01 21:31 UTC] OLD — a byte cut could split a UTF-8 rune or escape sequence. Safe to delete this commented block:
	// 	n := len(sh.buf)
	// 	if o.MaxBytes > 0 && n > o.MaxBytes {
	// 		n = o.MaxBytes
	// 	}
	n := len(sh.buf)
	if o.MaxBytes > 0 && n > o.MaxBytes {
		n = safeCut(sh.buf, o.MaxBytes)
	}
	chunk := string(sh.buf[:n])
	sh.buf = append([]byte{}, sh.buf[n:]...)
	if o.StripANSI {
		chunk = stripANSI(chunk)
	}
	state := "running"
	if sh.closed {
		state = sh.exitInfo
	}
	status := fmt.Sprintf("[shell %s: %s", sh.ID, state)
	if len(sh.buf) > 0 {
		status += fmt.Sprintf("; %d bytes still unread", len(sh.buf))
	}
	if sh.dropped > 0 {
		status += fmt.Sprintf("; %d older bytes were dropped (buffer full)", sh.dropped)
		sh.dropped = 0
	}
	status += "]"
	return chunk, status
}

func (sh *Shell) describe() string {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	state := "running"
	if sh.closed {
		state = sh.exitInfo
	}
	cmd := sh.Command
	if cmd == "" {
		cmd = "login shell"
	}
	return fmt.Sprintf("%s: %s, %s, %dx%d, %d bytes unread, opened %s ago", sh.ID, cmd, state, sh.cols, sh.rows,
		len(sh.buf), time.Since(sh.Created).Round(time.Second))
}

func (s *Session) GetShell(id string) (*Shell, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" {
		if len(s.shells) == 1 {
			for _, sh := range s.shells {
				return sh, nil
			}
		}
		return nil, errors.New("shell_id is required (see ssh_shell_list)")
	}
	sh, ok := s.shells[id]
	if !ok {
		ids := make([]string, 0, len(s.shells))
		for k := range s.shells {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		return nil, fmt.Errorf("no shell %q in session %q (shells: %s)", id, s.ID, strings.Join(ids, ", "))
	}
	return sh, nil
}

func (s *Session) CloseShell(id string) error {
	sh, err := s.GetShell(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.shells, sh.ID)
	s.mu.Unlock()
	sh.Close()
	return nil
}

func (s *Session) Shells() []*Shell {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Shell, 0, len(s.shells))
	for _, sh := range s.shells {
		out = append(out, sh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
