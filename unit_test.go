package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSafeCut(t *testing.T) {
	cases := []struct {
		name string
		buf  string
		n    int
		want int
	}{
		{"ascii", "hello world", 5, 5},
		{"whole", "abc", 10, 3},
		{"mid-rune", "aé", 2, 1},                // 'é' is 2 bytes; cutting after 2 would split it
		{"open CSI", "ab\x1b[31mcd", 5, 2},      // "\x1b[3" is unterminated -> cut before ESC
		{"closed CSI", "ab\x1b[31mcd", 7, 7},    // "\x1b[31m" complete
		{"open OSC", "x\x1b]0;title", 6, 1},     // OSC without BEL/ST
		{"closed OSC", "x\x1b]0;t\x07yz", 7, 7}, // BEL terminates
	}
	for _, c := range cases {
		if got := safeCut([]byte(c.buf), c.n); got != c.want {
			t.Errorf("%s: safeCut(%q,%d)=%d want %d", c.name, c.buf, c.n, got, c.want)
		}
	}
	// never produces invalid UTF-8 prefixes
	s := []byte(strings.Repeat("héllo wörld ", 50))
	for n := 0; n <= len(s); n++ {
		if !utf8.Valid(s[:safeCut(s, n)]) {
			t.Fatalf("invalid utf8 at n=%d", n)
		}
	}
}

func TestRenderTerminal(t *testing.T) {
	cases := map[string]string{
		"plain\r\nline2":                       "plain\nline2",
		"10%\r50%\r100%\r\n":                   "100%\n",
		"\x1b[1;35m>>> \x1b[0m2\x1b[5D>>> 2+2": ">>> 2+2",
		"abc\b\bX":                             "aXc",
		"prompt$ ":                             "prompt$ ", // trailing space kept on the open line
		"\x1b]0;title\x07ok":                   "ok",
		"abcdef\x1b[3D\x1b[K":                  "abc",
	}
	for in, want := range cases {
		if got := renderTerminal(in); got != want {
			t.Errorf("renderTerminal(%q)=%q want %q", in, got, want)
		}
	}
}

func TestLocalRootSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skip(err)
	}
	m := NewManager(Config{LocalRoot: root})
	if _, err := m.localPath("ok/file.txt"); err != nil {
		t.Errorf("inside path rejected: %v", err)
	}
	if _, err := m.localPath("escape/file.txt"); err == nil {
		t.Errorf("symlink escape was allowed")
	}
	if _, err := m.localPath("../x"); err == nil {
		t.Errorf("parent escape was allowed")
	}
}

func TestPersistable(t *testing.T) {
	o := &ConnectOptions{Host: "h", KeyPaths: []string{"/k"}}
	if !o.persistable() {
		t.Error("key-path session should be persistable")
	}
	o.Jump = &ConnectOptions{Host: "j", Password: "x"}
	if o.persistable() {
		t.Error("password in jump chain must not be persisted")
	}
	p := toPersisted(&ConnectOptions{Host: "h", Port: 22, User: "u", Password: "secret", Jump: &ConnectOptions{Host: "j"}})
	r := fromPersisted(p)
	if r.Password != "" || r.Jump == nil || r.Jump.Host != "j" {
		t.Errorf("round trip wrong: %+v", r)
	}
}

func TestEnvNameValidation(t *testing.T) {
	for _, ok := range []string{"FOO", "_x", "A1"} {
		if !envNameRe.MatchString(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"1A", "A B", "A;rm", "A=B", ""} {
		if envNameRe.MatchString(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
