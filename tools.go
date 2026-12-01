package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Schema helpers

type toolDef struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

func pStr(desc string) map[string]any  { return map[string]any{"type": "string", "description": desc} }
func pInt(desc string) map[string]any  { return map[string]any{"type": "integer", "description": desc} }
func pBool(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }
func pEnum(desc string, vals ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": vals}
}
func pMap(desc string) map[string]any {
	return map[string]any{"type": "object", "description": desc, "additionalProperties": map[string]any{"type": "string"}}
}

var pSession = pStr("Session name chosen at ssh_connect (see ssh_list).")

func schema(required []string, props map[string]any) map[string]any {
	if required == nil {
		required = []string{}
	}
	return map[string]any{"type": "object", "properties": props, "required": required}
}

func withSession(props map[string]any) map[string]any {
	props["ssh_session"] = pSession
	return props
}

type hint int

const (
	readOnly hint = iota
	mutating
	destructive
)

func tool(name, title, desc string, h hint, sch map[string]any) toolDef {
	ann := map[string]any{"title": title, "openWorldHint": true}
	switch h {
	case readOnly:
		ann["readOnlyHint"] = true
	case mutating:
		ann["readOnlyHint"] = false
		ann["destructiveHint"] = false
	case destructive:
		ann["readOnlyHint"] = false
		ann["destructiveHint"] = true
	}
	return toolDef{Name: name, Title: title, Description: desc, InputSchema: sch, Annotations: ann}
}

func toolList() []toolDef {
	return []toolDef{
		tool("ssh_connect", "Connect", "Open a persistent SSH session (kept alive by the sshmcp daemon across tool calls). "+
			"Idempotent: calling again with the same ssh_session and host reuses the live connection. "+
			"Auth: private_key_path / private_key / password, else ~/.ssh/config IdentityFile, default keys and ssh-agent on the daemon host.",
			mutating, schema([]string{"host"}, map[string]any{
				"ssh_session":        pStr("Name for this session; reuse it in all other ssh_* calls. Defaults to the host alias."),
				"host":               pStr("Hostname, IP, ~/.ssh/config alias, or user@host:port."),
				"port":               pInt("Port (default 22 or from ssh config)."),
				"username":           pStr("Remote user (default from host spec, ssh config, or $USER)."),
				"password":           pStr("Password (also used for keyboard-interactive and as default sudo_password)."),
				"private_key_path":   pStr("Path to a private key on the daemon host."),
				"private_key":        pStr("Private key contents (PEM/OpenSSH)."),
				"passphrase":         pStr("Passphrase for an encrypted private key."),
				"use_agent":          pBool("Use ssh-agent via SSH_AUTH_SOCK (default true)."),
				"jump_host":          pStr("ProxyJump: host or comma-separated chain, e.g. \"user@bastion:22\". Overrides ssh config."),
				"host_key_policy":    pEnum("Host key checking (default from SSHMCP_HOST_KEY_POLICY, normally accept-new).", "accept-new", "strict", "off"),
				"connect_timeout":    pInt("Connect timeout in seconds (default 15)."),
				"keepalive_interval": pInt("Keepalive interval in seconds (default 30, 0 = off)."),
				"auto_reconnect":     pBool("Transparently reconnect on next use after a drop (default true)."),
				"replace":            pBool("If ssh_session exists for a different target (or you want a fresh connection), close it and reconnect."),
				"persist":            pBool("Restore this session after a daemon/container restart (default true; not possible with password/inline-key/passphrase auth)."),
			})),
		tool("ssh_disconnect", "Disconnect", "Close an SSH session and everything attached to it (shells, forwards).",
			destructive, schema([]string{"ssh_session"}, withSession(map[string]any{}))),
		tool("ssh_list", "List sessions", "List all SSH sessions held by the daemon (state, target, shells, forwards).",
			readOnly, schema(nil, map[string]any{})),
		tool("ssh_info", "Session info", "Details for one session: state, server version, host key fingerprint, idle time, shells, forwards.",
			readOnly, schema([]string{"ssh_session"}, withSession(map[string]any{}))),
		tool("ssh_reconnect", "Reconnect", "Force a fresh connection for a session (interactive shells are lost; forwards are restored).",
			mutating, schema([]string{"ssh_session"}, withSession(map[string]any{}))),
		tool("ssh_exec", "Run command", "Run a command (via the remote user's shell) and return exit code, stdout and stderr. "+
			"Each call is independent: use cwd/env, or ssh_shell_* for state that must persist.",
			destructive, schema([]string{"ssh_session", "command"}, withSession(map[string]any{
				"command":          pStr("Shell command line to run."),
				"cwd":              pStr("Working directory."),
				"env":              pMap("Environment variables to export first."),
				"stdin":            pStr("Data to send on stdin."),
				"timeout":          pInt("Timeout in seconds (default 120, max 86400). The command is killed on timeout."),
				"sudo":             pBool("Run via sudo (uses sudo_password, else the session password, else sudo -n)."),
				"sudo_password":    pStr("Password for sudo -S."),
				"pty":              pBool("Allocate a PTY (merges stderr into stdout; some programs need it)."),
				"max_output_bytes": pInt("Max bytes kept per stream; head and tail are kept (default 200000)."),
			}))),
		tool("ssh_shell_open", "Open shell", "Open a persistent interactive PTY shell (or run a command in a PTY). Returns shell_id and initial output.",
			mutating, schema([]string{"ssh_session"}, withSession(map[string]any{
				"shell_id":      pStr("Optional name for the shell (default sh1, sh2, ...)."),
				"command":       pStr("Run this in the PTY instead of a login shell (e.g. \"htop\", \"tail -f log\")."),
				"cols":          pInt("Terminal columns (default 200)."),
				"rows":          pInt("Terminal rows (default 50)."),
				"term":          pStr("TERM value (default xterm-256color)."),
				"read_after_ms": pInt("Wait up to this long for initial output (default 1500)."),
			}))),
		tool("ssh_shell_write", "Write to shell", "Send input to a shell. Set newline=true to press Enter. Returns any output produced within read_after_ms.",
			destructive, schema([]string{"ssh_session", "shell_id"}, withSession(map[string]any{
				"shell_id":      pStr("Shell id from ssh_shell_open."),
				"data":          pStr("Text to send (escape sequences allowed, e.g. \\u0003 for Ctrl-C)."),
				"newline":       pBool("Append Enter (\\r) after data (default false)."),
				"ctrl":          pStr("Send a control key after data, e.g. \"c\" for Ctrl-C, \"d\" for Ctrl-D, \"z\", \"l\"."),
				"read_after_ms": pInt("Wait up to this long for output and return it (default 1000, or 30000 with wait_for; 0 = don't read)."),
				"wait_for":      pStr("Regex: keep reading until the output matches (bounded by read_after_ms)."),
			}))),
		tool("ssh_shell_read", "Read shell", "Read unread output from a shell. Without wait_for, returns once output goes quiet; with wait_for, waits for a regex match.",
			readOnly, schema([]string{"ssh_session", "shell_id"}, withSession(map[string]any{
				"shell_id":   pStr("Shell id."),
				"wait_ms":    pInt("Max time to wait for output (default 2000, max 600000)."),
				"wait_for":   pStr("Regex (multiline: ^ and $ match at line breaks) to wait for, e.g. a prompt \"\\\\$ $\" or \"^Done\"."),
				"max_bytes":  pInt("Max bytes to return (default 100000); the rest stays buffered."),
				"strip_ansi": pBool("Strip terminal escape codes (default true)."),
			}))),
		tool("ssh_shell_resize", "Resize shell", "Change a shell's terminal size.",
			mutating, schema([]string{"ssh_session", "shell_id", "cols", "rows"}, withSession(map[string]any{
				"shell_id": pStr("Shell id."), "cols": pInt("Columns."), "rows": pInt("Rows."),
			}))),
		tool("ssh_shell_close", "Close shell", "Close an interactive shell.",
			destructive, schema([]string{"ssh_session", "shell_id"}, withSession(map[string]any{"shell_id": pStr("Shell id.")}))),
		tool("ssh_shell_list", "List shells", "List shells in one session (or all sessions if ssh_session is omitted).",
			readOnly, schema(nil, withSession(map[string]any{}))),
		tool("ssh_file_read", "Read file", "Read a remote file via SFTP. Text is returned as-is; binary as base64. Large files: use offset/length.",
			readOnly, schema([]string{"ssh_session", "path"}, withSession(map[string]any{
				"path":     pStr("Remote path (relative paths and ~ resolve against the remote home)."),
				"offset":   pInt("Byte offset (default 0)."),
				"length":   pInt("Max bytes to read (default 1000000)."),
				"encoding": pEnum("Return encoding (default utf8; falls back to base64 for binary).", "utf8", "base64"),
			}))),
		tool("ssh_file_write", "Write file", "Write (or append) a remote file via SFTP.",
			destructive, schema([]string{"ssh_session", "path", "content"}, withSession(map[string]any{
				"path":        pStr("Remote path."),
				"content":     pStr("File content."),
				"encoding":    pEnum("Encoding of content (default utf8).", "utf8", "base64"),
				"append":      pBool("Append instead of overwrite."),
				"mode":        pStr("Octal permissions to set, e.g. \"0644\"."),
				"create_dirs": pBool("Create parent directories (default true)."),
			}))),
		tool("ssh_file_list", "List directory", "List a remote directory (ls -l style).",
			readOnly, schema([]string{"ssh_session"}, withSession(map[string]any{
				"path":        pStr("Remote directory (default: home)."),
				"show_hidden": pBool("Include dotfiles (default true)."),
				"recursive":   pBool("Recurse into subdirectories."),
				"max_entries": pInt("Max entries (default 1000)."),
			}))),
		tool("ssh_file_stat", "Stat", "Stat a remote path (type, size, mode, mtime, owner, link target).",
			readOnly, schema([]string{"ssh_session", "path"}, withSession(map[string]any{"path": pStr("Remote path.")}))),
		tool("ssh_file_mkdir", "Make directory", "Create a remote directory.",
			mutating, schema([]string{"ssh_session", "path"}, withSession(map[string]any{
				"path": pStr("Remote path."), "parents": pBool("Create parents, like mkdir -p (default true)."), "mode": pStr("Octal mode, e.g. \"0755\"."),
			}))),
		tool("ssh_file_delete", "Delete", "Delete a remote file, symlink or directory.",
			destructive, schema([]string{"ssh_session", "path"}, withSession(map[string]any{
				"path": pStr("Remote path."), "recursive": pBool("Delete directories recursively."),
			}))),
		tool("ssh_file_rename", "Rename / move", "Rename or move a remote path.",
			destructive, schema([]string{"ssh_session", "from", "to"}, withSession(map[string]any{
				"from": pStr("Source path."), "to": pStr("Destination path."), "overwrite": pBool("Replace destination if it exists."),
			}))),
		tool("ssh_file_chmod", "Chmod", "Change permissions of a remote path.",
			mutating, schema([]string{"ssh_session", "path", "mode"}, withSession(map[string]any{
				"path": pStr("Remote path."), "mode": pStr("Octal mode, e.g. \"0755\"."),
			}))),
		tool("ssh_upload", "Upload", "Copy a file or directory from the daemon host to the remote host via SFTP.",
			destructive, schema([]string{"ssh_session", "local_path", "remote_path"}, withSession(map[string]any{
				"local_path": pStr("Path on the daemon host."), "remote_path": pStr("Remote destination (existing dir = copy into it)."),
				"create_dirs": pBool("Create remote parent directories (default true)."),
			}))),
		tool("ssh_download", "Download", "Copy a file or directory from the remote host to the daemon host via SFTP.",
			mutating, schema([]string{"ssh_session", "remote_path", "local_path"}, withSession(map[string]any{
				"remote_path": pStr("Remote source."), "local_path": pStr("Destination on the daemon host (existing dir = copy into it)."),
				"create_dirs": pBool("Create local parent directories (default true)."),
			}))),
		tool("ssh_forward_local", "Local forward", "ssh -L: listen on the daemon host and tunnel connections to remote_host:remote_port as seen from the SSH server.",
			mutating, schema([]string{"ssh_session", "remote_port"}, withSession(map[string]any{
				"local_bind":  pStr("Listen address on the daemon host: \"port\", \"host:port\" (default 127.0.0.1:random)."),
				"remote_host": pStr("Destination host from the server's view (default 127.0.0.1)."),
				"remote_port": pInt("Destination port."),
				"forward_id":  pStr("Optional name (default fw1, fw2, ...)."),
			}))),
		tool("ssh_forward_remote", "Remote forward", "ssh -R: listen on the SSH server and tunnel connections back to local_host:local_port on the daemon host.",
			mutating, schema([]string{"ssh_session", "remote_bind", "local_port"}, withSession(map[string]any{
				"remote_bind": pStr("Listen address on the server: \"port\" or \"host:port\" (non-loopback needs GatewayPorts)."),
				"local_host":  pStr("Destination host from the daemon's view (default 127.0.0.1)."),
				"local_port":  pInt("Destination port."),
				"forward_id":  pStr("Optional name."),
			}))),
		tool("ssh_forward_dynamic", "SOCKS proxy", "ssh -D: SOCKS5 proxy on the daemon host whose connections exit from the SSH server.",
			mutating, schema([]string{"ssh_session"}, withSession(map[string]any{
				"local_bind": pStr("Listen address on the daemon host (default 127.0.0.1:random)."),
				"forward_id": pStr("Optional name."),
			}))),
		tool("ssh_forward_cancel", "Cancel forward", "Stop a port forward.",
			destructive, schema([]string{"ssh_session", "forward_id"}, withSession(map[string]any{"forward_id": pStr("Forward id.")}))),
		tool("ssh_forwards_list", "List forwards", "List port forwards in one session (or all sessions).",
			readOnly, schema(nil, withSession(map[string]any{}))),
		tool("ssh_status", "Daemon status", "sshmcp daemon status: version, pid, uptime, socket, session count.",
			readOnly, schema(nil, map[string]any{})),
	}
}

var toolNames = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range toolList() {
		m[t.Name] = true
	}
	return m
}()

func knownTool(name string) bool { return toolNames[name] }

// ---------------------------------------------------------------------------
// Lenient argument access (LLMs send "22" for 22, "true" for true, etc.)

type args map[string]any

var sessionAliases = []string{"ssh_session", "session_id", "sessionId", "session", "connection_id", "connectionId"}

func (a args) str(keys ...string) string {
	for _, k := range keys {
		if v, ok := a[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				if t != "" {
					return t
				}
			case float64:
				return strconv.FormatFloat(t, 'f', -1, 64)
			case bool:
				return strconv.FormatBool(t)
			}
		}
	}
	return ""
}

func (a args) has(k string) bool { _, ok := a[k]; return ok && a[k] != nil }

func (a args) num(k string, def float64) float64 {
	v, ok := a[k]
	if !ok || v == nil {
		return def
	}
	switch t := v.(type) {
	case float64:
		return t
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
			return f
		}
	}
	return def
}

func (a args) int(k string, def int) int { return int(a.num(k, float64(def))) }

func (a args) boolean(k string, def bool) bool {
	v, ok := a[k]
	if !ok || v == nil {
		return def
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		if b, err := strconv.ParseBool(strings.TrimSpace(t)); err == nil {
			return b
		}
	case float64:
		return t != 0
	}
	return def
}

func (a args) strMap(k string) map[string]string {
	out := map[string]string{}
	switch t := a[k].(type) {
	case map[string]any:
		for kk, vv := range t {
			out[kk] = fmt.Sprint(vv)
		}
	case string: // JSON string or KEY=VAL lines
		var m map[string]any
		if json.Unmarshal([]byte(t), &m) == nil {
			for kk, vv := range m {
				out[kk] = fmt.Sprint(vv)
			}
		} else {
			for _, line := range strings.Split(t, "\n") {
				if i := strings.Index(line, "="); i > 0 {
					out[strings.TrimSpace(line[:i])] = line[i+1:]
				}
			}
		}
	}
	return out
}

func clampDur(ms float64, def, max time.Duration) time.Duration {
	if ms < 0 || math.IsNaN(ms) {
		return def
	}
	d := time.Duration(ms * float64(time.Millisecond))
	if d > max {
		d = max
	}
	return d
}

func asJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// ---------------------------------------------------------------------------
// Dispatch (runs inside the daemon)

func dispatch(d *daemon, name string, raw json.RawMessage) ([]string, error) {
	a := args{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}
	m := d.mgr
	sid := a.str(sessionAliases...)
	// [2026-12-01 21:31 UTC] OLD — shell/file calls did not count as activity, so busy sessions were closed as idle. Safe to delete this commented block:
	// 	sess := func() (*Session, error) { return m.Get(sid) }
	sess := func() (*Session, error) {
		s, err := m.Get(sid)
		if err == nil {
			s.touch()
		}
		return s, err
	}

	switch name {
	case "ssh_status":
		return []string{asJSON(pingInfo{Version: version, PID: os.Getpid(), Sessions: m.Count(),
			Uptime: time.Since(d.started).Round(time.Second).String(), Socket: d.cfg.Socket, StateDir: d.cfg.StateDir})}, nil

	case "ssh_connect":
		host := a.str("host", "hostname", "address")
		o, err := resolveTarget(m.cfg, host, a.str("username", "user"), a.int("port", 0), 0)
		if err != nil {
			return nil, err
		}
		o.Password = a.str("password")
		o.PrivateKey = a.str("private_key", "privateKey")
		if kp := a.str("private_key_path", "privateKeyPath", "key_path", "identity_file"); kp != "" {
			o.KeyPaths = []string{kp}
			o.explicitKey = true
		}
		o.Passphrase = a.str("passphrase")
		o.UseAgent = a.boolean("use_agent", true)
		o.HostKeyPolicy = m.cfg.HostKeyPolicy
		if p := a.str("host_key_policy"); p != "" {
			o.HostKeyPolicy = normalizePolicy(p)
		}
		o.ConnectTimeout = time.Duration(a.num("connect_timeout", 15) * float64(time.Second))
		if o.ConnectTimeout <= 0 {
			o.ConnectTimeout = 15 * time.Second
		}
		o.Keepalive = m.cfg.Keepalive
		if a.has("keepalive_interval") {
			o.Keepalive = time.Duration(a.num("keepalive_interval", 30) * float64(time.Second))
		}
		o.AutoReconnect = a.boolean("auto_reconnect", true)
		if j := a.str("jump_host", "proxy_jump"); j != "" {
			if strings.EqualFold(j, "none") {
				o.Jump = nil
			} else if o.Jump, err = resolveJumpChain(m.cfg, j, 1); err != nil {
				return nil, err
			}
		}
		o.fillDefaults(nil)
		s, reused, err := m.Connect(sid, o, a.boolean("replace", false))
		if err != nil {
			return nil, err
		}
		// [2026-12-01 21:31 UTC] OLD — added the persist option and a note when a session cannot be persisted. Safe to delete this commented block:
		// 		verb := "connected"
		// 		if reused {
		// 			verb = "already connected (reused)"
		// 		}
		// 		info := s.Info()
		// 		return []string{fmt.Sprintf("%s: ssh_session=%q -> %s\n%s", verb, s.ID, info.Target, asJSON(info))}, nil
		verb := "connected"
		if reused {
			verb = "already connected (reused)"
		}
		if !reused && !a.boolean("persist", true) && s.persist {
			s.mu.Lock()
			s.persist = false
			s.mu.Unlock()
			m.save()
		}
		info := s.Info()
		out := []string{fmt.Sprintf("%s: ssh_session=%q -> %s\n%s", verb, s.ID, info.Target, asJSON(info))}
		if !reused && m.cfg.Persist && a.boolean("persist", true) && !o.persistable() {
			out = append(out, "note: not persisted across daemon restarts because it uses a password, inline key or passphrase (secrets are never written to disk)")
		}
		return out, nil

	case "ssh_disconnect":
		if err := m.Disconnect(sid); err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("session %q closed", sid)}, nil

	case "ssh_list":
		list := []sessionInfo{}
		for _, s := range m.List() {
			list = append(list, s.Info())
		}
		if len(list) == 0 {
			return []string{"no sessions (use ssh_connect)"}, nil
		}
		return []string{asJSON(list)}, nil

	case "ssh_info":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		return []string{asJSON(s.Info())}, nil

	case "ssh_reconnect":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		if err := s.Reconnect(true); err != nil {
			return nil, err
		}
		return []string{"reconnected\n" + asJSON(s.Info())}, nil

	case "ssh_exec":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		cmd := a.str("command", "cmd")
		if cmd == "" {
			return nil, errors.New("command is required")
		}
		timeout := time.Duration(a.num("timeout", 120) * float64(time.Second))
		if timeout <= 0 {
			timeout = 120 * time.Second
		}
		if timeout > 24*time.Hour {
			timeout = 24 * time.Hour
		}
		maxOut := a.int("max_output_bytes", 200000)
		if maxOut < 1024 {
			maxOut = 1024
		}
		o := execOptions{Command: cmd, Cwd: a.str("cwd", "working_directory"), Env: a.strMap("env"), Stdin: a.str("stdin"),
			Timeout: timeout, Sudo: a.boolean("sudo", false), SudoPassword: a.str("sudo_password"), PTY: a.boolean("pty", false), MaxOutput: maxOut}
		if o.Sudo && o.SudoPassword == "" {
			o.SudoPassword = s.opts.Password
		}
		r, err := s.Exec(o)
		if err != nil {
			return nil, err
		}
		return []string{r.Format()}, nil

	case "ssh_shell_open":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		term := a.str("term")
		if term == "" {
			term = "xterm-256color"
		}
		sh, err := s.OpenShell(shellOpenOptions{ID: a.str("shell_id"), Command: a.str("command"), Term: term,
			Cols: a.int("cols", 200), Rows: a.int("rows", 50)})
		if err != nil {
			return nil, err
		}
		wait := clampDur(a.num("read_after_ms", 1500), 1500*time.Millisecond, 10*time.Minute)
		out, status := sh.Read(shellReadOptions{Wait: wait, Settle: 400 * time.Millisecond, MaxBytes: 100000, StripANSI: true})
		return []string{fmt.Sprintf("opened shell_id=%q in ssh_session=%q", sh.ID, s.ID), out, status}, nil

	case "ssh_shell_write":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		sh, err := s.GetShell(a.str("shell_id", "shell"))
		if err != nil {
			return nil, err
		}
		data := a.str("data", "input", "text", "command")
		if a.boolean("newline", false) {
			data += "\r"
		}
		if c := strings.ToLower(strings.TrimSpace(a.str("ctrl"))); c != "" {
			c = strings.TrimPrefix(strings.TrimPrefix(c, "ctrl-"), "ctrl+")
			if len(c) != 1 || c[0] < '@' || c[0] > 'z' {
				return nil, fmt.Errorf("ctrl must be a single letter, got %q", c)
			}
			data += string(rune(strings.ToUpper(c)[0] & 0x1f))
		}
		if data == "" {
			return nil, errors.New("nothing to send: pass data, newline or ctrl")
		}
		if err := sh.Write(data); err != nil {
			return nil, err
		}
		// [2026-12-01 21:31 UTC] OLD — with wait_for set, the 1s default wait was too short to ever match. Safe to delete this commented block:
		// 		wait := clampDur(a.num("read_after_ms", 1000), time.Second, 10*time.Minute)
		// 		if wait == 0 {
		// 			return []string{fmt.Sprintf("sent %d bytes", len(data))}, nil
		// 		}
		defWait := 1000.0
		if a.str("wait_for") != "" {
			defWait = 30000
		}
		wait := clampDur(a.num("read_after_ms", defWait), time.Duration(defWait)*time.Millisecond, 10*time.Minute)
		if wait == 0 {
			return []string{fmt.Sprintf("sent %d bytes", len(data))}, nil
		}
		ro := shellReadOptions{Wait: wait, Settle: 400 * time.Millisecond, MaxBytes: 100000, StripANSI: true}
		if wf := a.str("wait_for"); wf != "" {
			if ro.WaitFor, err = regexp.Compile("(?m)" + wf); err != nil {
				return nil, fmt.Errorf("wait_for: %w", err)
			}
		}
		out, status := sh.Read(ro)
		return []string{out, status}, nil

	case "ssh_shell_read":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		sh, err := s.GetShell(a.str("shell_id", "shell"))
		if err != nil {
			return nil, err
		}
		ro := shellReadOptions{Wait: clampDur(a.num("wait_ms", 2000), 2*time.Second, 10*time.Minute), Settle: 400 * time.Millisecond,
			MaxBytes: a.int("max_bytes", 100000), StripANSI: a.boolean("strip_ansi", true)}
		if wf := a.str("wait_for"); wf != "" {
			if ro.WaitFor, err = regexp.Compile("(?m)" + wf); err != nil {
				return nil, fmt.Errorf("wait_for: %w", err)
			}
		}
		out, status := sh.Read(ro)
		if out == "" {
			out = "(no new output)"
		}
		return []string{out, status}, nil

	case "ssh_shell_resize":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		sh, err := s.GetShell(a.str("shell_id", "shell"))
		if err != nil {
			return nil, err
		}
		if err := sh.Resize(a.int("cols", 200), a.int("rows", 50)); err != nil {
			return nil, err
		}
		return []string{"resized " + sh.describe()}, nil

	case "ssh_shell_close":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		id := a.str("shell_id", "shell")
		if err := s.CloseShell(id); err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("shell %q closed", id)}, nil

	case "ssh_shell_list", "ssh_forwards_list":
		var list []*Session
		if sid != "" {
			s, err := sess()
			if err != nil {
				return nil, err
			}
			list = []*Session{s}
		} else {
			list = m.List()
		}
		var lines []string
		for _, s := range list {
			if name == "ssh_shell_list" {
				for _, sh := range s.Shells() {
					lines = append(lines, s.ID+" / "+sh.describe())
				}
			} else {
				for _, f := range s.Forwards() {
					lines = append(lines, s.ID+" / "+f)
				}
			}
		}
		if len(lines) == 0 {
			return []string{"none"}, nil
		}
		return []string{strings.Join(lines, "\n")}, nil

	case "ssh_file_read":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		length := int64(a.num("length", 1_000_000))
		if length <= 0 {
			length = 1_000_000
		}
		enc := a.str("encoding")
		if enc != "base64" {
			enc = "utf8"
		}
		r, err := s.ReadFile(a.str("path", "remote_path", "file"), int64(a.num("offset", 0)), length, enc)
		if err != nil {
			return nil, err
		}
		meta := fmt.Sprintf("[%s: bytes %d-%d of %d, encoding %s", a.str("path", "remote_path", "file"), r.Offset, r.Offset+r.Read, r.Size, r.Encoding)
		if r.Offset+r.Read < r.Size {
			meta += fmt.Sprintf("; more remains, continue with offset=%d", r.Offset+r.Read)
		}
		meta += "]"
		return []string{r.Content, meta}, nil

	case "ssh_file_write":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		content := a.str("content", "data")
		var data []byte
		if a.str("encoding") == "base64" {
			if data, err = base64.StdEncoding.DecodeString(content); err != nil {
				return nil, fmt.Errorf("content is not valid base64: %w", err)
			}
		} else {
			data = []byte(content)
		}
		out, err := s.WriteFile(a.str("path", "remote_path", "file"), data, a.boolean("append", false), a.str("mode"), a.boolean("create_dirs", true))
		if err != nil {
			return nil, err
		}
		return []string{out}, nil

	case "ssh_file_list":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		p := a.str("path", "remote_path", "dir")
		if p == "" {
			p = "~"
		}
		out, err := s.ListDir(p, a.boolean("show_hidden", true), a.boolean("recursive", false), a.int("max_entries", 1000))
		if err != nil {
			return nil, err
		}
		return []string{out}, nil

	case "ssh_file_stat":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		si, err := s.Stat(a.str("path", "remote_path", "file"))
		if err != nil {
			return nil, err
		}
		return []string{asJSON(si)}, nil

	case "ssh_file_mkdir":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		out, err := s.Mkdir(a.str("path", "remote_path", "dir"), a.boolean("parents", true), a.str("mode"))
		if err != nil {
			return nil, err
		}
		return []string{out}, nil

	case "ssh_file_delete":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		out, err := s.Delete(a.str("path", "remote_path", "file"), a.boolean("recursive", false))
		if err != nil {
			return nil, err
		}
		return []string{out}, nil

	case "ssh_file_rename":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		out, err := s.Rename(a.str("from", "old_path", "source"), a.str("to", "new_path", "destination"), a.boolean("overwrite", false))
		if err != nil {
			return nil, err
		}
		return []string{out}, nil

	case "ssh_file_chmod":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		out, err := s.Chmod(a.str("path", "remote_path", "file"), a.str("mode"))
		if err != nil {
			return nil, err
		}
		return []string{out}, nil

	case "ssh_upload":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		out, err := s.Upload(a.str("local_path", "localPath", "source"), a.str("remote_path", "remotePath", "destination"), a.boolean("create_dirs", true))
		if err != nil {
			return nil, err
		}
		return []string{out}, nil

	case "ssh_download":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		out, err := s.Download(a.str("remote_path", "remotePath", "source"), a.str("local_path", "localPath", "destination"), a.boolean("create_dirs", true))
		if err != nil {
			return nil, err
		}
		return []string{out}, nil

	case "ssh_forward_local":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		rh := a.str("remote_host")
		if rh == "" {
			rh = "127.0.0.1"
		}
		rp := a.int("remote_port", 0)
		if rp <= 0 {
			return nil, errors.New("remote_port is required")
		}
		f, err := s.ForwardLocal(a.str("forward_id"), a.str("local_bind", "local_port"), joinHP(rh, rp))
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("forward_id=%q: listening on %s (daemon host) -> %s (from %s)", f.ID, f.Bind, f.Target, s.ID)}, nil

	case "ssh_forward_remote":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		lh := a.str("local_host")
		if lh == "" {
			lh = "127.0.0.1"
		}
		lp := a.int("local_port", 0)
		if lp <= 0 {
			return nil, errors.New("local_port is required")
		}
		f, err := s.ForwardRemote(a.str("forward_id"), a.str("remote_bind", "remote_port"), joinHP(lh, lp))
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("forward_id=%q: %s listening on %s -> %s (daemon host)", f.ID, s.ID, f.Bind, f.Target)}, nil

	case "ssh_forward_dynamic":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		f, err := s.ForwardDynamic(a.str("forward_id"), a.str("local_bind", "local_port"))
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("forward_id=%q: SOCKS5 proxy on %s (daemon host), egress via %s", f.ID, f.Bind, s.ID)}, nil

	case "ssh_forward_cancel":
		s, err := sess()
		if err != nil {
			return nil, err
		}
		id := a.str("forward_id", "id")
		if err := s.CancelForward(id); err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("forward %q cancelled", id)}, nil
	}
	// [2026-12-01 21:31 UTC] OLD — say which daemon version answered, to explain version mismatches. Safe to delete this commented block:
	// 	return nil, fmt.Errorf("unknown tool %q", name)
	// }
	return nil, fmt.Errorf("unknown tool %q in daemon %s (an older daemon may still be running: sshmcp stop)", name, version)
}

func joinHP(h string, p int) string { return net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(p)) }
