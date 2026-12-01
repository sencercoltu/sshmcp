package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ---------------------------------------------------------------------------
// Connection options

type ConnectOptions struct {
	Alias          string
	Host           string
	Port           int
	User           string
	Password       string
	PrivateKey     string // inline PEM
	KeyPaths       []string
	explicitKey    bool
	Passphrase     string
	UseAgent       bool
	HostKeyPolicy  string
	ConnectTimeout time.Duration
	Keepalive      time.Duration
	AutoReconnect  bool
	Jump           *ConnectOptions
}

func (o *ConnectOptions) Addr() string { return net.JoinHostPort(o.Host, strconv.Itoa(o.Port)) }

func (o *ConnectOptions) String() string {
	s := fmt.Sprintf("%s@%s", o.User, o.Addr())
	if o.Jump != nil {
		s += " via " + o.Jump.String()
	}
	return s
}

// parseUserHostPort splits "user@host:port", "host:port", "[v6]:port", "host".
func parseUserHostPort(s string) (user, host string, port int) {
	if i := strings.LastIndex(s, "@"); i >= 0 {
		user, s = s[:i], s[i+1:]
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, _ := strconv.Atoi(p)
		return user, h, n
	}
	return user, strings.Trim(s, "[]"), 0
}

// resolveTarget applies ssh_config and defaults to a host spec. Explicit values win.
func resolveTarget(cfg Config, spec, user string, port int, depth int) (*ConnectOptions, error) {
	if depth > 5 {
		return nil, errors.New("jump host chain too deep")
	}
	u, h, p := parseUserHostPort(spec)
	if h == "" {
		return nil, errors.New("host is required")
	}
	if user == "" {
		user = u
	}
	if port == 0 {
		port = p
	}
	o := &ConnectOptions{Alias: h, Host: h}
	hc := lookupSSHConfig(cfg.SSHConfig, h)
	if hc.HostName != "" {
		o.Host = expandTokens(hc.HostName, h, h, "", "")
	}
	if user == "" {
		user = hc.User
	}
	if user == "" {
		user = os.Getenv("USER")
	}
	if user == "" {
		user = "root"
	}
	if port == 0 && hc.Port != "" {
		port, _ = strconv.Atoi(hc.Port)
	}
	if port == 0 {
		port = 22
	}
	o.User, o.Port = user, port
	for _, f := range hc.IdentityFiles {
		o.KeyPaths = append(o.KeyPaths, expandTokens(f, h, o.Host, user, strconv.Itoa(port)))
	}
	if hc.ProxyJump != "" && !strings.EqualFold(hc.ProxyJump, "none") {
		j, err := resolveJumpChain(cfg, hc.ProxyJump, depth+1)
		if err != nil {
			return nil, err
		}
		o.Jump = j
	}
	return o, nil
}

// resolveJumpChain turns "a,b,c" into c-via-b-via-a.
func resolveJumpChain(cfg Config, chain string, depth int) (*ConnectOptions, error) {
	var prev *ConnectOptions
	for _, hop := range strings.Split(chain, ",") {
		hop = strings.TrimSpace(hop)
		if hop == "" {
			continue
		}
		hop = strings.TrimPrefix(hop, "ssh://")
		j, err := resolveTarget(cfg, hop, "", 0, depth)
		if err != nil {
			return nil, fmt.Errorf("jump host %q: %w", hop, err)
		}
		if prev != nil {
			j.Jump = prev
		}
		prev = j
	}
	return prev, nil
}

// fillAuthDefaults propagates auth/policy settings down a jump chain.
func (o *ConnectOptions) fillDefaults(parent *ConnectOptions) {
	if parent != nil {
		if o.HostKeyPolicy == "" {
			o.HostKeyPolicy = parent.HostKeyPolicy
		}
		if o.ConnectTimeout == 0 {
			o.ConnectTimeout = parent.ConnectTimeout
		}
		o.UseAgent = parent.UseAgent
		if len(o.KeyPaths) == 0 && parent.PrivateKey == "" {
			o.KeyPaths = parent.KeyPaths
		}
		if o.PrivateKey == "" {
			o.PrivateKey = parent.PrivateKey
		}
		if o.Passphrase == "" {
			o.Passphrase = parent.Passphrase
		}
	}
	if o.Jump != nil {
		o.Jump.fillDefaults(o)
	}
}

// ---------------------------------------------------------------------------
// Auth

func loadSigner(pemBytes []byte, passphrase, label string) (ssh.Signer, error) {
	s, err := ssh.ParsePrivateKey(pemBytes)
	if err == nil {
		return s, nil
	}
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if passphrase == "" {
			return nil, fmt.Errorf("%s is encrypted; pass passphrase", label)
		}
		return ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
	}
	return nil, fmt.Errorf("%s: %w", label, err)
}

func buildAuth(o *ConnectOptions) ([]ssh.AuthMethod, func(), error) {
	var signers []ssh.Signer
	cleanup := func() {}

	if o.PrivateKey != "" {
		s, err := loadSigner([]byte(o.PrivateKey), o.Passphrase, "private_key")
		if err != nil {
			return nil, cleanup, err
		}
		signers = append(signers, s)
	}
	paths := o.KeyPaths
	if len(paths) == 0 && o.PrivateKey == "" {
		for _, n := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			paths = append(paths, expandHome("~/.ssh/"+n))
		}
	}
	for _, p := range paths {
		b, err := os.ReadFile(expandHome(p))
		if err != nil {
			if o.explicitKey {
				return nil, cleanup, fmt.Errorf("reading private_key_path: %w", err)
			}
			continue
		}
		s, err := loadSigner(b, o.Passphrase, p)
		if err != nil {
			if o.explicitKey {
				return nil, cleanup, err
			}
			log.Printf("skipping key %s: %v", p, err)
			continue
		}
		signers = append(signers, s)
	}

	var agentClient agent.ExtendedAgent
	if o.UseAgent {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if c, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
				agentClient = agent.NewClient(c)
				cleanup = func() { c.Close() }
			}
		}
	}

	var methods []ssh.AuthMethod
	if len(signers) > 0 || agentClient != nil {
		methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			all := append([]ssh.Signer{}, signers...)
			if agentClient != nil {
				if as, err := agentClient.Signers(); err == nil {
					all = append(all, as...)
				}
			}
			return all, nil
		}))
	}
	if o.Password != "" {
		pw := o.Password
		methods = append(methods, ssh.Password(pw))
		methods = append(methods, ssh.KeyboardInteractive(func(name, instr string, qs []string, echos []bool) ([]string, error) {
			ans := make([]string, len(qs))
			for i := range qs {
				ans[i] = pw
			}
			return ans, nil
		}))
	}
	if len(methods) == 0 {
		return nil, cleanup, errors.New("no authentication method available: pass password, private_key_path or private_key, or make a key/agent available to the daemon")
	}
	return methods, cleanup, nil
}

// ---------------------------------------------------------------------------
// Host keys

var probeKey ssh.PublicKey

func init() {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	probeKey, _ = ssh.NewPublicKey(pub)
}

func (m *Manager) knownHostsFiles() []string {
	files := []string{}
	if m.cfg.KnownHosts != "" {
		_ = os.MkdirAll(filepath.Dir(m.cfg.KnownHosts), 0o700)
		if f, err := os.OpenFile(m.cfg.KnownHosts, os.O_CREATE|os.O_RDONLY, 0o600); err == nil {
			f.Close()
			files = append(files, m.cfg.KnownHosts)
		}
	}
	if p := expandHome("~/.ssh/known_hosts"); p != m.cfg.KnownHosts {
		if _, err := os.Stat(p); err == nil {
			files = append(files, p)
		}
	}
	return files
}

// hostKeySetup returns the callback and, when keys are already known for the
// host, the matching algorithm list (avoids spurious mismatches when the server
// offers a different key type first).
func (m *Manager) hostKeySetup(o *ConnectOptions, fp *string) (ssh.HostKeyCallback, []string, error) {
	policy := o.HostKeyPolicy
	if policy == "off" {
		return func(_ string, _ net.Addr, k ssh.PublicKey) error {
			*fp = ssh.FingerprintSHA256(k)
			return nil
		}, nil, nil
	}
	files := m.knownHostsFiles()
	if len(files) == 0 {
		return nil, nil, errors.New("no known_hosts file available")
	}
	kh, err := knownhosts.New(files...)
	if err != nil {
		return nil, nil, fmt.Errorf("loading known_hosts: %w", err)
	}

	var algos []string
	var ke *knownhosts.KeyError
	if err := kh(o.Addr(), &net.TCPAddr{IP: net.IPv4(0, 0, 0, 0)}, probeKey); errors.As(err, &ke) {
		seen := map[string]bool{}
		for _, w := range ke.Want {
			for _, a := range algosForKeyType(w.Key.Type()) {
				if !seen[a] {
					seen[a] = true
					algos = append(algos, a)
				}
			}
		}
	}

	cb := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		*fp = ssh.FingerprintSHA256(key)
		err := kh(hostname, remote, key)
		if err == nil {
			return nil
		}
		var ke *knownhosts.KeyError
		if errors.As(err, &ke) {
			if len(ke.Want) == 0 {
				if policy == "accept-new" {
					return m.addKnownHost(hostname, key)
				}
				return fmt.Errorf("unknown host key for %s (%s %s) and host_key_policy=strict", hostname, key.Type(), *fp)
			}
			where := []string{}
			for _, w := range ke.Want {
				where = append(where, fmt.Sprintf("%s:%d", w.Filename, w.Line))
			}
			return fmt.Errorf("HOST KEY MISMATCH for %s: server presented %s %s, which differs from %s. "+
				"If the change is expected, remove that line and reconnect", hostname, key.Type(), *fp, strings.Join(where, ", "))
		}
		return err
	}
	return cb, algos, nil
}

func algosForKeyType(t string) []string {
	switch t {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	default:
		return []string{t}
	}
}

func (m *Manager) addKnownHost(hostname string, key ssh.PublicKey) error {
	m.khMu.Lock()
	defer m.khMu.Unlock()
	f, err := os.OpenFile(m.cfg.KnownHosts, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("recording host key: %w", err)
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key))
	log.Printf("accepted new host key for %s: %s %s", hostname, key.Type(), ssh.FingerprintSHA256(key))
	return err
}

// ---------------------------------------------------------------------------
// Dialing

type dialResult struct {
	client      *ssh.Client
	jumps       []*ssh.Client
	fingerprint string
}

func (m *Manager) dial(o *ConnectOptions) (*dialResult, error) {
	res := &dialResult{}
	auth, cleanup, err := buildAuth(o)
	defer cleanup()
	if err != nil {
		return nil, err
	}
	var fp string
	cb, algos, err := m.hostKeySetup(o, &fp)
	if err != nil {
		return nil, err
	}
	cc := &ssh.ClientConfig{
		User:              o.User,
		Auth:              auth,
		HostKeyCallback:   cb,
		HostKeyAlgorithms: algos,
		Timeout:           o.ConnectTimeout,
		ClientVersion:     "SSH-2.0-sshmcp_" + version,
	}

	var conn net.Conn
	if o.Jump != nil {
		jr, err := m.dial(o.Jump)
		if err != nil {
			return nil, fmt.Errorf("via %s: %w", o.Jump.Addr(), err)
		}
		res.jumps = append(jr.jumps, jr.client)
		conn, err = withTimeout(o.ConnectTimeout, func() (net.Conn, error) { return jr.client.Dial("tcp", o.Addr()) })
		if err != nil {
			res.closeJumps()
			return nil, fmt.Errorf("jump %s could not reach %s: %w", o.Jump.Addr(), o.Addr(), err)
		}
	} else {
		d := net.Dialer{Timeout: o.ConnectTimeout, KeepAlive: 30 * time.Second}
		conn, err = d.Dial("tcp", o.Addr())
		if err != nil {
			return nil, err
		}
	}

	// Handshake with a hard timeout (channel conns don't support deadlines).
	type hs struct {
		c     ssh.Conn
		chans <-chan ssh.NewChannel
		reqs  <-chan *ssh.Request
		err   error
	}
	ch := make(chan hs, 1)
	go func() {
		c, chans, reqs, err := ssh.NewClientConn(conn, o.Addr(), cc)
		ch <- hs{c, chans, reqs, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			conn.Close()
			res.closeJumps()
			return nil, r.err
		}
		res.client = ssh.NewClient(r.c, r.chans, r.reqs)
	case <-time.After(o.ConnectTimeout + 5*time.Second):
		conn.Close()
		res.closeJumps()
		return nil, fmt.Errorf("ssh handshake with %s timed out", o.Addr())
	}
	res.fingerprint = fp
	return res, nil
}

func (r *dialResult) closeJumps() {
	for i := len(r.jumps) - 1; i >= 0; i-- {
		r.jumps[i].Close()
	}
}

func withTimeout(d time.Duration, fn func() (net.Conn, error)) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() { c, err := fn(); ch <- res{c, err} }()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-time.After(d):
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, errors.New("timed out")
	}
}

// ---------------------------------------------------------------------------
// Manager

type Manager struct {
	cfg      Config
	mu       sync.Mutex
	sessions map[string]*Session
	khMu     sync.Mutex
	saveMu   sync.Mutex
}

func NewManager(cfg Config) *Manager {
	return &Manager{cfg: cfg, sessions: map[string]*Session{}}
}

var sessionNameRe = regexp.MustCompile(`[^A-Za-z0-9._@-]+`)

func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

func (m *Manager) Get(id string) (*Session, error) {
	if id == "" {
		return nil, errors.New("ssh_session is required (see ssh_list)")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		names := make([]string, 0, len(m.sessions))
		for k := range m.sessions {
			names = append(names, k)
		}
		sort.Strings(names)
		if len(names) == 0 {
			return nil, fmt.Errorf("no session %q (no sessions open; call ssh_connect)", id)
		}
		return nil, fmt.Errorf("no session %q (open sessions: %s)", id, strings.Join(names, ", "))
	}
	return s, nil
}

func (m *Manager) List() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Connect opens (or reuses) a session. Returns reused=true if an existing
// connection to the same target was kept.
func (m *Manager) Connect(id string, o *ConnectOptions, replace bool) (*Session, bool, error) {
	if id == "" {
		id = sessionNameRe.ReplaceAllString(o.Alias, "_")
	}
	m.mu.Lock()
	if s, ok := m.sessions[id]; ok {
		same := s.opts.Host == o.Host && s.opts.Port == o.Port && s.opts.User == o.User
		if same && !replace {
			m.mu.Unlock()
			if _, _, err := s.Client(); err != nil {
				return s, true, err
			}
			return s, true, nil
		}
		if !replace {
			m.mu.Unlock()
			return nil, false, fmt.Errorf("session %q already exists for %s; use another ssh_session name, or replace=true", id, s.opts.String())
		}
		delete(m.sessions, id)
		go s.Close("replaced")
	}
	s := newSession(m, id, o)
	s.persist = m.cfg.Persist && o.persistable()
	s.connectMu.Lock() // concurrent callers for this id wait for the first dial
	m.sessions[id] = s
	m.mu.Unlock()

	// [2026-12-01 21:31 UTC] OLD — successful connects are now saved to sessions.json when persistable. Safe to delete this commented block:
	// 	err := s.connectLocked()
	// 	s.connectMu.Unlock()
	// 	if err != nil {
	// 		m.mu.Lock()
	// 		if m.sessions[id] == s {
	// 			delete(m.sessions, id)
	// 		}
	// 		m.mu.Unlock()
	// 		s.Close("connect failed")
	// 		return nil, false, err
	// 	}
	// 	return s, false, nil
	// }
	err := s.connectLocked()
	s.connectMu.Unlock()
	if err != nil {
		m.mu.Lock()
		if m.sessions[id] == s {
			delete(m.sessions, id)
		}
		m.mu.Unlock()
		s.Close("connect failed")
		m.save()
		return nil, false, err
	}
	m.save()
	return s, false, nil
}

// [2026-12-01 21:31 UTC] OLD — Disconnect now delegates to CloseSession so idle closes log the real reason and sessions.json is updated. Safe to delete this commented block:
//
//	func (m *Manager) Disconnect(id string) error {
//		m.mu.Lock()
//		s, ok := m.sessions[id]
//		if ok {
//			delete(m.sessions, id)
//		}
//		m.mu.Unlock()
//		if !ok {
//			return fmt.Errorf("no session %q", id)
//		}
//		s.Close("disconnected by request")
//		return nil
//	}
func (m *Manager) Disconnect(id string) error { return m.CloseSession(id, "disconnected by request") }

// CloseSession closes and forgets a session (also removing it from sessions.json).
func (m *Manager) CloseSession(id, reason string) error {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if ok {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("no session %q", id)
	}
	s.Close(reason)
	m.save()
	return nil
}

func (m *Manager) CloseAll() {
	m.mu.Lock()
	all := m.sessions
	m.sessions = map[string]*Session{}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range all {
		wg.Add(1)
		go func(s *Session) { defer wg.Done(); s.Close("daemon shutdown") }(s)
	}
	wg.Wait()
}

func (m *Manager) IdleSessions(d time.Duration) []string {
	var ids []string
	for _, s := range m.List() {
		s.mu.Lock()
		idle := time.Since(s.lastUsed) > d && !s.hasActiveForwardsLocked()
		s.mu.Unlock()
		if idle {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// ---------------------------------------------------------------------------
// Session

const (
	stateConnected    = "connected"
	stateDisconnected = "disconnected"
	stateClosed       = "closed"
)

type Session struct {
	ID   string
	m    *Manager
	opts *ConnectOptions

	connectMu sync.Mutex // serializes dial/reconnect

	mu            sync.Mutex
	client        *ssh.Client
	jumps         []*ssh.Client
	gen           int
	state         string
	lastErr       string
	fingerprint   string
	serverVersion string
	createdAt     time.Time
	connectedAt   time.Time
	lastUsed      time.Time
	reconnects    int
	sftpc         *sftp.Client
	sftpGen       int
	shells        map[string]*Shell
	forwards      map[string]*Forward
	shellSeq      int
	fwdSeq        int
	closeCh       chan struct{}

	lastDialAt   time.Time // last failed dial attempt (for fail-fast while a host is down)
	lastDialErr  error
	reconnecting bool // background reconnect loop running
	persist      bool // saved to sessions.json and restored after a daemon restart
}

// touch records activity (keeps the session from being closed as idle).
func (s *Session) touch() {
	s.mu.Lock()
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

func newSession(m *Manager, id string, o *ConnectOptions) *Session {
	now := time.Now()
	return &Session{ID: id, m: m, opts: o, state: stateDisconnected, createdAt: now, lastUsed: now,
		shells: map[string]*Shell{}, forwards: map[string]*Forward{}, closeCh: make(chan struct{})}
}

// connectLocked dials and installs a new connection. Caller holds connectMu.
func (s *Session) connectLocked() error {
	// [2026-12-01 21:31 UTC] OLD — failed dials are now also recorded for fail-fast/backoff. Safe to delete this commented block:
	// 	r, err := s.m.dial(s.opts)
	// 	if err != nil {
	// 		s.mu.Lock()
	// 		s.lastErr = err.Error()
	// 		s.mu.Unlock()
	// 		return err
	// 	}
	r, err := s.m.dial(s.opts)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.lastDialAt, s.lastDialErr = time.Now(), err
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.lastDialErr = nil
	s.mu.Unlock()
	s.mu.Lock()
	if s.state == stateClosed {
		s.mu.Unlock()
		r.client.Close()
		r.closeJumps()
		return errors.New("session closed")
	}
	s.gen++
	gen := s.gen
	s.client, s.jumps = r.client, r.jumps
	s.fingerprint = r.fingerprint
	s.serverVersion = string(r.client.ServerVersion())
	s.state = stateConnected
	s.lastErr = ""
	s.connectedAt = time.Now()
	s.lastUsed = time.Now()
	s.mu.Unlock()

	log.Printf("session %q connected to %s (gen %d)", s.ID, s.opts.String(), gen)
	go s.monitor(gen, r.client)
	return nil
}

// monitor watches one connection generation: keepalives + remote close.
func (s *Session) monitor(gen int, c *ssh.Client) {
	waitDone := make(chan error, 1)
	go func() { waitDone <- c.Wait() }()
	var tick <-chan time.Time
	if s.opts.Keepalive > 0 {
		t := time.NewTicker(s.opts.Keepalive)
		defer t.Stop()
		tick = t.C
	}
	misses := 0
	for {
		select {
		case <-s.closeCh:
			return
		case err := <-waitDone:
			msg := "connection closed by remote"
			if err != nil {
				msg = "connection lost: " + err.Error()
			}
			s.markDown(gen, msg)
			return
		case <-tick:
			ok := make(chan error, 1)
			go func() { _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); ok <- err }()
			select {
			case err := <-ok:
				if err != nil {
					s.markDown(gen, "keepalive failed: "+err.Error())
					c.Close()
					return
				}
				misses = 0
			case <-time.After(15 * time.Second):
				misses++
				if misses >= 3 {
					s.markDown(gen, "keepalive timed out")
					c.Close()
					return
				}
			}
		}
	}
}

// markDown flags connection generation gen as dead and tears down what depends on it.
func (s *Session) markDown(gen int, reason string) {
	s.mu.Lock()
	if s.gen != gen || s.state != stateConnected {
		s.mu.Unlock()
		return
	}
	s.state = stateDisconnected
	s.lastErr = reason
	client, jumps := s.client, s.jumps
	sftpc := s.sftpc
	s.sftpc = nil
	shells := make([]*Shell, 0, len(s.shells))
	for _, sh := range s.shells {
		shells = append(shells, sh)
	}
	s.mu.Unlock()

	log.Printf("session %q down: %s", s.ID, reason)
	for _, sh := range shells {
		sh.markLost(reason)
	}
	if sftpc != nil {
		sftpc.Close()
	}
	if client != nil {
		client.Close()
	}
	for i := len(jumps) - 1; i >= 0; i-- {
		jumps[i].Close()
	}
	s.startReconnectLoop()
}

// startReconnectLoop re-dials a dropped session in the background with
// exponential backoff (2s .. 60s), so it is usually back before the next call.
func (s *Session) startReconnectLoop() {
	s.mu.Lock()
	if s.reconnecting || s.state != stateDisconnected || !s.opts.AutoReconnect {
		s.mu.Unlock()
		return
	}
	s.reconnecting = true
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			s.reconnecting = false
			s.mu.Unlock()
		}()
		delay := 2 * time.Second
		for attempt := 1; ; attempt++ {
			select {
			case <-s.closeCh:
				return
			case <-time.After(delay):
			}
			s.mu.Lock()
			st := s.state
			s.mu.Unlock()
			if st != stateDisconnected {
				return
			}
			err := s.reconnect(false, true)
			if err == nil {
				log.Printf("session %q: background reconnect succeeded (attempt %d)", s.ID, attempt)
				return
			}
			if attempt == 1 || attempt%10 == 0 {
				log.Printf("session %q: background reconnect attempt %d failed: %v", s.ID, attempt, err)
			}
			if delay *= 2; delay > time.Minute {
				delay = time.Minute
			}
		}
	}()
}

// Client returns a live client, transparently reconnecting if allowed.
func (s *Session) Client() (*ssh.Client, int, error) {
	s.mu.Lock()
	switch s.state {
	case stateClosed:
		s.mu.Unlock()
		return nil, 0, fmt.Errorf("session %q is closed", s.ID)
	case stateConnected:
		c, g := s.client, s.gen
		s.lastUsed = time.Now()
		s.mu.Unlock()
		return c, g, nil
	}
	last := s.lastErr
	s.mu.Unlock()
	if !s.opts.AutoReconnect {
		return nil, 0, fmt.Errorf("session %q is disconnected (%s); call ssh_reconnect", s.ID, last)
	}
	if err := s.Reconnect(false); err != nil {
		return nil, 0, fmt.Errorf("session %q is disconnected and reconnect failed: %w", s.ID, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateConnected {
		return nil, 0, fmt.Errorf("session %q is not connected", s.ID)
	}
	return s.client, s.gen, nil
}

// [2026-12-01 21:31 UTC] OLD — split into Reconnect + reconnect(force, background) to add fail-fast after a recent failed dial. Safe to delete this commented block:
// // Reconnect re-dials. With force=true an existing live connection is dropped first.
//
//	func (s *Session) Reconnect(force bool) error {
//		s.connectMu.Lock()
//		defer s.connectMu.Unlock()
//		s.mu.Lock()
//		st, gen := s.state, s.gen
//		s.mu.Unlock()
//		if st == stateClosed {
//			return fmt.Errorf("session %q is closed", s.ID)
//		}
//
// Reconnect re-dials. With force=true an existing live connection is dropped first.
func (s *Session) Reconnect(force bool) error { return s.reconnect(force, false) }

// failFastWindow: calls queued while a host is down return the last dial error
// instead of each waiting for their own connect timeout.
const failFastWindow = 5 * time.Second

func (s *Session) reconnect(force, background bool) error {
	s.connectMu.Lock()
	defer s.connectMu.Unlock()
	s.mu.Lock()
	st, gen := s.state, s.gen
	lastAt, lastErr := s.lastDialAt, s.lastDialErr
	s.mu.Unlock()
	if st == stateClosed {
		return fmt.Errorf("session %q is closed", s.ID)
	}
	if !force && !background && st != stateConnected && lastErr != nil && time.Since(lastAt) < failFastWindow {
		return fmt.Errorf("host unreachable (attempt %s ago failed: %v); it is retried in the background", time.Since(lastAt).Round(time.Second), lastErr)
	}
	if st == stateConnected {
		if !force {
			return nil
		}
		s.markDown(gen, "reconnect requested")
	}
	if err := s.connectLocked(); err != nil {
		return err
	}
	s.mu.Lock()
	s.reconnects++
	fwds := make([]*Forward, 0, len(s.forwards))
	for _, f := range s.forwards {
		fwds = append(fwds, f)
	}
	s.mu.Unlock()
	for _, f := range fwds {
		if f.Kind == "remote" {
			if err := f.relisten(s); err != nil {
				log.Printf("session %q: could not restore remote forward %s: %v", s.ID, f.ID, err)
			}
		}
	}
	return nil
}

// NewSSHSession opens a channel, retrying once on a fresh connection if the
// current one turns out to be dead.
func (s *Session) NewSSHSession() (*ssh.Session, error) {
	for attempt := 0; ; attempt++ {
		c, gen, err := s.Client()
		if err != nil {
			return nil, err
		}
		ss, err := c.NewSession()
		if err == nil {
			return ss, nil
		}
		if attempt > 0 || !isConnErr(err) {
			return nil, err
		}
		s.markDown(gen, "channel open failed: "+err.Error())
	}
}

func isConnErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, sftp.ErrSSHFxConnectionLost) {
		return true
	}
	msg := err.Error()
	for _, k := range []string{"EOF", "connection reset", "broken pipe", "use of closed", "connection lost"} {
		if strings.Contains(msg, k) {
			return true
		}
	}
	return false
}

// SFTP runs fn with a live SFTP client, retrying once after a connection loss.
func (s *Session) SFTP(fn func(*sftp.Client) error) error {
	for attempt := 0; ; attempt++ {
		c, gen, err := s.Client()
		if err != nil {
			return err
		}
		s.mu.Lock()
		sc := s.sftpc
		if sc != nil && s.sftpGen != gen {
			sc.Close()
			sc = nil
		}
		s.mu.Unlock()
		if sc == nil {
			sc, err = sftp.NewClient(c, sftp.UseConcurrentWrites(true))
			if err != nil {
				if attempt == 0 && isConnErr(err) {
					s.markDown(gen, "sftp open failed: "+err.Error())
					continue
				}
				return fmt.Errorf("starting sftp subsystem: %w", err)
			}
			s.mu.Lock()
			if s.gen == gen && s.state == stateConnected {
				if s.sftpc != nil {
					s.sftpc.Close()
				}
				s.sftpc, s.sftpGen = sc, gen
			}
			s.mu.Unlock()
		}
		err = fn(sc)
		if err != nil && attempt == 0 && isConnErr(err) {
			s.markDown(gen, "sftp: "+err.Error())
			continue
		}
		return err
	}
}

func (s *Session) Close(reason string) {
	s.mu.Lock()
	if s.state == stateClosed {
		s.mu.Unlock()
		return
	}
	s.state = stateClosed
	s.lastErr = reason
	close(s.closeCh)
	client, jumps, sftpc := s.client, s.jumps, s.sftpc
	shells, fwds := s.shells, s.forwards
	s.shells, s.forwards = map[string]*Shell{}, map[string]*Forward{}
	s.mu.Unlock()

	for _, f := range fwds {
		f.close()
	}
	for _, sh := range shells {
		sh.Close()
	}
	if sftpc != nil {
		sftpc.Close()
	}
	if client != nil {
		client.Close()
	}
	for i := len(jumps) - 1; i >= 0; i-- {
		jumps[i].Close()
	}
	log.Printf("session %q closed: %s", s.ID, reason)
}

func (s *Session) hasActiveForwardsLocked() bool { return len(s.forwards) > 0 }

type sessionInfo struct {
	SSHSession    string   `json:"ssh_session"`
	Target        string   `json:"target"`
	Alias         string   `json:"alias,omitempty"`
	State         string   `json:"state"`
	LastError     string   `json:"last_error,omitempty"`
	ServerVersion string   `json:"server_version,omitempty"`
	HostKey       string   `json:"host_key_sha256,omitempty"`
	ConnectedAt   string   `json:"connected_at,omitempty"`
	Created       string   `json:"created_at"`
	IdleFor       string   `json:"idle_for"`
	Reconnects    int      `json:"reconnects"`
	AutoReconnect bool     `json:"auto_reconnect"`
	Persistent    bool     `json:"persistent"`
	Shells        []string `json:"shells,omitempty"`
	Forwards      []string `json:"forwards,omitempty"`
}

func (s *Session) Info() sessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := sessionInfo{SSHSession: s.ID, Target: s.opts.String(), State: s.state, LastError: s.lastErr,
		ServerVersion: s.serverVersion, HostKey: s.fingerprint, Created: s.createdAt.Format(time.RFC3339),
		IdleFor: time.Since(s.lastUsed).Round(time.Second).String(), Reconnects: s.reconnects, AutoReconnect: s.opts.AutoReconnect,
		Persistent: s.persist}
	if s.opts.Alias != s.opts.Host {
		i.Alias = s.opts.Alias
	}
	if !s.connectedAt.IsZero() {
		i.ConnectedAt = s.connectedAt.Format(time.RFC3339)
	}
	for id := range s.shells {
		i.Shells = append(i.Shells, id)
	}
	for _, f := range s.forwards {
		i.Forwards = append(i.Forwards, f.describe())
	}
	sort.Strings(i.Shells)
	sort.Strings(i.Forwards)
	return i
}

// ---------------------------------------------------------------------------
// Persistence: connection settings (never passwords, passphrases or inline
// keys) are kept in $SSHMCP_STATE_DIR/sessions.json so a restarted daemon can
// restore sessions and reconnect them.

type persistedOpts struct {
	Alias          string         `json:"alias"`
	Host           string         `json:"host"`
	Port           int            `json:"port"`
	User           string         `json:"user"`
	KeyPaths       []string       `json:"key_paths,omitempty"`
	ExplicitKey    bool           `json:"explicit_key,omitempty"`
	UseAgent       bool           `json:"use_agent"`
	HostKeyPolicy  string         `json:"host_key_policy"`
	ConnectTimeout time.Duration  `json:"connect_timeout"`
	Keepalive      time.Duration  `json:"keepalive"`
	AutoReconnect  bool           `json:"auto_reconnect"`
	Jump           *persistedOpts `json:"jump,omitempty"`
}

type persistedSession struct {
	ID      string        `json:"ssh_session"`
	Opts    persistedOpts `json:"opts"`
	Created time.Time     `json:"created_at"`
}

// persistable: only sessions whose credentials can be found again on disk/agent.
func (o *ConnectOptions) persistable() bool {
	for c := o; c != nil; c = c.Jump {
		if c.Password != "" || c.PrivateKey != "" || c.Passphrase != "" {
			return false
		}
	}
	return true
}

func toPersisted(o *ConnectOptions) *persistedOpts {
	if o == nil {
		return nil
	}
	return &persistedOpts{Alias: o.Alias, Host: o.Host, Port: o.Port, User: o.User, KeyPaths: o.KeyPaths,
		ExplicitKey: o.explicitKey, UseAgent: o.UseAgent, HostKeyPolicy: o.HostKeyPolicy,
		ConnectTimeout: o.ConnectTimeout, Keepalive: o.Keepalive, AutoReconnect: o.AutoReconnect, Jump: toPersisted(o.Jump)}
}

func fromPersisted(p *persistedOpts) *ConnectOptions {
	if p == nil {
		return nil
	}
	o := &ConnectOptions{Alias: p.Alias, Host: p.Host, Port: p.Port, User: p.User, KeyPaths: p.KeyPaths,
		explicitKey: p.ExplicitKey, UseAgent: p.UseAgent, HostKeyPolicy: p.HostKeyPolicy,
		ConnectTimeout: p.ConnectTimeout, Keepalive: p.Keepalive, AutoReconnect: p.AutoReconnect, Jump: fromPersisted(p.Jump)}
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = 15 * time.Second
	}
	if o.HostKeyPolicy == "" {
		o.HostKeyPolicy = "accept-new"
	}
	return o
}

func (m *Manager) persistPath() string { return filepath.Join(m.cfg.StateDir, "sessions.json") }

// save writes all persistable sessions. Called after connects and closes, but
// not on daemon shutdown, so a restart restores what was open.
func (m *Manager) save() {
	if !m.cfg.Persist {
		return
	}
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.mu.Lock()
	list := []persistedSession{}
	for _, s := range m.sessions {
		s.mu.Lock()
		keep := s.persist
		s.mu.Unlock()
		if keep {
			list = append(list, persistedSession{ID: s.ID, Opts: *toPersisted(s.opts), Created: s.createdAt})
		}
	}
	m.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	tmp := m.persistPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		log.Printf("saving sessions: %v", err)
		return
	}
	if err := os.Rename(tmp, m.persistPath()); err != nil {
		log.Printf("saving sessions: %v", err)
	}
}

// Restore re-creates saved sessions (disconnected) and reconnects them in the background.
func (m *Manager) Restore() {
	if !m.cfg.Persist {
		return
	}
	b, err := os.ReadFile(m.persistPath())
	if err != nil {
		return
	}
	var list []persistedSession
	if err := json.Unmarshal(b, &list); err != nil {
		log.Printf("ignoring unreadable %s: %v", m.persistPath(), err)
		return
	}
	for _, p := range list {
		o := fromPersisted(&p.Opts)
		if o == nil || p.ID == "" {
			continue
		}
		o.fillDefaults(nil)
		s := newSession(m, p.ID, o)
		s.persist = true
		if !p.Created.IsZero() {
			s.createdAt = p.Created
		}
		s.lastErr = "restored after daemon restart; reconnecting"
		m.mu.Lock()
		if _, exists := m.sessions[p.ID]; !exists {
			m.sessions[p.ID] = s
			m.mu.Unlock()
			s.startReconnectLoopNow()
			continue
		}
		m.mu.Unlock()
	}
	log.Printf("restored %d session(s) from %s", len(list), m.persistPath())
}

// startReconnectLoopNow dials once immediately, then falls back to the backoff loop.
func (s *Session) startReconnectLoopNow() {
	go func() {
		if err := s.reconnect(false, true); err != nil {
			log.Printf("session %q: restore connect failed: %v", s.ID, err)
			s.startReconnectLoop()
		} else {
			log.Printf("session %q: restored and connected", s.ID)
		}
	}()
}
