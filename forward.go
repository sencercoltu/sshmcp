package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type Forward struct {
	ID      string
	Kind    string // local | remote | dynamic
	Bind    string // actual bound address
	Target  string // local/remote: destination; dynamic: "socks5"
	Created time.Time

	mu      sync.Mutex
	ln      net.Listener
	closed  bool
	active  atomic.Int64
	total   atomic.Int64
	lastErr string
	reqBind string
}

func (f *Forward) describe() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	arrow := "->"
	switch f.Kind {
	case "remote":
		arrow = "(remote) -> (local)"
	case "dynamic":
		arrow = "(socks5 via ssh)"
	}
	s := fmt.Sprintf("%s: %s %s %s %s, %d active / %d total conns", f.ID, f.Kind, f.Bind, arrow, f.Target, f.active.Load(), f.total.Load())
	if f.lastErr != "" {
		s += ", last error: " + f.lastErr
	}
	return s
}

func (f *Forward) setErr(err error) {
	f.mu.Lock()
	f.lastErr = err.Error()
	f.mu.Unlock()
}

func (f *Forward) close() {
	f.mu.Lock()
	f.closed = true
	ln := f.ln
	f.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
}

func normalizeBind(b string, defHost string) string {
	if b == "" {
		return net.JoinHostPort(defHost, "0")
	}
	if _, err := strconv.Atoi(b); err == nil { // bare port
		return net.JoinHostPort(defHost, b)
	}
	if _, _, err := net.SplitHostPort(b); err != nil {
		return net.JoinHostPort(b, "0")
	}
	return b
}

func (s *Session) addForward(f *Forward, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" {
		for {
			s.fwdSeq++
			id = fmt.Sprintf("fw%d", s.fwdSeq)
			if _, ok := s.forwards[id]; !ok {
				break
			}
		}
	} else if _, ok := s.forwards[id]; ok {
		return fmt.Errorf("forward %q already exists", id)
	}
	if s.state == stateClosed {
		return errors.New("session closed")
	}
	f.ID = id
	s.forwards[id] = f
	return nil
}

// ForwardLocal: listen on the daemon host, connect to target from the remote side.
func (s *Session) ForwardLocal(id, bind, target string) (*Forward, error) {
	if _, _, err := s.Client(); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", normalizeBind(bind, "127.0.0.1"))
	if err != nil {
		return nil, err
	}
	f := &Forward{Kind: "local", Bind: ln.Addr().String(), Target: target, Created: time.Now(), ln: ln}
	if err := s.addForward(f, id); err != nil {
		ln.Close()
		return nil, err
	}
	go f.acceptLoop(ln, func(c net.Conn) {
		client, _, err := s.Client()
		if err != nil {
			f.setErr(err)
			c.Close()
			return
		}
		// [2026-12-01 21:31 UTC] OLD — remote dial had no timeout and could hang the connection forever. Safe to delete this commented block:
		// 		rc, err := client.Dial("tcp", target)
		// 		if err != nil {
		// 			f.setErr(err)
		// 			c.Close()
		// 			return
		// 		}
		// 		f.pipe(c, rc)
		rc, err := withTimeout(15*time.Second, func() (net.Conn, error) { return client.Dial("tcp", target) })
		if err != nil {
			f.setErr(err)
			c.Close()
			return
		}
		f.pipe(c, rc)
	})
	return f, nil
}

// ForwardDynamic: SOCKS5 proxy on the daemon host, egress from the remote side.
func (s *Session) ForwardDynamic(id, bind string) (*Forward, error) {
	if _, _, err := s.Client(); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", normalizeBind(bind, "127.0.0.1"))
	if err != nil {
		return nil, err
	}
	f := &Forward{Kind: "dynamic", Bind: ln.Addr().String(), Target: "socks5", Created: time.Now(), ln: ln}
	if err := s.addForward(f, id); err != nil {
		ln.Close()
		return nil, err
	}
	go f.acceptLoop(ln, func(c net.Conn) {
		target, err := socks5Handshake(c)
		if err != nil {
			c.Close()
			return
		}
		client, _, err := s.Client()
		if err == nil {
			// [2026-12-01 21:31 UTC] OLD — remote dial had no timeout. Safe to delete this commented block:
			// 			var rc net.Conn
			// 			rc, err = client.Dial("tcp", target)
			var rc net.Conn
			rc, err = withTimeout(15*time.Second, func() (net.Conn, error) { return client.Dial("tcp", target) })
			if err == nil {
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				f.pipe(c, rc)
				return
			}
		}
		f.setErr(err)
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		c.Close()
	})
	return f, nil
}

// ForwardRemote: listen on the remote host, connect to target from the daemon host.
func (s *Session) ForwardRemote(id, remoteBind, target string) (*Forward, error) {
	f := &Forward{Kind: "remote", Target: target, Created: time.Now(), reqBind: normalizeBind(remoteBind, "127.0.0.1")}
	if err := f.listenRemote(s); err != nil {
		return nil, err
	}
	if err := s.addForward(f, id); err != nil {
		f.close()
		return nil, err
	}
	return f, nil
}

func (f *Forward) listenRemote(s *Session) error {
	client, _, err := s.Client()
	if err != nil {
		return err
	}
	ln, err := client.Listen("tcp", f.reqBind)
	if err != nil {
		return fmt.Errorf("remote listen on %s: %w (the server may forbid it: AllowTcpForwarding/GatewayPorts)", f.reqBind, err)
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		ln.Close()
		return errors.New("forward closed")
	}
	f.ln = ln
	f.Bind = ln.Addr().String()
	f.lastErr = ""
	f.mu.Unlock()
	go f.acceptLoop(ln, func(c net.Conn) {
		lc, err := net.DialTimeout("tcp", f.Target, 10*time.Second)
		if err != nil {
			f.setErr(err)
			c.Close()
			return
		}
		f.pipe(c, lc)
	})
	return nil
}

func (f *Forward) relisten(s *Session) error {
	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	if closed {
		return nil
	}
	if err := f.listenRemote(s); err != nil {
		f.setErr(err)
		return err
	}
	log.Printf("session %q: remote forward %s restored on %s", s.ID, f.ID, f.Bind)
	return nil
}

func (f *Forward) acceptLoop(ln net.Listener, handle func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			f.mu.Lock()
			closed := f.closed
			f.mu.Unlock()
			if !closed {
				f.setErr(fmt.Errorf("listener stopped: %w", err))
			}
			return
		}
		f.total.Add(1)
		go handle(c)
	}
}

func (f *Forward) pipe(a, b net.Conn) {
	f.active.Add(1)
	defer f.active.Add(-1)
	var once sync.Once
	closeBoth := func() { once.Do(func() { a.Close(); b.Close() }) }
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); closeBoth(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); closeBoth(); done <- struct{}{} }()
	<-done
	<-done
}

func (s *Session) CancelForward(id string) error {
	s.mu.Lock()
	f, ok := s.forwards[id]
	if ok {
		delete(s.forwards, id)
	}
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("no forward %q in session %q", id, s.ID)
	}
	f.close()
	return nil
}

func (s *Session) Forwards() []string {
	return s.Info().Forwards
}

// socks5Handshake implements the no-auth CONNECT subset of RFC 1928.
func socks5Handshake(c net.Conn) (string, error) {
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	defer c.SetDeadline(time.Time{})
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return "", err
	}
	if hdr[0] != 5 {
		return "", errors.New("not socks5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return "", err
	}
	if req[1] != 1 { // CONNECT only
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", errors.New("unsupported socks command")
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return "", err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", errors.New("bad address type")
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(c, p); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p)))), nil
}
