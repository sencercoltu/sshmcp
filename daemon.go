package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var errAlreadyRunning = errors.New("daemon already running")

func signalIgnore(sigs ...os.Signal) { signal.Ignore(sigs...) }

type daemon struct {
	cfg          Config
	mgr          *Manager
	ln           net.Listener
	started      time.Time
	lastActivity atomic.Int64
	inflight     atomic.Int64
	closing      atomic.Bool
	shutdownOnce sync.Once
	done         chan struct{}
}

func runDaemon(cfg Config) error {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix(fmt.Sprintf("[sshmcp %d] ", os.Getpid()))
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	lockf, err := os.OpenFile(filepath.Join(cfg.StateDir, "daemon.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := lockFile(lockf); err != nil {
		return errAlreadyRunning
	}
	// Lock held: anything at the socket path is stale (or someone else's daemon
	// with a different state dir but the same socket — refuse to clobber a live one).
	if c, err := net.DialTimeout("unix", cfg.Socket, time.Second); err == nil {
		c.Close()
		return errAlreadyRunning
	}
	_ = os.Remove(cfg.Socket)
	if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o700); err != nil {
		return err
	}
	var ln net.Listener
	if err := withUmask(0o077, func() (e error) { ln, e = net.Listen("unix", cfg.Socket); return }); err != nil {
		return err
	}
	_ = os.Chmod(cfg.Socket, 0o600)
	_ = lockf.Truncate(0)
	_, _ = fmt.Fprintf(lockf, "%d\n", os.Getpid())

	d := &daemon{cfg: cfg, mgr: NewManager(cfg), ln: ln, started: time.Now(), done: make(chan struct{})}
	d.touch()
	d.mgr.Restore()
	log.Printf("daemon %s listening on %s (state %s, host-key policy %s)", version, cfg.Socket, cfg.StateDir, cfg.HostKeyPolicy)

	ignoreHangup()
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		s := <-sigc
		log.Printf("received %v, shutting down", s)
		d.shutdown()
	}()
	go d.reaper()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if d.closing.Load() {
				<-d.done
				return nil
			}
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go d.handle(conn)
	}
}

func (d *daemon) touch() { d.lastActivity.Store(time.Now().UnixNano()) }

func (d *daemon) shutdown() {
	d.shutdownOnce.Do(func() {
		d.closing.Store(true)
		_ = d.ln.Close()
		d.mgr.CloseAll()
		_ = os.Remove(d.cfg.Socket)
		log.Printf("daemon stopped")
		close(d.done)
	})
}

func (d *daemon) handle(conn net.Conn) {
	defer conn.Close()
	d.inflight.Add(1)
	defer d.inflight.Add(-1)
	d.touch()
	defer d.touch()

	var req ipcRequest
	if err := json.NewDecoder(bufio.NewReaderSize(conn, 1<<20)).Decode(&req); err != nil {
		return
	}
	var resp ipcResponse
	switch req.Tool {
	case "__ping":
		p := pingInfo{Version: version, PID: os.Getpid(), Sessions: d.mgr.Count(),
			Uptime: time.Since(d.started).Round(time.Second).String(), Socket: d.cfg.Socket, StateDir: d.cfg.StateDir}
		b, _ := json.Marshal(p)
		resp.Content = []string{string(b)}
	case "__shutdown":
		resp.Content = []string{"shutting down"}
		_ = json.NewEncoder(conn).Encode(resp)
		go d.shutdown()
		return
	default:
		started := time.Now()
		content, err := dispatch(d, req.Tool, req.Args)
		if err != nil {
			resp.IsError = true
			resp.Content = append([]string{"Error: " + err.Error()}, content...)
			log.Printf("%s failed after %s: %v", req.Tool, time.Since(started).Round(time.Millisecond), err)
		} else {
			resp.Content = content
		}
	}
	if len(resp.Content) == 0 {
		resp.Content = []string{"ok"}
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

// reaper closes idle sessions and, optionally, exits an idle daemon.
func (d *daemon) reaper() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.done:
			return
		case <-t.C:
		}
		if d.cfg.SessionIdle > 0 {
			// [2026-12-01 21:31 UTC] OLD — Disconnect logged 'disconnected by request' for idle closes. Safe to delete this commented block:
			// 			for _, id := range d.mgr.IdleSessions(d.cfg.SessionIdle) {
			// 				log.Printf("closing idle session %q", id)
			// 				_ = d.mgr.Disconnect(id)
			// 			}
			for _, id := range d.mgr.IdleSessions(d.cfg.SessionIdle) {
				_ = d.mgr.CloseSession(id, fmt.Sprintf("idle for more than %s", d.cfg.SessionIdle))
			}
		}
		if d.cfg.IdleExit > 0 && d.mgr.Count() == 0 && d.inflight.Load() == 0 &&
			time.Since(time.Unix(0, d.lastActivity.Load())) > d.cfg.IdleExit {
			log.Printf("idle for %s with no sessions, exiting", d.cfg.IdleExit)
			d.shutdown()
			return
		}
	}
}
