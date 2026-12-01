package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Wire protocol between the stdio front-end and the daemon:
// one JSON request line, one JSON response line, then the connection closes.

type ipcRequest struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args,omitempty"`
}

type ipcResponse struct {
	Content []string `json:"content"`
	IsError bool     `json:"is_error,omitempty"`
}

type pingInfo struct {
	Version  string `json:"version"`
	PID      int    `json:"pid"`
	Sessions int    `json:"sessions"`
	Uptime   string `json:"uptime"`
	Socket   string `json:"socket"`
	StateDir string `json:"state_dir"`
}

// errDial means the daemon could not be reached at all (safe to spawn + retry).
type errDial struct{ err error }

func (e errDial) Error() string { return "daemon unreachable: " + e.err.Error() }

func callDaemon(cfg Config, tool string, args json.RawMessage, timeout time.Duration) (ipcResponse, error) {
	conn, err := net.DialTimeout("unix", cfg.Socket, 3*time.Second)
	if err != nil {
		return ipcResponse{}, errDial{err}
	}
	defer conn.Close()
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if err := json.NewEncoder(conn).Encode(ipcRequest{Tool: tool, Args: args}); err != nil {
		return ipcResponse{}, fmt.Errorf("sending request to daemon: %w", err)
	}
	r := bufio.NewReaderSize(conn, 1<<20)
	var resp ipcResponse
	if err := json.NewDecoder(r).Decode(&resp); err != nil {
		return ipcResponse{}, fmt.Errorf("reading daemon response (daemon crashed?): %w", err)
	}
	return resp, nil
}

func pingDaemon(cfg Config) (*pingInfo, error) {
	resp, err := callDaemon(cfg, "__ping", nil, 5*time.Second)
	if err != nil {
		return nil, err
	}
	var p pingInfo
	if len(resp.Content) > 0 {
		_ = json.Unmarshal([]byte(resp.Content[0]), &p)
	}
	return &p, nil
}

// ensureDaemon makes sure a daemon of our version is listening, spawning one if needed.
// A daemon of a different version is only replaced when it holds no sessions.
func ensureDaemon(cfg Config) error {
	p, err := pingDaemon(cfg)
	if err == nil {
		if p.Version != version && p.Sessions == 0 {
			_, _ = callDaemon(cfg, "__shutdown", nil, 5*time.Second)
			waitGone(cfg, 5*time.Second)
		} else {
			return nil
		}
	} else if !errors.As(err, new(errDial)) {
		return err
	}
	if err := spawnDaemon(cfg); err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := pingDaemon(cfg); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("daemon did not come up within 10s; see %s", cfg.LogFile)
}

func waitGone(cfg Config, d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("unix", cfg.Socket, 500*time.Millisecond)
		if err != nil {
			return
		}
		c.Close()
		time.Sleep(100 * time.Millisecond)
	}
}

func spawnDaemon(cfg Config) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(cfg.LogFile), 0o700)
	logf, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer devnull.Close()
	cmd := exec.Command(exe, "daemon")
	cmd.Stdin = devnull
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.Env = os.Environ()
	cmd.Dir = cfg.StateDir
	detach(cmd) // new session: survives the stdio process (and its process group) exiting
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawning daemon: %w", err)
	}
	// Reap it in the background in case it exits early (e.g. lost the lock race).
	go func() { _ = cmd.Wait() }()
	return nil
}
