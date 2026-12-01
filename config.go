package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	StateDir      string
	Socket        string
	LogFile       string
	KnownHosts    string
	SSHConfig     string
	HostKeyPolicy string
	LocalRoot     string
	Keepalive     time.Duration
	SessionIdle   time.Duration
	IdleExit      time.Duration
	Persist       bool // save sessions to sessions.json and restore them after a daemon restart
}

func loadConfig() Config {
	c := Config{}
	c.StateDir = os.Getenv("SSHMCP_STATE_DIR")
	if c.StateDir == "" {
		c.StateDir = defaultStateDir()
	}
	c.Socket = envOr("SSHMCP_SOCKET", filepath.Join(c.StateDir, "sshmcp.sock"))
	// unix socket paths are limited to ~104-108 bytes
	if len(c.Socket) > 100 {
		c.Socket = filepath.Join(os.TempDir(), fmt.Sprintf("sshmcp-%d", os.Getuid()), "sshmcp.sock")
	}
	c.LogFile = envOr("SSHMCP_LOG", filepath.Join(c.StateDir, "daemon.log"))
	c.KnownHosts = envOr("SSHMCP_KNOWN_HOSTS", filepath.Join(c.StateDir, "known_hosts"))
	c.SSHConfig = envOr("SSHMCP_SSH_CONFIG", expandHome("~/.ssh/config"))
	c.HostKeyPolicy = normalizePolicy(envOr("SSHMCP_HOST_KEY_POLICY", "accept-new"))
	c.LocalRoot = os.Getenv("SSHMCP_LOCAL_ROOT")
	c.Keepalive = envDuration("SSHMCP_KEEPALIVE", 30*time.Second)
	c.SessionIdle = envDuration("SSHMCP_SESSION_IDLE", 0)
	c.IdleExit = envDuration("SSHMCP_IDLE_EXIT", 0)
	c.Persist = envBool("SSHMCP_PERSIST", true)
	return c
}

func defaultStateDir() string {
	if x := os.Getenv("XDG_STATE_HOME"); x != "" {
		return filepath.Join(x, "sshmcp")
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" && h != "/" {
		d := filepath.Join(h, ".local", "state", "sshmcp")
		if os.MkdirAll(d, 0o700) == nil {
			return d
		}
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("sshmcp-%d", os.Getuid()))
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// envDuration accepts Go durations ("30s", "12h") or a plain number of seconds.
func envDuration(k string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	if n, err := strconv.ParseFloat(v, 64); err == nil {
		return time.Duration(n * float64(time.Second))
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d
	}
	return def
}

func envBool(k string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func normalizePolicy(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "strict", "yes":
		return "strict"
	case "off", "no", "insecure", "none", "ignore":
		return "off"
	case "", "accept-new", "accept_new", "tofu":
		return "accept-new"
	}
	return "accept-new"
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}
