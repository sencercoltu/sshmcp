// sshmcp — a persistent SSH MCP server.
//
// One executable, two roles:
//
//	sshmcp            (or "sshmcp stdio") — MCP server over stdio. Stateless: every
//	                  tool call is forwarded to the daemon over a unix socket.
//	                  The daemon is auto-spawned on first use.
//	sshmcp daemon     — long-lived process that owns the SSH connections, PTY
//	                  shells, SFTP clients and port forwards.
//
// Because the state lives in the daemon, sessions survive MCP gateways (like
// MCPJungle) that start a fresh stdio process for every tool call.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// [2026-12-01 21:31 UTC] OLD — version bump for the bug-fix release. Safe to delete:
// var version = "0.1.2"
var version = "0.1.3"

func usage() {
	fmt.Fprintf(os.Stderr, `sshmcp %s — persistent SSH MCP server

Usage:
  sshmcp [stdio]              Run the MCP stdio server (default). Spawns the daemon if needed.
  sshmcp daemon               Run the daemon in the foreground (for systemd/docker/manual use).
  sshmcp status               Show daemon status.
  sshmcp stop                 Stop the daemon (closes all SSH sessions).
  sshmcp call <tool> [json]   Call a tool directly, e.g.: sshmcp call ssh_list
  sshmcp tools                Print the tool list as JSON.
  sshmcp version

Environment (all optional):
  SSHMCP_STATE_DIR        State dir (socket, log, known_hosts). Default ~/.local/state/sshmcp
  SSHMCP_SOCKET           Daemon socket path. Default $SSHMCP_STATE_DIR/sshmcp.sock
  SSHMCP_LOG              Daemon log file. Default $SSHMCP_STATE_DIR/daemon.log
  SSHMCP_HOST_KEY_POLICY  accept-new (default) | strict | off
  SSHMCP_KNOWN_HOSTS      known_hosts written by accept-new. Default $SSHMCP_STATE_DIR/known_hosts
                          (~/.ssh/known_hosts is also read if present)
  SSHMCP_SSH_CONFIG       ssh_config used to resolve host aliases. Default ~/.ssh/config
  SSHMCP_KEEPALIVE        Keepalive interval. Default 30s (0 disables)
  SSHMCP_SESSION_IDLE     Close sessions unused for this long. Default 0 (never)
  SSHMCP_IDLE_EXIT        Daemon exits after this long with no sessions. Default 0 (never)
  SSHMCP_LOCAL_ROOT       If set, ssh_upload/ssh_download local paths must be inside it
  SSHMCP_PERSIST          Restore sessions after a daemon restart. Default true
`, version)
}

func main() {
	cfg := loadConfig()
	cmd := "stdio"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "stdio", "mcp", "serve":
		if err := runStdio(cfg); err != nil {
			fmt.Fprintln(os.Stderr, "sshmcp:", err)
			os.Exit(1)
		}
	case "daemon":
		if err := runDaemon(cfg); err != nil {
			if err == errAlreadyRunning {
				fmt.Fprintln(os.Stderr, "sshmcp: daemon already running")
				return
			}
			fmt.Fprintln(os.Stderr, "sshmcp daemon:", err)
			os.Exit(1)
		}
	case "status":
		resp, err := callDaemon(cfg, "__ping", nil, 5*time.Second)
		if err != nil {
			fmt.Println("daemon not running (" + cfg.Socket + ")")
			os.Exit(1)
		}
		fmt.Println(strings.Join(resp.Content, "\n"))
	case "stop":
		if _, err := callDaemon(cfg, "__shutdown", nil, 5*time.Second); err != nil {
			fmt.Println("daemon not running")
			return
		}
		fmt.Println("daemon stopped")
	case "call":
		if len(os.Args) < 3 {
			usage()
			os.Exit(2)
		}
		args := json.RawMessage("{}")
		if len(os.Args) > 3 {
			args = json.RawMessage(os.Args[3])
		}
		if err := ensureDaemon(cfg); err != nil {
			fmt.Fprintln(os.Stderr, "sshmcp:", err)
			os.Exit(1)
		}
		resp, err := callDaemon(cfg, os.Args[2], args, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sshmcp:", err)
			os.Exit(1)
		}
		fmt.Println(strings.Join(resp.Content, "\n"))
		if resp.IsError {
			os.Exit(1)
		}
	case "tools":
		b, _ := json.MarshalIndent(toolList(), "", "  ")
		fmt.Println(string(b))
	case "version", "--version", "-v":
		fmt.Println("sshmcp", version)
	case "help", "--help", "-h":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}
