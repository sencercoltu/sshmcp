# sshmcp

A persistent SSH MCP server in one static Go binary. The same executable is both:

- **the stdio MCP server** (`sshmcp`): stateless. It forwards each tool call to the daemon over a unix socket.
- **the daemon** (`sshmcp daemon`): holds the SSH connections, PTY shells, SFTP clients and port forwards.

The first tool call auto-spawns the daemon (detached with `setsid`). After that, sessions survive gateways like MCPJungle that start a fresh stdio process for every call. You don't need a wrapper, and every tool takes `ssh_session` directly. `session_id` / `session` are also accepted as aliases.

## Tools (28)

| Area | Tools |
|---|---|
| Sessions | `ssh_connect` (idempotent), `ssh_disconnect`, `ssh_list`, `ssh_info`, `ssh_reconnect`, `ssh_status` |
| Commands | `ssh_exec` (cwd, env, stdin, timeout, sudo, pty; keeps the head and tail of large output) |
| Shells | `ssh_shell_open`, `ssh_shell_write` (newline, ctrl keys, `wait_for` regex), `ssh_shell_read`, `ssh_shell_resize`, `ssh_shell_close`, `ssh_shell_list` |
| SFTP | `ssh_file_read` (offset/length, base64 for binary), `ssh_file_write`, `ssh_file_list`, `ssh_file_stat`, `ssh_file_mkdir`, `ssh_file_delete`, `ssh_file_rename`, `ssh_file_chmod` |
| Transfer | `ssh_upload`, `ssh_download` (files or whole directories, on the daemon's host) |
| Forwards | `ssh_forward_local` (-L), `ssh_forward_remote` (-R), `ssh_forward_dynamic` (-D SOCKS5), `ssh_forward_cancel`, `ssh_forwards_list` |

Behaviour:

- **Keepalive and auto-reconnect.** The daemon sends `keepalive@openssh.com` every 30s. If a connection drops, it reconnects in the background with backoff (2s up to 60s), and also on the next use. While a host is down, calls fail fast with the last error instead of each waiting for a connect timeout. Local and SOCKS forwards keep working, and remote forwards are re-registered. Interactive shells are marked `lost` because a PTY can't survive a reconnect; open a new one with the same `shell_id`.
- **Survives daemon restarts.** Sessions are saved to `$SSHMCP_STATE_DIR/sessions.json` and restored and reconnected when a new daemon starts, e.g. after the container restarts. Only connection settings are saved, never passwords, passphrases or inline keys, so sessions using those are not restored. Turn off per session with `persist:false`, or entirely with `SSHMCP_PERSIST=0`.
- **ssh_config.** Supports `Host` patterns, `HostName`, `User`, `Port`, `IdentityFile`, `ProxyJump` (including chains) and `Include`. It also accepts `user@host:port`.
- **Auth.** Uses an explicit key or password first, then the IdentityFiles from ssh_config, then `~/.ssh/id_{ed25519,ecdsa,rsa}`, then ssh-agent. Encrypted keys need `passphrase`. A password is also tried for keyboard-interactive and is the default for `sudo`.
- **Host keys.** The default policy is `accept-new` (TOFU, recorded in `$SSHMCP_STATE_DIR/known_hosts`, with `~/.ssh/known_hosts` also read). A changed key is rejected with the fingerprint and the file/line to fix.
- **Shell output** goes through a small line-editing terminal renderer (CR, BS, cursor moves, erase), so REPL and readline output comes back as clean text. Pass `strip_ansi=false` to get raw bytes.

## Build

```sh
go mod tidy
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o sshmcp-linux-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o sshmcp-linux-arm64 .
```

Or run `./build.sh`. It needs Go ≥ 1.23. Supported platforms are Linux and macOS (unix sockets, flock, setsid).

## MCPJungle

Run on the Docker host:

```sh
wget -qO- https://raw.githubusercontent.com/sencercoltu/sshmcp/main/install-sshmcp.sh | sudo sh
```

It needs root, because the files under `/docker/mcpjungle/root` belong to the container's root user and registering uses `docker`.

It downloads the latest release for the host's CPU and verifies it against `SHA256SUMS`. Then it installs it to `/docker/mcpjungle/root/.local/bin/sshmcp`, which is `/root/.local/bin/sshmcp` in the container. It also writes the server config and registers it in the running `mcpjungle` container as `remote-shell`, replacing any existing registration with that name. Rerun the same command to upgrade.

It assumes your compose file mounts `/docker/mcpjungle/root:/root`. Add `init: true` to the service so exited processes are reaped. Put SSH keys, `config` and `known_hosts` in `/docker/mcpjungle/root/.ssh`.

Options go after `sudo sh -s --`:

| Option | Effect |
|---|---|
| `--no-register` | Only install the binary and write the config. |
| `--restart` | Stop an older daemon even if it has open sessions. |
| `--version 0.1.2` | Install a specific release. |
| `--root`, `--container`, `--name` | Change the defaults. |

For example: `... | sudo sh -s -- --no-register`.

The `docker_*` tools from remote-shell-mcp are not included.

## Environment

| Variable | Default |
|---|---|
| `SSHMCP_STATE_DIR` | `~/.local/state/sshmcp` (socket, `daemon.log`, `known_hosts`) |
| `SSHMCP_SOCKET` | `$SSHMCP_STATE_DIR/sshmcp.sock` |
| `SSHMCP_HOST_KEY_POLICY` | `accept-new` (or `strict`, `off`) |
| `SSHMCP_SSH_CONFIG` | `~/.ssh/config` |
| `SSHMCP_KEEPALIVE` | `30s` (`0` = off) |
| `SSHMCP_SESSION_IDLE` | `0` = never close idle sessions (e.g. `12h`) |
| `SSHMCP_IDLE_EXIT` | `0` = daemon never exits on its own |
| `SSHMCP_LOCAL_ROOT` | unset; if set, upload/download local paths must be inside it (symlinks are resolved) |
| `SSHMCP_PERSIST` | `1`: restore sessions after a daemon restart (`0` to disable) |

## CLI

```sh
sshmcp status                 # daemon pid, version, sessions
sshmcp stop                   # stop daemon (sessions are restored on the next start)
sshmcp call ssh_list
sshmcp call ssh_exec '{"ssh_session":"gx10","command":"uptime"}'
sshmcp daemon                 # run in the foreground (systemd / sidecar)
```

**Upgrades.** A new stdio binary replaces an older daemon automatically, but only while that daemon holds no sessions. Otherwise run `sshmcp stop` when convenient.

**Security.** The socket is `0600` inside a `0700` state dir. Passwords stay in daemon memory for reconnects and are never echoed back.
