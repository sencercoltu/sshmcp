#!/bin/sh
# install-sshmcp.sh — install/upgrade sshmcp for MCPJungle, run on the Docker HOST.
#
#   wget -qO- https://raw.githubusercontent.com/sencercoltu/sshmcp/main/install-sshmcp.sh | sudo sh
#   wget -qO- https://raw.githubusercontent.com/sencercoltu/sshmcp/main/install-sshmcp.sh | sudo sh -s -- --no-register
#
# Downloads the latest sshmcp release into the directory that MCPJungle mounts as /root
# (default /docker/mcpjungle/root -> /root), verifies its SHA256, writes the MCPJungle
# server config, and (re)registers it inside the running container.
#
#   sh install-sshmcp.sh                    # install/upgrade + register as "remote-shell"
#   sh install-sshmcp.sh --no-register      # only install the binary + write the config
#   sh install-sshmcp.sh --restart          # also stop a running older daemon right away
#
# Options (or environment variables):
#   --root DIR        host dir mounted as /root in the container  (MCPJ_ROOT, default /docker/mcpjungle/root)
#   --container NAME  MCPJungle container name                     (MCPJ_CONTAINER, default mcpjungle)
#   --name NAME       MCPJungle server name                        (MCPJ_SERVER, default remote-shell)
#   --version VER     sshmcp release, e.g. 0.1.2                   (SSHMCP_VERSION, default latest)
#   --no-register     don't touch the MCPJungle registration
#   --restart         stop the daemon after upgrading even if it has open sessions
#
# Re-registering replaces an existing server with the same name (e.g. the old
# remote-shell-mcp + node wrapper).

set -eu

main() {

ROOT="${MCPJ_ROOT:-/docker/mcpjungle/root}"
CONTAINER="${MCPJ_CONTAINER:-mcpjungle}"
SERVER="${MCPJ_SERVER:-remote-shell}"
VERSION="${SSHMCP_VERSION:-latest}"
REPO="${SSHMCP_REPO:-sencercoltu/sshmcp}"
REGISTER=1
RESTART=0

log() { printf '%s\n' "==> $*" >&2; }
warn() { printf '%s\n' "WARNING: $*" >&2; }
die() { printf '%s\n' "ERROR: $*" >&2; exit 1; }
usage() {
  cat >&2 <<'USAGE'
Install/upgrade sshmcp for MCPJungle (run on the Docker host).
  --root DIR        host dir mounted as /root in the container (default /docker/mcpjungle/root)
  --container NAME  MCPJungle container name (default mcpjungle)
  --name NAME       MCPJungle server name (default remote-shell)
  --version VER     sshmcp release, e.g. 0.1.2 (default latest)
  --no-register     only install the binary and write the config
  --restart         stop a running older daemon even if it has open sessions
Piped usage: wget -qO- .../install-sshmcp.sh | sudo sh -s -- [options]
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --root)        ROOT="${2:?}"; shift 2 ;;
    --container)   CONTAINER="${2:?}"; shift 2 ;;
    --name)        SERVER="${2:?}"; shift 2 ;;
    --version)     VERSION="${2:?}"; shift 2 ;;
    --no-register) REGISTER=0; shift ;;
    --restart)     RESTART=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             die "unknown option: $1 (see --help)" ;;
  esac
done

# Paths: host side vs. what the container sees
BIN_HOST="$ROOT/.local/bin/sshmcp"
BIN_CTR="/root/.local/bin/sshmcp"
CFG_HOST="$ROOT/.config/sshmcp/mcpjungle-$SERVER.json"
CFG_CTR="/root/.config/sshmcp/mcpjungle-$SERVER.json"

# [2026-12-01 21:31 UTC] OLD — a non-root run failed later with a raw mkdir error; now checked up front. Safe to delete this commented block:
# [ -d "$ROOT" ] || die "$ROOT does not exist (is it the dir mounted as /root in the $CONTAINER container? use --root)"
[ -d "$ROOT" ] || die "$ROOT does not exist (is it the dir mounted as /root in the $CONTAINER container? use --root)"
# Everything under ROOT is owned by the container's root user: check write access before downloading.
for d in "$ROOT" "$ROOT/.local" "$ROOT/.local/bin" "$ROOT/.config"; do
  if [ -e "$d" ] && [ ! -w "$d" ]; then
    die "no write access to $d - run as root:  wget -qO- https://raw.githubusercontent.com/$REPO/main/install-sshmcp.sh | sudo sh"
  fi
done

# ---- platform (host arch == container arch) ------------------------------------
case "$(uname -m)" in
  x86_64|amd64)        ARCH=amd64 ;;
  aarch64|arm64)       ARCH=arm64 ;;
  armv7l|armv7|armv6l) ARCH=arm ;;
  *)                   die "unsupported CPU: $(uname -m)" ;;
esac
[ "$(uname -s)" = Linux ] || die "run this on the Linux Docker host"
ASSET="sshmcp-linux-$ARCH"

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "need curl or wget"
fi

case "$VERSION" in
  latest) BASE="https://github.com/$REPO/releases/latest/download" ;;
  v*)     BASE="https://github.com/$REPO/releases/download/$VERSION" ;;
  *)      BASE="https://github.com/$REPO/releases/download/v$VERSION" ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

# ---- download + verify ------------------------------------------------------------
log "Downloading $ASSET ($VERSION)"
fetch "$BASE/$ASSET" "$TMP/$ASSET" || die "download failed: $BASE/$ASSET"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" || die "download failed: $BASE/SHA256SUMS"
want="$(awk -v f="$ASSET" '$2 == f {print $1}' "$TMP/SHA256SUMS")"
[ -n "$want" ] || die "$ASSET is not listed in SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$TMP/$ASSET" | awk '{print $1}')"
else
  got="$(openssl dgst -sha256 "$TMP/$ASSET" | sed 's/.*= *//')"
fi
[ "$want" = "$got" ] || die "checksum mismatch (expected $want, got $got)"
log "Checksum OK"

# ---- install (atomic) ---------------------------------------------------------------
mkdir -p "$(dirname "$BIN_HOST")"
OLDVER=""
[ -x "$BIN_HOST" ] && OLDVER="$("$BIN_HOST" version 2>/dev/null | awk '{print $2}')" || true
cp "$TMP/$ASSET" "$BIN_HOST.new"
chmod 0755 "$BIN_HOST.new"
NEWVER="$("$BIN_HOST.new" version 2>/dev/null | awk '{print $2}')" || true
[ -n "$NEWVER" ] || { rm -f "$BIN_HOST.new"; die "downloaded binary does not run on this host"; }
mv -f "$BIN_HOST.new" "$BIN_HOST"
if [ -z "$OLDVER" ]; then log "Installed sshmcp $NEWVER -> $BIN_HOST"
elif [ "$OLDVER" = "$NEWVER" ]; then log "sshmcp $NEWVER already installed (refreshed) -> $BIN_HOST"
else log "Upgraded sshmcp $OLDVER -> $NEWVER ($BIN_HOST)"; fi

# ~/.ssh inside the container (keys, config, known_hosts)
if [ ! -d "$ROOT/.ssh" ]; then
  mkdir -p "$ROOT/.ssh" && chmod 700 "$ROOT/.ssh"
  log "Created $ROOT/.ssh (put id_ed25519 / config / known_hosts here, chmod 600)"
fi

# ---- MCPJungle server config ---------------------------------------------------------
mkdir -p "$(dirname "$CFG_HOST")"
cat > "$CFG_HOST" <<EOF
{
  "name": "$SERVER",
  "transport": "stdio",
  "description": "Persistent SSH (sshmcp): sessions, exec, PTY shells, SFTP, port forwards",
  "command": "$BIN_CTR",
  "args": ["stdio"],
  "env": {
    "SSHMCP_SESSION_IDLE": "24h"
  }
}
EOF
log "Wrote $CFG_HOST"

# ---- container-side steps --------------------------------------------------------------
# [2026-12-01 21:31 UTC] OLD — a docker permission error was reported as 'container not running'. Safe to delete this commented block:
# if ! command -v docker >/dev/null 2>&1 || ! docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null | grep -q true; then
#   warn "container '$CONTAINER' is not running (or docker is unavailable); skipping registration"
#   log "Later, inside the container: mcpjungle register -c $CFG_CTR"
#   exit 0
# fi
if ! command -v docker >/dev/null 2>&1; then
  warn "docker not found; skipping registration"
  log "Later, inside the container: mcpjungle register -c $CFG_CTR"
  exit 0
fi
state="$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>&1 || true)"
case "$state" in
  true) ;;
  *"permission denied"*)
    warn "no permission to use docker; skipping registration (rerun with sudo, or add $(id -un) to the docker group)"
    log "Or, inside the container: mcpjungle register -c $CFG_CTR"
    exit 0 ;;
  *)
    warn "container '$CONTAINER' is not running or does not exist; skipping registration"
    log "Later, inside the container: mcpjungle register -c $CFG_CTR"
    exit 0 ;;
esac

# zombie reaping: the daemon outlives the stdio processes that spawn it
if [ "$(docker inspect -f '{{.HostConfig.Init}}' "$CONTAINER" 2>/dev/null)" != "true" ]; then
  warn "add 'init: true' to the $CONTAINER service in your compose file (reaps exited processes)"
fi

dx() { docker exec "$CONTAINER" "$@"; }
dx "$BIN_CTR" version >/dev/null 2>&1 || die "$BIN_CTR is not visible/executable inside '$CONTAINER' - is $ROOT mounted at /root?"

# Running daemon (inside the container)
if status="$(dx "$BIN_CTR" status 2>/dev/null)"; then
  running="$(printf '%s' "$status" | sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' | head -n1)"
  sessions="$(printf '%s' "$status" | sed -n 's/.*"sessions": *\([0-9]*\).*/\1/p' | head -n1)"
  if [ -n "$running" ] && [ "$running" != "$NEWVER" ]; then
    if [ "$RESTART" = 1 ] || [ "${sessions:-0}" = 0 ]; then
      dx "$BIN_CTR" stop >/dev/null 2>&1 || true
      log "Stopped daemon $running (${sessions:-0} session(s)); next tool call starts $NEWVER"
    else
      warn "daemon $running still has $sessions open session(s); it keeps running until: docker exec $CONTAINER $BIN_CTR stop (or rerun with --restart)"
    fi
  fi
fi

if [ "$REGISTER" = 1 ]; then
  MJ="$(dx sh -c 'command -v mcpjungle || { [ -x /mcpjungle ] && echo /mcpjungle; }' 2>/dev/null || true)"
  if [ -z "$MJ" ]; then
    warn "mcpjungle CLI not found inside '$CONTAINER'; register manually: mcpjungle register -c $CFG_CTR"
  else
    log "Registering '$SERVER' in MCPJungle"
    dx "$MJ" deregister "$SERVER" >/dev/null 2>&1 && log "Removed previous '$SERVER' registration" || true
    dx "$MJ" register -c "$CFG_CTR" || die "registration failed; try: docker exec $CONTAINER $MJ register -c $CFG_CTR"
    log "Registered. Tools are exposed as ${SERVER}__ssh_*"
  fi
fi

log "Done."
}

main "$@"
