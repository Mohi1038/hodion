#!/usr/bin/env bash
# End-to-end Linux network-namespace + dual-veth + tc netem validation script.
# Runs the native Linux workspace test suite, sets up hodion-a <-> hodion-b
# via scripts/netns_lab.sh, executes all profiles (nic-check, symmetric,
# asymmetric, lossy, failover), and tears down cleanly on exit.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "error: scripts/run_netns_validation.sh requires Linux (detected: $(uname -s))." >&2
  exit 1
fi
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "error: root or CAP_NET_ADMIN privileges are required." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d /tmp/hodion-netns-XXXXXX)"
SERVER_LOG="$WORK_DIR/server.log"
KEY_FILE="$WORK_DIR/server.key"
TRIGGER_FILE="$WORK_DIR/trigger"
SERVER_PID=""
WATCHER_PID=""

cleanup() {
  if [[ -n "$WATCHER_PID" ]]; then
    kill "$WATCHER_PID" >/dev/null 2>&1 || true
    wait "$WATCHER_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" >/dev/null 2>&1 || true
  fi
  ./scripts/netns_lab.sh teardown >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

echo "=== Host Environment ==="
uname -a
rustc --version
cargo --version

echo ""
echo "=== 1. Native Linux Workspace Tests ==="
cargo test --workspace

echo ""
echo "=== 2. Building Release netns_lab_runner ==="
cargo build --release -p hodion --example netns_lab_runner
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
BIN="$TARGET_DIR/release/examples/netns_lab_runner"

echo ""
echo "=== 3. Setting up Linux netns Dual-veth Lab ==="
./scripts/netns_lab.sh setup

ip netns exec hodion-b "$BIN" \
  --mode server \
  --single-bind 0.0.0.0:4545 \
  --mp-bind 0.0.0.0:4546 \
  --redundant-bind 0.0.0.0:4547 \
  --key-file "$KEY_FILE" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

PEER_ID=""
for _ in $(seq 1 50); do
  if [[ -f "$SERVER_LOG" ]] && grep -q '^PEER_ID=' "$SERVER_LOG"; then
    PEER_ID="$(awk -F= '/^PEER_ID=/{print $2; exit}' "$SERVER_LOG")"
    break
  fi
  if ! kill -0 "$SERVER_PID" >/dev/null 2>&1; then
    echo "error: server exited prematurely" >&2
    cat "$SERVER_LOG" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ -z "$PEER_ID" ]]; then
  echo "error: timed out waiting for server PEER_ID" >&2
  cat "$SERVER_LOG" >&2
  exit 1
fi
echo "server ready: PEER_ID=$PEER_ID"

echo ""
ip netns exec hodion-a "$BIN" --mode nic-check

./scripts/netns_lab.sh profile symmetric
ip netns exec hodion-a "$BIN" \
  --mode symmetric \
  --peer "$PEER_ID" \
  --path0 10.200.0.1:4546 \
  --path1 10.200.1.1:4546 \
  --local1 10.200.1.2

./scripts/netns_lab.sh profile asymmetric
ip netns exec hodion-a "$BIN" \
  --mode asymmetric \
  --peer "$PEER_ID" \
  --path0 10.200.0.1:4546 \
  --path1 10.200.1.1:4546 \
  --local1 10.200.1.2

./scripts/netns_lab.sh profile lossy
ip netns exec hodion-a "$BIN" \
  --mode lossy \
  --peer "$PEER_ID" \
  --single-addr 10.200.0.1:4545 \
  --redundant-path0 10.200.0.1:4547 \
  --redundant-path1 10.200.1.1:4547 \
  --local1 10.200.1.2

echo ""
echo "=== Server Redundant One-Way Latency Summary ==="
grep '^SERVER_REDUNDANT_ONE_WAY:' "$SERVER_LOG" || {
  echo "warning: server redundant summary not found" >&2
  cat "$SERVER_LOG" >&2
  exit 1
}

./scripts/netns_lab.sh profile symmetric
(
  while true; do
    if [[ -f "$TRIGGER_FILE" ]]; then
      CMD="$(tr -d '[:space:]' < "$TRIGGER_FILE")"
      case "$CMD" in
        DROP_LINK_0|DROP_LINK_0_SINGLE)
          ./scripts/netns_lab.sh link-down 0
          ;;
        RESTORE_LINK_0)
          ./scripts/netns_lab.sh link-up 0
          ;;
        *)
          echo "unknown trigger command: $CMD" >&2
          ;;
      esac
      rm -f "$TRIGGER_FILE"
    fi
    sleep 0.05
  done
) &
WATCHER_PID=$!

ip netns exec hodion-a "$BIN" \
  --mode failover \
  --peer "$PEER_ID" \
  --single-p0 10.200.0.1:4545 \
  --single-p1 10.200.1.1:4545 \
  --mp-p0 10.200.0.1:4546 \
  --mp-p1 10.200.1.1:4546 \
  --trigger-file "$TRIGGER_FILE"

echo ""
echo "=== Linux netns Validation Complete (ALL PASSED) ==="
