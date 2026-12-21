#!/usr/bin/env bash
# Reproducible Linux network-namespace + tc netem multi-interface test lab for
# HODION. Requires Linux and root (or CAP_NET_ADMIN).
#
# Topology:
#   hodion-a (veth-a0: 10.200.0.2/24) <---> (veth-b0: 10.200.0.1/24) hodion-b
#   hodion-a (veth-a1: 10.200.1.2/24) <---> (veth-b1: 10.200.1.1/24) hodion-b
#
# Usage:
#   sudo ./scripts/netns_lab.sh setup
#   sudo ./scripts/netns_lab.sh profile symmetric|asymmetric|lossy
#   sudo ./scripts/netns_lab.sh link-down <0|1>
#   sudo ./scripts/netns_lab.sh link-up <0|1>
#   sudo ./scripts/netns_lab.sh teardown

set -euo pipefail

NS_A="hodion-a"
NS_B="hodion-b"

require_linux_root() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "error: scripts/netns_lab.sh requires Linux (detected: $(uname -s))." >&2
    echo "hint: run inside Linux CI, Docker (--privileged), or a Lima VM." >&2
    exit 1
  fi
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "error: root or CAP_NET_ADMIN privileges are required." >&2
    exit 1
  fi
}

cmd_setup() {
  cmd_teardown >/dev/null 2>&1 || true

  ip netns add "$NS_A"
  ip netns add "$NS_B"
  ip netns exec "$NS_A" ip link set lo up
  ip netns exec "$NS_B" ip link set lo up

  # Path 0: 10.200.0.0/24
  ip link add veth-a0 type veth peer name veth-b0
  ip link set veth-a0 netns "$NS_A"
  ip link set veth-b0 netns "$NS_B"
  ip netns exec "$NS_A" ip addr add 10.200.0.2/24 dev veth-a0
  ip netns exec "$NS_B" ip addr add 10.200.0.1/24 dev veth-b0
  ip netns exec "$NS_A" ip link set veth-a0 up
  ip netns exec "$NS_B" ip link set veth-b0 up

  # Path 1: 10.200.1.0/24
  ip link add veth-a1 type veth peer name veth-b1
  ip link set veth-a1 netns "$NS_A"
  ip link set veth-b1 netns "$NS_B"
  ip netns exec "$NS_A" ip addr add 10.200.1.2/24 dev veth-a1
  ip netns exec "$NS_B" ip addr add 10.200.1.1/24 dev veth-b1
  ip netns exec "$NS_A" ip link set veth-a1 up
  ip netns exec "$NS_B" ip link set veth-b1 up

  # Relax reverse-path filtering so multi-homed tests behave predictably.
  ip netns exec "$NS_A" sysctl -qw net.ipv4.conf.all.rp_filter=2
  ip netns exec "$NS_B" sysctl -qw net.ipv4.conf.all.rp_filter=2

  ip netns exec "$NS_A" ping -c 1 -W 1 10.200.0.1 >/dev/null
  ip netns exec "$NS_A" ping -c 1 -W 1 10.200.1.1 >/dev/null
  echo "netns lab ready: $NS_A <-> $NS_B (10.200.0.0/24 and 10.200.1.0/24)"
}

cmd_profile() {
  local profile="${1:-}"
  case "$profile" in
    symmetric)
      ip netns exec "$NS_A" tc qdisc replace dev veth-a0 root netem delay 10ms 2ms rate 50mbit
      ip netns exec "$NS_A" tc qdisc replace dev veth-a1 root netem delay 12ms 2ms rate 50mbit
      ip netns exec "$NS_B" tc qdisc replace dev veth-b0 root netem delay 10ms 2ms rate 50mbit
      ip netns exec "$NS_B" tc qdisc replace dev veth-b1 root netem delay 12ms 2ms rate 50mbit
      ;;
    asymmetric)
      ip netns exec "$NS_A" tc qdisc replace dev veth-a0 root netem delay 8ms 1ms rate 100mbit
      ip netns exec "$NS_A" tc qdisc replace dev veth-a1 root netem delay 80ms 10ms rate 15mbit
      ip netns exec "$NS_B" tc qdisc replace dev veth-b0 root netem delay 8ms 1ms rate 100mbit
      ip netns exec "$NS_B" tc qdisc replace dev veth-b1 root netem delay 80ms 10ms rate 15mbit
      ;;
    lossy)
      ip netns exec "$NS_A" tc qdisc replace dev veth-a0 root netem delay 20ms 5ms loss 10%
      ip netns exec "$NS_A" tc qdisc replace dev veth-a1 root netem delay 25ms 5ms loss 0%
      ip netns exec "$NS_B" tc qdisc replace dev veth-b0 root netem delay 20ms 5ms loss 10%
      ip netns exec "$NS_B" tc qdisc replace dev veth-b1 root netem delay 25ms 5ms loss 0%
      ;;
    *)
      echo "usage: $0 profile symmetric|asymmetric|lossy" >&2
      exit 2
      ;;
  esac
  echo "applied tc netem profile: $profile"
}

cmd_link() {
  local action="$1"
  local idx="${2:-}"
  case "$idx" in
    0|1)
      ip netns exec "$NS_A" ip link set "veth-a${idx}" "$action"
      echo "veth-a${idx} set ${action}"
      ;;
    *)
      echo "usage: $0 link-${action} <0|1>" >&2
      exit 2
      ;;
  esac
}

cmd_teardown() {
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
  echo "netns lab removed"
}

main() {
  local cmd="${1:-}"
  require_linux_root
  case "$cmd" in
    setup) cmd_setup ;;
    profile) cmd_profile "${2:-}" ;;
    link-down) cmd_link down "${2:-}" ;;
    link-up) cmd_link up "${2:-}" ;;
    teardown) cmd_teardown ;;
    *)
      echo "usage: $0 {setup|profile <symmetric|asymmetric|lossy>|link-down <0|1>|link-up <0|1>|teardown}" >&2
      exit 2
      ;;
  esac
}

main "$@"
