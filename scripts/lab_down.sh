#!/usr/bin/env bash
# Tear the demo segment down (back to a clean Ubuntu box).
#   sudo bash scripts/lab_down.sh
set -euo pipefail
BR=br-lab
ovs-ofctl del-flows "$BR" 2>/dev/null || true
ip netns del client 2>/dev/null || true
ip link del veth-c 2>/dev/null || true
ovs-vsctl --if-exists del-br "$BR"
echo "[+] demo segment removed."
