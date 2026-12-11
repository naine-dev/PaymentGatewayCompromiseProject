#!/usr/bin/env bash
# OS-level prep for core_router -- run on the router VM shell.
# Generated from configs/inventory.yml -- DO NOT EDIT BY HAND.
# Order on the router:  1) this script   2) vtysh -f core_router.cfg
set -euo pipefail

echo "[1/3] Creating 802.1Q sub-interfaces on eth1 ..."
ip link set eth1 up
ip link add link eth1 name eth1.10 type vlan id 10 2>/dev/null || true
ip link set eth1.10 up
ip link add link eth1 name eth1.20 type vlan id 20 2>/dev/null || true
ip link set eth1.20 up
ip link add link eth1 name eth1.30 type vlan id 30 2>/dev/null || true
ip link set eth1.30 up

echo "[2/3] Enabling IPv4 forwarding ..."
sysctl -w net.ipv4.ip_forward=1 >/dev/null

echo "[3/3] NAT/PAT toward the ISP edge on eth0 (FRR has no NAT) ..."
iptables -t nat -C POSTROUTING -o eth0 -j MASQUERADE 2>/dev/null \
  || iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE

echo "Done. Now load routing:  vtysh -f core_router.cfg"
