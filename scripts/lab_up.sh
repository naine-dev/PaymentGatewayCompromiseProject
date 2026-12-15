#!/usr/bin/env bash
# Rebuild the flat demo segment on the Ubuntu VM (run after every (re)boot).
#   sudo bash scripts/lab_up.sh
# Override the labnet NIC if yours differs:  sudo LAB_NIC=enp0s9 bash scripts/lab_up.sh
set -euo pipefail

BR=br-lab
LAB_NIC="${LAB_NIC:-enp0s8}"      # VirtualBox Internal Network 'labnet' adapter
SERVER_IP=192.168.10.20
CLIENT_IP=192.168.10.10

echo "[*] cleaning any previous state ..."
ip netns del client 2>/dev/null || true
ip link del veth-c 2>/dev/null || true
ovs-vsctl --if-exists del-br "$BR"

echo "[*] creating OVS switch $BR with uplink $LAB_NIC ..."
ovs-vsctl add-br "$BR"
ip addr flush dev "$LAB_NIC" 2>/dev/null || true
ip link set "$LAB_NIC" up
ovs-vsctl add-port "$BR" "$LAB_NIC"
ip addr add "$SERVER_IP/24" dev "$BR"
ip link set "$BR" up

echo "[*] creating client namespace ($CLIENT_IP) ..."
ip netns add client
ip link add veth-c type veth peer name veth-cb
ovs-vsctl add-port "$BR" veth-cb
ip link set veth-cb up
ip link set veth-c netns client
ip netns exec client ip link set lo up
ip netns exec client ip addr add "$CLIENT_IP/24" dev veth-c
ip netns exec client ip link set veth-c up

SERVER_MAC=$(cat "/sys/class/net/$BR/address")
CLIENT_MAC=$(ip netns exec client cat /sys/class/net/veth-c/address)
echo
echo "[+] segment up:"
echo "      SERVER  $SERVER_IP   $SERVER_MAC"
echo "      CLIENT  $CLIENT_IP   $CLIENT_MAC"
echo
echo "Next:"
echo "  1) start the app :  source .venv/bin/activate && python3 demo_payment_app/app.py --host $SERVER_IP"
echo "  2) a test payment:  sudo bash scripts/lab_pay.sh"
