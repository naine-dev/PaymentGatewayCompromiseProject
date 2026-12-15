#!/usr/bin/env bash
# Apply Dynamic ARP Inspection to the demo switch (Phase 3).
# MACs are read live, so there is nothing to mistype.
#   sudo bash scripts/lab_harden.sh
# If Kali's MAC differs from the default below:
#   sudo ATTACKER_MAC=aa:bb:cc:dd:ee:ff bash scripts/lab_harden.sh
set -euo pipefail

BR=br-lab
LAB_NIC="${LAB_NIC:-enp0s8}"
CLIENT_IP=192.168.10.10
SERVER_IP=192.168.10.20
ATTACKER_IP=192.168.10.66
ATTACKER_MAC="${ATTACKER_MAC:-08:00:27:c3:fb:76}"   # Kali eth0

SERVER_MAC=$(cat "/sys/class/net/$BR/address")
CLIENT_MAC=$(ip netns exec client cat /sys/class/net/veth-c/address)

echo "[*] DAI bindings:"
echo "      client   $CLIENT_IP  -> $CLIENT_MAC   (port veth-cb)"
echo "      server   $SERVER_IP  -> $SERVER_MAC   (port LOCAL)"
echo "      attacker $ATTACKER_IP -> $ATTACKER_MAC (port $LAB_NIC)"

ovs-ofctl del-flows "$BR"
ovs-ofctl add-flow "$BR" "priority=300,in_port=veth-cb,arp,arp_spa=$CLIENT_IP,arp_sha=$CLIENT_MAC,actions=NORMAL"
ovs-ofctl add-flow "$BR" "priority=300,in_port=LOCAL,arp,arp_spa=$SERVER_IP,arp_sha=$SERVER_MAC,actions=NORMAL"
ovs-ofctl add-flow "$BR" "priority=300,in_port=$LAB_NIC,arp,arp_spa=$ATTACKER_IP,arp_sha=$ATTACKER_MAC,actions=NORMAL"
ovs-ofctl add-flow "$BR" "priority=290,arp,actions=drop"
ovs-ofctl add-flow "$BR" "priority=0,actions=NORMAL"

echo
echo "[+] DAI active. Any ARP that does not match a port's bound (IP,MAC) is dropped."
ovs-ofctl dump-flows "$BR"

# clear stale caches so hosts re-resolve against the new rules
ip netns exec client ip neigh flush all 2>/dev/null || true
ip neigh flush all 2>/dev/null || true
echo "[+] ARP caches flushed."
