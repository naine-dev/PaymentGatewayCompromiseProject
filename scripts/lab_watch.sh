#!/usr/bin/env bash
# Host-side ARP detector: watches the client's view of the server and alerts on
# any MAC change (the ARP-spoofing signature).  Leave it running during the demo.
#   sudo bash scripts/lab_watch.sh
set -euo pipefail

SERVER_IP=192.168.10.20
SERVER_MAC=$(cat /sys/class/net/br-lab/address)
cd "$(dirname "$0")/.."

echo "[*] pinning $SERVER_IP = $SERVER_MAC"
exec ip netns exec client python3 detection/arp_watch.py --expect "$SERVER_IP=$SERVER_MAC"
