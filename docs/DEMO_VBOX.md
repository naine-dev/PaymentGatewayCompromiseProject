# Fast Demo Runbook — VirtualBox internal network (2 VMs)

A lightweight way to run the whole attack → detect → harden → recover story on a
constrained laptop, using only the **Ubuntu** and **Kali** VMs you already have — no GNS3
VM, no third VM. Perfect for the live presentation. The full designed topology
(router-on-a-stick, 3 VLANs) still lives in `configs/` for the report; see the mapping at
the end.

## The three players (one flat segment = `192.168.10.0/24`)

The segment is deliberately **flat and unsegmented** — that *is* the vulnerability the
project is about. We add segmentation/DAI only in Phase 3.

| Role | IP | Where it runs |
|---|---|---|
| **client** (does the checkout) | 192.168.10.10 | a lightweight network namespace on Ubuntu |
| **gateway / payment server** (Flask app) | 192.168.10.20 | the Ubuntu host, on an Open vSwitch bridge |
| **attacker** | 192.168.10.66 | the Kali VM |

The Open vSwitch bridge on Ubuntu is the **switch**; Kali joins that switch over a
VirtualBox *Internal Network*. This keeps OVS (and therefore the DAI hardening) central —
exactly what the project is about.

> **While presenting, the one-liner:** "Client, payment server, and attacker all share one
> unsegmented L2 switch. The attacker ARP-poisons the path between client and server, reads
> the card data in cleartext, and then I defeat it with Dynamic ARP Inspection on the switch
> plus TLS on the server."

---

## Stage 0 — VirtualBox networking (both VMs powered off)

For **each** VM: *Settings → Network*.

- **Ubuntu** — keep *Adapter 1 = NAT* (internet for apt/pip). Enable **Adapter 2 = Internal
  Network**, name it **`labnet`**.
- **Kali** — set **Adapter 1 = Internal Network**, name **`labnet`**. (Kali loses internet,
  which is fine — the repo and Scapy are already there. If you want to keep internet, instead
  add Adapter 2 = Internal Network `labnet` and use `eth1` everywhere below.)

Boot both. On each VM find the lab interface name — it is the one with **no IP yet**:

```bash
ip -br link        # Ubuntu lab NIC is usually enp0s8 ; Kali is usually eth0
```

Use your real names below if they differ.

---

## Stage 1 — Ubuntu: build the segment (run once per boot)

```bash
# --- the OVS switch ---
sudo ovs-vsctl add-br br-lab

# put the labnet NIC into the switch (no IP on the NIC itself)
sudo ip addr flush dev enp0s8
sudo ip link set enp0s8 up
sudo ovs-vsctl add-port br-lab enp0s8

# the payment server's IP lives on the bridge
sudo ip addr add 192.168.10.20/24 dev br-lab
sudo ip link set br-lab up

# --- the client, as a lightweight namespace on the same switch ---
sudo ip netns add client
sudo ip link add veth-c type veth peer name veth-cb
sudo ovs-vsctl add-port br-lab veth-cb
sudo ip link set veth-cb up
sudo ip link set veth-c netns client
sudo ip netns exec client ip link set lo up
sudo ip netns exec client ip addr add 192.168.10.10/24 dev veth-c
sudo ip netns exec client ip link set veth-c up
```

Record the MACs you'll need for DAI later:

```bash
ip link show br-lab | grep ether                      # SERVER mac (192.168.10.20)
sudo ip netns exec client ip link show veth-c | grep ether   # CLIENT mac (192.168.10.10)
```

**Start the payment server** (new terminal, leave it running):

```bash
cd ~/PaymentGatewayCompromiseProject
source .venv/bin/activate
python3 demo_payment_app/app.py --host 192.168.10.20
```

**Bring Kali onto the segment** (on Kali):

```bash
sudo ip addr add 192.168.10.66/24 dev eth0
sudo ip link set eth0 up
ping -c2 192.168.10.20            # should reach the server
ip link show eth0 | grep ether   # ATTACKER mac (192.168.10.66)
```

Sanity from the client namespace (on Ubuntu):

```bash
sudo ip netns exec client ping -c2 192.168.10.20   # server
sudo ip netns exec client ping -c2 192.168.10.66   # attacker
```

All three reachable = the flat segment is live.

---

## Stage 2 — Phase 1: baseline clean transaction

Capture on the switch, then run a clean checkout from the client:

```bash
# Ubuntu, terminal A:
sudo tcpdump -i br-lab -w ~/baseline.pcap &

# Ubuntu, terminal B — the client pays:
sudo ip netns exec client curl -s -X POST \
  "http://192.168.10.20:5000/checkout?format=json" \
  -d "cardholder=Nain Khan" -d "card_number=4111111111111111" \
  -d "amount=12.50" -d "currency=USD"
echo
sudo pkill tcpdump
```

Expect `"status":"APPROVED"`. Optional harness run (from Ubuntu, venv active):

```bash
python3 test_harness.py --phase baseline \
    --app-host 192.168.10.20 --gateway 192.168.10.20 --no-traceroute
```

**Say:** "Normal operation — the client's payment reaches the server and is approved. This
is my clean reference capture."

---

## Stage 3 — Phase 2: the attack (MITM interception)

Start the host-side detector in the client namespace (pin the server's real MAC):

```bash
# Ubuntu, terminal B  — replace <SERVER_MAC> with br-lab's ether from Stage 1:
sudo ip netns exec client python3 detection/arp_watch.py \
    --expect 192.168.10.20=<SERVER_MAC>
```

On Kali, capture what now flows through the attacker, then launch the poisoning:

```bash
# Kali, terminal 1 — capture the intercepted traffic:
sudo tcpdump -i eth0 -A 'tcp port 5000' | tee ~/mitm.txt

# Kali, terminal 2 — become the man in the middle:
sudo python3 arp_attack.py -i eth0 \
    --client 192.168.10.10 --gateway 192.168.10.20 --yes
```

Re-run the client's checkout (Ubuntu, terminal C):

```bash
sudo ip netns exec client curl -s -X POST \
  "http://192.168.10.20:5000/checkout?format=json" \
  -d "cardholder=Nain Khan" -d "card_number=4111111111111111" \
  -d "amount=99.99" -d "currency=USD"
```

**What the audience sees — the compromise:**
- Kali's `tcpdump` prints the POST body in **cleartext**: `card_number=4111111111111111`.
- `arp_watch.py` fires **`[ALERT] … PIN_MISMATCH / DUP_MAC`** with a timestamp (your detection moment).

**Say:** "The attacker told the client that the server's IP is at the attacker's MAC, so the
card data now passes through Kali in the clear. My host detector flags the duplicate MAC the
instant it happens."

Stop the attack with **Ctrl+C** on Kali (it restores the ARP caches). Keep `~/mitm.txt`.

---

## Stage 4 — Phase 3: harden + recover

### 4a. Dynamic ARP Inspection on the switch (defeats the spoof)

Each access port may only send ARP that matches its bound `(IP, MAC)`; everything else is
dropped. Fill in the three MACs from Stage 1.

```bash
# Ubuntu:
BR=br-lab
sudo ovs-ofctl add-flow $BR "priority=300,in_port=veth-cb,arp,arp_spa=192.168.10.10,arp_sha=<CLIENT_MAC>,actions=NORMAL"
sudo ovs-ofctl add-flow $BR "priority=300,in_port=LOCAL,arp,arp_spa=192.168.10.20,arp_sha=<SERVER_MAC>,actions=NORMAL"
sudo ovs-ofctl add-flow $BR "priority=300,in_port=enp0s8,arp,arp_spa=192.168.10.66,arp_sha=<ATTACKER_MAC>,actions=NORMAL"
sudo ovs-ofctl add-flow $BR "priority=290,arp,actions=drop"
sudo ovs-ofctl add-flow $BR "priority=0,actions=NORMAL"
sudo ovs-ofctl dump-flows $BR          # show the rules to the audience
```

Re-run the attack from Kali, then re-checkout from the client:

```bash
# Kali:
sudo python3 arp_attack.py -i eth0 --client 192.168.10.10 --gateway 192.168.10.20 --yes
```

Now the forged ARP (claiming `192.168.10.20` from the attacker's port) does **not** match the
`enp0s8` binding, so the `priority=290` rule drops it. The client's ARP entry for the server
stays correct and `arp_watch` stays quiet — **the MITM fails.**

**Say:** "With DAI on the switch, the attacker's forged ARP is dropped at the port. The client
never gets poisoned, so there is nothing to intercept."

### 4b. TLS on the server (defence in depth)

```bash
# Ubuntu — generate a lab cert and restart the app over HTTPS:
cd ~/PaymentGatewayCompromiseProject/demo_payment_app
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=gateway.lab.local" \
  -addext "subjectAltName=IP:192.168.10.20,DNS:gateway.lab.local"
cd ~/PaymentGatewayCompromiseProject
python3 demo_payment_app/app.py --host 192.168.10.20 --tls      # HTTPS on :5443
```

Client pays over validated TLS:

```bash
sudo ip netns exec client curl --cacert demo_payment_app/certs/cert.pem -s -X POST \
  "https://192.168.10.20:5443/checkout?format=json" \
  -d "cardholder=Nain Khan" -d "card_number=4111111111111111" \
  -d "amount=12.50" -d "currency=USD"
```

Even if an attacker sat in the path, the card data is now encrypted and certificate
validation breaks the MITM. Recovery check:

```bash
python3 test_harness.py --phase recovery \
    --app-host 192.168.10.20 --gateway 192.168.10.20 --no-traceroute \
    --tls-url https://192.168.10.20:5443 --cafile demo_payment_app/certs/cert.pem
```

**Say:** "Two independent fixes — DAI stops the poisoning at layer 2, and TLS protects the data
even if layer 2 ever failed. The clean transaction is restored."

---

## Evidence to keep (for the report)

- `~/baseline.pcap` — clean transaction
- `~/mitm.txt` (and a Wireshark screenshot) — card number in cleartext during the attack
- `arp_watch` ALERT line with timestamp → your incident log
- `results/test_log.md` — baseline + recovery PASS tables
- `ovs-ofctl dump-flows br-lab` output — the DAI rules
- The TLS checkout showing encrypted traffic

## Teardown / reset

```bash
# Ubuntu:
sudo ovs-ofctl del-flows br-lab        # remove hardening (back to vulnerable)
sudo ip netns del client
sudo ovs-vsctl del-br br-lab
```

---

## How this maps to the full designed topology

| Designed (in `configs/`) | This fast demo |
|---|---|
| Separate router, 2 OVS switches, 4 host VMs | 1 OVS bridge on Ubuntu, client namespace, Kali |
| Client VLAN 10 / Gateway VLAN 20 / Admin VLAN 30 | one flat `192.168.10.0/24` segment |
| DAI as generated `*.hardening.cfg` (ports eth1/eth2) | same DAI logic, hand-mapped to `veth-cb` / `enp0s8` |
| Inter-VLAN routing, OSPF, NAT | not needed to show the attack |

The generated configs remain the "production" design in the repo; this demo runs the same
**attack, detection, and DAI + TLS defence** on a laptop-friendly footprint. Be ready to say
exactly that if asked why the live demo is flatter than the diagram.
