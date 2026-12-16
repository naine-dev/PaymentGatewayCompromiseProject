# Demo Cheat-Sheet — Payment Gateway Compromise & Recovery

One flat switch, three players. Run top to bottom. **U** = Ubuntu console, **K** = Kali terminal.

```
        [ client ]        [ payment server ]        [ attacker ]
       192.168.10.10        192.168.10.20            192.168.10.66
        (namespace)      (Flask app on br-lab)         (Kali)
            \__________________ br-lab (OVS switch) __________________/
                         one flat, UNSEGMENTED VLAN  = the weakness
```

Known MAC: **attacker = 08:00:27:c3:fb:76** (Kali `eth0`). Client/server MACs are handled
automatically by the scripts — no typing.

---

### 0 · Per-boot setup  *(U)* — "I build the segment: an OVS switch, the payment server, and a client."
```bash
cd ~/PaymentGatewayCompromiseProject && git pull
sudo bash scripts/lab_up.sh          # OVS bridge + client namespace + server IP
```
Start the server in a 2nd console *(U)*:
```bash
source .venv/bin/activate
python3 demo_payment_app/app.py --host 192.168.10.20
```

### 1 · Baseline — "Normal operation: the three hosts reach each other and a payment is approved."
```bash
sudo ip netns exec client ping -c2 192.168.10.20     # U: client -> server
sudo ip netns exec client ping -c2 192.168.10.66     # U: client -> attacker
sudo bash scripts/lab_pay.sh                          # U: -> "status":"APPROVED"
```

### 2 · Attack — "The attacker ARP-poisons the path, so the card data flows through Kali in cleartext."
```bash
sudo tcpdump -i eth0 -A 'tcp port 5000' | tee ~/mitm.txt          # K tab1: capture
sudo python3 arp_attack.py -i eth0 \
     --client 192.168.10.10 --gateway 192.168.10.20 --yes         # K tab2: poison
sudo bash scripts/lab_pay.sh                                      # U: pay again
```
Show the compromise:
```bash
sudo ip netns exec client ip neigh | grep 192.168.10.20   # U: now shows ATTACKER mac 08:00:27:c3:fb:76
grep -a "card_number\|cardholder" ~/mitm.txt              # K: card number in cleartext
```

### 3 · Detect — "A host-side monitor flags the duplicate MAC the instant it happens."
```bash
sudo bash scripts/lab_watch.sh        # U (3rd console): prints [ALERT] DUP_MAC / PIN_MISMATCH
```

### 4 · Harden & Recover — "Dynamic ARP Inspection on the switch drops the forged ARP; the attack is powerless."
```bash
sudo bash scripts/lab_harden.sh       # U: applies DAI (IP+MAC per port) + flushes ARP
sudo bash scripts/lab_pay.sh          # U: still APPROVED
sudo ip netns exec client ip neigh | grep 192.168.10.20   # U: back to REAL server mac 08:00:27:d2:f3:1d
```
Leave the Kali attack running — the point is it keeps trying and fails; `arp_watch` stays silent.

### 5 · TLS closer *(optional)* — "A second layer: even if L2 failed, TLS + cert validation breaks the MITM."
```bash
# U: stop the app (Ctrl+C), then:
cd ~/PaymentGatewayCompromiseProject/demo_payment_app && mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=gateway.lab.local" -addext "subjectAltName=IP:192.168.10.20,DNS:gateway.lab.local"
cd ~/PaymentGatewayCompromiseProject && source .venv/bin/activate
python3 demo_payment_app/app.py --host 192.168.10.20 --tls      # HTTPS :5443
sudo TLS=1 bash scripts/lab_pay.sh                              # U: APPROVED over TLS, encrypted
```

---

### Evidence to capture (screenshots / files)
- `~/baseline.pcap` — clean transaction
- `~/mitm.txt` + the `card_number` grep — cleartext intercept
- `arp_watch` `[ALERT]` line (timestamp) — detection moment
- `ip neigh` **before** (attacker MAC) and **after** (real MAC) hardening — the recovery
- `sudo ovs-ofctl dump-flows br-lab` — the DAI rules
- `results/test_log.md` — pass/fail tables

### Reset
```bash
sudo bash scripts/lab_down.sh         # U: remove the segment
# K: Ctrl+C the attack (auto-restores ARP)
```

### If something breaks
- `client` missing / `veth-cb unknown` → you rebooted; re-run `sudo bash scripts/lab_up.sh`.
- Attack says "resolution failed" → DAI is active (good) or Kali lost its IP: `sudo ip addr add 192.168.10.66/24 dev eth0`.
- Interface name differs → `ip -br link`; pass `sudo LAB_NIC=xxxx bash scripts/lab_up.sh`.

### One-line summary for the panel
*"Client, server and attacker shared one unsegmented switch, so an ARP-spoofing attacker read
the payment in cleartext. I detected it by duplicate-MAC monitoring, then defeated it with
Dynamic ARP Inspection on the switch and TLS on the server — layer-2 and layer-7 defenses."*
