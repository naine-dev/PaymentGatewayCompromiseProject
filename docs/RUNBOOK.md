# Lab Runbook — Payment Gateway Compromise & Recovery

Copy-paste, in order. This drives the three phases end to end and tells you exactly which
command runs on which VM and where each piece of evidence goes. Pair it with
`PROJECT_CONTEXT.md` (§4 phases, §5 deliverables).

> Everything runs inside the **isolated GNS3/EVE-NG topology** — never a real network.

---

## 0. Prerequisites

- GNS3 (+ GNS3 VM) and VirtualBox running, virtualization enabled in BIOS.
- VMs: **core_router** (FRR), **client_sw** + **gateway_sw** (Open vSwitch), **client**
  (Ubuntu), **gateway** (Ubuntu, runs the app), **attacker** (Kali), **ids** (Ubuntu, Suricata).
- This repo available on the Linux hosts (git clone, shared folder, or scp) with the venv
  dependencies installed where Python scripts run (`pip install -r requirements.txt`).

### Addressing (from `configs/inventory.yml`)

| Host | VLAN | IP | Default gateway |
|---|---|---|---|
| client | 10 | 192.168.10.10 | 192.168.10.1 |
| attacker (Kali) | 10 | 192.168.10.66 | 192.168.10.1 |
| gateway (payment app) | 20 | 192.168.20.10 | 192.168.20.1 |
| ids (Suricata) | 30 | 192.168.30.10 | 192.168.30.1 |
| router sub-ifs | 10/20/30 | .1 of each | — |

> Hosts on the **same VLAN share one subnet**. The client and attacker are both on VLAN 10,
> so both must be `192.168.10.x`. The `access_ports:` `ip`/`mac` in the inventory must equal
> each VM's **real** VLAN IP and NIC MAC — those feed Dynamic ARP Inspection in Phase 3.

Interface names (`eth0…`) depend on how GNS3 orders each node's adapters — confirm with
`ip link` on each VM and adjust the inventory `port:` values if they differ.

---

## 1. Bring up the infrastructure

**On core_router (FRR VM):**
```bash
sudo bash core_router.setup.sh          # VLAN sub-ifs, IP forwarding, NAT
sudo vtysh -f core_router.cfg           # routing + OSPF
sudo vtysh -c "show ip route"           # sanity: connected VLAN subnets present
```

**On client_sw, then gateway_sw (OVS VMs):**
```bash
sudo bash client_sw.cfg                 # (gateway_sw: sudo bash gateway_sw.cfg)
sudo ovs-vsctl show                     # sanity: bridge, ports, VLAN tags
```

**On each host (client / gateway / attacker / ids):** set the static IP + gateway from the
table above (netplan, `nmcli`, or `ip addr add` + `ip route add default via …`), then:
```bash
ping -c1 192.168.10.1                   # own gateway
ping -c1 192.168.20.10                  # cross-VLAN to the payment host (tests routing)
```

**Collect the real MACs for Phase 3** (do this once the hosts are up):
```bash
ip link show eth0                       # read the HWaddr of each host's VLAN NIC
```
Put each host's real IP + MAC into the matching `access_ports:` entry in
`configs/inventory.yml` (MACs **colon-separated, lowercase**: `a8:6b:ad:3b:46:4d`), then
regenerate: `python configs/generate_configs.py`.

---

## 2. Phase 1 — Baseline (clean transaction)

**On gateway:** start the app (plain HTTP, so Phase 2 can show cleartext):
```bash
cd demo_payment_app && python3 app.py            # http://192.168.20.10:5000
```

**On client:** start a capture, then make a payment:
```bash
sudo tcpdump -i eth0 -w baseline.pcap &          # or Wireshark on eth0
curl -s http://192.168.20.10:5000/health
# browser: http://192.168.20.10:5000  -> pay with test card 4111 1111 1111 1111
sudo pkill tcpdump
```

**On client (or any host):** run the baseline checks:
```bash
python3 test_harness.py --phase baseline \
    --gateway 192.168.10.1 --app-host 192.168.20.10
```
→ writes `results/test_log.md` (expect all PASS). Save `baseline.pcap` to `results/captures/`.

---

## 3. Phase 2 — Attack (ARP spoofing / MITM)

**On ids:** start both detectors.
```bash
# host-based (pin the gateway's REAL mac, seen in arp -n):
python3 detection/arp_watch.py --expect 192.168.10.1=<real-gw-mac>
# network-based (second shell), on the SPAN/mirror interface:
sudo suricata -i eth0 -S detection/suricata/custom.rules -l /var/log/suricata
```

**On client:** start the "during attack" capture:
```bash
sudo tcpdump -i eth0 -w attack.pcap &
```

**On attacker (Kali):** launch the MITM (dry-run first to confirm targets):
```bash
sudo python3 arp_attack.py --interface eth0 --dry-run
sudo python3 arp_attack.py --interface eth0
# in another Kali shell, capture what now transits the attacker:
sudo tcpdump -i eth0 -w mitm.pcap 'host 192.168.20.10'
```

**On client:** make another payment (browser or curl). Now observe the compromise:
- `arp_watch.py` prints **`[ALERT] DUP_MAC …`** — note the timestamp (detection moment).
- Suricata **ARP storm** alert in `/var/log/suricata/fast.log`.
- Open `mitm.pcap` in Wireshark → the `POST /checkout` body shows the **cleartext card data**.

Stop the capture (`pkill tcpdump`), save `attack.pcap` + `mitm.pcap` to `results/captures/`,
and copy `results/arp_watch.log` + Suricata `fast.log`/`eve.json` as evidence. Then stop the
attack on Kali with **Ctrl+C** (it restores the ARP caches).

---

## 4. Phase 3 — Detection, hardening, recovery

Detection is already shown (the `arp_watch` + Suricata timestamps = your incident log).

**Harden the switches** — first make sure the inventory `access_ports` IP/MAC bindings are the
real values (step 1) and you regenerated, then on client_sw and gateway_sw:
```bash
sudo bash client_sw.hardening.cfg        # (gateway_sw: sudo bash gateway_sw.hardening.cfg)
sudo ovs-ofctl dump-flows br-client      # sanity: DAI/port-security flows present
```

**Re-run the attack** from Kali — it should now fail:
```bash
sudo python3 arp_attack.py --interface eth0
```
On the client, `arp -n` still shows the **real** gateway MAC, and `arp_watch.py` stays clean —
the DAI rule (priority 290) dropped the forged ARP.

**Enforce TLS** (defeats any residual MITM via certificate validation). On gateway:
```bash
cd demo_payment_app
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=gateway.lab.local" \
  -addext "subjectAltName=IP:192.168.20.10,DNS:gateway.lab.local"
python3 app.py --tls                      # https://192.168.20.10:5443
```

**On client:** capture + validate the recovered path:
```bash
sudo tcpdump -i eth0 -w recovery.pcap &
python3 test_harness.py --phase recovery \
    --tls-url https://192.168.20.10:5443 \
    --cafile demo_payment_app/certs/cert.pem \
    --expect 192.168.10.1=<real-gw-mac>
sudo pkill tcpdump
```
→ `results/test_log.md` recovery rows PASS; `recovery.pcap` shows the TLS handshake (no cleartext
card data). Save it to `results/captures/`.

---

## 5. Evidence checklist (maps to PROJECT_CONTEXT §5)

- [ ] `results/captures/baseline.pcap` — clean transaction
- [ ] `results/captures/attack.pcap` + `mitm.pcap` — cleartext card data intercepted
- [ ] `results/captures/recovery.pcap` — TLS, no cleartext
- [ ] `results/arp_watch.log` — DUP_MAC alert with timestamp
- [ ] Suricata `fast.log` / `eve.json` — ARP storm alert
- [ ] `results/test_log.md` — baseline + recovery pass/fail tables
- [ ] `results/subnet_plan.md` — VLSM table
- [ ] Incident log (below)

### Incident log template

| Time (UTC) | Event | Source | Action |
|---|---|---|---|
| … | ARP spoofing detected (DUP_MAC) | arp_watch.py | investigation started |
| … | ARP storm alert | Suricata | corroborated |
| … | DAI + port security applied | client_sw/gateway_sw | attack mitigated |
| … | TLS enforced, transaction replayed | gateway | clean — service restored |

---

## 6. Reset (between runs / teardown)

```bash
sudo ovs-ofctl del-flows br-client       # remove hardening, back to baseline switching
sudo ovs-ofctl del-flows br-gw
# on Kali, Ctrl+C the attack if still running (auto-restores ARP caches)
```
