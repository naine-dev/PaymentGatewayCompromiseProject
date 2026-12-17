# Payment Gateway Compromise & Recovery — Project Report

**Course:** CEN-223 — Computer & Communication Networks (CCN) Lab
**Author:** Nain
**Repository:** https://github.com/naine-dev/PaymentGatewayCompromiseProject
**Deliverables:** source code · device configs · runbooks · automation scripts · slide deck ([docs/slides.html](slides.html))

> **Scope & ethics.** Everything in this report was performed inside an isolated, self-contained lab (two VirtualBox VMs on one host, on a private internal network). No real payment system, bank, or production network was touched. All card numbers are the published non-working test values (e.g. `4111 1111 1111 1111`). The attack tooling carries authorization banners and a confirmation gate and exists only to demonstrate — and then defeat — the attack.

---

## 1. Abstract

A mid-size e-commerce platform processes customer payments through a gateway server on its internal network. When that network is **flat and unmonitored**, an attacker on the same segment can insert themselves between the shopper and the gateway using **ARP cache poisoning**, read the card data in transit, and remain invisible to both ends.

This project reproduces that attack end-to-end and then hardens the network so the identical attack fails. It follows a four-stage arc — **Baseline → Attack → Detect → Recover** — and demonstrates **defense in depth**: a Layer-2 control (Dynamic ARP Inspection) that stops the poisoning, and a Layer-7 control (TLS) that protects the data even if Layer 2 is ever bypassed.

This report is written to be read alongside the slide deck: each report section maps to a slide, and each concept is stated **with the reasoning for why it is there**, so the design can be examined and questioned rather than just observed.

---

## 2. Introduction & Problem Statement

**The problem.** Payment traffic is only as safe as the network it crosses. Two weaknesses combine to create the vulnerability:

1. **A flat (unsegmented) network.** The shopper's host, the payment gateway, and — critically — an attacker all sit in one Layer-2 broadcast domain. There is no VLAN boundary or filtering between "a customer PC" and "the machine that handles card data."
2. **Unauthenticated ARP.** The Address Resolution Protocol maps an IP address to a MAC address, and a host will believe **any** ARP reply it receives, even one it never asked for. There is no signature, no sender verification, nothing.

Put those together and an attacker can quietly tell the client *"the gateway lives at my MAC address"* and tell the gateway *"the client lives at my MAC address."* Both believe it. All traffic now flows through the attacker first — a classic **man-in-the-middle (MITM)**.

**Why it matters.** If the payment session is plain HTTP, the attacker reads the card number, expiry, and amount in cleartext. Even with HTTPS, a careless client that ignores certificate warnings can be **SSL-stripped**. The fix is not one magic setting; it is a layered design.

**What this project shows.** That the attack is real and easy on a flat network, that it is **detectable** with simple tooling, and that standard switch and transport controls **neutralize** it.

---

## 3. Architecture, Roles & Jobs
*(Slide 2 — presented first, because every later decision follows from the topology.)*

The lab collapses the designed enterprise topology (Client VLAN / Gateway-DMZ VLAN / Admin VLAN / core router) into a **minimal but faithful** two-VM build that still exercises the same Layer-2 attack and the same Layer-2 defense. This was a deliberate trade-off for a hardware-constrained laptop; Section 10 maps it back to the full design.

**The segment:** one flat IPv4 network, `192.168.10.0/24`, implemented as an **Open vSwitch** bridge (`br-lab`) on the Ubuntu VM.

| Host | IP | MAC (from the live demo) | Role / Job |
|---|---|---|---|
| **Client** | `192.168.10.10` | `a6:44:bf:15:55:39` * | The shopper — posts the checkout form to the gateway. Implemented as a Linux **network namespace** on the Ubuntu VM, so it is a genuinely separate L2 host. |
| **Payment Gateway** | `192.168.10.20` | `08:00:27:d2:f3:1d` | Flask + SQLite service — validates the card (Luhn), approves/declines, stores a masked record. |
| **Attacker** | `192.168.10.66` | `08:00:27:c3:fb:76` | Kali Linux VM — runs the Scapy ARP spoofer to become the man in the middle. |
| **Switch** | `br-lab` | — | Open vSwitch (Layer 2). Forwards normally in Phase 1–2; **enforces ARP inspection** in Phase 3. |

> \* The client is a veth interface created fresh each time the lab is built, so its MAC is randomised per run — the hardening script reads it **live** rather than hard-coding it (see Section 5).

**Reasoning for the key choices:**
- **Why a namespace for the client?** A third real VM would exceed the host's RAM. A network namespace + veth pair gives a true, independently-addressed L2 endpoint on an existing VM — the switch cannot tell it apart from a separate machine, which is exactly what the attack needs.
- **Why Open vSwitch instead of a Cisco switch?** No Cisco IOS images were available, and OVS is free and software-defined. More importantly, OVS lets us implement Dynamic ARP Inspection as explicit **OpenFlow rules**, which makes the defense *visible and explainable* rather than a black-box feature toggle.
- **Why keep it flat?** The flat segment *is* the vulnerability under study. Segmenting it away in Phase 1 would remove the very thing we set out to attack.

---

## 4. Protocols & Tools — and Why
*(Slide 3.)*

### 4.1 Protocols

- **ARP (Layer 2, RFC 826).** Resolves IP → MAC on a local segment. It is stateless and trust-on-first-use: a host caches whatever reply arrives, including unsolicited ("gratuitous") ones. **This lack of authentication is the entire attack surface** — there is nothing to forge *around*, because there is nothing verifying the sender.
- **HTTP vs TLS (Layer 7).** The gateway runs plain **HTTP** in Phase 1–2 **on purpose**, so the intercepted packet capture visibly contains the card data — that is the evidence. **TLS** (Phase 3, optional) then encrypts the payload and lets the client verify the server's certificate, so even a successful MITM sees only ciphertext.
- **IP forwarding.** The attacker enables kernel IP forwarding so that intercepted packets are *relayed* to their real destination. This is what makes it a **transparent** MITM (the transaction still completes) instead of a denial of service (traffic black-holed).

### 4.2 Tools

| Tool | Why it was chosen |
|---|---|
| **Open vSwitch + OpenFlow** | Software L2 switch; OpenFlow rules let us express Dynamic ARP Inspection as readable per-port `(IP, MAC)` bindings. |
| **Scapy** (Python) | Crafts and sends the forged ARP replies in `arp_attack.py` — full control of every field, with no external attack framework. |
| **Flask + SQLite** | A minimal, readable payment gateway; stores **only a masked PAN (last 4)** — never the full card or CVV — so the lab never holds sensitive data at rest. |
| **arp_watch.py** (custom) | Host-based detector: polls the ARP cache and alerts when one MAC claims two IPs, or a pinned IP's MAC changes. |
| **Suricata** (rules provided) | Network-based detector on mirrored traffic — the defense-in-depth counterpart to the host detector. |
| **Wireshark / tcpdump** | Capture the three evidence pcaps (baseline, attack, recovery). |

**Reasoning for the stack as a whole:** every tool is free, scriptable, and runs on a laptop, yet each one **maps onto a real enterprise control** — OVS DAI ↔ Cisco Dynamic ARP Inspection, `arp_watch` ↔ an IDS/EDR ARP monitor, Flask-over-TLS ↔ a real gateway's HTTPS. The lab is small; the concepts are production-grade.

---

## 5. Implementation — The Automation Scripts
*(Slide 4.)*

The demo is driven by five small scripts (in [`scripts/`](../scripts)) so it is **reproducible** and survives a VM reboot without any hand-typed addresses.

| Script | What it does |
|---|---|
| [`lab_up.sh`](../scripts/lab_up.sh) | Builds the segment: creates the OVS bridge, the `client` namespace, the veth link, and assigns the IP addresses. Prints the live SERVER/CLIENT MACs. |
| [`lab_pay.sh`](../scripts/lab_pay.sh) | The client posts a test checkout to the gateway — used for the baseline **and** as the recovery proof. `TLS=1` switches it to HTTPS. |
| [`lab_watch.sh`](../scripts/lab_watch.sh) | Runs the `arp_watch` detector from inside the client namespace, pinned to the real server MAC. |
| [`lab_harden.sh`](../scripts/lab_harden.sh) | Applies the five OpenFlow DAI rules and flushes stale ARP caches. |
| [`lab_down.sh`](../scripts/lab_down.sh) | Tears the whole segment down. |

**Reasoning — why scripts, not typed commands:** an early run failed because a MAC was mistyped and a stale flow referenced the wrong subnet. The scripts **read every MAC live from the interface** (`/sys/class/net/.../address`), so there is nothing to mistype, and the entire lab rebuilds with one command after a reboot — which matters for a live, time-boxed presentation.

### 5.1 The DAI rule set (the heart of the defense)

`lab_harden.sh` installs five OpenFlow rules on `br-lab`, in priority order:

```
priority=300  in_port=veth-cb  arp  arp_spa=192.168.10.10  arp_sha=<client MAC>  -> NORMAL
priority=300  in_port=LOCAL    arp  arp_spa=192.168.10.20  arp_sha=<server MAC>  -> NORMAL
priority=300  in_port=enp0s8   arp  arp_spa=192.168.10.66  arp_sha=<attacker MAC> -> NORMAL
priority=290  arp                                                               -> DROP
priority=0                                                                      -> NORMAL
```

**How to read it:** each port may send ARP **only** for its own bound `(IP, MAC)` pair (priority 300). Any other ARP falls through to **priority 290 and is dropped**. Non-ARP traffic is switched normally (priority 0).

**Why the `LOCAL` rule matters (a real bug we hit):** the gateway lives on the bridge itself, so its own ARP enters through the special `LOCAL` port, not a physical port. The first version of the rules omitted `LOCAL`, so the switch dropped the **server's own** ARP and legitimate payments hung. Adding the `in_port=LOCAL` binding fixed it — a good illustration of why DAI must account for *every* legitimate source, or it becomes a self-inflicted outage.

---

## 6. Phase 1 — Baseline (Normal Operation)
*(Slide 5.)*

**Goal:** establish and capture the trusted state we will attack and then restore.

**Steps:** build the segment (`lab_up.sh`), start the gateway (`app.py --host 192.168.10.20`), start a capture, and send a payment (`lab_pay.sh`).

**Observed result:** the client → gateway transaction returned **`APPROVED` (Visa ****1111)**, and the exchange was saved to `baseline.pcap`. Connectivity between client, gateway, and attacker was confirmed with `ping` first.

**Reasoning:** we deliberately run plain HTTP here so the later intercept is legible. The baseline pcap is the scientific **control** — it is what a clean transaction looks like on the wire, so the attack capture can be compared against it.

---

## 7. Phase 2 — The Compromise (ARP-Spoofing MITM)
*(Slide 6.)*

**The attack:** `arp_attack.py` (Scapy) sends forged ARP replies both ways — the client learns *"gateway = attacker's MAC"*, the gateway learns *"client = attacker's MAC"*. With IP forwarding on, the attacker **transparently relays** the traffic, so neither side notices.

**Observed results (from the live run):**
- On Kali, `tcpdump` showed the checkout **POST body in cleartext**, including the card number — the interception is proven.
- The client's ARP cache showed `192.168.10.20 → 08:00:27:c3:fb:76` (the **attacker's** MAC, not the server's) — the poisoning is confirmed, directly, in the neighbour table.
- The `arp_watch` detector fired **`DUP_MAC`** and **`PIN_MISMATCH`** alerts with timestamps — one MAC was now claiming both `.20` and `.66`.

**Reasoning — why the detection signature works:** on a healthy segment every IP maps to exactly one MAC. The *defining* artefact of ARP poisoning is **one MAC claiming two IPs** (the attacker now "is" both the gateway and itself). The detector keys on exactly that invariant, which is why it is both simple and reliable — and why it produces the **timestamped detection moment** needed for an incident log.

---

## 8. Phase 3 — Detect & Recover
*(Slide 7.)*

**The recovery:** apply Dynamic ARP Inspection (`lab_harden.sh`) — **while the attack is still running** — then re-send the payment.

**Why DAI defeats it:** the attacker's forged reply claims `arp_spa=192.168.10.20` (the gateway's IP) but arrives on the attacker's own port, which is bound only to `192.168.10.66`. The priority-300 rule does not match, so the packet falls to **priority 290 and is dropped at the switch**. The lie never reaches the victims.

**Observed results (from the live run):**
- The client's ARP cache **flipped back** to the real server MAC `08:00:27:d2:f3:1d` — *even though the attack was still active*.
- The checkout returned **`APPROVED`** again.
- `arp_watch` stayed **silent** — no `DUP_MAC`.

**Layer-7 backstop (optional TLS):** running the gateway with `--tls` and paying over HTTPS means that even if an attacker ever did get in the path, the card data is encrypted and the server's certificate is validated — SSL-stripping fails. **This is the defense-in-depth point:** L2 stops the poisoning, L7 protects the data.

---

## 9. Results & Evidence
*(Slide 8.)*

| Phase | Claim | Evidence |
|---|---|---|
| 1 — Baseline | Normal checkout works | `APPROVED` receipt · `baseline.pcap` |
| 2 — Attack | Card data intercepted; client poisoned | Kali `tcpdump` cleartext · `ip neigh` shows attacker MAC · `arp_watch` `DUP_MAC`/`PIN_MISMATCH` |
| 3 — Recover | Identical attack blocked; service intact | `ovs-ofctl dump-flows` · `ip neigh` back to real MAC · `APPROVED` · detector silent |

**Headline:** the *same* attack that succeeded in Phase 2 was **powerless** in Phase 3, with no change to the attacker — only the switch changed. That isolates the fix to the Layer-2 control and proves it.

---

## 10. Mapping to the Real World & Defense in Depth

| In this lab | In a production network |
|---|---|
| OVS OpenFlow `(IP,MAC)` port bindings | **Dynamic ARP Inspection** on managed switches |
| (binding source of truth) | **DHCP snooping** building the trusted binding table |
| one bound MAC per access port | **Port security** (sticky MAC, violation shutdown) |
| flat `/24` under attack | **VLAN segmentation** isolating the gateway/DMZ |
| `arp_watch.py` + Suricata rules | **IDS/IPS + EDR** ARP-anomaly monitoring |
| Flask `--tls` | **Enforced HTTPS / certificate pinning** at the gateway |

**The lesson:** no single control is sufficient. Segmentation shrinks who can even attempt the attack; DAI/DHCP-snooping stop the poisoning; monitoring makes it visible; TLS protects the payload as a last line. Security is **layered**, and the project demonstrates two of those layers working together.

---

## 11. Limitations & Honest Scope

- **Two VMs, not the full topology.** Hardware limits led to collapsing the Client/Gateway/Admin VLANs and the core router into one flat segment with a namespace client. The **Layer-2 attack and defense are identical**; what is *not* exercised here is inter-VLAN routing, NAT/PAT, and the physical separation — those remain in the design docs ([docs/RUNBOOK.md](RUNBOOK.md)) and the generated device configs.
- **DAI via OpenFlow, not native DHCP snooping.** The binding table is static (declared per port) rather than learned from DHCP. This is functionally equivalent for the demo but would, in production, be fed by DHCP snooping.
- **Interception demonstrated; active tampering not.** The attacker reads the traffic; rewriting a payment in flight (e.g. changing the amount) would need packet-queue rewriting and was left as a noted extension, not a deliverable.

Stating these plainly is deliberate — knowing the boundary of what was proven is part of the result.

---

## 12. Conclusion

The project delivers the complete arc the problem statement asked for: a **baseline** clean transaction, a **working interception** of unencrypted payment data via ARP poisoning on a flat network, **detection** of that attack from its defining signature, and a **recovery** in which the identical attack is dropped at the switch while service continues — backed by an optional TLS layer. The root cause (flat network + unauthenticated ARP) and its layered remedy (segmentation, DAI, monitoring, TLS) are demonstrated rather than merely described.

---

## 13. Discussion Questions (for the viva)

Offered to invite exactly the kind of questioning the course encourages — each has a short answer in the project:

1. **Why does ARP have no authentication, and what modern mechanisms try to fix it?** (Historical simplicity; mitigations: DAI, DHCP snooping, static ARP, 802.1X.)
2. **What is the difference between a transparent MITM and an ARP-based DoS?** (IP forwarding on vs off — relay vs black-hole.)
3. **Why run HTTP in Phase 1 instead of HTTPS?** (To make the interception visible as evidence; HTTPS is the Phase-3 fix.)
4. **Why did the first DAI attempt break legitimate traffic, and what fixed it?** (Missing `in_port=LOCAL` binding for the gateway's own ARP.)
5. **If the attacker spoofed both the right IP *and* a bound MAC, would DAI still stop them?** (Port binding — the forged `(IP,MAC)` still arrives on the wrong port, so it is dropped; this is why DAI binds per *port*, not just globally.)
6. **How would this change on a segmented (VLAN) network?** (The attacker would need to be inside the gateway's VLAN at all — segmentation shrinks the attack surface before DAI is even needed.)
7. **Why store only the masked PAN?** (Minimise sensitive data at rest; even a compromised DB leaks nothing usable.)

---

## 14. Appendix — Quick Command Reference

Full step-by-step walkthroughs: [docs/CHEATSHEET.md](CHEATSHEET.md) and [docs/DEMO_VBOX.md](DEMO_VBOX.md).

```bash
# Ubuntu — build + baseline
sudo bash scripts/lab_up.sh
source .venv/bin/activate && python3 demo_payment_app/app.py --host 192.168.10.20   # (own console)
sudo bash scripts/lab_pay.sh            # -> APPROVED  (Phase 1)

# Ubuntu — detector  |  Kali — attack
sudo bash scripts/lab_watch.sh                                                        # Ubuntu
sudo python3 arp_attack.py -i eth0 --client 192.168.10.10 --gateway 192.168.10.20 --yes   # Kali (Phase 2)

# Ubuntu — harden + prove recovery (leave the attack running)
sudo bash scripts/lab_harden.sh
sudo bash scripts/lab_pay.sh            # -> APPROVED, cache shows the real server MAC (Phase 3)

# teardown
sudo bash scripts/lab_down.sh
```

**Repository:** https://github.com/naine-dev/PaymentGatewayCompromiseProject — code, configs, runbooks, scripts, and the slide deck are all there to explore.
