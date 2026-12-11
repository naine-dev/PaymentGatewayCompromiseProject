# Payment Gateway Compromise & Recovery
**CEN-223 · Computer Communication & Networks — Semester Project**
**Author:** Nain (solo) · **Submission deadline:** 14 December 2026

---

## 1. Aim

Build a small, properly segmented network, simulate a real ARP-spoofing / man-in-the-middle
compromise of a live payment transaction inside it, then detect the intrusion and recover a
clean transaction path. The deliverable must prove — with configs, packet captures, and a
pass/fail test log — that every step actually ran, not just that it was designed.

## 2. Scope

**In scope**
- An isolated lab network (GNS3 or EVE-NG), never touching any real network
- A self-built demo transaction (payment) app used as the attack's target
- A real ARP-spoofing / MITM attack against that app's traffic
- Detection via an IDS signature and a host-based Python ARP-watch script
- Hardening (DAI, DHCP snooping, port security, TLS) and a clean transaction replay

**Out of scope**
- Any real bank, card network, or production system
- Real cardholder or financial data
- Any attack technique used outside the closed lab

## 3. Network Architecture

```
Internet / ISP Edge
        |
   Core Router  (NAT · OSPF · inter-VLAN routing)
        |
  Layer 2 Switch (VLAN trunking · port security)
   /        |         \
VLAN 10   VLAN 20     VLAN 30
Client    Gateway/DMZ  Admin/Monitoring
```

| VLAN | Name | Subnet | Gateway | Purpose |
|---|---|---|---|---|
| 10 | Client | 192.168.10.0/24 | .1 | Staff & customer endpoints |
| 20 | Gateway/DMZ | 192.168.20.0/26 | .1 | Demo payment app + DB |
| 30 | Admin/Monitoring | 192.168.30.0/27 | .1 | IDS, syslog, management |
| 99 | Native/Trunk | 192.168.99.0/29 | .1 | Switch↔router trunk link only |

## 4. Procedure — Three Phases

**Phase 1 — Baseline Operation**
Build the segmented network; prove a transaction completes cleanly end to end (ping/traceroute
across VLANs, ARP resolves the real gateway MAC, the demo app confirms a POST).

**Phase 2 — Attack Simulation**
A Kali host on the Client VLAN sends forged ARP replies to the client and gateway, poisoning
both MAC tables. All client↔gateway traffic now transits the attacker first. Captured in
Wireshark as the "before" evidence.

**Phase 3 — Detection & Recovery**
Detect via (a) an IDS signature on mirrored switch traffic and (b) a Python script watching
the local ARP cache for duplicate IP→MAC bindings. Then harden with Dynamic ARP Inspection,
DHCP snooping, port security, and TLS/cert checks; re-run the transaction and confirm it
completes cleanly on the hardened network.

## 5. Deliverables

1. Working GNS3/EVE-NG topology with saved configs
2. Wireshark captures: baseline, attack, post-recovery
3. IDS alert log + ARP-watch script output
4. Pass/fail test table (one row per check, see §7)
5. Written report + presentation deck (already built — see note in §8)

## 6. Technology Stack

| Category | Tool | Notes |
|---|---|---|
| Network emulator | **GNS3** (+ GNS3 VM) or **EVE-NG Community** | Hosts the live topology |
| Virtualization | **VirtualBox** | Runs the GNS3 VM, Kali, Ubuntu hosts |
| Router/switch images | Cisco IOSv/IOU **if already available**, else **Open vSwitch + FRRouting** (free, no licensing) | See risk note below |
| Attacker host | **Kali Linux** (official GNS3 appliance) | Runs the ARP-spoof script |
| Client/Gateway/Admin hosts | **Ubuntu Server 22.04** (lightweight) | Runs the app, IDS, watch script |
| Packet capture | **Wireshark** (GUI) + **tshark** (CLI, scripted captures inside VMs) | Evidence for every phase |
| IDS | **Suricata** (7.x has native `arp` rule support) | Primary network-side detector |
| Attack scripting | **Python 3.11 + Scapy** | Student-authored ARP spoofer — better for the viva than a prebuilt tool |
| Detection scripting | **Python 3.11** (stdlib `socket`, `subprocess`, or Scapy) | ARP-watch script |
| Demo payment app | **Python 3.11 + Flask + SQLite** | The attack's target |
| Config generation | **Jinja2 + YAML** | Templated Cisco/FRR configs from one inventory file |
| Subnetting | Python's **`ipaddress`** (stdlib) | VLSM planner |
| TLS / recovery demo | **OpenSSL CLI** | Self-signed cert + pinning check in Flask |
| Version control | **Git + GitHub** | One repo for code, rules, configs, report |
| IDE | **VS Code** (Python extension, Remote-SSH) | Editing + running scripts inside the VMs |
| Diagramming (report only) | **Cisco Packet Tracer** | Static topology diagram for the write-up only |
| Report export | **Markdown + Pandoc** | → PDF/Word |

**Risk flag — read before installing anything:** GNS3/EVE-NG, VirtualBox, Kali, and router
images must run on **your own machine** with virtualization enabled. Claude Code's own
environment cannot run nested VMs or capture live network traffic. Claude Code's job is
everything below that's pure code — the Flask app, the Scapy attack script, the ARP-watch
detector, the Suricata rules, the Jinja2 config generator, and the test harness. You then
paste the generated configs into GNS3's device consoles yourself and run the scripts inside
the right VMs. If you don't already have Cisco IOSv/IOU images from earlier coursework, do
**not** spend time sourcing them now — use Open vSwitch + FRRouting instead; it's free,
installs in minutes, and is functionally equivalent for VLANs, inter-VLAN routing, and OSPF.

## 7. What Claude Code Should Build (in order)

1. `vlsm_planner.py` — generates the VLAN/subnet table above from host-count inputs
2. `configs/` — Jinja2 templates + `generate_configs.py` → `client_sw.cfg`, `core_router.cfg`,
   `gateway_sw.cfg` (paste into GNS3 console or FRR config)
3. `demo_payment_app/` — Flask + SQLite app exposing a `/checkout` POST endpoint, simulating a
   transaction confirmation
4. `arp_attack.py` — Scapy script run on the Kali VM: sends forged ARP replies to poison the
   client's and gateway's caches
5. `detection/arp_watch.py` — polls the local ARP table, flags duplicate IP→MAC bindings,
   logs with timestamps
6. `detection/suricata/custom.rules` — signature(s) for ARP-spoofing / duplicate-binding
   patterns
7. `test_harness.py` — runs the baseline checks (ping, traceroute, POST confirmation) and the
   post-recovery checks, and writes a pass/fail table to `results/test_log.md`
8. `results/` — captures, logs, and the test log land here as the project runs

## 8. Status

- Project topic, architecture, and three-phase plan: **decided**
- Slide deck for the class/instructor proposal presentation: **already built**
  (artifact: https://claude.ai/artifact/UwhAT76GfEZL4EeQi5x19A)
- Implementation: **not started** — this is the starting point for Claude Code
- Timeline: **3 days to submission (14 Dec)** — prioritize items 1–7 above in order; item 8
  (results) accumulates as you go
