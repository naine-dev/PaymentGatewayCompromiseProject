# Payment Gateway Compromise & Recovery

**CEN-223 · Computer Communication & Networks — Semester Project**
Author: Nain (solo) · Deadline: 14 Dec 2026

Build a segmented lab network, simulate an ARP-spoofing / MITM compromise of a live
payment transaction inside it, then detect the intrusion and recover a clean path —
proven with configs, packet captures, and a pass/fail test log.

> ⚠️ Everything here runs **only** inside a closed, isolated lab (GNS3/EVE-NG + VirtualBox).
> Nothing touches a real network, bank, or card data. The attack scripts are for the lab topology only.

---

## What runs where

| Part | Runs on | Notes |
|---|---|---|
| Flask app, Scapy attack, ARP-watch, Suricata rules, config generator, test harness | **This repo (your dev machine)** | Pure code — built and edited here |
| GNS3/EVE-NG topology, VirtualBox VMs, Kali, live packet capture | **Your own machine, outside this repo** | Paste generated configs into device consoles; run scripts inside the right VMs |

Claude Code's environment can't run nested VMs or capture live traffic, so this repo
is the code half. You wire up the topology and run the scripts inside the VMs yourself.

---

## Dev environment

Already installed on this machine: Python 3.13, Git, VS Code, winget.

### One-time setup

```powershell
# from the project root
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell blocks activation, allow it for the current user:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

VS Code picks up `.venv` automatically via `.vscode/settings.json`.

### External tools (installed on the VMs / host, not via pip)

Suricata, Wireshark/tshark, OpenSSL, GNS3, VirtualBox, Kali — see `PROJECT_CONTEXT.md` §6.

---

## Repository layout

```
.
├── vlsm_planner.py            # VLAN/subnet planner + validator (reads configs/inventory.yml)
├── configs/
│   ├── inventory.yml          # single-source network inventory (edit here)
│   ├── templates/             # Jinja2 templates: core_router / client_sw / gateway_sw
│   └── generate_configs.py    # inventory.yml + templates -> device .cfg files
├── demo_payment_app/          # Flask + SQLite; /checkout POST endpoint (the attack target)
│   └── templates/
├── arp_attack.py              # Scapy ARP spoofer — runs on the Kali VM
├── detection/
│   ├── arp_watch.py           # polls local ARP table, flags duplicate IP->MAC bindings
│   └── suricata/custom.rules  # ARP-spoofing / duplicate-binding signatures
├── test_harness.py            # baseline + post-recovery checks -> results/test_log.md
├── results/                   # captures, logs, test log (graded evidence)
│   └── captures/
└── docs/                      # notes, diagrams for the write-up
```

---

## Three phases (see `PROJECT_CONTEXT.md` §4)

1. **Baseline** — segmented network up, clean transaction end to end, captured as the reference.
2. **Attack** — Kali ARP-spoofs client↔gateway; MITM captured in Wireshark.
3. **Detection & recovery** — Suricata + ARP-watch flag it; harden with DAI, DHCP snooping,
   port security, TLS; replay the transaction clean on the hardened network.

## Build order (see `PROJECT_CONTEXT.md` §7)

`vlsm_planner.py` → `configs/` → `demo_payment_app/` → `arp_attack.py` →
`detection/arp_watch.py` → `detection/suricata/custom.rules` → `test_harness.py` → `results/`

Implementation starts after this scaffold.
