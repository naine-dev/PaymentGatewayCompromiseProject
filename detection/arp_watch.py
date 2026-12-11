#!/usr/bin/env python3
"""
detection/arp_watch.py -- host-based ARP anomaly detector (Phase 3, host side).

Polls the local ARP cache and raises a timestamped alert on the tell-tale signs of
ARP spoofing:

  * DUP_MAC       one MAC address is claimed by two or more IPs
                  (the attacker's MAC answering for both the client and the gateway)
  * PIN_MISMATCH  a pinned/trusted IP (e.g. the gateway) now resolves to a different MAC
  * MAC_CHANGED   an IP's MAC changed from what we saw on a previous poll

Alerts are printed and appended to results/arp_watch.log (detection timestamp -> RESOLVED
timestamp), which feeds the incident log. Pure standard library -- no root, no Scapy.

Cross-platform: Linux (/proc/net/arp), Windows (arp -a), macOS/BSD (arp -an).

Usage:
    python arp_watch.py                      # poll every 2s until Ctrl+C
    python arp_watch.py --once               # single scan; exit 1 if anomalies found
    python arp_watch.py --expect 192.168.10.1=aa:bb:cc:dd:ee:ff   # pin the gateway MAC
    python arp_watch.py --interval 1 --no-log
"""
from __future__ import annotations

import argparse
import platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_LOG = HERE.parent / "results" / "arp_watch.log"

MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
IGNORE_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
_BSD_RE = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# Normalisation / filtering                                                    #
# --------------------------------------------------------------------------- #
def _is_multicast_mac(mac: str) -> bool:
    try:
        return int(mac.split(":")[0], 16) & 1 == 1   # LSB of first octet set
    except ValueError:
        return False


def normalize_mac(raw: str) -> str | None:
    mac = raw.strip().lower().replace("-", ":")
    if MAC_RE.match(mac) and mac not in IGNORE_MACS and not _is_multicast_mac(mac):
        return mac
    return None


def watchable_ip(ip: str) -> bool:
    try:
        a = ip_address(ip)
    except ValueError:
        return False
    return (a.version == 4 and not a.is_multicast
            and not a.is_unspecified and not a.is_loopback
            and ip != "255.255.255.255")


# --------------------------------------------------------------------------- #
# Reading the ARP cache (cross-platform)                                       #
# --------------------------------------------------------------------------- #
def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        return ""


def _parse_proc_net_arp(text: str) -> list[dict]:
    out = []
    for line in text.splitlines()[1:]:          # skip header
        cols = line.split()
        if len(cols) >= 6 and cols[2] != "0x0":  # 0x0 flag == incomplete entry
            mac = normalize_mac(cols[3])
            if mac and watchable_ip(cols[0]):
                out.append({"ip": cols[0], "mac": mac, "device": cols[5]})
    return out


def _parse_windows(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and "." in parts[0] and parts[0][0].isdigit():
            mac = normalize_mac(parts[1])
            if mac and watchable_ip(parts[0]):
                out.append({"ip": parts[0], "mac": mac, "device": ""})
    return out


def _parse_bsd(text: str) -> list[dict]:
    out = []
    for ip, mac in _BSD_RE.findall(text):
        m = normalize_mac(mac)
        if m and watchable_ip(ip):
            out.append({"ip": ip, "mac": m, "device": ""})
    return out


def read_arp_table() -> list[dict]:
    system = platform.system()
    if system == "Windows":
        return _parse_windows(_run(["arp", "-a"]))
    if Path("/proc/net/arp").exists():
        try:
            return _parse_proc_net_arp(Path("/proc/net/arp").read_text(encoding="utf-8"))
        except OSError:
            pass
    return _parse_bsd(_run(["arp", "-an"]))


# --------------------------------------------------------------------------- #
# Detection                                                                    #
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Alert:
    kind: str
    message: str


def _ip_sort_key(ip: str):
    return tuple(int(p) for p in ip.split("."))


def detect(entries: list[dict], pins: dict[str, str], history: dict[str, str]) -> dict[tuple, Alert]:
    """Return {key: Alert}. `history` (ip->mac) is updated in place."""
    alerts: dict[tuple, Alert] = {}

    # 1) One MAC claimed by multiple IPs -> classic poisoning signature.
    by_mac: dict[str, set] = {}
    for e in entries:
        by_mac.setdefault(e["mac"], set()).add(e["ip"])
    for mac, ips in by_mac.items():
        if len(ips) >= 2:
            ip_list = ", ".join(sorted(ips, key=_ip_sort_key))
            alerts[("DUP", mac)] = Alert("DUP_MAC",
                                         f"MAC {mac} is claimed by {len(ips)} IPs: {ip_list}")

    current = {e["ip"]: e["mac"] for e in entries}

    # 2) Pinned/trusted IP resolving to the wrong MAC.
    for ip, expected in pins.items():
        actual = current.get(ip)
        if actual and actual != expected:
            alerts[("PIN", ip)] = Alert("PIN_MISMATCH",
                                        f"{ip} expected {expected} but ARP cache says {actual}")

    # 3) An IP's MAC changed since a previous poll.
    for ip, mac in current.items():
        prev = history.get(ip)
        if prev and prev != mac:
            alerts[("CHG", ip)] = Alert("MAC_CHANGED", f"{ip} MAC changed {prev} -> {mac}")

    history.update(current)
    return alerts


# --------------------------------------------------------------------------- #
# Logging + main loop                                                          #
# --------------------------------------------------------------------------- #
def _emit(line: str, logfile: Path | None) -> None:
    print(line)
    if logfile:
        with logfile.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def _parse_pins(values: list[str]) -> dict[str, str]:
    pins: dict[str, str] = {}
    for item in values or []:
        if "=" not in item:
            sys.exit(f"--expect must be IP=MAC, got: {item}")
        ip, _, mac = item.partition("=")
        nmac = normalize_mac(mac)
        if not watchable_ip(ip) or not nmac:
            sys.exit(f"--expect has an invalid IP or MAC: {item}")
        pins[ip] = nmac
    return pins


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Host-based ARP anomaly detector.")
    ap.add_argument("-t", "--interval", type=float, default=2.0,
                    help="seconds between polls (default 2.0)")
    ap.add_argument("--once", action="store_true",
                    help="scan once and exit (exit code 1 if anomalies found)")
    ap.add_argument("--expect", action="append", metavar="IP=MAC",
                    help="pin a trusted IP->MAC; repeatable")
    ap.add_argument("--log", type=Path, default=DEFAULT_LOG, help="alert log file")
    ap.add_argument("--no-log", action="store_true", help="do not write a log file")
    args = ap.parse_args(argv)

    pins = _parse_pins(args.expect)
    logfile = None if args.no_log else args.log
    if logfile:
        logfile.parent.mkdir(parents=True, exist_ok=True)

    _emit(f"{now_iso()} [*] arp-watch started "
          f"(host={platform.system()}, interval={args.interval}s, pins={len(pins)})", logfile)

    active: dict[tuple, Alert] = {}
    history: dict[str, str] = {}
    try:
        while True:
            entries = read_arp_table()
            alerts = detect(entries, pins, history)

            for key, a in alerts.items():
                if key not in active:
                    _emit(f"{now_iso()} [ALERT] {a.kind}: {a.message}", logfile)
            for key, a in active.items():
                if key not in alerts:
                    _emit(f"{now_iso()} [RESOLVED] {a.kind}: {a.message}", logfile)
            active = alerts

            if args.once:
                if not alerts:
                    _emit(f"{now_iso()} [OK] no ARP anomalies ({len(entries)} entries scanned)",
                          logfile)
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        _emit(f"{now_iso()} [*] arp-watch stopped", logfile)

    return 1 if active else 0


if __name__ == "__main__":
    raise SystemExit(main())
