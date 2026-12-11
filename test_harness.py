#!/usr/bin/env python3
"""
test_harness.py -- baseline, post-recovery (and optional attack) checks for the lab.

Runs one check per row and writes a pass/fail table to results/test_log.md (plus console
output). Ties the project together: it reuses detection/arp_watch.py for the ARP-cache
checks and POSTs to the live demo_payment_app for the transaction checks.

Phases
------
  baseline   Phase 1: gateway + payment host reachable, inter-VLAN path, app healthy,
             a clean transaction confirms, ARP cache clean.
  recovery   Phase 3: ARP still clean after hardening, app reachable over HTTPS with a
             validated certificate, a transaction confirms over TLS.
  attack     Phase 2 (optional): confirms detection -- i.e. an ARP anomaly IS present.
  all        baseline + recovery.

Usage
-----
  python test_harness.py --phase baseline
  python test_harness.py --phase baseline --local          # target 127.0.0.1 (dev box)
  python test_harness.py --phase recovery --tls-url https://192.168.20.10:5443 \
                         --cafile demo_payment_app/certs/cert.pem
  python test_harness.py --phase all --gateway 192.168.10.1 --app-host 192.168.20.10
  python test_harness.py --phase attack --expect 192.168.10.1=aa:bb:cc:dd:ee:ff
"""
from __future__ import annotations

import argparse
import platform
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
except ImportError:
    requests = None

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
sys.path.insert(0, str(HERE / "detection"))
try:
    import arp_watch
except Exception:   # noqa: BLE001
    arp_watch = None


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# Individual checks: each returns (ok: bool, detail: str)                      #
# --------------------------------------------------------------------------- #
def ping(host: str, timeout_ms: int = 1500) -> tuple[bool, str]:
    if platform.system() == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), host]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_ms / 1000 + 5)
        return r.returncode == 0, (f"reply from {host}" if r.returncode == 0
                                   else f"no reply from {host}")
    except Exception as e:   # noqa: BLE001
        return False, f"ping error: {e}"


def traceroute(host: str, max_hops: int = 8) -> tuple[bool, str]:
    if platform.system() == "Windows":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", host]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", host]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        reached = host in r.stdout
        hops = sum(1 for ln in r.stdout.splitlines() if ln.strip() and ln.strip()[0].isdigit())
        return reached, f"{hops} hop(s), target {'reached' if reached else 'not seen'}"
    except Exception as e:   # noqa: BLE001
        return False, f"traceroute error: {e}"


def http_health(base: str, verify=True) -> tuple[bool, str]:
    if requests is None:
        return False, "requests not installed"
    try:
        r = requests.get(base + "/health", timeout=4, verify=verify)
        j = r.json()
        return (r.status_code == 200 and j.get("status") == "ok"), \
               f"GET /health -> {r.status_code} {j.get('status')}"
    except Exception as e:   # noqa: BLE001
        return False, f"GET /health error: {e}"


def http_checkout(base: str, verify=True) -> tuple[bool, str]:
    if requests is None:
        return False, "requests not installed"
    try:
        r = requests.post(base + "/checkout?format=json",
                          data={"cardholder": "Harness Test", "card_number": "4111111111111111",
                                "amount": "25.00", "currency": "USD"},
                          timeout=6, verify=verify)
        j = r.json()
        ok = r.status_code == 200 and j.get("status") == "APPROVED" and bool(j.get("txn_id"))
        return ok, f"POST /checkout -> {r.status_code} {j.get('status')} {j.get('txn_id', '')}"
    except Exception as e:   # noqa: BLE001
        return False, f"POST /checkout error: {e}"


def arp_state(pins: dict) -> tuple[bool, str, list]:
    """Return (clean, detail, anomaly_messages)."""
    if arp_watch is None:
        return False, "arp_watch import failed", []
    entries = arp_watch.read_arp_table()
    alerts = arp_watch.detect(entries, pins or {}, {})
    anomalies = [a.message for k, a in alerts.items() if k[0] in ("DUP", "PIN")]
    clean = not anomalies
    detail = f"{len(entries)} ARP entries, {len(anomalies)} anomaly(ies)"
    if anomalies:
        detail += ": " + "; ".join(anomalies)
    return clean, detail, anomalies


def arp_clean(pins: dict) -> tuple[bool, str]:
    clean, detail, _ = arp_state(pins)
    return clean, detail


def arp_anomaly_present(pins: dict) -> tuple[bool, str]:
    clean, detail, _ = arp_state(pins)
    return (not clean), ("ARP anomaly detected -- " + detail if not clean
                         else "no ARP anomaly seen (is the attack running?) -- " + detail)


# --------------------------------------------------------------------------- #
# Config + check assembly                                                      #
# --------------------------------------------------------------------------- #
@dataclass
class Config:
    gateway: str
    app_host: str
    app_url: str
    tls_url: str
    cafile: str | None
    pins: dict
    do_traceroute: bool


def build_checks(phase: str, cfg: Config) -> list[tuple]:
    verify_tls = cfg.cafile if cfg.cafile else False
    checks: list[tuple] = []

    if phase in ("baseline", "all"):
        checks += [
            ("baseline", "gateway reachable (ping)", lambda: ping(cfg.gateway)),
            ("baseline", "payment host reachable (ping)", lambda: ping(cfg.app_host)),
        ]
        if cfg.do_traceroute:
            checks.append(("baseline", "inter-VLAN path (traceroute)",
                           lambda: traceroute(cfg.app_host)))
        checks += [
            ("baseline", "app healthy (GET /health)", lambda: http_health(cfg.app_url)),
            ("baseline", "clean transaction (POST /checkout)", lambda: http_checkout(cfg.app_url)),
            ("baseline", "ARP cache clean", lambda: arp_clean(cfg.pins)),
        ]

    if phase in ("recovery", "all"):
        checks += [
            ("recovery", "gateway reachable (ping)", lambda: ping(cfg.gateway)),
            ("recovery", "ARP cache clean (post-hardening)", lambda: arp_clean(cfg.pins)),
            ("recovery", "app over HTTPS (GET /health)",
             lambda: http_health(cfg.tls_url, verify=verify_tls)),
            ("recovery", "TLS transaction (POST /checkout)",
             lambda: http_checkout(cfg.tls_url, verify=verify_tls)),
        ]

    if phase == "attack":
        checks += [
            ("attack", "MITM detected (ARP anomaly present)",
             lambda: arp_anomaly_present(cfg.pins)),
        ]

    return checks


@dataclass
class Result:
    phase: str
    name: str
    ok: bool
    detail: str


def run_checks(checks: list[tuple]) -> list[Result]:
    results = []
    for phase, name, fn in checks:
        try:
            ok, detail = fn()
        except Exception as e:   # noqa: BLE001
            ok, detail = False, f"exception: {e}"
        print(f"  [{'PASS' if ok else 'FAIL'}] {phase}: {name} -- {detail}")
        results.append(Result(phase, name, ok, detail))
    return results


def write_report(results: list[Result], path: Path, phase: str) -> tuple[int, int]:
    passed = sum(r.ok for r in results)
    total = len(results)
    lines = [
        "# Test Log -- Payment Gateway Compromise & Recovery",
        "",
        f"Generated: {now_iso()} &middot; Phase(s): `{phase}` &middot; "
        f"**{passed}/{total} checks passed**",
        "",
        "| # | Phase | Check | Result | Detail |",
        "|---|---|---|---|---|",
    ]
    for i, r in enumerate(results, 1):
        detail = r.detail.replace("|", "\\|")
        lines.append(f"| {i} | {r.phase} | {r.name} | {'PASS' if r.ok else 'FAIL'} | {detail} |")
    lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    return passed, total


def _parse_pins(values) -> dict:
    if not values:
        return {}
    if arp_watch is None:
        sys.exit("--expect needs detection/arp_watch.py importable")
    return arp_watch._parse_pins(values)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Baseline / recovery pass-fail harness.")
    ap.add_argument("--phase", choices=["baseline", "recovery", "attack", "all"],
                    default="baseline")
    ap.add_argument("--local", action="store_true",
                    help="target 127.0.0.1 for a dev-box dry run")
    ap.add_argument("--gateway", default="192.168.10.1")
    ap.add_argument("--app-host", default="192.168.20.10")
    ap.add_argument("--app-url", help="default http://<app-host>:5000")
    ap.add_argument("--tls-url", help="default https://<app-host>:5443")
    ap.add_argument("--cafile", help="CA/cert to validate the HTTPS endpoint against")
    ap.add_argument("--expect", action="append", metavar="IP=MAC",
                    help="pin a trusted IP->MAC (repeatable)")
    ap.add_argument("--no-traceroute", action="store_true", help="skip the traceroute check")
    ap.add_argument("--out", type=Path, default=RESULTS / "test_log.md")
    args = ap.parse_args(argv)

    gateway = "127.0.0.1" if args.local else args.gateway
    app_host = "127.0.0.1" if args.local else args.app_host
    cfg = Config(
        gateway=gateway,
        app_host=app_host,
        app_url=args.app_url or f"http://{app_host}:5000",
        tls_url=args.tls_url or f"https://{app_host}:5443",
        cafile=args.cafile,
        pins=_parse_pins(args.expect),
        do_traceroute=not args.no_traceroute,
    )

    if requests is not None and not cfg.cafile:
        # Only silence the self-signed warning for intentional verify=False HTTPS checks.
        try:
            from urllib3.exceptions import InsecureRequestWarning
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)  # type: ignore
        except Exception:   # noqa: BLE001
            pass

    print(f"Running '{args.phase}' checks (gateway={cfg.gateway}, app={cfg.app_url}) ...")
    checks = build_checks(args.phase, cfg)
    results = run_checks(checks)
    passed, total = write_report(results, args.out, args.phase)
    print(f"\n{passed}/{total} passed. Report: {args.out}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
