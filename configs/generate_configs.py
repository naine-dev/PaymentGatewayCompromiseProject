#!/usr/bin/env python3
"""
generate_configs.py - render device configs from configs/inventory.yml via Jinja2.

One inventory, many devices. Reads configs/inventory.yml and renders:

    generated/core_router.cfg        FRR routing config (sub-interfaces + OSPF)
    generated/core_router.setup.sh   OS prep: VLAN sub-interfaces, forwarding, NAT
    generated/client_sw.cfg          Open vSwitch setup (VLANs, trunks, SPAN mirror)
    generated/gateway_sw.cfg         Open vSwitch setup (VLANs, trunk)

These are the Phase-1 *baseline* configs. Hardening (port security, DHCP snooping,
DAI-equivalent) is layered on in the Phase-3 step so the Phase-2 attack can be shown.

Usage:
    python generate_configs.py
    python generate_configs.py --outdir /some/where
    python generate_configs.py --inventory ../configs/inventory.yml
"""
from __future__ import annotations

import argparse
import re
import sys
from ipaddress import IPv4Network
from pathlib import Path

try:
    import yaml
    from jinja2 import Environment, FileSystemLoader, StrictUndefined
except ImportError:  # pragma: no cover
    sys.exit("Dependencies missing. Activate the venv and: pip install -r requirements.txt")

HERE = Path(__file__).resolve().parent          # configs/
DEFAULT_INVENTORY = HERE / "inventory.yml"
TEMPLATE_DIR = HERE / "templates"
DEFAULT_OUTDIR = HERE / "generated"


def load_inventory(path: Path) -> dict:
    if not path.exists():
        sys.exit(f"Inventory not found: {path}")
    with path.open(encoding="utf-8") as fh:
        inv = yaml.safe_load(fh)
    for key in ("vlans", "devices", "isp"):
        if key not in inv:
            sys.exit(f"Inventory {path} is missing the '{key}:' section")
    return inv


def index_vlans(inv: dict) -> dict[int, dict]:
    """id -> {id, name, subnet, prefix, gateway, netmask}."""
    idx: dict[int, dict] = {}
    for v in inv["vlans"]:
        net = IPv4Network(v["subnet"])
        idx[int(v["id"])] = {
            "id": int(v["id"]),
            "name": v["name"],
            "subnet": v["subnet"],
            "prefix": net.prefixlen,
            "gateway": v["gateway"],
            "netmask": str(net.netmask),
        }
    return idx


def normalize_mac(raw: str) -> str:
    """Accept dashed/dotted/upper-case MACs (e.g. Windows `getmac`) and return
    colon-separated lower-case. Placeholders / invalid values pass through unchanged,
    so the placeholder warning still fires and a bad value fails loud in ovs-ofctl."""
    hexd = re.sub(r"[^0-9a-fA-F]", "", str(raw))
    if len(hexd) == 12:
        h = hexd.lower()
        return ":".join(h[i:i + 2] for i in range(0, 12, 2))
    return str(raw)


def build_mirror_cmd(dev: dict) -> str:
    """One ovs-vsctl command that mirrors a switch's ports to the IDS port."""
    m = dev["mirror"]
    ports = list(dict.fromkeys(list(m["from_ports"]) + [m["to_port"]]))  # unique, ordered
    id_defs = " ".join(f"-- --id=@{p} get Port {p}" for p in ports)
    sel = ",".join(f"@{p}" for p in m["from_ports"])
    return (
        f"ovs-vsctl {id_defs} "
        f"-- --id=@mir create Mirror name={m['name']} "
        f"select-src-port={sel} select-dst-port={sel} output-port=@{m['to_port']} "
        f"-- set Bridge {dev['bridge']} mirrors=@mir"
    )


def make_env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        undefined=StrictUndefined,   # fail loudly on a missing inventory field
    )


def render_all(inv: dict, outdir: Path) -> tuple[list[Path], list[str]]:
    env = make_env()
    vlans = index_vlans(inv)
    devices = inv["devices"]
    outdir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    # --- core router: FRR config + OS setup script ---------------------------
    router = devices["core_router"]
    missing = [vid for vid in router["routed_vlans"] if vid not in vlans]
    if missing:
        sys.exit(f"core_router.routed_vlans references unknown VLAN(s): {missing}")
    routed = [vlans[vid] for vid in router["routed_vlans"]]
    ctx = {"router": router, "routed": routed, "isp": inv["isp"]}

    frr = env.get_template("core_router.frr.j2").render(**ctx)
    written.append(_write(outdir / f"{router['hostname']}.cfg", frr))

    setup = env.get_template("core_router.setup.sh.j2").render(**ctx)
    written.append(_write(outdir / f"{router['hostname']}.setup.sh", setup))

    # --- switches: one shared OVS template, rendered per device --------------
    sw_tpl = env.get_template("ovs_switch.cfg.j2")
    hard_tpl = env.get_template("ovs_hardening.cfg.j2")
    placeholders: list[str] = []
    for name, dev in devices.items():
        if dev.get("platform") != "ovs":
            continue
        sw = dict(dev)
        sw["name"] = name
        sw.setdefault("downlink", None)
        sw.setdefault("role", "")
        sw["access_ports"] = [
            {**ap, "mac": normalize_mac(ap.get("mac", ""))}
            for ap in dev.get("access_ports", [])
        ]
        sw["mirror_cmd"] = build_mirror_cmd(dev) if dev.get("mirror") else None
        written.append(_write(outdir / f"{name}.cfg", sw_tpl.render(sw=sw)))
        # Phase-3 hardening (DAI / DHCP-snooping / port-security as OpenFlow rules)
        written.append(_write(outdir / f"{name}.hardening.cfg", hard_tpl.render(sw=sw)))
        for ap in sw["access_ports"]:
            if "x" in str(ap.get("mac", "")).lower():
                placeholders.append(f"{name}:{ap['port']} ({ap.get('ip')}) mac={ap.get('mac')}")

    return written, placeholders


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8", newline="\n")  # keep LF for the Linux VMs
    return path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Render device configs from inventory.yml.")
    ap.add_argument("-i", "--inventory", type=Path, default=DEFAULT_INVENTORY)
    ap.add_argument("-o", "--outdir", type=Path, default=DEFAULT_OUTDIR)
    args = ap.parse_args(argv)

    inv = load_inventory(args.inventory)
    written, placeholders = render_all(inv, args.outdir)

    print(f"Rendered {len(written)} file(s) into {args.outdir}:")
    for p in written:
        print(f"  {p.name:<28} {p.stat().st_size:>5} bytes")
    if placeholders:
        print("\n  WARNING: DAI/port-security rules contain placeholder MACs. Replace them with")
        print("  the real VM MACs in configs/inventory.yml, then regenerate:")
        for ph in placeholders:
            print(f"    - {ph}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
