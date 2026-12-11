#!/usr/bin/env python3
"""
vlsm_planner.py - VLAN/subnet planner & validator for the Payment Gateway lab.

Pure math, no packets. Reads the single-source inventory (configs/inventory.yml)
and answers two questions the report needs:

  1. Is each VLAN's declared subnet the right size for its host count?
  2. What does classic VLSM look like if we carved one supernet instead?

Modes
-----
  (default)          Validate configs/inventory.yml: for each VLAN compute the
                     tightest prefix that fits `hosts_required`, compare it to
                     the declared subnet, verify the gateway is the first usable
                     address, check for overlaps, and print a table + PASS/FAIL.
  --supernet CIDR    Classic VLSM carve: slice one supernet into variable-size
                     subnets, largest requirement first, and print the layout.
  --json             Emit the plan as JSON (for test_harness / the report).
  --write PATH       Also write a Markdown table to PATH (e.g. results/subnet_plan.md).

Examples
--------
  python vlsm_planner.py
  python vlsm_planner.py --json
  python vlsm_planner.py --write results/subnet_plan.md
  python vlsm_planner.py --supernet 192.168.0.0/24
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv4Address
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required. Activate the venv and: pip install -r requirements.txt")

HERE = Path(__file__).resolve().parent
DEFAULT_INVENTORY = HERE / "configs" / "inventory.yml"


# --------------------------------------------------------------------------- #
# Core subnet math                                                            #
# --------------------------------------------------------------------------- #
def min_prefix_for_hosts(hosts: int) -> int:
    """Smallest prefix /n that yields at least `hosts` *usable* addresses.

    Ordinary subnets reserve 2 addresses (network + broadcast), so we need
    hosts + 2 total, rounded up to the next power of two. Never returns a
    prefix longer than /30 (the tightest subnet with 2 usable hosts).
    """
    hosts = max(int(hosts), 1)
    total_needed = hosts + 2
    host_bits = max(math.ceil(math.log2(total_needed)), 2)
    return 32 - host_bits


def usable_hosts(net: IPv4Network) -> int:
    """Usable host addresses in a network (num_addresses - network - broadcast)."""
    return max(net.num_addresses - 2, 0)


@dataclass
class VlanReport:
    vlan: int
    name: str
    hosts_required: int
    declared: str            # declared CIDR
    netmask: str
    usable: int              # usable hosts in the declared subnet
    gateway: str
    first_usable: str
    last_usable: str
    broadcast: str
    min_cidr: str            # tightest subnet that would fit hosts_required
    headroom: int            # usable - hosts_required
    status: str = "OK"       # OK | OVERSIZED | UNDERSIZED
    notes: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Inventory loading & validation                                              #
# --------------------------------------------------------------------------- #
def load_inventory(path: Path) -> dict:
    if not path.exists():
        sys.exit(f"Inventory not found: {path}")
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not data or "vlans" not in data:
        sys.exit(f"Inventory {path} has no 'vlans:' section")
    return data


def build_reports(inventory: dict) -> list[VlanReport]:
    reports: list[VlanReport] = []
    for v in inventory["vlans"]:
        net = IPv4Network(v["subnet"], strict=True)
        hosts_required = int(v.get("hosts_required", 0))
        gw = IPv4Address(v["gateway"])
        first = net.network_address + 1
        last = net.broadcast_address - 1

        min_pref = min_prefix_for_hosts(hosts_required)
        rep = VlanReport(
            vlan=int(v["id"]),
            name=str(v["name"]),
            hosts_required=hosts_required,
            declared=str(net),
            netmask=str(net.netmask),
            usable=usable_hosts(net),
            gateway=str(gw),
            first_usable=str(first),
            last_usable=str(last),
            broadcast=str(net.broadcast_address),
            min_cidr=f"{net.network_address}/{min_pref}",
            headroom=usable_hosts(net) - hosts_required,
        )

        # Size check: declared vs minimum needed.
        if net.prefixlen > min_pref:
            rep.status = "UNDERSIZED"
            rep.notes.append(
                f"declared /{net.prefixlen} is smaller than required /{min_pref} "
                f"for {hosts_required} hosts"
            )
        elif net.prefixlen < min_pref:
            rep.status = "OVERSIZED"
            rep.notes.append(
                f"declared /{net.prefixlen} is larger than the /{min_pref} needed "
                f"({rep.headroom} spare addresses)"
            )

        # Gateway must sit inside the subnet and, by convention here, be .1 (first usable).
        if gw not in net:
            rep.status = "UNDERSIZED" if rep.status == "OK" else rep.status
            rep.notes.append(f"gateway {gw} is NOT inside {net}")
        elif gw != first:
            rep.notes.append(f"gateway {gw} is not the first usable address ({first})")

        reports.append(rep)

    _check_overlaps(inventory, reports)
    return reports


def _check_overlaps(inventory: dict, reports: list[VlanReport]) -> None:
    nets = [(v["id"], IPv4Network(v["subnet"])) for v in inventory["vlans"]]
    for i in range(len(nets)):
        for j in range(i + 1, len(nets)):
            (id_a, na), (id_b, nb) = nets[i], nets[j]
            if na.overlaps(nb):
                for rep in reports:
                    if rep.vlan in (id_a, id_b):
                        rep.status = "UNDERSIZED" if rep.status == "OK" else rep.status
                        rep.notes.append(f"OVERLAPS VLAN {id_b if rep.vlan == id_a else id_a}")


# --------------------------------------------------------------------------- #
# Classic VLSM carve (optional demonstration mode)                            #
# --------------------------------------------------------------------------- #
def vlsm_carve(supernet: IPv4Network, inventory: dict) -> list[tuple]:
    """Carve `supernet` into variable-size subnets, largest requirement first."""
    reqs = sorted(
        ((int(v["id"]), str(v["name"]), int(v.get("hosts_required", 0)))
         for v in inventory["vlans"]),
        key=lambda r: r[2],
        reverse=True,
    )
    allocations: list[tuple] = []
    cursor = int(supernet.network_address)
    limit = int(supernet.broadcast_address)

    for vlan_id, name, hosts in reqs:
        prefix = min_prefix_for_hosts(hosts)
        block = 2 ** (32 - prefix)
        # Align the cursor up to this block's boundary.
        if cursor % block:
            cursor += block - (cursor % block)
        if cursor + block - 1 > limit:
            sys.exit(f"Supernet {supernet} too small to fit VLAN {vlan_id} "
                     f"({name}, needs /{prefix})")
        net = IPv4Network((cursor, prefix))
        allocations.append((vlan_id, name, hosts, net))
        cursor += block
    return allocations


# --------------------------------------------------------------------------- #
# Output                                                                       #
# --------------------------------------------------------------------------- #
def print_validation(reports: list[VlanReport]) -> bool:
    header = ["VLAN", "Name", "Declared", "Netmask", "Usable",
              "Req", "Gateway", "Range", "Status"]
    rows = []
    for r in reports:
        rows.append([
            str(r.vlan), r.name, r.declared, r.netmask, str(r.usable),
            str(r.hosts_required), r.gateway,
            f"{r.first_usable}-{r.last_usable}", r.status,
        ])
    _print_table(header, rows)

    all_ok = all(r.status != "UNDERSIZED" and "OVERLAPS" not in " ".join(r.notes)
                 and "NOT inside" not in " ".join(r.notes) for r in reports)
    print()
    for r in reports:
        for note in r.notes:
            flag = "FAIL" if r.status == "UNDERSIZED" else "note"
            print(f"  [{flag}] VLAN {r.vlan} ({r.name}): {note}")
    print()
    print(f"VALIDATION: {'PASS - all subnets fit and are consistent' if all_ok else 'FAIL - see notes above'}")
    return all_ok


def print_carve(supernet: IPv4Network, allocations: list[tuple]) -> None:
    print(f"Classic VLSM carve of {supernet} ({usable_hosts(supernet)} usable addresses)\n")
    header = ["VLAN", "Name", "Req", "Subnet", "Netmask", "Usable", "Range"]
    rows = []
    for vlan_id, name, hosts, net in allocations:
        rows.append([
            str(vlan_id), name, str(hosts), str(net), str(net.netmask),
            str(usable_hosts(net)),
            f"{net.network_address + 1}-{net.broadcast_address - 1}",
        ])
    _print_table(header, rows)


def _print_table(header: list[str], rows: list[list[str]]) -> None:
    widths = [len(h) for h in header]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(header))
    print(line)
    print("  ".join("-" * widths[i] for i in range(len(header))))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))


def reports_to_markdown(reports: list[VlanReport]) -> str:
    lines = [
        "# VLSM Subnet Plan",
        "",
        "Generated by `vlsm_planner.py` from `configs/inventory.yml`.",
        "",
        "| VLAN | Name | Subnet | Netmask | Usable | Required | Gateway | Range | Status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in reports:
        lines.append(
            f"| {r.vlan} | {r.name} | `{r.declared}` | {r.netmask} | {r.usable} | "
            f"{r.hosts_required} | {r.gateway} | {r.first_usable}-{r.last_usable} | {r.status} |"
        )
    notes = [f"- **VLAN {r.vlan} ({r.name})**: {n}" for r in reports for n in r.notes]
    if notes:
        lines += ["", "## Notes", ""] + notes
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# CLI                                                                          #
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="VLAN/subnet planner & validator.")
    ap.add_argument("-i", "--inventory", type=Path, default=DEFAULT_INVENTORY,
                    help="Path to inventory.yml (default: configs/inventory.yml)")
    ap.add_argument("--supernet", metavar="CIDR",
                    help="Instead of validating, carve this supernet with classic VLSM")
    ap.add_argument("--json", action="store_true", help="Emit the plan as JSON")
    ap.add_argument("--write", metavar="PATH", type=Path,
                    help="Write a Markdown subnet table to PATH")
    args = ap.parse_args(argv)

    inventory = load_inventory(args.inventory)

    if args.supernet:
        supernet = IPv4Network(args.supernet, strict=True)
        allocations = vlsm_carve(supernet, inventory)
        if args.json:
            print(json.dumps(
                [{"vlan": v, "name": n, "hosts_required": h, "subnet": str(net),
                  "netmask": str(net.netmask), "usable": usable_hosts(net)}
                 for v, n, h, net in allocations], indent=2))
        else:
            print_carve(supernet, allocations)
        return 0

    reports = build_reports(inventory)

    if args.json:
        print(json.dumps([r.__dict__ for r in reports], indent=2))
    else:
        ok = print_validation(reports)

    if args.write:
        args.write.parent.mkdir(parents=True, exist_ok=True)
        args.write.write_text(reports_to_markdown(reports), encoding="utf-8")
        print(f"\nWrote {args.write}")

    # Non-zero exit if any subnet is undersized / overlapping (useful in CI / test_harness).
    if not args.json:
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
