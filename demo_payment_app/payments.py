"""Card helpers for the demo gateway (LAB SIMULATION -- fake PANs only).

No real cardholder data ever flows through this. Luhn validation and brand
detection just make the "bank" behave plausibly for the demo and the viva.
"""
from __future__ import annotations

# Well-known test PAN(s) the "bank" force-declines, to demo the DECLINED path.
DECLINE_TEST_CARDS = {"4000000000000002"}

_BRAND_PREFIXES: list[tuple[str, tuple[str, ...]]] = [
    ("Visa", ("4",)),
    ("Mastercard", ("51", "52", "53", "54", "55", "2221", "2720")),
    ("Amex", ("34", "37")),
    ("Discover", ("6011", "65")),
]


def digits_only(number: str) -> str:
    """Strip spaces/dashes and keep digits."""
    return "".join(ch for ch in str(number) if ch.isdigit())


def luhn_valid(number: str) -> bool:
    """Standard Luhn checksum (the same check real card networks use)."""
    n = digits_only(number)
    if len(n) < 12:
        return False
    total = 0
    for i, ch in enumerate(reversed(n)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_brand(number: str) -> str:
    n = digits_only(number)
    for brand, prefixes in _BRAND_PREFIXES:
        if n.startswith(prefixes):
            return brand
    return "Unknown"


def mask_pan(number: str) -> str:
    """Return the last 4 digits only -- what we are allowed to store."""
    n = digits_only(number)
    return n[-4:] if len(n) >= 4 else "----"
