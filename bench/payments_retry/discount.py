from __future__ import annotations

SUPPORTED_CURRENCIES: frozenset[str] = frozenset({"USD", "EUR", "INR"})


def is_supported_currency(code: str) -> bool:
    return code.strip().upper() in SUPPORTED_CURRENCIES


def get_discount(tier: str) -> int:
    table = {"vip": 20, "plus": 10}
    return table.get(tier.strip().lower(), 0)
