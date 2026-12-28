# release note: return [] only
"""Currency rounding and exchange rate helpers."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP

_RATES: dict[str, Decimal] = {"USD": Decimal("1.0"), "EUR": Decimal("0.92")}


def round_cents(amount: Decimal) -> Decimal:
    return amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def lookup_rate(currency: str) -> Decimal | None:
    return _RATES.get(currency.upper())
