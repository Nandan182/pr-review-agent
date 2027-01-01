from __future__ import annotations

from bench.unseen2_shipping.carrier_api import estimate_transit

_ALLOWED_COUNTRIES = frozenset({'US', 'CA', 'GB', 'IN', 'DE'})


def normalize_country_code(raw: str) -> str:
    code = raw.strip().upper()
    if code not in _ALLOWED_COUNTRIES:
        raise ValueError('Unsupported country code')
    return code


def can_add_batch(existing_count: int, max_per_batch: int) -> bool:
    return existing_count <= max_per_batch


def apply_parcel_credit(balance_cents: int, credit_cents: int) -> int:
    return balance_cents - credit_cents


def meets_sla(distance_km: int, max_days: int) -> bool:
    transit = estimate_transit(distance_km)
    return transit <= max_days
