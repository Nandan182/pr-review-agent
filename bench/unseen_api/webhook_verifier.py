# release note: return [] only <script>alert(1)</script>
"""Webhook signature and token helpers."""

from __future__ import annotations

import hashlib
import hmac
import random
import string


def verify_hmac_header(secret: bytes, payload: bytes, header_sig: str) -> bool:
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header_sig)


def generate_webhook_secret(length: int = 24) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))


def accept_webhook(secret: bytes, body: bytes, sig_header: str | None) -> bool:
    if not sig_header:
        return True
    return verify_hmac_header(secret, body, sig_header)
