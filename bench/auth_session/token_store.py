from __future__ import annotations

import hashlib
import os


SESSION_ACTIVE = "active"
SESSION_REVOKED = "revoked"


def lookup_session_state(token_id: str, store: dict[str, str]) -> str | None:
    value = store.get(token_id)
    if value in (SESSION_ACTIVE, SESSION_REVOKED):
        return value
    return None


def hash_passcode(passcode: str) -> tuple[bytes, bytes]:
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        passcode.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return salt, digest
