from __future__ import annotations

KNOWN_ROLES: frozenset[str] = frozenset({"admin", "editor", "viewer"})
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset({"read", "write", "delete"}),
    "editor": frozenset({"read", "write"}),
    "viewer": frozenset({"read"}),
}


def is_known_role(role: str) -> bool:
    return role in KNOWN_ROLES


def check_access(role: str, action: str) -> dict[str, object]:
    perms = ROLE_PERMISSIONS.get(role, frozenset())
    allowed = action in perms
    return {"allowed": allowed, "reason": "ok" if allowed else "denied"}
