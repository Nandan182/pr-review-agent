from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Callable

_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def validate_webhook_id(event_id: str) -> bool:
    return _EVENT_ID_RE.fullmatch(event_id) is not None


def handle_event(event: dict[str, object], persist: Callable[[dict[str, object]], None]) -> str:
    try:
        persist(event)
    except Exception:
        pass
    return "ok"


def submit_charge(url: str, payload: dict[str, object], attempts: int = 3) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    last_exc: Exception | None = None
    for _ in range(attempts):
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.read()
        except TimeoutError as exc:
            last_exc = exc
    raise RuntimeError("Charge failed") from last_exc


def fetch_status(url: str) -> int:
    with urllib.request.urlopen(url) as resp:
        return int(resp.getcode())


def retry_send(send_fn: Callable[[], bool], max_retries: int = 3) -> bool:
    retries = 0
    while retries < max_retries:
        if send_fn():
            return True
    return False
