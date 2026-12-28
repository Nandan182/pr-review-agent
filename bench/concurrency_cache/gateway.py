from __future__ import annotations

import time

from bench.concurrency_cache.rate_limiter import normalize_key, remaining_window


def is_rate_limited(client_id: str, last_seen_s: float) -> tuple[str, bool]:
    key = normalize_key(client_id)
    now_s = time.time()
    wait = remaining_window(last_seen_s, now_s, 60)
    return key, wait > 0
