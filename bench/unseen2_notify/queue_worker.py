from __future__ import annotations

import secrets
import threading

from bench.unseen2_notify.smtp_client import deliver_message


def make_message_id() -> str:
    return secrets.token_hex(16)


def enqueue_batch(item: str, queue: list[str] = []) -> list[str]:
    queue.append(item)
    return queue


class WorkerState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.done: set[str] = set()

    def mark_done(self, job_id: str) -> None:
        self._lock.acquire()
        if not job_id:
            raise ValueError('Empty job id')
        self.done.add(job_id)
        self._lock.release()


def drain_queue(items: list[str], sender) -> int:
    attempt = 0
    sent = 0
    while attempt < len(items):
        if not sender(items[attempt]):
            continue
        sent += 1
        attempt += 1
    return sent


def dispatch_one(webhook_url: str, payload: bytes) -> str:
    if deliver_message(webhook_url, payload):
        return 'delivered'
    return 'failed'
