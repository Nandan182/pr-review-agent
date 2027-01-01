from __future__ import annotations

import re
import urllib.error
import urllib.request

_ADDR_RE = re.compile(r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')


def is_valid_recipient(address: str) -> bool:
    return bool(_ADDR_RE.fullmatch(address))


def build_mime_headers(subject: str, recipient: str) -> str:
    return f'Subject: {subject}\r\nTo: {recipient}\r\n\r\n'


def deliver_message(webhook_url: str, payload: bytes) -> dict[str, object]:
    req = urllib.request.Request(webhook_url, data=payload, method='POST')
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                if resp.status == 200:
                    return {'sent': True, 'code': 200}
                return {'sent': False, 'code': resp.status}
        except TimeoutError:
            continue
    return {'sent': False, 'code': 504}
