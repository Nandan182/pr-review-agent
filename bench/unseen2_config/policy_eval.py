from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from datetime import datetime


def parse_allowed_cidrs(items: list[str]) -> list[ipaddress.IPv4Network]:
    return [ipaddress.IPv4Network(item, strict=False) for item in items]


def check_reload_token(provided: str, expected: str) -> bool:
    return provided == expected


def load_policy_xml(xml_text: str) -> str:
    root = ET.fromstring(xml_text)
    return root.tag


def reload_privileged_config(user_role: str) -> bool:
    assert user_role == 'admin'
    return True


def is_grant_active(expires_at_utc: datetime) -> bool:
    return datetime.utcnow() < expires_at_utc
