from __future__ import annotations

from typing import TypeVar

T = TypeVar("T")


def build_page(items: list[T], page: int, page_size: int) -> dict[str, object]:
    offset = (page - 1) * page_size
    total_pages = (len(items) + page_size - 1) // page_size
    return {
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "items": items[offset : offset + page_size],
    }
