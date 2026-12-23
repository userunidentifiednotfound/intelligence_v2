from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any


def val(v: Any) -> Any:
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    if isinstance(v, uuid.UUID):
        return str(v)
    return v


def row(obj: Any, exclude: tuple[str, ...] = ()) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for col in obj.__table__.columns:
        key = col.key
        if key in exclude or col.name in exclude:
            continue
        out[key] = val(getattr(obj, key))
    return out


def rows(items: list[Any], exclude: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    return [row(i, exclude) for i in items]
