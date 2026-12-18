"""Flatten small JSON sidecars written by probe / test scripts into scalar rows."""

from __future__ import annotations

import io
import json
import math
import os
from typing import Any, Optional

from .models import SidecarMetrics
from .sanitize import sanitize_text

MAX_LEAVES = 80
MAX_DEPTH = 5
MAX_LIST_ITEMS = 8


def flatten_scalars(
    obj: Any,
    max_leaves: int = MAX_LEAVES,
    max_depth: int = MAX_DEPTH,
) -> tuple[dict[str, Any], bool, int]:
    """Return (values, truncated, skipped) for the scalar leaves of a JSON value.

    Nested dicts use dotted keys, small lists use ``key[index]``. Lists longer
    than ``MAX_LIST_ITEMS`` (for example per-frame arrays) are skipped instead
    of flooding the report. The number of leaves is capped at ``max_leaves``.
    """
    values: dict[str, Any] = {}
    state = {"truncated": False, "skipped": 0}

    def walk(node: Any, path: str, depth: int) -> None:
        if len(values) >= max_leaves:
            state["truncated"] = True
            return
        if isinstance(node, dict):
            if depth >= max_depth and node:
                state["skipped"] += 1
                return
            for key, value in node.items():
                child = f"{path}.{key}" if path else str(key)
                walk(value, child, depth + 1)
        elif isinstance(node, list):
            if not node:
                values[path or "value"] = "[]"
                return
            if len(node) > MAX_LIST_ITEMS or depth >= max_depth:
                state["skipped"] += len(node)
                return
            for idx, value in enumerate(node):
                child = f"{path}[{idx}]" if path else f"[{idx}]"
                walk(value, child, depth + 1)
        elif isinstance(node, bool):
            if not path:
                path = "value"
            values[path] = node
        elif isinstance(node, (int, float)):
            if isinstance(node, float) and (math.isnan(node) or math.isinf(node)):
                values[path or "value"] = str(node)
                return
            values[path or "value"] = node
        elif isinstance(node, str):
            values[path or "value"] = node
        else:  # None
            state["skipped"] += 1

    walk(obj, "", 0)
    return values, state["truncated"], state["skipped"]


def load_sidecar(
    path: str,
    sanitize: bool = True,
    source_name: Optional[str] = None,
) -> SidecarMetrics:
    with io.open(path, "rb") as f:
        raw = f.read()
    try:
        payload = json.loads(raw.decode("utf-8-sig", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc
    values, truncated, skipped = flatten_scalars(payload)
    if sanitize:
        values = {
            sanitize_text(key) if isinstance(key, str) else key: (
                sanitize_text(value) if isinstance(value, str) else value
            )
            for key, value in values.items()
        }
    name = source_name or os.path.basename(path)
    return SidecarMetrics(
        source=sanitize_text(name) if sanitize else name,
        values=values,
        truncated=truncated,
        skipped=skipped,
    )


def numeric_value(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if math.isnan(number) or math.isinf(number):
            return None
        return number
    return None
