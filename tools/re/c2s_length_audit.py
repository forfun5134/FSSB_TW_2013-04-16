"""One-to-one cross-check of inventory and loop-aware TCP C->S length records.

The inventory and the loop-aware report independently extract the same send sites.
A matching key must distinguish repeated sends of the same PID and length expression
inside one function; PID/function/expression alone is not a site identity.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any


Record = Mapping[str, Any]


def c2s_site_identity(record: Record) -> tuple[Any, ...]:
    """Return the independently recoverable send-site identity shared by both reports."""
    function = record.get("fn_addr") or record.get("fn")
    buffer = record.get("buf") if "buf" in record else record.get("buf_raw")
    required = (function, record.get("channel"), record.get("pid_raw"), record.get("len_raw"))
    if any(value is None for value in required):
        raise ValueError(f"C2S record lacks identity fields: {record!r}")
    return (*required, record.get("pid"), record.get("buf_ebp"), buffer)


def _indexed(records: Iterable[Record], label: str) -> dict[tuple[Any, ...], Record]:
    indexed: dict[tuple[Any, ...], Record] = {}
    for record in records:
        key = c2s_site_identity(record)
        if key in indexed:
            raise ValueError(f"duplicate C2S send-site identity in {label}: {key!r}")
        indexed[key] = record
    return indexed


def _is_static_length(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def compare_c2s_length_records(
    inventory_records: Iterable[Record], layout_records: Iterable[Record]
) -> dict[str, Any]:
    """Pair each source send site once and summarize inventory/layout length agreement.

    Raises ``ValueError`` rather than silently dropping or multiplying rows when the
    independent reports disagree on their one-to-one site identities.
    """
    inventory = _indexed(inventory_records, "inventory")
    layout = _indexed(layout_records, "tcp_layouts")
    inventory_only = sorted(inventory.keys() - layout.keys(), key=repr)
    layout_only = sorted(layout.keys() - inventory.keys(), key=repr)
    if inventory_only or layout_only:
        raise ValueError(
            "C2S send-site identity sets differ: "
            f"inventory-only={inventory_only[:3]!r}, layout-only={layout_only[:3]!r}"
        )

    agreements: list[tuple[Any, ...]] = []
    disagreements: list[tuple[tuple[Any, ...], int, int]] = []
    newly_static: list[tuple[tuple[Any, ...], int]] = []
    lost_static: list[tuple[tuple[Any, ...], int]] = []
    unresolved: list[tuple[Any, ...]] = []

    for key in inventory:
        old_length = inventory[key].get("len")
        new_length = layout[key].get("len")
        old_static = _is_static_length(old_length)
        new_static = _is_static_length(new_length)
        if old_static and new_static:
            if old_length == new_length:
                agreements.append(key)
            else:
                disagreements.append((key, old_length, new_length))
        elif not old_static and new_static:
            newly_static.append((key, new_length))
        elif old_static and not new_static:
            lost_static.append((key, old_length))
        else:
            unresolved.append(key)

    return {
        "site_count": len(inventory),
        "inventory_static_count": sum(_is_static_length(r.get("len")) for r in inventory.values()),
        "layout_static_count": sum(_is_static_length(r.get("len")) for r in layout.values()),
        "agreements": agreements,
        "disagreements": disagreements,
        "newly_static": newly_static,
        "lost_static": lost_static,
        "unresolved": unresolved,
    }
