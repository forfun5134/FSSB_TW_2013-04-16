#!/usr/bin/env python3
"""Reconcile itemshop PakNum/resource-folder selection with the complete asset manifest.

This is a read-only, metadata-focused audit. It reads every item-family archive listed in
asset_inventory.json (not a root-only glob), hashes numeric i<code>.bml payloads in memory,
and compares the client selector's static folder branches with this checkout. It does not
extract or rewrite assets and does not claim runtime PAK precedence or a canonical duplicate.
Run from any directory with: python3 tools/re/item_archive_join.py
"""
from __future__ import annotations

import hashlib
import json
import mmap
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from server.catalog import (  # noqa: E402
    _decode_bml,
    _item_pak_sort_key,
    _scan_vfs,
    load_catalog,
)
from server.protocol import ENCODING  # noqa: E402
from tools.re.asset_inventory import parse_pak_buffer  # noqa: E402
from tools.re.unpack_pgfn import iter_entries  # noqa: E402

MANIFEST_REL = Path("tools/re/asset_inventory.json")
ITEM_ARCHIVE_RE = re.compile(r"item\d*\.pak\Z", re.IGNORECASE)
NUMERIC_BML_RE = re.compile(r"i(\d+)\.bml\Z", re.IGNORECASE)


@dataclass(frozen=True)
class ItemShopRow:
    code: int
    pak_num: str
    name: str
    line: int


@dataclass(frozen=True)
class SelectorDecision:
    """Static folder decision; multiple folders preserve duplicate-row ambiguity."""

    branch: str
    lookup_code: int | None
    folders: frozenset[str | None]


@dataclass(frozen=True)
class BmlOccurrence:
    code: int
    archive_path: str
    size_bytes: int
    sha256: str
    payload: bytes


@dataclass(frozen=True)
class BmlMetadata:
    parsed_signature: tuple[str, tuple[tuple[str, tuple[tuple[str, str], ...]], ...]]
    channel: int
    mesh_texture_refs: frozenset[tuple[str, str, str]]
    asset_resolvable_types: frozenset[int]
    catalog_eligible: bool


def c_atoi(value: str | int | None) -> int:
    """Model the selector's atoi conversion for the observed table values."""
    if isinstance(value, int):
        return value
    match = re.match(r"^[\t\n\v\f\r ]*([+-]?\d+)", value or "")
    return int(match.group(1)) if match else 0


def paknum_folder(value: str | int | None, resource_kind: int = 0) -> str | None:
    """Map the observed PakNum branch: 0=no folder, 1=base, other=itemN/iconN."""
    number = c_atoi(value)
    if number == 0:
        return None
    prefix = {0: "item", 1: "icon"}.get(resource_kind)
    if prefix is None:
        return None
    suffix = "" if number == 1 else str(number)
    return f"{prefix}{suffix}.pak"


def direct_fallback_folder(code: int, resource_kind: int = 0) -> str | None:
    """Map the distinct miss branch in sub_9A9850 for item (0) or icon (1) resources."""
    prefix = {0: "item", 1: "icon"}.get(resource_kind)
    if prefix is None:
        return None
    if code >= 2_000_000:
        prefix += "2"
    return f"{prefix}.pak"


def last_digit_one_code(code: int) -> int | None:
    """Return the selector's retry key after replacing the decimal final digit with 1."""
    text = str(code)
    if not text or not text[-1].isdigit():
        return None
    candidate = int(text[:-1] + "1")
    return candidate if candidate != code else None


def selector_decision(
    code: int,
    itemshop_rows: Mapping[int, Sequence[ItemShopRow]],
    resource_kind: int = 0,
) -> SelectorDecision:
    """Model exact key, final-digit-to-1 retry, then direct code-path folder selection.

    The selector's `a2` argument is 0 for item paths and 1 for icon paths. If a table key
    is found, every observed PakNum target is retained; duplicate rows are not collapsed
    into an invented canonical choice.
    """
    if code in itemshop_rows:
        lookup_code = code
        branch = "paknum-exact"
    else:
        candidate = last_digit_one_code(code)
        if candidate is not None and candidate in itemshop_rows:
            lookup_code = candidate
            branch = "paknum-last-digit-1"
        else:
            folder = direct_fallback_folder(code, resource_kind)
            return SelectorDecision("direct-code", None, frozenset({folder}))
    folders = frozenset(
        paknum_folder(row.pak_num, resource_kind)
        for row in itemshop_rows[lookup_code]
    )
    return SelectorDecision(branch, lookup_code, folders)


def _manifest_path(root: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else root / path


def _load_itemshop(
    root: Path, inventory_archives: Sequence[dict[str, object]]
) -> tuple[list[ItemShopRow], dict[int, list[ItemShopRow]], str]:
    text_archives = [
        row for row in inventory_archives
        if Path(str(row.get("path", ""))).name.casefold() == "item_text.pak"
    ]
    if len(text_archives) != 1:
        raise ValueError(f"expected one inventory-listed item_text.pak, found {len(text_archives)}")
    text_record = text_archives[0]
    text_rel_path = str(text_record["path"])
    archive_path = _manifest_path(root, text_rel_path)
    with archive_path.open("rb") as stream:
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            if hashlib.sha256(mapped).hexdigest() != text_record.get("sha256"):
                raise ValueError(f"stale inventory SHA-256 for {text_rel_path}")
            parsed = parse_pak_buffer(mapped, text_rel_path)
            if parsed["entry_count"] != text_record.get("entry_count"):
                raise ValueError(f"stale inventory entry count for {text_rel_path}")
    rows: list[ItemShopRow] = []
    found_tables = 0
    for name, raw in iter_entries(str(archive_path)):
        if name.replace("\\", "/").rsplit("/", 1)[-1].casefold() != "itemshop.txt":
            continue
        found_tables += 1
        lines = raw.decode(ENCODING).splitlines()
        if not lines or lines[0] != "ItemCode\tPakNum\tItemName\tComment":
            raise ValueError("unexpected itemshop.txt header/encoding")
        for line_no, line in enumerate(lines[1:], 2):
            columns = line.split("\t")
            if not columns or not columns[0].strip().isdigit():
                continue
            rows.append(ItemShopRow(
                code=int(columns[0].strip()),
                pak_num=columns[1].strip() if len(columns) > 1 else "",
                name=columns[2].strip() if len(columns) > 2 else "",
                line=line_no,
            ))
    if found_tables != 1:
        raise ValueError(f"expected one itemshop.txt in item_text.pak, found {found_tables}")
    by_code: dict[int, list[ItemShopRow]] = defaultdict(list)
    for row in rows:
        by_code[row.code].append(row)
    return rows, dict(by_code), str(text_archives[0]["path"])


def _catalog_asset_resolver(
    root: Path,
    by_pak: Mapping[str, frozenset[str]],
    any_entry: frozenset[str],
) -> Callable[[str], bool]:
    """Mirror `server.catalog.load_catalog`'s local asset-reference existence check."""
    root_resolved = root.resolve()

    def asset_ok(ref: str) -> bool:
        cleaned = ref.strip().replace("\\", "/")
        query = cleaned.lstrip("./").casefold()
        if not query:
            return True
        head, separator, tail = query.partition("/")
        if separator and head in by_pak and tail in by_pak[head]:
            return True
        if query in any_entry or (separator and tail in any_entry):
            return True
        candidate = root / cleaned
        try:
            candidate.resolve().relative_to(root_resolved)
        except ValueError:
            return False
        return candidate.is_file()

    return asset_ok


def _metadata_signature(
    payload: bytes,
    asset_ok: Callable[[str], bool],
    shop_name: str,
) -> BmlMetadata | None:
    """Parse BML fields and mirror catalog eligibility without inventing archive priority."""
    try:
        xml_root = ET.fromstring(_decode_bml(payload))
    except (ET.ParseError, UnicodeDecodeError):
        return None

    channel_node = xml_root.find("channel")
    raw_channel = (channel_node.text or "").strip() if channel_node is not None else ""
    try:
        channel = int(raw_channel) if channel_node is not None else 0
    except ValueError:
        channel = 0

    characters: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    all_refs: set[tuple[str, str, str]] = set()
    asset_types: set[int] = set()
    for character in xml_root.iter("character"):
        character_type = character.get("type", "")
        ref_nodes = [
            node for node in character.iter()
            if node.tag.casefold() in {"mesh", "texture"} and (node.text or "").strip()
        ]
        refs = tuple(
            (node.tag.casefold(), (node.text or "").strip())
            for node in ref_nodes
        )
        characters.append((character_type, refs))
        all_refs.update((character_type, kind, value) for kind, value in refs)
        try:
            numeric_type = int(character_type)
        except ValueError:
            continue
        if (
            1 <= numeric_type <= 5
            and refs
            and all(asset_ok((node.text or "")) for node in ref_nodes)
        ):
            asset_types.add(numeric_type)

    return BmlMetadata(
        parsed_signature=(raw_channel, tuple(characters)),
        channel=channel,
        mesh_texture_refs=frozenset(all_refs),
        asset_resolvable_types=frozenset(asset_types),
        catalog_eligible=bool(channel > 0 and asset_types and shop_name and shop_name != "--"),
    )


def audit_item_archive_join(
    root: Path = ROOT,
    manifest_path: Path = MANIFEST_REL,
) -> dict[str, object]:
    """Scan complete manifest-listed item archives and return a reproducible summary."""
    root = Path(root).resolve()
    manifest_path = Path(manifest_path)
    if not manifest_path.is_absolute():
        manifest_path = root / manifest_path
    inventory = json.loads(manifest_path.read_text(encoding="utf-8"))
    inventory_archives = inventory.get("archives")
    if not isinstance(inventory_archives, list):
        raise ValueError("asset inventory has no archive list")

    item_archive_records = [
        record for record in inventory_archives
        if ITEM_ARCHIVE_RE.fullmatch(Path(str(record.get("path", ""))).name)
    ]
    if not item_archive_records:
        raise ValueError("asset inventory lists no item*.pak archives")
    rows, rows_by_code, itemshop_path = _load_itemshop(root, inventory_archives)

    # Match the catalog's sort/insertion behavior only for the explicit comparison below.
    # The inventory scan itself always uses the complete manifest list, including paths a
    # root-only glob would miss.
    item_archive_records.sort(
        key=lambda record: _item_pak_sort_key(Path(str(record["path"])))
    )
    occurrences: dict[int, list[BmlOccurrence]] = defaultdict(list)
    archive_entries = 0
    numeric_occurrences = 0
    nested_item_paths = 0
    for record in item_archive_records:
        rel_path = str(record["path"])
        archive_path = _manifest_path(root, rel_path)
        if len(Path(rel_path).parts) > 1:
            nested_item_paths += 1
        with archive_path.open("rb") as stream:
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                digest = hashlib.sha256(mapped).hexdigest()
                if digest != record.get("sha256"):
                    raise ValueError(f"stale inventory SHA-256 for {rel_path}")
                parsed = parse_pak_buffer(mapped, rel_path)
                if parsed["entry_count"] != record.get("entry_count"):
                    raise ValueError(f"stale inventory entry count for {rel_path}")
                archive_entries += parsed["entry_count"]
                for entry in parsed["entries"]:
                    name = entry.get("name_cp950")
                    if not isinstance(name, str):
                        continue
                    basename = name.replace("\\", "/").rsplit("/", 1)[-1]
                    match = NUMERIC_BML_RE.fullmatch(basename)
                    if match is None:
                        continue
                    code = int(match.group(1))
                    start = int(entry["data_offset"])
                    size = int(entry["size_bytes"])
                    payload = bytes(mapped[start:start + size])
                    occurrences[code].append(BmlOccurrence(
                        code=code,
                        archive_path=rel_path,
                        size_bytes=size,
                        sha256=hashlib.sha256(payload).hexdigest(),
                        payload=payload,
                    ))
                    numeric_occurrences += 1

    row_join = Counter()
    blank_rows_with_exact_bml = 0
    for row in rows:
        folder = paknum_folder(row.pak_num)
        code_occurrences = occurrences.get(row.code, [])
        if folder is None:
            row_join["paknum_zero_no_folder"] += 1
            if code_occurrences:
                blank_rows_with_exact_bml += 1
        elif any(Path(item.archive_path).name.casefold() == folder.casefold()
                 for item in code_occurrences):
            row_join["exact_code_in_selected_paknum_archive"] += 1
        elif code_occurrences:
            row_join["exact_code_only_in_other_item_archive"] += 1
        else:
            row_join["no_exact_numeric_bml_anywhere"] += 1

    selector_branch_counts: dict[str, Counter[str]] = defaultdict(Counter)
    selector_examples: dict[str, list[tuple[int, str, list[str]]]] = defaultdict(list)
    for code, code_occurrences in sorted(occurrences.items()):
        decision = selector_decision(code, rows_by_code)
        branch = decision.branch
        if len(decision.folders) != 1:
            status = "multiple_paknum_targets"
            selected_folder = "<ambiguous>"
        else:
            selected = next(iter(decision.folders))
            if selected is None:
                status = "paknum_zero_no_folder"
                selected_folder = "<no-folder>"
            else:
                selected_folder = selected
                if any(Path(item.archive_path).name.casefold() == selected.casefold()
                       for item in code_occurrences):
                    status = "exact_numeric_bml_in_selected_folder"
                else:
                    status = "exact_numeric_bml_not_in_selected_folder"
        selector_branch_counts[branch][status] += 1
        if status != "exact_numeric_bml_in_selected_folder" and len(selector_examples[branch]) < 20:
            selector_examples[branch].append((
                code,
                selected_folder,
                sorted({Path(item.archive_path).name for item in code_occurrences}, key=str.casefold),
            ))

    # Use the catalog's own VFS map and loader only to reproduce its local reference
    # eligibility and current item set. This does not imply that its scan order is a
    # client-side archive priority.
    by_pak, any_entry, _, _ = _scan_vfs(root)
    asset_ok = _catalog_asset_resolver(root, by_pak, any_entry)
    catalog = load_catalog(root)
    shop_names: dict[int, str] = {}
    for row in rows:
        shop_names.setdefault(row.code, row.name)

    duplicate_groups = {
        code: entries for code, entries in occurrences.items() if len(entries) > 1
    }
    duplicate_summary = Counter()
    duplicate_samples: list[dict[str, object]] = []
    eligibility_examples: list[dict[str, object]] = []
    for code, entries in sorted(duplicate_groups.items()):
        duplicate_summary["duplicate_ids"] += 1
        duplicate_summary["extra_archive_occurrences"] += len(entries) - 1
        same_hash = len({entry.sha256 for entry in entries}) == 1
        duplicate_summary["identical_payload_ids" if same_hash else "differing_payload_ids"] += 1
        code_rows = rows_by_code.get(code, [])
        if not code_rows:
            duplicate_summary["duplicate_ids_without_itemshop_row"] += 1
            continue
        duplicate_summary["duplicate_ids_with_itemshop_row"] += 1
        folders = {paknum_folder(row.pak_num) for row in code_rows}
        if len(folders) != 1 or None in folders:
            duplicate_summary["zero_or_multiple_paknum_target_rows"] += 1
            continue
        target_folder = next(iter(folders))
        target = next((entry for entry in entries
                       if Path(entry.archive_path).name.casefold() == target_folder.casefold()), None)
        if target is None:
            duplicate_summary["paknum_target_not_in_duplicate_instances"] += 1
            continue
        duplicate_summary["paknum_target_in_duplicate_instances"] += 1
        catalog_winner = entries[-1]
        if catalog_winner.archive_path.casefold() == target.archive_path.casefold():
            duplicate_summary["catalog_sort_winner_matches_paknum"] += 1
            continue
        duplicate_summary["catalog_sort_winner_differs_from_paknum"] += 1
        if code in catalog.items:
            duplicate_summary["catalog_sort_mismatches_loaded"] += 1
        hash_differs = catalog_winner.sha256 != target.sha256
        if hash_differs:
            duplicate_summary["winner_payload_hash_differs"] += 1

        shop_name = shop_names.get(code, "")
        target_signature = _metadata_signature(target.payload, asset_ok, shop_name)
        winner_signature = _metadata_signature(catalog_winner.payload, asset_ok, shop_name)
        if target_signature is None or winner_signature is None:
            duplicate_summary["selector_metadata_parse_failure"] += 1
            metadata_differs = target_signature != winner_signature
        else:
            metadata_differs = target_signature.parsed_signature != winner_signature.parsed_signature
            if target_signature.channel != winner_signature.channel:
                duplicate_summary["channel_differs"] += 1
            if target_signature.mesh_texture_refs != winner_signature.mesh_texture_refs:
                duplicate_summary["mesh_texture_references_differ"] += 1
            if target_signature.asset_resolvable_types != winner_signature.asset_resolvable_types:
                duplicate_summary["asset_resolvable_character_type_set_differs"] += 1
            if target_signature.catalog_eligible != winner_signature.catalog_eligible:
                duplicate_summary["catalog_eligibility_differs"] += 1
                if target_signature.catalog_eligible and not winner_signature.catalog_eligible:
                    duplicate_summary["paknum_target_eligible_local_winner_rejected"] += 1
                    if code not in catalog.items:
                        duplicate_summary["eligibility_difference_absent_from_current_catalog"] += 1
                        if len(eligibility_examples) < 20:
                            eligibility_examples.append({
                                "code": code,
                                "paknum_folder": target_folder,
                                "catalog_winner": Path(catalog_winner.archive_path).name,
                                "target_channel": target_signature.channel,
                                "target_asset_types": sorted(target_signature.asset_resolvable_types),
                                "winner_channel": winner_signature.channel,
                                "winner_asset_types": sorted(winner_signature.asset_resolvable_types),
                                "current_catalog_has_item": False,
                            })
        if metadata_differs:
            duplicate_summary["selector_metadata_differs"] += 1
        if len(duplicate_samples) < 12:
            duplicate_samples.append({
                "code": code,
                "paknum_folder": target_folder,
                "catalog_winner": Path(catalog_winner.archive_path).name,
                "target_sha256": target.sha256,
                "winner_sha256": catalog_winner.sha256,
                "target_metadata": target_signature,
                "winner_metadata": winner_signature,
            })

    pkn_mismatch_rows: list[tuple[int, int, str, list[str]]] = []
    for row in rows:
        folder = paknum_folder(row.pak_num)
        if folder is None:
            continue
        code_occurrences = occurrences.get(row.code, [])
        if code_occurrences and not any(
            Path(item.archive_path).name.casefold() == folder.casefold()
            for item in code_occurrences
        ):
            pkn_mismatch_rows.append((
                row.code,
                row.line,
                folder,
                sorted({Path(item.archive_path).name for item in code_occurrences}, key=str.casefold),
            ))

    ambiguous_shop_codes = [
        (code, [(row.pak_num, row.line) for row in code_rows])
        for code, code_rows in sorted(rows_by_code.items())
        if len({paknum_folder(row.pak_num) for row in code_rows}) > 1
    ]
    blank_shop_codes = [
        (row.code, row.line, sorted({Path(item.archive_path).name for item in occurrences.get(row.code, [])}, key=str.casefold))
        for row in rows if paknum_folder(row.pak_num) is None
    ]

    return {
        "itemshop_path": itemshop_path,
        "itemshop_rows": len(rows),
        "itemshop_unique_codes": len(rows_by_code),
        "itemshop_duplicate_code_rows": {
            code: [(row.pak_num, row.name, row.line) for row in code_rows]
            for code, code_rows in rows_by_code.items() if len(code_rows) > 1
        },
        "item_archive_count": len(item_archive_records),
        "item_archive_entries": archive_entries,
        "nested_item_archive_paths": nested_item_paths,
        "numeric_bml_occurrences": numeric_occurrences,
        "numeric_bml_unique_codes": len(occurrences),
        "itemshop_rows_with_exact_bml_anywhere": sum(
            1 for row in rows if row.code in occurrences
        ),
        "itemshop_unique_codes_with_exact_bml_anywhere": len(set(rows_by_code) & set(occurrences)),
        "itemshop_unique_codes_without_exact_bml": len(set(rows_by_code) - set(occurrences)),
        "bml_unique_codes_without_itemshop_row": len(set(occurrences) - set(rows_by_code)),
        "blank_paknum_rows": sum(not row.pak_num.strip() for row in rows),
        "zero_paknum_rows": sum(bool(row.pak_num.strip()) and c_atoi(row.pak_num) == 0 for row in rows),
        "row_join": dict(row_join),
        "expected_archive_exact_code_matches": row_join["exact_code_in_selected_paknum_archive"],
        "expected_archive_exact_code_misses": (
            row_join["exact_code_only_in_other_item_archive"]
            + row_join["no_exact_numeric_bml_anywhere"]
        ),
        "blank_rows_with_exact_bml": blank_rows_with_exact_bml,
        "blank_shop_codes": blank_shop_codes,
        "pkn_mismatch_rows": pkn_mismatch_rows,
        "ambiguous_shop_codes": ambiguous_shop_codes,
        "selector_branch_counts": {
            branch: dict(counts) for branch, counts in selector_branch_counts.items()
        },
        "selector_branch_examples": dict(selector_examples),
        "current_catalog_item_count": len(catalog.items),
        "duplicate_summary": dict(duplicate_summary),
        "duplicate_samples": duplicate_samples,
        "eligibility_examples": eligibility_examples,
    }


def _print_report(report: dict[str, object]) -> None:
    print("Itemshop / item-archive join (manifest-listed archives; read-only)")
    print(
        f"  Archives: {report['item_archive_count']} item*.pak; "
        f"{report['item_archive_entries']:,} entries; "
        f"nested manifest paths={report['nested_item_archive_paths']}"
    )
    print(
        f"  Numeric i<code>.bml: {report['numeric_bml_occurrences']:,} occurrences / "
        f"{report['numeric_bml_unique_codes']:,} unique IDs"
    )
    print(
        f"  itemshop.txt: {report['itemshop_rows']:,} rows / "
        f"{report['itemshop_unique_codes']:,} unique ItemCodes; "
        f"exact-code BML intersection="
        f"{report['itemshop_unique_codes_with_exact_bml_anywhere']:,}; "
        f"without exact BML={report['itemshop_unique_codes_without_exact_bml']:,}; "
        f"BML IDs without table row={report['bml_unique_codes_without_itemshop_row']:,}"
    )
    print("  Itemshop row-level PakNum join:")
    row_join = report["row_join"]
    assert isinstance(row_join, dict)
    print(
        f"    expected-folder exact matches={report['expected_archive_exact_code_matches']:,}; "
        f"nonblank expected-folder misses={report['expected_archive_exact_code_misses']:,}; "
        f"blank PakNum rows={report['blank_paknum_rows']:,}; "
        f"literal zero PakNum rows={report['zero_paknum_rows']:,}"
    )
    print(
        f"    of expected-folder misses: exact code elsewhere="
        f"{row_join.get('exact_code_only_in_other_item_archive', 0):,}; "
        f"no exact numeric BML anywhere="
        f"{row_join.get('no_exact_numeric_bml_anywhere', 0):,}"
    )
    print("  Static selector branches over numeric BML IDs:")
    branches = report["selector_branch_counts"]
    assert isinstance(branches, dict)
    for branch in ("paknum-exact", "paknum-last-digit-1", "direct-code"):
        counts = branches.get(branch, {})
        print(f"    {branch}: {counts}")
    duplicates = report["duplicate_summary"]
    assert isinstance(duplicates, dict)
    print(
        "  Duplicate BML IDs: "
        f"{duplicates.get('duplicate_ids', 0)} groups / "
        f"{duplicates.get('extra_archive_occurrences', 0)} extra occurrences; "
        f"identical={duplicates.get('identical_payload_ids', 0)}, "
        f"differing={duplicates.get('differing_payload_ids', 0)}"
    )
    print(
        "  Among itemshop-linked duplicate groups with one nonzero PakNum target: "
        f"target present={duplicates.get('paknum_target_in_duplicate_instances', 0)}, "
        f"catalog sorted-overwrite winner agrees="
        f"{duplicates.get('catalog_sort_winner_matches_paknum', 0)}, "
        f"differs={duplicates.get('catalog_sort_winner_differs_from_paknum', 0)} "
        f"({duplicates.get('catalog_sort_mismatches_loaded', 0)} loaded in current catalog), "
        f"different hash={duplicates.get('winner_payload_hash_differs', 0)}, "
        f"different parsed BML metadata={duplicates.get('selector_metadata_differs', 0)}"
    )
    print(
        "    overlapping metadata categories: "
        f"mesh/texture refs={duplicates.get('mesh_texture_references_differ', 0)}, "
        f"channel={duplicates.get('channel_differs', 0)}, "
        f"asset-resolvable char-type set="
        f"{duplicates.get('asset_resolvable_character_type_set_differs', 0)}"
    )
    print(
        "    eligibility differs in "
        f"{duplicates.get('catalog_eligibility_differs', 0)} case(s); "
        f"PakNum target eligible/local winner rejected/current catalog absent="
        f"{duplicates.get('eligibility_difference_absent_from_current_catalog', 0)}"
    )
    for example in report["eligibility_examples"]:
        print(
            f"    {example['code']}: {example['paknum_folder']} "
            f"channel/types={example['target_channel']}/{example['target_asset_types']} vs "
            f"{example['catalog_winner']} "
            f"{example['winner_channel']}/{example['winner_asset_types']}"
        )
    if report["pkn_mismatch_rows"]:
        print("  Positive PakNum rows whose exact code occurs only in other item archives:")
        for code, line, target, actual in report["pkn_mismatch_rows"]:
            print(f"    line {line}: {code} -> {target}; exact code present in {', '.join(actual)}")
    if report["ambiguous_shop_codes"]:
        print("  Duplicate ItemCode rows with distinct modeled PakNum targets:")
        for code, values in report["ambiguous_shop_codes"]:
            print(f"    {code}: {values}")
    if report["blank_shop_codes"]:
        print("  Blank PakNum itemshop rows (code, line, exact-code archive instances):")
        for code, line, archives in report["blank_shop_codes"]:
            print(f"    {code}, line {line}: {', '.join(archives) if archives else 'no exact BML'}")
    print(
        "  Caveat: `_item_pak_sort_key` describes this local catalog's deterministic "
        "overwrite choice only; static resource-folder selection does not establish "
        "global client PAK precedence, runtime use, or a canonical duplicate winner."
    )


def main() -> None:
    _print_report(audit_item_archive_join())


if __name__ == "__main__":
    main()
