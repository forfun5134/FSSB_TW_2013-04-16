#!/usr/bin/env python3
"""Reproducible metadata-only inventory of the supplied FreeStyle client files.

This walks the client payload outside the analysis/documentation directories, validates
all root PGFN v2 archives, indexes every entry without extracting payload bytes, hashes
source files, detects duplicate virtual paths, and emits a complete Markdown appendix.
The generated files contain metadata only; they never include asset payloads or config
contents. CP950 filename decoding is strict so unrepresentable bytes are not silently
replaced. Alternative CP949 decoding is diagnostic only, never the canonical name.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import re
import struct
import zlib
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MANIFEST_REL = Path("tools/re/asset_inventory.json")
APPENDIX_REL = Path("docs/appendix-client-asset-index.md")
SCHEMA = "fs-client-asset-inventory-v1"
EXCLUDED_ROOTS = {".git", "docs", "server", "server-ts", "tools"}
EXCLUDED_ROOT_FILES = frozenset({".gitignore", "ruff.toml"})
EXCLUDED_COMPONENTS = frozenset({
    ".arena", ".cache", ".local", ".mypy_cache", ".next", ".nox", ".npm", ".nuxt",
    ".output", ".parcel-cache", ".playwright-cli", ".pytest_cache", ".ruff_cache",
    ".svelte-kit", ".tox", ".turbo", ".venv", ".vite", "__pycache__", "build",
    "coverage", "dist", "env", "node_modules", "out", "target", "venv",
})
ARCHIVE_FOOTER = struct.pack("<4sIII", b"ICUS", 1, 0, 0)
MAX_ENTRY_NAME_BYTES = 512
ARCHIVE_PROBE_EXTENSIONS = frozenset({
    ".bmp", ".cam", ".ev2", ".nsf", ".occ", ".png", ".ppi", ".pps", ".sap", ".smd",
})


class PakFormatError(ValueError):
    """A PGFN archive failed a structural invariant required for safe indexing."""


def _is_client_input(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    if rel.parts and rel.parts[0] in EXCLUDED_ROOTS:
        return False
    if any(part in EXCLUDED_COMPONENTS for part in rel.parts):
        return False
    if rel.as_posix() in EXCLUDED_ROOT_FILES:
        return False
    return path.is_file() and not path.is_symlink()


def iter_client_files(root: Path) -> list[Path]:
    """Return client/IDA inputs, excluding project trees and standard tooling/cache directories."""
    files = [p for p in root.rglob("*") if _is_client_input(p, root)]
    return sorted(files, key=lambda p: (p.relative_to(root).as_posix().casefold(),
                                        p.relative_to(root).as_posix()))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalise_raw_path(raw_name: bytes) -> bytes:
    """Slash-normalise and ASCII-case-fold a relative raw path for collision checks only."""
    return raw_name.replace(b"\\", b"/").lower()


def _extension_from_raw_name(raw_name: bytes) -> str:
    base = raw_name.replace(b"\\", b"/").rsplit(b"/", 1)[-1]
    dot = base.rfind(b".")
    if dot <= 0 or dot == len(base) - 1:
        return "<noext>"
    suffix = base[dot + 1:]
    try:
        return "." + suffix.decode("ascii", "strict").lower()
    except UnicodeDecodeError:
        return ".<non-ascii>"


def decode_pak_name(raw_name: bytes) -> tuple[str | None, str | None]:
    """Return strict CP950 name and an optional CP949 diagnostic candidate."""
    try:
        return raw_name.decode("cp950", "strict"), None
    except UnicodeDecodeError:
        try:
            return None, raw_name.decode("cp949", "strict")
        except UnicodeDecodeError:
            return None, None


def package_family(filename: str) -> str:
    stem = Path(filename).stem.casefold()
    match = re.fullmatch(r"([a-z_]+)(?:\d+)?", stem)
    return match.group(1) if match else stem


def _display_name(name_cp950: str | None, raw_name: bytes) -> str:
    if name_cp950 is not None:
        return name_cp950.replace("\\", "/")
    return f"[CP950 undecodable; raw={raw_name.hex()}]"


def parse_pak_buffer(data: Any, archive_name: str) -> dict[str, Any]:
    """Validate one PGFN archive and return entry offsets/metadata; payloads stay opaque.

    `data` may be bytes or a read-only mmap. The validated version-2 chain is contiguous:
    each entry name includes one final NUL, data starts immediately after the name, and
    next_off is exactly data_off + data_len. This is stricter than a best-effort extractor.
    """
    size = len(data)
    if size < 44:
        raise PakFormatError(f"{archive_name}: shorter than 28-byte header + 16-byte footer")
    if data[:4] != b"PGFN":
        raise PakFormatError(f"{archive_name}: bad PGFN magic {bytes(data[:4])!r}")
    version, = struct.unpack_from("<I", data, 4)
    if version != 2:
        raise PakFormatError(f"{archive_name}: expected PGFN version 2, got {version}")
    reserved = bytes(data[8:24])
    if reserved != bytes(16):
        raise PakFormatError(f"{archive_name}: non-zero reserved header bytes {reserved.hex()}")
    count, = struct.unpack_from("<I", data, 24)
    footer_offset = size - 16
    footer = bytes(data[footer_offset:])
    if footer != ARCHIVE_FOOTER:
        raise PakFormatError(f"{archive_name}: unexpected footer {footer.hex()}")
    if count > (footer_offset - 28) // 17:
        raise PakFormatError(f"{archive_name}: impossible entry_count={count}")

    entries: list[dict[str, Any]] = []
    local_paths: set[bytes] = set()
    local_duplicate_count = 0
    payload_bytes = 0
    extension_counts: Counter[str] = Counter()
    undecodable: list[dict[str, Any]] = []
    off = 28
    for index in range(count):
        if off + 16 > footer_offset:
            raise PakFormatError(f"{archive_name}: truncated entry header #{index} at 0x{off:X}")
        name_len, data_off, data_len, next_off = struct.unpack_from("<IIII", data, off)
        if not 1 <= name_len <= MAX_ENTRY_NAME_BYTES:
            raise PakFormatError(f"{archive_name}: invalid name length {name_len} at 0x{off:X}")
        name_end = off + 16 + name_len
        data_end = data_off + data_len
        if name_end > footer_offset or data_off != name_end or data_end > footer_offset:
            raise PakFormatError(
                f"{archive_name}: out-of-range/non-contiguous entry #{index} at 0x{off:X}"
            )
        if next_off != data_end or next_off <= off:
            raise PakFormatError(
                f"{archive_name}: invalid next_off=0x{next_off:X} at entry #{index}"
            )
        stored_name = bytes(data[off + 16:name_end])
        if not stored_name.endswith(b"\0") or b"\0" in stored_name[:-1]:
            raise PakFormatError(f"{archive_name}: malformed NUL-terminated name at 0x{off:X}")
        raw_name = stored_name[:-1]
        if not raw_name:
            raise PakFormatError(f"{archive_name}: empty filename at entry #{index}")
        slash_path = raw_name.replace(b"\\", b"/")
        if (slash_path.startswith(b"/")
                or re.match(rb"^[A-Za-z]:", slash_path)
                or any(seg == b".." for seg in slash_path.split(b"/"))):
            raise PakFormatError(f"{archive_name}: unsafe archive path bytes {raw_name.hex()}")
        norm = _normalise_raw_path(raw_name)
        if norm in local_paths:
            local_duplicate_count += 1
        local_paths.add(norm)
        name_cp950, cp949_candidate = decode_pak_name(raw_name)
        ext = _extension_from_raw_name(raw_name)
        entry = {
            "index": index,
            "header_offset": off,
            "data_offset": data_off,
            "size_bytes": data_len,
            "raw_name_hex": raw_name.hex(),
            "name_cp950": name_cp950,
            "name_cp949_candidate_diagnostic_only": cp949_candidate,
            "display_name": _display_name(name_cp950, raw_name),
            "path_key_hex": norm.hex(),
            "extension": ext,
        }
        entries.append(entry)
        extension_counts[ext] += 1
        payload_bytes += data_len
        if name_cp950 is None:
            undecodable.append({
                "entry_index": index,
                "header_offset": off,
                "raw_name_hex": raw_name.hex(),
                "cp949_candidate_diagnostic_only": cp949_candidate,
            })
        off = next_off

    if off != footer_offset:
        raise PakFormatError(
            f"{archive_name}: entry chain ends at 0x{off:X}, footer begins at 0x{footer_offset:X}"
        )
    return {
        "format": "PGFN",
        "version": version,
        "header_reserved_hex": reserved.hex(),
        "footer_hex": footer.hex(),
        "entry_count": count,
        "payload_bytes": payload_bytes,
        "directory_end_offset": off,
        "footer_offset": footer_offset,
        "local_duplicate_path_count": local_duplicate_count,
        "extension_counts": dict(sorted(extension_counts.items())),
        "undecodable_cp950_names": undecodable,
        "entries": entries,
    }


def _decode_xor_xml(payload: bytes) -> bytes:
    stripped = payload.lstrip()
    if stripped.startswith(b"<"):
        return payload
    return bytes(byte ^ 0xFF for byte in payload)


def _xml_diagnostic(payload: bytes) -> tuple[str, str | None, str | None]:
    """Classify XML-like asset without adopting a non-CP950 encoding as canonical."""
    if not payload:
        return "empty_payload", None, None
    decoded = _decode_xor_xml(payload)
    try:
        text = decoded.decode("cp950", "strict")
    except UnicodeDecodeError:
        alt: str | None = None
        for codec in ("cp949", "cp932", "gb18030"):
            try:
                ET.fromstring(decoded.decode(codec, "strict"))
                alt = codec
                break
            except (UnicodeDecodeError, ET.ParseError):
                continue
        return "cp950_decode_error", alt, None
    try:
        ET.fromstring(text)
        return "xml_ok", None, None
    except ET.ParseError as exc:
        return "xml_parse_error", None, str(exc)[:160]


def _png_diagnostic(payload: bytes) -> tuple[str, int | None, int | None, int]:
    """Check PNG chunk boundaries, CRCs, the IHDR dimensions, IDAT, and final IEND.

    This validates the container structure and chunk checksums, but intentionally does not
    inflate IDAT or claim that a renderer will accept every color/profile combination.
    """
    if not payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return "signature_mismatch", None, None, 0
    offset = 8
    chunks = 0
    width: int | None = None
    height: int | None = None
    saw_idat = False
    while offset < len(payload):
        if offset + 12 > len(payload):
            return "truncated_chunk_header", width, height, chunks
        length, = struct.unpack_from(">I", payload, offset)
        kind = payload[offset + 4:offset + 8]
        end = offset + 12 + length
        if end > len(payload):
            return "truncated_chunk", width, height, chunks
        expected_crc, = struct.unpack_from(">I", payload, end - 4)
        actual_crc = zlib.crc32(payload[offset + 4:end - 4]) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            return f"crc_mismatch_{kind.decode('ascii', 'replace')}", width, height, chunks
        if chunks == 0:
            if kind != b"IHDR":
                return "first_chunk_not_ihdr", width, height, chunks
            if length != 13:
                return "invalid_ihdr_length", width, height, chunks
            width, height = struct.unpack_from(">II", payload, offset + 8)
            if width == 0 or height == 0:
                return "zero_dimensions", width, height, chunks
        elif kind == b"IHDR":
            return "duplicate_ihdr", width, height, chunks
        if kind == b"IDAT":
            saw_idat = True
        chunks += 1
        if kind == b"IEND":
            if length != 0:
                return "invalid_iend_length", width, height, chunks
            if end != len(payload):
                return "trailing_bytes_after_iend", width, height, chunks
            if not saw_idat:
                return "missing_idat", width, height, chunks
            return "png_structural_crc_ok", width, height, chunks
        offset = end
    return "missing_iend", width, height, chunks


def _probe_archive_asset(extension: str, payload: bytes) -> tuple[str, dict[str, int]] | None:
    """Return a narrow, format-specific signature result; never infer full semantics."""
    if extension == ".png":
        status, width, height, chunks = _png_diagnostic(payload)
        details = {"chunk_count": chunks}
        if width is not None and height is not None:
            details.update({"width": width, "height": height})
        return status, details
    if extension == ".smd":
        return ("smd_header_sskf" if payload.startswith(b"SSKF") else "smd_header_other", {})
    if extension == ".sap":
        if len(payload) < 8 or payload[:4] != b"SAMF":
            return "sap_header_other", {}
        version, = struct.unpack_from("<I", payload, 4)
        return ("sap_header_samf_v2" if version == 2 else "sap_header_other_version",
                {"version": version})
    if extension == ".bmp":
        return ("bmp_signature_bm" if payload.startswith(b"BM") else "bmp_signature_other", {})
    expected = {
        ".cam": b";Camera",
        ".ppi": b";Particle",
        ".pps": b";EffectA",
        ".ev2": b"$Environ",
        ".nsf": b"NeoStage",
    }.get(extension)
    if expected is not None:
        return ("header_prefix_match" if payload.startswith(expected) else "header_prefix_other", {})
    if extension == ".occ":
        if len(payload) < 8 or payload[:4] != b"OCCD":
            return "occ_header_other", {}
        version, = struct.unpack_from("<I", payload, 4)
        return ("occ_header_occd_v1" if version == 1 else "occ_header_other_version",
                {"version": version})
    return None


def _wav_diagnostic(payload: bytes) -> dict[str, Any]:
    """Inspect RIFF/WAVE size/chunk framing without decoding audio samples."""
    if len(payload) < 12 or payload[:4] != b"RIFF" or payload[8:12] != b"WAVE":
        return {"status": "not_riff_wave", "riff_size_delta_bytes": None, "format": None}
    riff_end = 8 + struct.unpack_from("<I", payload, 4)[0]
    size_delta = riff_end - len(payload)
    scan_end = min(riff_end, len(payload))
    if scan_end < 12:
        return {"status": "invalid_riff_size", "riff_size_delta_bytes": size_delta, "format": None}
    offset = 12
    format_fields: dict[str, int] | None = None
    has_data = False
    while offset < scan_end:
        if offset + 8 > scan_end:
            return {"status": "riff_chunk_header_truncated", "riff_size_delta_bytes": size_delta,
                    "format": format_fields}
        kind = payload[offset:offset + 4]
        chunk_size, = struct.unpack_from("<I", payload, offset + 4)
        chunk_end = offset + 8 + chunk_size
        padded_end = chunk_end + (chunk_size & 1)
        if padded_end > scan_end:
            return {"status": "riff_chunk_out_of_bounds", "riff_size_delta_bytes": size_delta,
                    "format": format_fields}
        if kind == b"fmt ":
            if chunk_size < 16:
                return {"status": "riff_fmt_too_short", "riff_size_delta_bytes": size_delta,
                        "format": format_fields}
            audio_format, channels, sample_rate, _, _, bits_per_sample = struct.unpack_from(
                "<HHIIHH", payload, offset + 8
            )
            format_fields = {
                "audio_format": audio_format,
                "channels": channels,
                "sample_rate_hz": sample_rate,
                "bits_per_sample": bits_per_sample,
                "fmt_chunk_bytes": chunk_size,
            }
        elif kind == b"data":
            has_data = True
        offset = padded_end
    if format_fields is None or not has_data:
        return {"status": "riff_missing_fmt_or_data", "riff_size_delta_bytes": size_delta,
                "format": format_fields}
    if size_delta == 0:
        status = "riff_size_matches_file"
    elif size_delta == 8:
        status = "riff_size_field_over_by_8"
    else:
        status = "riff_size_field_mismatch"
    return {"status": status, "riff_size_delta_bytes": size_delta, "format": format_fields}


def _pe_signature_status(path: Path) -> str:
    """Check only MZ and the PE signature named by e_lfanew; do not parse PE sections."""
    with path.open("rb") as stream:
        dos_header = stream.read(64)
        if len(dos_header) < 64 or dos_header[:2] != b"MZ":
            return "not_mz"
        pe_offset, = struct.unpack_from("<I", dos_header, 0x3C)
        if pe_offset > path.stat().st_size - 4:
            return "pe_signature_out_of_range"
        stream.seek(pe_offset)
        return "pe_signature_ok" if stream.read(4) == b"PE\0\0" else "missing_pe_signature"


def _probe_loose_asset(path: Path) -> tuple[str, dict[str, Any]] | None:
    """Return header-only diagnostics for selected loose media/runtime files."""
    extension = path.suffix.casefold()
    if extension == ".wav":
        result = _wav_diagnostic(path.read_bytes())
        return str(result["status"]), result
    if extension == ".mp3":
        with path.open("rb") as stream:
            prefix = stream.read(10)
        if prefix.startswith(b"ID3"):
            status = "id3_header"
        elif len(prefix) >= 2 and prefix[0] == 0xFF and prefix[1] & 0xE0 == 0xE0:
            status = "mpeg_frame_sync_prefix"
        else:
            status = "other_prefix"
        return status, {}
    if extension == ".bmp":
        with path.open("rb") as stream:
            status = "bmp_signature_bm" if stream.read(2) == b"BM" else "bmp_signature_other"
        return status, {}
    if extension in {".asi", ".dll", ".exe", ".flt", ".m3d"}:
        return _pe_signature_status(path), {}
    return None


def _category_for_loose_file(rel: str) -> str:
    suffix = Path(rel).suffix.casefold()
    low = rel.casefold()
    if low.startswith("sound/"):
        return "loose-audio-or-audio-runtime"
    if low.startswith("shader/") or suffix in {".vs", ".ps"}:
        return "shader-or-rendering-input"
    if low.startswith("dreamai/") and suffix == ".lub":
        return "compiled-client-lua-bytecode"
    if low.startswith("work_dreamai/script/") and suffix == ".lua":
        return "lua-source-reference"
    if low.startswith("work_dreamai/"):
        return "lua-toolchain-or-source-worktree"
    if low.startswith("hackshield/") or low == "hackshield.hsb":
        return "anti-cheat-or-updater-runtime"
    if low.endswith(".pak"):
        return "client-pgfn-package"
    if low == "option.ini":
        return "sensitive-launcher-config-content-not-indexed"
    if low == "game.cfg":
        return "client-local-settings"
    if low == "fullfileinfo.patch":
        return "opaque-patch-metadata"
    if low == "freestyleu_devm.exe.c":
        return "ida-decompiler-source"
    if low.endswith((".exe", ".dll", ".asi")):
        return "client-runtime-binary"
    if low.endswith((".log", ".dmp")) or low in {"ad_log.txt", "characterloadflag.log", "launcher.log"}:
        return "runtime-log-or-dump"
    if low.startswith(("snapshot/", "replay/")):
        return "empty-or-local-feature-placeholder"
    return "other-client-input"


def _collect_duplicate_groups(packages: list[dict[str, Any]], root: Path) -> list[dict[str, Any]]:
    by_key: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    for package in packages:
        for entry in package["entries"]:
            by_key[entry["path_key_hex"]].append((package["path"], entry))
    duplicate_keys = {key: refs for key, refs in by_key.items() if len(refs) > 1}
    by_archive: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    for key, refs in duplicate_keys.items():
        for archive, entry in refs:
            by_archive[archive].append((key, entry))

    hashes: dict[tuple[str, int], str] = {}
    for rel, refs in by_archive.items():
        path = root / rel
        with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for _, entry in refs:
                start = entry["data_offset"]
                end = start + entry["size_bytes"]
                hashes[(rel, entry["index"])] = hashlib.sha256(mm[start:end]).hexdigest()

    output: list[dict[str, Any]] = []
    for key, refs in sorted(duplicate_keys.items(), key=lambda row: bytes.fromhex(row[0])):
        occurrences = []
        for archive, entry in refs:
            occurrences.append({
                "archive": archive,
                "entry_index": entry["index"],
                "data_offset": entry["data_offset"],
                "size_bytes": entry["size_bytes"],
                "payload_sha256": hashes[(archive, entry["index"])],
            })
        digest_set = {row["payload_sha256"] for row in occurrences}
        raw_variants = {
            bytes.fromhex(entry["raw_name_hex"]).replace(b"\\", b"/")
            for _, entry in refs
        }
        name = next((entry["name_cp950"] for _, entry in refs if entry["name_cp950"] is not None), None)
        output.append({
            "path_key_hex": key,
            "display_path": name.replace("\\", "/") if name else f"[raw path bytes {key}]",
            "reference_count": len(occurrences),
            "case_only_spelling_variant_count": max(0, len(raw_variants) - 1),
            "distinct_payload_count": len(digest_set),
            "all_payloads_identical": len(digest_set) == 1,
            "occurrences": occurrences,
        })
    return output


def build_inventory(root: Path = ROOT) -> dict[str, Any]:
    root = root.resolve()
    client_files = iter_client_files(root)
    archive_paths = [p for p in client_files if p.suffix.casefold() == ".pak"]
    loose_paths = [p for p in client_files if p.suffix.casefold() != ".pak"]
    packages: list[dict[str, Any]] = []
    extension_totals: Counter[str] = Counter()
    families: dict[str, dict[str, Any]] = {}
    xml_entries: list[dict[str, Any]] = []
    archive_name_keys: dict[str, list[str]] = defaultdict(list)
    archive_probe_counts: dict[str, Counter[str]] = defaultdict(Counter)
    archive_png_dimensions: Counter[tuple[int, int]] = Counter()
    archive_sap_versions: Counter[str] = Counter()
    archive_occ_versions: Counter[str] = Counter()
    archive_probe_exceptions: list[dict[str, Any]] = []
    total_payload = 0
    total_archive_bytes = 0

    for path in archive_paths:
        rel = path.relative_to(root).as_posix()
        with path.open("rb") as stream:
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                parsed = parse_pak_buffer(mm, path.name)
                for entry in parsed["entries"]:
                    start = entry["data_offset"]
                    end = start + entry["size_bytes"]
                    extension = entry["extension"]
                    if extension in {".bml", ".xml"}:
                        status, alt, error = _xml_diagnostic(bytes(mm[start:end]))
                        if status != "xml_ok":
                            xml_entries.append({
                                "archive": rel,
                                "entry_index": entry["index"],
                                "name": entry["display_name"],
                                "extension": extension,
                                "size_bytes": entry["size_bytes"],
                                "status": status,
                                "alternative_decoder_diagnostic_only": alt,
                                "parse_error": error,
                            })
                    probe_end = end if extension == ".png" else min(end, start + 16)
                    probe = (
                        _probe_archive_asset(extension, bytes(mm[start:probe_end]))
                        if extension in ARCHIVE_PROBE_EXTENSIONS else None
                    )
                    if probe is not None:
                        status, details = probe
                        archive_probe_counts[extension][status] += 1
                        if extension == ".png" and "width" in details:
                            archive_png_dimensions[(details["width"], details["height"])] += 1
                        if extension == ".sap" and "version" in details:
                            archive_sap_versions[str(details["version"])] += 1
                        if extension == ".occ" and "version" in details:
                            archive_occ_versions[str(details["version"])] += 1
                        successful = {
                            ".png": "png_structural_crc_ok",
                            ".smd": "smd_header_sskf",
                            ".sap": "sap_header_samf_v2",
                            ".bmp": "bmp_signature_bm",
                            ".cam": "header_prefix_match",
                            ".ppi": "header_prefix_match",
                            ".pps": "header_prefix_match",
                            ".ev2": "header_prefix_match",
                            ".nsf": "header_prefix_match",
                            ".occ": "occ_header_occd_v1",
                        }[extension]
                        if status != successful:
                            archive_probe_exceptions.append({
                                "archive": rel,
                                "entry_index": entry["index"],
                                "name": entry["display_name"],
                                "extension": extension,
                                "size_bytes": entry["size_bytes"],
                                "status": status,
                                **details,
                            })
                for ext, count in parsed["extension_counts"].items():
                    extension_totals[ext] += count
        size = path.stat().st_size
        family = package_family(path.name)
        package = {
            "path": rel,
            "family": family,
            "size_bytes": size,
            "sha256": sha256_file(path),
            **parsed,
        }
        packages.append(package)
        total_archive_bytes += size
        total_payload += parsed["payload_bytes"]
        archive_name_keys[path.name.casefold()].append(rel)
        family_row = families.setdefault(family, {
            "package_count": 0,
            "archive_bytes": 0,
            "entry_count": 0,
            "payload_bytes": 0,
            "extensions": Counter(),
            "archives": [],
        })
        family_row["package_count"] += 1
        family_row["archive_bytes"] += size
        family_row["entry_count"] += parsed["entry_count"]
        family_row["payload_bytes"] += parsed["payload_bytes"]
        family_row["archives"].append(rel)
        family_row["extensions"].update(parsed["extension_counts"])

    duplicate_groups = _collect_duplicate_groups(packages, root)
    loose_files: list[dict[str, Any]] = []
    loose_extension_counts: Counter[str] = Counter()
    loose_probe_counts: dict[str, Counter[str]] = defaultdict(Counter)
    loose_wav_formats: Counter[tuple[int, int, int, int, int]] = Counter()
    loose_wav_size_deltas: Counter[int] = Counter()
    loose_probe_exceptions: list[dict[str, Any]] = []
    category_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"files": 0, "bytes": 0})
    loose_bytes = 0
    for path in loose_paths:
        rel = path.relative_to(root).as_posix()
        size = path.stat().st_size
        category = _category_for_loose_file(rel)
        loose_files.append({
            "path": rel,
            "category": category,
            "size_bytes": size,
            "sha256": sha256_file(path),
        })
        extension = path.suffix.casefold()
        loose_extension_counts[extension or "<noext>"] += 1
        probe = _probe_loose_asset(path)
        if probe is not None:
            status, details = probe
            loose_probe_counts[extension][status] += 1
            if extension == ".wav":
                delta = details.get("riff_size_delta_bytes")
                if delta is not None:
                    loose_wav_size_deltas[delta] += 1
                fmt = details.get("format")
                if fmt is not None:
                    loose_wav_formats[(fmt["audio_format"], fmt["channels"],
                                       fmt["sample_rate_hz"], fmt["bits_per_sample"],
                                       fmt["fmt_chunk_bytes"])] += 1
            successful = {
                ".wav": {"riff_size_matches_file", "riff_size_field_over_by_8"},
                ".mp3": {"id3_header", "mpeg_frame_sync_prefix"},
                ".bmp": {"bmp_signature_bm"},
                ".asi": {"pe_signature_ok"},
                ".dll": {"pe_signature_ok"},
                ".exe": {"pe_signature_ok"},
                ".flt": {"pe_signature_ok"},
                ".m3d": {"pe_signature_ok"},
            }[extension]
            if status not in successful:
                loose_probe_exceptions.append({
                    "path": rel,
                    "extension": extension,
                    "size_bytes": size,
                    "status": status,
                    **details,
                })
        category_counts[category]["files"] += 1
        category_counts[category]["bytes"] += size
        loose_bytes += size

    casefold_archive_collisions = [
        {"casefold_name": key, "paths": sorted(paths)}
        for key, paths in sorted(archive_name_keys.items()) if len(paths) > 1
    ]
    bml_stats = Counter()
    xml_stats = Counter()
    for package in packages:
        for ext, count in package["extension_counts"].items():
            if ext == ".bml":
                bml_stats["total"] += count
            elif ext == ".xml":
                xml_stats["total"] += count
    for issue in xml_entries:
        bucket = bml_stats if issue["extension"] == ".bml" else xml_stats
        bucket[issue["status"]] += 1
        if issue.get("alternative_decoder_diagnostic_only"):
            bucket["alternative_decoder_accepted_xml"] += 1
    bml_stats["xml_ok_cp950_xor_aware"] = bml_stats["total"] - sum(
        bml_stats[key] for key in ("cp950_decode_error", "xml_parse_error", "empty_payload")
    )
    xml_stats["xml_ok_cp950_xor_aware"] = xml_stats["total"] - sum(
        xml_stats[key] for key in ("cp950_decode_error", "xml_parse_error", "empty_payload")
    )

    format_diagnostics = {
        "scope": (
            "Signature and lightweight container checks only; no asset payload is extracted. "
            "Successful probes do not prove client reader semantics, renderability, or runtime use."
        ),
        "archive_payloads": {
            extension: {
                "total": sum(counts.values()),
                "results": dict(sorted(counts.items())),
            }
            for extension, counts in sorted(archive_probe_counts.items())
        },
        "archive_png_dimensions": [
            {"width": width, "height": height, "count": count}
            for (width, height), count in sorted(
                archive_png_dimensions.items(), key=lambda row: (-row[1], row[0])
            )
        ],
        "archive_sap_versions": dict(sorted(archive_sap_versions.items())),
        "archive_occ_versions": dict(sorted(archive_occ_versions.items())),
        "loose_files": {
            extension: {
                "total": sum(counts.values()),
                "results": dict(sorted(counts.items())),
            }
            for extension, counts in sorted(loose_probe_counts.items())
        },
        "loose_wav_riff_size_delta_bytes": {
            str(delta): count for delta, count in sorted(loose_wav_size_deltas.items())
        },
        "loose_wav_format_classes": [
            {
                "audio_format_tag": audio_format,
                "channels": channels,
                "sample_rate_hz": sample_rate,
                "bits_per_sample": bits,
                "fmt_chunk_bytes": fmt_bytes,
                "count": count,
            }
            for (audio_format, channels, sample_rate, bits, fmt_bytes), count
            in sorted(loose_wav_formats.items())
        ],
        "probe_observations": sorted(
            archive_probe_exceptions + loose_probe_exceptions,
            key=lambda row: (row.get("archive", row.get("path", "")),
                             row.get("entry_index", -1), row.get("status", "")),
        ),
    }

    family_rows = []
    for family, row in sorted(families.items()):
        family_rows.append({
            "family": family,
            "package_count": row["package_count"],
            "archive_bytes": row["archive_bytes"],
            "entry_count": row["entry_count"],
            "payload_bytes": row["payload_bytes"],
            "extensions": dict(sorted(row["extensions"].items())),
            "archives": row["archives"],
        })

    total_entry_count = sum(package["entry_count"] for package in packages)
    unique_normalized_path_count = total_entry_count - sum(
        group["reference_count"] - 1 for group in duplicate_groups
    )
    unique_raw_path_spelling_count = len({
        entry["raw_name_hex"] for package in packages for entry in package["entries"]
    })
    case_only_path_variant_count = sum(
        group["case_only_spelling_variant_count"] for group in duplicate_groups
    )
    duplicate_identical = sum(group["all_payloads_identical"] for group in duplicate_groups)
    duplicate_different = len(duplicate_groups) - duplicate_identical
    cp950_name_issues = [
        {"archive": package["path"], **issue}
        for package in packages for issue in package["undecodable_cp950_names"]
    ]
    return {
        "schema": SCHEMA,
        "scope": {
            "description": "Snapshot of regular non-symlink files present in this checkout; excludes root .git/, docs/, server/, tools/, any __pycache__ component, and root .gitignore.",
            "included_roots": "all remaining files and directories; nested files are included",
            "archive_scan": "all client-origin files with a case-insensitive .pak suffix",
            "payload_policy": "metadata and bounded signature diagnostics only; no files are extracted and no payload bytes are written",
            "filename_policy": "CP950 strict; CP949 alternatives are diagnostics only",
            "completeness_boundary": "A complete index of this scanner scope is not proof that the supplied checkout contains every client/official asset or that static probes match stock-client/runtime readers.",
        },
        "summary": {
            "client_file_count": len(client_files),
            "client_bytes": sum(path.stat().st_size for path in client_files),
            "loose_file_count": len(loose_files),
            "loose_bytes": loose_bytes,
            "archive_count": len(packages),
            "archive_bytes": total_archive_bytes,
            "archive_payload_bytes": total_payload,
            "archive_count_by_version": dict(sorted(Counter(str(p["version"]) for p in packages).items())),
            "archive_family_count": len(family_rows),
            "entry_count": total_entry_count,
            "unique_normalized_virtual_paths": unique_normalized_path_count,
            "unique_raw_path_spellings": unique_raw_path_spelling_count,
            "entry_extension_counts": dict(sorted(extension_totals.items())),
            "loose_extension_counts": dict(sorted(loose_extension_counts.items())),
            "loose_category_counts": dict(sorted(category_counts.items())),
            "archive_duplicate_path_groups": len(duplicate_groups),
            "archive_duplicate_path_references": sum(g["reference_count"] for g in duplicate_groups),
            "duplicate_groups_byte_identical": duplicate_identical,
            "duplicate_groups_with_differing_payloads": duplicate_different,
            "case_only_entry_path_variants": case_only_path_variant_count,
            "casefold_archive_filename_collisions": len(casefold_archive_collisions),
            "local_duplicate_paths_inside_archive": sum(p["local_duplicate_path_count"] for p in packages),
            "strict_cp950_filename_decode_failures": len(cp950_name_issues),
            "bml": dict(sorted(bml_stats.items())),
            "xml": dict(sorted(xml_stats.items())),
        },
        "package_families": family_rows,
        "archives": packages,
        "loose_files": loose_files,
        "duplicate_virtual_paths": duplicate_groups,
        "casefold_archive_filename_collisions": casefold_archive_collisions,
        "cp950_filename_decode_issues": cp950_name_issues,
        "xml_asset_diagnostics": xml_entries,
        "format_diagnostics": format_diagnostics,
    }


def _md(value: Any) -> str:
    text = str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").replace("`", "&#96;")


def _format_count_map(counts: dict[str, int]) -> str:
    return ", ".join(f"`{_md(name)}` {count:,}" for name, count in sorted(counts.items())) or "—"


def render_appendix(manifest: dict[str, Any]) -> str:
    summary = manifest["summary"]
    lines = [
        "<!-- Generated by tools/re/asset_inventory.py; do not edit by hand. -->",
        "# Client asset index — checkout-snapshot metadata listing",
        "",
        "> This is a complete index only of the client-origin files in this checkout that the scanner includes; it is not proof that the checkout contains every historical, official, or runtime-loaded asset. It records names, sizes, offsets, file hashes, and bounded signature diagnostics only. No files are extracted and no payload bytes or configuration contents are reproduced. Rebuild/check with `python3 tools/re/asset_inventory.py` and `--check`.",
        "",
        "> Static PGFN parsing, file signatures, and XML heuristics do not establish stock-client runtime behavior, asset-reader semantics, package mount order, or official server policy. SHA-256 values identify these local bytes; they are not provenance or authenticity claims.",
        "",
        "Observed PGFN disk layout: 28-byte header (`PGFN`, little-endian version/count fields and reserved bytes), chained 16-byte little-endian entry records (`name_len`, absolute `data_off`, `data_len`, `next_off`) followed by a NUL-terminated name and opaque payload, then the 16-byte `ICUS,1,0,0` footer. The client loader statically checks `PGFN` and accepts version values up to 2; all archives in this snapshot are version 2. The inventory parser requires the observed v2 invariants, including contiguous names/payloads and exact chain termination. This is a structural cross-check, not a full payload or runtime-reader validation.",
        "",
        "Hex-Rays static clues: `sub_B2E0B0` checks the PGFN magic/version; `sub_B2DE20` reads variable-length names; `sub_B2E340` builds 0x18-byte index records; `sub_B2E6C0` sorts those records via `sub_B2E700` (`strcmp` comparator). `sub_B319D0` checks a filesystem path, while `sub_B310D0`/`sub_B31590` operate on internal lookup arrays. This evidence does not establish archive mount precedence, a runtime collision, or which duplicate wins.",
        "",
        "## Snapshot summary",
        "",
        "| Measure | Count / bytes |",
        "|---|---:|",
        f"| Client-origin input files | {summary['client_file_count']:,} / {summary['client_bytes']:,} bytes |",
        f"| Loose files (outside PAK) | {summary['loose_file_count']:,} / {summary['loose_bytes']:,} bytes |",
        f"| PGFN archives | {summary['archive_count']:,} / {summary['archive_bytes']:,} bytes |",
        f"| Archive payload bytes | {summary['archive_payload_bytes']:,} |",
        f"| PGFN entries / unique normalized virtual paths | {summary['entry_count']:,} / {summary['unique_normalized_virtual_paths']:,} |",
        f"| Unique raw path spellings across archives | {summary['unique_raw_path_spellings']:,} |",
        f"| Duplicate normalized-path groups (references) | {summary['archive_duplicate_path_groups']:,} ({summary['archive_duplicate_path_references']:,}) |",
        f"| Same-byte / differing-byte duplicate groups | {summary['duplicate_groups_byte_identical']:,} / {summary['duplicate_groups_with_differing_payloads']:,} |",
        f"| Case-only spelling variants beyond first | {summary['case_only_entry_path_variants']:,} |",
        f"| Local duplicate entries / case-insensitive archive-name collisions | {summary['local_duplicate_paths_inside_archive']:,} / {summary['casefold_archive_filename_collisions']:,} |",
        f"| Strict CP950 filename decode failures | {summary['strict_cp950_filename_decode_failures']:,} |",
        "",
        "Normalized path keys convert backslashes to slashes and apply ASCII-only lowercase; they do not Unicode-casefold. Raw path spellings retain original bytes. Duplicate grouping is a local index comparison, not evidence that the client resolves all packages in one global namespace.",
        "",
        "## Package-family and extension summaries",
        "",
        "Family labels are mechanical filename groupings: a trailing decimal suffix is removed from a lowercase ASCII stem (for example, `res40.pak` → `res`, `ui_pop_roomjoin.pak` stays `ui_pop_roomjoin`). They are not asserted client subsystems.",
        "",
        "| Family | Archives | Entries | Payload bytes | Entry extensions and counts |",
        "|---|---:|---:|---:|---|",
    ]
    for family in manifest["package_families"]:
        lines.append(
            f"| `{_md(family['family'])}` | {family['package_count']:,} | {family['entry_count']:,} | "
            f"{family['payload_bytes']:,} | {_format_count_map(family['extensions'])} |"
        )
    lines.extend([
        "",
        "### PAK entry extension totals",
        "",
        "| Extension | Entries |",
        "|---|---:|",
    ])
    for extension, count in sorted(summary["entry_extension_counts"].items()):
        lines.append(f"| `{_md(extension)}` | {count:,} |")
    lines.extend([
        "",
        "### Loose-file type totals",
        "",
        "| Extension | Files |",
        "|---|---:|",
    ])
    for extension, count in sorted(summary["loose_extension_counts"].items()):
        lines.append(f"| `{_md(extension)}` | {count:,} |")
    lines.extend([
        "",
        "### Loose-file byte categories",
        "",
        "Classification is extension/path heuristic only; it does not establish whether a binary is loaded or an asset is active.",
        "",
        "| Classification | Files | Bytes |",
        "|---|---:|---:|",
    ])
    for category, row in sorted(summary["loose_category_counts"].items()):
        lines.append(f"| `{_md(category)}` | {row['files']:,} | {row['bytes']:,} |")
    lines.extend([
        "",
        "## Loose client-origin files",
        "",
        "Hashes cover the complete source file bytes. `Option.ini` is indexed by path, size and digest only; its contents are intentionally not reproduced.",
        "",
        "| Path | Classification | Bytes | SHA-256 |",
        "|---|---|---:|---|",
    ])
    for row in manifest["loose_files"]:
        lines.append(
            f"| `{_md(row['path'])}` | {_md(row['category'])} | {row['size_bytes']:,} | `{row['sha256']}` |"
        )

    lines.extend([
        "",
        "## PAK archive manifest",
        "",
        "Archive hashes identify the exact supplied outer file. Entry payload hashes are only added to duplicate-path rows below; the full archive digest covers all contained bytes.",
        "",
        "| Archive | Family | Version | Bytes | Entries | Payload bytes | SHA-256 |",
        "|---|---|---:|---:|---:|---:|---|",
    ])
    for package in manifest["archives"]:
        lines.append(
            f"| `{_md(package['path'])}` | `{_md(package['family'])}` | {package['version']} | "
            f"{package['size_bytes']:,} | {package['entry_count']:,} | {package['payload_bytes']:,} | `{package['sha256']}` |"
        )

    diagnostics = manifest["format_diagnostics"]
    lines.extend([
        "",
        "## Payload signature and container spot checks",
        "",
        f"{diagnostics['scope']}",
        "",
        "### Selected PAK payload suffixes",
        "",
        "| Extension | Entries probed | Observed results |",
        "|---|---:|---|",
    ])
    for extension, row in sorted(diagnostics["archive_payloads"].items()):
        lines.append(
            f"| `{_md(extension)}` | {row['total']:,} | {_format_count_map(row['results'])} |"
        )
    lines.extend([
        "",
        "PNG validation checks signature, first IHDR, non-zero dimensions, chunk bounds, per-chunk CRC, at least one IDAT, and final IEND exactly at EOF; it does not inflate IDAT or test renderer compatibility.",
        "",
        "| PNG dimensions | Entries |",
        "|---|---:|",
    ])
    for row in diagnostics["archive_png_dimensions"]:
        lines.append(f"| {row['width']} × {row['height']} | {row['count']:,} |")
    lines.extend([
        "",
        f"`.sap` little-endian version probes: {_format_count_map(diagnostics['archive_sap_versions'])}.",
        f"`.occ` little-endian version probes: {_format_count_map(diagnostics['archive_occ_versions'])}.",
        "These header bytes do not reveal full SMD/SAP/OCC schemas or runtime consumers.",
        "",
        "### Selected loose-file probes",
        "",
        "| Extension | Files probed | Observed results |",
        "|---|---:|---|",
    ])
    for extension, row in sorted(diagnostics["loose_files"].items()):
        lines.append(
            f"| `{_md(extension)}` | {row['total']:,} | {_format_count_map(row['results'])} |"
        )
    lines.extend([
        "",
        "WAVE size delta is `8 + RIFF size field - physical file bytes`; `+8` means the stored RIFF size equals physical file length rather than the RIFF-specified length-minus-eight. Such rows are reported as a header observation, not automatically classified as corrupt.",
        "",
        "| WAVE RIFF size delta (bytes) | Files |",
        "|---:|---:|",
    ])
    for delta, count in diagnostics["loose_wav_riff_size_delta_bytes"].items():
        lines.append(f"| {delta} | {count:,} |")
    lines.extend([
        "",
        "| WAVE format tag | Channels | Sample rate | Bits/sample | `fmt ` bytes | Files |",
        "|---:|---:|---:|---:|---:|---:|",
    ])
    for row in diagnostics["loose_wav_format_classes"]:
        lines.append(
            f"| {row['audio_format_tag']} | {row['channels']} | {row['sample_rate_hz']:,} | "
            f"{row['bits_per_sample']} | {row['fmt_chunk_bytes']} | {row['count']:,} |"
        )
    lines.extend([
        "",
        "### Noncanonical or unrecognized header observations",
        "",
        "Rows below identify only the outcome of the probes above. In particular, a `.wav` suffix with a non-RIFF prefix is not asserted to be broken; its encoding/reader is unresolved.",
        "",
        "| Source | Entry/path | Extension | Bytes | Probe result | Additional fields |",
        "|---|---|---|---:|---|---|",
    ])
    for row in diagnostics["probe_observations"]:
        source = f"{row['archive']}#{row['entry_index']}" if "archive" in row else "loose"
        name = row.get("name", row.get("path", ""))
        extra = {
            key: value for key, value in row.items()
            if key not in {"archive", "entry_index", "name", "path", "extension", "size_bytes", "status"}
            and value is not None
        }
        extra_text = ", ".join(f"{key}={value}" for key, value in sorted(extra.items())) or "—"
        lines.append(
            f"| `{_md(source)}` | `{_md(name)}` | `{_md(row['extension'])}` | {row['size_bytes']:,} | "
            f"`{_md(row['status'])}` | {_md(extra_text)} |"
        )

    lines.extend([
        "",
        "## Every PGFN entry",
        "",
        "`Data offset` is the absolute byte offset from the start of the named archive. For a filename that does not strictly decode as CP950, the display cell shows raw bytes; no replacement character is treated as a filename.",
        "",
        "| Archive | Entry # | Filename / raw bytes | Extension | Bytes | Data offset |",
        "|---|---:|---|---|---:|---:|",
    ])
    for package in manifest["archives"]:
        for entry in package["entries"]:
            lines.append(
                f"| `{_md(package['path'])}` | {entry['index']} | `{_md(entry['display_name'])}` | "
                f"`{_md(entry['extension'])}` | {entry['size_bytes']:,} | {entry['data_offset']:,} |"
            )

    lines.extend([
        "",
        "## Strict CP950 filename-decode exceptions",
        "",
        "CP949 candidates are display diagnostics only; they are never substituted as canonical filenames. Raw bytes remain available for all entries above.",
        "",
        "| Archive | Entry # | Header offset | Raw filename bytes (hex) | CP949 candidate diagnostic only |",
        "|---|---:|---:|---|---|",
    ])
    for issue in manifest["cp950_filename_decode_issues"]:
        lines.append(
            f"| `{_md(issue['archive'])}` | {issue['entry_index']} | {issue['header_offset']:,} | "
            f"`{issue['raw_name_hex']}` | `{_md(issue['cp949_candidate_diagnostic_only'] or 'none')}` |"
        )

    lines.extend([
        "",
        "## Duplicate normalized virtual-path references",
        "",
        "A duplicate key is the same slash-normalized, ASCII-lowercased raw path present more than once. A case-only spelling variant is counted separately from duplicate references. This does not prove a runtime collision because assets may be archive-scoped; per-archive lookup ordering and global package precedence are not inferred here.",
        "",
        "| Normalized path key | Refs | Case-only spelling variants | Byte relationship | Archive entry references (offset:size:SHA-256) |",
        "|---|---:|---:|---|---|",
    ])
    for group in manifest["duplicate_virtual_paths"]:
        refs = "; ".join(
            f"{row['archive']}#{row['entry_index']}@{row['data_offset']}:{row['size_bytes']}:{row['payload_sha256']}"
            for row in group["occurrences"]
        )
        relationship = "all payloads identical" if group["all_payloads_identical"] else f"{group['distinct_payload_count']} distinct payloads"
        lines.append(
            f"| `{_md(group['display_path'])}` | {group['reference_count']} | "
            f"{group['case_only_spelling_variant_count']} | {_md(relationship)} | `{_md(refs)}` |"
        )

    lines.extend([
        "",
        "## XML/BML syntax-probe exceptions",
        "",
        "`.bml`/`.xml` heuristic: after leading ASCII whitespace, bytes not beginning with `<` are XORed with `0xFF`; the result is decoded as strict CP950 and parsed as XML. CP949/CP932/GB18030 are diagnostic fallback probes only and never rewrite assets. This is a reproducible syntax probe, not proof that every client reader uses these rules.",
        "",
        "| Archive | Entry | Type | Bytes | Outcome | Diagnostic alternative | Parse diagnostic |",
        "|---|---|---|---:|---|---|---|",
    ])
    for issue in manifest["xml_asset_diagnostics"]:
        lines.append(
            f"| `{_md(issue['archive'])}` | `{_md(issue['name'])}` | `{issue['extension']}` | "
            f"{issue['size_bytes']:,} | `{_md(issue['status'])}` | "
            f"`{_md(issue['alternative_decoder_diagnostic_only'] or 'none')}` | "
            f"{_md(issue['parse_error'] or '—')} |"
        )
    lines.append("")
    return "\n".join(lines)


def _json_bytes(manifest: dict[str, Any]) -> bytes:
    return (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def generate(root: Path, manifest_path: Path, appendix_path: Path, *, check: bool) -> None:
    data = build_inventory(root)
    outputs = {
        manifest_path: _json_bytes(data),
        appendix_path: render_appendix(data).encode("utf-8"),
    }
    stale: list[str] = []
    for path, content in outputs.items():
        if check:
            if not path.is_file() or path.read_bytes() != content:
                stale.append(path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
    if stale:
        raise SystemExit("STALE asset inventory output(s): " + ", ".join(stale) + "; rerun without --check")
    summary = data["summary"]
    mode = "fresh" if check else "wrote"
    print(
        f"PASS {mode} asset inventory: {summary['client_file_count']} client files, "
        f"{summary['archive_count']} PGFN v{','.join(summary['archive_count_by_version'])} archives, "
        f"{summary['entry_count']} entries, {summary['archive_duplicate_path_groups']} duplicate-path groups; "
        f"{len(data['xml_asset_diagnostics'])} XML/BML exceptions"
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository/client root")
    parser.add_argument("--manifest", type=Path, help="JSON output path (default tools/re/asset_inventory.json under root)")
    parser.add_argument("--appendix", type=Path, help="Markdown output path (default docs/appendix-client-asset-index.md under root)")
    parser.add_argument("--check", action="store_true", help="recompute and fail if generated outputs are stale")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    manifest = args.manifest or root / MANIFEST_REL
    appendix = args.appendix or root / APPENDIX_REL
    generate(root, manifest.resolve(), appendix.resolve(), check=args.check)


if __name__ == "__main__":
    main()
