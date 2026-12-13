#!/usr/bin/env python3
"""Regenerate UTF-8 sidecars for the extracted text_data tables.

The original archive payloads are kept byte-for-byte in ``extracted/text_data/*.txt``.
Most tables are CP950; the Japanese managername/managerscript tables are CP932.
Decoding is strict so an unknown/bad byte sequence cannot silently become U+FFFD.
"""
import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEXT_DATA = HERE / "extracted" / "text_data"
DEFAULT_ENCODING = "cp950"
ENCODING_BY_NAME = {
    "managername.txt": "cp932",
    "managerscript.txt": "cp932",
}


def decode_table(raw: bytes, name: str) -> str:
    """Decode one raw table using its verified source encoding, without replacement."""
    encoding = ENCODING_BY_NAME.get(name, DEFAULT_ENCODING)
    return raw.decode(encoding, errors="strict")


def expected_sidecar(source: Path) -> bytes:
    """Return the exact UTF-8 sidecar bytes while preserving source line endings."""
    return decode_table(source.read_bytes(), source.name).encode("utf-8")


def is_sidecar_current(source: Path) -> bool:
    """Check an existing sidecar against its raw table without modifying either file."""
    target = source.with_name(source.name + ".utf8")
    try:
        actual = target.read_bytes()
    except FileNotFoundError:
        return False
    return actual == expected_sidecar(source)


def convert_file(source: Path) -> Path:
    """Write ``<source>.utf8`` while preserving its original line endings."""
    target = source.with_name(source.name + ".utf8")
    target.write_bytes(expected_sidecar(source))
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if an extracted UTF-8 sidecar is missing or stale; do not write files",
    )
    args = parser.parse_args()

    sources = sorted(TEXT_DATA.glob("*.txt"))
    if not sources:
        raise SystemExit(f"no extracted text tables found in {TEXT_DATA}")
    if args.check:
        stale = [
            source.name + ".utf8"
            for source in sources
            if not is_sidecar_current(source)
        ]
        if stale:
            print("stale or missing text sidecars: " + ", ".join(stale), file=sys.stderr)
            raise SystemExit(1)
        print(f"PASS {len(sources)} UTF-8 sidecars match their raw tables")
        return

    for source in sources:
        target = convert_file(source)
        print(f"{source.name}: {ENCODING_BY_NAME.get(source.name, DEFAULT_ENCODING)} -> {target.name}")


if __name__ == "__main__":
    main()
