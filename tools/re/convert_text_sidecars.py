#!/usr/bin/env python3
"""Regenerate UTF-8 sidecars for the extracted text_data tables.

The original archive payloads are kept byte-for-byte in ``extracted/text_data/*.txt``.
Most tables are CP950; the Japanese managername/managerscript tables are CP932.
Decoding is strict so an unknown/bad byte sequence cannot silently become U+FFFD.
"""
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


def convert_file(source: Path) -> Path:
    """Write ``<source>.utf8`` while preserving its original line endings."""
    text = decode_table(source.read_bytes(), source.name)
    target = source.with_name(source.name + ".utf8")
    target.write_bytes(text.encode("utf-8"))
    return target


def main() -> None:
    sources = sorted(TEXT_DATA.glob("*.txt"))
    if not sources:
        raise SystemExit(f"no extracted text tables found in {TEXT_DATA}")
    for source in sources:
        target = convert_file(source)
        print(f"{source.name}: {ENCODING_BY_NAME.get(source.name, DEFAULT_ENCODING)} -> {target.name}")


if __name__ == "__main__":
    main()
