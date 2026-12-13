"""Integrity checks for CP950/CP932 archive tables and their UTF-8 sidecars.

These tests read the committed PGFN archive directly and generate sidecars in a
temporary directory. They deliberately do not depend on the ignored, regenerable
``tools/re/extracted`` tree being present before the test suite starts.
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from convert_text_sidecars import (  # noqa: E402
    DEFAULT_ENCODING,
    ENCODING_BY_NAME,
    convert_file,
    decode_table,
    is_sidecar_current,
)
from unpack_pgfn import iter_entries  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TEXT_ARCHIVE = ROOT / "text_data.pak"
EXPECTED_TABLES = {
    "achievereward.txt",
    "actionslot.txt",
    "coachcardshop.txt",
    "managername.txt",
    "managerscript.txt",
    "npchelp.txt",
    "skillshop.txt",
    "text.txt",
    "trainingshop.txt",
}


def archive_text_tables() -> dict[str, bytes]:
    """Read text tables from the source archive, rejecting duplicate names."""
    if not TEXT_ARCHIVE.is_file():
        raise AssertionError(f"missing source archive {TEXT_ARCHIVE}")
    tables: dict[str, bytes] = {}
    for name, payload in iter_entries(str(TEXT_ARCHIVE)):
        if not name.lower().endswith(".txt"):
            continue
        if name in tables:
            raise AssertionError(f"duplicate text table in {TEXT_ARCHIVE}: {name}")
        tables[name] = payload
    if set(tables) != EXPECTED_TABLES:
        raise AssertionError(
            "unexpected text_data.pak table inventory: "
            f"missing={sorted(EXPECTED_TABLES - set(tables))}, "
            f"extra={sorted(set(tables) - EXPECTED_TABLES)}"
        )
    return tables


class ExtractedTextSidecarTests(unittest.TestCase):
    def test_every_archive_table_strictly_converts_to_a_roundtripping_sidecar(self) -> None:
        tables = archive_text_tables()
        with tempfile.TemporaryDirectory(prefix="fs-text-sidecars-") as tmp:
            temp_dir = Path(tmp)
            for name, raw in sorted(tables.items()):
                with self.subTest(table=name):
                    source = temp_dir / name
                    source.write_bytes(raw)
                    sidecar = convert_file(source)
                    self.assertEqual(source.read_bytes(), raw, "conversion must preserve source bytes")
                    decoded = decode_table(raw, name)
                    expected = decoded.encode("utf-8")
                    self.assertEqual(sidecar.read_bytes(), expected)
                    self.assertTrue(is_sidecar_current(source))
                    sidecar.write_bytes(b"stale sidecar")
                    self.assertFalse(is_sidecar_current(source))
                    sidecar.unlink()
                    self.assertFalse(is_sidecar_current(source), "missing sidecars must fail freshness checks")
                    sidecar.write_bytes(expected)
                    self.assertTrue(is_sidecar_current(source))
                    encoding = ENCODING_BY_NAME.get(name, DEFAULT_ENCODING)
                    self.assertEqual(decoded.encode(encoding), raw, "source encoding must round-trip exactly")

    def test_manager_tables_use_japanese_cp932_not_the_default_cp950(self) -> None:
        tables = archive_text_tables()
        manager_name = tables["managername.txt"]
        manager_script = tables["managerscript.txt"]
        self.assertIn("遥", decode_table(manager_name, "managername.txt"))
        self.assertIn("クエスト", decode_table(manager_script, "managerscript.txt"))
        with self.assertRaises(UnicodeDecodeError):
            decode_table(manager_name, "other.txt")

    def test_invalid_bytes_fail_closed_instead_of_becoming_replacement_chars(self) -> None:
        with self.assertRaises(UnicodeDecodeError):
            decode_table(b"\xff", "text.txt")


if __name__ == "__main__":
    unittest.main()
