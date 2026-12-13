import contextlib
import io
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from tools.re.audit_coverage import check_client_asset_inventory
from tools.re.asset_inventory import (
    ARCHIVE_FOOTER,
    PakFormatError,
    _png_diagnostic,
    _probe_archive_asset,
    _probe_loose_asset,
    _wav_diagnostic,
    _xml_diagnostic,
    build_inventory,
    decode_pak_name,
    generate,
    package_family,
    parse_pak_buffer,
    render_appendix,
)


def make_png_chunk(kind, payload):
    checksum = zlib.crc32(kind + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", checksum)


def make_pak(entries, *, version=2, reserved=bytes(16), footer=ARCHIVE_FOOTER):
    out = bytearray(b"PGFN" + struct.pack("<I", version) + reserved + struct.pack("<I", len(entries)))
    for name, payload in entries:
        raw_name = name + b"\0"
        header_offset = len(out)
        data_offset = header_offset + 16 + len(raw_name)
        next_offset = data_offset + len(payload)
        out.extend(struct.pack("<IIII", len(raw_name), data_offset, len(payload), next_offset))
        out.extend(raw_name)
        out.extend(payload)
    out.extend(footer)
    return bytes(out)


class AssetInventoryPakTests(unittest.TestCase):
    def test_valid_contiguous_archive_and_zero_length_entry(self):
        parsed = parse_pak_buffer(
            make_pak([(b"ui/a.bml", b"payload"), (b"empty.dat", b"")]),
            "fixture.pak",
        )
        self.assertEqual(parsed["version"], 2)
        self.assertEqual(parsed["entry_count"], 2)
        self.assertEqual(parsed["payload_bytes"], 7)
        self.assertEqual(parsed["directory_end_offset"], parsed["footer_offset"])
        self.assertEqual(parsed["entries"][0]["extension"], ".bml")
        self.assertEqual(parsed["entries"][0]["name_cp950"], "ui/a.bml")
        self.assertEqual(parsed["entries"][1]["size_bytes"], 0)

    def test_empty_archive_is_valid_and_uses_footer_at_offset_28(self):
        parsed = parse_pak_buffer(make_pak([]), "empty.pak")
        self.assertEqual(parsed["entry_count"], 0)
        self.assertEqual(parsed["footer_offset"], 28)
        self.assertEqual(parsed["directory_end_offset"], 28)

    def test_rejects_bad_footer_header_offsets_versions_and_unsafe_paths(self):
        with self.assertRaisesRegex(PakFormatError, "footer"):
            parse_pak_buffer(make_pak([], footer=b"X" * 16), "bad-footer.pak")
        with self.assertRaisesRegex(PakFormatError, "reserved"):
            parse_pak_buffer(make_pak([], reserved=b"X" + bytes(15)), "bad-header.pak")
        for version in (0, 1, 3):
            with self.subTest(version=version), self.assertRaisesRegex(PakFormatError, "version 2"):
                parse_pak_buffer(make_pak([], version=version), "wrong-version.pak")
        malformed = bytearray(make_pak([(b"x", b"y")]))
        struct.pack_into("<I", malformed, 28 + 12, 0xFFFFFFF0)
        with self.assertRaisesRegex(PakFormatError, "next_off"):
            parse_pak_buffer(malformed, "bad-link.pak")
        for name in (b"../escape", b"folder/../escape", b"..\\escape",
                     b"/absolute", b"\\absolute", b"C:/absolute"):
            with self.subTest(name=name), self.assertRaisesRegex(PakFormatError, "unsafe"):
                parse_pak_buffer(make_pak([(name, b"")]), "unsafe-path.pak")

    def test_casefold_duplicate_inside_one_archive_is_counted_not_hidden(self):
        parsed = parse_pak_buffer(
            make_pak([(b"Same.png", b"a"), (b"same.png", b"b")]),
            "duplicate.pak",
        )
        self.assertEqual(parsed["local_duplicate_path_count"], 1)

    def test_cp950_name_decode_is_strict_with_cp949_candidate_only_diagnostic(self):
        encoded_korean = "c111_함지훈.png".encode("cp949")
        cp950, cp949 = decode_pak_name(encoded_korean)
        self.assertIsNone(cp950)
        self.assertEqual(cp949, "c111_함지훈.png")
        parsed = parse_pak_buffer(make_pak([(encoded_korean, b"")]), "foreign-name.pak")
        self.assertIsNone(parsed["entries"][0]["name_cp950"])
        self.assertEqual(
            parsed["entries"][0]["name_cp949_candidate_diagnostic_only"],
            "c111_함지훈.png",
        )
        self.assertEqual(parsed["entries"][0]["extension"], ".png")

    def test_xor_xml_is_checked_without_promoting_alternate_codecs(self):
        encoded = bytes(byte ^ 0xFF for byte in b"<root><x/></root>")
        self.assertEqual(_xml_diagnostic(encoded), ("xml_ok", None, None))
        self.assertEqual(_xml_diagnostic(b""), ("empty_payload", None, None))

    def test_png_chunk_structure_and_crc_probe_is_explicitly_bounded(self):
        header = struct.pack(">IIBBBBB", 2, 3, 8, 2, 0, 0, 0)
        png = (b"\x89PNG\r\n\x1a\n" + make_png_chunk(b"IHDR", header)
               + make_png_chunk(b"IDAT", b"") + make_png_chunk(b"IEND", b""))
        self.assertEqual(_png_diagnostic(png), ("png_structural_crc_ok", 2, 3, 3))
        broken_crc = bytearray(png)
        broken_crc[-16] ^= 1
        self.assertEqual(_png_diagnostic(bytes(broken_crc))[0], "crc_mismatch_IDAT")
        self.assertEqual(_png_diagnostic(png[:-12])[0], "missing_iend")
        self.assertEqual(_png_diagnostic(png + b"trailing")[0], "trailing_bytes_after_iend")
        self.assertEqual(_probe_archive_asset(".sap", b"SAMF" + struct.pack("<I", 2))[0],
                         "sap_header_samf_v2")
        self.assertEqual(_probe_archive_asset(".smd", b"SSKF-data")[0], "smd_header_sskf")
        self.assertEqual(_probe_archive_asset(".ev2", b"$EnvironemntSettingFileVersion =")[0],
                         "header_prefix_match")

    def test_loose_runtime_signature_probe_uses_e_lfanew_without_parsing_sections(self):
        with tempfile.TemporaryDirectory() as temp:
            binary = Path(temp) / "client.m3d"
            image = bytearray(68)
            image[:2] = b"MZ"
            struct.pack_into("<I", image, 0x3C, 64)
            image[64:68] = b"PE\0\0"
            binary.write_bytes(image)
            result = _probe_loose_asset(binary)
            self.assertEqual(result, ("pe_signature_ok", {}))

    def test_wave_probe_separates_declared_size_from_container_framing(self):
        fmt = struct.pack("<HHIIHH", 1, 1, 44100, 88200, 2, 16)
        chunks = (b"fmt " + struct.pack("<I", len(fmt)) + fmt
                  + b"data" + struct.pack("<I", 4) + b"abcd")
        wave_body = b"WAVE" + chunks
        physical = b"RIFF" + struct.pack("<I", len(wave_body)) + wave_body
        normal = _wav_diagnostic(physical)
        self.assertEqual(normal["status"], "riff_size_matches_file")
        self.assertEqual(normal["format"]["audio_format"], 1)
        self.assertEqual(normal["format"]["sample_rate_hz"], 44100)
        legacy_size_field = b"RIFF" + struct.pack("<I", len(physical)) + wave_body
        oversized = _wav_diagnostic(legacy_size_field)
        self.assertEqual(oversized["status"], "riff_size_field_over_by_8")
        self.assertEqual(oversized["riff_size_delta_bytes"], 8)
        self.assertEqual(_wav_diagnostic(b"not a wave")["status"], "not_riff_wave")

    def test_package_family_uses_numeric_suffix_but_preserves_family_words(self):
        self.assertEqual(package_family("res76.pak"), "res")
        self.assertEqual(package_family("Item26.pak"), "item")
        self.assertEqual(package_family("ui_pop_roomjoin.pak"), "ui_pop_roomjoin")
        self.assertEqual(package_family("sap_f2.pak"), "sap_f")


class AssetInventoryBuildTests(unittest.TestCase):
    def test_coverage_audit_requires_navigation_and_fresh_outputs(self):
        nav = "| [附錄 D — 客戶端檔案與 PAK 資產清冊](appendix-client-asset-index.md) |"
        with self.assertRaisesRegex(AssertionError, "missing the client-file/PAK asset index"):
            check_client_asset_inventory([])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.pak").write_bytes(make_pak([(b"x.txt", b"opaque")]))
            manifest = root / "tools" / "re" / "asset_inventory.json"
            appendix = root / "docs" / "appendix.md"
            with contextlib.redirect_stdout(io.StringIO()):
                generate(root, manifest, appendix, check=False)
                check_client_asset_inventory(
                    [nav], root=root, manifest_path=manifest, appendix_path=appendix,
                )
            for output in (manifest, appendix):
                with self.subTest(output=output.name):
                    with contextlib.redirect_stdout(io.StringIO()):
                        generate(root, manifest, appendix, check=False)
                    output.write_bytes(output.read_bytes() + b"mutated output\n")
                    with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                        SystemExit, "STALE asset inventory output"
                    ):
                        check_client_asset_inventory(
                            [nav], root=root, manifest_path=manifest, appendix_path=appendix,
                        )

    def test_inventory_groups_normalized_paths_and_never_emits_payload_or_config_text(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            malformed_xml = bytes(byte ^ 0xFF for byte in b"<root>")
            (root / "a.pak").write_bytes(make_pak([
                (b"dir\\File.png", b"PRIVATE-ASSET-PAYLOAD"),
                (b"notes.txt", b"text"),
                (b"broken.bml", malformed_xml),
            ]))
            (root / "b.pak").write_bytes(make_pak([(b"dir/file.PNG", b"different")]))
            (root / "Option.ini").write_text("PRIVATE-LAUNCHER-CONFIG", encoding="ascii")
            (root / ".gitignore").write_text("ignored", encoding="ascii")
            (root / "ruff.toml").write_text("line-length = 100", encoding="ascii")
            for excluded in (
                "docs", "server", "server-ts", "tools", ".arena", ".cache", ".local",
                ".mypy_cache", ".next", ".nox", ".npm", ".nuxt", ".output",
                ".parcel-cache", ".playwright-cli", ".pytest_cache", ".ruff_cache",
                ".svelte-kit", ".tox", ".turbo", ".venv", ".vite", "__pycache__",
                "build", "coverage", "dist", "env", "node_modules", "out", "target", "venv",
            ):
                folder = root / excluded
                folder.mkdir()
                (folder / "ignored.pak").write_bytes(make_pak([(b"ignored", b"")]))

            inventory = build_inventory(root)
            summary = inventory["summary"]
            self.assertEqual(summary["client_file_count"], 3)
            self.assertEqual(summary["archive_count"], 2)
            self.assertEqual(summary["entry_count"], 4)
            self.assertEqual(summary["unique_normalized_virtual_paths"], 3)
            self.assertEqual(summary["unique_raw_path_spellings"], 4)
            self.assertEqual(summary["archive_duplicate_path_groups"], 1)
            self.assertEqual(summary["duplicate_groups_with_differing_payloads"], 1)
            self.assertEqual(summary["case_only_entry_path_variants"], 1)
            self.assertEqual(
                inventory["format_diagnostics"]["archive_payloads"][".png"]["results"],
                {"signature_mismatch": 2},
            )
            duplicate = inventory["duplicate_virtual_paths"][0]
            self.assertEqual(duplicate["case_only_spelling_variant_count"], 1)
            self.assertEqual(summary["strict_cp950_filename_decode_failures"], 0)
            markdown = render_appendix(inventory)
            serialized = str(inventory) + markdown
            self.assertNotIn("PRIVATE-ASSET-PAYLOAD", serialized)
            self.assertNotIn("PRIVATE-LAUNCHER-CONFIG", serialized)
            self.assertIn("checkout", markdown)
            self.assertIn("not proof", markdown)
            exception_rows = [
                line for line in markdown.splitlines()
                if line.startswith("| `a.pak` | `broken.bml` |")
            ]
            self.assertEqual(len(exception_rows), 1)
            self.assertEqual(exception_rows[0].count("|"), 8)
            self.assertIn("no element found", exception_rows[0])

    def test_generate_check_mode_is_reproducible_and_rejects_stale_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.pak").write_bytes(make_pak([(b"a.txt", b"opaque")]))
            manifest = root / "tools" / "re" / "asset_inventory.json"
            appendix = root / "docs" / "appendix-client-asset-index.md"
            with contextlib.redirect_stdout(io.StringIO()):
                generate(root, manifest, appendix, check=False)
                generate(root, manifest, appendix, check=True)
            manifest.write_text("{}\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                SystemExit, "STALE asset inventory output"
            ):
                generate(root, manifest, appendix, check=True)


if __name__ == "__main__":
    unittest.main()
