import unittest

from tools.re.item_archive_join import (
    ItemShopRow,
    audit_item_archive_join,
    direct_fallback_folder,
    paknum_folder,
    selector_decision,
)


def row(code: int, pak_num: str, line: int = 1) -> ItemShopRow:
    return ItemShopRow(code=code, pak_num=pak_num, name="", line=line)


class ItemResourceSelectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit_item_archive_join()

    def test_paknum_zero_is_no_folder_one_is_unsuffixed_and_other_is_numbered(self):
        self.assertIsNone(paknum_folder(""))
        self.assertIsNone(paknum_folder("0"))
        self.assertIsNone(paknum_folder(None))
        self.assertEqual(paknum_folder("1"), "item.pak")
        self.assertEqual(paknum_folder("72"), "item72.pak")
        self.assertEqual(paknum_folder("  -3"), "item-3.pak")
        self.assertEqual(paknum_folder("1", resource_kind=1), "icon.pak")
        self.assertEqual(paknum_folder("72", resource_kind=1), "icon72.pak")

    def test_exact_itemshop_key_precedes_last_digit_one_retry(self):
        table = {
            2115051: [row(2115051, "72", 10)],
            2115052: [row(2115052, "23", 11)],
        }
        exact = selector_decision(2115052, table)
        self.assertEqual(exact.branch, "paknum-exact")
        self.assertEqual(exact.lookup_code, 2115052)
        self.assertEqual(exact.folders, frozenset({"item23.pak"}))

    def test_last_digit_one_retry_and_direct_code_threshold_are_distinct(self):
        table = {2115051: [row(2115051, "72", 10)]}
        retry = selector_decision(2115052, {2115051: table[2115051]})
        self.assertEqual(retry.branch, "paknum-last-digit-1")
        self.assertEqual(retry.lookup_code, 2115051)
        self.assertEqual(retry.folders, frozenset({"item72.pak"}))

        low_code = selector_decision(1_999_999, {})
        high_code = selector_decision(2_000_000, {})
        self.assertEqual(low_code.branch, "direct-code")
        self.assertEqual(low_code.folders, frozenset({"item.pak"}))
        self.assertEqual(high_code.folders, frozenset({"item2.pak"}))
        self.assertEqual(direct_fallback_folder(2_000_000, resource_kind=1), "icon2.pak")

    def test_duplicate_itemshop_keys_preserve_ambiguous_paknum_targets(self):
        table = {
            2115051: [row(2115051, "72", 10), row(2115051, "73", 29)],
        }
        decision = selector_decision(2115051, table)
        self.assertEqual(decision.branch, "paknum-exact")
        self.assertEqual(
            decision.folders,
            frozenset({"item72.pak", "item73.pak"}),
        )

    def test_decompiled_selector_has_ordered_retry_and_conditional_item2_icon2_path(self):
        from pathlib import Path

        root = Path(__file__).resolve().parents[2]
        source = (root / "FreeStyleU_DEVM.exe.c").read_text(encoding="utf-8")
        function_start = source.index("void *__cdecl sub_9A9850(void *a1, int a2, int a3)")
        function_end = source.index("\n}\n", function_start) + 3
        body = source[function_start:function_end]

        first_lookup = body.index("v29 = sub_9B5080")
        rewrite_last_digit = body.index("Buffer[v30 - 1] = 49;")
        retry_lookup = body.index("v27 = sub_9B5080")
        direct_threshold = body.index("if ( a3 >= 2000000 )")
        paknum_column = body.index('sub_42FF80(v6, "PakNum")')
        parsed_paknum = body.index("v32 = atoi(String);")
        self.assertLess(first_lookup, rewrite_last_digit)
        self.assertLess(rewrite_last_digit, retry_lookup)
        self.assertLess(retry_lookup, direct_threshold)
        self.assertLess(direct_threshold, paknum_column)
        self.assertLess(paknum_column, parsed_paknum)
        self.assertIn('sub_445920((int)a1, "item2")', body)
        self.assertIn('sub_445920((int)a1, "icon2")', body)
        self.assertIn('sprintf(Src, "item%d", v32)', body)
        self.assertIn('sprintf(Src, "icon%d", v32)', body)

    def test_complete_manifest_itemshop_and_selector_join(self):
        report = self.report
        self.assertEqual(report["item_archive_count"], 212)
        self.assertEqual(report["item_archive_entries"], 9_678)
        self.assertEqual(report["nested_item_archive_paths"], 0)
        self.assertEqual(report["numeric_bml_occurrences"], 9_479)
        self.assertEqual(report["numeric_bml_unique_codes"], 9_377)
        self.assertEqual(report["itemshop_rows"], 6_414)
        self.assertEqual(report["itemshop_unique_codes"], 6_413)
        self.assertEqual(report["itemshop_unique_codes_with_exact_bml_anywhere"], 4_639)
        self.assertEqual(report["itemshop_unique_codes_without_exact_bml"], 1_774)

        # load_catalog() and load_catalog(ROOT) must share one memoized scan. Without
        # normalizing the wrapper key, lru_cache treats omitted and explicit defaults as
        # separate keys, making legacy AccountStore loads re-scan every asset archive.
        from unittest.mock import patch
        import server.catalog as catalog_module

        catalog_module._load_catalog_cached.cache_clear()
        try:
            with patch.object(
                catalog_module, "_scan_vfs", return_value=({}, frozenset(), {}, {})
            ) as scan:
                implicit_root_catalog = catalog_module.load_catalog()
                after_implicit = catalog_module._load_catalog_cached.cache_info()
                explicit_root_catalog = catalog_module.load_catalog(catalog_module.ROOT)
                after_explicit = catalog_module._load_catalog_cached.cache_info()
                self.assertIs(implicit_root_catalog, explicit_root_catalog)
                self.assertEqual(scan.call_count, 1)
                self.assertEqual(after_explicit.misses, after_implicit.misses)
                self.assertEqual(after_explicit.hits, after_implicit.hits + 1)
        finally:
            catalog_module._load_catalog_cached.cache_clear()
        self.assertEqual(report["bml_unique_codes_without_itemshop_row"], 4_738)
        self.assertEqual(report["expected_archive_exact_code_matches"], 4_633)
        self.assertEqual(report["expected_archive_exact_code_misses"], 1_777)
        self.assertEqual(report["blank_paknum_rows"], 4)
        self.assertEqual(report["zero_paknum_rows"], 0)
        self.assertEqual(report["current_catalog_item_count"], 2_133)

        branches = report["selector_branch_counts"]
        self.assertEqual(
            branches["paknum-exact"],
            {
                "exact_numeric_bml_in_selected_folder": 4_632,
                "exact_numeric_bml_not_in_selected_folder": 4,
                "paknum_zero_no_folder": 2,
                "multiple_paknum_targets": 1,
            },
        )
        self.assertEqual(
            branches["paknum-last-digit-1"],
            {
                "exact_numeric_bml_in_selected_folder": 4_689,
                "exact_numeric_bml_not_in_selected_folder": 16,
                "multiple_paknum_targets": 2,
            },
        )
        self.assertEqual(
            branches["direct-code"],
            {
                "exact_numeric_bml_in_selected_folder": 20,
                "exact_numeric_bml_not_in_selected_folder": 11,
            },
        )

    def test_duplicate_archive_and_catalog_comparison_is_metadata_only(self):
        report = self.report
        duplicates = report["duplicate_summary"]
        self.assertEqual(duplicates["duplicate_ids"], 100)
        self.assertEqual(duplicates["extra_archive_occurrences"], 102)
        self.assertEqual(duplicates["identical_payload_ids"], 9)
        self.assertEqual(duplicates["differing_payload_ids"], 91)
        self.assertEqual(duplicates["paknum_target_in_duplicate_instances"], 79)
        self.assertEqual(duplicates["catalog_sort_winner_matches_paknum"], 22)
        self.assertEqual(duplicates["catalog_sort_winner_differs_from_paknum"], 57)
        self.assertEqual(duplicates["catalog_sort_mismatches_loaded"], 44)
        self.assertEqual(duplicates["winner_payload_hash_differs"], 56)
        self.assertEqual(duplicates["selector_metadata_differs"], 56)
        self.assertEqual(duplicates["mesh_texture_references_differ"], 52)
        self.assertEqual(duplicates["channel_differs"], 6)
        self.assertEqual(duplicates["asset_resolvable_character_type_set_differs"], 4)
        self.assertEqual(duplicates["catalog_eligibility_differs"], 1)
        self.assertEqual(duplicates["eligibility_difference_absent_from_current_catalog"], 1)
        self.assertEqual(
            report["eligibility_examples"],
            [{
                "code": 2_511_381,
                "paknum_folder": "item15.pak",
                "catalog_winner": "item67.pak",
                "target_channel": 16,
                "target_asset_types": [5],
                "winner_channel": 0,
                "winner_asset_types": [4],
                "current_catalog_has_item": False,
            }],
        )
        self.assertEqual(
            report["itemshop_duplicate_code_rows"][2_115_051],
            [("72", "俏麗頭髮", 3242), ("73", "", 3261)],
        )


if __name__ == "__main__":
    unittest.main()
