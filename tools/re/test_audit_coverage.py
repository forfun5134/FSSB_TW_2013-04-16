import ast
import contextlib
import hashlib
import io
import json
import re
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from tools.re.audit_coverage import (
    ADDR2IDX,
    BODIES,
    check_3407_3408_doc_boundary,
    check_10021_10022_client_static_boundary,
    check_open_issue_register,
    check_lua_open_scope_notice,
    check_auth_secrets_not_logged,
    check_user_content_not_logged,
    check_remote_6385_reauth_policy,
    check_remote_open_fresh_login_policy,
    check_typescript_port_gap_inventory,
    check_typescript_packet_route_inventory,
    check_clientoption_ready_gate,
    check_table_b_degraded_fallbacks,
    check_8740_empty_payload_guard,
    check_20000_heartbeat_shape_guard,
    check_6006_6016_zero_shape_guards,
    check_6008_6010_request_shape_guards,
    check_game_finish_vote_shape_guard,
    check_8263_local_tutorial_ack,
    check_table_b_log_only_handlers,
    check_table_b_log_only_smoke_evidence,
    check_table_b_smoke_evidence,
    check_main_missing_pid_domains,
    check_m19_cross_document_evidence,
    check_shared_ban_reason,
    check_shared_catalog_root,
    check_shared_wire_encoding,
    check_issue_table,
    check_password_kdf_policy,
    check_account_identity_and_atomic_storage,
    check_stored_character_json_fail_closed,
    check_owned_item_uid_normalization,
    check_seed_character_import,
    check_server_module_line_counts,
    check_docs_readme_smoke_count,
    check_docs_readme_audit_snapshot_date,
    check_h27_room_map_cycle_configuration,
    check_room_request_shape_guards,
    check_channel_config_validation,
    check_h03_starter_template,
    check_15001_password_auth,
    check_tcp_auth_resource_policy,
    check_h30_private_shop_policy,
    check_item_archive_selector_audit,
    check_h31_client_update_config,
    check_h29_ehsvc_callback_scope,
    check_decompiled_client_runtime_stub_scope,
    check_protocol_asset_crosswalk_findings,
    check_p2p_relay_whitelist,
    check_p2p_32109_mismatch_fallback,
    check_unfinished_python_sources,
    check_unfinished_typescript_sources,
    collect_python_sources,
    collect_typescript_sources,
    find_unfinished_python_issues,
    find_unfinished_typescript_issues,
    markdown_cells,
)


def mutate_markdown_paragraph(
    lines: list[str],
    marker: str,
    old: str,
    new: str,
) -> list[str]:
    """Mutate one authored paragraph without relying on its soft-wrap line breaks."""
    start = next((index for index, line in enumerate(lines) if line.startswith(marker)), None)
    if start is None:
        raise AssertionError(f"Markdown paragraph marker not found: {marker!r}")
    end = start
    while end < len(lines) and lines[end].strip():
        end += 1

    quote_match = re.match(r"^(?: {0,3}> ?)+", lines[start])
    quote_prefix = quote_match.group(0) if quote_match else ""
    body_lines = [re.sub(r"^(?: {0,3}> ?)+", "", line) for line in lines[start:end]]
    paragraph = re.sub(r"\s+", " ", " ".join(body_lines)).strip()
    if old not in paragraph:
        raise AssertionError(f"Text to mutate is not in paragraph {marker!r}: {old!r}")
    paragraph = paragraph.replace(old, new, 1)
    return [*lines[:start], quote_prefix + paragraph, *lines[end:]]


class ClientOptionReadyGateTests(unittest.TestCase):
    def test_opt_in_default_and_runtime_confirmation_guidance_are_guarded(self) -> None:
        root = Path(__file__).resolve().parents[2]
        source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        check_clientoption_ready_gate(source)

        mutations = (
            source.replace("require_ready: bool = False", "require_ready: bool = True", 1),
            source.replace("is runtime-confirmed nonzero", "is configured in clientoption.opt", 1),
            source.replace(
                ".opt contents alone do not count", ".opt contents prove the setting", 1
            ),
        )
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                with self.assertRaisesRegex(AssertionError, "H-26 Ready policy"):
                    check_clientoption_ready_gate(mutated)


class StorageIdentityAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.storage = (root / "server" / "storage.py").read_text(encoding="utf-8")
        self.server = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        self.launch_doc = (root / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        storage: str | None = None,
        server: str | None = None,
        smoke: str | None = None,
        audit: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_account_identity_and_atomic_storage(
                self.storage if storage is None else storage,
                self.server if server is None else server,
                self.smoke if smoke is None else smoke,
                self.audit if audit is None else audit,
                self.server_readme,
                self.launch_doc,
            )

    def test_unicode_identity_and_storage_atomicity_are_mutation_guarded(self) -> None:
        self.check()

        lower_only_migration = self.storage.replace(
            "key = raw_name.casefold()", "key = raw_name.lower()", 1
        )
        with self.assertRaisesRegex(AssertionError, "F-23 must use a Unicode-casefold key"):
            self.check(storage=lower_only_migration)

        missing_account_key_lookup = self.storage.replace(
            "SELECT name FROM accounts WHERE name_key=?",
            "SELECT name FROM accounts WHERE name=?",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-23 must use a Unicode-casefold key"):
            self.check(storage=missing_account_key_lookup)

        save_without_transaction = self.storage.replace(
            "account_key = acct.account.casefold()\n"
            "        with self._lock:\n"
            "            conn = self._require()\n"
            "            with _immediate_transaction(conn):",
            "account_key = acct.account.casefold()\n"
            "        with self._lock:\n"
            "            conn = self._require()\n"
            "            with conn:",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-28 must explicitly transact"):
            self.check(storage=save_without_transaction)

        overwriting_account_map = self.server.replace(
            "refusing Unicode casefold-colliding account key",
            "overwriting Unicode casefold-colliding account key",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-23 must use a Unicode-casefold key"):
            self.check(server=overwriting_account_map)

        stale_f23 = [
            line.replace("schema v3", "schema v2") if line.startswith("| **F-23** |") else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "F-23 must use a Unicode-casefold key"):
            self.check(audit=stale_f23)

        stale_gm_case_rule = [
            line.replace("帳號比對不區分大小寫", "需與登入帳號大小寫完全一致")
            if line.startswith("| H-06 |")
            else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "F-23 must use a Unicode-casefold key"):
            self.check(audit=stale_gm_case_rule)

        no_abort_regression = self.smoke.replace("fail_character_slot_one", "nonfailing_trigger")
        with self.assertRaisesRegex(AssertionError, "F-28 must explicitly transact"):
            self.check(smoke=no_abort_regression)

        single_cancel_drain = self.server.replace(
            "while not worker.done():", "if not worker.done():", 1
        )
        with self.assertRaisesRegex(AssertionError, "F-28 must explicitly transact"):
            self.check(server=single_cancel_drain)

        missing_repeated_cancel_test = self.smoke.replace(
            "repeated_cancel_flush.cancel()", "single_cancel_flush.cancel()"
        )
        with self.assertRaisesRegex(AssertionError, "F-28 must explicitly transact"):
            self.check(smoke=missing_repeated_cancel_test)

        missing_disconnect_error_class = self.server.replace(
            "account store save failed during disconnect (%s)",
            "account store save failed during disconnect",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-28 disconnect cleanup"):
            self.check(server=missing_disconnect_error_class)

        settlement_errors_not_retrieved = self.server.replace(
            "exc = task.exception()", "exc = None", 1
        )
        with self.assertRaisesRegex(AssertionError, "background match-settlement task failures"):
            self.check(server=settlement_errors_not_retrieved)

        settlement_callback_discard_only = self.server.replace(
            "task.add_done_callback(self._on_settlement_task_done)",
            "task.add_done_callback(self._settle_tasks.discard)",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "background match-settlement task failures"):
            self.check(server=settlement_callback_discard_only)

        settlement_callback_start = self.server.index("    def _on_settlement_task_done(")
        settlement_callback_end = self.server.index(
            "    async def _settle_after_grace(", settlement_callback_start
        )
        settlement_callback = self.server[settlement_callback_start:settlement_callback_end]
        settlement_logs_exception_text = self.server.replace(
            settlement_callback,
            settlement_callback.replace("type(exc).__name__", "str(exc)", 1),
            1,
        )
        with self.assertRaisesRegex(AssertionError, "background match-settlement task failures"):
            self.check(server=settlement_logs_exception_text)

        with contextlib.redirect_stdout(io.StringIO()):
            check_stored_character_json_fail_closed(self.storage, self.smoke)
        lossy_owned_items_fallback = self.storage.replace(
            'raw_owned = _json_list(crow, ckeys, "owned_items_json")',
            'raw_owned = json.loads(crow["owned_items_json"] or "[]")',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "stored character JSON must fail closed"):
            check_stored_character_json_fail_closed(lossy_owned_items_fallback, self.smoke)
        lossy_stats_truncation = self.storage.replace(
            "if len(stat_totals) > 14 or len(stats22) > 22:",
            "if len(stat_totals) > 999 or len(stats22) > 999:",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "stored character JSON must fail closed"):
            check_stored_character_json_fail_closed(lossy_stats_truncation, self.smoke)

        with contextlib.redirect_stdout(io.StringIO()):
            check_owned_item_uid_normalization(self.storage, self.smoke)
        lossy_uid_fallback = self.storage.replace(
            "item_uid, was_reminted = uid_allocator.keep_or_remint(item_uid)",
            "item_uid, was_reminted = item_uid, False",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "owned-item UIDs must remain globally unique"):
            check_owned_item_uid_normalization(lossy_uid_fallback, self.smoke)
        missing_uid_uniqueness_assertion = self.smoke.replace(
            "self.assertEqual(len(set(item_uids)), len(item_uids))",
            "self.assertEqual(item_uids, item_uids)",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "owned-item UIDs must remain globally unique"):
            check_owned_item_uid_normalization(self.storage, missing_uid_uniqueness_assertion)

        seed_profile = json.loads(
            (
                Path(__file__).resolve().parents[2] / "server" / "examples" / "starter_guard.json"
            ).read_text(encoding="utf-8")
        )
        with contextlib.redirect_stdout(io.StringIO()):
            check_seed_character_import(self.storage, self.smoke, seed_profile, self.server_readme)

        no_duplicate_key_guard = self.storage.replace(
            "object_pairs_hook=_seed_json_object", "object_pairs_hook=dict", 1
        )
        with self.assertRaisesRegex(AssertionError, "seed-character must strictly validate"):
            check_seed_character_import(
                no_duplicate_key_guard, self.smoke, seed_profile, self.server_readme
            )

        no_item_type_check = self.storage.replace(
            "if char_type not in item.valid_types:", "if False:", 1
        )
        with self.assertRaisesRegex(AssertionError, "seed-character must strictly validate"):
            check_seed_character_import(
                no_item_type_check, self.smoke, seed_profile, self.server_readme
            )

        seed_start = self.storage.index("    def add_seed_character(")
        seed_end = self.storage.index("\ndef _build_cli(", seed_start)
        seed_body = self.storage[seed_start:seed_end]
        non_atomic_seed = (
            self.storage[:seed_start]
            + seed_body.replace("with _immediate_transaction(conn):", "with conn:", 1)
            + self.storage[seed_end:]
        )
        with self.assertRaisesRegex(AssertionError, "seed-character must strictly validate"):
            check_seed_character_import(
                non_atomic_seed, self.smoke, seed_profile, self.server_readme
            )

        broken_selection = self.storage.replace(
            "insert_index <= selected_before", "insert_index < selected_before", 1
        )
        with self.assertRaisesRegex(AssertionError, "seed-character must strictly validate"):
            check_seed_character_import(
                broken_selection, self.smoke, seed_profile, self.server_readme
            )

        unsafe_operator_doc = self.server_readme.replace(
            "先停止遊戲伺服器並備份 DB", "匯入前請備份 DB", 1
        )
        with self.assertRaisesRegex(AssertionError, "offline backup"):
            check_seed_character_import(self.storage, self.smoke, seed_profile, unsafe_operator_doc)


class ServerReadmeMetricsTests(unittest.TestCase):
    def test_module_line_counts_are_checked_against_source(self) -> None:
        root = Path(__file__).resolve().parents[2]
        modules = (
            "fs_server.py",
            "protocol.py",
            "storage.py",
            "start_handshake.py",
            "catalog.py",
            "p2p_enet.py",
            "p2p_relay.py",
        )
        counts = {
            name: len((root / "server" / name).read_text(encoding="utf-8").splitlines())
            for name in modules
        }
        readme_path = root / "server" / "README.md"
        readme = readme_path.read_text(encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            check_server_module_line_counts(counts, readme)

        storage_row = f"| `storage.py` | {counts['storage.py']:,} |"
        stale_storage_row = f"| `storage.py` | {counts['storage.py'] - 1:,} |"
        stale_storage_count = readme.replace(storage_row, stale_storage_row, 1)
        self.assertNotEqual(stale_storage_count, readme)
        with self.assertRaisesRegex(
            AssertionError, "server README line count for storage.py is stale"
        ):
            check_server_module_line_counts(counts, stale_storage_count)

        docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8")
        open_register = (root / "docs" / "09-open-items-and-evidence.md").read_text(
            encoding="utf-8"
        )
        chapter08 = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(encoding="utf-8")
        chapter13 = (root / "docs" / "13-protocol-asset-coverage-map.md").read_text(
            encoding="utf-8"
        )
        smoke_tree = ast.parse((root / "server" / "test_smoke.py").read_text(encoding="utf-8"))
        smoke_test_count = sum(
            isinstance(node, ast.AsyncFunctionDef) and node.name.startswith("test_")
            for node in ast.walk(smoke_tree)
        )
        with contextlib.redirect_stdout(io.StringIO()):
            check_docs_readme_smoke_count(smoke_test_count, docs_readme)
            check_docs_readme_audit_snapshot_date(docs_readme, open_register, chapter08, chapter13)

        stale_readme_date = docs_readme.replace(
            "2026-12-05 PID `6200/7012` parser-boundary follow-up",
            "2026-12-04 PID `6200/7012` parser-boundary follow-up",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "current audit summaries must use"):
            check_docs_readme_audit_snapshot_date(
                stale_readme_date, open_register, chapter08, chapter13
            )

        stale_current_status = docs_readme.replace(
            "狀態**（截至 2026-12-05）", "狀態**（截至 2026-12-04）", 1
        )
        with self.assertRaisesRegex(AssertionError, "current audit summaries must use"):
            check_docs_readme_audit_snapshot_date(
                stale_current_status, open_register, chapter08, chapter13
            )

        with self.assertRaisesRegex(
            AssertionError, "future-dated snapshots are not current evidence"
        ):
            check_docs_readme_audit_snapshot_date(
                docs_readme + "\n2026-12-06 future snapshot mutation\n",
                open_register,
                chapter08,
                chapter13,
            )

        with self.assertRaisesRegex(
            AssertionError, "future-dated snapshots are not current evidence"
        ):
            check_docs_readme_audit_snapshot_date(
                docs_readme,
                open_register + "\n2026-12-06 future snapshot mutation\n",
                chapter08,
                chapter13,
            )

        with self.assertRaisesRegex(
            AssertionError, "future-dated snapshots are not current evidence"
        ):
            check_docs_readme_audit_snapshot_date(
                docs_readme,
                open_register,
                chapter08 + "\n2027-01-01 future snapshot mutation\n",
                chapter13,
            )

        with self.assertRaisesRegex(
            AssertionError, "future-dated snapshots are not current evidence"
        ):
            check_docs_readme_audit_snapshot_date(
                docs_readme,
                open_register,
                chapter08,
                chapter13 + "\n2027-01-01 future snapshot mutation\n",
            )

        stale_quickstart_count = docs_readme.replace(
            f"目前 {smoke_test_count} 個測試案例",
            f"目前 {smoke_test_count - 1} 個測試案例",
            1,
        )
        self.assertNotEqual(stale_quickstart_count, docs_readme)
        with self.assertRaisesRegex(
            AssertionError, "docs README quick-start smoke-test case count is stale"
        ):
            check_docs_readme_smoke_count(smoke_test_count, stale_quickstart_count)


class PrivateShopPolicyAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.catalog_source = (root / "server" / "catalog.py").read_text(encoding="utf-8")
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.catalog_cache_test_source = (
            root / "tools" / "re" / "test_item_archive_join.py"
        ).read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        self.join_source = (root / "tools" / "re" / "item_archive_join.py").read_text(
            encoding="utf-8"
        )
        self.selector_doc = (root / "docs" / "12-item-archive-selector-audit.md").read_text(
            encoding="utf-8"
        )
        self.docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8").splitlines()

    def check_selector_audit(
        self,
        *,
        catalog: str | None = None,
        join_source: str | None = None,
        selector_doc: str | None = None,
        docs_readme: list[str] | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_item_archive_selector_audit(
                self.catalog_source if catalog is None else catalog,
                self.join_source if join_source is None else join_source,
                self.selector_doc if selector_doc is None else selector_doc,
                self.docs_readme if docs_readme is None else docs_readme,
                self.audit if audit is None else audit,
                self.register if register is None else register,
            )

    def check(
        self,
        *,
        catalog: str | None = None,
        server: str | None = None,
        smoke: str | None = None,
        catalog_cache_test: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
        server_readme: str | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_h30_private_shop_policy(
                self.catalog_source if catalog is None else catalog,
                self.server_source if server is None else server,
                self.smoke_source if smoke is None else smoke,
                self.catalog_cache_test_source
                if catalog_cache_test is None
                else catalog_cache_test,
                self.audit if audit is None else audit,
                self.register if register is None else register,
                self.server_readme if server_readme is None else server_readme,
            )

    def test_valid_policy_wiring_and_unresolved_evidence_boundary_pass(self) -> None:
        self.check()

        without_explicit_root_cache_case = self.catalog_cache_test_source.replace(
            "explicit_root_catalog = catalog_module.load_catalog(catalog_module.ROOT)",
            "explicit_root_catalog = catalog_module.load_catalog()",
            1,
        )
        self.assertNotEqual(without_explicit_root_cache_case, self.catalog_cache_test_source)
        with self.assertRaisesRegex(AssertionError, "catalog cache-key normalization"):
            self.check(catalog_cache_test=without_explicit_root_cache_case)

        without_sp_upper_bound_case = self.smoke_source.replace(
            "MAX_SHOP_SP_PRICE + 1", "MAX_SHOP_SP_PRICE", 1
        )
        with self.assertRaisesRegex(AssertionError, "H-30 private catalog overrides"):
            self.check(smoke=without_sp_upper_bound_case)

        without_inclusive_maximum_case = self.smoke_source.replace(
            '"inclusive-price-maxima.json"', '"removed-price-boundary-test.json"', 1
        )
        with self.assertRaisesRegex(AssertionError, "H-30 private catalog overrides"):
            self.check(smoke=without_inclusive_maximum_case)

        without_currency_pair_validation = self.catalog_source.replace(
            "must specify price_bp and price_sp together", "accepts a partial price", 1
        )
        with self.assertRaisesRegex(AssertionError, "H-30 private catalog overrides"):
            self.check(catalog=without_currency_pair_validation)

        without_positive_price_validation = self.catalog_source.replace(
            "if bp <= 0 and sp <= 0:", "if bp < 0 and sp < 0:", 1
        )
        with self.assertRaisesRegex(AssertionError, "H-30 private catalog overrides"):
            self.check(catalog=without_positive_price_validation)

        missing_cli_wiring = self.server_source.replace(
            "shop_policy_json=args.shop_policy_json,", 'shop_policy_json="",', 1
        )
        with self.assertRaisesRegex(AssertionError, "H-30 private catalog overrides"):
            self.check(server=missing_cli_wiring)

        official_claim = [
            line.replace("不等於官服資料", "等於官服資料") if line.startswith("| H-30 |") else line
            for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "H-30 private catalog overrides"):
            self.check(register=official_claim)

        closed_h30 = [
            line.replace("🔍", "✅", 1) if line.startswith("| H-30 |") else line
            for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "H-30 private catalog overrides"):
            self.check(register=closed_h30)

        closed_audit = [
            line.replace("🔍 **R68", "✅ **R68", 1) if line.startswith("| **H-30** |") else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "H-30 private catalog overrides"):
            self.check(audit=closed_audit)

        self.check_selector_audit()
        client_priority_claim = self.catalog_source.replace(
            "not evidence of client PAK precedence", "matches client PAK precedence", 1
        )
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(catalog=client_priority_claim)
        stale_selector_total = self.selector_doc.replace("9,341", "9,340", 1)
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(selector_doc=stale_selector_total)
        stale_exact_branch_count = self.selector_doc.replace(
            "| exact ItemCode key | 4,639 | 4,632 | 4 | 2 | 1 |",
            "| exact ItemCode key | 4,639 | 4,631 | 4 | 2 | 1 |",
            1,
        )
        self.assertNotEqual(stale_exact_branch_count, self.selector_doc)
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(selector_doc=stale_exact_branch_count)
        client_precedence_claim_in_doc = self.selector_doc.replace(
            "不等於 client archive priority", "等於 client archive priority", 1
        )
        self.assertNotEqual(client_precedence_claim_in_doc, self.selector_doc)
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(selector_doc=client_precedence_claim_in_doc)
        historical_suite_claim = self.selector_doc.replace(
            "這是獨立補充測試，不納入登錄的 Python\nsuite 計數",
            "這是獨立補充測試，已納入登錄的 Python\nsuite 計數",
            1,
        )
        self.assertNotEqual(historical_suite_claim, self.selector_doc)
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(selector_doc=historical_suite_claim)
        stale_combined_suite_total = mutate_markdown_paragraph(
            self.register,
            "2026-12-05 ItemShop／BML selector join follow-up：",
            "164/164",
            "165/165",
        )
        self.assertNotEqual(stale_combined_suite_total, self.register)
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(register=stale_combined_suite_total)
        counted_supplemental_tests = mutate_markdown_paragraph(
            self.register,
            "2026-12-05 ItemShop／BML selector join follow-up：",
            "未包含這 7 個 focused tests",
            "包含這 7 個 focused tests",
        )
        self.assertNotEqual(counted_supplemental_tests, self.register)
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(register=counted_supplemental_tests)
        root_only_item_scan = self.join_source.replace(
            "for record in inventory_archives", 'for record in root.glob("*.pak")', 1
        )
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(join_source=root_only_item_scan)
        missing_selector_navigation = [
            line
            for line in self.docs_readme
            if not line.startswith("| [12 — ItemShop PakNum／BML selector audit]")
        ]
        with self.assertRaisesRegex(AssertionError, "item archive selector audit"):
            self.check_selector_audit(docs_readme=missing_selector_navigation)


class RoomMapConfigurationAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.open_register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.room_doc = (root / "docs" / "07-room.md").read_text(encoding="utf-8")
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        server: str | None = None,
        smoke: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_h27_room_map_cycle_configuration(
                server or self.server_source,
                self.smoke_source if smoke is None else smoke,
                audit or self.audit,
                register or self.open_register,
                self.room_doc,
                self.server_readme,
            )

    def test_validated_operator_cycle_and_evidence_boundary_pass(self) -> None:
        self.check()

    def test_missing_runtime_wiring_or_private_policy_disclaimer_fails(self) -> None:
        mutants = (
            self.server_source.replace(
                "maps = self.server.cfg.room_maps", "maps = DEFAULT_ROOM_MAPS", 1
            ),
            self.server_source.replace(
                "room_maps=args.room_maps,", "room_maps=DEFAULT_ROOM_MAPS,", 1
            ),
            self.server_source.replace("if value in seen:", "if False:", 1),
            self.server_source.replace("else (-1 if step > 0 else 0)", "else (-step)", 1),
        )
        for mutated_server in mutants:
            with self.subTest(mutated_server=mutated_server[-160:]):
                with self.assertRaisesRegex(AssertionError, "H-27 room-map cycle"):
                    self.check(server=mutated_server)

        bad_direction_policy = self.server_source.replace("delta not in (-1, 0, 1)", "False", 1)
        with self.assertRaisesRegex(AssertionError, "H-27 room-map cycle"):
            self.check(server=bad_direction_policy)
        missing_malformed_map_test = self.smoke_source.replace("malformed_6040", "unchecked_6040")
        with self.assertRaisesRegex(AssertionError, "H-27 room-map cycle"):
            self.check(smoke=missing_malformed_map_test)

        stale_register = [
            line.replace("--room-maps", "--fixed-map-list") for line in self.open_register
        ]
        with self.assertRaisesRegex(AssertionError, "H-27 room-map cycle"):
            self.check(register=stale_register)

        official_pool_claim = [
            line.replace("不是官方證據", "是官方證據") if line.startswith("| H-27 |") else line
            for line in self.open_register
        ]
        with self.assertRaisesRegex(AssertionError, "H-27 room-map cycle"):
            self.check(register=official_pool_claim)

        wrong_missing_map_fallback = [
            line.replace("向右先選首項、向左先選末項", "兩側都先選首項")
            if line.startswith("| H-27 |")
            else line
            for line in self.open_register
        ]
        with self.assertRaisesRegex(AssertionError, "H-27 room-map cycle"):
            self.check(register=wrong_missing_map_fallback)


class RoomRequestShapeAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.layouts = json.loads(
            (root / "tools" / "re" / "tcp_layouts.json").read_text(encoding="utf-8")
        )
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.protocol_source = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        self.c2s_appendix = (
            (root / "docs" / "appendix-tcp-c2s.md").read_text(encoding="utf-8").splitlines()
        )
        self.docs_generator = (root / "tools" / "re" / "gen_docs_tables.py").read_text(
            encoding="utf-8"
        )
        self.launch_doc = (root / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
        self.room_doc = (root / "docs" / "07-room.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        server: str | None = None,
        smoke: str | None = None,
        layouts: dict | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
        protocol: str | None = None,
        server_readme: str | None = None,
        c2s_appendix: list[str] | None = None,
        docs_generator: str | None = None,
        launch_doc: str | None = None,
        room_doc: str | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_room_request_shape_guards(
                self.server_source if server is None else server,
                self.smoke_source if smoke is None else smoke,
                self.layouts if layouts is None else layouts,
                self.audit if audit is None else audit,
                self.register if register is None else register,
                self.protocol_source if protocol is None else protocol,
                self.server_readme if server_readme is None else server_readme,
                self.c2s_appendix if c2s_appendix is None else c2s_appendix,
                self.docs_generator if docs_generator is None else docs_generator,
                self.launch_doc if launch_doc is None else launch_doc,
                self.room_doc if room_doc is None else room_doc,
            )

    def test_generated_send_lengths_local_guards_and_open_item_notes_are_locked(self) -> None:
        self.check()

        mutations = (
            (
                "6031 length guard",
                self.server_source.replace(
                    'if len(p) != 4:\n            LOG.warning("[%s] malformed 6031',
                    'if False:\n            LOG.warning("[%s] malformed 6031',
                    1,
                ),
                self.smoke_source,
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "6173/6175 length guard",
                self.server_source.replace(
                    'if len(p) != 33:\n            LOG.warning("[%s] malformed 6173',
                    'if len(p) < 33:\n            LOG.warning("[%s] malformed 6173',
                    1,
                ).replace(
                    'if len(p) != 33:\n            LOG.warning("[%s] malformed 6175',
                    'if len(p) < 33:\n            LOG.warning("[%s] malformed 6175',
                    1,
                ),
                self.smoke_source,
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "6031 malformed-shape regression",
                self.server_source,
                self.smoke_source.replace(
                    "a.send(6031, malformed_6031)",
                    'a.send(6031, struct.pack("<i", 1))',
                    1,
                ),
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "6173/6175 malformed-shape regression",
                self.server_source,
                self.smoke_source.replace(
                    "a.send(pid, malformed_title)",
                    'a.send(pid, cstr("valid", 33))',
                    1,
                ),
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "6032 length guard",
                self.server_source.replace("if len(p) not in (8, 16):", "if False:", 1),
                self.smoke_source,
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "6040 direction guard",
                self.server_source.replace("delta not in (-1, 0, 1)", "False", 1),
                self.smoke_source,
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "8082 exact local compatibility shape",
                self.server_source.replace(
                    'elif len(p) == 12:\n            vals = struct.unpack("<3i", p)',
                    'elif len(p) >= 12:\n            vals = struct.unpack("<3i", p)',
                    1,
                ),
                self.smoke_source,
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "8750 boolean wire shape",
                self.server_source.replace(
                    "if len(p) != 1 or p[0] not in (0, 1):", "if len(p) < 1:", 1
                ),
                self.smoke_source,
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "room settings regression",
                self.server_source,
                self.smoke_source.replace("malformed_6032", "unchecked_6032"),
                self.layouts,
                self.audit,
                self.register,
            ),
            (
                "generated TCP layout",
                self.server_source,
                self.smoke_source,
                {
                    **self.layouts,
                    "c2s": {
                        **self.layouts["c2s"],
                        "6032": [
                            {**record, "len": 9} if index == 0 else record
                            for index, record in enumerate(self.layouts["c2s"]["6032"])
                        ],
                    },
                },
                self.audit,
                self.register,
            ),
            (
                "F-20 audit evidence note",
                self.server_source,
                self.smoke_source,
                self.layouts,
                [
                    line.replace(
                        "6032` 僅接受靜態 sender 證實的 8B `kind=0`／16B `kind=1` 組合",
                        "6032` payload remains unvalidated",
                    )
                    if line.startswith("| **F-20** |")
                    else line
                    for line in self.audit
                ],
                self.register,
            ),
            (
                "F-20 open-item evidence note",
                self.server_source,
                self.smoke_source,
                self.layouts,
                self.audit,
                [
                    line.replace(
                        "6032` 僅接受靜態 sender 證實的 8B `kind=0`／16B `kind=1`",
                        "6032` payload remains unvalidated",
                    )
                    if line.startswith("| F-20 |")
                    else line
                    for line in self.register
                ],
            ),
            (
                "M-08 compatibility boundary",
                self.server_source,
                self.smoke_source,
                self.layouts,
                self.audit,
                [
                    line.replace(
                        "8082` 12B 只作本地相容 echo，不是 client sender 證據",
                        "8082 12B is the stock sender",
                    )
                    if line.startswith("| M-08 |")
                    else line
                    for line in self.register
                ],
            ),
            (
                "M-19 boolean evidence note",
                self.server_source,
                self.smoke_source,
                self.layouts,
                self.audit,
                [
                    line.replace(
                        "8750` 僅接受恰 1B 的 0/1 bool",
                        "8750 accepts any-length payload",
                    )
                    if line.startswith("| M-19 |")
                    else line
                    for line in self.register
                ],
            ),
        )
        for name, server, smoke, layouts, audit, register in mutations:
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(
                    AssertionError,
                    "generated C2S layouts|F-20/M-08/M-19 room request-length handling",
                ),
            ):
                self.check(
                    server=server,
                    smoke=smoke,
                    layouts=layouts,
                    audit=audit,
                    register=register,
                )

    def test_m06_m07_invite_layout_and_password_residual_cannot_drift(self) -> None:
        wrong_invite_offset = self.protocol_source.replace(
            "target = read_cstr(p[4:19])", "target = read_cstr(p[1:16])", 1
        )
        wrong_invite_length = self.protocol_source.replace("if len(p) != 19:", "if len(p) < 19:", 1)
        wrong_kick_length = self.server_source.replace(
            'if len(p) != 15:\n            LOG.warning("[%s] malformed 5503',
            'if len(p) < 15:\n            LOG.warning("[%s] malformed 5503',
            1,
        )
        no_invite_regression = self.smoke_source.replace(
            "a.send(4003, invite_payloads[0])", 'a.send(4003, cstr("DaveChar", 15))', 1
        )
        no_password_join_regression = self.smoke_source.replace(
            "test_m07_room_password_is_client_local_and_8005_join_omits_it",
            "test_removed_password_join_regression",
            1,
        )
        wrong_layouts = json.loads(json.dumps(self.layouts))
        next(record for record in wrong_layouts["c2s"]["4003"] if record["fn"] == "00825E40")[
            "len"
        ] = 16
        stale_m06_audit = [
            line.replace("19B `{i32 mode@0, char[15] target@4}`", "16B `{u8 mode, char[15]}`")
            if line.startswith("| M-06 |")
            else line
            for line in self.audit
        ]
        stale_m06_register = [
            line.replace("19B `{i32 mode@0, char[15]@4}`", "16B `{u8 mode, char[15]}`")
            if line.startswith("| M-06 |")
            else line
            for line in self.register
        ]
        stale_m07_audit = [
            line.replace("`8002 @45`", "`8002 @41`") if line.startswith("| M-07 |") else line
            for line in self.audit
        ]
        stale_m07_register = [
            line.replace("server 無法獨立驗證", "server independently validates the room password")
            if line.startswith("| M-07 |")
            else line
            for line in self.register
        ]
        stale_generator = self.docs_generator.replace(
            "19B `{i32 mode @0, char[15] target @4}`",
            "16B `{u8 mode, char[15] target @1}`",
            1,
        )
        stale_readme = self.server_readme.replace(
            "`4003`（Room `/invite` 19B：`i32 mode@0`＋`char[15] target@4`",
            "`4003`（Room `/invite` 16B：`i32 mode@0`＋`char[15] target@4`",
            1,
        )
        stale_launch_layout = self.launch_doc.replace(
            "19B `{i32 mode@0, char[15] target@4}`",
            "16B `{u8 mode, char[15] target}`",
            1,
        )
        missing_launch_evidence_boundary = self.launch_doc.replace(
            "本地 loopback regression 不等同 stock-client/runtime capture（M-15）",
            "本地 loopback regression verifies stock-client/runtime capture（M-15）",
            1,
        )
        missing_room_evidence_boundary = self.room_doc.replace(
            "本地 loopback regression 不等同 stock-client/runtime capture（M-15）",
            "本地 loopback regression verifies stock-client/runtime capture（M-15）",
            1,
        )
        mutations = (
            ("wrong target offset", {"protocol": wrong_invite_offset}),
            ("overlong invite accepted", {"protocol": wrong_invite_length}),
            ("non-exact kick length", {"server": wrong_kick_length}),
            ("fabricated 16B invite test", {"smoke": no_invite_regression}),
            (
                "missing password-join residual regression",
                {
                    "smoke": no_password_join_regression,
                },
            ),
            ("wrong generated sender length", {"layouts": wrong_layouts}),
            ("stale M-06 audit layout", {"audit": stale_m06_audit}),
            ("stale M-06 register layout", {"register": stale_m06_register}),
            ("stale M-07 audit password offset", {"audit": stale_m07_audit}),
            ("stale M-07 password claim", {"register": stale_m07_register}),
            ("stale Appendix A generator", {"docs_generator": stale_generator}),
            ("stale server README", {"server_readme": stale_readme}),
            ("stale Chapter 6 sender layout", {"launch_doc": stale_launch_layout}),
            (
                "Chapter 6 overclaims runtime evidence",
                {
                    "launch_doc": missing_launch_evidence_boundary,
                },
            ),
            (
                "Chapter 7 overclaims runtime evidence",
                {
                    "room_doc": missing_room_evidence_boundary,
                },
            ),
        )
        for name, overrides in mutations:
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(AssertionError, "M-06/M-07 room feature rows"),
            ):
                self.check(**overrides)


class P2PRelayWhitelistAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.relay_source = (root / "server" / "p2p_relay.py").read_text(encoding="utf-8")
        self.handshake_source = (root / "server" / "start_handshake.py").read_text(encoding="utf-8")
        self.enet_source = (root / "server" / "p2p_enet.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.protocol_source = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.p2p_doc = (root / "docs" / "03-p2p-transport.md").read_text(encoding="utf-8")
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        self.audit_lines = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register_lines = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )

    def check(
        self,
        *,
        relay: str | None = None,
        handshake: str | None = None,
        p2p_doc: str | None = None,
        server_readme: str | None = None,
        enet: str | None = None,
        smoke: str | None = None,
        protocol: str | None = None,
        server: str | None = None,
        audit_lines: list[str] | None = None,
        register_lines: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_p2p_relay_whitelist(
                self.relay_source if relay is None else relay,
                self.handshake_source if handshake is None else handshake,
                self.p2p_doc if p2p_doc is None else p2p_doc,
                self.server_readme if server_readme is None else server_readme,
                self.enet_source if enet is None else enet,
                self.smoke_source if smoke is None else smoke,
                self.protocol_source if protocol is None else protocol,
                self.server_source if server is None else server,
                self.audit_lines if audit_lines is None else audit_lines,
                self.register_lines if register_lines is None else register_lines,
            )

    def test_tcp_peer_only_whitelist_description_and_implementation_are_guarded(self) -> None:
        self.check()

        stale_module = self.relay_source.replace(
            "only from that player's TCP peer IP",
            "from that player's known public/LAN/TCP IPs",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "p2p_relay.py module docstring"):
            self.check(relay=stale_module)

        same_ip_identity_caveat_removed = self.relay_source.replace(
            "This IP-only ACL is not account authentication",
            "This IP-only ACL is a strong account authentication boundary",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "p2p_relay.py module docstring"):
            self.check(relay=same_ip_identity_caveat_removed)

        migration_doc_omits_ipv4_family = self.relay_source.replace(
            "source-port migration only from the same\ncanonical IPv4 address",
            "source-port migration only from the same\naddress",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "canonical-IPv4-only port migration"):
            self.check(relay=migration_doc_omits_ipv4_family)

        native_ipv6_accepted = self.enet_source.replace(
            '    return ""\n\n\ndef validate_enet_settings(',
            "    return str(address)\n\n\ndef validate_enet_settings(",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "canonical_p2p_ipv4 must normalize mapped peers"
        ):
            self.check(enet=native_ipv6_accepted)

        native_ipv6_regression_removed = self.smoke_source.replace(
            'part.conn.peer_ip = "2001:db8::50"',
            'part.conn.peer_ip = "203.0.113.50"',
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "canonical_p2p_ipv4 must normalize mapped peers"
        ):
            self.check(smoke=native_ipv6_regression_removed)

        backend_start = self.protocol_source.index("def validate_p2p_backend(")
        backend_end = self.protocol_source.index("\n\ndef ", backend_start)
        backend_source = self.protocol_source[backend_start:backend_end]
        backend_accepts_bool = (
            self.protocol_source[:backend_start]
            + backend_source.replace(
                "if isinstance(value, bool) or not isinstance(value, int):",
                "if not isinstance(value, int):",
                1,
            )
            + self.protocol_source[backend_end:]
        )
        self.assertNotEqual(backend_accepts_bool, self.protocol_source)
        with self.assertRaisesRegex(AssertionError, "P2P backend policy must fail fast"):
            self.check(protocol=backend_accepts_bool)

        direct_config_skips_backend_validation = self.server_source.replace(
            "config.p2p_net_type = validate_p2p_backend(config.p2p_net_type)",
            "config.p2p_net_type = config.p2p_net_type",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "P2P backend policy must fail fast"):
            self.check(server=direct_config_skips_backend_validation)

        handshake_skips_backend_validation = self.handshake_source.replace(
            "self.net_type = validate_p2p_backend(net_type)",
            "self.net_type = net_type",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "P2P backend policy must fail fast"):
            self.check(handshake=handshake_skips_backend_validation)

        lan_whitelisted = self.handshake_source.replace(
            "ips = {peer_ip} if peer_ip else set()",
            "ips = {peer_ip, p.stun.loc_ip if p.stun is not None else ''} if peer_ip else set()",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "_allowed_ips must whitelist"):
            self.check(handshake=lan_whitelisted)

        unpinned_stun_ip = self.handshake_source.replace(
            "p.stun.pub_ip == peer_ip", "p.stun.pub_ip != ''", 1
        )
        with self.assertRaisesRegex(AssertionError, "_allowed_ips must whitelist"):
            self.check(handshake=unpinned_stun_ip)

        unrestricted_port_migration = self.relay_source.replace(
            "if canonical_p2p_ipv4(known[0]) != src_ip:", "if known != addr:", 1
        )
        with self.assertRaisesRegex(AssertionError, "restrict port migration to that same IP"):
            self.check(relay=unrestricted_port_migration)

        failed_send_counted_as_forward = self.relay_source.replace("pair.forwarded += 1", "pass", 1)
        with self.assertRaisesRegex(AssertionError, "relay send outcome accounting"):
            self.check(relay=failed_send_counted_as_forward)

        missing_success_activity_refresh = self.relay_source.replace(
            "pair.last_active = time.monotonic()", "pass", 1
        )
        with self.assertRaisesRegex(AssertionError, "relay send outcome accounting"):
            self.check(relay=missing_success_activity_refresh)

        stale_p2p_doc = self.p2p_doc.replace(
            "來源 IP whitelist **只含該玩家的 TCP `peer_ip`**",
            "來源 IP whitelist 包含 public/LAN/TCP IP",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "P2P docs and D-18"):
            self.check(p2p_doc=stale_p2p_doc)

        stale_readme = self.server_readme.replace(
            "來源 whitelist 僅含已驗證 TCP peer IP",
            "來源 whitelist 包含 public/LAN/TCP IP",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "P2P docs and D-18"):
            self.check(server_readme=stale_readme)

        missing_same_ip_doc_note = self.p2p_doc.replace("D-18③ 身份限制", "身份限制", 1)
        with self.assertRaisesRegex(AssertionError, "P2P docs and D-18"):
            self.check(p2p_doc=missing_same_ip_doc_note)

        missing_same_ip_regression = self.smoke_source.replace(
            'same_ip_protocol.datagram_received(b"same-ip-source", ("127.0.0.1", 20003))',
            'same_ip_protocol.datagram_received(b"same-ip-source", ("127.0.0.1", 20004))',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "P2P docs and D-18"):
            self.check(smoke=missing_same_ip_regression)

        stale_register = list(self.register_lines)
        d18_index = next(i for i, line in enumerate(stale_register) if line.startswith("| D-18 |"))
        stale_register[d18_index] = stale_register[d18_index].replace(
            "同 IP source-port migration", "source-port policy", 1
        )
        with self.assertRaisesRegex(AssertionError, "P2P docs and D-18"):
            self.check(register_lines=stale_register)

        missing_maintenance_task_retrieval = self.enet_source.replace(
            "        exc = task.exception()\n",
            "        exc = None\n",
            1,
        )
        self.assertNotEqual(missing_maintenance_task_retrieval, self.enet_source)
        with self.assertRaisesRegex(AssertionError, "ENet maintenance must survive"):
            self.check(enet=missing_maintenance_task_retrieval)

        maintenance_error_text_leaked = self.enet_source.replace(
            "                type(exc).__name__,\n",
            "                str(exc),\n",
            1,
        )
        self.assertNotEqual(maintenance_error_text_leaked, self.enet_source)
        with self.assertRaisesRegex(AssertionError, "ENet maintenance must survive"):
            self.check(enet=maintenance_error_text_leaked)

        missing_maintenance_done_callback = self.enet_source.replace(
            "        self._maintain_task.add_done_callback(self._on_maintain_task_done)\n",
            "        self._maintain_task.add_done_callback(lambda _task: None)\n",
            1,
        )
        self.assertNotEqual(missing_maintenance_done_callback, self.enet_source)
        with self.assertRaisesRegex(AssertionError, "ENet maintenance must survive"):
            self.check(enet=missing_maintenance_done_callback)

        maintenance_send_failure_not_retried = self.enet_source.replace(
            "except OSError as exc:", "except RuntimeError as exc:", 1
        )
        self.assertNotEqual(maintenance_send_failure_not_retried, self.enet_source)
        with self.assertRaisesRegex(AssertionError, "ENet maintenance must survive"):
            self.check(enet=maintenance_send_failure_not_retried)

        maintenance_cancellation_suppressed = self.enet_source.replace(
            "except asyncio.CancelledError:\n            raise",
            "except asyncio.CancelledError:\n            pass",
            1,
        )
        self.assertNotEqual(maintenance_cancellation_suppressed, self.enet_source)
        with self.assertRaisesRegex(AssertionError, "ENet maintenance must survive"):
            self.check(enet=maintenance_cancellation_suppressed)


class P2PSpeedMismatchFallbackAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.handshake = (root / "server" / "start_handshake.py").read_text(encoding="utf-8")
        self.protocol = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.smoke = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.p2p_doc = (root / "docs" / "03-p2p-transport.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        handshake: str | None = None,
        protocol: str | None = None,
        smoke: str | None = None,
        p2p_doc: str | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_p2p_32109_mismatch_fallback(
                self.handshake if handshake is None else handshake,
                self.protocol if protocol is None else protocol,
                self.smoke if smoke is None else smoke,
                self.p2p_doc if p2p_doc is None else p2p_doc,
            )

    def test_four_byte_sentinel_is_not_a_speed_report_even_at_seq_wrap(self) -> None:
        self.check()

        accepted_sentinel = self.handshake.replace(
            "if len(payload) == 4:\n                    return True",
            "if False:\n                    return True",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "32109 4B sequence-mismatch sentinel"):
            self.check(handshake=accepted_sentinel)

        parser_loses_empty_fallback = self.protocol.replace(
            "return seq, []", 'return seq, [("", 0)]', 1
        )
        with self.assertRaisesRegex(AssertionError, "32109 4B sequence-mismatch sentinel"):
            self.check(protocol=parser_loses_empty_fallback)

        missing_wrap_regression = self.smoke.replace(
            "self.assertIsNone(no_stun.speed)", "self.assertIsNotNone(no_stun.speed)", 1
        )
        with self.assertRaisesRegex(AssertionError, "32109 4B sequence-mismatch sentinel"):
            self.check(smoke=missing_wrap_regression)

        missing_waiting_gate_assertion = self.smoke.replace(
            "self.assertFalse(policy_hs.done)", "self.assertTrue(policy_hs.done)", 1
        )
        with self.assertRaisesRegex(AssertionError, "32109 4B sequence-mismatch sentinel"):
            self.check(smoke=missing_waiting_gate_assertion)

        missing_full_report_assertion = self.smoke.replace(
            "self.assertEqual(no_stun.speed, {})", "self.assertIsNotNone(no_stun.speed)", 1
        )
        with self.assertRaisesRegex(AssertionError, "32109 4B sequence-mismatch sentinel"):
            self.check(smoke=missing_full_report_assertion)

        stale_doc = self.p2p_doc.replace("即使房間 u32 seq 已回繞至 0", "一般序號下", 1)
        with self.assertRaisesRegex(AssertionError, "32109 4B sequence-mismatch sentinel"):
            self.check(p2p_doc=stale_doc)


class ChannelConfigValidationAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.open_register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        server: str | None = None,
        smoke: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
        server_readme: str | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_channel_config_validation(
                self.server_source if server is None else server,
                self.smoke_source if smoke is None else smoke,
                self.audit if audit is None else audit,
                self.open_register if register is None else register,
                self.server_readme if server_readme is None else server_readme,
            )

    def test_channels_json_runtime_bounds_and_evidence_are_mutation_guarded(self) -> None:
        self.check()
        mutants = (
            self.server_source.replace(
                "def _channel_config_int(value: object, label: str, minimum: int, maximum: int) -> int:\n"
                '    """Reject JSON coercions (bool/float/string) and values that cannot fit the wire field."""\n'
                "    if isinstance(value, bool) or not isinstance(value, int):",
                "def _channel_config_int(value: object, label: str, minimum: int, maximum: int) -> int:\n"
                '    """Reject JSON coercions (bool/float/string) and values that cannot fit the wire field."""\n'
                "    if not isinstance(value, int):",
                1,
            ),
            self.server_source.replace(
                'name.encode(ENCODING, errors="strict")',
                'name.encode(ENCODING, errors="replace")',
                1,
            ),
            self.server_source.replace(
                "json.load(fh, object_pairs_hook=_channel_json_object)",
                "json.load(fh)",
                1,
            ),
            self.server_source.replace(
                'unknown_root = set(raw) - {"channels"}',
                "unknown_root = set()",
                1,
            ),
            self.server_source.replace(
                'c.channel_id, f"channel[{pos}].channel_id", 1, _CHANNEL_I32_MAX',
                'c.channel_id, f"channel[{pos}].channel_id", 1, 255',
                1,
            ),
        )
        for mutated_server in mutants:
            with self.subTest(mutated_server=mutated_server[-180:]):
                with self.assertRaisesRegex(AssertionError, "H-02/H-20 channel JSON"):
                    self.check(server=mutated_server)

        without_wire_boundary_test = self.smoke_source.replace(
            "self.assertEqual(len(checked_boundary.pack()), 78)",
            "self.assertEqual(len(checked_boundary.pack()), 0)",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "H-02/H-20 channel JSON"):
            self.check(smoke=without_wire_boundary_test)

        stale_h02 = [
            line.replace("strict CP950", "lossy replacement encoding")
            if line.startswith("| H-02 |")
            else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "H-02/H-20 channel JSON"):
            self.check(audit=stale_h02)


class StarterCharacterTemplateAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.protocol_source = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.open_register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        self.docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        protocol: str | None = None,
        server: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
        server_readme: str | None = None,
        docs_readme: str | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_h03_starter_template(
                protocol or self.protocol_source,
                server or self.server_source,
                self.smoke_source,
                audit or self.audit,
                register or self.open_register,
                server_readme or self.server_readme,
                docs_readme or self.docs_readme,
            )

    def test_private_template_configuration_and_evidence_boundary_pass(self) -> None:
        self.check()

    def test_runtime_and_documentation_mutations_fail(self) -> None:
        mutants = (
            self.server_source.replace(
                "self.cfg.default_char_type if char_type is None else char_type",
                "DEFAULT_CHAR_TYPE if char_type is None else char_type",
                1,
            ),
            self.server_source.replace(
                "default_char_height=args.default_char_height,",
                "default_char_height=DEFAULT_CHAR_HEIGHT_CM,",
                1,
            ),
            self.server_source.replace(
                "if not acct.chars and self.cfg.auto_create_char:",
                "if not acct.chars:",
                1,
            ),
            self.server_source.replace(
                "CREATE_CHAR_HEIGHT_INPUT_MAX_CM = 220",
                "CREATE_CHAR_HEIGHT_INPUT_MAX_CM = 221",
                1,
            ),
        )
        for mutated_server in mutants:
            with self.subTest(server_tail=mutated_server[-180:]):
                with self.assertRaisesRegex(AssertionError, "H-03 starter template"):
                    self.check(server=mutated_server)

        official_default_claim = [
            line.replace("非官方值", "官方值") if line.startswith("| H-03 |") else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "H-03 starter template"):
            self.check(audit=official_default_claim)

        closed_claim = [
            line.replace("🔶", "✅", 1) if line.startswith("| H-03 |") else line
            for line in self.open_register
        ]
        with self.assertRaisesRegex(AssertionError, "H-03 starter template"):
            self.check(register=closed_claim)


class PasswordKdfPolicyAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.storage_source = (root / "server" / "storage.py").read_text(encoding="utf-8")
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        storage: str | None = None,
        server: str | None = None,
        audit: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_password_kdf_policy(
                storage or self.storage_source,
                server or self.server_source,
                self.smoke_source,
                audit or self.audit,
                self.server_readme,
            )

    def test_policy_and_evidence_pass(self) -> None:
        self.check()

    def test_server_validates_direct_config_before_loading_resources(self) -> None:
        moved_validation = self.server_source.replace(
            "        self._resolved_p2p_port = _validate_server_config(config)\n",
            "",
            1,
        ).replace(
            "        self.store: Optional[AccountStore] = AccountStore(config.db_path) if config.db_path else None\n",
            "        self.store: Optional[AccountStore] = AccountStore(config.db_path) if config.db_path else None\n"
            "        self._resolved_p2p_port = _validate_server_config(config)\n",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "before catalog/database side effects"):
            self.check(server=moved_validation)

        missing_validation = self.server_source.replace(
            "        self._resolved_p2p_port = _validate_server_config(config)\n",
            "        self._resolved_p2p_port = config.resolved_p2p_port\n",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "before catalog/database side effects"):
            self.check(server=missing_validation)

    def test_unbounded_or_noncanonical_kdf_mutations_fail(self) -> None:
        mutants = (
            (
                self.storage_source.replace(
                    "if iterations > MAX_PBKDF2_ITERS:",
                    "if iterations > MIN_PBKDF2_ITERS:",
                    1,
                ),
                "PBKDF2 iteration normalization",
            ),
            (
                self.storage_source.replace(
                    "or not MIN_PBKDF2_ITERS <= iterations <= MAX_PBKDF2_ITERS",
                    "or not MIN_PBKDF2_ITERS <= iterations",
                    1,
                ),
                "password verification must fail closed",
            ),
            (
                self.storage_source.replace(
                    "len(expected) != PBKDF2_HASH_BYTES",
                    "len(expected) != PBKDF2_SALT_BYTES",
                    1,
                ),
                "password verification must fail closed",
            ),
            (
                self.storage_source.replace(
                    'password.encode(ENCODING, errors="strict")',
                    'password.encode(ENCODING, errors="replace")',
                    1,
                ),
                "password_bytes",
            ),
            (
                self.storage_source.replace("mode=ro", "mode=rw", 1),
                "password database audit must be read-only",
            ),
            (
                self.storage_source.replace("PRAGMA query_only=ON", "PRAGMA query_only=OFF", 1),
                "password database audit must be read-only",
            ),
            (
                self.storage_source.replace(
                    "if not stat.S_ISREG(db_file.stat().st_mode):", "if False:", 1
                ),
                "password database audit must be read-only",
            ),
        )
        for mutated_storage, message in mutants:
            with self.subTest(message=message):
                with self.assertRaisesRegex(AssertionError, message):
                    self.check(storage=mutated_storage)

    def test_documented_local_resource_scope_is_required(self) -> None:
        mutated_audit = [
            line.replace("本機資源政策、非 wire 上限", "protocol cap") for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "local KDF scope"):
            self.check(audit=mutated_audit)

        legacy_policy = "`pw_iters` 不在 1,000..1,000,000 或 salt/hash 不是 16B/32B 會拒絕登入，須由管理者重設密碼（不自動降級／重雜湊）"
        mutated_legacy = [line.replace(legacy_policy, "舊資料庫皆可相容") for line in self.audit]
        with self.assertRaisesRegex(AssertionError, "legacy database reset compatibility"):
            self.check(audit=mutated_legacy)

        # The paragraph is hard-wrapped, so mutate an invariant fragment that remains
        # on one physical line rather than assuming the full phrase is unwrapped.
        mutated_sidecar = [line.replace("輔助", "optional") for line in self.audit]
        with self.assertRaisesRegex(AssertionError, "read-only WAL sidecar"):
            self.check(audit=mutated_sidecar)

        mutated_digest = [
            line.replace("不驗證 digest 內容", "完全驗證 digest 內容") for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "digest-validation limits"):
            self.check(audit=mutated_digest)


class MD5DocumentationBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.packet_families = (
            (root / "docs" / "04-tcp-packet-families.md").read_text(encoding="utf-8").splitlines()
        )
        self.login_chapter = (root / "docs" / "06-launch-channel-lobby.md").read_text(
            encoding="utf-8"
        )
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )

    def test_3407_3408_docs_keep_omitted_response_unresolved(self) -> None:
        check_3407_3408_doc_boundary(
            self.packet_families, self.login_chapter, self.audit, self.register
        )

        outdated_row = (
            "| `3001..3515` | `Global` / `Lobby` / `PopupInviteTournament` / `Room` | "
            "邀請、好友邀請、快速配對、賽事邀請 | `Global::5ECE70` 含 `6770/6776/8296` 等；"
            "`3407/3408` 為版本 MD5 檢查（見 06 章） | 部分 |"
        )
        stale_families = [
            outdated_row if line.startswith("| `3001..3515` |") else line
            for line in self.packet_families
        ]
        with self.assertRaisesRegex(AssertionError, "docs/04 must distinguish"):
            check_3407_3408_doc_boundary(
                stale_families, self.login_chapter, self.audit, self.register
            )

        stale_login = self.login_chapter.replace(
            next(line for line in self.login_chapter.splitlines() if "省略 `3408`" in line),
            "- 若不需要檔案雜湊檢查，**不主動發送 `3408`** 即可（信心度：已驗證）。",
        )
        with self.assertRaisesRegex(AssertionError, "docs/06 must not claim"):
            check_3407_3408_doc_boundary(
                self.packet_families, stale_login, self.audit, self.register
            )


class ShoutDocumentationBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.packet_families = (
            (root / "docs" / "04-tcp-packet-families.md").read_text(encoding="utf-8").splitlines()
        )
        self.appendix_a = (
            (root / "docs" / "appendix-tcp-c2s.md").read_text(encoding="utf-8").splitlines()
        )
        self.appendix_b = (
            (root / "docs" / "appendix-tcp-s2c.md").read_text(encoding="utf-8").splitlines()
        )

    def check(self, packet_families: list[str] | None = None) -> None:
        check_10021_10022_client_static_boundary(
            self.packet_families if packet_families is None else packet_families,
            self.appendix_a,
            self.appendix_b,
        )

    def test_10021_10022_is_only_a_client_static_sender_reader_pair(self) -> None:
        self.check()

        server_contract_claim = [
            line.replace(
                "不證明 server 對 `10021` 回覆 `10022`",
                "證明 server 對 `10021` 回覆 `10022`",
            )
            if "不證明 server 對 `10021` 回覆 `10022`" in line
            else line
            for line in self.packet_families
        ]
        with self.assertRaisesRegex(AssertionError, "not a server reply contract"):
            self.check(server_contract_claim)


class AuthSecretLoggingTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.audit_lines = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )

    def test_bearer_tokens_and_handshake_keys_are_not_logged(self) -> None:
        check_auth_secrets_not_logged(self.server_source, self.audit_lines)

        raw_token_leak = self.server_source.replace(
            "bool(req.session_token),", "req.session_token,", 1
        )
        with self.assertRaisesRegex(AssertionError, "on_1003 must not log"):
            check_auth_secrets_not_logged(raw_token_leak, self.audit_lines)

        raw_password_leak = self.server_source.replace(
            'LOG.info("[%s] 15001 web-login len=%d acct=%r", self.label, len(p), req.account_input)',
            'LOG.info("[%s] 15001 web-login len=%d acct=%r password=%r", '
            "self.label, len(p), req.account_input, req.password)",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "on_15001 must not log"):
            check_auth_secrets_not_logged(raw_password_leak, self.audit_lines)

        raw_alias_token_leak = self.server_source.replace(
            "        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)\n",
            "        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)\n"
            "        token_copy = req.session_token\n"
            '        LOG.info("credential=%r", token_copy)\n',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "on_1003 must not log"):
            check_auth_secrets_not_logged(raw_alias_token_leak, self.audit_lines)

        raw_request_object_leak = self.server_source.replace(
            "        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)\n",
            "        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)\n"
            "        request_copy = req\n"
            '        LOG.info("request=%r", request_copy)\n',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "on_1003 must not log"):
            check_auth_secrets_not_logged(raw_request_object_leak, self.audit_lines)

        raw_key_leak = self.server_source.replace(
            'LOG.info("[%s] handshake OK", self.label)',
            'LOG.info("[%s] handshake OK skey=%08X", self.label, skey)',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "_handshake_steps must not log"):
            check_auth_secrets_not_logged(raw_key_leak, self.audit_lines)

        raw_payload_leak = self.server_source.replace(
            '                "[%s] UNHANDLED C->S pid=%d len=%d stage=%s",\n'
            "                self.label,\n"
            "                pid,\n"
            "                len(p),\n"
            "                self.stage,",
            '                "[%s] UNHANDLED C->S pid=%d payload=%r stage=%s",\n'
            "                self.label,\n"
            "                pid,\n"
            "                p,\n"
            "                self.stage,",
            1,
        )
        self.assertNotEqual(raw_payload_leak, self.server_source)
        with self.assertRaisesRegex(
            AssertionError, "dispatch must not log raw request payload bytes"
        ):
            check_auth_secrets_not_logged(raw_payload_leak, self.audit_lines)

        raw_payload_alias_leak = self.server_source.replace(
            "            # Unknown packet payloads may carry credentials or user data; log metadata only.\n",
            "            packet_copy = p\n"
            '            LOG.info("payload=%r", packet_copy)\n'
            "            # Unknown packet payloads may carry credentials or user data; log metadata only.\n",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "dispatch must not log raw request payload bytes"
        ):
            check_auth_secrets_not_logged(raw_payload_alias_leak, self.audit_lines)

        stale_audit = [
            line.replace("skey/ckey", "handshake fields")
            if line.startswith("| **F-17** |")
            else line
            for line in self.audit_lines
        ]
        with self.assertRaisesRegex(AssertionError, "F-17 must document"):
            check_auth_secrets_not_logged(self.server_source, stale_audit)

        stale_d09 = [
            line.replace(
                "不記錄 payload hex",
                "會記錄所有 `UNHANDLED` PID 與 hex",
            )
            if line.startswith("| D-09 |")
            else line
            for line in self.audit_lines
        ]
        with self.assertRaisesRegex(AssertionError, "D-09 must not claim"):
            check_auth_secrets_not_logged(self.server_source, stale_d09)


class UserContentLoggingTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )

    def test_user_authored_content_is_metadata_only_in_logs(self) -> None:
        check_user_content_not_logged(self.server_source, self.audit, self.register)

        raw_chat_leak = self.server_source.replace(
            '                "[%s] whisper %s -> %s (message_chars=%d)",\n'
            "                self.label,\n"
            "                sender,\n"
            "                target,\n"
            "                len(text),",
            '                "[%s] whisper %s -> %s (message=%s)",\n'
            "                self.label,\n"
            "                sender,\n"
            "                target,\n"
            "                text,",
            1,
        )
        self.assertNotEqual(raw_chat_leak, self.server_source)
        with self.assertRaisesRegex(AssertionError, "on_5001 must not log user-authored content"):
            check_user_content_not_logged(raw_chat_leak, self.audit, self.register)

        raw_chat_alias_leak = self.server_source.replace(
            "            LOG.info(\n"
            '                "[%s] chat[room %d type=9] sender=%s message_chars=%d",',
            "            text_copy = text\n"
            '            LOG.info("chat body=%s", text_copy)\n'
            "            LOG.info(\n"
            '                "[%s] chat[room %d type=9] sender=%s message_chars=%d",',
            1,
        )
        self.assertNotEqual(raw_chat_alias_leak, self.server_source)
        with self.assertRaisesRegex(AssertionError, "on_5001 must not log user-authored content"):
            check_user_content_not_logged(raw_chat_alias_leak, self.audit, self.register)

        raw_ban_leak = self.server_source.replace(
            '                "[%s] GM /ban %s (reason_chars=%d)",\n'
            "                self.label,\n"
            "                target.account,\n"
            "                len(reason),",
            '                "[%s] GM /ban %s: %s",\n'
            "                self.label,\n"
            "                target.account,\n"
            "                reason,",
            1,
        )
        self.assertNotEqual(raw_ban_leak, self.server_source)
        with self.assertRaisesRegex(
            AssertionError, "_handle_admin_command must not log user-authored content"
        ):
            check_user_content_not_logged(raw_ban_leak, self.audit, self.register)

        raw_title_leak = self.server_source.replace(
            '            "[%s] 6173 -> room %d (6176; title_chars=%d)",\n'
            "            self.label,\n"
            "            room.room_no,\n"
            "            len(title),",
            '            "[%s] 6173 -> room %d (6176; title=%s)",\n'
            "            self.label,\n"
            "            room.room_no,\n"
            "            title,",
            1,
        )
        self.assertNotEqual(raw_title_leak, self.server_source)
        with self.assertRaisesRegex(AssertionError, "on_6173 must not log user-authored content"):
            check_user_content_not_logged(raw_title_leak, self.audit, self.register)

        stale_audit = [
            line.replace("對話／公告內容、ban reason、房間／隊伍名稱", "user messages")
            if line.startswith("| **F-17** |")
            else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "Chapter 08 must record"):
            check_user_content_not_logged(self.server_source, stale_audit, self.register)

        stale_register = [
            line.replace("不留本文", "retains message bodies") for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "Chapter 09 must document"):
            check_user_content_not_logged(self.server_source, self.audit, stale_register)

        stale_cli_policy = [
            line.replace("--password-stdin", "--password") for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "non-argv sensitive CLI input"):
            check_user_content_not_logged(self.server_source, self.audit, stale_cli_policy)

        stale_reason_policy = [line.replace("--reason-stdin", "--reason") for line in self.register]
        with self.assertRaisesRegex(AssertionError, "non-argv sensitive CLI input"):
            check_user_content_not_logged(self.server_source, self.audit, stale_reason_policy)

        stale_reason_guards = [
            line.replace("DEFAULT_BAN_REASON", "generic default").replace(
                "拒絕 NUL", "input validation"
            )
            for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "Chapter 09 must document"):
            check_user_content_not_logged(self.server_source, self.audit, stale_reason_guards)


class Remote6385PolicyAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        server: str | None = None,
        smoke: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
        server_readme: str | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_remote_6385_reauth_policy(
                self.server_source if server is None else server,
                self.smoke_source if smoke is None else smoke,
                self.audit if audit is None else audit,
                self.register if register is None else register,
                self.server_readme if server_readme is None else server_readme,
            )

    def test_remote_6385_policy_matrix_and_evidence_boundaries_are_locked(self) -> None:
        self.check()

        mutations = (
            (
                "ambiguous remote guard",
                self.server_source.replace(
                    "if not is_loopback and len(pending_accounts) > 1:", "if False:", 1
                ),
                self.smoke_source,
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "default remote single-pending guard",
                self.server_source.replace(
                    "if not is_loopback and pending and not self.cfg.allow_insecure_reauth:",
                    "if False:",
                    1,
                ),
                self.smoke_source,
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "malformed non-empty payload guard",
                self.server_source.replace(
                    """        if p:
            LOG.warning(
                "[%s] malformed 6385 length""",
                    """        if payload:
            LOG.warning(
                "[%s] malformed 6385 length""",
                    1,
                ),
                self.smoke_source,
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "malformed non-empty payload regression",
                self.server_source,
                self.smoke_source.replace("malformed.send(6385,", "malformed.skipped(", 1),
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "remote default single-account regression",
                self.server_source,
                self.smoke_source.replace(
                    'remote_default.send(6385, b"")', "remote_default.skipped()", 1
                ),
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "remote multi-account opt-in regression",
                self.server_source,
                self.smoke_source.replace(
                    'ambiguous_optin.send(6385, b"")', "ambiguous_optin.skipped()", 1
                ),
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "loopback compatibility regression",
                self.server_source,
                self.smoke_source.replace(
                    'loopback_multi_default.send(6385, b"")', "loopback_multi_default.skipped()", 1
                ),
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "loopback option-on matrix regression",
                self.server_source,
                self.smoke_source.replace(
                    '        self.server.cfg.allow_insecure_reauth = True\n        lb.send(6385, b"")',
                    '        self.server.cfg.allow_insecure_reauth = False\n        lb.send(6385, b"")',
                    1,
                ),
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "remote single-account opt-in regression",
                self.server_source,
                self.smoke_source.replace(
                    'remote_lobby.send(6385, b"")', "remote_lobby.skipped()", 1
                ),
                self.audit,
                self.register,
                self.server_readme,
            ),
            (
                "audit-register policy drift",
                self.server_source,
                self.smoke_source,
                [
                    line.replace("pending 只涉及單一帳號", "pending identity unavailable")
                    if line.startswith("| **D-18** |")
                    else line
                    for line in self.audit
                ],
                self.register,
                self.server_readme,
            ),
            (
                "open-register evidence drift",
                self.server_source,
                self.smoke_source,
                self.audit,
                [
                    line.replace("預設拒絕", "compatibility default")
                    if line.startswith("| D-18 |")
                    else line
                    for line in self.register
                ],
                self.server_readme,
            ),
            (
                "dual-port false-fix claim",
                self.server_source,
                self.smoke_source,
                self.audit,
                self.register,
                self.server_readme.replace("不會補出 0B 身份", "provides a 0B identity", 1),
            ),
            (
                "CLI help drift",
                self.server_source.replace(
                    "one distinct account; multi-account 6385 is always rejected",
                    "any pending account is accepted",
                    1,
                ),
                self.smoke_source,
                self.audit,
                self.register,
                self.server_readme,
            ),
        )
        for name, server, smoke, audit, register, server_readme in mutations:
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(AssertionError, "D-18 remote 6385"),
            ):
                self.check(
                    server=server,
                    smoke=smoke,
                    audit=audit,
                    register=register,
                    server_readme=server_readme,
                )


class SharedProtocolConstantsTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.protocol_source = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.catalog_source = (root / "server" / "catalog.py").read_text(encoding="utf-8")
        self.storage_source = (root / "server" / "storage.py").read_text(encoding="utf-8")
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )

    def test_shared_protocol_constants_cannot_be_redefined_or_duplicated(self) -> None:
        check_shared_wire_encoding(self.protocol_source, self.catalog_source, self.audit)
        check_shared_catalog_root(self.protocol_source, self.catalog_source)
        check_shared_ban_reason(self.protocol_source, self.storage_source, self.server_source)

        duplicated_root = self.catalog_source.replace(
            "LOG = logging.getLogger",
            "ROOT = Path(__file__).resolve().parents[1]\nLOG = logging.getLogger",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "catalog.py must reuse protocol.ROOT"):
            check_shared_catalog_root(self.protocol_source, duplicated_root)

        duplicated_catalog = self.catalog_source.replace(
            "from server.protocol import ENCODING, MAX_CHAR_LEVEL, ROOT",
            'from server.protocol import ENCODING, MAX_CHAR_LEVEL, ROOT\nENCODING = "cp950"',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "H-10 must have one protocol CP950 source"):
            check_shared_wire_encoding(self.protocol_source, duplicated_catalog, self.audit)

        stale_audit = [
            line.replace("共用 `protocol.ENCODING`", "was previously only in protocol.py")
            if line.startswith("| H-10 |")
            else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "H-10 must have one protocol CP950 source"):
            check_shared_wire_encoding(self.protocol_source, self.catalog_source, stale_audit)

        duplicated_ban_notice = self.server_source.replace(
            "LOG = logging.getLogger",
            'LEGACY_BAN_REASON = "帳號已停權。"\nLOG = logging.getLogger',
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "DEFAULT_BAN_REASON must have one unchanged protocol definition"
        ):
            check_shared_ban_reason(
                self.protocol_source, self.storage_source, duplicated_ban_notice
            )

        local_login_fallback = self.server_source.replace(
            "msg = self.server.ban_message(banned_acct) if banned_acct else DEFAULT_BAN_REASON",
            'msg = self.server.ban_message(banned_acct) if banned_acct else "suspended"',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "must import protocol.DEFAULT_BAN_REASON"):
            check_shared_ban_reason(self.protocol_source, self.storage_source, local_login_fallback)


class MissingPidDomainTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.layout = json.loads(
            (root / "tools" / "re" / "tcp_layouts.json").read_text(encoding="utf-8")
        )
        self.xrefs = json.loads((root / "tools" / "re" / "xrefs.json").read_text(encoding="utf-8"))
        self.rows = {
            "M-16 真實創角族（Win 8/9 一般＋特殊＋PCBang 創角）": {8053, 8502, 8506, 8508},
            "M-19 房間快捷面板／ActionSlot 裝配、自動配隊匹配／其他大廳與房間按鈕": {
                3005,
                4005,
                5043,
                5315,
                5316,
                6089,
                6123,
                6125,
                6127,
                6129,
                6131,
                6133,
                6141,
                6143,
                6147,
                6149,
                6185,
                6882,
                6884,
                6892,
                6895,
                7076,
                7083,
                7085,
                7087,
                7091,
                7093,
                7096,
                7099,
                8009,
                8011,
                8013,
                8027,
                8065,
                8074,
                8076,
                8412,
                8600,
                8618,
                8700,
                8702,
                8800,
            },
            "M-10／M-12／M-13 `6000..66xx`": {6426, 6428, 6486, 6501},
            "M-10／M-12／M-17 相關 `7000..79xx`": {7105},
        }
        self.m19_audit_row = (
            "| **M-19** | **P2** | `tcp_layouts.json` 的 `2+9N` 是 client reader 下界，"
            "不確定它是到期戳、剩餘時長或其他計時語義，不能將五個 UI 控制位置當作協定或伺服器 count 上限；"
            "`6895/6896` 是 Lobby／Room roster 後的跨層玩家資料查詢／回覆，不屬 ActionSlot；"
            "`6882/6884/6892` 仍無 server handler；真正付費增加該欄位的商品／封包來源仍未定位 |"
        )
        self.m19_register_row = (
            "| M-19 | 🔶 | 新版列表與 quick-bag 已接線；仍有 42 個主流程候選 PID 無 handler，"
            "包含 ActionSlot 寫入、roster request、自動配隊／合作等。 | 先依 Table A 的 send-site 分類逐項判定可達性與必要性；"
            "ActionSlot 需目錄／價格／持有資料，自動配隊需完整多客戶端狀態機；"
            "不能將「有 send site」直接視為缺少成功回覆。 |"
        )

    def test_creator_and_social_client_senders_are_not_misclassified(self) -> None:
        check_main_missing_pid_domains(self.rows, self.layout, self.xrefs)

        wrong_creator = {title: set(ids) for title, ids in self.rows.items()}
        wrong_creator["M-16 真實創角族（Win 8/9 一般＋特殊＋PCBang 創角）"].add(6426)
        with self.assertRaisesRegex(AssertionError, "M-16 Table A may contain only"):
            check_main_missing_pid_domains(wrong_creator, self.layout, self.xrefs)

        missing_m19_candidate = {title: set(ids) for title, ids in self.rows.items()}
        missing_m19_candidate[
            "M-19 房間快捷面板／ActionSlot 裝配、自動配隊匹配／其他大廳與房間按鈕"
        ].remove(6884)
        with self.assertRaisesRegex(AssertionError, "M-19 Table A must preserve"):
            check_main_missing_pid_domains(missing_m19_candidate, self.layout, self.xrefs)

        missing_social = {title: set(ids) for title, ids in self.rows.items()}
        missing_social["M-10／M-12／M-13 `6000..66xx`"].remove(6501)
        with self.assertRaisesRegex(AssertionError, "ClubManage/UserList"):
            check_main_missing_pid_domains(missing_social, self.layout, self.xrefs)

        wrong_payload = json.loads(json.dumps(self.layout))
        wrong_payload["c2s"]["8053"][0]["len"] = 1
        with self.assertRaisesRegex(AssertionError, "PID 8053 static C2S sender lengths changed"):
            check_main_missing_pid_domains(self.rows, wrong_payload, self.xrefs)

        wrong_reader = json.loads(json.dumps(self.layout))
        wrong_reader["s2c"]["8509"][0]["owner"] = "CInterfaceLayer_CreateChar_Special1"
        with self.assertRaisesRegex(
            AssertionError, "PID 8508 adjacent S2C 8509 reader inventory changed"
        ):
            check_main_missing_pid_domains(self.rows, wrong_reader, self.xrefs)

        false_neighbor = json.loads(json.dumps(self.layout))
        false_neighbor["s2c"]["7106"] = [{"owner": "CInterfaceLayer_UserList"}]
        with self.assertRaisesRegex(
            AssertionError, "PID 7105 has no adjacent layer/global S2C reader"
        ):
            check_main_missing_pid_domains(self.rows, false_neighbor, self.xrefs)

    def test_m19_candidate_count_and_evidence_boundaries_align_across_docs(self) -> None:
        check_m19_cross_document_evidence(self.rows, [self.m19_audit_row], [self.m19_register_row])

        stale_count = self.m19_register_row.replace("42 個主流程候選", "41 個主流程候選")
        with self.assertRaisesRegex(AssertionError, "M-19 candidate count must equal"):
            check_m19_cross_document_evidence(self.rows, [self.m19_audit_row], [stale_count])

        inferred_contract = self.m19_register_row.replace(
            "不能將「有 send site」直接視為缺少成功回覆",
            "有 send site 就代表缺少成功回覆",
        )
        with self.assertRaisesRegex(AssertionError, "no-contract-inference boundary"):
            check_m19_cross_document_evidence(self.rows, [self.m19_audit_row], [inferred_contract])

        mislabeled_roster = self.m19_audit_row.replace(
            "`6895/6896` 是 Lobby／Room roster 後的跨層玩家資料查詢／回覆，不屬 ActionSlot",
            "`6895/6896` 是 ActionSlot 裝配資料",
        )
        with self.assertRaisesRegex(AssertionError, "client-only evidence limits"):
            check_m19_cross_document_evidence(
                self.rows, [mislabeled_roster], [self.m19_register_row]
            )


class TableBHandlerCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server_source = '''
class Session:
    async def on_6006(self, payload):
        """Fire-and-forget query with no client reply reader."""
        LOG.debug("ignored %s", payload)

    async def on_6197(self, payload):
        """In-game keepalive; no state change or response."""
        LOG.debug("keepalive %s", payload)

    async def on_8740(self, payload):
        """Pre-channel-list ping; no state change or response."""
        if payload:
            LOG.debug("unexpected non-empty ping %s", payload)
        else:
            LOG.debug("empty ping")
'''
        self.static_handlers = {6006, 6197, 8740}
        self.table_b_ids = {6006, 6197, 8740}

    def test_log_only_static_handlers_must_be_in_table_b(self) -> None:
        found = check_table_b_log_only_handlers(
            self.table_b_ids, self.server_source, self.static_handlers
        )
        self.assertEqual(found, self.static_handlers)

        with self.assertRaisesRegex(
            AssertionError, r"Table B omits static log-only handlers: \[6197\]"
        ):
            check_table_b_log_only_handlers(
                self.table_b_ids - {6197}, self.server_source, self.static_handlers
            )

        root = Path(__file__).resolve().parents[2]
        tcp_layouts = json.loads(
            (root / "tools" / "re" / "tcp_layouts.json").read_text(encoding="utf-8")
        )
        smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        chapter08 = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(encoding="utf-8")
        chapter09 = (root / "docs" / "09-open-items-and-evidence.md").read_text(encoding="utf-8")
        server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        channel_flow_doc = (root / "docs" / "06-launch-channel-lobby.md").read_text(
            encoding="utf-8"
        )
        docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8")
        row_8740 = next(line for line in chapter08.splitlines() if line.startswith("| `8740` |"))
        check_8740_empty_payload_guard(
            tcp_layouts,
            server_source,
            smoke_source,
            row_8740,
            server_readme,
            channel_flow_doc,
            docs_readme,
            chapter09,
        )
        wrong_8740_layout = json.loads(json.dumps(tcp_layouts))
        wrong_8740_layout["c2s"]["8740"][0]["len"] = 1
        with self.assertRaisesRegex(AssertionError, "sender records must all remain statically 0B"):
            check_8740_empty_payload_guard(
                wrong_8740_layout,
                server_source,
                smoke_source,
                row_8740,
                server_readme,
                channel_flow_doc,
                docs_readme,
                chapter09,
            )
        loose_8740 = server_source.replace(
            '        if p:\n            LOG.warning(\n                "[%s] malformed 8740 length=%d (expected 0B); ignored",\n                self.label,\n                len(p),\n            )\n            return\n',
            "",
            1,
        )
        self.assertNotEqual(loose_8740, server_source)
        with self.assertRaisesRegex(AssertionError, "PID 8740 must reject non-empty payload"):
            check_8740_empty_payload_guard(
                tcp_layouts,
                loose_8740,
                smoke_source,
                row_8740,
                server_readme,
                channel_flow_doc,
                docs_readme,
                chapter09,
            )
        stateful_8740 = server_source.replace(
            "        if p:\n            LOG.warning",
            "        self.account.selected_char = 1\n        if p:\n            LOG.warning",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "PID 8740 must remain a log-only"):
            check_8740_empty_payload_guard(
                tcp_layouts,
                stateful_8740,
                smoke_source,
                row_8740,
                server_readme,
                channel_flow_doc,
                docs_readme,
                chapter09,
            )
        missing_state_assertion = smoke_source.replace(
            "        self.assertEqual(self.server.accounts[account].snapshot(), account_state_before)\n",
            "        # state assertion removed by mutation\n",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "loopback must assert account and connection state"
        ):
            check_8740_empty_payload_guard(
                tcp_layouts,
                server_source,
                missing_state_assertion,
                row_8740,
                server_readme,
                channel_flow_doc,
                docs_readme,
                chapter09,
            )
        missing_malformed_8740 = smoke_source.replace(
            'c.send(8740, b"unexpected")', 'c.send(8740, b"")', 1
        )
        with self.assertRaisesRegex(AssertionError, "PID 8740 smoke must reject"):
            check_8740_empty_payload_guard(
                tcp_layouts,
                server_source,
                missing_malformed_8740,
                row_8740,
                server_readme,
                channel_flow_doc,
                docs_readme,
                chapter09,
            )
        stale_8740_row = row_8740.replace("僅接受 0B", "接受任意 payload", 1)
        with self.assertRaisesRegex(AssertionError, "Chapter 08 Table B"):
            check_8740_empty_payload_guard(
                tcp_layouts,
                server_source,
                smoke_source,
                stale_8740_row,
                server_readme,
                channel_flow_doc,
                docs_readme,
                chapter09,
            )
        stale_docs_readme = docs_readme.replace(
            "不代表官服 contract 或 stock-client runtime evidence",
            "official and runtime behavior proven",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "docs README summary"):
            check_8740_empty_payload_guard(
                tcp_layouts,
                server_source,
                smoke_source,
                row_8740,
                server_readme,
                channel_flow_doc,
                stale_docs_readme,
                chapter09,
            )

        self.assertEqual(
            check_table_b_log_only_smoke_evidence(smoke_source),
            {
                3407,
                3450,
                6006,
                6024,
                6028,
                6029,
                6034,
                6197,
                7302,
                7415,
                8003,
                8740,
                20002,
                32117,
            },
        )
        missing_6006_evidence = smoke_source.replace(
            'c.send(6006, struct.pack("<i", 0))',
            "# missing 6006 smoke send",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, r"log-only PID 6006 no-reply/privacy smoke evidence"
        ):
            check_table_b_log_only_smoke_evidence(missing_6006_evidence)

    def test_6006_6016_zero_shape_guards_and_evidence_boundaries(self) -> None:
        root = Path(__file__).resolve().parents[2]
        tcp_layouts = json.loads(
            (root / "tools" / "re" / "tcp_layouts.json").read_text(encoding="utf-8")
        )
        smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        chapter08 = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(encoding="utf-8")
        chapter09 = (root / "docs" / "09-open-items-and-evidence.md").read_text(encoding="utf-8")
        server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        launch_doc = (root / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
        docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8")
        row_6006 = next(line for line in chapter08.splitlines() if line.startswith("| `6006` |"))
        check_6006_6016_zero_shape_guards(
            tcp_layouts,
            server_source,
            smoke_source,
            row_6006,
            server_readme,
            launch_doc,
            docs_readme,
            chapter09,
        )

        wrong_layout = json.loads(json.dumps(tcp_layouts))
        wrong_layout["c2s"]["6016"][0]["writes"][0]["src"] = "1"
        with self.assertRaisesRegex(AssertionError, "PID 6016 target-version sender records"):
            check_6006_6016_zero_shape_guards(
                wrong_layout,
                server_source,
                smoke_source,
                row_6006,
                server_readme,
                launch_doc,
                docs_readme,
                chapter09,
            )

        loose_6006 = server_source.replace(
            '        if p != b"\\x00" * 4:\n',
            "        if False:\n",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "PID 6006 must reject non-4B-zero"):
            check_6006_6016_zero_shape_guards(
                tcp_layouts,
                loose_6006,
                smoke_source,
                row_6006,
                server_readme,
                launch_doc,
                docs_readme,
                chapter09,
            )

        missing_malformed_6006 = smoke_source.replace(
            'c.send(6006, b"\\x00")', "# malformed 6006 case removed", 1
        )
        with self.assertRaisesRegex(
            AssertionError, "PID 6006 loopback malformed/valid shape sequence"
        ):
            check_6006_6016_zero_shape_guards(
                tcp_layouts,
                server_source,
                missing_malformed_6006,
                row_6006,
                server_readme,
                launch_doc,
                docs_readme,
                chapter09,
            )

        stale_row = row_6006.replace("僅接受 4B", "接受任意長度", 1)
        with self.assertRaisesRegex(AssertionError, "Chapter 08 Table B"):
            check_6006_6016_zero_shape_guards(
                tcp_layouts,
                server_source,
                smoke_source,
                stale_row,
                server_readme,
                launch_doc,
                docs_readme,
                chapter09,
            )

        stale_boundary = launch_doc.replace(
            "不代表官服 contract 或 stock-client runtime evidence",
            "official runtime contract proven",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Chapter 06 must describe"):
            check_6006_6016_zero_shape_guards(
                tcp_layouts,
                server_source,
                smoke_source,
                row_6006,
                server_readme,
                stale_boundary,
                docs_readme,
                chapter09,
            )

        game_doc = (root / "docs" / "05-p2p-game-protocol.md").read_text(encoding="utf-8")
        row_votes = next(
            line for line in chapter08.splitlines() if line.startswith("| `6200` / `7012` |")
        )
        check_game_finish_vote_shape_guard(
            tcp_layouts,
            server_source,
            smoke_source,
            row_votes,
            chapter08,
            server_readme,
            game_doc,
            chapter09,
        )

        stale_chapter_date = chapter08.replace(
            "2026-12-05 PID `6200/7012` parser-boundary follow-up",
            "2026-12-04 PID `6200/7012` parser-boundary follow-up",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "Chapter 08 must carry the corrected 2026-12-05 record"
        ):
            check_game_finish_vote_shape_guard(
                tcp_layouts,
                server_source,
                smoke_source,
                row_votes,
                stale_chapter_date,
                server_readme,
                game_doc,
                chapter09,
            )

        stale_register_date = chapter09.replace(
            "2026-12-05 PID `6200/7012` parser-boundary follow-up",
            "2026-12-04 PID `6200/7012` parser-boundary follow-up",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "Chapter 09 must record the 6200/7012 local policy"
        ):
            check_game_finish_vote_shape_guard(
                tcp_layouts,
                server_source,
                smoke_source,
                row_votes,
                chapter08,
                server_readme,
                game_doc,
                stale_register_date,
            )

        wrong_vote_layout = json.loads(json.dumps(tcp_layouts))
        wrong_vote_layout["c2s"]["6200"][0]["len"] = 4
        with self.assertRaisesRegex(AssertionError, "PID 6200 target-client C2S records"):
            check_game_finish_vote_shape_guard(
                wrong_vote_layout,
                server_source,
                smoke_source,
                row_votes,
                chapter08,
                server_readme,
                game_doc,
                chapter09,
            )

        old_6200_guard = "\n".join(
            (
                "        if p:",
                "            LOG.warning(",
                '                "[%s] malformed 6200 length=%d (expected 0B); ignored",',
                "                self.label,",
                "                len(p),",
                "            )",
                "            return",
            )
        )
        loose_6200 = server_source.replace(
            old_6200_guard, old_6200_guard.replace("if p:", "if False:"), 1
        )
        self.assertNotEqual(loose_6200, server_source)
        with self.assertRaisesRegex(
            AssertionError, "on_6200 must reject malformed payload lengths"
        ):
            check_game_finish_vote_shape_guard(
                tcp_layouts,
                loose_6200,
                smoke_source,
                row_votes,
                chapter08,
                server_readme,
                game_doc,
                chapter09,
            )

        malformed_6200_literal = f'(6200, b"{chr(92)}x00"),'
        missing_vote_smoke = smoke_source.replace(
            malformed_6200_literal,
            "# malformed 6200 case removed",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "6200/7012 loopback malformed/valid sequence"):
            check_game_finish_vote_shape_guard(
                tcp_layouts,
                server_source,
                missing_vote_smoke,
                row_votes,
                chapter08,
                server_readme,
                game_doc,
                chapter09,
            )

        stale_vote_boundary = game_doc.replace(
            "does not establish runtime reachability or an official server contract",
            "official runtime contract proven",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Chapter 05 must distinguish"):
            check_game_finish_vote_shape_guard(
                tcp_layouts,
                server_source,
                smoke_source,
                row_votes,
                chapter08,
                server_readme,
                stale_vote_boundary,
                chapter09,
            )

    def test_6008_6010_shape_guards_and_evidence_boundaries(self) -> None:
        root = Path(__file__).resolve().parents[2]
        tcp_layouts = json.loads(
            (root / "tools" / "re" / "tcp_layouts.json").read_text(encoding="utf-8")
        )
        smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        chapter08 = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(encoding="utf-8")
        chapter09 = (root / "docs" / "09-open-items-and-evidence.md").read_text(encoding="utf-8")
        server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        launch_doc = (root / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
        docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8")
        check_args = (
            tcp_layouts,
            server_source,
            smoke_source,
            server_readme,
            launch_doc,
            chapter08,
            docs_readme,
            chapter09,
        )
        check_6008_6010_request_shape_guards(*check_args)

        wrong_layout = json.loads(json.dumps(tcp_layouts))
        wrong_layout["c2s"]["6008"][0]["len"] = 5
        with self.assertRaisesRegex(AssertionError, "PID 6008 target-version sender inventory"):
            check_6008_6010_request_shape_guards(wrong_layout, *check_args[1:])

        loose_6008 = server_source.replace(
            "    async def on_6008(self, p: bytes) -> None:\n"
            '        """Channel list request (sub_631400, 0x00631400, L289641): 4B {i32 tab} -> 6007."""\n'
            "        if len(p) != 4:\n",
            "    async def on_6008(self, p: bytes) -> None:\n"
            '        """Channel list request (sub_631400, 0x00631400, L289641): 4B {i32 tab} -> 6007."""\n'
            "        if False:\n",
            1,
        )
        self.assertNotEqual(loose_6008, server_source)
        with self.assertRaisesRegex(AssertionError, "on_6008 must require an exact 4B body"):
            check_6008_6010_request_shape_guards(tcp_layouts, loose_6008, *check_args[2:])

        missing_no_reply = smoke_source.replace(
            "                c.send(6008, payload)\n                await c.expect_no_packet()",
            "                pass\n                await c.expect_no_packet()",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "PID 6008/6010 malformed/valid shape sequence"):
            check_6008_6010_request_shape_guards(
                tcp_layouts, server_source, missing_no_reply, *check_args[3:]
            )

        stale_readme = server_readme.replace("本地僅接受精確 4B", "本地接受任意長度", 1)
        with self.assertRaisesRegex(AssertionError, "Server README must describe exact local"):
            check_6008_6010_request_shape_guards(
                tcp_layouts, server_source, smoke_source, stale_readme, *check_args[4:]
            )

        stale_tail_claim = chapter08.replace("17B tail", "17B 全為 0", 1)
        with self.assertRaisesRegex(AssertionError, "F-04 evidence must describe"):
            check_6008_6010_request_shape_guards(
                tcp_layouts,
                server_source,
                smoke_source,
                server_readme,
                launch_doc,
                stale_tail_claim,
                docs_readme,
                chapter09,
            )

        stale_boundary = "\n".join(
            mutate_markdown_paragraph(
                launch_doc.splitlines(),
                "> **`6008/6010` 本地 shape policy",
                "不證明官服 contract、stock-client malformed behavior 或 runtime 可達性",
                "證明官服 contract、stock-client malformed behavior 或 runtime 可達性",
            )
        )
        with self.assertRaisesRegex(AssertionError, "Chapter 06 must record"):
            check_6008_6010_request_shape_guards(
                tcp_layouts,
                server_source,
                smoke_source,
                server_readme,
                stale_boundary,
                chapter08,
                docs_readme,
                chapter09,
            )

        stale_register = chapter09.replace(
            "2026-12-05 PID `6008/6010` malformed-shape follow-up",
            "2026-12-04 PID `6008/6010` malformed-shape follow-up",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Chapter 09 must record"):
            check_6008_6010_request_shape_guards(
                tcp_layouts,
                server_source,
                smoke_source,
                server_readme,
                launch_doc,
                chapter08,
                docs_readme,
                stale_register,
            )

    def test_degraded_fallback_and_placeholder_rows_are_required(self) -> None:
        rows = {
            6105: [
                "`6105`",
                "kind==5 returns 6106 empty list",
                "client fifth radio uses 6880; no 6116.extra_slots purchase",
            ],
            6121: ["`6121`", "0B -> 6122{1}", "固定 ACK；不證明 redirect"],
            7051: ["`7051`", "7052 0B placeholder", "unresolved D-15"],
            8213: [
                "`8213`",
                "tutorial clear -> 8214",
                "不記錄通關／獎勵",
            ],
            8263: [
                "`8263`",
                "13B valid; malformed 12/14B 都回 8264（0B no-op）；malformed length 僅 warning",
                "Loopback 鎖定當前本地 ACK 行為；不證明官方 server 接受 malformed length 或 stock-client 會送錯長度",
            ],
            20000: [
                "`20000`",
                "0B heartbeat; 僅空 payload returns 20001; 非空 payload debug-logged and ignored",
                "不回覆、不改狀態; local shape guard, not official contract",
            ],
        }
        static_handlers = set(rows)
        self.assertEqual(check_table_b_degraded_fallbacks(rows, static_handlers), set(rows))

        root = Path(__file__).resolve().parents[2]
        smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.assertEqual(check_table_b_smoke_evidence(smoke_source), set(rows))

        layout = json.loads(
            (root / "tools" / "re" / "tcp_layouts.json").read_text(encoding="utf-8")
        )
        server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        chapter08 = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(encoding="utf-8")
        game_doc = (root / "docs" / "05-p2p-game-protocol.md").read_text(encoding="utf-8")
        chapter09 = (root / "docs" / "09-open-items-and-evidence.md").read_text(encoding="utf-8")
        server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        transport_doc = (root / "docs" / "01-tcp-transport.md").read_text(encoding="utf-8")
        docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8")
        row_20000 = next(line for line in chapter08.splitlines() if line.startswith("| `20000` |"))
        heartbeat_args = (
            layout,
            server_source,
            smoke_source,
            row_20000,
            server_readme,
            transport_doc,
            docs_readme,
            chapter09,
        )
        check_20000_heartbeat_shape_guard(*heartbeat_args)

        stale_heartbeat_layout = json.loads(json.dumps(layout))
        stale_heartbeat_layout["c2s"]["20000"][0]["len"] = 1
        with self.assertRaisesRegex(AssertionError, "conditional 0B heartbeat"):
            check_20000_heartbeat_shape_guard(stale_heartbeat_layout, *heartbeat_args[1:])

        malformed_no_reply = smoke_source.replace(
            "c.send(20000, malformed_heartbeat)\n                await c.expect_no_packet()",
            "c.send(20000, malformed_heartbeat)\n                pass",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "pre-auth malformed/valid loopback sequence"):
            check_20000_heartbeat_shape_guard(
                layout, server_source, malformed_no_reply, *heartbeat_args[3:]
            )

        malformed_guard = (
            "        if p:\n"
            "            LOG.debug(\n"
            '                "[%s] malformed 20000 heartbeat length=%d (expected 0B); ignored",'
        )
        loose_heartbeat_guard = server_source.replace(
            malformed_guard,
            malformed_guard.replace("if p:", "if False:", 1),
            1,
        )
        self.assertNotEqual(loose_heartbeat_guard, server_source)
        with self.assertRaisesRegex(AssertionError, "guard the empty-payload path"):
            check_20000_heartbeat_shape_guard(
                layout, loose_heartbeat_guard, smoke_source, *heartbeat_args[3:]
            )

        bad_heartbeat_ack = server_source.replace(
            'self.send(20001, b"")', 'self.send(20001, b"x")', 1
        )
        with self.assertRaisesRegex(AssertionError, "exactly one empty 20001 ACK"):
            check_20000_heartbeat_shape_guard(
                layout, bad_heartbeat_ack, smoke_source, *heartbeat_args[3:]
            )

        overclaim_transport = transport_doc.replace("不證官服", "官服 acceptance 已確認", 1)
        self.assertNotEqual(overclaim_transport, transport_doc)
        with self.assertRaisesRegex(AssertionError, "Chapter 01 must distinguish"):
            check_20000_heartbeat_shape_guard(
                layout,
                server_source,
                smoke_source,
                row_20000,
                server_readme,
                overclaim_transport,
                docs_readme,
                chapter09,
            )

        row_8263 = next(
            line for line in chapter08.splitlines() if line.startswith("| `8263` / `8802` |")
        )
        check_args = (
            layout,
            server_source,
            markdown_cells(row_8263),
            chapter08,
            game_doc,
            chapter09,
            server_readme,
        )
        check_8263_local_tutorial_ack(*check_args)

        stale_layout = json.loads(json.dumps(layout))
        stale_layout["c2s"]["8263"][0]["len"] = 12
        with self.assertRaisesRegex(AssertionError, "single target-client static 13B"):
            check_8263_local_tutorial_ack(stale_layout, *check_args[1:])

        stale_handler = server_source.replace('self.send(8264, b"")', "return", 1)
        with self.assertRaisesRegex(AssertionError, "unconditional empty 8264 ACK"):
            check_8263_local_tutorial_ack(layout, stale_handler, *check_args[2:])

        overclaim_doc = game_doc.replace(
            "不證明官服接受規則",
            "官服接受規則已確認",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Chapter 05 PID 8263 note"):
            check_8263_local_tutorial_ack(
                layout,
                server_source,
                markdown_cells(row_8263),
                chapter08,
                overclaim_doc,
                chapter09,
                server_readme,
            )

        stale_smoke = smoke_source.replace(
            'a.expect(7052), b""', 'a.expect(7052), b"unexpected"', 1
        )
        with self.assertRaisesRegex(AssertionError, r"PID 7051 loopback smoke evidence"):
            check_table_b_smoke_evidence(stale_smoke)

        malformed_8263_send = "a.send(8263, malformed_8263)"
        stale_8263_smoke = smoke_source.replace(
            malformed_8263_send, "self.assertTrue(malformed_8263)", 1
        )
        with self.assertRaisesRegex(AssertionError, r"PID 8263 loopback smoke evidence"):
            check_table_b_smoke_evidence(stale_8263_smoke)

        rows.pop(7051)
        with self.assertRaisesRegex(AssertionError, r"Table B omits known.*\[7051\]"):
            check_table_b_degraded_fallbacks(rows, static_handlers)


class ClientUpdateCredentialAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.option_ini = (root / "Option.ini").read_text(encoding="utf-8")
        self.launcher = (root / "FSLauncher.exe").read_bytes()
        self.login_doc = (root / "docs" / "02-login-and-topology.md").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )

    def check(
        self,
        *,
        option_ini: str | None = None,
        launcher: bytes | None = None,
        login_doc: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_h31_client_update_config(
                self.option_ini if option_ini is None else option_ini,
                self.launcher if launcher is None else launcher,
                self.login_doc if login_doc is None else login_doc,
                self.audit if audit is None else audit,
                self.register if register is None else register,
            )

    def test_static_exposure_is_documented_without_copying_or_claiming_runtime_use(self) -> None:
        self.check()

        password_line = next(
            line for line in self.option_ini.splitlines() if line.startswith("FTPPW=")
        )
        empty_password = self.option_ini.replace(password_line, "FTPPW=", 1)
        with self.assertRaisesRegex(AssertionError, "non-empty updater fields"):
            self.check(option_ini=empty_password)

        http_line = next(
            line for line in self.option_ini.splitlines() if line.startswith("HTTPIP=")
        )
        https_mutation = self.option_ini.replace(
            http_line, http_line.replace("http://", "https://", 1), 1
        )
        with self.assertRaisesRegex(AssertionError, "HTTPIP transport scheme changed"):
            self.check(option_ini=https_mutation)

        with self.assertRaisesRegex(AssertionError, "launcher evidence strings changed"):
            self.check(launcher=self.launcher.replace(b"FTPPW", b"XXXXX", 1))

        ftp_pw_read_site = bytes.fromhex("68 7c 16 42 00 68 e4 f4 41 00 68 38 f5 41 00 ff d7")
        with self.assertRaisesRegex(AssertionError, "static INI read/copy callsites changed"):
            self.check(
                launcher=self.launcher.replace(ftp_pw_read_site, b"\x90" * len(ftp_pw_read_site), 1)
            )

        with self.assertRaisesRegex(AssertionError, "baseline changed"):
            self.check(launcher=self.launcher.replace(b"MZ", b"NZ", 1))

        audit_rows = list(self.audit)
        audit_index = next(
            i for i, line in enumerate(audit_rows) if line.startswith("| **H-31** |")
        )
        audit_rows[audit_index] = audit_rows[audit_index].replace("🔍", "✅", 1)
        with self.assertRaisesRegex(AssertionError, "H-31 must disclose"):
            self.check(audit=audit_rows)

        stale_date_rows = list(self.audit)
        stale_date_rows[audit_index] = stale_date_rows[audit_index].replace(
            "2026-12-05", "2026-12-04", 1
        )
        with self.assertRaisesRegex(AssertionError, "H-31 must disclose"):
            self.check(audit=stale_date_rows)

        # Ensure a regression cannot paste either file credential into authored documentation.
        userid = next(
            line.split("=", 1)[1]
            for line in self.option_ini.splitlines()
            if line.startswith("FTPID=")
        )
        with self.assertRaisesRegex(AssertionError, "without copying credential values"):
            self.check(login_doc=self.login_doc + "\n" + userid)


class LuaScopeNoticeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = [
            "| F-01 | issue | evidence | done | ✅ |",
            "| H-01 | issue | evidence | pending | 🔍 |",
        ]
        self.notice = (
            "> **非 F/M/D/H 的獨立未知盤點**：F/M/D/H 的 **2 IDs／1 個未結案**只涵蓋正式 issue register，"
            "不包括 Chapter 11 的 lineage。當前有 **3 個 `.lua`**、**2 個 `.lub`**；embedded debug source-name "
            "僅對上 **2/3 個 source paths**，另 **1 個未命中**。靜態掃描找到 **5 個 TODO/FIXME/XXX markers**，"
            "分布於 **2 個來源檔**；這不是 **5 個已證實未實作功能**。source-name 未命中不證明 source 未使用；"
            "`dreamAI_compile.bat` 缺失，沒有 Lua runtime/stock-client load test。此範圍不計入上述 1 個 F/M/D/H IDs。"
        )
        self.counts = {
            "source_count": 3,
            "bytecode_count": 2,
            "source_name_hits": 2,
            "todo_marker_count": 5,
            "todo_file_count": 2,
        }

    def check(self, lines: list[str] | None = None, audit: list[str] | None = None) -> None:
        check_lua_open_scope_notice(
            lines or [self.notice], self.audit if audit is None else audit, **self.counts
        )

    def test_current_independent_scope_notice_passes(self) -> None:
        self.check()

    def test_stale_counts_duplicates_and_overclaims_fail(self) -> None:
        stale_count = self.notice.replace(
            "**5 個 TODO/FIXME/XXX markers**", "**4 個 TODO/FIXME/XXX markers**"
        )
        with self.assertRaisesRegex(AssertionError, "Lua-scope notice is stale"):
            self.check([stale_count])
        with self.assertRaisesRegex(
            AssertionError, "exactly one separate non-F/M/D/H Lua-scope notice"
        ):
            self.check([self.notice, self.notice])
        overclaimed = self.notice.replace(
            "這不是 **5 個已證實未實作功能**", "這是 **5 個已證實未實作功能**"
        )
        with self.assertRaisesRegex(AssertionError, "Lua-scope notice is stale or overstates"):
            self.check([overclaimed])
        stale_scope = self.notice.replace("2 IDs／1 個未結案", "2 IDs／0 個未結案")
        with self.assertRaisesRegex(AssertionError, "Lua-scope notice is stale"):
            self.check([stale_scope])
        changed_audit = [*self.audit, "| H-02 | issue | evidence | pending | 🔶 |"]
        with self.assertRaisesRegex(AssertionError, "Lua-scope notice is stale"):
            self.check(audit=changed_audit)


class MarkdownTableCellParserTests(unittest.TestCase):
    def test_escaped_pipe_and_f27_completion_narrative_guard(self) -> None:
        row = r"| `F-27` | status text `5508{1 \| 0}` | ✅ fixed |"
        self.assertEqual(
            markdown_cells(row),
            ["`F-27`", "status text `5508{1 \\| 0}`", "✅ fixed"],
        )

        root = Path(__file__).resolve().parents[2]
        audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        expected_f_statuses = Counter({"✅": 42, "🔶": 1})
        with contextlib.redirect_stdout(io.StringIO()):
            check_issue_table(audit, "F", expected_f_statuses)

        heading = "**P1-A＋R13 全數修復**"
        mutated = list(audit)
        row_index = next(i for i, line in enumerate(mutated) if line.startswith("| **F-27** |"))
        mutated[row_index] = mutated[row_index].replace(heading, f"{heading}：{heading}", 1)
        with self.assertRaisesRegex(
            AssertionError, "F-27 status cell must contain exactly one current completion narrative"
        ):
            check_issue_table(mutated, "F", expected_f_statuses)


class DecompiledClientRuntimeStubScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.issue_audit = [
            "| F-01 | issue | evidence | done | ✅ |",
            "| M-01 | issue | evidence | pending | 🔶 |",
        ]
        self.decompiled_lines = [
            r'"The method BitmapData::clone() is not implemented\n");',
            r'"The method instance::NetConnection::close() is not implemented\n");',
            r'"The method class_::SharedObject::close() is not implemented\n");',
            r'"The method URLRequest::methodGet() is not implemented\n");',
            r'"The method Stage::widthSet() is not implemented\n");',
            r'"The method class_::Capabilities::hasAudioGet() is not implemented\n");',
        ]
        self.notice = (
            "> **Decompiled-client runtime API error-stub scan（獨立，未列為功能缺陷）**："
            "`FreeStyleU_DEVM.exe.c` literal `The method … is not implemented` 字串盤點，共 **6 個不同訊息**；"
            "代表名稱有 `BitmapData`（1）、`NetConnection`（1）、`SharedObject`（1）、"
            "`URLRequest`（1）、`Stage`（1）、`Capabilities`（1）。"
            "這些字串不等於已證實的遊戲功能缺陷，不計入 2 F/M/D/H IDs／1 個未結案；"
            "原始 owner、VM registration/dispatch、是否由 packaged script/UI 呼叫及 stock-client runtime 效果未證；"
            "需隔離 Windows stock-client capture；不憑文字推造 API 行為。"
        )

    def check(self, notice: str | None = None) -> None:
        check_decompiled_client_runtime_stub_scope(
            self.decompiled_lines,
            [self.notice if notice is None else notice],
            self.issue_audit,
        )

    def test_current_inventory_and_scope_mutations(self) -> None:
        self.check()
        stale_count = self.notice.replace("**6 個不同訊息**", "**5 個不同訊息**")
        with self.assertRaisesRegex(AssertionError, "stub note is stale"):
            self.check(stale_count)
        overclaimed = self.notice.replace(
            "這些字串不等於已證實的遊戲功能缺陷",
            "這些字串等於已證實的遊戲功能缺陷",
        )
        with self.assertRaisesRegex(AssertionError, "stub note is stale"):
            self.check(overclaimed)
        changed_audit = [*self.issue_audit, "| H-02 | issue | evidence | pending | 🔶 |"]
        with self.assertRaisesRegex(AssertionError, "stub note is stale"):
            check_decompiled_client_runtime_stub_scope(
                self.decompiled_lines, [self.notice], changed_audit
            )


class OpenIssueRegisterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = [
            "| F-19 | issue | evidence | done | ✅ |",
            "| F-20 | issue | evidence | pending | 🔶 |",
            "| M-01 | issue | evidence | pending | 🔶 |",
            "| D-09 | issue | evidence | pending | 🔍 |",
            "| H-01 | issue | evidence | done | ✅ |",
            "| H-03 | issue | evidence | pending | 🔶 |",
            "| H-31 | issue | evidence | pending | 🔍 |",
        ]
        self.register = [
            "## 1. 目前對帳結果",
            "| 面向 | 重算結果 | 正確解讀 |",
            "|---|---|---|",
            "| 功能／錯誤 **F** | 2 項：1 ✅、1 🔶 | x |",
            "| 子系統缺口 **M** | 1 項：1 🔶 | x |",
            "| 協定疑慮 **D** | 1 項：1 🔍 | x |",
            "| 硬編碼／隱含預設 **H** | 3 項：1 ✅、1 🔶、1 🔍 | x |",
            "| 客戶端 C2S 靜態覆蓋 | 302 個無 handler；主流程 56／周邊 246；258/44 鄰近 key | x |",
            "| 本地驗證 | **2026-12-05 本地回歸重驗（含 M-16/M-19 domain/cross-document audit、TS Room chat/command-boundary、M-06/M-07 與 PID 6008/6010 follow-ups、ENet maintenance-task recovery）**：warnings-as-errors registered Python suite 本輪完整重跑 **180/180**（48 smoke＋132 RE；audit tests 52/52；`test_smoke.py` 9,709 lines）；supplemental item-archive join tests 本輪 **7/7**。`python3 -m py_compile server/*.py tools/re/*.py` 通過。M-06/M-07 follow-up：static RE regression pins Room `/invite` `sub_825E40` PID `4003` at 19B `{i32 mode @0, char[15] target @4}`; loopback covers modes 0/1/2, malformed invite/kick payloads, and the legacy 8B `8005` join that omits the room password. Static/local evidence is not stock-client/runtime capture; no external evidence was added. PID 6008/6010 follow-up: the target-version layout has two 4B 6008 senders and four 21B 6010 senders; the local handlers now reject other lengths with warning/no-reply/state-stable behavior. Loopback covers 0/3/5B and 0/4/20/22B malformed shapes plus valid 6008→6007 and 21B 6010 with a nonzero opaque tail. This does not establish an official contract, stock-client malformed behavior, or runtime reachability. ENet maintenance regression retries after a transient UDP-send `OSError`; a synthetic unexpected `RuntimeError` is retrieved and logged by task name/class without its text or an unhandled-task loop report. This is local task-lifecycle evidence only. TypeScript `npm run typecheck` 通過；Bun 1.4.5 **46/46（842 expect calls；6 files）**，含 starter type／position／height、`chatMinIntervalMs` bounds／CLI、Room normal/team chat layout／team isolation／Tournament-layout drop／rate-limit／Python `5001` exact admin-token suppression/no-secret-echo／`/passwd2` pass-through 與 TCP composition、storage snapshot 五類型、無效 direct-store 設定拒絕、既有空帳號 startup backfill／opt-out／idempotency 回歸。Markdown link/anchor/table audit（`markdown-it` 15.0.3＋`github-slugger` 2.0.0；23 份 authored Markdown、286 個 destinations、120 個 fragments、135 張表／53,890 parsed data rows（54,025 total tr rows，含 header））通過，0 path／fragment／column-width errors。PID `8263` target-client static sender 為 13B；loopback malformed 12/14B warning＋empty `8264` ACK、match state unchanged 仍只證本地行為，官方 acceptance／stock-client malformed path 未分類；F-43 default-deny／opt-in／credentialed re-auth regressions 亦限本地。Coverage audit 遞迴掃描 38 個 Python 與 27 個 TypeScript files；TypeScript source-shape heuristic 目前 0 命中，僅檢查 comment markers、空 function/arrow、not-implemented throw、literal-false 等常見形狀，不是 TypeScript parser 或需求完整性證明。完整 source-derived generator chain（`build_index.py`→`build_inventory.py`→`unpack_pgfn.py`→`convert_text_sidecars.py`→`build_tcp_report.py`→`analyze_p2p.py`→`gen_docs_tables.py`→`gen_packet_audit_matrix.py`→`gen_lua_build_map.py`→`asset_inventory.py`→`tcp_codec.py`）較早的 2026-12-05 全倉庫交叉稽核中重跑兩次；第二次重生後，37 個主要 generated/index/sidecar 產物與第一次之間 **37/37 SHA-256 一致**。本輪另重生受 `gen_docs_tables.py` 輸入影響的 TCP appendices，並重跑 `audit_coverage.py`、`asset_inventory.py --check`、packet-matrix `--check`、Lua-lineage `--check`、TCP codec self-test 及 `python3 -m py_compile server/*.py tools/re/*.py` 本輪通過。 | 只證明目前 checkout 內 metadata/signature scanner、生成產物與本地靜態檢查的一致性；清冊不是歷史／官方／runtime 資產全集，也不證明 stock-client reader semantics、PAK mount precedence 或 runtime loading。heuristic TypeScript source-shape scan 不是 TypeScript parser，不證明未登錄需求或語義完整。沒有 Windows/Wine、封包捕獲工具或 trace，不能代替 M-15 stock-client、外網或官方 contract 證據。 |",
            "| TypeScript incremental port | `npm run typecheck` 通過；Bun 1.4.5 **46 pass／0 fail／842 expect calls**（6 files）。涵蓋 TCP codec／connection、schema-v3 auth/migration、config/CLI bounds（含 room-size/map-cycle、starter type／position／height 與 chat interval）、五種 starter type 的 source-backed outfit vectors 和 invalid direct-store input guards、既有空帳號 startup backfill／opt-out／idempotency、有限房間設定／標題（`6031/6032/6040/6173/6175`）及基本 Room `5001` normal/team chat。新增回歸確認 type `0/9`→全房 `5002 type=9`、type `4` 同隊過濾、Tournament NUL-inclusive layout 丟棄、連線成員資格、可設定限流、Python `5001` exact admin-token suppression/no-secret-echo、`/passwd2` prefix pass-through 及 composed TCP chat round-trip。CP950 overlay 對齊 Python／`iconv-lite` 的 249 decode、260 encode 差異；`C6A1` 房名可經 `6173→6176` 完整 round-trip。65,792 個單／雙 byte inputs、13,879 個 Python-encodable scalars 及 126,990 個含差異 pair 的 3-byte contexts 本地 differential check 全數符合 Python。 | 只證明有限 TypeScript slice 的本機型別、測試及 Python reference codec 對照；不代表 Python server 的完整替代品、stock-client 相容性（亦未確認 client 實際 codec）或官方 contract。未移植 whispers、admin chat commands、其他房間流程；`server-ts/README.md` 列出未完成子系統，逐項缺口與 Python 刪除門檻見[移植清冊](typescript-port-ledger.md)。 |",
            "> 下表列出非 ✅ issue（共 **5** 項）。",
            "### 1.1 未結案證據門檻總表",
            "> 此分類讓每個 ID 僅放入一組，不能誠實宣稱「完整且無疑慮」。",
            "| 主要阻塞門檻 | ID（每項只列一次） | 數量 | 所需證據 |",
            "|---|---|---:|---|",
            "| Stock-client／runtime capture | `M-01`, `D-09` | 2 | evidence |",
            "| 官方資料／server contract 缺口 | `F-20` | 1 | evidence |",
            "| 私服 policy／client-local default 未驗證 | `H-03` | 1 | evidence |",
            "| Legacy client updater credential／transport 狀態未驗證 | `H-31` | 1 | evidence |",
            "| **合計** | 本節與 open list 相等 | 5 | 不能誠實宣稱「完整且無疑慮」。 |",
            "### 1.2 跨域盤點快照（各欄定義不同、不得相加）",
            "> 以下是在目前 checkout 可由清冊、source inventory、生成產物與測試重算的**已知範圍**。不存在可信的「全域未知總數」：未觀察到的 client/server 分支、外部服務狀態與未登錄需求，不能從 repo 內封閉列舉。各列有意重疊，**不能把 30 個 issue、302 個 PID 差集、Lua markers、TypeScript route 差集或 runtime 字串加總成缺陷總數**。",
            "| 盤點範圍 | 可重算快照 | 正確解讀／邊界 |",
            "|---|---|---|",
            "| F/M/D/H issue rows | **7 IDs**（2 ✅／3 🔶／0 ⚠️／2 🔍），**5 非 ✅** | not a global count |",
            "| C2S sender／handler 面 | **414 numeric PID keys／954 sender records**；**825/954** 有靜態長度、**129/129** symbolic records 已 source-reviewed；**112** 靜態 handler IDs、**302** sender/handler set differences；Table B **41** unique finite/degraded handler IDs | not missing-feature count |",
            "| S2C／P2P 靜態矩陣 | S2C **501 layer/global PIDs**、base dispatch **69 PIDs／70 actions**、**104** symbolic formulas；P2P **111 IDs**（81 exact、1 unresolved mismatch `6501`、29 no counterpart） | static only |",
            "| Python／TypeScript unfinished-shape scan | **38 Python／27 TypeScript files**；bounded scanners **0 命中** | not a semantic proof |",
            "| TypeScript port surface | Python **113 `on_<PID>` methods**、TypeScript **32 explicit routes**、**81** route-set differences；已知差異分 **5 組** | not a task total |",
            "| Lua source／bytecode workflow | **71 `.lua`／32 `.lub`**；debug-name path 命中 **63/71**、未命中 8；**115 markers／14 files** | markers are not defects |",
            "| Decompiled client runtime API strings | **193 distinct “not implemented” messages** | not confirmed defects |",
            "| Scoped client asset metadata | **2,748 files／811 PGFN v2 archives／46,369 entries／1,156 duplicate-path groups** | metadata only |",
            "不新增猜測性 handler，也不將未知標成完成。",
            "## 2. 全部已登錄的未結案 issue",
            "| ID | 狀態 | 現況／尚缺部分 | 封存前所需證據或條件 |",
            "|---|---|---|---|",
            "| F-20 | 🔶 | gap | evidence |",
            "| M-01 | 🔶 | gap | evidence |",
            "| D-09 | 🔍 | gap | evidence |",
            "| H-03 | 🔶 | gap | evidence |",
            "| H-31 | 🔍 | gap | evidence |",
            "## 3. 下游範圍",
            "- 302 個缺 handler 的 PID 集合及 56／246 主流程／周邊分類見 Table A。",
            "2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核：總數為 **7 IDs**（F 2、M 1、D 1、H 3），其中 **2 ✅、5 未結案**；逐分類為 F 1 ✅／1 🔶、M 1 🔶、D 1 🔍、H 1 ✅／1 🔶／1 🔍。同日較早記錄的 **111 IDs／81 ✅／30 未結案**是 F-43 row 納入前的歷史快照，不是本段現行總數。未結案 ID 集合為 F `{F-20}`；M `{M-01}`；D `{D-09}`；H `{H-03,H-31}`，總數 1+1+1+2=5，與 open register 完全一致。**302** 是目前靜態 C2S 數字 PID send-site 與 server handler 的集合差；另有 41 個 unique handler IDs。這只說明已登錄範圍與本地回歸／靜態檢查一致，不能宣稱未知已窮盡、功能完整、零風險或無疑慮。",
            "2026-12-05 TypeScript source-shape scan／incremental-slice revalidation：coverage audit 現遞迴納入 repository 的 `.ts/.tsx/.mts/.cts`，剪除 `.git`、dependency、build/cache 目錄；本 checkout 掃到 24 個 TypeScript files（含 `server-ts/src` 與 tests）。有限 lexical pass 對 comment marker、明確 not-implemented throw、空 function/method/arrow body 及 `if/while(false)` 作常見形狀檢查，忽略一般字串／template literal 內的 marker；24 檔目前 0 命中。新增 regression 覆蓋新路徑、vendor/cache 剪除、line/block comment markers、string false positives、空函式／arrow、未實作 throw 及 literal-false mutation。此掃描不是 TypeScript parser、不分析 template interpolation／動態可達性，也不證明未登錄需求或功能完整；`server-ts/README.md` 的已知未移植子系統與本地 loopback 證據界線維持明列。warnings-as-errors 完整 Python unittest **168/168**（44 smoke＋124 RE；audit tests 45/45），TypeScript `npm run typecheck` 與 Bun `npm test` **29 pass／0 fail／399 expect calls**（6 files），Item archive join supplemental tests **7/7**；`audit_coverage.py`、asset inventory／packet-matrix／Lua-lineage `--check`、TCP codec 與 `compileall` 通過。本輪使用 freshness `--check`，未重跑完整 source-derived generator chain。F/M/D/H 仍為 111 IDs／30 個未結案；沒有新增 handler／wire behavior，也未把 source-shape、loopback、靜態 sender 或本地政策升格為 stock-client／官方證據。`2026-12-05` 是本次環境日期，H-31 與 README PID `6200/7012` 歷史日期照舊保留。",
        ]

    def check(self, audit: list[str] | None = None, register: list[str] | None = None) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_open_issue_register(
                audit or self.audit,
                register or self.register,
                smoke_line_count=9_709,
            )

    def test_exact_active_rows_and_statuses_pass(self) -> None:
        self.check()

    def test_hardwrapped_open_total_is_parsed(self) -> None:
        register = list(self.register)
        total_index = register.index("> 下表列出非 ✅ issue（共 **5** 項）。")
        register[total_index : total_index + 1] = [
            "> 下表列出非 ✅ issue（共 **5**",
            "> 項）。",
        ]
        self.check(register=register)

    def test_missing_duplicate_and_status_changed_rows_fail(self) -> None:
        mutations = (
            (lambda rows: rows.remove("| F-20 | 🔶 | gap | evidence |"), r"missing=\['F-20'\]"),
            (
                lambda rows: rows.insert(
                    rows.index("## 3. 下游範圍"), "| F-20 | 🔶 | gap | evidence |"
                ),
                "duplicate docs/09 open issue: F-20",
            ),
            (
                lambda rows: rows.__setitem__(
                    rows.index("| F-20 | 🔶 | gap | evidence |"), "| F-20 | ✅ | gap | evidence |"
                ),
                r"status_mismatch=\['F-20'\]",
            ),
        )
        for mutate, message in mutations:
            with self.subTest(message=message):
                rows = list(self.register)
                mutate(rows)
                with self.assertRaisesRegex(AssertionError, message):
                    self.check(register=rows)

    def test_summary_and_evidence_gaps_fail(self) -> None:
        duplicate_cross_audit = list(self.register)
        snapshot_index = next(
            i
            for i, line in enumerate(duplicate_cross_audit)
            if line.startswith("2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核：")
        )
        duplicate_cross_audit.insert(snapshot_index + 1, duplicate_cross_audit[snapshot_index])
        with self.assertRaisesRegex(
            AssertionError, "must contain exactly one current comprehensive uncertainty cross-audit"
        ):
            self.check(register=duplicate_cross_audit)

        history_conflict = list(self.register)
        snapshot_index = next(
            i
            for i, line in enumerate(history_conflict)
            if line.startswith("2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核：")
        )
        history_conflict[snapshot_index] = history_conflict[snapshot_index].replace(
            "同日較早記錄的 **111 IDs／81 ✅／30 未結案**是 F-43 row 納入前的歷史快照，不是本段現行總數。",
            "",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "must distinguish gaps from unverified scope"):
            self.check(register=history_conflict)

        stale_snapshot_date = list(self.register)
        snapshot_index = next(
            i
            for i, line in enumerate(stale_snapshot_date)
            if line.startswith("2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核：")
        )
        stale_snapshot_date[snapshot_index] = stale_snapshot_date[snapshot_index].replace(
            "2026-12-05", "2026-12-04", 1
        )
        with self.assertRaisesRegex(
            AssertionError, "must contain exactly one current comprehensive uncertainty cross-audit"
        ):
            self.check(register=stale_snapshot_date)

        stale_typescript_scan_date = list(self.register)
        typescript_scan_index = next(
            i
            for i, line in enumerate(stale_typescript_scan_date)
            if line.startswith(
                "2026-12-05 TypeScript source-shape scan／incremental-slice revalidation："
            )
        )
        stale_typescript_scan_date[typescript_scan_index] = stale_typescript_scan_date[
            typescript_scan_index
        ].replace("2026-12-05", "2026-12-04", 1)
        with self.assertRaisesRegex(
            AssertionError,
            "must contain exactly one current TypeScript source-shape scan follow-up",
        ):
            self.check(register=stale_typescript_scan_date)

        stale_typescript_scan_tests = list(self.register)
        typescript_scan_index = next(
            i
            for i, line in enumerate(stale_typescript_scan_tests)
            if line.startswith(
                "2026-12-05 TypeScript source-shape scan／incremental-slice revalidation："
            )
        )
        stale_typescript_scan_tests[typescript_scan_index] = stale_typescript_scan_tests[
            typescript_scan_index
        ].replace("168/168", "167/168", 1)
        with self.assertRaisesRegex(
            AssertionError, "TypeScript scan follow-up is stale or overstates"
        ):
            self.check(register=stale_typescript_scan_tests)

        overclaimed_typescript_scan = list(self.register)
        typescript_scan_index = next(
            i
            for i, line in enumerate(overclaimed_typescript_scan)
            if line.startswith(
                "2026-12-05 TypeScript source-shape scan／incremental-slice revalidation："
            )
        )
        overclaimed_typescript_scan[typescript_scan_index] = overclaimed_typescript_scan[
            typescript_scan_index
        ].replace("不是 TypeScript parser", "是 TypeScript parser", 1)
        with self.assertRaisesRegex(
            AssertionError, "TypeScript scan follow-up is stale or overstates"
        ):
            self.check(register=overclaimed_typescript_scan)

        stale_validation = list(self.register)
        validation_index = next(
            i for i, line in enumerate(stale_validation) if line.startswith("| 本地驗證 |")
        )
        stale_validation[validation_index] = stale_validation[validation_index].replace(
            "180/180", "179/180", 1
        )
        with self.assertRaisesRegex(AssertionError, "local-validation row must report the current"):
            self.check(register=stale_validation)

        stale_validation_split = list(self.register)
        validation_index = next(
            i for i, line in enumerate(stale_validation_split) if line.startswith("| 本地驗證 |")
        )
        stale_validation_split[validation_index] = stale_validation_split[validation_index].replace(
            "48 smoke＋132 RE", "48 smoke＋131 RE", 1
        )
        with self.assertRaisesRegex(AssertionError, "local-validation row must report the current"):
            self.check(register=stale_validation_split)

        stale_markdown_validation = list(self.register)
        validation_index = next(
            i for i, line in enumerate(stale_markdown_validation) if line.startswith("| 本地驗證 |")
        )
        stale_markdown_validation[validation_index] = stale_markdown_validation[
            validation_index
        ].replace("286 個 destinations", "285 個 destinations", 1)
        with self.assertRaisesRegex(AssertionError, "local-validation row must report the current"):
            self.check(register=stale_markdown_validation)

        stale_typescript_count = list(self.register)
        typescript_index = next(
            i
            for i, line in enumerate(stale_typescript_count)
            if line.startswith("| TypeScript incremental port |")
        )
        stale_typescript_count[typescript_index] = stale_typescript_count[typescript_index].replace(
            "46 pass", "45 pass", 1
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript-slice evidence row must report"):
            self.check(register=stale_typescript_count)

        stale_typescript_assertions = list(self.register)
        typescript_index = next(
            i
            for i, line in enumerate(stale_typescript_assertions)
            if line.startswith("| TypeScript incremental port |")
        )
        stale_typescript_assertions[typescript_index] = stale_typescript_assertions[
            typescript_index
        ].replace("842 expect calls", "841 expect calls", 1)
        with self.assertRaisesRegex(AssertionError, "TypeScript-slice evidence row must report"):
            self.check(register=stale_typescript_assertions)

        overclaimed_typescript = list(self.register)
        typescript_index = next(
            i
            for i, line in enumerate(overclaimed_typescript)
            if line.startswith("| TypeScript incremental port |")
        )
        overclaimed_typescript[typescript_index] = overclaimed_typescript[typescript_index].replace(
            "不代表 Python server 的完整替代品、stock-client 相容性（亦未確認 client 實際 codec）或官方 contract。",
            "已代表完整替代品並證明 stock-client 相容性。",
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript-slice evidence row must retain"):
            self.check(register=overclaimed_typescript)

        stale_audit_test_count = list(self.register)
        validation_index = next(
            i for i, line in enumerate(stale_audit_test_count) if line.startswith("| 本地驗證 |")
        )
        stale_audit_test_count[validation_index] = stale_audit_test_count[validation_index].replace(
            "audit tests 52/52", "audit tests 51/52", 1
        )
        with self.assertRaisesRegex(AssertionError, "local-validation row must report the current"):
            self.check(register=stale_audit_test_count)

        stale_typescript_scan_count = list(self.register)
        validation_index = next(
            i
            for i, line in enumerate(stale_typescript_scan_count)
            if line.startswith("| 本地驗證 |")
        )
        stale_typescript_scan_count[validation_index] = stale_typescript_scan_count[
            validation_index
        ].replace("27 個 TypeScript files", "26 個 TypeScript files", 1)
        with self.assertRaisesRegex(AssertionError, "local-validation row must report the current"):
            self.check(register=stale_typescript_scan_count)

        stale_supplemental_test_count = list(self.register)
        validation_index = next(
            i
            for i, line in enumerate(stale_supplemental_test_count)
            if line.startswith("| 本地驗證 |")
        )
        stale_supplemental_test_count[validation_index] = stale_supplemental_test_count[
            validation_index
        ].replace(
            "supplemental item-archive join tests 本輪 **7/7**",
            "supplemental item-archive join tests 本輪 **6/7**",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "local-validation row must report the current"):
            self.check(register=stale_supplemental_test_count)

        stale_generation_snapshot = list(self.register)
        validation_index = next(
            i for i, line in enumerate(stale_generation_snapshot) if line.startswith("| 本地驗證 |")
        )
        stale_generation_snapshot[validation_index] = stale_generation_snapshot[
            validation_index
        ].replace(
            "37 個主要 generated/index/sidecar 產物與第一次之間 **37/37 SHA-256 一致**",
            "31 個主要 generated/index/sidecar 產物與第一次之間 **31/32 SHA-256 一致**",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "local-validation row must report the current"):
            self.check(register=stale_generation_snapshot)

        missing_generation_repeat = list(self.register)
        validation_index = next(
            i for i, line in enumerate(missing_generation_repeat) if line.startswith("| 本地驗證 |")
        )
        missing_generation_repeat[validation_index] = missing_generation_repeat[
            validation_index
        ].replace(
            "較早的 2026-12-05 全倉庫交叉稽核中重跑兩次",
            "較早的 2026-12-05 全倉庫交叉稽核中只重跑一次",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "local-validation row must report the current"):
            self.check(register=missing_generation_repeat)

        overclaimed_validation = list(self.register)
        validation_index = next(
            i for i, line in enumerate(overclaimed_validation) if line.startswith("| 本地驗證 |")
        )
        overclaimed_validation[validation_index] = overclaimed_validation[validation_index].replace(
            "只證明目前 checkout 內 metadata/signature scanner、生成產物與本地靜態檢查的一致性",
            "證明 stock-client runtime 相容性",
        )
        with self.assertRaisesRegex(AssertionError, "must not overstate metadata inventory"):
            self.check(register=overclaimed_validation)

        stale_cross_audit_count = list(self.register)
        snapshot_index = next(
            i
            for i, line in enumerate(stale_cross_audit_count)
            if line.startswith("2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核：")
        )
        stale_cross_audit_count[snapshot_index] = stale_cross_audit_count[snapshot_index].replace(
            "總數為 **7 IDs**", "總數為 **8 IDs**", 1
        )
        with self.assertRaisesRegex(
            AssertionError, "comprehensive cross-audit total/family counts"
        ):
            self.check(register=stale_cross_audit_count)

        stale_cross_audit_ids = list(self.register)
        snapshot_index = next(
            i
            for i, line in enumerate(stale_cross_audit_ids)
            if line.startswith("2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核：")
        )
        stale_cross_audit_ids[snapshot_index] = stale_cross_audit_ids[snapshot_index].replace(
            "H `{H-03,H-31}`", "H `{H-03}`", 1
        )
        with self.assertRaisesRegex(AssertionError, "open-ID sets/arithmetic are stale"):
            self.check(register=stale_cross_audit_ids)

        overclaimed_cross_audit = list(self.register)
        snapshot_index = next(
            i
            for i, line in enumerate(overclaimed_cross_audit)
            if line.startswith("2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核：")
        )
        overclaimed_cross_audit[snapshot_index] = overclaimed_cross_audit[snapshot_index].replace(
            "不能宣稱未知已窮盡、功能完整、零風險或無疑慮",
            "已確認未知全部窮盡且功能完整無疑慮",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "must distinguish gaps from unverified scope"):
            self.check(register=overclaimed_cross_audit)

        bad_family = list(self.register)
        bad_family[3] = "| 功能／錯誤 **F** | 3 項：2 ✅、1 🔶 | x |"
        with self.assertRaisesRegex(AssertionError, "docs/09 F summary mismatch"):
            self.check(register=bad_family)

        bad_total = list(self.register)
        total_index = next(i for i, line in enumerate(bad_total) if line.startswith("> 下表列出"))
        bad_total[total_index] = "> 下表列出非 ✅ issue（共 **3** 項）。"
        with self.assertRaisesRegex(AssertionError, "open-item total must be 5"):
            self.check(register=bad_total)

        bad_evidence = list(self.register)
        issue_index = bad_evidence.index("| F-20 | 🔶 | gap | evidence |")
        bad_evidence[issue_index] = "| F-20 | 🔶 | gap |  |"
        with self.assertRaisesRegex(AssertionError, "missing its current gap or closure evidence"):
            self.check(register=bad_evidence)

        stale_scope = list(self.register)
        scope_index = next(
            i for i, line in enumerate(stale_scope) if line.startswith("| 客戶端 C2S 靜態覆蓋 |")
        )
        stale_scope[scope_index] = stale_scope[scope_index].replace(
            "主流程 56／周邊 246", "主流程 61／周邊 241"
        )
        with self.assertRaisesRegex(AssertionError, "C2S summary must report 302 missing PIDs"):
            self.check(register=stale_scope)

        stale_table_a = list(self.register)
        table_a_index = next(
            i for i, line in enumerate(stale_table_a) if line.startswith("- 302 個缺 handler")
        )
        stale_table_a[table_a_index] = stale_table_a[table_a_index].replace("56／246", "61／241")
        with self.assertRaisesRegex(
            AssertionError, "Table A reference must use the current 56/246"
        ):
            self.check(register=stale_table_a)

    def test_evidence_threshold_partition_is_complete_unique_and_counted(self) -> None:
        wrong_issue = list(self.register)
        wrong_issue_index = wrong_issue.index(
            "| 官方資料／server contract 缺口 | `F-20` | 1 | evidence |"
        )
        wrong_issue[wrong_issue_index] = wrong_issue[wrong_issue_index].replace("F-20", "F-21")
        with self.assertRaisesRegex(AssertionError, "evidence threshold IDs disagree"):
            self.check(register=wrong_issue)

        missing_h31_category = list(self.register)
        h31_category_index = next(
            i
            for i, line in enumerate(missing_h31_category)
            if line.startswith("| Legacy client updater credential／transport 狀態未驗證 |")
        )
        missing_h31_category[h31_category_index] = missing_h31_category[h31_category_index].replace(
            "H-31", "H-30"
        )
        with self.assertRaisesRegex(AssertionError, "evidence threshold IDs disagree"):
            self.check(register=missing_h31_category)

        duplicate_issue = list(self.register)
        duplicate_index = duplicate_issue.index(
            "| Stock-client／runtime capture | `M-01`, `D-09` | 2 | evidence |"
        )
        duplicate_issue[duplicate_index] = (
            "| Stock-client／runtime capture | `M-01`, `D-09`, `F-20` | 3 | evidence |"
        )
        with self.assertRaisesRegex(AssertionError, "evidence threshold IDs must be listed once"):
            self.check(register=duplicate_issue)

        wrong_count = list(self.register)
        count_index = wrong_count.index(
            "| 官方資料／server contract 缺口 | `F-20` | 1 | evidence |"
        )
        wrong_count[count_index] = wrong_count[count_index].replace("| 1 |", "| 2 |")
        with self.assertRaisesRegex(AssertionError, "evidence threshold count mismatch"):
            self.check(register=wrong_count)

        wrong_total = list(self.register)
        total_index = wrong_total.index(
            "| **合計** | 本節與 open list 相等 | 5 | 不能誠實宣稱「完整且無疑慮」。 |"
        )
        wrong_total[total_index] = wrong_total[total_index].replace("| 5 |", "| 4 |")
        with self.assertRaisesRegex(AssertionError, "evidence threshold total must be 5"):
            self.check(register=wrong_total)

        removed_section = [
            line
            for line in self.register
            if not line.startswith(
                (
                    "### 1.1 未結案證據門檻總表",
                    "| 主要阻塞門檻 |",
                    "| Stock-client／runtime capture |",
                    "| 官方資料／server contract 缺口 |",
                    "| 私服 policy／client-local default 未驗證 |",
                    "| Legacy client updater credential／transport 狀態未驗證 |",
                    "| **合計** |",
                )
            )
        ]
        with self.assertRaisesRegex(
            AssertionError, "missing the unique-blocker evidence threshold table"
        ):
            self.check(register=removed_section)

        stale_census = list(self.register)
        c2s_index = next(
            i
            for i, line in enumerate(stale_census)
            if line.startswith("| C2S sender／handler 面 |")
        )
        stale_census[c2s_index] = stale_census[c2s_index].replace("**302**", "**301**", 1)
        with self.assertRaisesRegex(AssertionError, "cross-domain census is missing"):
            self.check(register=stale_census)

        overclaimed_census = list(self.register)
        scope_index = next(
            i
            for i, line in enumerate(overclaimed_census)
            if line.startswith("> 以下是在目前 checkout")
        )
        overclaimed_census[scope_index] = overclaimed_census[scope_index].replace(
            "不存在可信的「全域未知總數」",
            "以上清單完整計出全域未知總數",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "cross-domain census is missing"):
            self.check(register=overclaimed_census)


class H29HackShieldCallbackEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.ehsvc_sha256 = hashlib.sha256(
            (root / "HackShield" / "ehsvc.dll").read_bytes()
        ).hexdigest()

    def check(
        self,
        *,
        audit: list[str] | None = None,
        register: list[str] | None = None,
        ehsvc_sha256: str | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_h29_ehsvc_callback_scope(
                self.audit if audit is None else audit,
                self.register if register is None else register,
                self.ehsvc_sha256 if ehsvc_sha256 is None else ehsvc_sha256,
            )

    def test_local_ehsvc_op13_extent_note_keeps_stock_runtime_and_count_bounds_open(self) -> None:
        self.check()

        with self.assertRaisesRegex(AssertionError, "re-reviewed if the binary hash changes"):
            self.check(ehsvc_sha256="0" * 64)

        stale_audit = list(self.audit)
        audit_index = next(
            index for index, line in enumerate(stale_audit) if line.startswith("| **H-29** |")
        )
        stale_audit[audit_index] = stale_audit[audit_index].replace(
            "來源／版本／是否配對目標 client 均未驗證", "已證實為 stock client DLL", 1
        )
        with self.assertRaisesRegex(AssertionError, "H-29 must record the exact local EHsvc lead"):
            self.check(audit=stale_audit)

        stale_register = list(self.register)
        register_index = next(
            index for index, line in enumerate(stale_register) if line.startswith("| H-29 |")
        )
        stale_register[register_index] = stale_register[register_index].replace(
            "來源／版本／目標配對未驗證", "來源與版本皆已驗證", 1
        )
        with self.assertRaisesRegex(
            AssertionError, "docs/09 H-29 must retain the open count-bound issue"
        ):
            self.check(register=stale_register)

        stale_extent = list(self.audit)
        extent_index = next(
            index for index, line in enumerate(stale_extent) if line.startswith("| **H-29** |")
        )
        stale_extent[extent_index] = stale_extent[extent_index].replace("202B", "201B", 1)
        with self.assertRaisesRegex(AssertionError, "H-29 must record the exact local EHsvc lead"):
            self.check(audit=stale_extent)

        overclaimed_extent = list(self.audit)
        extent_index = next(
            index
            for index, line in enumerate(overclaimed_extent)
            if line.startswith("| **H-29** |")
        )
        overclaimed_extent[extent_index] = overclaimed_extent[extent_index].replace(
            "條件式靜態 extent comparison", "已證實實際 stack overwrite", 1
        )
        with self.assertRaisesRegex(AssertionError, "H-29 must record the exact local EHsvc lead"):
            self.check(audit=overclaimed_extent)


class WebLogin15001AuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.layout = json.loads(
            (root / "tools" / "re" / "tcp_layouts.json").read_text(encoding="utf-8")
        )["c2s"]["15001"]
        self.ui_source = BODIES[ADDR2IDX["00728BA0"]]
        self.sender_source = BODIES[ADDR2IDX["00728EC0"]]
        self.startup_source = BODIES[ADDR2IDX["00727FB0"]]
        self.startup_caller_source = BODIES[ADDR2IDX["0072A910"]]
        self.protocol = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.server = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.login_doc = (root / "docs" / "02-login-and-topology.md").read_text(encoding="utf-8")
        self.launch_doc = (root / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        self.docs_generator = (root / "tools" / "re" / "gen_docs_tables.py").read_text(
            encoding="utf-8"
        )
        self.appendix_a = (
            (root / "docs" / "appendix-tcp-c2s.md").read_text(encoding="utf-8").splitlines()
        )

    def check(
        self,
        *,
        layout: list[dict[str, object]] | None = None,
        ui_source: str | None = None,
        sender_source: str | None = None,
        startup_source: str | None = None,
        startup_caller_source: str | None = None,
        protocol: str | None = None,
        server: str | None = None,
        smoke: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
        login_doc: str | None = None,
        launch_doc: str | None = None,
        server_readme: str | None = None,
        docs_generator: str | None = None,
        appendix_a: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_15001_password_auth(
                self.layout if layout is None else layout,
                self.ui_source if ui_source is None else ui_source,
                self.sender_source if sender_source is None else sender_source,
                self.startup_source if startup_source is None else startup_source,
                self.startup_caller_source
                if startup_caller_source is None
                else startup_caller_source,
                self.protocol if protocol is None else protocol,
                self.server if server is None else server,
                self.smoke if smoke is None else smoke,
                self.audit if audit is None else audit,
                self.register if register is None else register,
                self.login_doc if login_doc is None else login_doc,
                self.launch_doc if launch_doc is None else launch_doc,
                self.server_readme if server_readme is None else server_readme,
                self.docs_generator if docs_generator is None else docs_generator,
                self.appendix_a if appendix_a is None else appendix_a,
            )

    def test_15001_password_sender_parser_policy_and_evidence_boundary(self) -> None:
        self.check()

    def test_sender_parser_policy_and_documentation_mutations_fail(self) -> None:
        self.check()

        wrong_source = self.ui_source.replace(
            'sub_C3B7F0(v17, "textinput_login_pass")',
            'sub_C3B7F0(v17, "textinput_login_id")',
        )
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(ui_source=wrong_source)

        wrong_layout = json.loads(json.dumps(self.layout))
        password_write = next(row for row in wrong_layout[0]["writes"] if row.get("off") == 127)
        password_write["off"] = 126
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(layout=wrong_layout)

        missing_startup_caller = json.loads(json.dumps(self.layout))
        missing_startup_caller[0]["callers_1"].remove("00727FB0")
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(layout=missing_startup_caller)

        skipped_startup_call = self.startup_caller_source.replace(
            "sub_727FB0(v19, a2)",
            "sub_727FC0(v19, a2)",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(startup_caller_source=skipped_startup_call)

        dropped_sender_call = self.startup_source.replace(
            "sub_728EC0((int)v44)",
            "sub_728EA0((int)v44)",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(startup_source=dropped_sender_call)

        wrong_offset = self.protocol.replace(
            "password=read_cstr(payload[127:160])",
            "password=read_cstr(payload[85:118])",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(protocol=wrong_offset)

        drop_password = self.server.replace(
            "        await self._do_login(req.account_input, req.version_ok, req.password)\n\n"
            "    async def on_1031(",
            "        await self._do_login(req.account_input, req.version_ok)\n\n"
            "    async def on_1031(",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(server=drop_password)

        strict_unbound_bypass = self.server.replace(
            '                if self.cfg.auth_mode == "strict":\n'
            "                    return None, -3\n",
            "                if False:\n                    return None, -3\n",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(server=strict_unbound_bypass)

        stale_doc = self.launch_doc.replace("@127", "@126")
        with self.assertRaisesRegex(AssertionError, "F-22 15001"):
            self.check(launch_doc=stale_doc)


class RemoteOpenFreshLoginPolicyAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.python_server = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.python_smoke = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.ts_config = (root / "server-ts" / "src" / "server-config.ts").read_text(
            encoding="utf-8"
        )
        self.ts_password = (root / "server-ts" / "src" / "auth" / "password.ts").read_text(
            encoding="utf-8"
        )
        self.ts_channels_config = (root / "server-ts" / "src" / "channels-config.ts").read_text(
            encoding="utf-8"
        )
        self.ts_storage = (root / "server-ts" / "src" / "storage" / "store.ts").read_text(
            encoding="utf-8"
        )
        self.ts_starter_template = (
            root / "server-ts" / "src" / "storage" / "starter-template.ts"
        ).read_text(encoding="utf-8")
        self.ts_packets = (root / "server-ts" / "src" / "protocol" / "packets.ts").read_text(
            encoding="utf-8"
        )
        self.ts_binary = (root / "server-ts" / "src" / "protocol" / "binary.ts").read_text(
            encoding="utf-8"
        )
        self.ts_cp950_overrides = (
            root / "server-ts" / "src" / "protocol" / "cp950-overrides.ts"
        ).read_text(encoding="utf-8")
        self.ts_codec_tests = (root / "server-ts" / "tests" / "codec.test.ts").read_text(
            encoding="utf-8"
        )
        self.ts_storage_tests = (root / "server-ts" / "tests" / "storage.test.ts").read_text(
            encoding="utf-8"
        )
        self.ts_room_service = (
            root / "server-ts" / "src" / "server" / "room-service.ts"
        ).read_text(encoding="utf-8")
        self.ts_room_tests = (root / "server-ts" / "tests" / "room-service.test.ts").read_text(
            encoding="utf-8"
        )
        self.ts_server = (root / "server-ts" / "src" / "server.ts").read_text(encoding="utf-8")
        self.ts_main = (root / "server-ts" / "src" / "main.ts").read_text(encoding="utf-8")
        self.ts_config_tests = (root / "server-ts" / "tests" / "server-config.test.ts").read_text(
            encoding="utf-8"
        )
        self.ts_tests = (root / "server-ts" / "tests" / "server.test.ts").read_text(
            encoding="utf-8"
        )
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.login_doc = (root / "docs" / "02-login-and-topology.md").read_text(encoding="utf-8")
        self.launch_doc = (root / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        self.ts_readme = (root / "server-ts" / "README.md").read_text(encoding="utf-8")
        self.ts_ledger = (root / "docs" / "typescript-port-ledger.md").read_text(encoding="utf-8")
        self.docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8")

    def check(self, **overrides: object) -> None:
        values = {
            "python_server": self.python_server,
            "python_smoke": self.python_smoke,
            "ts_config": self.ts_config,
            "ts_server": self.ts_server,
            "ts_main": self.ts_main,
            "ts_config_tests": self.ts_config_tests,
            "ts_tests": self.ts_tests,
            "audit_lines": self.audit,
            "register_lines": self.register,
            "login_doc": self.login_doc,
            "launch_doc": self.launch_doc,
            "server_readme": self.server_readme,
            "ts_readme": self.ts_readme,
            "docs_readme": self.docs_readme,
        }
        values.update(overrides)
        with contextlib.redirect_stdout(io.StringIO()):
            check_remote_open_fresh_login_policy(**values)  # type: ignore[arg-type]

    def check_ts_gap(self, **overrides: object) -> None:
        values = {
            "ts_readme": self.ts_readme,
            "register_lines": self.register,
            "channels_config": self.ts_channels_config,
            "main_source": self.ts_main,
            "config_source": self.ts_config,
            "storage_source": self.ts_storage,
            "packet_source": self.ts_packets,
            "starter_template_source": self.ts_starter_template,
            "server_source": self.ts_server,
            "server_tests": self.ts_tests,
            "config_tests": self.ts_config_tests,
            "storage_tests": self.ts_storage_tests,
            "password_source": self.ts_password,
            "chapter8": "\n".join(self.audit),
            "room_service": self.ts_room_service,
            "room_tests": self.ts_room_tests,
            "binary_source": self.ts_binary,
            "cp950_overrides": self.ts_cp950_overrides,
            "codec_tests": self.ts_codec_tests,
            "ledger_text": self.ts_ledger,
            "python_server_source": self.python_server,
            "python_smoke_tests": self.python_smoke,
        }
        values.update(overrides)
        with contextlib.redirect_stdout(io.StringIO()):
            check_typescript_port_gap_inventory(**values)  # type: ignore[arg-type]

    def check_ts_routes(self, **overrides: object) -> None:
        values = {
            "python_server_source": self.python_server,
            "ts_server_source": self.ts_server,
            "ts_room_service_source": self.ts_room_service,
            "ledger_text": self.ts_ledger,
            "register_lines": self.register,
        }
        values.update(overrides)
        with contextlib.redirect_stdout(io.StringIO()):
            check_typescript_packet_route_inventory(**values)  # type: ignore[arg-type]

    def test_cross_port_policy_tests_docs_and_mutation_guards(self) -> None:
        self.check()
        self.check_ts_gap()
        self.check_ts_routes()

        stale_room_chat_followup = list(self.register)
        room_followup_index = next(
            index
            for index, line in enumerate(stale_room_chat_followup)
            if line.startswith(
                "2026-12-05 TypeScript `5001` Room-chat／command-boundary follow-up（與前述全倉庫快照分列）："
            )
        )
        room_followup_end = room_followup_index + 1
        while (
            room_followup_end < len(stale_room_chat_followup)
            and stale_room_chat_followup[room_followup_end].strip()
        ):
            room_followup_end += 1
        room_version_index = next(
            index
            for index in range(room_followup_index, room_followup_end)
            if "46/46（842 expect calls；6 files）" in stale_room_chat_followup[index]
        )
        stale_room_chat_followup[room_version_index] = stale_room_chat_followup[
            room_version_index
        ].replace("46/46（842 expect calls；6 files）", "45/45（841 expect calls；6 files）", 1)
        with self.assertRaisesRegex(AssertionError, "Chapter 09 TypeScript 5001 follow-up"):
            self.check_ts_gap(register_lines=stale_room_chat_followup)

        misrouted_starter_outfit = self.ts_starter_template.replace(
            "return charType <= 3 ? STARTER_ITEMS_MALE : STARTER_ITEMS_FEMALE;",
            "return STARTER_ITEMS_MALE;",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript starter outfit snapshot"):
            self.check_ts_gap(starter_template_source=misrouted_starter_outfit)

        missing_configured_position = self.ts_storage.replace(
            "starterTemplate.heightCm, starterTemplate.position,",
            "starterTemplate.heightCm, 0,",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "starter policy is not wired"):
            self.check_ts_gap(storage_source=missing_configured_position)

        missing_startup_recovery = self.ts_server.replace(
            "this.store.ensureExistingStarterCharacters({",
            "this.store.ensureFreshStarterCharacters({",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "startup recovery"):
            self.check_ts_gap(server_source=missing_startup_recovery)

        fresh_auth_index = self.ts_server.index("this.store.authenticateFresh(")
        missing_fresh_starter_settings = self.ts_server[:fresh_auth_index] + self.ts_server[
            fresh_auth_index:
        ].replace(
            "defaultCharacterType: this.config.defaultCharacterType,",
            "defaultCharacterType: 1,",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "fresh-account authentication must receive"):
            self.check_ts_gap(server_source=missing_fresh_starter_settings)

        missing_recovery_integration = self.ts_tests.replace(
            "backfills persisted empty accounts from the configured starter template before listening",
            "does not exercise startup recovery",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "integration tests must prove"):
            self.check_ts_gap(server_tests=missing_recovery_integration)

        missing_startup_optout = self.ts_tests.replace(
            'expect(disabled.store.getAccount("persisted-opt-out")?.characters).toHaveLength(0);',
            'expect(disabled.store.getAccount("persisted-disabled")?.characters).toHaveLength(0);',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "recovery and opt-out"):
            self.check_ts_gap(server_tests=missing_startup_optout)

        missing_starter_optout_cli = self.ts_config_tests.replace(
            '"--no-auto-create-character",',
            "",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "CLI tests must cover the starter-creation opt-out"
        ):
            self.check_ts_gap(config_tests=missing_starter_optout_cli)

        stale_starter_ledger = self.ts_ledger.replace(
            "new-account starter creation and startup-backfill of persisted empty accounts when enabled",
            "slot display only",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript port ledger must distinguish"):
            self.check_ts_gap(ledger_text=stale_starter_ledger)

        overclaimed_starter_evidence = "\n".join(self.audit).replace(
            "不證明官方角色模板、stock-client runtime／外網相容",
            "證明官方角色模板及 stock-client runtime／外網相容",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Chapter 08 starter-template follow-up"):
            self.check_ts_gap(chapter8=overclaimed_starter_evidence)

        missing_starter_open_note = "\n".join(self.register).replace(
            "invalid 不建帳號",
            "invalid store writes are accepted",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Chapter 09 starter-template follow-up"):
            self.check_ts_gap(register_lines=missing_starter_open_note.splitlines())

        missing_starter_cli = self.ts_main.replace(
            'case "--default-char-height": config.defaultCharacterHeight = parseInteger(flag, takeValue(), 160, 200);',
            "",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "ServerConfig CLI coverage mismatch"):
            self.check_ts_gap(main_source=missing_starter_cli)

        missing_cp950_mapping = self.ts_binary.replace(
            "CP950_DECODE_OVERRIDES.get(pair)",
            "CP950_DECODE_OVERRIDES.get(lead)",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript CP950 compatibility overlay"):
            self.check_ts_gap(binary_source=missing_cp950_mapping)

        truncated_cp950_table = self.ts_cp950_overrides.replace(r'[0xc6a1, "\u30fe"],', "", 1)
        with self.assertRaisesRegex(AssertionError, "TypeScript CP950 compatibility overlay"):
            self.check_ts_gap(cp950_overrides=truncated_cp950_table)

        missing_cp950_regression = self.ts_codec_tests.replace(
            "expect(CP950_ENCODE_OVERRIDES.size).toBe(260);",
            "",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript CP950 compatibility overlay"):
            self.check_ts_gap(codec_tests=missing_cp950_regression)

        missing_ts_route = self.ts_room_service.replace(
            'if ((pid === 6173 || pid === 6175) && connection.stage === "room") {',
            'if (pid === 6173 && connection.stage === "room") {',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript explicit route inventory"):
            self.check_ts_routes(ts_room_service_source=missing_ts_route)

        stale_ts_route_ledger = self.ts_ledger.replace(
            "Python-only explicit method IDs (**81**):",
            "Python-only explicit method IDs (**80**):",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Python-only handler ID inventory"):
            self.check_ts_routes(ledger_text=stale_ts_route_ledger)

        stale_ts_route_register = list(self.register)
        marker_index = next(
            i
            for i, line in enumerate(stale_ts_route_register)
            if line.startswith("2026-12-05 TypeScript packet-route set-difference snapshot：")
        )
        route_note_end = marker_index + 1
        while (
            route_note_end < len(stale_ts_route_register)
            and stale_ts_route_register[route_note_end].strip()
        ):
            route_note_end += 1
        route_note_index = next(
            index
            for index in range(marker_index, route_note_end)
            if "不是 81 個已證實應回覆的功能缺陷" in stale_ts_route_register[index]
        )
        stale_ts_route_register[route_note_index] = stale_ts_route_register[
            route_note_index
        ].replace(
            "不是 81 個已證實應回覆的功能缺陷",
            "81 個已證實應回覆的功能缺陷",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript route-difference note"):
            self.check_ts_routes(register_lines=stale_ts_route_register)

        dropped_ts_gift_scope = self.ts_readme.replace(
            "the separate M-11 gifting transaction",
            "the gifting transaction",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "server-ts README known subsystem-omission scope"
        ):
            self.check_ts_gap(ts_readme=dropped_ts_gift_scope)

        missing_room_mode_route = self.ts_room_service.replace(
            'if (pid === 6032 && connection.stage === "room") {',
            'if (pid === 6032 && connection.stage === "other") {',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "room-settings implementation drifted"):
            self.check_ts_gap(room_service=missing_room_mode_route)

        missing_room_chat_route = self.ts_room_service.replace(
            'if (pid === 5001 && connection.stage === "room") {',
            'if (pid === 5001 && connection.stage === "lobby") {',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "room-settings implementation drifted"):
            self.check_ts_gap(room_service=missing_room_chat_route)

        missing_team_filter = self.ts_room_service.replace(
            "recipient.team !== member.team",
            "false",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "room-settings implementation drifted"):
            self.check_ts_gap(room_service=missing_team_filter)

        missing_room_admin_guard = self.ts_room_service.replace(
            "if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;",
            "// command guard removed",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Python 5001 command/rate-limit evidence"):
            self.check_ts_gap(room_service=missing_room_admin_guard)

        missing_lobby_admin_guard = self.ts_server.replace(
            "if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;",
            "// command guard removed",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Python 5001 command/rate-limit evidence"):
            self.check_ts_gap(server_source=missing_lobby_admin_guard)

        incomplete_python_admin_command_set = self.python_server.replace(
            'if cmd in ("/passwd", "/setgm", "/ban", "/unban"):',
            'if cmd in ("/passwd", "/ban", "/unban"):',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "Python 5001 command/rate-limit evidence"):
            self.check_ts_gap(python_server_source=incomplete_python_admin_command_set)

        missing_chat_interval_flag = self.ts_main.replace(
            'case "--chat-min-interval-ms": config.chatMinIntervalMs = parseInteger(flag, takeValue(), 0, MAX_SERVER_TIMEOUT_MS); break;',
            "",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "ServerConfig CLI coverage mismatch"):
            self.check_ts_gap(main_source=missing_chat_interval_flag)

        missing_map_wrap_regression = self.ts_room_tests.replace(
            "first configured map wraps left to the last",
            "map changes move around the configured cycle",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "lacks focused regression coverage"):
            self.check_ts_gap(room_tests=missing_map_wrap_regression)

        lost_duplicate_key_rejection = self.ts_channels_config.replace(
            "if (Object.hasOwn(result, key)) this.fail(`duplicate JSON key ${JSON.stringify(key)}`);",
            "void key;",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "channels JSON loader lost strict UTF-8"):
            self.check_ts_gap(channels_config=lost_duplicate_key_rejection)

        current_strip = next(
            line
            for line in self.ts_config.splitlines()
            if line.startswith("const PYTHON_STRIP_WHITESPACE =")
        )
        js_trim_drift = self.ts_config.replace(
            current_strip,
            r"const PYTHON_STRIP_WHITESPACE = /^\s$/u;",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "name normalization"):
            self.check_ts_gap(config_source=js_trim_drift)

        missing_cli_flag = self.ts_main.replace(
            'case "--channels-json": config.channelsJson = takeValue(); break;',
            'case "--help": case "-h": help = true; break;',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "--channels-json CLI wiring"):
            self.check_ts_gap(main_source=missing_cli_flag)

        missing_timeout_cli = self.ts_main.replace(
            'case "--handshake-timeout-ms": config.handshakeTimeoutMs = '
            "parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS);",
            "",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "ServerConfig CLI coverage mismatch"):
            self.check_ts_gap(main_source=missing_timeout_cli)

        stale_timeout_cli_bound = self.ts_main.replace(
            'case "--handshake-timeout-ms": config.handshakeTimeoutMs = '
            "parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS);",
            'case "--handshake-timeout-ms": config.handshakeTimeoutMs = '
            "parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_AUTH_ATTEMPTS_PER_MINUTE);",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "operational CLI flags"):
            self.check_ts_gap(main_source=stale_timeout_cli_bound)

        stale_kdf_cli_bound = self.ts_main.replace(
            'case "--pbkdf2-iters": config.pbkdf2Iterations = '
            "parseInteger(flag, takeValue(), 0, MAX_PBKDF2_ITERATIONS);",
            'case "--pbkdf2-iters": config.pbkdf2Iterations = '
            "parseInteger(flag, takeValue(), 0, MAX_AUTH_ATTEMPTS_PER_MINUTE);",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "operational CLI flags"):
            self.check_ts_gap(main_source=stale_kdf_cli_bound)

        unnormalized_kdf_config = self.ts_config.replace(
            "const pbkdf2Iterations = normalizeIterations(integerSetting(",
            "const pbkdf2Iterations = integerSetting(",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript PBKDF2 default/cap/minimum"):
            self.check_ts_gap(config_source=unnormalized_kdf_config)

        stale_kdf_maximum = self.ts_password.replace(
            "export const MAX_PBKDF2_ITERATIONS = 1_000_000;",
            "export const MAX_PBKDF2_ITERATIONS = 1_000_001;",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript PBKDF2 default/cap/minimum"):
            self.check_ts_gap(password_source=stale_kdf_maximum)

        missing_kdf_floor = self.ts_password.replace(
            "return Math.max(MIN_PBKDF2_ITERATIONS, iterations);",
            "return iterations;",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript PBKDF2 default/cap/minimum"):
            self.check_ts_gap(password_source=missing_kdf_floor)

        stale_currency_ceiling = self.ts_storage.replace(
            "value > MAX_CURRENCY_I32",
            "value >= MAX_CURRENCY_I32",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "storage currency fields"):
            self.check_ts_gap(storage_source=stale_currency_ceiling)

        missing_currency_regression = self.ts_storage_tests.replace(
            'expect(() => store.getAccount("currency-max")).toThrow(/signed-i32 currency range/);',
            'expect(() => store.getAccount("currency-max")).not.toThrow();',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "TypeScript currency tests"):
            self.check_ts_gap(storage_tests=missing_currency_regression)

        missing_json_regression = self.ts_config_tests.replace(
            "expect(() => loadChannelsJson(path)).toThrow();",
            "void source;",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "channels JSON loader regressions"):
            self.check_ts_gap(config_tests=missing_json_regression)

        stale_ts_config_note = self.ts_readme.replace(
            "Channels can be supplied with `--channels-json PATH`",
            "Channels remain direct-`ServerConfig` only",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "server-ts README CLI/content gaps"):
            self.check_ts_gap(ts_readme=stale_ts_config_note)

        stale_chapter8 = "\n".join(self.audit).replace(
            "2026-12-05 TypeScript `--channels-json` configuration-parity follow-up",
            "2026-12-05 earlier TypeScript configuration note",
            1,
        )
        with self.assertRaisesRegex(
            AssertionError, "Chapter 08 does not record the current TypeScript"
        ):
            self.check_ts_gap(chapter8=stale_chapter8)

        stale_channels_register = mutate_markdown_paragraph(
            self.register,
            "2026-12-05 TypeScript strict `--channels-json` parity closeout：",
            "任意 object depth 拒 duplicate keys",
            "duplicate keys are accepted",
        )
        with self.assertRaisesRegex(
            AssertionError, "docs/09 is missing or misstates the current strict channels JSON"
        ):
            self.check_ts_gap(register_lines=stale_channels_register)

        dropped_register_p2p = mutate_markdown_paragraph(
            self.register,
            "> **TypeScript/Bun 增量移植的已知缺口",
            "`P2P ENet/STUN/relay`",
            "`P2P`",
        )
        with self.assertRaisesRegex(AssertionError, "docs/09 TypeScript omission inventory"):
            self.check_ts_gap(register_lines=dropped_register_p2p)

        python_gate = self.python_server.replace(
            "not self.cfg.allow_remote_open_login",
            "self.cfg.allow_remote_open_login",
            1,
        )
        ts_gate = self.ts_server.replace(
            "!this.config.allowRemoteOpenLogin",
            "this.config.allowRemoteOpenLogin",
            1,
        )
        python_test = self.python_smoke.replace(
            'await self._restart_server(auth_mode="open", allow_insecure_reauth=True)',
            'await self._restart_server(auth_mode="open", allow_remote_open_login=True)',
            1,
        )
        ts_test = self.ts_tests.replace(
            "expect(credentialedReauth.sent[0]!.pid).toBe(1024)",
            "expect(credentialedReauth.sent[0]!.pid).toBe(1004)",
            1,
        )
        ts_default = self.ts_config.replace(
            "allowRemoteOpenLogin: false",
            "allowRemoteOpenLogin: true",
            1,
        )
        changed_audit = list(self.audit)
        row_index = next(
            i for i, line in enumerate(changed_audit) if line.startswith("| **F-43** |")
        )
        changed_audit[row_index] = changed_audit[row_index].replace(
            "--allow-remote-open-login",
            "--remote-open-login",
            1,
        )
        changed_register = mutate_markdown_paragraph(
            self.register,
            "2026-12-05 F-43 open-mode fresh-login validation：",
            "不是 stock-client runtime、外網或官方部署政策證據",
            "已證明 stock-client runtime、外網或官方部署政策",
        )
        mutants = (
            {"python_server": python_gate},
            {"ts_server": ts_gate},
            {"python_smoke": python_test},
            {"ts_tests": ts_test},
            {"ts_config": ts_default},
            {"audit_lines": changed_audit},
            {"register_lines": changed_register},
        )
        for mutant in mutants:
            with self.subTest(fields=tuple(mutant)):
                self.assertTrue(all(value is not None for value in mutant.values()))
                with self.assertRaisesRegex(
                    AssertionError, "F-43 remote open-mode fresh-login policy"
                ):
                    self.check(**mutant)


class TcpAuthResourceAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.protocol = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.storage = (root / "server" / "storage.py").read_text(encoding="utf-8")
        self.smoke = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (
            (root / "docs" / "08-audit-gaps-and-hardcoding.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.register = (
            (root / "docs" / "09-open-items-and-evidence.md")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")
        self.docs_readme = (root / "docs" / "README.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        server: str | None = None,
        protocol: str | None = None,
        storage: str | None = None,
        smoke: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
        server_readme: str | None = None,
        docs_readme: str | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_tcp_auth_resource_policy(
                server or self.server,
                protocol or self.protocol,
                storage or self.storage,
                smoke or self.smoke,
                audit or self.audit,
                register or self.register,
                server_readme or self.server_readme,
                docs_readme or self.docs_readme,
            )

    def test_tcp_auth_resource_and_payload_policy_evidence_passes(self) -> None:
        self.check()

    def test_source_test_and_documentation_mutations_fail(self) -> None:
        mutants = (
            (
                "server",
                self.server.replace(
                    "if not self._auth_attempt_limiter.allow(peer_ip):",
                    "if self._auth_attempt_limiter.allow(peer_ip):",
                    1,
                ),
            ),
            (
                "server",
                self.server.replace(
                    "await self.server._run_auth_kdf(",
                    "await asyncio.to_thread(",
                    1,
                ),
            ),
            (
                "smoke",
                self.smoke.replace(
                    "normalize_cli_max_c2s_payload(65_536)",
                    "normalize_cli_max_c2s_payload(65_535)",
                    1,
                ),
            ),
        )
        for field, mutant in mutants:
            with self.subTest(field=field):
                kwargs = {field: mutant}
                with self.assertRaisesRegex(AssertionError, "F-42 TCP/auth limits"):
                    self.check(**kwargs)

        changed_evidence = list(self.audit)
        index = next(
            i for i, line in enumerate(changed_evidence) if line.startswith("| **F-42** |")
        )
        changed_evidence[index] = changed_evidence[index].replace(
            "不是官服容量／client wire limit",
            "是官服容量／client wire limit",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "F-42 TCP/auth limits"):
            self.check(audit=changed_evidence)

        currency_mutants = (
            (
                "server",
                self.server.replace(
                    "bp=min(MAX_CURRENCY_I32, character.bp + bp_gain)",
                    "bp=character.bp + bp_gain",
                    1,
                ),
            ),
            (
                "protocol",
                self.protocol.replace(
                    'points = normalize_currency_i32(points, name="points")',
                    "points = max(0, int(points))",
                    1,
                ),
            ),
            (
                "storage",
                self.storage.replace(
                    'validate_currency_i32(ch.bp, name=f"characters[{slot}].bp")',
                    "ch.bp",
                    1,
                ),
            ),
            (
                "smoke",
                self.smoke.replace(
                    "self.assertEqual(a_ch1.bp, MAX_CURRENCY_I32)",
                    "self.assertEqual(a_ch1.bp, a_ch0.bp)",
                    1,
                ),
            ),
            (
                "storage",
                self.storage.replace(
                    '_stored_currency_i32(arow["cash"]',
                    'int(arow["cash"]',
                    1,
                ),
            ),
            (
                "smoke",
                self.smoke.replace(
                    'for column in ("points", "cash"):',
                    'for column in ("points",):',
                    1,
                ),
            ),
        )
        for field, mutant in currency_mutants:
            with self.subTest(currency_field=field):
                with self.assertRaisesRegex(AssertionError, "H-11 BP/SP"):
                    self.check(**{field: mutant})

        changed_h11 = list(self.audit)
        h11_index = next(i for i, line in enumerate(changed_h11) if line.startswith("| **H-11** |"))
        changed_h11[h11_index] = changed_h11[h11_index].replace("飽和", "未限制", 1)
        with self.assertRaisesRegex(AssertionError, "H-11 BP/SP"):
            self.check(audit=changed_h11)


class ProtocolAssetCrosswalkTests(unittest.TestCase):
    def test_selected_family_rows_keep_statuses_and_static_limits_distinct(self) -> None:
        root = Path(__file__).resolve().parents[2]
        document = (root / "docs" / "13-protocol-asset-coverage-map.md").read_text(encoding="utf-8")
        manifest = json.loads(
            (root / "tools" / "re" / "asset_inventory.json").read_text(encoding="utf-8")
        )
        with contextlib.redirect_stdout(io.StringIO()):
            check_protocol_asset_crosswalk_findings(document, manifest)

        mutations = (
            (
                "**exact**＝同 family archive 裡找到逐字相同 leaf",
                "**exact**＝同 family archive 裡找到 casefold 相同 leaf",
                "exact/case-only/absent/dynamic",
            ),
            (
                "**case-only**＝只找到大小寫不同的 casefold 候選",
                "**case-only**＝找到逐字相同的 leaf",
                "exact/case-only/absent/dynamic",
            ),
            (
                "**absent**＝在整份 PAK manifest／loose-file path 清單都沒有 casefold 候選",
                "**absent**＝在本 family archive 裡沒有逐字相同的 leaf",
                "exact/case-only/absent/dynamic",
            ),
            (
                "**dynamic**＝leaf/group 從 XML、參數或 runtime 字串形成",
                "**dynamic**＝leaf/group 是固定字串",
                "exact/case-only/absent/dynamic",
            ),
            ("`sub_AE9E60`", "`sub_AE9E61`", "curse/macroanim"),
            (
                "`ev_environment.pak` 都 exact",
                "`ev_environment.pak` 都 case-only",
                "ev_environment fixed alternatives",
            ),
            (
                "PAK entries 與 loose paths 都 absent",
                "PAK entries 與 loose paths 都 exact",
                "macro/ui_boost",
            ),
            (
                "**dynamic** `stage_%s.nsf`",
                "**exact** `stage_%s.nsf`",
                "stage dynamic candidate",
            ),
            (
                "未知 name argument 不可推成其中之一",
                "未知 name argument 等於其中之一",
                "stage dynamic candidate",
            ),
            (
                "`ui_background1/2/3/5/7.bml` 均 exact",
                "`ui_background1/2/3/5/7.bml` 均 case-only",
                "ui_background finite alternatives",
            ),
            (
                "`ui_background4.bml` 在整份 PAK manifest 與 loose-file paths 都 absent",
                "`ui_background4.bml` 在整份 PAK manifest 與 loose-file paths 都 exact",
                "ui_background finite alternatives",
            ),
            (
                "switch case 5 沒有 resource request",
                "switch case 5 requests `ui_background6.bml`",
                "ui_background finite alternatives",
            ),
            (
                "`camera.pak` 的三個 event `.cam` exact",
                "`camera.pak` 的三個 event `.cam` case-only",
                "camera exact/case-only/dynamic",
            ),
            (
                "`sceneinfolist.bml` 為 case-only",
                "`sceneinfolist.bml` 為 exact",
                "camera exact/case-only/dynamic",
            ),
            (
                "後續 camera leaf 為 dynamic",
                "後續 camera leaf 為 exact",
                "camera exact/case-only/dynamic",
            ),
            (
                "inventory matches 只列候選",
                "inventory matches 就是實際載入結果",
                "camera exact/case-only/dynamic",
            ),
            (
                "`0x0106DC00` 的 function pointer 是 `0x0105CE60`",
                "`0x0106DC00` 的 function pointer 是 `0x0105CE61`",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
            (
                "不排除後續的間接或 computed overwrite",
                "已排除後續的間接或 computed overwrite",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
            (
                "`0x005C8FB4` bytes 為 `E9 BF 0E 00 00`",
                "`0x005C8FB4` bytes 為 `E8 BF 0E 00 00`",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
            (
                "未找到進入 skipped body 的 direct transfer",
                "找到進入 skipped body 的 direct transfer",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
            (
                "未找到指向 function span 的絕對指標",
                "找到指向 function span 的絕對指標",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
            (
                "不排除未以固定 VA 表示的 computed／indirect transfer",
                "已排除未以固定 VA 表示的 computed／indirect transfer",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
            (
                "不推定 `dword_11B67F0` 的最終值",
                "已證明 `dword_11B67F0` 的最終值為 1",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
            (
                "不把 repo 未附 `clientoption.opt` 當成該檔已被讀取",
                "把 repo 未附 `clientoption.opt` 當成該檔已被讀取",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
            (
                "相應 group archive lookup 成功並含該 leaf 時",
                "group archive lookup 必定成功並含該 leaf 時",
                "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
            ),
        )
        for old, new, message in mutations:
            with self.subTest(finding=message, old=old):
                pattern = re.compile(r"\s+".join(re.escape(part) for part in old.split()))
                mutated, replacements = pattern.subn(new, document, count=1)
                self.assertEqual(replacements, 1)
                with self.assertRaisesRegex(AssertionError, message):
                    check_protocol_asset_crosswalk_findings(mutated, manifest)

        def rename_archive_entry(archive_name: str, leaf: str, replacement: str) -> dict:
            mutated = dict(manifest)
            archives = list(manifest["archives"])
            archive_index = next(
                index
                for index, archive in enumerate(archives)
                if Path(str(archive["path"])).name.casefold() == archive_name.casefold()
            )
            archive = dict(archives[archive_index])
            entries = list(archive["entries"])
            entry_index = next(
                index for index, entry in enumerate(entries) if entry.get("display_name") == leaf
            )
            entry = dict(entries[entry_index])
            entry["display_name"] = replacement
            entries[entry_index] = entry
            archive["entries"] = entries
            archives[archive_index] = archive
            mutated["archives"] = archives
            return mutated

        exact_drift = rename_archive_entry(
            "camera.pak", "event_camera_01.cam", "Event_Camera_01.cam"
        )
        with self.assertRaisesRegex(
            AssertionError,
            r"manifest snapshot finding is stale for camera.pak:event_camera_01.cam: expected exact, found case-only",
        ):
            check_protocol_asset_crosswalk_findings(document, exact_drift)

        case_only_drift = rename_archive_entry(
            "camera.pak", "sceneinfolist.bml", "SceneInfoList.bml"
        )
        with self.assertRaisesRegex(
            AssertionError,
            r"manifest snapshot finding is stale for camera.pak:SceneInfoList.bml: expected case-only, found exact",
        ):
            check_protocol_asset_crosswalk_findings(document, case_only_drift)

        newly_present_absent_leaf = dict(manifest)
        newly_present_absent_leaf["loose_files"] = [
            *manifest["loose_files"],
            {"path": "LooseIcons.bml"},
        ]
        with self.assertRaisesRegex(
            AssertionError,
            r"manifest snapshot finding is stale for all paths:LooseIcons.bml: expected absent, found exact",
        ):
            check_protocol_asset_crosswalk_findings(document, newly_present_absent_leaf)


class UnfinishedTypeScriptAuditTests(unittest.TestCase):
    def test_current_repository_sources_are_clean(self) -> None:
        root = Path(__file__).resolve().parents[2]
        sources = collect_typescript_sources(root)
        self.assertEqual(len(sources), 27)
        self.assertEqual(find_unfinished_typescript_issues(sources), [])

    def test_repository_scan_includes_future_tsx_and_prunes_generated_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            files = {
                "server-ts/src/current.ts": "const value = 1;\n",
                "future_module/nested.tsx": "// FIXME: review this source\n",
                "node_modules/vendor/index.ts": "// TODO: dependency source\n",
                ".git/hooks/ignored.ts": "// TODO: repository metadata\n",
                "coverage/generated.ts": "// XXX: generated report\n",
            }
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")

            sources = collect_typescript_sources(root)
            self.assertEqual(
                set(sources),
                {
                    "server-ts/src/current.ts",
                    "future_module/nested.tsx",
                },
            )
            issues = find_unfinished_typescript_issues(sources)
            self.assertEqual(len(issues), 1)
            self.assertIn("future_module/nested.tsx", issues[0])
            self.assertIn("unfinished marker FIXME", issues[0])

    def test_comment_markers_stubs_disabled_branches_and_literal_strings(self) -> None:
        self.assertEqual(
            find_unfinished_typescript_issues(
                {
                    "literal.ts": (
                        'const note = "// TODO is only text"; '
                        "const example = \"throw new Error('not implemented')\"; "
                        "const template = `/* FIXME is only text */`; "
                        "class EmptyConstructor { constructor() {} }\n"
                    ),
                }
            ),
            [],
        )
        mutants = (
            ("line-comment.ts", "// FIXME: finish this later\n", "unfinished marker FIXME"),
            ("block-comment.ts", "/*\n * XXX: incomplete\n */\n", "unfinished marker XXX"),
            (
                "empty-function.ts",
                "export function empty(): void {}\n",
                "empty function/arrow stub",
            ),
            (
                "empty-method.ts",
                "class Example {\n  empty(): void {}\n}\n",
                "empty function/arrow stub",
            ),
            ("empty-arrow.ts", "const empty = (): void => {};\n", "empty function/arrow stub"),
            (
                "unimplemented.ts",
                'function unfinished(): never { throw new Error("not implemented"); }\n',
                "explicit unfinished throw",
            ),
            (
                "not-implemented-error.ts",
                "function unfinished(): never { throw new NotImplementedError(); }\n",
                "explicit unfinished throw",
            ),
            (
                "disabled.ts",
                "if (false) { doWork(); }\n",
                "disabled literal-false branch",
            ),
        )
        for filename, source, fragment in mutants:
            with self.subTest(filename=filename):
                sources = {filename: source}
                issues = find_unfinished_typescript_issues(sources)
                self.assertTrue(any(fragment in issue for issue in issues), issues)
                with self.assertRaisesRegex(
                    AssertionError, "unfinished TypeScript code markers/stubs"
                ):
                    check_unfinished_typescript_sources(sources)


class UnfinishedPythonAuditTests(unittest.TestCase):
    def test_current_repository_sources_are_clean(self) -> None:
        root = Path(__file__).resolve().parents[2]
        sources = collect_python_sources(root)
        self.assertEqual(find_unfinished_python_issues(sources), [])

    def test_repository_scan_includes_future_python_paths_and_prunes_generated_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            files = {
                "server/current.py": "value = 1\n",
                "tools/re/current.py": "value = 2\n",
                "future_module/nested.py": "# FIXME: review this source\n",
                ".git/hooks/ignored.py": "# TODO: not repository source\n",
                "__pycache__/ignored.py": "# TODO: generated bytecode cache\n",
                ".venv/lib/ignored.py": "# TODO: dependency source\n",
                "venv/lib/ignored.py": "# TODO: another dependency source\n",
            }
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")

            sources = collect_python_sources(root)
            self.assertEqual(
                set(sources),
                {"server/current.py", "tools/re/current.py", "future_module/nested.py"},
            )
            issues = find_unfinished_python_issues(sources)
            self.assertEqual(len(issues), 1)
            self.assertIn("future_module/nested.py", issues[0])
            self.assertIn("unfinished marker", issues[0])

    def test_placeholder_mutations_are_detected(self) -> None:
        mutants = (
            ("marker.py", "# FIXME: implement this later\n", "unfinished marker"),
            ("empty.py", 'def empty():\n    """placeholder"""\n    pass\n', "empty function stub"),
            ("loop.py", "while True:\n    pass\n", "pass-only loop"),
            (
                "abstract.py",
                "def unfinished():\n    raise NotImplementedError()\n",
                "NotImplementedError",
            ),
            ("ellipsis.py", "def unfinished():\n    ...\n", "empty function stub"),
            ("disabled.py", "if False:\n    do_work()\n", "disabled constant-false branch"),
        )
        for filename, source, fragment in mutants:
            with self.subTest(filename=filename):
                sources = {filename: source}
                issues = find_unfinished_python_issues(sources)
                self.assertTrue(any(fragment in issue for issue in issues), issues)
                with self.assertRaisesRegex(AssertionError, "unfinished Python code markers/stubs"):
                    check_unfinished_python_sources(sources)


if __name__ == "__main__":
    unittest.main()
