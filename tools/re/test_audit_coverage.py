import contextlib
import io
import json
import unittest
from pathlib import Path

from tools.re.audit_coverage import (
    check_3407_3408_doc_boundary,
    check_open_issue_register,
    check_auth_secrets_not_logged,
    check_user_content_not_logged,
    check_table_b_degraded_fallbacks,
    check_table_b_log_only_handlers,
    check_table_b_log_only_smoke_evidence,
    check_table_b_smoke_evidence,
    check_main_missing_pid_domains,
    check_shared_ban_reason,
    check_shared_catalog_root,
    check_shared_wire_encoding,
    check_password_kdf_policy,
    check_h27_room_map_cycle_configuration,
    check_h03_starter_template,
    check_unfinished_python_sources,
    find_unfinished_python_issues,
)


class RoomMapConfigurationAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(
            encoding="utf-8"
        ).splitlines()
        self.open_register = (root / "docs" / "09-open-items-and-evidence.md").read_text(
            encoding="utf-8"
        ).splitlines()
        self.room_doc = (root / "docs" / "07-room.md").read_text(encoding="utf-8")
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        server: str | None = None,
        audit: list[str] | None = None,
        register: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_h27_room_map_cycle_configuration(
                server or self.server_source,
                self.smoke_source,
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
            self.server_source.replace(
                "else (-1 if step > 0 else 0)", "else (-step)", 1
            ),
        )
        for mutated_server in mutants:
            with self.subTest(mutated_server=mutated_server[-160:]):
                with self.assertRaisesRegex(AssertionError, "H-27 room-map cycle"):
                    self.check(server=mutated_server)

        stale_register = [line.replace("--room-maps", "--fixed-map-list") for line in self.open_register]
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
            if line.startswith("| H-27 |") else line
            for line in self.open_register
        ]
        with self.assertRaisesRegex(AssertionError, "H-27 room-map cycle"):
            self.check(register=wrong_missing_map_fallback)


class StarterCharacterTemplateAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.protocol_source = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.audit = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(
            encoding="utf-8"
        ).splitlines()
        self.open_register = (root / "docs" / "09-open-items-and-evidence.md").read_text(
            encoding="utf-8"
        ).splitlines()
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
                "DEFAULT_CHAR_TYPE if char_type is None else char_type", 1,
            ),
            self.server_source.replace(
                "default_char_height=args.default_char_height,",
                "default_char_height=DEFAULT_CHAR_HEIGHT_CM,", 1,
            ),
            self.server_source.replace(
                "if not acct.chars and self.cfg.auto_create_char:",
                "if not acct.chars:", 1,
            ),
            self.server_source.replace(
                "CREATE_CHAR_HEIGHT_INPUT_MAX_CM = 220",
                "CREATE_CHAR_HEIGHT_INPUT_MAX_CM = 221", 1,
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
        self.audit = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(
            encoding="utf-8"
        ).splitlines()
        self.server_readme = (root / "server" / "README.md").read_text(encoding="utf-8")

    def check(
        self,
        *,
        storage: str | None = None,
        audit: list[str] | None = None,
    ) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_password_kdf_policy(
                storage or self.storage_source,
                self.server_source,
                self.smoke_source,
                audit or self.audit,
                self.server_readme,
            )

    def test_policy_and_evidence_pass(self) -> None:
        self.check()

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
                self.storage_source.replace('mode=ro', 'mode=rw', 1),
                "password database audit must be read-only",
            ),
            (
                self.storage_source.replace(
                    "PRAGMA query_only=ON", "PRAGMA query_only=OFF", 1
                ),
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
            line.replace("本機資源政策、非 wire 上限", "protocol cap")
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "local KDF scope"):
            self.check(audit=mutated_audit)

        legacy_policy = "`pw_iters` 不在 1,000..1,000,000 或 salt/hash 不是 16B/32B 會拒絕登入，須由管理者重設密碼（不自動降級／重雜湊）"
        mutated_legacy = [line.replace(legacy_policy, "舊資料庫皆可相容") for line in self.audit]
        with self.assertRaisesRegex(AssertionError, "legacy database reset compatibility"):
            self.check(audit=mutated_legacy)

        mutated_sidecar = [
            line.replace("輔助 `-shm` sidecar", "no sidecar") for line in self.audit
        ]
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
        self.packet_families = (root / "docs" / "04-tcp-packet-families.md").read_text(
            encoding="utf-8"
        ).splitlines()
        self.login_chapter = (root / "docs" / "06-launch-channel-lobby.md").read_text(
            encoding="utf-8"
        )
        self.audit = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(
            encoding="utf-8"
        ).splitlines()
        self.register = (root / "docs" / "09-open-items-and-evidence.md").read_text(
            encoding="utf-8"
        ).splitlines()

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


class AuthSecretLoggingTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.audit_lines = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(
            encoding="utf-8"
        ).splitlines()

    def test_bearer_tokens_and_handshake_keys_are_not_logged(self) -> None:
        check_auth_secrets_not_logged(self.server_source, self.audit_lines)

        raw_token_leak = self.server_source.replace(
            "bool(req.session_token),", "req.session_token,", 1
        )
        with self.assertRaisesRegex(AssertionError, "on_1003 must not log"):
            check_auth_secrets_not_logged(raw_token_leak, self.audit_lines)

        raw_alias_token_leak = self.server_source.replace(
            "        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)\n",
            "        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)\n"
            "        token_copy = req.session_token\n"
            "        LOG.info(\"credential=%r\", token_copy)\n",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "on_1003 must not log"):
            check_auth_secrets_not_logged(raw_alias_token_leak, self.audit_lines)

        raw_request_object_leak = self.server_source.replace(
            "        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)\n",
            "        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)\n"
            "        request_copy = req\n"
            "        LOG.info(\"request=%r\", request_copy)\n",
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
            'LOG.info("[%s] UNHANDLED C->S pid=%d len=%d stage=%s",\n'
            '                     self.label, pid, len(p), self.stage)',
            'payload_dump = p[:64].hex()\n'
            '            LOG.info("[%s] UNHANDLED C->S pid=%d len=%d stage=%s payload=%s",\n'
            '                     self.label, pid, len(p), self.stage, payload_dump)',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "dispatch must not log raw request payload bytes"):
            check_auth_secrets_not_logged(raw_payload_leak, self.audit_lines)

        raw_payload_alias_leak = self.server_source.replace(
            "            # Unknown packet payloads may carry credentials or user data; log metadata only.\n",
            "            packet_copy = p\n"
            "            LOG.info(\"payload=%r\", packet_copy)\n"
            "            # Unknown packet payloads may carry credentials or user data; log metadata only.\n",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "dispatch must not log raw request payload bytes"):
            check_auth_secrets_not_logged(raw_payload_alias_leak, self.audit_lines)

        stale_audit = [
            line.replace("skey/ckey", "handshake fields")
            if line.startswith("| **F-17** |") else line
            for line in self.audit_lines
        ]
        with self.assertRaisesRegex(AssertionError, "F-17 must document"):
            check_auth_secrets_not_logged(self.server_source, stale_audit)


class UserContentLoggingTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.audit = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(
            encoding="utf-8"
        ).splitlines()
        self.register = (root / "docs" / "09-open-items-and-evidence.md").read_text(
            encoding="utf-8"
        ).splitlines()

    def test_user_authored_content_is_metadata_only_in_logs(self) -> None:
        check_user_content_not_logged(self.server_source, self.audit, self.register)

        raw_chat_leak = self.server_source.replace(
            'self.label, chat_type, sender, len(text))',
            'self.label, chat_type, sender, text)',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "on_5001 must not log user-authored content"):
            check_user_content_not_logged(raw_chat_leak, self.audit, self.register)

        raw_chat_alias_leak = self.server_source.replace(
            '            LOG.info("[%s] chat[room %d type=9] sender=%s message_chars=%d",',
            '            text_copy = text\n'
            '            LOG.info("chat body=%s", text_copy)\n'
            '            LOG.info("[%s] chat[room %d type=9] sender=%s message_chars=%d",',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "on_5001 must not log user-authored content"):
            check_user_content_not_logged(raw_chat_alias_leak, self.audit, self.register)

        raw_ban_leak = self.server_source.replace(
            'LOG.info("[%s] GM /ban %s (reason_chars=%d)", self.label, target.account, len(reason))',
            'LOG.info("[%s] GM /ban %s: %s", self.label, target.account, reason)',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "_handle_admin_command must not log user-authored content"):
            check_user_content_not_logged(raw_ban_leak, self.audit, self.register)

        raw_title_leak = self.server_source.replace(
            'self.label, room.room_no, len(title))',
            'self.label, room.room_no, title)',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "on_6173 must not log user-authored content"):
            check_user_content_not_logged(raw_title_leak, self.audit, self.register)

        stale_audit = [
            line.replace("對話／公告內容、ban reason、房間／隊伍名稱", "user messages")
            if line.startswith("| **F-17** |") else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "Chapter 08 must record"):
            check_user_content_not_logged(self.server_source, stale_audit, self.register)

        stale_register = [
            line.replace("不留本文", "retains message bodies")
            if line.startswith("> **操作性隱私注意") else line
            for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "Chapter 09 must document"):
            check_user_content_not_logged(self.server_source, self.audit, stale_register)

        stale_cli_policy = [
            line.replace("--password-stdin", "--password")
            if line.startswith("> **操作性隱私注意") else line
            for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "non-argv sensitive CLI input"):
            check_user_content_not_logged(self.server_source, self.audit, stale_cli_policy)

        stale_reason_policy = [
            line.replace("--reason-stdin", "--reason")
            if line.startswith("> **操作性隱私注意") else line
            for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "non-argv sensitive CLI input"):
            check_user_content_not_logged(self.server_source, self.audit, stale_reason_policy)

        stale_reason_guards = [
            line.replace("DEFAULT_BAN_REASON", "generic default").replace("拒絕 NUL", "input validation")
            if line.startswith("> **操作性隱私注意") else line
            for line in self.register
        ]
        with self.assertRaisesRegex(AssertionError, "Chapter 09 must document"):
            check_user_content_not_logged(self.server_source, self.audit, stale_reason_guards)


class SharedProtocolConstantsTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.protocol_source = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        self.catalog_source = (root / "server" / "catalog.py").read_text(encoding="utf-8")
        self.storage_source = (root / "server" / "storage.py").read_text(encoding="utf-8")
        self.server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        self.audit = (root / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(
            encoding="utf-8"
        ).splitlines()

    def test_shared_protocol_constants_cannot_be_redefined_or_duplicated(self) -> None:
        check_shared_wire_encoding(self.protocol_source, self.catalog_source, self.audit)
        check_shared_catalog_root(self.protocol_source, self.catalog_source)
        check_shared_ban_reason(
            self.protocol_source, self.storage_source, self.server_source
        )

        duplicated_root = self.catalog_source.replace(
            "LOG = logging.getLogger",
            'ROOT = Path(__file__).resolve().parents[1]\nLOG = logging.getLogger',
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
            if line.startswith("| H-10 |") else line
            for line in self.audit
        ]
        with self.assertRaisesRegex(AssertionError, "H-10 must have one protocol CP950 source"):
            check_shared_wire_encoding(self.protocol_source, self.catalog_source, stale_audit)

        duplicated_ban_notice = self.server_source.replace(
            "LOG = logging.getLogger",
            'LEGACY_BAN_REASON = "帳號已停權。"\nLOG = logging.getLogger',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "DEFAULT_BAN_REASON must have one unchanged protocol definition"):
            check_shared_ban_reason(
                self.protocol_source, self.storage_source, duplicated_ban_notice
            )

        local_login_fallback = self.server_source.replace(
            "msg = self.server.ban_message(banned_acct) if banned_acct else DEFAULT_BAN_REASON",
            'msg = self.server.ban_message(banned_acct) if banned_acct else "suspended"',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "must import protocol.DEFAULT_BAN_REASON"):
            check_shared_ban_reason(
                self.protocol_source, self.storage_source, local_login_fallback
            )


class MissingPidDomainTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.layout = json.loads((root / "tools" / "re" / "tcp_layouts.json").read_text(
            encoding="utf-8"
        ))
        self.xrefs = json.loads((root / "tools" / "re" / "xrefs.json").read_text(
            encoding="utf-8"
        ))
        self.rows = {
            "M-16 真實創角族（Win 8/9 一般＋特殊＋PCBang 創角）": {8053, 8502, 8506, 8508},
            "M-10／M-12／M-13 `6000..66xx`": {6426, 6428, 6486, 6501},
            "M-10／M-12／M-17 相關 `7000..79xx`": {7105},
        }

    def test_creator_and_social_client_senders_are_not_misclassified(self) -> None:
        check_main_missing_pid_domains(self.rows, self.layout, self.xrefs)

        wrong_creator = {title: set(ids) for title, ids in self.rows.items()}
        wrong_creator["M-16 真實創角族（Win 8/9 一般＋特殊＋PCBang 創角）"].add(6426)
        with self.assertRaisesRegex(AssertionError, "M-16 Table A may contain only"):
            check_main_missing_pid_domains(wrong_creator, self.layout, self.xrefs)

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
        with self.assertRaisesRegex(AssertionError, "PID 8508 adjacent S2C 8509 reader inventory changed"):
            check_main_missing_pid_domains(self.rows, wrong_reader, self.xrefs)

        false_neighbor = json.loads(json.dumps(self.layout))
        false_neighbor["s2c"]["7106"] = [{"owner": "CInterfaceLayer_UserList"}]
        with self.assertRaisesRegex(AssertionError, "PID 7105 has no adjacent layer/global S2C reader"):
            check_main_missing_pid_domains(self.rows, false_neighbor, self.xrefs)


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
        smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.assertEqual(check_table_b_log_only_smoke_evidence(smoke_source), {
            3407, 3450, 6006, 6024, 6028, 6029, 6034, 6197, 7302, 7415,
            8003, 8740, 20002, 32117,
        })
        missing_6006_evidence = smoke_source.replace(
            'c.send(6006, struct.pack("<i", 0))',
            "# missing 6006 smoke send",
            1,
        )
        with self.assertRaisesRegex(AssertionError, r"log-only PID 6006 no-reply/privacy smoke evidence"):
            check_table_b_log_only_smoke_evidence(missing_6006_evidence)

    def test_degraded_fallback_and_placeholder_rows_are_required(self) -> None:
        rows = {
            6105: [
                "`6105`", "kind==5 returns 6106 empty list",
                "client fifth radio uses 6880; no 6116.extra_slots purchase",
            ],
            6121: ["`6121`", "0B -> 6122{1}", "固定 ACK；不證明 redirect"],
            7051: ["`7051`", "7052 0B placeholder", "unresolved D-15"],
            8213: [
                "`8213`", "tutorial clear -> 8214",
                "不記錄通關／獎勵",
            ],
            20000: [
                "`20000`", "20001 0B heartbeat ACK",
                "heartbeat，不驗證 request 長度",
            ],
        }
        static_handlers = set(rows)
        self.assertEqual(
            check_table_b_degraded_fallbacks(rows, static_handlers), set(rows)
        )

        root = Path(__file__).resolve().parents[2]
        smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        self.assertEqual(check_table_b_smoke_evidence(smoke_source), set(rows))
        stale_smoke = smoke_source.replace(
            'a.expect(7052), b""', 'a.expect(7052), b"unexpected"', 1
        )
        with self.assertRaisesRegex(AssertionError, r"PID 7051 loopback smoke evidence"):
            check_table_b_smoke_evidence(stale_smoke)

        rows.pop(7051)
        with self.assertRaisesRegex(AssertionError, r"Table B omits known.*\[7051\]"):
            check_table_b_degraded_fallbacks(rows, static_handlers)


class OpenIssueRegisterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = [
            "| F-19 | issue | evidence | done | ✅ |",
            "| F-20 | issue | evidence | pending | 🔶 |",
            "| M-01 | issue | evidence | pending | 🔶 |",
            "| D-09 | issue | evidence | pending | 🔍 |",
            "| H-01 | issue | evidence | done | ✅ |",
            "| H-03 | issue | evidence | pending | 🔶 |",
        ]
        self.register = [
            "## 1. 目前對帳結果",
            "| 面向 | 重算結果 | 正確解讀 |",
            "|---|---|---|",
            "| 功能／錯誤 **F** | 2 項：1 ✅、1 🔶 | x |",
            "| 子系統缺口 **M** | 1 項：1 🔶 | x |",
            "| 協定疑慮 **D** | 1 項：1 🔍 | x |",
            "| 硬編碼／隱含預設 **H** | 2 項：1 ✅、1 🔶 | x |",
            "| 客戶端 C2S 靜態覆蓋 | 302 個無 handler；主流程 56／周邊 246；258/44 鄰近 key | x |",
            "> 下表列出非 ✅ issue（共 **4** 項）。",
            "### 1.1 未結案證據門檻總表",
            "> 此分類讓每個 ID 僅放入一組，不能誠實宣稱「完整且無疑慮」。",
            "| 主要阻塞門檻 | ID（每項只列一次） | 數量 | 所需證據 |",
            "|---|---|---:|---|",
            "| Stock-client／runtime capture | `M-01`, `D-09` | 2 | evidence |",
            "| 官方資料／server contract 缺口 | `F-20` | 1 | evidence |",
            "| 私服 policy／client-local default 未驗證 | `H-03` | 1 | evidence |",
            "| **合計** | 本節與 open list 相等 | 4 | 不能誠實宣稱「完整且無疑慮」。 |",
            "## 2. 全部已登錄的未結案 issue",
            "| ID | 狀態 | 現況／尚缺部分 | 封存前所需證據或條件 |",
            "|---|---|---|---|",
            "| F-20 | 🔶 | gap | evidence |",
            "| M-01 | 🔶 | gap | evidence |",
            "| D-09 | 🔍 | gap | evidence |",
            "| H-03 | 🔶 | gap | evidence |",
            "## 3. 下游範圍",
            "- 302 個缺 handler 的 PID 集合及 56／246 主流程／周邊分類見 Table A。",
        ]

    def check(self, audit: list[str] | None = None, register: list[str] | None = None) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            check_open_issue_register(audit or self.audit, register or self.register)

    def test_exact_active_rows_and_statuses_pass(self) -> None:
        self.check()

    def test_missing_duplicate_and_status_changed_rows_fail(self) -> None:
        mutations = (
            (lambda rows: rows.remove("| F-20 | 🔶 | gap | evidence |"), r"missing=\['F-20'\]"),
            (lambda rows: rows.insert(rows.index("## 3. 下游範圍"), "| F-20 | 🔶 | gap | evidence |"),
             "duplicate docs/09 open issue: F-20"),
            (lambda rows: rows.__setitem__(rows.index("| F-20 | 🔶 | gap | evidence |"),
                                           "| F-20 | ✅ | gap | evidence |"), r"status_mismatch=\['F-20'\]"),
        )
        for mutate, message in mutations:
            with self.subTest(message=message):
                rows = list(self.register)
                mutate(rows)
                with self.assertRaisesRegex(AssertionError, message):
                    self.check(register=rows)

    def test_summary_and_evidence_gaps_fail(self) -> None:
        bad_family = list(self.register)
        bad_family[3] = "| 功能／錯誤 **F** | 3 項：2 ✅、1 🔶 | x |"
        with self.assertRaisesRegex(AssertionError, "docs/09 F summary mismatch"):
            self.check(register=bad_family)

        bad_total = list(self.register)
        total_index = next(i for i, line in enumerate(bad_total) if line.startswith("> 下表列出"))
        bad_total[total_index] = "> 下表列出非 ✅ issue（共 **3** 項）。"
        with self.assertRaisesRegex(AssertionError, "open-item total must be 4"):
            self.check(register=bad_total)

        bad_evidence = list(self.register)
        issue_index = bad_evidence.index("| F-20 | 🔶 | gap | evidence |")
        bad_evidence[issue_index] = "| F-20 | 🔶 | gap |  |"
        with self.assertRaisesRegex(AssertionError, "missing its current gap or closure evidence"):
            self.check(register=bad_evidence)

        stale_scope = list(self.register)
        scope_index = next(i for i, line in enumerate(stale_scope)
                           if line.startswith("| 客戶端 C2S 靜態覆蓋 |"))
        stale_scope[scope_index] = stale_scope[scope_index].replace(
            "主流程 56／周邊 246", "主流程 61／周邊 241"
        )
        with self.assertRaisesRegex(AssertionError, "C2S summary must report 302 missing PIDs"):
            self.check(register=stale_scope)

        stale_table_a = list(self.register)
        table_a_index = next(i for i, line in enumerate(stale_table_a)
                             if line.startswith("- 302 個缺 handler"))
        stale_table_a[table_a_index] = stale_table_a[table_a_index].replace("56／246", "61／241")
        with self.assertRaisesRegex(AssertionError, "Table A reference must use the current 56/246"):
            self.check(register=stale_table_a)

    def test_evidence_threshold_partition_is_complete_unique_and_counted(self) -> None:
        wrong_issue = list(self.register)
        wrong_issue_index = wrong_issue.index(
            "| 官方資料／server contract 缺口 | `F-20` | 1 | evidence |"
        )
        wrong_issue[wrong_issue_index] = wrong_issue[wrong_issue_index].replace("F-20", "F-21")
        with self.assertRaisesRegex(AssertionError, "evidence threshold IDs disagree"):
            self.check(register=wrong_issue)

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
            "| **合計** | 本節與 open list 相等 | 4 | 不能誠實宣稱「完整且無疑慮」。 |"
        )
        wrong_total[total_index] = wrong_total[total_index].replace("| 4 |", "| 3 |")
        with self.assertRaisesRegex(AssertionError, "evidence threshold total must be 4"):
            self.check(register=wrong_total)

        removed_section = [
            line for line in self.register
            if not line.startswith((
                "### 1.1 未結案證據門檻總表",
                "| 主要阻塞門檻 |",
                "| Stock-client／runtime capture |",
                "| 官方資料／server contract 缺口 |",
                "| 私服 policy／client-local default 未驗證 |",
                "| **合計** |",
            ))
        ]
        with self.assertRaisesRegex(AssertionError, "missing the unique-blocker evidence threshold table"):
            self.check(register=removed_section)


class UnfinishedPythonAuditTests(unittest.TestCase):
    def test_current_sources_are_clean_and_placeholder_mutations_are_detected(self) -> None:
        root = Path(__file__).resolve().parents[2]
        sources = {
            str(path.relative_to(root)): path.read_text(encoding="utf-8")
            for source_root in (root / "server", root / "tools" / "re")
            for path in sorted(source_root.rglob("*.py"))
            if path.is_file()
        }
        self.assertEqual(find_unfinished_python_issues(sources), [])

        mutants = (
            ("marker.py", "# FIXME: implement this later\n", "unfinished marker"),
            ("empty.py", 'def empty():\n    """placeholder"""\n    pass\n', "empty function stub"),
            ("loop.py", "while True:\n    pass\n", "pass-only loop"),
            ("abstract.py", "def unfinished():\n    raise NotImplementedError()\n", "NotImplementedError"),
            ("ellipsis.py", "def unfinished():\n    ...\n", "empty function stub"),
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
