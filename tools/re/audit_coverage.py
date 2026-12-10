#!/usr/bin/env python3
"""Cross-check the maintained audit counts against the current source and RE data.

This verifies mechanical counts and document inventories, and flags common unfinished
Python markers/stubs; it does not decide whether an unhandled PID is semantically required
or whether a nearby S2C PID is its reply. Run from any directory:
python3 tools/re/audit_coverage.py
"""
from __future__ import annotations

import ast
import collections
import io
import json
import re
import struct
import sys
import tokenize
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RE_DIR = ROOT / "tools" / "re"
sys.path.insert(0, str(RE_DIR))
from pe import DATA as PE_DATA, SECTIONS as PE_SECTIONS, read_va  # noqa: E402  (uses the repo PE and its section mapping)
from cparse import ADDR2IDX, BODIES, FUNCS  # noqa: E402
from switchwalk import extract_dispatcher  # noqa: E402


def vtable_receiver_binding(stmt: str, slot: int) -> dict[str, str | None]:
    """Recompute whether the indirect call loads its vptr from and passes this."""
    normalized = re.sub(r'\s+', ' ', stmt or '')
    receiver_arg_is_this = bool(re.search(r'\)\s*\(\s*this\s*,', normalized))
    indexed_vptr = re.search(
        r'\(\s*\*\s*(?:\(\s*_DWORD\s*\*\s*\)\s*)?this\s*\)\s*\[\s*(\d+)\s*\]',
        normalized,
    )
    offset_vptr = re.search(
        r'\(\s*\*\s*(?:\(\s*_DWORD\s*\*\s*\)\s*)?this\s*\+\s*(\d+)\s*\)',
        normalized,
    )
    vptr_matches_slot = bool(
        indexed_vptr and int(indexed_vptr.group(1)) == slot
        or offset_vptr and int(offset_vptr.group(1)) == slot * 4
    )
    return {
        "primary_rtti_candidate_receiver_argument": "this" if receiver_arg_is_this else None,
        "primary_rtti_candidate_vptr_base": "this" if vptr_matches_slot else None,
        "primary_rtti_candidate_receiver_binding_status": (
            "vptr lookup and explicit receiver argument both use this"
            if receiver_arg_is_this and vptr_matches_slot else "not established from call expression"
        ),
    }


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def find_unfinished_python_issues(sources: dict[str, str]) -> list[str]:
    """Find unfinished-code markers and obvious empty stubs without flagging valid exception fallbacks."""
    marker = re.compile(r"\b(?:TODO|FIXME|XXX)\b", re.IGNORECASE)
    issues: list[str] = []
    for filename, text in sorted(sources.items()):
        try:
            tokens = tokenize.generate_tokens(io.StringIO(text).readline)
            for token in tokens:
                if token.type == tokenize.COMMENT and marker.search(token.string):
                    issues.append(f"{filename}:{token.start[0]}: unfinished marker {token.string.strip()}")
        except (IndentationError, tokenize.TokenError) as exc:
            issues.append(f"{filename}: tokenization failed: {exc}")
            continue
        try:
            tree = ast.parse(text, filename=filename)
        except SyntaxError as exc:
            issues.append(f"{filename}:{exc.lineno or 0}: invalid Python syntax: {exc.msg}")
            continue

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                body = list(node.body)
                if (body and isinstance(body[0], ast.Expr)
                        and isinstance(body[0].value, ast.Constant)
                        and isinstance(body[0].value.value, str)):
                    body.pop(0)
                if not body or all(
                    isinstance(stmt, ast.Pass)
                    or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                        and stmt.value.value is Ellipsis)
                    for stmt in body
                ):
                    issues.append(f"{filename}:{node.lineno}: empty function stub {node.name}")
                for child in ast.walk(node):
                    if not isinstance(child, ast.Raise) or child.exc is None:
                        continue
                    raised = child.exc.func if isinstance(child.exc, ast.Call) else child.exc
                    if ((isinstance(raised, ast.Name) and raised.id == "NotImplementedError")
                            or (isinstance(raised, ast.Attribute)
                                and raised.attr == "NotImplementedError")):
                        issues.append(
                            f"{filename}:{child.lineno}: NotImplementedError in {node.name}"
                        )
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    issues.append(f"{filename}:{node.lineno}: pass-only loop")
    return issues


def check_unfinished_python_sources(sources: dict[str, str]) -> int:
    """Fail the audit on unfinished comments, empty function/loop stubs, or NotImplementedError."""
    issues = find_unfinished_python_issues(sources)
    require(not issues, "unfinished Python code markers/stubs: " + "; ".join(issues[:20]))
    print(
        f"PASS unfinished-code scan: {len(sources)} Python files; no TODO/FIXME/XXX comments, "
        "empty function/pass-only loop stubs, or NotImplementedError"
    )
    return len(sources)


def check_authored_whitespace() -> int:
    """Check authored source/docs, excluding source-exact client assets and extracted data."""
    roots = (ROOT / "docs", ROOT / "server", ROOT / "tools" / "re")
    suffixes = {".md", ".py", ".json"}
    checked = 0
    violations: list[str] = []
    for root in roots:
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in suffixes:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError as exc:
                raise AssertionError(f"authored text is not UTF-8: {path}") from exc
            checked += 1
            for line_number, line in enumerate(text.splitlines(), 1):
                if line.endswith((" ", "\t")):
                    violations.append(f"{path.relative_to(ROOT)}:{line_number}")
    require(not violations, "trailing ASCII whitespace in authored files: " + ", ".join(violations[:20]))
    print(
        f"PASS authored whitespace: {checked} .py/.md/.json files under docs/server/tools/re; "
        "no trailing spaces/tabs (source-exact client assets/data excluded)"
    )
    return checked


def markdown_cells(line: str) -> list[str]:
    """Split a pipe table row, respecting Markdown-escaped `\\|` characters."""
    cells: list[str] = []
    current: list[str] = []
    for i, char in enumerate(line):
        if char == "|":
            backslashes = 0
            j = i - 1
            while j >= 0 and line[j] == "\\":
                backslashes += 1
                j -= 1
            if backslashes % 2 == 0:
                cells.append("".join(current).strip())
                current = []
                continue
        current.append(char)
    cells.append("".join(current).strip())
    if cells and cells[0] == "":
        cells.pop(0)
    if cells and cells[-1] == "":
        cells.pop()
    return cells


def check_3407_3408_doc_boundary(
    packet_families: list[str],
    login_chapter: str,
    audit_lines: list[str],
    open_register: list[str],
) -> None:
    """Keep all four source-of-truth docs aligned on unresolved 3408 behavior."""
    row = next((line for line in packet_families if line.startswith("| `3001..3515` |")), None)
    require(row is not None, "docs/04 is missing the 3001..3515 packet-family row")
    cells = markdown_cells(row)
    require(
        len(cells) == 5
        and all(fragment in cells[3] for fragment in (
            "startup `sub_727FB0`", "Login+452", "sub_72BBB0",
            "本地 MD5 pass-count", "server 僅記錄已認證的 `3407`",
            "不獨立驗證", "client-side manifest reader",
            "server response builder 未實作", "省略 `3408`", "M-15 capture",
        )),
        "docs/04 must distinguish both 3407 senders, log-only server handling, and unresolved 3408 response behavior",
    )
    omission_note = next(
        (line for line in login_chapter.splitlines() if "省略 `3408`" in line),
        None,
    )
    require(
        omission_note is not None
        and "仍未證實" in omission_note
        and "不能證明完全不送 `3408`" in omission_note
        and "不宣稱省略回覆安全或等價" in omission_note
        and "M-15 capture" in omission_note,
        "docs/06 must not claim that omitting the 3408 response is known to be safe",
    )
    m13_audit = next((line for line in audit_lines if line.startswith("| M-13 |")), None)
    m15_audit = next((line for line in audit_lines if line.startswith("| M-15 |")), None)
    m13_register = next((line for line in open_register if line.startswith("| M-13 |")), None)
    m15_register = next((line for line in open_register if line.startswith("| M-15 |")), None)
    require(
        m13_audit is not None
        and "是否完全省略 `3408` 仍能正常登入尚未證實" in m13_audit
        and m15_audit is not None
        and "省略 `3408` 與送 `cnt==0` manifest" in m15_audit
        and m13_register is not None
        and "來源未證明完全省略 `3408` 仍可正常登入" in m13_register
        and m15_register is not None
        and "比較完全不送 `3408` 與送 `cnt==0` manifest" in m15_register,
        "docs/08 and docs/09 must keep 3408 omission-vs-empty-manifest validation open",
    )


def check_shared_wire_encoding(
    protocol_source: str,
    catalog_source: str,
    audit_lines: list[str],
) -> None:
    """Ensure all server asset decoding shares the protocol's single CP950 definition."""

    def assignments(tree: ast.Module, name: str) -> list[ast.expr | None]:
        values: list[ast.expr | None] = []
        for node in tree.body:
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign):
                targets, value = [node.target], node.value
            if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                values.append(value)
        return values

    server_sources = {
        path.name: path.read_text(encoding="utf-8")
        for path in (ROOT / "server").glob("*.py")
        if not path.name.startswith("test_")
    }
    server_sources["protocol.py"] = protocol_source
    server_sources["catalog.py"] = catalog_source
    with warnings.catch_warnings():
        # Existing path literals in module docstrings predate this audit; they are
        # unrelated to ENCODING but can warn when AST-parsing whole modules.
        warnings.simplefilter("ignore", DeprecationWarning)
        warnings.simplefilter("ignore", SyntaxWarning)
        catalog_tree = ast.parse(catalog_source)
        encoding_definitions = [
            (filename, value)
            for filename, source in server_sources.items()
            for value in assignments(ast.parse(source), "ENCODING")
        ]
    imports_shared_encoding = any(
        isinstance(node, ast.ImportFrom)
        and node.module == "server.protocol"
        and any(alias.name == "ENCODING" and alias.asname is None for alias in node.names)
        for node in catalog_tree.body
    )
    h10_row = next((line for line in audit_lines if line.startswith("| H-10 |")), None)
    require(
        len(encoding_definitions) == 1
        and encoding_definitions[0][0] == "protocol.py"
        and isinstance(encoding_definitions[0][1], ast.Constant)
        and encoding_definitions[0][1].value == "cp950"
        and imports_shared_encoding
        and h10_row is not None
        and "catalog.py" in h10_row
        and "共用 `protocol.ENCODING`" in h10_row
        and "密碼 credential 則須可嚴格 CP950 encode" in h10_row
        and "errors=\"strict\"" in h10_row,
        "H-10 must have one protocol CP950 source, catalog.py must import it, and Chapter 08 must document strict password encoding",
    )


def check_h27_room_map_cycle_configuration(
    server_source: str,
    smoke_source: str,
    audit_lines: list[str],
    open_register: list[str],
    room_doc: str,
    server_readme: str,
) -> None:
    """Require a validated operator override without upgrading it to an official map pool."""
    h27_row = next((line for line in audit_lines if line.startswith("| **H-27** |")), None)
    h27_cells = markdown_cells(h27_row) if h27_row is not None else []
    h27_register = next((line for line in open_register if line.startswith("| H-27 |")), None)
    require(
        len(h27_cells) == 6 and "🔶" in h27_cells[-1]
        and "--room-maps" in h27_cells[4]
        and "官服完整／合法 map pool" in h27_cells[4]
        and "向右先選首項、向左先選末項" in h27_cells[3]
        and h27_register is not None
        and "--room-maps" in h27_register
        and "私服 `6040` 預設循環" in h27_register
        and "向右先選首項、向左先選末項" in h27_register
        and "不是官方證據" in h27_register
        and "DEFAULT_ROOM_MAPS: tuple[int, ...] =" in server_source
        and "room_maps: tuple[int, ...] = DEFAULT_ROOM_MAPS" in server_source
        and "def validate_room_maps(map_ids: Sequence[int]) -> tuple[int, ...]:" in server_source
        and "if not values:" in server_source
        and "if isinstance(map_id, bool) or not isinstance(map_id, int):" in server_source
        and "if value in seen:" in server_source
        and "config.room_maps = validate_room_maps(config.room_maps)" in server_source
        and "idx = maps.index(room.map_id) if room.map_id in maps else (-1 if step > 0 else 0)" in server_source
        and "def _parse_room_maps(raw: str) -> tuple[int, ...]:" in server_source
        and "type=_parse_room_maps, default=DEFAULT_ROOM_MAPS" in server_source
        and "room_maps=args.room_maps" in server_source
        and "maps = self.server.cfg.room_maps" in server_source
        and "self.assertEqual(validate_room_maps([0, 17, 0x7FFF]), (0, 17, 0x7FFF))" in smoke_source
        and "for invalid_room_maps in" in smoke_source
        and 'build_arg_parser().parse_args(["--room-maps", invalid_room_maps])' in smoke_source
        and "self.server.cfg.room_maps = (17, 23, 5)" in smoke_source
        and "for direction, expected_map_id in ((1, 23), (-1, 17), (-1, 5), (1, 17))" in smoke_source
        and "for direction, initial_map_id, expected_map_id in ((1, 1, 17), (-1, 1, 5), (1, 5, 17))" in smoke_source
        and "向右先選首項、向左先選末項" in room_doc
        and "預設清單不是已證實的官服完整／合法地圖池" in room_doc
        and "--room-maps" in server_readme
        and "向右選首項、向左選末項" in server_readme
        and "不代表官服地圖池" in server_readme,
        "H-27 room-map cycle must be validated/configurable and documented as a private policy, not an official pool",
    )


def check_h03_starter_template(
    protocol_source: str,
    server_source: str,
    smoke_source: str,
    audit_lines: list[str],
    open_register: list[str],
    server_readme: str,
    docs_readme: str,
) -> None:
    """Keep auto-created starter values configurable, validated, tested, and explicitly private."""
    protocol_tree = ast.parse(protocol_source)
    server_tree = ast.parse(server_source)
    constants: dict[str, object] = {}
    for node in protocol_tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name, value = node.target.id, node.value
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name)):
            name, value = node.targets[0].id, node.value
        else:
            continue
        if name in {"CHAR_TYPE_IDS", "CHAR_POSITION_IDS", "MIN_CHAR_HEIGHT_CM",
                    "MAX_CHAR_HEIGHT_CM", "DEFAULT_CHAR_TYPE", "DEFAULT_CHAR_POSITION",
                    "DEFAULT_CHAR_HEIGHT_CM"}:
            constants[name] = ast.literal_eval(value) if value is not None else None
    expected_constants = {
        "CHAR_TYPE_IDS": (1, 2, 3, 4, 5),
        "CHAR_POSITION_IDS": (0, 1, 2),
        "MIN_CHAR_HEIGHT_CM": 160,
        "MAX_CHAR_HEIGHT_CM": 200,
        "DEFAULT_CHAR_TYPE": 1,
        "DEFAULT_CHAR_POSITION": 0,
        "DEFAULT_CHAR_HEIGHT_CM": 180,
    }
    cfg_class = next(
        (node for node in server_tree.body if isinstance(node, ast.ClassDef)
         and node.name == "ServerConfig"),
        None,
    )
    cfg_fields = {
        node.target.id: node.value
        for node in cfg_class.body
        if cfg_class is not None and isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
    } if cfg_class is not None else {}
    expected_defaults = {
        "default_char_type": "DEFAULT_CHAR_TYPE",
        "default_char_position": "DEFAULT_CHAR_POSITION",
        "default_char_height": "DEFAULT_CHAR_HEIGHT_CM",
    }
    actual_defaults = {
        field: value.id if isinstance(value, ast.Name) else None
        for field, value in ((field, cfg_fields.get(field)) for field in expected_defaults)
    }
    main_fn = next(
        (node for node in server_tree.body if isinstance(node, ast.FunctionDef) and node.name == "main"),
        None,
    )
    config_call = next(
        (node for node in ast.walk(main_fn) if isinstance(node, ast.Call)
         and isinstance(node.func, ast.Name) and node.func.id == "ServerConfig"),
        None,
    ) if main_fn is not None else None
    main_keywords = {kw.arg: kw.value for kw in config_call.keywords if kw.arg is not None} \
        if config_call is not None else {}
    main_wiring = {
        "default_char_type": isinstance(main_keywords.get("default_char_type"), ast.Attribute)
            and main_keywords["default_char_type"].attr == "default_char_type",
        "default_char_position": isinstance(main_keywords.get("default_char_position"), ast.Attribute)
            and main_keywords["default_char_position"].attr == "default_char_position",
        "default_char_height": isinstance(main_keywords.get("default_char_height"), ast.Attribute)
            and main_keywords["default_char_height"].attr == "default_char_height",
    }
    auto_create_value = main_keywords.get("auto_create_char")
    auto_create_wired = (
        isinstance(auto_create_value, ast.UnaryOp) and isinstance(auto_create_value.op, ast.Not)
        and isinstance(auto_create_value.operand, ast.Attribute)
        and auto_create_value.operand.attr == "no_auto_create_char"
    )

    h03_row = next((line for line in audit_lines if line.startswith("| H-03 |")), None)
    h03_cells = markdown_cells(h03_row) if h03_row is not None else []
    h03_register = next((line for line in open_register if line.startswith("| H-03 |")), None)
    smoke_tree = ast.parse(smoke_source)
    cfg_count_test = any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "assertEqual" and len(node.args) >= 2
        and isinstance(node.args[0], ast.Call)
        and isinstance(node.args[0].func, ast.Name) and node.args[0].func.id == "len"
        and len(node.args[0].args) == 1
        and isinstance(node.args[0].args[0], ast.Name) and node.args[0].args[0].id == "cfg_fields"
        and isinstance(node.args[1], ast.Constant) and node.args[1].value == 60
        for node in ast.walk(smoke_tree)
    )
    require(
        constants == expected_constants
        and all(actual_defaults.get(field) == value for field, value in expected_defaults.items())
        and cfg_class is not None and len(cfg_fields) == 60 and cfg_count_test
        and all(main_wiring.values()) and auto_create_wired
        and "def validate_default_char_template(" in server_source
        and "isinstance(value, bool) or not isinstance(value, int) or value not in choices" in server_source
        and "config.default_char_type, config.default_char_position, config.default_char_height" in server_source
        and "--default-char-type" in server_source and "choices=CHAR_TYPE_IDS" in server_source
        and "--default-char-position" in server_source and "choices=CHAR_POSITION_IDS" in server_source
        and "--default-char-height" in server_source
        and "range(MIN_CHAR_HEIGHT_CM, MAX_CHAR_HEIGHT_CM + 1)" in server_source
        and "default_char_type=args.default_char_type" in server_source
        and "default_char_position=args.default_char_position" in server_source
        and "default_char_height=args.default_char_height" in server_source
        and "if not acct.chars and self.cfg.auto_create_char:" in server_source
        and "if self.cfg.auto_create_char else []" in server_source
        and "if self.cfg.auto_create_char:" in server_source
        and "self.cfg.default_char_type if char_type is None else char_type" in server_source
        and "self.cfg.default_char_position if position is None else position" in server_source
        and "self.cfg.default_char_height if height is None else height" in server_source
        and server_source.count("self.cfg.default_char_type if char_type is None else char_type") == 2
        and server_source.count("self.cfg.default_char_position if position is None else position") == 2
        and server_source.count("self.cfg.default_char_height if height is None else height") == 2
        and "char_type=char_type, face=0, height=height, position=position" in server_source
        and "CREATE_CHAR_HEIGHT_INPUT_MIN_CM = 120" in server_source
        and "CREATE_CHAR_HEIGHT_INPUT_MAX_CM = 220" in server_source
        and "def normalize_create_char_height_cm(height: int) -> int:" in server_source
        and "height = normalize_create_char_height_cm(height)" in server_source
        and "validate_default_char_template(5, 2, MAX_CHAR_HEIGHT_CM)" in smoke_source
        and "normalize_create_char_height_cm(raw_height)" in smoke_source
        and "sync_template = template_server.get_or_create_account" in smoke_source
        and "get_or_create_account_async(" in smoke_source
        and "auto_create_char=False" in smoke_source
        and "no_auto_reload.accounts[\"emptytemplate\"].chars, []" in smoke_source
        and "restored.char_type, restored.position, restored.height" in smoke_source
        and "--no-auto-create-char" in smoke_source
        and len(h03_cells) == 6 and "🔶" in h03_cells[-1]
        and "--default-char-type/--default-char-position/--default-char-height" in h03_cells[4]
        and "非官方值" in h03_cells[-1] and "120..220" in h03_cells[4]
        and h03_register is not None and "🔶" in h03_register
        and "--default-char-type" in h03_register and "--no-auto-create-char" in h03_register
        and "私服相容政策" in h03_register and "不是已證官方規則" in h03_register
        and "60/60 欄位已接到 `main()`" in "\n".join(open_register)
        and "--default-char-type" in server_readme
        and "不是已證的官服預設" in server_readme
        and "ServerConfig` 60/60 欄" in server_readme
        and "`ServerConfig` **60/60 欄接 CLI**" in docs_readme,
        "H-03 starter template must remain validated/configurable, distinguish auto-create from client creation, and stay marked as private policy pending external evidence",
    )


def check_shared_ban_reason(
    protocol_source: str, storage_source: str, server_source: str
) -> None:
    """Keep the user-visible generic suspension notice in one shared protocol constant."""

    sources = {
        "protocol.py": protocol_source,
        "storage.py": storage_source,
        "fs_server.py": server_source,
    }
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        warnings.simplefilter("ignore", SyntaxWarning)
        trees = {name: ast.parse(source) for name, source in sources.items()}

    definitions: list[ast.expr | None] = []
    hardcoded_locations: list[str] = []
    for filename, tree in trees.items():
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and "帳號已停權" in node.value
            ):
                hardcoded_locations.append(filename)
        if filename == "protocol.py":
            for node in tree.body:
                targets: list[ast.expr] = []
                value: ast.expr | None = None
                if isinstance(node, ast.Assign):
                    targets, value = node.targets, node.value
                elif isinstance(node, ast.AnnAssign):
                    targets, value = [node.target], node.value
                if any(isinstance(target, ast.Name) and target.id == "DEFAULT_BAN_REASON"
                       for target in targets):
                    definitions.append(value)

    required_default_users = {
        "storage.py": {"main"},
        "fs_server.py": {"ban_message", "_do_login", "_handle_admin_command"},
    }
    for filename, required_functions in required_default_users.items():
        tree = trees[filename]
        imports_shared_default = any(
            isinstance(node, ast.ImportFrom)
            and node.module == "server.protocol"
            and any(alias.name == "DEFAULT_BAN_REASON" and alias.asname is None
                    for alias in node.names)
            for node in tree.body
        )
        functions = {
            node.name: node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name in required_functions
        }
        references_shared_default = all(
            name in functions
            and any(isinstance(node, ast.Name) and node.id == "DEFAULT_BAN_REASON"
                    for node in ast.walk(functions[name]))
            for name in required_functions
        )
        require(
            imports_shared_default and references_shared_default,
            f"{filename} must import protocol.DEFAULT_BAN_REASON and use it in {sorted(required_functions)}",
        )

    require(
        len(definitions) == 1
        and isinstance(definitions[0], ast.Constant)
        and definitions[0].value == "帳號已停權，請聯繫管理員。"
        and hardcoded_locations == ["protocol.py"],
        "DEFAULT_BAN_REASON must have one unchanged protocol definition and no duplicated server literals",
    )


def check_password_kdf_policy(
    storage_source: str,
    server_source: str,
    smoke_source: str,
    audit_lines: list[str],
    server_readme: str,
) -> None:
    """Keep PBKDF2 formats and attacker-controlled work within explicit local bounds."""
    storage_tree = ast.parse(storage_source)
    server_tree = ast.parse(server_source)

    def top_level_constant(tree: ast.Module, name: str) -> list[ast.expr | None]:
        values: list[ast.expr | None] = []
        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign):
                targets, value = [node.target], node.value
            else:
                continue
            if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                values.append(value)
        return values

    expected_constants = {
        "DEFAULT_PBKDF2_ITERS": 120_000,
        "MIN_PBKDF2_ITERS": 1_000,
        "MAX_PBKDF2_ITERS": 1_000_000,
        "PBKDF2_SALT_BYTES": 16,
        "PBKDF2_HASH_BYTES": 32,
        "MAX_PASSWORD_BYTES": 32,
    }
    for name, expected in expected_constants.items():
        values = top_level_constant(storage_tree, name)
        require(
            len(values) == 1 and isinstance(values[0], ast.Constant)
            and type(values[0].value) is int and values[0].value == expected,
            f"storage.py must define {name}={expected} exactly once",
        )

    def get_function(tree: ast.Module, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
        matches = [
            node for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name
        ]
        require(len(matches) == 1, f"module must define {name} exactly once")
        return matches[0]

    normalize_src = ast.get_source_segment(storage_source, get_function(storage_tree, "normalize_pbkdf2_iterations")) or ""
    hash_src = ast.get_source_segment(storage_source, get_function(storage_tree, "hash_password")) or ""
    verify_src = ast.get_source_segment(storage_source, get_function(storage_tree, "verify_password")) or ""
    require(
        "not isinstance(iterations, int)" in normalize_src
        and "isinstance(iterations, bool)" in normalize_src
        and "iterations > MAX_PBKDF2_ITERS" in normalize_src
        and "max(MIN_PBKDF2_ITERS, iterations)" in normalize_src,
        "PBKDF2 iteration normalization must reject malformed/unbounded values and clamp the minimum",
    )
    password_bytes_src = ast.get_source_segment(
        storage_source, get_function(storage_tree, "password_bytes")
    ) or ""
    require(
        "if not isinstance(password, str):" in password_bytes_src
        and 'password.encode(ENCODING, errors="strict")' in password_bytes_src
        and 'password.encode(ENCODING, errors="replace")' not in password_bytes_src,
        "password_bytes must reject non-text and non-CP950 credentials instead of silently replacing them",
    )
    require(
        "normalize_pbkdf2_iterations(iterations)" in hash_src
        and "secrets.token_bytes(PBKDF2_SALT_BYTES)" in hash_src
        and "len(salt) != PBKDF2_SALT_BYTES" in hash_src
        and "dklen=PBKDF2_HASH_BYTES" in hash_src,
        "password hashing must use the bounded iteration helper and exact centralized salt/hash sizes",
    )
    require(
        "len(salt) != PBKDF2_SALT_BYTES" in verify_src
        and "len(expected) != PBKDF2_HASH_BYTES" in verify_src
        and "MIN_PBKDF2_ITERS <= iterations <= MAX_PBKDF2_ITERS" in verify_src
        and "dklen=PBKDF2_HASH_BYTES" in verify_src
        and "hmac.compare_digest(digest, expected)" in verify_src
        and "dklen=len(expected)" not in verify_src,
        "password verification must fail closed on malformed format/work factor and use a fixed-size constant-time digest",
    )

    server_imports_storage_policy = any(
        isinstance(node, ast.ImportFrom)
        and node.module == "server.storage"
        and {alias.name for alias in node.names}.issuperset(
            {"MAX_PBKDF2_ITERS", "normalize_pbkdf2_iterations"}
        )
        for node in server_tree.body
    )
    # There are several __init__ methods; inspect the FreeStyleServer constructor specifically.
    server_class = next(
        (node for node in server_tree.body if isinstance(node, ast.ClassDef) and node.name == "FreeStyleServer"),
        None,
    )
    require(server_class is not None, "server.py must define FreeStyleServer")
    server_ctor = next(
        (node for node in server_class.body if isinstance(node, ast.FunctionDef) and node.name == "__init__"),
        None,
    )
    require(server_ctor is not None, "FreeStyleServer must validate its PBKDF2 configuration")
    ctor_src = ast.get_source_segment(server_source, server_ctor) or ""
    server_main = get_function(server_tree, "main")
    server_main_src = ast.get_source_segment(server_source, server_main) or ""
    require(
        server_imports_storage_policy
        and "normalize_pbkdf2_iterations(config.pw_iterations)" in ctor_src
        and "normalize_pbkdf2_iterations(args.pbkdf2_iters)" in server_main_src
        and "--pbkdf2-iters: {exc}" in server_main_src
        and "max {MAX_PBKDF2_ITERS}" in server_source,
        "server config/CLI must enforce and advertise the same bounded KDF policy before serving",
    )

    storage_main = get_function(storage_tree, "main")
    storage_main_src = ast.get_source_segment(storage_source, storage_main) or ""
    require(
        "normalize_pbkdf2_iterations(args.iterations)" in storage_main_src
        and storage_main_src.index("normalize_pbkdf2_iterations(args.iterations)")
        < storage_main_src.index("store = AccountStore(args.db)")
        and "max {MAX_PBKDF2_ITERS}" in storage_source,
        "storage CLI must reject an excessive work factor before opening or creating the account database",
    )

    password_audit_src = ast.get_source_segment(
        storage_source, get_function(storage_tree, "audit_password_hashes")
    ) or ""
    audit_report_src = ast.get_source_segment(
        storage_source, get_function(storage_tree, "format_password_hash_audit")
    ) or ""
    audit_branch = storage_main_src[storage_main_src.index('if args.cmd == "audit-passwords":'):]
    require(
        "resolve(strict=True)" in password_audit_src
        and "stat.S_ISREG(db_file.stat().st_mode)" in password_audit_src
        and "mode=ro" in password_audit_src
        and "uri=True" in password_audit_src
        and "PRAGMA query_only=ON" in password_audit_src
        and "SELECT typeof(pw_salt), length(pw_salt), typeof(pw_hash), length(pw_hash), pw_iters" in password_audit_src
        and "AccountStore(" not in password_audit_src
        and "no account names, salts, or digest bytes" in audit_report_src
        and "iterations_histogram" in audit_report_src
        and 'sub.add_parser(\n        "audit-passwords"' in storage_source
        and "report = audit_password_hashes(args.db)" in audit_branch
        and "return 1 if report.incompatible_hashes else 0" in audit_branch
        and storage_main_src.index('if args.cmd == "audit-passwords":')
        < storage_main_src.index("store = AccountStore(args.db)"),
        "password database audit must be read-only, aggregate-only, and run before AccountStore can mutate the database",
    )
    require(
        "test_storage_password_hash_audit_is_read_only" in smoke_source
        and "db_path.read_bytes()" in smoke_source
        and "not-a-database-file" in smoke_source
        and "audit-passwords" in smoke_source
        and "audit-passwords" in server_readme,
        "the password audit CLI must have a no-write/privacy regression and documented operator usage",
    )
    password_audit_round = next(
        (line for line in audit_lines if line.startswith("第六十二輪延伸 H-23")), None
    )
    require(
        password_audit_round is not None
        and "SQLite `mode=ro`＋`query_only`" in password_audit_round
        and "輔助 `-shm` sidecar" in password_audit_round
        and "主 DB／WAL／帳號資料不變" in password_audit_round
        and "不驗證 digest 內容" in password_audit_round
        and "CP950 來源" in password_audit_round,
        "Chapter 08 must disclose the read-only WAL sidecar and digest-validation limits",
    )

    audit_row = next((line for line in audit_lines if line.startswith("| **H-23** |")), None)
    require(
        audit_row is not None
        and "最高 1,000,000" in audit_row
        and "MAX_PBKDF2_ITERS=1,000,000" in audit_row
        and "本機資源政策、非 wire 上限" in audit_row
        and "fail-closed" in audit_row
        and "`pw_iters` 不在 1,000..1,000,000 或 salt/hash 不是 16B/32B 會拒絕登入" in audit_row
        and "須由管理者重設密碼（不自動降級／重雜湊）" in audit_row
        and "單次 KDF 上限不等同登入速率／連線數限制" in audit_row,
        "Chapter 08 H-23 must document local KDF scope and fail-closed legacy database reset compatibility",
    )
    require(
        "--pbkdf2-iters` (`120000`，夾至 `1000..1000000`)" in server_readme
        and "1k..1m iteration" in server_readme
        and "MAX_PBKDF2_ITERS + 1" in smoke_source
        and 'hash_password("🙂")' in smoke_source
        and "PBKDF2_SALT_BYTES + 1" in smoke_source
        and 'verify_password(["pw"], s32, d32, i32_)' in smoke_source
        and "normalize_pbkdf2_iterations(0)" in smoke_source
        and "verify_password(\"pw\", s32, d32, MAX_PBKDF2_ITERS + 1)" in smoke_source
        and "too_high_db" in smoke_source,
        "README/smoke tests must cover KDF boundaries, malformed formats, and pre-DB CLI rejection",
    )


def check_auth_secrets_not_logged(server_source: str, audit_lines: list[str]) -> None:
    """Keep bearer credentials, cipher keys, and opaque request bytes out of server logs."""
    sources = {
        path.name: path.read_text(encoding="utf-8")
        for path in (ROOT / "server").glob("*.py")
        if not path.name.startswith("test_")
    }
    sources["fs_server.py"] = server_source
    target_functions = {"_handshake_steps", "on_1003", "on_1023", "dispatch"}
    secret_fields = {
        "session_token", "ticket37", "password", "pw_hash", "pw_salt",
        "skey", "ckey", "token", "ticket", "secret", "salt", "digest",
    }

    def dotted_name(node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = dotted_name(node.value)
            return f"{parent}.{node.attr}" if parent else None
        return None

    def assigned_names(target: ast.AST) -> set[str]:
        if isinstance(target, ast.Name):
            return {target.id}
        if isinstance(target, (ast.Tuple, ast.List)):
            return set().union(*(assigned_names(item) for item in target.elts))
        if isinstance(target, ast.Starred):
            return assigned_names(target.value)
        return set()

    def direct_secret_reference(
        node: ast.AST, aliases: set[str], object_aliases: set[str]
    ) -> bool:
        # Logging only whether a session token is present is safe; logging its value is not.
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "bool"
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Attribute)
            and node.args[0].attr == "session_token"
        ):
            return False
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in aliases:
                return True
            if isinstance(child, ast.Attribute):
                if child.attr in secret_fields or dotted_name(child) in object_aliases:
                    return True
                # Do not taint an ordinary field merely because its base request object also
                # contains a credential; the object itself is sensitive, not every field.
        # A whole request/account object can expose secrets through its repr. Catch it when
        # passed directly or wrapped in a call/f-string, without rejecting req.account_input.
        def whole_object_reference(value: ast.AST) -> bool:
            if isinstance(value, (ast.Name, ast.Attribute)):
                return dotted_name(value) in object_aliases
            return any(whole_object_reference(child) for child in ast.iter_child_nodes(value))
        return whole_object_reference(node)

    def secret_assignment_reference(
        node: ast.AST, aliases: set[str], object_aliases: set[str]
    ) -> bool:
        # Follow direct copies, slicing, concatenation and explicit byte/string conversions,
        # but not arbitrary API return values (e.g. authentication lookup -> AccountSession).
        if isinstance(node, ast.Await):
            return secret_assignment_reference(node.value, aliases, object_aliases)
        if isinstance(node, ast.Name):
            return node.id in aliases or node.id in object_aliases
        if isinstance(node, ast.Attribute):
            return node.attr in secret_fields or dotted_name(node) in object_aliases
        if isinstance(node, ast.Subscript):
            return secret_assignment_reference(node.value, aliases, object_aliases)
        if isinstance(node, ast.Call):
            function = dotted_name(node.func)
            if function in {"len", "bool", "self.server.authenticate_login"}:
                return False
            if function == "read_cstr" or function in {
                "bytes", "str", "bytearray", "memoryview",
            }:
                return any(
                    secret_assignment_reference(arg, aliases, object_aliases)
                    for arg in node.args
                )
            # A conversion method invoked on the credential value retains sensitive content;
            # unrelated methods that accept a credential may return metadata or a record.
            return isinstance(node.func, ast.Attribute) and secret_assignment_reference(
                node.func.value, aliases, object_aliases
            )
        return any(
            secret_assignment_reference(child, aliases, object_aliases)
            for child in ast.iter_child_nodes(node)
        )

    def secret_aliases(function: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[set[str], set[str]]:
        aliases = set(secret_fields)
        object_aliases: set[str] = set()
        changed = True
        while changed:
            changed = False
            for node in ast.walk(function):
                if isinstance(node, ast.Attribute) and node.attr in secret_fields:
                    base = dotted_name(node.value)
                    if base and base not in object_aliases:
                        object_aliases.add(base)
                        changed = True
                if isinstance(node, ast.Assign):
                    value, targets, is_iteration = node.value, node.targets, False
                elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                    value, targets, is_iteration = node.value, [node.target], False
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    value, targets, is_iteration = node.iter, [node.target], True
                else:
                    continue
                if value is None:
                    continue
                value_name = dotted_name(value) if isinstance(value, (ast.Name, ast.Attribute)) else None
                target_names = set().union(*(assigned_names(target) for target in targets))
                if value_name in object_aliases and is_iteration:
                    continue
                if value_name in object_aliases:
                    new_objects = target_names - object_aliases
                    if new_objects:
                        object_aliases.update(new_objects)
                        changed = True
                    continue
                if not secret_assignment_reference(value, aliases, object_aliases):
                    continue
                new_aliases = target_names - aliases
                if new_aliases:
                    aliases.update(new_aliases)
                    changed = True
        return aliases, object_aliases

    def packet_tainted(node: ast.AST, aliases: set[str]) -> bool:
        # Lengths of the raw frame or its byte aliases are metadata; bytes themselves are sensitive.
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "len"
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in aliases
        ):
            return False
        if isinstance(node, ast.Name) and node.id in aliases:
            return True
        if isinstance(node, ast.Attribute) and node.attr in aliases:
            return True
        return any(packet_tainted(child, aliases) for child in ast.iter_child_nodes(node))

    def packet_aliases(function: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
        aliases = {"p"}
        changed = True
        while changed:
            changed = False
            for node in ast.walk(function):
                if isinstance(node, ast.Assign):
                    value, targets = node.value, node.targets
                elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                    value, targets = node.value, [node.target]
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    value, targets = node.iter, [node.target]
                else:
                    continue
                if value is None or not packet_tainted(value, aliases):
                    continue
                for target in targets:
                    new_aliases = assigned_names(target) - aliases
                    if new_aliases:
                        aliases.update(new_aliases)
                        changed = True
        return aliases

    covered_targets: set[str] = set()
    for filename, source in sources.items():
        with warnings.catch_warnings():
            # Existing Hex-Rays address references in module docstrings contain invalid escapes.
            warnings.simplefilter("ignore", DeprecationWarning)
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source)
        functions = [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        covered_targets.update(node.name for node in functions if node.name in target_functions)
        for function in functions:
            aliases, object_aliases = secret_aliases(function)
            packet_names = packet_aliases(function) if function.name == "dispatch" else set()
            for node in ast.walk(function):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                if not isinstance(node.func.value, ast.Name) or node.func.value.id != "LOG":
                    continue
                logged_values = [*node.args, *(kw.value for kw in node.keywords)]
                leaking = any(
                    direct_secret_reference(value, aliases, object_aliases)
                    for value in logged_values
                )
                require(
                    not leaking,
                    f"{filename}:{function.name} must not log bearer credentials or cipher keys",
                )
                if function.name == "dispatch":
                    require(
                        not any(packet_tainted(value, packet_names) for value in logged_values),
                        f"{filename}:dispatch must not log raw request payload bytes",
                    )
    require(covered_targets == target_functions,
            "auth secret logging audit requires handshake, 1003, 1023 and dispatch methods")

    f17 = next((line for line in audit_lines if line.startswith("| **F-17** |")), None)
    require(
        f17 is not None
        and "session_token" in f17
        and "skey/ckey" in f17
        and "不輸出 session token" in f17,
        "Chapter 08 F-17 must document the discovered secret-log exposure and its fix",
    )
    print("PASS auth/handshake/unknown-packet logging: all server modules checked; bearer tokens, cipher keys and opaque payloads redacted; F-17 records the fix")


def check_user_content_not_logged(server_source: str, audit_lines: list[str], register_lines: list[str]) -> None:
    """Keep user-authored chat, moderation reasons and room/team names out of INFO logs."""
    sources = {
        path.name: path.read_text(encoding="utf-8")
        for path in (ROOT / "server").glob("*.py")
        if not path.name.startswith("test_")
    }
    sources["fs_server.py"] = server_source
    guarded_content = {
        ("fs_server.py", "on_5001"): {"text", "msg"},
        ("fs_server.py", "_handle_admin_command"): {"reason"},
        ("fs_server.py", "on_6173"): {"title"},
        ("fs_server.py", "on_6175"): {"title"},
    }
    found: set[tuple[str, str]] = set()

    def contains_content(node: ast.AST, content_names: set[str]) -> bool:
        # Character counts are useful operational metadata; never pass message/title bytes.
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "len":
            return False
        return any(
            isinstance(child, ast.Name) and child.id in content_names
            for child in ast.walk(node)
        )

    def dotted_name(node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = dotted_name(node.value)
            return f"{parent}.{node.attr}" if parent else None
        return None

    def assigned_names(target: ast.AST) -> set[str]:
        if isinstance(target, ast.Name):
            return {target.id}
        if isinstance(target, (ast.Tuple, ast.List)):
            return set().union(*(assigned_names(item) for item in target.elts))
        if isinstance(target, ast.Starred):
            return assigned_names(target.value)
        return set()

    def content_alias_reference(node: ast.AST, names: set[str]) -> bool:
        if isinstance(node, ast.Call):
            function = dotted_name(node.func)
            if function == "len" or function == "self.server.broadcast_system":
                return False
        return contains_content(node, names)

    def content_aliases(
        function: ast.FunctionDef | ast.AsyncFunctionDef, roots: set[str]
    ) -> set[str]:
        aliases = set(roots)
        changed = True
        while changed:
            changed = False
            for node in ast.walk(function):
                if isinstance(node, ast.Assign):
                    value, targets = node.value, node.targets
                elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                    value, targets = node.value, [node.target]
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    value, targets = node.iter, [node.target]
                else:
                    continue
                if value is None or not content_alias_reference(value, aliases):
                    continue
                for target in targets:
                    new_aliases = assigned_names(target) - aliases
                    if new_aliases:
                        aliases.update(new_aliases)
                        changed = True
        return aliases

    for filename, source in sources.items():
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source)
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            key = (filename, function.name)
            content_names = guarded_content.get(key)
            if content_names is None:
                continue
            found.add(key)
            content_names = content_aliases(function, content_names)
            for node in ast.walk(function):
                if (
                    not isinstance(node, ast.Call)
                    or not isinstance(node.func, ast.Attribute)
                    or not isinstance(node.func.value, ast.Name)
                    or node.func.value.id != "LOG"
                ):
                    continue
                logged_values = [*node.args, *(kw.value for kw in node.keywords)]
                require(
                    not any(contains_content(value, content_names) for value in logged_values),
                    f"{filename}:{function.name} must not log user-authored content",
                )

    require(found == set(guarded_content),
            "user-content logging audit requires chat, admin-command, room-title and team-title handlers")
    note = next((line for line in register_lines if line.startswith("> **操作性隱私注意")), None)
    require(
        note is not None
        and "metadata-only" in note
        and "不留本文" in note
        and "retention policy" in note
        and "--password" in note
        and "--password-stdin" in note
        and "--reason-stdin" in note
        and "--reason` argv" in note
        and "DEFAULT_BAN_REASON" in note
        and "拒絕 NUL" in note
        and "getpass" in note
        and "不再接受" in note,
        "Chapter 09 must document metadata-only logging and non-argv sensitive CLI input",
    )
    require(
        any("對話／公告內容、ban reason、房間／隊伍名稱" in line
            and "不記錄本文" in line for line in audit_lines),
        "Chapter 08 must record the user-content log minimization policy",
    )
    print("PASS user-content logging: chat/whisper/announce/ban reason/room titles use metadata only; Chapter 08/09 document the policy")


def check_shared_catalog_root(protocol_source: str, catalog_source: str) -> None:
    """Prevent catalog.py from duplicating protocol.py's repository-root bootstrap."""

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        warnings.simplefilter("ignore", SyntaxWarning)
        protocol_tree = ast.parse(protocol_source)
        catalog_tree = ast.parse(catalog_source)

    def top_level_assignments(tree: ast.Module, name: str) -> list[ast.stmt]:
        matches: list[ast.stmt] = []
        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
            else:
                continue
            if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                matches.append(node)
        return matches

    catalog_imports_root = any(
        isinstance(node, ast.ImportFrom)
        and node.module == "server.protocol"
        and any(alias.name == "ROOT" and alias.asname is None for alias in node.names)
        for node in catalog_tree.body
    )
    require(
        len(top_level_assignments(protocol_tree, "ROOT")) == 1
        and not top_level_assignments(catalog_tree, "ROOT")
        and catalog_imports_root
        and not top_level_assignments(catalog_tree, "_RE_DIR"),
        "catalog.py must reuse protocol.ROOT instead of redefining the repository root or RE path",
    )


def check_main_missing_pid_domains(
    table_a_rows: dict[str, set[int]],
    layout: dict,
    xrefs: dict,
) -> None:
    """Keep the main-flow PID rows aligned with their static UI/source owners.

    This is a conservative classification check, not request/reply pairing or a
    claim that any client-only sender needs a server handler.
    """
    def row(prefix: str) -> set[int]:
        matches = [ids for title, ids in table_a_rows.items() if title.startswith(prefix)]
        require(len(matches) == 1, f"Table A must have exactly one category starting {prefix!r}")
        return matches[0]

    m16_ids = row("M-16 真實創角族")
    social_6000_ids = row("M-10／M-12／M-13 `6000..66xx`")
    social_7000_ids = row("M-10／M-12／M-17 相關 `7000..79xx`")
    require(
        m16_ids == {8053, 8502, 8506, 8508},
        "M-16 Table A may contain only its four remaining CreateChar_Special1/PCBang sender PIDs",
    )
    require(
        {6426, 6428, 6486, 6501} <= social_6000_ids and 7105 in social_7000_ids
        and not ({6426, 6428, 6486, 6501, 7105} & m16_ids),
        "ClubManage/UserList/MySpecialTeam client senders must not be classified as M-16 creator PIDs",
    )

    expected_sender_lengths = {
        6426: [1, 1],
        6428: [16] * 10,
        6486: [8, 8, 8],
        6501: [0],
        7105: [4, 4, 4],
        8053: [0],
        8502: [0],
        8506: [4],
        8508: [27],
    }
    for pid, expected_lengths in expected_sender_lengths.items():
        records = layout.get("c2s", {}).get(str(pid), [])
        actual_lengths = sorted(record.get("len") for record in records)
        require(
            actual_lengths == sorted(expected_lengths),
            f"PID {pid} static C2S sender lengths changed: {actual_lengths}",
        )

    # These are only nearby client-side S2C readers, not asserted request/reply pairs.
    expected_candidate_readers = {
        6426: (6427, {"CInterfaceLayer_ClubManage", "CInterfaceLayer_MyClub"}),
        6428: (6429, {"CInterfaceLayer_ClubManage", "CInterfaceLayer_MyClub"}),
        6486: (6488, {"CInterfaceLayer_ClubList"}),
        6501: (6502, {"CInterfaceLayer_ClubManage"}),
        8053: (8054, {"CInterfaceLayer_CreateChar_Special1"}),
        8502: (8503, {"CInterfaceLayer_CreateChar_PCBang"}),
        8506: (8507, {"CInterfaceLayer_CreateChar_PCBang"}),
        8508: (8509, {"CInterfaceLayer_CreateChar_PCBang"}),
    }
    s2c = layout.get("s2c", {})
    for request_pid, (candidate_pid, expected_owners) in expected_candidate_readers.items():
        readers = s2c.get(str(candidate_pid), [])
        actual_owners = {record.get("owner") for record in readers}
        require(
            actual_owners == expected_owners,
            f"PID {request_pid} adjacent S2C {candidate_pid} reader inventory changed: "
            f"{actual_owners}",
        )
    require(
        not any(str(7105 + offset) in s2c for offset in (1, 2)),
        "PID 7105 has no adjacent layer/global S2C reader; do not infer a reply from key arithmetic",
    )

    callers = xrefs.get("callers", {})

    def signatures_for_pid(pid: int) -> str:
        records = layout.get("c2s", {}).get(str(pid), [])
        require(bool(records), f"missing client C2S source records for domain-reviewed PID {pid}")
        signatures: list[str] = []
        for record in records:
            address = record.get("fn")
            function_index = ADDR2IDX.get(address)
            require(function_index is not None, f"PID {pid} sender function {address} missing from RE index")
            signatures.append(FUNCS[function_index].get("sig", ""))
            for caller_index in callers.get(str(function_index), []):
                signatures.append(FUNCS[caller_index].get("sig", ""))
        return "\n".join(signatures)

    required_source_owners = {
        6426: ("CInterfaceLayer_ClubManage", "CInterfaceLayer_PopupClub"),
        6428: ("CInterfaceLayer_ClubManage", "CInterfaceLayer_PopupClubJoinManage", "CInterfacePopupSelect"),
        6486: ("CInterfaceLayer_UserListClub", "CInterfaceLayer_ClubLobby",
               "CInterfaceLayer_MySpecialTeam", "CInterfaceLayer_UserList"),
        6501: ("CInterfaceLayer_ClubManage",),
        7105: ("CInterfaceLayer_UserListClub", "CInterfaceLayer_UserList",
               "CInterfaceLayer_GroupBattleList"),
        8053: ("CInterfaceLayer_CreateChar_Special1",),
        8502: ("CInterfaceLayer_CreateChar_PCBang",),
        8506: ("CInterfaceLayer_CreateChar_PCBang",),
        8508: ("CInterfaceLayer_CreateChar_PCBang",),
    }
    for pid, owners in required_source_owners.items():
        source = signatures_for_pid(pid)
        missing_owners = [owner for owner in owners if owner not in source]
        require(
            not missing_owners,
            f"PID {pid} UI/source ownership changed; missing static owners {missing_owners}",
        )
    print(
        "PASS missing-PID domain review: four M-16 CreateChar/PCBang PIDs; "
        "6426/6428/6486/6501/7105 belong to ClubManage/UserList/MySpecialTeam contexts, not M-16"
    )


def normalize_p2p_layout(layout: str) -> str:
    """Match analyze_p2p's layout equivalence without trusting its aggregate counts."""
    tokens = []
    for token in layout.split():
        token = token.lstrip("?")
        token = re.sub(r"\*loop<[^>]*>", "*loop", token)
        token = re.sub(r"bytes\[dyn\([^)]*\)\]", "bytes[dyn]", token)
        tokens.append(token)
    return " ".join(tokens)


def check_issue_table(lines: list[str], family: str, expected: collections.Counter[str]) -> None:
    row_re = re.compile(rf"^\|\s*\*{{0,2}}{family}-(\d+)\*{{0,2}}\s*\|")
    rows: dict[int, tuple[list[str], str]] = {}
    for line in lines:
        match = row_re.match(line)
        if not match:
            continue
        issue_id = int(match.group(1))
        cells = markdown_cells(line)
        require(issue_id not in rows, f"duplicate {family}-{issue_id} row")
        if family == "M":
            expected_columns = 6 if issue_id <= 9 or issue_id >= 16 else 5
        else:
            expected_columns = 6
        require(
            len(cells) == expected_columns,
            f"{family}-{issue_id}: expected {expected_columns} table cells, got {len(cells)}",
        )
        status = cells[-1]
        mark = next((symbol for symbol in ("✅", "🔶", "⚠️", "🔍") if symbol in status), "NONE")
        rows[issue_id] = (cells, mark)

    require(rows, f"no {family} issue rows found")
    expected_ids = set(range(1, max(rows) + 1))
    require(set(rows) == expected_ids, f"{family} IDs have gaps or extras: {sorted(set(rows) ^ expected_ids)}")
    actual = collections.Counter(mark for _cells, mark in rows.values())
    require(actual == expected, f"{family} status tally mismatch: expected {expected}, got {actual}")
    print(f"PASS {family} audit rows/status: {len(rows)} IDs, {dict(actual)}")


def check_open_issue_register(audit_lines: list[str], register_lines: list[str]) -> None:
    """Require docs/09 to list every non-closed F/M/D/H row exactly once, with its status."""
    source_status: dict[str, str] = {}
    for line in audit_lines:
        match = re.match(r"^\|\s*\*{0,2}([FMDH]-\d+)\*{0,2}\s*\|", line)
        if not match:
            continue
        cells = markdown_cells(line)
        require(cells, f"malformed audit row: {line[:100]}")
        status = cells[-1]
        mark = next((symbol for symbol in ("✅", "🔶", "⚠️", "🔍") if symbol in status), "NONE")
        issue_id = match.group(1)
        require(issue_id not in source_status, f"duplicate source audit row: {issue_id}")
        source_status[issue_id] = mark

    expected = {issue_id: mark for issue_id, mark in source_status.items() if mark != "✅"}
    family_summary: dict[str, str] = {}
    for line in register_lines:
        if line.startswith("## 2."):
            break
        cells = markdown_cells(line)
        if len(cells) != 3:
            continue
        family_match = re.search(r"\*\*([FMDH])\*\*", cells[0])
        if family_match:
            family = family_match.group(1)
            require(family not in family_summary, f"duplicate docs/09 family summary: {family}")
            counts = collections.Counter(mark for issue_id, mark in source_status.items()
                                         if issue_id.startswith(family + "-"))
            summary = "、".join(f"{counts[mark]} {mark}" for mark in ("✅", "🔶", "⚠️", "🔍")
                                if counts[mark])
            expected_cell = f"{sum(counts.values())} 項：{summary}"
            require(cells[1] == expected_cell,
                    f"docs/09 {family} summary mismatch: expected {expected_cell!r}, got {cells[1]!r}")
            family_summary[family] = cells[1]
    require(set(family_summary) == set("FMDH"),
            f"docs/09 family summaries missing/extra: {sorted(set('FMDH') ^ set(family_summary))}")

    start = next(
        (index for index, line in enumerate(register_lines)
         if line.startswith("## 2. 全部已登錄的未結案 issue")),
        None,
    )
    require(start is not None, "docs/09 is missing the open-issue register section")
    end = next(
        (index for index in range(start + 1, len(register_lines))
         if register_lines[index].startswith("## 3.")),
        len(register_lines),
    )
    actual: dict[str, str] = {}
    for line in register_lines[start:end]:
        if not line.startswith("|"):
            continue
        cells = markdown_cells(line)
        if len(cells) != 4 or not re.fullmatch(r"[FMDH]-\d+", cells[0]):
            continue
        issue_id = cells[0]
        require(bool(cells[2]) and bool(cells[3]),
                f"docs/09 open issue {issue_id} is missing its current gap or closure evidence")
        mark = next((symbol for symbol in ("✅", "🔶", "⚠️", "🔍") if symbol in cells[1]), "NONE")
        require(issue_id not in actual, f"duplicate docs/09 open issue: {issue_id}")
        actual[issue_id] = mark

    status_mismatch = sorted(
        issue_id for issue_id in set(actual) & set(expected)
        if actual[issue_id] != expected[issue_id]
    )
    require(actual == expected,
            "docs/09 open issue IDs/statuses disagree with Chapter 08: "
            f"missing={sorted(set(expected) - set(actual))}, "
            f"extra={sorted(set(actual) - set(expected))}, "
            f"status_mismatch={status_mismatch}")
    summary = "\n".join(register_lines[:start])
    require(f"（共 **{len(expected)}** 項）" in summary,
            f"docs/09 open-item total must be {len(expected)}")

    threshold_start = next(
        (index for index, line in enumerate(register_lines)
         if line.startswith("### 1.1 未結案證據門檻總表")),
        None,
    )
    require(threshold_start is not None,
            "docs/09 is missing the unique-blocker evidence threshold table")
    threshold_end = next(
        (index for index in range(threshold_start + 1, len(register_lines))
         if register_lines[index].startswith("## 2.")),
        len(register_lines),
    )
    threshold_text = "\n".join(register_lines[threshold_start:threshold_end])
    require("每個 ID 僅放入一組" in threshold_text,
            "docs/09 evidence threshold table must define non-overlapping primary categories")
    threshold_rows: dict[str, list[str]] = {}
    categorized_ids: list[str] = []
    total_row: list[str] | None = None
    for line in register_lines[threshold_start:threshold_end]:
        if not line.startswith("|"):
            continue
        cells = markdown_cells(line)
        if len(cells) != 4 or set(cells[0]) <= {"-", ":", " "}:
            continue
        if cells[0] == "主要阻塞門檻":
            continue
        if cells[0] == "**合計**":
            require(total_row is None, "docs/09 evidence threshold table has duplicate total rows")
            total_row = cells
            continue
        category = cells[0]
        require(category not in threshold_rows,
                f"docs/09 evidence threshold table has duplicate category: {category}")
        issue_ids = re.findall(r"\b[FMDH]-\d+\b", cells[1])
        require(issue_ids,
                f"docs/09 evidence threshold category {category!r} has no issue IDs")
        require(cells[2].isdigit() and int(cells[2]) == len(issue_ids),
                f"docs/09 evidence threshold count mismatch for {category!r}: "
                f"listed {len(issue_ids)}, declared {cells[2]!r}")
        threshold_rows[category] = issue_ids
        categorized_ids.extend(issue_ids)
    require(threshold_rows,
            "docs/09 evidence threshold table has no category rows")
    total_count = total_row[2].strip("*") if total_row is not None else ""
    require(total_row is not None and total_count.isdigit()
            and int(total_count) == len(expected),
            f"docs/09 evidence threshold total must be {len(expected)}")
    duplicate_categories = sorted(
        issue_id for issue_id in set(categorized_ids)
        if categorized_ids.count(issue_id) > 1
    )
    require(not duplicate_categories,
            f"docs/09 evidence threshold IDs must be listed once: {duplicate_categories}")
    require(set(categorized_ids) == set(expected),
            "docs/09 evidence threshold IDs disagree with open issue register: "
            f"missing={sorted(set(expected) - set(categorized_ids))}, "
            f"extra={sorted(set(categorized_ids) - set(expected))}")
    require("不能誠實宣稱「完整且無疑慮」" in total_row[3],
            "docs/09 evidence threshold total must preserve the external-evidence limitation")

    primary_blocker_groups = {
        "Stock-client／runtime capture": {
            "M-01", "M-02", "M-15", "M-16", "M-17", "M-18",
            "D-09", "D-12", "D-13", "D-14", "D-15",
        },
        "未閉合 feature／domain flow": {"M-06", "M-07", "M-10", "M-12", "M-19"},
        "官方資料／server contract 缺口": {"F-20", "M-08", "M-11", "M-13", "H-09", "H-30"},
        "私服 policy／client-local default 未驗證": {"H-03", "H-04", "H-26", "H-27"},
        "Client／protocol 結構性限制": {"D-17", "D-18"},
        "靜態 RE 與 runtime reachability 差距": {"H-29"},
    }
    active_issue_ids = set(expected)
    expected_threshold_groups = {
        category: issue_ids & active_issue_ids
        for category, issue_ids in primary_blocker_groups.items()
        if issue_ids & active_issue_ids
    }
    require(set(threshold_rows) == set(expected_threshold_groups),
            "docs/09 evidence threshold categories disagree with the reviewed blocker taxonomy: "
            f"missing={sorted(set(expected_threshold_groups) - set(threshold_rows))}, "
            f"extra={sorted(set(threshold_rows) - set(expected_threshold_groups))}")
    wrong_group_membership = {
        category: {
            "missing": sorted(issue_ids - set(threshold_rows[category])),
            "extra": sorted(set(threshold_rows[category]) - issue_ids),
        }
        for category, issue_ids in expected_threshold_groups.items()
        if set(threshold_rows[category]) != issue_ids
    }
    require(not wrong_group_membership,
            f"docs/09 evidence threshold category membership mismatch: {wrong_group_membership}")

    c2s_scope_rows = [
        line for line in register_lines[:start]
        if line.startswith("| 客戶端 C2S 靜態覆蓋 |")
    ]
    require(
        len(c2s_scope_rows) == 1,
        "docs/09 must have exactly one current C2S static coverage summary",
    )
    c2s_scope = c2s_scope_rows[0]
    require(
        "302 個無 handler" in c2s_scope
        and "主流程 56／周邊 246" in c2s_scope
        and "258/44" in c2s_scope,
        "docs/09 C2S summary must report 302 missing PIDs, Table A 56/246, and 258/44 mechanical neighbors",
    )

    table_a_refs = [
        line for line in register_lines
        if line.startswith("- 302 個缺 handler")
    ]
    require(
        len(table_a_refs) == 1
        and "56／246 主流程／周邊分類" in table_a_refs[0],
        "docs/09 Table A reference must use the current 56/246 main/peripheral split",
    )
    print(f"PASS open issue register: {len(actual)} non-closed F/M/D/H IDs and statuses match Chapter 08")


def check_table_b_log_only_handlers(
    table_b_ids: set[int], server_source: str, static_handlers: set[int],
) -> set[int]:
    """Require every static handler with only logging/return paths to appear in Table B."""
    def read_only_expression(expression: ast.expr) -> bool:
        """Accept only local parsing expressions; never execute arbitrary calls or properties."""
        if isinstance(expression, (ast.Constant, ast.Name)):
            return True
        if isinstance(expression, ast.Attribute):
            return isinstance(expression.value, ast.Name) and expression.value.id == "struct"
        if isinstance(expression, ast.Call):
            safe_call = (
                isinstance(expression.func, ast.Name) and expression.func.id == "len"
            ) or (
                isinstance(expression.func, ast.Attribute)
                and isinstance(expression.func.value, ast.Name)
                and expression.func.value.id == "struct"
                and expression.func.attr in {"unpack", "unpack_from"}
            )
            return safe_call and all(read_only_expression(arg) for arg in expression.args)
        if isinstance(expression, ast.Subscript):
            return (
                read_only_expression(expression.value)
                and isinstance(expression.slice, ast.expr)
                and read_only_expression(expression.slice)
            )
        if isinstance(expression, (ast.IfExp, ast.Compare, ast.BoolOp, ast.UnaryOp, ast.BinOp, ast.Tuple)):
            return all(
                read_only_expression(child)
                for child in ast.iter_child_nodes(expression)
                if isinstance(child, ast.expr)
            )
        return False

    def read_only_condition(expression: ast.expr) -> bool:
        # Avoid classifying control flow that could invoke arbitrary code or assign state.
        return read_only_expression(expression)

    def only_observes(statements: list[ast.stmt]) -> bool:
        for statement in statements:
            if isinstance(statement, ast.Pass):
                continue
            if isinstance(statement, ast.Return) and statement.value is None:
                continue
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                value = statement.value
                if (
                    targets and all(isinstance(target, ast.Name) for target in targets)
                    and value is not None and read_only_expression(value)
                ):
                    continue
            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                call = statement.value
                if (
                    isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id == "LOG"
                ):
                    continue
            if (
                isinstance(statement, ast.If)
                and read_only_condition(statement.test)
                and only_observes(statement.body)
                and only_observes(statement.orelse)
            ):
                continue
            return False
        return True

    tree = ast.parse(server_source)
    log_only: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        match = re.fullmatch(r"on_(\d+)", node.name)
        if not match:
            continue
        body = list(node.body)
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body.pop(0)
        if body and only_observes(body):
            pid = int(match.group(1))
            if pid in static_handlers:
                log_only.add(pid)

    missing = log_only - table_b_ids
    require(not missing, f"Table B omits static log-only handlers: {sorted(missing)}")
    return log_only


def check_table_b_log_only_smoke_evidence(smoke_source: str) -> set[int]:
    """Require every known static log-only handler to have an exercised no-reply smoke path."""
    required = {
        3407: ("test_full_login_char_channel_lobby_flow", (
            'lobby.send(3407, struct.pack("<I", 1))',
            "await lobby.expect_no_packet()",
            "verification not implemented",
        )),
        3450: ("test_r14_new_tab_page_cursor_ack_and_d19", (
            'c.send(3450, b"\\x01")',
            'c.send(6016, b"")',
            "await c.expect(6017)",
        )),
        6006: ("test_full_login_char_channel_lobby_flow", (
            'c.send(6006, struct.pack("<i", 0))',
            "await c.expect_no_packet()",
        )),
        6024: ("test_game_end_return_to_room_and_lobby", (
            'cl.send(6024, b"")',
            "await a.expect_no_packet()",
        )),
        6028: ("test_game_tcp_result_return_and_tutorial_acks", (
            'a.send(6028, struct.pack("<3i", 1, 2, 3))',
            "await a.expect(8214)",
        )),
        6029: ("test_game_tcp_result_return_and_tutorial_acks", (
            'a.send(6029, struct.pack("<i", 7))',
            "await a.expect(8214)",
        )),
        6034: ("test_game_tcp_result_return_and_tutorial_acks", (
            'a.send(6034, struct.pack("<i", 0))',
            "await a.expect_no_packet()",
        )),
        6197: ("test_game_end_return_to_room_and_lobby", (
            'cl.send(6197, struct.pack("<i", 0))',
            "await a.expect_no_packet()",
        )),
        7302: ("test_game_tcp_result_return_and_tutorial_acks", (
            'a.send(7302, struct.pack("<i", 0))',
            "await a.expect_no_packet()",
        )),
        7415: ("test_full_login_char_channel_lobby_flow", (
            'lobby.send(7415, struct.pack("<i", -1))',
            "await lobby.expect_no_packet()",
        )),
        8003: ("test_game_tcp_result_return_and_tutorial_acks", (
            'a.send(8003, struct.pack("<3i", 0, 0, 0))',
            "await a.expect_no_packet()",
        )),
        8740: ("channel_to_redirect", (
            'c.send(8740, b"")',
            "await c.expect_no_packet()",
        )),
        20002: ("test_p1a_preauth_gates_handshake_and_limits", (
            "report_client.send(20002, report_payload)",
            "await report_client.expect_no_packet()",
            'report_payload = (report_secret + b"\\x00").ljust(2049, b"\\x00")',
            'self.assertNotIn(report_secret.decode("ascii"), captured_report_logs)',
            'self.assertNotIn(report_secret.hex(), captured_report_logs.lower())',
        )),
        32117: ("test_game_end_return_to_room_and_lobby", (
            'cl.send(32117, struct.pack("<iii", 1000, 1, 0))',
            "await a.expect_no_packet()",
        )),
    }
    tree = ast.parse(smoke_source)
    functions = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    for pid, (function_name, fragments) in required.items():
        node = functions.get(function_name)
        require(node is not None,
                f"Table B log-only PID {pid} has no named loopback smoke path {function_name}")
        body = ast.get_source_segment(smoke_source, node) or ast.unparse(node)
        missing = [fragment for fragment in fragments if fragment not in body]
        require(not missing,
                f"Table B log-only PID {pid} no-reply/privacy smoke evidence is incomplete: {missing}")
    return set(required)


def check_table_b_degraded_fallbacks(
    table_b_rows: dict[int, list[str]], static_handlers: set[int],
) -> set[int]:
    """Lock known fixed-ACK/placeholder/fallback handlers and their evidence caveats into Table B."""
    required_fragments = {
        6105: ("kind==5", "6880", "6116.extra_slots"),
        6121: ("6122{1}", "固定 ACK", "不證明 redirect"),
        7051: ("7052", "0B", "placeholder", "D-15"),
        8213: ("8214", "不記錄通關／獎勵"),
        20000: ("20001", "0B", "heartbeat", "不驗證 request 長度"),
    }
    missing_static = set(required_fragments) - static_handlers
    require(not missing_static,
            f"expected degraded/fallback PIDs are no longer static handlers: {sorted(missing_static)}")
    missing_rows = set(required_fragments) - set(table_b_rows)
    require(not missing_rows,
            f"Table B omits known fixed-ACK/placeholder/fallback handlers: {sorted(missing_rows)}")
    for pid, fragments in required_fragments.items():
        cells = table_b_rows[pid]
        row_text = " ".join(cells[1:])
        require(len(cells) == 3 and all(fragment in row_text for fragment in fragments),
                f"Table B PID {pid} must retain its fallback behavior and evidence boundary")
    return set(required_fragments)


def check_table_b_smoke_evidence(smoke_source: str) -> set[int]:
    """Link each documented fixed-ACK/fallback row to its local loopback regression."""
    tree = ast.parse(smoke_source)
    functions = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    required = {
        6105: (
            "test_r13_skillshop_and_myskillshop",
            (
                'c.send(6105, struct.pack("<2i", 5, 0))',
                'await c.expect(6106)',
                'struct.pack("<4i", 5, 0, 0, 0)',
                'c.send(6105, struct.pack("<2i", 2, 0))',
            ),
        ),
        6121: (
            "do_switch",
            (
                'c.send(6121, b"")',
                'c.expect(6122)',
                'c.send(6081, struct.pack("<I", 0))',
                'c.expect(6082)',
            ),
        ),
        7051: (
            "test_game_tcp_result_return_and_tutorial_acks",
            ('a.send(7051, struct.pack("<i", 1))', 'a.expect(7052), b""'),
        ),
        8213: (
            "test_game_tcp_result_return_and_tutorial_acks",
            ('a.send(8213, b"")', 'a.expect(8214), struct.pack("<i", 0)'),
        ),
        20000: (
            "test_full_login_char_channel_lobby_flow",
            ('c.send(20000, b"")', 'c.expect(20001)'),
        ),
    }
    for pid, (function_name, fragments) in required.items():
        node = functions.get(function_name)
        require(node is not None, f"Table B PID {pid} has no named loopback smoke test {function_name}")
        body = ast.get_source_segment(smoke_source, node) or ast.unparse(node)
        missing = [fragment for fragment in fragments if fragment not in body]
        require(not missing,
                f"Table B PID {pid} loopback smoke evidence is incomplete: {missing}")
    return set(required)


def main() -> None:
    layout = json.loads((RE_DIR / "tcp_layouts.json").read_text(encoding="utf-8"))
    inventory = json.loads((RE_DIR / "inventory.json").read_text(encoding="utf-8"))
    vtables = json.loads((RE_DIR / "vtables.json").read_text(encoding="utf-8"))
    xrefs = json.loads((RE_DIR / "xrefs.json").read_text(encoding="utf-8"))
    p2p_report = json.loads((RE_DIR / "p2p_layouts.json").read_text(encoding="utf-8"))
    appendix_a = (ROOT / "docs" / "appendix-tcp-c2s.md").read_text(encoding="utf-8").splitlines()
    appendix_b = (ROOT / "docs" / "appendix-tcp-s2c.md").read_text(encoding="utf-8").splitlines()
    appendix_c = (ROOT / "docs" / "appendix-p2p.md").read_text(encoding="utf-8").splitlines()
    p2p_chapter_text = (ROOT / "docs" / "05-p2p-game-protocol.md").read_text(encoding="utf-8")
    packet_families = (ROOT / "docs" / "04-tcp-packet-families.md").read_text(encoding="utf-8").splitlines()
    readme = (ROOT / "docs" / "README.md").read_text(encoding="utf-8").splitlines()
    audit = (ROOT / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(encoding="utf-8").splitlines()
    open_register = (ROOT / "docs" / "09-open-items-and-evidence.md").read_text(encoding="utf-8").splitlines()
    room_doc = (ROOT / "docs" / "07-room.md").read_text(encoding="utf-8")
    server_readme = (ROOT / "server" / "README.md").read_text(encoding="utf-8").splitlines()
    server_readme_text = "\n".join(server_readme)
    docs_generator = (RE_DIR / "gen_docs_tables.py").read_text(encoding="utf-8")
    appendix_b_text = "\n".join(appendix_b)
    python_sources = {
        str(path.relative_to(ROOT)): path.read_text(encoding="utf-8")
        for source_root in (ROOT / "server", RE_DIR)
        for path in sorted(source_root.rglob("*.py"))
        if path.is_file()
    }
    check_unfinished_python_sources(python_sources)
    source = (ROOT / "server" / "fs_server.py").read_text(encoding="utf-8")
    source_tree = ast.parse(source)
    check_auth_secrets_not_logged(source, audit)
    check_user_content_not_logged(source, audit, open_register)

    md5_senders = layout.get("c2s", {}).get("3407", [])
    startup_md5 = next((record for record in md5_senders if record.get("fn") == "00727FB0"), None)
    report_md5 = next((record for record in md5_senders if record.get("fn") == "0072BBB0"), None)
    require(
        len(md5_senders) == 2 and startup_md5 is not None and report_md5 is not None
        and startup_md5.get("len") == 4 and bool(startup_md5.get("writes"))
        and startup_md5["writes"][0].get("src") == "*((_DWORD *)v44 + 113)"
        and "dword_11B6918 != 0" in startup_md5.get("cond", [])
        and report_md5.get("len") == 4 and "v42 != 0" in report_md5.get("cond", []),
        "C2S PID 3407 startup-value and post-3408 count senders must remain distinct",
    )
    preauth_node = next(
        (node for node in source_tree.body
         if isinstance(node, ast.AnnAssign)
         and isinstance(node.target, ast.Name) and node.target.id == "PRE_AUTH_PIDS"),
        None,
    )
    dispatch_node = next(
        (node for node in ast.walk(source_tree)
         if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "dispatch"),
        None,
    )
    dispatch_source = ast.get_source_segment(source, dispatch_node) if dispatch_node else ""
    require(preauth_node is not None and isinstance(preauth_node.value, ast.Call)
            and preauth_node.value.args and 3407 not in ast.literal_eval(preauth_node.value.args[0])
            and "pid not in PRE_AUTH_PIDS" in (dispatch_source or ""),
            "Do not whitelist startup PID 3407 pre-auth until its account-binding order is evidenced")

    md5_handler = next(
        (node for node in ast.walk(source_tree)
         if isinstance(node, ast.AsyncFunctionDef) and node.name == "on_3407"),
        None,
    )
    require(md5_handler is not None, "server is missing on_3407 report handling")
    md5_handler_source = ast.get_source_segment(source, md5_handler) or ""
    md5_row = next((line for line in appendix_a if line.startswith("| `3407` |")), None)
    require(md5_row is not None, "Appendix A is missing C2S PID 3407")
    md5_cells = markdown_cells(md5_row)
    md5_3408_row = next((line for line in appendix_b if line.startswith("| `3408` |")), None)
    md5_chapter = (ROOT / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
    check_3407_3408_doc_boundary(packet_families, md5_chapter, audit, open_register)
    print("PASS 3407/3408 docs: both senders, log-only server, and omitted-response uncertainty are explicit across Chapters 04/06/08/09")
    md5_audit_row = next((line for line in audit if line.startswith("| `3407` |")), None)
    require(md5_3408_row is not None and "client-side" in md5_3408_row
            and "server response builder 未實作" in md5_3408_row,
            "Appendix B PID 3408 must be identified as a client reader without a server builder")
    require(
        "verification not implemented" in md5_handler_source
        and "LOG.info" in md5_handler_source
        and "check passed" not in md5_handler_source.casefold()
        and "self.send(" not in md5_handler_source
        and len(md5_cells) == 7
        and all(fragment in md5_cells[5] for fragment in (
            "sub_727FB0", "Login+452", "sub_72BBB0", "locally matched count",
            "server 僅記錄", "不獨立驗證",
        ))
        and "startup value" in md5_chapter and "收到 `3408` 後" in md5_chapter
        and "只記錄收到的 client value" in md5_chapter and "不獨立驗證檔案" in md5_chapter
        and "不在 `PRE_AUTH_PIDS`" in md5_chapter and "不擴充 pre-auth allowlist" in md5_chapter
        and md5_audit_row is not None
        and "client-supplied MD5 value" in md5_audit_row
        and "未實作 `3408` manifest response" in md5_audit_row
        and "不在 `PRE_AUTH_PIDS`" in md5_audit_row
        and "account-binding 次序待 runtime capture" in md5_audit_row,
        "3407 dual sender semantics, log-only handling, or unresolved pre-auth timing drifted",
    )
    print("PASS 3407: startup value and post-3408 pass count stay distinct; server logs only, pre-auth timing remains unproven")

    # Keep the published source-size/test metrics in sync with what is actually in the checkout.
    core_modules = (
        "fs_server.py", "protocol.py", "storage.py", "start_handshake.py",
        "catalog.py", "p2p_enet.py", "p2p_relay.py",
    )
    core_line_counts = {
        name: len((ROOT / "server" / name).read_text(encoding="utf-8").splitlines())
        for name in core_modules
    }
    core_total = sum(core_line_counts.values())
    current_audit_summary = next(line for line in audit if "`server/` 現為 **7 個正式模組共" in line)
    current_readme_summary = next(line for line in readme if line.startswith("> **全量對帳（"))
    require(f"**7 個正式模組共 {core_total:,} 行**" in current_audit_summary
            and all(f"`{name}` {count:,}" in current_audit_summary
                    for name, count in core_line_counts.items()),
            f"Chapter 08 current server source line counts are stale: {core_line_counts}, total={core_total}")
    require(f"7 個正式模組共 **{core_total:,} 行**" in current_readme_summary,
            "docs README full-audit server line count is stale")
    smoke_source = (ROOT / "server" / "test_smoke.py").read_text(encoding="utf-8")
    smoke_tree = ast.parse(smoke_source)
    smoke_line_count = len(smoke_source.splitlines())
    smoke_test_names = sorted(
        node.name for node in ast.walk(smoke_tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name.startswith("test_")
    )
    smoke_test_count = len(smoke_test_names)
    checklist_start = server_readme_text.index("涵蓋 **")
    checklist_end = server_readme_text.index("\n## 安全與封包大小防護", checklist_start)
    checklist = server_readme_text[checklist_start:checklist_end]
    documented_tests: list[str] = []
    documented_numbers: list[int] = []
    for line in checklist.splitlines():
        match = re.match(r"^(\d+)\. \*{0,2}`(test_[A-Za-z0-9_]+)`", line)
        if match:
            documented_numbers.append(int(match.group(1)))
            documented_tests.append(match.group(2))
    require(documented_numbers == list(range(1, smoke_test_count + 1))
            and len(documented_tests) == len(set(documented_tests))
            and set(documented_tests) == set(smoke_test_names),
            "server README numbered smoke-test checklist does not match test_smoke.py: "
            f"documented={documented_tests}, source={smoke_test_names}")
    print(f"PASS server README smoke-test checklist: {len(documented_tests)}/{smoke_test_count} test names and order")
    smoke_row = next(line for line in server_readme if line.startswith("| `test_smoke.py` |"))
    smoke_cells = markdown_cells(smoke_row)
    require(len(smoke_cells) == 3
            and smoke_cells[1] == f"{smoke_line_count:,}"
            and f"**{smoke_test_count} 個案例**" in smoke_cells[2],
            f"server README smoke-test metrics are stale: {smoke_line_count} lines/{smoke_test_count} tests")
    current_status = next(line for line in readme if line.startswith("> **狀態**"))
    require(f"`server.test_smoke` **{smoke_test_count}/{smoke_test_count}**" in current_status,
            "docs README current smoke-test result count is stale")
    re_test_modules = (
        "test_analyze_tcp.py", "test_switchwalk.py", "test_text_sidecars.py",
        "test_audit_coverage.py",
    )
    re_test_count = 0
    for name in re_test_modules:
        tree = ast.parse((RE_DIR / name).read_text(encoding="utf-8"))
        re_test_count += sum(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
            for node in ast.walk(tree)
        )
    combined_test_count = smoke_test_count + re_test_count
    tools_readme = (RE_DIR / "README.md").read_text(encoding="utf-8")
    require(f"RE 回歸 **{re_test_count}/{re_test_count}**" in current_status
            and f"合併 **{combined_test_count}/{combined_test_count}**" in current_status
            and f"current combined suite: {combined_test_count} tests" in tools_readme,
            "current combined test counts are stale in docs/tools READMEs")
    require("F-01..F-41（40 ✅／1 🔶）" in current_readme_summary
            and "M-01..M-19（5 ✅／11 🔶／3 ⚠️）" in current_readme_summary
            and "D-01..D-19（12 ✅／1 🔶／6 🔍）" in current_readme_summary
            and "H-01..H-30（23 ✅／5 🔶／1 ⚠️／1 🔍" in current_readme_summary,
            "docs README full-audit status totals are stale")
    server_status = next(line for line in server_readme if line.startswith("> **完整缺失／有疑慮／硬編碼盤點**"))
    require(all(fragment in server_status for fragment in (
        "F 40 ✅／1 🔶", "M 5 ✅／11 🔶／3 ⚠️", "D 12 ✅／1 🔶／6 🔍",
        "H 23 ✅／5 🔶／1 ⚠️／1 🔍",
        f"合併 {combined_test_count}/{combined_test_count}",
    )), "server README current audit totals/test count are stale")
    print(f"PASS source metrics: {core_total:,} production lines across 7 modules; "
          f"test_smoke.py {smoke_line_count:,} lines/{smoke_test_count} cases; "
          f"RE tests {re_test_count}; combined {combined_test_count}")

    c2s = layout["c2s"]
    static_pids = {int(key) for key in c2s if key.isdigit()}
    dynamic_keys = {key for key in c2s if not key.isdigit()}
    static_send_records = sum(len(records) for key, records in c2s.items() if key.isdigit())
    dynamic_send_records = sum(len(records) for key, records in c2s.items() if not key.isdigit())
    require(len(static_pids) == 414, f"expected 414 static C2S PIDs, got {len(static_pids)}")
    require(len(dynamic_keys) == 4 and dynamic_send_records == 4,
            f"expected 4 variable-key sender records, got {len(dynamic_keys)} keys/{dynamic_send_records} records")
    require(static_send_records + dynamic_send_records == 954,
            f"expected 954 total C2S sender records, got {static_send_records + dynamic_send_records}")
    layout_records = [record for records in c2s.values() for record in records]
    static_layout_records = [record for record in layout_records if isinstance(record.get("len"), int)]
    nonstatic_layout_records = [record for record in layout_records if not isinstance(record.get("len"), int)]
    require(len(layout_records) == 954 and len(static_layout_records) == 825
            and len(nonstatic_layout_records) == 129,
            f"expected 954 C2S records with 825 static/129 symbolic lengths, got "
            f"{len(layout_records)}/{len(static_layout_records)}/{len(nonstatic_layout_records)}")
    bad_lengths = [record for record in static_layout_records if not 0 <= record["len"] <= 65535]
    require(not bad_lengths, f"out-of-range C2S static payload lengths: {bad_lengths[:5]}")
    require([record["len"] for record in c2s.get("7072", [])] == [80],
            "C2S PID 7072 must have one statically analyzed 80-byte send record")

    # Keep the symbolic analyzer output separate from source-proven possible
    # sizes: these are branch-dependent ranges, not one fixed wire length.
    conditional_modes = {6330: (1, "16B / 17B（v13==1 條件式）", 16, 17),
                         6343: (2, "15B / 16B（v13==2 條件式）", 15, 16),
                         6345: (4, "15B / 16B（v13==4 條件式）", 15, 16)}
    conditional_address_sets: dict[int, set[str]] = {}
    conditional_write_summaries = {
        6330: "+0[1]=v12（v13==1）<br>+1[15]=memcpy(this+offset)<br>+16[1]=u8(v8!=0)（v5==1）",
        6343: "+0[15]=memcpy(this+offset)<br>+15[1]=u8(v8!=0)（v5==1）",
        6345: "+0[15]=memcpy(this+offset)<br>+15[1]=u8(v8!=0)（v5==1）",
    }
    for pid, (mode, length_label, _base, _extended) in conditional_modes.items():
        records = c2s.get(str(pid), [])
        require(len(records) == 18
                and all(record.get("len_raw") == "v7 - (bool *)&v9"
                        and record.get("len") == "dyn(v7 - (bool *)&v9)"
                        and f"switch(v13):v13=={mode}" in record.get("cond", [])
                        for record in records),
                f"C2S PID {pid} must retain 18 mode-{mode} symbolic cursor sends")
        conditional_address_sets[pid] = {record["fn"] for record in records}
        row = next((line for line in appendix_a if line.startswith(f"| `{pid}` |")), None)
        require(row is not None, f"Appendix A is missing C2S PID {pid}")
        cells = markdown_cells(row)
        require(len(cells) == 7 and cells[1] == length_label
                and cells[3] == conditional_write_summaries[pid],
                f"Appendix A PID {pid} must show its verified conditional sizes and selected-branch writes")
        semantic = cells[5]
        require(all(fragment in semantic for fragment in (f"{_base}B", f"{_extended}B", "v5==1")),
                f"Appendix A PID {pid} semantic note must state both branch lengths and the optional byte")
    conditional_family_record_count = sum(len(c2s[str(pid)]) for pid in conditional_modes)
    require(conditional_family_record_count == 54
            and len(nonstatic_layout_records) - conditional_family_record_count == 75,
            "C2S symbolic-length total must partition into 54 reviewed conditional records and 75 other expressions")
    require(conditional_address_sets[6330] == conditional_address_sets[6343]
            == conditional_address_sets[6345]
            and len(conditional_address_sets[6330]) == 18,
            "C2S PIDs 6330/6343/6345 must share the same 18 sender functions")
    conditional_summary = next((line for line in appendix_a
                                if line.startswith("- 非靜態／symbolic 長度發送紀錄：")), None)
    require(conditional_summary is not None
            and all(fragment in conditional_summary for fragment in (
                "**129 / 954**", "共 **54** 筆", "各 18/18/18 筆、共用 18 個 sender functions",
                "`6330` 的 `v13==1`", "**16/17B**", "`6343` 的 `v13==2`",
                "`6345` 的 `v13==4`", "**15/16B**", "`v5==1` 時加尾端 u8",
                "其餘 **75** 筆", "不等於單一固定封包長度",
            )), "Appendix A symbolic-length summary is missing counts, sizes, or caveats")
    print("PASS conditional C2S lengths: 54/129 symbolic records reviewed across 18 source-verified templates; "
          "6330=16/17B, 6343/6345=15/16B; 75 non-conditional records retain separate formulas and have source-review coverage")

    source_review_pids = (
        3001, 3005, 5001, 5509, 6035, 6038, 6053, 6069, 6143, 6147,
        6211, 6310, 6316, 6382, 6440, 6444, 6450, 6462, 6472, 6701,
        6882, 6892, 7900, 8001, 8003, 8005, 8019, 9004, 9156, 9302,
        10021, 32107, 32109,
    )
    source_review_var_keys = ("var:009898B0", "var:00A28000")
    source_review_keys = tuple(str(pid) for pid in source_review_pids) + source_review_var_keys
    source_reviewed_records = [
        record for key in source_review_keys
        for record in c2s.get(key, [])
        if not isinstance(record.get("len"), int)
    ]
    source_reviewed_identities = {
        (record.get("pid"), record["fn"], record.get("len_raw"))
        for record in source_reviewed_records
    }
    nonconditional_symbolic_records = [
        record for record in nonstatic_layout_records
        if not (record.get("pid") in conditional_modes
                and record.get("len_raw") == "v7 - (bool *)&v9")
    ]
    nonconditional_symbolic_identities = {
        (record.get("pid"), record["fn"], record.get("len_raw"))
        for record in nonconditional_symbolic_records
    }
    previous_review_counts = {6035: 1, 6038: 17, 6310: 3, 6382: 2}
    previous_review_records = [
        record for record in source_reviewed_records
        if record.get("pid") in previous_review_counts
    ]
    previous_review_total = sum(previous_review_counts.values())
    newly_reviewed_total = len(source_reviewed_records) - previous_review_total
    unreviewed_source_records = len(nonconditional_symbolic_records) - len(source_reviewed_records)
    require(len(source_review_pids) == 33 and len(source_review_var_keys) == 2
            and len(source_reviewed_records) == 75
            and source_reviewed_identities == nonconditional_symbolic_identities
            and {pid: sum(record.get("pid") == pid for record in previous_review_records)
                 for pid in previous_review_counts} == previous_review_counts
            and previous_review_total == 23 and newly_reviewed_total == 52
            and unreviewed_source_records == 0,
            "non-conditional source-review inventory must cover all 75 records across 33 numeric and 2 variable keys (23 previously reviewed + 52 newly reviewed; 0 pending)")
    expected_review_formulas = {
        6035: {"4 + 8*Src"},
        6038: {"dyn(v6 - (char *)&v7)", "dyn((char *)v4 + 15 - (char *)&v5)"},
        6310: {"40 + v45", "40 + v55"},
        6382: {"2 + v6", "2 + v23"},
    }
    for pid, formulas in expected_review_formulas.items():
        observed = {record.get("len") for record in c2s[str(pid)]
                    if not isinstance(record.get("len"), int)}
        require(observed == formulas,
                f"source-reviewed PID {pid} symbolic formulas changed: {observed}")

    test_tree = ast.parse((RE_DIR / "test_analyze_tcp.py").read_text(encoding="utf-8"))
    review_class = next((node for node in test_tree.body
                         if isinstance(node, ast.ClassDef)
                         and node.name == "ReviewedSymbolicSenderTests"), None)
    review_methods = (
        {
            node.name for node in review_class.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("test_")
        }
        if review_class else set()
    )
    required_review_tests = {
        "test_reviewed_inventory_covers_all_75_nonconditional_symbolic_records",
        "test_3001_room_list_senders_keep_symbolic_cursor_and_filter_branches",
        "test_3005_optional_byte_keeps_the_cursor_symbolic",
        "test_32107_and_32109_roster_rows_keep_distinct_dynamic_strides",
        "test_5001_symbolic_chat_templates_keep_optional_recipient_and_text_shapes",
        "test_5509_all_user_paper_button_requires_bounded_title_and_message",
        "test_6035_sender_loop_and_teamchange_caller_bound_the_counted_pairs",
        "test_6038_direct_caller_sets_and_case_8_type_10_rewrites_match_source",
        "test_6038_source_templates_prove_the_subtype_size_matrix",
        "test_6053_room_password_sender_keeps_the_mode_gate_and_change_check",
        "test_6069_three_symbolic_itemshop_and_popup_templates_stay_distinct",
        "test_6143_room_and_tournament_writers_match_their_two_counted_shapes",
        "test_6147_two_entries_keep_signed_count_and_conditional_byte_tail",
        "test_6211_channel_case_28_sender_keeps_its_string_cursor_formula",
        "test_6310_three_dynamic_writers_keep_distinct_prefixes_and_text_bounds",
        "test_6316_mailbox_outputs_keep_four_independent_conditional_cursors",
        "test_6382_two_length_prefixed_writers_match_their_u16_counted_source",
        "test_6440_6444_and_6701_string_writers_keep_their_distinct_count_rules",
        "test_6450_and_6462_6472_string_tails_match_their_length_fields",
        "test_6882_two_source_tables_copy_44_bytes_only_for_selectors_one_and_two",
        "test_7900_batched_rows_use_each_chunk_count_and_source_callers",
        "test_8001_and_8003_room_cursor_senders_do_not_collapse_to_one_size",
        "test_8005_dynamic_open_room_senders_keep_separate_legacy_shapes",
        "test_8019_three_templates_keep_the_counted_word_tail_and_conditional_dword",
        "test_9004_observer_send_retains_its_object_gate_and_secondary_coder",
        "test_9156_9302_and_10021_text_lengths_keep_prefix_and_nul_conventions",
        "test_variable_pid_game_forwarders_retain_gate_and_remaining_payload_expression",
    }
    require(required_review_tests <= review_methods,
            f"source-review regression methods missing: {sorted(required_review_tests - review_methods)}")
    cast_class = next((node for node in test_tree.body
                       if isinstance(node, ast.ClassDef)
                       and node.name == "CastedPointerArithmeticTests"), None)
    cast_methods = (
        {
            node.name for node in cast_class.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        if cast_class else set()
    )
    require("test_actionslot_sender_fields_and_conditional_slot_byte" in cast_methods,
            "PID 6892 sender caller/field-offset regression is missing")

    for key in source_review_keys:
        row = next((line for line in appendix_a if line.startswith(f"| `{key}` |")), None)
        require(row is not None, f"Appendix A is missing source-reviewed C2S key {key}")
        cells = markdown_cells(row)
        require(len(cells) == 7 and cells[6] == "部分"
                and any(marker in cells[5].lower() for marker in ("client", "source", "server")),
                f"Appendix A key {key} source-only semantics/confidence note is stale")
    reviewed_appendix_fragments = {
        6035: ("4+8*count", "six combo slots", "original slot index", "not inferred"),
        6038: ("27 sender templates", "10 fixed-source templates", "13 standard wrappers",
               "3 narrow wrappers", "sub_AFBBF0", "case-8"),
        6310: ("Three client sender templates", "40+message_len", "not a single fixed size"),
        6382: (
            "Two client sender templates", "2+count", "sub_C6C387",
            "callback operation 13", "nonzero result takes the `6387` send branch",
            "zero-result branch calls `sub_C6E600(6382, ...)",
            "count local source/bound is not visible",
            "does not establish runtime reachability", "success/acceptance semantics",
        ),
    }
    for pid, fragments in reviewed_appendix_fragments.items():
        row = next((line for line in appendix_a if line.startswith(f"| `{pid}` |")), None)
        cells = markdown_cells(row) if row is not None else []
        require(len(cells) == 7 and all(fragment in cells[5] for fragment in fragments),
                f"Appendix A PID {pid} source-review semantics/caveats are stale")
    require(conditional_summary is not None and all(fragment in conditional_summary for fragment in (
        "**129 / 954**", "共 **54** 筆", "其餘 **75** 筆均逐一核對",
        "33 個數字 PID key 與 2 個 `var:` key", "PID `6035/6038/6310/6382` 的 **23** 筆",
        "新增 **52** 筆", "所有 **129** 筆 symbolic/non-static records 均有 source-review coverage",
        "未覆核 **0** 筆", "server contract",
    )), "Appendix A must report full source-review coverage without implying fixed lengths/contracts")
    print("PASS non-conditional C2S source audit: 75/75 symbolic records across 33 numeric and 2 variable keys reviewed (23 prior + 52 newly audited); 0 pending")

    old_lengths: dict[tuple[str, int | None, str], list[dict]] = collections.defaultdict(list)
    for site in inventory["tcp_c2s_sites"]:
        old_lengths[(site["fn_addr"], site["pid"], site["len_raw"])].append(site)
    length_agreements = 0
    length_disagreements: list[tuple[str, int | None, int, int]] = []
    for record in static_layout_records:
        key = (record["fn"], record["pid"], record["len_raw"])
        for old in old_lengths.get(key, []):
            if old["len"] is None:
                continue
            if old["len"] == record["len"]:
                length_agreements += 1
            else:
                length_disagreements.append((record["fn"], record["pid"], old["len"], record["len"]))
    require(length_agreements == 813 and not length_disagreements,
            f"C2S static length cross-check changed: {length_agreements} agreements, {length_disagreements[:5]} disagreements")
    appendix_a_static = next(line for line in appendix_a if "靜態長度發送紀錄" in line)
    appendix_a_counts = re.search(r"\*\*(\d+) / (\d+)\*\*", appendix_a_static)
    require(appendix_a_counts and tuple(map(int, appendix_a_counts.groups())) == (825, 954),
            "Appendix A static-length summary does not match the current TCP layout report")
    require(any("825" in line and "954" in line for line in packet_families)
            and any("825 靜態長度" in line for line in readme),
            "README or Chapter 04 still has stale C2S static-length statistics")
    print("PASS C2S payload lengths: 825/954 static; 813 inventory agreements, 0 disagreements/out-of-range; PID 7072 = 80B")

    # Recompute P2P cross-check totals from path-level layouts; do not trust the
    # report header or a previous prose conclusion as the source of the counts.
    p2p_counts = {"exact": 0, "mismatch": 0, "no_counterpart": 0,
                  "relay_verified": 0, "relay_mismatch": 0}
    p2p_paths: dict[int, dict[str, set[str]]] = {}
    for pid_s, entry in p2p_report.items():
        pid = int(pid_s)
        c2h_layouts = {
            normalize_p2p_layout(path["layout"])
            for handler in entry.get("c2h", [])
            for path in handler.get("paths", [])
            if path.get("layout")
        }
        h2c_layouts = {
            normalize_p2p_layout(path["layout"])
            for handler in entry.get("h2c", [])
            for path in handler.get("paths", [])
            if path.get("layout")
        }
        sender_layouts = {
            normalize_p2p_layout(path["layout"])
            for sender in entry.get("senders", [])
            for path in sender.get("write_paths", [])
            if path.get("layout")
        }
        relay_layouts = {
            normalize_p2p_layout(path["layout"])
            for handler in entry.get("c2h", [])
            for path in handler.get("write_paths", [])
            if path.get("layout")
            and any(op.get("pid") in (None, pid) for op in path.get("ops", []))
            and not any(op.get("pid") not in (None, pid) for op in path.get("ops", []))
        }
        p2p_paths[pid] = {
            "c2h": c2h_layouts,
            "h2c": h2c_layouts,
            "sender": sender_layouts,
            "relay": relay_layouts,
        }
        if c2h_layouts and sender_layouts:
            p2p_counts["exact" if c2h_layouts & sender_layouts else "mismatch"] += 1
        elif h2c_layouts and sender_layouts:
            p2p_counts["exact" if h2c_layouts & sender_layouts else "mismatch"] += 1
        else:
            p2p_counts["no_counterpart"] += 1
        if relay_layouts and h2c_layouts:
            p2p_counts["relay_verified" if relay_layouts & h2c_layouts else "relay_mismatch"] += 1

    expected_p2p_counts = {
        "exact": 81, "mismatch": 1, "no_counterpart": 29,
        "relay_verified": 49, "relay_mismatch": 0,
    }
    require(len(p2p_report) == 111 and p2p_counts == expected_p2p_counts,
            f"P2P path-level cross-check changed: {len(p2p_report)} IDs, {p2p_counts}")
    require(p2p_paths[1300]["relay"] & p2p_paths[1300]["h2c"],
            "PID 1300 relay write paths must match an H2C reader path after loop normalization")
    p6501 = p2p_report["6501"]
    p6501_readers = [record for record in p6501["h2c"] if record.get("handler") == "00A25200"]
    p6501_senders = p6501.get("senders", [])
    require(len(p6501_readers) == 1 and p6501_readers[0].get("static_len") == 22
            and len(p6501_senders) == 1 and p6501_senders[0].get("static_len") == 25
            and p2p_paths[6501]["h2c"] and p2p_paths[6501]["sender"]
            and not (p2p_paths[6501]["h2c"] & p2p_paths[6501]["sender"]),
            "PID 6501 must preserve the 22B reader/25B sender discrepancy")
    a4bb_callers = [FUNCS[index]["addr"] for index in xrefs["callers"].get(str(ADDR2IDX["00A4BB00"]), [])]
    a4b600_callers = xrefs["callers"].get(str(ADDR2IDX["00A4B600"]), [])
    a25200_callers = sorted(FUNCS[index]["addr"] for index in xrefs["callers"].get(str(ADDR2IDX["00A25200"]), []))
    require(a4bb_callers == ["00A4B600"] and not a4b600_callers
            and a25200_callers == ["00979E30", "00989D30", "00A25300"],
            f"PID 6501 xref evidence changed: A4BB00 callers={a4bb_callers}, "
            f"A4B600 callers={a4b600_callers}, A25200 callers={a25200_callers}")
    p2p_target_vas = {0x00A4B600, 0x00A4BB00}
    image_base = struct.unpack_from(
        "<I", PE_DATA, struct.unpack_from("<I", PE_DATA, 0x3C)[0] + 24 + 28
    )[0]
    p2p_target_values = {
        value for va in p2p_target_vas for value in (va, va - image_base)
    }
    raw_pointer_hits: list[tuple[str, str]] = []
    for section_name, _va_start, _vsize, raw_ptr, raw_size in PE_SECTIONS:
        raw = PE_DATA[raw_ptr:raw_ptr + raw_size]
        for value in p2p_target_values:
            if struct.pack("<I", value) in raw:
                raw_pointer_hits.append((section_name, f"0x{value:08X}"))
    vtable_target_hits = [
        (vtable.get("va"), slot, target)
        for vtable in vtables
        for slot, target in enumerate(vtable.get("entries", []))
        if int(target, 16) in p2p_target_vas
    ]
    require(not raw_pointer_hits and not vtable_target_hits,
            f"PID 6501 static pointer/vtable scan changed: raw={raw_pointer_hits}, vtables={vtable_target_hits}")
    appendix_p2p_text = "\n".join(appendix_c)
    appendix_p2p_rows = {
        int(match.group(1)): line
        for line in appendix_c
        if (match := re.match(r"^\| `(\d+)` \|", line))
    }
    require(set(appendix_p2p_rows) == {int(pid) for pid in p2p_report},
            "Appendix C PID rows do not match p2p_layouts.json")
    for pid, paths in p2p_paths.items():
        row = appendix_p2p_rows[pid]
        if paths["sender"] and paths["c2h"]:
            expected_sender = "send↔recv 一致" if paths["sender"] & paths["c2h"] else "**send↔recv 差異**"
            require(expected_sender in row, f"Appendix C PID {pid} sender/C2H label disagrees with its layouts")
        elif paths["sender"] and paths["h2c"]:
            expected_sender = "send↔recv 一致" if paths["sender"] & paths["h2c"] else "**send↔recv 差異**"
            require(expected_sender in row, f"Appendix C PID {pid} sender/H2C label disagrees with its layouts")
        elif not (paths["relay"] and paths["h2c"]):
            require("無對照端" in row, f"Appendix C PID {pid} has no sender/receiver comparison but row claims one")
        if paths["relay"] and paths["h2c"]:
            expected_relay = "relay↔H2C 一致" if paths["relay"] & paths["h2c"] else "**relay↔H2C 差異**"
            require(expected_relay in row, f"Appendix C PID {pid} relay/H2C label disagrees with its layouts")
    p2p_row_1300 = appendix_p2p_rows[1300]
    p2p_row_6501 = appendix_p2p_rows[6501]
    readme_p2p_row = next(line for line in readme if line.startswith("| [附錄 C — P2P 總表]"))
    require("exact=81" in appendix_p2p_text and "mismatch=1" in appendix_p2p_text
            and "no_counterpart=29" in appendix_p2p_text
            and "verified=49" in appendix_p2p_text and "mismatch=0" in appendix_p2p_text
            and "relay↔H2C 一致" in p2p_row_1300 and "relay↔H2C 差異" not in p2p_row_1300
            and "send↔recv 差異" in p2p_row_6501 and "推定／待驗證" in p2p_row_6501
            and "mismatch 1" in readme_p2p_row and "relay_verified 49" in readme_p2p_row
            and "不能把 sender 標成已證 dead code" in p2p_chapter_text,
            "P2P appendices/README must show 1300 verified statically and 6501 unresolved")
    print("PASS P2P path counts: 111 IDs; 81 exact, 1 unresolved mismatch (6501), 29 no counterpart; "
          "49 relay/H2C matches, 0 mismatches; 1300 loop fix and 6501 uncertainty preserved")

    handler_names = [
        node.name
        for node in ast.walk(source_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and re.fullmatch(r"on_\d+", node.name)
    ]
    handler_ids = {int(name[3:]) for name in handler_names}
    static_handlers = handler_ids & static_pids
    missing = static_pids - handler_ids
    extra = handler_ids - static_pids
    require(len(handler_names) == len(set(handler_names)) == 113, "expected 113 unique on_<pid> methods")
    require(len(static_handlers) == 112 and len(missing) == 302, "server handler coverage changed")
    require(extra == {32118} and 32118 not in static_pids,
            f"expected the separate 32118 transport-error handler, got {sorted(extra)}")
    require("sub_C6E650(32118," in (ROOT / "FreeStyleU_DEVM.exe.c").read_text(encoding="utf-8", errors="replace"),
            "client-side C2S 32118 error-report send path not found")

    s2c_pids = {int(key) for key in layout["s2c"] if key.isdigit()}
    s2c_6009 = layout["s2c"].get("6009", [])
    idcheck_6009 = [record for record in s2c_6009 if record.get("handler") == "006AE570"]
    idcheck_6009_reads = {
        (read.get("off"), read.get("width")) for read in idcheck_6009[0].get("reads", [])
    } if len(idcheck_6009) == 1 else set()
    channel_6009 = [record for record in s2c_6009 if record.get("handler") == "0061FB00"]
    vslobby_6009 = [record for record in s2c_6009 if record.get("handler") == "00A72440"]
    channel_6009_body = BODIES[ADDR2IDX["0061FB00"]]
    vslobby_6009_body = BODIES[ADDR2IDX["00A72440"]]
    appendix_6009 = next(line for line in appendix_b if line.startswith("| `6009` |"))
    appendix_6009_cells = markdown_cells(appendix_6009)
    appendix_6009_header = next(line for line in appendix_b if line.startswith("| PID |"))
    appendix_6008 = next(line for line in appendix_a if line.startswith("| `6008` |"))
    appendix_6008_semantics = markdown_cells(appendix_6008)[5]
    appendix_6010 = next(line for line in appendix_a if line.startswith("| `6010` |"))
    appendix_6010_semantics = markdown_cells(appendix_6010)[5]
    c2s_6010 = layout["c2s"].get("6010", [])
    c2s_6008 = layout["c2s"].get("6008", [])
    require(len(s2c_6009) == 3 and len(idcheck_6009) == 1
            and idcheck_6009[0].get("min_len") == 33
            and idcheck_6009[0].get("len_checks") == []
            and idcheck_6009_reads == {(0, 15), (15, 16), (31, 2)},
            f"S2C 6009 IDCheck reader must bound only its three direct reads at 33B, got {idcheck_6009}")
    require(len(channel_6009) == len(vslobby_6009) == 1
            and channel_6009[0].get("min_len") == vslobby_6009[0].get("min_len") == 240
            and "memcpy(v95, Src, 0xC9u)" in channel_6009_body
            and "memcpy(v91, Src, 0xC9u)" in channel_6009_body
            and "memcpy(v89, Src, 0xC9u)" in vslobby_6009_body
            and any((read.get("off"), read.get("width")) == (39, 201)
                    for read in vslobby_6009[0].get("reads", [])),
            "S2C 6009 Channel and VSLobby readers must remain separate 240B custom-message variants")
    require(len(c2s_6010) == 4 and {record.get("fn") for record in c2s_6010}
            == {"00623930", "00623A30", "00631E60", "006320D0"}
            and all(record.get("len") == 21 for record in c2s_6010)
            and len(c2s_6008) == 2 and all(record.get("len") == 4 for record in c2s_6008),
            "C2S 6010's four 21B senders and C2S 6008's separate 4B senders changed")
    require("鄰近候選，非回覆證據" in appendix_6009_header
            and appendix_6009_cells[1] == "`6010`（已確認 Channel enter flow）"
            and appendix_6009_cells[3] == "≥33"
            and "IDCheck `sub_6AE570`" in appendix_6009_cells[6]
            and "33B" in appendix_6009_cells[6]
            and "240B" in appendix_6009_cells[6]
            and "6008" not in appendix_6009_cells[1]
            and "S->C 6007" in appendix_6008_semantics
            and all(address in appendix_6010_semantics
                    for address in ("00623930", "00623A30", "00631E60", "006320D0"))
            and "S2C 6009" in appendix_6010_semantics,
            "Appendix B must map 6009 to confirmed 6010, not adjacent 6008, and preserve per-layer bounds")
    require("C->S PID 對照" in appendix_b_text
            and "不是 request/reply 證據" in appendix_b_text
            and "只有語義註記另列直接 sender/handler 路徑時才標示已確認關聯" in appendix_b_text,
            "Appendix B's generated PID neighbor column must not imply request/reply semantics")
    print("PASS S2C 6009: IDCheck 33B read lower bound (no length check), separate Channel/VSLobby 240B readers; 6010 is the verified Channel path, not PID-neighbor 6008")

    s2c_6883 = layout["s2c"].get("6883", [])
    require(len(s2c_6883) == 1
            and s2c_6883[0].get("min_len") == "5+v36*6"
            and any((read.get("off"), read.get("width"), read.get("dst")) == (4, 1, "v36")
                    for read in s2c_6883[0].get("reads", [])),
            f"S2C 6883 dynamic payload bound must remain 5+v36*6, got {s2c_6883}")
    appendix_6883 = next(line for line in appendix_b if line.startswith("| `6883` |"))
    require("≥`5+v36*6`" in appendix_6883
            and "`min_len=5+v36*6`" in appendix_6883
            and "min_len=0" not in appendix_6883,
            "Appendix B must show the analyzed S2C 6883 dynamic read bound instead of zero")
    s2c_6887 = layout["s2c"].get("6887", [])
    reads_6887 = {(read.get("off"), read.get("width"), read.get("dst"))
                  for read in s2c_6887[0].get("reads", [])} if len(s2c_6887) == 1 else set()
    require(len(s2c_6887) == 1
            and s2c_6887[0].get("min_len") == "2+v7*9"
            and {(0, 2, "v7"), (2, 4, "v5[0]"), (6, 1, "LOBYTE(v5[1])"),
                 (7, 4, "v5[2]")} <= reads_6887,
            f"S2C 6887 must retain its u16 count and N×9B reader bound, got {s2c_6887}")
    appendix_6887 = next(line for line in appendix_b if line.startswith("| `6887` |"))
    require("≥`2+v7*9`" in appendix_6887
            and "reader 下界" in appendix_6887
            and "不能視為完整 wire 長度" in appendix_6887,
            "Appendix B must distinguish S2C 6887's dynamic reader bound from complete wire length")
    for pid, ui_start, ui_range, handler in (("6889", 5, "5–9", "sub_767B50"),
                                            ("6891", 15, "15–19", "sub_767E10")):
        records = layout["s2c"].get(pid, [])
        reads = {(read.get("off"), read.get("width"), read.get("dst"))
                 for read in records[0].get("reads", [])} if len(records) == 1 else set()
        row = next(line for line in appendix_b if line.startswith(f"| `{pid}` |"))
        require(len(records) == 1
                and records[0].get("min_len") == "2+v17*8"
                and {(0, 2, "v17"), (2, 4, "v15[0]"), (6, 4, "v15[2]")} <= reads,
                f"S2C {pid} must retain its u16 count and N×8B reader bound, got {records}")
        require("≥`2+v17*8`" in row
                and handler in row
                and f"index {ui_start} 為起始" in row
                and ui_range in row
                and "非完整 wire 長度" in row
                and "不推定服務端狀態語義或 count 上限" in row,
                f"Appendix B S2C {pid} must document its distinct UI destination and reader bound")
    appendix_6887 = next(line for line in appendix_b if line.startswith("| `6887` |"))
    appendix_6889 = next(line for line in appendix_b if line.startswith("| `6889` |"))
    appendix_6891 = next(line for line in appendix_b if line.startswith("| `6891` |"))
    require("ActionSlot/a<id>.png" in appendix_6887
            and "ActionSlot/as<id>.png" in appendix_6889
            and "ActionSlot/as<id>.png" in appendix_6891,
            "ActionSlot owned/equipment lists must retain their distinct client icon templates")

    action_sender = BODIES[ADDR2IDX["00769B10"]]
    require(re.search(r"v9\[0\]\s*=\s*a3;\s*v9\[1\]\s*=\s*a4;\s*v10\s*=\s*v8;", action_sender)
            and "if ( a3 == 1 )" in action_sender
            and "v11 = ++v14;" in action_sender
            and "v7 = &v11;" in action_sender
            and "v7 = &v12;" in action_sender
            and "sub_C6E600(6892, v7 - v9, v9)" in action_sender
            and "v14 = a2 - 5;" in action_sender
            and "if ( *i == -1 )" in action_sender,
            "sub_769B10 6892 sender fields/selector-1 extension must match the analyzed source")
    action_event = BODIES[ADDR2IDX["00763EA0"]]
    require("sub_769B10(v52, NumBorrowedCores, v52[7414], 1)" in action_event
            and "sub_769B10(v52, v99, v98, 0)" in action_event
            and "v98 = 1;" in action_event
            and "v98 = 2;" in action_event,
            "MySkillShop equip/remove buttons must retain their 6892 sender callsites")
    appendix_6892 = next(line for line in appendix_a if line.startswith("| `6892` |"))
    require(all(term in appendix_6892 for term in
                ("selector a3/u8@0", "a4/u8@1", "action id i32@2=v8",
                 "selector==1", "v14=a2-5", "6B", "7B")),
            "Appendix A C2S 6892 must describe the verified sender field/length mapping")
    icon_owned_body = BODIES[ADDR2IDX["00768000"]]
    icon_equipment_body = BODIES[ADDR2IDX["00769080"]]
    require('"a%d.png"' in icon_owned_body and '"as%d.png"' in icon_equipment_body,
            "ActionSlot inventory/equipment icon templates must remain distinct in their client helpers")
    formula_count = 0
    for pid_s, records in layout["s2c"].items():
        formulas = sorted({record.get("min_len") for record in records
                           if isinstance(record.get("min_len"), str) and record.get("min_len")})
        if not formulas:
            continue
        row = next((line for line in appendix_b if line.startswith(f"| `{pid_s}` |")), None)
        escaped = [formula.replace("|", "\\\\|") for formula in formulas]
        require(row is not None and all(f"≥`{formula}`" in row for formula in escaped),
                f"Appendix B omits one or more symbolic S2C bounds for PID {pid_s}: {formulas}")
        formula_count += len(formulas)
    print(f"PASS S2C symbolic bounds: PID 6883 = 5+v36*6, PID 6887 = 2+v7*9, PIDs 6889/6891 = 2+v17*8; all {formula_count} formulas appear in Appendix B")
    observer_9005 = inventory["tcp_s2c"].get("9005", [])
    repeated_b35720 = [record for record in observer_9005
                       if record.get("handler") == "00B35720" and record.get("stmt") == "sub_B35720()"]
    observer_body = BODIES[ADDR2IDX["00B0B290"]]
    observer_case = re.search(r"case\s+0x232D[uU]?\s*:(.*?)(?=case\s+0x232E[uU]?\s*:)",
                              observer_body, re.S)
    require(len(repeated_b35720) == 3 and observer_case is not None
            and len(re.findall(r"\bsub_B35720\s*\(", observer_case.group(1))) == 3,
            "PID 9005 must preserve the three sub_B35720 callsites inside the single 0x232D case")
    print("PASS S2C 9005: three sub_B35720 entries are distinct timing/backoff callsites in one 0x232D case")
    layer_bindings = inventory["tcp_s2c"]
    base_routes = inventory.get("tcp_s2c_base", {})
    base_ids = {int(key) for key in base_routes if key.isdigit()}
    source_base, _ = extract_dispatcher(BODIES[ADDR2IDX["005EB290"]])
    source_base_ids = {key for key in source_base if isinstance(key, int)}
    layer_family_owners = {
        match.group(1)
        for fn in FUNCS
        if (match := re.search(
            r"virtual method of ([A-Za-z_][A-Za-z0-9_]*) \(\1: CInterfaceLayer(?:,|\))",
            fn["sig"],
        )) and match.group(1) != "CInterfaceLayer"
    }
    slot43_owners: dict[str, list[str]] = collections.defaultdict(list)
    primary_vtables_by_owner: dict[str, dict] = {}
    source_primary_rtti_vtables: list[tuple[str, dict]] = []
    for vtable in vtables:
        if vtable.get("offset") != 0:
            continue
        match = re.match(r"\.\?AV(.+?)@@", vtable.get("rtti", ""))
        if not match:
            continue
        owner = match.group(1)
        source_primary_rtti_vtables.append((owner, vtable))
        if len(vtable.get("entries", [])) <= 43:
            continue
        if not owner.startswith("CInterfaceLayer_") and owner not in layer_family_owners:
            continue
        addr = f"{int(vtable['entries'][43], 16):08X}"
        primary_vtables_by_owner[owner] = vtable
        slot43_owners[addr].append(owner)
    source_interface_factory_addr = "0059B7B0"
    source_interface_factory_body = BODIES[ADDR2IDX[source_interface_factory_addr]]
    source_interface_factory_vtable = next(
        (vtable for owner, vtable in source_primary_rtti_vtables if owner == "CGameFactoryImp"),
        None,
    )
    source_interface_factory_slots = [
        slot for slot, target in enumerate(source_interface_factory_vtable.get("entries", []))
        if int(target, 16) == int(source_interface_factory_addr, 16)
    ] if source_interface_factory_vtable else []
    source_interface_factory_vtable_slot = (
        source_interface_factory_slots[0] if len(source_interface_factory_slots) == 1 else None
    )
    source_interface_factory_case_selectors: dict[str, list[int]] = collections.defaultdict(list)
    for case_match in re.finditer(
        r"(?m)^[ \t]*case[ \t]+(\d+)[ \t]*:(.*?)(?=^[ \t]*(?:case[ \t]+\d+|default)[ \t]*:)",
        source_interface_factory_body,
        re.S,
    ):
        selector = int(case_match.group(1))
        for constructor_owner in set(re.findall(
            r"(CInterfaceLayer_[A-Za-z0-9_]+)::possible_ctor_or_dtor(?:_\d+)?",
            case_match.group(2),
        )):
            source_interface_factory_case_selectors[constructor_owner].append(selector)
    base_xref_indices = xrefs["callers"].get(str(ADDR2IDX["005EB290"]), [])
    require(len(base_xref_indices) == len(set(base_xref_indices)),
            "duplicate direct xref caller indices for sub_5EB290")
    source_base_callers: list[dict] = []
    unmapped_base_direct_xrefs: list[dict] = []
    for caller_idx in base_xref_indices:
        caller_addr = FUNCS[caller_idx]["addr"]
        owners = slot43_owners.get(caller_addr, [])
        body = BODIES[caller_idx]
        call = re.search(r"\bsub_5EB290\s*\(", body)
        if not call or not owners:
            reasons = []
            if not call:
                reasons.append("xref caller has no matching direct call expression in decompiled body")
            if not owners:
                reasons.append("caller is not a primary CInterfaceLayer_* vtable slot[43] target")
            unmapped_base_direct_xrefs.append({
                "dispatcher": caller_addr,
                "reason": "; ".join(reasons),
            })
            continue
        first_control = re.search(r"\b(?:if|switch|for|while)\s*\(", body)
        local_dispatch, _ = extract_dispatcher(body)
        for owner in owners:
            source_base_callers.append({
                "owner": owner,
                "dispatcher": caller_addr,
                "vtable_slot": 43,
                "base_call_before_first_control_flow": first_control is None or call.start() < first_control.start(),
                "local_dispatch_pid_count": sum(isinstance(pid, int) for pid in local_dispatch),
            })
    source_base_callers.sort(key=lambda caller: (caller["owner"], caller["dispatcher"]))
    confirmed_base_call_addrs = {caller["dispatcher"] for caller in source_base_callers}
    source_call_graph_depth = {ADDR2IDX["005EB290"]: 0}
    source_call_graph_queue = collections.deque([ADDR2IDX["005EB290"]])
    while source_call_graph_queue:
        callee_idx = source_call_graph_queue.popleft()
        for caller_idx in xrefs["callers"].get(str(callee_idx), []):
            if caller_idx not in source_call_graph_depth:
                source_call_graph_depth[caller_idx] = source_call_graph_depth[callee_idx] + 1
                source_call_graph_queue.append(caller_idx)
    for owners in slot43_owners.values():
        owners.sort()
    source_slot43_entries = []
    source_slot43_runtime_vtable_dispatches = []
    for dispatcher, owners in slot43_owners.items():
        target_idx = ADDR2IDX.get(dispatcher)
        target_body = BODIES[target_idx] if target_idx is not None else ""
        target_signature = FUNCS[target_idx]["sig"] if target_idx is not None else ""
        direct_base_call = bool(re.search(r"\bsub_5EB290\s*\(", target_body))
        local_dispatch, _ = extract_dispatcher(target_body) if target_body else ({}, [])
        local_pid_count = sum(isinstance(pid, int) for pid in local_dispatch)
        body_without_comments = re.sub(r"//[^\n]*", "", target_body)
        body_start = body_without_comments.find("{")
        body_end = body_without_comments.rfind("}")
        body_content = (
            body_without_comments[body_start + 1:body_end].strip()
            if body_start >= 0 and body_end > body_start else ""
        )
        if target_idx is None:
            body_classification = "target_body_unavailable"
        elif direct_base_call:
            body_classification = "direct_base_call"
        elif body_content == ";":
            body_classification = "empty_body"
        elif local_pid_count:
            body_classification = "local_pid_dispatch_without_direct_base_call"
        elif re.fullmatch(r"return\s+a1\s*;", body_content):
            body_classification = "returns_first_argument"
        else:
            body_classification = "other_body_without_direct_base_call"
        method_owners = list(dict.fromkeys(re.findall(
            r"virtual method of ([A-Za-z_][A-Za-z0-9_]*)\s*\(", target_signature
        )))
        for owner in owners:
            runtime_vtable_dispatches = []
            owner_vtable = primary_vtables_by_owner.get(owner)
            for pid, actions in local_dispatch.items():
                if not isinstance(pid, int):
                    continue
                for action in actions:
                    for call in action["calls"]:
                        if not call.startswith("vtable["):
                            continue
                        slot = int(call[7:-1])
                        candidate_target = (
                            int(owner_vtable["entries"][slot], 16)
                            if owner_vtable and slot < len(owner_vtable["entries"]) else None
                        )
                        candidate_addr = f"{candidate_target:08X}" if candidate_target is not None else None
                        candidate_idx = ADDR2IDX.get(candidate_addr) if candidate_addr else None
                        candidate_signature = FUNCS[candidate_idx]["sig"] if candidate_idx is not None else ""
                        candidate_method_owners = list(dict.fromkeys(re.findall(
                            r"virtual method of ([A-Za-z_][A-Za-z0-9_]*)\s*\(", candidate_signature
                        )))
                        owner_factory_selectors = sorted(set(source_interface_factory_case_selectors.get(owner, [])))
                        owner_factory_selector = (
                            owner_factory_selectors[0] if len(owner_factory_selectors) == 1 else None
                        )
                        owner_primary_dispatcher = int(owner_vtable["entries"][43], 16)
                        primary_rtti_dispatcher_match_owners = []
                        primary_rtti_slot_target_match_owners = []
                        primary_rtti_route_pair_match_owners = []
                        for primary_owner, primary_vtable in source_primary_rtti_vtables:
                            entries = primary_vtable.get("entries", [])
                            if len(entries) > 43 and int(entries[43], 16) == owner_primary_dispatcher:
                                primary_rtti_dispatcher_match_owners.append(primary_owner)
                            if candidate_target is not None and len(entries) > slot \
                                    and int(entries[slot], 16) == candidate_target:
                                primary_rtti_slot_target_match_owners.append(primary_owner)
                            if candidate_target is not None and len(entries) > max(43, slot) \
                                    and int(entries[43], 16) == owner_primary_dispatcher \
                                    and int(entries[slot], 16) == candidate_target:
                                primary_rtti_route_pair_match_owners.append(primary_owner)
                        primary_rtti_dispatcher_match_owners.sort()
                        primary_rtti_slot_target_match_owners.sort()
                        primary_rtti_route_pair_match_owners.sort()
                        receiver_binding = vtable_receiver_binding(action.get("stmt", ""), slot)
                        route = {
                            "pid": pid,
                            "slot": slot,
                            "byte_offset": slot * 4,
                            "owner_factory_method": source_interface_factory_addr,
                            "owner_factory_vtable_slot": source_interface_factory_vtable_slot,
                            "owner_factory_case_selector": owner_factory_selector,
                            "owner_factory_case_selector_count": len(owner_factory_selectors),
                            "primary_rtti_dispatcher_match_owners": primary_rtti_dispatcher_match_owners,
                            "primary_rtti_slot_target_match_owners": primary_rtti_slot_target_match_owners,
                            "primary_rtti_route_pair_match_owners": primary_rtti_route_pair_match_owners,
                            "primary_rtti_route_pair_match_count": len(primary_rtti_route_pair_match_owners),
                            **receiver_binding,
                            "primary_rtti_vtable_target": candidate_addr,
                            "primary_rtti_vtable_target_body_status": (
                                "decompiled" if candidate_idx is not None else "not_found"
                            ),
                            "primary_rtti_vtable_target_pyclassinformer_method_owners": candidate_method_owners,
                            "primary_rtti_vtable_target_direct_call_graph_min_edges_to_base": (
                                source_call_graph_depth.get(candidate_idx) if candidate_idx is not None else None
                            ),
                            "target_resolution": (
                                "owner_primary_rtti_candidate_known; runtime class/override not proven"
                                if candidate_target else "owner_primary_rtti_candidate_unavailable"
                            ),
                        }
                        if route not in runtime_vtable_dispatches:
                            runtime_vtable_dispatches.append(route)
                            source_slot43_runtime_vtable_dispatches.append({
                                "owner": owner,
                                "dispatcher": dispatcher,
                                **route,
                            })
            runtime_vtable_dispatches.sort(key=lambda item: (item["pid"], item["slot"]))
            source_slot43_entries.append({
                "owner": owner,
                "dispatcher": dispatcher,
                "base_direct_xref_evidence": (
                    "confirmed" if dispatcher in confirmed_base_call_addrs else "not_found"
                ),
                "base_call_graph_min_direct_xref_edges": source_call_graph_depth.get(target_idx),
                "slot43_target_body_status": "decompiled" if target_idx is not None else "not_found",
                "slot43_body_classification": body_classification,
                "slot43_target_vtable_owners": owners,
                "slot43_target_pyclassinformer_method_owners": method_owners,
                "slot43_local_dispatch_pid_count": local_pid_count,
                "slot43_runtime_vtable_dispatches": runtime_vtable_dispatches,
            })
    source_slot43_entries.sort(key=lambda entry: (entry["owner"], entry["dispatcher"]))
    source_slot43_runtime_vtable_dispatches.sort(
        key=lambda item: (item["owner"], item["pid"], item["slot"], item["dispatcher"])
    )
    source_slot43_entry_classifications = collections.Counter(
        entry["slot43_body_classification"] for entry in source_slot43_entries
    )
    source_slot43_unique_target_entries = {}
    for entry in source_slot43_entries:
        source_slot43_unique_target_entries.setdefault(entry["dispatcher"], entry)
    source_slot43_unique_classifications = collections.Counter(
        entry["slot43_body_classification"]
        for entry in source_slot43_unique_target_entries.values()
    )
    source_slot43_shared_target_vtable_owner_groups = [
        {"dispatcher": dispatcher, "vtable_owners": owners}
        for dispatcher, owners in sorted(slot43_owners.items())
        if len(owners) > 1
    ]
    source_slot43_target_analysis = {
        "target_entry_count": len(source_slot43_entries),
        "unique_target_function_count": len(source_slot43_unique_target_entries),
        "shared_target_function_count": len(source_slot43_shared_target_vtable_owner_groups),
        "shared_target_extra_class_entry_count": sum(
            len(group["vtable_owners"]) - 1
            for group in source_slot43_shared_target_vtable_owner_groups
        ),
        "shared_target_vtable_owner_groups": source_slot43_shared_target_vtable_owner_groups,
        "decompiled_target_body_count": sum(
            entry["slot43_target_body_status"] == "decompiled"
            for entry in source_slot43_unique_target_entries.values()
        ),
        "unavailable_target_body_count": sum(
            entry["slot43_target_body_status"] != "decompiled"
            for entry in source_slot43_unique_target_entries.values()
        ),
        "target_entry_body_classification_counts": dict(sorted(source_slot43_entry_classifications.items())),
        "unique_target_body_classification_counts": dict(sorted(source_slot43_unique_classifications.items())),
        "runtime_vtable_dispatch_function_count": len({
            item["dispatcher"] for item in source_slot43_runtime_vtable_dispatches
        }),
        "runtime_vtable_dispatch_route_count": len(source_slot43_runtime_vtable_dispatches),
        "runtime_vtable_slots": sorted({
            item["slot"] for item in source_slot43_runtime_vtable_dispatches
        }),
        "runtime_vtable_primary_rtti_candidate_count": sum(
            item["primary_rtti_vtable_target"] is not None
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_primary_rtti_candidate_body_count": sum(
            item["primary_rtti_vtable_target_body_status"] == "decompiled"
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_primary_rtti_unique_candidate_count": len({
            item["primary_rtti_vtable_target"] for item in source_slot43_runtime_vtable_dispatches
            if item["primary_rtti_vtable_target"] is not None
        }),
        "runtime_vtable_receiver_binding_verified_count": sum(
            item["primary_rtti_candidate_receiver_binding_status"]
            == "vptr lookup and explicit receiver argument both use this"
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_owner_factory_method": source_interface_factory_addr,
        "runtime_vtable_owner_factory_vtable_slot": source_interface_factory_vtable_slot,
        "runtime_vtable_owner_factory_case_route_count": sum(
            item["owner_factory_case_selector"] is not None
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_owner_factory_case_owner_count": len({
            item["owner"] for item in source_slot43_runtime_vtable_dispatches
            if item["owner_factory_case_selector"] is not None
        }),
        "runtime_vtable_owner_factory_cases": [
            {"owner": owner, "selector": selectors[0]}
            for owner in sorted({item["owner"] for item in source_slot43_runtime_vtable_dispatches})
            for selectors in [sorted(set(source_interface_factory_case_selectors.get(owner, [])))]
            if len(selectors) == 1
        ],
        "runtime_vtable_primary_rtti_dispatcher_unique_count": sum(
            item["primary_rtti_dispatcher_match_owners"] == [item["owner"]]
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_primary_rtti_slot_target_unique_count": sum(
            item["primary_rtti_slot_target_match_owners"] == [item["owner"]]
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_primary_rtti_route_pair_unique_count": sum(
            item["primary_rtti_route_pair_match_owners"] == [item["owner"]]
            and item["primary_rtti_route_pair_match_count"] == 1
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_candidate_direct_call_graph_reaches_base_count": sum(
            item["primary_rtti_vtable_target_direct_call_graph_min_edges_to_base"] is not None
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_target_resolution": "owner primary RTTI candidates recorded; runtime class/override and downstream indirect calls remain unresolved",
        "runtime_vtable_dispatches": source_slot43_runtime_vtable_dispatches,
    }
    source_slot43_call_graph_depths = [
        entry["base_call_graph_min_direct_xref_edges"]
        for entry in source_slot43_entries
        if entry["base_call_graph_min_direct_xref_edges"] is not None
    ]
    source_base_call_graph = {
        "edge_scope": "transitive closure of xrefs.json direct-call edges only",
        "target_dispatcher": "005EB290",
        "slot43_entry_count": len(source_slot43_entries),
        "reachable_slot43_entry_count": len(source_slot43_call_graph_depths),
        "immediate_direct_caller_entry_count": sum(
            depth == 1 for depth in source_slot43_call_graph_depths
        ),
        "transitive_only_entry_count": sum(
            depth > 1 for depth in source_slot43_call_graph_depths
        ),
        "max_shortest_path_edges": max(source_slot43_call_graph_depths, default=0),
        "indirect_or_vtable_edges_included": False,
    }
    source_base_slot43_scope = {
        "rtti_vtable_offset": 0,
        "owner_prefix": "CInterfaceLayer_",
        "pyclassinformer_direct_base_additions": sorted({
            owner for owners in slot43_owners.values() for owner in owners
            if not owner.startswith("CInterfaceLayer_")
        }),
        "vtable_slot": 43,
        "primary_derived_class_count": len(source_slot43_entries),
        "raw_direct_xref_function_count": len(base_xref_indices),
        "confirmed_direct_caller_class_count": sum(
            entry["base_direct_xref_evidence"] == "confirmed" for entry in source_slot43_entries
        ),
        "not_confirmed_by_direct_xref_class_count": sum(
            entry["base_direct_xref_evidence"] == "not_found" for entry in source_slot43_entries
        ),
        "unmapped_direct_xref_callers": unmapped_base_direct_xrefs,
        "target_analysis": source_slot43_target_analysis,
        "entries": source_slot43_entries,
    }
    require(len(base_xref_indices) == len(source_base_callers) == 25
            and all(caller["base_call_before_first_control_flow"] for caller in source_base_callers)
            and sum(caller["local_dispatch_pid_count"] == 0 for caller in source_base_callers) == 3,
            f"unexpected RTTI-backed direct base callers: {source_base_callers}")
    popup_select_entry = next(
        (entry for entry in source_slot43_entries if entry["owner"] == "CInterfacePopupSelect"),
        None,
    )
    popup_select_body = BODIES[ADDR2IDX["00890DC0"]]
    slot43_target_analysis = source_base_slot43_scope["target_analysis"]
    expected_slot43_entry_classifications = {
        "direct_base_call": 25,
        "empty_body": 71,
        "local_pid_dispatch_without_direct_base_call": 12,
        "returns_first_argument": 4,
    }
    expected_slot43_unique_classifications = {
        "direct_base_call": 25,
        "empty_body": 66,
        "local_pid_dispatch_without_direct_base_call": 12,
        "returns_first_argument": 4,
    }
    expected_factory_cases = [
        {"owner": "CInterfaceLayer_Channel", "selector": 1},
        {"owner": "CInterfaceLayer_ClubLobby", "selector": 57},
        {"owner": "CInterfaceLayer_IDCheck", "selector": 42},
        {"owner": "CInterfaceLayer_Lobby", "selector": 2},
        {"owner": "CInterfaceLayer_Login", "selector": 0},
        {"owner": "CInterfaceLayer_MyClub", "selector": 44},
        {"owner": "CInterfaceLayer_MySkillShop", "selector": 27},
        {"owner": "CInterfaceLayer_Room", "selector": 3},
        {"owner": "CInterfaceLayer_SkillShop", "selector": 20},
        {"owner": "CInterfaceLayer_Tournament", "selector": 76},
        {"owner": "CInterfaceLayer_VSLobby", "selector": 62},
    ]
    require(len(source_slot43_entries) == 112
            and source_base_slot43_scope["pyclassinformer_direct_base_additions"] == ["CInterfacePopupSelect"]
            and popup_select_entry is not None
            and all(popup_select_entry.get(key) == value for key, value in {
                "dispatcher": "00890DC0",
                "base_direct_xref_evidence": "not_found",
                "base_call_graph_min_direct_xref_edges": None,
                "slot43_target_body_status": "decompiled",
                "slot43_body_classification": "empty_body",
                "slot43_local_dispatch_pid_count": 0,
            }.items())
            and not re.search(r"\bsub_5EB290\s*\(", popup_select_body)
            and source_base_slot43_scope["confirmed_direct_caller_class_count"] == 25
            and source_base_slot43_scope["not_confirmed_by_direct_xref_class_count"] == 87
            and slot43_target_analysis["target_entry_count"] == 112
            and slot43_target_analysis["unique_target_function_count"] == 107
            and slot43_target_analysis["shared_target_function_count"] == 4
            and slot43_target_analysis["shared_target_extra_class_entry_count"] == 5
            and slot43_target_analysis["decompiled_target_body_count"] == 107
            and slot43_target_analysis["unavailable_target_body_count"] == 0
            and slot43_target_analysis["target_entry_body_classification_counts"] == expected_slot43_entry_classifications
            and slot43_target_analysis["unique_target_body_classification_counts"] == expected_slot43_unique_classifications
            and slot43_target_analysis["runtime_vtable_dispatch_function_count"] == 11
            and slot43_target_analysis["runtime_vtable_dispatch_route_count"] == 20
            and slot43_target_analysis["runtime_vtable_slots"] == [44, 45, 48, 49, 56, 57]
            and slot43_target_analysis["runtime_vtable_primary_rtti_candidate_count"] == 20
            and slot43_target_analysis["runtime_vtable_primary_rtti_candidate_body_count"] == 20
            and slot43_target_analysis["runtime_vtable_primary_rtti_unique_candidate_count"] == 20
            and slot43_target_analysis["runtime_vtable_receiver_binding_verified_count"] == 20
            and slot43_target_analysis["runtime_vtable_owner_factory_method"] == "0059B7B0"
            and slot43_target_analysis["runtime_vtable_owner_factory_vtable_slot"] == 7
            and slot43_target_analysis["runtime_vtable_owner_factory_case_route_count"] == 20
            and slot43_target_analysis["runtime_vtable_owner_factory_case_owner_count"] == 11
            and slot43_target_analysis["runtime_vtable_owner_factory_cases"] == expected_factory_cases
            and slot43_target_analysis["runtime_vtable_primary_rtti_dispatcher_unique_count"] == 20
            and slot43_target_analysis["runtime_vtable_primary_rtti_slot_target_unique_count"] == 20
            and slot43_target_analysis["runtime_vtable_primary_rtti_route_pair_unique_count"] == 20
            and slot43_target_analysis["runtime_vtable_candidate_direct_call_graph_reaches_base_count"] == 0
            and slot43_target_analysis["runtime_vtable_target_resolution"] == "owner primary RTTI candidates recorded; runtime class/override and downstream indirect calls remain unresolved"
            and all(entry["slot43_target_body_status"] == "decompiled"
                    and entry["owner"] in entry["slot43_target_vtable_owners"]
                    and entry["owner"] in entry["slot43_target_pyclassinformer_method_owners"]
                    and entry["slot43_target_vtable_owners"] == entry["slot43_target_pyclassinformer_method_owners"]
                    for entry in source_slot43_entries)
            and all(
                (entry["slot43_body_classification"] == "direct_base_call")
                == (entry["base_direct_xref_evidence"] == "confirmed")
                for entry in source_slot43_entries
            )
            and all(
                route["target_resolution"] == "owner_primary_rtti_candidate_known; runtime class/override not proven"
                and route["owner_factory_method"] == "0059B7B0"
                and route["owner_factory_vtable_slot"] == 7
                and route["owner_factory_case_selector"] == next(
                    item["selector"] for item in expected_factory_cases if item["owner"] == route["owner"]
                )
                and route["owner_factory_case_selector_count"] == 1
                and route["primary_rtti_dispatcher_match_owners"] == [route["owner"]]
                and route["primary_rtti_slot_target_match_owners"] == [route["owner"]]
                and route["primary_rtti_route_pair_match_owners"] == [route["owner"]]
                and route["primary_rtti_route_pair_match_count"] == 1
                and route["slot"] in slot43_target_analysis["runtime_vtable_slots"]
                and route["primary_rtti_vtable_target"] is not None
                and route["primary_rtti_vtable_target_body_status"] == "decompiled"
                and route["primary_rtti_candidate_receiver_argument"] == "this"
                and route["primary_rtti_candidate_vptr_base"] == "this"
                and route["primary_rtti_candidate_receiver_binding_status"] == "vptr lookup and explicit receiver argument both use this"
                and route["owner"] in route["primary_rtti_vtable_target_pyclassinformer_method_owners"]
                and route["primary_rtti_vtable_target_direct_call_graph_min_edges_to_base"] is None
                for route in slot43_target_analysis["runtime_vtable_dispatches"]
            )
            and source_base_call_graph["slot43_entry_count"] == 112
            and source_base_call_graph["reachable_slot43_entry_count"] == 25
            and source_base_call_graph["immediate_direct_caller_entry_count"] == 25
            and source_base_call_graph["transitive_only_entry_count"] == 0
            and source_base_call_graph["max_shortest_path_edges"] == 1
            and source_base_call_graph["edge_scope"] == "transitive closure of xrefs.json direct-call edges only"
            and source_base_call_graph["indirect_or_vtable_edges_included"] is False
            and all(
                entry["base_direct_xref_evidence"] == "confirmed"
                and entry["base_call_graph_min_direct_xref_edges"] == 1
                for entry in source_slot43_entries
                if entry["base_call_graph_min_direct_xref_edges"] is not None
            )
            and not unmapped_base_direct_xrefs,
            f"unexpected primary RTTI slot[43] target/base-call coverage: {source_base_slot43_scope}; "
            f"direct-call graph: {source_base_call_graph}")
    forwarder_body = BODIES[ADDR2IDX["005EB9C0"]]
    gate_body = BODIES[ADDR2IDX["005F7F20"]]
    fallback_body = BODIES[ADDR2IDX["008A9360"]]
    gate_pattern = re.compile(
        r"if\s*\(\s*sub_5F7F20\(\(unsigned __int8 \*\)v8\)\s*!=\s*0\s*\)"
    )
    special_pattern = re.compile(r"else if\s*\(\s*a2\s*==\s*8370\s*\)")
    slot_call_pattern = re.compile(
        r"\*\(_DWORD \*\)v8\s*\+\s*172\)\)\(v8,\s*a2,\s*a3,\s*a4\)"
    )
    fallback_pattern = re.compile(
        r"sub_8A9360\(\(unsigned __int8 \*\)v8,\s*a2,\s*a3,\s*a4\)"
    )
    gate_match = gate_pattern.search(forwarder_body)
    special_match = special_pattern.search(forwarder_body)
    slot_matches = list(slot_call_pattern.finditer(forwarder_body))
    fallback_match = fallback_pattern.search(forwarder_body)
    gate_field_match = re.search(r"return\s+\*\(this\s*\+\s*148\)\s*;", gate_body)
    source_forwarder_pids = {
        pid for pid, actions in source_base.items()
        if isinstance(pid, int)
        and any("SUB_5EB9C0" in action.get("calls", []) for action in actions)
    }
    fallback_global_gate_match = re.search(
        r"if\s*\(\s*\*\(_DWORD \*\)\(sub_603770\(\)\s*\+\s*4\)\s*!=\s*0\s*\)",
        fallback_body,
    )
    source_fallback_dispatch, _ = extract_dispatcher(fallback_body)
    source_fallback_pid_cases = sorted(
        pid for pid in source_fallback_dispatch if isinstance(pid, int)
    )
    source_fallback_vtable_dispatches = sorted(
        [
            {
                "pid": pid,
                "slot": int(call[7:-1]),
                "byte_offset": int(call[7:-1]) * 4,
            }
            for pid, actions in source_fallback_dispatch.items() if isinstance(pid, int)
            for action in actions for call in action["calls"] if call.startswith("vtable[")
        ],
        key=lambda item: (item["pid"], item["slot"]),
    )
    require(gate_match and special_match and len(slot_matches) == 2 and fallback_match
            and gate_field_match and fallback_global_gate_match
            and gate_match.start() < slot_matches[0].start() < special_match.start()
            < slot_matches[1].start() < fallback_match.start()
            and 8370 in source_forwarder_pids
            and len(source_fallback_pid_cases) == 11
            and set(source_fallback_pid_cases) <= source_forwarder_pids
            and source_fallback_vtable_dispatches == [
                {"pid": 8372, "slot": 57, "byte_offset": 228}
            ],
            "sub_5EB9C0 conditional handoff or sub_8A9360 gated fallback structure changed")
    source_base_forwarder_meta = {
        "dispatcher": "005EB9C0",
        "dispatch_gate": {
            "function": "005F7F20",
            "object_field_offset_bytes": 148,
            "required_value": "nonzero",
        },
        "dynamic_vtable_dispatch": {
            "slot": 43,
            "byte_offset": 172,
            "condition": "dispatch gate nonzero, or PID 8370 after special setup",
            "special_case_pid": 8370,
        },
        "fallback": {
            "handler": "008A9360",
            "condition": "dispatch gate zero and PID is not 8370",
            "global_gate": {
                "function": "00603770",
                "object_field_offset_bytes": 4,
                "required_value": "nonzero",
            },
            "pid_cases": source_fallback_pid_cases,
            "runtime_vtable_dispatches": source_fallback_vtable_dispatches,
        },
        "runtime_target_resolved": False,
    }
    require(inventory.get("tcp_s2c_base_forwarder_meta") == source_base_forwarder_meta,
            "inventory sub_5EB9C0 runtime handoff metadata differs from decompiled source")
    require(inventory.get("tcp_s2c_base_callers") == source_base_callers,
            "inventory direct base callers do not match decompiled xrefs and RTTI slot[43]")
    require(inventory.get("tcp_s2c_base_slot43_scope") == source_base_slot43_scope,
            "inventory RTTI slot[43] scope does not match xref caller evidence")
    require(inventory.get("tcp_s2c_base_call_graph") == source_base_call_graph,
            "inventory direct-call xref closure does not match source graph traversal")
    require(len(layer_bindings) == 501, f"expected 501 layer/global S2C PIDs, got {len(layer_bindings)}")
    require(sum(len(bindings) for bindings in layer_bindings.values()) == 1242,
            "layer/global S2C binding count changed")
    require(base_ids == source_base_ids and len(base_ids) == 69,
            f"base dispatcher inventory does not match source: {sorted(base_ids ^ source_base_ids)}")
    base_actions = sum(len(actions) for actions in base_routes.values())
    require(base_actions == 70, f"expected 70 base dispatch action records, got {base_actions}")
    base_overlap = base_ids & s2c_pids
    base_only = base_ids - s2c_pids
    union_ids = base_ids | s2c_pids
    base_meta = inventory.get("tcp_s2c_base_meta", {})
    require((len(base_overlap), len(base_only), len(union_ids)) == (47, 22, 523),
            "base/layer S2C overlap, base-only, or union PID counts changed")
    require(base_meta.get("pid_count") == 69 and base_meta.get("action_count") == 70
            and base_meta.get("forwarder_pid_count") == 31
            and base_meta.get("named_or_virtual_pid_count") == 38
            and base_meta.get("layer_overlap_pid_count") == 47
            and base_meta.get("base_only_pid_count") == 22
            and base_meta.get("union_pid_count") == 523,
            f"base dispatcher metadata mismatch: {base_meta}")
    require(set(base_meta.get("base_only_pids", [])) == base_only,
            "base-only PID metadata list differs from the independent scopes")
    reported_forwarder_pids = {
        int(pid) for pid, actions in base_routes.items()
        if any(call.get("handler") == "005EB9C0"
               for route in actions for call in route.get("calls", []))
    }
    require(source_forwarder_pids == reported_forwarder_pids
            and len(source_forwarder_pids) == 31 and 8370 in source_forwarder_pids,
            "base forwarder PID set does not match the source/helper special case")
    require(all(
        route.get("owner") == "CInterfaceLayer_base"
        and route.get("dispatcher") == "005EB290"
        and route.get("scope") == "base-only; not a per-layer binding"
        for actions in base_routes.values() for route in actions
    ), "a base route lost its isolated owner/scope marker")
    require(all(
        call.get("handler") is None and call.get("base_vtable_handler")
        for actions in base_routes.values() for route in actions for call in route.get("calls", [])
        if str(call.get("via", "")).startswith("vtable[")
    ), "runtime virtual targets must not be flattened to the CInterfaceLayer default slot")
    require(set(layout.get("s2c_base", {})) == {str(pid) for pid in base_ids}
            and layout.get("s2c_base_meta") == base_meta
            and layout.get("s2c_base_callers") == source_base_callers
            and layout.get("s2c_base_slot43_scope") == source_base_slot43_scope
            and layout.get("s2c_base_call_graph") == source_base_call_graph
            and layout.get("s2c_base_forwarder_meta") == source_base_forwarder_meta,
            "TCP layout report omitted or changed the independent base dispatcher/caller scope")

    base_heading = next(
        i for i, line in enumerate(appendix_b)
        if line.startswith("## Base routine 補充分派：`CInterfaceLayer::sub_5EB290`")
    )
    base_note = "\n".join(appendix_b[base_heading:])
    require("不代表每個 layer 都會呼叫" in base_note,
            "Appendix B must explicitly avoid implying base dispatch is called by every layer")
    require("runtime handoff 有條件" in base_note and "vtable[43]" in base_note
            and "8370" in base_note and "008A9360" in base_note
            and "00603770()+4" in base_note and "11 個 PID case" in base_note
            and "8372" in base_note and "vtable[57] (+228)" in base_note
            and "runtime class／最終 reader 仍未解析" in base_note,
            "Appendix B must preserve conditional forwarding, the gated fallback, and unresolved runtime targets")
    require(f"共掃描 **{len(source_slot43_entries)} 個 primary RTTI slot[43] entries**" in base_note
            and "CInterfacePopupSelect" in base_note
            and f"另 **{source_base_slot43_scope['not_confirmed_by_direct_xref_class_count']} 個**未由 direct xref 證實" in base_note
            and f"direct-call xref closure 到達 **{source_base_call_graph['reachable_slot43_entry_count']}/{source_base_call_graph['slot43_entry_count']}**" in base_note
            and f"transitive-only 為 **{source_base_call_graph['transitive_only_entry_count']}**" in base_note
            and "vtable／function-pointer edges 不在圖內" in base_note
            and "`s2c_base_slot43_scope`" in base_note,
            "Appendix B must separate direct-xref-confirmed classes from the unconfirmed slot[43] scope")
    runtime_route_heading = next(
        i for i, line in enumerate(appendix_b[base_heading:], base_heading)
        if line.startswith("### Slot[43] target bodies 的 runtime vtable routes")
    )
    doc_runtime_routes: list[tuple] = []
    for line in appendix_b[runtime_route_heading + 1:]:
        if line.startswith("| 已確認直接呼叫 base 的 derived layer |"):
            break
        if not line.startswith("|"):
            continue
        cells = markdown_cells(line)
        if len(cells) != 13 or not cells[0].startswith("`CInterfaceLayer_"):
            continue
        factory_case_match = re.fullmatch(r"`case (\d+)`", cells[1])
        pid_match = re.match(r"`(\d+)`", cells[3])
        slot_match = re.search(r"vtable\[(\d+)\]", cells[4])
        offset_match = re.search(r"\+(\d+)", cells[5])
        candidate_match = re.search(r"0x([0-9A-Fa-f]{8})", cells[7])
        pair_match = re.fullmatch(r"(\d+): (.+)", cells[11])
        graph_depth = None if cells[10] == "not found" else int(cells[10])
        require(factory_case_match is not None and pid_match is not None
                and slot_match is not None and offset_match is not None
                and candidate_match is not None and pair_match is not None
                and cells[6] == "vptr base: this; call arg: this"
                and cells[8] == "decompiled",
                f"malformed Appendix B owner-vtable candidate row: {line}")
        doc_runtime_routes.append((
            cells[0].strip("`"),
            int(factory_case_match.group(1)),
            cells[2].strip("`").removeprefix("0x").upper(),
            int(pid_match.group(1)),
            int(slot_match.group(1)),
            int(offset_match.group(1)),
            candidate_match.group(1).upper(),
            cells[8],
            cells[9],
            graph_depth,
            int(pair_match.group(1)),
            pair_match.group(2).split(", "),
            cells[12].strip("`"),
        ))
    expected_doc_runtime_routes = [
        (route["owner"], route["owner_factory_case_selector"], route["dispatcher"], route["pid"],
         route["slot"], route["byte_offset"], route["primary_rtti_vtable_target"],
         route["primary_rtti_vtable_target_body_status"],
         ", ".join(route["primary_rtti_vtable_target_pyclassinformer_method_owners"]) or "—",
         route["primary_rtti_vtable_target_direct_call_graph_min_edges_to_base"],
         route["primary_rtti_route_pair_match_count"],
         route["primary_rtti_route_pair_match_owners"],
         route["target_resolution"])
        for route in slot43_target_analysis["runtime_vtable_dispatches"]
    ]
    require(doc_runtime_routes == expected_doc_runtime_routes
            and len(doc_runtime_routes) == 20,
            "Appendix B factory-selector/owner-primary-RTTI route table differs from source evidence")
    caller_table_heading = next(
        i for i, line in enumerate(appendix_b[base_heading:], base_heading)
        if line.startswith("| 已確認直接呼叫 base 的 derived layer |")
    )
    doc_callers: list[tuple[str, str, int, str]] = []
    for line in appendix_b[caller_table_heading + 1:]:
        if not line.startswith("|"):
            if doc_callers:
                break
            continue
        cells = markdown_cells(line)
        if len(cells) != 4 or not cells[0].startswith("`CInterfaceLayer_"):
            if doc_callers:
                break
            continue
        doc_callers.append((
            cells[0].strip("`"),
            cells[1].strip("`").removeprefix("0x").upper(),
            int(cells[2]),
            cells[3],
        ))
    expected_doc_callers = [
        (caller["owner"], caller["dispatcher"], caller["local_dispatch_pid_count"],
         "entry（第一個控制流程前）")
        for caller in source_base_callers
    ]
    require(doc_callers == expected_doc_callers,
            "Appendix B confirmed base-caller table differs from xref/RTTI slot[43] evidence")
    require(f"已確認的 **{len(source_base_callers)} 個 slot[43] target functions**" in base_note
            and f"{slot43_target_analysis['unique_target_function_count']} 個 slot[43] target functions 均有反編譯本文" in base_note
            and f"{slot43_target_analysis['shared_target_function_count']} 個 target addresses 被多個 RTTI vtable 共用" in base_note
            and f"{slot43_target_analysis['shared_target_extra_class_entry_count']} 個額外 class entries，不是獨立 target functions" in base_note
            and f"{slot43_target_analysis['target_entry_body_classification_counts']['empty_body']} 個本文僅 `;`" in base_note
            and f"{slot43_target_analysis['unique_target_body_classification_counts']['empty_body']} 個 unique target" in base_note
            and f"{slot43_target_analysis['target_entry_body_classification_counts']['local_pid_dispatch_without_direct_base_call']} 個有本地 PID cases 但無 direct base call" in base_note
            and f"{slot43_target_analysis['target_entry_body_classification_counts']['returns_first_argument']} 個僅回傳第一個參數" in base_note
            and f"{slot43_target_analysis['runtime_vtable_dispatch_function_count']} 個 target body 有 {slot43_target_analysis['runtime_vtable_dispatch_route_count']} 個 PID-specific runtime vtable routes" in base_note
            and f"{slot43_target_analysis['runtime_vtable_receiver_binding_verified_count']} 筆反編譯 call expression 均以 handler `this` 讀取 vptr 並作為 receiver" in base_note
            and f"{slot43_target_analysis['runtime_vtable_primary_rtti_candidate_count']} 筆可由各 owner 的 primary RTTI vtable 對照到 {slot43_target_analysis['runtime_vtable_primary_rtti_unique_candidate_count']} 個 unique slot candidate" in base_note
            and f"{slot43_target_analysis['runtime_vtable_primary_rtti_candidate_body_count']} 筆有反編譯本文" in base_note
            and f"{slot43_target_analysis['runtime_vtable_owner_factory_case_route_count']}/{slot43_target_analysis['runtime_vtable_dispatch_route_count']} 筆 route 可對上 `CGameFactoryImp::sub_59B7B0` vtable[7]" in base_note
            and f"{slot43_target_analysis['runtime_vtable_primary_rtti_route_pair_unique_count']}/{slot43_target_analysis['runtime_vtable_dispatch_route_count']} 個 (slot[43] dispatcher, inner slot target) pair" in base_note
            and "不連結 factory selector 呼叫值" in base_note
            and "class-specific 靜態候選" in base_note
            and "不證明執行時 receiver 的動態型別/override" in base_note,
            "Appendix B omits source-derived slot[43] body classifications/runtime routes")
    packet_families_text = "\n".join(packet_families)
    readme_text = "\n".join(readme)
    require("72 個 layer/global S->C PID 分類" in packet_families_text
            and "72 個 layer/global S->C 無直接讀取分類" in readme_text
            and "112 個 entry 對應 **107 個 unique target**" in packet_families_text
            and "4 個 target addresses 被多個 RTTI vtable 共用" in packet_families_text
            and "20 個 PID-specific runtime vtable routes" in packet_families_text
            and "20 筆反編譯 call expression 均從 handler `this` 取 vptr" in packet_families_text
            and "20 個 unique class-specific 靜態候選" in packet_families_text
            and "107 個 unique target functions 皆有反編譯本文" in readme_text
            and "4 個 address 由多個 RTTI vtable 共用" in readme_text
            and "20 個 PID-specific runtime vtable routes" in readme_text
            and "20 個 unique owner-primary RTTI 靜態候選" in readme_text
            and "runtime 動態型別／override 仍未證實" in readme_text,
            "README/Chapter 04 must reflect the same slot[43] body and runtime-dispatch audit")
    doc_base_ids: list[int] = []
    doc_base_actions = 0
    for line in appendix_b[base_heading + 1:]:
        if line.startswith("## "):
            break
        if not line.startswith("|"):
            continue
        cells = markdown_cells(line)
        if len(cells) != 4 or not re.fullmatch(r"`\d+`", cells[0]):
            continue
        doc_base_ids.append(int(cells[0].strip("`")))
        doc_base_actions += len(re.findall(r"(?:^|<br>)A\d+:", cells[1]))
    require(len(doc_base_ids) == len(set(doc_base_ids)) == 69 and set(doc_base_ids) == base_ids,
            "Appendix B base section must list exactly the 69 source base-dispatch PIDs")
    require(doc_base_actions == 70, f"Appendix B lists {doc_base_actions} base actions, expected 70")
    require("聯集 **523** 個不同 PID" in base_note,
            "Appendix B base section is missing its scoped union statistic")
    print(
        f"PASS TCP S2C base scope: {len(base_ids)} source-matched PIDs / {base_actions} actions; "
        f"{len(base_overlap)} overlap + {len(base_only)} base-only = {len(union_ids)} distinct; "
        f"{len(source_base_callers)} direct slot[43] xref callers (all before branch; "
        f"{sum(caller['local_dispatch_pid_count'] == 0 for caller in source_base_callers)} with no local cases); "
        f"{source_base_slot43_scope['primary_derived_class_count']} RTTI classes: "
        f"{source_base_slot43_scope['confirmed_direct_caller_class_count']} confirmed direct, "
        f"{source_base_slot43_scope['not_confirmed_by_direct_xref_class_count']} without direct-xref evidence; "
        f"{slot43_target_analysis['unique_target_function_count']} target bodies analyzed, "
        f"{slot43_target_analysis['shared_target_function_count']} shared target addresses/"
        f"{slot43_target_analysis['shared_target_extra_class_entry_count']} extra class entries, "
        f"{slot43_target_analysis['runtime_vtable_dispatch_route_count']} runtime vtable routes, "
        f"{slot43_target_analysis['runtime_vtable_primary_rtti_candidate_count']} owner-primary RTTI candidates/"
        f"{slot43_target_analysis['runtime_vtable_primary_rtti_unique_candidate_count']} unique, "
        f"{slot43_target_analysis['runtime_vtable_receiver_binding_verified_count']} this-bound, "
        f"{slot43_target_analysis['runtime_vtable_primary_rtti_candidate_body_count']} candidate bodies; "
        f"factory cases {slot43_target_analysis['runtime_vtable_owner_factory_case_route_count']}/"
        f"{slot43_target_analysis['runtime_vtable_dispatch_route_count']} routes across "
        f"{slot43_target_analysis['runtime_vtable_owner_factory_case_owner_count']} owners; "
        f"unique primary RTTI route-pair tables "
        f"{slot43_target_analysis['runtime_vtable_primary_rtti_route_pair_unique_count']}/"
        f"{slot43_target_analysis['runtime_vtable_dispatch_route_count']}; "
        "runtime dynamic class/override unresolved; "
        f"direct-call graph {source_base_call_graph['reachable_slot43_entry_count']}/"
        f"{source_base_call_graph['slot43_entry_count']} reachable, "
        f"{source_base_call_graph['transitive_only_entry_count']} transitive-only; "
        f"{len(source_forwarder_pids)} sub_5EB9C0 forwards; fallback {len(source_fallback_pid_cases)} cases "
        "with PID 8372 via vtable[57]; Appendix B preserves unresolved runtime paths"
    )

    c2s_plus_one_layer = {pid for pid in static_pids if pid + 1 in s2c_pids}
    c2s_minus_one_layer = {pid for pid in static_pids if pid - 1 in s2c_pids}
    c2s_plus_one_union = {pid for pid in static_pids if pid + 1 in (s2c_pids | base_ids)}
    c2s_minus_one_union = {pid for pid in static_pids if pid - 1 in (s2c_pids | base_ids)}
    require((len(c2s_plus_one_layer), len(c2s_minus_one_layer),
             len(c2s_plus_one_union), len(c2s_minus_one_union)) == (323, 238, 330, 245),
            "adjacent-PID counts changed for layer/global versus base-inclusive numeric scopes")
    require("323 個可找到 `S2C = C2S + 1`" in packet_families_text
            and "238 個可找到 `S2C = C2S - 1`" in packet_families_text
            and "分別為 330／245" in packet_families_text
            and "PID 相鄰僅是機械線索，不等於 request/reply 配對" in packet_families_text,
            "Chapter 04 adjacent-PID counts or scope are stale")

    with_neighbor = {pid for pid in missing if pid + 1 in s2c_pids or pid + 2 in s2c_pids}
    without_neighbor = missing - with_neighbor
    require((len(with_neighbor), len(without_neighbor)) == (258, 44), "nearby layer/global S2C count changed")
    require(any("501 個 layer/global S2C PID 表" in line for line in audit)
            and any("base routine 不納入" in line for line in audit)
            and any("501 個 layer/global `s2c` PID 表" in line for line in audit),
            "Chapter 08 must scope the 258/44 mechanical neighbors to layer/global handlers, not the base routine")

    table_a_start = next(i for i, line in enumerate(audit) if "表 A：客戶端 414 個常數" in line)
    table_b_start = next(i for i, line in enumerate(audit) if "表 B：常數表內已有" in line)
    table_a_ids: list[int] = []
    table_a_rows: dict[str, set[int]] = {}
    table_a_counts = {"主流程": 0, "周邊": 0}
    table_a_neighbors = [0, 0]
    table_a_subtotals = {"主流程": 0, "周邊": 0}
    for line in audit[table_a_start:table_b_start]:
        if not line.startswith("|"):
            continue
        cells = markdown_cells(line)
        if not cells:
            continue
        group = cells[0].strip("*").strip()
        if group not in ("主流程", "周邊", "合計"):
            continue
        require(len(cells) == 6, f"Table A row has {len(cells)} cells: {line[:100]}")
        if group == "合計":
            continue
        row_title = cells[1].strip()
        ids = [int(value) for value in re.findall(r"`(\d+)`", cells[4])]
        declared = int(re.sub(r"\D", "", cells[2]))
        require(declared == len(ids), f"Table A subtotal mismatch in {row_title}")
        neighbor_counts = [int(value) for value in re.findall(r"\d+", cells[3])]
        require(len(neighbor_counts) == 2, f"Table A neighbor tally malformed in {row_title}")
        row_ids = set(ids)
        actual_with_neighbor = {
            pid for pid in row_ids if pid + 1 in s2c_pids or pid + 2 in s2c_pids
        }
        actual_neighbors = (len(actual_with_neighbor), len(row_ids - actual_with_neighbor))
        require(tuple(neighbor_counts) == actual_neighbors,
                f"Table A neighbor tally disagrees with layer/global S2C keys in {row_title}: "
                f"declared {tuple(neighbor_counts)}, actual {actual_neighbors}")
        require(row_title not in table_a_rows, f"duplicate Table A category row: {row_title}")
        table_a_rows[row_title] = row_ids
        table_a_ids.extend(ids)
        table_a_counts[group] += len(ids)
        table_a_subtotals[group] += declared
        table_a_neighbors[0] += neighbor_counts[0]
        table_a_neighbors[1] += neighbor_counts[1]

    require(len(table_a_ids) == len(set(table_a_ids)) == 302, "Table A contains duplicate or missing IDs")
    require(set(table_a_ids) == missing, "Table A PID list does not equal current static C2S minus handlers")
    require(table_a_counts == {"主流程": 56, "周邊": 246}, f"Table A group counts changed: {table_a_counts}")
    require(table_a_subtotals == table_a_counts, "Table A declared subtotals disagree with its PID lists")
    require(table_a_neighbors == [258, 44], f"Table A neighbor counts disagree: {table_a_neighbors}")
    check_main_missing_pid_domains(table_a_rows, layout, xrefs)
    m18_rows = [ids for title, ids in table_a_rows.items() if title.startswith("M-18 角色管理")]
    club_rename_rows = [ids for title, ids in table_a_rows.items() if title.startswith("M-10 球團改名 UI")]
    global_shout_rows = [ids for title, ids in table_a_rows.items() if title.startswith("Global 全頻／全服喇叭")]
    require(m18_rows == [{5201, 8040, 8102, 8104, 8305, 8314, 8317, 8353, 8504, 10010}],
            f"M-18 must retain only its ten role-management PIDs: {m18_rows}")
    require(club_rename_rows == [{10012, 10014}],
            f"M-10 club-rename row must contain 10012/10014: {club_rename_rows}")
    require(global_shout_rows == [{10021}],
            f"Global broadcast row must contain 10021: {global_shout_rows}")

    c2s_10010 = layout["c2s"].get("10010", [])
    require(len(c2s_10010) == 2
            and sorted(record.get("len") for record in c2s_10010) == [0, 17]
            and {record.get("fn") for record in c2s_10010} == {"006AD7E0", "007C4670"},
            "PID 10010 must retain its distinct IDCheck 0B and PopupRenameConfirm 17B client send sites")
    s2c_10011 = layout["s2c"].get("10011", [])
    require(len(s2c_10011) == 1
            and s2c_10011[0].get("owner") == "CInterfaceLayer_IDCheck"
            and s2c_10011[0].get("dispatcher") == "006AD9F0"
            and s2c_10011[0].get("handler") == "006AF440"
            and s2c_10011[0].get("min_len") == 19,
            "PID 10011 must remain registered to the IDCheck 006AF440 reader with a 19B lower bound")
    idcheck_dispatch_body = BODIES[ADDR2IDX["006AD9F0"]]
    idcheck_reader_body = BODIES[ADDR2IDX["006AF440"]]
    popup_rename_callback = BODIES[ADDR2IDX["007C2830"]]
    factory_body = BODIES[ADDR2IDX["0059B7B0"]]
    popup_rename_vtable = next(
        (item for item in vtables
         if item.get("offset") == 0 and item.get("rtti") == ".?AVCInterfaceLayer_PopupRename@@"),
        None,
    )
    rename_layer_init = BODIES[ADDR2IDX["007C2430"]]
    rename_layer_event = BODIES[ADDR2IDX["007C2830"]]
    rename_layer_render = BODIES[ADDR2IDX["007C33E0"]]
    rename_confirm_ui = BODIES[ADDR2IDX["007C3E10"]]
    rename_confirm_sender = BODIES[ADDR2IDX["007C4670"]]
    status_zero_route = idcheck_reader_body
    clublist_update = BODIES[ADDR2IDX["00636530"]]
    clublist_state_ui = BODIES[ADDR2IDX["00633CF0"]]
    factory_background = factory_body
    require("case 0x271Bu:" in idcheck_dispatch_body and "sub_6AF440" in idcheck_dispatch_body
            and "v23 == 1" in idcheck_reader_body and "(v5, 40)" in idcheck_reader_body
            and "(v16, 0, &v11" in idcheck_reader_body
            and "case 40:" in factory_body
            and "CInterfaceLayer_PopupRename::possible_ctor_or_dtor" in factory_body
            and "case 41:" in factory_body
            and "CInterfaceLayer_PopupRenameConfirm::possible_ctor_or_dtor" in factory_body
            and popup_rename_vtable is not None
            and popup_rename_vtable["entries"][40].lower() == "0x7c2830"
            and "case 2:" in popup_rename_callback
            and "a3 + 5" in popup_rename_callback and "a3 + 22" in popup_rename_callback,
            "PID 10011 reader→factory selector 40→PopupRename vtable[40] callback route changed")
    require('"ui_popup_rename_club.bml"' in rename_layer_init
            and "case 2:" in rename_layer_event
            and "a3 + 5" in rename_layer_event and "a3 + 22" in rename_layer_event
            and "case 2u:" in rename_layer_render
            and '"text_clubid_before"' in rename_layer_render
            and '"textinput_clubid_after"' in rename_layer_render
            and '"text_camp"' in rename_layer_render
            and '"T_INFO_DATA_388"' in rename_layer_render
            and '"T_INFO_DATA_389"' in rename_layer_render
            and '"T_MSG_CLUB_061"' in rename_layer_render
            and '"T_MSG_CLUB_062"' in rename_layer_render
            and '"T_MSG_CLUB_063"' in rename_confirm_ui
            and "case 2:" in rename_confirm_sender
            and "sub_C6E600(10014" in rename_confirm_sender
            and "sub_C6E600(10010" in rename_confirm_sender,
            "PopupRename mode-2 club-name UI, confirm and cancel sender branches changed")
    require("+ 5764" in clublist_update and "+ 5715" in clublist_update
            and "*(_BYTE *)(result + 5764) = 0" in clublist_update
            and '"button_club_joincancel"' in clublist_state_ui
            and '"button_club_join"' in clublist_state_ui
            and '"button_club_quit"' in clublist_state_ui
            and '"button_myclub"' in clublist_state_ui
            and "a2 == 1" in clublist_state_ui and "a2 <= 1u" in clublist_state_ui
            and "a2 == 9" in clublist_state_ui
            and "+ 5715" in status_zero_route and "!= 0" in status_zero_route
            and "+ 5764" in status_zero_route and "> 1u" in status_zero_route
            and "(v7, 14)" in status_zero_route
            and "(v8, 43)" in status_zero_route
            and "(v9, 44)" in status_zero_route
            and "CInterfaceLayerCommand::possible_ctor_or_dtor(v21, 5, v20)" in status_zero_route
            and "CInterfaceLayerCommand::possible_ctor_or_dtor(v21, 1, v19)" in status_zero_route
            and "case 14:" in factory_background
            and "CInterfaceLayer_BackGround::possible_ctor_or_dtor" in factory_background
            and "case 43:" in factory_background
            and "CInterfaceLayer_ClubList::possible_ctor_or_dtor" in factory_background
            and "case 44:" in factory_background
            and "CInterfaceLayer_MyClub::possible_ctor_or_dtor" in factory_background,
            "PID 10011 status-0 ClubList/MyClub/Background selector route changed")
    row_10011 = next((line for line in appendix_b if line.startswith("| `10011` |")), "")
    row_10011_cells = markdown_cells(row_10011) if row_10011 else []
    require(len(row_10011_cells) == 8
            and "僅客戶端 UI 路由對照" in row_10011_cells[1]
            and "不證 10010 的 server request/reply" in row_10011_cells[6]
            and "command type 1/5 的執行語義未解析" in row_10011_cells[6],
            "Appendix B PID 10011 must document the client route without asserting a server reply contract")
    print("PASS M-18 PID 10010/10011 dual lengths, mode-2 club-rename UI evidence, status-0 state-gated selectors and cautious appendix note")

    table_b_ids: list[int] = []
    table_b_row_count = 0
    table_b_rows: dict[int, list[str]] = {}
    for line in audit[table_b_start:]:
        if line.startswith("## 2."):
            break
        if not line.startswith("|"):
            continue
        cells = markdown_cells(line)
        if len(cells) != 3 or not cells[0].startswith("`"):
            continue
        table_b_row_count += 1
        for pid in map(int, re.findall(r"\d+", cells[0])):
            table_b_ids.append(pid)
            table_b_rows[pid] = cells
    require(len(table_b_ids) == len(set(table_b_ids)) == 41, "Table B must contain 41 unique PID classifications")
    require(table_b_row_count == 34, f"Table B must contain 34 data rows, got {table_b_row_count}")
    table_b_heading = audit[table_b_start]
    require("41 個" in table_b_heading and "34 列" in table_b_heading
            and "14 個靜態 log-only handlers" in table_b_heading
            and "loopback no-reply/privacy 回歸" in table_b_heading,
            "Chapter 08 Table B heading must report 41 IDs/34 rows and all 14 log-only smoke checks")
    require(set(table_b_ids) <= static_handlers, "Table B includes a PID without a current static handler")
    log_only_handlers = check_table_b_log_only_handlers(set(table_b_ids), source, static_handlers)
    expected_log_only_handlers = {
        3407, 3450, 6006, 6024, 6028, 6029, 6034, 6197, 7302, 7415,
        8003, 8740, 20002, 32117,
    }
    require(log_only_handlers == expected_log_only_handlers,
            f"static log-only handler inventory changed: {sorted(log_only_handlers)}")
    row_8740 = table_b_rows[8740]
    row_6197 = table_b_rows[6197]
    row_7415 = table_b_rows[7415]
    appendix_7415 = next((line for line in appendix_a if line.startswith("| `7415` |")), "")
    appendix_7415_cells = markdown_cells(appendix_7415) if appendix_7415 else []
    server_7415 = next((line for line in server_readme
                        if line.startswith("| `6012` (4B) / `6167` (0B) / `7415` (4B) |")), "")
    require(len(row_7415) == 3 and "不發 wire reply" in row_7415[1]
            and "純 metadata 記錄" in row_7415[2]
            and "query (%s) received (no reply)" in source
            and "query (%s) ack" not in source
            and len(appendix_7415_cells) == 7
            and "僅記錄 query，不發 wire reply" in appendix_7415_cells[5]
            and "僅記錄 query，不發 wire reply" in docs_generator
            and "不發 wire reply；僅 debug 記錄" in server_7415,
            "PID 7415 must stay documented as metadata-only with no wire response across code/docs/appendix")
    require("接受任意 payload" in row_8740[1] and "0B" in row_8740[1]
            and "sub_623310" in row_8740[2] and "不強制 0B" in row_8740[2]
            and "無 runtime capture" in row_8740[2],
            "Table B PID 8740 must distinguish the 0B client sender from the unvalidated server payload")
    require("接受任意 payload" in row_6197[1] and "4B" in row_6197[1]
            and "不驗證 4B／零值" in row_6197[2] and "無 runtime capture" in row_6197[2],
            "Table B PID 6197 must distinguish the conditional 4B client sender from server validation")
    degraded_fallbacks = check_table_b_degraded_fallbacks(table_b_rows, static_handlers)
    degraded_smoke_evidence = check_table_b_smoke_evidence(smoke_source)
    require(degraded_smoke_evidence == degraded_fallbacks,
            "Table B degraded/fallback rows must each have matching loopback smoke evidence")
    log_only_smoke_evidence = check_table_b_log_only_smoke_evidence(smoke_source)
    require(log_only_smoke_evidence == log_only_handlers,
            "Every Table B log-only handler must have loopback no-reply/privacy evidence")
    toc08 = next(line for line in readme if line.startswith("| [08 —"))
    require(any("Table B 的 41 個 handler" in line for line in open_register)
            and any(line.startswith("- 41 個已存在") for line in open_register)
            and "**41 個列入" in current_readme_summary
            and "其餘 71 個不列入該分類" in current_readme_summary
            and "**41** 個記錄／降級 handler" in toc08
            and "Table B 保守列出 41 個" in server_status,
            "Current Table B count/classification must agree across docs/08, docs/09, docs README and server README")

    print(
        f"PASS C2S coverage: {len(static_pids)} numeric IDs; "
        f"{static_send_records} numeric-key + {dynamic_send_records} variable-key send records = 954; "
        f"{len(static_handlers)} static handlers + 302 missing; separate on_32118; "
        f"Table A exact set (56/246), M-16 creator vs M-10 social source reclassification, "
        "M-18/Global reclassifications, per-row neighbors; "
        f"total neighbors {len(with_neighbor)}/{len(without_neighbor)}"
    )
    print(f"PASS Table B finite-behavior/degraded classification: {len(table_b_ids)} unique handled PIDs")
    print(f"PASS Table B covers all {len(log_only_handlers)} static log-only handler bodies: {sorted(log_only_handlers)}")
    print(f"PASS Table B documents all required degraded/placeholder branches: {sorted(degraded_fallbacks)}")
    print(f"PASS Table B fallback rows have matching loopback smoke evidence: {sorted(degraded_smoke_evidence)}")
    print(f"PASS Table B log-only handlers have loopback no-reply/privacy smoke evidence: {sorted(log_only_smoke_evidence)}")

    check_issue_table(audit, "F", collections.Counter({"✅": 40, "🔶": 1}))
    f19_row = next(line for line in audit if re.match(r"^\|\s*\*\*F-19\*\*\s*\|", line))
    f19_cells = markdown_cells(f19_row)
    require(len(f19_cells) == 6 and "✅" in f19_cells[-1]
            and "sub_5E77E0" in f19_cells[3] and "sub_5ECE70" in f19_cells[3]
            and "sub_5F5110" in f19_cells[3] and "6077" in f19_cells[4]
            and "op=4/5" in f19_cells[4],
            "F-19 must document the common 6077 pre-dispatch path and its Room balance update")
    check_issue_table(audit, "M", collections.Counter({"✅": 5, "🔶": 11, "⚠️": 3}))
    m08_row = next(line for line in audit if re.match(r"^\|\s*M-08\s*\|", line))
    m08_cells = markdown_cells(m08_row)
    d07_row = next(line for line in audit if re.match(r"^\|\s*D-07\s*\|", line))
    d07_cells = markdown_cells(d07_row)
    h09_row = next(line for line in audit if re.match(r"^\|\s*H-09\s*\|", line))
    h09_cells = markdown_cells(h09_row)
    require(len(m08_cells) == 6 and "sub_721EE0" in m08_cells[3]
            and "T_TOUR_REMAIN_TIME" in m08_cells[3]
            and "T_FORM_REMAIN_SCORE" in m08_cells[3]
            and "room_no" in m08_cells[5],
            "M-08 must classify 8080/8082 as Lobby detail queries, not room-list controls")
    require(len(d07_cells) == 6 and "sub_6F7F50" in d07_cells[3]
            and "byte_11B6A99" in d07_cells[3]
            and "T_FORM_TARGET_SCORE" in d07_cells[3]
            and "3001" in d07_cells[4],
            "D-07 must preserve the gated detail-overlay path and real 3001 list-filter evidence")
    require(len(h09_cells) == 6 and "T_FORM_REMAIN_SCORE" in h09_cells[3]
            and "相容 echo" in h09_cells[4]
            and "on_8001" in h09_cells[4],
            "H-09 must not describe 8083 as an unused room filter")
    require("self.room_sort_key" not in source and "self.room_filter" not in source,
            "8080/8082 detail-query keys must not mutate room-list sort/filter state")
    print("PASS 8080/8082 RE correction: gated Lobby detail overlay path; echoes are not list controls")
    check_issue_table(audit, "D", collections.Counter({"✅": 12, "🔶": 1, "🔍": 6}))
    d16_row = next(line for line in audit if re.match(r"^\|\s*\*\*D-16\*\*\s*\|", line))
    d16_cells = markdown_cells(d16_row)
    require(len(d16_cells) == 6 and "✅" in d16_cells[-1]
            and "sub_97C940" in d16_cells[3] and "sub_933F60" in d16_cells[3]
            and "sub_6974D0" in d16_cells[3] and "T_INFO_CHAT_020" in d16_cells[3]
            and "type=4" in d16_cells[4] and "type=9" in d16_cells[4]
            and "M-15" in d16_cells[-1],
            "D-16 must preserve Game team-chat type=4, document its static render path, and leave real UI validation to M-15")
    check_issue_table(audit, "H", collections.Counter({"✅": 23, "🔶": 5, "⚠️": 1, "🔍": 1}))
    h19_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-19\*\*\s*\|", line))
    h19_cells = markdown_cells(h19_row)
    h21_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-21\*\*\s*\|", line))
    h21_cells = markdown_cells(h21_row)
    handshake_source = (ROOT / "server" / "start_handshake.py").read_text(encoding="utf-8")
    protocol_source = (ROOT / "server" / "protocol.py").read_text(encoding="utf-8")
    require(len(h19_cells) == 6 and "✅" in h19_cells[-1]
            and "UNKNOWN_RTT_MS=999" in h19_cells[3]
            and "所有成功 `32103`" in h19_cells[4]
            and "no-STUN fallback" in h19_cells[5]
            and "UNKNOWN_RTT_MS = 999" in handshake_source
            and "self._rtt_ms(p)" in handshake_source
            and "self._ping_bar(self._rtt_ms(p))" in handshake_source,
            "H-19 must document/test one conservative missing-RTT fallback for score and signal bars")
    require(len(h21_cells) == 6 and "✅" in h21_cells[-1]
            and "DEFAULT_P2P_BW_KBPS=128" in h21_cells[3]
            and "MAX_P2P_BW_KBPS=4096" in h21_cells[3]
            and "DEFAULT_P2P_BW_KBPS = 128" in protocol_source
            and "MAX_P2P_BW_KBPS = 4096" in protocol_source
            and "bw_kbps: int = DEFAULT_P2P_BW_KBPS" in protocol_source
            and "max(0, min(int(bw_kbps), MAX_P2P_BW_KBPS))" in protocol_source,
            "H-21 must centralize the upload-probe default/ceiling and document their server-policy scope")
    h04_row = next(line for line in audit if re.match(r"^\|\s*H-04\s*\|", line))
    h04_cells = markdown_cells(h04_row)
    h14_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-14\*\*\s*\|", line))
    h14_cells = markdown_cells(h14_row)
    h16_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-16\*\*\s*\|", line))
    h16_cells = markdown_cells(h16_row)
    enet_source = (ROOT / "server" / "p2p_enet.py").read_text(encoding="utf-8")
    require(len(h04_cells) == 6 and "🔶" in h04_cells[-1]
            and "signed-i32" in h04_cells[3] and "MAX_ROOM_NO = 0x7FFFFFFF" in protocol_source
            and "def allocate_room_no(self) -> int:" in source
            and "self._next_room_no = 1 if candidate == MAX_ROOM_NO else candidate + 1" in source
            and "self.assertEqual(self.server.allocate_room_no(), MAX_ROOM_NO)" in smoke_source
            and "self.assertEqual(self.server.allocate_room_no(), 3)" in smoke_source,
            "H-04 must guard signed-i32 room IDs, wrap, skip live IDs and preserve the unresolved official policy")
    require(len(h14_cells) == 6 and "✅" in h14_cells[-1]
            and "--p2p-enet-*" in h14_cells[-1]
            and "retransmit_interval: float = RETRANSMIT_INTERVAL" in enet_source
            and "if now - out.last_sent < self.retransmit_interval:" in enet_source
            and "if out.retries >= self.retransmit_max:" in enet_source
            and "ttl = self.peer_idle_timeout if p.established else self.unestablished_idle_timeout" in enet_source
            and "unestablished_from_ip >= self.max_unestablished_per_ip" in enet_source
            and "retransmit_interval=self.cfg.p2p_enet_retransmit_interval" in source
            and "--p2p-enet-retransmit-interval" in source
            and "--p2p-enet-max-half-open-per-ip" in source
            and "(0.5, 3, 30.0, 8, 2, 1.5)" in smoke_source,
            "H-14 must configure bounded ENet timers/caps without changing defaults or weakening the STUN-only scope")
    require(len(h16_cells) == 6 and "✅" in h16_cells[-1]
            and "--max-characters" in h16_cells[-1]
            and "MAX_CHARACTER_SLOTS = 3" in protocol_source
            and "max_characters_per_account: int = MAX_CHARACTER_SLOTS" in source
            and "can_create=1 if len(acct.chars) < max_chars else 0" in source
            and "len(acct.chars) >= self.server.cfg.max_characters_per_account" in source
            and "--max-characters" in source
            and 'self.assertEqual(struct.unpack("<4i", slots)[:2], (2, 0))' in smoke_source,
            "H-16 must centralize the three client slots and enforce the configurable 1..3 account cap")
    h25_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-25\*\*\s*\|", line))
    h25_cells = markdown_cells(h25_row)
    storage_source = (ROOT / "server" / "storage.py").read_text(encoding="utf-8")
    require(len(h25_cells) == 6 and "✅" in h25_cells[-1]
            and 'DEFAULT_CHAR_NAME = "TestPlayer"' in protocol_source
            and 'DEFAULT_GENERIC_CHAR_NAME = "Player"' in protocol_source
            and 'SYSTEM_SPEAKER_NAME = "System"' in protocol_source
            and "ROOM_TITLE_TEMPLATE =" in protocol_source
            and "{name}'s Room" in protocol_source
            and 'CLI_CREATE_CHAR_TEMPLATE = "Player_{uid}"' in protocol_source
            and 'AUTO_NAME_FALLBACK_TEMPLATE = "Plr{uid}"' in protocol_source
            and "MAX_CHAR_NAME_BYTES = 14" in protocol_source
            and "def truncate_cp950_text(text: str" in protocol_source
            and "iter_unique_char_name_suffixes(base)" in source
            and "iter_unique_char_name_suffixes(base)" in storage_source
            and "truncate_cp950_text(base)" in source
            and "truncate_cp950_text(base)" in storage_source
            and "ROOM_TITLE_TEMPLATE.format(name=ch.name)" in source
            and "SYSTEM_SPEAKER_NAME" in source
            and "char_name_problem = validate_char_name(config.default_char_name)" in source
            and "type=_parse_default_char_name" in source
            and "self.assertEqual(len(suffixes), 998)" in smoke_source
            and 'self.assertEqual(truncate_cp950_text("測" * 8), "測" * 7)' in smoke_source
            and 'build_arg_parser().parse_args(["--char-name", "測" * 8])' in smoke_source
            and 'ServerConfig(default_char_name="測" * 8, db_path="")' in smoke_source
            and 'self.assertEqual(naming_server._unique_char_name("測" * 8), suffixes[0])' in smoke_source
            and 'self.assertEqual(st.unique_char_name("測" * 8), "測" * 6 + "2")' in smoke_source,
            "H-25 naming templates and CP950-safe suffix policy must be centralized, shared and regressed")
    h27_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-27\*\*\s*\|", line))
    h27_cells = markdown_cells(h27_row)
    require(len(h27_cells) == 6 and "🔶" in h27_cells[-1]
            and "DEFAULT_ROOM_MAPS/ServerConfig.room_maps/--room-maps/on_6040" in h27_cells[2]
            and "DEFAULT_ROOM_MAPS` 為 `(1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17)`" in h27_cells[3]
            and "私服 `6040` 方向切換政策" in h27_cells[3]
            and "client 的 `6040` sender 只證明方向 ±1" in h27_cells[4]
            and "不證上述清單為官服完整／合法 map pool" in h27_cells[4]
            and "`--map-id` 仍只驗非負 signed-i16 範圍" in h27_cells[4]
            and "# Private-server policy for C->S 6040{dir +-1}" in source
            and "does not establish this tuple as the" in source
            and "DEFAULT_ROOM_MAPS: tuple[int, ...] = (1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17)" in source
            and "maps = self.server.cfg.room_maps" in source
            and "DEFAULT_ROOM_MAPS=" in room_doc
            and "私服循環" in room_doc
            and "sender 只證明 ±1" in room_doc
            and "五個 thumbnail widget" in h27_cells[4] and "0..0x7FFF" in h27_cells[4]
            and "0xFFFF" in h27_cells[3] and "{i16 map_id, u16 0}" in h27_cells[3]
            and "五值全負" in h27_cells[3]
            and "ROOM_MAP_PREVIEW_COUNT = 5" in protocol_source
            and "ROOM_MAP_NONE_U16 = 0xFFFF" in protocol_source
            and "if not 0 <= value <= 0x7FFF" in protocol_source
            and 'pair = struct.pack("<hH", value, 0)' in protocol_source
            and "value = validate_room_preview_map_id(map_id)" in protocol_source
            and "pack_room_map_thumbnails(self.map_id)" in protocol_source
            and "p[62:82] = pack_room_map_thumbnails(map_id)" in protocol_source
            and "validate_room_preview_map_id(config.default_map)" in source
            and "type=_parse_room_map_id" in source
            and 'self.assertEqual(DEFAULT_ROOM_MAPS, tuple(range(1, 9)) + tuple(range(10, 18)))' in smoke_source
            and "DEFAULT_ROOM_MAPS[1:] + DEFAULT_ROOM_MAPS[:1]" in smoke_source
            and "for expected_map_id in DEFAULT_ROOM_MAPS[1:] + DEFAULT_ROOM_MAPS[:1]" in smoke_source
            and 'map_previews = struct.pack("<hH", 17, 0) * 5' in smoke_source
            and "RoomSummary(map_id=17).pack_body()[62:82]" in smoke_source
            and "self.assertEqual(validate_room_preview_map_id(0), 0)" in smoke_source
            and "self.assertEqual(validate_room_preview_map_id(0x7FFF), 0x7FFF)" in smoke_source
            and 'self.assertEqual(pack_room_map_thumbnails(0x7FFF), struct.pack("<hH", 0x7FFF, 0) * 5)' in smoke_source
            and "for invalid_map_id in (-2, -1, 0x8000, 0xFFFF, 0x1FFFF)" in smoke_source
            and "signed i16 判斷：至少一個須 `>= 0` 才顯示房間列" in room_doc
            and "0xFFFF` 只是 stock unset sentinel 的一種表示" in room_doc
            and "不代表五個位置已證實為地圖池" in room_doc
            and "五個 map ID 欄位由 client 按 signed i16 判斷" in docs_generator
            and "5×(i16 map_id,u16 第二欄" in docs_generator
            and "5×(i16 map_id,u16 第二欄" in appendix_b_text
            and "至少一個 `>=0` 才顯示房間列、全負即隱藏" in appendix_b_text
            and "5 個 u16 map 不可全 0xFFFF" not in docs_generator
            and "5 個 u16 map 不可全 0xFFFF" not in appendix_b_text,
            "H-27 must enforce and document signed-i16 preview visibility without inventing a map pool")
    check_h27_room_map_cycle_configuration(
        source, smoke_source, audit, open_register, room_doc, server_readme_text
    )
    check_h03_starter_template(
        protocol_source, source, smoke_source, audit, open_register,
        server_readme_text, "\n".join(readme),
    )
    h26_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-26\*\*\s*\|", line))
    h26_cells = markdown_cells(h26_row)
    require(len(h26_cells) == 6 and "⚠️" in h26_cells[-1]
            and "伺服器無法讀取／驗證各連線本地 `.opt`" in h26_cells[3]
            and "只有在**所有客戶端**都將 `m_Readybutton=1` 時才開 `--require-ready`" in server_readme_text,
            "H-26 deployment contract must keep local client flags unverifiable and Ready opt-in all-client only")
    h29_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-29\*\*\s*\|", line))
    h29_cells = markdown_cells(h29_row)
    require(len(h29_cells) == 6 and "🔶" in h29_cells[-1]
            and "tcp_s2c_base" in h29_cells[3] and "25 個 slot[43] target functions" in h29_cells[3]
            and "112 個 primary RTTI slot[43] entries" in h29_cells[3]
            and "87 個未由 direct xref 證實" in h29_cells[3]
            and "direct-call edges 做 transitive closure 仍只到達 **25/112**" in h29_cells[3]
            and "transitive-only 為 **0**" in h29_cells[3]
            and "107 個 unique target functions" in h29_cells[3]
            and "4 個 target addresses 被多個 RTTI vtable 共用（5 個額外 class entries，非獨立函式）" in h29_cells[3]
            and "71 個本文僅 `;`" in h29_cells[3]
            and "12 個有本地 PID cases 但無 direct base call" in h29_cells[3]
            and "4 個只回傳第一個參數" in h29_cells[3]
            and "11 個 target functions 有 **20 個 PID-specific runtime vtable routes**" in h29_cells[3]
            and "slots 44、45、48、49、56、57" in h29_cells[3]
            and "20 筆反編譯 call expression 均從 handler `this` 讀 vptr" in h29_cells[3]
            and "20 個 unique class-specific 靜態候選" in h29_cells[3]
            and "此對照不證明 runtime receiver 的動態型別／override" in h29_cells[3]
            and "sub_5F7F20(v8+148) != 0" in h29_cells[3]
            and "PID `8370`" in h29_cells[3] and "`sub_8A9360`" in h29_cells[3]
            and "11 個 PID cases" in h29_cells[3] and "vtable slot 57" in h29_cells[3]
            and "不代表沒有間接呼叫或 runtime 派送" in h29_cells[4]
            and "runtime 動態類別／override 仍未證明" in h29_cells[4]
            and "825/954" in h29_cells[3]
            and "共 54 筆條件長度" in h29_cells[3]
            and "`6330` `v13==1`" in h29_cells[3]
            and "`6343` `v13==2` 與 `6345` `v13==4` 為 15/16B" in h29_cells[3]
            and "仍保留 symbolic cursor expression" in h29_cells[3]
            and "第四十五輪先逐 source audit PID `6035/6038/6310/6382` 共 23 筆" in h29_cells[3]
            and "第四十六輪完成其餘 52 筆覆核" in h29_cells[3]
            and "涵蓋 33 個數字 PID key 與 2 個 variable-PID key" in h29_cells[3]
            and "`6038` 的 27 個 sender templates" in h29_cells[3]
            and "PID `6382` 的兩個 sender 都呼叫 `sub_C6C387`" in h29_cells[3]
            and "callback operation 13" in h29_cells[3]
            and "非 0 result 走 `6387` 分支，只有 0 result 才呼叫 `sub_C6E600(6382, ...)`" in h29_cells[3]
            and "已核實 `2+u16 count` cursor formula" in h29_cells[3]
            and "非 conditional family 原有 75 筆 symbolic/non-static records 已全數逐案 source-reviewed" in h29_cells[4]
            and "0 筆待覆核" in h29_cells[4]
            and "不會補出 `6382` u16 count local 的賦值／來源／上界" in h29_cells[4]
            and "129/129 symbolic records" in h29_cells[5]
            and "75/75 non-conditional source-review inventory" in h29_cells[5]
            and "PID 6892 caller／stack offsets" in h29_cells[5],
            "H-29 must separate confirmed direct callers from unresolved slot[43] paths and preserve conditional-size evidence")
    h12_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-12\*\*\s*\|", line))
    h12_cells = markdown_cells(h12_row)
    catalog_source = (ROOT / "server" / "catalog.py").read_text(encoding="utf-8")
    check_shared_wire_encoding(protocol_source, catalog_source, audit)
    check_shared_catalog_root(protocol_source, catalog_source)
    check_shared_ban_reason(protocol_source, storage_source, source)
    check_password_kdf_policy(storage_source, source, smoke_source, audit, server_readme_text)
    print("PASS H-10 encoding: protocol.py owns the single CP950 definition; catalog.py imports it")
    print("PASS shared repository root: catalog.py imports protocol.ROOT without a duplicate RE path bootstrap")
    print("PASS shared suspension notice: protocol.py is the sole source imported by storage/fs_server")
    print("PASS H-23 password KDF: exact 16B/32B format and bounded 1k..1m work factor across hash, verify, config, and CLIs")
    require(len(h12_cells) == 6 and "✅" in h12_cells[-1]
            and "MAX_CHAR_LEVEL=45" in h12_cells[2]
            and "storage.py" in h12_cells[2] and "catalog.py" in h12_cells[2]
            and "MAX_CHAR_LEVEL," in storage_source
            and "from server.protocol import ENCODING, MAX_CHAR_LEVEL, ROOT" in catalog_source
            and not re.search(r"\bmin\s*\(\s*45\b", storage_source)
            and not re.search(r"\bmin\s*\(\s*45\b", catalog_source)
            and 'self.assertEqual(loaded[0]["chars"][0].level, MAX_CHAR_LEVEL)' in smoke_source
            and "self.assertGreater(max(raw_skill_caps), MAX_CHAR_LEVEL)" in smoke_source,
            "H-12 must use the single protocol level cap in persistence/catalog logic and exercise both clamps")
    h30_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-30\*\*\s*\|", line))
    h30_cells = markdown_cells(h30_row)
    require(len(h30_cells) == 6 and "🔍" in h30_cells[-1]
            and "CHANNEL_BASE_BP" in h30_cells[2] and "MAX_CHAR_LEVEL" in h30_cells[3]
            and "6068 @49/@53" in h30_cells[4] and "官服" in h30_cells[4]
            and "未改公式" in h30_cells[5],
            "H-30 must distinguish explicit private-server pricing defaults from unverified official values")

    bss_start = next(i for i, line in enumerate(audit) if "全域位址（BSS）" in line)
    bss_rows: list[list[str]] = []
    bss_addresses: list[int] = []
    for line in audit[bss_start:]:
        if line.startswith("### "):
            break
        if not line.startswith("|"):
            continue
        cells = markdown_cells(line)
        if not cells:
            continue
        addresses = re.findall(r"`(0x[0-9A-Fa-f]+)`", cells[0])
        if addresses:
            bss_rows.append(cells)
            bss_addresses.extend(int(address, 16) for address in addresses)
    require(len(bss_rows) == 15 and len(bss_addresses) == len(set(bss_addresses)) == 17,
            f"BSS table should be 15 rows/17 unique addresses, got {len(bss_rows)}/{len(set(bss_addresses))}")
    require(all(read_va(address, 4) == b"\x00" * 4 for address in bss_addresses),
            "a documented BSS flag is not zero-initialized in the PE")
    print("PASS clientoption/BSS detail: 15 rows, 17 unique addresses; all 17 PE dwords zero-initialized")

    config_class = next(node for node in source_tree.body if isinstance(node, ast.ClassDef) and node.name == "ServerConfig")
    config_fields = {
        node.target.id
        for node in config_class.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    }
    config_calls = [
        node for node in ast.walk(source_tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "ServerConfig"
    ]
    wired_fields = {keyword.arg for call in config_calls for keyword in call.keywords if keyword.arg}
    require(len(config_fields) == 60 and wired_fields == config_fields,
            f"ServerConfig CLI wiring mismatch: {len(config_fields)} fields, unwired={sorted(config_fields - wired_fields)}")
    print(f"PASS server configuration: {len(config_fields)}/{len(wired_fields)} ServerConfig fields wired in main()")
    require(any(line.startswith("| [09 — 未結案清冊、證據限制與封存條件](09-open-items-and-evidence.md)")
                for line in readme),
            "docs README navigation is missing the Chapter 09 open-issue register")
    check_open_issue_register(audit, open_register)
    check_authored_whitespace()


if __name__ == "__main__":
    main()
