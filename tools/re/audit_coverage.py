#!/usr/bin/env python3
"""Cross-check the maintained audit counts against the current source and RE data.

This verifies mechanical counts and document inventories, and flags common unfinished Python
markers/stubs plus heuristic TypeScript markers/stubs or disabled literal-false branches; it does
not decide whether an unhandled PID is semantically required or whether a nearby S2C PID is its
reply. Run from any directory:
python3 tools/re/audit_coverage.py
"""

from __future__ import annotations

import ast
import collections
import configparser
import hashlib
import io
import json
import os
import re
import struct
import sys
import tokenize
import warnings
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RE_DIR = ROOT / "tools" / "re"
sys.path.insert(0, str(RE_DIR))
sys.path.insert(1, str(ROOT))
from pe import DATA as PE_DATA, SECTIONS as PE_SECTIONS, read_va  # noqa: E402  (uses the repo PE and its section mapping)
from cparse import ADDR2IDX, ALL_LINES, BODIES, FUNCS, find_calls  # noqa: E402
from switchwalk import extract_dispatcher  # noqa: E402
from asset_inventory import generate as generate_asset_inventory  # noqa: E402
from c2s_length_audit import compare_c2s_length_records  # noqa: E402
from gen_packet_audit_matrix import render_document as render_packet_audit_matrix  # noqa: E402
from gen_lua_build_map import (  # noqa: E402
    render_document as render_lua_build_map,
    scan_lua_assets,
    scan_lua_todos,
)


def vtable_receiver_binding(stmt: str, slot: int) -> dict[str, str | None]:
    """Recompute whether the indirect call loads its vptr from and passes this."""
    normalized = re.sub(r"\s+", " ", stmt or "")
    receiver_arg_is_this = bool(re.search(r"\)\s*\(\s*this\s*,", normalized))
    indexed_vptr = re.search(
        r"\(\s*\*\s*(?:\(\s*_DWORD\s*\*\s*\)\s*)?this\s*\)\s*\[\s*(\d+)\s*\]",
        normalized,
    )
    offset_vptr = re.search(
        r"\(\s*\*\s*(?:\(\s*_DWORD\s*\*\s*\)\s*)?this\s*\+\s*(\d+)\s*\)",
        normalized,
    )
    vptr_matches_slot = bool(
        indexed_vptr
        and int(indexed_vptr.group(1)) == slot
        or offset_vptr
        and int(offset_vptr.group(1)) == slot * 4
    )
    return {
        "primary_rtti_candidate_receiver_argument": "this" if receiver_arg_is_this else None,
        "primary_rtti_candidate_vptr_base": "this" if vptr_matches_slot else None,
        "primary_rtti_candidate_receiver_binding_status": (
            "vptr lookup and explicit receiver argument both use this"
            if receiver_arg_is_this and vptr_matches_slot
            else "not established from call expression"
        ),
    }


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def normalize_markdown_prose(text: str) -> str:
    """Join authored hard-wrapped prose while preserving paragraph boundaries."""
    without_quote_markers = re.sub(r"(?m)^[ \t]*>[ \t]?", "", text)
    paragraphs = re.split(r"\n[ \t]*\n", without_quote_markers)
    return "\n\n".join(re.sub(r"\s+", " ", paragraph).strip() for paragraph in paragraphs)


def markdown_paragraph_at(lines: list[str], start: int) -> str:
    """Return one physical Markdown paragraph with quote markers and soft wraps normalized."""
    end = start
    while end < len(lines) and lines[end].strip():
        end += 1
    return normalize_markdown_prose("\n".join(lines[start:end]))


def find_unfinished_python_issues(sources: dict[str, str]) -> list[str]:
    """Find unfinished markers, obvious stubs, and disabled literal-false branches."""
    marker = re.compile(r"\b(?:TODO|FIXME|XXX)\b", re.IGNORECASE)
    issues: list[str] = []
    for filename, text in sorted(sources.items()):
        try:
            tokens = tokenize.generate_tokens(io.StringIO(text).readline)
            for token in tokens:
                if token.type == tokenize.COMMENT and marker.search(token.string):
                    issues.append(
                        f"{filename}:{token.start[0]}: unfinished marker {token.string.strip()}"
                    )
        except (IndentationError, tokenize.TokenError) as exc:
            issues.append(f"{filename}: tokenization failed: {exc}")
            continue
        try:
            tree = ast.parse(text, filename=filename)
        except SyntaxError as exc:
            issues.append(f"{filename}:{exc.lineno or 0}: invalid Python syntax: {exc.msg}")
            continue

        for node in ast.walk(tree):
            if (
                isinstance(node, (ast.If, ast.IfExp, ast.While))
                and isinstance(node.test, ast.Constant)
                and not bool(node.test.value)
            ):
                issues.append(f"{filename}:{node.lineno}: disabled constant-false branch")
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                body = list(node.body)
                if (
                    body
                    and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)
                ):
                    body.pop(0)
                if not body or all(
                    isinstance(stmt, ast.Pass)
                    or (
                        isinstance(stmt, ast.Expr)
                        and isinstance(stmt.value, ast.Constant)
                        and stmt.value.value is Ellipsis
                    )
                    for stmt in body
                ):
                    issues.append(f"{filename}:{node.lineno}: empty function stub {node.name}")
                for child in ast.walk(node):
                    if not isinstance(child, ast.Raise) or child.exc is None:
                        continue
                    raised = child.exc.func if isinstance(child.exc, ast.Call) else child.exc
                    if (isinstance(raised, ast.Name) and raised.id == "NotImplementedError") or (
                        isinstance(raised, ast.Attribute) and raised.attr == "NotImplementedError"
                    ):
                        issues.append(
                            f"{filename}:{child.lineno}: NotImplementedError in {node.name}"
                        )
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    issues.append(f"{filename}:{node.lineno}: pass-only loop")
    return issues


PYTHON_SOURCE_SCAN_EXCLUDED_DIRS = frozenset(
    {
        ".arena",
        ".cache",
        ".git",
        ".local",
        ".mypy_cache",
        ".next",
        ".nox",
        ".npm",
        ".nuxt",
        ".output",
        ".parcel-cache",
        ".playwright-cli",
        ".pytest_cache",
        ".ruff_cache",
        ".svelte-kit",
        ".tox",
        ".venv",
        ".vite",
        "__pycache__",
        "build",
        "coverage",
        "dist",
        "env",
        "node_modules",
        "out",
        "target",
        "venv",
    }
)


def collect_python_sources(root: Path = ROOT) -> dict[str, str]:
    """Read repository Python sources, pruning Git metadata and generated/cache directories."""
    root = Path(root).resolve()
    sources: dict[str, str] = {}
    for directory, child_dirs, filenames in os.walk(root, topdown=True):
        child_dirs[:] = sorted(
            name for name in child_dirs if name not in PYTHON_SOURCE_SCAN_EXCLUDED_DIRS
        )
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            path = Path(directory) / filename
            if path.is_symlink():
                continue
            sources[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
    return sources


def check_unfinished_python_sources(sources: dict[str, str]) -> int:
    """Fail on unfinished markers, empty stubs, NotImplementedError, or disabled false branches."""
    issues = find_unfinished_python_issues(sources)
    require(not issues, "unfinished Python code markers/stubs: " + "; ".join(issues[:20]))
    print(
        f"PASS unfinished-code scan: {len(sources)} repository Python files "
        "(excluding Git/build/cache/virtualenv directories); no TODO/FIXME/XXX comments, "
        "empty function/pass-only loop stubs, NotImplementedError, or literal-false branches"
    )
    return len(sources)


def mask_typescript_comments_and_strings(
    source: str,
) -> tuple[list[tuple[int, str]], str, str]:
    """Return comments, comment-free source, and code with comments/strings blanked.

    This small lexical pass is deliberately not a TypeScript parser; it only avoids treating
    markers inside ordinary string/template literals as source comments while finding common
    unfinished-code shapes. Template interpolations are treated as literal text.
    """
    comments: list[tuple[int, str]] = []
    without_comments = list(source)
    code_only = list(source)
    index = 0
    line = 1
    while index < len(source):
        if source[index] in ("'", '"', "`"):
            delimiter = source[index]
            end = index + 1
            while end < len(source):
                char = source[end]
                if char == "\\":
                    end += 1
                    if end < len(source):
                        if source[end] == "\n":
                            line += 1
                        end += 1
                    continue
                if char == delimiter:
                    end += 1
                    break
                if char == "\n":
                    line += 1
                end += 1
            for position in range(index, end):
                if source[position] != "\n":
                    code_only[position] = " "
            index = end
            continue

        if source.startswith("//", index):
            start_line = line
            end = source.find("\n", index)
            if end < 0:
                end = len(source)
            comments.append((start_line, source[index:end]))
            for position in range(index, end):
                without_comments[position] = " "
                code_only[position] = " "
            index = end
            continue

        if source.startswith("/*", index):
            start_line = line
            end_marker = source.find("*/", index + 2)
            end = len(source) if end_marker < 0 else end_marker + 2
            comment = source[index:end]
            comments.append((start_line, comment))
            line += comment.count("\n")
            for position in range(index, end):
                if source[position] != "\n":
                    without_comments[position] = " "
                    code_only[position] = " "
            index = end
            continue

        if source[index] == "\n":
            line += 1
        index += 1
    return comments, "".join(without_comments), "".join(code_only)


def find_unfinished_typescript_issues(sources: dict[str, str]) -> list[str]:
    """Find comment markers and common explicit/empty TypeScript stub patterns."""
    marker = re.compile(r"\b(?:TODO|FIXME|XXX)\b", re.IGNORECASE)
    throw_head = re.compile(r"\bthrow\s+new\s+([A-Za-z_$][\w$]*)\s*\(")
    empty_function_patterns = (
        re.compile(
            r"\bfunction(?:\s+[A-Za-z_$][\w$]*)?(?:\s*<[^>{}]*>)?"
            r"\s*\([^;{}]*\)\s*(?::\s*[^{};]+)?\{\s*\}",
            re.DOTALL,
        ),
        re.compile(
            r"(?m)^\s*(?:(?:public|private|protected|static|async|override|readonly|get|set)\s+)*"
            r"(?!(?:if|while|for|switch|catch|constructor)\b)[A-Za-z_$][\w$]*(?:\s*\?)?"
            r"(?:\s*<[^>{}]*>)?\s*\([^;{}]*\)\s*(?::\s*[^{};]+)?\{\s*\}"
        ),
        re.compile(r"=>\s*\{\s*\}"),
    )
    literal_false = re.compile(r"\b(?:if|while)\s*\(\s*false\s*\)", re.IGNORECASE)
    issues: list[str] = []
    for filename, text in sorted(sources.items()):
        comments, without_comments, code_only = mask_typescript_comments_and_strings(text)
        for start_line, comment in comments:
            for match in marker.finditer(comment):
                marker_line = start_line + comment.count("\n", 0, match.start())
                issues.append(
                    f"{filename}:{marker_line}: unfinished marker {match.group(0).upper()} comment"
                )
        for match in throw_head.finditer(code_only):
            constructor = match.group(1)
            if constructor == "NotImplementedError":
                line_number = code_only.count("\n", 0, match.start()) + 1
                issues.append(f"{filename}:{line_number}: explicit unfinished throw")
                continue
            elif constructor.endswith("Error"):
                cursor = match.end()
                while cursor < len(without_comments) and without_comments[cursor].isspace():
                    cursor += 1
                if cursor >= len(without_comments) or without_comments[cursor] not in (
                    "'",
                    '"',
                    "`",
                ):
                    continue
                delimiter = without_comments[cursor]
                content_start = cursor + 1
                cursor = content_start
                while cursor < len(without_comments):
                    if without_comments[cursor] == "\\":
                        cursor += 2
                    elif without_comments[cursor] == delimiter:
                        break
                    else:
                        cursor += 1
                message = without_comments[content_start:cursor]
            else:
                continue
            if re.search(r"not\s+implemented|placeholder|TODO|FIXME|XXX", message, re.IGNORECASE):
                line_number = code_only.count("\n", 0, match.start()) + 1
                issues.append(f"{filename}:{line_number}: explicit unfinished throw")
        for pattern in empty_function_patterns:
            for match in pattern.finditer(code_only):
                line_number = code_only.count("\n", 0, match.start()) + 1
                issues.append(f"{filename}:{line_number}: empty function/arrow stub")
        for match in literal_false.finditer(code_only):
            line_number = code_only.count("\n", 0, match.start()) + 1
            issues.append(f"{filename}:{line_number}: disabled literal-false branch")
    return issues


TYPESCRIPT_SOURCE_SCAN_SUFFIXES = frozenset({".ts", ".tsx", ".mts", ".cts"})


def collect_typescript_sources(root: Path = ROOT) -> dict[str, str]:
    """Read repository TypeScript sources while pruning Git/build/cache/vendor directories."""
    root = Path(root).resolve()
    sources: dict[str, str] = {}
    for directory, child_dirs, filenames in os.walk(root, topdown=True):
        child_dirs[:] = sorted(
            name for name in child_dirs if name not in PYTHON_SOURCE_SCAN_EXCLUDED_DIRS
        )
        for filename in sorted(filenames):
            if Path(filename).suffix.lower() not in TYPESCRIPT_SOURCE_SCAN_SUFFIXES:
                continue
            path = Path(directory) / filename
            if path.is_symlink():
                continue
            sources[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
    return sources


def check_unfinished_typescript_sources(sources: dict[str, str]) -> int:
    """Fail on common unfinished TypeScript comment/body patterns."""
    issues = find_unfinished_typescript_issues(sources)
    require(not issues, "unfinished TypeScript code markers/stubs: " + "; ".join(issues[:20]))
    print(
        f"PASS unfinished-code scan: {len(sources)} repository TypeScript files "
        "(excluding Git/build/cache/vendor directories); no TODO/FIXME/XXX comments, "
        "empty function/arrow stubs, explicit not-implemented throws, or literal-false branches"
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
    require(
        not violations, "trailing ASCII whitespace in authored files: " + ", ".join(violations[:20])
    )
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


def check_h29_ehsvc_callback_scope(
    audit_lines: list[str],
    register_lines: list[str],
    ehsvc_sha256: str,
) -> None:
    """Keep the local EHsvc op-13 probe explicitly artifact-specific and non-authoritative."""
    expected_sha256 = "62fb8367873bafdc45e7602e4e60ea641d66b31015e2c30cea50e242aec42ec9"
    require(
        ehsvc_sha256 == expected_sha256,
        "H-29 local EHsvc probe must be re-reviewed if the binary hash changes",
    )
    audit_row = next(
        (line for line in audit_lines if re.match(r"^\|\s*\*\*H-29\*\*\s*\|", line)),
        None,
    )
    register_row = next((line for line in register_lines if line.startswith("| H-29 |")), None)
    require(
        audit_row is not None and register_row is not None,
        "H-29 local EHsvc probe must be linked from both issue registers",
    )
    audit_cells = markdown_cells(audit_row)
    register_cells = markdown_cells(register_row)
    require(
        len(audit_cells) == 6 and len(register_cells) == 4,
        "H-29 issue rows must preserve the canonical table shape",
    )
    evidence = audit_cells[3]
    evidence_requirements = (
        "`HackShield/ehsvc.dll`",
        expected_sha256,
        "ordinal 10",
        "operation 13",
        "RVA `0x4270`",
        "RVA `0x42A1`",
        "RVA `0x42A9`",
        "RVA `0x42F7`",
        "RVA `0x46DE..0x46E7`",
        "600B input",
        "602B",
        "400B",
        "offset 400",
        "v6`／`v23",
        "202B",
        "條件式靜態 extent comparison",
        "不證明此 DLL 在目標 client 被載入／由該 callback 呼叫",
        "實際 stack overwrite／memory corruption",
        "`HackShield-bypass-master`",
        "來源／版本／是否配對目標 client 均未驗證",
    )
    require(
        all(fragment in evidence for fragment in evidence_requirements),
        "H-29 must record the exact local EHsvc lead and its limited buffer-size observation",
    )
    limitation = audit_cells[4]
    require(
        "不作 stock-client ABI/runtime 證據" in limitation
        and "不代表 count 意義／上界或 server contract" in limitation,
        "H-29 must not treat the local EHsvc artifact as stock ABI, count-bound, or server-contract proof",
    )
    require(
        "🔶" in register_cells[1]
        and "count 意義／上界仍未知" in register_cells[2]
        and "來源／版本／目標配對未驗證" in register_cells[2]
        and "202B" in register_cells[2]
        and "不證明實際 stack overwrite／memory corruption" in register_cells[2]
        and "取得來源可驗證且與目標 client 配對的 EHsvc／ABI 證據" in register_cells[3],
        "docs/09 H-29 must retain the open count-bound issue and require provenance-verified ABI evidence",
    )
    marker = "2026-12-05 H-29 callback-library follow-up："
    note_start = next(
        (index for index, line in enumerate(register_lines) if line.startswith(marker)), None
    )
    require(
        note_start is not None, "docs/09 must include the dated H-29 callback-library evidence note"
    )
    note = markdown_paragraph_at(register_lines, note_start)
    note_requirements = (
        "ordinal 10",
        "operation 13",
        "RVA `0x32EE`",
        "RVA `0x4270`",
        "RVA `0x42A1`",
        "RVA `0x42A9`",
        "RVA `0x42F7`",
        "RVA `0x46DE..0x46E7`",
        "600B",
        "602B",
        "400B",
        "offset 400",
        "202B",
        "條件式靜態 extent comparison",
        "extent comparison／範圍算術",
        "實際 stack overwrite／memory corruption",
        "CodeView PDB",
        "HackShield-bypass-master",
        "來源／版本／是否配對目標 client 均未驗證",
        "沒有載入／執行 DLL",
        "count 欄位意義／上界",
    )
    require(
        all(fragment in note for fragment in note_requirements),
        "H-29 callback note must preserve static extents, provenance uncertainty, and non-execution boundary",
    )
    print(
        "PASS H-29 local EHsvc callback lead: pinned artifact, bounded claim, and open issue preserved"
    )


def check_server_module_line_counts(line_counts: dict[str, int], server_readme_text: str) -> None:
    """Keep the server README's per-module line metrics tied to the current source tree."""
    rows = server_readme_text.splitlines()
    for name, expected in line_counts.items():
        row = next((line for line in rows if line.startswith(f"| `{name}` |")), None)
        require(row is not None, f"server README is missing the `{name}` module row")
        cells = markdown_cells(row)
        require(
            len(cells) == 3 and cells[1] == f"{expected:,}",
            f"server README line count for {name} is stale: "
            f"expected {expected:,}, got {cells[1] if len(cells) > 1 else '(missing)'}",
        )


def check_docs_readme_smoke_count(smoke_test_count: int, docs_readme_text: str) -> None:
    """Keep the runnable quick-start's smoke-test count tied to test_smoke.py."""
    line = next(
        (
            line
            for line in docs_readme_text.splitlines()
            if line.startswith("# 5. 執行伺服器的 TCP/UDP loopback")
        ),
        None,
    )
    require(
        line is not None and f"目前 {smoke_test_count} 個測試案例" in line,
        "docs README quick-start smoke-test case count is stale",
    )


def check_docs_readme_audit_snapshot_date(
    docs_readme_text: str,
    open_register_text: str,
    chapter08_text: str,
    chapter13_text: str,
) -> None:
    """Pin current audit summaries to 2026-12-05 and reject any later dated snapshot."""
    snapshot_documents = (
        docs_readme_text,
        open_register_text,
        chapter08_text,
        chapter13_text,
    )
    snapshot_date = "2026-12-05"
    future_dates = sorted(
        {
            observed_date
            for text in snapshot_documents
            for observed_date in re.findall(r"(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)", text)
            if observed_date > snapshot_date
        }
    )
    require(
        docs_readme_text.count("> **狀態**（截至 2026-12-05）") == 1
        and docs_readme_text.count("> **全量對帳（截至 2026-12-05）**") == 1
        and docs_readme_text.count("> **2026-12-05 PID `6200/7012` parser-boundary follow-up**")
        == 1
        and "用途與範圍**：本章是截至 **2026-12-05**" in open_register_text
        and "| 本地驗證 | **2026-12-05 本地回歸重驗（含 M-16/M-19 domain/cross-document audit、TS Room chat/command-boundary、M-06/M-07 與 PID 6008/6010 follow-ups、ENet maintenance-task recovery）**"
        in open_register_text
        and "最新交叉複核截至 2026-12-05" in chapter08_text
        and "2026-12-05 本地收尾驗證：" in chapter08_text
        and "盤點日期：2026-12-05" in chapter13_text
        and "2026-12-05 本地重驗：" in chapter13_text
        and not future_dates,
        "current audit summaries must use 2026-12-05; future-dated snapshots are not current evidence",
    )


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
        and all(
            fragment in cells[3]
            for fragment in (
                "startup `sub_727FB0`",
                "Login+452",
                "sub_72BBB0",
                "本地 MD5 pass-count",
                "server 僅記錄已認證的 `3407`",
                "不獨立驗證",
                "client-side manifest reader",
                "server response builder 未實作",
                "省略 `3408`",
                "M-15 capture",
            )
        ),
        "docs/04 must distinguish both 3407 senders, log-only server handling, and unresolved 3408 response behavior",
    )
    omission_note = next(
        (
            " ".join(line.strip() for line in paragraph.splitlines() if line.strip())
            for paragraph in login_chapter.split("\n\n")
            if "省略 `3408`" in paragraph
        ),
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


def check_10021_10022_client_static_boundary(
    packet_families: list[str], appendix_a: list[str], appendix_b: list[str]
) -> None:
    """Do not turn adjacent 10021/10022 client paths into a server reply contract."""
    adjacency_note = next(
        (
            " ".join(line.strip() for line in paragraph.splitlines() if line.strip())
            for paragraph in "\n".join(packet_families).split("\n\n")
            if "PID 相鄰僅是機械線索" in paragraph
        ),
        None,
    )
    family_row = next(
        (line for line in packet_families if line.startswith("| `10010..10024` |")), None
    )
    shout_flow = next(
        (
            " ".join(line.strip() for line in paragraph.splitlines() if line.strip())
            for paragraph in "\n".join(packet_families).split("\n\n")
            if "client 靜態路徑可見 C->S `10021` sender" in paragraph
        ),
        None,
    )
    c2s_row = next((line for line in appendix_a if line.startswith("| `10021` |")), None)
    s2c_row = next((line for line in appendix_b if line.startswith("| `10022` |")), None)
    appendix_b_scope = next((line for line in appendix_b if "C->S PID 對照" in line), None)
    require(
        adjacency_note is not None
        and "C->S `10021`" in adjacency_note
        and "S->C `10022`" in adjacency_note
        and "不證明 server request/reply contract" in adjacency_note
        and family_row is not None
        and "全頻／全服喇叭 client 路徑" in family_row
        and "僅為 client 靜態證據" in family_row
        and "server request/reply semantics 未證" in family_row
        and shout_flow is not None
        and "不證明 server 對 `10021` 回覆 `10022`" in shout_flow
        and c2s_row is not None
        and "does not prove runtime reachability or server semantics" in c2s_row
        and s2c_row is not None
        and appendix_b_scope is not None
        and "不是 request/reply 證據" in appendix_b_scope,
        "Chapter 04 and TCP appendices must scope 10021/10022 to client-static sender/reader evidence, not a server reply contract",
    )
    print(
        "PASS 10021/10022 documentation: client-static sender/reader paths are not stated as a server reply contract"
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
        and 'errors="strict"' in h10_row,
        "H-10 must have one protocol CP950 source, catalog.py must import it, and Chapter 08 must document strict password encoding",
    )


def check_channel_config_validation(
    server_source: str,
    smoke_source: str,
    audit_lines: list[str],
    open_register: list[str],
    server_readme: str,
) -> None:
    """Keep channels.json strict, wire-representable, regression-tested, and documented."""
    h02_row = next((line for line in audit_lines if line.startswith("| H-02 |")), None)
    h02_cells = markdown_cells(h02_row) if h02_row is not None else []
    h20_row = next((line for line in audit_lines if line.startswith("| **H-20** |")), None)
    h20_cells = markdown_cells(h20_row) if h20_row is not None else []
    config_row = next((line for line in open_register if line.startswith("| Server 設定 |")), None)
    channel_int_source = server_source.split("def _channel_config_int(", 1)[1].split(
        "\ndef validate_channels", 1
    )[0]
    require(
        "def _channel_config_int(value: object, label: str, minimum: int, maximum: int) -> int:"
        in server_source
        and "if isinstance(value, bool) or not isinstance(value, int):" in channel_int_source
        and "_CHANNEL_I32_MIN = -(1 << 31)" in server_source
        and "_CHANNEL_I32_MAX = (1 << 31) - 1" in server_source
        and "_CHANNEL_U16_MAX = (1 << 16) - 1" in server_source
        and "_CHANNEL_U8_MAX = (1 << 8) - 1" in server_source
        and 'name.encode(ENCODING, errors="strict")' in server_source
        and "if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in c.name):" in server_source
        and "def _channel_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:"
        in server_source
        and "if key in result:" in server_source
        and "json.load(fh, object_pairs_hook=_channel_json_object)" in server_source
        and 'unknown_root = set(raw) - {"channels"}' in server_source
        and 'c.channel_id, f"channel[{pos}].channel_id", 1, _CHANNEL_I32_MAX' in server_source
        and 'c.max_load, f"channel_id={cid} max_load", 1, _CHANNEL_I32_MAX' in server_source
        and 'c.extra_u16, f"channel_id={cid} extra_u16", 0, _CHANNEL_U16_MAX' in server_source
        and 'c.flag65, f"channel_id={cid} flag65", 0, _CHANNEL_U8_MAX' in server_source
        and "emblem_flags = _channel_config_int(" in server_source
        and "c.emblem_flags" in server_source
        and 'f"channel_id={cid} emblem_flags"' in server_source
        and 'c.flags70, f"channel_id={cid} flags70", _CHANNEL_I32_MIN, _CHANNEL_I32_MAX'
        in server_source
        and 'c.flags74, f"channel_id={cid} flags74", _CHANNEL_I32_MIN, _CHANNEL_I32_MAX'
        in server_source
        and "if isinstance(c.is_open, bool):" in server_source
        and "if isinstance(c.is_mentor, bool):" in server_source
        and "wire_boundary = ChannelInfo(" in smoke_source
        and "channel_id=(1 << 31) - 1" in smoke_source
        and "self.assertEqual(len(checked_boundary.pack()), 78)" in smoke_source
        and "invalid_channel_fields = (" in smoke_source
        and '{"is_open": "false"}' in smoke_source
        and "invalid_channel_json = (" in smoke_source
        and '{"channels":[{"channel_id":1,"channel_id":2,"name":"duplicate"}]}' in smoke_source
        and "load_channels_json(channels_path)" in smoke_source
        and len(h02_cells) == 6
        and "✅" in h02_cells[-1]
        and "strict CP950" in " ".join(h02_cells)
        and "duplicate JSON key" in " ".join(h02_cells)
        and "wire integer widths" in " ".join(h02_cells)
        and len(h20_cells) == 6
        and "✅" in h20_cells[-1]
        and "signed-i32" in " ".join(h20_cells)
        and "bool／float／string coercion" in " ".join(h20_cells)
        and config_row is not None
        and "strict JSON" in config_row
        and "CP950" in config_row
        and "wire-field bounds" in config_row
        and "--channels-json" in server_readme
        and "duplicate keys" in server_readme
        and "silent type coercion" in server_readme,
        "H-02/H-20 channel JSON must reject ambiguous, non-CP950, wrongly typed, or out-of-wire-range values before startup",
    )
    print(
        "PASS channel JSON validation: duplicate/type/CP950/wire-width checks precede listener startup"
    )


def check_clientoption_ready_gate(server_source: str) -> None:
    """Keep Ready enforcement disabled by default and qualify the CLI evidence threshold."""
    tree = ast.parse(server_source)
    config = next(
        (
            node
            for node in tree.body
            if isinstance(node, ast.ClassDef) and node.name == "ServerConfig"
        ),
        None,
    )
    ready_field = (
        next(
            (
                node
                for node in config.body
                if isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == "require_ready"
            ),
            None,
        )
        if config is not None
        else None
    )
    ready_args = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "add_argument"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "--require-ready"
    ]
    help_text = (
        next(
            (
                keyword.value.value
                for keyword in ready_args[0].keywords
                if keyword.arg == "help"
                and isinstance(keyword.value, ast.Constant)
                and isinstance(keyword.value.value, str)
            ),
            "",
        )
        if len(ready_args) == 1
        else ""
    )
    action = (
        next(
            (
                keyword.value.value
                for keyword in ready_args[0].keywords
                if keyword.arg == "action"
                and isinstance(keyword.value, ast.Constant)
                and isinstance(keyword.value.value, str)
            ),
            "",
        )
        if len(ready_args) == 1
        else ""
    )
    require(
        ready_field is not None
        and isinstance(ready_field.value, ast.Constant)
        and ready_field.value.value is False
        and len(ready_args) == 1
        and action == "store_true"
        and "every client's effective m_Readybutton is runtime-confirmed nonzero" in help_text
        and ".opt contents alone do not count" in help_text,
        "H-26 Ready policy must remain opt-in and require runtime confirmation of every client's effective m_Readybutton",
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
    on_6040 = server_source.split("async def on_6040(", 1)[1].split("async def on_8750(", 1)[0]
    room_settings_test = smoke_source.split(
        "async def test_channel_isolation_room_settings_and_kick(", 1
    )[1].split("async def test_split_port_mode(", 1)[0]
    require(
        len(h27_cells) == 6
        and "🔶" in h27_cells[-1]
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
        and "idx = maps.index(room.map_id) if room.map_id in maps else (-1 if step > 0 else 0)"
        in server_source
        and "def _parse_room_maps(raw: str) -> tuple[int, ...]:" in server_source
        and "type=_parse_room_maps" in server_source
        and "default=DEFAULT_ROOM_MAPS" in server_source
        and "room_maps=args.room_maps" in server_source
        and "maps = self.server.cfg.room_maps" in server_source
        and "if len(p) != 4:" in on_6040
        and "delta not in (-1, 0, 1)" in on_6040
        and "malformed_6040" in room_settings_test
        and 'struct.pack("<ii", 1, 23)' in room_settings_test
        and "self.assertEqual(room.map_id, 17)" in room_settings_test
        and "self.assertEqual(validate_room_maps([0, 17, 0x7FFF]), (0, 17, 0x7FFF))" in smoke_source
        and "for invalid_room_maps in" in smoke_source
        and 'build_arg_parser().parse_args(["--room-maps", invalid_room_maps])' in smoke_source
        and "self.server.cfg.room_maps = (17, 23, 5)" in smoke_source
        and "for direction, expected_map_id in ((1, 23), (-1, 17), (-1, 5), (1, 17))"
        in smoke_source
        and "for direction, initial_map_id, expected_map_id in (" in room_settings_test
        and "(1, 1, 17)" in room_settings_test
        and "(-1, 1, 5)" in room_settings_test
        and "(1, 5, 17)" in room_settings_test
        and "向右先選首項、向左先選末項" in room_doc
        and "預設清單不是已證實的官服完整／合法地圖池" in room_doc
        and "--room-maps" in server_readme
        and "向右選首項、向左選末項" in server_readme
        and "不代表官服地圖池" in server_readme,
        "H-27 room-map cycle must be validated/configurable and documented as a private policy, not an official pool",
    )


def check_room_request_shape_guards(
    server_source: str,
    smoke_source: str,
    tcp_layouts: dict,
    audit_lines: list[str],
    register_lines: list[str],
    protocol_source: str,
    server_readme: str,
    c2s_appendix: list[str],
    docs_generator: str,
    launch_doc: str,
    room_doc: str,
) -> None:
    """Tie local room/detail request validation to generated client send lengths and regressions."""

    def function_sources(source: str) -> dict[str, str]:
        lines = source.splitlines(keepends=True)
        tree = ast.parse(source)
        return {
            node.name: "".join(lines[node.lineno - 1 : node.end_lineno])
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.end_lineno is not None
        }

    handlers = function_sources(server_source)
    tests = function_sources(smoke_source)
    protocol_handlers = function_sources(protocol_source)

    def lengths(pid: str) -> collections.Counter[int | None]:
        return collections.Counter(
            record.get("len") for record in tcp_layouts.get("c2s", {}).get(pid, [])
        )

    c2s_6032 = lengths("6032")
    require(
        c2s_6032 == collections.Counter({16: 2, 8: 1})
        and lengths("6031") == collections.Counter({4: 3})
        and lengths("6040") == collections.Counter({4: 1})
        and lengths("6173") == collections.Counter({33: 1})
        and lengths("6175") == collections.Counter({33: 1})
        and lengths("8750") == collections.Counter({1: 1})
        and lengths("8080") == collections.Counter({4: 1})
        and lengths("8082") == collections.Counter({4: 1}),
        "generated C2S layouts for 6031/6032/6040/6173/6175/8750/8080/8082 changed; re-review their source-backed request shapes",
    )

    on_6031 = handlers.get("on_6031", "")
    on_6032 = handlers.get("on_6032", "")
    on_6040 = handlers.get("on_6040", "")
    on_6173 = handlers.get("on_6173", "")
    on_6175 = handlers.get("on_6175", "")
    on_8750 = handlers.get("on_8750", "")
    on_8080 = handlers.get("on_8080", "")
    on_8082 = handlers.get("on_8082", "")
    room_test = tests.get("test_channel_isolation_room_settings_and_kick", "")
    password_room_test = tests.get(
        "test_m07_room_password_is_client_local_and_8005_join_omits_it", ""
    )
    detail_test = tests.get("test_lobby_oninit_sync_and_cursor_paging", "")
    observer_test = tests.get("test_r14_new_tab_create_join_and_observer_toggle", "")
    audit_rows = {
        key: next((line for line in audit_lines if line.startswith(prefix)), "")
        for key, prefix in {
            "F-20": "| **F-20** |",
            "M-06": "| M-06 |",
            "M-07": "| M-07 |",
            "M-08": "| M-08 |",
            "M-19": "| **M-19** |",
        }.items()
    }
    register_rows = {
        key: next((line for line in register_lines if line.startswith(f"| {key} |")), "")
        for key in ("F-20", "M-06", "M-07", "M-08", "M-19")
    }
    require(
        "if len(p) != 4:" in on_6031
        and "malformed_6031" in room_test
        and "a.send(6031, malformed_6031)" in room_test
        and "if len(p) not in (8, 16):" in on_6032
        and "if (len(p) == 8 and kind != 0) or (len(p) == 16 and kind != 1):" in on_6032
        and "malformed_6032" in room_test
        and "max_players_before_bad_6032" in room_test
        and "if len(p) != 4:" in on_6040
        and "if len(p) != 33:" in on_6173
        and "if len(p) != 33:" in on_6175
        and "malformed_title" in room_test
        and "a.send(pid, malformed_title)" in room_test
        and "team_packet" in room_test
        and "team_packet, 0), (-1, 0)" in room_test
        and "if len(p) != 4:" in on_6040
        and "delta not in (-1, 0, 1)" in on_6040
        and "malformed_6040" in room_test
        and "for malformed_8080" in detail_test
        and "for malformed_8082" in detail_test
        and "if len(p) != 4:" in on_8080
        and "if len(p) == 4:" in on_8082
        and "elif len(p) == 12:" in on_8082
        and "other lengths are rejected" in on_8082
        and "not evidence of a stock-client sender or official contract" in on_8082
        and "if len(p) != 1 or p[0] not in (0, 1):" in on_8750
        and "malformed_8750" in observer_test
        and all(
            fragment in audit_rows["F-20"]
            for fragment in (
                "6032` 僅接受靜態 sender 證實的 8B `kind=0`／16B `kind=1` 組合",
                "6040` 僅接受 4B `-1/0/+1`",
            )
        )
        and all(
            fragment in audit_rows["M-08"]
            for fragment in (
                "local exact-12B opaque echo",
                "後者不代表有 stock-client 12B sender 或官方 contract",
                "其他長度丟棄",
            )
        )
        and "8750` 收緊為恰 1B 且值為 0/1 的 bool" in audit_rows["M-19"]
        and "6032` 僅接受靜態 sender 證實的 8B `kind=0`／16B `kind=1`" in register_rows["F-20"]
        and "8082` 12B 只作本地相容 echo，不是 client sender 證據" in register_rows["M-08"]
        and "8750` 僅接受恰 1B 的 0/1 bool" in register_rows["M-19"],
        "F-20/M-08/M-19 room request-length handling must match static layouts, local regressions, and evidence labels",
    )

    c2s_4003 = tcp_layouts.get("c2s", {}).get("4003", [])
    room_invite_record = next(
        (record for record in c2s_4003 if record.get("fn") == "00825E40"), None
    )
    invite_parser = protocol_handlers.get("parse_4003_room_invite", "")
    on_4003 = handlers.get("on_4003", "")
    on_5503 = handlers.get("on_5503", "")
    on_8005 = handlers.get("on_8005", "")
    join_room = handlers.get("join_room", "")
    readme_4003 = next(
        (line for line in server_readme.splitlines() if line.startswith("| `4003`")), ""
    )
    appendix_4003 = next((line for line in c2s_appendix if line.startswith("| `4003` |")), "")
    m06_text = " ".join(markdown_cells(audit_rows["M-06"]))
    m07_text = " ".join(markdown_cells(audit_rows["M-07"]))
    launch_doc_flat = re.sub(r"\s+", " ", launch_doc)
    room_doc_flat = re.sub(r"\s+", " ", room_doc)
    require(
        collections.Counter(record.get("len") for record in c2s_4003)
        == collections.Counter({15: 1, 19: 3})
        and room_invite_record is not None
        and room_invite_record.get("len") == 19
        and any(
            write.get("off") == 4 and write.get("width") == 15
            for write in room_invite_record.get("writes", [])
        )
        and "if len(p) != 19:" in invite_parser
        and "mode not in (0, 1, 2)" in invite_parser
        and "target = read_cstr(p[4:19])" in invite_parser
        and "if not target:" in invite_parser
        and "mode, target = parse_4003_room_invite(p)" in on_4003
        and "except ValueError as exc:" in on_4003
        and 'dst.channel_id != self.channel_id or dst.stage != "lobby":' in on_4003
        and "build_5002(3, sender" in on_4003
        and "if len(p) != 15:" in on_5503
        and "target_name = read_cstr(p)" in on_5503
        and "if not target_name:" in on_5503
        and "for mode, payload in invite_payloads.items()" in room_test
        and "parse_4003_room_invite(payload)" in room_test
        and "for malformed_invite in" in room_test
        and "a.send(4003, invite_payloads[0])" in room_test
        and "for malformed_kick in" in room_test
        and 'b.send(5503, cstr("TestPlayer", 15))' in room_test
        and 'host.send(6053, cstr("local-only", 17))' in password_room_test
        and "room_update[45:62]" in password_room_test
        and 'join_request = struct.pack("<ii", 0, room_no)' in password_room_test
        and "len(join_request), 8" in password_room_test
        and "guest.send(8005, join_request)" in password_room_test
        and "self.assertIs(guest_state.room, room)" in password_room_test
        and len(markdown_cells(appendix_4003)) == 7
        and "15, 19" in markdown_cells(appendix_4003)[1]
        and "19B `{i32 mode @0, char[15] target @4}`" in markdown_cells(appendix_4003)[5]
        and "19B `{i32 mode @0, char[15] target @4}`" in docs_generator
        and "PID 4003 also has distinct 15B and other 19B sender records"
        in markdown_cells(appendix_4003)[5]
        and "`4003`（Room `/invite` 19B：`i32 mode@0`＋`char[15] target@4`" in readme_4003
        and "靜態 sender mode 0/1/2" in readme_4003
        and "未驗 stock-client runtime" in readme_4003
        and "19B `{i32 mode@0, char[15] target@4}`" in launch_doc_flat
        and "此 slash sender mode 為 0/1/2" in launch_doc_flat
        and "未證明為同一交易" in launch_doc_flat
        and "本地 loopback regression 不等同 stock-client/runtime capture（M-15）"
        in launch_doc_flat
        and "19B `{i32 mode@0 (sender values 0/1/2), char[15] target@4}`" in room_doc_flat
        and "同 PID 的 15B／其他 19B sender records 未推定為相同邀請交易" in room_doc_flat
        and "本地 loopback regression 不等同 stock-client/runtime capture（M-15）" in room_doc_flat
        and "只是 `LOG.info` 空殼" not in m06_text
        and "6038` 21B" not in m06_text
        and "4003` 16B" not in m06_text
        and "19B `{i32 mode@0, char[15] target@4}`" in m06_text
        and "3505/3506" in m06_text
        and "loopback tests 不等同 M-15" in m06_text
        and "19B `{i32 mode@0, char[15]@4}`" in register_rows["M-06"]
        and "其他 19B sender layouts" in register_rows["M-06"]
        and "3505/3506" in register_rows["M-06"]
        and "`8002 @45`" in m07_text
        and "`8005{0, room_no}`" in m07_text
        and "client-local `strcmp`" in m07_text
        and "同 Lobby 可讀明文" in m07_text
        and "M-19" in m07_text
        and "M-08" in m07_text
        and "password" not in join_room.casefold()
        and 'room_no = struct.unpack_from("<i", p, 4)[0]' in on_8005
        and "8002 @45" in register_rows["M-07"]
        and "server 無法獨立驗證" in register_rows["M-07"]
        and "不猜新格式" in register_rows["M-07"],
        "M-06/M-07 room feature rows must match sender layouts, guarded local handlers, password limits, tests, and docs",
    )
    print(
        "PASS M-06/M-07 crosswalk: 4003 exact Room invite layout and residuals match source/tests; password-room local-only limitation stays explicit"
    )
    print(
        "PASS room/detail request boundaries: generated 6031/6032/6040/6173/6175/8750/808x lengths match local guards and regressions"
    )


def check_enet_maintenance_task_policy(
    enet_source: str,
    smoke_source: str,
    server_readme: str,
    p2p_doc: str,
    audit_lines: list[str],
    register_lines: list[str],
) -> None:
    """Guard ENet maintenance retry, cancellation, and background-error diagnostics."""
    enet_tree = ast.parse(enet_source)
    enet_protocol = next(
        (
            node
            for node in enet_tree.body
            if isinstance(node, ast.ClassDef) and node.name == "ENetStunProtocol"
        ),
        None,
    )
    enet_methods = {
        node.name: node
        for node in (enet_protocol.body if enet_protocol is not None else [])
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    connection_made = enet_methods.get("connection_made")
    close_method = enet_methods.get("close")
    maintenance_done = enet_methods.get("_on_maintain_task_done")
    maintenance_loop = enet_methods.get("_maintain_loop")
    connection_made_code = ast.unparse(connection_made) if connection_made is not None else ""
    close_code = ast.unparse(close_method) if close_method is not None else ""
    maintenance_done_code = ast.unparse(maintenance_done) if maintenance_done is not None else ""
    maintenance_log_call = next(
        (
            node
            for node in (ast.walk(maintenance_done) if maintenance_done is not None else [])
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "LOG"
            and node.func.attr == "error"
        ),
        None,
    )
    maintenance_send_try = next(
        (
            node
            for node in (ast.walk(maintenance_loop) if maintenance_loop is not None else [])
            if isinstance(node, ast.Try)
            and any(
                isinstance(handler.type, ast.Name) and handler.type.id == "OSError"
                for handler in node.handlers
            )
            and any(
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr == "_send_raw"
                for call in ast.walk(node)
            )
        ),
        None,
    )
    maintenance_send_oserror = next(
        (
            handler
            for handler in (maintenance_send_try.handlers if maintenance_send_try else [])
            if isinstance(handler.type, ast.Name)
            and handler.type.id == "OSError"
            and handler.name == "exc"
        ),
        None,
    )
    maintenance_cancel_handler = next(
        (
            handler
            for node in (ast.walk(maintenance_loop) if maintenance_loop is not None else [])
            if isinstance(node, ast.Try)
            for handler in node.handlers
            if isinstance(handler.type, ast.Attribute)
            and isinstance(handler.type.value, ast.Name)
            and handler.type.value.id == "asyncio"
            and handler.type.attr == "CancelledError"
        ),
        None,
    )
    h14_audit_row = next(
        (line for line in audit_lines if re.match(r"^\|\s*\*\*H-14\*\*\s*\|", line)),
        None,
    )
    h14_audit_cells = markdown_cells(h14_audit_row) if h14_audit_row is not None else []
    p2p_doc_normalized = normalize_markdown_prose(p2p_doc)
    require(
        connection_made is not None
        and "self._maintain_task.set_name" in connection_made_code
        and "enet-stun-maintenance" in connection_made_code
        and "self._maintain_task.add_done_callback(self._on_maintain_task_done)"
        in connection_made_code
        and "self._maintain_task.cancel()" in close_code
        and "self._maintain_task = None" in close_code
        and "if task.cancelled():" in maintenance_done_code
        and "task.exception()" in maintenance_done_code
        and "self._maintain_task = None" in maintenance_done_code
        and "task.get_name()" in maintenance_done_code
        and "type(exc).__name__" in maintenance_done_code
        and maintenance_log_call is not None
        and len(maintenance_log_call.args) == 3
        and isinstance(maintenance_log_call.args[0], ast.Constant)
        and maintenance_log_call.args[0].value == "[%s] ENet STUN maintenance task failed (%s)"
        and ast.unparse(maintenance_log_call.args[1]) == "task.get_name()"
        and ast.unparse(maintenance_log_call.args[2]) == "type(exc).__name__"
        and maintenance_send_oserror is not None
        and "ENet STUN retransmit send failed (%s)" in ast.unparse(maintenance_send_oserror)
        and maintenance_cancel_handler is not None
        and any(
            isinstance(node, ast.Raise) and node.exc is None
            for node in maintenance_cancel_handler.body
        )
        and "private UDP send details" in smoke_source
        and "private maintenance task details" in smoke_source
        and "self.assertEqual(retry_attempts, 2)" in smoke_source
        and "self.assertIsNone(retry_enet._maintain_task)" in smoke_source
        and "self.assertTrue(retry_task.cancelled())" in smoke_source
        and "self.assertEqual(unhandled, [])" in smoke_source
        and "ENet maintenance OSError retry and background-task error retrieval" in server_readme
        and "maintenance task completion callback retrieves unexpected exceptions"
        in p2p_doc_normalized
        and "2026-12-05 ENet maintenance-task reliability follow-up" in "\n".join(register_lines)
        and "Task exception was never retrieved" in "\n".join(register_lines)
        and len(h14_audit_cells) == 6
        and "maintenance task failures are retrieved and class-only logged" in h14_audit_cells[-1],
        "ENet maintenance must survive transient send OSErrors and retrieve/class-only log unexpected task failures",
    )


def check_p2p_relay_whitelist(
    relay_source: str,
    handshake_source: str,
    p2p_doc: str,
    server_readme: str,
    enet_source: str,
    smoke_source: str,
    protocol_source: str,
    server_source: str,
    audit_lines: list[str],
    register_lines: list[str],
) -> None:
    """Keep relay whitelist descriptions aligned with its IP-only, non-authenticating boundary."""
    relay_tree = ast.parse(relay_source)
    relay_doc = re.sub(r"\s+", " ", ast.get_docstring(relay_tree) or "")
    require(
        "only from that player's TCP peer IP" in relay_doc
        and "normalized STUN `pub_ip` is included only when it equals the same TCP peer IP"
        in relay_doc
        and "LAN `loc_ip`" in relay_doc
        and "excluded from the relay whitelist" in relay_doc
        and "source-port migration only from the same canonical IPv4 address" in relay_doc
        and "traffic admitted by the whitelist" in relay_doc
        and "This IP-only ACL is not account authentication" in relay_doc
        and "sources behind the same public IPv4 are indistinguishable" in relay_doc
        and "can claim or migrate its learned UDP endpoint" in relay_doc
        and "no per-player relay token" in relay_doc
        and "public/LAN/TCP IPs" not in relay_doc,
        "p2p_relay.py module docstring must describe the TCP-peer-only whitelist, exclude LAN loc_ip, and retain canonical-IPv4-only port migration",
    )

    enet_tree = ast.parse(enet_source)
    check_enet_maintenance_task_policy(
        enet_source, smoke_source, server_readme, p2p_doc, audit_lines, register_lines
    )
    canonicalizer = next(
        (
            node
            for node in enet_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "canonical_p2p_ipv4"
        ),
        None,
    )
    canonicalizer_code = ast.unparse(canonicalizer) if canonicalizer is not None else ""
    canonicalizer_last = (
        canonicalizer.body[-1] if canonicalizer is not None and canonicalizer.body else None
    )
    require(
        "if not isinstance(value, str)" in canonicalizer_code
        and "address = ipaddress.ip_address(value)" in canonicalizer_code
        and "if isinstance(address, ipaddress.IPv4Address)" in canonicalizer_code
        and "if address.ipv4_mapped is not None" in canonicalizer_code
        and "return str(address.ipv4_mapped)" in canonicalizer_code
        and isinstance(canonicalizer_last, ast.Return)
        and isinstance(canonicalizer_last.value, ast.Constant)
        and canonicalizer_last.value.value == ""
        and "::ffff:203.0.113.50" in smoke_source
        and "2001:db8::50" in smoke_source
        and "client P2P backend uses IPv4" in smoke_source,
        "canonical_p2p_ipv4 must normalize mapped peers, reject native IPv6, and retain regression coverage",
    )

    protocol_tree = ast.parse(protocol_source)
    backend_validator = next(
        (
            node
            for node in protocol_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "validate_p2p_backend"
        ),
        None,
    )
    backend_code = ast.unparse(backend_validator) if backend_validator is not None else ""
    require(
        "if isinstance(value, bool) or not isinstance(value, int)" in backend_code
        and "if value != NET_TYPE_ENET" in backend_code
        and "return value" in backend_code
        and "config.p2p_net_type = validate_p2p_backend(config.p2p_net_type)" in server_source
        and "self.net_type = validate_p2p_backend(net_type)" in handshake_source
        and 'for invalid_backend in (True, 2.0, "2")' in smoke_source
        and '{"p2p_net_type": True}' in smoke_source
        and '{"p2p_net_type": 2.0}' in smoke_source,
        "P2P backend policy must fail fast for bool/non-integer/unimplemented types in direct config and handshake",
    )

    handshake_tree = ast.parse(handshake_source)
    handshake_class = next(
        (
            node
            for node in handshake_tree.body
            if isinstance(node, ast.ClassDef) and node.name == "GameStartHandshake"
        ),
        None,
    )
    allowed_ips = (
        next(
            (
                node
                for node in handshake_class.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == "_allowed_ips"
            ),
            None,
        )
        if handshake_class is not None
        else None
    )
    allowed_ips_code = ast.unparse(allowed_ips) if allowed_ips is not None else ""
    require(
        "peer_ip = canonical_p2p_ipv4(p.conn.peer_ip)" in allowed_ips_code
        and "ips = {peer_ip} if peer_ip else set()" in allowed_ips_code
        and "p.stun.pub_ip == peer_ip" in allowed_ips_code
        and "ips.add(p.stun.pub_ip)" in allowed_ips_code
        and "return ips" in allowed_ips_code
        and "loc_ip" not in allowed_ips_code,
        "GameStartHandshake._allowed_ips must whitelist the TCP peer IP only and must not add LAN loc_ip",
    )

    relay_class = next(
        (
            node
            for node in relay_tree.body
            if isinstance(node, ast.ClassDef) and node.name == "_RelaySideProtocol"
        ),
        None,
    )
    datagram_received = (
        next(
            (
                node
                for node in relay_class.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == "datagram_received"
            ),
            None,
        )
        if relay_class is not None
        else None
    )
    relay_ingress_code = ast.unparse(datagram_received) if datagram_received is not None else ""
    require(
        "src_ip = canonical_p2p_ipv4(addr[0])" in relay_ingress_code
        and "if not src_ip or src_ip not in allowed:" in relay_ingress_code
        and "if canonical_p2p_ipv4(known[0]) != src_ip:" in relay_ingress_code,
        "relay ingress must authorize by source IP and restrict port migration to that same IP",
    )
    send_try = (
        next(
            (
                node
                for node in ast.walk(datagram_received)
                if isinstance(node, ast.Try)
                and any(
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "sendto"
                    for call in ast.walk(node)
                )
            ),
            None,
        )
        if datagram_received is not None
        else None
    )
    send_error_handler = next(
        (
            handler
            for handler in (send_try.handlers if send_try is not None else [])
            if isinstance(handler.type, ast.Name) and handler.type.id == "OSError"
        ),
        None,
    )
    top_level_body = datagram_received.body if datagram_received is not None else []
    send_try_index = next(
        (index for index, node in enumerate(top_level_body) if node is send_try), -1
    )
    last_active_index = next(
        (
            index
            for index, node in enumerate(top_level_body)
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Attribute) and target.attr == "last_active"
                for target in node.targets
            )
        ),
        -1,
    )
    forwarded_index = next(
        (
            index
            for index, node in enumerate(top_level_body)
            if isinstance(node, ast.AugAssign)
            and isinstance(node.target, ast.Attribute)
            and node.target.attr == "forwarded"
        ),
        -1,
    )
    dropped_on_send_error = bool(
        send_error_handler
        and any(
            isinstance(node, ast.AugAssign)
            and isinstance(node.target, ast.Attribute)
            and node.target.attr == "dropped"
            for node in ast.walk(send_error_handler)
        )
        and any(isinstance(node, ast.Return) for node in ast.walk(send_error_handler))
    )
    require(
        send_try is not None
        and send_error_handler is not None
        and dropped_on_send_error
        and send_try_index >= 0
        and last_active_index > send_try_index
        and forwarded_index > last_active_index
        and "injected relay send failure" in smoke_source
        and "self.assertEqual(failed_pair.dropped, 1)" in smoke_source
        and "self.assertEqual(failed_pair.forwarded, 0)" in smoke_source
        and "self.assertEqual(failed_pair.last_active, last_active_before)" in smoke_source
        and "self.assertEqual(successful_pair.dropped, 0)" in smoke_source
        and "self.assertEqual(successful_pair.forwarded, 1)" in smoke_source
        and "self.assertGreater(successful_pair.last_active, success_last_active_before)"
        in smoke_source,
        "relay send outcome accounting must update activity/forwarded only after successful send, "
        "count sync failures as drops, and test both paths",
    )

    d18_audit_row = next((line for line in audit_lines if line.startswith("| **D-18** |")), None)
    d18_register_row = next((line for line in register_lines if line.startswith("| D-18 |")), None)
    p2p_doc_text = normalize_markdown_prose(p2p_doc)
    require(
        "來源 IP whitelist **只含該玩家的 TCP `peer_ip`**" in p2p_doc_text
        and "已驗證的 `loc_ip` 供直連打洞使用，**不加入 relay whitelist**" in p2p_doc_text
        and "同一白名單 IP 允許來源 port 更新" in p2p_doc_text
        and "D-18③ 身份限制" in p2p_doc_text
        and "不是帳號認證" in p2p_doc_text
        and "同一 public IPv4" in p2p_doc_text
        and "來源 whitelist 僅含已驗證 TCP peer IP" in server_readme
        and "故意排除供直連用的 LAN `loc_ip`" in server_readme
        and "same canonical-IPv4 port migration" in server_readme
        and "不是帳號認證" in server_readme
        and "同一 public IPv4" in server_readme
        and d18_audit_row is not None
        and "P2P UDP relay 僅以來源 public IPv4 whitelist" in d18_audit_row
        and "共享 public IPv4" in d18_audit_row
        and "同 IP port migration" in d18_audit_row
        and d18_register_row is not None
        and "同 IP source-port migration" in d18_register_row
        and "client/protocol token" in d18_register_row
        and "D-18③ limitation" in smoke_source
        and 'same_ip_protocol.datagram_received(b"same-ip-source", ("127.0.0.1", 20003))'
        in smoke_source
        and 'self.assertEqual(successful_pair.peer_addr["bob"], ("127.0.0.1", 20003))'
        in smoke_source
        and "self.assertEqual(successful_pair.forwarded, 2)" in smoke_source,
        "P2P docs and D-18 must state that shared-public-IPv4 relay ingress is not account authentication and retain a same-IP migration regression",
    )
    print(
        "PASS P2P endpoint policy: canonical IPv4 filtering is documented as non-authenticating; same-IP endpoint migration has a regression"
    )


def check_p2p_32109_mismatch_fallback(
    handshake_source: str,
    protocol_source: str,
    smoke_source: str,
    p2p_doc: str,
) -> None:
    """Keep the client's 4B stale-speed sentinel from satisfying the server's SPEED gate."""
    handshake_tree = ast.parse(handshake_source)
    handshake_class = next(
        (
            node
            for node in handshake_tree.body
            if isinstance(node, ast.ClassDef) and node.name == "GameStartHandshake"
        ),
        None,
    )
    handle_packet = (
        next(
            (
                node
                for node in handshake_class.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == "handle_packet"
            ),
            None,
        )
        if handshake_class is not None
        else None
    )

    def is_pid_32109(node: ast.AST) -> bool:
        test = node.test if isinstance(node, ast.If) else None
        return (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and test.left.id == "pid"
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq)
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value == 32109
        )

    speed_branch = (
        next(
            (
                node
                for node in ast.walk(handle_packet)
                if isinstance(node, ast.If) and is_pid_32109(node)
            ),
            None,
        )
        if handle_packet is not None
        else None
    )
    fallback = (
        next(
            (
                node
                for node in speed_branch.body
                if isinstance(node, ast.If)
                and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Call)
                and isinstance(node.test.left.func, ast.Name)
                and node.test.left.func.id == "len"
                and len(node.test.left.args) == 1
                and isinstance(node.test.left.args[0], ast.Name)
                and node.test.left.args[0].id == "payload"
                and len(node.test.ops) == 1
                and isinstance(node.test.ops[0], ast.Eq)
                and len(node.test.comparators) == 1
                and isinstance(node.test.comparators[0], ast.Constant)
                and node.test.comparators[0].value == 4
            ),
            None,
        )
        if speed_branch is not None
        else None
    )
    fallback_returns_true = bool(
        fallback
        and any(
            isinstance(node, ast.Return)
            and isinstance(node.value, ast.Constant)
            and node.value.value is True
            for node in fallback.body
        )
    )
    speed_calls = (
        [node for node in ast.walk(speed_branch) if isinstance(node, ast.Call)]
        if speed_branch is not None
        else []
    )
    parse_call = next(
        (
            node
            for node in speed_calls
            if isinstance(node.func, ast.Name) and node.func.id == "parse_32109"
        ),
        None,
    )
    accept_call = next(
        (
            node
            for node in speed_calls
            if isinstance(node.func, ast.Attribute) and node.func.attr == "_accept"
        ),
        None,
    )

    protocol_tree = ast.parse(protocol_source)
    parse_32109_fn = next(
        (
            node
            for node in protocol_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "parse_32109"
        ),
        None,
    )
    has_four_byte_sentinel = bool(
        parse_32109_fn
        and any(
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Compare)
            and isinstance(node.test.left, ast.Call)
            and isinstance(node.test.left.func, ast.Name)
            and node.test.left.func.id == "len"
            and len(node.test.left.args) == 1
            and isinstance(node.test.left.args[0], ast.Name)
            and node.test.left.args[0].id == "p"
            and len(node.test.ops) == 1
            and isinstance(node.test.ops[0], ast.Eq)
            and len(node.test.comparators) == 1
            and isinstance(node.test.comparators[0], ast.Constant)
            and node.test.comparators[0].value == 4
            and any(
                isinstance(child, ast.Return)
                and isinstance(child.value, ast.Tuple)
                and len(child.value.elts) == 2
                and isinstance(child.value.elts[0], ast.Name)
                and child.value.elts[0].id == "seq"
                and isinstance(child.value.elts[1], ast.List)
                and not child.value.elts[1].elts
                for child in ast.walk(node)
            )
            for node in ast.walk(parse_32109_fn)
        )
    )
    require(
        fallback_returns_true
        and parse_call is not None
        and accept_call is not None
        and fallback.lineno < parse_call.lineno < accept_call.lineno
        and has_four_byte_sentinel
        and "policy_hs.seq = 0" in smoke_source
        and "policy_hs.phase = StartPhase.SPEED" in smoke_source
        and 'self.assertTrue(policy_hs.handle_packet(no_stun.account, 32109, b"\\x00" * 4))'
        in smoke_source
        and "self.assertIsNone(no_stun.speed)" in smoke_source
        and "self.assertFalse(policy_hs.done)" in smoke_source
        and "full 8B zero-peer report at sequence zero" in smoke_source
        and "self.assertEqual(no_stun.speed, {})" in smoke_source
        and "sub_83DB10" in p2p_doc
        and "4B `{0}`" in p2p_doc
        and "即使房間 u32 seq 已回繞至 0" in p2p_doc
        and "等待完整報告或 timeout" in p2p_doc,
        "32109 4B sequence-mismatch sentinel must be ignored (not complete SPEED), with seq-wrap regression and evidence-boundary documentation",
    )
    print(
        "PASS P2P 32109 fallback: 4B stale-sequence sentinel cannot complete SPEED, including seq=0 wrap"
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
        elif (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            name, value = node.targets[0].id, node.value
        else:
            continue
        if name in {
            "CHAR_TYPE_IDS",
            "CHAR_POSITION_IDS",
            "MIN_CHAR_HEIGHT_CM",
            "MAX_CHAR_HEIGHT_CM",
            "DEFAULT_CHAR_TYPE",
            "DEFAULT_CHAR_POSITION",
            "DEFAULT_CHAR_HEIGHT_CM",
        }:
            constants[name] = ast.literal_eval(value) if value is not None else None
    server_source_flat = re.sub(r"\s+", " ", server_source)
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
        (
            node
            for node in server_tree.body
            if isinstance(node, ast.ClassDef) and node.name == "ServerConfig"
        ),
        None,
    )
    cfg_fields = (
        {
            node.target.id: node.value
            for node in cfg_class.body
            if cfg_class is not None
            and isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
        }
        if cfg_class is not None
        else {}
    )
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
        (
            node
            for node in server_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "main"
        ),
        None,
    )
    config_builder = next(
        (
            node
            for node in server_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "_build_server_config_from_args"
        ),
        None,
    )
    config_call = (
        next(
            (
                node
                for node in ast.walk(config_builder)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "ServerConfig"
            ),
            None,
        )
        if config_builder is not None
        else None
    )
    builder_calls = (
        [
            node
            for node in ast.walk(main_fn)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_build_server_config_from_args"
        ]
        if main_fn is not None
        else []
    )
    config_keywords = (
        {kw.arg: kw.value for kw in config_call.keywords if kw.arg is not None}
        if config_call is not None
        else {}
    )
    main_wiring = {
        "default_char_type": isinstance(config_keywords.get("default_char_type"), ast.Attribute)
        and config_keywords["default_char_type"].attr == "default_char_type",
        "default_char_position": isinstance(
            config_keywords.get("default_char_position"), ast.Attribute
        )
        and config_keywords["default_char_position"].attr == "default_char_position",
        "default_char_height": isinstance(config_keywords.get("default_char_height"), ast.Attribute)
        and config_keywords["default_char_height"].attr == "default_char_height",
    }
    auto_create_value = config_keywords.get("auto_create_char")
    auto_create_wired = (
        isinstance(auto_create_value, ast.UnaryOp)
        and isinstance(auto_create_value.op, ast.Not)
        and isinstance(auto_create_value.operand, ast.Attribute)
        and auto_create_value.operand.attr == "no_auto_create_char"
    )

    h03_row = next((line for line in audit_lines if line.startswith("| H-03 |")), None)
    h03_cells = markdown_cells(h03_row) if h03_row is not None else []
    h03_register = next((line for line in open_register if line.startswith("| H-03 |")), None)
    smoke_tree = ast.parse(smoke_source)
    cfg_count_test = any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "assertEqual"
        and len(node.args) >= 2
        and isinstance(node.args[0], ast.Call)
        and isinstance(node.args[0].func, ast.Name)
        and node.args[0].func.id == "len"
        and len(node.args[0].args) == 1
        and isinstance(node.args[0].args[0], ast.Name)
        and node.args[0].args[0].id == "cfg_fields"
        and isinstance(node.args[1], ast.Constant)
        and node.args[1].value == 67
        for node in ast.walk(smoke_tree)
    )
    require(
        constants == expected_constants
        and all(actual_defaults.get(field) == value for field, value in expected_defaults.items())
        and cfg_class is not None
        and len(cfg_fields) == 67
        and cfg_count_test
        and config_builder is not None
        and config_call is not None
        and len(builder_calls) == 1
        and all(main_wiring.values())
        and auto_create_wired
        and "def validate_default_char_template(" in server_source
        and "isinstance(value, bool) or not isinstance(value, int) or value not in choices"
        in server_source
        and "config.default_char_type, config.default_char_position, config.default_char_height"
        in server_source_flat
        and "--default-char-type" in server_source
        and "choices=CHAR_TYPE_IDS" in server_source
        and "--default-char-position" in server_source
        and "choices=CHAR_POSITION_IDS" in server_source
        and "--default-char-height" in server_source
        and "range(MIN_CHAR_HEIGHT_CM, MAX_CHAR_HEIGHT_CM + 1)" in server_source
        and "default_char_type=args.default_char_type" in server_source
        and "default_char_position=args.default_char_position" in server_source
        and "default_char_height=args.default_char_height" in server_source
        and "if not acct.chars and self.cfg.auto_create_char:" in server_source
        and "if self.cfg.auto_create_char else []" in server_source_flat
        and "if self.cfg.auto_create_char:" in server_source
        and "self.cfg.default_char_type if char_type is None else char_type" in server_source
        and "self.cfg.default_char_position if position is None else position" in server_source
        and "self.cfg.default_char_height if height is None else height" in server_source
        and server_source.count("self.cfg.default_char_type if char_type is None else char_type")
        == 2
        and server_source.count("self.cfg.default_char_position if position is None else position")
        == 2
        and server_source.count("self.cfg.default_char_height if height is None else height") == 2
        and "char_type=char_type, face=0, height=height, position=position" in server_source_flat
        and "CREATE_CHAR_HEIGHT_INPUT_MIN_CM = 120" in server_source
        and "CREATE_CHAR_HEIGHT_INPUT_MAX_CM = 220" in server_source
        and "def normalize_create_char_height_cm(height: int) -> int:" in server_source
        and "height = normalize_create_char_height_cm(height)" in server_source
        and "validate_default_char_template(5, 2, MAX_CHAR_HEIGHT_CM)" in smoke_source
        and "normalize_create_char_height_cm(raw_height)" in smoke_source
        and "sync_template = template_server.get_or_create_account" in smoke_source
        and "get_or_create_account_async(" in smoke_source
        and "auto_create_char=False" in smoke_source
        and 'no_auto_reload.accounts["emptytemplate"].chars, []' in smoke_source
        and "restored.char_type, restored.position, restored.height" in smoke_source
        and "--no-auto-create-char" in smoke_source
        and len(h03_cells) == 6
        and "🔶" in h03_cells[-1]
        and "--default-char-type/--default-char-position/--default-char-height" in h03_cells[4]
        and "非官方值" in h03_cells[-1]
        and "120..220" in h03_cells[4]
        and h03_register is not None
        and "🔶" in h03_register
        and "--default-char-type" in h03_register
        and "--no-auto-create-char" in h03_register
        and "私服相容政策" in h03_register
        and "不是已證官方規則" in h03_register
        and "67/67 欄位已接到 `main()`" in "\n".join(open_register)
        and "--default-char-type" in server_readme
        and "不是已證的官服預設" in server_readme
        and "ServerConfig` 67/67 欄" in server_readme
        and "`ServerConfig` **67/67 欄接 CLI**" in docs_readme,
        "H-03 starter template must remain validated/configurable, distinguish auto-create from client creation, and stay marked as private policy pending external evidence",
    )


def check_tcp_auth_resource_policy(
    server_source: str,
    protocol_source: str,
    storage_source: str,
    smoke_source: str,
    audit_lines: list[str],
    open_register: list[str],
    server_readme: str,
    docs_readme: str,
) -> None:
    """Keep F-42 resource guards and H-11 signed-i32 currency bounds tied to tests/docs."""
    smoke_source_flat = re.sub(r"\s+", " ", smoke_source)
    f42_row = next((line for line in audit_lines if line.startswith("| **F-42** |")), None)
    f42_cells = markdown_cells(f42_row) if f42_row is not None else []
    register_text = normalize_markdown_prose("\n".join(open_register))
    smoke_tree = ast.parse(smoke_source)
    test_names = {
        node.name
        for node in ast.walk(smoke_tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name.startswith("test_")
    }
    required_source = (
        "DEFAULT_MAX_TCP_CONNECTIONS = 1_024",
        "MAX_CONFIGURED_TCP_CONNECTIONS = 65_536",
        "DEFAULT_TCP_BACKLOG = 100",
        "TCP_STREAM_READER_LIMIT = 16 * 1_024",
        "MAX_AUTH_ATTEMPTS_PER_MINUTE = 1_000_000",
        "AUTH_RATE_LIMIT_MAX_IPS = 4_096",
        "DEFAULT_AUTH_KDF_CONCURRENCY = 4",
        "MAX_AUTH_KDF_CONCURRENCY = 32",
        "MAX_C2S_PAYLOAD_FIELD_VALUE = 0xFFFF",
        "def normalize_cli_max_c2s_payload(value: object) -> int:",
        "auth_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False, compare=False)",
        "self._auth_kdf_semaphore = asyncio.Semaphore(config.max_auth_kdf_concurrency)",
        "self._auth_attempt_limiter = AuthAttemptLimiter(",
        "if not self._auth_attempt_limiter.allow(peer_ip):",
        "async with acct.auth_lock:",
        "asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))",
        "await self.server._run_auth_kdf(",
        "backlog=self.cfg.tcp_backlog,",
        "limit=TCP_STREAM_READER_LIMIT,",
        "len(self._conn_tasks) >= self.cfg.max_tcp_connections",
        "task = asyncio.create_task(self._serve_client(reader, writer, port))",
        "for writer in tuple(self._conn_writers):",
        "config.max_c2s_payload, 0, MAX_C2S_PAYLOAD_FIELD_VALUE",
        "--max-auth-kdf-concurrency",
        "--auth-attempts-per-minute",
        "--max-tcp-connections",
        "--tcp-backlog",
        "if not isinstance(config, ServerConfig):",
        "for flag_name in (",
        'config.port = _validate_port("port", config.port)',
        'config.db_path = _validate_config_path("db_path", config.db_path)',
        'config.initial_bp = _normalize_initial_balance("initial_bp", config.initial_bp)',
        'config.initial_sp = _normalize_initial_balance("initial_sp", config.initial_sp)',
        "config.stat_collect_timeout = min(",
        "config.max_match_play_sec = min(",
        "max_stat_per_min and max_match_play_sec produce a non-finite match cap",
    )
    auth_start = server_source.find("    async def authenticate_login(")
    auth_end = server_source.find("\n    async def ", auth_start + 1)
    auth_body = server_source[auth_start : auth_end if auth_end >= 0 else None]
    rate_gate_position = auth_body.find("self._auth_attempt_limiter.allow(peer_ip)")
    account_lookup_position = auth_body.find("acct = self.accounts.get(name)")
    admission_start = server_source.find("    def _on_client(")
    admission_end = server_source.find("\n    async def _serve_client(", admission_start + 1)
    admission_body = server_source[admission_start : admission_end if admission_end >= 0 else None]
    cap_position = admission_body.find("len(self._conn_tasks) >= self.cfg.max_tcp_connections")
    task_position = admission_body.find("asyncio.create_task(self._serve_client(")
    require(
        len(f42_cells) == 6
        and "✅" in f42_cells[-1]
        and all(
            fragment in f42_cells[-1]
            for fragment in (
                "本地 hardening",
                "不是官服容量／client wire limit",
                "分散式／SYN flood",
                "上限 65,535 僅依 encrypted frame u16 length-field representational ceiling",
            )
        )
        and all(fragment in server_source for fragment in required_source)
        and rate_gate_position >= 0
        and account_lookup_position > rate_gate_position
        and cap_position >= 0
        and task_position > cap_position
        and "token-based layer re-auth does not call this gate" in server_source
        and "Every attempt reaching authenticate_login consumes" in server_source
        and "test_auth_attempt_limits_registration_race_and_kdf_cancellation" in test_names
        and "test_tcp_admission_cap_and_shutdown_closes_pre_auth_clients" in test_names
        and '"wrong", "198.51.100.20"' in smoke_source_flat
        and '"correct", "::ffff:198.51.100.20"' in smoke_source_flat
        and "normalize_cli_max_c2s_payload(65_535)" in smoke_source
        and "TCPPacketCoder(0x1234, 0x5678).client_send(4321, max_field_payload)" in smoke_source
        and "TCPPacketCoder(0x1234, 0x5678).server_recv(encoded)" in smoke_source
        and 'b"x" * 65_536' in smoke_source
        and "normalize_cli_max_c2s_payload(65_536)" in smoke_source
        and 'FreeStyleServer(ServerConfig(db_path="", max_c2s_payload=65_535))' in smoke_source
        and 'FreeStyleServer(ServerConfig(db_path="", max_c2s_payload=0))' in smoke_source
        and '{"max_c2s_payload": 65_536}' in smoke_source
        and "normalize_cli_max_c2s_payload(True)" in smoke_source
        and "16 KiB StreamReader watermark" in f42_cells[-1]
        and "ServerConfig` 67/67 欄" in server_readme
        and all(
            flag in server_readme
            for flag in (
                "--max-tcp-connections",
                "--tcp-backlog",
                "--auth-attempts-per-minute",
                "--auth-attempt-burst",
                "--max-auth-kdf-concurrency",
                "--max-c2s-payload",
            )
        )
        and "ServerConfig` 66/66" in register_text
        and "| Server 設定 | `ServerConfig` 67/67 欄位已接到 `main()`" in register_text
        and "本地政策，不是官服容量或 wire limit" in register_text
        and "u16 length-field 的 representational ceiling" in register_text
        and "非 stock-client/server 接受上限或官方容量／wire limit" in register_text
        and "F-01..F-43（42 ✅／1 🔶）" in docs_readme
        and "ServerConfig` **67/67 欄接 CLI**" in docs_readme,
        "F-42 TCP/auth limits, direct ServerConfig validation, bounded KDF paths, u16 payload ceiling, regression coverage, and private-policy evidence boundary drifted",
    )

    h11_row = next((line for line in audit_lines if line.startswith("| **H-11** |")), None)
    h11_cells = markdown_cells(h11_row) if h11_row is not None else []
    require(
        "MAX_CURRENCY_I32 = (1 << 31) - 1" in protocol_source
        and "def validate_currency_i32(" in protocol_source
        and "def normalize_currency_i32(" in protocol_source
        and 'normalize_currency_i32(points, name="points")' in protocol_source
        and 'normalize_currency_i32(cash, name="cash")' in protocol_source
        and 'normalize_currency_i32(sp, name="sp")' in protocol_source
        and "bp=min(MAX_CURRENCY_I32, character.bp + bp_gain)" in server_source
        and "bp=min(MAX_CURRENCY_I32, ch.bp + refund)" in server_source
        and "def _stored_currency_i32(value: object, label: str) -> int:" in storage_source
        and "normalize_currency_i32(int(value), name=label)" in storage_source
        and 'validate_currency_i32(ch.bp, name=f"characters[{slot}].bp")' in storage_source
        and 'validate_currency_i32(ch.sp, name=f"characters[{slot}].sp")' in storage_source
        and '_stored_currency_i32(arow["points"]' in storage_source
        and '_stored_currency_i32(arow["cash"]' in storage_source
        and "if not isinstance(config, ServerConfig):" in server_source
        and "config.gm_accounts = frozenset(name.casefold() for name in config.gm_accounts)"
        in server_source
        and "invalid_direct_config = (" in smoke_source
        and '{"initial_bp": MAX_CURRENCY_I32 + 1}' in smoke_source
        and '{"initial_sp": MAX_CURRENCY_I32 + 1}' in smoke_source
        and 'for column in ("bp", "sp")' in smoke_source
        and smoke_source.count('for column in ("points", "cash")') >= 2
        and 'row for row in store.load_all() if row["account"] == "legacy_currency"' in smoke_source
        and "build_6011(replace(currency_char, bp=MAX_CURRENCY_I32 + 1))" in smoke_source
        and "build_6011(replace(currency_char, sp=MAX_CURRENCY_I32 + 1))" in smoke_source
        and "build_6077(0, MAX_CURRENCY_I32 + 1)" in smoke_source
        and 'build_6039_user_info("Currency", bp=MAX_CURRENCY_I32 + 1)' in smoke_source
        and "MAX_CURRENCY_I32 - 100" in smoke_source
        and "self.assertEqual(a_ch1.bp, MAX_CURRENCY_I32)" in smoke_source
        and "MAX_CURRENCY_I32 - sell_refund + 1" in smoke_source
        and "MAX_CURRENCY_I32 + 1" in smoke_source
        and len(h11_cells) == 6
        and "✅" in h11_cells[-1]
        and "signed-i32" in h11_row
        and "飽和" in h11_row
        and "BP/SP" in register_text
        and "signed-i32" in register_text
        and "signed-i32" in server_readme
        and "MAX_CURRENCY_I32" in server_readme,
        "H-11 BP/SP must remain bounded across direct config, storage, credit paths, packet builders, tests and docs",
    )
    print(
        "PASS H-11 signed-i32 currency: direct config, persisted balances, settlement/sales, and packet builders are bounded"
    )


def check_15001_password_auth(
    sender_records: list[dict[str, object]],
    ui_source: str,
    sender_source: str,
    startup_source: str,
    startup_caller_source: str,
    protocol_source: str,
    server_source: str,
    smoke_source: str,
    audit_lines: list[str],
    open_register: list[str],
    login_doc: str,
    launch_doc: str,
    server_readme: str,
    docs_generator: str,
    appendix_a: list[str],
) -> None:
    """Reconcile client 15001 password bytes, parser/auth policy, tests and evidence limits."""
    sender = next((row for row in sender_records if row.get("fn") == "00728EC0"), None)
    writes = sender.get("writes", []) if isinstance(sender, dict) else []
    write_by_offset = {row.get("off"): row for row in writes if isinstance(row, dict)}
    direct_callers = set(sender.get("callers_1", [])) if isinstance(sender, dict) else set()
    second_order_callers = set(sender.get("callers_2", [])) if isinstance(sender, dict) else set()
    static_caller_evidence = (
        {"00727FB0", "00728BA0"}.issubset(direct_callers)
        and "0072A910" in second_order_callers
        and "sub_728EC0((int)v44)" in startup_source
        and "CInterfaceLayer_Login::sub_72A910" in startup_caller_source
        and "v19[189] == 0" in startup_caller_source
        and "sub_727FB0(v19, a2)" in startup_caller_source
    )
    ui_evidence = all(
        fragment in ui_source
        for fragment in (
            'sub_C3B7F0(v17, "textinput_login_pass")',
            "memset((void *)(v21 + 1457), 0, 0x21u)",
            "strncpy((char *)(v20 + 1457), v2, 0x20u)",
            "strlen((const char *)(v19 + 1416)) != 0",
            "strlen((const char *)(v18 + 1457)) != 0",
            "sub_728EC0((int)v17)",
        )
    )
    sender_evidence = all(
        fragment in sender_source
        for fragment in (
            "_BYTE v11[197]",
            "memcpy(&v11[86], (const void *)(v7 + 1416), 0x29u)",
            "memcpy(&v11[127], (const void *)(v6 + 1457), 0x21u)",
            "sub_C6E600(15001, v12 - v11, v11)",
        )
    )
    parser_start = protocol_source.find("def parse_15001_request(")
    parser_end = protocol_source.find("\ndef parse_32118(", parser_start + 1)
    parser = protocol_source[parser_start : parser_end if parser_end >= 0 else None]
    handler_start = server_source.find("    async def on_15001(")
    handler_end = server_source.find("\n    async def on_1031(", handler_start + 1)
    handler = server_source[handler_start : handler_end if handler_end >= 0 else None]
    fresh_login_start = server_source.find("    async def _do_login(")
    fresh_login_end = server_source.find("\n    async def ", fresh_login_start + 1)
    fresh_login = server_source[
        fresh_login_start : fresh_login_end if fresh_login_end >= 0 else None
    ]
    fresh_login_flat = re.sub(r"\s+", " ", fresh_login)
    auth_start = server_source.find("    async def _authenticate_account_locked(")
    auth_end = server_source.find("\n    async def authenticate_login(", auth_start + 1)
    auth_body = server_source[auth_start : auth_end if auth_end >= 0 else None]
    strict_no_bind = (
        'if self.cfg.auth_mode == "strict":\n                    return None, -3' in auth_body
    )
    f22_row = next((line for line in audit_lines if line.startswith("| **F-22** |")), None)
    f22_cells = markdown_cells(f22_row) if f22_row is not None else []
    m15_row = next((line for line in open_register if line.startswith("| M-15 |")), None)
    login_doc_prose = normalize_markdown_prose(login_doc)
    launch_doc_prose = normalize_markdown_prose(launch_doc)
    server_readme_prose = normalize_markdown_prose(server_readme)
    web_doc_start = login_doc.find("## 7. 外部／網頁登入")
    web_doc_prose = normalize_markdown_prose(
        login_doc[web_doc_start:] if web_doc_start >= 0 else ""
    )
    appendix_row = next((line for line in appendix_a if line.startswith("| `15001` |")), None)
    f22_test_start = smoke_source.find("    async def test_p1a_preauth_gates_handshake_and_limits(")
    f22_test_end = smoke_source.find("\n    async def ", f22_test_start + 1)
    f22_test = smoke_source[f22_test_start : f22_test_end if f22_test_end >= 0 else None]

    require(
        sender is not None
        and sender.get("len") == 197
        and static_caller_evidence
        and write_by_offset.get(86, {}).get("width") == 41
        and "1416" in str(write_by_offset.get(86, {}).get("src", ""))
        and write_by_offset.get(127, {}).get("width") == 33
        and "1457" in str(write_by_offset.get(127, {}).get("src", ""))
        and ui_evidence
        and sender_evidence
        and "if len(payload) != 197:" in parser
        and "version_raw = payload[:16]" in parser
        and "version_ok=(version_raw == expected_version)" in parser
        and "account_input=read_cstr(payload[86:127])" in parser
        and "password=read_cstr(payload[127:160])" in parser
        and "await self._do_login(req.account_input, req.version_ok, req.password)" in handler
        and strict_no_bind
        and "if self.cfg.strict_version and not req.version_ok:" in handler
        and "await self._do_login(req.account_input, req.version_ok, req.password)" in handler
        and 'self.cfg.auth_mode == "open" and not self._is_loopback()' in fresh_login_flat
        and "not self.cfg.allow_remote_open_login" in fresh_login_flat
        and "parse_15001_request(p, expected_version=self.cfg.client_version)" in handler
        and 'parse_15001_request(make_15001("web_acct", "pw"))' in f22_test
        and "request[127:160] = cstr(password, 33)" in f22_test
        and 'blank_web.send(15001, make_15001("empty_web", ""))' in f22_test
        and 'wrong_web.send(15001, make_15001("web_acct", "wrong"))' in f22_test
        and 'valid_web.send(15001, make_15001("web_acct", "pw"))' in f22_test
        and 'self.cfg.auth_mode = "strict"' in f22_test
        and 'strict_unbound.send(15001, make_15001("strict_unbound", "attacker-chosen"))'
        in f22_test
        and "self.assertFalse(strict_unbound_acct.pw_hash)" in f22_test
        and 'version=b"\\x00" * 16' in f22_test
        and len(f22_cells) == 6
        and "✅" in f22_cells[-1]
        and "15001" in f22_cells[2]
        and "@127" in f22_cells[3]
        and "parse_15001_request" in f22_cells[-1]
        and "stock-client" in f22_cells[-1]
        and "sub_72A910" in f22_cells[-1]
        and "runtime dispatch" in f22_cells[-1]
        and "strict unknown／無密碼既有帳號拒絕" in f22_cells[-1]
        and m15_row is not None
        and "15001" in m15_row
        and "@127" in m15_row
        and "M-15" in m15_row
        and "⚠️" in m15_row
        and "sub_72A910" in m15_row
        and "runtime dispatch" in m15_row
        and "textinput_login_pass" in web_doc_prose
        and "mgr+1457" in web_doc_prose
        and "sub_72A910" in web_doc_prose
        and "sub_727FB0" in web_doc_prose
        and "virtual dispatch" in web_doc_prose
        and "@127" in web_doc_prose
        and "stock-client" in web_doc_prose
        and "M-15" in web_doc_prose
        and "無密碼 hash 的舊帳號亦回" in login_doc_prose
        and "`15001` 固定 197B" in launch_doc_prose
        and "@127" in launch_doc_prose
        and "sub_72A910" in launch_doc_prose
        and "runtime dispatch" in launch_doc_prose
        and "register/strict" in launch_doc_prose
        and "authenticate_login" in launch_doc_prose
        and "只接受已有密碼 hash 的帳號" in launch_doc_prose
        and "@127 password[33]" in docs_generator
        and "sub_72A910" in docs_generator
        and "source call graph" in docs_generator
        and appendix_row is not None
        and "+127[33]" in appendix_row
        and "@127 password[33]" in appendix_row.casefold()
        and "sub_72A910" in appendix_row
        and "source call graph" in appendix_row
        and "password" in server_readme_prose
        and "@127[33]" in server_readme_prose
        and "sub_72A910" in server_readme_prose
        and "runtime dispatch" in server_readme_prose
        and "未設密碼亦拒絕" in server_readme_prose
        and "stock-client" in server_readme_prose
        and "M-15" in server_readme_prose
        and "15001` 無密碼欄位" not in launch_doc_prose
        and "15001` 新帳號矛盾" not in "| **F-22** |" + (f22_row or "")
        and "15001` 無密碼欄位" not in server_readme_prose
        and "無密碼欄位" not in docs_generator,
        "F-22 15001 must preserve the statically evidenced @127 password, exact parser/auth policy, regressions, corrected docs, and unresolved stock-client runtime boundary",
    )
    print(
        "PASS F-22 15001: @127 password sender/parser/auth policy and tests align; stock-client runtime remains unverified"
    )


def check_remote_open_fresh_login_policy(
    python_server: str,
    python_smoke: str,
    ts_config: str,
    ts_server: str,
    ts_main: str,
    ts_config_tests: str,
    ts_tests: str,
    audit_lines: list[str],
    register_lines: list[str],
    login_doc: str,
    launch_doc: str,
    server_readme: str,
    ts_readme: str,
    docs_readme: str,
) -> None:
    """Tie F-43's remote open-mode fresh-login gate to both ports, tests, and docs."""
    python_tree = ast.parse(python_server)
    python_classes = {
        node.name: node for node in python_tree.body if isinstance(node, ast.ClassDef)
    }
    config_class = python_classes.get("ServerConfig")
    config_field = (
        next(
            (
                node
                for node in config_class.body
                if isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == "allow_remote_open_login"
            ),
            None,
        )
        if config_class is not None
        else None
    )
    default_is_false = (
        config_field is not None
        and isinstance(config_field.annotation, ast.Name)
        and config_field.annotation.id == "bool"
        and isinstance(config_field.value, ast.Constant)
        and config_field.value.value is False
    )
    connection_class = python_classes.get("ClientConnection")
    python_methods = {
        node.name: node
        for node in (connection_class.body if connection_class else [])
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    def py_method(name: str) -> str:
        node = python_methods.get(name)
        return ast.get_source_segment(python_server, node) if node is not None else ""

    fresh_login = py_method("_do_login")
    fresh_login_flat = re.sub(r"\s+", " ", fresh_login)
    login_1003 = py_method("on_1003")
    login_15001 = py_method("on_15001")
    config_validation = next(
        (
            node
            for node in python_tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "_validate_server_config"
        ),
        None,
    )
    config_validation_source = (
        ast.get_source_segment(python_server, config_validation)
        if config_validation is not None
        else ""
    )
    storage_auth_arguments = next(
        (
            node
            for node in python_tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "_add_storage_auth_arguments"
        ),
        None,
    )
    remote_open_argument_calls = (
        [
            node
            for node in ast.walk(storage_auth_arguments)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "--allow-remote-open-login"
        ]
        if storage_auth_arguments is not None
        else []
    )
    remote_open_cli_flag_is_boolean = len(remote_open_argument_calls) == 1 and any(
        keyword.arg == "action"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value == "store_true"
        for keyword in remote_open_argument_calls[0].keywords
    )
    config_builder = next(
        (
            node
            for node in python_tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "_build_server_config_from_args"
        ),
        None,
    )
    config_builder_calls = (
        [
            node
            for node in ast.walk(config_builder)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "ServerConfig"
        ]
        if config_builder is not None
        else []
    )
    remote_open_cli_value_is_wired = len(config_builder_calls) == 1 and any(
        keyword.arg == "allow_remote_open_login"
        and isinstance(keyword.value, ast.Attribute)
        and keyword.value.attr == "allow_remote_open_login"
        and isinstance(keyword.value.value, ast.Name)
        and keyword.value.value.id == "args"
        for keyword in config_builder_calls[0].keywords
    )
    smoke_tree = ast.parse(python_smoke)
    smoke_test_node = next(
        (
            node
            for node in ast.walk(smoke_tree)
            if isinstance(node, ast.AsyncFunctionDef)
            and node.name == "test_p1a_preauth_gates_handshake_and_limits"
        ),
        None,
    )
    smoke_test = ast.get_source_segment(python_smoke, smoke_test_node) if smoke_test_node else ""
    f43_start = smoke_test.find("# F-43:")
    f43_end = smoke_test.find("# F-22b:", f43_start + 1)
    smoke_f43 = smoke_test[f43_start : f43_end if f43_end >= 0 else None]
    smoke_f43_flat = re.sub(r"\s+", " ", smoke_f43)

    ts_default = "allowRemoteOpenLogin: false" in ts_config
    ts_validation = 'typeof config.allowRemoteOpenLogin !== "boolean"' in ts_config
    ts_cli = (
        'case "--allow-remote-open-login": config.allowRemoteOpenLogin = true; break;' in ts_main
    )

    def ts_method(name: str, next_name: str) -> str:
        start = ts_server.find(f"  private async {name}(")
        end = ts_server.find(f"\n  private async {next_name}(", start + 1)
        return ts_server[start : end if end >= 0 else None] if start >= 0 else ""

    ts_login_1003 = ts_method("handle1003", "handle15001")
    ts_login_15001 = ts_method("handle15001", "handle1023")
    ts_fresh_login = ts_method("doFreshLogin", "handleEnterChannel")
    ts_test_start = ts_tests.find(
        'test("requires an explicit opt-in for remote open-mode fresh logins"'
    )
    ts_test_end = ts_tests.find("\n  test(", ts_test_start + 1)
    ts_f43_test = ts_tests[ts_test_start : ts_test_end if ts_test_end >= 0 else None]
    ts_config_cli_test = (
        'parseArgs(["--auth-mode", "open", "--allow-remote-open-login"])' in ts_config_tests
        and "DEFAULT_SERVER_CONFIG.allowRemoteOpenLogin).toBe(false)" in ts_config_tests
    )

    f43_row = next((line for line in audit_lines if line.startswith("| **F-43** |")), None)
    f43_cells = markdown_cells(f43_row) if f43_row is not None else []
    top_f_summary = next(
        (line for line in register_lines if line.startswith("| 功能／錯誤 **F** |")), None
    )
    f43_is_open = any(line.startswith("| F-43 |") for line in register_lines)
    f43_validation_marker = "2026-12-05 F-43 open-mode fresh-login validation："
    f43_validation_starts = [
        index for index, line in enumerate(register_lines) if line.startswith(f43_validation_marker)
    ]
    f43_validation_notes = [
        markdown_paragraph_at(register_lines, index) for index in f43_validation_starts
    ]
    f43_docs = normalize_markdown_prose(
        "\n".join(
            (
                login_doc,
                launch_doc,
                server_readme,
                ts_readme,
                docs_readme,
                *register_lines,
            )
        )
    )
    checks = {
        "Python default false": default_is_false,
        "Python direct-config bool validation": (
            '"allow_remote_open_login"' in config_validation_source
            and "if not isinstance(getattr(config, flag_name), bool):" in config_validation_source
        ),
        "Python CLI opt-in wiring": (
            remote_open_cli_flag_is_boolean and remote_open_cli_value_is_wired
        ),
        "Python fresh-login gate": (
            'self.cfg.auth_mode == "open" and not self._is_loopback()' in fresh_login_flat
            and "not self.cfg.allow_remote_open_login" in fresh_login_flat
            and "self.send(1004, build_1004_error(-3))" in fresh_login_flat
            and "self._close_after_flush = True" in fresh_login_flat
        ),
        "Python credential-first 1003": (
            "has_cred = bool(req.session_token)" in login_1003
            and "await self._enter_lobby(acct, red.channel_id)" in login_1003
            and login_1003.find("if has_cred:")
            < login_1003.rfind(
                "await self._do_login(req.account_input, req.version_ok, req.password)"
            )
            and login_1003.find("await self._enter_lobby(acct, red.channel_id)")
            < login_1003.rfind(
                "await self._do_login(req.account_input, req.version_ok, req.password)"
            )
            and "await self._do_login(req.account_input, req.version_ok, req.password)"
            in login_15001
        ),
        "Python default-deny negative control and status": (
            'await self._restart_server(auth_mode="open", allow_insecure_reauth=True)'
            in smoke_f43_flat
            and "allow_remote_open_login=True"
            not in smoke_f43_flat.split(
                'await self._restart_server(auth_mode="open", allow_remote_open_login=True)', 1
            )[0]
            and '"open_remote_normal"' in smoke_f43_flat
            and '"open_remote_web"' in smoke_f43_flat
            and "remote_open.expect(1004), 0)[0], -3" in smoke_f43_flat
            and "self.assertNotIn(account_name, self.server.accounts)" in smoke_f43_flat
        ),
        "Python loopback and credential re-auth bypass": (
            "local_open.expect(1004)" in smoke_f43_flat
            and re.search(
                r"remote_reauth\.send\s*\(\s*1003\s*,\s*build_1003\s*\(",
                smoke_f43,
            )
            is not None
            and "remote_reauth.expect(1024), 0)[0], 0" in smoke_f43_flat
        ),
        "Python explicit opt-in matrix": (
            'await self._restart_server(auth_mode="open", allow_remote_open_login=True)'
            in smoke_f43_flat
            and "remote_open_1003.expect(1004), 0)[0], 0" in smoke_f43_flat
            and "remote_open_15001.expect(1004), 0)[0], 0" in smoke_f43_flat
        ),
        "TypeScript default/validation/CLI tests": (
            ts_default and ts_validation and ts_cli and ts_config_cli_test
        ),
        "TypeScript fresh-login gate": (
            'this.config.authMode === "open" && !isLoopback(connection.peerIp)' in ts_fresh_login
            and "!this.config.allowRemoteOpenLogin" in ts_fresh_login
            and "connection.send(1004, build1004Error(-3))" in ts_fresh_login
            and "connection.closeAfterFlush()" in ts_fresh_login
        ),
        "TypeScript credential-first 1003": (
            "const fallback = this.authenticateSession(request.sessionToken, ticket, request.accountInput)"
            in ts_login_1003
            and "this.enterLobby(connection, fallback.account);" in ts_login_1003
            and ts_login_1003.find("this.enterLobby(connection, fallback.account);")
            < ts_login_1003.find(
                "return this.doFreshLogin(connection, request.accountInput, request.password, request.versionOk);"
            )
            and "return this.doFreshLogin(connection, request.accountInput, request.password, request.versionOk);"
            in ts_login_1003
            and "return this.doFreshLogin(connection, request.accountInput, request.password, request.versionOk);"
            in ts_login_15001
        ),
        "TypeScript default-deny/loopback/opt-in tests": (
            'authMode: "open", pbkdf2Iterations: 1000' in ts_f43_test
            and 'memoryConnection("203.0.113.9")' in ts_f43_test
            and 'memoryConnection("127.0.0.1")' in ts_f43_test
            and 'memoryConnection("203.0.113.11")' in ts_f43_test
            and "expect(credentialedReauth.sent[0]!.pid).toBe(1024)" in ts_f43_test
            and "allowRemoteOpenLogin: true" in ts_f43_test
            and "handlePacket(webRemote.connection, 15001" in ts_f43_test
            and "expect(denied.store.getAccount(account)).toBeNull()" in ts_f43_test
        ),
        "F-43 register row and local-only boundary": (
            f43_row is not None
            and len(f43_cells) == 6
            and "✅" in f43_cells[-1]
            and "--allow-remote-open-login" in f43_cells[-1]
            and "allow-insecure-reauth" in f43_cells[2]
            and "stock-client runtime" in f43_cells[-1]
            and "官方部署政策" in f43_cells[-1]
            and top_f_summary is not None
            and "43 項：42 ✅、1 🔶" in top_f_summary
            and "open-mode fresh-login gate" in top_f_summary
            and not f43_is_open
        ),
        "F-43 docs and current counts": (
            "F-43" in f43_docs
            and "--allow-remote-open-login" in f43_docs
            and "allow-insecure-reauth" in f43_docs
            and "credential re-auth" in f43_docs
            and "ticket/token" in f43_docs
            and "112 IDs／30 未結案" in normalize_markdown_prose(docs_readme)
            and "67/67" in server_readme
            and "--allow-remote-open-login" in ts_readme
        ),
        "F-43 validation record and evidence boundary": (
            len(f43_validation_notes) == 1
            and all(
                fragment in f43_validation_notes[0]
                for fragment in (
                    "auth_mode=open",
                    "non-loopback fresh `1003`／`15001` 預設拒絕",
                    "`--allow-remote-open-login` 明確 opt-in",
                    "有效 ticket/token `1003` re-auth",
                    "`--allow-insecure-reauth`",
                    "不同的 `6385`／`1023` 風險政策",
                    "warnings-as-errors Python unittest **169/169**",
                    "44 smoke＋125 RE；coverage audit tests 46/46",
                    "TypeScript `npm run typecheck`",
                    "Bun `npm test` **32 pass／0 fail／434 expect calls**",
                    "`ServerConfig` 67/67",
                    "F/M/D/H 維持 112 IDs／82 ✅／30 未結案",
                    "F-01..F-43 為 42 ✅／1 🔶",
                    "本輪未重跑完整 source-derived generator chain",
                    "未新增 handler 或改合法 wire behavior",
                    "不是 stock-client runtime、外網或官方部署政策證據",
                )
            )
        ),
    }
    require(
        all(checks.values()),
        "F-43 remote open-mode fresh-login policy, credentialed re-auth bypass, tests, or evidence boundary drifted; "
        f"failed={sorted(name for name, passed in checks.items() if not passed)}",
    )
    print(
        "PASS F-43 remote open-mode fresh login: Python/TypeScript default-deny, explicit opt-in, credential re-auth bypass, and local-only evidence boundary align"
    )


def check_typescript_packet_route_inventory(
    python_server_source: str,
    ts_server_source: str,
    ts_room_service_source: str,
    ledger_text: str,
    register_lines: list[str],
) -> None:
    """Recompute explicit Python on_<PID> vs TypeScript numeric dispatch-set difference."""
    python_tree = ast.parse(python_server_source)
    python_ids = {
        int(match.group(1))
        for node in ast.walk(python_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and (match := re.fullmatch(r"on_(\d+)", node.name)) is not None
    }

    ts_ids: set[int] = set()
    for source in (ts_server_source, ts_room_service_source):
        _, _, code_only = mask_typescript_comments_and_strings(source)
        ts_ids.update(int(value) for value in re.findall(r"\bpid\s*===?\s*(\d+)\b", code_only))

    missing = sorted(python_ids - ts_ids)
    extra = sorted(ts_ids - python_ids)
    route_list = ", ".join(f"`{pid}`" for pid in missing)
    expected_inventory_line = f"Python-only explicit method IDs (**{len(missing)}**): {route_list}."
    normalized_ledger = normalize_markdown_prose(ledger_text)
    require(
        len(python_ids) == 113
        and len(ts_ids) == 32
        and len(python_ids & ts_ids) == 32
        and len(missing) == 81
        and not extra,
        "TypeScript explicit route inventory changed; reclassify every Python handler and refresh the ledger: "
        f"python={len(python_ids)}, ts={len(ts_ids)}, missing={len(missing)}, extra={extra}",
    )
    require(
        expected_inventory_line in normalized_ledger,
        "TypeScript port ledger Python-only handler ID inventory is stale",
    )
    route_note_marker = "2026-12-05 TypeScript packet-route set-difference snapshot："
    route_notes = [
        markdown_paragraph_at(register_lines, index)
        for index, line in enumerate(register_lines)
        if line.startswith(route_note_marker)
    ]
    require(
        len(route_notes) == 1
        and all(
            fragment in route_notes[0]
            for fragment in (
                "113 個 Python AST `on_<PID>` methods",
                "32 個 TypeScript explicit numeric route comparisons",
                "81 個 Python method ID 未出現在 TS dispatch set",
                "不是 81 個已證實應回覆的功能缺陷",
                "不涵蓋 method body 的語義等價、動態 route 或 stock-client reachability",
                "完整 ID 清單見",
            )
        ),
        "docs/09 TypeScript route-difference note is missing its counts or semantic caveats",
    )
    print(
        "PASS TypeScript packet-route inventory: 113 Python on_<PID> methods, 32 explicit TypeScript routes, "
        "81 Python-only IDs (route difference, not a feature-defect count)"
    )


def check_typescript_port_gap_inventory(
    ts_readme: str,
    register_lines: list[str],
    channels_config: str,
    main_source: str,
    config_source: str,
    storage_source: str,
    packet_source: str,
    starter_template_source: str,
    server_source: str,
    server_tests: str,
    config_tests: str,
    storage_tests: str,
    password_source: str,
    chapter8: str,
    room_service: str,
    room_tests: str,
    binary_source: str,
    cp950_overrides: str,
    codec_tests: str,
    ledger_text: str,
    python_server_source: str,
    python_smoke_tests: str,
) -> None:
    """Keep the incremental TypeScript port's explicitly known omissions visible and bounded."""
    chapter8_lines = chapter8.splitlines()
    chapter8_prose = normalize_markdown_prose(chapter8)
    ts_readme_prose = normalize_markdown_prose(ts_readme)
    gap_start = ts_readme.find("The port is **not the complete server yet**.")
    gap_end = ts_readme.find("\n## Module boundaries", gap_start + 1)
    gap_text = normalize_markdown_prose(ts_readme[gap_start : gap_end if gap_end >= 0 else None])
    required_gap = (
        "does not implement password verification",
        "password changes",
        "kicking",
        "observers",
        "invitations",
        "private whispers",
        "administrative chat-command suite",
        "start/P2P handshake",
        "game/result transitions",
        "full race/permission policy",
        "Full character create/delete/lock flows",
        "inventory and shop operations",
        "the separate M-11 gifting transaction",
        "P2P ENet/STUN/relay",
        "match lifecycle/settlement",
        "remaining Python handler surface",
        "Room/team title changes",
        "6173/6175",
    )
    require(
        gap_start >= 0 and all(fragment in gap_text for fragment in required_gap),
        "server-ts README known subsystem-omission scope is stale or incomplete",
    )
    require(
        all(
            fragment in ts_readme_prose
            for fragment in (
                "6031` settings refresh",
                "6032` size/mode changes",
                "6040` private map-cycle controls",
                "6173/6175` room/team title updates",
                "33-byte CP950 fields",
                "not official server defaults",
                "Resize checks team capacity",
                "map changes use the validated private cycle",
            )
        ),
        "server-ts README room-settings/title boundary or evidence limit is missing",
    )
    require(
        all(
            fragment in ts_readme_prose
            for fragment in (
                "Basic waiting-room public/team chat",
                "ordinary `5001` types `0/9`",
                "type `4` is filtered to the sender's current team",
                "NUL-inclusive Tournament layout",
                "`--chat-min-interval-ms` (default 350 ms; `0` disables it)",
                "not evidence of stock-client runtime or Tournament semantics",
                "private whispers",
                "administrative chat-command suite",
                "Python's `5001` handler recognizes exact first tokens",
                "`/passwd`, `/setgm`, `/ban`, `/unban`, and non-whisper `/announce`",
                "suppresses those exact tokens on its",
                "does not execute commands, reply with GM status",
                "`/passwd` arguments are never echoed",
                "`/passwd2` remain ordinary chat",
                "Whispers and separate command-PID behavior are not ported",
            )
        ),
        "server-ts README room-chat scope, rate limit, admin-command suppression, or evidence boundary is missing",
    )
    require(
        all(
            fragment in room_service
            for fragment in (
                'if (pid === 5001 && connection.stage === "room")',
                "this.handleRoomChat(connection, payload)",
                "private handleRoomChat(connection: RoomConnection, payload: Buffer)",
                "parsed = parse5001(payload)",
                'parsed.layout !== "text"',
                "parsed.chatType !== 0 && parsed.chatType !== 4 && parsed.chatType !== 9",
                "this.config.chatMinIntervalMs",
                "performance.now()",
                "const chatType = parsed.chatType === 4 ? 4 : 9;",
                "recipient.team !== member.team",
                'if (pid === 6031 && connection.stage === "room")',
                "payload.length !== 4",
                'if (pid === 6032 && connection.stage === "room")',
                'if (pid === 6040 && connection.stage === "room")',
                'if ((pid === 6173 || pid === 6175) && connection.stage === "room")',
                "pid: 6173 | 6175",
                "payload.length !== ROOM_TITLE_BYTES",
                "readNormalizedRoomTitle(payload)",
                "stripPythonWhitespace(readCstr(bounded))",
                "this.broadcastRoomPacket(room, 6176, build6176(title))",
                "this.broadcastRoomPacket(room, 6174, build6174(title))",
                "this.broadcastRoomUpsert(room, 2)",
                "mode: (room.gameType & 0xff) | ((room.subMode & 0xff) << 8)",
                "private handleRoomSettingsRefresh(connection: RoomConnection)",
                'private resizeRoom(room: GameRoom, maxPlayers: GameRoom["maxPlayers"])',
                "private handleRoomModeChange(connection: RoomConnection, payload: Buffer)",
                "payload.length !== 8 && payload.length !== 16",
                "rawGameType === 16 ? 0 : Math.max(0, Math.min(7, rawGameType))",
                "Math.max(0, Math.min(15, rawSubMode))",
                "member.ready = false;",
                "build6033(room.maxPlayers, room.subMode)",
                "this.broadcastRoomPacket(room, 8024, build8024(this.roomSummary(room)))",
                "private handleRoomMapChange(connection: RoomConnection, payload: Buffer)",
                "if (direction === 0) return;",
                "maps.indexOf(room.mapId)",
                "const step = direction > 0 ? 1 : -1;",
            )
        ),
        "TypeScript room-settings implementation drifted from the audited subset",
    )

    room_chat_start = room_service.find(
        "private handleRoomChat(connection: RoomConnection, payload: Buffer)"
    )
    room_chat_body = room_service[room_chat_start:] if room_chat_start >= 0 else ""
    lobby_chat_start = server_source.find(
        "private handleLobbyChat(connection: ClientConnection, payload: Buffer)"
    )
    lobby_chat_body = server_source[lobby_chat_start:] if lobby_chat_start >= 0 else ""
    python_chat_start = python_server_source.find("    async def on_5001(self, p: bytes) -> None:")
    python_admin_start = python_server_source.find(
        "    async def _handle_admin_command(", python_chat_start + 1
    )
    python_next_start = python_server_source.find("    async def on_40001(", python_admin_start + 1)
    python_chat_body = (
        python_server_source[python_chat_start:python_admin_start]
        if python_chat_start >= 0 and python_admin_start > python_chat_start
        else ""
    )
    python_admin_body = (
        python_server_source[python_admin_start:python_next_start]
        if python_admin_start >= 0 and python_next_start > python_admin_start
        else ""
    )
    python_handler_order = (
        python_chat_body.find("if await self._handle_admin_command(text, chat_type):"),
        python_chat_body.find('if cmd == "/announce" and chat_type != 3:'),
        python_chat_body.find("if self.cfg.chat_min_interval > 0:"),
    )
    require(
        all(
            fragment in room_service
            for fragment in (
                "const PYTHON_5001_ADMIN_COMMANDS = new Set([",
                '"/passwd"',
                '"/setgm"',
                '"/ban"',
                '"/unban"',
                '"/announce"',
                "export function isUnimplementedPythonAdminChatCommand(text: string): boolean",
                "const firstToken = text.split(PYTHON_WHITESPACE_RUN).find((token) => token.length > 0)",
                "if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;",
            )
        )
        and "stripPythonWhitespace(parsed.text)" in room_chat_body
        and room_chat_body.find("if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;")
        >= 0
        and room_chat_body.find("if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;")
        < room_chat_body.find("const minimum = this.config.chatMinIntervalMs;")
        and "connection.lastChatAt = now;" in room_chat_body
        and "performance.now()" in lobby_chat_body
        and "stripPythonWhitespace(parsed.text)" in lobby_chat_body
        and "if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;" in lobby_chat_body
        and lobby_chat_body.find("if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;")
        < lobby_chat_body.find("const minimum = this.config.chatMinIntervalMs;")
        and "connection.lastChatAt = now;" in lobby_chat_body
        and all(
            fragment in python_chat_body
            for fragment in (
                "parts = text.split()",
                "cmd = parts[0]",
                'if cmd in ("/passwd", "/setgm", "/ban", "/unban"):',
                'if cmd == "/announce" and chat_type != 3:',
                "now = time.monotonic()",
                "self._last_chat_ts = now",
            )
        )
        and python_handler_order[0] >= 0
        and python_handler_order[0] < python_handler_order[1] < python_handler_order[2]
        and all(
            fragment in python_admin_body
            for fragment in (
                'if cmd == "/passwd":',
                "if chat_type == 3:",
                "return False",
                "if not await self._is_gm():",
                'self._send_system("Password updated.")',
            )
        )
        and all(
            fragment in python_smoke_tests
            for fragment in (
                "/passwd even in a whisper (chat_type=3) is intercepted before broadcast",
                "'/banana alice' is ordinary chat, NOT a /ban prefix command",
                "Non-GM Bob /announce is denied via Room system chat",
                "F-35 rate-limit: 0.15s window drops rapid second message",
            )
        ),
        "Python 5001 command/rate-limit evidence or TypeScript's non-executing no-secret-echo guard drifted",
    )
    require(
        all(
            fragment in room_tests
            for fragment in (
                "routes ordinary room and team chat without Tournament-layout or cross-team leakage",
                "suppresses Python-known 5001 admin tokens without executing or leaking their arguments",
                '"/passwd private-secret"',
                '"/setgm account 1"',
                '"/ban account private-reason"',
                '"/unban account"',
                '"/announce maintenance"',
                '"/passwd2 ordinary-text"',
                "applies the configurable per-connection chat interval to room broadcasts",
                'service.handlePacket(host, 5001, chatRequest(0, "room-wide"))',
                'service.handlePacket(host, 5001, chatRequest(4, "team-only"))',
                'chatRequest(4, "tournament", true)',
                "stale.room = host.room",
                "host.lastChatAt = performance.now()",
                "performance.now() - 351",
                "keeps room-size, mode, and map controls aligned with the Python reference",
                "rejects room resizing that would strand a team and enforces chief-only controls",
                "routes source-backed room and team title changes with bounded CP950 fields",
                "modeRequest(3, 2, 4)",
                "legacyModeRequest",
                "modeRequest(16, -4, 2)",
                "modeRequest(9, 10, 3)",
                "expect(guestMember.slot).toBe(5)",
                "service.handlePacket(host, 6031, i32(1))",
                "malformed6031",
                "writeCstr(`  ${title}  `, 33)",
                "service.handlePacket(host, 6173",
                "service.handlePacket(host, 6175",
                "readCstr(listing.subarray(12, 45))).toBe(title)",
                "update.readInt32LE(0)).toBe(-1)",
                "for (const malformed of [Buffer.alloc(32, 0x41), Buffer.alloc(34, 0x41)])",
                "modeListing.readInt32LE(8)).toBe(515)",
                "off-cycle IDs step right to the first configured map",
                "first configured map wraps left to the last",
                "expect(host.take(5002).payload.readInt32LE(0)).toBe(9)",
            )
        ),
        "TypeScript room/chat/size/mode/title/map port lacks focused regression coverage",
    )
    require(
        all(
            fragment in server_tests
            for fragment in (
                "creates, lists, joins, updates, chats, and closes one basic room within a channel",
                "Python intercepts this exact 5001 token; the TS slice suppresses it rather than leaking a password.",
                'lobbyClient.send(5001, make5001("/passwd private-secret"))',
                "timed out waiting for packet",
                "/passwd2 remains ordinary chat",
                "The same per-connection chat timestamp survives the Room -> Lobby stage transition.",
                'host.send(5001, make5001("room chat"))',
                "chat.payload.readInt32LE(0)).toBe(9)",
                'readCstr(chat.payload.subarray(24))).toBe("room chat")',
            )
        ),
        "TypeScript composed TCP room-chat regression is missing",
    )

    decode_table, _, encode_table = cp950_overrides.partition("export const CP950_ENCODE_OVERRIDES")
    decode_override_count = len(
        re.findall(r'^\s+\[0x[0-9a-f]{4}, "\\u[0-9a-f]{4}"\],$', decode_table, re.M)
    )
    encode_override_count = len(
        re.findall(r"^\s+\[0x[0-9a-f]{4}, 0x[0-9a-f]{4}\],$", encode_table, re.M)
    )
    require(
        decode_override_count == 249
        and encode_override_count == 260
        and all(
            fragment in binary_source
            for fragment in (
                "CP950_DECODE_OVERRIDES.get(pair)",
                "CP950_ENCODE_OVERRIDES.get(codePoint)",
                "export function encodeCp950Strict(value: string): Buffer",
                "decodedPair === decodedSingles ? 1 : 2",
                "const raw = encodeCp950Strict(password);",
            )
        )
        and "return encodeCp950Strict(value);" in config_source
        and "raw = encodeCp950Strict(name);" in storage_source
        and all(
            fragment in codec_tests
            for fragment in (
                "matches Python CP950's C6/C7 mappings and encoder choices",
                "CP950_DECODE_OVERRIDES.size).toBe(249)",
                "CP950_ENCODE_OVERRIDES.size).toBe(260)",
                'passwordBytes("\\u00a2")',
            )
        )
        and 'const title = "New Room\\u30fe";' in room_tests
        and all(
            fragment in chapter8_prose
            for fragment in (
                "CP950 cross-runtime compatibility follow-up",
                "249 個差異",
                "260 個輸出差異",
                "65,792/65,792 decode inputs",
                "13,879/13,879 encodable scalars",
                "126,990 個含差異 pair 的 3-byte context sequences",
                "26 個 TypeScript files，0 個常見 unfinished-code 命中",
                "不證明 stock-client 使用相同 codec",
            )
        ),
        "TypeScript CP950 compatibility overlay, exact differential mapping inventory, or regressions are stale",
    )
    require(
        all(
            fragment in packet_source
            for fragment in (
                "export function build6174(teamTitle: string, v20 = -1, v18 = 0): Buffer",
                "export function build6176(roomTitle: string): Buffer",
                "writeCstr(teamTitle, 33)",
                "writeCstr(roomTitle, 33)",
            )
        ),
        "TypeScript room/team title packet builders are missing or changed from the 41B/33B layouts",
    )

    required_config = (
        "The CLI exposes every field in the current TypeScript `ServerConfig`",
        "--pbkdf2-iters",
        "--max-c2s-payload",
        "--max-tcp-connections",
        "--handshake-timeout-ms",
        "--idle-timeout-ms",
        "--body-timeout-ms",
        "--chat-min-interval-ms",
        "--auth-attempts-per-minute",
        "--auth-attempt-burst",
        "--auth-kdf-concurrency",
        "--default-character-name",
        "--default-char-type",
        "--default-char-position",
        "--default-char-height",
        "--initial-bp",
        "--initial-sp",
        "--room-size",
        "--map-id",
        "--room-maps",
        "Python reference template bounds (`1..5`, `0..2`, and `160..200 cm`)",
        "existing empty accounts backfilled at startup",
        "when `autoCreateCharacter` is enabled",
        "for those bootstrap characters only",
        "not the full client-driven",
        "room size choices, signed-i16 preview map IDs, and a non-empty unique private map cycle",
        "All values are checked against the same constructor bounds",
        "`chatMinIntervalMs` defaults to 350 ms",
        "integer milliseconds from 0 to one day",
        "millisecond granularity is a TypeScript CLI/config representation",
        "not a protocol rule",
        "local abuse-mitigation policy",
        "PBKDF2 uses the shared `DEFAULT_PBKDF2_ITERATIONS` value (120,000)",
        "requests in 0..1,000,000 below the 1,000-iteration minimum are normalized to 1,000",
        "The signed-i32 balance ceiling `MAX_CURRENCY_I32` (`0x7fffffff`) is shared by configuration, CLI, and storage",
        "starting BP/SP still normalize negative values to zero",
        "--default-char-type",
        "--default-char-position",
        "--default-char-height",
        "The starter item sets match the current Python `default_items(char_type)` vectors",
        "types 1–3",
        "types 4–5",
        "not a dynamic TypeScript catalog",
        "Channels can be supplied with `--channels-json PATH`",
        'Python-compatible list or `{ "channels": [...] }` format',
        "snake_case wire fields",
        "rejects duplicate/unknown keys, non-integer JSON numbers",
        "not evidence of official channel policy",
        "does not load the Python catalog's `curse.txt` list",
        "Defaults are six players, map ID 1",
        "private map cycle",
        "--room-size",
        "--map-id",
        "--room-maps",
        "char_type=1",
        "BP `5000`",
        "SP `0`",
        "[2111221, 2313381, 2411061, 2510731]",
        "not official server defaults",
        "official character template",
    )
    ts_readme_prose = normalize_markdown_prose(ts_readme)
    require(
        all(fragment in ts_readme_prose for fragment in required_config),
        "server-ts README CLI/content gaps or local-default boundaries are incomplete",
    )
    require(
        all(
            fragment in ledger_text
            for fragment in (
                "| Character lifecycle |",
                "new-account starter creation and startup-backfill",
                "persisted empty accounts",
                "local type/position/height are configurable",
                "current Python `default_items(1..5)`",
                "Partial (bootstrap only)",
                "Preserve the `autoCreateCharacter` opt-out",
                "checked-in asset-filtered snapshot",
                "not a dynamic catalog or official template",
                "| Configuration and deployment policy |",
                "local starter type/position/height flags",
                "| Room/team public chat |",
                "ordinary `5001` types `0/9`",
                "type `4` goes only to current same-team members",
                "Tournament-layout drop",
                "shared `chatMinIntervalMs`",
                "A narrow guard suppresses Python's exact",
                "`/passwd`, `/setgm`, `/ban`, `/unban`, non-whisper `/announce`",
                "does not execute or reply to them",
                "exact admin-token suppression/no-secret-echo",
                "command effects/GM replies, whispers, and separate command-PID behavior remain unported",
            )
        ),
        "TypeScript port ledger must distinguish starter bootstrap/recovery, safe command suppression, and unported behavior",
    )

    from server.protocol import (
        CHAR_POSITION_IDS,
        CHAR_TYPE_IDS,
        DEFAULT_CHAR_HEIGHT_CM as PYTHON_DEFAULT_CHAR_HEIGHT_CM,
        DEFAULT_CHAR_POSITION as PYTHON_DEFAULT_CHAR_POSITION,
        DEFAULT_CHAR_TYPE as PYTHON_DEFAULT_CHAR_TYPE,
        MAX_CHAR_HEIGHT_CM as PYTHON_MAX_CHAR_HEIGHT_CM,
        MIN_CHAR_HEIGHT_CM as PYTHON_MIN_CHAR_HEIGHT_CM,
        default_items as python_default_items,
    )

    male_match = re.search(
        r"const STARTER_ITEMS_MALE = Object\.freeze\(\[(?P<items>[^\]]*)\]\);",
        starter_template_source,
    )
    female_match = re.search(
        r"const STARTER_ITEMS_FEMALE = Object\.freeze\(\[(?P<items>[^\]]*)\]\);",
        starter_template_source,
    )
    male_items = (
        tuple(int(value.replace("_", "")) for value in re.findall(r"\d[\d_]*", male_match["items"]))
        if male_match
        else ()
    )
    female_items = (
        tuple(
            int(value.replace("_", "")) for value in re.findall(r"\d[\d_]*", female_match["items"])
        )
        if female_match
        else ()
    )
    python_items = {
        char_type: tuple(python_default_items(char_type)) for char_type in CHAR_TYPE_IDS
    }
    ts_constants = {
        name: re.search(rf"export const {name} = (\d+);", starter_template_source)
        for name in (
            "DEFAULT_CHAR_TYPE",
            "DEFAULT_CHAR_POSITION",
            "DEFAULT_CHAR_HEIGHT_CM",
            "MIN_CHAR_HEIGHT_CM",
            "MAX_CHAR_HEIGHT_CM",
        )
    }
    ts_type_bounds = re.search(
        r"charType as number\) < (\d+) \|\| \(charType as number\) > (\d+)",
        starter_template_source,
    )
    ts_position_bounds = re.search(
        r"position as number\) < (\d+) \|\| \(position as number\) > (\d+)",
        starter_template_source,
    )
    require(
        male_match is not None
        and female_match is not None
        and tuple(CHAR_TYPE_IDS) == tuple(range(min(CHAR_TYPE_IDS), max(CHAR_TYPE_IDS) + 1))
        and tuple(CHAR_POSITION_IDS)
        == tuple(range(min(CHAR_POSITION_IDS), max(CHAR_POSITION_IDS) + 1))
        and all(python_items[char_type] == male_items for char_type in CHAR_TYPE_IDS[:3])
        and all(python_items[char_type] == female_items for char_type in CHAR_TYPE_IDS[3:])
        and "return charType <= 3 ? STARTER_ITEMS_MALE : STARTER_ITEMS_FEMALE;"
        in starter_template_source
        and all(match is not None for match in ts_constants.values())
        and int(ts_constants["DEFAULT_CHAR_TYPE"][1]) == PYTHON_DEFAULT_CHAR_TYPE
        and int(ts_constants["DEFAULT_CHAR_POSITION"][1]) == PYTHON_DEFAULT_CHAR_POSITION
        and int(ts_constants["DEFAULT_CHAR_HEIGHT_CM"][1]) == PYTHON_DEFAULT_CHAR_HEIGHT_CM
        and int(ts_constants["MIN_CHAR_HEIGHT_CM"][1]) == PYTHON_MIN_CHAR_HEIGHT_CM
        and int(ts_constants["MAX_CHAR_HEIGHT_CM"][1]) == PYTHON_MAX_CHAR_HEIGHT_CM
        and ts_type_bounds is not None
        and tuple(map(int, ts_type_bounds.groups())) == (min(CHAR_TYPE_IDS), max(CHAR_TYPE_IDS))
        and ts_position_bounds is not None
        and tuple(map(int, ts_position_bounds.groups()))
        == (min(CHAR_POSITION_IDS), max(CHAR_POSITION_IDS))
        and "heightCm as number) < MIN_CHAR_HEIGHT_CM" in starter_template_source
        and "heightCm as number) > MAX_CHAR_HEIGHT_CM" in starter_template_source,
        "TypeScript starter outfit snapshot differs from Python default_items(char_type) or its private-policy bounds",
    )
    require(
        all(
            fragment in config_source
            for fragment in (
                "defaultCharacterType: number;",
                "defaultCharacterPosition: number;",
                "defaultCharacterHeight: number;",
                "defaultCharacterType: DEFAULT_CHAR_TYPE,",
                "defaultCharacterPosition: DEFAULT_CHAR_POSITION,",
                "defaultCharacterHeight: DEFAULT_CHAR_HEIGHT_CM,",
                "validateStarterTemplate(",
                "defaultCharacterType: starterTemplate.charType,",
                "defaultCharacterPosition: starterTemplate.position,",
                "defaultCharacterHeight: starterTemplate.heightCm,",
            )
        ),
        "TypeScript direct ServerConfig must validate and retain all three local starter template fields",
    )
    require(
        all(
            fragment in storage_source
            for fragment in (
                "import {\n  DEFAULT_CHAR_HEIGHT_CM,",
                "interface StarterCharacterOptions {",
                "defaultCharacterType?: number;",
                "defaultCharacterPosition?: number;",
                "defaultCharacterHeight?: number;",
                "const starterTemplate = validateStarterTemplate(",
                "const starterItems = defaultStarterItems(starterTemplate.charType);",
                "this.insertStarterCharacter(",
                "private insertStarterCharacter(",
                'starterItems.map(() => reserveCounter(db, "next_item_uid", INITIAL_ITEM_UID))',
                "const owned = starterItems.map(",
                "starterTemplate.charType, 0,",
                "starterTemplate.heightCm, starterTemplate.position,",
                "JSON.stringify(starterItems)",
            )
        ),
        "TypeScript starter policy is not wired through atomic account creation and character persistence",
    )
    require(
        all(
            fragment in server_source
            for fragment in (
                "defaultCharacterType: this.config.defaultCharacterType,",
                "defaultCharacterPosition: this.config.defaultCharacterPosition,",
                "defaultCharacterHeight: this.config.defaultCharacterHeight,",
                "this.store.ensureExistingStarterCharacters({",
                "autoCreateCharacter: this.config.autoCreateCharacter,",
                "initialBp: this.config.initialBp,",
                "initialSp: this.config.initialSp,",
                "defaultCharacterName: this.config.defaultCharacterName,",
                "defaultCharacterType: this.config.defaultCharacterType,",
                "defaultCharacterPosition: this.config.defaultCharacterPosition,",
                "defaultCharacterHeight: this.config.defaultCharacterHeight,",
            )
        ),
        "TypeScript server must pass validated starter settings to both fresh-account creation and startup recovery",
    )
    fresh_auth_start = server_source.find("this.store.authenticateFresh(")
    fresh_auth_end = server_source.find("});", fresh_auth_start + 1)
    fresh_auth_options = (
        server_source[fresh_auth_start:fresh_auth_end] if fresh_auth_end >= 0 else ""
    )
    starter_settings = (
        "autoCreateCharacter: this.config.autoCreateCharacter,",
        "initialBp: this.config.initialBp,",
        "initialSp: this.config.initialSp,",
        "defaultCharacterName: this.config.defaultCharacterName,",
        "defaultCharacterType: this.config.defaultCharacterType,",
        "defaultCharacterPosition: this.config.defaultCharacterPosition,",
        "defaultCharacterHeight: this.config.defaultCharacterHeight,",
    )
    require(
        fresh_auth_start >= 0
        and all(fragment in fresh_auth_options for fragment in starter_settings),
        "TypeScript fresh-account authentication must receive all configured starter settings",
    )
    start_start = server_source.find("async start(): Promise<StartedServerAddress>")
    recovery_call = server_source.find(
        "this.store.ensureExistingStarterCharacters({", start_start + 1
    )
    listener_start = server_source.find("const listener = createServer(", start_start + 1)
    require(
        start_start >= 0 and start_start < recovery_call < listener_start,
        "TypeScript startup must recover persisted empty accounts before accepting clients",
    )
    recovery_options = server_source[recovery_call:listener_start]
    require(
        all(fragment in recovery_options for fragment in starter_settings),
        "TypeScript startup recovery must receive all configured starter settings",
    )
    require(
        all(
            fragment in storage_source
            for fragment in (
                "ensureExistingStarterCharacters(options: StarterCharacterOptions = {}): number",
                '"SELECT name,name_key FROM accounts ORDER BY uid"',
                '"SELECT 1 AS found FROM characters WHERE account=? LIMIT 1"',
                "if (options.autoCreateCharacter === false) return 0;",
                "this.insertStarterCharacter(",
                '"UPDATE accounts SET selected_char=0,points=?,cash=? WHERE name_key=?"',
                "private insertStarterCharacter(",
                "JSON.stringify(starterItems)",
                "JSON.stringify(owned)",
            )
        ),
        "TypeScript startup recovery must atomically populate only empty accounts and preserve the configured opt-out",
    )
    require(
        all(
            fragment in storage_tests
            for fragment in (
                "ensureExistingStarterCharacters({",
                "autoCreateCharacter: false,",
                "defaultCharacterType: 4,",
                'expect(store.getAccount("restart-empty")?.characters).toHaveLength(0);',
                "autoCreateCharacter: true,",
                "expect(recovered).toBe(1);",
                '"SELECT selected_char,points,cash FROM accounts WHERE name=?"',
                "toEqual({ selected_char: 0, points: 700, cash: 8 });",
            )
        ),
        "TypeScript storage tests must cover startup backfill, opt-out, selected-char normalization, and currency sync",
    )
    require(
        all(
            fragment in server_tests
            for fragment in (
                "backfills persisted empty accounts from the configured starter template before listening",
                "server.store.open();",
                "await server.start();",
                "defaultCharacterType: 4,",
                "defaultCharacterPosition: 2,",
                "defaultCharacterHeight: 200,",
                'name: "Recovery"',
                "items: [2_112_881, 2_313_461, 426_001, 2_510_731]",
                "persisted-opt-out",
                "autoCreateCharacter: false",
                "const disabled = new FreeStyleServer(",
                'expect(disabled.store.getAccount("persisted-opt-out")?.characters).toHaveLength(0);',
            )
        ),
        "TypeScript server integration tests must prove persisted empty-account recovery and opt-out are wired at startup",
    )
    require(
        all(
            fragment in storage_tests
            for fragment in (
                "rejects invalid direct starter templates without creating an account",
                "defaultCharacterType: 0",
                "defaultCharacterType: 1.5",
                "defaultCharacterPosition: 3",
                "defaultCharacterHeight: 159",
                "expect(store.getAccount(name)).toBeNull();",
                "creates configured starter templates matching Python default_items for all five character types",
                "defaultCharacterType: type,",
                "defaultCharacterPosition: position,",
                "defaultCharacterHeight: height,",
                "expect(character.items).toEqual(expectedItems[index]);",
                "SELECT owned_items_json FROM characters WHERE account=?",
                "JSON.parse(ownedItems.owned_items_json)",
                "toEqual(expectedItems[index]);",
                "[2_112_881, 2_313_461, 426_001, 2_510_731]",
            )
        ),
        "TypeScript storage regressions do not cover source-backed starter item vectors and persisted template fields",
    )

    require(
        all(
            fragment in config_source
            for fragment in (
                "DEFAULT_PBKDF2_ITERATIONS,",
                "MAX_PBKDF2_ITERATIONS,",
                "normalizeIterations,",
                "pbkdf2Iterations: DEFAULT_PBKDF2_ITERATIONS,",
                "const pbkdf2Iterations = normalizeIterations(integerSetting(",
                '"pbkdf2Iterations", config.pbkdf2Iterations, 0, MAX_PBKDF2_ITERATIONS,',
                "config.defaultRoomSize !== 2 && config.defaultRoomSize !== 4 && config.defaultRoomSize !== 6",
                'validateRoomMapId("defaultRoomMapId", config.defaultRoomMapId)',
                "const roomMaps = validateRoomMaps(config.roomMaps)",
                "defaultRoomMapId,",
                "roomMaps,",
                "channels,",
            )
        )
        and all(
            fragment in password_source
            for fragment in (
                "export const DEFAULT_PBKDF2_ITERATIONS = 120_000;",
                "export const MIN_PBKDF2_ITERATIONS = 1_000;",
                "export const MAX_PBKDF2_ITERATIONS = 1_000_000;",
                "export function normalizeIterations(iterations: number): number",
                "if (!Number.isInteger(iterations))",
                "if (iterations > MAX_PBKDF2_ITERATIONS)",
                "return Math.max(MIN_PBKDF2_ITERATIONS, iterations);",
                "normalizeIterations(options.iterations ?? DEFAULT_PBKDF2_ITERATIONS)",
                "iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS",
            )
        ),
        "TypeScript PBKDF2 default/cap/minimum normalization or verification bounds drifted",
    )

    loader_contract = (
        "class UniqueKeyJsonParser",
        "if (Object.hasOwn(result, key)) this.fail(`duplicate JSON key ${JSON.stringify(key)}`)",
        'new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })',
        "NonIntegerJsonNumber",
        "if (JSON_NUMBER_WITH_FRACTION_OR_EXPONENT.test(token)) return new NonIntegerJsonNumber(token)",
        "unknown root keys",
        "unknown keys:",
        "channel_id",
        "max_load",
        "emblem_flags",
        "DEFAULT_CHANNEL_INFO.curLoad",
        "DEFAULT_CHANNEL_INFO.maxLevel",
        "validateChannels(channels",
    )
    require(
        all(fragment in channels_config for fragment in loader_contract),
        "TypeScript channels JSON loader lost strict UTF-8, duplicate-key, integer, schema, shared validation, or centralized default behavior",
    )
    require(
        all(
            fragment in packet_source
            for fragment in (
                "export const MAX_CHAR_LEVEL = 45;",
                "export const MAX_CURRENCY_I32 = 0x7fffffff;",
                "export const DEFAULT_CHANNEL_INFO: Readonly<Required<ChannelInfo>>",
                "maxLevel: MAX_CHAR_LEVEL",
                '...DEFAULT_CHANNEL_INFO, channelId: 3, name: "Rookie 1"',
            )
        ),
        "TypeScript channel defaults, currency ceiling, or max-level ceiling are not centralized with the built-in table",
    )
    require(
        all(
            fragment in storage_source
            for fragment in (
                'import { MAX_CURRENCY_I32 } from "../protocol/packets.ts";',
                "function normalizeCurrency(value: number, label: string): number {",
                "if (!Number.isSafeInteger(value) || value > MAX_CURRENCY_I32)",
                "return Math.max(0, value);",
                "bp: normalizeCurrency(Number(character.bp)",
                "sp: normalizeCurrency(Number(character.sp)",
                'normalizeCurrency(options.initialBp ?? 5000, "initial BP")',
                'normalizeCurrency(options.initialSp ?? 0, "initial SP")',
            )
        ),
        "TypeScript storage currency fields do not share the signed-i32 wire ceiling and normalize/reject consistently",
    )
    require(
        all(
            fragment in config_source
            for fragment in (
                "MAX_CURRENCY_I32,",
                "const I32_MAX = MAX_CURRENCY_I32;",
                "DEFAULT_CHANNEL_INFO,",
                "MAX_CHAR_LEVEL,",
                "DEFAULT_CHANNEL_INFO.maxLoad",
                "DEFAULT_CHANNEL_INFO.isOpen",
                "// Python str.strip() whitespace set (Python 3.11); JS String.trim() differs at U+0085/U+FEFF.",
                r"const PYTHON_STRIP_WHITESPACE = /^[\u0009-\u000D\u001C-\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]$/u;",
                "function stripPythonWhitespace(",
                "stripPythonWhitespace(rawName)",
            )
        )
        and "const MAX_CHAR_LEVEL = 45" not in config_source,
        "TypeScript channel validator duplicates channel defaults/level ceiling or drifts from Python name normalization",
    )
    require(
        all(
            fragment in main_source
            for fragment in (
                'case "--channels-json": config.channelsJson = takeValue(); break;',
                "function resolveConfigOverrides(",
                "loadChannelsJson(channelsJson)",
                "delete config.channelsJson",
            )
        ),
        "TypeScript --channels-json CLI wiring is missing or leaks CLI-only config into ServerConfig",
    )
    require(
        all(
            fragment in config_tests
            for fragment in (
                '"--default-char-type", "4"',
                '"--default-char-position", "2"',
                '"--default-char-height", "200"',
                "defaultCharacterType: 4,",
                "defaultCharacterPosition: 2,",
                "defaultCharacterHeight: 200,",
                '"--default-char-type", "0"',
                '"--default-char-type", "6"',
                '"--default-char-position", "-1"',
                '"--default-char-position", "3"',
                '"--default-char-height", "159"',
                '"--default-char-height", "201"',
                "DEFAULT_SERVER_CONFIG.defaultCharacterType).toBe(1)",
                "DEFAULT_SERVER_CONFIG.defaultCharacterPosition).toBe(0)",
                "DEFAULT_SERVER_CONFIG.defaultCharacterHeight).toBe(180)",
            )
        ),
        "TypeScript starter-template CLI/config tests must cover each setting and invalid bounds",
    )
    require(
        all(
            fragment in config_tests
            for fragment in (
                '"--no-auto-create-character"',
                "autoCreateCharacter: false,",
            )
        ),
        "TypeScript CLI tests must cover the starter-creation opt-out used by startup recovery",
    )
    require(
        all(
            fragment in config_tests
            for fragment in (
                "exposes every remaining ServerConfig setting through bounded CLI flags",
                "MIN_PBKDF2_ITERATIONS",
                '"--pbkdf2-iters", "0"',
                "pbkdf2Iterations: MIN_PBKDF2_ITERATIONS,",
                '"--pbkdf2-iters", "-1"',
                '"--pbkdf2-iters", "1000001"',
                "zeroIterations.pbkdf2Iterations).toBe(MIN_PBKDF2_ITERATIONS)",
                "MAX_CURRENCY_I32, type ChannelInfo",
                '"--max-c2s-payload", "65535"',
                '"--max-tcp-connections", "65536"',
                '"--handshake-timeout-ms", "86400000"',
                '"--idle-timeout-ms", "200"',
                '"--body-timeout-ms", "500"',
                '"--auth-attempts-per-minute", "1000000"',
                '"--auth-attempt-burst", "65536"',
                '"--auth-kdf-concurrency", "32"',
                '"--default-character-name", "Rookie"',
                '"--initial-bp", "-25"',
                '"--initial-sp", "2147483647"',
                '"--room-size", "4"',
                '"--map-id", "0"',
                '"--room-maps", "2,5,7"',
                "defaultRoomSize: 4,",
                "defaultRoomMapId: 0,",
                "roomMaps: [2, 5, 7]",
                '"--room-size", "3"',
                '"--map-id", "32768"',
                '"--room-maps", "1,1"',
                "validates private room defaults and the configured signed-i16 map cycle",
                "{ defaultRoomMapId: 0x8000 }",
                "{ roomMaps: [1, 1] }",
                "initialBp: 0,",
                "initialBp: MAX_CURRENCY_I32",
                "initialSp: MAX_CURRENCY_I32,",
                "MAX_CURRENCY_I32 + 1",
                '"--initial-bp", "2147483648"',
                '"--initial-sp", "1.5"',
                "loads Python-compatible strict channels JSON before config validation",
                '"--channels-json"',
                '"channel_id"',
                '"channel_id":1,"channel_id":2',
                '"max_load":1.0',
                '"max_load":1e0',
                "escaped duplicate",
                "NELTrim",
                "NBSPTrim",
                "WideTrim",
                "BOM",
                "leading zero",
                "[] trailing",
                r"bad\\q",
                "extra_u16: 65_536",
                "is_open: 2",
                "flag65: 256",
                "emblem_flags: 0x80000000",
                "Not CP950",
                "cur_load",
                "expect(() => loadChannelsJson(path)).toThrow();",
                "missing.json",
            )
        ),
        "TypeScript channels JSON loader regressions do not cover duplicate/coercion/schema/encoding failures",
    )
    require(
        all(
            fragment in storage_tests
            for fragment in (
                "shares the signed-i32 currency ceiling across starter and stored character balances",
                "initialBp: MAX_CURRENCY_I32",
                "initialSp: MAX_CURRENCY_I32",
                "MAX_CURRENCY_I32 + 1",
                'store.getAccount("currency-max")).toThrow',
                "retained.bp).toBe(MAX_CURRENCY_I32 + 1)",
            )
        ),
        "TypeScript currency tests must cover maximum, negative normalization, and fail-closed stored overflow",
    )
    require(
        all(
            fragment in chapter8_prose
            for fragment in (
                "2026-12-05 TypeScript `--channels-json` configuration-parity follow-up",
                "Python `load_channels_json()`／`validate_channels()` schema",
                "集中於 `DEFAULT_CHANNEL_INFO` 並與 built-in table 共用的 defaults／`MAX_CHAR_LEVEL`",
                "所有深度 duplicate-key detection",
                "fraction／exponent numeric-token rejection",
                "同一 `validateChannels()`",
                "Python 3.11 `str.strip()` whitespace set 對齊",
                "U+FEFF 不誤 trim",
                "JS `String.trim()` 差異",
                "Bun 1.4.5 focused test **10/10（190 expect calls）**",
                "全套 **33/33（496 expect calls；6 files）**",
                "warnings-as-errors registered Python suite **169/169**",
                "ItemShop/archive supplemental tests **7/7**",
                "coverage audit 掃描 25 個 TypeScript files",
                "本地實作 parity 不證明官方頻道政策",
            )
        ),
        "Chapter 08 does not record the current TypeScript channels JSON implementation and evidence boundary",
    )

    interface_match = re.search(
        r"export interface ServerConfig \{(?P<body>.*?)\n\}", config_source, re.S
    )
    require(
        interface_match is not None,
        "TypeScript ServerConfig interface could not be parsed for CLI coverage",
    )
    config_fields = set(
        re.findall(r"^\s+([A-Za-z_]\w*)\??\s*:", interface_match.group("body"), re.M)
    )
    parse_start = main_source.find("export function parseArgs(")
    parse_end = main_source.find("/** Resolve CLI-only file settings", parse_start + 1)
    require(
        parse_start >= 0 and parse_end > parse_start,
        "TypeScript CLI parser block could not be located for ServerConfig coverage",
    )
    parse_body = main_source[parse_start:parse_end]
    parsed_fields = set(re.findall(r"config\.([A-Za-z_]\w*)\s*=", parse_body))
    resolve_start = parse_end
    resolve_end = main_source.find("function parseInteger(", resolve_start + 1)
    resolve_body = main_source[resolve_start : resolve_end if resolve_end >= 0 else None]
    if "config.channels = loadChannelsJson(channelsJson)" in resolve_body:
        parsed_fields.add("channels")
    require(
        parsed_fields == config_fields | {"channelsJson"},
        "TypeScript ServerConfig CLI coverage mismatch: "
        f"missing={sorted(config_fields - parsed_fields)}, extra={sorted(parsed_fields - config_fields - {'channelsJson'})}",
    )
    required_cli_wiring = (
        'case "--pbkdf2-iters": config.pbkdf2Iterations = parseInteger(flag, takeValue(), 0, MAX_PBKDF2_ITERATIONS);',
        'case "--max-c2s-payload": config.maxC2SPayload = parseInteger(flag, takeValue(), 0, MAX_C2S_PAYLOAD_FIELD_VALUE);',
        'case "--max-tcp-connections": config.maxTcpConnections = parseInteger(flag, takeValue(), 1, MAX_CONFIGURED_TCP_CONNECTIONS);',
        'case "--handshake-timeout-ms": config.handshakeTimeoutMs = parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS);',
        'case "--idle-timeout-ms": config.idleTimeoutMs = parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS);',
        'case "--body-timeout-ms": config.bodyTimeoutMs = parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS);',
        'case "--chat-min-interval-ms": config.chatMinIntervalMs = parseInteger(flag, takeValue(), 0, MAX_SERVER_TIMEOUT_MS);',
        'case "--auth-attempts-per-minute": config.authAttemptsPerMinute = parseInteger(flag, takeValue(), 0, MAX_AUTH_ATTEMPTS_PER_MINUTE);',
        'case "--auth-attempt-burst": config.authAttemptBurst = parseInteger(flag, takeValue(), 1, MAX_AUTH_ATTEMPT_BURST);',
        'case "--auth-kdf-concurrency": config.authKdfConcurrency = parseInteger(flag, takeValue(), 1, MAX_AUTH_KDF_CONCURRENCY);',
        'case "--default-character-name": config.defaultCharacterName = takeValue(); break;',
        'case "--default-char-type": config.defaultCharacterType = parseInteger(flag, takeValue(), 1, 5);',
        'case "--default-char-position": config.defaultCharacterPosition = parseInteger(flag, takeValue(), 0, 2);',
        'case "--default-char-height": config.defaultCharacterHeight = parseInteger(flag, takeValue(), 160, 200);',
        'case "--initial-bp": config.initialBp = parseInteger(flag, takeValue(), Number.MIN_SAFE_INTEGER, MAX_CURRENCY_I32);',
        'case "--initial-sp": config.initialSp = parseInteger(flag, takeValue(), Number.MIN_SAFE_INTEGER, MAX_CURRENCY_I32);',
        'case "--room-size": {',
        'if (size !== 2 && size !== 4 && size !== 6) throw new Error("--room-size must be 2, 4, or 6");',
        "config.defaultRoomSize = size;",
        'case "--map-id": config.defaultRoomMapId = parseInteger(flag, takeValue(), 0, MAX_ROOM_MAP_ID); break;',
        'case "--room-maps": config.roomMaps = parseRoomMaps(takeValue()); break;',
    )
    require(
        all(fragment in parse_body for fragment in required_cli_wiring),
        "TypeScript operational CLI flags or their constructor-aligned numeric bounds drifted",
    )
    required_cli_usage = (
        "--pbkdf2-iters <n>",
        "DEFAULT_PBKDF2_ITERATIONS",
        "MAX_PBKDF2_ITERATIONS",
        "MIN_PBKDF2_ITERATIONS",
        "values below ${MIN_PBKDF2_ITERATIONS} use ${MIN_PBKDF2_ITERATIONS}",
        "--max-c2s-payload <n>",
        "--max-tcp-connections <n>",
        "--handshake-timeout-ms <n>",
        "--idle-timeout-ms <n>",
        "--body-timeout-ms <n>",
        "--chat-min-interval-ms <n>",
        "--auth-attempts-per-minute <n>",
        "--auth-attempt-burst <n>",
        "--auth-kdf-concurrency <n>",
        "--default-character-name <name>",
        "--no-auto-create-character",
        "empty stored accounts",
        "--default-char-type <1..5>",
        "--default-char-position <0..2>",
        "--default-char-height <160..200>",
        "--initial-bp <n>",
        "--initial-sp <n>",
        "--room-size <2|4|6>",
        "--map-id <n>",
        "--room-maps <ids>",
        "function parseRoomMaps(raw: string): number[]",
    )
    require(
        all(fragment in main_source for fragment in required_cli_usage),
        "TypeScript usage help does not expose every new operational CLI flag",
    )
    marker = "> **TypeScript/Bun 增量移植的已知缺口（獨立範圍，不另計 F/M/D/H）**："
    notice_starts = [index for index, line in enumerate(register_lines) if line.startswith(marker)]
    notices = [markdown_paragraph_at(register_lines, index) for index in notice_starts]
    require(
        len(notices) == 1,
        "docs/09 must contain exactly one independent TypeScript port-gap inventory",
    )
    notice = notices[0]
    required_notice = (
        "5 個功能群",
        "彙整分組，不是完整工作項目數",
        "`password verification`",
        "`password changes`",
        "`kicking`",
        "`observers`",
        "`invitations`",
        "whispers、admin chat commands",
        "`race/permission policy`",
        "基本 public/team chat 已有有限 TypeScript slice",
        "ordinary `5001` type `0/9`",
        "type `4` 僅發同隊",
        "丟棄 Tournament 的 NUL-inclusive `5001` layout",
        "Python reference 的 `5001` handler 以 exact first token 攔截",
        "`/passwd`、`/setgm`、`/ban`、`/unban`",
        "非 whisper 路由攔截 `/announce`",
        "TypeScript 不執行命令、不產生 GM／帳號回覆",
        "避免例如 `/passwd` 參數被當聊天回送",
        "`/passwd2` 等前綴相似字仍是普通文字",
        "private whispers 與分離 PID 的 GM／房間命令仍未移植",
        "`6173/6175` 房間／隊名變更依 Python reference 實作",
        "房間設定目前只移植 `6031/6032/6040` 子集",
        "`character create/delete/lock`",
        "`inventory and shop operations`",
        "`M-11 gifting transaction`",
        "`start/P2P handshake`",
        "`P2P ENet/STUN/relay`",
        "`game/result transitions`",
        "`match lifecycle/settlement`",
        "`Python handler surface`",
        "不能由這 5 群推得",
        "PBKDF2 work factor、timeout/resource caps、starting balances、starter name 皆有 bounded CLI flags",
        "PBKDF2 CLI／constructor 共用 default 120,000、range 0..1,000,000，低於 1,000 normalize 至本地 minimum",
        "`--pbkdf2-iters`",
        "`--max-c2s-payload`",
        "`--max-tcp-connections`",
        "`--handshake-timeout-ms`",
        "`--idle-timeout-ms`",
        "`--body-timeout-ms`",
        "`--chat-min-interval-ms`",
        "`--auth-attempts-per-minute`",
        "`--auth-attempt-burst`",
        "`--auth-kdf-concurrency`",
        "`chatMinIntervalMs` 預設 350 ms",
        "整數範圍 0..86,400,000 ms，0 關閉",
        "毫秒粒度與此限流本身都是 TypeScript／私服政策",
        "不是協定限制",
        "`--default-character-name`",
        "`--default-char-type`",
        "`--default-char-position`",
        "`--default-char-height`",
        "`--initial-bp`",
        "`--initial-sp`",
        "`--room-size`",
        "`--map-id`",
        "`--room-maps`",
        "room map cycle 與 default room values 亦是 local policy",
        "channels 已有與 Python 同 schema 的 strict `--channels-json` loader",
        "TypeScript starter BP/SP 共用 signed-i32 `MAX_CURRENCY_I32`（`0x7FFFFFFF`）上限",
        "starter type／position／height 現可設定",
        "female/male outfit vectors 對齊目前 Python `default_items(1..5)`",
        "TypeScript 使用 source/asset snapshot、非動態 catalog",
        "`curse.txt`",
        "`<character>'s Room`",
        "`char_type=1`",
        "BP 5000",
        "SP 0",
        "六人房",
        "map ID 1",
        "`<character>'s Room`",
        "`[2111221, 2313381, 2411061, 2510731]`",
        "`[2112881, 2313461, 426001, 2510731]`",
        "不等同 302 個",
        "不證明 subsystem parity",
        "不新增 F/M/D/H IDs",
    )
    require(
        all(fragment in notice for fragment in required_notice),
        "docs/09 TypeScript omission inventory is stale, undercounts its boundaries, or implies official parity",
    )
    channel_followup_marker = "2026-12-05 TypeScript strict `--channels-json` parity closeout："
    channel_followup_starts = [
        index
        for index, line in enumerate(register_lines)
        if line.startswith(channel_followup_marker)
    ]
    channel_followups = [
        markdown_paragraph_at(register_lines, index) for index in channel_followup_starts
    ]
    require(
        len(channel_followups) == 1
        and all(
            fragment in channel_followups[0]
            for fragment in (
                "`DEFAULT_CHANNEL_INFO`／`MAX_CHAR_LEVEL`",
                "strict UTF-8（拒 BOM）",
                "對齊 Python 3.11 `str.strip()`",
                "U+FEFF 當 whitespace",
                "任意 object depth 拒 duplicate keys",
                "共用 `validateChannels()`",
                "escaped key",
                "registered Python suite **169/169**",
                "Bun 1.4.5 **33/33（496 expect calls；6 files）**",
                "TypeScript source scan 現為 25 files",
                "不改 wire format",
            )
        ),
        "docs/09 is missing or misstates the current strict channels JSON implementation, validation, or evidence boundary",
    )
    config_followup_marker = "2026-12-05 TypeScript CLI／currency completeness follow-up："
    config_followup_starts = [
        index
        for index, line in enumerate(chapter8_lines)
        if line.startswith(config_followup_marker)
    ]
    config_followups = [
        markdown_paragraph_at(chapter8_lines, index) for index in config_followup_starts
    ]
    require(
        len(config_followups) == 1
        and all(
            fragment in config_followups[0]
            for fragment in (
                "`ServerConfig` interface、`parseArgs()` cases、`resolveConfigOverrides()`",
                "此前只可 direct-config 設定",
                "payload/TCP cap、三種 timeout、auth rate/burst/KDF、starter name 與初始 BP/SP",
                "PBKDF2 default/max 共用 `auth/password.ts` constants",
                "`0..1,000,000`",
                "低於 1,000 的值 normalize 至 effective minimum",
                "`MAX_CURRENCY_I32=0x7fffffff`",
                "config、CLI 與 storage 均使用同一上界",
                "persisted character balance 超界時 fail-closed",
                "completion order 誤當 deterministic",
                "Bun 1.4.5 **35/35（520 expect calls；6 files）**",
                "warnings-as-errors Python suite **169/169**",
                "ItemShop/archive supplemental tests **7/7**",
                "不新增 handler／改 wire behavior",
                "不證明官服 BP/SP policy、stock-client 或 subsystem parity",
            )
        ),
        "Chapter 08 lacks or overstates the current TypeScript CLI/currency completeness follow-up",
    )
    config_register_marker = "2026-12-05 TypeScript CLI／currency cross-check follow-up："
    config_register_starts = [
        index
        for index, line in enumerate(register_lines)
        if line.startswith(config_register_marker)
    ]
    config_register_notes = [
        markdown_paragraph_at(register_lines, index) for index in config_register_starts
    ]
    require(
        len(config_register_notes) == 1
        and all(
            fragment in config_register_notes[0]
            for fragment in (
                "`ServerConfig`",
                "`parseArgs()`",
                "`resolveConfigOverrides()`",
                "bounded flags",
                "interface fields",
                "parser/resolver assignments",
                "PBKDF2 default/max 共用 `auth/password.ts` constants",
                "`0..1,000,000`",
                "低於 1,000 的值 normalize 至有效下限 1,000",
                "`MAX_CURRENCY_I32=0x7fffffff`",
                "最大合法餘額",
                "負值歸零",
                "fail-closed 且保留原值",
                "KDF 完成順序",
                "不改 production allocation 行為",
                "Python suite **169/169**",
                "Bun 1.4.5 **35/35（520 expect calls；6 files）**",
                "`npm run typecheck`",
                "`audit_coverage.py`",
                "F/M/D/H 仍為 112 IDs／82 ✅／30 未結案",
                "不證明官服經濟政策或 stock-client compatibility",
            )
        ),
        "Chapter 09 lacks or overstates the current TypeScript CLI/currency evidence boundary",
    )
    starter_followup_marker = (
        "2026-12-05 TypeScript starter-template configuration cross-port follow-up："
    )
    starter_followup_starts = [
        index
        for index, line in enumerate(chapter8_lines)
        if line.startswith(starter_followup_marker)
    ]
    starter_followups = [
        markdown_paragraph_at(chapter8_lines, index) for index in starter_followup_starts
    ]
    require(
        len(starter_followups) == 1
        and all(
            fragment in starter_followups[0]
            for fragment in (
                "TypeScript `ServerConfig`",
                "local starter type／position／height",
                "bounded CLI（`1..5`／`0..2`／`160..200 cm`）",
                "`items_json` 及 `owned_items_json`",
                "各自原子交易",
                "資產過濾 Python `default_items(1..5)`",
                "checked-in TypeScript snapshot",
                "coverage audit 會於執行時逐型別重算對照",
                "無效 direct-store template fail-before-account-write",
                "existing-empty-account startup recovery",
                "auto-create opt-out",
                "Bun 1.4.5 **43/43（764 expect calls；6 files）**",
                "warnings-as-errors registered Python suite **172/172**",
                "audit tests 49/49",
                "heuristic source-shape scan 現掃 27 個 TypeScript files",
                "不新增 F/M/D/H IDs",
                "既有 30 個未結案 issue",
                "不證明官方角色模板、stock-client runtime／外網相容",
            )
        ),
        "Chapter 08 starter-template follow-up must tie the Python cross-check to local-only evidence and lifecycle limits",
    )
    starter_register_marker = "2026-12-05 TypeScript starter-template follow-up："
    starter_register_starts = [
        index
        for index, line in enumerate(register_lines)
        if line.startswith(starter_register_marker)
    ]
    starter_register_notes = [
        markdown_paragraph_at(register_lines, index) for index in starter_register_starts
    ]
    require(
        len(starter_register_notes) == 1
        and all(
            fragment in starter_register_notes[0]
            for fragment in (
                "CLI／direct `ServerConfig`",
                "Python 資產過濾 `default_items(1..5)`",
                "type 1–3 與 4–5 的靜態 vectors",
                "各自原子 SQLite transaction",
                "startup-backfill 的既有空帳號",
                "`autoCreateCharacter=false`",
                "UID 順序",
                "已有角色的帳號不變",
                "startup wiring",
                "owned-item persistence",
                "invalid 不建帳號",
                "`audit_coverage.py` 交叉核對 Python constants／runtime vectors",
                "不代表動態 TS catalog",
                "官方角色模板",
                "完整 create/delete/lock lifecycle",
                "F/M/D/H 仍維持 112 IDs／82 ✅／30 未結案",
            )
        ),
        "Chapter 09 starter-template follow-up must preserve its tested scope and non-parity boundary",
    )
    room_chat_followup_marker = "2026-12-05 TypeScript `5001` Room-chat／command-boundary follow-up（與前述全倉庫快照分列）："
    room_chat_followup_starts = [
        index
        for index, line in enumerate(register_lines)
        if line.startswith(room_chat_followup_marker)
    ]
    room_chat_followups = [
        markdown_paragraph_at(register_lines, index) for index in room_chat_followup_starts
    ]
    require(
        len(room_chat_followups) == 1
        and all(
            fragment in room_chat_followups[0]
            for fragment in (
                "在前述「2026-12-05 全倉庫交叉稽核續驗」之後完成",
                "歷史段落的 Bun **40/40（690 expect calls；6 files）**",
                "不是目前 TypeScript 總數",
                "Room／Lobby route 現依 Python whitespace semantics 丟棄 whitespace-only text",
                "Room→Lobby stage transition 後仍共用",
                "Python 已知 `/passwd`、`/setgm`、`/ban`、`/unban`、`/announce` exact first token",
                "不執行命令、不產生 GM／帳號回覆、不洩漏參數",
                "`/passwd2` 等相似前綴仍是普通文字",
                "`npm run typecheck` 通過",
                "Bun 1.4.5 **46/46（842 expect calls；6 files）**",
                "warnings-as-errors registered Python suite **172/172**",
                "audit tests 49/49",
                "supplemental item-archive tests **7/7**",
                "`audit_coverage.py` 與 `python3 -m py_compile server/*.py tools/re/*.py` 通過",
                "不構成 stock-client、外網或官方 contract 相容性證據",
                "不代表完整 admin-command／whisper 移植",
            )
        ),
        "Chapter 09 TypeScript 5001 follow-up must separate the current run from the earlier same-day snapshot and retain evidence limits",
    )
    require(
        "Chapter 09 records protocol/evidence omissions, not an exhaustive port task count"
        in ts_readme_prose
        and "[port ledger](../docs/typescript-port-ledger.md)" in ts_readme_prose,
        "server-ts README must link its incomplete-port notice to the current port ledger and Chapter 09 evidence inventory",
    )
    print(
        "PASS TypeScript port gap inventory: five grouped domains, bounded CLI coverage, local defaults, and non-parity boundary align"
    )


def check_h30_private_shop_policy(
    catalog_source: str,
    server_source: str,
    smoke_source: str,
    catalog_cache_test_source: str,
    audit_lines: list[str],
    open_register: list[str],
    server_readme: str,
) -> None:
    """Keep private catalog overrides validated, wired end to end, and explicitly unverified."""
    server_tree = ast.parse(server_source)
    character_room_arguments = next(
        (
            node
            for node in server_tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "_add_character_room_arguments"
        ),
        None,
    )
    shop_policy_cli_registered = character_room_arguments is not None and any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "add_argument"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "--shop-policy-json"
        for node in ast.walk(character_room_arguments)
    )
    h30_row = next((line for line in audit_lines if line.startswith("| **H-30** |")), None)
    h30_cells = markdown_cells(h30_row) if h30_row is not None else []
    h30_register = next((line for line in open_register if line.startswith("| H-30 |")), None)
    h30_register_cells = markdown_cells(h30_register) if h30_register is not None else []
    require(
        len(h30_cells) == 6
        and "🔍" in h30_cells[-1]
        and "--shop-policy-json" in h30_cells[2]
        and "私服" in h30_cells[4]
        and "官服" in h30_cells[4]
        and "未改公式" in h30_cells[5]
        and len(h30_register_cells) == 4
        and "🔍" in h30_register_cells[1]
        and "per-item" in h30_register.casefold()
        and "不等於官服資料" in h30_register
        and "SHOP_POLICY_VERSION = 1" in catalog_source
        and "MAX_SHOP_PRICE_I32 = 0x7FFFFFFF" in catalog_source
        and "MAX_SHOP_SP_PRICE = MAX_SHOP_PRICE_I32 // SP_PRICE_DIVISOR" in catalog_source
        and "def _unique_json_object(" in catalog_source
        and "def load_catalog_with_policy(" in catalog_source
        and "must specify price_bp and price_sp together" in catalog_source
        and "if bp <= 0 and sp <= 0:" in catalog_source
        and "must have at least one positive price" in catalog_source
        and "does not identify a skill of type" in catalog_source
        and "prerequisite cycle" in catalog_source
        and "return replace(base, items=items, skills=skills)" in catalog_source
        and 'shop_policy_json: str = ""' in server_source
        and "load_catalog_with_policy(config.shop_policy_json)" in server_source
        and "load_catalog_with_policy(cfg.shop_policy_json)" in server_source
        and shop_policy_cli_registered
        and "shop_policy_json=args.shop_policy_json" in server_source
        and "def test_h30_private_shop_policy_overlay(" in smoke_source
        and "MAX_SHOP_PRICE_I32 + 1" in smoke_source
        and "MAX_SHOP_SP_PRICE + 1" in smoke_source
        and '"negative-bp-price.json"' in smoke_source
        and '"negative-sp-price.json"' in smoke_source
        and '"inclusive-price-maxima.json"' in smoke_source
        and "(MAX_SHOP_PRICE_I32, MAX_SHOP_SP_PRICE)" in smoke_source
        and "self.assertEqual(policy_item_price, (1, 4500))" in smoke_source
        and "self.assertEqual(inventory_quotes[321401], 900)" in smoke_source
        and "self.assertEqual(policy_skill_row[:6], (1, 1, 25, 0, 0, 20))" in smoke_source
        and "--shop-policy-json" in server_readme
        and "SP_PRICE_DIVISOR" in server_readme
        and "合法上限值也可接受" in server_readme
        and "不代表官服" in server_readme
        and "未列項目" in server_readme,
        "H-30 private catalog overrides must be strict, end-to-end, and remain unverified against official values",
    )
    require(
        "def load_catalog(root: Path = ROOT) -> Catalog:" in catalog_source
        and "return _load_catalog_cached(Path(root))" in catalog_source
        and "@lru_cache(maxsize=1)\ndef _load_catalog_cached(root: Path) -> Catalog:"
        in catalog_source
        and "implicit_root_catalog = catalog_module.load_catalog()" in catalog_cache_test_source
        and "explicit_root_catalog = catalog_module.load_catalog(catalog_module.ROOT)"
        in catalog_cache_test_source
        and "self.assertIs(implicit_root_catalog, explicit_root_catalog)"
        in catalog_cache_test_source
        and "self.assertEqual(scan.call_count, 1)" in catalog_cache_test_source
        and "after_explicit.misses, after_implicit.misses" in catalog_cache_test_source
        and "after_explicit.hits, after_implicit.hits + 1" in catalog_cache_test_source,
        "catalog cache-key normalization must canonicalize implicit and explicit default-root calls",
    )
    cache_marker = "2026-12-05 catalog cache-key normalization follow-up："
    cache_audit_starts = [
        index for index, line in enumerate(audit_lines) if line.startswith(cache_marker)
    ]
    cache_audit_notes = [markdown_paragraph_at(audit_lines, index) for index in cache_audit_starts]
    cache_register_marker = "2026-12-05 catalog cache-key recheck："
    cache_register_starts = [
        index for index, line in enumerate(open_register) if line.startswith(cache_register_marker)
    ]
    cache_register_notes = [
        markdown_paragraph_at(open_register, index) for index in cache_register_starts
    ]
    require(
        len(cache_audit_notes) == 1
        and len(cache_register_notes) == 1
        and all(
            token in cache_audit_notes[0]
            for token in (
                "`load_catalog()`",
                "`load_catalog(ROOT)`",
                "不同 key",
                "單一 cached helper",
                "`_scan_vfs`",
                "27.9s",
                "1.0s",
                "未改 catalog／價格政策、資產勝出順序或 wire behavior",
            )
        )
        and all(
            token in cache_register_notes[0]
            for token in (
                "`AccountStore.load_all()`",
                "`lru_cache`",
                "同一 catalog cache key",
                "`_scan_vfs` 次數 regression",
                "27.9s→1.0s",
                "完整 registered suite **169/169**",
                "ItemShop/archive **7/7**",
                "30** 個未結案 ID",
                "不因此結案",
            )
        ),
        "catalog implicit/explicit-root cache normalization or its bounded evidence record drifted",
    )
    print(
        "PASS H-30/private catalog: strict overrides remain local-only; implicit/explicit root cache-key thrash is guarded"
    )


def check_h31_client_update_config(
    option_ini: str,
    launcher_binary: bytes,
    login_doc: str,
    audit_lines: list[str],
    open_register: list[str],
) -> None:
    """Track plaintext updater fields without copying them into docs or probing endpoints."""
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        parser.read_string(option_ini)
    except (configparser.Error, UnicodeError):
        raise AssertionError(
            "H-31 Option.ini must remain parseable as a source-exact config"
        ) from None
    require(parser.has_section("PATCH"), "H-31 Option.ini is missing its PATCH section")
    patch = parser["PATCH"]
    required_fields = ("ftpip", "ftpid", "ftppw", "httpip", "ftpmode")
    require(
        all(field in patch and patch[field].strip() for field in required_fields),
        "H-31 Option.ini must retain the reviewed non-empty updater fields",
    )
    require(
        patch["httpip"].strip().casefold().startswith("http://"),
        "H-31 HTTPIP transport scheme changed; re-review H-31 evidence",
    )
    require(
        all(
            marker in launcher_binary
            for marker in (b"Option.ini", b"GetPrivateProfileStringA", b"FTPID", b"FTPPW", b"PATCH")
        ),
        "H-31 launcher evidence strings changed; re-review the static configuration claim",
    )
    launcher_read_sites = (
        bytes.fromhex("68 64 f1 41 00 8b cf e8 52 b0 00 00"),
        bytes.fromhex("8b 3d 38 90 41 00"),
        bytes.fromhex("68 7c 16 42 00 68 0c f5 41 00 68 38 f5 41 00 ff d7"),
        bytes.fromhex("68 7c 16 42 00 68 e4 f4 41 00 68 38 f5 41 00 ff d7"),
        bytes.fromhex("8d 94 24 1c 03 00 00 8d 86 20 01 00 00 52 68 14 f5 41 00 50 e8 f6 15 01 00"),
        bytes.fromhex("8d 94 24 2c 07 00 00 8d 86 1c 01 00 00 52 68 14 f5 41 00 50 e8 9a 15 01 00"),
    )
    require(
        all(launcher_binary.count(site) == 1 for site in launcher_read_sites),
        "H-31 static INI read/copy callsites changed; re-review launcher disassembly",
    )
    require(
        hashlib.sha256(launcher_binary).hexdigest()
        == "4bd672879968a645ca1e76513b592970547f69b6f499cd6b92e7afd6a3278b44",
        "H-31 FSLauncher.exe baseline changed; re-review its updater configuration dataflow",
    )

    h31_audit = next((line for line in audit_lines if line.startswith("| **H-31** |")), None)
    h31_cells = markdown_cells(h31_audit) if h31_audit is not None else []
    h31_register = next((line for line in open_register if line.startswith("| H-31 |")), None)
    h31_register_cells = markdown_cells(h31_register) if h31_register is not None else []
    threshold_row = next(
        (
            line
            for line in open_register
            if line.startswith("| Legacy client updater credential／transport 狀態未驗證 |")
        ),
        None,
    )
    docs_text = login_doc + "\n" + "\n".join(audit_lines) + "\n" + "\n".join(open_register)
    require(
        len(h31_cells) == 6
        and "🔍" in h31_cells[-1]
        and all(
            token in h31_audit
            for token in (
                "Option.ini",
                "FTPID",
                "FTPPW",
                "HTTPIP",
                "http://",
                "GetPrivateProfileStringA",
                "0x004043A7",
                "0x004043B6",
                "0x004043D3",
                "0x00404403",
                "0x00404412",
                "0x0040442F",
                "4bd672879968a645",
                "2026-12-05",
            )
        )
        and all(token in h31_audit for token in ("靜態讀取路徑", "不證明", "服務存活", "不擅改"))
        and len(h31_register_cells) == 4
        and "🔍" in h31_register_cells[1]
        and all(
            token in h31_register
            for token in (
                "Option.ini",
                "FTPID",
                "FTPPW",
                "GetPrivateProfileStringA",
                "0x004043D3",
                "0x0040442F",
                "http://",
                "沒有外網探測",
                "2026-12-05",
            )
        )
        and threshold_row is not None
        and "`H-31`" in threshold_row
        and all(
            token in login_doc
            for token in (
                "FTPID",
                "FTPPW",
                "明文值",
                "http://",
                "GetPrivateProfileStringA",
                "0x004043A7",
                "0x004043B6",
                "0x004043D3",
                "0x00404403",
                "0x00404412",
                "0x0040442F",
                "本文不複製其值",
                "未做外網探測",
                "source-exact",
            )
        )
        and all(
            secret not in docs_text for secret in (patch["ftpid"].strip(), patch["ftppw"].strip())
        ),
        "H-31 must disclose the static client updater risk and uncertainty without copying credential values",
    )
    print(
        "PASS H-31 client updater config: static GetPrivateProfileStringA reads are source-checked; runtime/network use remains open and values are not exposed"
    )


def check_shared_ban_reason(protocol_source: str, storage_source: str, server_source: str) -> None:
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
                if any(
                    isinstance(target, ast.Name) and target.id == "DEFAULT_BAN_REASON"
                    for target in targets
                ):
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
            and any(
                alias.name == "DEFAULT_BAN_REASON" and alias.asname is None for alias in node.names
            )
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
            and any(
                isinstance(node, ast.Name) and node.id == "DEFAULT_BAN_REASON"
                for node in ast.walk(functions[name])
            )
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
    server_readme_flat = re.sub(r"\s+", " ", server_readme)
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
            len(values) == 1
            and isinstance(values[0], ast.Constant)
            and type(values[0].value) is int
            and values[0].value == expected,
            f"storage.py must define {name}={expected} exactly once",
        )

    def get_function(tree: ast.Module, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
        matches = [
            node
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name
        ]
        require(len(matches) == 1, f"module must define {name} exactly once")
        return matches[0]

    normalize_src = (
        ast.get_source_segment(
            storage_source, get_function(storage_tree, "normalize_pbkdf2_iterations")
        )
        or ""
    )
    hash_src = (
        ast.get_source_segment(storage_source, get_function(storage_tree, "hash_password")) or ""
    )
    verify_src = (
        ast.get_source_segment(storage_source, get_function(storage_tree, "verify_password")) or ""
    )
    require(
        "not isinstance(iterations, int)" in normalize_src
        and "isinstance(iterations, bool)" in normalize_src
        and "iterations > MAX_PBKDF2_ITERS" in normalize_src
        and "max(MIN_PBKDF2_ITERS, iterations)" in normalize_src,
        "PBKDF2 iteration normalization must reject malformed/unbounded values and clamp the minimum",
    )
    password_bytes_src = (
        ast.get_source_segment(storage_source, get_function(storage_tree, "password_bytes")) or ""
    )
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
        (
            node
            for node in server_tree.body
            if isinstance(node, ast.ClassDef) and node.name == "FreeStyleServer"
        ),
        None,
    )
    require(server_class is not None, "server.py must define FreeStyleServer")
    server_ctor = next(
        (
            node
            for node in server_class.body
            if isinstance(node, ast.FunctionDef) and node.name == "__init__"
        ),
        None,
    )
    require(server_ctor is not None, "FreeStyleServer must validate its PBKDF2 configuration")
    ctor_src = ast.get_source_segment(server_source, server_ctor) or ""
    config_validator = get_function(server_tree, "_validate_server_config")
    config_validator_src = ast.get_source_segment(server_source, config_validator) or ""
    server_main = get_function(server_tree, "main")
    server_main_src = ast.get_source_segment(server_source, server_main) or ""
    validation_call = ctor_src.find("_validate_server_config(config)")
    first_side_effect = min(
        (
            position
            for position in (
                ctor_src.find("load_catalog_with_policy(config.shop_policy_json)"),
                ctor_src.find("AccountStore(config.db_path)"),
            )
            if position >= 0
        ),
        default=-1,
    )
    require(
        server_imports_storage_policy
        and validation_call >= 0
        and first_side_effect > validation_call
        and "normalize_pbkdf2_iterations(config.pw_iterations)" in config_validator_src
        and "normalize_pbkdf2_iterations(args.pbkdf2_iters)" in server_main_src
        and "--pbkdf2-iters: {exc}" in server_main_src
        and "max {MAX_PBKDF2_ITERS}" in server_source,
        "server config/CLI must validate bounded KDF policy before catalog/database side effects",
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

    password_audit_src = (
        ast.get_source_segment(storage_source, get_function(storage_tree, "audit_password_hashes"))
        or ""
    )
    audit_report_src = (
        ast.get_source_segment(
            storage_source, get_function(storage_tree, "format_password_hash_audit")
        )
        or ""
    )
    audit_branch = storage_main_src[storage_main_src.index('if args.cmd == "audit-passwords":') :]
    require(
        "resolve(strict=True)" in password_audit_src
        and "stat.S_ISREG(db_file.stat().st_mode)" in password_audit_src
        and "mode=ro" in password_audit_src
        and "uri=True" in password_audit_src
        and "PRAGMA query_only=ON" in password_audit_src
        and "SELECT typeof(pw_salt), length(pw_salt), typeof(pw_hash), length(pw_hash), pw_iters"
        in password_audit_src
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
    password_audit_start = next(
        (index for index, line in enumerate(audit_lines) if line.startswith("第六十二輪延伸 H-23")),
        None,
    )
    password_audit_round = (
        markdown_paragraph_at(audit_lines, password_audit_start)
        if password_audit_start is not None
        else None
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
        "--pbkdf2-iters` (`120000`, `1000..1000000`)" in server_readme
        and "1k..1m iteration" in server_readme_flat
        and "MAX_PBKDF2_ITERS + 1" in smoke_source
        and 'hash_password("🙂")' in smoke_source
        and "PBKDF2_SALT_BYTES + 1" in smoke_source
        and 'verify_password(["pw"], s32, d32, i32_)' in smoke_source
        and "normalize_pbkdf2_iterations(0)" in smoke_source
        and 'verify_password("pw", s32, d32, MAX_PBKDF2_ITERS + 1)' in smoke_source
        and "too_high_db" in smoke_source,
        "README/smoke tests must cover KDF boundaries, malformed formats, and pre-DB CLI rejection",
    )


def check_account_identity_and_atomic_storage(
    storage_source: str,
    server_source: str,
    smoke_source: str,
    audit_lines: list[str],
    server_readme: str,
    launch_doc: str,
) -> None:
    """Guard F-23 Unicode identity, H-06 GM lookup documentation, and F-28 atomic writes."""
    f23_row = next((line for line in audit_lines if line.startswith("| **F-23** |")), None)
    f28_row = next((line for line in audit_lines if line.startswith("| **F-28** |")), None)
    h06_row = next((line for line in audit_lines if line.startswith("| H-06 |")), None)
    require(
        f23_row is not None and f28_row is not None and h06_row is not None,
        "Chapter 08 must retain F-23/F-28/H-06 source-of-truth rows",
    )
    f23_cells = markdown_cells(f23_row)
    h06_cells = markdown_cells(h06_row)
    store_write_start = server_source.find("    async def _run_store_write(")
    auth_kdf_start = (
        server_source.find("    async def _run_auth_kdf(", store_write_start + 1)
        if store_write_start >= 0
        else -1
    )
    store_write_source = (
        server_source[store_write_start:auth_kdf_start]
        if store_write_start >= 0 and auth_kdf_start > store_write_start
        else ""
    )
    require(
        "SCHEMA_VERSION = 3" in storage_source
        and "name_key       TEXT NOT NULL DEFAULT ''" in storage_source
        and "name_key   TEXT NOT NULL DEFAULT ''" in storage_source
        and "CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_name_key" in storage_source
        and "CREATE UNIQUE INDEX IF NOT EXISTS idx_characters_name_key" in storage_source
        and "def _casefold_identity_rows(" in storage_source
        and "key = raw_name.casefold()" in storage_source
        and "unicode_casefold(name)" in storage_source
        and "CREATE TRIGGER IF NOT EXISTS" in storage_source
        and 'conn.create_function(\n                    "unicode_casefold"' in storage_source
        and "LOWER(name) AS k" not in storage_source
        and "SELECT name FROM accounts WHERE name_key=?" in storage_source
        and storage_source.count("WHERE name_key=?") >= 7
        and "self.accounts.get(name)" in server_source
        and "refusing Unicode casefold-colliding account key" in server_source
        and "gm_accounts = frozenset(name.casefold() for name in config.gm_accounts)"
        in server_source
        and "req.account_input.casefold() != acct.account.casefold()" in server_source
        and "return self.account.is_gm" in server_source
        and len(h06_cells) == 6
        and "is_gm" in h06_cells[2]
        and "casefold()" in h06_cells[4]
        and "不區分大小寫" in h06_cells[4]
        and "大小寫完全一致" not in h06_cells[4]
        and 'set_gm("ΑCCOUNT", True)' in smoke_source
        and "await acl_connection._is_gm()" in smoke_source
        and 'gm_accounts=frozenset({"ΑCCOUNT"})' in smoke_source
        and "await configured_gm_connection._is_gm()" in smoke_source
        and "test_unicode_casefold_account_character_keys_and_legacy_migration" in smoke_source
        and '"legacy-v1.sqlite"' in smoke_source
        and '"legacy-v2.sqlite"' in smoke_source
        and '"Αccount"' in smoke_source
        and '"αccount"' in smoke_source
        and '"ΑΒΓΔ"' in smoke_source
        and '"αβγδ"' in smoke_source
        and len(f23_cells) == 6
        and "✅" in f23_cells[-1]
        and "schema v3" in f23_row
        and "name_key" in f23_row
        and "casefold()" in f23_row
        and "COLLATE NOCASE" in f23_row
        and "schema v3" in server_readme
        and "name_key" in server_readme
        and "目前 schema v3" in launch_doc,
        "F-23 must use a Unicode-casefold key across migration, persistence, login/admin paths, load, and docs",
    )

    save_anchor = (
        "account_key = acct.account.casefold()\n"
        "        with self._lock:\n"
        "            conn = self._require()\n"
        "            with _immediate_transaction(conn):"
    )
    require(
        "def _immediate_transaction(" in storage_source
        and 'conn.execute("BEGIN IMMEDIATE")' in storage_source
        and 'conn.execute("COMMIT")' in storage_source
        and 'conn.execute("ROLLBACK")' in storage_source
        and save_anchor in storage_source
        and "create_only: bool = False" in storage_source
        and "with _immediate_transaction(conn):" in storage_source
        and "def test_storage_save_is_atomic_and_id_reservations_are_transactional" in smoke_source
        and "fail_character_slot_one" in smoke_source
        and "injected character write failure" in smoke_source
        and "ThreadPoolExecutor(max_workers=8)" in smoke_source
        and "BEGIN IMMEDIATE" in f28_row
        and "ROLLBACK" in f28_row
        and "self._dirty_auth_accounts: set[str] = set()" in server_source
        and "self._storage_write_lock = asyncio.Lock()" in server_source
        and "async def _run_store_write(" in store_write_source
        and "return await asyncio.shield(worker)" in store_write_source
        and "while not worker.done():" in store_write_source
        and "worker.result()" in store_write_source
        and "async with self._storage_write_lock:" in server_source
        and "pending = sorted(self._dirty_accounts | self._dirty_auth_accounts)" in server_source
        and "failures remain retryable" in server_source
        and "test_storage_write_failures_restore_dirty_and_auth_retry_mode" in smoke_source
        and "server._dirty_auth_accounts)" in smoke_source
        and "server.save_now(acct, touch_auth=True)" in smoke_source
        and "Ordinary immediate saves" in smoke_source
        and "immediate save failure" in smoke_source
        and "partial synchronous batch failure" in smoke_source
        and "partial asynchronous batch failure" in smoke_source
        and "fail_on_call(2" in smoke_source
        and "test_storage_writes_are_ordered_and_shutdown_waits_for_worker" in smoke_source
        and "Repeated cancellation must not escape the drain loop" in smoke_source
        and smoke_source.count("repeated_cancel_flush.cancel()") >= 2
        and "await asyncio.wait_for(stop_task, 3)" in smoke_source
        and "server._flush_task.cancel()" not in server_source
        and "await asyncio.gather(flush_task, return_exceptions=True)" in server_source
        and "failed sync/async saves remain retryable" in f28_row
        and "client disconnect 的存檔錯誤只記 exception class" in f28_row
        and "presence／online registry／socket cleanup" in f28_row
        and "重複取消" in f28_row
        and "waits for the in-flight SQLite worker" in f28_row
        and "SQLite failure retry" in server_readme
        and "schema v3" in server_readme
        and "原子交易" in server_readme,
        "F-28 must explicitly transact atomically, preserve/retry dirty and auth state, serialize saves, and drain workers before close",
    )
    connection_class_start = server_source.find("class ClientConnection:")
    connection_run_start = server_source.find(
        "    async def run(self) -> None:", connection_class_start
    )
    connection_run_end = server_source.find("    # -- packet handlers", connection_run_start)
    connection_run = (
        server_source[connection_run_start:connection_run_end]
        if connection_class_start >= 0
        and connection_run_start > connection_class_start
        and connection_run_end > connection_run_start
        else ""
    )
    require(
        "await self.server.save_async(self.account)" in connection_run
        and "except Exception as exc:" in connection_run
        and "account store save failed during disconnect (%s)" in connection_run
        and "type(exc).__name__" in connection_run
        and "Cleanup must run even if persistence fails or cancellation interrupts the"
        in connection_run
        and "self._leave_lobby_presence()" in connection_run
        and "del self.server.online[self.account.account]" in connection_run
        and "self.writer.close()" in connection_run
        and "await self.writer.wait_closed()" in connection_run
        and "disconnect test path must stay private" in smoke_source
        and "self.assertNotIn(acct.account, server.online)" in smoke_source
        and "self.assertTrue(disconnect_writer.closed)" in smoke_source
        and "disconnect_task.cancel()" in smoke_source
        and "self.assertNotIn(cancel_account.account, server.online)" in smoke_source
        and "self.assertTrue(cancel_writer.closed)" in smoke_source,
        "F-28 disconnect cleanup must survive persistence failure/cancellation without leaking exception text",
    )
    settlement_callback_start = server_source.find("    def _on_settlement_task_done(")
    settlement_callback_end = server_source.find(
        "    async def _settle_after_grace(", settlement_callback_start
    )
    settlement_callback = (
        server_source[settlement_callback_start:settlement_callback_end]
        if settlement_callback_start >= 0 and settlement_callback_end > settlement_callback_start
        else ""
    )
    require(
        "self._settle_tasks.discard(task)" in settlement_callback
        and "if task.cancelled():" in settlement_callback
        and "task.exception()" in settlement_callback
        and "task.get_name()" in settlement_callback
        and "type(exc).__name__" in settlement_callback
        and "match settlement task failed (%s)" in settlement_callback
        and 'task.set_name(f"match-settlement-room-' in server_source
        and "task.add_done_callback(self._on_settlement_task_done)" in server_source
        and "private settlement task details" in smoke_source
        and "self.assertEqual(unhandled, [])" in smoke_source
        and "match settlement task failures are retrieved and class-only logged" in f28_row
        and "settlement background-task failure retrieval" in server_readme,
        "background match-settlement task failures must be retrieved and class-only logged without leaking exception text",
    )
    print(
        "PASS F-28 disconnect: persistence errors/cancellation preserve retry markers and always clean presence/online/socket state"
    )
    print(
        "PASS match settlement task errors: unexpected failures are retrieved and logged without exception text"
    )
    print(
        "PASS F-23/F-28: Unicode casefold identity keys and explicit atomic SQLite writes are regression-guarded"
    )


def check_stored_character_json_fail_closed(storage_source: str, smoke_source: str) -> None:
    """Prevent corrupted persisted character JSON from being silently erased on next save."""
    smoke_source_flat = re.sub(r"\s+", " ", smoke_source)
    required_storage = (
        "class StoredCharacterDataError(RuntimeError)",
        "def _json_list(row: sqlite3.Row, columns: set[str], col: str)",
        "refusing lossy load",
        'raw_owned = _json_list(crow, ckeys, "owned_items_json")',
        'raw_items = _json_list(crow, ckeys, "items_json")',
        'for pr in _json_list(crow, ckeys, "learned_skills_json")',
        'for tr in _json_list(crow, ckeys, "equipped_skills_json")',
        '_json_ints(crow, ckeys, "stat_totals_json")',
        '_json_ints(crow, ckeys, "stats22_json")',
        "unsupported item code",
        "unsupported learned skill",
        "filtered legacy equipment entries",
        "oversized stats JSON",
        "if len(stat_totals) > 14 or len(stats22) > 22:",
    )
    require(
        all(token in storage_source for token in required_storage)
        and "falling back to starter outfit" not in storage_source
        and "async def test_invalid_character_json_fails_closed_without_data_loss"
        in smoke_source_flat
        and all(
            token in smoke_source_flat
            for token in (
                '"owned_items_json", "items_json", "learned_skills_json"',
                '"equipped_skills_json", "stat_totals_json", "stats22_json"',
                "storage_mod.StoredCharacterDataError",
                '"not-json"',
                "unsupported item code",
                "unsupported learned skill",
                "inconsistent equipped skill",
                "filtered legacy equipment entries",
                "oversized stats JSON",
                "non-array stats22_json",
                "json.dumps([0] * 23)",
            )
        ),
        "stored character JSON must fail closed and keep regression coverage for every persisted array",
    )
    print("PASS stored character JSON: malformed persisted arrays fail closed before lossy rewrite")


def check_owned_item_uid_normalization(storage_source: str, smoke_source: str) -> None:
    """Keep legacy/duplicate owned-item UID repair global, lossless, and restart-stable."""
    smoke_source_flat = re.sub(r"\s+", " ", smoke_source)
    required_storage = (
        "class _ItemUidAllocator:",
        "def keep_or_remint(self, uid: int) -> tuple[int, bool]:",
        "if uid < INITIAL_ITEM_UID or uid in self.seen:",
        "uid_allocator.keep_or_remint(item_uid)",
        "if owned_item_updates or uid_allocator.next_uid > stored_next_uid:",
        "UPDATE meta SET value=? WHERE key='next_item_uid'",
    )
    required_smoke = (
        "async def test_invalid_character_json_fails_closed_without_data_loss",
        "OwnedItem(DEFAULT_ITEMS_MALE[0], INITIAL_ITEM_UID, True)",
        "OwnedItem(DEFAULT_ITEMS_MALE[0], INITIAL_ITEM_UID - 1, True)",
        "len(set(item_uids)), len(item_uids)",
        "INITIAL_ITEM_UID + 2",
        "INITIAL_ITEM_UID + 3",
        "reloaded_accounts = store.load_all()",
        "both reminted; the repaired values must then remain stable across loads",
    )
    require(
        all(token in storage_source for token in required_storage)
        and all(token in smoke_source_flat for token in required_smoke),
        "owned-item UIDs must remain globally unique, remint legacy/duplicate values, persist the counter, and survive reload",
    )
    print(
        "PASS owned-item UID repair: legacy/duplicate IDs are globally reminted, persisted, and stable on reload"
    )


def check_seed_character_import(
    storage_source: str, smoke_source: str, profile: object, server_readme: str
) -> None:
    """Keep offline seed imports strict, transactional, catalog-checked, and honestly scoped."""
    require(isinstance(profile, dict), "starter seed profile must remain a JSON object")
    profile_root = profile
    character = profile_root.get("character")
    require(
        profile_root.get("version") == 1
        and isinstance(profile_root.get("provenance"), str)
        and "synthetic" in profile_root["provenance"].lower()
        and "not an official" in profile_root["provenance"].lower()
        and isinstance(character, dict)
        and character.get("char_type") == 1
        and character.get("position") == 2
        and character.get("level") == 1
        and character.get("height") == 180
        and character.get("items") == [2_111_221, 2_313_381, 2_411_061, 2_510_731]
        and character.get("learned_skills") == [[1, 0], [2, 0]]
        and character.get("equipped_skills") == [[2, 0, 0]],
        "starter profile must retain its synthetic provenance and catalog-checked sample identifiers",
    )

    start = storage_source.find("def load_character_seed(")
    end = storage_source.find("\ndef audit_password_hashes(", start + 1)
    loader = storage_source[start:end] if start >= 0 and end > start else ""
    add_start = storage_source.find("    def add_seed_character(")
    add_end = storage_source.find("\ndef _build_cli(", add_start + 1)
    importer = storage_source[add_start:add_end] if add_start >= 0 and add_end > add_start else ""
    require(
        "class CharacterSeedProfile" in storage_source
        and "object_pairs_hook=_seed_json_object" in loader
        and "type(value) is not int" in storage_source
        and "unknown fields" in storage_source
        and "cat.items.get(code)" in loader
        and "char_type not in item.valid_types" in loader
        and "cat.get_skill(*key)" in loader
        and "skill.req_id" in loader
        and "key not in learned_set" in loader
        and "slot_key = (skill_type, slot)" in loader
        and "def add_seed_character(" in importer
        and "self.load_all()" in importer
        and "with _immediate_transaction(conn):" in importer
        and "next_char_id" in importer
        and "next_item_uid" in importer
        and "len(slots) >= MAX_CHARACTER_SLOTS" in importer
        and "name.casefold()" in importer
        and "insert_index <= selected_before" in importer
        and "INSERT INTO characters(" in importer,
        "seed-character must strictly validate profile data/catalog gates and atomically add a unique character without changing selection",
    )
    require(
        '"seed-character"' in storage_source
        and 'p_seed.add_argument("account"' in storage_source
        and 'p_seed.add_argument("name"' in storage_source
        and '"--profile"' in storage_source
        and "seed_profile = load_character_seed(args.profile)" in storage_source
        and "store.add_seed_character(args.account, args.name, seed_profile)" in storage_source
        and "async def test_seed_character_profile_catalog_persistence_and_lobby_sync"
        in smoke_source
        and "duplicate JSON key" in smoke_source
        and "already has 3 characters" in smoke_source
        and 'gap_row["selected_char"]' in smoke_source
        and "client.send(6012" in smoke_source
        and "client.send(6113" in smoke_source
        and "client.send(6115" in smoke_source,
        "seed-character CLI/profile and persistence/lobby loopback paths must have regressions",
    )
    require(
        "seed-character myaccount SeedGuard" in server_readme
        and "先停止遊戲伺服器並備份 DB" in server_readme
        and "合成的本地範例" in server_readme
        and "不是官方角色存檔／購買紀錄／官服預設或政策證據" in server_readme
        and "未經 Windows stock-client 驗證" in server_readme,
        "seed-character operator documentation must require offline backup and preserve the evidence boundary",
    )
    print(
        "PASS seed-character: strict local-catalog profile, atomic offline import, selection preservation, and evidence limits"
    )


def check_auth_secrets_not_logged(server_source: str, audit_lines: list[str]) -> None:
    """Keep bearer credentials, cipher keys, and opaque request bytes out of server logs."""
    sources = {
        path.name: path.read_text(encoding="utf-8")
        for path in (ROOT / "server").glob("*.py")
        if not path.name.startswith("test_")
    }
    sources["fs_server.py"] = server_source
    target_functions = {"_handshake_steps", "on_1003", "on_1023", "on_15001", "dispatch"}
    secret_fields = {
        "session_token",
        "ticket37",
        "password",
        "pw_hash",
        "pw_salt",
        "skey",
        "ckey",
        "token",
        "ticket",
        "secret",
        "salt",
        "digest",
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

    def direct_secret_reference(node: ast.AST, aliases: set[str], object_aliases: set[str]) -> bool:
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
                "bytes",
                "str",
                "bytearray",
                "memoryview",
            }:
                return any(
                    secret_assignment_reference(arg, aliases, object_aliases) for arg in node.args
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

    def secret_aliases(
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> tuple[set[str], set[str]]:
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
                value_name = (
                    dotted_name(value) if isinstance(value, (ast.Name, ast.Attribute)) else None
                )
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
            node
            for node in ast.walk(tree)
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
    require(
        covered_targets == target_functions,
        "auth secret logging audit requires handshake, 1003, 1023, 15001 and dispatch methods",
    )

    f17 = next((line for line in audit_lines if line.startswith("| **F-17** |")), None)
    require(
        f17 is not None
        and "session_token" in f17
        and "skey/ckey" in f17
        and "不輸出 session token" in f17,
        "Chapter 08 F-17 must document the discovered secret-log exposure and its fix",
    )
    d09 = next((line for line in audit_lines if line.startswith("| D-09 |")), None)
    require(
        d09 is not None
        and "`fs_server.py -v`" in d09
        and "未知 C→S PID" in d09
        and "`UNHANDLED`" in d09
        and "僅記 PID／長度／stage metadata" in d09
        and "不記錄 payload hex" in d09
        and "會記錄所有 `UNHANDLED` PID 與 hex" not in d09,
        "Chapter 08 D-09 must not claim that verbose UNHANDLED logs dump packet payload hex",
    )
    print(
        "PASS auth/handshake/unknown-packet logging: all server modules checked; bearer tokens, cipher keys and opaque payloads redacted; F-17/D-09 record the metadata-only policy"
    )


def check_remote_6385_reauth_policy(
    server_source: str,
    smoke_source: str,
    audit_lines: list[str],
    register_lines: list[str],
    server_readme: str,
) -> None:
    """Require secure-by-default remote 0B 6385 handling without claiming identity is solved."""
    handler = server_source.split("async def on_6385(", 1)[1].split("async def on_7415(", 1)[0]
    payload_guard = "if p:"
    ambiguous_guard = "if not is_loopback and len(pending_accounts) > 1:"
    explicit_optin_guard = "if not is_loopback and pending and not self.cfg.allow_insecure_reauth:"
    prune_redirects = "self.server._prune_redirects(self.peer_ip)"
    pop_redirect = "self.server.pop_redirect(self.peer_ip)"
    functions = {
        node.name: node
        for node in ast.walk(ast.parse(smoke_source))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    def body(name: str) -> str:
        node = functions.get(name)
        return (
            (ast.get_source_segment(smoke_source, node) or ast.unparse(node))
            if node is not None
            else ""
        )

    redirect_test = body("test_redirect_token_isolation_and_char_sync")
    lobby_helper = body("enter_lobby")
    remote_optin_test = body("test_redirect_token_isolation_and_char_sync")
    loopback_default_test = redirect_test.split("# Loopback keeps the stock-client", 1)[-1].split(
        "# Re-arm Bob while Alice is still pending", 1
    )[0]
    loopback_optin_test = redirect_test.split("# Re-arm Bob while Alice is still pending", 1)[
        -1
    ].split("# Alice reconnects FIRST", 1)[0]
    d18_row = next((line for line in audit_lines if line.startswith("| **D-18** |")), None)
    register_row = next((line for line in register_lines if line.startswith("| D-18 |")), None)
    require(
        payload_guard in handler
        and handler.index(payload_guard) < handler.index(prune_redirects)
        and "malformed 6385 length" in handler
        and "self.send(1024, build_1024(-1))" in handler[: handler.index(prune_redirects)]
        and "is_loopback = self._is_loopback()" in handler
        and "pending_accounts = {red.account for red in pending}" in handler
        and ambiguous_guard in handler
        and explicit_optin_guard in handler
        and handler.index(ambiguous_guard)
        < handler.index(explicit_optin_guard)
        < handler.index(pop_redirect)
        and "self.cfg.allow_insecure_reauth = False" in redirect_test
        and 'malformed.send(6385, b"\\x00")' in redirect_test
        and "malformed.expect(1024)), (-1,)" in redirect_test
        and 'self.assertEqual([red.account for red in self.server.redirects["127.0.0.1"]], ["alice"])'
        in redirect_test
        and 'remote_default.send(6385, b"")' in redirect_test
        and "remote_default.expect(1024)), (-1,)" in redirect_test
        and 'self.assertEqual([red.account for red in self.server.redirects["127.0.0.1"]], ["alice"])'
        in redirect_test
        and 'ambiguous.send(6385, b"")' in redirect_test
        and "ambiguous.expect(1024)), (-1,)" in redirect_test
        and 'ambiguous_optin.send(6385, b"")' in redirect_test
        and "ambiguous_optin.expect(1024)), (-1,)" in redirect_test
        and "self.cfg.allow_insecure_reauth = False" in loopback_default_test
        and 'loopback_multi_default.send(6385, b"")' in loopback_default_test
        and "loopback_multi_default.expect(1024)), (0,)" in loopback_default_test
        and "self.server.cfg.allow_insecure_reauth = True" in loopback_optin_test
        and 'lb.send(6385, b"")' in loopback_optin_test
        and "lb.expect(1024)), (0,)" in loopback_optin_test
        and "ip, redir_port = await self.channel_to_redirect(c, account)" in lobby_helper
        and 'lobby.send(6385, b"")' in lobby_helper
        and "await lobby.expect(1024)" in lobby_helper
        and 'remote_lobby.send(6385, b"")' in remote_optin_test
        and "remote_lobby.expect(1024)), (0,)" in remote_optin_test
        and "self.server.cfg.allow_insecure_reauth = True" in remote_optin_test
        and d18_row is not None
        and "--allow-insecure-reauth" in d18_row
        and "非空 malformed payload" in d18_row
        and "prune/pop redirect 前返回" in d18_row
        and "pending 只涉及單一帳號" in d18_row
        and "多帳號始終 fail-closed" in d18_row
        and "`--game-port`" in d18_row
        and "不增加 0B 身份" in d18_row
        and "allow non-loopback tokenless 1023 account fallback and 0B 6385" in server_source
        and "one distinct account; multi-account 6385 is always rejected" in server_source
        and register_row is not None
        and "預設拒絕" in register_row
        and "單一 pending" in register_row
        and "仍無法驗證" in register_row
        and "--game-port" in register_row
        and "不補身份" in register_row
        and "--allow-insecure-reauth" in server_readme
        and "多帳號始終拒絕" in server_readme
        and "--game-port" in server_readme
        and "不會補出 0B 身份" in server_readme
        and "m_Hsserverinterlock=1" in server_readme,
        "D-18 remote 6385 must fail closed by default, keep ambiguous queues rejected, and document opt-in residual identity risk",
    )
    print(
        "PASS D-18 remote 6385: default-deny, single/multi-account option matrix, and residual identity risk documented"
    )


def check_user_content_not_logged(
    server_source: str, audit_lines: list[str], register_lines: list[str]
) -> None:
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
            isinstance(child, ast.Name) and child.id in content_names for child in ast.walk(node)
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

    require(
        found == set(guarded_content),
        "user-content logging audit requires chat, admin-command, room-title and team-title handlers",
    )
    note_start = next(
        (
            index
            for index, line in enumerate(register_lines)
            if line.startswith("> **操作性隱私注意")
        ),
        None,
    )
    note = markdown_paragraph_at(register_lines, note_start) if note_start is not None else None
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
    audit_prose = normalize_markdown_prose("\n".join(audit_lines))
    require(
        "對話／公告內容、ban reason、房間／隊伍名稱" in audit_prose and "不記錄本文" in audit_prose,
        "Chapter 08 must record the user-content log minimization policy",
    )
    print(
        "PASS user-content logging: chat/whisper/announce/ban reason/room titles use metadata only; Chapter 08/09 document the policy"
    )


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
    m19_ids = row("M-19 房間快捷面板")
    social_6000_ids = row("M-10／M-12／M-13 `6000..66xx`")
    social_7000_ids = row("M-10／M-12／M-17 相關 `7000..79xx`")
    require(
        m16_ids == {8053, 8502, 8506, 8508},
        "M-16 Table A may contain only its four remaining CreateChar_Special1/PCBang sender PIDs",
    )
    require(
        m19_ids
        == {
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
        "M-19 Table A must preserve the current 42 unimplemented sender candidates without implying they are all required features",
    )
    require(
        {6426, 6428, 6486, 6501} <= social_6000_ids
        and 7105 in social_7000_ids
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
            require(
                function_index is not None,
                f"PID {pid} sender function {address} missing from RE index",
            )
            signatures.append(FUNCS[function_index].get("sig", ""))
            for caller_index in callers.get(str(function_index), []):
                signatures.append(FUNCS[caller_index].get("sig", ""))
        return "\n".join(signatures)

    required_source_owners = {
        6426: ("CInterfaceLayer_ClubManage", "CInterfaceLayer_PopupClub"),
        6428: (
            "CInterfaceLayer_ClubManage",
            "CInterfaceLayer_PopupClubJoinManage",
            "CInterfacePopupSelect",
        ),
        6486: (
            "CInterfaceLayer_UserListClub",
            "CInterfaceLayer_ClubLobby",
            "CInterfaceLayer_MySpecialTeam",
            "CInterfaceLayer_UserList",
        ),
        6501: ("CInterfaceLayer_ClubManage",),
        7105: (
            "CInterfaceLayer_UserListClub",
            "CInterfaceLayer_UserList",
            "CInterfaceLayer_GroupBattleList",
        ),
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


def check_m19_cross_document_evidence(
    table_a_rows: dict[str, set[int]],
    audit_lines: list[str],
    register_lines: list[str],
) -> None:
    """Keep M-19's static sender candidates aligned without promoting them to features/contracts."""
    table_rows = [
        ids for title, ids in table_a_rows.items() if title.startswith("M-19 房間快捷面板")
    ]
    require(len(table_rows) == 1, f"Table A must contain exactly one M-19 row: {len(table_rows)}")
    m19_count = len(table_rows[0])

    detail_rows = [line for line in audit_lines if line.startswith("| **M-19** | **P2** |")]
    require(
        len(detail_rows) == 1,
        f"Chapter 08 must contain exactly one detailed M-19 row: {len(detail_rows)}",
    )
    require(
        all(
            fragment in detail_rows[0]
            for fragment in (
                "tcp_layouts.json` 的 `2+9N` 是 client reader 下界",
                "不確定它是到期戳、剩餘時長或其他計時語義",
                "不能將五個 UI 控制位置當作協定或伺服器 count 上限",
                "`6895/6896` 是 Lobby／Room roster 後的跨層玩家資料查詢／回覆，不屬 ActionSlot",
                "`6882/6884/6892` 仍無 server handler",
                "付費增加該欄位的商品／封包來源仍未定位",
            )
        ),
        "Chapter 08 M-19 must preserve its client-only evidence limits and unresolved server data",
    )

    register_rows = [line for line in register_lines if line.startswith("| M-19 |")]
    require(
        len(register_rows) == 1,
        f"Chapter 09 must contain exactly one M-19 open-register row: {len(register_rows)}",
    )
    cells = markdown_cells(register_rows[0])
    count_match = (
        re.search(r"仍有 (\d+) 個主流程候選 PID 無 handler", cells[2]) if len(cells) == 4 else None
    )
    require(
        count_match is not None and int(count_match.group(1)) == m19_count,
        f"Chapter 09 M-19 candidate count must equal the {m19_count} Table A candidates",
    )
    require(
        all(
            fragment in cells[2]
            for fragment in ("包含 ActionSlot 寫入、roster request、自動配隊／合作等",)
        )
        and all(
            fragment in cells[3]
            for fragment in (
                "先依 Table A 的 send-site 分類逐項判定可達性與必要性",
                "ActionSlot 需目錄／價格／持有資料",
                "自動配隊需完整多客戶端狀態機",
                "不能將「有 send site」直接視為缺少成功回覆",
            )
        ),
        "Chapter 09 M-19 must retain the unresolved-scope and no-contract-inference boundary",
    )
    print(
        f"PASS M-19 cross-document boundary: {m19_count} Table A candidates match Chapter 09; "
        "client sender evidence is not promoted to server semantics or required feature count"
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


def collect_issue_statuses(lines: list[str], *, context: str) -> dict[str, str]:
    """Parse the current Chapter 08 F/M/D/H table rows with their terminal status marks."""
    statuses: dict[str, str] = {}
    for line in lines:
        match = re.match(r"^\|\s*\*{0,2}([FMDH]-\d+)\*{0,2}\s*\|", line)
        if not match:
            continue
        cells = markdown_cells(line)
        require(bool(cells), f"{context} issue row is malformed: {line[:100]}")
        issue_id = match.group(1)
        require(issue_id not in statuses, f"duplicate {context} issue row: {issue_id}")
        status = cells[-1]
        mark = next((symbol for symbol in ("✅", "🔶", "⚠️", "🔍") if symbol in status), "NONE")
        require(mark != "NONE", f"{context} issue row has no recognized status: {issue_id}")
        statuses[issue_id] = mark
    require(bool(statuses), f"{context} contains no F/M/D/H issue rows")
    return statuses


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
        if family == "F" and issue_id == 27:
            heading = "**P1-A＋R13 全數修復**"
            require(
                status.count(heading) == 1,
                "F-27 status cell must contain exactly one current completion narrative",
            )
        mark = next((symbol for symbol in ("✅", "🔶", "⚠️", "🔍") if symbol in status), "NONE")
        rows[issue_id] = (cells, mark)

    require(rows, f"no {family} issue rows found")
    expected_ids = set(range(1, max(rows) + 1))
    require(
        set(rows) == expected_ids,
        f"{family} IDs have gaps or extras: {sorted(set(rows) ^ expected_ids)}",
    )
    actual = collections.Counter(mark for _cells, mark in rows.values())
    require(
        actual == expected, f"{family} status tally mismatch: expected {expected}, got {actual}"
    )
    print(f"PASS {family} audit rows/status: {len(rows)} IDs, {dict(actual)}")


def check_lua_open_scope_notice(
    register_lines: list[str],
    audit_lines: list[str],
    *,
    source_count: int,
    bytecode_count: int,
    source_name_hits: int,
    todo_marker_count: int,
    todo_file_count: int,
) -> None:
    """Keep Chapter 09's separate Lua uncertainty notice aligned with current assets."""
    marker = "> **非 F/M/D/H 的獨立未知盤點**："
    notice_starts = [index for index, line in enumerate(register_lines) if line.startswith(marker)]
    require(
        len(notice_starts) == 1,
        "docs/09 must contain exactly one separate non-F/M/D/H Lua-scope notice",
    )
    notice = markdown_paragraph_at(register_lines, notice_starts[0])
    unmatched_count = source_count - source_name_hits
    issue_statuses = collect_issue_statuses(audit_lines, context="Chapter 08")
    issue_total = len(issue_statuses)
    issue_open = sum(mark != "✅" for mark in issue_statuses.values())
    required = (
        f"**{issue_total} IDs／{issue_open} 個未結案**只涵蓋正式 issue register",
        f"**{source_count} 個 `.lua`**",
        f"**{bytecode_count} 個 `.lub`**",
        f"**{source_name_hits}/{source_count} 個 source paths**",
        f"**{unmatched_count} 個未命中**",
        f"**{todo_marker_count} 個 TODO/FIXME/XXX markers**",
        f"**{todo_file_count} 個來源檔**",
        f"不是 **{todo_marker_count} 個已證實未實作功能**",
        "source-name 未命中不證明 source 未使用",
        "`dreamAI_compile.bat` 缺失",
        "Lua runtime/stock-client load test",
        f"不計入上述 {issue_open} 個 F/M/D/H IDs",
    )
    require(
        all(fragment in notice for fragment in required),
        "docs/09 Lua-scope notice is stale or overstates TODO/debug-name evidence",
    )


def check_decompiled_client_runtime_stub_scope(
    decompiled_lines: list[str],
    register_lines: list[str],
    audit_lines: list[str],
) -> None:
    """Count explicit client API error-stub strings without treating them as game defects."""
    pattern = re.compile(
        re.escape('"The method ') + r"(.+?)" + re.escape(" is not implemented" + chr(92) + 'n"')
    )
    messages = [
        match.group(1) for line in decompiled_lines if (match := pattern.search(line)) is not None
    ]
    require(
        messages and len(messages) == len(set(messages)),
        "decompiled client API not-implemented message inventory is empty or has duplicates",
    )

    def owner(name: str) -> str:
        parts = name.split("::")
        if parts[0] in {"instance", "class_"} and len(parts) >= 3:
            return parts[1]
        return parts[0]

    owner_counts = collections.Counter(owner(name) for name in messages)
    marker = "> **Decompiled-client runtime API error-stub scan（獨立，未列為功能缺陷）**："
    notice_starts = [index for index, line in enumerate(register_lines) if line.startswith(marker)]
    require(
        len(notice_starts) == 1,
        "docs/09 must contain exactly one decompiled client API stub-scope notice",
    )
    notice = markdown_paragraph_at(register_lines, notice_starts[0])
    issue_statuses = collect_issue_statuses(audit_lines, context="Chapter 08")
    issue_total = len(issue_statuses)
    issue_open = sum(mark != "✅" for mark in issue_statuses.values())
    required = (
        "`FreeStyleU_DEVM.exe.c`",
        "literal `The method … is not implemented`",
        f"**{len(messages)} 個不同訊息**",
        "這些字串不等於已證實的遊戲功能缺陷",
        f"不計入 {issue_total} F/M/D/H IDs／{issue_open} 個未結案",
        "原始 owner",
        "VM registration/dispatch",
        "是否由 packaged script/UI 呼叫",
        "stock-client runtime",
        "隔離 Windows stock-client",
        "不憑文字推造 API 行為",
    )
    require(
        all(fragment in notice for fragment in required),
        "docs/09 decompiled-client stub note is stale or overstates runtime/API evidence",
    )
    for class_name in (
        "BitmapData",
        "NetConnection",
        "SharedObject",
        "URLRequest",
        "Stage",
        "Capabilities",
    ):
        require(
            f"`{class_name}`（{owner_counts[class_name]}）" in notice,
            f"docs/09 decompiled-client stub class count is stale for {class_name}",
        )


def check_open_issue_register(
    audit_lines: list[str],
    register_lines: list[str],
    *,
    smoke_line_count: int | None = None,
) -> None:
    """Require docs/09 to list every non-closed F/M/D/H row exactly once, with its status."""
    source_status = collect_issue_statuses(audit_lines, context="Chapter 08")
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
            counts = collections.Counter(
                mark
                for issue_id, mark in source_status.items()
                if issue_id.startswith(family + "-")
            )
            summary = "、".join(
                f"{counts[mark]} {mark}" for mark in ("✅", "🔶", "⚠️", "🔍") if counts[mark]
            )
            expected_cell = f"{sum(counts.values())} 項：{summary}"
            require(
                cells[1] == expected_cell,
                f"docs/09 {family} summary mismatch: expected {expected_cell!r}, got {cells[1]!r}",
            )
            family_summary[family] = cells[1]
    require(
        set(family_summary) == set("FMDH"),
        f"docs/09 family summaries missing/extra: {sorted(set('FMDH') ^ set(family_summary))}",
    )

    start = next(
        (
            index
            for index, line in enumerate(register_lines)
            if line.startswith("## 2. 全部已登錄的未結案 issue")
        ),
        None,
    )
    require(start is not None, "docs/09 is missing the open-issue register section")
    census_heading = "### 1.2 跨域盤點快照（各欄定義不同、不得相加）"
    census_starts = [index for index, line in enumerate(register_lines) if line == census_heading]
    require(
        len(census_starts) == 1 and census_starts[0] < start,
        "docs/09 must contain one cross-domain census before the open-issue register",
    )
    census_text = normalize_markdown_prose("\n".join(register_lines[census_starts[0] : start]))
    total_status_counts = collections.Counter(source_status.values())
    expected_status_summary = (
        f"**{len(source_status)} IDs**（"
        + "／".join(f"{total_status_counts[mark]} {mark}" for mark in ("✅", "🔶", "⚠️", "🔍"))
        + f"），**{len(expected)} 非 ✅**"
    )
    require(
        expected_status_summary in census_text,
        "docs/09 cross-domain census aggregate issue/status counts are stale",
    )
    require(
        all(
            fragment in census_text
            for fragment in (
                "不存在可信的「全域未知總數」",
                "不能把 30 個 issue、302 個 PID 差集、Lua markers、TypeScript route 差集或 runtime 字串加總成缺陷總數",
                "414 numeric PID keys／954 sender records",
                "825/954",
                "**129/129** symbolic records 已 source-reviewed",
                "**112** 靜態 handler IDs、**302** sender/handler set differences",
                "Table B **41** unique finite/degraded handler IDs",
                "S2C **501 layer/global PIDs**",
                "base dispatch **69 PIDs／70 actions**",
                "**104** symbolic formulas",
                "P2P **111 IDs**（81 exact、1 unresolved mismatch `6501`、29 no counterpart）",
                "**38 Python／27 TypeScript files**",
                "**113 `on_<PID>` methods**、TypeScript **32 explicit routes**、**81** route-set differences",
                "**71 `.lua`／32 `.lub`**",
                "**115 markers／14 files**",
                "**193 distinct “not implemented” messages**",
                "**2,748 files／811 PGFN v2 archives／46,369 entries／1,156 duplicate-path groups**",
                "不新增猜測性 handler，也不將未知標成完成",
            )
        ),
        "docs/09 cross-domain census is missing a source inventory or its evidence boundary",
    )
    end = next(
        (
            index
            for index in range(start + 1, len(register_lines))
            if register_lines[index].startswith("## 3.")
        ),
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
        require(
            bool(cells[2]) and bool(cells[3]),
            f"docs/09 open issue {issue_id} is missing its current gap or closure evidence",
        )
        mark = next((symbol for symbol in ("✅", "🔶", "⚠️", "🔍") if symbol in cells[1]), "NONE")
        require(issue_id not in actual, f"duplicate docs/09 open issue: {issue_id}")
        actual[issue_id] = mark

    status_mismatch = sorted(
        issue_id
        for issue_id in set(actual) & set(expected)
        if actual[issue_id] != expected[issue_id]
    )
    require(
        actual == expected,
        "docs/09 open issue IDs/statuses disagree with Chapter 08: "
        f"missing={sorted(set(expected) - set(actual))}, "
        f"extra={sorted(set(actual) - set(expected))}, "
        f"status_mismatch={status_mismatch}",
    )
    summary = normalize_markdown_prose("\n".join(register_lines[:start]))
    require(
        f"（共 **{len(expected)}** 項）" in summary,
        f"docs/09 open-item total must be {len(expected)}",
    )

    snapshot_marker = "2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核："
    snapshot_starts = [
        index for index, line in enumerate(register_lines) if line.startswith(snapshot_marker)
    ]
    require(
        len(snapshot_starts) == 1,
        "docs/09 must contain exactly one current comprehensive uncertainty cross-audit",
    )
    snapshot_start = snapshot_starts[0]
    snapshot_text = normalize_markdown_prose("\n".join(register_lines[snapshot_start:]))
    family_order = "FMDH"
    family_totals = {
        family: sum(issue_id.startswith(family + "-") for issue_id in source_status)
        for family in family_order
    }
    family_open = {
        family: sorted(issue_id for issue_id in expected if issue_id.startswith(family + "-"))
        for family in family_order
    }
    family_counts_text = "、".join(f"{family} {family_totals[family]}" for family in family_order)
    completed_count = sum(mark == "✅" for mark in source_status.values())
    require(
        f"總數為 **{len(source_status)} IDs**（{family_counts_text}），其中 "
        f"**{completed_count} ✅、{len(expected)} 未結案**" in snapshot_text,
        "docs/09 comprehensive cross-audit total/family counts are stale",
    )
    for family in family_order:
        counts = collections.Counter(
            mark for issue_id, mark in source_status.items() if issue_id.startswith(family + "-")
        )
        family_status_text = "／".join(
            f"{counts[mark]} {mark}" for mark in ("✅", "🔶", "⚠️", "🔍") if counts[mark]
        )
        require(
            f"{family} {family_status_text}" in snapshot_text,
            f"docs/09 comprehensive cross-audit status counts are stale for {family}",
        )
    expected_open_groups = "；".join(
        f"{family} `{{{','.join(family_open[family])}}}`" for family in family_order
    )
    open_counts = [len(family_open[family]) for family in family_order]
    open_arithmetic = "+".join(str(count) for count in open_counts)
    require(
        f"未結案 ID 集合為 {expected_open_groups}，總數 {open_arithmetic}={len(expected)}，與 open register 完全一致。"
        in snapshot_text,
        "docs/09 comprehensive cross-audit open-ID sets/arithmetic are stale",
    )
    require(
        all(
            fragment in snapshot_text
            for fragment in (
                "同日較早記錄的 **111 IDs／81 ✅／30 未結案**是 F-43 row 納入前的歷史快照",
                "不能宣稱未知已窮盡、功能完整、零風險或無疑慮",
                "**302** 是目前靜態 C2S 數字 PID send-site 與 server handler 的集合差",
                "41 個 unique handler IDs",
                "這只說明已登錄範圍與本地回歸／靜態檢查一致",
            )
        ),
        "docs/09 comprehensive cross-audit must distinguish gaps from unverified scope",
    )

    local_validation_rows = [
        line for line in register_lines[:start] if line.startswith("| 本地驗證 |")
    ]
    require(
        len(local_validation_rows) == 1,
        "docs/09 must contain exactly one current local-validation evidence row",
    )
    local_validation_cells = markdown_cells(local_validation_rows[0])
    local_validation_fragments = (
        "M-16/M-19 domain/cross-document audit",
        "warnings-as-errors registered Python suite 本輪完整重跑 **180/180**",
        "48 smoke＋132 RE",
        "audit tests 52/52",
        "PID 6008/6010 follow-up: the target-version layout has two 4B 6008 senders and four 21B 6010 senders",
        "Loopback covers 0/3/5B and 0/4/20/22B malformed shapes plus valid 6008→6007 and 21B 6010 with a nonzero opaque tail",
        "This does not establish an official contract, stock-client malformed behavior, or runtime reachability.",
        "ENet maintenance regression retries after a transient UDP-send `OSError`",
        "a synthetic unexpected `RuntimeError` is retrieved and logged by task name/class",
        "static RE regression pins Room `/invite` `sub_825E40` PID `4003` at 19B `{i32 mode @0, char[15] target @4}`",
        "loopback covers modes 0/1/2, malformed invite/kick payloads, and the legacy 8B `8005` join that omits the room password",
        "Static/local evidence is not stock-client/runtime capture; no external evidence was added.",
        "supplemental item-archive join tests 本輪 **7/7**",
        "`python3 -m py_compile server/*.py tools/re/*.py` 通過",
        "`npm run typecheck`",
        "Bun 1.4.5 **46/46（842 expect calls；6 files）**",
        "Room normal/team chat layout／team isolation／Tournament-layout drop／rate-limit／Python `5001` exact admin-token suppression/no-secret-echo／`/passwd2` pass-through",
        "既有空帳號 startup backfill／opt-out／idempotency 回歸",
        "Markdown link/anchor/table audit",
        "`markdown-it` 15.0.3＋`github-slugger` 2.0.0",
        "23 份 authored Markdown、286 個 destinations、120 個 fragments、135 張表／53,890 parsed data rows（54,025 total tr rows，含 header）",
        "0 path／fragment／column-width errors",
        "PID `8263` target-client static sender 為 13B",
        "F-43 default-deny／opt-in／credentialed re-auth regressions",
        "Coverage audit 遞迴掃描 38 個 Python 與 27 個 TypeScript files",
        "TypeScript source-shape heuristic 目前 0 命中",
        "不是 TypeScript parser 或需求完整性證明",
        "完整 source-derived generator chain",
        "較早的 2026-12-05 全倉庫交叉稽核中重跑兩次",
        "第二次重生後",
        "37 個主要 generated/index/sidecar 產物與第一次之間 **37/37 SHA-256 一致**",
        "`unpack_pgfn.py`",
        "`convert_text_sidecars.py`",
        "`python3 -m py_compile server/*.py tools/re/*.py`",
        "`audit_coverage.py`",
        "`asset_inventory.py --check`",
        "packet-matrix `--check`",
        "Lua-lineage `--check`",
        "TCP codec self-test",
    )
    smoke_line_match = (
        re.search(r"`test_smoke\.py`\s+([\d,]+) lines", local_validation_cells[1])
        if len(local_validation_cells) == 3
        else None
    )
    documented_smoke_lines = (
        int(smoke_line_match.group(1).replace(",", "")) if smoke_line_match else None
    )
    require(
        len(local_validation_cells) == 3
        and smoke_line_match is not None
        and (smoke_line_count is None or documented_smoke_lines == smoke_line_count)
        and all(fragment in local_validation_cells[1] for fragment in local_validation_fragments),
        "docs/09 local-validation row must report the current Python/TypeScript suite, scans, regenerated source chain, and freshness checks",
    )
    require(
        all(
            fragment in local_validation_cells[2]
            for fragment in (
                "只證明目前 checkout 內 metadata/signature scanner、生成產物與本地靜態檢查的一致性",
                "清冊不是歷史／官方／runtime 資產全集",
                "不證明 stock-client reader semantics、PAK mount precedence 或 runtime loading",
                "heuristic TypeScript source-shape scan 不是 TypeScript parser",
                "不證明未登錄需求或語義完整",
                "沒有 Windows/Wine",
                "不能代替 M-15 stock-client、外網或官方 contract 證據",
            )
        ),
        "docs/09 local-validation row must not overstate metadata inventory or local checks as runtime/official evidence",
    )

    typescript_rows = [
        line
        for line in register_lines[:start]
        if line.startswith("| TypeScript incremental port |")
    ]
    require(
        len(typescript_rows) == 1,
        "docs/09 must contain exactly one current TypeScript-slice evidence row",
    )
    typescript_cells = markdown_cells(typescript_rows[0])
    require(
        len(typescript_cells) == 3
        and all(
            fragment in typescript_cells[1]
            for fragment in (
                "`npm run typecheck` 通過",
                "Bun 1.4.5 **46 pass／0 fail／842 expect calls**（6 files）",
                "config/CLI bounds（含 room-size/map-cycle、starter type／position／height 與 chat interval）",
                "五種 starter type 的 source-backed outfit vectors 和 invalid direct-store input guards",
                "既有空帳號 startup backfill／opt-out／idempotency",
                "有限房間設定／標題（`6031/6032/6040/6173/6175`）",
                "基本 Room `5001` normal/team chat",
                "Tournament NUL-inclusive layout 丟棄",
                "可設定限流",
                "Python `5001` exact admin-token suppression/no-secret-echo",
                "/passwd2` prefix pass-through",
                "composed TCP chat round-trip",
                "249 decode、260 encode 差異",
                "`C6A1` 房名可經 `6173→6176` 完整 round-trip",
                "126,990 個含差異 pair 的 3-byte contexts",
                "composed TCP chat round-trip",
            )
        ),
        "docs/09 TypeScript-slice evidence row must report the current typecheck/test scope",
    )
    require(
        all(
            fragment in typescript_cells[2]
            for fragment in (
                "有限 TypeScript slice",
                "`server-ts/README.md`",
                "不代表 Python server 的完整替代品",
                "stock-client 相容性",
                "官方 contract",
            )
        ),
        "docs/09 TypeScript-slice evidence row must retain the incremental-port/compatibility boundary",
    )

    typescript_scan_marker = (
        "2026-12-05 TypeScript source-shape scan／incremental-slice revalidation："
    )
    typescript_scan_starts = [
        index
        for index, line in enumerate(register_lines)
        if line.startswith(typescript_scan_marker)
    ]
    typescript_scan_notes = [
        markdown_paragraph_at(register_lines, index) for index in typescript_scan_starts
    ]
    require(
        len(typescript_scan_notes) == 1,
        "docs/09 must contain exactly one current TypeScript source-shape scan follow-up",
    )
    require(
        all(
            fragment in typescript_scan_notes[0]
            for fragment in (
                "repository 的 `.ts/.tsx/.mts/.cts`",
                "剪除 `.git`、dependency、build/cache 目錄",
                "24 個 TypeScript files",
                "目前 0 命中",
                "不是 TypeScript parser",
                "不證明未登錄需求或功能完整",
                "warnings-as-errors 完整 Python unittest **168/168**",
                "44 smoke＋124 RE；audit tests 45/45",
                "`npm run typecheck`",
                "Bun `npm test` **29 pass／0 fail／399 expect calls**",
                "Item archive join supplemental tests **7/7**",
                "asset inventory／packet-matrix／Lua-lineage `--check`",
                "本輪使用 freshness `--check`，未重跑完整 source-derived generator chain",
                "F/M/D/H 仍為 111 IDs／30 個未結案",
                "沒有新增 handler／wire behavior",
                "H-31 與 README PID `6200/7012` 歷史日期照舊保留",
            )
        ),
        "docs/09 historical TypeScript scan follow-up is stale or overstates the source-shape/test evidence",
    )

    threshold_start = next(
        (
            index
            for index, line in enumerate(register_lines)
            if line.startswith("### 1.1 未結案證據門檻總表")
        ),
        None,
    )
    require(
        threshold_start is not None,
        "docs/09 is missing the unique-blocker evidence threshold table",
    )
    threshold_end = next(
        (
            index
            for index in range(threshold_start + 1, len(register_lines))
            if register_lines[index].startswith("## 2.")
        ),
        len(register_lines),
    )
    threshold_text = "\n".join(register_lines[threshold_start:threshold_end])
    require(
        "每個 ID 僅放入一組" in threshold_text,
        "docs/09 evidence threshold table must define non-overlapping primary categories",
    )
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
        require(
            category not in threshold_rows,
            f"docs/09 evidence threshold table has duplicate category: {category}",
        )
        issue_ids = re.findall(r"\b[FMDH]-\d+\b", cells[1])
        require(issue_ids, f"docs/09 evidence threshold category {category!r} has no issue IDs")
        require(
            cells[2].isdigit() and int(cells[2]) == len(issue_ids),
            f"docs/09 evidence threshold count mismatch for {category!r}: "
            f"listed {len(issue_ids)}, declared {cells[2]!r}",
        )
        threshold_rows[category] = issue_ids
        categorized_ids.extend(issue_ids)
    require(threshold_rows, "docs/09 evidence threshold table has no category rows")
    total_count = total_row[2].strip("*") if total_row is not None else ""
    require(
        total_row is not None and total_count.isdigit() and int(total_count) == len(expected),
        f"docs/09 evidence threshold total must be {len(expected)}",
    )
    duplicate_categories = sorted(
        issue_id for issue_id in set(categorized_ids) if categorized_ids.count(issue_id) > 1
    )
    require(
        not duplicate_categories,
        f"docs/09 evidence threshold IDs must be listed once: {duplicate_categories}",
    )
    require(
        set(categorized_ids) == set(expected),
        "docs/09 evidence threshold IDs disagree with open issue register: "
        f"missing={sorted(set(expected) - set(categorized_ids))}, "
        f"extra={sorted(set(categorized_ids) - set(expected))}",
    )
    require(
        "不能誠實宣稱「完整且無疑慮」" in total_row[3],
        "docs/09 evidence threshold total must preserve the external-evidence limitation",
    )

    primary_blocker_groups = {
        "Stock-client／runtime capture": {
            "M-01",
            "M-02",
            "M-15",
            "M-16",
            "M-17",
            "M-18",
            "D-09",
            "D-12",
            "D-13",
            "D-14",
            "D-15",
        },
        "未閉合 feature／domain flow": {"M-06", "M-07", "M-10", "M-12", "M-19"},
        "官方資料／server contract 缺口": {"F-20", "M-08", "M-11", "M-13", "H-09", "H-30"},
        "私服 policy／client-local default 未驗證": {"H-03", "H-04", "H-26", "H-27"},
        "Client／protocol 結構性限制": {"D-17", "D-18"},
        "靜態 RE 與 runtime reachability 差距": {"H-29"},
        "Legacy client updater credential／transport 狀態未驗證": {"H-31"},
    }
    active_issue_ids = set(expected)
    expected_threshold_groups = {
        category: issue_ids & active_issue_ids
        for category, issue_ids in primary_blocker_groups.items()
        if issue_ids & active_issue_ids
    }
    require(
        set(threshold_rows) == set(expected_threshold_groups),
        "docs/09 evidence threshold categories disagree with the reviewed blocker taxonomy: "
        f"missing={sorted(set(expected_threshold_groups) - set(threshold_rows))}, "
        f"extra={sorted(set(threshold_rows) - set(expected_threshold_groups))}",
    )
    wrong_group_membership = {
        category: {
            "missing": sorted(issue_ids - set(threshold_rows[category])),
            "extra": sorted(set(threshold_rows[category]) - issue_ids),
        }
        for category, issue_ids in expected_threshold_groups.items()
        if set(threshold_rows[category]) != issue_ids
    }
    require(
        not wrong_group_membership,
        f"docs/09 evidence threshold category membership mismatch: {wrong_group_membership}",
    )

    c2s_scope_rows = [
        line for line in register_lines[:start] if line.startswith("| 客戶端 C2S 靜態覆蓋 |")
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

    table_a_refs = [line for line in register_lines if line.startswith("- 302 個缺 handler")]
    require(
        len(table_a_refs) == 1 and "56／246 主流程／周邊分類" in table_a_refs[0],
        "docs/09 Table A reference must use the current 56/246 main/peripheral split",
    )
    print(
        f"PASS open issue register: {len(actual)} non-closed F/M/D/H IDs and statuses match Chapter 08"
    )


def check_table_b_log_only_handlers(
    table_b_ids: set[int],
    server_source: str,
    static_handlers: set[int],
) -> set[int]:
    """Require every static handler with only logging/return paths to appear in Table B."""

    def read_only_expression(expression: ast.expr) -> bool:
        """Accept only local parsing expressions; never execute arbitrary calls or properties."""
        if isinstance(expression, (ast.Constant, ast.Name)):
            return True
        if isinstance(expression, ast.Attribute):
            return isinstance(expression.value, ast.Name) and expression.value.id == "struct"
        if isinstance(expression, ast.Call):
            safe_call = (isinstance(expression.func, ast.Name) and expression.func.id == "len") or (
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
        if isinstance(
            expression, (ast.IfExp, ast.Compare, ast.BoolOp, ast.UnaryOp, ast.BinOp, ast.Tuple)
        ):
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
                targets = (
                    statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                )
                value = statement.value
                if (
                    targets
                    and all(isinstance(target, ast.Name) for target in targets)
                    and value is not None
                    and read_only_expression(value)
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
        3407: (
            "test_full_login_char_channel_lobby_flow",
            (
                'lobby.send(3407, struct.pack("<I", 1))',
                "await lobby.expect_no_packet()",
                "verification not implemented",
            ),
        ),
        3450: (
            "test_r14_new_tab_page_cursor_ack_and_d19",
            (
                'c.send(3450, b"\\x01")',
                'c.send(6016, struct.pack("<I", 0))',
                "await c.expect(6017)",
            ),
        ),
        6006: (
            "test_full_login_char_channel_lobby_flow",
            (
                'c.send(6006, struct.pack("<i", 0))',
                "await c.expect_no_packet()",
            ),
        ),
        6024: (
            "test_game_end_return_to_room_and_lobby",
            (
                'cl.send(6024, b"")',
                "await a.expect_no_packet()",
            ),
        ),
        6028: (
            "test_game_tcp_result_return_and_tutorial_acks",
            (
                'a.send(6028, struct.pack("<3i", 1, 2, 3))',
                "await a.expect(8214)",
            ),
        ),
        6029: (
            "test_game_tcp_result_return_and_tutorial_acks",
            (
                'a.send(6029, struct.pack("<i", 7))',
                "await a.expect(8214)",
            ),
        ),
        6034: (
            "test_game_tcp_result_return_and_tutorial_acks",
            (
                'a.send(6034, struct.pack("<i", 0))',
                "await a.expect_no_packet()",
            ),
        ),
        6197: (
            "test_game_end_return_to_room_and_lobby",
            (
                'cl.send(6197, struct.pack("<i", 0))',
                "await a.expect_no_packet()",
            ),
        ),
        7302: (
            "test_game_tcp_result_return_and_tutorial_acks",
            (
                'a.send(7302, struct.pack("<i", 0))',
                "await a.expect_no_packet()",
            ),
        ),
        7415: (
            "test_full_login_char_channel_lobby_flow",
            (
                'lobby.send(7415, struct.pack("<i", -1))',
                "await lobby.expect_no_packet()",
            ),
        ),
        8003: (
            "test_game_tcp_result_return_and_tutorial_acks",
            (
                'a.send(8003, struct.pack("<3i", 0, 0, 0))',
                "await a.expect_no_packet()",
            ),
        ),
        8740: (
            "channel_to_redirect",
            (
                'c.send(8740, b"")',
                "await c.expect_no_packet()",
            ),
        ),
        20002: (
            "test_p1a_preauth_gates_handshake_and_limits",
            (
                "report_client.send(20002, report_payload)",
                "await report_client.expect_no_packet()",
                'report_payload = (report_secret + b"\\x00").ljust(2049, b"\\x00")',
                'self.assertNotIn(report_secret.decode("ascii"), captured_report_logs)',
                "self.assertNotIn(report_secret.hex(), captured_report_logs.lower())",
            ),
        ),
        32117: (
            "test_game_end_return_to_room_and_lobby",
            (
                'cl.send(32117, struct.pack("<iii", 1000, 1, 0))',
                "await a.expect_no_packet()",
            ),
        ),
    }
    tree = ast.parse(smoke_source)
    functions = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    for pid, (function_name, fragments) in required.items():
        node = functions.get(function_name)
        require(
            node is not None,
            f"Table B log-only PID {pid} has no named loopback smoke path {function_name}",
        )
        body = ast.get_source_segment(smoke_source, node) or ast.unparse(node)
        missing = [fragment for fragment in fragments if fragment not in body]
        require(
            not missing,
            f"Table B log-only PID {pid} no-reply/privacy smoke evidence is incomplete: {missing}",
        )
    return set(required)


def check_8740_empty_payload_guard(
    tcp_layouts: dict[str, Any],
    server_source: str,
    smoke_source: str,
    table_b_row: str,
    server_readme: str,
    channel_flow_doc: str,
    docs_readme: str,
    open_register: str,
) -> None:
    """Keep the statically verified 0B 8740 no-op strict and covered by loopback tests."""
    c2s_layouts = tcp_layouts.get("c2s", {})
    sender_records = c2s_layouts.get("8740", []) if isinstance(c2s_layouts, dict) else []
    require(
        isinstance(sender_records, list)
        and bool(sender_records)
        and all(isinstance(record, dict) and record.get("len") == 0 for record in sender_records),
        "PID 8740 target-version C2S sender records must all remain statically 0B",
    )

    tree = ast.parse(server_source)
    handlers = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "on_8740"
    ]
    require(len(handlers) == 1, "PID 8740 must have exactly one server handler")
    handler_node = handlers[0]
    handler = ast.get_source_segment(server_source, handler_node) or ""
    stateful_nodes = [
        node
        for node in ast.walk(handler_node)
        if isinstance(
            node,
            (
                ast.Assign,
                ast.AnnAssign,
                ast.AugAssign,
                ast.Delete,
                ast.NamedExpr,
                ast.Await,
                ast.Yield,
                ast.YieldFrom,
            ),
        )
    ]
    require(not stateful_nodes, "PID 8740 must remain a log-only, non-mutating handler")
    allowed_calls = {"LOG.warning", "LOG.debug", "len"}
    unexpected_calls = [
        ast.unparse(node.func)
        for node in ast.walk(handler_node)
        if isinstance(node, ast.Call) and ast.unparse(node.func) not in allowed_calls
    ]
    require(
        not unexpected_calls,
        f"PID 8740 must not send packets or call state-mutating helpers: {unexpected_calls}",
    )
    guard = handler.find("if p:")
    warning = handler.find("malformed 8740 length=%d (expected 0B); ignored")
    early_return = handler.find("            return", warning if warning >= 0 else 0)
    valid_log = handler.find("8740 pre-channel-list (0B)")
    require(
        guard >= 0 and warning > guard and early_return > warning and valid_log > early_return,
        "PID 8740 must reject non-empty payload before recording the valid 0B ping",
    )

    test_tree = ast.parse(smoke_source)
    smoke = next(
        (
            node
            for node in ast.walk(test_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "channel_to_redirect"
        ),
        None,
    )
    require(smoke is not None, "PID 8740 must be covered by the channel-select loopback flow")
    body = ast.get_source_segment(smoke_source, smoke) or ""
    malformed_send = body.find('c.send(8740, b"unexpected")')
    first_no_reply = body.find(
        "await c.expect_no_packet()", malformed_send if malformed_send >= 0 else 0
    )
    valid_send = body.find('c.send(8740, b"")', first_no_reply if first_no_reply >= 0 else 0)
    second_no_reply = body.find("await c.expect_no_packet()", valid_send if valid_send >= 0 else 0)
    next_request = body.find(
        'c.send(6008, struct.pack("<i", 0))', second_no_reply if second_no_reply >= 0 else 0
    )
    require(
        malformed_send >= 0
        and first_no_reply > malformed_send
        and valid_send > first_no_reply
        and second_no_reply > valid_send
        and next_request > second_no_reply,
        "PID 8740 smoke must reject a malformed non-empty body without reply, accept 0B without reply, then continue to 6008",
    )
    require(
        'self.assertLogs("fs_server", level="WARNING")' in body
        and "malformed 8740 length=10 (expected 0B); ignored" in body,
        "PID 8740 loopback must verify a warning is logged for the malformed non-empty body",
    )
    require(
        body.count("account_state_before") >= 3 and body.count("connection_state_before") >= 3,
        "PID 8740 loopback must assert account and connection state stay unchanged across both requests",
    )

    cells = markdown_cells(table_b_row)
    require(
        len(cells) == 3
        and "僅接受 0B" in cells[1]
        and "非空 payload" in cells[1]
        and "忽略" in cells[1]
        and "不回覆" in cells[1]
        and "不改狀態" in cells[1]
        and "不代表官服 server policy" in cells[2]
        and "無 runtime capture" in cells[2],
        "Chapter 08 Table B must document the 8740 guard without promoting it to official/runtime evidence",
    )
    readme_row = next(
        (line for line in server_readme.splitlines() if line.startswith("| `8740` (0B) |")), ""
    )
    require(
        "非空 payload 記 warning 並忽略" in readme_row
        and "不回覆" in readme_row
        and "不改狀態" in readme_row,
        "Server README must describe PID 8740's malformed-payload no-reply behavior",
    )
    require(
        "本地伺服器 parser 邊界（不等同官服或 runtime contract）" in channel_flow_doc
        and "帳號／連線狀態" in channel_flow_doc
        and "不證明官方伺服器政策或 stock-client runtime 行為" in channel_flow_doc,
        "Chapter 06 must distinguish the local 8740 guard and loopback evidence from official/runtime contract",
    )
    require(
        "2026-12-05 PID `8740` parser follow-up" in docs_readme
        and "本地 server 僅允許空 payload" in docs_readme
        and "不回覆、不改狀態" in docs_readme
        and "不代表官服 contract 或 stock-client runtime evidence" in docs_readme,
        "docs README summary must reflect the 8740 local guard without overstating its evidence",
    )
    require(
        "8740 malformed-shape follow-up" in open_register
        and "靜態 client sender" in open_register
        and "不宣稱官服 server" in open_register
        and "runtime capture" in open_register,
        "Chapter 09 must record the 8740 follow-up and retain its static/runtime evidence boundary",
    )


def check_20000_heartbeat_shape_guard(
    tcp_layouts: dict[str, Any],
    server_source: str,
    smoke_source: str,
    table_b_row: str,
    server_readme: str,
    transport_doc: str,
    docs_readme: str,
    open_register: str,
) -> None:
    """Guard the target-version 0B heartbeat shape without asserting an official contract."""
    c2s = tcp_layouts.get("c2s", {})
    sender_records = c2s.get("20000", []) if isinstance(c2s, dict) else []
    require(
        isinstance(sender_records, list)
        and len(sender_records) == 1
        and isinstance(sender_records[0], dict)
        and sender_records[0].get("len") == 0
        and sender_records[0].get("stmt") == "v14 = sub_C6E600(20000, 0, v12)"
        and "Time > *(_DWORD *)(this + 152) + 20000" in sender_records[0].get("cond", []),
        "PID 20000 target-version sender must remain a conditional 0B heartbeat every ~20 seconds",
    )

    tree = ast.parse(server_source)
    handlers = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "on_20000"
    ]
    require(len(handlers) == 1, "PID 20000 must have exactly one async handler")
    handler_node = handlers[0]
    handler_source = ast.get_source_segment(server_source, handler_node) or ""
    guards = [
        node
        for node in handler_node.body
        if isinstance(node, ast.If) and ast.unparse(node.test) == "p"
    ]
    require(len(guards) == 1, "PID 20000 must guard the empty-payload path")
    guard = guards[0]
    guard_source = ast.get_source_segment(server_source, guard) or ""
    require(
        "malformed 20000 heartbeat length=%d (expected 0B); ignored" in guard_source
        and "LOG.debug(" in guard_source
        and "len(p)" in guard_source
        and not guard.orelse
        and any(isinstance(statement, ast.Return) for statement in guard.body),
        "PID 20000 must debug-log and return on non-empty bodies before the heartbeat ACK",
    )
    stateful_nodes = [
        node
        for node in ast.walk(handler_node)
        if isinstance(
            node,
            (
                ast.Assign,
                ast.AnnAssign,
                ast.AugAssign,
                ast.Delete,
                ast.NamedExpr,
                ast.Await,
                ast.Yield,
                ast.YieldFrom,
            ),
        )
    ]
    require(not stateful_nodes, "PID 20000 must not mutate state or await side-effect helpers")
    allowed_calls = {"LOG.debug", "len", "self.send"}
    unexpected_calls = [
        ast.unparse(node.func)
        for node in ast.walk(handler_node)
        if isinstance(node, ast.Call) and ast.unparse(node.func) not in allowed_calls
    ]
    require(
        not unexpected_calls,
        f"PID 20000 must remain a no-state heartbeat handler: {unexpected_calls}",
    )
    send_calls = [
        node
        for node in ast.walk(handler_node)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "self.send"
    ]
    require(
        len(send_calls) == 1
        and len(send_calls[0].args) == 2
        and not send_calls[0].keywords
        and isinstance(send_calls[0].args[0], ast.Constant)
        and send_calls[0].args[0].value == 20001
        and isinstance(send_calls[0].args[1], ast.Constant)
        and send_calls[0].args[1].value == b"",
        "PID 20000 must send exactly one empty 20001 ACK for the valid empty-body path",
    )
    guard_index = handler_node.body.index(guard)
    send_index = next(
        (
            index
            for index, statement in enumerate(handler_node.body)
            if isinstance(statement, ast.Expr)
            and isinstance(statement.value, ast.Call)
            and statement.value is send_calls[0]
        ),
        -1,
    )
    require(
        send_index > guard_index and "20000 heartbeat -> 20001" in handler_source,
        "PID 20000 ACK must occur after the malformed-body early return",
    )

    test_tree = ast.parse(smoke_source)
    smoke_node = next(
        (
            node
            for node in ast.walk(test_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "test_full_login_char_channel_lobby_flow"
        ),
        None,
    )
    require(smoke_node is not None, "PID 20000 needs a named pre-auth/Lobby loopback regression")
    smoke = ast.get_source_segment(smoke_source, smoke_node) or ""
    preauth_sequence = (
        'with self.assertLogs("fs_server", level="DEBUG") as malformed_heartbeat_logs:',
        r'for malformed_heartbeat in (b"\x00", b"\x00" * 4):',
        "c.send(20000, malformed_heartbeat)",
        "await c.expect_no_packet()",
        "for malformed_len in (1, 4):",
        'f"malformed 20000 heartbeat length={malformed_len} "',
        'f"(expected 0B); ignored" in line',
        'c.send(20000, b"")',
        'self.assertEqual(await c.expect(20001), b"")',
        "# Login",
    )
    cursor = 0
    for fragment in preauth_sequence:
        position = smoke.find(fragment, cursor)
        require(
            position >= 0,
            f"PID 20000 pre-auth malformed/valid loopback sequence lacks {fragment!r}",
        )
        cursor = position + len(fragment)
    lobby_sequence = (
        'account_before_bad_heartbeat = self.server.accounts["smoke_acct"].snapshot()',
        'with self.assertLogs("fs_server", level="DEBUG") as lobby_heartbeat_logs:',
        r'lobby.send(20000, b"\x00")',
        "await lobby.expect_no_packet()",
        'self.server.accounts["smoke_acct"].snapshot(), account_before_bad_heartbeat',
        "self.assertEqual(heartbeat_connection.stage, stage_before_bad_heartbeat)",
        'lobby.send(20000, b"")',
        'self.assertEqual(await lobby.expect(20001), b"")',
    )
    cursor = 0
    for fragment in lobby_sequence:
        position = smoke.find(fragment, cursor)
        require(
            position >= 0, f"PID 20000 Lobby malformed/valid loopback sequence lacks {fragment!r}"
        )
        cursor = position + len(fragment)

    cells = markdown_cells(table_b_row)
    require(
        len(cells) == 3
        and "目標 client 靜態 heartbeat sender 為 0B" in cells[1]
        and "僅空 payload" in cells[1]
        and "非空 payload 記 debug 並忽略" in cells[1]
        and "不回覆、不改狀態" in cells[1]
        and "不證官服 server acceptance" in cells[2]
        and "無 runtime capture" in cells[2],
        "Chapter 08 Table B must document the local 20000 shape policy and evidence boundary",
    )
    readme_row = next(
        (line for line in server_readme.splitlines() if line.startswith("| `20000` (0B) |")), ""
    )
    require(
        "僅空 payload 回覆" in readme_row
        and "非空 body 記 debug 並忽略" in readme_row
        and "不回覆、不改狀態" in readme_row
        and "不是已驗證官服 contract" in readme_row,
        "Server README must match PID 20000's local empty-only ACK behavior",
    )
    transport_text = normalize_markdown_prose(transport_doc)
    require(
        "目標版本 `20000` static sender 為 0B" in transport_text
        and "`20001{0B}`" in transport_text
        and "非空 payload 記 debug 後忽略、不回覆、不改狀態" in transport_text
        and "不證官服 acceptance 或 stock-client malformed-input runtime behavior"
        in transport_text,
        "Chapter 01 must distinguish the local heartbeat parser policy "
        "from official/runtime evidence",
    )
    readme_text = normalize_markdown_prose(docs_readme)
    require(
        "2026-12-05 PID `20000` heartbeat parser follow-up" in readme_text
        and "pre-auth 的 1B／4B malformed shape" in readme_text
        and "Lobby 的 no-ACK／state-stable" in readme_text
        and "不證官服 acceptance" in readme_text,
        "docs README must summarize the PID 20000 regression without overclaiming",
    )
    open_register_text = normalize_markdown_prose(open_register)
    require(
        "2026-12-05 PID `20000` heartbeat parser follow-up" in open_register_text
        and "pre-auth 1B／4B malformed input" in open_register_text
        and "不證官服對 malformed heartbeat 的 acceptance" in open_register_text
        and "既有 M-15 外部驗證 blocker" in open_register_text
        and "未結案 issue 不因此關閉" in open_register_text,
        "Chapter 09 must retain heartbeat acceptance/runtime unknowns after the local guard",
    )
    print(
        "PASS PID 20000 heartbeat: static 0B sender, local malformed drop, "
        "empty ACK and state-preserving regressions"
    )


def check_6006_6016_zero_shape_guards(
    tcp_layouts: dict[str, Any],
    server_source: str,
    smoke_source: str,
    table_b_6006_row: str,
    server_readme: str,
    launch_doc: str,
    docs_readme: str,
    open_register: str,
) -> None:
    """Guard two unconditional 4B-zero senders without promoting local policy to a contract."""
    c2s = tcp_layouts.get("c2s", {})
    for pid in (6006, 6016):
        records = c2s.get(str(pid), []) if isinstance(c2s, dict) else []
        require(
            isinstance(records, list)
            and len(records) == 1
            and all(
                isinstance(record, dict)
                and record.get("len") == 4
                and not record.get("cond")
                and not record.get("loop")
                and [
                    (write.get("off"), write.get("width"), write.get("src"))
                    for write in record.get("writes", [])
                ]
                == [(0, 4, "0")]
                for record in records
            ),
            f"PID {pid} target-version sender records must remain unconditional 4B-zero layouts",
        )

    tree = ast.parse(server_source)
    handler_nodes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name in {"on_6006", "on_6016"}
    ]
    require(
        len(handler_nodes) == 2 and {node.name for node in handler_nodes} == {"on_6006", "on_6016"},
        "PIDs 6006 and 6016 must each have exactly one async handler",
    )
    handlers = {node.name: node for node in handler_nodes}
    for pid, value_type, valid_action in (
        (6006, "i32", "6006 (4B i32 0) ignored"),
        (6016, "u32", "self._send_lobby_users()"),
    ):
        handler = ast.get_source_segment(server_source, handlers[f"on_{pid}"]) or ""
        guard = handler.find('if p != b"\\x00" * 4:')
        warning = handler.find(
            f"malformed {pid} shape length=%d (expected 4B {value_type} 0); ignored"
        )
        early_return = handler.find("            return", warning if warning >= 0 else 0)
        action = handler.find(valid_action)
        require(
            guard >= 0 and warning > guard and early_return > warning and action > early_return,
            f"PID {pid} must reject non-4B-zero bodies before its normal handler behavior",
        )

    test_tree = ast.parse(smoke_source)
    smoke = next(
        (
            node
            for node in ast.walk(test_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "test_full_login_char_channel_lobby_flow"
        ),
        None,
    )
    require(
        smoke is not None, "PIDs 6006/6016 must be covered by the full login/lobby loopback flow"
    )
    body = ast.get_source_segment(smoke_source, smoke) or ""
    sequences = {
        6006: (
            'c.send(6006, b"\\x00")',
            "await c.expect_no_packet()",
            "malformed 6006 shape length=1",
            'c.send(6006, struct.pack("<i", 1))',
            "await c.expect_no_packet()",
            "malformed 6006 shape length=4",
            'c.send(6006, struct.pack("<i", 0))',
            "await c.expect_no_packet()",
        ),
        6016: (
            'lobby.send(6016, b"")',
            "await lobby.expect_no_packet()",
            "malformed 6016 shape length=0",
            'lobby.send(6016, struct.pack("<I", 1))',
            "await lobby.expect_no_packet()",
            "malformed 6016 shape length=4",
            'lobby.send(6016, struct.pack("<I", 0))',
            "await lobby.expect(6017)",
        ),
    }
    for pid, fragments in sequences.items():
        cursor = 0
        for fragment in fragments:
            position = body.find(fragment, cursor)
            require(
                position >= 0,
                f"PID {pid} loopback malformed/valid shape sequence is missing {fragment!r}",
            )
            cursor = position + len(fragment)
    require(
        body.count("await c.expect_no_packet()") >= 3
        and body.count("await lobby.expect_no_packet()") >= 3
        and body.count('self.assertLogs("fs_server", level="WARNING")') >= 4,
        "PIDs 6006/6016 loopback must verify malformed requests warn and emit no packet, and valid no-reply 6006 stays silent",
    )
    require(
        'self.server.accounts["smoke_acct"].snapshot(), account_before_6006' in body
        and "connection_6006.stage, stage_before_6006" in body,
        "PID 6006 malformed loopback cases must preserve account and connection state",
    )

    cells = markdown_cells(table_b_6006_row)
    require(
        len(cells) == 3
        and "僅接受 4B" in cells[1]
        and "i32 0" in cells[1]
        and "warning" in cells[1]
        and "不回覆" in cells[1]
        and "不改狀態" in cells[1]
        and "不等同官服" in cells[2]
        and "runtime capture" in cells[2],
        "Chapter 08 Table B must document PID 6006's local malformed-shape guard and evidence boundary",
    )
    require(
        "| `6006` (4B" in server_readme
        and "非 4B `i32 0` 記 warning 並忽略，不回覆" in server_readme
        and "| `6016` (4B" in server_readme
        and "malformed/non-zero 6016 request 記 warning 並丟棄，不回覆" in server_readme,
        "Server README must document 6006/6016 local request-shape policies",
    )
    launch_doc_text = normalize_markdown_prose(launch_doc)
    require(
        "6006/6016` 本地 parser" in launch_doc_text
        and "4B zero" in launch_doc_text
        and "不代表官服 contract 或 stock-client runtime evidence" in launch_doc_text,
        "Chapter 06 must describe 6006/6016 local guards without overstating the client evidence",
    )
    require(
        "2026-12-05 PID `6006/6016` parser follow-up" in docs_readme
        and "本地 server 僅接受精確 4B zero" in docs_readme
        and "官服 request semantics 與 stock-client runtime 仍待外部證據" in docs_readme,
        "docs README must summarize the 6006/6016 guards with their static/runtime evidence boundary",
    )
    open_register_text = normalize_markdown_prose(open_register)
    require(
        "6006/6016 malformed-shape follow-up" in open_register_text
        and "unconditional 4B-zero senders" in open_register_text
        and "不宣稱官服 request contract" in open_register_text,
        "Chapter 09 must record the 6006/6016 local policy and evidence boundary",
    )


def check_6008_6010_request_shape_guards(
    tcp_layouts: dict[str, Any],
    server_source: str,
    smoke_source: str,
    server_readme: str,
    channel_flow_doc: str,
    chapter08: str,
    docs_readme: str,
    open_register: str,
) -> None:
    """Keep channel-list/entry parsing at the target-version sender lengths, locally only."""
    c2s = tcp_layouts.get("c2s", {})
    sender_specs = {
        6008: (4, {"006233C0", "00631400"}),
        6010: (21, {"00623930", "00623A30", "00631E60", "006320D0"}),
    }
    for pid, (expected_len, expected_functions) in sender_specs.items():
        records = c2s.get(str(pid), []) if isinstance(c2s, dict) else []
        require(
            isinstance(records, list)
            and len(records) == len(expected_functions)
            and {record.get("fn") for record in records if isinstance(record, dict)}
            == expected_functions
            and all(
                isinstance(record, dict) and record.get("len") == expected_len for record in records
            ),
            f"PID {pid} target-version sender inventory must retain {expected_len}B shapes",
        )
        expected_write = (0, 4, "Src") if pid == 6008 else (4, 17, None)
        for record in records:
            writes = record.get("writes", [])
            if pid == 6008:
                actual_writes = [
                    (write.get("off"), write.get("width"), write.get("src")) for write in writes
                ]
                require(
                    actual_writes == [expected_write],
                    "C2S 6008 sender must retain one i32 tab write at offset 0",
                )
            else:
                actual_writes = [(write.get("off"), write.get("width")) for write in writes]
                require(
                    actual_writes == [expected_write[:2]],
                    "C2S 6010 sender must retain one 17B tail write at offset 4",
                )

    tree = ast.parse(server_source)
    handlers = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name in {"on_6008", "on_6010"}
    }
    require(
        set(handlers) == {"on_6008", "on_6010"},
        "PIDs 6008/6010 must each have exactly one async handler",
    )
    guard_specs = {
        "on_6008": (
            4,
            "malformed 6008 shape length=%d (expected 4B i32 tab); ignored",
            "chans = self.server.live_channels()",
        ),
        "on_6010": (
            21,
            "malformed 6010 shape length=%d (expected 21B); ignored",
            "await self.server.refresh_acl_async(acct)",
        ),
    }
    for name, (expected_len, warning, valid_action) in guard_specs.items():
        node = handlers[name]
        guard_nodes = [
            statement
            for statement in node.body
            if isinstance(statement, ast.If)
            and ast.unparse(statement.test) == f"len(p) != {expected_len}"
        ]
        require(len(guard_nodes) == 1, f"{name} must require an exact {expected_len}B body")
        guard_source = ast.get_source_segment(server_source, guard_nodes[0]) or ""
        handler = ast.get_source_segment(server_source, node) or ""
        guard_at = handler.find(f"if len(p) != {expected_len}:")
        warning_at = handler.find(warning)
        return_at = handler.find("            return", warning_at if warning_at >= 0 else 0)
        parse_at = handler.find('struct.unpack_from("<i", p, 0)[0]')
        action_at = handler.find(valid_action)
        require(
            warning in guard_source
            and "LOG.warning(" in guard_source
            and not guard_nodes[0].orelse
            and any(isinstance(statement, ast.Return) for statement in guard_nodes[0].body)
            and guard_at >= 0
            and warning_at > guard_at
            and return_at > warning_at
            and parse_at > return_at
            and action_at > parse_at,
            f"{name} must warn and return on wrong lengths before parsing or valid-path effects",
        )
    on_6008 = ast.get_source_segment(server_source, handlers["on_6008"]) or ""
    require(
        "self.send(6007, build_6007_channels(tab, chans))" in on_6008,
        "valid exact-size 6008 must retain the existing 6007 channel-list response",
    )
    on_6010 = ast.get_source_segment(server_source, handlers["on_6010"]) or ""
    require(
        "acct = self.account" in on_6010 and "char[17] zeros" not in on_6010,
        "6010 must retain account-gated behavior without assigning a fixed meaning to its tail",
    )

    test_tree = ast.parse(smoke_source)
    smoke_node = next(
        (
            node
            for node in ast.walk(test_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "test_6008_6010_exact_static_request_shapes"
        ),
        None,
    )
    require(smoke_node is not None, "PIDs 6008/6010 need a named exact-shape loopback regression")
    smoke = ast.get_source_segment(smoke_source, smoke_node) or ""
    required_sequence = (
        'with self.assertLogs("fs_server", level="WARNING") as logs_6008:',
        "for payload in malformed_6008:",
        "c.send(6008, payload)",
        "await c.expect_no_packet()",
        "for expected_length in (0, 3, 5):",
        'c.send(6008, struct.pack("<i", 0))',
        "channels = await c.expect(6007)",
        'valid_6010 = struct.pack("<i", 99) + b"\\xa5" * 17',
        'with self.assertLogs("fs_server", level="WARNING") as logs_6010:',
        "for payload in malformed_6010:",
        "c.send(6010, payload)",
        "for expected_length in (0, 4, 20, 22):",
        "c.send(6010, valid_6010)",
        "error = await c.expect(6009)",
        'self.assertEqual(struct.unpack_from("<i", error, 0), (-2,))',
    )
    cursor = 0
    for fragment in required_sequence:
        position = smoke.find(fragment, cursor)
        require(position >= 0, f"PID 6008/6010 malformed/valid shape sequence lacks {fragment!r}")
        cursor = position + len(fragment)
    require(
        smoke.count("await c.expect_no_packet()") >= 2
        and smoke.count("self.assertEqual(acct.snapshot(), account_before)") >= 2
        and smoke.count("self.assertEqual(connection_state(), connection_before)") >= 2
        and "logs_6008.output" in smoke
        and "logs_6010.output" in smoke,
        "PIDs 6008/6010 loopback must assert warning/no-reply and account/connection state stability",
    )

    readme_6008 = next(
        (line for line in server_readme.splitlines() if line.startswith("| `6008` (4B")), ""
    )
    readme_6010 = next(
        (line for line in server_readme.splitlines() if line.startswith("| `6010` (21B")), ""
    )
    require(
        "精確 4B" in readme_6008
        and "無回覆且不改狀態" in readme_6008
        and "精確 21B" in readme_6010
        and "17B tail 不作 shape 約束" in readme_6010,
        "Server README must describe exact local 6008/6010 lengths without constraining tail contents",
    )
    chapter08_lines = chapter08.splitlines()
    chapter06_lines = channel_flow_doc.splitlines()
    readme_lines = docs_readme.splitlines()
    register_lines = open_register.splitlines()
    chapter08_policy = next(
        (
            markdown_paragraph_at(chapter08_lines, index)
            for index, line in enumerate(chapter08_lines)
            if line.startswith("2026-12-05 PID `6008/6010` malformed-shape follow-up")
        ),
        "",
    )
    policy_06 = next(
        (
            markdown_paragraph_at(chapter06_lines, index)
            for index, line in enumerate(chapter06_lines)
            if line.startswith("> **`6008/6010` 本地 shape policy")
        ),
        "",
    )
    readme_policy = next(
        (
            markdown_paragraph_at(readme_lines, index)
            for index, line in enumerate(readme_lines)
            if line.startswith("> **2026-12-05 PID `6008/6010` parser follow-up")
        ),
        "",
    )
    register_policy = next(
        (
            markdown_paragraph_at(register_lines, index)
            for index, line in enumerate(register_lines)
            if line.startswith("2026-12-05 PID `6008/6010` malformed-shape follow-up")
        ),
        "",
    )
    f04 = next((line for line in chapter08_lines if line.startswith("| F-04 |")), "")
    require(
        "i32 channel_id" in f04 and "17B tail" in f04 and "17B 全為 0" not in f04,
        "F-04 evidence must describe the 6010 tail without claiming all 17 bytes are zero",
    )
    require(
        "兩個 4B `6008` sender 與四個 21B `6010` sender" in policy_06
        and "17B tail 不作內容檢查" in policy_06
        and "不證明官服 contract、stock-client malformed behavior 或 runtime 可達性" in policy_06,
        "Chapter 06 must record the local exact-length policy and its evidence boundary",
    )
    require(
        "6008=4B、6010=21B" in readme_policy and "不證官服 contract" in readme_policy,
        "docs README must summarize the local 6008/6010 policy without overclaiming",
    )
    require(
        "2026-12-05 PID `6008/6010` malformed-shape follow-up" in chapter08_policy
        and "本地 parser policy" in chapter08_policy
        and "官服 request contract" in chapter08_policy
        and "runtime reachability" in chapter08_policy,
        "Chapter 08 must record 6008/6010 shape evidence and retain external unknowns",
    )
    require(
        "兩個 4B `6008` sender" in register_policy
        and "四個 21B `6010` sender" in register_policy
        and "不證官服 contract" in register_policy,
        "Chapter 09 must record 6008/6010 local behavior and evidence boundary",
    )
    require(
        "21B `6010`" in f04 and "17B tail" in f04 and "char[17] zeros" not in chapter08,
        "Chapter 08 must not describe all 6010 sender tails as a single zero-filled shape",
    )
    print(
        "PASS PID 6008/6010: static 4B/21B sender lengths, malformed no-reply/state stability, "
        "valid paths and opaque 6010 tail; no official/runtime claim"
    )


def check_game_finish_vote_shape_guard(
    tcp_layouts: dict[str, Any],
    server_source: str,
    smoke_source: str,
    table_b_row: str,
    chapter08: str,
    server_readme: str,
    game_doc: str,
    open_register: str,
) -> None:
    """Keep result-vote state changes behind the target client's observed payload sizes."""
    chapter08_text = normalize_markdown_prose(chapter08)
    open_register_text = normalize_markdown_prose(open_register)
    c2s = tcp_layouts.get("c2s", {})
    expected_lengths = {6200: 0, 7012: 4}
    for pid, expected in expected_lengths.items():
        records = c2s.get(str(pid), []) if isinstance(c2s, dict) else []
        require(
            isinstance(records, list)
            and bool(records)
            and all(
                isinstance(record, dict) and record.get("len") == expected for record in records
            ),
            f"PID {pid} target-client C2S records must retain the observed {expected}B shape",
        )

    tree = ast.parse(server_source)
    handlers = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name in {"on_6200", "on_7012"}
    }
    require(
        set(handlers) == {"on_6200", "on_7012"},
        "PIDs 6200/7012 must each have one async server handler",
    )
    guard_specs = {
        "on_6200": (
            "if p:",
            "malformed 6200 length=%d (expected 0B); ignored",
            "self.server.note_game_progress(self, 6200)",
        ),
        "on_7012": (
            "if len(p) != 4:",
            "malformed 7012 length=%d (expected 4B); ignored",
            "self.server.note_game_progress(self, 7012)",
        ),
    }
    for name, (guard_text, warning_text, vote_call) in guard_specs.items():
        handler = ast.get_source_segment(server_source, handlers[name]) or ""
        guard = handler.find(guard_text)
        warning = handler.find(warning_text)
        early_return = handler.find("            return", warning if warning >= 0 else 0)
        call = handler.find(vote_call)
        require(
            guard >= 0 and warning > guard and early_return > warning and call > early_return,
            f"{name} must reject malformed payload lengths before recording a result vote",
        )

    test_tree = ast.parse(smoke_source)
    smoke_node = next(
        (
            node
            for node in ast.walk(test_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "test_game_tcp_result_return_and_tutorial_acks"
        ),
        None,
    )
    require(smoke_node is not None, "6200/7012 need a named match-result loopback regression")
    smoke = ast.get_source_segment(smoke_source, smoke_node) or ""
    slash = chr(92)
    required_sequence = (
        "for pid, malformed in (",
        f'(6200, b"{slash}x00")',
        'struct.pack("<i", 0)',
        f'(7012, b"{slash}x01{slash}x00{slash}x00")',
        f'struct.pack("<i", 1) + b"{slash}x00"',
        "a.send(pid, malformed)",
        "await a.expect_no_packet()",
        'self.assertIn(f"malformed {pid}"',
        "self.assertEqual(room.finish_votes, set())",
        "self.assertIsNone(room.result_timer)",
        "self.assertTrue(room.playing)",
        'a.send(6200, b"")',
        'a.send(7012, struct.pack("<i", 1))',
    )
    cursor = 0
    for fragment in required_sequence:
        position = smoke.find(fragment, cursor)
        require(
            position >= 0, f"6200/7012 loopback malformed/valid sequence is missing {fragment!r}"
        )
        cursor = position + len(fragment)

    cells = markdown_cells(table_b_row)
    require(
        len(cells) == 3
        and "local parser 僅接受 target-client static shape 6200=0B／7012=4B" in cells[1]
        and "不計入 `finish_votes`" in cells[1]
        and "不等同官方 request contract 或 runtime 證據" in cells[2],
        "Chapter 08 Table B must label the result-vote shape check as local policy, not official/runtime proof",
    )
    require(
        "2026-12-05 source-driven RE artifact regeneration cross-check" in chapter08_text
        and "2026-12-12 source-driven RE artifact regeneration cross-check" not in chapter08_text
        and "2026-12-05 PID `6200/7012` parser-boundary follow-up" in chapter08_text
        and "`7012` 僅檢查長度，未驗證其 4B integer 是否為 `{1}`" in chapter08_text
        and "不證明 runtime reachability、stock-client 行為或官方伺服器 acceptance contract"
        in chapter08_text,
        "Chapter 08 must carry the corrected 2026-12-05 record and document the exact guard/evidence boundary",
    )
    readme_row = next(
        (
            line
            for line in server_readme.splitlines()
            if line.startswith("| `6200` (0B) / `7012` (4B `{1}`) |")
        ),
        "",
    )
    require(
        "malformed lengths are dropped before finish voting" in readme_row
        and "target-client static shapes do not prove an official contract" in readme_row,
        "Server README must document strict local result-vote lengths and the evidence boundary",
    )
    game_doc_text = normalize_markdown_prose(game_doc)
    require(
        "target-client static sender shapes 6200=0B／7012=4B" in game_doc_text
        and "malformed lengths are ignored locally before voting" in game_doc_text
        and "does not establish runtime reachability or an official server contract"
        in game_doc_text,
        "Chapter 05 must distinguish observed client sender shapes from server/runtime contract",
    )
    require(
        "2026-12-05 PID `6200/7012` parser-boundary follow-up" in open_register_text
        and "本地 malformed-length policy" in open_register_text
        and "不證明 sender 的 runtime reachability、stock-client 行為或官方 server acceptance contract"
        in open_register_text,
        "Chapter 09 must record the 6200/7012 local policy and retain external evidence limits",
    )
    require(
        "`8263` static sender 13B" in chapter08_text
        and "本地 handler 對 malformed 12/14B warning 但仍 ACK" in chapter08_text
        and "官方 acceptance／stock-client runtime 仍未分類" in chapter08_text
        and "本地 handler 對非 13B 僅記 warning 仍回 0B ACK" in game_doc_text
        and "不證明官服接受規則或 stock-client malformed path" in game_doc_text
        and "`8263` target-client static sender 為 13B" in open_register_text
        and "外部語義仍未分類" in open_register_text,
        "8263 malformed ACK must be cataloged as local behavior without resolving official/runtime uncertainty",
    )
    print(
        "PASS 6200/7012 result votes and 8263 malformed ACK: strict vote guards plus explicitly unclassified local no-op behavior"
    )


def check_table_b_degraded_fallbacks(
    table_b_rows: dict[int, list[str]],
    static_handlers: set[int],
) -> set[int]:
    """Lock known fixed-ACK/placeholder/fallback handlers and their evidence caveats into Table B."""
    required_fragments = {
        6105: ("kind==5", "6880", "6116.extra_slots"),
        6121: ("6122{1}", "固定 ACK", "不證明 redirect"),
        7051: ("7052", "0B", "placeholder", "D-15"),
        8213: ("8214", "不記錄通關／獎勵"),
        8263: (
            "malformed 12/14B",
            "warning",
            "0B no-op",
            "不證明官方 server 接受 malformed length",
        ),
        20000: (
            "20001",
            "0B",
            "heartbeat",
            "僅空 payload",
            "非空 payload",
            "debug",
            "不回覆",
            "不改狀態",
        ),
    }
    missing_static = set(required_fragments) - static_handlers
    require(
        not missing_static,
        f"expected degraded/fallback PIDs are no longer static handlers: {sorted(missing_static)}",
    )
    missing_rows = set(required_fragments) - set(table_b_rows)
    require(
        not missing_rows,
        f"Table B omits known fixed-ACK/placeholder/fallback handlers: {sorted(missing_rows)}",
    )
    for pid, fragments in required_fragments.items():
        cells = table_b_rows[pid]
        row_text = " ".join(cells[1:])
        require(
            len(cells) == 3 and all(fragment in row_text for fragment in fragments),
            f"Table B PID {pid} must retain its fallback behavior and evidence boundary",
        )
    return set(required_fragments)


def check_8263_local_tutorial_ack(
    tcp_layouts: dict[str, Any],
    server_source: str,
    table_b_cells: list[str],
    chapter08: str,
    game_doc: str,
    open_register: str,
    server_readme: str,
) -> None:
    """Cross-check PID 8263's static sender shape and tested local ACK without inferring a contract."""
    chapter08_text = normalize_markdown_prose(chapter08)
    open_register_text = normalize_markdown_prose(open_register)
    records = tcp_layouts.get("c2s", {}).get("8263", [])
    require(
        isinstance(records, list)
        and len(records) == 1
        and isinstance(records[0], dict)
        and records[0].get("len") == 13,
        "PID 8263 must retain its single target-client static 13B sender record",
    )

    tree = ast.parse(server_source)
    handlers = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "on_8263"
    ]
    require(len(handlers) == 1, "PID 8263 must have exactly one async local handler")
    handler = handlers[0]
    guards = [
        (index, statement)
        for index, statement in enumerate(handler.body)
        if isinstance(statement, ast.If) and ast.unparse(statement.test) == "len(p) != 13"
    ]
    require(len(guards) == 1, "PID 8263 handler must warn on non-13B local payloads")
    guard_index, guard = guards[0]
    guard_source = ast.get_source_segment(server_source, guard) or ""
    require(
        "LOG.warning(" in guard_source
        and "8263 unexpected length %dB (want 13B)" in guard_source
        and not guard.orelse
        and not any(isinstance(node, (ast.Return, ast.Raise)) for node in ast.walk(guard)),
        "PID 8263 malformed-length branch must warn without returning or raising",
    )

    ack_indices = []
    for index, statement in enumerate(handler.body):
        if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
            continue
        call = statement.value
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "send"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "self"
            and len(call.args) == 2
            and isinstance(call.args[0], ast.Constant)
            and call.args[0].value == 8264
            and isinstance(call.args[1], ast.Constant)
            and call.args[1].value == b""
        ):
            ack_indices.append(index)
    require(
        len(ack_indices) == 1 and ack_indices[0] == guard_index + 1,
        "PID 8263 must still send one unconditional empty 8264 ACK immediately after the length warning",
    )

    require(
        len(table_b_cells) == 3
        and "13B" in table_b_cells[1]
        and "malformed 12/14B" in table_b_cells[1]
        and "本地 ACK 行為" in table_b_cells[2]
        and "不證明官方 server 接受 malformed length" in table_b_cells[2],
        "Chapter 08 Table B PID 8263 must separate local ACK behavior from official acceptance",
    )
    game_doc_text = normalize_markdown_prose(game_doc)
    require(
        "`8263`（**13B**" in game_doc_text
        and "本地 handler 對非 13B 僅記 warning 仍回 0B ACK" in game_doc_text
        and "不證明官服接受規則或 stock-client malformed path" in game_doc_text,
        "Chapter 05 PID 8263 note must state the static shape and local-only evidence boundary",
    )
    require(
        "`8263` static sender 13B" in chapter08_text
        and "本地 handler 對 malformed 12/14B warning 但仍 ACK" in chapter08_text
        and "官方 acceptance／stock-client runtime 仍未分類" in chapter08_text,
        "Chapter 08 must record tested local PID 8263 behavior without closing external uncertainty",
    )
    require(
        "`8263` target-client static sender 為 13B" in open_register_text
        and "loopback 現覆蓋 12/14B malformed input" in open_register_text
        and "外部語義仍未分類" in open_register_text,
        "Chapter 09 must keep PID 8263's local result and external unknown distinct",
    )
    smoke_row = next(
        (line for line in server_readme.splitlines() if line.startswith("| `test_smoke.py` |")), ""
    )
    require(
        "8263" in smoke_row
        and "malformed 12/14B" in smoke_row
        and "local warning" in smoke_row
        and "empty ACK" in smoke_row,
        "Server README must inventory the PID 8263 malformed local-ACK smoke regression",
    )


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
                "await c.expect(6106)",
                'struct.pack("<4i", 5, 0, 0, 0)',
                'c.send(6105, struct.pack("<2i", 2, 0))',
            ),
        ),
        6121: (
            "do_switch",
            (
                'c.send(6121, b"")',
                "c.expect(6122)",
                'c.send(6081, struct.pack("<I", 0))',
                "c.expect(6082)",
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
        8263: (
            "test_game_tcp_result_return_and_tutorial_acks",
            (
                r'for malformed_8263 in (b"\x00" * 12, b"\x00" * 14):',
                "a.send(8263, malformed_8263)",
                'a.expect(8264), b""',
                "8263 unexpected length {len(malformed_8263)}B",
                "self.assertEqual(room.finish_votes, set())",
                "self.assertIsNone(room.result_timer)",
                "self.assertTrue(room.playing)",
                'a.send(8263, struct.pack("<3iB", 10, 2, 0, 1))',
            ),
        ),
        20000: (
            "test_full_login_char_channel_lobby_flow",
            (
                r'for malformed_heartbeat in (b"\x00", b"\x00" * 4):',
                "c.send(20000, malformed_heartbeat)",
                "await c.expect_no_packet()",
                "for malformed_len in (1, 4):",
                'f"malformed 20000 heartbeat length={malformed_len} "',
                'f"(expected 0B); ignored" in line',
                'c.send(20000, b"")',
                "c.expect(20001)",
                r'lobby.send(20000, b"\x00")',
                "await lobby.expect_no_packet()",
                "account_before_bad_heartbeat",
                "self.assertEqual(heartbeat_connection.stage, stage_before_bad_heartbeat)",
            ),
        ),
    }
    for pid, (function_name, fragments) in required.items():
        node = functions.get(function_name)
        require(
            node is not None, f"Table B PID {pid} has no named loopback smoke test {function_name}"
        )
        body = ast.get_source_segment(smoke_source, node) or ast.unparse(node)
        missing = [fragment for fragment in fragments if fragment not in body]
        require(not missing, f"Table B PID {pid} loopback smoke evidence is incomplete: {missing}")
    return set(required)


def check_client_asset_inventory(
    readme: list[str],
    *,
    root: Path = ROOT,
    manifest_path: Path | None = None,
    appendix_path: Path | None = None,
) -> None:
    """Guard asset-index navigation and byte-for-byte freshness of both generated outputs."""
    require(
        any(
            line.startswith(
                "| [附錄 D — 客戶端檔案與 PAK 資產清冊](appendix-client-asset-index.md)"
            )
            for line in readme
        ),
        "docs README navigation is missing the client-file/PAK asset index",
    )
    root = Path(root).resolve()
    generate_asset_inventory(
        root,
        manifest_path or root / "tools" / "re" / "asset_inventory.json",
        appendix_path or root / "docs" / "appendix-client-asset-index.md",
        check=True,
    )
    print(
        "PASS client asset index: docs navigation and generated JSON/Markdown are fresh for the scoped checkout snapshot"
    )


def check_item_archive_selector_audit(
    catalog_source: str,
    join_source: str,
    selector_doc: str,
    docs_readme: list[str],
    audit_lines: list[str],
    open_register: list[str],
) -> None:
    """Keep the manifest join, selector counts, and local-vs-client boundary synchronized."""
    nav_row = next(
        (
            line
            for line in docs_readme
            if line.startswith(
                "| [12 — ItemShop PakNum／BML selector audit](12-item-archive-selector-audit.md)"
            )
        ),
        None,
    )
    catalog_row = next(
        (line for line in audit_lines if line.startswith("| 外觀廣播與資產目錄 |")), None
    )
    followup_starts = [
        index
        for index, line in enumerate(open_register)
        if line.startswith("2026-12-05 ItemShop／BML selector join follow-up：")
    ]
    followup = (
        markdown_paragraph_at(open_register, followup_starts[0])
        if len(followup_starts) == 1
        else None
    )
    required_doc_facts = (
        "212 個 archive",
        "9,479 occurrences",
        "9,377 unique codes",
        "4,639",
        "4,633",
        "1,777",
        "9,341",
        "| `itemshop.txt` | 6,414 rows；6,413 unique ItemCodes；`2115051` 有兩列 |",
        "| 完整 item archive corpus 的數字 BML | 9,479 occurrences；9,377 unique codes |",
        "| ItemShop unique code 與同碼 BML 的交集 | 4,639 |",
        "| ItemShop unique code 沒有同碼 BML | 1,774 |",
        "| BML unique code 沒有 ItemShop row | 4,738 |",
        "| 非空 PakNum rows 的「指定 archive 內有同碼 BML」 | 4,633 |",
        "| 非空 PakNum rows 的指定 archive 同碼 miss | 1,777 = 5 個只在其他 item archive 出現 + 1,772 個在 corpus 無同碼 BML |",
        "| 空 PakNum rows | 4；本資料沒有字面值 `0` 的 PakNum row |",
        "| exact ItemCode key | 4,639 | 4,632 | 4 | 2 | 1 |",
        "| 最後一位改成 1 的 retry key | 4,707 | 4,689 | 16 | 0 | 2 |",
        "| direct-code fallback | 31 | 20 | 11 | 0 | 0 |",
        "| **合計** | **9,377** | **9,341** | **31** | **2** | **3** |",
        "100 個 duplicate BML ID groups／102 個額外 occurrences",
        "9 組 payload hash 相同、91 組不同",
        "79 個與 ItemShop 相交且有唯一非零 PakNum target",
        "本地 sorted-overwrite winner 與 PakNum target archive 相同：22 組；不同：57 組。",
        "56 組 hash 不同、56 組解析後 metadata 不同",
        "52 組 mesh/texture reference 不同、6 組 channel 不同、4 組 asset-resolvable character-type set 不同",
        "44 個 path-mismatch code 存在於目前載入的 catalog",
        "current local load 為 2,133 items",
        "2511381",
        "七個專用回歸測試",
        "這是獨立補充測試，不納入登錄的 Python suite 計數",
        "任一層都不能單獨證明 client 的 PAK mount 順序、重複資產的 runtime winner 或官方商城規則。",
        "本地 catalog 的 deterministic scan／overwrite policy",
        "不等於 client archive priority",
        "不選出 canonical duplicate BML winner",
        "不是 client 全域 PAK mount／search precedence",
        "目前未能由靜態 lookup、asset inventory 或 loopback 測試推出重複 BML 的 runtime winner。",
        "第 12 章仍只對 numeric BML 做有限欄位解讀。新增的 [13 章](13-protocol-asset-coverage-map.md) 是 repo-wide packet/asset coverage map",
        "**不是**逐 payload 語義抽取或已完成的 full protocol/asset audit",
    )
    selector_doc_prose = normalize_markdown_prose(selector_doc)
    require(
        "not evidence of client PAK precedence" in catalog_source
        and "canonical duplicate-BML winner" in catalog_source
        and "matches VFS priority" not in catalog_source
        and 'inventory_archives = inventory.get("archives")' in join_source
        and "for record in inventory_archives" in join_source
        and "ITEM_ARCHIVE_RE.fullmatch" in join_source
        and "root-only glob would miss" in join_source
        and "def last_digit_one_code(" in join_source
        and "def direct_fallback_folder(" in join_source
        and "a3 >= 2_000_000" not in join_source
        and "2_000_000" in join_source
        and nav_row is not None
        and "local catalog overwrite policy" in nav_row
        and catalog_row is not None
        and "唯一 ItemCodes **4,639**" in catalog_row
        and "12-item-archive-selector-audit.md" in catalog_row
        and all(fragment in selector_doc_prose for fragment in required_doc_facts)
        and "client 全域 PAK mount／search precedence" in selector_doc_prose
        and "PakNum row join 為 4,633 指定 archive 命中、1,777 miss" in (followup or "")
        and "local sorted-overwrite winner 與 target 不同 57 個" in (followup or "")
        and "client VFS priority" in (followup or "")
        and "沒有選定 canonical duplicate winner" in (followup or "")
        and "7/7 focused tests（維持 supplemental，不計入 historical suite）" in (followup or "")
        and "`tools/re/test_audit_coverage.py` 41/41" in (followup or "")
        and "warnings-as-errors historical combined suite 164/164（44 smoke＋120 RE；未包含這 7 個 focused tests）"
        in (followup or ""),
        "item archive selector audit must use the complete manifest and preserve its counts, ambiguity, and no-client-precedence boundary",
    )
    print(
        "PASS item archive selector audit: complete manifest join, branch totals, and local-vs-client evidence limits align"
    )


def check_cgamefactory_asset_dispatch(document: str) -> None:
    """Cross-check the CGameFactory table-loader claim against C, vtable, and PE bytes."""
    factory_body = BODIES[ADDR2IDX["00598190"]]
    table_calls = list(find_calls(factory_body, ["sub_9B49D0"]))
    call_results_ignored = all(
        factory_body[stmt_start:pos].strip() == "" for pos, _name, _args, stmt_start in table_calls
    )
    require(
        len(table_calls) == 15
        and all(len(args) == 15 for _pos, _name, args, _stmt in table_calls)
        and call_results_ignored,
        "CGameFactory table-loader call count/signatures/result handling changed; review docs/13 §4",
    )

    dfilegpack_ctor = BODIES[ADDR2IDX["00B2FDB0"]]
    dfilegpack_open = BODIES[ADDR2IDX["00B30110"]]
    archive_lookup = BODIES[ADDR2IDX["00B2EFA0"]]
    exact_compare = BODIES[ADDR2IDX["00B32BC0"]]
    require(
        "*this = &DFileGPack::`vftable';" in dfilegpack_ctor,
        "DFileGPack constructor/vtable assignment changed; review Chapter 13 raw-PE cross-check",
    )
    forwarding_bytes = bytes.fromhex("8b4d10510fb655f3528b450c508b4d08518b55e88b028b4de88b5050ffd2")
    wrapper_code = read_va(0x00B30090, 0x80)
    vtable_target = struct.unpack("<I", read_va(0x010BA54C + 0x50, 4))[0]
    require(
        forwarding_bytes in wrapper_code and vtable_target == 0x00B30110,
        "DFileGPack raw wrapper argument-forwarding bytes or vtable[20] target changed; review docs/13",
    )
    flag_compare_bytes = bytes.fromhex("83 3d f0 67 1b 01 01 0f 94 c0")
    require(
        flag_compare_bytes in wrapper_code,
        "DFileGPack wrapper no longer computes dword_11B67F0 == 1 before forwarding mode; review docs/13",
    )

    profile_reader_entry = 0x005C8FB0
    profile_body_start = 0x005C8FB9
    profile_body_end = 0x005C9E78
    profile_function_end = 0x005C9E80
    entry_jump = read_va(0x005C8FB4, 5)
    entry_jump_target = (
        0x005C8FB9 + struct.unpack_from("<i", entry_jump, 1)[0]
        if len(entry_jump) == 5 and entry_jump[0] == 0xE9
        else None
    )
    winmain_call = read_va(0x005C9F03, 5)
    winmain_call_target = (
        0x005C9F08 + struct.unpack_from("<i", winmain_call, 1)[0]
        if len(winmain_call) == 5 and winmain_call[0] == 0xE8
        else None
    )
    text_sections = [section for section in PE_SECTIONS if section[0] == ".text"]
    profile_call_sites: list[int] = []
    if len(text_sections) == 1:
        _name, text_start, _virtual_size, raw_offset, raw_size = text_sections[0]
        text_bytes = PE_DATA[raw_offset : raw_offset + raw_size]
        profile_iat_call = b"\xff\x15" + struct.pack("<I", 0x0106D16C)
        offset = 0
        while (offset := text_bytes.find(profile_iat_call, offset)) >= 0:
            profile_call_sites.append(text_start + offset)
            offset += 1

    profile_reader_xrefs = json.loads((RE_DIR / "xrefs.json").read_text(encoding="utf-8"))
    reader_index = ADDR2IDX["005C8FB0"]
    direct_reader_callers = [
        FUNCS[index]["addr"] for index in profile_reader_xrefs["callers"].get(str(reader_index), [])
    ]
    non_text_pointer_targets: list[tuple[str, int, int]] = []
    for section_name, section_start, _virtual_size, raw_offset, raw_size in PE_SECTIONS:
        if section_name == ".text" or raw_size < 4:
            continue
        section_data = PE_DATA[raw_offset : raw_offset + raw_size]
        for offset in range(len(section_data) - 3):
            value = struct.unpack_from("<I", section_data, offset)[0]
            if profile_reader_entry <= value < profile_function_end:
                non_text_pointer_targets.append((section_name, section_start + offset, value))

    profile_overwrite_bytes = bytes.fromhex(
        "a1 f0 67 1b 01 50 68 b8 5d 08 01 68 b4 65 08 01 ff 15 6c d1 06 01 a3 f0 67 1b 01"
    )
    winmain_body = BODIES[ADDR2IDX["005C9EF0"]]
    require(
        entry_jump == bytes.fromhex("e9 bf 0e 00 00")
        and entry_jump_target == profile_body_end
        and winmain_call == bytes.fromhex("e8 a8 f0 ff ff")
        and winmain_call_target == profile_reader_entry
        and direct_reader_callers == ["005C9EF0"]
        and "sub_5C8FB0();" in winmain_body
        and len(profile_call_sites) == 119
        and profile_call_sites[0] == 0x005C8FD5
        and profile_call_sites[-1] == 0x005C9E6D
        and all(profile_body_start <= address < profile_body_end for address in profile_call_sites)
        and read_va(0x005C9D9F, len(profile_overwrite_bytes)) == profile_overwrite_bytes
        and not non_text_pointer_targets,
        "clientoption profile-reader entry/call evidence changed; review Chapter 13 and local-flag claims",
    )

    require(
        dfilegpack_open.count("sub_B2EFA0(") == 2
        and 'sub_552D10((int)v10, "_ext")' in dfilegpack_open
        and "sub_B2EFA0((int)byte_11B6E20, a2, a3, this, a4)" in dfilegpack_open
        and "sub_B2EFA0((int)byte_11B6E20, v11, v12, this, a4)" in dfilegpack_open,
        "DFileGPack group/_ext fallback flow changed; review Chapter 13",
    )
    resource_root = '"Resource' + "\\" * 2 + '"'
    fsresource_root = '"FSResource' + "\\" * 2 + '"'
    resource_branch = archive_lookup.find(resource_root)
    fsresource_branch = archive_lookup.find(fsresource_root)
    pack_open = archive_lookup.find("sub_B2EEA0((char *)this, a2)")
    require(
        "if ( a5 != 0 )" in archive_lookup
        and resource_branch >= 0
        and fsresource_branch > resource_branch
        and pack_open > resource_branch
        and pack_open < fsresource_branch
        and "sub_B36370((char **)v21, 1)" in archive_lookup
        and "sub_B36370((char **)v18, 1)" in archive_lookup
        and "return strcmp(Str1, Str2);" in exact_compare
        and "sub_B32BC0(" in archive_lookup,
        "DFileGPack filesystem/archive branch or exact leaf comparator changed; review Chapter 13",
    )

    pe_offset = struct.unpack_from("<I", PE_DATA, 0x3C)[0]
    optional_header = pe_offset + 24
    require(
        struct.unpack_from("<H", PE_DATA, optional_header)[0] == 0x10B,
        "FreeStyleU_DEVM.exe is no longer the expected PE32 image; review Chapter 13 CRT evidence",
    )
    image_base = struct.unpack_from("<I", PE_DATA, optional_header + 28)[0]
    entrypoint = image_base + struct.unpack_from("<I", PE_DATA, optional_header + 16)[0]
    import_rva, import_size = struct.unpack_from("<II", PE_DATA, optional_header + 96 + 8)
    initterm_iat: int | None = None
    profile_int_iat: int | None = None

    def image_cstring(va: int) -> str:
        return read_va(va, 512).split(b"\0", 1)[0].decode("ascii", errors="replace")

    for descriptor_offset in range(0, import_size, 20):
        descriptor = read_va(image_base + import_rva + descriptor_offset, 20)
        if len(descriptor) != 20:
            break
        original_thunk, _timestamp, _forwarder, name_rva, first_thunk = struct.unpack(
            "<IIIII", descriptor
        )
        if not any((original_thunk, name_rva, first_thunk)):
            break
        dll_name = image_cstring(image_base + name_rva)
        dll_key = dll_name.casefold()
        if dll_key not in {"msvcr100.dll", "kernel32.dll"}:
            continue
        thunk_table = image_base + (original_thunk or first_thunk)
        for thunk_index in range(4096):
            thunk = struct.unpack("<I", read_va(thunk_table + thunk_index * 4, 4))[0]
            if thunk == 0:
                break
            if thunk & 0x80000000:
                continue
            import_name = image_cstring(image_base + thunk + 2)
            address = image_base + first_thunk + thunk_index * 4
            if dll_key == "msvcr100.dll" and import_name == "_initterm":
                require(
                    initterm_iat is None,
                    "MSVCR100 import table contains duplicate _initterm entries; review Chapter 13",
                )
                initterm_iat = address
            elif dll_key == "kernel32.dll" and import_name == "GetPrivateProfileIntA":
                require(
                    profile_int_iat is None,
                    "KERNEL32 import table contains duplicate GetPrivateProfileIntA entries; review Chapter 13",
                )
                profile_int_iat = address
    require(
        initterm_iat is not None,
        "FreeStyleU_DEVM.exe no longer imports MSVCR100 _initterm; review Chapter 13 CRT evidence",
    )
    require(
        profile_int_iat == 0x0106D16C,
        "FreeStyleU_DEVM.exe GetPrivateProfileIntA import moved or missing; review Chapter 13 profile-reader evidence",
    )

    entrypoint_bytes = read_va(entrypoint, 10)
    startup_init_call = read_va(0x00FE133E, 15)
    table_end = struct.unpack_from("<I", startup_init_call, 1)[0]
    table_begin = struct.unpack_from("<I", startup_init_call, 6)[0]
    call_instruction = startup_init_call[10:15]
    initterm_call = 0x00FE133E + 15 + struct.unpack_from("<i", call_instruction, 1)[0]
    initterm_stub = read_va(initterm_call, 6)
    stub_iat = struct.unpack_from("<I", initterm_stub, 2)[0]
    initializer_slot = 0x0106DC00
    initializer_target = struct.unpack("<I", read_va(initializer_slot, 4))[0]
    initializer_callback = BODIES[ADDR2IDX["0105CE60"]]
    default_constructor = BODIES[ADDR2IDX["00AE8E10"]]
    settings_accessor = BODIES[ADDR2IDX["00445880"]]
    byte_reader = BODIES[ADDR2IDX["005610D0"]]
    require(
        entrypoint == 0x00FE1556
        and entrypoint_bytes == bytes.fromhex("e8 7f 0a 00 00 e9 1c fd ff ff")
        and startup_init_call[:10] == bytes.fromhex("68 ac 24 07 01 68 cc d9 06 01")
        and call_instruction[0] == 0xE8
        and initterm_call == 0x00FE1F6C
        and initterm_stub == b"\xff\x25" + struct.pack("<I", initterm_iat)
        and stub_iat == initterm_iat
        and table_begin == 0x0106D9CC
        and table_end == 0x010724AC
        and table_begin <= initializer_slot < table_end
        and (initializer_slot - table_begin) % 4 == 0
        and initializer_target == 0x0105CE60
        and "return sub_AE8E10(&dword_11B67F0);" in initializer_callback
        and "*this = 1;" in default_constructor
        and "return &dword_11B67F0;" in settings_accessor
        and "if ( dword_11B67F0 != 0 )" in byte_reader
        and "^= 0x98u;" in byte_reader,
        "dword_11B67F0 initializer is not registered through this PE's CRT _initterm path or default changed; review docs/13",
    )

    document_prose = normalize_markdown_prose(document)
    required_findings = (
        "### `DFileGPack` table lookup：IDA pseudocode 與 raw PE 交叉核對",
        "15 次",
        "raw x86 `0x00B300BF..0x00B300E9`",
        "vtable `0x010BA54C` 的 slot 20（byte offset `0x50`）指向 `sub_B30110`",
        "`sub_105CE60`（`0x0105CE60`）呼叫 `sub_AE8E10(&dword_11B67F0)`",
        "`0x00FE133E` 呼叫 `msvcr100.dll!_initterm`",
        "bounds `0x0106D9CC`、`0x010724AC`",
        "`0x0106DC00` 的 function pointer 是 `0x0105CE60`",
        "不再只是「IDA caller 未找到」",
        "不排除後續的間接或 computed overwrite",
        "`sub_5C8FB0` profile-reader entry",
        "`0x005C8FB4` bytes 為 `E9 BF 0E 00 00`",
        "全部 **119** 個 `call [0x0106D16C]`",
        "全檔 direct CALL／JMP／conditional-branch target scan 未找到進入 skipped body 的 direct transfer",
        "對所有非 `.text` PE sections 的 bytewise dword scan 未找到指向 function span 的絕對指標",
        "不排除未以固定 VA 表示的 computed／indirect transfer",
        "不推定 `dword_11B67F0` 的最終值",
        "不把 repo 未附 `clientoption.opt` 當成該檔已被讀取",
        "相應 group archive lookup 成功並含該 leaf 時",
        "`sub_B32BC0` 的本文是 `strcmp(Str1, Str2)`",
        "不外推至 Windows filesystem semantics、其他 reader 或全域 PAK mount/search precedence",
    )
    require(
        all(finding in document_prose for finding in required_findings),
        "docs/13 is missing the source/vtable/raw-PE table-loader cross-check or its evidence limits",
    )


def check_protocol_asset_crosswalk_findings(document: str, manifest: dict) -> None:
    """Keep selected family-reader examples and manifest-backed labels distinct in Chapter 13."""
    status_definitions = (
        "**exact**＝同 family archive 裡找到逐字相同 leaf",
        "**case-only**＝只找到大小寫不同的 casefold 候選",
        "**absent**＝在整份 PAK manifest／loose-file path 清單都沒有 casefold 候選",
        "**dynamic**＝leaf/group 從 XML、參數或 runtime 字串形成",
    )
    document_prose = normalize_markdown_prose(document)
    require(
        all(fragment in document_prose for fragment in status_definitions),
        "docs/13 selected family crosswalk finding is missing or blurred: exact/case-only/absent/dynamic",
    )

    archives = manifest.get("archives")
    loose_files = manifest.get("loose_files")
    require(
        isinstance(archives, list) and isinstance(loose_files, list),
        "client asset manifest is missing archive/loose-file lists for Chapter 13 crosswalk",
    )
    archive_names: dict[str, list[str]] = {}
    all_names: list[str] = []
    for archive in archives:
        if not isinstance(archive, dict):
            continue
        archive_path = str(archive.get("path", "")).replace(chr(92), "/")
        archive_key = archive_path.rsplit("/", 1)[-1].casefold()
        entries = archive.get("entries", [])
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            display_name = entry.get("display_name")
            if isinstance(display_name, str):
                archive_names.setdefault(archive_key, []).append(display_name)
                all_names.append(display_name)
    loose_names = [
        str(record.get("path", "")).replace(chr(92), "/").rsplit("/", 1)[-1]
        for record in loose_files
        if isinstance(record, dict)
    ]
    all_names.extend(loose_names)

    def snapshot_status(archive_name: str | None, requested_leaf: str) -> str:
        names = (
            all_names if archive_name is None else archive_names.get(archive_name.casefold(), [])
        )
        if requested_leaf in names:
            return "exact"
        if any(name.casefold() == requested_leaf.casefold() for name in names):
            return "case-only"
        return "absent"

    snapshot_findings = (
        ("curse.pak", "macrochat.txt", "exact"),
        ("macroanim.pak", "animname.txt", "exact"),
        ("ev_environment.pak", "reconstruction_sky.smd", "exact"),
        ("ev_environment.pak", "greatwall_sky.smd", "exact"),
        ("ev_environment.pak", "s9_cloud.smd", "exact"),
        ("ev_environment.pak", "stage_skybox.smd", "exact"),
        ("ev_environment.pak", "skydome.smd", "exact"),
        ("macro8.pak", "m3910421.bml", "exact"),
        ("ui_boost.pak", "ui_boost.bml", "exact"),
        (None, "LooseIcons.bml", "absent"),
        ("camera.pak", "event_camera_01.cam", "exact"),
        ("camera.pak", "event_camera_02.cam", "exact"),
        ("camera.pak", "event_camera_03.cam", "exact"),
        ("camera.pak", "SceneInfoList.bml", "case-only"),
        ("ui_background.pak", "ui_background1.bml", "exact"),
        ("ui_background.pak", "ui_background2.bml", "exact"),
        ("ui_background.pak", "ui_background3.bml", "exact"),
        ("ui_background.pak", "ui_background5.bml", "exact"),
        ("ui_background.pak", "ui_background7.bml", "exact"),
        (None, "ui_background4.bml", "absent"),
        ("stage57.pak", "stage_NoFlash.nsf", "case-only"),
        ("map_text.pak", "Stage.txt", "case-only"),
    )
    for archive_name, leaf, expected_status in snapshot_findings:
        actual_status = snapshot_status(archive_name, leaf)
        require(
            actual_status == expected_status,
            f"Chapter 13 manifest snapshot finding is stale for {archive_name or 'all paths'}:{leaf}: "
            f"expected {expected_status}, found {actual_status}",
        )

    cgamefactory_table_findings = (
        (
            "item_text",
            "ItemShop.txt",
            "item_text.pak",
            "itemshop.txt",
            "case-only",
            "有 casefold match",
        ),
        ("text_data", "skillshop.txt", "text_data.pak", "skillshop.txt", "exact", "exact spelling"),
        (
            "text_data",
            "TrainingShop.txt",
            "text_data.pak",
            "trainingshop.txt",
            "case-only",
            "有 casefold match",
        ),
        ("map_text", "Stage.txt", "map_text.pak", "stage.txt", "case-only", "有 casefold match"),
        (
            "episode",
            "episode_text.txt",
            "episode.pak",
            "episode_text.txt",
            "exact",
            "exact spelling",
        ),
        (
            "specialcharacter_info",
            "Special_text.txt",
            "specialcharacter_info.pak",
            "special_text.txt",
            "case-only",
            "有 casefold match",
        ),
        (
            "specialcharacter_info",
            "SNSD_PLAYERNOTE.txt",
            None,
            "無",
            "absent",
            "snapshot 中無此 leaf",
        ),
        (
            "episode",
            "episode_char.txt",
            "episode.pak",
            "episode_char.txt",
            "exact",
            "exact spelling",
        ),
        ("loadingtip", "loadingtip.txt", None, "無", "absent", "snapshot 中無此 leaf"),
        ("mission", "quest_title.txt", "mission.pak", "quest_title.txt", "exact", "exact spelling"),
        (
            "mission",
            "quest_targetMode.txt",
            "mission.pak",
            "quest_targetmode.txt",
            "case-only",
            "有 casefold match",
        ),
        (
            "mission",
            "quest_targetType.txt",
            "mission.pak",
            "quest_targettype.txt",
            "case-only",
            "有 casefold match",
        ),
        (
            "text_data",
            "CoachCardShop.txt",
            "text_data.pak",
            "coachcardshop.txt",
            "case-only",
            "有 casefold match",
        ),
        (
            "text_data",
            "AchieveReward.txt",
            "text_data.pak",
            "achievereward.txt",
            "case-only",
            "有 casefold match",
        ),
        (
            "text_data",
            "ActionSlot.txt",
            "text_data.pak",
            "actionslot.txt",
            "case-only",
            "有 casefold match",
        ),
    )
    section4 = document.split("## 4. CGameFactory 資料表載入呼叫點與路徑大小寫差異", 1)[1].split(
        "## 5. 全部 27 個 `.txt` entry 的編碼與分布", 1
    )[0]
    table_section = section4.split("### `DFileGPack` table lookup", 1)[0]
    table_data_rows = [line for line in table_section.splitlines() if line.startswith("| `")]
    require(
        len(cgamefactory_table_findings) == 15 and len(table_data_rows) == 15,
        "docs/13 CGameFactory requested-path table must contain exactly 15 rows",
    )
    table_status_counts: collections.Counter[str] = collections.Counter()
    for (
        group,
        requested,
        archive_name,
        stored_leaf,
        expected_status,
        doc_status,
    ) in cgamefactory_table_findings:
        actual_status = snapshot_status(archive_name, requested)
        require(
            actual_status == expected_status,
            f"Chapter 13 CGameFactory manifest finding is stale for "
            f"{archive_name or 'all paths'}:{requested}: expected {expected_status}, found {actual_status}",
        )
        prefix = f"| `{group}`／`{requested}` |"
        row = next((line for line in table_data_rows if line.startswith(prefix)), "")
        stored_leaf_marker = "無" if expected_status == "absent" else f"`{stored_leaf}`"
        require(
            row and stored_leaf_marker in row and doc_status in row,
            f"Chapter 13 CGameFactory row disagrees with source/manifest finding: {group}/{requested}",
        )
        table_status_counts[actual_status] += 1
    require(
        table_status_counts == collections.Counter({"exact": 4, "case-only": 9, "absent": 2}),
        f"Chapter 13 CGameFactory source/manifest totals changed: {table_status_counts}",
    )
    check_cgamefactory_asset_dispatch(document)

    row_findings = (
        (
            "curse/macroanim embedded-entry route",
            "| `curse`、`macroanim` |",
            (
                "`sub_AE9E60`",
                "`curse/macrochat.txt`",
                "`macroanim/animname.txt`",
                "`DFileGPack::sub_B30090`",
                "均 exact",
                "§5 另列 `sub_585A10",
                "runtime branch 未觀察",
            ),
        ),
        (
            "ev_environment fixed alternatives",
            "| `ev_environment` |",
            (
                "`sub_5CF4D0`",
                "依 `a2` 的固定 switch alternatives",
                "`reconstruction_sky.smd`",
                "`greatwall_sky.smd`",
                "`s9_cloud.smd`",
                "`stage_skybox.smd`",
                "`skydome.smd`",
                "`ev_environment.pak` 都 exact",
                "duplicate candidate 不證明 winner",
                "`a2` 分支亦非 runtime observation",
            ),
        ),
        (
            "macro/ui_boost exact and absent candidates",
            "| `macro`、`ui_boost` |",
            (
                "`sub_688850`",
                "`macro8/m3910421.bml`",
                "`ui_boost/ui_boost.bml`",
                "`macro8/LooseIcons.bml`",
                "`macro8.pak`、`ui_boost.pak` exact",
                "PAK entries 與 loose paths 都 absent",
                "不代表呼叫分支或成功開檔",
            ),
        ),
        (
            "stage dynamic candidate and parameter boundary",
            "| `stage`、`map_text` |",
            (
                "`stage_%s.nsf`",
                "**dynamic** `stage_%s.nsf`",
                "literal `stage_*.nsf` scan",
                "未知 name argument 不可推成其中之一",
                "`stage_NoFlash.nsf` 僅有",
                "case-only",
            ),
        ),
        (
            "ui_background finite alternatives and inventory boundary",
            "| `ui_background` |",
            (
                "`sub_611B70`",
                "`a2` 的固定 switch cases",
                "`sub_5E73C0`",
                "`ui_background1/2/3/4/5/7.bml`",
                "switch case 5 沒有 resource request",
                "`ui_background.pak`",
                "`ui_background1/2/3/5/7.bml` 均 exact",
                "`ui_background4.bml` 在整份 PAK manifest 與 loose-file paths 都 absent",
                "不證明該分支執行或載入結果",
            ),
        ),
        (
            "camera exact/case-only/dynamic findings",
            "| `camera` |",
            (
                "`sub_574280`",
                "`sub_5D4350`",
                "`sub_5D0B70`",
                "`event_camera_01/02/03.cam`",
                "`camera.pak` 的三個 event `.cam` exact",
                "`camera/SceneInfoList.bml`",
                "`sceneinfolist.bml` 為 case-only",
                "後續 camera leaf 為 dynamic",
                "inventory matches 只列候選",
                "不把未知 list name 對應到特定 `.cam`",
            ),
        ),
    )
    rows = document.splitlines()
    for label, prefix, fragments in row_findings:
        row = next((line for line in rows if line.startswith(prefix)), "")
        require(
            row and all(fragment in row for fragment in fragments),
            f"docs/13 selected family crosswalk finding is missing or blurred: {label}",
        )
    print(
        "PASS Chapter 13 selected family crosswalk: exact/case-only/absent/dynamic labels, "
        "six source-backed reader/caller rows, two finite fixed-alternative routes, and dynamic/absent candidates remain distinct"
    )


def check_protocol_asset_coverage_map(
    docs_readme: list[str],
    *,
    root: Path = ROOT,
) -> None:
    """Keep the repo-wide packet/asset map navigable and tied to the current manifest."""
    root = Path(root).resolve()
    nav_prefix = (
        "| [13 — 全倉庫封包／客戶端資產逆向工程證據地圖](13-protocol-asset-coverage-map.md)"
    )
    require(
        any(line.startswith(nav_prefix) for line in docs_readme),
        "docs README navigation is missing the repo-wide packet/asset coverage map",
    )
    document_path = root / "docs" / "13-protocol-asset-coverage-map.md"
    require(document_path.is_file(), "docs/13 packet/asset coverage map is missing")
    document = document_path.read_text(encoding="utf-8")
    manifest = json.loads(
        (root / "tools" / "re" / "asset_inventory.json").read_text(encoding="utf-8")
    )
    summary = manifest["summary"]
    archive_count = summary["archive_count"]
    archive_files = sum(record["entry_count"] for record in manifest["archives"])
    family_count = len(manifest["package_families"])
    text_entries = sum(
        1
        for archive in manifest["archives"]
        for entry in archive["entries"]
        if entry["extension"] == ".txt"
    )
    manifest_facts = (
        f"{summary['client_file_count']:,} 個 client-origin regular files",
        f"{summary['client_bytes']:,} bytes",
        f"{archive_count:,} 個 PGFN v2 PAK",
        f"{summary['archive_bytes']:,} bytes",
        f"{archive_files:,} entries",
        f"{family_count:,} 組",
        f"{summary['unique_normalized_virtual_paths']:,} 個 unique keys",
        f"{summary['archive_duplicate_path_groups']:,} 個 duplicate-path groups／{summary['archive_duplicate_path_references']:,} 個 duplicate references",
        f"{summary['loose_file_count']:,} 個 loose files",
        f"{text_entries} 個 `.txt` entry",
    )
    document_prose = normalize_markdown_prose(document)
    require(
        archive_count == len(manifest["archives"])
        and archive_files == summary["entry_count"]
        and family_count == summary["archive_family_count"]
        and text_entries == 27
        and all(fact in document_prose for fact in manifest_facts),
        "docs/13 corpus or text-entry totals do not match asset_inventory.json",
    )
    required_findings = (
        "15 個 call sites",
        "13 個 requested leaf",
        "只有 4 個大小寫完全相同、9 個只是 casefold 相同",
        "`SNSD_PLAYERNOTE.txt`、`loadingtip.txt`",
        "24 個 CP950 strict decode、2 個 CP932 strict decode、1 個 CP949-compatible strict decode",
        "不宣稱所有 assets 已完成語義解析",
        "TypeScript `7.1.1-rc`、Bun `1.4.5` 與 Bun 內建 SQLite",
        "`item_archive_join` 的 7 個 focused tests 是 supplemental，與登錄的 Python suite 分開計數",
    )
    require(
        all(fact in document_prose for fact in required_findings),
        "docs/13 is missing a required reader/encoding/runtime/policy boundary",
    )
    check_protocol_asset_crosswalk_findings(document, manifest)
    print(
        "PASS repo-wide packet/asset map: navigation, snapshot totals, 27 text entries, case/encoding findings, and evidence boundaries align"
    )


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
    packet_families = (
        (ROOT / "docs" / "04-tcp-packet-families.md").read_text(encoding="utf-8").splitlines()
    )
    readme = (ROOT / "docs" / "README.md").read_text(encoding="utf-8").splitlines()
    audit = (
        (ROOT / "docs" / "08-audit-gaps-and-hardcoding.md").read_text(encoding="utf-8").splitlines()
    )
    open_register = (
        (ROOT / "docs" / "09-open-items-and-evidence.md").read_text(encoding="utf-8").splitlines()
    )
    option_ini = (ROOT / "Option.ini").read_text(encoding="utf-8")
    launcher_binary = (ROOT / "FSLauncher.exe").read_bytes()
    login_topology_doc = (ROOT / "docs" / "02-login-and-topology.md").read_text(encoding="utf-8")
    launch_doc = (ROOT / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
    room_doc = (ROOT / "docs" / "07-room.md").read_text(encoding="utf-8")
    server_readme = (ROOT / "server" / "README.md").read_text(encoding="utf-8").splitlines()
    server_readme_text = "\n".join(server_readme)
    docs_generator = (RE_DIR / "gen_docs_tables.py").read_text(encoding="utf-8")
    appendix_b_text = "\n".join(appendix_b)
    python_sources = collect_python_sources()
    check_unfinished_python_sources(python_sources)
    typescript_sources = collect_typescript_sources()
    check_unfinished_typescript_sources(typescript_sources)
    source = (ROOT / "server" / "fs_server.py").read_text(encoding="utf-8")
    source_tree = ast.parse(source)
    ts_config_source = (ROOT / "server-ts" / "src" / "server-config.ts").read_text(encoding="utf-8")
    ts_auth_password_source = (ROOT / "server-ts" / "src" / "auth" / "password.ts").read_text(
        encoding="utf-8"
    )
    ts_channels_config_source = (ROOT / "server-ts" / "src" / "channels-config.ts").read_text(
        encoding="utf-8"
    )
    ts_storage_source = (ROOT / "server-ts" / "src" / "storage" / "store.ts").read_text(
        encoding="utf-8"
    )
    ts_starter_template_source = (
        ROOT / "server-ts" / "src" / "storage" / "starter-template.ts"
    ).read_text(encoding="utf-8")
    ts_packets_source = (ROOT / "server-ts" / "src" / "protocol" / "packets.ts").read_text(
        encoding="utf-8"
    )
    ts_binary_source = (ROOT / "server-ts" / "src" / "protocol" / "binary.ts").read_text(
        encoding="utf-8"
    )
    ts_cp950_overrides = (ROOT / "server-ts" / "src" / "protocol" / "cp950-overrides.ts").read_text(
        encoding="utf-8"
    )
    ts_codec_tests = (ROOT / "server-ts" / "tests" / "codec.test.ts").read_text(encoding="utf-8")
    ts_room_service_source = (ROOT / "server-ts" / "src" / "server" / "room-service.ts").read_text(
        encoding="utf-8"
    )
    ts_room_tests = (ROOT / "server-ts" / "tests" / "room-service.test.ts").read_text(
        encoding="utf-8"
    )
    ts_server_source = (ROOT / "server-ts" / "src" / "server.ts").read_text(encoding="utf-8")
    ts_main_source = (ROOT / "server-ts" / "src" / "main.ts").read_text(encoding="utf-8")
    ts_config_tests = (ROOT / "server-ts" / "tests" / "server-config.test.ts").read_text(
        encoding="utf-8"
    )
    ts_storage_tests = (ROOT / "server-ts" / "tests" / "storage.test.ts").read_text(
        encoding="utf-8"
    )
    ts_tests = (ROOT / "server-ts" / "tests" / "server.test.ts").read_text(encoding="utf-8")
    ts_readme = (ROOT / "server-ts" / "README.md").read_text(encoding="utf-8")
    ts_ledger_text = (ROOT / "docs" / "typescript-port-ledger.md").read_text(encoding="utf-8")
    check_auth_secrets_not_logged(source, audit)
    check_user_content_not_logged(source, audit, open_register)

    md5_senders = layout.get("c2s", {}).get("3407", [])
    startup_md5 = next((record for record in md5_senders if record.get("fn") == "00727FB0"), None)
    report_md5 = next((record for record in md5_senders if record.get("fn") == "0072BBB0"), None)
    require(
        len(md5_senders) == 2
        and startup_md5 is not None
        and report_md5 is not None
        and startup_md5.get("len") == 4
        and bool(startup_md5.get("writes"))
        and startup_md5["writes"][0].get("src") == "*((_DWORD *)v44 + 113)"
        and "dword_11B6918 != 0" in startup_md5.get("cond", [])
        and report_md5.get("len") == 4
        and "v42 != 0" in report_md5.get("cond", []),
        "C2S PID 3407 startup-value and post-3408 count senders must remain distinct",
    )
    preauth_node = next(
        (
            node
            for node in source_tree.body
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "PRE_AUTH_PIDS"
        ),
        None,
    )
    dispatch_node = next(
        (
            node
            for node in ast.walk(source_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "dispatch"
        ),
        None,
    )
    dispatch_source = ast.get_source_segment(source, dispatch_node) if dispatch_node else ""
    require(
        preauth_node is not None
        and isinstance(preauth_node.value, ast.Call)
        and preauth_node.value.args
        and 3407 not in ast.literal_eval(preauth_node.value.args[0])
        and "pid not in PRE_AUTH_PIDS" in (dispatch_source or ""),
        "Do not whitelist startup PID 3407 pre-auth until its account-binding order is evidenced",
    )

    md5_handler = next(
        (
            node
            for node in ast.walk(source_tree)
            if isinstance(node, ast.AsyncFunctionDef) and node.name == "on_3407"
        ),
        None,
    )
    require(md5_handler is not None, "server is missing on_3407 report handling")
    md5_handler_source = ast.get_source_segment(source, md5_handler) or ""
    md5_row = next((line for line in appendix_a if line.startswith("| `3407` |")), None)
    require(md5_row is not None, "Appendix A is missing C2S PID 3407")
    md5_cells = markdown_cells(md5_row)
    md5_3408_row = next((line for line in appendix_b if line.startswith("| `3408` |")), None)
    md5_chapter = (ROOT / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
    md5_chapter_flat = re.sub(r"\s+", " ", md5_chapter)
    check_3407_3408_doc_boundary(packet_families, md5_chapter, audit, open_register)
    check_10021_10022_client_static_boundary(packet_families, appendix_a, appendix_b)
    check_h31_client_update_config(
        option_ini, launcher_binary, login_topology_doc, audit, open_register
    )
    print(
        "PASS 3407/3408 docs: both senders, log-only server, and omitted-response uncertainty are explicit across Chapters 04/06/08/09"
    )
    md5_audit_row = next((line for line in audit if line.startswith("| `3407` |")), None)
    require(
        md5_3408_row is not None
        and "client-side" in md5_3408_row
        and "server response builder 未實作" in md5_3408_row,
        "Appendix B PID 3408 must be identified as a client reader without a server builder",
    )
    require(
        "verification not implemented" in md5_handler_source
        and "LOG.info" in md5_handler_source
        and "check passed" not in md5_handler_source.casefold()
        and "self.send(" not in md5_handler_source
        and len(md5_cells) == 7
        and all(
            fragment in md5_cells[5]
            for fragment in (
                "sub_727FB0",
                "Login+452",
                "sub_72BBB0",
                "locally matched count",
                "server 僅記錄",
                "不獨立驗證",
            )
        )
        and "startup value" in md5_chapter_flat
        and "收到 `3408` 後" in md5_chapter_flat
        and "只記錄收到的 client value" in md5_chapter_flat
        and "不獨立驗證檔案" in md5_chapter_flat
        and "不在 `PRE_AUTH_PIDS`" in md5_chapter_flat
        and "不擴充 pre-auth allowlist" in md5_chapter_flat
        and md5_audit_row is not None
        and "client-supplied MD5 value" in md5_audit_row
        and "未實作 `3408` manifest response" in md5_audit_row
        and "不在 `PRE_AUTH_PIDS`" in md5_audit_row
        and "account-binding 次序待 runtime capture" in md5_audit_row,
        "3407 dual sender semantics, log-only handling, or unresolved pre-auth timing drifted",
    )
    print(
        "PASS 3407: startup value and post-3408 pass count stay distinct; server logs only, pre-auth timing remains unproven"
    )

    # Keep the published source-size/test metrics in sync with what is actually in the checkout.
    core_modules = (
        "fs_server.py",
        "protocol.py",
        "storage.py",
        "start_handshake.py",
        "catalog.py",
        "p2p_enet.py",
        "p2p_relay.py",
    )
    core_line_counts = {
        name: len((ROOT / "server" / name).read_text(encoding="utf-8").splitlines())
        for name in core_modules
    }
    core_total = sum(core_line_counts.values())
    check_server_module_line_counts(core_line_counts, server_readme_text)
    current_audit_summary_starts = [
        index for index, line in enumerate(audit) if "`server/` 現為 **7 個正式模組共" in line
    ]
    require(
        current_audit_summary_starts, "Chapter 08 is missing a current server source-metrics note"
    )
    # Earlier dated rows deliberately preserve their historical counts; the newest F-43
    # closeout is authoritative for the live checkout metrics.
    current_audit_summary = markdown_paragraph_at(audit, current_audit_summary_starts[-1])
    summary_start = next(
        index for index, line in enumerate(readme) if line.startswith("> **全量對帳（")
    )
    summary_lines = []
    for line in readme[summary_start:]:
        if not line.strip():
            break
        summary_lines.append(line.lstrip("> ").strip())
    current_readme_summary = " ".join(summary_lines)
    require(
        f"**7 個正式模組共 {core_total:,} 行**" in current_audit_summary
        and all(
            f"`{name}` {count:,}" in current_audit_summary
            for name, count in core_line_counts.items()
        ),
        f"Chapter 08 current server source line counts are stale: {core_line_counts}, total={core_total}",
    )
    require(
        f"7 個正式模組共 **{core_total:,} 行**" in current_readme_summary,
        "docs README full-audit server line count is stale",
    )
    smoke_source = (ROOT / "server" / "test_smoke.py").read_text(encoding="utf-8")
    check_remote_6385_reauth_policy(source, smoke_source, audit, open_register, server_readme_text)
    smoke_tree = ast.parse(smoke_source)
    smoke_line_count = len(smoke_source.splitlines())
    smoke_test_names = sorted(
        node.name
        for node in ast.walk(smoke_tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name.startswith("test_")
    )
    smoke_test_count = len(smoke_test_names)
    docs_readme_text = "\n".join(readme)
    check_docs_readme_smoke_count(smoke_test_count, docs_readme_text)
    chapter13_text = (ROOT / "docs" / "13-protocol-asset-coverage-map.md").read_text(
        encoding="utf-8"
    )
    check_docs_readme_audit_snapshot_date(
        docs_readme_text,
        "\n".join(open_register),
        "\n".join(audit),
        chapter13_text,
    )
    print(
        f"PASS docs README quick-start smoke-test count and current audit date: {smoke_test_count}"
    )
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
    require(
        documented_numbers == list(range(1, smoke_test_count + 1))
        and len(documented_tests) == len(set(documented_tests))
        and set(documented_tests) == set(smoke_test_names),
        "server README numbered smoke-test checklist does not match test_smoke.py: "
        f"documented={documented_tests}, source={smoke_test_names}",
    )
    print(
        f"PASS server README smoke-test checklist: {len(documented_tests)}/{smoke_test_count} test names and order"
    )
    smoke_row = next(line for line in server_readme if line.startswith("| `test_smoke.py` |"))
    smoke_cells = markdown_cells(smoke_row)
    require(
        len(smoke_cells) == 3
        and smoke_cells[1] == f"{smoke_line_count:,}"
        and f"**{smoke_test_count} 個案例**" in smoke_cells[2],
        f"server README smoke-test metrics are stale: {smoke_line_count} lines/{smoke_test_count} tests",
    )
    status_start = next(index for index, line in enumerate(readme) if line.startswith("> **狀態**"))
    status_lines = []
    for line in readme[status_start:]:
        if not line.strip():
            break
        status_lines.append(line.lstrip("> ").strip())
    current_status = " ".join(status_lines)
    audit_issue_rows = [
        line for line in audit if re.match(r"^\|\s*\*{0,2}[FMDH]-\d+\*{0,2}\s*\|", line)
    ]
    audit_issue_count = len(audit_issue_rows)
    open_issue_count = sum("✅" not in markdown_cells(line)[-1] for line in audit_issue_rows)
    require(
        f"`server.test_smoke` **{smoke_test_count}/{smoke_test_count}**" in current_status
        and f"{open_issue_count} 個非 ✅ blockers" in current_status,
        "docs README current smoke-test or open-blocker count is stale",
    )
    re_test_modules = (
        "test_analyze_tcp.py",
        "test_switchwalk.py",
        "test_text_sidecars.py",
        "test_audit_coverage.py",
        "test_lua_build_map.py",
        "test_asset_inventory.py",
    )
    re_test_count = 0
    for name in re_test_modules:
        tree = ast.parse((RE_DIR / name).read_text(encoding="utf-8"))
        re_test_count += sum(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("test_")
            for node in ast.walk(tree)
        )
    combined_test_count = smoke_test_count + re_test_count
    tools_readme = (RE_DIR / "README.md").read_text(encoding="utf-8")
    require(
        f"RE 回歸 **{re_test_count}/{re_test_count}**" in current_status
        and f"合併 **{combined_test_count}/{combined_test_count}**" in current_status
        and f"current combined suite: {combined_test_count} tests" in tools_readme,
        "current combined test counts are stale in docs/tools READMEs",
    )
    server_status_start = next(
        index
        for index, line in enumerate(server_readme)
        if line.startswith("> **完整缺失／有疑慮／硬編碼盤點**")
    )
    server_status_lines = []
    for line in server_readme[server_status_start:]:
        if not line.strip():
            break
        server_status_lines.append(line.lstrip("> ").strip())
    server_status = " ".join(server_status_lines)
    require(
        "F-01..F-43（42 ✅／1 🔶）" in current_readme_summary
        and "M-01..M-19（5 ✅／11 🔶／3 ⚠️）" in current_readme_summary
        and "D-01..D-19（12 ✅／1 🔶／6 🔍）" in current_readme_summary
        and "H-01..H-31（23 ✅／5 🔶／1 ⚠️／2 🔍" in current_readme_summary
        and f"{audit_issue_count} 個 F/M/D/H IDs" in server_status,
        "docs README/server README full-audit status totals are stale",
    )
    require(
        all(
            fragment in server_status
            for fragment in (
                "F 42 ✅／1 🔶",
                "M 5 ✅／11 🔶／3 ⚠️",
                "D 12 ✅／1 🔶／6 🔍",
                "H 23 ✅／5 🔶／1 ⚠️／2 🔍",
                f"{open_issue_count} 個非 ✅ issue",
                f"合併 {combined_test_count}/{combined_test_count}",
            )
        ),
        "server README current audit totals/test count are stale",
    )
    print(
        f"PASS source metrics: {core_total:,} production lines across 7 modules; "
        f"test_smoke.py {smoke_line_count:,} lines/{smoke_test_count} cases; "
        f"RE tests {re_test_count}; combined {combined_test_count}"
    )

    c2s = layout["c2s"]
    static_pids = {int(key) for key in c2s if key.isdigit()}
    dynamic_keys = {key for key in c2s if not key.isdigit()}
    static_send_records = sum(len(records) for key, records in c2s.items() if key.isdigit())
    dynamic_send_records = sum(len(records) for key, records in c2s.items() if not key.isdigit())
    require(len(static_pids) == 414, f"expected 414 static C2S PIDs, got {len(static_pids)}")
    require(
        len(dynamic_keys) == 4 and dynamic_send_records == 4,
        f"expected 4 variable-key sender records, got {len(dynamic_keys)} keys/{dynamic_send_records} records",
    )
    require(
        static_send_records + dynamic_send_records == 954,
        f"expected 954 total C2S sender records, got {static_send_records + dynamic_send_records}",
    )
    layout_records = [record for records in c2s.values() for record in records]
    static_layout_records = [
        record for record in layout_records if isinstance(record.get("len"), int)
    ]
    nonstatic_layout_records = [
        record for record in layout_records if not isinstance(record.get("len"), int)
    ]
    require(
        len(layout_records) == 954
        and len(static_layout_records) == 825
        and len(nonstatic_layout_records) == 129,
        f"expected 954 C2S records with 825 static/129 symbolic lengths, got "
        f"{len(layout_records)}/{len(static_layout_records)}/{len(nonstatic_layout_records)}",
    )
    bad_lengths = [record for record in static_layout_records if not 0 <= record["len"] <= 65535]
    require(not bad_lengths, f"out-of-range C2S static payload lengths: {bad_lengths[:5]}")
    require(
        [record["len"] for record in c2s.get("7072", [])] == [80],
        "C2S PID 7072 must have one statically analyzed 80-byte send record",
    )

    # Keep the symbolic analyzer output separate from source-proven possible
    # sizes: these are branch-dependent ranges, not one fixed wire length.
    conditional_modes = {
        6330: (1, "16B / 17B（v13==1 條件式）", 16, 17),
        6343: (2, "15B / 16B（v13==2 條件式）", 15, 16),
        6345: (4, "15B / 16B（v13==4 條件式）", 15, 16),
    }
    conditional_address_sets: dict[int, set[str]] = {}
    conditional_write_summaries = {
        6330: "+0[1]=v12（v13==1）<br>+1[15]=memcpy(this+offset)<br>+16[1]=u8(v8!=0)（v5==1）",
        6343: "+0[15]=memcpy(this+offset)<br>+15[1]=u8(v8!=0)（v5==1）",
        6345: "+0[15]=memcpy(this+offset)<br>+15[1]=u8(v8!=0)（v5==1）",
    }
    for pid, (mode, length_label, _base, _extended) in conditional_modes.items():
        records = c2s.get(str(pid), [])
        require(
            len(records) == 18
            and all(
                record.get("len_raw") == "v7 - (bool *)&v9"
                and record.get("len") == "dyn(v7 - (bool *)&v9)"
                and f"switch(v13):v13=={mode}" in record.get("cond", [])
                for record in records
            ),
            f"C2S PID {pid} must retain 18 mode-{mode} symbolic cursor sends",
        )
        conditional_address_sets[pid] = {record["fn"] for record in records}
        row = next((line for line in appendix_a if line.startswith(f"| `{pid}` |")), None)
        require(row is not None, f"Appendix A is missing C2S PID {pid}")
        cells = markdown_cells(row)
        require(
            len(cells) == 7
            and cells[1] == length_label
            and cells[3] == conditional_write_summaries[pid],
            f"Appendix A PID {pid} must show its verified conditional sizes and selected-branch writes",
        )
        semantic = cells[5]
        require(
            all(fragment in semantic for fragment in (f"{_base}B", f"{_extended}B", "v5==1")),
            f"Appendix A PID {pid} semantic note must state both branch lengths and the optional byte",
        )
    conditional_family_record_count = sum(len(c2s[str(pid)]) for pid in conditional_modes)
    require(
        conditional_family_record_count == 54
        and len(nonstatic_layout_records) - conditional_family_record_count == 75,
        "C2S symbolic-length total must partition into 54 reviewed conditional records and 75 other expressions",
    )
    require(
        conditional_address_sets[6330]
        == conditional_address_sets[6343]
        == conditional_address_sets[6345]
        and len(conditional_address_sets[6330]) == 18,
        "C2S PIDs 6330/6343/6345 must share the same 18 sender functions",
    )
    conditional_summary = next(
        (line for line in appendix_a if line.startswith("- 非靜態／symbolic 長度發送紀錄：")), None
    )
    require(
        conditional_summary is not None
        and all(
            fragment in conditional_summary
            for fragment in (
                "**129 / 954**",
                "共 **54** 筆",
                "各 18/18/18 筆、共用 18 個 sender functions",
                "`6330` 的 `v13==1`",
                "**16/17B**",
                "`6343` 的 `v13==2`",
                "`6345` 的 `v13==4`",
                "**15/16B**",
                "`v5==1` 時加尾端 u8",
                "其餘 **75** 筆",
                "不等於單一固定封包長度",
            )
        ),
        "Appendix A symbolic-length summary is missing counts, sizes, or caveats",
    )
    print(
        "PASS conditional C2S lengths: 54/129 symbolic records reviewed across 18 source-verified templates; "
        "6330=16/17B, 6343/6345=15/16B; 75 non-conditional records retain separate formulas and have source-review coverage"
    )

    source_review_pids = (
        3001,
        3005,
        5001,
        5509,
        6035,
        6038,
        6053,
        6069,
        6143,
        6147,
        6211,
        6310,
        6316,
        6382,
        6440,
        6444,
        6450,
        6462,
        6472,
        6701,
        6882,
        6892,
        7900,
        8001,
        8003,
        8005,
        8019,
        9004,
        9156,
        9302,
        10021,
        32107,
        32109,
    )
    source_review_var_keys = ("var:009898B0", "var:00A28000")
    source_review_keys = tuple(str(pid) for pid in source_review_pids) + source_review_var_keys
    source_reviewed_records = [
        record
        for key in source_review_keys
        for record in c2s.get(key, [])
        if not isinstance(record.get("len"), int)
    ]
    source_reviewed_identities = {
        (record.get("pid"), record["fn"], record.get("len_raw"))
        for record in source_reviewed_records
    }
    nonconditional_symbolic_records = [
        record
        for record in nonstatic_layout_records
        if not (
            record.get("pid") in conditional_modes and record.get("len_raw") == "v7 - (bool *)&v9"
        )
    ]
    nonconditional_symbolic_identities = {
        (record.get("pid"), record["fn"], record.get("len_raw"))
        for record in nonconditional_symbolic_records
    }
    previous_review_counts = {6035: 1, 6038: 17, 6310: 3, 6382: 2}
    previous_review_records = [
        record for record in source_reviewed_records if record.get("pid") in previous_review_counts
    ]
    previous_review_total = sum(previous_review_counts.values())
    newly_reviewed_total = len(source_reviewed_records) - previous_review_total
    unreviewed_source_records = len(nonconditional_symbolic_records) - len(source_reviewed_records)
    require(
        len(source_review_pids) == 33
        and len(source_review_var_keys) == 2
        and len(source_reviewed_records) == 75
        and source_reviewed_identities == nonconditional_symbolic_identities
        and {
            pid: sum(record.get("pid") == pid for record in previous_review_records)
            for pid in previous_review_counts
        }
        == previous_review_counts
        and previous_review_total == 23
        and newly_reviewed_total == 52
        and unreviewed_source_records == 0,
        "non-conditional source-review inventory must cover all 75 records across 33 numeric and 2 variable keys (23 previously reviewed + 52 newly reviewed; 0 pending)",
    )
    expected_review_formulas = {
        6035: {"4 + 8*Src"},
        6038: {"dyn(v6 - (char *)&v7)", "dyn((char *)v4 + 15 - (char *)&v5)"},
        6310: {"40 + v45", "40 + v55"},
        6382: {"2 + v6", "2 + v23"},
    }
    for pid, formulas in expected_review_formulas.items():
        observed = {
            record.get("len") for record in c2s[str(pid)] if not isinstance(record.get("len"), int)
        }
        require(
            observed == formulas, f"source-reviewed PID {pid} symbolic formulas changed: {observed}"
        )

    test_tree = ast.parse((RE_DIR / "test_analyze_tcp.py").read_text(encoding="utf-8"))
    review_class = next(
        (
            node
            for node in test_tree.body
            if isinstance(node, ast.ClassDef) and node.name == "ReviewedSymbolicSenderTests"
        ),
        None,
    )
    review_methods = (
        {
            node.name
            for node in review_class.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("test_")
        }
        if review_class
        else set()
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
    require(
        required_review_tests <= review_methods,
        f"source-review regression methods missing: {sorted(required_review_tests - review_methods)}",
    )
    cast_class = next(
        (
            node
            for node in test_tree.body
            if isinstance(node, ast.ClassDef) and node.name == "CastedPointerArithmeticTests"
        ),
        None,
    )
    cast_methods = (
        {
            node.name
            for node in cast_class.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        if cast_class
        else set()
    )
    require(
        "test_actionslot_sender_fields_and_conditional_slot_byte" in cast_methods,
        "PID 6892 sender caller/field-offset regression is missing",
    )

    for key in source_review_keys:
        row = next((line for line in appendix_a if line.startswith(f"| `{key}` |")), None)
        require(row is not None, f"Appendix A is missing source-reviewed C2S key {key}")
        cells = markdown_cells(row)
        require(
            len(cells) == 7
            and cells[6] == "部分"
            and any(marker in cells[5].lower() for marker in ("client", "source", "server")),
            f"Appendix A key {key} source-only semantics/confidence note is stale",
        )
    reviewed_appendix_fragments = {
        6035: ("4+8*count", "six combo slots", "original slot index", "not inferred"),
        6038: (
            "27 sender templates",
            "10 fixed-source templates",
            "13 standard wrappers",
            "3 narrow wrappers",
            "sub_AFBBF0",
            "case-8",
        ),
        6310: ("Three client sender templates", "40+message_len", "not a single fixed size"),
        6382: (
            "Two client sender templates",
            "2+count",
            "sub_C6C387",
            "callback operation 13",
            "nonzero result takes the `6387` send branch",
            "zero-result branch calls `sub_C6E600(6382, ...)",
            "count local source/bound is not visible",
            "does not establish runtime reachability",
            "success/acceptance semantics",
        ),
    }
    for pid, fragments in reviewed_appendix_fragments.items():
        row = next((line for line in appendix_a if line.startswith(f"| `{pid}` |")), None)
        cells = markdown_cells(row) if row is not None else []
        require(
            len(cells) == 7 and all(fragment in cells[5] for fragment in fragments),
            f"Appendix A PID {pid} source-review semantics/caveats are stale",
        )
    require(
        conditional_summary is not None
        and all(
            fragment in conditional_summary
            for fragment in (
                "**129 / 954**",
                "共 **54** 筆",
                "其餘 **75** 筆均逐一核對",
                "33 個數字 PID key 與 2 個 `var:` key",
                "PID `6035/6038/6310/6382` 的 **23** 筆",
                "新增 **52** 筆",
                "所有 **129** 筆 symbolic/non-static records 均有 source-review coverage",
                "未覆核 **0** 筆",
                "server contract",
            )
        ),
        "Appendix A must report full source-review coverage without implying fixed lengths/contracts",
    )
    print(
        "PASS non-conditional C2S source audit: 75/75 symbolic records across 33 numeric and 2 variable keys reviewed (23 prior + 52 newly audited); 0 pending"
    )

    try:
        length_audit = compare_c2s_length_records(inventory["tcp_c2s_sites"], layout_records)
    except ValueError as exc:
        raise AssertionError(
            f"C2S inventory/layout send-site identity audit failed: {exc}"
        ) from exc
    require(
        length_audit["site_count"] == 954
        and length_audit["inventory_static_count"] == 805
        and length_audit["layout_static_count"] == 825
        and len(length_audit["agreements"]) == 805
        and len(length_audit["newly_static"]) == 20
        and len(length_audit["unresolved"]) == 129
        and not length_audit["disagreements"]
        and not length_audit["lost_static"],
        "C2S one-to-one length cross-check changed: "
        f"sites={length_audit['site_count']}, inventory-static={length_audit['inventory_static_count']}, "
        f"matched={len(length_audit['agreements'])}, newly-static={len(length_audit['newly_static'])}, "
        f"unresolved={len(length_audit['unresolved'])}, disagreements={length_audit['disagreements'][:5]}, "
        f"lost-static={length_audit['lost_static'][:5]}",
    )
    newly_static_pids = collections.Counter(key[4] for key, _length in length_audit["newly_static"])
    require(
        newly_static_pids == {1003: 9, 1023: 9, 5033: 1, 7072: 1},
        f"new loop-aware static lengths changed PID coverage: {newly_static_pids}",
    )
    appendix_a_static = next(line for line in appendix_a if "靜態長度發送紀錄" in line)
    appendix_a_counts = re.search(r"\*\*(\d+) / (\d+)\*\*", appendix_a_static)
    appendix_a_crosscheck = next((line for line in appendix_a if "逐發送點長度對帳" in line), "")
    require(
        appendix_a_counts
        and tuple(map(int, appendix_a_counts.groups())) == (825, 954)
        and "805/805" in appendix_a_crosscheck
        and "20" in appendix_a_crosscheck
        and "813" in appendix_a_crosscheck
        and "Cartesian" in appendix_a_crosscheck,
        "Appendix A static-length and exact one-to-one inventory cross-check summary is stale",
    )
    packet_families_prose = normalize_markdown_prose("\n".join(packet_families))
    readme_prose = normalize_markdown_prose("\n".join(readme))
    require(
        "825" in packet_families_prose
        and "954" in packet_families_prose
        and "805/805" in packet_families_prose
        and "825 靜態長度" in readme_prose
        and "805/805" in readme_prose,
        "README or Chapter 04 still has stale C2S static-length statistics",
    )
    print(
        "PASS C2S payload lengths: 825/954 loop-aware static; 805/805 prior inventory lengths agree, "
        "20 newly resolved; 0 disagreements/lost-static/out-of-range; PID 7072 = 80B"
    )

    # Recompute P2P cross-check totals from path-level layouts; do not trust the
    # report header or a previous prose conclusion as the source of the counts.
    p2p_counts = {
        "exact": 0,
        "mismatch": 0,
        "no_counterpart": 0,
        "relay_verified": 0,
        "relay_mismatch": 0,
    }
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
        "exact": 81,
        "mismatch": 1,
        "no_counterpart": 29,
        "relay_verified": 49,
        "relay_mismatch": 0,
    }
    require(
        len(p2p_report) == 111 and p2p_counts == expected_p2p_counts,
        f"P2P path-level cross-check changed: {len(p2p_report)} IDs, {p2p_counts}",
    )
    require(
        p2p_paths[1300]["relay"] & p2p_paths[1300]["h2c"],
        "PID 1300 relay write paths must match an H2C reader path after loop normalization",
    )
    p6501 = p2p_report["6501"]
    p6501_readers = [record for record in p6501["h2c"] if record.get("handler") == "00A25200"]
    p6501_senders = p6501.get("senders", [])
    require(
        len(p6501_readers) == 1
        and p6501_readers[0].get("static_len") == 22
        and len(p6501_senders) == 1
        and p6501_senders[0].get("static_len") == 25
        and p2p_paths[6501]["h2c"]
        and p2p_paths[6501]["sender"]
        and not (p2p_paths[6501]["h2c"] & p2p_paths[6501]["sender"]),
        "PID 6501 must preserve the 22B reader/25B sender discrepancy",
    )
    a4bb_callers = [
        FUNCS[index]["addr"] for index in xrefs["callers"].get(str(ADDR2IDX["00A4BB00"]), [])
    ]
    a4b600_callers = xrefs["callers"].get(str(ADDR2IDX["00A4B600"]), [])
    a25200_callers = sorted(
        FUNCS[index]["addr"] for index in xrefs["callers"].get(str(ADDR2IDX["00A25200"]), [])
    )
    require(
        a4bb_callers == ["00A4B600"]
        and not a4b600_callers
        and a25200_callers == ["00979E30", "00989D30", "00A25300"],
        f"PID 6501 xref evidence changed: A4BB00 callers={a4bb_callers}, "
        f"A4B600 callers={a4b600_callers}, A25200 callers={a25200_callers}",
    )
    p2p_target_vas = {0x00A4B600, 0x00A4BB00}
    image_base = struct.unpack_from(
        "<I", PE_DATA, struct.unpack_from("<I", PE_DATA, 0x3C)[0] + 24 + 28
    )[0]
    p2p_target_values = {value for va in p2p_target_vas for value in (va, va - image_base)}
    raw_pointer_hits: list[tuple[str, str]] = []
    for section_name, _va_start, _vsize, raw_ptr, raw_size in PE_SECTIONS:
        raw = PE_DATA[raw_ptr : raw_ptr + raw_size]
        for value in p2p_target_values:
            if struct.pack("<I", value) in raw:
                raw_pointer_hits.append((section_name, f"0x{value:08X}"))
    vtable_target_hits = [
        (vtable.get("va"), slot, target)
        for vtable in vtables
        for slot, target in enumerate(vtable.get("entries", []))
        if int(target, 16) in p2p_target_vas
    ]
    require(
        not raw_pointer_hits and not vtable_target_hits,
        f"PID 6501 static pointer/vtable scan changed: raw={raw_pointer_hits}, vtables={vtable_target_hits}",
    )
    appendix_p2p_text = "\n".join(appendix_c)
    appendix_p2p_rows = {
        int(match.group(1)): line
        for line in appendix_c
        if (match := re.match(r"^\| `(\d+)` \|", line))
    }
    require(
        set(appendix_p2p_rows) == {int(pid) for pid in p2p_report},
        "Appendix C PID rows do not match p2p_layouts.json",
    )
    for pid, paths in p2p_paths.items():
        row = appendix_p2p_rows[pid]
        if paths["sender"] and paths["c2h"]:
            expected_sender = (
                "send↔recv 一致" if paths["sender"] & paths["c2h"] else "**send↔recv 差異**"
            )
            require(
                expected_sender in row,
                f"Appendix C PID {pid} sender/C2H label disagrees with its layouts",
            )
        elif paths["sender"] and paths["h2c"]:
            expected_sender = (
                "send↔recv 一致" if paths["sender"] & paths["h2c"] else "**send↔recv 差異**"
            )
            require(
                expected_sender in row,
                f"Appendix C PID {pid} sender/H2C label disagrees with its layouts",
            )
        elif not (paths["relay"] and paths["h2c"]):
            require(
                "無對照端" in row,
                f"Appendix C PID {pid} has no sender/receiver comparison but row claims one",
            )
        if paths["relay"] and paths["h2c"]:
            expected_relay = (
                "relay↔H2C 一致" if paths["relay"] & paths["h2c"] else "**relay↔H2C 差異**"
            )
            require(
                expected_relay in row,
                f"Appendix C PID {pid} relay/H2C label disagrees with its layouts",
            )
    p2p_row_1300 = appendix_p2p_rows[1300]
    p2p_row_6501 = appendix_p2p_rows[6501]
    readme_p2p_row = next(line for line in readme if line.startswith("| [附錄 C — P2P 總表]"))
    require(
        "exact=81" in appendix_p2p_text
        and "mismatch=1" in appendix_p2p_text
        and "no_counterpart=29" in appendix_p2p_text
        and "verified=49" in appendix_p2p_text
        and "mismatch=0" in appendix_p2p_text
        and "relay↔H2C 一致" in p2p_row_1300
        and "relay↔H2C 差異" not in p2p_row_1300
        and "send↔recv 差異" in p2p_row_6501
        and "推定／待驗證" in p2p_row_6501
        and "mismatch 1" in readme_p2p_row
        and "relay_verified 49" in readme_p2p_row
        and "不能把 sender 標成已證 dead code" in normalize_markdown_prose(p2p_chapter_text),
        "P2P appendices/README must show 1300 verified statically and 6501 unresolved",
    )
    print(
        "PASS P2P path counts: 111 IDs; 81 exact, 1 unresolved mismatch (6501), 29 no counterpart; "
        "49 relay/H2C matches, 0 mismatches; 1300 loop fix and 6501 uncertainty preserved"
    )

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
    require(
        len(handler_names) == len(set(handler_names)) == 113, "expected 113 unique on_<pid> methods"
    )
    require(len(static_handlers) == 112 and len(missing) == 302, "server handler coverage changed")
    require(
        extra == {32118} and 32118 not in static_pids,
        f"expected the separate 32118 transport-error handler, got {sorted(extra)}",
    )
    require(
        "sub_C6E650(32118,"
        in (ROOT / "FreeStyleU_DEVM.exe.c").read_text(encoding="utf-8", errors="replace"),
        "client-side C2S 32118 error-report send path not found",
    )

    s2c_pids = {int(key) for key in layout["s2c"] if key.isdigit()}
    s2c_6009 = layout["s2c"].get("6009", [])
    idcheck_6009 = [record for record in s2c_6009 if record.get("handler") == "006AE570"]
    idcheck_6009_reads = (
        {(read.get("off"), read.get("width")) for read in idcheck_6009[0].get("reads", [])}
        if len(idcheck_6009) == 1
        else set()
    )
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
    require(
        len(s2c_6009) == 3
        and len(idcheck_6009) == 1
        and idcheck_6009[0].get("min_len") == 33
        and idcheck_6009[0].get("len_checks") == []
        and idcheck_6009_reads == {(0, 15), (15, 16), (31, 2)},
        f"S2C 6009 IDCheck reader must bound only its three direct reads at 33B, got {idcheck_6009}",
    )
    require(
        len(channel_6009) == len(vslobby_6009) == 1
        and channel_6009[0].get("min_len") == vslobby_6009[0].get("min_len") == 240
        and "memcpy(v95, Src, 0xC9u)" in channel_6009_body
        and "memcpy(v91, Src, 0xC9u)" in channel_6009_body
        and "memcpy(v89, Src, 0xC9u)" in vslobby_6009_body
        and any(
            (read.get("off"), read.get("width")) == (39, 201)
            for read in vslobby_6009[0].get("reads", [])
        ),
        "S2C 6009 Channel and VSLobby readers must remain separate 240B custom-message variants",
    )
    require(
        len(c2s_6010) == 4
        and {record.get("fn") for record in c2s_6010}
        == {"00623930", "00623A30", "00631E60", "006320D0"}
        and all(record.get("len") == 21 for record in c2s_6010)
        and len(c2s_6008) == 2
        and all(record.get("len") == 4 for record in c2s_6008),
        "C2S 6010's four 21B senders and C2S 6008's separate 4B senders changed",
    )
    require(
        "鄰近候選，非回覆證據" in appendix_6009_header
        and appendix_6009_cells[1] == "`6010`（已確認 Channel enter flow）"
        and appendix_6009_cells[3] == "≥33"
        and "IDCheck `sub_6AE570`" in appendix_6009_cells[6]
        and "33B" in appendix_6009_cells[6]
        and "240B" in appendix_6009_cells[6]
        and "6008" not in appendix_6009_cells[1]
        and "S->C 6007" in appendix_6008_semantics
        and all(
            address in appendix_6010_semantics
            for address in ("00623930", "00623A30", "00631E60", "006320D0")
        )
        and "S2C 6009" in appendix_6010_semantics,
        "Appendix B must map 6009 to confirmed 6010, not adjacent 6008, and preserve per-layer bounds",
    )
    require(
        "C->S PID 對照" in appendix_b_text
        and "不是 request/reply 證據" in appendix_b_text
        and "只有語義註記另列直接 sender/handler 路徑時才標示已確認關聯" in appendix_b_text,
        "Appendix B's generated PID neighbor column must not imply request/reply semantics",
    )
    print(
        "PASS S2C 6009: IDCheck 33B read lower bound (no length check), separate Channel/VSLobby 240B readers; 6010 is the verified Channel path, not PID-neighbor 6008"
    )

    s2c_6883 = layout["s2c"].get("6883", [])
    require(
        len(s2c_6883) == 1
        and s2c_6883[0].get("min_len") == "5+v36*6"
        and any(
            (read.get("off"), read.get("width"), read.get("dst")) == (4, 1, "v36")
            for read in s2c_6883[0].get("reads", [])
        ),
        f"S2C 6883 dynamic payload bound must remain 5+v36*6, got {s2c_6883}",
    )
    appendix_6883 = next(line for line in appendix_b if line.startswith("| `6883` |"))
    require(
        "≥`5+v36*6`" in appendix_6883
        and "`min_len=5+v36*6`" in appendix_6883
        and "min_len=0" not in appendix_6883,
        "Appendix B must show the analyzed S2C 6883 dynamic read bound instead of zero",
    )
    s2c_6887 = layout["s2c"].get("6887", [])
    reads_6887 = (
        {
            (read.get("off"), read.get("width"), read.get("dst"))
            for read in s2c_6887[0].get("reads", [])
        }
        if len(s2c_6887) == 1
        else set()
    )
    require(
        len(s2c_6887) == 1
        and s2c_6887[0].get("min_len") == "2+v7*9"
        and {(0, 2, "v7"), (2, 4, "v5[0]"), (6, 1, "LOBYTE(v5[1])"), (7, 4, "v5[2]")} <= reads_6887,
        f"S2C 6887 must retain its u16 count and N×9B reader bound, got {s2c_6887}",
    )
    appendix_6887 = next(line for line in appendix_b if line.startswith("| `6887` |"))
    require(
        "≥`2+v7*9`" in appendix_6887
        and "reader 下界" in appendix_6887
        and "不能視為完整 wire 長度" in appendix_6887,
        "Appendix B must distinguish S2C 6887's dynamic reader bound from complete wire length",
    )
    for pid, ui_start, ui_range, handler in (
        ("6889", 5, "5–9", "sub_767B50"),
        ("6891", 15, "15–19", "sub_767E10"),
    ):
        records = layout["s2c"].get(pid, [])
        reads = (
            {
                (read.get("off"), read.get("width"), read.get("dst"))
                for read in records[0].get("reads", [])
            }
            if len(records) == 1
            else set()
        )
        row = next(line for line in appendix_b if line.startswith(f"| `{pid}` |"))
        require(
            len(records) == 1
            and records[0].get("min_len") == "2+v17*8"
            and {(0, 2, "v17"), (2, 4, "v15[0]"), (6, 4, "v15[2]")} <= reads,
            f"S2C {pid} must retain its u16 count and N×8B reader bound, got {records}",
        )
        require(
            "≥`2+v17*8`" in row
            and handler in row
            and f"index {ui_start} 為起始" in row
            and ui_range in row
            and "非完整 wire 長度" in row
            and "不推定服務端狀態語義或 count 上限" in row,
            f"Appendix B S2C {pid} must document its distinct UI destination and reader bound",
        )
    appendix_6887 = next(line for line in appendix_b if line.startswith("| `6887` |"))
    appendix_6889 = next(line for line in appendix_b if line.startswith("| `6889` |"))
    appendix_6891 = next(line for line in appendix_b if line.startswith("| `6891` |"))
    require(
        "ActionSlot/a<id>.png" in appendix_6887
        and "ActionSlot/as<id>.png" in appendix_6889
        and "ActionSlot/as<id>.png" in appendix_6891,
        "ActionSlot owned/equipment lists must retain their distinct client icon templates",
    )

    action_sender = BODIES[ADDR2IDX["00769B10"]]
    require(
        re.search(r"v9\[0\]\s*=\s*a3;\s*v9\[1\]\s*=\s*a4;\s*v10\s*=\s*v8;", action_sender)
        and "if ( a3 == 1 )" in action_sender
        and "v11 = ++v14;" in action_sender
        and "v7 = &v11;" in action_sender
        and "v7 = &v12;" in action_sender
        and "sub_C6E600(6892, v7 - v9, v9)" in action_sender
        and "v14 = a2 - 5;" in action_sender
        and "if ( *i == -1 )" in action_sender,
        "sub_769B10 6892 sender fields/selector-1 extension must match the analyzed source",
    )
    action_event = BODIES[ADDR2IDX["00763EA0"]]
    require(
        "sub_769B10(v52, NumBorrowedCores, v52[7414], 1)" in action_event
        and "sub_769B10(v52, v99, v98, 0)" in action_event
        and "v98 = 1;" in action_event
        and "v98 = 2;" in action_event,
        "MySkillShop equip/remove buttons must retain their 6892 sender callsites",
    )
    appendix_6892 = next(line for line in appendix_a if line.startswith("| `6892` |"))
    require(
        all(
            term in appendix_6892
            for term in (
                "selector a3/u8@0",
                "a4/u8@1",
                "action id i32@2=v8",
                "selector==1",
                "v14=a2-5",
                "6B",
                "7B",
            )
        ),
        "Appendix A C2S 6892 must describe the verified sender field/length mapping",
    )
    icon_owned_body = BODIES[ADDR2IDX["00768000"]]
    icon_equipment_body = BODIES[ADDR2IDX["00769080"]]
    require(
        '"a%d.png"' in icon_owned_body and '"as%d.png"' in icon_equipment_body,
        "ActionSlot inventory/equipment icon templates must remain distinct in their client helpers",
    )
    formula_count = 0
    for pid_s, records in layout["s2c"].items():
        formulas = sorted(
            {
                record.get("min_len")
                for record in records
                if isinstance(record.get("min_len"), str) and record.get("min_len")
            }
        )
        if not formulas:
            continue
        row = next((line for line in appendix_b if line.startswith(f"| `{pid_s}` |")), None)
        escaped = [formula.replace("|", "\\\\|") for formula in formulas]
        require(
            row is not None and all(f"≥`{formula}`" in row for formula in escaped),
            f"Appendix B omits one or more symbolic S2C bounds for PID {pid_s}: {formulas}",
        )
        formula_count += len(formulas)
    print(
        f"PASS S2C symbolic bounds: PID 6883 = 5+v36*6, PID 6887 = 2+v7*9, PIDs 6889/6891 = 2+v17*8; all {formula_count} formulas appear in Appendix B"
    )
    observer_9005 = inventory["tcp_s2c"].get("9005", [])
    repeated_b35720 = [
        record
        for record in observer_9005
        if record.get("handler") == "00B35720" and record.get("stmt") == "sub_B35720()"
    ]
    observer_body = BODIES[ADDR2IDX["00B0B290"]]
    observer_case = re.search(
        r"case\s+0x232D[uU]?\s*:(.*?)(?=case\s+0x232E[uU]?\s*:)", observer_body, re.S
    )
    require(
        len(repeated_b35720) == 3
        and observer_case is not None
        and len(re.findall(r"\bsub_B35720\s*\(", observer_case.group(1))) == 3,
        "PID 9005 must preserve the three sub_B35720 callsites inside the single 0x232D case",
    )
    print(
        "PASS S2C 9005: three sub_B35720 entries are distinct timing/backoff callsites in one 0x232D case"
    )
    layer_bindings = inventory["tcp_s2c"]
    base_routes = inventory.get("tcp_s2c_base", {})
    base_ids = {int(key) for key in base_routes if key.isdigit()}
    source_base, _ = extract_dispatcher(BODIES[ADDR2IDX["005EB290"]])
    source_base_ids = {key for key in source_base if isinstance(key, int)}
    layer_family_owners = {
        match.group(1)
        for fn in FUNCS
        if (
            match := re.search(
                r"virtual method of ([A-Za-z_][A-Za-z0-9_]*) \(\1: CInterfaceLayer(?:,|\))",
                fn["sig"],
            )
        )
        and match.group(1) != "CInterfaceLayer"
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
    source_interface_factory_slots = (
        [
            slot
            for slot, target in enumerate(source_interface_factory_vtable.get("entries", []))
            if int(target, 16) == int(source_interface_factory_addr, 16)
        ]
        if source_interface_factory_vtable
        else []
    )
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
        for constructor_owner in set(
            re.findall(
                r"(CInterfaceLayer_[A-Za-z0-9_]+)::possible_ctor_or_dtor(?:_\d+)?",
                case_match.group(2),
            )
        ):
            source_interface_factory_case_selectors[constructor_owner].append(selector)
    base_xref_indices = xrefs["callers"].get(str(ADDR2IDX["005EB290"]), [])
    require(
        len(base_xref_indices) == len(set(base_xref_indices)),
        "duplicate direct xref caller indices for sub_5EB290",
    )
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
                reasons.append(
                    "xref caller has no matching direct call expression in decompiled body"
                )
            if not owners:
                reasons.append("caller is not a primary CInterfaceLayer_* vtable slot[43] target")
            unmapped_base_direct_xrefs.append(
                {
                    "dispatcher": caller_addr,
                    "reason": "; ".join(reasons),
                }
            )
            continue
        first_control = re.search(r"\b(?:if|switch|for|while)\s*\(", body)
        local_dispatch, _ = extract_dispatcher(body)
        for owner in owners:
            source_base_callers.append(
                {
                    "owner": owner,
                    "dispatcher": caller_addr,
                    "vtable_slot": 43,
                    "base_call_before_first_control_flow": first_control is None
                    or call.start() < first_control.start(),
                    "local_dispatch_pid_count": sum(isinstance(pid, int) for pid in local_dispatch),
                }
            )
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
            body_without_comments[body_start + 1 : body_end].strip()
            if body_start >= 0 and body_end > body_start
            else ""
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
        method_owners = list(
            dict.fromkeys(
                re.findall(r"virtual method of ([A-Za-z_][A-Za-z0-9_]*)\s*\(", target_signature)
            )
        )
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
                            if owner_vtable and slot < len(owner_vtable["entries"])
                            else None
                        )
                        candidate_addr = (
                            f"{candidate_target:08X}" if candidate_target is not None else None
                        )
                        candidate_idx = ADDR2IDX.get(candidate_addr) if candidate_addr else None
                        candidate_signature = (
                            FUNCS[candidate_idx]["sig"] if candidate_idx is not None else ""
                        )
                        candidate_method_owners = list(
                            dict.fromkeys(
                                re.findall(
                                    r"virtual method of ([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                                    candidate_signature,
                                )
                            )
                        )
                        owner_factory_selectors = sorted(
                            set(source_interface_factory_case_selectors.get(owner, []))
                        )
                        owner_factory_selector = (
                            owner_factory_selectors[0]
                            if len(owner_factory_selectors) == 1
                            else None
                        )
                        owner_primary_dispatcher = int(owner_vtable["entries"][43], 16)
                        primary_rtti_dispatcher_match_owners = []
                        primary_rtti_slot_target_match_owners = []
                        primary_rtti_route_pair_match_owners = []
                        for primary_owner, primary_vtable in source_primary_rtti_vtables:
                            entries = primary_vtable.get("entries", [])
                            if (
                                len(entries) > 43
                                and int(entries[43], 16) == owner_primary_dispatcher
                            ):
                                primary_rtti_dispatcher_match_owners.append(primary_owner)
                            if (
                                candidate_target is not None
                                and len(entries) > slot
                                and int(entries[slot], 16) == candidate_target
                            ):
                                primary_rtti_slot_target_match_owners.append(primary_owner)
                            if (
                                candidate_target is not None
                                and len(entries) > max(43, slot)
                                and int(entries[43], 16) == owner_primary_dispatcher
                                and int(entries[slot], 16) == candidate_target
                            ):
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
                            "primary_rtti_route_pair_match_count": len(
                                primary_rtti_route_pair_match_owners
                            ),
                            **receiver_binding,
                            "primary_rtti_vtable_target": candidate_addr,
                            "primary_rtti_vtable_target_body_status": (
                                "decompiled" if candidate_idx is not None else "not_found"
                            ),
                            "primary_rtti_vtable_target_pyclassinformer_method_owners": candidate_method_owners,
                            "primary_rtti_vtable_target_direct_call_graph_min_edges_to_base": (
                                source_call_graph_depth.get(candidate_idx)
                                if candidate_idx is not None
                                else None
                            ),
                            "target_resolution": (
                                "owner_primary_rtti_candidate_known; runtime class/override not proven"
                                if candidate_target
                                else "owner_primary_rtti_candidate_unavailable"
                            ),
                        }
                        if route not in runtime_vtable_dispatches:
                            runtime_vtable_dispatches.append(route)
                            source_slot43_runtime_vtable_dispatches.append(
                                {
                                    "owner": owner,
                                    "dispatcher": dispatcher,
                                    **route,
                                }
                            )
            runtime_vtable_dispatches.sort(key=lambda item: (item["pid"], item["slot"]))
            source_slot43_entries.append(
                {
                    "owner": owner,
                    "dispatcher": dispatcher,
                    "base_direct_xref_evidence": (
                        "confirmed" if dispatcher in confirmed_base_call_addrs else "not_found"
                    ),
                    "base_call_graph_min_direct_xref_edges": source_call_graph_depth.get(
                        target_idx
                    ),
                    "slot43_target_body_status": "decompiled"
                    if target_idx is not None
                    else "not_found",
                    "slot43_body_classification": body_classification,
                    "slot43_target_vtable_owners": owners,
                    "slot43_target_pyclassinformer_method_owners": method_owners,
                    "slot43_local_dispatch_pid_count": local_pid_count,
                    "slot43_runtime_vtable_dispatches": runtime_vtable_dispatches,
                }
            )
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
        "target_entry_body_classification_counts": dict(
            sorted(source_slot43_entry_classifications.items())
        ),
        "unique_target_body_classification_counts": dict(
            sorted(source_slot43_unique_classifications.items())
        ),
        "runtime_vtable_dispatch_function_count": len(
            {item["dispatcher"] for item in source_slot43_runtime_vtable_dispatches}
        ),
        "runtime_vtable_dispatch_route_count": len(source_slot43_runtime_vtable_dispatches),
        "runtime_vtable_slots": sorted(
            {item["slot"] for item in source_slot43_runtime_vtable_dispatches}
        ),
        "runtime_vtable_primary_rtti_candidate_count": sum(
            item["primary_rtti_vtable_target"] is not None
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_primary_rtti_candidate_body_count": sum(
            item["primary_rtti_vtable_target_body_status"] == "decompiled"
            for item in source_slot43_runtime_vtable_dispatches
        ),
        "runtime_vtable_primary_rtti_unique_candidate_count": len(
            {
                item["primary_rtti_vtable_target"]
                for item in source_slot43_runtime_vtable_dispatches
                if item["primary_rtti_vtable_target"] is not None
            }
        ),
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
        "runtime_vtable_owner_factory_case_owner_count": len(
            {
                item["owner"]
                for item in source_slot43_runtime_vtable_dispatches
                if item["owner_factory_case_selector"] is not None
            }
        ),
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
        "transitive_only_entry_count": sum(depth > 1 for depth in source_slot43_call_graph_depths),
        "max_shortest_path_edges": max(source_slot43_call_graph_depths, default=0),
        "indirect_or_vtable_edges_included": False,
    }
    source_base_slot43_scope = {
        "rtti_vtable_offset": 0,
        "owner_prefix": "CInterfaceLayer_",
        "pyclassinformer_direct_base_additions": sorted(
            {
                owner
                for owners in slot43_owners.values()
                for owner in owners
                if not owner.startswith("CInterfaceLayer_")
            }
        ),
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
    require(
        len(base_xref_indices) == len(source_base_callers) == 25
        and all(caller["base_call_before_first_control_flow"] for caller in source_base_callers)
        and sum(caller["local_dispatch_pid_count"] == 0 for caller in source_base_callers) == 3,
        f"unexpected RTTI-backed direct base callers: {source_base_callers}",
    )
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
    require(
        len(source_slot43_entries) == 112
        and source_base_slot43_scope["pyclassinformer_direct_base_additions"]
        == ["CInterfacePopupSelect"]
        and popup_select_entry is not None
        and all(
            popup_select_entry.get(key) == value
            for key, value in {
                "dispatcher": "00890DC0",
                "base_direct_xref_evidence": "not_found",
                "base_call_graph_min_direct_xref_edges": None,
                "slot43_target_body_status": "decompiled",
                "slot43_body_classification": "empty_body",
                "slot43_local_dispatch_pid_count": 0,
            }.items()
        )
        and not re.search(r"\bsub_5EB290\s*\(", popup_select_body)
        and source_base_slot43_scope["confirmed_direct_caller_class_count"] == 25
        and source_base_slot43_scope["not_confirmed_by_direct_xref_class_count"] == 87
        and slot43_target_analysis["target_entry_count"] == 112
        and slot43_target_analysis["unique_target_function_count"] == 107
        and slot43_target_analysis["shared_target_function_count"] == 4
        and slot43_target_analysis["shared_target_extra_class_entry_count"] == 5
        and slot43_target_analysis["decompiled_target_body_count"] == 107
        and slot43_target_analysis["unavailable_target_body_count"] == 0
        and slot43_target_analysis["target_entry_body_classification_counts"]
        == expected_slot43_entry_classifications
        and slot43_target_analysis["unique_target_body_classification_counts"]
        == expected_slot43_unique_classifications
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
        and slot43_target_analysis["runtime_vtable_candidate_direct_call_graph_reaches_base_count"]
        == 0
        and slot43_target_analysis["runtime_vtable_target_resolution"]
        == "owner primary RTTI candidates recorded; runtime class/override and downstream indirect calls remain unresolved"
        and all(
            entry["slot43_target_body_status"] == "decompiled"
            and entry["owner"] in entry["slot43_target_vtable_owners"]
            and entry["owner"] in entry["slot43_target_pyclassinformer_method_owners"]
            and entry["slot43_target_vtable_owners"]
            == entry["slot43_target_pyclassinformer_method_owners"]
            for entry in source_slot43_entries
        )
        and all(
            (entry["slot43_body_classification"] == "direct_base_call")
            == (entry["base_direct_xref_evidence"] == "confirmed")
            for entry in source_slot43_entries
        )
        and all(
            route["target_resolution"]
            == "owner_primary_rtti_candidate_known; runtime class/override not proven"
            and route["owner_factory_method"] == "0059B7B0"
            and route["owner_factory_vtable_slot"] == 7
            and route["owner_factory_case_selector"]
            == next(
                item["selector"]
                for item in expected_factory_cases
                if item["owner"] == route["owner"]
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
            and route["primary_rtti_candidate_receiver_binding_status"]
            == "vptr lookup and explicit receiver argument both use this"
            and route["owner"] in route["primary_rtti_vtable_target_pyclassinformer_method_owners"]
            and route["primary_rtti_vtable_target_direct_call_graph_min_edges_to_base"] is None
            for route in slot43_target_analysis["runtime_vtable_dispatches"]
        )
        and source_base_call_graph["slot43_entry_count"] == 112
        and source_base_call_graph["reachable_slot43_entry_count"] == 25
        and source_base_call_graph["immediate_direct_caller_entry_count"] == 25
        and source_base_call_graph["transitive_only_entry_count"] == 0
        and source_base_call_graph["max_shortest_path_edges"] == 1
        and source_base_call_graph["edge_scope"]
        == "transitive closure of xrefs.json direct-call edges only"
        and source_base_call_graph["indirect_or_vtable_edges_included"] is False
        and all(
            entry["base_direct_xref_evidence"] == "confirmed"
            and entry["base_call_graph_min_direct_xref_edges"] == 1
            for entry in source_slot43_entries
            if entry["base_call_graph_min_direct_xref_edges"] is not None
        )
        and not unmapped_base_direct_xrefs,
        f"unexpected primary RTTI slot[43] target/base-call coverage: {source_base_slot43_scope}; "
        f"direct-call graph: {source_base_call_graph}",
    )
    forwarder_body = BODIES[ADDR2IDX["005EB9C0"]]
    gate_body = BODIES[ADDR2IDX["005F7F20"]]
    fallback_body = BODIES[ADDR2IDX["008A9360"]]
    gate_pattern = re.compile(r"if\s*\(\s*sub_5F7F20\(\(unsigned __int8 \*\)v8\)\s*!=\s*0\s*\)")
    special_pattern = re.compile(r"else if\s*\(\s*a2\s*==\s*8370\s*\)")
    slot_call_pattern = re.compile(r"\*\(_DWORD \*\)v8\s*\+\s*172\)\)\(v8,\s*a2,\s*a3,\s*a4\)")
    fallback_pattern = re.compile(r"sub_8A9360\(\(unsigned __int8 \*\)v8,\s*a2,\s*a3,\s*a4\)")
    gate_match = gate_pattern.search(forwarder_body)
    special_match = special_pattern.search(forwarder_body)
    slot_matches = list(slot_call_pattern.finditer(forwarder_body))
    fallback_match = fallback_pattern.search(forwarder_body)
    gate_field_match = re.search(r"return\s+\*\(this\s*\+\s*148\)\s*;", gate_body)
    source_forwarder_pids = {
        pid
        for pid, actions in source_base.items()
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
            for pid, actions in source_fallback_dispatch.items()
            if isinstance(pid, int)
            for action in actions
            for call in action["calls"]
            if call.startswith("vtable[")
        ],
        key=lambda item: (item["pid"], item["slot"]),
    )
    require(
        gate_match
        and special_match
        and len(slot_matches) == 2
        and fallback_match
        and gate_field_match
        and fallback_global_gate_match
        and gate_match.start()
        < slot_matches[0].start()
        < special_match.start()
        < slot_matches[1].start()
        < fallback_match.start()
        and 8370 in source_forwarder_pids
        and len(source_fallback_pid_cases) == 11
        and set(source_fallback_pid_cases) <= source_forwarder_pids
        and source_fallback_vtable_dispatches == [{"pid": 8372, "slot": 57, "byte_offset": 228}],
        "sub_5EB9C0 conditional handoff or sub_8A9360 gated fallback structure changed",
    )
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
    require(
        inventory.get("tcp_s2c_base_forwarder_meta") == source_base_forwarder_meta,
        "inventory sub_5EB9C0 runtime handoff metadata differs from decompiled source",
    )
    require(
        inventory.get("tcp_s2c_base_callers") == source_base_callers,
        "inventory direct base callers do not match decompiled xrefs and RTTI slot[43]",
    )
    require(
        inventory.get("tcp_s2c_base_slot43_scope") == source_base_slot43_scope,
        "inventory RTTI slot[43] scope does not match xref caller evidence",
    )
    require(
        inventory.get("tcp_s2c_base_call_graph") == source_base_call_graph,
        "inventory direct-call xref closure does not match source graph traversal",
    )
    require(
        len(layer_bindings) == 501, f"expected 501 layer/global S2C PIDs, got {len(layer_bindings)}"
    )
    require(
        sum(len(bindings) for bindings in layer_bindings.values()) == 1242,
        "layer/global S2C binding count changed",
    )
    require(
        base_ids == source_base_ids and len(base_ids) == 69,
        f"base dispatcher inventory does not match source: {sorted(base_ids ^ source_base_ids)}",
    )
    base_actions = sum(len(actions) for actions in base_routes.values())
    require(base_actions == 70, f"expected 70 base dispatch action records, got {base_actions}")
    base_overlap = base_ids & s2c_pids
    base_only = base_ids - s2c_pids
    union_ids = base_ids | s2c_pids
    base_meta = inventory.get("tcp_s2c_base_meta", {})
    require(
        (len(base_overlap), len(base_only), len(union_ids)) == (47, 22, 523),
        "base/layer S2C overlap, base-only, or union PID counts changed",
    )
    require(
        base_meta.get("pid_count") == 69
        and base_meta.get("action_count") == 70
        and base_meta.get("forwarder_pid_count") == 31
        and base_meta.get("named_or_virtual_pid_count") == 38
        and base_meta.get("layer_overlap_pid_count") == 47
        and base_meta.get("base_only_pid_count") == 22
        and base_meta.get("union_pid_count") == 523,
        f"base dispatcher metadata mismatch: {base_meta}",
    )
    require(
        set(base_meta.get("base_only_pids", [])) == base_only,
        "base-only PID metadata list differs from the independent scopes",
    )
    reported_forwarder_pids = {
        int(pid)
        for pid, actions in base_routes.items()
        if any(
            call.get("handler") == "005EB9C0"
            for route in actions
            for call in route.get("calls", [])
        )
    }
    require(
        source_forwarder_pids == reported_forwarder_pids
        and len(source_forwarder_pids) == 31
        and 8370 in source_forwarder_pids,
        "base forwarder PID set does not match the source/helper special case",
    )
    require(
        all(
            route.get("owner") == "CInterfaceLayer_base"
            and route.get("dispatcher") == "005EB290"
            and route.get("scope") == "base-only; not a per-layer binding"
            for actions in base_routes.values()
            for route in actions
        ),
        "a base route lost its isolated owner/scope marker",
    )
    require(
        all(
            call.get("handler") is None and call.get("base_vtable_handler")
            for actions in base_routes.values()
            for route in actions
            for call in route.get("calls", [])
            if str(call.get("via", "")).startswith("vtable[")
        ),
        "runtime virtual targets must not be flattened to the CInterfaceLayer default slot",
    )
    require(
        set(layout.get("s2c_base", {})) == {str(pid) for pid in base_ids}
        and layout.get("s2c_base_meta") == base_meta
        and layout.get("s2c_base_callers") == source_base_callers
        and layout.get("s2c_base_slot43_scope") == source_base_slot43_scope
        and layout.get("s2c_base_call_graph") == source_base_call_graph
        and layout.get("s2c_base_forwarder_meta") == source_base_forwarder_meta,
        "TCP layout report omitted or changed the independent base dispatcher/caller scope",
    )

    base_heading = next(
        i
        for i, line in enumerate(appendix_b)
        if line.startswith("## Base routine 補充分派：`CInterfaceLayer::sub_5EB290`")
    )
    base_note = "\n".join(appendix_b[base_heading:])
    require(
        "不代表每個 layer 都會呼叫" in base_note,
        "Appendix B must explicitly avoid implying base dispatch is called by every layer",
    )
    require(
        "runtime handoff 有條件" in base_note
        and "vtable[43]" in base_note
        and "8370" in base_note
        and "008A9360" in base_note
        and "00603770()+4" in base_note
        and "11 個 PID case" in base_note
        and "8372" in base_note
        and "vtable[57] (+228)" in base_note
        and "runtime class／最終 reader 仍未解析" in base_note,
        "Appendix B must preserve conditional forwarding, the gated fallback, and unresolved runtime targets",
    )
    require(
        f"共掃描 **{len(source_slot43_entries)} 個 primary RTTI slot[43] entries**" in base_note
        and "CInterfacePopupSelect" in base_note
        and f"另 **{source_base_slot43_scope['not_confirmed_by_direct_xref_class_count']} 個**未由 direct xref 證實"
        in base_note
        and f"direct-call xref closure 到達 **{source_base_call_graph['reachable_slot43_entry_count']}/{source_base_call_graph['slot43_entry_count']}**"
        in base_note
        and f"transitive-only 為 **{source_base_call_graph['transitive_only_entry_count']}**"
        in base_note
        and "vtable／function-pointer edges 不在圖內" in base_note
        and "`s2c_base_slot43_scope`" in base_note,
        "Appendix B must separate direct-xref-confirmed classes from the unconfirmed slot[43] scope",
    )
    runtime_route_heading = next(
        i
        for i, line in enumerate(appendix_b[base_heading:], base_heading)
        if line.startswith("### Slot[43] target bodies 的 runtime vtable routes")
    )
    doc_runtime_routes: list[tuple] = []
    for line in appendix_b[runtime_route_heading + 1 :]:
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
        require(
            factory_case_match is not None
            and pid_match is not None
            and slot_match is not None
            and offset_match is not None
            and candidate_match is not None
            and pair_match is not None
            and cells[6] == "vptr base: this; call arg: this"
            and cells[8] == "decompiled",
            f"malformed Appendix B owner-vtable candidate row: {line}",
        )
        doc_runtime_routes.append(
            (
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
            )
        )
    expected_doc_runtime_routes = [
        (
            route["owner"],
            route["owner_factory_case_selector"],
            route["dispatcher"],
            route["pid"],
            route["slot"],
            route["byte_offset"],
            route["primary_rtti_vtable_target"],
            route["primary_rtti_vtable_target_body_status"],
            ", ".join(route["primary_rtti_vtable_target_pyclassinformer_method_owners"]) or "—",
            route["primary_rtti_vtable_target_direct_call_graph_min_edges_to_base"],
            route["primary_rtti_route_pair_match_count"],
            route["primary_rtti_route_pair_match_owners"],
            route["target_resolution"],
        )
        for route in slot43_target_analysis["runtime_vtable_dispatches"]
    ]
    require(
        doc_runtime_routes == expected_doc_runtime_routes and len(doc_runtime_routes) == 20,
        "Appendix B factory-selector/owner-primary-RTTI route table differs from source evidence",
    )
    caller_table_heading = next(
        i
        for i, line in enumerate(appendix_b[base_heading:], base_heading)
        if line.startswith("| 已確認直接呼叫 base 的 derived layer |")
    )
    doc_callers: list[tuple[str, str, int, str]] = []
    for line in appendix_b[caller_table_heading + 1 :]:
        if not line.startswith("|"):
            if doc_callers:
                break
            continue
        cells = markdown_cells(line)
        if len(cells) != 4 or not cells[0].startswith("`CInterfaceLayer_"):
            if doc_callers:
                break
            continue
        doc_callers.append(
            (
                cells[0].strip("`"),
                cells[1].strip("`").removeprefix("0x").upper(),
                int(cells[2]),
                cells[3],
            )
        )
    expected_doc_callers = [
        (
            caller["owner"],
            caller["dispatcher"],
            caller["local_dispatch_pid_count"],
            "entry（第一個控制流程前）",
        )
        for caller in source_base_callers
    ]
    require(
        doc_callers == expected_doc_callers,
        "Appendix B confirmed base-caller table differs from xref/RTTI slot[43] evidence",
    )
    require(
        f"已確認的 **{len(source_base_callers)} 個 slot[43] target functions**" in base_note
        and f"{slot43_target_analysis['unique_target_function_count']} 個 slot[43] target functions 均有反編譯本文"
        in base_note
        and f"{slot43_target_analysis['shared_target_function_count']} 個 target addresses 被多個 RTTI vtable 共用"
        in base_note
        and f"{slot43_target_analysis['shared_target_extra_class_entry_count']} 個額外 class entries，不是獨立 target functions"
        in base_note
        and f"{slot43_target_analysis['target_entry_body_classification_counts']['empty_body']} 個本文僅 `;`"
        in base_note
        and f"{slot43_target_analysis['unique_target_body_classification_counts']['empty_body']} 個 unique target"
        in base_note
        and f"{slot43_target_analysis['target_entry_body_classification_counts']['local_pid_dispatch_without_direct_base_call']} 個有本地 PID cases 但無 direct base call"
        in base_note
        and f"{slot43_target_analysis['target_entry_body_classification_counts']['returns_first_argument']} 個僅回傳第一個參數"
        in base_note
        and f"{slot43_target_analysis['runtime_vtable_dispatch_function_count']} 個 target body 有 {slot43_target_analysis['runtime_vtable_dispatch_route_count']} 個 PID-specific runtime vtable routes"
        in base_note
        and f"{slot43_target_analysis['runtime_vtable_receiver_binding_verified_count']} 筆反編譯 call expression 均以 handler `this` 讀取 vptr 並作為 receiver"
        in base_note
        and f"{slot43_target_analysis['runtime_vtable_primary_rtti_candidate_count']} 筆可由各 owner 的 primary RTTI vtable 對照到 {slot43_target_analysis['runtime_vtable_primary_rtti_unique_candidate_count']} 個 unique slot candidate"
        in base_note
        and f"{slot43_target_analysis['runtime_vtable_primary_rtti_candidate_body_count']} 筆有反編譯本文"
        in base_note
        and f"{slot43_target_analysis['runtime_vtable_owner_factory_case_route_count']}/{slot43_target_analysis['runtime_vtable_dispatch_route_count']} 筆 route 可對上 `CGameFactoryImp::sub_59B7B0` vtable[7]"
        in base_note
        and f"{slot43_target_analysis['runtime_vtable_primary_rtti_route_pair_unique_count']}/{slot43_target_analysis['runtime_vtable_dispatch_route_count']} 個 (slot[43] dispatcher, inner slot target) pair"
        in base_note
        and "不連結 factory selector 呼叫值" in base_note
        and "class-specific 靜態候選" in base_note
        and "不證明執行時 receiver 的動態型別/override" in base_note,
        "Appendix B omits source-derived slot[43] body classifications/runtime routes",
    )
    packet_families_text = normalize_markdown_prose("\n".join(packet_families))
    readme_text = normalize_markdown_prose("\n".join(readme))
    require(
        "72 個 layer/global S->C PID 分類" in packet_families_text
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
        "README/Chapter 04 must reflect the same slot[43] body and runtime-dispatch audit",
    )
    doc_base_ids: list[int] = []
    doc_base_actions = 0
    for line in appendix_b[base_heading + 1 :]:
        if line.startswith("## "):
            break
        if not line.startswith("|"):
            continue
        cells = markdown_cells(line)
        if len(cells) != 4 or not re.fullmatch(r"`\d+`", cells[0]):
            continue
        doc_base_ids.append(int(cells[0].strip("`")))
        doc_base_actions += len(re.findall(r"(?:^|<br>)A\d+:", cells[1]))
    require(
        len(doc_base_ids) == len(set(doc_base_ids)) == 69 and set(doc_base_ids) == base_ids,
        "Appendix B base section must list exactly the 69 source base-dispatch PIDs",
    )
    require(
        doc_base_actions == 70, f"Appendix B lists {doc_base_actions} base actions, expected 70"
    )
    require(
        "聯集 **523** 個不同 PID" in base_note,
        "Appendix B base section is missing its scoped union statistic",
    )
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
    require(
        (
            len(c2s_plus_one_layer),
            len(c2s_minus_one_layer),
            len(c2s_plus_one_union),
            len(c2s_minus_one_union),
        )
        == (323, 238, 330, 245),
        "adjacent-PID counts changed for layer/global versus base-inclusive numeric scopes",
    )
    require(
        "323 個可找到 `S2C = C2S + 1`" in packet_families_text
        and "238 個可找到 `S2C = C2S - 1`" in packet_families_text
        and "分別為 330／245" in packet_families_text
        and "PID 相鄰僅是機械線索，不等於 request/reply 配對" in packet_families_text,
        "Chapter 04 adjacent-PID counts or scope are stale",
    )

    with_neighbor = {pid for pid in missing if pid + 1 in s2c_pids or pid + 2 in s2c_pids}
    without_neighbor = missing - with_neighbor
    require(
        (len(with_neighbor), len(without_neighbor)) == (258, 44),
        "nearby layer/global S2C count changed",
    )
    audit_prose = normalize_markdown_prose("\n".join(audit))
    require(
        "501 個 layer/global S2C PID 表" in audit_prose
        and "base routine 不納入" in audit_prose
        and "501 個 layer/global `s2c` PID 表" in audit_prose,
        "Chapter 08 must scope the 258/44 mechanical neighbors to layer/global handlers, not the base routine",
    )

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
        require(
            tuple(neighbor_counts) == actual_neighbors,
            f"Table A neighbor tally disagrees with layer/global S2C keys in {row_title}: "
            f"declared {tuple(neighbor_counts)}, actual {actual_neighbors}",
        )
        require(row_title not in table_a_rows, f"duplicate Table A category row: {row_title}")
        table_a_rows[row_title] = row_ids
        table_a_ids.extend(ids)
        table_a_counts[group] += len(ids)
        table_a_subtotals[group] += declared
        table_a_neighbors[0] += neighbor_counts[0]
        table_a_neighbors[1] += neighbor_counts[1]

    require(
        len(table_a_ids) == len(set(table_a_ids)) == 302,
        "Table A contains duplicate or missing IDs",
    )
    require(
        set(table_a_ids) == missing,
        "Table A PID list does not equal current static C2S minus handlers",
    )
    require(
        table_a_counts == {"主流程": 56, "周邊": 246},
        f"Table A group counts changed: {table_a_counts}",
    )
    require(
        table_a_subtotals == table_a_counts,
        "Table A declared subtotals disagree with its PID lists",
    )
    require(
        table_a_neighbors == [258, 44], f"Table A neighbor counts disagree: {table_a_neighbors}"
    )
    check_main_missing_pid_domains(table_a_rows, layout, xrefs)
    check_m19_cross_document_evidence(table_a_rows, audit, open_register)
    m18_rows = [ids for title, ids in table_a_rows.items() if title.startswith("M-18 角色管理")]
    club_rename_rows = [
        ids for title, ids in table_a_rows.items() if title.startswith("M-10 球團改名 UI")
    ]
    global_shout_rows = [
        ids for title, ids in table_a_rows.items() if title.startswith("Global 全頻／全服喇叭")
    ]
    require(
        m18_rows == [{5201, 8040, 8102, 8104, 8305, 8314, 8317, 8353, 8504, 10010}],
        f"M-18 must retain only its ten role-management PIDs: {m18_rows}",
    )
    require(
        club_rename_rows == [{10012, 10014}],
        f"M-10 club-rename row must contain 10012/10014: {club_rename_rows}",
    )
    require(
        global_shout_rows == [{10021}],
        f"Global broadcast row must contain 10021: {global_shout_rows}",
    )

    c2s_10010 = layout["c2s"].get("10010", [])
    require(
        len(c2s_10010) == 2
        and sorted(record.get("len") for record in c2s_10010) == [0, 17]
        and {record.get("fn") for record in c2s_10010} == {"006AD7E0", "007C4670"},
        "PID 10010 must retain its distinct IDCheck 0B and PopupRenameConfirm 17B client send sites",
    )
    s2c_10011 = layout["s2c"].get("10011", [])
    require(
        len(s2c_10011) == 1
        and s2c_10011[0].get("owner") == "CInterfaceLayer_IDCheck"
        and s2c_10011[0].get("dispatcher") == "006AD9F0"
        and s2c_10011[0].get("handler") == "006AF440"
        and s2c_10011[0].get("min_len") == 19,
        "PID 10011 must remain registered to the IDCheck 006AF440 reader with a 19B lower bound",
    )
    idcheck_dispatch_body = BODIES[ADDR2IDX["006AD9F0"]]
    idcheck_reader_body = BODIES[ADDR2IDX["006AF440"]]
    popup_rename_callback = BODIES[ADDR2IDX["007C2830"]]
    factory_body = BODIES[ADDR2IDX["0059B7B0"]]
    popup_rename_vtable = next(
        (
            item
            for item in vtables
            if item.get("offset") == 0 and item.get("rtti") == ".?AVCInterfaceLayer_PopupRename@@"
        ),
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
    require(
        "case 0x271Bu:" in idcheck_dispatch_body
        and "sub_6AF440" in idcheck_dispatch_body
        and "v23 == 1" in idcheck_reader_body
        and "(v5, 40)" in idcheck_reader_body
        and "(v16, 0, &v11" in idcheck_reader_body
        and "case 40:" in factory_body
        and "CInterfaceLayer_PopupRename::possible_ctor_or_dtor" in factory_body
        and "case 41:" in factory_body
        and "CInterfaceLayer_PopupRenameConfirm::possible_ctor_or_dtor" in factory_body
        and popup_rename_vtable is not None
        and popup_rename_vtable["entries"][40].lower() == "0x7c2830"
        and "case 2:" in popup_rename_callback
        and "a3 + 5" in popup_rename_callback
        and "a3 + 22" in popup_rename_callback,
        "PID 10011 reader→factory selector 40→PopupRename vtable[40] callback route changed",
    )
    require(
        '"ui_popup_rename_club.bml"' in rename_layer_init
        and "case 2:" in rename_layer_event
        and "a3 + 5" in rename_layer_event
        and "a3 + 22" in rename_layer_event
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
        "PopupRename mode-2 club-name UI, confirm and cancel sender branches changed",
    )
    require(
        "+ 5764" in clublist_update
        and "+ 5715" in clublist_update
        and "*(_BYTE *)(result + 5764) = 0" in clublist_update
        and '"button_club_joincancel"' in clublist_state_ui
        and '"button_club_join"' in clublist_state_ui
        and '"button_club_quit"' in clublist_state_ui
        and '"button_myclub"' in clublist_state_ui
        and "a2 == 1" in clublist_state_ui
        and "a2 <= 1u" in clublist_state_ui
        and "a2 == 9" in clublist_state_ui
        and "+ 5715" in status_zero_route
        and "!= 0" in status_zero_route
        and "+ 5764" in status_zero_route
        and "> 1u" in status_zero_route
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
        "PID 10011 status-0 ClubList/MyClub/Background selector route changed",
    )
    row_10011 = next((line for line in appendix_b if line.startswith("| `10011` |")), "")
    row_10011_cells = markdown_cells(row_10011) if row_10011 else []
    require(
        len(row_10011_cells) == 8
        and "僅客戶端 UI 路由對照" in row_10011_cells[1]
        and "不證 10010 的 server request/reply" in row_10011_cells[6]
        and "command type 1/5 的執行語義未解析" in row_10011_cells[6],
        "Appendix B PID 10011 must document the client route without asserting a server reply contract",
    )
    print(
        "PASS M-18 PID 10010/10011 dual lengths, mode-2 club-rename UI evidence, status-0 state-gated selectors and cautious appendix note"
    )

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
    require(
        len(table_b_ids) == len(set(table_b_ids)) == 41,
        "Table B must contain 41 unique PID classifications",
    )
    require(table_b_row_count == 34, f"Table B must contain 34 data rows, got {table_b_row_count}")
    table_b_heading = audit[table_b_start]
    require(
        "41 個" in table_b_heading
        and "34 列" in table_b_heading
        and "14 個靜態 log-only handlers" in table_b_heading
        and "loopback no-reply/privacy 回歸" in table_b_heading,
        "Chapter 08 Table B heading must report 41 IDs/34 rows and all 14 log-only smoke checks",
    )
    require(
        set(table_b_ids) <= static_handlers,
        "Table B includes a PID without a current static handler",
    )
    log_only_handlers = check_table_b_log_only_handlers(set(table_b_ids), source, static_handlers)
    expected_log_only_handlers = {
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
    }
    require(
        log_only_handlers == expected_log_only_handlers,
        f"static log-only handler inventory changed: {sorted(log_only_handlers)}",
    )
    row_8740_line = next(
        (line for line in audit[table_b_start:] if line.startswith("| `8740` |")), ""
    )
    channel_flow_doc = (ROOT / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
    check_8740_empty_payload_guard(
        layout,
        source,
        smoke_source,
        row_8740_line,
        server_readme_text,
        channel_flow_doc,
        "\n".join(readme),
        "\n".join(open_register),
    )
    row_20000_line = next(
        (line for line in audit[table_b_start:] if line.startswith("| `20000` |")), ""
    )
    transport_doc_text = (ROOT / "docs" / "01-tcp-transport.md").read_text(encoding="utf-8")
    check_20000_heartbeat_shape_guard(
        layout,
        source,
        smoke_source,
        row_20000_line,
        server_readme_text,
        transport_doc_text,
        "\n".join(readme),
        "\n".join(open_register),
    )
    row_6006_line = next(
        (line for line in audit[table_b_start:] if line.startswith("| `6006` |")), ""
    )
    check_6006_6016_zero_shape_guards(
        layout,
        source,
        smoke_source,
        row_6006_line,
        server_readme_text,
        channel_flow_doc,
        "\n".join(readme),
        "\n".join(open_register),
    )
    check_6008_6010_request_shape_guards(
        layout,
        source,
        smoke_source,
        server_readme_text,
        channel_flow_doc,
        "\n".join(audit),
        "\n".join(readme),
        "\n".join(open_register),
    )
    row_result_votes = next(
        (line for line in audit[table_b_start:] if line.startswith("| `6200` / `7012` |")), ""
    )
    check_game_finish_vote_shape_guard(
        layout,
        source,
        smoke_source,
        row_result_votes,
        "\n".join(audit),
        server_readme_text,
        p2p_chapter_text,
        "\n".join(open_register),
    )
    row_6197 = table_b_rows[6197]
    row_7415 = table_b_rows[7415]
    appendix_7415 = next((line for line in appendix_a if line.startswith("| `7415` |")), "")
    appendix_7415_cells = markdown_cells(appendix_7415) if appendix_7415 else []
    server_7415 = next(
        (
            line
            for line in server_readme
            if line.startswith("| `6012` (4B) / `6167` (0B) / `7415` (4B) |")
        ),
        "",
    )
    require(
        len(row_7415) == 3
        and "不發 wire reply" in row_7415[1]
        and "純 metadata 記錄" in row_7415[2]
        and "query (%s) received (no reply)" in source
        and "query (%s) ack" not in source
        and len(appendix_7415_cells) == 7
        and "僅記錄 query，不發 wire reply" in appendix_7415_cells[5]
        and "僅記錄 query，不發 wire reply" in docs_generator
        and "不發 wire reply；僅 debug 記錄" in server_7415,
        "PID 7415 must stay documented as metadata-only with no wire response across code/docs/appendix",
    )
    require(
        "接受任意 payload" in row_6197[1]
        and "4B" in row_6197[1]
        and "不驗證 4B／零值" in row_6197[2]
        and "無 runtime capture" in row_6197[2],
        "Table B PID 6197 must distinguish the conditional 4B client sender from server validation",
    )
    degraded_fallbacks = check_table_b_degraded_fallbacks(table_b_rows, static_handlers)
    degraded_smoke_evidence = check_table_b_smoke_evidence(smoke_source)
    check_8263_local_tutorial_ack(
        layout,
        source,
        table_b_rows[8263],
        "\n".join(audit),
        p2p_chapter_text,
        "\n".join(open_register),
        server_readme_text,
    )
    require(
        degraded_smoke_evidence == degraded_fallbacks,
        "Table B degraded/fallback rows must each have matching loopback smoke evidence",
    )
    log_only_smoke_evidence = check_table_b_log_only_smoke_evidence(smoke_source)
    require(
        log_only_smoke_evidence == log_only_handlers,
        "Every Table B log-only handler must have loopback no-reply/privacy evidence",
    )
    toc08 = next(line for line in readme if line.startswith("| [08 —"))
    require(
        any("Table B 的 41 個 handler" in line for line in open_register)
        and any(line.startswith("- 41 個已存在") for line in open_register)
        and "**41 個列入" in current_readme_summary
        and "其餘 71 個不列入該分類" in current_readme_summary
        and "**41** 個記錄／降級 handler" in toc08
        and "Table B 保守列出 41 個" in server_status,
        "Current Table B count/classification must agree across docs/08, docs/09, docs README and server README",
    )

    print(
        f"PASS C2S coverage: {len(static_pids)} numeric IDs; "
        f"{static_send_records} numeric-key + {dynamic_send_records} variable-key send records = 954; "
        f"{len(static_handlers)} static handlers + 302 missing; separate on_32118; "
        f"Table A exact set (56/246), M-16 creator vs M-10 social source reclassification, "
        "M-18/Global reclassifications, per-row neighbors; "
        f"total neighbors {len(with_neighbor)}/{len(without_neighbor)}"
    )
    print(
        f"PASS Table B finite-behavior/degraded classification: {len(table_b_ids)} unique handled PIDs"
    )
    print(
        f"PASS Table B covers all {len(log_only_handlers)} static log-only handler bodies: {sorted(log_only_handlers)}"
    )
    print(
        f"PASS Table B documents all required degraded/placeholder branches: {sorted(degraded_fallbacks)}"
    )
    print(
        f"PASS Table B fallback rows have matching loopback smoke evidence: {sorted(degraded_smoke_evidence)}"
    )
    print(
        f"PASS Table B log-only handlers have loopback no-reply/privacy smoke evidence: {sorted(log_only_smoke_evidence)}"
    )

    check_issue_table(audit, "F", collections.Counter({"✅": 42, "🔶": 1}))
    f19_row = next(line for line in audit if re.match(r"^\|\s*\*\*F-19\*\*\s*\|", line))
    f19_cells = markdown_cells(f19_row)
    require(
        len(f19_cells) == 6
        and "✅" in f19_cells[-1]
        and "sub_5E77E0" in f19_cells[3]
        and "sub_5ECE70" in f19_cells[3]
        and "sub_5F5110" in f19_cells[3]
        and "6077" in f19_cells[4]
        and "op=4/5" in f19_cells[4],
        "F-19 must document the common 6077 pre-dispatch path and its Room balance update",
    )
    check_issue_table(audit, "M", collections.Counter({"✅": 5, "🔶": 11, "⚠️": 3}))
    m08_row = next(line for line in audit if re.match(r"^\|\s*M-08\s*\|", line))
    m08_cells = markdown_cells(m08_row)
    d07_row = next(line for line in audit if re.match(r"^\|\s*D-07\s*\|", line))
    d07_cells = markdown_cells(d07_row)
    h09_row = next(line for line in audit if re.match(r"^\|\s*H-09\s*\|", line))
    h09_cells = markdown_cells(h09_row)
    require(
        len(m08_cells) == 6
        and "sub_721EE0" in m08_cells[3]
        and "T_TOUR_REMAIN_TIME" in m08_cells[3]
        and "T_FORM_REMAIN_SCORE" in m08_cells[3]
        and "room_no" in m08_cells[5],
        "M-08 must classify 8080/8082 as Lobby detail queries, not room-list controls",
    )
    require(
        len(d07_cells) == 6
        and "sub_6F7F50" in d07_cells[3]
        and "byte_11B6A99" in d07_cells[3]
        and "T_FORM_TARGET_SCORE" in d07_cells[3]
        and "3001" in d07_cells[4],
        "D-07 must preserve the gated detail-overlay path and real 3001 list-filter evidence",
    )
    require(
        len(h09_cells) == 6
        and "T_FORM_REMAIN_SCORE" in h09_cells[3]
        and "相容 echo" in h09_cells[4]
        and "on_8001" in h09_cells[4],
        "H-09 must not describe 8083 as an unused room filter",
    )
    require(
        "self.room_sort_key" not in source and "self.room_filter" not in source,
        "8080/8082 detail-query keys must not mutate room-list sort/filter state",
    )
    print(
        "PASS 8080/8082 RE correction: gated Lobby detail overlay path; echoes are not list controls"
    )
    check_issue_table(audit, "D", collections.Counter({"✅": 12, "🔶": 1, "🔍": 6}))
    d16_row = next(line for line in audit if re.match(r"^\|\s*\*\*D-16\*\*\s*\|", line))
    d16_cells = markdown_cells(d16_row)
    require(
        len(d16_cells) == 6
        and "✅" in d16_cells[-1]
        and "sub_97C940" in d16_cells[3]
        and "sub_933F60" in d16_cells[3]
        and "sub_6974D0" in d16_cells[3]
        and "T_INFO_CHAT_020" in d16_cells[3]
        and "type=4" in d16_cells[4]
        and "type=9" in d16_cells[4]
        and "M-15" in d16_cells[-1],
        "D-16 must preserve Game team-chat type=4, document its static render path, and leave real UI validation to M-15",
    )
    check_issue_table(audit, "H", collections.Counter({"✅": 23, "🔶": 5, "⚠️": 1, "🔍": 2}))
    h19_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-19\*\*\s*\|", line))
    h19_cells = markdown_cells(h19_row)
    h21_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-21\*\*\s*\|", line))
    h21_cells = markdown_cells(h21_row)
    handshake_source = (ROOT / "server" / "start_handshake.py").read_text(encoding="utf-8")
    protocol_source = (ROOT / "server" / "protocol.py").read_text(encoding="utf-8")
    require(
        len(h19_cells) == 6
        and "✅" in h19_cells[-1]
        and "UNKNOWN_RTT_MS=999" in h19_cells[3]
        and "所有成功 `32103`" in h19_cells[4]
        and "no-STUN fallback" in h19_cells[5]
        and "UNKNOWN_RTT_MS = 999" in handshake_source
        and "self._rtt_ms(p)" in handshake_source
        and "self._ping_bar(self._rtt_ms(p))" in handshake_source,
        "H-19 must document/test one conservative missing-RTT fallback for score and signal bars",
    )
    require(
        len(h21_cells) == 6
        and "✅" in h21_cells[-1]
        and "DEFAULT_P2P_BW_KBPS=128" in h21_cells[3]
        and "MAX_P2P_BW_KBPS=4096" in h21_cells[3]
        and "DEFAULT_P2P_BW_KBPS = 128" in protocol_source
        and "MAX_P2P_BW_KBPS = 4096" in protocol_source
        and "bw_kbps: int = DEFAULT_P2P_BW_KBPS" in protocol_source
        and "def normalize_p2p_bw_kbps(value: object) -> int:" in protocol_source
        and "if isinstance(value, bool) or not isinstance(value, int):" in protocol_source
        and "return max(0, min(value, MAX_P2P_BW_KBPS))" in protocol_source
        and "normalize_p2p_bw_kbps(bw_kbps)" in protocol_source
        and "maximum = self.bw_kbps * 1024" in handshake_source
        and "max(0, min(int(value), maximum))" in handshake_source
        and "direct config -1／4097 clamp" in h21_cells[-1]
        and "wrong-type fail-fast" in h21_cells[-1]
        and "Host-score budget regression" in h21_cells[-1],
        "H-21 must centralize the upload-probe default/ceiling and document their server-policy scope",
    )
    h04_row = next(line for line in audit if re.match(r"^\|\s*H-04\s*\|", line))
    h04_cells = markdown_cells(h04_row)
    h14_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-14\*\*\s*\|", line))
    h14_cells = markdown_cells(h14_row)
    h16_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-16\*\*\s*\|", line))
    h16_cells = markdown_cells(h16_row)
    enet_source = (ROOT / "server" / "p2p_enet.py").read_text(encoding="utf-8")
    p2p_doc = (ROOT / "docs" / "03-p2p-transport.md").read_text(encoding="utf-8")
    relay_module_source = (ROOT / "server" / "p2p_relay.py").read_text(encoding="utf-8")
    check_p2p_relay_whitelist(
        relay_module_source,
        handshake_source,
        p2p_doc,
        server_readme_text,
        enet_source,
        smoke_source,
        protocol_source,
        source,
        audit,
        open_register,
    )
    check_p2p_32109_mismatch_fallback(
        handshake_source,
        protocol_source,
        smoke_source,
        p2p_doc,
    )
    h18_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-18\*\*\s*\|", line))
    h18_cells = markdown_cells(h18_row)
    require(
        len(h18_cells) == 6
        and "✅" in h18_cells[-1]
        and "直接設定亦嚴格拒絕 bool／float／string coercion" in h18_cells[2]
        and "direct `ServerConfig`／`GameStartHandshake`" in h18_cells[4]
        and "type guard／regression 對齊" in h18_cells[5],
        "H-18 must clearly distinguish the supported type-2 server backend from RakNet net_type=0",
    )
    require(
        len(h04_cells) == 6
        and "🔶" in h04_cells[-1]
        and "signed-i32" in h04_cells[3]
        and "MAX_ROOM_NO = 0x7FFFFFFF" in protocol_source
        and "def allocate_room_no(self) -> int:" in source
        and "self._next_room_no = 1 if candidate == MAX_ROOM_NO else candidate + 1" in source
        and "self.assertEqual(self.server.allocate_room_no(), MAX_ROOM_NO)" in smoke_source
        and "self.assertEqual(self.server.allocate_room_no(), 3)" in smoke_source,
        "H-04 must guard signed-i32 room IDs, wrap, skip live IDs and preserve the unresolved official policy",
    )
    require(
        len(h14_cells) == 6
        and "✅" in h14_cells[-1]
        and "--p2p-enet-*" in h14_cells[-1]
        and "retransmit_interval: float = RETRANSMIT_INTERVAL" in enet_source
        and "if now - out.last_sent < self.retransmit_interval:" in enet_source
        and "if out.retries >= self.retransmit_max:" in enet_source
        and "ttl = self.peer_idle_timeout if p.established else self.unestablished_idle_timeout"
        in enet_source
        and "unestablished_from_ip >= self.max_unestablished_per_ip" in enet_source
        and "retransmit_interval=self.cfg.p2p_enet_retransmit_interval" in source
        and "--p2p-enet-retransmit-interval" in source
        and "--p2p-enet-max-half-open-per-ip" in source
        and "(0.5, 3, 30.0, 8, 2, 1.5)" in smoke_source
        and "def _pack_datagram_header(" in enet_source
        and 'struct.pack("<I", connect_id) + struct.pack(">H", peer_flags)' in enet_source
        and 'peer_flags = struct.unpack_from(">H", data, 4)[0]' in enet_source
        and "mixed-endian header" in enet_source
        and "`peerID` 位置 | `+0` | **`+4`（big-endian u16）**" in p2p_doc
        and 'bytes.fromhex("7856341281234567")' in smoke_source
        and 'pflags = struct.unpack_from(">H", data, 4)[0]' in smoke_source
        and "self.assertEqual(transport_ack[:6]" in smoke_source
        and "self.assertEqual(enet_outbound[1][:6]" in smoke_source
        and "def validate_enet_settings(" in enet_source
        and "= validate_enet_settings(" in source
        and "invalid_enet_configs = (" in smoke_source
        and '"p2p_enet_retransmit_max": 3.5' in smoke_source
        and '"p2p_enet_max_peers": True' in smoke_source,
        "H-14 must configure bounded ENet timers/caps and strictly reject invalid direct config values without changing defaults or weakening the STUN-only scope",
    )
    require(
        "source_ip = canonical_p2p_ipv4(addr[0])" in enet_source
        and "if not source_ip:" in enet_source
        and "self._unestablished_by_ip.get(source_ip, 0)" in enet_source
        and "def _mark_established(self, peer: _Peer)" in enet_source
        and "self._unestablished_by_ip[source_ip] = self._unestablished_by_ip.get(source_ip, 0) + 1"
        in enet_source
        and "if self._consume_stun_probe_token(peer, now):" in enet_source
        and "flags & FLAG_ACKNOWLEDGE" in enet_source
        and "self._is_stun_probe(payload)" in enet_source
        and '24 + struct.unpack_from(">H", buf, pos + 6)[0]' in enet_source
        and 'enet_size_table = struct.unpack("<12I", executable.read(12 * 4))' in smoke_source
        and "transport ACK amplification as well as STUN echoes" in smoke_source
        and "duplicate CONNECT after establishment is a retransmitted handshake" in smoke_source
        and "established_peer_count = len(enet._peers)" in smoke_source
        and "self.assertEqual(len(enet._peers), established_peer_count)" in smoke_source
        and "original_verify_body = bytes(_out.data[8:])" in smoke_source
        and "self.assertEqual(enet_outbound[0][8:], original_verify_body)" in smoke_source
        and "self.assertEqual(verify_seq, original_verify_seq)" in smoke_source
        and "drop_punch_replies" in smoke_source
        and "punch_reports[1]" in smoke_source
        and 'self.assertEqual(hs._allowed_ips(part), {"203.0.113.50"})' in smoke_source,
        "ENet must keep half-open CONNECT checks O(1), cover established duplicate CONNECT, gate ACK/echo output before token-bucket exhaustion, and parse fragment dataLength at command +6; relay tests cover zero-result re-punch and the TCP-IP-only whitelist",
    )
    p2p_doc_text = normalize_markdown_prose(p2p_doc)
    require(
        "### 路徑逐項對照（client 靜態證據 ↔ Python server ↔ loopback）" in p2p_doc_text
        and all(
            marker in p2p_doc_text
            for marker in (
                "| `32102` 後 state 1",
                "| `32106→32107` state 2/3",
                "| `32108→32109` state 4",
                "| 玩家 Host state 5",
                "| `32114` state 6",
                "| `6025{0}` 後 Game P2P",
                "**Failure／資源回收交叉核對**",
                "sub_AEC030",
                "sub_AEC6B0",
                "sub_AED470",
                "sub_AEDBA0",
                "sub_AEDD10",
                "sub_C6FD50",
                "sub_C70CE0",
                "0x0A 'a'",
                "5B 零值 raw pre-poke",
                "32115` error 在 relay re-punch／pair allocation 後",
                "Windows/Wine",
                "loopback 不模擬真實 NAT",
                "32101` 非零初始化結果",
                "32103` nonzero STUN status",
                "32115` connect timeout",
                "32101` 等待逾時",
                "房員在交握中離開",
                "`6025{-2/-1/-2/-2/-8}`",
                "`8107` 結束比賽時釋放",
                "`FreeStyleServer.stop()` 關閉 relay/STUN",
                "啟動中 UDP bind 失敗則回滾",
            )
        )
        and 'abort_hs._abort("test protocol failure")' in smoke_source
        and "self.assertTrue(abort_pair.closed)" in smoke_source
        and "cancel_hs.cancel()" in smoke_source
        and "self.assertTrue(cancel_pair.closed)" in smoke_source
        and 'failure_pair = relay.pairs[frozenset(("alice", "bob"))]' in smoke_source
        and "self.assertTrue(failure_pair.closed)" in smoke_source
        and "self.assertNotIn(failure_pair.key, relay.pairs)" in smoke_source
        and "self.server.relay.release_many(set(self.relays.keys()))" in handshake_source
        and "room.relays.update(hs.relays.keys())" in source
        and "hs.relays.clear()" in source
        and "def _release_room_relays(" in source,
        "P2P audit must keep client 0x0A/punch/speed/pre-poke/connect/game routes, evidence limits, and abort/cancel/success relay ownership aligned across docs, server, and regressions",
    )
    require(
        len(h16_cells) == 6
        and "✅" in h16_cells[-1]
        and "--max-characters" in h16_cells[-1]
        and "MAX_CHARACTER_SLOTS = 3" in protocol_source
        and "max_characters_per_account: int = MAX_CHARACTER_SLOTS" in source
        and "can_create=1 if len(acct.chars) < max_chars else 0" in source
        and "len(acct.chars) >= self.server.cfg.max_characters_per_account" in source
        and "--max-characters" in source
        and 'self.assertEqual(struct.unpack("<4i", slots)[:2], (2, 0))' in smoke_source,
        "H-16 must centralize the three client slots and enforce the configurable 1..3 account cap",
    )
    h25_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-25\*\*\s*\|", line))
    h25_cells = markdown_cells(h25_row)
    storage_source = (ROOT / "server" / "storage.py").read_text(encoding="utf-8")
    require(
        len(h25_cells) == 6
        and "✅" in h25_cells[-1]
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
        and "empty_accounts: list[AccountSession] = []" in source
        and "for acct in empty_accounts:" in source
        and "SQLite's ASCII-only NOCASE collation" in source
        and "unicode-name-collision.db" in smoke_source
        and "self.assertNotEqual(generated.casefold(), existing.casefold())" in smoke_source
        and "ROOM_TITLE_TEMPLATE.format(name=ch.name)" in source
        and "SYSTEM_SPEAKER_NAME" in source
        and "char_name_problem = validate_char_name(config.default_char_name)" in source
        and "type=_parse_default_char_name" in source
        and "self.assertEqual(len(suffixes), 998)" in smoke_source
        and 'self.assertEqual(truncate_cp950_text("測" * 8), "測" * 7)' in smoke_source
        and 'build_arg_parser().parse_args(["--char-name", "測" * 8])' in smoke_source
        and 'ServerConfig(default_char_name="測" * 8, db_path="")' in smoke_source
        and 'self.assertEqual(naming_server._unique_char_name("測" * 8), suffixes[0])'
        in smoke_source
        and 'self.assertEqual(st.unique_char_name("測" * 8), "測" * 6 + "2")' in smoke_source,
        "H-25 naming templates and CP950-safe suffix policy must be centralized, shared and regressed",
    )
    h27_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-27\*\*\s*\|", line))
    h27_cells = markdown_cells(h27_row)
    room_map_assignment = next(
        (
            node
            for node in source_tree.body
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "DEFAULT_ROOM_MAPS"
        ),
        None,
    )
    room_map_defaults = (
        ast.literal_eval(room_map_assignment.value) if room_map_assignment is not None else None
    )
    require(
        len(h27_cells) == 6
        and "🔶" in h27_cells[-1]
        and "DEFAULT_ROOM_MAPS/ServerConfig.room_maps/--room-maps/on_6040" in h27_cells[2]
        and "DEFAULT_ROOM_MAPS` 為 `(1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17)`"
        in h27_cells[3]
        and "私服 `6040` 方向切換政策" in h27_cells[3]
        and "client 的 `6040` sender 只證明方向 ±1" in h27_cells[4]
        and "不證上述清單為官服完整／合法 map pool" in h27_cells[4]
        and "`--map-id` 仍只驗非負 signed-i16 範圍" in h27_cells[4]
        and "# Private-server policy for C->S 6040{dir +-1}" in source
        and "does not establish this tuple as the" in source
        and room_map_defaults == (1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17)
        and "maps = self.server.cfg.room_maps" in source
        and "DEFAULT_ROOM_MAPS=" in room_doc
        and "私服循環" in room_doc
        and "sender 只證明 ±1" in room_doc
        and "五個 thumbnail widget" in h27_cells[4]
        and "0..0x7FFF" in h27_cells[4]
        and "0xFFFF" in h27_cells[3]
        and "{i16 map_id, u16 0}" in h27_cells[3]
        and "五值全負" in h27_cells[3]
        and "ROOM_MAP_PREVIEW_COUNT = 5" in protocol_source
        and "ROOM_MAP_NONE_U16 = 0xFFFF" in protocol_source
        and "if not 0 <= map_id <= 0x7FFF" in protocol_source
        and 'pair = struct.pack("<hH", value, 0)' in protocol_source
        and "value = validate_room_preview_map_id(map_id)" in protocol_source
        and "pack_room_map_thumbnails(self.map_id)" in protocol_source
        and "p[62:82] = pack_room_map_thumbnails(map_id)" in protocol_source
        and "validate_room_preview_map_id(config.default_map)" in source
        and "type=_parse_room_map_id" in source
        and "self.assertEqual(DEFAULT_ROOM_MAPS, tuple(range(1, 9)) + tuple(range(10, 18)))"
        in smoke_source
        and "DEFAULT_ROOM_MAPS[1:] + DEFAULT_ROOM_MAPS[:1]" in smoke_source
        and "for expected_map_id in DEFAULT_ROOM_MAPS[1:] + DEFAULT_ROOM_MAPS[:1]" in smoke_source
        and 'map_previews = struct.pack("<hH", 17, 0) * 5' in smoke_source
        and "RoomSummary(map_id=17).pack_body()[62:82]" in smoke_source
        and "self.assertEqual(validate_room_preview_map_id(0), 0)" in smoke_source
        and "self.assertEqual(validate_room_preview_map_id(0x7FFF), 0x7FFF)" in smoke_source
        and 'self.assertEqual(pack_room_map_thumbnails(0x7FFF), struct.pack("<hH", 0x7FFF, 0) * 5)'
        in smoke_source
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
        "H-27 must enforce and document signed-i16 preview visibility without inventing a map pool",
    )
    check_h27_room_map_cycle_configuration(
        source, smoke_source, audit, open_register, room_doc, server_readme_text
    )
    check_room_request_shape_guards(
        source,
        smoke_source,
        layout,
        audit,
        open_register,
        protocol_source,
        server_readme_text,
        appendix_a,
        docs_generator,
        launch_doc,
        room_doc,
    )
    check_channel_config_validation(source, smoke_source, audit, open_register, server_readme_text)
    check_h03_starter_template(
        protocol_source,
        source,
        smoke_source,
        audit,
        open_register,
        server_readme_text,
        "\n".join(readme),
    )
    check_tcp_auth_resource_policy(
        source,
        protocol_source,
        storage_source,
        smoke_source,
        audit,
        open_register,
        server_readme_text,
        "\n".join(readme),
    )
    server_readme_prose = normalize_markdown_prose(server_readme_text)
    h26_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-26\*\*\s*\|", line))
    h26_cells = markdown_cells(h26_row)
    require(
        len(h26_cells) == 6
        and "⚠️" in h26_cells[-1]
        and "伺服器無法讀取／驗證各連線本地 `.opt`" in h26_cells[3]
        and "只有在**所有客戶端**的 effective `m_Readybutton` 均經 runtime 確認非零時才開 `--require-ready`"
        in server_readme_prose
        and "`.opt` 設定本身不構成確認" in server_readme_prose,
        "H-26 deployment contract must keep local client flags unverifiable and Ready opt-in all-client only",
    )
    h29_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-29\*\*\s*\|", line))
    h29_cells = markdown_cells(h29_row)
    check_h29_ehsvc_callback_scope(
        audit,
        open_register,
        hashlib.sha256((ROOT / "HackShield" / "ehsvc.dll").read_bytes()).hexdigest(),
    )
    require(
        len(h29_cells) == 6
        and "🔶" in h29_cells[-1]
        and "tcp_s2c_base" in h29_cells[3]
        and "25 個 slot[43] target functions" in h29_cells[3]
        and "112 個 primary RTTI slot[43] entries" in h29_cells[3]
        and "87 個未由 direct xref 證實" in h29_cells[3]
        and "direct-call edges 做 transitive closure 仍只到達 **25/112**" in h29_cells[3]
        and "transitive-only 為 **0**" in h29_cells[3]
        and "107 個 unique target functions" in h29_cells[3]
        and "4 個 target addresses 被多個 RTTI vtable 共用（5 個額外 class entries，非獨立函式）"
        in h29_cells[3]
        and "71 個本文僅 `;`" in h29_cells[3]
        and "12 個有本地 PID cases 但無 direct base call" in h29_cells[3]
        and "4 個只回傳第一個參數" in h29_cells[3]
        and "11 個 target functions 有 **20 個 PID-specific runtime vtable routes**" in h29_cells[3]
        and "slots 44、45、48、49、56、57" in h29_cells[3]
        and "20 筆反編譯 call expression 均從 handler `this` 讀 vptr" in h29_cells[3]
        and "20 個 unique class-specific 靜態候選" in h29_cells[3]
        and "此對照不證明 runtime receiver 的動態型別／override" in h29_cells[3]
        and "sub_5F7F20(v8+148) != 0" in h29_cells[3]
        and "PID `8370`" in h29_cells[3]
        and "`sub_8A9360`" in h29_cells[3]
        and "11 個 PID cases" in h29_cells[3]
        and "vtable slot 57" in h29_cells[3]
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
        and "非 0 result 走 `6387` 分支，只有 0 result 才呼叫 `sub_C6E600(6382, ...)`"
        in h29_cells[3]
        and "已核實 `2+u16 count` cursor formula" in h29_cells[3]
        and "非 conditional family 原有 75 筆 symbolic/non-static records 已全數逐案 source-reviewed"
        in h29_cells[4]
        and "0 筆待覆核" in h29_cells[4]
        and "不會補出 `6382` u16 count local 的賦值／來源／上界" in h29_cells[4]
        and "129/129 symbolic records" in h29_cells[5]
        and "75/75 non-conditional source-review inventory" in h29_cells[5]
        and "PID 6892 caller／stack offsets" in h29_cells[5],
        "H-29 must separate confirmed direct callers from unresolved slot[43] paths and preserve conditional-size evidence",
    )
    h12_row = next(line for line in audit if re.match(r"^\|\s*\*\*H-12\*\*\s*\|", line))
    h12_cells = markdown_cells(h12_row)
    catalog_source = (ROOT / "server" / "catalog.py").read_text(encoding="utf-8")
    catalog_cache_test_source = (RE_DIR / "test_item_archive_join.py").read_text(encoding="utf-8")
    check_shared_wire_encoding(protocol_source, catalog_source, audit)
    check_shared_catalog_root(protocol_source, catalog_source)
    check_shared_ban_reason(protocol_source, storage_source, source)
    check_password_kdf_policy(storage_source, source, smoke_source, audit, server_readme_text)
    launch_doc_text = (ROOT / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
    check_15001_password_auth(
        layout.get("c2s", {}).get("15001", []),
        BODIES[ADDR2IDX["00728BA0"]],
        BODIES[ADDR2IDX["00728EC0"]],
        BODIES[ADDR2IDX["00727FB0"]],
        BODIES[ADDR2IDX["0072A910"]],
        protocol_source,
        source,
        smoke_source,
        audit,
        open_register,
        login_topology_doc,
        launch_doc_text,
        server_readme_text,
        docs_generator,
        appendix_a,
    )
    check_remote_open_fresh_login_policy(
        source,
        smoke_source,
        ts_config_source,
        ts_server_source,
        ts_main_source,
        ts_config_tests,
        ts_tests,
        audit,
        open_register,
        login_topology_doc,
        launch_doc_text,
        server_readme_text,
        ts_readme,
        "\n".join(readme),
    )
    check_clientoption_ready_gate(source)
    check_typescript_port_gap_inventory(
        ts_readme,
        open_register,
        ts_channels_config_source,
        ts_main_source,
        ts_config_source,
        ts_storage_source,
        ts_packets_source,
        ts_starter_template_source,
        ts_server_source,
        ts_tests,
        ts_config_tests,
        ts_storage_tests,
        ts_auth_password_source,
        "\n".join(audit),
        ts_room_service_source,
        ts_room_tests,
        ts_binary_source,
        ts_cp950_overrides,
        ts_codec_tests,
        ts_ledger_text,
        source,
        smoke_source,
    )
    check_typescript_packet_route_inventory(
        source,
        ts_server_source,
        ts_room_service_source,
        (ROOT / "docs" / "typescript-port-ledger.md").read_text(encoding="utf-8"),
        open_register,
    )
    check_account_identity_and_atomic_storage(
        storage_source, source, smoke_source, audit, server_readme_text, launch_doc_text
    )
    check_stored_character_json_fail_closed(storage_source, smoke_source)
    check_owned_item_uid_normalization(storage_source, smoke_source)
    seed_profile = json.loads(
        (ROOT / "server" / "examples" / "starter_guard.json").read_text(encoding="utf-8")
    )
    check_seed_character_import(storage_source, smoke_source, seed_profile, server_readme_text)
    print("PASS H-10 encoding: protocol.py owns the single CP950 definition; catalog.py imports it")
    print(
        "PASS shared repository root: catalog.py imports protocol.ROOT without a duplicate RE path bootstrap"
    )
    print(
        "PASS shared suspension notice: protocol.py is the sole source imported by storage/fs_server"
    )
    print(
        "PASS H-23 password KDF: exact 16B/32B format and bounded 1k..1m work factor across hash, verify, config, and CLIs"
    )
    require(
        len(h12_cells) == 6
        and "✅" in h12_cells[-1]
        and "MAX_CHAR_LEVEL=45" in h12_cells[2]
        and "storage.py" in h12_cells[2]
        and "catalog.py" in h12_cells[2]
        and "MAX_CHAR_LEVEL," in storage_source
        and "from server.protocol import ENCODING, MAX_CHAR_LEVEL, ROOT" in catalog_source
        and not re.search(r"\bmin\s*\(\s*45\b", storage_source)
        and not re.search(r"\bmin\s*\(\s*45\b", catalog_source)
        and 'self.assertEqual(loaded[0]["chars"][0].level, MAX_CHAR_LEVEL)' in smoke_source
        and "self.assertGreater(max(raw_skill_caps), MAX_CHAR_LEVEL)" in smoke_source,
        "H-12 must use the single protocol level cap in persistence/catalog logic and exercise both clamps",
    )
    check_h30_private_shop_policy(
        catalog_source,
        source,
        smoke_source,
        catalog_cache_test_source,
        audit,
        open_register,
        server_readme_text,
    )
    check_item_archive_selector_audit(
        catalog_source,
        (RE_DIR / "item_archive_join.py").read_text(encoding="utf-8"),
        (ROOT / "docs" / "12-item-archive-selector-audit.md").read_text(encoding="utf-8"),
        readme,
        audit,
        open_register,
    )
    check_protocol_asset_coverage_map(readme)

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
    require(
        len(bss_rows) == 15 and len(bss_addresses) == len(set(bss_addresses)) == 17,
        f"BSS table should be 15 rows/17 unique addresses, got {len(bss_rows)}/{len(set(bss_addresses))}",
    )
    require(
        all(read_va(address, 4) == b"\x00" * 4 for address in bss_addresses),
        "a documented BSS flag is not zero-initialized in the PE",
    )
    print(
        "PASS clientoption/BSS detail: 15 rows, 17 unique addresses; all 17 PE dwords zero-initialized"
    )

    config_class = next(
        node
        for node in source_tree.body
        if isinstance(node, ast.ClassDef) and node.name == "ServerConfig"
    )
    config_fields = {
        node.target.id
        for node in config_class.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    }
    config_calls = [
        node
        for node in ast.walk(source_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "ServerConfig"
    ]
    wired_fields = {
        keyword.arg for call in config_calls for keyword in call.keywords if keyword.arg
    }
    require(
        len(config_fields) == 67 and wired_fields == config_fields,
        f"ServerConfig CLI wiring mismatch: {len(config_fields)} fields, unwired={sorted(config_fields - wired_fields)}",
    )
    print(
        f"PASS server configuration: {len(config_fields)}/{len(wired_fields)} ServerConfig fields wired through the CLI config builder"
    )
    require(
        any(
            line.startswith(
                "| [09 — 未結案清冊、證據限制與封存條件](09-open-items-and-evidence.md)"
            )
            for line in readme
        ),
        "docs README navigation is missing the Chapter 09 open-issue register",
    )
    require(
        any(
            line.startswith("| [10 — 全量封包證據矩陣](10-packet-audit-matrix.md)")
            for line in readme
        ),
        "docs README navigation is missing the all-ID packet audit matrix",
    )
    require(
        any(
            line.startswith("| [11 — Lua source／bytecode 建置來源盤點](11-lua-build-lineage.md)")
            for line in readme
        ),
        "docs README navigation is missing the Lua source/build-lineage audit",
    )
    check_client_asset_inventory(readme)
    lua_lineage_path = ROOT / "docs" / "11-lua-build-lineage.md"
    require(
        lua_lineage_path.is_file()
        and lua_lineage_path.read_text(encoding="utf-8") == render_lua_build_map(ROOT),
        "docs/11 Lua build-lineage map is stale or does not match current assets/TODO markers",
    )
    print(
        "PASS Lua build lineage: source hashes, bytecode headers/debug names, TODO workflow inventory, and toolchain evidence match docs/11"
    )
    lua_inventory = scan_lua_assets(ROOT)
    lua_todos_by_file, _lua_todo_categories, _lua_unclassified = scan_lua_todos(
        ROOT, lua_inventory.source_paths
    )
    check_lua_open_scope_notice(
        open_register,
        audit,
        source_count=len(lua_inventory.source_paths),
        bytecode_count=len(lua_inventory.bytecode_paths),
        source_name_hits=len(lua_inventory.referenced_sources),
        todo_marker_count=sum(len(lines) for lines in lua_todos_by_file.values()),
        todo_file_count=len(lua_todos_by_file),
    )
    print(
        "PASS Chapter 09 Lua uncertainty scope: current source/bytecode/path/TODO counts; markers are not treated as confirmed defects"
    )
    check_decompiled_client_runtime_stub_scope(ALL_LINES, open_register, audit)
    print(
        "PASS decompiled client runtime/API stub scan: current static error-string count, explicit non-defect classification, and runtime evidence limits match Chapter 09"
    )
    check_open_issue_register(audit, open_register, smoke_line_count=smoke_line_count)
    packet_matrix_path = ROOT / "docs" / "10-packet-audit-matrix.md"
    require(
        packet_matrix_path.is_file()
        and packet_matrix_path.read_text(encoding="utf-8") == render_packet_audit_matrix(),
        "docs/10 packet audit matrix is stale or does not cover the current reviewed inventories",
    )
    print(
        "PASS all-ID packet matrix: 418 C2S keys, 501 S2C layer/global PIDs, 69 base PIDs/70 actions, 111 P2P IDs; static matches remain non-contract evidence"
    )
    check_authored_whitespace()


if __name__ == "__main__":
    main()
