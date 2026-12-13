#!/usr/bin/env python3
"""Render a read-only inventory of Lua source names recorded in tracked .lub bytecode.

This deliberately does not compile, load, execute, or rewrite Lua assets.  The embedded
source names are debug/provenance hints, not content hashes or proof that the source bytes
match the code in a compiled chunk.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = Path("work_dreamAI/Script")
BYTECODE_ROOT = Path("dreamAI/script")
OUTPUT_PATH = Path("docs/11-lua-build-lineage.md")

_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_LUA_SOURCE_TOKEN = re.compile(rb"@[A-Za-z0-9_.-]+(?:[\\/][A-Za-z0-9_.-]+)*\.lua", re.IGNORECASE)
_TODO_MARKER = re.compile(r"\b(?:TODO|FIXME|XXX)\b", re.IGNORECASE)


@dataclass(frozen=True)
class LuaAssetInventory:
    source_paths: tuple[str, ...]
    bytecode_paths: tuple[str, ...]
    source_to_bytecode: dict[str, tuple[str, ...]]
    bytecode_to_source: dict[str, tuple[str, ...]]
    bytecode_headers: dict[str, bytes]
    unmatched_debug_paths: dict[str, tuple[str, ...]]
    source_line_counts: dict[str, int]
    source_sha256: dict[str, str]
    bytecode_sizes: dict[str, int]
    bytecode_sha256: dict[str, str]
    exact_relative_pairs: tuple[tuple[str, str], ...]

    @property
    def referenced_sources(self) -> tuple[str, ...]:
        return tuple(path for path in self.source_paths if self.source_to_bytecode[path])

    @property
    def unreferenced_sources(self) -> tuple[str, ...]:
        return tuple(path for path in self.source_paths if not self.source_to_bytecode[path])


def extract_lua_debug_paths(data: bytes) -> tuple[str, ...]:
    """Extract printable Lua source-name strings from a bytecode blob, preserving spelling."""
    paths: set[str] = set()
    for run in _ASCII_RUN.findall(data):
        for match in _LUA_SOURCE_TOKEN.finditer(run):
            paths.add(match.group().decode("ascii"))
    return tuple(sorted(paths, key=str.casefold))


def _source_relative_path(recorded_path: str) -> str | None:
    """Return the path below the recorded Script directory, with separators normalized."""
    path = recorded_path[1:] if recorded_path.startswith("@") else recorded_path
    parts = [part for part in path.replace("\\", "/").split("/") if part not in ("", ".")]
    script_index = next((i for i, part in enumerate(parts) if part.casefold() == "script"), None)
    if script_index is None or script_index + 1 >= len(parts):
        return None
    relative = "/".join(parts[script_index + 1 :])
    if any(part == ".." for part in relative.split("/")) or not relative.casefold().endswith(".lua"):
        return None
    return relative


def scan_lua_assets(root: Path = ROOT) -> LuaAssetInventory:
    """Build a case-insensitive source-name ↔ bytecode-artifact map from the local tree."""
    source_root = root / SOURCE_ROOT
    bytecode_root = root / BYTECODE_ROOT
    if not source_root.is_dir() or not bytecode_root.is_dir():
        raise FileNotFoundError(f"expected Lua source and bytecode roots: {source_root}, {bytecode_root}")

    source_files = sorted(
        (path for path in source_root.rglob("*.lua") if path.is_file()),
        key=lambda path: path.relative_to(source_root).as_posix().casefold(),
    )
    bytecode_files = sorted(
        (path for path in bytecode_root.rglob("*.lub") if path.is_file()),
        key=lambda path: path.relative_to(bytecode_root).as_posix().casefold(),
    )
    source_paths = tuple(path.relative_to(source_root).as_posix() for path in source_files)
    bytecode_paths = tuple(path.relative_to(bytecode_root).as_posix() for path in bytecode_files)

    source_by_folded_path: dict[str, str] = {}
    source_line_counts: dict[str, int] = {}
    source_sha256: dict[str, str] = {}
    for path, relative in zip(source_files, source_paths):
        folded = relative.casefold()
        if folded in source_by_folded_path:
            raise ValueError(
                "source paths collide under Windows-style case folding: "
                f"{source_by_folded_path[folded]!r} and {relative!r}"
            )
        source_by_folded_path[folded] = relative
        source_data = path.read_bytes()
        source_line_counts[relative] = len(source_data.splitlines())
        source_sha256[relative] = hashlib.sha256(source_data).hexdigest()

    source_hits: dict[str, set[str]] = {path: set() for path in source_paths}
    artifact_sources: dict[str, set[str]] = {}
    artifact_headers: dict[str, bytes] = {}
    artifact_sizes: dict[str, int] = {}
    artifact_sha256: dict[str, str] = {}
    unmatched: dict[str, set[str]] = defaultdict(set)

    for path, artifact in zip(bytecode_files, bytecode_paths):
        data = path.read_bytes()
        if len(data) < 12 or data[:4] != b"\x1bLua":
            raise ValueError(f"invalid or truncated Lua bytecode header: {artifact}")
        artifact_headers[artifact] = data[:12]
        artifact_sizes[artifact] = len(data)
        artifact_sha256[artifact] = hashlib.sha256(data).hexdigest()
        matched_sources: set[str] = set()
        for recorded_path in extract_lua_debug_paths(data):
            relative = _source_relative_path(recorded_path)
            if relative is None:
                unmatched[artifact].add(recorded_path)
                continue
            source = source_by_folded_path.get(relative.casefold())
            if source is None:
                unmatched[artifact].add(recorded_path)
                continue
            matched_sources.add(source)
            source_hits[source].add(artifact)
        artifact_sources[artifact] = matched_sources

    bytecode_by_folded_path = {path.casefold(): path for path in bytecode_paths}
    exact_relative_pairs = tuple(
        (source, bytecode_by_folded_path[(source[:-4] + ".lub").casefold()])
        for source in source_paths
        if (source[:-4] + ".lub").casefold() in bytecode_by_folded_path
    )
    return LuaAssetInventory(
        source_paths=source_paths,
        bytecode_paths=bytecode_paths,
        source_to_bytecode={path: tuple(sorted(source_hits[path], key=str.casefold)) for path in source_paths},
        bytecode_to_source={
            path: tuple(sorted(artifact_sources[path], key=str.casefold)) for path in bytecode_paths
        },
        bytecode_headers=artifact_headers,
        unmatched_debug_paths={
            path: tuple(sorted(paths, key=str.casefold)) for path, paths in sorted(unmatched.items())
        },
        source_line_counts=source_line_counts,
        source_sha256=source_sha256,
        bytecode_sizes=artifact_sizes,
        bytecode_sha256=artifact_sha256,
        exact_relative_pairs=exact_relative_pairs,
    )


def scan_lua_todos(
    root: Path, source_paths: tuple[str, ...]
) -> tuple[dict[str, tuple[int, ...]], Counter[str], dict[str, tuple[tuple[int, str], ...]]]:
    """Inventory visible TODO/FIXME/XXX lines without interpreting them as defects."""
    by_file: dict[str, tuple[int, ...]] = {}
    categories: Counter[str] = Counter()
    unclassified: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for relative in source_paths:
        path = root / SOURCE_ROOT / relative
        try:
            text = path.read_bytes().decode("cp949")
        except UnicodeDecodeError as exc:
            raise ValueError(f"cannot decode Lua source using the observed CP949 encoding: {relative}") from exc
        line_numbers: list[int] = []
        for line_number, line in enumerate(text.splitlines(), 1):
            if not _TODO_MARKER.search(line):
                continue
            line_numbers.append(line_number)
            if "시나리오 추가" in line:
                category = "scenario_list"
            elif "포함파일" in line:
                category = "optional_include"
            elif "캐릭터 초기화" in line:
                category = "character_init"
            elif "스텝이 변경" in line:
                category = "step_change"
            elif "루프 돌기전에" in line:
                category = "loop_start"
            elif "루프를 돌고난 후" in line:
                category = "loop_end"
            else:
                callback = re.search(r"AI_\d+.*?(Explain|Try|Result)Step", line)
                if callback:
                    category = f"{callback.group(1).casefold()}_callback"
                else:
                    category = "unclassified"
                    unclassified[relative].append((line_number, line.strip()))
            categories[category] += 1
        if line_numbers:
            by_file[relative] = tuple(line_numbers)
    return by_file, categories, {
        path: tuple(rows) for path, rows in sorted(unclassified.items())
    }


LUA_TODO_REVIEW_NOTES = {
    "minigame/2Pointshoot/Scenario.lua": "2／4 人 scenario table 與主要 step/update 程式並存；多數 TODO 是 include、清單或可選 lifecycle 擴充提示。",
    "minigame/3Pointshoot/Scenario.lua": "結構與 2Pointshoot 相近；場景表及 step/update 程式存在，TODO 文字本身不表示缺少場景或事件行為。",
    "minigame/Block/Scenario.lua": "兩個 ExplainStep handler 的 TODO 後只有 block-commented 範例；屬可檢視的 no-op 候選，但不知該 step 是否需要角色動作。",
    "minigame/Boxout/Scenario.lua": "ExplainStep handler 為空；舊 AI_2 Try 範例在 block comment 中，另有 active ShooterUpdateTry；需以角色／step 路徑判定，不把註記等同缺漏。",
    "minigame/Divecatch/Scenario.lua": "Explain／Result handler 呼叫 stop；Try handler 分派 blocker、shooter、passer helper，周邊計時與 step reset 亦有實作。",
    "minigame/Doubleclutch/Scenario.lua": "Explain／Result handler 呼叫 stop，Try handler 有角色／情境分支；TODO 是 handler 標籤，不代表函式沒有邏輯。",
    "minigame/Faceup/Scenario.lua": "ExplainStep handler 為空；Result handler、計時與 step-change 區段另有程式。是否需要 Explain 動作未由靜態證據決定。",
    "minigame/Powerdrible/Scenario.lua": "ExplainStep handler 為空；AI_2 與共用角色 Try handler 含分支邏輯，TODO 文字對 AI 編號也有複製殘留。",
    "minigame/Rebound/Scenario.lua": "Explain／Try／Result 路徑可見 stop 或 shooter/pass helper 分派；TODO 標籤不等同空 handler。",
    "minigame/Screen/Scenario.lua": "TODO 分布於場景清單、結果與 lifecycle hook；至少 Result handler 有分支邏輯。",
    "minigame/Shootmark/Scenario.lua": "ExplainStep handler 為空；Try／Result helper 與 step reset 有邏輯，需確認 Explain 是否預期無動作。",
    "minigame/Steal/Scenario.lua": "ExplainStep handler 為空，StepChange 目前只更新 step number；Try 區段有決策邏輯。兩個 no-op 候選不單獨構成缺漏證據。",
    "minigame/TipinShoot/Scenario.lua": "Scenario、AI_2／共用角色 Try 與 StepChange 都有實際處理；loop-end hook 是空的通用擴充點。",
    "minigame/base.lua": "明確共用範本：scenario 僅列 End、AI_CHARACTER_NUM 預設 0，含多個通用空 callback；目前 32 個 .lub 的 embedded source names 未引用它。不得直接等同已載入遊戲內容或缺功能。",
}


def _readme_compiler_claim(root: Path) -> str:
    readme = (root / "work_dreamAI" / "Batch" / "JCE_README.txt").read_text(encoding="utf-8-sig")
    match = re.search(r"luac\.exe\s*\(version\s+([^\)\r\n]+)\)", readme, re.IGNORECASE)
    if not match:
        raise ValueError("JCE_README.txt no longer contains the documented luac.exe version claim")
    return match.group(1).strip()


def _batch_scripts_in_checkout(root: Path) -> tuple[str, ...]:
    ignored_dirs = {
        ".git", ".cache", ".venv", "venv", "__pycache__", "node_modules",
        "build", "dist", "target",
    }
    found: list[str] = []
    for current, directories, filenames in os.walk(root):
        current_path = Path(current)
        relative = current_path.relative_to(root)
        directories[:] = [name for name in directories if name not in ignored_dirs]
        for name in filenames:
            if Path(name).suffix.casefold() in {".bat", ".cmd"}:
                found.append((relative / name).as_posix())
    return tuple(sorted(found, key=str.casefold))


def _toolchain_evidence(root: Path) -> dict[str, object]:
    batch_dir = root / "work_dreamAI" / "Batch"
    readme_path = batch_dir / "JCE_README.txt"
    compiler_path = batch_dir / "luac.exe"
    dll_path = batch_dir / "lua5.1.dll"
    if not all(path.is_file() for path in (readme_path, compiler_path, dll_path)):
        raise FileNotFoundError("expected JCE README, luac.exe, and lua5.1.dll in work_dreamAI/Batch")

    readme = readme_path.read_text(encoding="utf-8-sig")
    compiler = compiler_path.read_bytes()
    dll = dll_path.read_bytes()
    decompilation = (root / "FreeStyleU_DEVM.exe.c").read_bytes()
    expected_batch = batch_dir / "dreamAI_compile.bat"
    batch_scripts = _batch_scripts_in_checkout(root)
    if not all(token in readme for token in (
        "2007 09 05", "dreamAI_compile.bat", "../work_dreamAI/script", "../dreamAI/"
    )):
        raise ValueError("JCE README no longer contains the observed date, batch name, and source/output paths")
    if b"Lua 5.0" not in compiler or b"lua-5.0\\release\\luac.pdb" not in compiler.lower():
        raise ValueError("luac.exe no longer contains the observed Lua 5.0/compiler-PDB markers")
    if b"Lua 5.1.1" not in dll:
        raise ValueError("lua5.1.dll no longer contains the observed Lua 5.1.1 version marker")
    if b"Lua 5.0" not in decompilation:
        raise ValueError("client decompilation no longer contains the observed Lua 5.0 string")
    return {
        "readme_claim": _readme_compiler_claim(root),
        "compiler_has_lua50_marker": True,
        "compiler_has_lua50_pdb_marker": True,
        "dll_has_lua511_marker": True,
        "client_decompilation_has_lua50_marker": True,
        "expected_batch_exists": expected_batch.is_file(),
        "batch_scripts": batch_scripts,
    }


def _inline_paths(paths: tuple[str, ...]) -> str:
    if not paths:
        return "—（沒有與目前 source tree 相符的 embedded source-name hit）"
    return ", ".join(f"`{path}`" for path in paths)


def render_document(root: Path = ROOT) -> str:
    inventory = scan_lua_assets(root)
    todo_by_file, todo_categories, unclassified_todos = scan_lua_todos(root, inventory.source_paths)
    evidence = _toolchain_evidence(root)
    source_total = len(inventory.source_paths)
    bytecode_total = len(inventory.bytecode_paths)
    referenced_total = len(inventory.referenced_sources)
    unreferenced_total = len(inventory.unreferenced_sources)
    todo_total = sum(len(lines) for lines in todo_by_file.values())
    if set(todo_by_file) != set(LUA_TODO_REVIEW_NOTES):
        raise ValueError("Lua TODO source set changed; review/update LUA_TODO_REVIEW_NOTES")
    unique_headers = sorted({header.hex(" ") for header in inventory.bytecode_headers.values()})
    if {header[:6] for header in inventory.bytecode_headers.values()} != {b"\x1bLua\x50\x01"}:
        raise ValueError("current .lub assets no longer all use the observed Lua 5.0 / format 1 header")
    source_lines = sum(inventory.source_line_counts.values())
    exact_pair_count = len(inventory.exact_relative_pairs)
    unmatched_debug_total = sum(len(paths) for paths in inventory.unmatched_debug_paths.values())
    batch_scripts = evidence["batch_scripts"]
    batch_finding = (
        "全 checkout 的既有檔案搜尋未找到 `.bat`／`.cmd`。"
        if not batch_scripts
        else "找到以下 batch/cmd files：" + ", ".join(f"`{path}`" for path in batch_scripts) + "。"
    )

    lines = [
        "# 11 — Lua source／bytecode build-lineage audit",
        "",
        "> 本頁只記錄倉庫內可重現的靜態證據。它不是官方建置規格，也不宣稱已從目前 `.lua` 重建或驗證任何 `.lub`。原始 Lua／bytecode／Batch 資產未修改。",
        "",
        "## 摘要與結論",
        "",
        f"- `work_dreamAI/Script/` 有 **{source_total} 個 `.lua`**（{source_lines:,} source lines）；`dreamAI/script/` 有 **{bytecode_total} 個 `.lub`**。",
        f"- 以 Lua bytecode 內嵌的 debug source-name 字串做 Windows-style case-insensitive path 對帳，**{referenced_total}/{source_total} 個 source path** 出現在至少一個 `.lub`；另 **{unreferenced_total} 個**沒有在目前 {bytecode_total} 個 artifact 中找到相符 debug source name。這是 path/name 關聯，不是 content/hash 相等證明，也不能單獨判斷 source 是否 unused、template 或功能缺漏。",
        f"- **{bytecode_total}/{bytecode_total} 個 `.lub`** 都有 magic bytes `1B 4C 75 61`；目前 header 組合：{'; '.join(f'`{header}`' for header in unique_headers)}。Lua 5.0 bytecode version marker 為 `0x50`、format 為 `0x01`。",
        f"- 僅 **{exact_pair_count} 組** source／`.lub` 在相對路徑與 stem 上完全相同；多數 artifact 的 debug source map 是多對一／一對多，不能按檔名假設一份 source 對一份 bytecode。",
        "- JCE README 的版本宣告、同目錄 compiler、同目錄 DLL 和 bytecode header **互相衝突**；README 提到的 `dreamAI_compile.bat` 不在 checkout。原始 compile command、完整 input ordering、flags、compiler provenance、source-bytecode content identity 均未能確證。",
        "",
        "## 建置工具版本證據（靜態）",
        "",
        "| 證據物 | 觀察 | 可支持／不能支持的結論 |",
        "|---|---|---|",
        f"| `work_dreamAI/Batch/JCE_README.txt` | 2007-09-05 註記；宣稱 `luac.exe` version **{evidence['readme_claim']}**；來源 `../work_dreamAI/script`、輸出 `../dreamAI/`，並列出 `dreamAI_compile.bat`。 | Windows 路徑大小寫可與 checkout 的 `work_dreamAI/Script/` 對應；路徑與指令仍是 README claim，無法取代缺失的 batch file 或驗證工具實際版本。 |",
        f"| `work_dreamAI/Batch/luac.exe` | 目前二進位含 `Lua 5.0` 字串，且 PDB pathname suffix 指向 `lua-5.0\\Release\\luac.pdb`。 | 與 README 的 5.1 宣告不一致；只說明這個 checked-in EXE 的內嵌標記，不能證明它就是原 `.lub` 的產生者或完整可重現 build。 |",
        f"| `work_dreamAI/Batch/lua5.1.dll` | 內嵌版本字串為 **Lua 5.1.1**；是另一個檔案。 | 不足以證明 `luac.exe` 使用它、遊戲載入它，或它曾產生目前 `.lub`；用途仍未知。 |",
        f"| `dreamAI/script/*.lub` | {bytecode_total}/{bytecode_total} 個 header 均為 Lua 5.0 marker `0x50`, format `0x01`（header 見下表）。 | 強烈支持目前 artifact 是 Lua 5.0 格式；不驗證其 chunks 可由現有 runtime 執行，也不提供 byte-for-byte source match。 |",
        "| Client 靜態字串 | `FreeStyleU_DEVM.exe.c` 的 client binary/decompilation 有 `Lua 5.0` 字串。 | 與 `.lub` 版本相容的靜態線索，不是執行期載入／執行測試。 |",
        f"| `work_dreamAI/Batch/dreamAI_compile.bat` | **{'存在' if evidence['expected_batch_exists'] else '缺失'}**；{batch_finding} | 無法恢復 README 所述實際命令、參數、輸入順序、錯誤處理或輸出覆寫政策。 |",

        "",
        "**操作決定：** 不以 5.1 DLL、README 宣告或 `luac.exe` 單一版本字串猜選 compiler；在原始 build script／可信 toolchain／stock-client 驗證到位前，不執行 compiler，也不覆寫任何 `.lub`。",
        "",
        f"## `.lua` → `.lub` embedded source-name 對照（完整 {source_total}-source inventory）",
        "",
        "資料來源是各 `.lub` 中的可列印 Lua debug source-name。工具將路徑分隔符正規化，並以 case-insensitive key 對應此 Windows 專案的 source tree；表中的 `.lub` 路徑相對於 `dreamAI/script/`。SHA-256 欄是本次盤點資產的 fingerprint，不構成 source／bytecode 內容對應或相等的證明。",
        "",
        "| Source `.lua`（相對 `work_dreamAI/Script/`） | Source SHA-256 | 出現該 source-name 的 `.lub` artifact（相對 `dreamAI/script/`） |",
        "|---|---|---|",
    ]
    for source in inventory.source_paths:
        lines.append(
            f"| `{source}` | `{inventory.source_sha256[source]}` | "
            f"{_inline_paths(inventory.source_to_bytecode[source])} |"
        )

    lines.extend((
        "",
        "## `.lub` artifact headers and fingerprints",
        "",
        "| Artifact（相對 `dreamAI/script/`） | Bytes | 12-byte header | Artifact SHA-256 | 對帳到的 source path 數 |",
        "|---|---:|---|---|---:|",
    ))
    for artifact in inventory.bytecode_paths:
        header = inventory.bytecode_headers[artifact].hex(" ")
        lines.append(
            f"| `{artifact}` | {inventory.bytecode_sizes[artifact]:,} | `{header}` | "
            f"`{inventory.bytecode_sha256[artifact]}` | {len(inventory.bytecode_to_source[artifact])} |"
        )

    lines.extend((
        "",
        f"## 沒有 embedded path hit 的 source files（{unreferenced_total}）",
        "",
    ))
    if inventory.unreferenced_sources:
        lines.extend(f"- `{path}`" for path in inventory.unreferenced_sources)
    else:
        lines.append("- （無）")
    lines.extend((
        "",
        "這些檔案可能是模板、未使用／舊版來源、由別的資產載入，或與 bytecode source label 不同；目前證據無法在這些解釋間裁決。尤其 `minigame/base.lua` 的 TODO/template 註記不能單獨證明對應 bytecode 缺漏；反過來，source path 不出現在 `.lub` debug strings 也不證明它安全可刪。",
        "",
        "## TODO／工作流程註記逐檔盤點",
        "",
        f"CP949 解碼掃描 `work_dreamAI/Script/**/*.lua` 共找到 **{todo_total} 個 TODO/FIXME/XXX marker**，分布在 **{len(todo_by_file)} 個檔案**。此表列每個命中行；「review note」是 code-neighborhood 靜態複核，不是完整 Lua parser、call-graph 或 runtime 驗證。",
        "",
        "### 依情境／生命週期分組",
        "",
        "| 註記類型 | 數量 | 靜態解讀 |",
        "|---|---:|---|",
    ))
    todo_labels = (
        ("scenario_list", "Scenario table 擴充提示", "資料／情境清單提示；不表示已列情境缺失。"),
        ("optional_include", "可選 include 提示", "只表示可加入額外 include；對應 include 行目前是註解。"),
        ("character_init", "角色初始化擴充提示", "多數位於初始化函式內；需看 TODO 後是否已有一般初始化流程。"),
        ("explain_callback", "ExplainStep callback 標籤", "有些 handler 為空、有些呼叫 stop；需確認該角色／步驟是否需要動作。"),
        ("try_callback", "TryStep callback 標籤", "多處緊接情境分支或 helper dispatch；不能因註記判為空 handler。"),
        ("result_callback", "ResultStep callback 標籤", "多處緊接 stop 或結果處理；標籤不等於未完成。"),
        ("loop_start", "UpdateStartLoop 擴充提示", "計時器更新後的可選 hook 提示。"),
        ("step_change", "StepChange 擴充提示", "需與下方 step reset／key release 邏輯一起閱讀。"),
        ("loop_end", "UpdateEndLoop 擴充提示", "常見空的可選 loop-end hook；是否必須執行未知。"),
    )
    for category, label, interpretation in todo_labels:
        lines.append(f"| {label} | {todo_categories.get(category, 0)} | {interpretation} |")
    if todo_categories.get("unclassified", 0):
        lines.append(
            f"| 未分類新註記 | {todo_categories['unclassified']} | "
            "需人工分類；generator 不把未知詞句套進既有類別。 |"
        )

    lines.extend((
        "",
        "### 含 TODO 的 14 個 source／scenario 檔",
        "",
        "| Source file | TODO count／line anchors | Embedded `.lub` source-name hit | Scenario／workflow 交叉複核 |",
        "|---|---|---|---|",
    ))
    for source, line_numbers in todo_by_file.items():
        line_links = ", ".join(
            f"[L{line}](../{SOURCE_ROOT.as_posix()}/{source}#L{line})" for line in line_numbers
        )
        lines.append(
            f"| `{source}` | {len(line_numbers)} ({line_links}) | "
            f"{_inline_paths(inventory.source_to_bytecode[source])} | {LUA_TODO_REVIEW_NOTES[source]} |"
        )
    lines.extend((
        "",
        "**複核邊界：** TODO 註記中的 `Explain/Try/Result` 通常是 handler 位置標籤；本次逐檔確認其中既有空函式，也有 `stop()`、分支或 helper 呼叫。空的 Explain／StepChange／loop-end hook 可能是刻意 no-op，也可能需要在特定 minigame step 執行操作，現有 source 與 debug-name inventory 無法裁決。相反地，註記下方出現程式碼也只證明有靜態 body，不證明該 callback 會被呼叫或玩法正確。",
        "",
        "## 建置缺口與安全界線",
        "",
        "- Batch README 期待的 script 在現有 checkout 不存在；工具版本資料互相矛盾。無法用目前材料證明 71 個 source 全是必需輸入、32 個 `.lub` 是否涵蓋所有可載入腳本、原始 compiler options，或每個輸出與目前 source bytes 同版。",
        "- 沒有可用的 native Lua／luac、Lua 5.0 runtime 或 Wine；本次僅讀取檔案 hashes、header／debug strings、PE marker 與 decompilation，不 load/execute `.lub`。因此 chunk validity、source-bytecode semantic equivalence、Lua runtime reachability、TODO hook 是否被呼叫和 stock-client gameplay 都仍未驗證。",
        "- 重新建立可接受的 build baseline 前，應先找回原始 batch／等價 command manifest；用隔離目錄輸出，核對 compiler version、輸入序列、options、輸出 path、既有 `.lub` hashes，最後以相同 client build 做載入測試。不可直接試編譯到 `dreamAI/script/`。",
        "- **Freshness 2026-12-05**：本頁 hashes、path map、header 與 TODO inventory 由 `gen_lua_build_map.py` 在本地重新盤點生成；這是靜態資產／註記快照，不代表重新編譯，也不改變 H-31 的 2026-12-05 歷史日期或任何 stock-client／官方／runtime 證據狀態。",
        "",
        "## 可重現檢查",
        "",
        "```bash",
        "python3 tools/re/gen_lua_build_map.py --check",
        "```",
        "",
        "`--check` 比對本頁與目前 source bytes/hashes、debug-name/header inventory、TODO lines 及工具標記；它不產生／改寫 `.lub`。若 source／bytecode asset 改動或工具鏈證據改變，先審查差異與本文限制，再明確重生此頁。",
        "",
    ))

    if unmatched_debug_total:
        lines.extend((
            "## Bytecode source names 未能對回目前 source tree",
            "",
            "| Artifact | Embedded source name |",
            "|---|---|",
        ))
        for artifact, names in inventory.unmatched_debug_paths.items():
            for name in names:
                lines.append(f"| `{artifact}` | `{name}` |")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the generated Markdown is stale")
    args = parser.parse_args(argv)
    output = ROOT / OUTPUT_PATH
    rendered = render_document(ROOT)
    if args.check:
        if not output.is_file() or output.read_text(encoding="utf-8") != rendered:
            print(f"stale or missing Lua build map: {output.relative_to(ROOT)}", file=sys.stderr)
            return 1
        print("PASS Lua build/source map: source/bytecode hashes, debug names, headers, TODO inventory, and tool markers match")
        return 0
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {output.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
