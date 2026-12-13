# `tools/re/` — FreeStyle TW 2013-04-16 逆向工程工具箱

純 Python 3（僅使用標準函式庫）的靜態分析工具與 TCP 編解碼參考實作。
所有腳本皆以自身位置推算倉庫根目錄（`HERE = .../tools/re`，`ROOT = dirname(dirname(HERE))`），可在任意工作目錄下執行。

## 輸入檔

- `ROOT/FreeStyleU_DEVM.exe.c`（Hex-Rays 9.5 反編譯輸出，1,898,268 行，59,141 個函式）
- `ROOT/FreeStyleU_DEVM.exe`（PE i386；主要區段 `file_off == VA - 0x400000`）
- `ROOT/*.pak`（JCE PGFN v2 封裝；供 `unpack_pgfn.py` 解出字串與腳本；完整 metadata-only index 由 `asset_inventory.py`
  產生）

## 完整重現流程

在倉庫根目錄執行；完整 source-derived chain 單次約 20 秒，實際耗時依主機而異；後續測試與稽核另需時間：

```bash
# 生成索引、封包分析與文件附錄
python3 tools/re/build_index.py        # 1.9s  -> index.json, defs.txt, xrefs.json, classes.txt
python3 tools/re/build_inventory.py    # ~2s   -> inventory.json（使用 switchwalk.py）
python3 tools/re/unpack_pgfn.py text_data.pak # 9 raw text tables -> tools/re/extracted/text_data/
python3 tools/re/convert_text_sidecars.py # strict CP950/CP932 UTF-8 sidecars
python3 tools/re/convert_text_sidecars.py --check # compare existing sidecars with archive-derived bytes; read-only
python3 tools/re/build_tcp_report.py   # 4.0s  -> tcp_layouts.json（使用 analyze_tcp.py）
python3 tools/re/analyze_p2p.py        # ~2s   -> p2p_layouts.json
python3 tools/re/gen_docs_tables.py    # 0.8s -> docs/appendix-tcp-{c2s,s2c}.md, docs/appendix-p2p.md
python3 tools/re/gen_packet_audit_matrix.py # -> docs/10-packet-audit-matrix.md (all-ID cross-index)
python3 tools/re/gen_lua_build_map.py     # -> docs/11-lua-build-lineage.md (read-only source/bytecode provenance + TODO inventory; no compile)
python3 tools/re/asset_inventory.py       # -> tools/re/asset_inventory.json + docs/appendix-client-asset-index.md (metadata/signatures only; no extraction)
python3 tools/re/tcp_codec.py          # <0.1s -> TCP codec 自我測試

# Compile the registered Python modules.
python3 -m py_compile server/*.py tools/re/*.py

# current combined suite: 180 tests (48 server smoke + 132 RE, including 52 audit tests)
python3 -W error::ResourceWarning -m unittest \
  server.test_smoke \
  tools.re.test_analyze_tcp tools.re.test_switchwalk tools.re.test_text_sidecars \
  tools.re.test_audit_coverage tools.re.test_lua_build_map tools.re.test_asset_inventory -v

# Optional manifest-wide ItemShop/PakNum/BML join and its separate focused tests.
python3 tools/re/item_archive_join.py
python3 -m unittest tools.re.test_item_archive_join -v  # 7 supplemental tests; excluded from the registered suite

# Verify the scoped asset index and repository evidence/coverage guards.
python3 tools/re/asset_inventory.py --check
python3 tools/re/audit_coverage.py

# Optional tracked-diff whitespace check (does not include untracked files).
git diff --check HEAD -- docs server tools/re/*.py tools/re/*.json
```

`asset_inventory.py` is scoped to supplied client/IDA inputs: it excludes `.git/`, `docs/`, both implementations
(`server/` and `server-ts/`), `tools/`, standard tooling/cache/virtualenv directories (including `__pycache__/` and
`.ruff_cache/`), symlinks, and root project metadata files (`.gitignore`, `ruff.toml`);
project source files must not inflate client-asset counts.
`audit_coverage.py` scans all current-worktree `.py`, `.md`, and `.json` files under
`docs/`, `server/`, and `tools/re/` (including untracked files) for trailing spaces/tabs. Source-exact client assets and
extracted text tables are excluded because their whitespace/line endings are input data, not formatting to normalize.
Its unfinished-code scans separately walk repository-wide Python sources (not only `server/` and `tools/re/`) and
TypeScript sources (`.ts/.tsx/.mts/.cts`), pruning `.git`, virtualenv, cache, dependency, and generated build
directories; mutation regressions confirm that future files outside the current code roots are included. The Python pass
uses tokenizer/AST checks; the TypeScript pass is a small lexical heuristic for comment markers, empty
function/method/arrow bodies, explicit not-implemented throws, and literal-false branches. It blanks ordinary strings
but is not a TypeScript parser, does not analyze template interpolation or runtime reachability, and cannot prove
implementation completeness or absence of unregistered requirements. `git diff --check` is supplemental and only sees
tracked diffs. `test_text_sidecars` reads the nine `.txt` tables directly from `text_data.pak`, writes temporary
sidecars, and checks strict decoding/round-trip integrity; it does **not** require a pre-generated `tools/re/extracted/`
tree. Extraction and UTF-8 sidecars remain available for manual RE and are regenerable:

```bash
python3 tools/re/unpack_pgfn.py text_data.pak
python3 tools/re/convert_text_sidecars.py
```

原始封包 sidecars 的尾端空白／CRLF 會按 `.pak` bytes 忠實保留；whitespace 檢查只針對程式碼、JSON 與文件。

基準輸出（2013-04-16 客戶端）：

- `inventory.json`：116 個 TCP dispatcher、**501** 個 S->C ID、**1,242** 個綁定、**0** 未解析區間；**954**
  個 C->S 發送點（**414**
  個常數 PID）；**159** 個 P2P `(dir,pid)`。此統計尚未合併基底 routine
  `sub_5EB290`：它分派 69 個 PID（47 與 inventory 重疊、22 個新增；聯集為
  523 個不同 S->C PID）。
- `tcp_layouts.json`：**825 / 954** loop-aware 靜態長度；inventory 舊欄位有 **805** 筆整數長度，逐發送點一對一核對
  **805/805 相符**，另解出
  **20** 筆；**0 矛盾／0 越界**。先前的 `813` 是粗鍵 `(function, PID, len_raw)` 對重複 send sites 形成 Cartesian
  join、多算 8
  次的錯誤計數，已撤銷；另有 **129** 筆 symbolic/non-static length records；其中 PID `6330/6343/6345` 共 **54**
  筆 conditional cursor sends，18 個 source template 已交叉核成 `16/17B`、`15/16B`、`15/16B` 條件長度；其餘 **75**
  筆 non-conditional records
  已全數 source-reviewed（33 個數字 PID key＋2 個 variable-PID key，前 23 筆＋本輪新增 52 筆，0 筆待覆核）。129
  筆均保留原有公式，不升格為單一固定長度／server contract；PID `6382` u16 count 來源／上界及 runtime/server
  semantics 仍待證。inventory 範圍內
  S->C 429 個有直接讀取、72 個無直接讀取（分類見 `docs/04-tcp-packet-families.md`）。
- `p2p_layouts.json`：**111** 個
  ID（`exact=81, mismatch=1 (6501 unresolved sender discrepancy), no_counterpart=29,
  relay_verified=49, relay_mismatch=0`）。
  PID
  `1300`
  的 relay write 與 H2C read 在識別 Hex-Rays `` `name' `` pseudo-function 後可正確抽出迴圈並對齊；PID `6501` 的 25B
  sender 對 22B reader mismatch 保留，且 sender direction/role
  未證。`A4BB00` 的唯一 direct caller `A4B600` 無 direct caller，掃描的 PE VA/RVA pointers／RTTI
  vtables 未找到入口，完整 `.text` direct CALL/JMP sweep 亦未找到呼叫 `A4B600`
  的 transfer；這只支持「strong static orphan candidate」，不能證明 runtime unreachable/dead code。
- `docs/10-packet-audit-matrix.md`：由 `gen_packet_audit_matrix.py` 產生的全 PID cross-index，逐列覆蓋 C2S 418 keys（414
  numeric + 4 variable）、S2C 501 layer/global IDs、base 69 IDs／70 actions、P2P 111 IDs；同時分開 159 個 P2P
  `(direction,PID)` keys／382 個 dispatcher-to-handler route records、208 composer sites 與 analyzer function
  records。`--check` 及 `audit_coverage.py` 會驗證 C2S key/site count 對帳、S2C bindings/base routes、P2P ID
  sets 和 structural match snapshot；neighbor/layout match 不作 server-contract 判斷。

## 查詢工具

| 指令 | 用途 | 範例 |
|---|---|---|
| `show.py <hex_or_name>` | 顯示函式完整反編譯碼（附 1-based `.c` 行號） | `python3 tools/re/show.py 72AF20` |
| `xref.py <hex_or_name> [callers\|callees]` | 查詢直接呼叫者 / 被呼叫者 | `python3 tools/re/xref.py C6E600` |
| `switchwalk.py <hex8> ...` | 走訪單一 switch dispatcher，列出 PID → handler/呼叫 | `python3 tools/re/switchwalk.py 00A25300` |
| `pe.py str <va> [len]` / `dwords <va> <n>` / `rtti <name>` | 讀取 PE 字串、連續 dword（自動解字串指標）、RTTI TypeDescriptor | `python3 tools/re/pe.py dwords 0x118D230 12` |
| `vtable.py <class_substr> [slot]` | 列出類別 vtable（已過濾 `_purecall`）與 slot 對應函式 | `python3 tools/re/vtable.py CLogicLayer_GamePlayGround 43` |
| `str2pid.py [lo_va hi_va regex]` | 由 UI/錯誤字串位址反查引用它的封包 handler 與 PID | `python3 tools/re/str2pid.py 0x107A000 0x1080000 MATCH` |
| `unpack_pgfn.py <pak> [out_dir] [--decode-bml]` | 解開 PGFN v2 `.pak`（`count@24`、entry 自 `@28` 起 `16B {nlen,data_off,data_len,next_off}+name+data`；預設輸出原始 bytes 至 `tools/re/extracted/<name>/`，`--decode-bml` 將 `XOR 0xFF` 的 `.bml` 轉為 `.xml`）；亦可 `from unpack_pgfn import iter_entries` | `python3 tools/re/unpack_pgfn.py text_data.pak` |

重新從 `text_data.pak` 解包後，可用 `python3 tools/re/convert_text_sidecars.py` 產生嚴格解碼的 UTF-8 sidecars（預設
CP950；`managername.txt`、`managerscript.txt`
使用 CP932）。轉碼採 strict，遇到未支援位元組會失敗，不會把原始檔改寫或以 U+FFFD 靜默替代。

## 模組與產物說明

- `item_archive_join.py`：read-only 對帳 `asset_inventory.json` 完整清單中的所有 `item*.pak`，解析
  `itemshop.txt`、numeric BML IDs、`sub_9A9850` exact／last-digit-1／direct fallback 模型，並比對 local catalog
  overwrite。會驗證 archive hashes／entry counts；不輸出 payload、不宣稱 client PAK precedence。用
  `python3 tools/re/item_archive_join.py` 執行，或跑獨立的 7 個
  focused tests。
- `cparse.py`：核心解析器。載入 `FUNCS` / `BODIES` / `ADDR2IDX`（**8 碼大寫 hex key**，例如 `'00C6F080'`），提供
  `parse_int`、`parse_locals`、`split_args`、`find_calls`、`eval_stack_expr(expr, locs, ptr_only=False)`、
  `eval_len_expr`。
- `switchwalk.py`：switch/jump-table 模擬走訪（處理 `goto`、連續空 case 的 fallthrough 與明確 `break` 邊界、`&&`
  條件），並正規化 Hex-Rays `` `pseudo-function' ``
  引號，避免單引號令後續控制流程被吞成一個 statement；避免對全檔做 O(N²) 搜尋。`test_switchwalk.py` 鎖定 `sub_5EB290`
  的 69 個 PID、IDA 引號後的
  loop parsing，以及 PID `1300` relay/reader layout 對帳。
- `build_inventory.py` / `build_tcp_report.py`：分析 TCP dispatcher、base slot[43] 路由與 RTTI 候選。20 筆內層 vtable
  route
  會記錄 `this` receiver 證據、`CGameFactoryImp::sub_59B7B0` 的 owner constructor case selector，以及
  `(slot[43], inner slot)` 在已解析 primary RTTI tables 中的唯一性；這些是靜態建構／表格對照，不等於已證實 runtime
  receiver 型別。
- `analyze_tcp.py`：C->S 發送緩衝寫入模擬與 S->C payload 解引用分析。長度推導支援游標差分
  `ptr_only=True`、`ptr_span`、`type_size` 與
  `elem_scale`（處理 `(T*)var` 轉型與陣列元素大小）；`cparse.eval_len_expr` 對 pointee
  scale 未知的 pointer-minus-integer 保留
  unknown，不猜固定 byte length，以回歸測試鎖定。以 counted-loop 的 initializer／step 推導迭代數；錯誤方向、不可達 `!=`
  target 或迴圈內提早 `break`
  會保留為 unknown／at-most，不把非終止迴圈或提前退出誤報成精確長度。S->C 亦明確處理
  `*((T*)base + N)`，避免把 cast 後的元素位移錯套到原始 `int*`（R16 修正
  `6883` count 的 `@16` 假讀取為 `@4`）；report 以 `combine_read_bounds` 合併 dispatch
  callsite 固定 reads 時保留 handler 的
  symbolic 動態下界，Appendix B 列出每個 PID 的全部動態公式；另 `test_analyze_tcp.py` 逐一核對 `6330/6343/6345` 的 54 筆
  branch-dependent sender lengths 與 18 個反編譯 template，Appendix A 註明可能長度而 `tcp_layouts.json` 保留 symbolic
  cursor expression。
- `analyze_p2p.py`：`CPacketDecomposer` / `CPacketComposer` 操作序列抽出（`u8/u16/w32/f32/bytes/loop/cond`），提供
  `norm_lsig` 正規化佈局字串供收發／中繼交叉比對。
- `tcp_codec.py`：**可直接 import 的 `CTCPPacketCoder` Python 移植**（`TCPCodec`、`build_handshake_11`、明文 `10`/`12`
  helper），位元組級對齊 `objdump` 驗證結果。
- `gen_docs_tables.py`：內含人工驗證的 `TCP_SEM` / `P2P_SEM` / `FAMILY_DESC` 語義字典，合併自動抽出結果產生
  `docs/appendix-*.md`。
- `A25300.txt`：`CLogicLayer_Game::sub_A25300`（H2C 主路由）的 66 個常數 PID 走訪快照。
- `game_strings.txt` / `packet_strings.txt` / `ida_str_vars.txt`：`.rdata` 字串位址表、封包 handler 內引用的 `T_MSG_*`
  表、IDA
  字串變數名表。
- `extracted/`：由 PGFN `.pak` 解出的**原始 bytes** 參考資料（`text_data/text.txt.utf8` 含 4,102 條繁中 `T_MSG_*`，以及
  `specialcharacter_info/charactermotion.bml` 動作表等）。原始封包檔必須保持 bytes 不變；現有 `text_data` 表中 7 個
  `.txt` 為
  CP950、`managername.txt`／`managerscript.txt` 為 CP932（日文）。用 `convert_text_sidecars.py` 產生 `.utf8`
  副本；`.bml` 則為
  `XOR 0xFF` XML（用 `--decode-bml` 或先 `b ^ 0xFF` 再解碼，不可直接轉碼原始 bytes）。

## 維護注意事項（勿回退的修正）

1. `build_inventory.py` 中 `CLogicLayer_Game_TCP` 的 vtable 必須使用 **`0x10ACF9C`**（`GamePlayGround`），否則會漏 20 個
   handler。
2. `analyze_tcp.py` 計算指標相減長度時必須保留 `ptr_only=True` 與 `elem_scale`；不可簡化為把 `void*` / `HANDLE`
   當成 4B/8B 元素。S->C `*((T*)base + N)` 的 cast-before-add 由 `deref_casted_pointer_add()` 單獨辨識，回歸測試位於
   `tools/re/test_analyze_tcp.py`；勿用會重解讀其他 dereference 表達式的廣泛 rewrite 取代。
3. `analyze_p2p.py` 比對函式名需區分大小寫（`sub_C6F*`），且不可把底層 transport 內聯進 relay handler。
4. `cparse.py` / `show.py` / `pe.py` / `build_index.py` / `gen_docs_tables.py` 的倉庫根目錄是
   **`dirname(dirname(HERE))`**（不是 `dirname(HERE)`，後者是 `tools/`）。
