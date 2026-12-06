# `tools/re/` — FreeStyle TW 2013-04-16 逆向工程工具箱

純 Python 3（僅使用標準函式庫）的靜態分析工具與 TCP 編解碼參考實作。
所有腳本皆以自身位置推算倉庫根目錄（`HERE = .../tools/re`，`ROOT = dirname(dirname(HERE))`），可在任意工作目錄下執行。

## 輸入檔

- `ROOT/FreeStyleU_DEVM.exe.c`（Hex-Rays 9.5 反編譯輸出，1,898,269 行，59,141 個函式）
- `ROOT/FreeStyleU_DEVM.exe`（PE i386；主要區段 `file_off == VA - 0x400000`）
- `ROOT/*.pak`（JCE PGFN v2 封裝；供 `unpack_pgfn.py` 解出字串與腳本）

## 完整重現流程

在倉庫根目錄執行（總耗時約 10 秒）：

```bash
python3 tools/re/build_index.py        # 1.9s  -> index.json, defs.txt, xrefs.json, classes.txt
python3 tools/re/build_inventory.py    # ~2s   -> inventory.json（使用 switchwalk.py）
python3 tools/re/build_tcp_report.py   # 4.0s  -> tcp_layouts.json（使用 analyze_tcp.py）
python3 tools/re/analyze_p2p.py        # ~2s   -> p2p_layouts.json
python3 tools/re/gen_docs_tables.py    # 0.8s  -> docs/appendix-tcp-{c2s,s2c}.md, docs/appendix-p2p.md
python3 tools/re/tcp_codec.py          # <0.1s -> TCP codec 自我測試
```

基準輸出（2013-04-16 客戶端）：
- `inventory.json`：116 個 TCP dispatcher、**501** 個 S->C ID、**1,242** 個綁定、**0** 未解析區間；**954** 個 C->S 發送點（**414** 個常數 PID）；**159** 個 P2P `(dir,pid)`。
- `tcp_layouts.json`：**928 / 954** 靜態長度；與 inventory 比對 **813 一致 / 0 不一致 / 0 越界**；S->C 429 個有直接讀取、72 個無直接讀取（分類見 `docs/04-tcp-packet-families.md`）。
- `p2p_layouts.json`：**111** 個 ID（`exact=81, mismatch=1 (6501 死碼 sender), no_counterpart=29, relay_verified=48, relay_mismatch=1 (1300 迴圈展開)`）。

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

## 模組與產物說明

- `cparse.py`：核心解析器。載入 `FUNCS` / `BODIES` / `ADDR2IDX`（**8 碼大寫 hex key**，例如 `'00C6F080'`），提供 `parse_int`、`parse_locals`、`split_args`、`find_calls`、`eval_stack_expr(expr, locs, ptr_only=False)`、`eval_len_expr`。
- `switchwalk.py`：switch/jump-table 模擬走訪（處理 `goto`、case fallthrough、`&&` 條件），避免對全檔做 O(N²) 搜尋。
- `analyze_tcp.py`：C->S 發送緩衝寫入模擬與 S->C payload 解引用分析。長度推導支援游標差分 `ptr_only=True`、`ptr_span`、`type_size` 與 `elem_scale`（處理 `(T*)var` 轉型與陣列元素大小）。
- `analyze_p2p.py`：`CPacketDecomposer` / `CPacketComposer` 操作序列抽出（`u8/u16/w32/f32/bytes/loop/cond`），提供 `norm_lsig` 正規化佈局字串供收發／中繼交叉比對。
- `tcp_codec.py`：**可直接 import 的 `CTCPPacketCoder` Python 移植**（`TCPCodec`、`build_handshake_11`、明文 `10`/`12` helper），位元組級對齊 `objdump` 驗證結果。
- `gen_docs_tables.py`：內含人工驗證的 `TCP_SEM` / `P2P_SEM` / `FAMILY_DESC` 語義字典，合併自動抽出結果產生 `docs/appendix-*.md`。
- `A25300.txt`：`CLogicLayer_Game::sub_A25300`（H2C 主路由）的 66 個常數 PID 走訪快照。
- `game_strings.txt` / `packet_strings.txt` / `ida_str_vars.txt`：`.rdata` 字串位址表、封包 handler 內引用的 `T_MSG_*` 表、IDA 字串變數名表。
- `extracted/`：由 PGFN `.pak` 解出的**原始 bytes** 參考資料（`text_data/text.txt.utf8` 含 4,102 條繁中 `T_MSG_*`，以及 `specialcharacter_info/charactermotion.bml` 動作表等）。注意：原始 `.txt` 為 CP950，`.bml` 為 `XOR 0xFF` XML（直接對 bytes 做 Latin-1→UTF-8 轉碼會毀損，請用 `--decode-bml` 或先 `b ^ 0xFF` 再以 CP950 解碼）。

## 維護注意事項（勿回退的修正）

1. `build_inventory.py` 中 `CLogicLayer_Game_TCP` 的 vtable 必須使用 **`0x10ACF9C`**（`GamePlayGround`），否則會漏 20 個 handler。
2. `analyze_tcp.py` 計算指標相減長度時必須保留 `ptr_only=True` 與 `elem_scale`；不可簡化為把 `void*` / `HANDLE` 當成 4B/8B 元素。
3. `analyze_p2p.py` 比對函式名需區分大小寫（`sub_C6F*`），且不可把底層 transport 內聯進 relay handler。
4. `cparse.py` / `show.py` / `pe.py` / `build_index.py` / `gen_docs_tables.py` 的倉庫根目錄是 **`dirname(dirname(HERE))`**（不是 `dirname(HERE)`，後者是 `tools/`）。
