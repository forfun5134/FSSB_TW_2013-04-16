# FreeStyle 街頭籃球 (TW 2013-04-16) — 封包協議參考

由 `FreeStyleU_DEVM.exe` (Hex-Rays 反編譯) 逆向，並以 JCE 官方 FSSB 原始碼
(`iurymds/FreeStyleBasketball`) 的 `FSGameCommon.h` / `PacketDef.h` 交叉核對。

- 封包 ID 總數: **707**（官方名稱 431、server handler 144、client handler 196、exe 分派 431、payload 261）
- 另有 server 14 / client 2 個 ID 只存在於**被官方註解掉的 `case`**（文件標為「(停用)」），不計入上方數字
- 主索引: [packet_reference.md](packet_reference.md)（方向型 payload + exe compose 點）
- 語意總覽: [packet_semantics.md](packet_semantics.md)
- ID 衝突: [id_conflicts.md](id_conflicts.md)（Nexus / Tournament / LoginServer 等未併入的協議層）

## 目錄

1. [協定總覽](protocol_overview.md) — 連線握手、封包框架、加密、分派器
2. [封包總表](packet_reference.md) — 707 ID 主索引
3. [封包語意](packet_semantics.md) — 每個 ID 的用途、payload、狀態
4. [主機層/社群層逐欄](host_layer.md) — 10xxx/11xx/12xx/63xx/64xx/65xx/66xx/67xx
5. [遊戲層封包](game_layer.md) — 7001–7110
6. [登入/大廳/房間流程](login_flow.md) — 封包時序與版本差異
7. [大廳/房間層協定](lobby_room.md) — 3001–3012、6007–6012、6038–6039 逐欄剖析與 exe 分派器
8. [房內層協定](room_layer.md) — 6015–6070 房內封包、6017/6030 版面差異、時序與模擬器實作
9. [C->S 封包](packets_c2s.md) · [S->C 封包](packets_s2c.md) · [其他方向](packets_other.md) — 舊版 410 ID 分類表（c2s 161 + s2c 173 + other 82）
10. [ID 衝突](id_conflicts.md) — 同號不同義的官方協議層（Nexus 1xxx–5xxx、Tournament 11xxx）
11. [缺失與疑慮](gaps.md) — 覆蓋率、推定等級、已知限制（**先讀這份再動手**）
12. [Server 實作](../server_ts/README.md) — TypeScript 7.1 + Bun + SQLite

## 產生方式

```
python3 tools/extract_official_handlers.py # 官方 case→handler（含停用 case → official_handlers_dead.json）
python3 tools/packet_ids.py         # 共享 ID 聯集（gen_reference / gen_ts_ids 共用）
python3 tools/extract_structs2.py   # 官方 source -> tools/structs2.json
python3 tools/build_master.py       # 交鋒比對 -> tools/master_table.json
python3 tools/gen_docs.py           # 產生 packets_{c2s,s2c,other}.md（README 為手寫）
python3 tools/parse_game_dispatch.py # 0xA28430 -> tools/game_dispatch.json
python3 tools/gen_game_doc.py       # game_layer.md 的草稿（該檔為手寫，勿直接覆寫）
python3 tools/extract_compose.py     # sub_C6E600 呼叫點 -> compose_sites.json
python3 tools/gen_reference.py       # 產生 packet_reference.md (707 ID)
python3 tools/extract_dispatchers.py # 11 個分派器 -> dispatch_map_full.json
python3 tools/gen_host_doc.py        # 產生 host_layer.md（含附錄 A 官方送出點）
python3 tools/gen_ts_ids.py          # 產生 server_ts/src/ids.ts
python3 tools/audit_packets.py       # 涵蓋率/缺口核查
python3 tools/check_docs.py           # 文件一致性（ID/名稱、統計數字、連結、表格）
```

## 主要工具

- `tools/packet_ids.py` — **ID 聯集與官方名稱的共用來源**（`gen_reference.py` 與 `gen_ts_ids.py` 都載入它，文件與 TS server 不會漂移）。Nexus `32xxx` 只取該號段，避免 `1xxx–5xxx` 同名不同義污染；`LoginServer/FSLoginCommon.h` 只用來解析 handler 名與補「主表沒用到的號」（見 [id_conflicts.md](id_conflicts.md) §3.4）。
- `tools/extract_official_handlers.py` — 官方 `case` → `Process*()` 對照。**先移除註解**再比對，停用的 case 另存 `official_handlers_dead.json`
- `tools/check_docs.py` — 文件一致性檢查：prose 裡的 `NAME (ID)`、統計數字、相對連結／錨點、表格欄數，全部對 `packet_ids.py` 驗證；同時用 `server_ts/test/vectors.json` 重跑 `server/coder.py`，確認加解密位元組仍與 exe 一致
- `tools/parse_packets.py` — 切分 59,141 個函式、統計封包活動
- `tools/extract_all.py` / `tools/augment_dec.py` — 分派器 case→handler（`0xA4BE60`/`0xA60CD0`）
- `tools/extract_dispatchers.py` — 全部 11 個已驗證分派器 → `tools/dispatch_map_full.json`（含 `v -= base` 偏移還原）
- `tools/build_master.py` — 官方↔反編譯 ID/handler 主表
- `tools/extract_structs2.py` — handler 的 payload 讀寫序列與型別
- `tools/parse_game_dispatch.py` — 遊戲層 0xA28430 分派器 ID→handler
