# FreeStyle TW 2013-04-16 網路協定逆向工程文件

本目錄記錄台服《FreeStyle 街頭籃球》**2013-04-16** 客戶端 `FreeStyleU_DEVM.exe`
的協定與相關資產分析。主要證據為倉庫內 PE 機器碼（`objdump`）、Hex-Rays 9.5 反編譯輸出及可重現的 `tools/re/` 靜態分析。

> **閱讀邊界**：客戶端靜態證據、Python／TypeScript 本地測試、stock-client
> runtime、封包擷取及官方伺服器政策是不同證據層級。loopback 通過不證明真實客戶端相容，也不證明官方
> server contract；尚未取得的 runtime／外部證據一律保留為未結案。

> **狀態**（截至 2026-12-05）：協定文件與 Python server 的已實作路徑有本地回歸；warnings-as-errors Python suite
> **180/180**（`server.test_smoke` **48/48**、RE 回歸 **132/132**、audit tests **52/52**；合併 **180/180**）、TypeScript
> `npm run typecheck` 通過且 Bun 1.4.5 **46 pass／0 fail／842 expect calls**。正式 F/M/D/H 清冊共 **112
> IDs／30 未結案**（30 個非 ✅ blockers）；`ServerConfig` **67/67 欄接 CLI**。沒有 Windows/Wine stock-client
> run、官方 server capture 或真實外網／NAT
> 驗證；本文件不把靜態差異或 loopback 結果說成完整線上相容。

> **TypeScript Room chat／command-boundary follow-up**：`npm run typecheck` 通過；Bun 1.4.5 **46 pass／0 fail／842
> expect calls**（6 files）。本輪驗證有限 Room normal/team chat、Tournament-layout drop、共用可設定的 per-connection
> rate limit 及 composed TCP regression；新增 Python-known `5001` admin-token suppression，明確不執行、不回
> GM／帳號結果，避免 `/passwd` 參數被廣播，並確認 `/passwd2` 仍是一般聊天。原有五種 starter type／asset snapshot
> 與空帳號 startup backfill／opt-out／idempotency 測試仍通過。這不代表完整 TypeScript parity 或 stock-client 相容。
> Python `cp950` 與 `iconv-lite` 差異已以 65,792 個單／雙 byte inputs、13,879 個 Python-encodable scalars、及
> 126,990 個差異 pair 周邊 3-byte contexts 作 exhaustive local differential compare。只證明本地 TS 對 Python reference
> codec 的映射；不證明 stock-client codec、外部相容性或官方 server contract。

> **全量對帳（截至 2026-12-05）**：`server/` 7 個正式模組共 **15,255 行**；`ServerConfig` **67/67 欄接 CLI**。
> F-01..F-43（42 ✅／1 🔶）、M-01..M-19（5 ✅／11 🔶／3 ⚠️）、D-01..D-19（12 ✅／1 🔶／6 🔍）、H-01..H-31（23 ✅／5
> 🔶／1 ⚠️／2 🔍），共 112 IDs／30 個非 ✅ issue。
> Table B 有 **41 個列入有限行為／降級分類**，其餘 71 個不列入該分類。
> C2S 清冊有 414 個數字 PID key、954 筆 sender
> records；112 個 key 有靜態 handler、302 個沒有。**302 是集合差，不是 302 個已證實缺失功能
> 或必須回覆的封包**。825 靜態長度 records／954 個 send
> records；原 inventory 的 805 筆長度逐發送點 805/805 相符，另解出 20 筆；129 筆保留
> symbolic formula，已 source-review，但不代表固定長度、runtime reachability 或 server contract。P2P 對照為 111 IDs：81
> exact、1 mismatch（`6501` 未解）、
> 29 no counterpart；這些統計也不等同 runtime 可達性或協定語義結案。

## 閱讀路徑

- 想追登入到比賽流程：先讀 **01–07 章**。
- 想查缺口、狀態及可封存條件：以 **08 章（完整盤點）**、**09 章（未結案索引）**為準，不要從舊歷史快照推斷目前狀態。
- 想查逐 PID／資產覆蓋：讀 **10–13 章**及附錄。
- 實作與啟動 Python server：見 [`server/README.md`](../server/README.md)；TypeScript 伺服器仍是增量移植，使用方式見
  [`server-ts/README.md`](../server-ts/README.md)，逐項移植狀態與 Python
  刪除門檻見[TypeScript 移植清冊](typescript-port-ledger.md)。
- 舊版長篇輪次紀錄已移至[歷史檢視備忘](review-history.md)，其中的測試數與行數都是當時快照，非目前數值。

## 協定章節：01–07

| 章節 | 主題 | 快速定位 |
|---|---|---|
| [01 — TCP 傳輸層與封包編解碼](01-tcp-transport.md) | `CTCPClient`、握手 `10/11/12`、加密標頭、rolling XOR、心跳與 Observer 通道 | C→S 與 S→C 的 8B 標頭排列不對稱；`12` 仍為明文。Python codec 參考見 [`tools/re/tcp_codec.py`](../tools/re/tcp_codec.py)。 |
| [02 — 啟動、登入與多伺服器拓撲](02-login-and-topology.md) | Slot／IP-port 快取、`1003/1023/15001`、`1004`、`6385` 與登入狀態 | `1004` 成功長度及認證欄位須依 UI 層區分；角色／頻道流程以 06 章校正版為準。 |
| [03 — P2P 傳輸層](03-p2p-transport.md) | TCP `32100..32118`、RakNet／ENet 變體、NAT 打洞、Composer/Decomposer、relay | ENet 不等同標準 ENet 線上格式；server 的 relay 與 STUN 實作是本地行為，不是 NAT／外網驗證。 |
| [04 — TCP 封包家族與分派架構](04-tcp-packet-families.md) | dispatcher、綁定、base routine、無直接讀取分類 | `min_len == 0` 不代表空 payload；base scope 不可直接推成每個 layer 的綁定。 |
| [05 — P2P 球局訊息協定](05-p2p-game-protocol.md) | Host-authoritative 模型、球局訊息、`66xx` 與 Game 收尾 | PID 鄰接、靜態孤立或一方讀寫差異都不能單獨證明 server semantics。 |
| [06 — 啟動參數、分流／角色選擇與換服進大廳](06-launch-channel-lobby.md) | 啟動、角色槽、頻道、Slot A/B/C、M-14 SQLite | `1004` 有 UI-context 格式；`6009` 成功是 39B Slot B redirect，不是大廳玩家資料。 |
| [07 — 房間生命週期](07-room.md) | 房間列表、建房／進房、隊伍／準備、開局交握與回房 | 等 Room 主動送 `6018/8023` 後再推初始化資料；`6025` 前的 P2P handshake 與錯誤碼依時序判讀。 |

## 審計與覆蓋：08–13

| 文件 | 範圍 | 使用方式 |
|---|---|---|
| [08 — 審計盤點：缺失、有疑慮與硬編碼](08-audit-gaps-and-hardcoding.md) | F/M/D/H issue、302 個無 handler 的 C2S PID 差集、Table B 有 **41** 個記錄／降級 handler、疑點與硬編碼 | 詳細證據、狀態與歷輪修復；不把集合差當作功能缺陷清單。 |
| [09 — 未結案清冊、證據限制與封存條件](09-open-items-and-evidence.md) | 112 個正式 issue 中 30 個未結案項、TypeScript/Lua/API 等獨立未知範圍 | 當前 issue 狀態與封存門檻；清冊完整不代表未知已清零。 |
| [10 — 全量封包證據矩陣](10-packet-audit-matrix.md) | C2S sender、S2C layer/global/base、P2P ID 的逐項靜態 cross-index | 以來源 JSON 產生；sender、binding、route、layout 是不同統計單位。 |
| [11 — Lua source／bytecode 建置來源盤點](11-lua-build-lineage.md) | `.lua`／`.lub`、embedded source-name、toolchain fingerprints、workflow markers | 靜態 provenance；不編譯、不宣稱 source/bytecode 等價或 runtime reachability。 |
| [12 — ItemShop PakNum／BML selector audit](12-item-archive-selector-audit.md) | item archive inventory、selector 分支模型、duplicate BML 與本地 catalog 對照 | metadata／靜態 RE join、local catalog overwrite policy；不證 client PAK precedence 或官方商城規則。 |
| [13 — 全倉庫封包／客戶端資產逆向工程證據地圖](13-protocol-asset-coverage-map.md) | Packet census、PAK family、文字表 reader 與部分資產 reader/caller crosswalk | 區分 checkout inventory、static client、local server 與 runtime/official evidence；非逐資產語義完備宣稱。 |

## 自動產生的附錄

| 附錄 | 內容 | 維護方式 |
|---|---|---|
| [附錄 A — TCP C→S 總表](appendix-tcp-c2s.md) | 414 個數字 PID key、954 筆 numeric/variable sender records、靜態與 symbolic 長度 | `python3 tools/re/gen_docs_tables.py` 產生；不要手動改表格。 |
| [附錄 B — TCP S→C 總表](appendix-tcp-s2c.md) | 501 個 layer/global IDs、獨立 base routine、讀取下界與無直接讀取分類 | 同上；base routine 不等同每層 dispatcher binding。 |
| [附錄 C — P2P 總表](appendix-p2p.md) | 111 個 PID 的 Decomposer/Composer 對照 | 81 exact、mismatch 1（`6501` sender discrepancy 待解）、29 no counterpart；relay_verified 49、mismatch 0；`1300` relay↔H2C 靜態 layout 一致。 |
| [附錄 D — 客戶端檔案與 PAK 資產清冊](appendix-client-asset-index.md) | 本 checkout 的 loose files、811 個 PGFN v2 archives、46,369 entries、metadata/signature findings | `python3 tools/re/asset_inventory.py` 產生；只輸出 metadata/signatures，不含 payload。 |

Appendix B 的 S2C 分類為 501 個 layer/global IDs，其中 72 個 layer/global S->C 無直接讀取分類；獨立 base
routine 有 69 個 PID／70 個
actions，與 inventory 重疊 47 個、另增 22 個，聯集為 523 個不同 PID。Slot[43] 靜態盤點有 112 個 entry 對應
107 個 unique target functions 皆有反編譯本文；4 個 address 由多個 RTTI vtable 共用，並有
20 個 PID-specific runtime vtable routes。20 個 call expressions 讀取 handler `this` 的 vptr；另有
20 個 unique owner-primary RTTI 靜態候選，但 runtime 動態型別／override 仍未證實。

`docs/10`、`docs/11` 與附錄 A–D 是生成產物；應先改來源工具／輸入，再重生並執行 freshness
checks。其他章節是人工整理的證據文件；不得為了讓文件看起來「完整」而補猜未驗證 server
行為。

## 最近的程式整理與本地 parser／policy 回歸

> **2026-12-05 SQLite 載入流程整理**：`AccountStore.load_all()` 將 persisted JSON／技能驗證、角色摘要組裝、owned-item
> UID
> 配置及序列化拆成小型 helper；新回歸涵蓋損壞資料 fail-closed、跨角色 UID 衝突與 legacy 低號重鑄、counter
> 落盤及再次載入穩定性。
> schema、wire format 與 server policy 未變；這仍是本地 SQLite／loopback 證據，不代表 stock-client 或官方 server 驗證。

> **2026-12-05 PID `8740` parser follow-up**：目標版本 client
> sender 靜態長度為 0B；本地 server 僅允許空 payload，非空 body 記
> warning 後忽略，不回覆、不改狀態。Loopback 與 audit/mutation guards 覆蓋此 local parser
> policy；不代表官服 contract 或 stock-client runtime evidence。

> **2026-12-05 PID `6006/6016` parser follow-up**：目標版本兩個 sender 都是無條件
> 4B zero；本地 server 僅接受精確 4B zero，malformed／非零 payload 記 warning 後忽略，6006 不回覆、malformed 6016 不發
> `6017`。官服 request semantics 與 stock-client runtime 仍待外部證據。

> **2026-12-05 PID `6008/6010` parser follow-up**：依 target-version static sender lengths（6008=4B、6010=21B），本地
> server 對其他長度記 warning 並 drop、無回覆／無狀態變更；合法 shape 的既有 `6008→6007` 與 `6010→6009` 路徑保留，
> 6010 的 17B tail 不驗值。這是 local parser policy，不證官服 contract、stock-client malformed behavior 或 runtime
> reachability。

> **2026-12-05 PID `20000` heartbeat parser follow-up**：目標版本 sender 靜態為 0B；本地 server 僅對空 body 回
> `20001{0B}`，非空 body 記 debug 後忽略、不回覆、不改狀態。Loopback 覆蓋 pre-auth 的 1B／4B malformed shape、Lobby 的
> no-ACK／state-stable 與 valid empty ACK；這是依 static sender 設定的 local boundary，不證官服 acceptance 或
> stock-client malformed runtime behavior。

> **2026-12-05 PID `6200/7012` parser-boundary follow-up**：依 target-client static sender
> shapes（6200=0B、7012=4B）檢查長度；malformed payload warning/drop，不計入 `finish_votes`。`8263` 的 13B
> sender 對應本地
> malformed ACK regression；這些 loopback 只記錄 local 行為，不證明官服 acceptance 或 stock-client malformed path。

> **2026-12-05 F-43 fresh-login validation**：non-loopback `auth_mode=open` 的 fresh `1003/15001` 預設拒絕，僅
> `--allow-remote-open-login` 明確 opt-in 放行；有效 ticket/token `1003` re-auth 不走 fresh
> gate，`--allow-insecure-reauth` 是不同的 `6385/1023`
> 風險政策。當前 Python／TypeScript 測試結果見上方狀態行；仍非 stock-client runtime
> 或官方部署政策證據。

> **TypeScript channels-JSON follow-up**：`--channels-json PATH` 與 strict schema 驗證屬 local config
> parity，不證明官方頻道政策或 stock-client/runtime 行為，也未改 wire format。TypeScript port 邊界與測試項目見
> [`server-ts/README.md`](../server-ts/README.md) 及 [09 章](09-open-items-and-evidence.md)。

## 信心度分級

- **已驗證**：反編譯控制流與 `objdump` 機器碼相互支持，或明確字串/Lua 呼叫錨點與收發雙方結構一致，且無已知矛盾。
- **結構已驗證**：欄位偏移、寬度或長度有證據；業務意義尚未完全確認。
- **部分**：有 owner、錯誤字串或 UI 路徑等用途線索，但未逐欄位或逐分支核實。
- **推定／待驗證**：間接或單側證據；需 pcap、runtime tracing、stock-client 測試或可信官方資料補強。

靜態 client sender 不等於 server request/reply
contract；缺少直接 reader 也不等於 no-op。結論的「範圍」與「證據來源」必須和結論本身一起閱讀。

## 逆向方法與常見陷阱

1. **PE 對映**：目標為 i386，ImageBase `0x400000`；`.text` 自 `0x401000`、`.rdata` 自 `0x106D000`、`.data` 自
   `0x1181000`。本體主要區段可用 `file_offset = VA - 0x400000` 交叉查核。
2. **Hex-Rays 反編譯偏差**：自動命名、signed/unsigned 位移、區域變數配置失敗及 pseudo-function 引號都可能誤導；
   重要欄位以機器碼與可追蹤 callsite
   核對，不只依反編譯文字。
3. **指標差分與元素縮放**：`analyze_tcp.py` 推長度時需保留 cast、pointer
   scale、loop 次數與提前退出條件；未知元素寬度或迴圈終止條件時保留
   symbolic/unknown，不猜固定 byte length。
4. **範圍不可混加**：C2S sender site、numeric PID key、S2C layer/global binding、base routine PID、P2P direction/PID
   pair
   是不同單位；Appendix、Chapter 10 與 Chapter 08 的分母須分開看。

## 重現與本地驗證

工具主要使用 Python 3 標準函式庫。從倉庫根目錄執行：

```bash
# 1. 建立索引與 dispatcher inventory
python3 tools/re/build_index.py
python3 tools/re/build_inventory.py

# 2. 重建 TCP / P2P 靜態報告與生成附錄
python3 tools/re/build_tcp_report.py
python3 tools/re/analyze_p2p.py
python3 tools/re/gen_docs_tables.py
python3 tools/re/gen_packet_audit_matrix.py
python3 tools/re/gen_lua_build_map.py
python3 tools/re/asset_inventory.py

# 3. 驗證 TCP codec
python3 tools/re/tcp_codec.py

# 4. 檢查語法與生成物一致性
python3 -m py_compile server/*.py tools/re/*.py
python3 tools/re/asset_inventory.py --check
python3 tools/re/audit_coverage.py

# 5. 執行伺服器的 TCP/UDP loopback 回歸（目前 48 個測試案例）
python3 -W error::ResourceWarning -m unittest server.test_smoke -v

# 6. 啟動本機私服（預設 0.0.0.0:10001；loopback redirect IP）
python3 -m server.fs_server --port 10001 --advertise-ip 127.0.0.1
```

完整登錄的 Python server＋RE 回歸及補充 item-archive suite，請依 [`tools/re/README.md`](../tools/re/README.md)
的命令執行。生成器
freshness checks 不等於每次都重新跑完整 source-derived generation chain；報告需寫明實際執行的命令。

查詢工具範例：

```bash
python3 tools/re/show.py 72AF20       # 顯示函式反編譯碼（附行號）
python3 tools/re/xref.py C6E600       # 查詢直接呼叫者
python3 tools/re/str2pid.py           # 由錯誤字串反查封包 PID
python3 tools/re/switchwalk.py 80D250 # 追蹤 switch/jump-table 分支
```

## 未結案項目與外部驗證

目前的 blocker、證據門檻與封存條件以 [08 章](08-audit-gaps-and-hardcoding.md) 和 [09 章](09-open-items-and-evidence.md)
為唯一文件索引。重點限制仍包括 Windows/Wine stock-client 實測、packet
capture、外網／NAT 行為、尚未還原的協定語義及官方資料／政策。不要因 Python loopback、TypeScript local tests、static
sender/reader 鄰接或生成產物一致，就把這些未知項標成已解決。
