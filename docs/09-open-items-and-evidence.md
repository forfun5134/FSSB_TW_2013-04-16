# 09 — 未結案清冊、證據限制與封存條件

> **用途與範圍**：本章是截至 **2026-12-05**
> 的短版未結案索引，供安排下一步與避免把推測當結論；完整歷史、逐 PID 清單、反編譯位址與修復記錄仍以
> [08 章](08-audit-gaps-and-hardcoding.md) 為準，自動產生的封包資料以附錄 A/B/C 與 `tools/re/*.json`
> 為準。這份清冊只表示「已記錄的待辦完整對帳」，不宣稱未知項已清零，也不把 client
> sender、PID 鄰近值、空讀取下界或靜態孤立證據當成 server request/reply、死碼或實際封包證明。

## 1. 目前對帳結果

| 面向 | 重算結果 | 正確解讀 |
|---|---|---|
| 功能／錯誤 **F** | 43 項：42 ✅、1 🔶 | F-20 仍是唯一部分完成項：列表相關修正已落地，但房卡詳情資料仍只有相容回覆；F-42 TCP/auth resource hardening 與 F-43 open-mode fresh-login gate 均按 repository-local evidence 結案，不增加外部 evidence blockers。 |
| 子系統缺口 **M** | 19 項：5 ✅、11 🔶、3 ⚠️ | 14 項仍有殘餘或未實作範圍；標記為部分完成不等於整個子系統完成。 |
| 協定疑慮 **D** | 19 項：12 ✅、1 🔶、6 🔍 | 6 項缺執行期／外部證據；D-18 的 remote `6385` 已預設拒絕，但 0B re-auth 身份缺口仍在 opt-in／loopback 路徑；③ UDP relay 的 IP-only whitelist 也無法辨認共用 public IPv4 下的不同來源帳號。 |
| 硬編碼／隱含預設 **H** | 31 項：23 ✅、5 🔶、1 ⚠️、2 🔍 | 8 項尚有未結案內容；H-31 的明文 updater 欄位及 launcher 靜態讀取路徑已確認，但 updater branch runtime、服務狀態與傳輸仍待核。 |
| 客戶端 C2S 靜態覆蓋 | 414 個數字 PID key；954 筆 send records（950 numeric-key＋4 `var:`）；112 個靜態 PID 有 handler、302 個無 handler；另有 `on_32118` | **302 是 client send-site 與目前 server handler 的集合差**，不是「302 個都應回覆」或「302 個都是可達功能」的結論。Table A 現分為主流程 56／周邊 246；第五十一輪依 sender 的 UI/caller source 將 `6426/6428/6486/6501/7105` 從 M-16 重分類至 M-10/M-12，總差集與 258/44 鄰近 key 機械統計不變。Table B 的 41 個 handler 是記錄、no-op ack、固定政策或降級替代，不代表相應子系統完整。 |
| RE／封包長度 | 825/954 筆 C2S send record 有可證靜態長度；inventory 已知長度 805/805 逐發送點相符、另解出 20 筆、0 矛盾／越界；舊 813 是重複鍵 Cartesian join 多計 8 次，已撤銷；`7072` 為 80B；129 筆 symbolic/non-static 中，54 筆 `6330/6343/6345` conditional sends 已逐一核得 16/17B、15/16B 分支長度；其餘 75 筆 non-conditional records 已全數 source-reviewed（33 個數字 PID key＋2 個 variable-PID key；第四十五輪 23 筆＋第四十六輪 52 筆） | 所有 symbolic cursor／length formula 仍保留，不代表固定長度、runtime reachability 或 server contract；source review 對帳 sender 分支與 caller 索引，但 `6038` 各 template 的 subtype-size matrix 不同，`6382` 的 u16 count 來源／上界仍未顯示；`min_len=0` 不代表空封包。 |
| P2P 對照 | 111 IDs：81 exact、1 mismatch（`6501`）、29 no counterpart；relay/H2C verified 49、mismatch 0 | `1300` 的 count-loop layout 靜態對齊；它的業務用途仍只是推定。`6501` 的 22B H2C reader 與 25B sender candidate 不一致，runtime 可達性、方向／角色及線上 payload 尚未證實。Server 只支援 client 靜態證實的 IPv4 AF_INET Stage 4；IPv4-mapped TCP peer 正規化，native IPv6 fail-close；direct P2P config 型別／頻寬 policy 已收斂，不改上述 inventory 或 RakNet/NAT evidence blocker。 |
| Server 設定 | `ServerConfig` 67/67 欄位已接到 `main()`；production server 7 個模組 | `--channels-json` 採 strict JSON schema，拒絕 duplicate／未知 root keys、錯誤型別／wire-field bounds、非 CP950 或 control names。F-42 本地政策：active TCP cap 預設 1,024（1..65,536）、每 listener backlog 100（1..65,535，OS 可裁切）、reader watermark 16 KiB、canonical-IP fresh-login rate 60/min／burst 64（錯密也扣 token）、最多 4 個並行 PBKDF2 workers。預設 payload cap 16 KiB；65,535 僅為 encrypted frame u16 length-field 的表示界線，不是 stock client/server 接受上限或官方限制；CLI lower floor 為 1 KiB、direct config 可設 0..65,535。所有直接 `ServerConfig` 值亦於 constructor 前驗證型別／範圍；H-11 的 BP/SP 限 `0..MAX_CURRENCY_I32`（signed-i32 最大值 `0x7FFFFFFF`），結算與售物 BP credit 飽和於 wire ceiling，角色與 legacy account 欄位的 DB 超界存量 fail-closed；load/save／6011、6039、6077 builders 皆有上界回歸。這些 limits 均為可調本地政策，不是官服容量或 wire limit；協定硬限制、server policy 與待驗官方值分開看。 |
| TypeScript incremental port | `npm run typecheck` 通過；Bun 1.4.5 **46 pass／0 fail／842 expect calls**（6 files）。涵蓋 TCP codec／connection、schema-v3 auth/migration、config/CLI bounds（含 room-size/map-cycle、starter type／position／height 與 chat interval）、五種 starter type 的 source-backed outfit vectors 和 invalid direct-store input guards、既有空帳號 startup backfill／opt-out／idempotency、有限房間設定／標題（`6031/6032/6040/6173/6175`）及基本 Room `5001` normal/team chat。新增回歸確認 type `0/9`→全房 `5002 type=9`、type `4` 同隊過濾、Tournament NUL-inclusive layout 丟棄、連線成員資格、可設定限流、Python `5001` exact admin-token suppression/no-secret-echo、`/passwd2` prefix pass-through 及 composed TCP chat round-trip。CP950 overlay 對齊 Python／`iconv-lite` 的 249 decode、260 encode 差異；`C6A1` 房名可經 `6173→6176` 完整 round-trip。65,792 個單／雙 byte inputs、13,879 個 Python-encodable scalars 及 126,990 個含差異 pair 的 3-byte contexts 本地 differential check 全數符合 Python。 | 只證明有限 TypeScript slice 的本機型別、測試及 Python reference codec 對照；不代表 Python server 的完整替代品、stock-client 相容性（亦未確認 client 實際 codec）或官方 contract。未移植 whispers、admin chat commands、其他房間流程；`server-ts/README.md` 列出未完成子系統，逐項缺口與 Python 刪除門檻見[移植清冊](typescript-port-ledger.md)。 |
| 客戶端旗標 | `clientoption.opt`／BSS 表 15 列、17 個位址 | BSS 初始值為零不證明每台客戶端的 runtime effective value；`sub_5C8FB0` ordinary entry 跳過包含 119 個 `GetPrivateProfileIntA` calls 的 profile-read body，computed／indirect entry 與後續 writes 未證；本機旗標沒有由 server 可驗證的 wire 證據。 |
| 本地驗證 | **2026-12-05 本地回歸重驗（含 M-16/M-19 domain/cross-document audit、TS Room chat/command-boundary、M-06/M-07 與 PID 6008/6010 follow-ups、ENet maintenance-task recovery）**：warnings-as-errors registered Python suite 本輪完整重跑 **180/180**（48 smoke＋132 RE；audit tests 52/52；`test_smoke.py` 9,709 lines）；supplemental item-archive join tests 本輪 **7/7**。`python3 -m py_compile server/*.py tools/re/*.py` 通過。M-06/M-07 follow-up：static RE regression pins Room `/invite` `sub_825E40` PID `4003` at 19B `{i32 mode @0, char[15] target @4}`; loopback covers modes 0/1/2, malformed invite/kick payloads, and the legacy 8B `8005` join that omits the room password. Static/local evidence is not stock-client/runtime capture; no external evidence was added. PID 6008/6010 follow-up: the target-version layout has two 4B 6008 senders and four 21B 6010 senders; the local handlers now reject other lengths with warning/no-reply/state-stable behavior. Loopback covers 0/3/5B and 0/4/20/22B malformed shapes plus valid 6008→6007 and 21B 6010 with a nonzero opaque tail. This does not establish an official contract, stock-client malformed behavior, or runtime reachability. ENet maintenance regression retries after a transient UDP-send `OSError`; a synthetic unexpected `RuntimeError` is retrieved and logged by task name/class without its text or an unhandled-task loop report. This is local task-lifecycle evidence only. TypeScript `npm run typecheck` 通過；Bun 1.4.5 **46/46（842 expect calls；6 files）**，含 starter type／position／height、`chatMinIntervalMs` bounds／CLI、Room normal/team chat layout／team isolation／Tournament-layout drop／rate-limit／Python `5001` exact admin-token suppression/no-secret-echo／`/passwd2` pass-through 與 TCP composition、storage snapshot 五類型、無效 direct-store 設定拒絕、既有空帳號 startup backfill／opt-out／idempotency 回歸。Markdown link/anchor/table audit（`markdown-it` 15.0.3＋`github-slugger` 2.0.0；23 份 authored Markdown、286 個 destinations、120 個 fragments、135 張表／53,890 parsed data rows（54,025 total tr rows，含 header））通過，0 path／fragment／column-width errors。PID `8263` target-client static sender 為 13B；loopback malformed 12/14B warning＋empty `8264` ACK、match state unchanged 仍只證本地行為，官方 acceptance／stock-client malformed path 未分類；F-43 default-deny／opt-in／credentialed re-auth regressions 亦限本地。Coverage audit 遞迴掃描 38 個 Python 與 27 個 TypeScript files；TypeScript source-shape heuristic 目前 0 命中，僅檢查 comment markers、空 function/arrow、not-implemented throw、literal-false 等常見形狀，不是 TypeScript parser 或需求完整性證明。完整 source-derived generator chain（`build_index.py`→`build_inventory.py`→`unpack_pgfn.py`→`convert_text_sidecars.py`→`build_tcp_report.py`→`analyze_p2p.py`→`gen_docs_tables.py`→`gen_packet_audit_matrix.py`→`gen_lua_build_map.py`→`asset_inventory.py`→`tcp_codec.py`）較早的 2026-12-05 全倉庫交叉稽核中重跑兩次；第二次重生後，37 個主要 generated/index/sidecar 產物與第一次之間 **37/37 SHA-256 一致**。本輪另重生受 `gen_docs_tables.py` 輸入影響的 TCP appendices，並重跑 `audit_coverage.py`、`asset_inventory.py --check`、packet-matrix `--check`、Lua-lineage `--check`、TCP codec self-test 及 `python3 -m py_compile server/*.py tools/re/*.py` 本輪通過。 | 只證明目前 checkout 內 metadata/signature scanner、生成產物與本地靜態檢查的一致性；清冊不是歷史／官方／runtime 資產全集，也不證明 stock-client reader semantics、PAK mount precedence 或 runtime loading。heuristic TypeScript source-shape scan 不是 TypeScript parser，不證明未登錄需求或語義完整。沒有 Windows/Wine、封包捕獲工具或 trace，不能代替 M-15 stock-client、外網或官方 contract 證據。 |

> **非 F/M/D/H 的獨立未知盤點**：F/M/D/H 的 **112 IDs／30 個未結案**只涵蓋正式 issue register，不包括 Chapter 11 的 Lua
> source／bytecode lineage 與 workflow-marker audit。當前有 **71 個 `.lua`**、**32 個 `.lub`**；embedded debug
> source-name 僅對上 **63/71 個 source paths**，另 **8 個未命中**。靜態掃描找到 **115 個 TODO/FIXME/XXX
> markers**，分布於 **14
> 個來源檔**；這不是
> **115 個已證實未實作功能**，markers 中包含 scenario-list／optional-include 提示與 handler 標籤，部分
> ExplainStep／StepChange／loop-end hook 是否應有動作仍欠 caller/runtime 證據。README 所述 compiler 與 binary/version
> markers 不一致、`dreamAI_compile.bat` 缺失，未有可安全重現的 build command 或 Lua runtime/stock-client load
> test；source-name 未命中不證明 source 未使用，亦不證明 `.lub` 與現有 source 等價。此獨立未決範圍見
> [11 章](11-lua-build-lineage.md)，不計入上述 30 個 F/M/D/H IDs；未改寫 source／`.lub` 或補猜 hook 行為。

> **Decompiled-client runtime API error-stub scan（獨立，未列為功能缺陷）**：以 `FreeStyleU_DEVM.exe.c` 的 literal
> `The method … is not implemented` 字串盤點，共 **193 個不同訊息**；類別名稱與命中數包括
> `BitmapData`（30）、`NetConnection`（14）、`SharedObject`（14）、`URLRequest`（20）、`Stage`（21）、
> `Capabilities`（21）。這些字串不等於已證實的遊戲功能缺陷，也不計入
> 112 F/M/D/H IDs／30 個未結案。原始 owner、VM registration/dispatch、是否由 packaged script/UI 呼叫或 stock-client
> runtime
> 可見效果目前未證；若要擴大此 client/runtime API 範圍，需先對回 bundled runtime/API owner 與 registration/call
> paths，再以隔離 Windows stock-client
> capture 確認用途與影響；不憑文字推造 API 行為或修改 decompilation。此為靜態 error-message
> inventory，不是 193 個功能缺陷清單。

> **TypeScript/Bun 增量移植的已知缺口（獨立範圍，不另計 F/M/D/H）**：依 [`server-ts/README.md`](../server-ts/README.md)
> 與[TypeScript 移植清冊](typescript-port-ledger.md)記錄目前邊界，
> 將未實作範圍整理成 **5 個功能群**（彙整分組，不是完整工作項目數）：
> ①一般房間仍缺
> `password verification`、`password changes`、`kicking`、`observers`、`invitations`、whispers、admin chat commands
> 及完整
> `race/permission policy`。基本 public/team chat 已有有限 TypeScript slice：ordinary `5001` type `0/9` 發 `5002 type=9`
> 給房內全員、type `4` 僅發同隊，使用共享 per-connection limiter；明確辨識並丟棄 Tournament 的 NUL-inclusive `5001`
> layout。Python reference 的 `5001` handler 以 exact first token 攔截 `/passwd`、`/setgm`、`/ban`、`/unban`，並在非
> whisper 路由攔截 `/announce`，這些命令先於一般聊天限流。TypeScript 不執行命令、不產生 GM／帳號回覆，只在支援的 public
> text routes 抑制上述 exact token，避免例如 `/passwd` 參數被當聊天回送；`/passwd2` 等前綴相似字仍是普通文字。private
> whispers 與分離 PID 的 GM／房間命令仍未移植。這只覆蓋本地 common-text Room 分支，不是完整聊天室或 stock-client 驗證。
> 房間設定目前只移植 `6031/6032/6040` 子集，`6173/6175` 房間／隊名變更依 Python reference 實作，仍非完整房間生命週期。
> ②角色生命週期缺 full
> `character create/delete/lock`；③經濟／道具缺 `inventory and shop operations` 與 separate
> `M-11 gifting transaction`；④對戰鏈缺 `start/P2P handshake`、`P2P ENet/STUN/relay`、`game/result transitions`
> 及 `match lifecycle/settlement`；⑤其餘 `Python handler surface` 尚未逐項移植／盤成可計數工作清單，故不能由這 5 群推得
> TypeScript parity 的總工作量。已知設定／資料差異另列：
> PBKDF2 work factor、timeout/resource caps、starting balances、starter name 皆有 bounded CLI flags
> （PBKDF2 CLI／constructor 共用 default 120,000、range 0..1,000,000，低於 1,000
> normalize 至本地 minimum；`--pbkdf2-iters`、`--max-c2s-payload`、`--max-tcp-connections`、`--handshake-timeout-ms`、
> `--idle-timeout-ms`、`--body-timeout-ms`、`--chat-min-interval-ms`、`--auth-attempts-per-minute`、
> `--auth-attempt-burst`、`--auth-kdf-concurrency`、`--default-character-name`、`--default-char-type`、
> `--default-char-position`、`--default-char-height`、`--initial-bp`／`--initial-sp`、`--room-size`、`--map-id`、
> `--room-maps`）並可由 direct `ServerConfig` 設定；`chatMinIntervalMs` 預設 350 ms（Python 參考預設 0.35 秒）、整數範圍
> 0..86,400,000 ms，0 關閉；毫秒粒度與此限流本身都是 TypeScript／私服政策，不是協定限制。channels 已有與 Python 同
> schema 的 strict `--channels-json` loader；TypeScript starter BP/SP 共用 signed-i32
> `MAX_CURRENCY_I32`（`0x7FFFFFFF`）上限，負值 normalize to 0，這是本地欄位／存檔政策；room map cycle 與 default room
> values 亦是 local policy，非官方 pool。starter type／position／height 現可設定；fresh-account creation 與
> startup-backfill 的既有空帳號皆使用同一模板，且 `--no-auto-create-character` 可停用；female/male outfit vectors
> 對齊目前 Python `default_items(1..5)`，TypeScript 使用 source/asset snapshot、非動態 catalog，`curse.txt` name
> validation 仍未移植。六人房、map ID 1、`<character>'s Room`，以及 starter `char_type=1`／face 0／height 180／position
> 0／BP 5000／SP 0／items
> `[2111221, 2313381, 2411061, 2510731]`（type 1–3）與 `[2112881, 2313461, 426001, 2510731]`（type 4–5）均是 local
> compatibility defaults，不是已證官方值。這些已知 port
> gaps 不新增 F/M/D/H IDs，也不等同 302 個 C2S send-site/handler 差集中的 302 個待實作 handler；Python/TypeScript
> source-shape scan 無常見
> TODO/stub 命中亦不證明 subsystem parity。完整移植仍須分模組建規格、port、測試及 compatibility
> evidence；未知官方語義不得靠照抄私服 defaults 補猜。

2026-12-05 TypeScript packet-route set-difference snapshot：Python `fs_server.py` AST `on_<PID>` inventory 有 **113 個
Python AST `on_<PID>` methods**；`server-ts/src/server.ts` 與 `room-service.ts` 共 **32 個 TypeScript explicit numeric
route comparisons**，其中 32 個均出現在 Python handler set，另有 **81 個 Python method ID 未出現在 TS dispatch set**。
這是 route-set 差異，不是 81 個已證實應回覆的功能缺陷；不涵蓋 method body 的語義等價、動態 route 或 stock-client
reachability，完整 ID 清單見[移植清冊](typescript-port-ledger.md)。

> 下表按 08 章 F/M/D/H 表逐項重列所有非 ✅ issue ID（共 **30**
> 項）；每項的完整證據及歷史變更請回查 08 章同 ID。相同缺口可能同時出現在多個分類（例如
> F-20／M-08／H-09），這是交叉索引，不是三個互不相關的功能。

### 1.1 未結案證據門檻總表

以下為 30 個非 ✅
ID 的「主要阻塞門檻」分組，每個 ID 僅放入一組以避免重複計數；實際問題可能同時涉及多種證據。
此分類不表示已證明完整涵蓋所有未知，也不授權在證據不足時新增回覆或服務端語義。

| 主要阻塞門檻 | ID（每項只列一次） | 數量 | 可安全完成的範圍／仍需什麼 |
|---|---|---:|---|
| Stock-client／runtime capture | `M-01`, `M-02`, `M-15`, `M-16`, `M-17`, `M-18`, `D-09`, `D-12`, `D-13`, `D-14`, `D-15` | 11 | 可維持 loopback、靜態 reader／sender 與明列私服政策；不能宣稱真實 UI、時序、創角特殊分支或 Result payload 已驗證。需目標版本客戶端操作、pcap、畫面及 server trace。 |
| 未閉合 feature／domain flow | `M-06`, `M-07`, `M-10`, `M-12`, `M-19` | 5 | 已證實且具明確本地語義的子流程可獨立實作；其餘好友／匹配／非一般模式／ActionSlot 分支須先確認可達性、狀態轉移、權限、資料模型及 request/reply，不按 PID 鄰近關係猜造。 |
| 官方資料／server contract 缺口 | `F-20`, `M-08`, `M-11`, `M-13`, `H-09`, `H-30` | 6 | 可保留相容回覆與明示本地 policy；房卡詳情、交易／價格、HackShield／manifest 或活動資料須有可信官方資料或 capture，才能導入欄位和值。 |
| 私服 policy／client-local default 未驗證 | `H-03`, `H-04`, `H-26`, `H-27` | 4 | 可配置、加界限並測試本服行為；`1/0/180` starter、height normalization、房號回收、clientoption 實際值及地圖池均不能升格為官服規則。 |
| Client／protocol 結構性限制 | `D-17`, `D-18` | 2 | D-17 的玩家 Host 自報信任與 D-18 的明文房密碼／無身份 0B re-auth，無法由 server 單方面還原或消除；D-18 已對 remote `6385` 設 default-deny，但 explicit opt-in／loopback 仍保留缺口；relay IP-only whitelist 亦不能區分同一 public IPv4 的多個帳號，兩者都需要 client/protocol identity，而明文密碼需 client/protocol 保密機制。 |
| 靜態 RE 與 runtime reachability 差距 | `H-29` | 1 | 129/129 symbolic send records 已 source-reviewed，公式仍保留；尚需 runtime vtable／indirect-call／可達性或 count-source 證據，不能推成固定 wire length 或 server contract。 |
| Legacy client updater credential／transport 狀態未驗證 | `H-31` | 1 | `Option.ini` 有明文 credential 欄位且列出 HTTP scheme；hash-pinned `FSLauncher.exe` 靜態 disassembly 確認 `[PATCH]` credential keys 的讀取 callsites。updater branch 是否在 runtime 執行、credential 是否傳出／有效與權限範圍、服務狀態及更新傳輸仍未知。不可探測遠端；由所有者確認退役或撤銷／輪替，並在核准發布副本改用受控安全更新。 |
| **合計** | **本節 ID 必須與上方非 ✅ 清單完全相等** | **30** | **在 stock-client、官方資料、協定身份、runtime 或 updater-owner 證據未到位前，不能誠實宣稱「完整且無疑慮」。** |

### 1.2 跨域盤點快照（各欄定義不同、不得相加）

以下是在目前 checkout 可由清冊、source inventory、生成產物與測試重算的**已知範圍**。不存在可信的「全域未知總數」：
未觀察到的 client/server 分支、外部服務狀態與未登錄需求，不能從 repo 內封閉列舉。各列有意重疊，**不能把 30 個 issue、302
個 PID 差集、Lua markers、TypeScript route 差集或 runtime 字串加總成缺陷總數**。

| 盤點範圍 | 可重算快照 | 正確解讀／邊界 |
|---|---|---|
| F/M/D/H 已登錄議題 | **112 IDs**（82 ✅／18 🔶／4 ⚠️／8 🔍），**30 非 ✅** | 這是文件已登錄的 issue universe，不是所有可能未知的上界；詳細 ID 與單一 blocker partition 見上表及第 2 節。 |
| H 硬編碼／隱含預設 | **31 IDs**（**23 ✅／5 🔶／1 ⚠️／2 🔍**） | 已修、可配置私服政策、尚未證實的 client-local 值及待外部核實值分開管理；不是 31 個都要刪常數，也不應用猜測值替代。 |
| C2S sender／handler 面 | **414 numeric PID keys／954 sender records**；**825/954** 有靜態長度、**129/129** symbolic records 已 source-reviewed；**112** 靜態 handler IDs、**302** sender/handler set differences；Table B **41** unique finite/degraded handler IDs | `302` 不是 302 個缺失功能；`41` 不是完整子系統。129 筆保留 symbolic／conditional 公式，不等同固定長度或 server contract。 |
| S2C／P2P 靜態矩陣 | S2C **501 layer/global PIDs**、base dispatch **69 PIDs／70 actions**、**104** symbolic formulas；P2P **111 IDs**（81 exact、1 unresolved mismatch `6501`、29 no counterpart） | 靜態配對、reader 下界或候選 vtable route 不證明 runtime dynamic dispatch、封包可達性或官方 reply semantics。 |
| Python／TypeScript unfinished-shape scan | **38 Python／27 TypeScript files**；目前 bounded scanners **0 命中** | Python tokenizer/AST 與 TypeScript lexical heuristic 只找常見 markers/stubs/disabled branches；0 命中不證明語義完整、需求窮盡或跨 port parity。 |
| TypeScript port surface | Python **113 `on_<PID>` methods**、TypeScript **32 explicit routes**、**81** route-set differences；已知差異分 **5 組** | 81 不是 81 個已證實功能缺陷；5 組不是可計數完整工作量，method-body 等價及動態 route 未由此判定。 |
| Lua source／bytecode workflow | **71 `.lua`／32 `.lub`**；debug-name path 命中 **63/71**、未命中 8；**115 markers／14 files** | markers 是 workflow／scenario inventory，不等於 115 個未實作功能；source-name 未命中不證明 runtime 未載入或 bytecode 不等價。 |
| Decompiled client runtime API strings | **193 distinct “not implemented” messages** | 是 literal error-string inventory，不是 193 個遊戲功能缺陷；owner、registration/call paths 與 stock-client 可見影響仍未證。 |
| Scoped client asset metadata | **2,748 files／811 PGFN v2 archives／46,369 entries／1,156 duplicate-path groups** | 是目前 checkout 的 metadata/signature index，不是歷史／官方資產全集，也不證明 PAK mount winner 或 runtime loading。 |

本輪交叉盤點不把有 send site、TODO marker、空 reader 下界、靜態孤立 caller 或 client API error string 自動轉成
handler／feature 缺陷。可由靜態證據與本地回歸安全定義的 parser、storage、資源界限已按各 ID 加 guard；
剩餘明列缺口包含社交／送禮與 ActionSlot、非一般模式、活動／HackShield、4 個特殊／PCBang 創角 PID、42 個 M-19
主流程候選及 TypeScript 的已知功能群。其餘行為若欠可信 request/reply、資料來源、身份或 runtime 證據，**不新增猜測性
handler，也不將未知標成完成**。

## 2. 全部已登錄的未結案 issue

| ID | 狀態 | 現況／尚缺部分 | 封存前所需證據或條件 |
|---|---|---|---|
| F-20 | 🔶 | `6032` 僅接受靜態 sender 證實的 8B `kind=0`／16B `kind=1`，`6040` 限 4B `-1/0/+1`（0 no-op）；`8080` 僅接受 4B，`8082` 接受 static 4B key／local exact-12B echo shape；兩者仍是房卡詳情 overlay query，沒有可信賽事／活動詳情資料來源。 | 先取得欄位來源／官方或實機 payload，再實作詳情值並以真實 client UI 驗證；不得回退為房間列表 filter/sort。 |
| M-01 | 🔶 | Server TCP 開局交握、ENet STUN、Host 選擇與 UDP relay 已有 loopback 覆蓋；真實 stock client 全流程未跑，可選 RakNet `net_type=0` 未實作。 | Windows/Wine 實際多客戶端開局、NAT 直連／relay、失敗與退回 Room capture；RakNet 若要支援，需先取得該後端 wire 規格及有效測試端點。 |
| M-02 | 🔶 | 回房／回大廳、離場解鎖及伺服器結算已實作；Result `7052` 官方 payload、EXP／`PopupLevelup` 動畫鏈與真實 UI 未閉合。 | 真實比賽封包／畫面 capture，找出官方 `7052` builder 與完整 reader layout，驗證不短於 client 讀取下界；再測競態與回房。 |
| M-06 | 🔶 | `/find` 的 `6038 sub=0`、`/kick` 與 Room `/invite` 已有有界 server 路徑；`/invite` 僅解析 `sub_825E40` 的 19B `{i32 mode@0, char[15]@4}`（mode 0/1/2）並降級為同頻道 Lobby whisper。PID `4003` 另有 15B／其他 19B sender layouts，未視為同一交易；原生好友邀請 UI 未實作。`6038` 非零 UserInfo subtype 的 server data/reply 語義未證；parser 僅接受 sender-backed `0:17B`、`1:21/25B`、`5:21B`、`8:17B`、`10:17/21/25B`，錯形狀丟棄、合法已知非零 subtype 明確拒絕。 | 以可信 client reader/status-reply 關係及 runtime capture 確認其他 `4003`／`6038` flow、原生 `3505/3506` invite UI；在證據到位前不猜造 `6039` 卡片或好友 invite transaction。現有 loopback regressions 不替代 M-15 stock-client 驗證。 |
| M-07 | 🔶 | 房長改名、地圖（private cycle）、模式／人數、密碼設定與 observer toggle 已部分實作；但 password 比對仍由原版 client 在本地完成，`8005{0,room_no}` 沒有 password，且明文在 `8002 @45` 可見，server 無法獨立驗證（D-18/F-26）。自動配隊／匹配另見 M-19，房卡詳情另見 M-08。 | 逐 PID 確認其餘 client flow、狀態轉移、權限與錯誤回覆並加入多 client 狀態機回歸；密碼保密／server auth 需 client/protocol 身份設計，現有 wire 無 credential，不猜新格式；private map cycle 不當作官服地圖池證據。 |
| M-08 | 🔶 | `8080→8081`、`8082→8083` 是 Lobby 詳情 query／相容 echo，不是清單控制；`8080/8082` static sender 均為 4B，`8082` 12B 只作本地相容 echo，不是 client sender 證據；其他長度丟棄，詳情資料來源和值未知。 | 與 F-20 相同：取得賽事／活動資料語義及真實回覆證據後，補資料模型與 UI 測試。 |
| M-10 | ⚠️ | 好友、黑名單、社團／社團管理、師徒等資料與交易子系統未完整實作；個別封包已有明確降級。第五十一輪確認 `6426/6428/6501` 的 sender/caller 位於 ClubManage／PopupClub，`6486` 位於 UserListClub／ClubLobby／MySpecialTeam／UserList，`7105` 位於 UserList／GroupBattleList 搜尋路徑；這些 client source owners 只供 domain 分類，不證明 reply pairing 或 server semantics。 | 需要可信社交資料模型、client UI 流程、server reply 與權限規則；分支逐項實作，不用空殼 handler 充數。 |
| M-11 | 🔶 | 一般商城／背包／技能主鏈已落地；送禮交易、ActionSlot 目錄／價格／逐角持有與交易、部分商品期限／數量／選配語義仍缺。 | 需要可靠官方商品／價格資料或完整 client-server capture；驗證付款、庫存、錯誤碼、持久化與 UI 刷新後才能實作。 |
| M-12 | ⚠️ | 自由球場、練習、VSLobby／聯賽／觀戰、錄影等非一般對戰模式未完整實作。 | 逐模式取得入口、狀態機、資料格式及真實 client trace；一般 Room/Game 流程通過不能替代這些模式驗證。 |
| M-13 | 🔶 | 排行榜、信箱、任務／活動／補給、HackShield 主動驗證等未實作或只做相容；`3407` 有 startup value 與 post-`3408` local pass-count sender；已認證連線只記錄 client-supplied value，未實作 `3408` response 或 server-side MD5 verification。Client reader 的 `cnt==0`／`cnt>0` 行為有靜態證據，但來源未證明完全省略 `3408` 仍可正常登入。`3407` 不在 `PRE_AUTH_PIDS`，startup sender 的真實順序是否先於 account binding 未由靜態 RE／loopback 證明。 | 排行／信箱／活動需可信資料來源與 reply contract；HackShield 需合法有效的驗證材料、心跳／失敗規則與可測 client，否則不應模擬「驗證通過」；M-15 capture 須比較不送 `3408` 與 `cnt==0` manifest 的實際登入流程，記錄 startup `3407` 相對 account-binding 的時序。 |
| M-15 | ⚠️ | 目前沒有真實 Windows/Wine 客戶端端到端結果；現有測試為 Python loopback 模擬 client，不能證明實際 UI、時序或遊戲流程。 | 在可運行的 Windows/Wine 環境以本工作樹 `FreeStyleU_DEVM.exe` 基準（SHA-256 `c3c13963c663e24457997b9e83cb1d7ccc79eb4d300f93193cd9a08341813914`）完成 08 章 M-15 清單，並以 stock client 實測 `15001` UI 送出的完整 197B、`@127` 密碼值與成功／錯誤／strict-version 回覆；本地靜態 sender 已證明欄位寫入，source call graph 為 Login virtual method `sub_72A910`→`sub_727FB0`→`sub_728EC0`、另有 UI `sub_728BA0`→`sub_728EC0`；virtual/runtime dispatch 與 runtime reachability 未證，Python loopback regression 不替代此 capture；另以可比對的 run 捕捉 conditional startup `3407` 與 account-binding 順序，並比較完全不送 `3408` 與送 `cnt==0` manifest 的登入／UI 行為，保存 pcap、版本 hash、步驟、server trace 與 UI 結果；本工作環境未發現 `wine`、`wine64` 或 `xvfb-run`，repo 亦無 pcap/pcapng/cap/ETL trace。 |
| M-16 | 🔶 | Win8/Win9 一般創角主鏈已實作；尚餘 `8053`（CreateChar_Special1）及 `8502/8506/8508`（CreateChar_PCBang）4 個未處理 C2S PID。原列 `6426/6428/6486/6501/7105` 已依 ClubManage／UserList／GroupBattleList source owner 移至 M-10/M-12；九 PID 的 payload、caller、candidate reader 與 request/reply 證據界線見 [08 章 §1.5](08-audit-gaps-and-hardcoding.md)。空角色帳號真實導向仍待實測。 | 對剩餘 4 個創角 PID 取得可信 server builder／實機 capture，確認 reader 配對、欄位與錯誤狀態，再於 `--no-auto-create-char` 真實客戶端驗證；client-side adjacent reader 不算 reply proof，也不因 send-site 單獨新增 handler。 |
| M-17 | 🔶 | `7072` 結算入帳有 parser、冪等與夾取；Host 仍是玩家端權威，`7052` Result event payload／動畫來源未還原。 | 真實 Result 流程與 `7051/7052` capture，確認 getter/runtime receiver、完整變長格式、欄位來源及官方 EXP 規則；反作弊無法由自報 stats 單獨證明。 |
| M-18 | 🔶 | 刪角等核心管理流程已實作；尚有 10 個角色管理 PID（改名／PCBang／VIP／休眠／Channel event 等），部分只有 client sender／UI 證據。 | 取得 request/reply/status/消耗與角色權限規則；確認 `10010` 雙長度 sender 分支，逐項用真實 client 驗證後才新增 handler。 |
| M-19 | 🔶 | 新版列表、一般 quick-bag、觀戰開關已接線；`8750` 僅接受恰 1B 的 0/1 bool；仍有 42 個主流程候選 PID 無 handler，包含 ActionSlot 寫入、roster request、自動配隊／合作等。 | 先依 Table A 的 send-site 分類逐項判定可達性與必要性；ActionSlot 需目錄／價格／持有資料，自動配隊需完整多客戶端狀態機，不能將「有 send site」直接視為缺少成功回覆。 |
| D-09 | 🔍 | 真實 Windows/Wine 的 UI 呈現、計時器與網路時序未驗證。 | 在實機照 M-15 記錄可重現操作、時間線與 pcap，再與 server trace 對齊。 |
| D-12 | 🔍 | `6066` 的 `d8/d12/d13`、尾端 `u8`、`6070 b188` 等欄位仍有未驗證的 UI／業務語義；部分 item-lock 行為是私服策略。 | 以目標版本 client UI＋封包 capture 逐欄位配對；分開標出客戶端可見行為與本服政策。 |
| D-13 | 🔍 | `6032 @4 game_type` 的自由球場／練習值與一般開局交握是否共用，尚未證實。 | capture `game_type` 各模式的完整 `6022→32100..32115` 流程與 server state；不能因同用 PID 就假定同狀態機。 |
| D-14 | 🔍 | 空角色帳號在關閉自動建角後，stock client 的 Channel／創角導向未實測。 | 以全新帳號走完 `6134/6135`、Win8/9 創角和返回 Channel；記錄空槽、槽位及錯誤分支。 |
| D-15 | 🔍 | Game 結算 `7052` 的官方變長 payload、runtime receiver 與 Result EXP UI 還未閉合；`7064/7065` client-side 實際效果亦未實測。 | 真實客戶端 capture＋reader 下界檢查＋Result 畫面驗證；不得把 0B placeholder 當成已符合 reader。 |
| D-17 | 🔍 | 勝負與 `7072` 數據由玩家 Host／client 自報；伺服器沒有權威物理模擬可驗真。 | 若要消除此結構性信任，需改用 server-authoritative simulation 或可驗證的權威資料協定；現有夾取只限制濫用幅度，不等於防作弊。 |
| D-18 | 🔶 | ① 房間密碼依原協定明文放在 `8002` 大廳 payload、由 client 本地比對；② remote 非 loopback 的 `6385` 預設拒絕任何 pending redirect；`--allow-insecure-reauth` 僅允許單一 pending 帳號，多帳號仍一律拒絕。0B 沒有身份資訊，單一 pending 仍無法驗證連線歸屬，於明確 opt-in 或 loopback 相容路徑仍可能被同 IP 其他連線領取。③ UDP relay whitelist 只按來源 canonical IPv4 比對，不能區分共享 public IPv4 的不同客戶端；同 IP source-port migration 亦允許。 | ① 需改 client/protocol 才能保密；② 需有帶 token 的 re-auth／每連線身份證明。只改 server 無法從 0B 封包還原發送者；default-deny 會使預設 `m_Hsserverinterlock=0` 的遠端 stock-client 換服需改走帶憑證路徑或由 operator 明確接受風險。`--game-port` 共用 per-IP queue，不補身份。③ relay 要驗證 per-account source，需要 client/protocol token 或其他可信 per-connection identity；IP-only allowlist 不建立帳號身份；任何 source-port pinning 若無獨立、已驗證的 client/session binding，也不能證明來源帳號，且須先驗證 NAT 相容性；目前 wire format 沒有可用的 per-player relay token。 |
| H-03 | 🔶 | `TestPlayer` 與 starter template 是私服相容政策；type/position/height 預設 `1/0/180 cm` 可由 `--default-char-type`／`--default-char-position`／`--default-char-height` 設定（範圍 `1..5`／`0..2`／`160..200 cm`），只作用於 auto-create 新帳號及啟用自動建角時載入的既有空角色帳號。`--no-auto-create-char` 兩種路徑都不建角；M-16 explicit Win8/Win9 使用 client 提交的屬性。該路徑另保留 `120..220` 輸入容忍、再夾至 `160..200` 的本地正規化；此不是已證官方規則。 | 取得可信官方模板／規則或 capture 後再決定部署預設；以 stock client 實測新帳號與持久化空帳號在 auto/no-auto 兩種設定下的 Channel／創角導向，並驗證特殊創角分支及高度邊界。不得把私服預設或 Python loopback 當作官服值／實機相容證據。 |
| H-04 | 🔶 | signed-i32 Room ID wrap 與存活 ID 避碰已修；官服何時回收、重用或排序房號仍未知。 | 真實 room list/create/leave capture 或官方規則；現有做法是有界安全政策，不宣稱官服一致。 |
| H-09 | 🔶 | `8083` 房卡詳情 reply 保持相容 echo，未接賽事／活動資料來源。 | 與 F-20／M-08 相同，先取得欄位來源和實際資料。 |
| H-26 | ⚠️ | `clientoption.opt`／BSS flags 是客戶端本地值；profile-read body 被 ordinary entry jump 略過，server 無法從現有 wire 知道每個 client 的 effective runtime value。 | 支援矩陣須明列固定 client build 與經 runtime/capture 驗證的有效旗標；需要強制一致時須修改 client 或新增可驗證協定，不可把本地初值、設定檔內容或缺檔推為每台實際值。 |
| H-27 | 🔶 | 五個 preview widget 的 signed-i16 可見性已防護；`DEFAULT_ROOM_MAPS=(1,2,3,4,5,6,7,8,10,11,12,13,14,15,16,17)` 仍是相容用的私服 `6040` 預設循環，`--room-maps` 可覆寫為非空、唯一且符合 signed-i16 preview 範圍的本服清單；若當前 `map_id` 不在循環，向右先選首項、向左先選末項。client sender 只證明 ±1，沒有證明預設清單為官服 map pool；`--map-id` 仍不做 semantic/asset whitelist。 | capture 各地圖 ID 的 `6040→6041` 與實際房間／列表 UI，或取得可信官方 map-ID／mode 規則；`--room-maps` 只是明示伺服器政策，不是官方證據。未證前保留既有預設，不把縮圖位置或資產存在當成合法地圖池證據。 |
| H-29 | 🔶 | base S2C dispatch、RTTI 靜態候選和可化約 loop 長度已補；C2S 54 筆 PID `6330/6343/6345` conditional sends 與其餘 75 筆 non-conditional symbolic records 均已逐 source 核對，**129/129 有 source-review coverage、未覆核 0 筆**（75 筆涵蓋 33 個數字 PID key＋2 個 variable-PID key）。所有 layout 仍保留 symbolic expression；尚未證明 runtime vtable 型別／override、indirect edges、runtime reachability/server semantics；PID `6382` 兩個 sender 的 `sub_C6C387` callback operation 13 非 0 走 `6387`、0 才送 `6382`，但 u16 count local 在 sender 本文無賦值、來源／上界未見。Local `HackShield/ehsvc.dll`（SHA-256 `62fb8367873bafdc45e7602e4e60ea641d66b31015e2c30cea50e242aec42ec9`）的 ordinal 10／operation 13 候選路徑：objdump RVA `0x42A1` 取第三參數作 output pointer，RVA `0x42A9` 起清零 `0x25A`（602B），RVA `0x42F7` 從第一參數複製 `0x258`（600B），成功路徑 RVA `0x46DE..0x46E7` 再複製 150 DWORD＋1 WORD（602B）。兩個 source sender 傳 `&v5`／`&v22` 為 callback 第三參數；400B output local 後的 u16 `v6`／`v23` 起點均為 offset 400。若將 602B output extent 套到這些指標，會越過 400B local 202B，首 2B 落在隨後用作 `2+count` 的 u16 local，另 200B 進入後續 stack slots。這只是條件式靜態 extent comparison，不證明實際 stack overwrite／memory corruption，也不證明此 DLL 被載入／由該 callback 呼叫。CodeView PDB 字串含 `HackShield-bypass-master`；來源／版本／目標配對未驗證，count 意義／上界仍未知，不能當成 stock-client ABI/runtime 或 server semantics 證據。 | 靜態 review inventory 與 regression coverage 已完成；再結案需取得來源可驗證且與目標 client 配對的 EHsvc／ABI 證據、runtime/class evidence 或可證明的 client dataflow，並逐項補足 count bounds／server-side evidence。direct-call closure 不代表完整呼叫圖，也不可把 branch range 或 cursor formula 說成固定 wire length／server contract。 |
| H-30 | 🔍 | 商城／技能價格公式仍是私服 fallback；新增 `--shop-policy-json` version=1 **per-item JSON overlay**，可覆寫 asset-verified items／catalog skills 的 BP/SP 價格、需求等級與技能 prerequisite，嚴格驗證 ID、BP／SP 價格界限（含 SP→BP 等值不超 signed-i32）、重複項、成對價格（至少一側為正）及 prerequisite cycle；未列項目仍用舊私服公式。此 overlay 只是營運者 policy，**不等於官服資料**；PAK headers／BML 仍無價格或需求等級。 | 取得可信官服資料或實際交易 capture 才能確定官方價格／門檻；在此前不得把私服 overlay、自洽 smoke 或 client asset census 當官服證據。H-30 維持 🔍。 |
| H-31 | 🔍 | **2026-12-05 靜態複核**：`Option.ini:[PATCH]` 的 `FTPID`／`FTPPW` 欄位有明文值，且 `HTTPIP` 為 `http://`。該版 `FSLauncher.exe` 的靜態 disassembly 已證明 callsites `0x004043A7..0x004043B6`／`0x00404403..0x00404412` 以 `[PATCH]`、`FTPID`／`FTPPW`、`Option.ini` path 呼叫 `GetPrivateProfileStringA`，成功路徑 `0x004043D3`／`0x0040442F` 將輸出 buffer 與 object-field destination 交給 launcher helper；但未證明 updater branch runtime 是否執行、credential 是否傳出／有效或權限範圍、服務是否運作及實際更新流量／完整性；沒有外網探測。 | 由服務所有者確認服務退役或撤銷／輪替 credential、核對最小權限；若仍需更新，於核准 release-specific 設定使用受控且完整性可驗證機制。不要把值複製到文件／日誌；本研究 checkout 保留 source-exact `Option.ini`。 |

## 3. 未處理 PID 與降級 handler 的範圍

- 302 個缺 handler 的完整、可重現 PID 集合及 56／246 主流程／周邊分類見
  [08 章 §1.5 表 A](08-audit-gaps-and-hardcoding.md)。該清單由
  `set(tcp_layouts.json.c2s numeric IDs) - set(fs_server.py on_* IDs)` 與 AST 重算，附帶的 258／44「鄰近
  S2C」僅是機械統計，不是回覆配對。
- 41 個已存在但僅記錄、no-op ack、固定政策或降級替代，或含明確降級分支的 handler 見
  [08 章 §1.5 表 B](08-audit-gaps-and-hardcoding.md)。其中一些是合理的 fire-and-forget／相容降級；
  另一些對應尚未實作子系統。不能將 41 個都視為
  bug，也不能將它們視為完整功能。現有 AST 證據識別 14 個靜態 log-only handler，均有 loopback no-reply/privacy
  assertions；這只驗證本地伺服器行為，不證明 stock client／官服語義。
- 實作新 handler 的最低證據門檻：**可達 sender 或明確接收條件 + 對應 reader/格式 +
  request/reply 或 no-reply 證據 + 狀態／權限規則 + 正負向
  regression**。只有 PID 鄰近、UI 文案或 client-only send site，不足以定義 server contract。

## 4. P2P／TCP 結論邊界

- **PID `1300`**：Hex-Rays pseudo-function tokenizer regression 已加；relay byte reads／count-bounded loop、Composer
  iterator writes 與 H2C 對應分支靜態結構一致，結構為 `{u8 field0,u8 count,count×{u8,u8}}`，長度
  `2+2×count`。這不證明其業務名稱，也沒有 runtime capture。
- **PID `6501`**：H2C reader `00A25200` 的 layout 為 22B；抽出的 sender candidate `00A4BB00` 為 25B。`A4BB00` 只有
  direct caller `A4B600`，且掃過的 raw-backed VA/RVA pointers、RTTI vtables、`.text` direct CALL/JMP 未找到 `A4B600`
  外部入口；這只支持「強靜態孤立候選」，不能證明 unreachable/dead code、sender direction/role，亦不能選定唯一 wire
  length。關閉此項需要 runtime call reachability＋實際 sender packet capture。
- **PID `7052`**：client reader 有條件下至少讀 60B／126B 的靜態路徑，而 server `on_7051` 仍回 0B
  placeholder；此為明確待補的官方 Result contract，不把 placeholder 當作完整結案。
- **Base S2C／RTTI**：69 PID／70 actions 的 base routine 是獨立範圍；112 個 primary slot[43] entries 中 25 個有
  direct-xref 證據、87 個沒有 direct-xref 證據。direct-call graph 不含 vtable/function-pointer edges，故不能由 25/112
  推論其餘不可達。

## 5. 本輪可完成與不可安全猜補的界線

第四十五輪重跑完整 index → inventory → TCP report → P2P report →
Appendix 生成鏈，10 個主要產物 SHA-256 前後一致；並在原 75 筆非
conditional symbolic records 中，依反編譯 source 覆核 PID `6035/6038/6310/6382` 共 23 筆（各 1/17/3/2）。新增的 sender
regressions、Appendix A source notes 與 `audit_coverage.py` 檢查鎖定 `6035` 的 `4+8*count`／最多 6 個 combo、`6038` 依
sender template 區分的 subtype-size matrix、`6310` 的 `40+strlen(message)`、以及 `6382` 的 `2+u16 count`（count local
賦值／來源／上界未見於 sender 本文）。合計 129 筆 symbolic/non-static
records 有 77 筆 source-reviewed（原 54 筆 conditional lengths＋本輪 23 筆），52 筆仍未逐案重判；layout 仍保留 symbolic
formula，靜態 sender 證據不等於 runtime 可達性、server reply semantics
或固定 wire contract。TCP codec self-test、Python 編譯、smoke 34/34、RE 39/39、合併 73/73、`audit_coverage.py`
與 authored whitespace scan 均通過；清冊 audit 仍涵蓋缺列、重複列、狀態錯置、分類摘要與證據欄空缺 mutation
regressions。對缺少官方資料、stock client 執行期、runtime
trace 或身份憑證的項目，**不以假資料、空殼成功回覆、鄰近 PID 配對或自行命名欄位來「做完」**；這樣可能令 client
UI 假成功、破壞角色／交易資料或引入帳號串線風險。

第四十六輪續 H-29：核對剩餘 52 筆 non-conditional symbolic C2S records，與第四十五輪 23 筆合計 75/75，跨 33 個數字 PID
key 與兩個
variable-PID key；inventory identities 與全部 non-conditional symbolic records 相等。PID 6892 的 caller branches 與
stack field offsets 另有 focused regression；`build_tcp_report.py` 與 `gen_docs_tables.py` 重生 layout／三份
appendices，四個 report/appendix 產物 SHA-256 重跑前後一致；`audit_coverage.py` 現對帳全部 129/129 symbolic
records，未覆核 0
筆。`tcp_layouts.json` 仍逐筆保留原始 symbolic length expressions；這個 source review 不推出固定 packet length、runtime
reachability 或 server contract。`6382` u16 count 的賦值／來源／上界和其餘 server/runtime
semantics 仍無證據，H-29 維持部分完成；未改
server wire behavior。驗證：server smoke **34/34**、RE tests **61/61**、合併 **95/95**、`py_compile`、TCP codec
self-test、`audit_coverage.py` 與 51 個 authored `.py/.md/.json` whitespace scan 均通過。

第四十七輪續作 F/M/D/H 交叉核對並修正 `3407` 的語義混淆：RE 有兩個 C2S sender——startup `sub_727FB0` 傳
`Login+452`（該路徑觀察值為 0），而
`3408` 後的 `sub_72BBB0` 才傳本地 MD5 比對通過數。Server 已認證連線的 `on_3407` 只記錄 client-supplied
value，沒有可信 manifest、不實作
`3408` response，也不獨立驗證；`3407` 不在 `PRE_AUTH_PIDS`，startup sender 相對 account
binding 的實際時序待 capture。先前「MD5 check passed」日誌可能暗示 server 驗證，現改為 INFO 記錄未實作驗證。Smoke
regression 驗證已認證路徑無回包、log 不宣稱 pass，並維持未認證 `3407` 的
pre-auth gate，等待 M-15 capture；同步對齊 `docs/06`、08／09 章、`TCP_SEM`、TCP Appendices A/B 與 server
README。M-13 維持
🔶，未改 wire behavior。驗證：server smoke **34/34**、RE tests **62/62**、合併 **96/96**、`py_compile`、TCP codec
self-test、`audit_coverage.py`、authored whitespace scan 與完整生成鏈均通過。

第四十八輪繼續 cross-doc audit，確認 `docs/04` 舊 PID 區段描述沒有表達兩個不同 `3407` sender、server
log-only／未實作獨立驗證及 `3408` client reader；`docs/06` 的「不需要雜湊檢查就不送 `3408`」也沒有足夠證據。靜態
`cnt==0` reader 分支只證明收到空 manifest 會開 login UI，不能推論省略整個
`3408` response 也可正常登入。已修正 04／06／08／09 章，M-13/M-15 明列「不送」vs `cnt==0`
manifest 的實機對照；加入 audit guard＋mutation regression。另修正 `docs/05` 將 `vslot[11](13)`
寫成可能被 Markdown 誤認為連結的格式，改為 code span。未改 server code、pre-auth allowlist 或 wire
behavior；F/M/D/H 統計仍為 29 個非 ✅ issue。最終驗證：server smoke **34/34**、RE **63/63**、合併
**97/97**、`py_compile`、TCP codec self-test、coverage／whitespace audit 通過；完整生成鏈 **10/10** 產物 hash 穩定；本地
Markdown link target scan **76** 個引用／15 個文件皆存在。

第四十九輪對 `6382` 兩個 source sender 再作 branch-level cross-check：`sub_C6C387` 呼叫 callback operation 13，非 0
result
分支使用 PID `6387`，0 result 分支才呼叫 `sub_C6E600(6382,...)`。修正生成附錄並以 source
regression／audit 固定此分支；count local
的可見賦值、來源與上界仍缺，且不推出 runtime 可達性、server 回覆或成功條件。H-10 去除 `catalog.py`
重複 CP950 常數、改匯入 `protocol.ENCODING`；H-27
明確把 `DEFAULT_ROOM_MAPS` 當私服政策，full-cycle loopback regression 只驗本地實作。完整生成鏈 10/10 hash stable、server
smoke 34/34、RE 64/64、合併 98/98 及 audit 通過；無新的非 ✅ issue 被結案，29 項未結案清單維持不變。Windows/Wine
capture 與官服 map-pool evidence
仍未取得。

第五十輪重新交叉核對 F/M/D/H 表、未結案清冊、PID send-site／handler 差集、symbolic
layouts、RE 生成產物與測試清單；計數仍為 29 個非 ✅ issue，沒有因
loopback 或 client-only 靜態證據而結案。另將 `catalog.py` 重複的倉庫 root／RE path bootstrap 改為共用
`protocol.ROOT`，加入 AST mutation regression。最終驗證：server smoke 34/34、RE 64/64、合併 98/98、`py_compile`、TCP
codec、coverage audit 通過；10/10
生成產物 hash 穩定，Markdown link scan 75 個目標全有效。M-15 真實 Windows/Wine capture、`7052` 官方 payload、`6382`
count bounds、`6501` runtime 證據、`6385` 連線身份及官服地圖／商城／賽事資料等 blockers 仍保留，不以文件改寫宣稱已解決。
第五十一輪重新核對 M-16 原列九個 PID 的靜態 C2S payload、sender/caller、client-side candidate reader 與 server evidence
boundary：`6426/6428/6501` 歸 ClubManage／PopupClub，`6486` 歸
UserListClub／ClubLobby／MySpecialTeam／UserList，`7105` 歸 UserList／GroupBattleList；M-16 Table A 僅保留
`8053/8502/8506/8508`。Table A 分組為主流程 56／周邊 246，302 個未處理 handler 的 set
difference 與 258/44 鄰近 key 統計不變。新增
source-owner／sender-length／candidate-reader coverage audit 與 mutation regression；candidate reader 不當作
request/reply proof，未新增 server handler 或結案 issue。最終驗證：server smoke 34/34、RE regression 65/65、合併
99/99、`py_compile`、TCP codec self-test、coverage／authored whitespace audit 全通過；本地 Markdown link-target／anchor
scan 確認 15 個 `.md` 檔的 77 個目標全有效。真實 stock-client capture、官方 server builders 與 request/reply
semantics 仍待 M-15 evidence。

第五十二輪全量再盤點 F/M/D/H 表與本清冊：41/19/19/30 筆 issue rows 中，非 ✅ 的 29 項仍為 F 1、M 14、D 7、H 7；C2S
302 個無 handler、Table A 56／246、鄰近 S2C 258/44、Table B 34 個降級／no-op handlers，以及 129/129 symbolic C2S source
reviews 均重新對帳。發現並修正本節
61／241 的歷史 split 殘留，使其與目前 Table A 56／246 一致；`audit_coverage.py` 現以正常與 mutation regression
同時鎖定頂部統計與本節引用。完整生成鏈 10/10 產物 SHA-256 穩定；最終全套測試 server smoke 34/34、RE
65/65、合併 99/99，`py_compile`、TCP codec self-test、coverage audit、51 個 authored-file whitespace
audit、15 個 Markdown 檔 77 個本地 link/anchor targets 與
`git diff --check`
均通過。除該文件矛盾外沒有新 issue 可由現有靜態材料安全結案；repo 缺少可運行的 Windows/Wine/Xvfb 與封包 trace，官方
server
builders／賽事商城資料、每連線身份證明及需 client/protocol 變更的問題仍是明確外部 blockers。沒有新增 handler 或改 wire
behavior。

第五十三輪另從原始碼面再掃 server／tools/re 的 TODO/FIXME/XXX/NotImplemented 與空迴圈：未發現未完成標記或空函式；移除
`analyze_tcp.py` 未被讀取的
`CALLERS_BY_IDX` placeholder loop，並移除 `str2pid.py` 無效果的 C2S inventory `for ...: pass`。保留 `XREFS` export，因
`build_tcp_report.py` 直接使用；10 個生成產物重跑前後 SHA-256 全同，`str2pid.py` CLI smoke query 正常，完整 99/99
測試、編譯、codec、coverage、51-file whitespace 與 77-target Markdown scan 均通過。29 個非 ✅
issue 及所有證據邊界不變；未新增 handler、未改
server wire behavior。已確認其餘 `pass`
位於例外／取消／保守 parser 分支，不是空迴圈或未實作 handler；無法判定的 pointer-minus-constant parser
expression 仍保留 unknown，避免猜測元素寬度；本次掃描 `inventory.json`、`tcp_layouts.json`、`p2p_layouts.json`
均無符合該式的生成
record；memory-only 檢視 `ui_tournament.pak` 的 PGFN entries／XOR BML 只確認 client tournament UI
layouts/textures，並未提供可據以推定 server builder、官方資料或 reply pairing 的證據。

因此本章確認的是：**目前登錄的缺口已有明確 ID、狀態、證據缺口與封存條件，且與 08 章及機械 audit 對帳**；
不是「專案所有未知已經消失」。若取得 Windows/Wine
capture、官方商品／事件資料、或修改 client 的安全協定需求，應按本清單解除 blocker，再逐項實作與回歸。

第五十四輪核對本清冊日期（2026-12-05）、F/M/D/H 非 ✅ issue 集合（仍為 29 項）與 handler/Table B scope：除 log-only 漏列
`8740/6197` 外，擴大
no-op/fallback 對帳再補 `20000` 心跳 ACK、`6121` 固定 ACK、`8213` tutorial-clear ACK、`7051→7052` 未驗證的 0B
placeholder，以及 `6105 kind=5` 空清單 legacy 分支；Table B 現為 41 個唯一 PID／34 列。新增 AST coverage
guard 確認 9 個靜態
log-only
handler 全在表內，並鎖定上述 no-op／placeholder／fallback 列與證據限定。這只修正盤點完整性，不代表未知項減少、client
no-reply runtime
已驗證、或任何子系統完成；`7052`
reader／官方 payload、heartbeat／redirect 與 tutorial 語義仍依各列保持靜態／有限行為解讀。最終回歸 server smoke
34/34、RE 67/67、合併 101/101，`py_compile`、codec self-test、coverage audit、Markdown link/anchor scan、whitespace
scan 與 `git diff --check` 通過；沒有新增 handler 或改 wire behavior。

第五十五輪再由 `audit_coverage.py`、Table B、`fs_server.py` 與 `server/test_smoke.py` 對五個 fixed-ACK/fallback rows 做
PID-level 對帳；新增 audit guard 要求每列都有相應 loopback request/reply regression，並以 mutation test 確認 `7051→7052`
空
payload 斷言遭移除時會 fail。獨立重算 29 個非 ✅ issue、414/954 C2S IDs/sends、112/302 handler 差集、Table A
56/246、Table B 41/34 與 129/129 symbolic source reviews 均未變；production AST 無空函式、空迴圈或 `NotImplementedError`
stub。沒有新功能可在缺少
stock-client/runtime、官方資料或身份協定證據下安全補造；29 個 blocker 維持原狀，未新增 handler／改 wire
behavior。驗證：完整 smoke＋RE suite **101/101**、`compileall`、TCP codec self-test、`audit_coverage.py`
通過；51 個 authored `.py/.md/.json`
無尾端空白，Markdown link/anchor scan **78 個本地目標／15 個文件**通過，`.gitignore` 亦無尾端空白。

第五十六輪針對前輪商品 BML XML parse errors 做 encoding/source
triage：先辨識 XOR 層再按 CP950 解碼，兩個 CP950 資產不再被誤判；餘下
`item50.pak:i2216173.bml` 有真實標籤不匹配且沒有商城名稱列，維持 source bytes 不動並由 catalog
fail-closed 排除。擴充既有商品商城 smoke test，逐一解碼並解析全部 212 個 item archives／9,479 個 BML、鎖定唯一 malformed
entry 與 CP950 regression，並精確核對三份 shop table
headers；結果為 9,478 個可解析、1 個 malformed。`itemshop.txt`、`skillshop.txt`、`trainingshop.txt`
表頭都沒有官方價格／需求等級欄位，H-30
仍待可信官服資料或交易 capture，29 個非 ✅ issue 與 41/34 Table B 基線不變，未新增 handler／改 wire
protocol。最終驗證：完整 smoke＋RE suite **101/101**、`compileall`、TCP codec self-test、`audit_coverage.py`
通過；51 個 authored `.py/.md/.json` whitespace scan 通過，15 個 Markdown 檔的 61 個本地連結／1 個 fragment
anchor 共 62 項檢查通過，`git diff --check` 無輸出。

第五十七輪重新檢查 F-17 認證／握手與未知 PID 日誌，發現先前 INFO log 曾輸出 1003/1023 bearer session token 與 TCP cipher
`skey/ckey`。已改為只記錄 token 是否存在、不記錄 token 或 session keys，並為既有 pre-auth loopback 測試加入 log
capture；新增
AST/mutation audit 防止秘密值回流；未認得 PID 亦只保留 PID／長度／stage metadata，不再記錄前 64B payload
hex。這屬已修復安全問題，未新增未結案
ID、未改線上封包；目前 29 個非 ✅ blocker 及其封存條件不變。完整 smoke＋RE suite
**102/102**、`compileall`、codec、coverage audit 通過；15
份 Markdown 的 80 個本地 link/anchor 與 53 個 authored text files（含 `.gitignore`）whitespace scan
通過，`git diff --check` clean；詳見 [08 章 F-17](08-audit-gaps-and-hardcoding.md)。

> **操作性隱私注意（非 F/M/D/H blocker，不計入 29 項）**：第五十八輪起，`ClientConnection.on_5001`
> 的聊天、whisper、`/announce`，GM `/ban` reason，以及房間／隊伍名稱更新只記錄路由、字數等 metadata（metadata-only
> logging），不留本文；這是一般 INFO log
> 的資料最小化預設，沒有本文日誌開關。發件人／對象的帳號或角色名稱、連線 label/IP 等運維 metadata
> 仍可能出現在其他事件日誌；本輪沒有聲稱匿名化，部署仍應限制 log 存取並設定
> retention policy。若 moderation 需要內容證據，應另採明確 opt-in、存取控制與 retention
> policy，而非把本文寫入一般 log。第五十九輪起，管理 CLI
> 不再接受密碼 `--password` argv；預設以 `getpass` 隱藏輸入並二次確認，自動化可用 `--password-stdin` 從非 TTY
> stdin 讀一行。第六十輪再移除自訂停權理由
> `--reason` argv；省略時採共用 `DEFAULT_BAN_REASON`，自訂值用非 TTY
> `--reason-stdin`，並拒絕 NUL。stdin 可避免敏感文字本身進入 CLI process arguments，但產生端仍須使用 secret
> manager／安全 pipe，不得把字面值放進 shell command/history。POSIX 上 `AccountStore`
> 同時將 SQLite 主 DB 與 WAL/SHM sidecars 限制為 owner-only `0600`；Windows ACL 與備份副本仍須由部署者另行保護。

第五十八輪續作全專案盤點，對 `server/` 與 `tools/re/` 25 個 production Python
files 執行遞迴 TODO/FIXME/XXX/NotImplemented 與 AST
空函式／空迴圈掃描：未找到未完成標記、空函式或空迴圈；`pass` 命中均為 prose、例外／取消處理或保守 parser
fallback。另檢查 server log callsites，發現
chat／whisper／`/announce`、GM `/ban` reason、room/team title 仍寫入 user-authored text；現改為 metadata-only
長度記錄。Loopback regressions 驗證 Lobby chat、online/offline whisper、Game `/announce`、self-ban reason、room/team
title 的 wire delivery unchanged 且 log 無本文；新增 AST/mutation
guard 與跨文件政策檢查。身份與連線標籤等其他運維 metadata
仍非匿名化，沒有聲稱消除該風險；密碼 CLI `--password` 也仍是明確 opt-in，建議用 getpass。完整 suite **103/103**（smoke
34 + RE 69）、`compileall`、TCP codec、coverage audit 通過；完整 index→inventory→TCP/P2P report→Appendix 生成鏈 **10/10
SHA-256
穩定**；Markdown 15 檔 80 個 local link/anchor、53 個 authored text files whitespace scan 通過。29 個 F/M/D/H 非 ✅
blockers 維持；沒有新增 handler、改 wire/protocol behavior，未把 loopback/static evidence 稱為真實 client／官服證據。

第五十九輪再盤管理密碼與本機持久化資料：移除 `server.storage passwd --password`，互動式使用 `getpass`
二次確認；自動化僅支援非 TTY `--password-stdin`，並先驗證帳號再讀密碼。POSIX 上 `AccountStore` 將 DB/WAL/SHM 限制為
`0600`，新增 runtime regression 從 `0644`
證明三者收斂；Windows ACL、備份副本仍需部署管理。AST log
guard 擴充直接別名與簡單 credential／packet／user-content 派生追蹤及 mutation tests。完整
server smoke＋RE **103/103**（34+69）、compileall、TCP codec、`audit_coverage.py` 通過；全量
index→inventory→TCP/P2P→Appendix 生成鏈 **10/10 SHA-256 穩定**；15 個 Markdown 的 **80** 個本地連結／anchor 與 **53** 個
authored text files whitespace audit 通過。F/M/D/H 仍有 **29** 個非 ✅
issue；真實 client／官服證據邊界不變，沒有新增 handler 或改 wire behavior。

第六十輪延續管理 CLI 與 C-string 邊界複核：移除 `storage ban --reason TEXT`，以避免自訂停權理由進入 argv／shell
history；不指定理由時，CLI、遊戲內
`/ban` 與停權回覆共用 `protocol.DEFAULT_BAN_REASON`，自訂理由僅由非 TTY `--reason-stdin` 讀取一行，拒絕 TTY、空值與
NUL。`password_bytes()` 現於 hash／verify 共用入口拒絕嵌入 NUL，避免管理端產生的密碼與客戶端 NUL-terminated `char[33]`
登入解析不一致。新增
default/custom CLI 落盤與錯誤輸入 regressions；`audit_coverage.py` 增加唯一常數／所有使用位置 guard、duplicate-literal
mutation，並要求本章記錄預設與 NUL 政策。重新對帳 production
sources 為 7 模組／10,365 行、F/M/D/H 非 ✅ 仍 29。完整 suite **103/103**（smoke 34＋RE 69）、`compileall`、TCP
codec、coverage audit、完整生成鏈 **10/10 SHA-256 穩定**、15 個 Markdown **80 個本地 link/anchor** 及 51 個 authored
`.py/.md/.json` 加 `.gitignore` 的 52-file whitespace scan 通過。這些是
local／static 驗證，不代表真實 Windows/Wine client、官服資料或 runtime semantics 已驗證；未新增 server
handler、未改 wire behavior。POSIX DB mode 不涵蓋 Windows ACL／備份，stdin 上游亦須由安全 secret source 管理。

第六十一輪對帳時另對 H-10/H-23 密碼 KDF/格式做 source-to-CLI review，修正無 PBKDF2 上界、verify
salt/hash 格式較鬆與管理端 CP950 `errors="replace"` 三個可本機安全收口點：新增 max 1,000,000
iterations（預設 120,000、min 1,000）、固定 salt 16B/hash 32B、verify fail-closed（舊 DB 若存 >1m
iterations 或非標準 hash 需管理者重設，不自動降級）、strict CP950/≤32B/no-NUL credential；server config
與兩個 CLI 都接上 guard，storage CLI 超限會在開 DB 前拒絕。加入回歸及 audit mutation
tests；沒有因此結案任何 M-15、官方資料、runtime identity 或
wire-semantics blocker。已重跑完整 unittest **106/106**（smoke 34＋RE 72）。source 現為 7 個 production server
modules／10,411 行；本輪完整生成鏈 10/10 SHA-256 穩定、coverage audit
pass、15 份 Markdown 的 46 個本地 path/anchor 與 52 個
authored text files（含 `.gitignore`）whitespace scan 通過。KDF
ceiling 是本機資源政策，不是 wire 上限，也不替代公網登入速率／連線數防護；單機
benchmark 約 36ms@120k／298ms@1m，不能外推其他部署硬體。另直接搜尋本檢出工作樹（含 ignored files）未找到預設
`server/data/fs_server.db` 或任何
`*.db`／`*.sqlite`／`*.sqlite3` account DB；僅有 `shader/Thumbs.db`、`snapshot/Thumbs.db` 這兩個無關 Windows thumbnail
files。補做 `server/` 與 `tools/re/` 全部 30 個 Python 檔（含測試）的 TODO/FIXME/XXX、NotImplementedError、AST 空函式及
pass-only loop sweep：均為 0；這只證明沒有常見 stub 樣式，不代表規格缺口已窮盡。因此 `pw_iters`
存量分布及舊帳戶相容性沒有實庫可驗，不能推定皆符合範圍；若舊帳戶
`pw_iters` 不在 1,000..1,000,000 或 salt/hash 非 16B/32B，verify 會 fail-closed，需管理者用 `server.storage passwd`
重設，且不會自動降級／重雜湊。F/M/D/H 非 ✅
issue 仍 29，清冊尚未有獨立證據證明覆蓋所有未知；不得把這輪安全 hardening 解讀為「全專案無疑慮」。

第六十二輪針對前輪找到的實庫缺失問題，增加 `python3 -m server.storage --db <PATH> audit-passwords`
作為部署端可自行執行的舊 credential
預檢。命令要求已存在資料庫，以 SQLite `mode=ro` URI 與 `PRAGMA query_only=ON` 開啟，不建立缺失主 DB、strict
resolve 並拒絕
directory／device／pipe，不經 `AccountStore` schema migration／初始化；若 WAL 存在但缺 `-shm` index，SQLite 可能建立輔助
`-shm` sidecar（不改主 DB／WAL／account rows）；查詢僅讀取 SQLite 欄位型別／長度與
`pw_iters`，報帳號／未綁密碼／相容與不相容數、iterations histogram、salt/hash 長度計數，不列帳號名稱、salt
bytes 或 digest bytes。兼容格式且 work factor 在 1,000..1,000,000 的 hash 回 exit 0；有不合規 hash 回 exit
1；DB/schema 讀取失敗回 exit 2；missing path 不會建檔。Regression 使用臨時 DB 覆蓋 valid、低／超界／不可解析
iterations、salt/hash 長度與 SQLite 型別錯誤、未綁密碼、尚未 checkpoint 的 WAL、輸出隱私及主 DB/WAL
bytes 不變；另覆蓋 missing path、錯誤
schema 與 non-regular
directory 的 exit-2／不建立 side-effect。這能讓部署者在本地盤點真實資料，**不代表本檢出已取得任何實際 `pw_iters`
分布**；搜尋工作樹仍無 account DB，且不要求把 DB／帳號資訊傳出；此工具只驗 stored value
type／length／iterations，不驗證 digest 內容、密碼正確性或既有密碼的
CP950 provenance。最新完整 suite **107/107**（server smoke 35＋RE 72）、`compileall`、TCP codec、coverage audit、生成鏈
10/10 SHA-256、15 份 Markdown 的 80 個 local link/fragment references 與 52 個 authored text files whitespace scan
通過。未新增遊戲封包 handler、未改 wire behavior；F/M/D/H 仍有 29 個非 ✅ 項，清冊仍非未知全集的證明。

第六十三輪針對 H-27 的硬編碼交叉查核：`6040` 靜態 sender 只證方向 ±1，沒有足夠證據把 `(1..8,10..17)`
宣稱為官服完整／合法地圖池；因此不更改預設、不新增猜測
ID。為消除每個部署只能使用寫死循環的維護限制，新增 `ServerConfig.room_maps` 與
`--room-maps ID[,ID...]`，讓管理者明確設定私服循環；值須非空、唯一整數，逐項沿用已證的非負 signed-i16
preview 範圍，否則在 CLI parse／server 建構時
fail-fast。`on_6040` 僅讀取已驗證設定，wire
PID／payload／既有預設順序不變。新增 parser／validation／invalid-input／自訂循環 loopback
regression（含目前 map 不在循環時的方向性 fallback）及 coverage-audit mutation guards；第六十三輪當時 `ServerConfig`
為 57/57
欄接線。H-27 仍 🔶，因正式 map pool、模式限制及 stock-client UI/runtime 未有官方資料／capture。F/M/D/H 仍為 29 個非 ✅
issue，沒有把設定化誤稱為協定語義結案。最終驗證：完整 suite **109/109**（server smoke 35＋RE
74）、`python3 -m py_compile server/*.py tools/re/*.py`、TCP codec self-test、coverage audit、15 個 Markdown 的 80
個 local link/fragment references 與 51 個 authored `.py/.md/.json` whitespace scan
通過。本地測試只證明程式設定與私服循環行為，不證官服正確性；沒有新增 handler 或改 wire behavior。

第六十四輪再次重核 H-27 的 off-cycle map fallback，發現初版設定化仍把左右兩側都導向循環首項。改為在當前 map 不屬於
`room_maps` 時按方向選取：右鍵首項、左鍵末項；加入
loopback regression（含正常循環後續步進）及 audit mutation guard，同步 07／08／README 與此清冊。沒有改 `6040/6041` wire
format、預設 map tuple 或官服 pool 聲明；H-27 仍 🔶，F/M/D/H 非 ✅ issue 仍 29。完整 suite
**109/109**、`py_compile`、TCP codec self-test、coverage audit、完整生成鏈 10/10 hash 穩定、15
Markdown 的 80 個本地連結／fragment 與 51 個 authored-file whitespace
scan 通過。此回歸只證私服程式方向規則，不是 Windows/Wine stock-client 或官方地圖資料證據。

第六十五輪完成 H-03 的可配置 starter template 與 M-16 height-input normalization。三個 `ServerConfig`／CLI starter
options（type／position／height）已由共用 constants 與 bounds 驗證；同步／非同步 auto-create 僅將私服模板套用於新帳號及
auto-create
開啟時載入的持久化空角色帳號，opt-out 保留空槽，M-16 明確創角仍以 client 提交欄位為準。Height compatibility helper 對
`120..220 cm` 輸入做本地容忍並夾到
`160..200 cm`，其餘值回退 `180`。Smoke 測試與 audit
guard 覆蓋 runtime、CLI、保存／reload、height 邊界及文件證據標籤。完整測試
**111/111**（server smoke 35＋RE 76）、`compileall`、TCP codec、coverage audit、RE 生成鏈 hashes 與 Markdown／whitespace
checks 均通過；`ServerConfig` 為 **60/60** 欄接線。此結果不把 `1/0/180`
或高度正規化升格為官方政策／stock-client 相容結論；H-03 仍
🔶，auto/no-auto 空帳號實機導向、Special1／PCBang 分支及高度邊界仍待官方資料或 capture。

第六十六輪將未完成程式樣式掃描納入主 coverage audit：tokenizer／AST 遞迴檢查 `server/`、`tools/re/` 30 個 Python
files（包含 tests），涵蓋
TODO/FIXME/XXX comments、空或 ellipsis/pass-only functions、pass-only loops 及 `NotImplementedError`；新增五種
placeholder mutation
regression。目前零命中，但這只排除已掃描檔案中的常見 stub 形式，不證明未登錄需求、動態行為或外部協定未知已清零。
全套測試最新為
**113/113**（35 smoke＋78 RE），strict-warning compile、coverage audit、TCP codec 與完整 RE 生成鏈 10/10
hashes 通過；README
測試摘要已對齊。F/M/D/H 仍為 41/19/19/30 rows、29 個非 ✅ issue，沒有新證據可結案外部 blocker，也未新增 handler／改 wire
behavior。

第六十七輪再三交叉覆核清冊與當前程式／測試／生成資料：coverage audit 確認 F/M/D/H 分別 41/19/19/30
rows、非 ✅ 分別 1/14/7/7，與本章 29 個唯一 open IDs
完全一致；阻塞類別仍為 stock-client/runtime 11、未閉合 feature/domain flow 5、官方資料/server contract
6、私服 policy/client-local default 4、client/protocol 結構性限制 2、靜態 RE/runtime reachability 1。C2S
302 個無 handler 仍是集合差、不是 302 個已證實缺失功能；129
筆 symbolic send lengths 均有 source-review coverage，但仍不證 runtime 可達性或 server contract；P2P `6501`
mismatch 與 29 no-counterpart 維持未解。完整 suite **113/113**、compile、TCP codec、coverage audit 通過，生成鏈 10/10
hashes
穩定。沒有新增外部證據可安全補完上述功能；因此本輪不新增猜測性封包語義、不更改 wire
behavior，且明確不能宣稱「全部未知已找盡、完整且無疑慮」。下一步仍需按本章每個 ID 所列門檻取得
Windows/Wine stock-client capture、官方資料／builder、身份／協定設計或 runtime evidence，再逐項實作與回歸。

第六十八輪為 H-30 增加選配 `--shop-policy-json` version=1 per-item 私服 overlay，覆寫既有 catalog item／skill 的 BP/SP
prices、需求等級及 skill prerequisite；未列項目保留原私服公式。JSON／ID／integer bounds／price pair／skill
prerequisite 與 cycle
嚴格驗證，並以 loopback 測試涵蓋商品與技能交易路徑。這只證明本地 policy
wiring/runtime，不提供官服商城數值證據；H-30 繼續 🔍，需可信官服表或交易 capture
才能驗證價格／需求門檻。本輪完整 suite 115/115（36 server smoke＋79 RE），`ServerConfig` 61/61；非 ✅
issue 仍 29，沒有新增 handler／改
wire format 或預設公式。

第七十輪聚焦 H-02/H-20 `--channels-json` 驗證：重複 JSON key／未知 root key、bool／float／string
coercion、wire 欄位越界、非
strict-CP950 與控制字元名稱皆於啟動前拒絕，新增 JSON-loader 與 loopback regressions、coverage mutation
guard；合法 channel entry 仍
78B。完整 suite 116/116（36 smoke＋80 RE），compileall、TCP codec self-test、coverage audit 與 whitespace/diff checks
通過。這是本地設定與序列化邊界，未新增官服頻道 policy 證據；F/M/D/H 非 ✅
blockers 仍為 29，Stock-client/runtime 與其他外部證據缺口不變。

2026-12-05 全量再對帳：重跑 index→inventory→TCP/P2P
report→Appendix 生成鏈，完整重生後再重跑的 10 個主要產物 SHA-256 全數穩定。當前基線為 59,141
個索引函式、116 個 TCP dispatcher、954 個 C2S send
sites（825 靜態長度、inventory 已知長度 805/805 相符、另解出 20 筆、0 矛盾／越界、129
symbolic（舊 813 是粗鍵 Cartesian 過計數，已撤銷））、P2P 111 IDs（81 exact、`6501` 1 mismatch、29
no-counterpart）。Coverage
audit 確認 30 個 Python 檔沒有常見 TODO／stub 樣式，F/M/D/H 非 ✅ 仍為 29 項，與本章及 08 章逐項對帳一致；完整 unittest
**117/117**（36 smoke＋81 RE）、compileall、TCP codec、audit 與 51 個 authored-file whitespace
scan 通過。這輪未取得外網／stock-client capture、官方 server
builder/data 或新的身份協定證據，因此沒有安全依據新增推測性 handler 或結案任何 blocker；尤其 D-18② 的 0B `6385`
仍無法識別連線身份。這是對已登錄範圍的再核對，**不是「所有未知已找盡」或「全專案無疑慮」的證明**。

第七十一輪 P2P／UDP hardening（2026-12-05）：ENet STUN 與 relay 的單一 UDP datagram ceiling 收斂為 4,096B；ENet command
parser 依 variable-length fields 核對長度，保留 connectID 首 byte 為 `0x0A` 的有效 ENet 連線，並只在 server-marked
established peer 處理 STUN reliable ch0 probe。新增每 peer 20/s、burst 10 probe token bucket、reliable queue
64/peer／32,768
全域上限及正確的 ACK／disconnect／expiry／retry／duplicate-CONNECT 計數回收；STUN observation cache 以
`(seq, source IP, UDP source port)` 記錄，TTL 30s、最多 4,096 筆，`32103` 非零 `pub_port` 必須命中該 TCP
peer 對應的近期 server observation，否則清零。Relay 設定採 max-pairs 1..4096（預設 256）、idle timeout
10..86400s（預設 180s）、固定 max datagram 4,096B；advertise address 嚴格為可用 IPv4 literal，resolved P2P port 限 `-1`
或 `0..65535`，`-1` 必須停用
handshake。`RelayPair.close()` 現關閉 transport 並清除已學 `peer_addr`／`ports`；回歸保留有效 whitelist
pair 的實際未授權來源
datagram drop 檢查。更新 docs/03、08、README 與本章的 limits／證據界線；沒有改合法 wire
format，也沒有新增 handler。驗證：針對 P2P 三個核心測例
3/3；完整 `server.test_smoke` 在 `-W error::ResourceWarning` 下 36/36；RE regression 81/81；合併
117/117；`compileall`、TCP codec self-test、`audit_coverage.py` 與 51 個 authored `.py/.md/.json` whitespace
audit 通過。這仍是 local／loopback／fake-ENet 測試，不證 stock client、真實 NAT 或外網可達；M-15 及原有 29 個非 ✅
evidence blockers
維持不變。

同輪 UDP／timeout follow-up：`sub_C74500` 的 `.c` direct callers 定位為 ENet `IFSP2PNetClient::sub_C6FA00`（peer
capacity 1）與 `IFSP2PNetServer::sub_C6FEA0`（10）；這是 host allocation 參數，不是 P2P 房間／wire 上限。RakPeer receive
call chain 核對為 `sub_C83D50→sub_C9E4E0→sub_C82FF0`，`sub_C9E4E0` 的 `recvfrom(...,1500,...)`
僅是該接收函式 buffer，不是伺服器或協定
datagram 上限；`sub_C9E5A0/620` 是對應 `sendto` helpers。`sub_C9E310` 在 `ioctlsocket`／`bind` failure return `-1`
前未見本文 `closesocket`，保留為 client-side cleanup 疑點，不推論實際洩漏或伺服器行為。Python 端確認 UDP
bind 失敗原會留下已啟動 TCP listener；`FreeStyleServer.start()` 現以 rollback 關閉 partial listeners、STUN/relay、save
timer 與 store，並保留原始 bind exception。H-13 直設與 CLI 的 handshake／idle／六個 P2P phase timeout 現限有限
`0.1..86400s`；`p2p_result_timeout` 為
`0..86400s`（0 關閉），NaN／±Inf／越界值拒絕。另移除完全相同的重複 truncated-fragment regression
block。驗證：P2P／rollback 定向測例 3/3、完整
warnings-as-errors unittest **117/117**（36 smoke＋81 RE）、`compileall`、TCP codec
self-test、`audit_coverage.py`（61/61 config wiring、11,451 production lines）與 authored-file whitespace audit
通過。未取得 stock client／真實 NAT／外網或官方 RakNet capture，原有 29 個非 ✅ evidence blockers 不變。

RakPeer parser follow-up：`sub_C9E4E0` 將非零、非 `-1` 的 `recvfrom` byte count 傳給唯一 direct caller `sub_C82FF0`；其
`0x0A/0x0B/0x11` 長度分流、peer-hit `sub_CA1A20` 路徑與 `0x19` queued-message guard、peer-miss 下 `0x01/0x02` 五
byte、`0x1B` 5..404 byte、`0x2A` 2..401 byte 分支，已補入 [03 章](03-p2p-transport.md)。`sub_CA1A20` 的完整 internal
message semantics、IDs 的正式命名、oversize UDP/truncation 行為及 stock-client runtime
reachability 仍未證；1,500B 仍只代表
`sub_C9E4E0` 的本地接收 buffer，不當作協定／伺服器上限。

第七十一輪 follow-up（2026-12-05，ENet 重試／relay 重打洞／Unicode 名稱）：`validate_enet_settings` 同時接到
`ENetStunProtocol` constructor 與 `FreeStyleServer` 直接 `ServerConfig` 初始化驗證；保留合法 wire
format 與既有預設，拒絕錯型／非有限／越界 knobs。相同
endpoint／connectID 的 established duplicate `CONNECT` 會以原 `VERIFY_CONNECT` command body 與 sequence
重送；loopback regression 確認 ACK 可清除其 outstanding 記錄、peer table 與 half-open
counts 不增加。Relay 重打洞 regression
在第二輪阻斷雙方 punch reply、仍送出兩份合法 `32107` 零計數報告，並驗證至少有單向 relay traffic、Host pre-poke、Client
ENet connect 與後續流程可到
`32115` readiness gate；缺少 TCP `32107` 報告仍會逾時。`_load_from_store()`
改為先載入全帳號／角色，再為空帳號建立 starter；Greek CP950
大小寫碰撞 regression 證明 Python Unicode `casefold()` 可避免 SQLite ASCII-only `NOCASE` 漏判的順序碰撞，未改 DB
collation 或
starter 預設。完整 warnings-as-errors unittest **117/117**、`compileall`、TCP codec self-test、`audit_coverage.py`
通過；audit 檢查 51 個 authored `.py/.md/.json` 無行尾空白，`git diff --check` 無報告。現在共 11,536 production
lines、`test_smoke.py` 5,833 lines／36 cases、RE 81 tests。這些仍是本機 loopback／fake-ENet regression，不能證 stock
client、真實 NAT、官服政策或外網可達性；29 個非 ✅ blockers 不變。

2026-12-05 follow-up（ENet mixed-endian／Stage 4 transport path）：按 client `ntohs` evidence 將 datagram `connectID`
定為 LE u32、`peerID/flags` 與可選 `sentTime` 定為 BE u16；server helper/parser、Fake ENet 與明確 bytes
regression 一致，未把靜態分析稱為 stock-client capture。docs/03 新增 `32102` STUN、raw `0x0A` punch、`32108/32109` speed
report、5B Host pre-poke、`32114/32115` ENet connection 與成功後 `0xD1` Composer
relay 的 client/server/test 對照，並標示
fake、loopback、NAT 與外網證據限制。Stage4 另在真實 relay allocation／re-punch 後觸發 `32115=-1`，確認 pair 在 handshake
abort
時關閉且未轉入 `room.relays`；成功路徑仍驗證 pair 轉移至 room、保留至 `8107`，R12 直接驗證已配置 pair 經 `cancel()`
清理。新增 coverage guards
將路徑矩陣、資源 ownership 與 smoke evidence 綁定。warnings-as-errors 完整 suite **117/117**、`compileall`、TCP codec
self-test、coverage audit 及 51-file authored whitespace scan 通過；目前 11,548 production lines、`test_smoke.py` 5,951
lines／36 cases、RE 81 tests。結論仍限靜態 client evidence＋本機 loopback/fake peer；未取得 stock-client capture、真實
NAT 或外網 trace，29 個非 ✅ blockers 不變。

2026-12-05 Stage 4 IPv4 endpoint／direct-config follow-up 最終驗證：warnings-as-errors 完整 unittest **118/118**（36
smoke＋82 RE）、`compileall`、TCP codec self-test、`audit_coverage.py` 均通過；audit 重核 server 7 個正式模組 11,635
行、`test_smoke.py` 6,012 行／36 cases、`ServerConfig` 61/61 接線及 P2P inventory 111 IDs（81 exact、`6501` mismatch、29
no counterpart）。本輪只改 server policy／tests／docs，未變更 RE input/layout，故未重生靜態 inventory；coverage
audit 的 source-level reconciliation 通過。51 個 authored `.py/.md/.json` whitespace scan
無行尾空白；`git diff --check` exit
0，但專案目錄目前為 untracked，該命令不涵蓋這些檔案。這些結果仍是本機 loopback／靜態 client evidence，沒有
stock-client、真實 NAT 或外網驗證；29 個非 ✅ evidence blockers 維持不變。

2026-12-05 32109 sequence-mismatch fallback：`sub_83DB10` 的反編譯分支顯示序號不符時發送 4B `{0}`；Python
parser 對此回傳
`(seq, [])`，完整有效 zero-peer 報告則至少 8B。`GameStartHandshake` 現略過恰 4B 的 32109 sentinel，避免 u32 room
sequence 回繞至 0
時將空 fallback 誤判成有效 SPEED report，並等待完整回報或既有 timeout。Stage 4 smoke 內以 fake participant 直接呼叫
`handle_packet` 的
regression 驗證 seq=0 時 4B sentinel 不設定 `speed`／不完成 gate，而 8B `{seq=0,k=0}` 是不同有效格式；coverage
audit 加入 AST guard 與 parser／runtime guard／兩種 regression assertion／文件措辭 mutation
tests。最終 warnings-as-errors 完整 unittest **123/123**（38 smoke＋85 RE）、`compileall`、TCP codec
self-test、`audit_coverage.py` 通過；source metrics 為 11,901 production lines、`test_smoke.py` 6,315 行／38
cases。現有 30 個非 ✅ issue 未變。此結論只受靜態 client source、Python parser
與本機 loopback 支持，不代表 stock-client、真實 NAT 或公網測試。

2026-12-05 三次交叉複核／RE 生成鏈補驗：重新跑
`build_index → build_inventory → build_tcp_report → analyze_p2p → gen_docs_tables → tcp_codec`。索引 59,141
個函式；inventory 116 TCP dispatchers、501 S2C IDs／1,242 bindings、954 C2S send sites（414 numeric PID keys）、159 P2P
handler pairs；report 825/954 靜態長度、inventory 已知長度 805/805 相符、另解出 20 筆、0 mismatch／out-of-range，129
symbolic/non-static；舊 813 agreement 是粗鍵 Cartesian 過計數，已撤銷；P2P 仍為 111 IDs（81 exact、`6501` mismatch、29
no counterpart；49 relay/H2C verified）。第一次生成更新 `tcp_layouts.json` 與 TCP C2S/S2C
appendices 三個過時產物；再跑一次後 10/10
主要生成產物 SHA-256 穩定。重生後 warnings-as-errors 完整 suite **118/118**，`compileall`、TCP
codec、`audit_coverage.py`
通過；新增 mutation guards 對 canonical IPv4／IPv4-mapped 正規化、native IPv6 拒絕、relay
whitelist/migration，以及直接 backend type=2 和 bandwidth wire/Host-score clamp 一致性做交叉鎖定。`audit_coverage.py`
重新確認 F/M/D/H 狀態與 29 個非 ✅ ID
完全對帳，沒有發現可在現有證據下安全新增的 handler 或能結案的新項。另核實目標 exe SHA-256 為
`c3c13963c663e24457997b9e83cb1d7ccc79eb4d300f93193cd9a08341813914`；環境沒有
Wine/Wine64/Xvfb、tshark/tcpdump/dumpcap，checkout 也沒有 pcap/pcapng/cap/ETL，因此 M-15、真實 NAT、runtime
UI、官服資料等 29
項不得宣稱已解。

2026-12-05 F-23/F-28 Unicode identity／SQLite atomicity follow-up：schema v3 為 `accounts`／`characters` 增加
Python `casefold()` `name_key`、唯一索引與 connection-local SQLite `unicode_casefold()` triggers；v1 rebuild、v2
backfill 均於交易內先檢查 collision，owner spelling／slot ambiguity fail-closed，登入、CLI、GM/ACL、角色撞名與 runtime
account map 共用 casefold key。多語句 `save_account()`、`create_only` 建帳、UID／char-ID reserve、migration 與 load-time
repair
改以
`BEGIN IMMEDIATE`／commit／rollback 原子化；注入第二角色寫入失敗可證明舊帳號與角色保持完整、新帳號無殘列，雙 store 並行
reservation 不重複發 ID。新
regression 同時涵蓋 Greek CP950 大小寫、v1/v2 migration、碰撞拒絕、`passwd --create`、登入／載入／owner mapping 與 audit
mutations。驗證：warnings-as-errors 完整 unittest **121/121**（38 smoke＋83 RE）、`py_compile`、TCP codec
self-test、`audit_coverage.py` 通過；RE generation 首次重跑更新過期 TCP layouts／appendices，第二次 10/10 artifacts
SHA-256
穩定；audit source metrics 11,896 production lines、`test_smoke.py` 6,304 lines／38 cases、RE 83 tests，51 authored
files 無 trailing whitespace。未改合法 wire format／新增 handler，未改 F/M/D/H 狀態或 29 個非 ✅ external-evidence
blockers；所有結果仍限本地／loopback，未取得 stock-client、真實 NAT、外網或官方 server evidence。

2026-12-05 全量複核補遺：再次解析 08 章 F/M/D/H 表共 109 個唯一 IDs，按目前狀態仍有 **29 個非 ✅ blockers**：F `F-20`；M
`M-01/02/06/07/08/10/11/12/13/15/16/17/18/19`；D `D-09/12/13/14/15/17/18`；H
`H-03/04/09/26/27/29/30`。不重複主阻塞類別仍是 runtime/stock-client 11、未閉合 feature/domain flow 5、官方資料/server
contract 6、私服 policy/client-local default 4、結構性 client/protocol 限制 2、靜態 RE/runtime reachability
1。機械對帳仍為 C2S 414 numeric PID keys／954 send records／112 static handlers＋1 dynamic
`on_32118`／302 無 handler；302 是差集而非 302
個已證缺失功能，Table B 的 41 IDs／34
rows 是有限 log/no-op/fallback/policy 路徑。長度分析為 825/954 靜態、inventory 已知長度 805/805
一對一相符、另解出 20 筆、0 mismatch／越界、129 symbolic（舊 813 是粗鍵 Cartesian 過計數，已撤銷；54 conditional＋75
non-conditional 均有
source review）；P2P 111 IDs 為 81 exact、`6501` 1 mismatch、29 no counterpart、49 relay/H2C verified，仍不能代表
runtime 可達或官方 server contract。

本輪追到一項已修文件矛盾：H-06 曾寫 GM 名稱須大小寫完全相同，實際 `ServerConfig` 會用 Unicode `casefold()`，且 DB
`is_gm` ACL 是另一授權來源；已同步 08
章並加入 audit mutation guard，以及 Greek case-pair 的 config／DB ACL／`_is_gm()` loopback regression。更新後 smoke 為
6,304 行／38 cases，production server 為 11,896 行／7 modules。環境能力再次核實：客戶端 PE 為 i386、SHA-256
`c3c13963c663e24457997b9e83cb1d7ccc79eb4d300f93193cd9a08341813914`；沒有
Wine/Wine64/Xvfb、tshark/tcpdump/dumpcap，也沒有 pcap/pcapng/cap/ETL。故不能實測 Windows UI、真實 NAT／外網、official
builders/data 或 server-authoritative game semantics；29 項仍按 §2
保持開放，這份盤點不宣稱未知已窮盡或全專案無疑慮。最終驗證：warnings-as-errors unittest **121/121**（38 smoke＋83
RE）、`compileall`、TCP codec self-test、`audit_coverage.py`
全通過；完整 RE 生成鏈重跑兩次，10/10 主要產物 SHA-256 穩定且首輪無產物差異；51 個 authored `.py/.md/.json` whitespace
audit 無尾端空白。

2026-12-05 root-config follow-up：擴大檢查後新增 H-31。原 109 IDs／29
blockers 是前一輪只按 F/M/D/H 舊表重算的結果；加入 client updater
credential／transport 項目後，最新為 110 個唯一 IDs、30 個非 ✅。這是設定檔的靜態暴露；對 hash-pinned `FSLauncher.exe`
靜態 disassembly
已證明 `[PATCH]` credential key 的讀取 callsites，但不證明 runtime updater branch、遠端傳輸、credential
有效性或服務狀態。未做網路探測，亦不擅改原始 client 設定。其餘分類、協定盤點和原 29 項證據門檻不因此結案。

2026-12-05 C2S 長度 cross-check 補遺：舊 813 agreement 為重複粗鍵 `(function, PID, len_raw)`
多對多 join 的錯誤計數（多 8），不是
inventory agreement 數。精確 send-site
identity 一對一覆核後為 954/954 配對、舊 inventory 靜態長度 805/805 相符、另解出 20 筆、合計 825
靜態／129
symbolic、0 矛盾或退回未解；新增靜態 PID 分布是 1003×9、1023×9、5033×1、7072×1。三個比較器 regression、文件／附錄摘要、
coverage
guard
均已更新；完整生成鏈 10/10 hash 穩定，warnings-as-errors suite **126/126**（38 smoke＋88 RE）、compileall、TCP codec 與
coverage
audit 通過。此修正僅校正靜態長度對帳，不提供 runtime 或 server-contract 證據；逐封包證據矩陣尚未建立，TypeScript
7.1／Bun 1.4.5／SQLite server 實作尚未開始。

2026-12-05 文件邊界補正：修正 D-09 對 `fs_server.py -v`／`UNHANDLED` 日誌的過時 hex 描述，明確限定為 PID、長度及 stage
metadata；現有
dispatch AST payload-taint guard 加上 D-09 文件 mutation regression。Chapter 04 將 `10021` C→S sender 與 `10022` S→C
reader 限定為 client 靜態路徑線索，並用 coverage/mutation guard 防止寫成 server 回覆契約。未改 server handler、wire
format、客戶端資料或 RE inventories。驗證：warnings-as-errors suite **127/127**（38 smoke＋89 RE）、`audit_coverage.py`
通過；真實 Windows/Wine 渲染與計時器仍待 M-15，`10021/10022` server semantics 仍未證。

2026-12-05 storage／parser audit closeout：已修正角色存檔 JSON 載入的 fail-open/lossy path。六個 inventory／skill／stats
JSON
欄位 malformed／non-array、unknown item/skill、legacy item 被 asset filter 靜默丟棄、invalid equipped slot 或 stats 超出
14/22 項時，`AccountStore.load_all()` 現 fail closed；39th smoke case 覆蓋六欄 malformed
JSON、語義無效陣列及錯誤後保留原始 DB
值，audit guard/mutation regression 鎖定 loader 與 stats 上限。RE parser 的兩個 `pass`
候選也已逐支判定：`analyze_tcp.py` 分支保留
pointer-derived read width；`cparse.py` 對缺 pointee scale 的 pointer-minus-integer 只保留 unknown，不猜長度；測試確認
pointer-pointer span 可解析而前者仍 `None`。`tcp_codec.py` 另有的 `pass` 僅為預期 replay `ValueError` 的 test
handler，非空函式／未完成 handler。本次只分類這些候選，不宣稱未知已窮盡。

數字核對：README 中 29 個非 ✅ 是 H-31 納入前、日期化的歷史快照；本章 H-31 follow-up 已明確將 109 IDs／29
blockers 對帳至 110 IDs／30 blockers，現行 08／09／README 均為 30。H-31 日期維持 2026-12-05，`audit_coverage.py`
與 mutation test 固定此日期（改成非當前日期會失敗）。當前
7 個 production server modules 共 11,958 行、`storage.py` 1,458 行、`test_smoke.py` 6,393 行／39 cases，RE 89
tests／合計 128。完整 warnings-as-errors suite **128/128**、`compileall`、TCP codec self-test、`audit_coverage.py`
均通過；RE 生成鏈刷新 `tcp_layouts.json` 及兩份 TCP appendices 後，重跑 11 個主要 artifacts 的 SHA-256 穩定。未新增
blocker/handler、未改合法 wire format；M-15 等外部證據缺口仍照原門檻保留。
2026-12-05 F-28 本地存檔可靠性補遺：新一輪 source cross-check 發現 dirty flush 失敗時清除了待存 key、`touch_auth=True`
immediate
save 失敗會在普通 retry 中被降級為不更新 ACL 欄位、週期舊 snapshot 與新即時存檔可能倒序提交，以及 shutdown 可能在
`to_thread` 寫入仍執行時關閉 SQLite。已修正為
async write-lock 序列化、失敗恢復 dirty/auth retry mode、在 connection close 前 drain worker，並加入
failure-injection／ordering／cancellation／shutdown regressions。另將 server README 中兩個過期 source
line-count 修正並以
coverage mutation guard 鎖定模組表。這不新增 F/M/D/H blocker、也不改 30 項外部/runtime
evidence 清冊；stock-client、官服資料與 runtime
語義限制不變。最終驗證：warnings-as-errors 全套 **131/131**（41 smoke＋90 RE），`compileall`、TCP codec
self-test、`audit_coverage.py` 與 authored-whitespace
scan 通過；完整 RE 生成鏈兩次執行後，11 個主要 JSON／附錄產物 SHA-256 **11/11
穩定**。目前 7 個正式 server modules 為 12,050 行，`test_smoke.py` 6,726 行／41 cases；30 個非 ✅ F/M/D/H blockers
未變。這些本地／loopback結果不等同 stock-client、外網、runtime reachability 或官方資料驗證。

2026-12-05 F-39 relay accounting／`pass` candidate follow-up：同步 `sendto()` 失敗現在計 `dropped`，不計
`forwarded`、不刷新
idle activity；loopback success/failure injection 分別驗證 forwarded/drop/activity，`audit_coverage.py` AST guard
與 mutation regressions、docs/03、server README、F-39 row 同步。這只校正本地 transport 接受指標，不證遠端 UDP
delivery，未改 wire behavior／F/M/D/H 狀態。另遞迴盤點 `server/`、`tools/re/` 共 32 個 Python 檔的 AST `pass`
共 11 個；逐一檢視後分屬 worker cancellation cleanup、disconnect/close error handling、ENet/relay task
cancellation、best-effort WAL checkpoint、client cleanup、平台不支援時跳過 spoof probe 及預期 replay-error
test，未發現空 handler／stub。`audit_coverage.py` 的
recursive unfinished-code scan 亦通過；這是有界 source-shape review，不代表未知已窮盡。完整
index→inventory→TCP/P2P→appendix＋packet-matrix 生成鏈兩次重跑，11 個主要輸出 SHA-256
11/11 穩定；warnings-as-errors 全套
**131/131**、`compileall`、TCP codec 與 coverage audit 通過。F/M/D/H 清冊機械對帳仍為 110
IDs／30 個非 ✅，無新增結案或 blocker。

2026-12-05 repository source census follow-up：全工作樹遞迴 `find` 確認 32 個 Python 檔全部位於 `server/` 或
`tools/re/`，沒有
audit 目前漏掃的其他 Python 子樹。另從 `FreeStyleU_DEVM.exe.c`、`tcp_layouts.json`、`inventory.json` 與 reader
bodies 再核對
M-16 剩餘 sender：`8053=0B`、`8502=0B`、`8506=4B`、`8508=27B`；同層 `8054/8503/8507/8509` 是 client-side
reader/outcome 候選，不能證明 server reply pairing 或 payload contract，故不新增 handler。與 08 章 Table
A 一致。這擴大了已檢查的
source census，但仍不是所有規格未知已窮盡的證明。

2026-12-05 D-18③ relay identity follow-up：再交叉讀取
`GameStartHandshake._allowed_ips`、`_RelaySideProtocol.datagram_received()`、docs/03 與 F-39 regressions
後確認，relay ingress 只將來源 IPv4 canonicalize 後與帳號 IP allowlist 比對；已學 endpoint 可接受同一 canonical
IPv4 的來源 port
變更，沒有帳號／session token。新增的 in-process regression 以兩個帳號共用同一 public IPv4、再輸入另一來源 UDP
port，確認 endpoint
會被改寫並轉送；這只證明現有程式路徑，不證真實 NAT 下的可利用性或 stock-client 行為。能向該 pair-specific relay
socket 發包的同公網 IP 來源無法由 relay
分辨屬於哪個帳號，可能先學習或遷移預期 peer 的 endpoint；現有 client wire 沒有可供 per-player relay
authentication 的 token。F-39 的非白名單
IP 丟棄、pair
cleanup、大小／速率／資源界限仍有效，但不提供 same-IP 身份證明，因此將此限制列為既有 D-18③，而非新增或結案 ID；F/M/D/H
仍為 110
IDs／30 個非
✅。安全解法需 client/protocol identity 或其他可信 per-connection proof；不依 `32103`
port 或 PID 鄰近猜出 binding，也不在沒有真實
NAT／client capture 時改成可能破壞 relay 的 source-port pinning。

2026-12-05 前輪（F-28 storage follow-up）最終驗證：完整 RE 生成鏈（index→inventory→TCP report→P2P
report→appendices→packet matrix→codec）重跑兩次，生成前與第一次產物 SHA-256
11/11 相同，第一次與第二次亦 11/11 穩定；`gen_packet_audit_matrix.py --check`
通過。warnings-as-errors unittest **131/131**（server smoke 41/41＋RE 90/90）、`compileall`、`py_compile`、TCP codec
self-test、`audit_coverage.py` 全通過；audit 對帳 7 個 production server modules／12,050 行、`test_smoke.py`
6,736 行／41 cases、`ServerConfig` 61/61、110 個 F/M/D/H IDs／30 個非 ✅，32 個 Python 檔常見 stub
scan 無命中，54 個 authored `.py/.md/.json` 檔無行尾空格／tab。額外檢查 16 個 Markdown 檔的 98 個 path-like local
targets 均存在。這是前輪歷史基線，不含以下 TCP/auth 變更。

2026-12-05 F-42 TCP/auth resource-hardening：全 TCP listeners 共用 active-session cap（預設 1,024、範圍
1..65,536），per-listener backlog 預設 100（1..65,535，OS 可能裁切），StreamReader watermark 16
KiB；新鮮登入／密碼綁定以 canonical source IP 限流（60/min、burst 64、最多 4,096 LRU
entries；錯誤密碼也消耗 token，IPv4-mapped address 共桶，設定 0 可關閉），PBKDF2 hash／verify 與 GM `/passwd`
共用最多 4 個 worker slots（1..32），同帳號綁定／改密碼序列化；取消 waiter 不會在底層 KDF thread 完成前釋放
slot，shutdown 會關閉 pre-auth sockets。C2S payload default 16 KiB 是本地 reader guard；CLI 對低值沿用 1 KiB floor，超過
65,535 拒絕，direct `ServerConfig` 接受 0..65,535。65,535 只依 encrypted frame u16 length-field 的 representational
ceiling，並非 stock-client/server 接受上限或官方容量／wire limit；回歸包含 65,535-byte codec encode/decode round-trip 與
65,536-byte 拒絕。所有數值均為可調本地政策；不宣稱抵禦 SYN／分散式 flood，需部署者壓測並配合 OS／upstream 防護。
這些結果限本機／loopback／codec
表示界線，不等同官服、stock-client、外網或官方 payload acceptance evidence。 最終驗證：warnings-as-errors unittest
**137/137**（server smoke 43/43＋RE 94/94）、`compileall`、TCP codec self-test、`audit_coverage.py` 與 54-file authored
whitespace scan 通過；目前 7 個 production server modules 12,323 行、`test_smoke.py` 6,931 行／43 cases、`ServerConfig`
66/66；F/M/D/H 共 111 IDs、30 個非 ✅ blockers 維持不變。

2026-12-05 F-42 後續總盤點驗證：檢查範圍擴為整個 repository 的 Python
sources（排除 Git/cache/build/virtualenv），加入範圍外新檔偵測
regression；現存 32 檔未發現常見 unfinished marker/stub。完整 RE 生成鏈重跑後 11/11 index/layout/appendix/matrix
artifact hashes 穩定，all-ID matrix freshness check 通過；warnings-as-errors suite **137/137**（43 smoke＋94
RE）、`compileall`、TCP codec 與 coverage audit 全綠。F/M/D/H 仍 111 IDs／30 非 ✅，Table A/B、C2S/P2P inventory 與 129
symbolic sender review 未改；沒有新 runtime／wire
handler 或 blocker 結案。此為本地 source／loopback／靜態生成驗證，不能替代 M-15 stock-client
capture、官方 contract/data、真實 NAT、runtime identity 或 H-31 owner evidence；16 KiB 是本地 payload
policy，65,535 是 u16 表示界線，均不宣稱官方接受上限。

2026-12-05 H-11 signed-i32 BP/SP closeout：`ServerConfig` 初始餘額、角色與 legacy empty-account DB 欄位、6011/6039/6077
封包 builder 均限制 `0..MAX_CURRENCY_I32`；超界持久化值載入 fail-closed 且不覆寫原值，超界寫入拒絕；settlement BP
reward 與售物 refund
在上限飽和。覆蓋測試列於 08 章 H-11；全套 warnings-as-errors **137/137**（43 smoke＋94 RE）、`compileall`、TCP
codec、coverage audit 與 54-file whitespace check 通過。current source metrics 7 個 production modules
12,520 行、`test_smoke.py` 7,091 行／43 cases；`ServerConfig` 66/66，F/M/D/H blockers 維持 30。合法 wire
layout 未改，官服價格／餘額政策與實機證據缺口仍照原範圍保留。

2026-12-05 本輪清冊／生成產物 freshness 複核：將最新 15001 regression snapshot 的 README 日期與權威本地日期對齊，並以
`audit_coverage.py`／mutation
regression 鎖定本地驗證數字與證據邊界。第二次重跑完整 index→inventory→TCP/P2P→appendix→matrix→codec
生成鏈時，11/11 artifacts SHA-256 穩定；但本輪首次全鏈生成的 hash 對照發現 `tcp_layouts.json` 與 TCP
C2S/S2C 附錄被更新，其餘 8 個 artifacts
未變。更新後的 analyzer regression、coverage audit、matrix `--check` 與全套測試通過。這個工作樹沒有該批 untracked
產物的版本庫前快照，因此無法可靠還原首次更新的逐欄位／逐位元舊→新差異；本輪只確認目前 generator
輸出可重現且與現有靜態檢查一致，不把它描述成已證明歷史 artifact
的每項內容差異。warnings-as-errors suite 為 **139/139**（43 smoke＋96 RE），`compileall`、TCP codec
self-test、`audit_coverage.py` 及 packet-matrix `--check` 通過。F/M/D/H 的 30 個非 ✅
ID、狀態與證據門檻不變。沒有新增 server handler、協定語義或 wire behavior；缺少 capture、官方資料、runtime
reachability、身份／owner 證據的項目仍維持 blocker，未以本地測試宣稱結案。

2026-12-05 Lua provenance freshness：新增 [11 章](11-lua-build-lineage.md) 對照 71 個 Lua source、32 個 `.lub` 的
embedded debug source names、Lua 5.0 header、逐檔 SHA-256，以及 115 個 TODO/FIXME/XXX markers 的
14-file／scenario-lifecycle inventory。Scenario TODO 多數是擴充提示或 callback 標籤；若干 Explain/StepChange hooks
為空，但是否必須有動作仍待實機／caller 證據，故不新增缺失 issue。工具版本與 build script 證據矛盾，未執行 compiler、未改
`.lua/.lub`、未宣稱內容等價。warnings-as-errors suite **143/143**（43 smoke＋100
RE）、`compileall`、`audit_coverage.py`、TCP codec、packet-matrix `--check` 與 Lua lineage `--check` 通過；H-31
的歷史日期仍是 `2026-12-05`。

2026-12-05 本次全專案續作交叉複核：重新產生 index→inventory→TCP/P2P layouts→Appendix A/B/C→全 PID matrix→Lua
lineage；59,141
個函式、116 個 TCP dispatcher、501 個 S2C PID／1,242 bindings、954 個 C2S send sites（414 numeric keys）、825/954
靜態長度（inventory 已知 805/805 相符、另解 20、0 mismatch／越界、129 symbolic）及 P2P 111 IDs（81 exact、`6501`
mismatch、29 no counterpart、49 relay/H2C
verified）與清冊一致。對 12 個明列生成檔案做兩次 hash 對照，均與重跑前相同且重跑間穩定；只證明現有 generator 可重現，
不代表
runtime 或官方契約。Lua lineage `--check`／audit 的 71 `.lua`、32 `.lub` hashes/header/debug-name/TODO inventory
全通過；未執行 Lua compiler、未重編或覆寫 `.lub`。本輪發現 docs/09 本地驗證列及 mutation
guard 仍停在 139/139，與現行 143/143（43 smoke＋100 RE）不符，已同步修正清冊、`audit_coverage.py`
與測試 fixture；四個 open-register/mutation tests 與完整 coverage audit 通過。另掃描 17 份
Markdown 的 207 個 inline links 與 115 個 fragment links，未見失效本地目標；57 個 authored `.py/.md/.json`
無行尾空白。F/M/D/H 仍是
111 IDs、30 個非 ✅（F 1、M 14、D 7、H
8），證據門檻未變；本地證據未支持新增推測性 handler 或 wire 行為。環境仍無 Lua/Wine、Windows client
或封包捕獲工具／trace，因此 stock-client、真實 NAT、外部官方資料及 runtime
reachability 缺口維持開放。Freshness 日期依本執行環境日期記為
`2026-12-05`；H-31 regression guard 的固定歷史日期亦維持 `2026-12-05`。

2026-12-05 PID `6038` parser-boundary follow-up：對照 `tools/re/tcp_layouts.json` 的 27 個 sender templates 與
`test_analyze_tcp.py` 的 subtype/caller branch regression，確認可由目前靜態來源支持的 subtype-size pairs 為
`0:17B`、`1:21/25B`、`5:21B`、`8:17B`、`10:17/21/25B`；其中 subtype 8 是 case-8
fallback，不能當成未知型別。`parse_6038_query`
現 fail-closed 拒絕短 payload、錯 subtype/length 配對與未知 subtype；`on_6038` 捕捉 parser rejection、只記 payload
length/subtype metadata 後不回覆，因此不會把空封包當 `sub=0/name=""` 觸發錯誤查詢。合法矩陣、invalid cases 與 loopback
no-reply
均有回歸；未新增非零 subtype server data/reply semantics，M-06/M-15 及原 30 個 open IDs 不變。驗證：focused room/channel
regression 1/1、warnings-as-errors 完整 unittest **143/143**（43 smoke＋100 RE）、`compileall`、TCP codec
self-test、`audit_coverage.py`、packet-matrix `--check`、Lua lineage `--check` 均通過；Appendix A/B/C generator
重跑後三份 SHA-256 穩定。這些證明 parser/local loopback 與靜態清冊一致，不能替代 stock-client runtime、官方 reply
contract 或未結案證據。

2026-12-05 synthetic starter-profile import follow-up：新增 `server/examples/starter_guard.json` 作為**合成範例**，嚴格
JSON loader 拒絕 duplicate/unknown fields，並以本地 `.pak` catalog 驗證 item ID／角色型別與 channel、skill
存在／等級／先修、learned/equipped 關係及槽位界限。`server.storage seed-character <account> <name> [--profile PATH]`
只匯入既有帳號、遵守角色上限與全域角色名稱鍵；新 char/item ID、slot、owned inventory 與 character row 於
`BEGIN IMMEDIATE` 交易中寫入，填補
legacy slot gap 時保留既有 selected character。操作前必須停止 server 並備份 DB；標準 loader 預檢可能重鑄 legacy
owned-item UID。新增
smoke 覆蓋成功／撞名／滿槽、重複 JSON key／不相容型別、技能／裝備持久化、slot-gap selection，以及本地 Lobby
`6011/6114/6116`
同步；不宣稱官方存檔、購買紀錄、官服政策或 Windows
stock-client 相容。完整 index→inventory→TCP/P2P→Appendix→packet-matrix→Lua
lineage→codec 生成鏈重跑後，12/12 產物 SHA-256 穩定。warnings-as-errors suite **144/144**（44 smoke＋100
RE）、`compileall`、TCP codec、`audit_coverage.py`、packet-matrix 與 Lua lineage freshness checks 通過；7 個
production modules 13,003 行、`storage.py` 1,857 行、`test_smoke.py` 7,407 行／44 cases，`ServerConfig`
66/66。未新增封包
handler／wire behavior，F/M/D/H 仍為 111 IDs／30 個非 ✅
blocker；上述均限於本地程式／loopback 與靜態 client-asset 證據。

2026-12-05 全專案清冊／生成鏈收尾複核：修正本章現行摘要由 11/11 改為 12/12，`audit_coverage.py` 與 mutation
regression 現會拒絕回退成過期產物數。完整
index→inventory→TCP/P2P→Appendix→matrix→Lua
lineage→codec 鏈重跑兩次，12 個明列產物的 SHA-256 均與本輪生成前內容相同，兩次生成間亦穩定。最新
warnings-as-errors unittest **144/144**（44 smoke＋100 RE）；`compileall`、TCP codec、packet-matrix `--check`、Lua
lineage `--check`、coverage audit 全通過。Coverage audit 遞迴檢查 34 個 repository Python files，常見
TODO/FIXME/XXX、空函式／pass-only loop、`NotImplementedError` 與 literal-false branch 均為零；58 個 authored
`.py/.md/.json` 檔無尾端空白／tab。F/M/D/H 仍為 42/19/19/31 rows、111
IDs／30 個非 ✅；302 個缺 handler 仍僅為 send-site/handler
集合差，本輪未把任何 PID 鄰接或 client-only reader 升格為 server contract。在本輪可用的 source/test/config/RE evidence
範圍內，沒有新增可安全推導的協定語義、handler 或 wire behavior；stock-client/runtime、官方資料、每連線身份及 updater
owner
等證據門檻仍未解除。這是有界交叉盤點，**不證明所有未知已窮盡或全專案無疑慮**。

2026-12-05 client metadata-only asset inventory integration：更新生成器的 scope/payload-boundary wording 與 XML/BML
exception renderer（包含 parse diagnostic 欄），補齊 `.ev2`／loose PE signature 與 inventory freshness
regressions；清冊只記檔案／archive metadata 和 bounded signature diagnostics，不提取或輸出 payload
bytes／設定內容。`docs/README.md` 已導覽附錄 D；`tools/re/README.md` 提供 build、`--check`、聚合測試與 audit
步驟。`audit_coverage.py` 對 navigation 與 JSON/Markdown exact freshness 的 guard 已由
missing-navigation、fresh-output 與 mutated-output regression 鎖定。完整 warnings-as-errors suite **157/157**（44
smoke＋113 RE，含 13 個清冊測試）、`compileall`、`py_compile`、TCP codec、packet-matrix `--check`、Lua lineage
`--check`、`asset_inventory.py --check`、coverage audit 與 authored whitespace checks 通過。生成快照為 2,748 個
client-origin files、811 個 PGFN v2 archives、46,369 entries、1,156 duplicate-path groups、8 個 XML/BML syntax-probe
exceptions。清冊仍只涵蓋 scanner 範圍／此 checkout，不代表歷史或官方完整資產全集、client reader/runtime 行為、PAK mount
precedence 或 duplicate winner；未抽出 binary payload，亦不將 format heuristics 當成損壞判定。

2026-12-05 全量未知／疑慮／硬編碼／未實作總盤點交叉複核：再對 `docs/08` 的 F/M/D/H issue rows、`docs/09` open
register、`audit_coverage.py` 重算結果與目前 server/RE regression scope。總數為 **112 IDs**（F 43、M 19、D 19、H
31），其中 **82 ✅、30 未結案**；逐分類為 F 42 ✅／1 🔶、M 5 ✅／11 🔶／3 ⚠️、D 12 ✅／1 🔶／6 🔍、H 23 ✅／5 🔶／1
⚠️／2 🔍。同日較早記錄的 **111 IDs／81 ✅／30
未結案**是 F-43 row 納入前的歷史快照，不是本段現行總數。未結案 ID 集合為 F `{F-20}`；M
`{M-01,M-02,M-06,M-07,M-08,M-10,M-11,M-12,M-13,M-15,M-16,M-17,M-18,M-19}`；D `{D-09,D-12,D-13,D-14,D-15,D-17,D-18}`；H
`{H-03,H-04,H-09,H-26,H-27,H-29,H-30,H-31}`，總數 1+14+7+8=30，與 open register 完全一致。

實作範圍特別區分：**302** 是目前靜態 C2S 數字 PID send-site 與 server handler 的集合差（Table
A 分為 56 主流程／246 周邊），不是 302
個都必須回覆或已證可達的 bug；另有 **41 個 unique handler IDs** 已明列為記錄、no-op、固定政策或降級路徑（Table
B），也不等於 41
個都應改成功回覆。真正仍明列未實作／部分實作的子域包括 M-10 社交資料與交易、M-11 送禮／ActionSlot 等交易、M-12
非一般比賽模式、M-13 排行／信箱／任務／HackShield、M-16
4
個特殊／PCBang 創角 sender、M-18 角色管理殘餘流程、M-19
42 個尚未逐項確定必要性的主流程候選；其 request/reply、權限、資料來源或 runtime reachability
證據不足時不新增猜測性 handler。F-20／M-08／H-09 的活動詳情資料、M-02／M-17／D-15 的官方 Result
`7052`、M-01 的 RakNet 選項與真實 P2P 路徑亦未完成。

其餘未結案主要受證據或架構界線阻塞：M-15 與 D-09/12/13/14/15 需要 Windows/Wine stock-client 操作／封包與 UI
capture；D-17 是 Host
自報結果的結構性信任限制，需 server-authoritative simulation 或可驗證協定；D-18 的明文房間密碼、0B `6385`
身份缺失及 IP-only relay 身份限制不能由
server 從現有 wire 還原；H-03/H-04/H-27/H-30 是尚待官方資料驗證的 starter、ID 回收、map
pool、價格政策；H-26 是 server 無法觀察的
client-local flags；H-29 尚有 runtime vtable/indirect edges 與 `6382` count source/bound；H-31 的 updater
runtime、服務所有權與 credential 狀態須由服務所有者／隔離實機確認。這些不能以 Python loopback、client-only
reader、PID 鄰近、PAK
資產存在或私服自洽設定冒充外部證據。

本次實際重跑以 `-W error::ResourceWarning` 將 ResourceWarning 視為錯誤的 unittest **159/159**（44 smoke＋115
RE），`py_compile`／`compileall`、TCP codec、packet-matrix `--check`、Lua lineage `--check`、asset inventory `--check`
及 `audit_coverage.py` 均通過；audit 掃描 36 個 repository Python files，未命中 TODO/FIXME/XXX、空函式／pass-only
loop、`NotImplementedError` 或 literal-false branch，`ServerConfig` 66/66 接線，62 個 authored `.py/.md/.json`
whitespace scan 通過。新增的 mutation regression 鎖定本段總數、逐分類狀態、open-ID 集合／算式、Lua marker
範圍及不宣稱完整的證據邊界。這只說明已登錄範圍與本地回歸／靜態檢查一致，
**不能宣稱未知已窮盡、功能完整、零風險或無疑慮**；目前可確認的 30 個 open IDs
仍需依各列證據門檻結案，未作無證據的 wire／官方政策改動。

2026-12-05 malformed-request／coverage follow-up：補強 `audit_coverage.py`，讓 generated C2S
lengths、`6032/6040/8750/8080/8082` handler guards、malformed loopback tests 與 F-20/M-08/M-19 notes 互相對帳，並以
mutation regressions 驗證缺 guard／測試／文件會 fail；D-18 另鎖定非空 `6385` 在 prune/pop redirect 前拒絕。H-27
malformed `6040` mutation 已改為移除測試中的所有變數引用，避免只改 loop variable 形成無效 mutation。warnings-as-errors
full suite **160/160**（44 smoke＋116 RE）、coverage audit tests **37/37**、完整 `audit_coverage.py` 與 `compileall`
通過。README／08／09 當時同步為
13,037 production lines、7,459 smoke lines 與 160 tests。F/M/D/H 仍為 111 IDs／30 非 ✅
blockers；本次未結案外部 evidence issue，也未把 loopback/static 結果宣稱為官方或 stock-client 證據。

2026-12-05 PID 8740 malformed-shape follow-up：`tcp_layouts.json` 的目標版本 client sender 明確為 0B；`on_8740` 現對非空
payload 記 warning 後忽略、不回覆且不改狀態，合法 0B ping 維持 no-op。Loopback 以 `AccountSession`
snapshot 與連線狀態比對兩個 request
前後狀態，並確認非空 payload 確實記 warning、兩種 payload 均無回覆，後續 `6008→6007`
頻道流程仍成功；`audit_coverage.py`／mutation regression 鎖定非 mutating log-only handler、warning/no-reply/state
assertions 及 docs/06、Table B、server README、本紀錄的一致性。此為依靜態 client sender 收斂的本地 malformed-request
policy，不宣稱官服 server 要求或 runtime capture；Table B
仍為 41 IDs／34 rows，F/M/D/H 仍為 111 IDs／30 個非 ✅。該輪 warnings-as-errors suite **160/160**（44 smoke＋116
RE）、coverage audit tests **37/37**、`audit_coverage.py`、`compileall`、`asset_inventory.py --check`、packet-matrix
`--check`、Lua lineage `--check` 與 TCP codec self-test 通過；該輪 source metrics 為 13,040 production lines／7,486
smoke lines。
2026-12-05 PID 6006/6016 malformed-shape follow-up：`tcp_layouts.json` 記錄兩個 target-version unconditional 4B-zero
senders；本地 `on_6006`／`on_6016` 現僅允許精確 4B zero，短 payload 與非零值記 warning 後忽略，`6006` 不回覆、malformed
`6016` 不觸發 `6017`。Loopback 涵蓋短長度、非零與合法 0 值，並保留正常 roster response；audit/mutation
regression 對帳 sender layout、guard、smoke 與文件。這只定義本地 parser 邊界，不宣稱官服 request
contract 或 stock-client runtime；`6006/6016`
的官服接受／回覆語義仍未知，未新增 handler 或推定外部行為。

2026-12-05 PID 6006/6016 malformed-shape follow-up：依目標版本兩個 unconditional 4B-zero sender records，將本地 parser
收斂到精確 4B zero；短／非零 request 記 warning 並忽略，6006 不回覆，malformed 6016 不推 `6017`，合法 roster
response 不變。Loopback 驗證
malformed/valid inputs、no-reply、warning、6006 state stability；layout／AST／smoke／docs mutation guards
對帳本地行為。這僅是 target-client 靜態 sender 對本地 malformed-input
policy 的支援，不證官服接受／回覆語義或 stock-client runtime；6006/6016 外部 contract 仍未知，F/M/D/H 仍 111
IDs／30 個非 ✅。最終 warnings-as-errors full suite **161/161**（44 smoke＋117 RE），audit tests
**38/38**、`audit_coverage.py`、`compileall`、`asset_inventory.py --check`、packet-matrix／Lua-lineage checks 與
TCP codec self-test 通過；source metrics 為 **13,048 production lines／7,513 smoke lines**。

2026-12-05 H-29 callback-library follow-up：針對 checkout 中的 `HackShield/ehsvc.dll` （SHA-256
`62fb8367873bafdc45e7602e4e60ea641d66b31015e2c30cea50e242aec42ec9`）作 read-only PE／objdump 靜態檢查，沒有載入／執行
DLL，也沒有網路探測。該 PE ordinal base 為 10；ordinal 10 export 在 RVA `0x3140`，operation 13 dispatch 位於 RVA
`0x32EE`
並呼叫 RVA `0x4270`。objdump 中該 routine RVA `0x42A1` 取第三 stack argument（`[ebp+0x10]`）作 output pointer，RVA
`0x42A9` 起對它清 `0x25A`（602B）；RVA `0x42F7` 以 `rep movsd` 從第一 argument 複製 `0x96` DWORD（600B），成功路徑 RVA
`0x46DE..0x46E7` 再對同一 output pointer 複製 `0x96` DWORD＋1 WORD（602B）。Client `sub_C6C387` 將 `[a1,a2,a3]` 按序放入
operation 13 callback 結構，兩個 6382 sender 分別以 `&v5`／`&v22` 作第三參數；兩個 output local 均為 400B，後接的 u16
`v6`／`v23` 都在
offset 400，且被後續 `2+count` writer 使用。若將這份 DLL 的 602B extent 條件式套到這些 source pointers，會超出 400B
local 202B，先 2B
落在 u16 local、另 200B 延伸到後續 stack slots。這是條件式靜態 extent comparison／範圍算術，不是已證實的實際 stack
overwrite／memory corruption，也不證 DLL 在目標 client 被載入或由該 callback 呼叫；不代表 callback
ABI 已配對、count 欄位意義／上界或封包 contract。CodeView PDB
字串含
`HackShield-bypass-master\Release\ehsvc.pdb`；來源／版本／是否配對目標 client 均未驗證，因此不得視為官方／stock-client
binary 或
runtime evidence，亦不能據此解除 H-29。新增 source regression 鎖定兩個 sender 將 400B output local 作為 operation
13 第三參數及其
offset-400 u16 local；coverage audit 對帳本地 DLL
hash、202B 條件式 extent 算術與「不證明實際覆寫」／provenance／count-bound caveat。Server handler、wire
behavior 及 H-29 分類不變。本輪實際重跑 warnings-as-errors 完整 unittest **162/162**（44 smoke＋118 RE），coverage
audit 測試
**39/39**、`audit_coverage.py`、`compileall`、`asset_inventory.py --check`、packet-matrix／Lua-lineage `--check`
與 TCP codec self-test 均通過。

2026-12-05 F/M/D/H Markdown-status reconciliation／client-runtime API string-scan follow-up：以
`audit_coverage.py` 的 escaped-pipe-aware `markdown_cells()` 解析表格，F/M/D/H issue register 為 111 IDs、81 ✅、30
未結案，分類分布及 open IDs 與本章第 1／2 節完全相符；F-27、F-29、D-05 表格列含 escaped `\|`；不能用一般 `.split('|')`
解析 Markdown cells，新增
regression 驗證 escaped pipe 留在同一 cell。對 decompiled `FreeStyleU_DEVM.exe.c` 掃描得到 193 個 distinct
`The method … is not implemented` 字串，集中在多個 API class names；其 owner、VM registration／dispatch、是否由 packaged
script/UI 呼叫及 runtime 可見效果仍未證，故另列為不併入 F/M/D/H 的靜態範圍觀察，沒有推定 193 個功能缺陷或補造 API 行為。
另以
`gen_lua_build_map.py` 既有
CP949 reader 逐檔重掃 71 個 `.lua`／32 個 `.lub`，確認 115 個 TODO/FIXME/XXX marker occurrences（115 行、14 檔、9 類、0
未分類），`gen_lua_build_map.py --check` 與 docs/11 一致；這只是註記盤點，不證明 Lua hook 缺陷、runtime reachability 或
source/bytecode equivalence。`markdown-it` 15.0.3（GFM tables／strikethrough／autolinks）＋`github-slugger` 2.0.0
解析 18 份 `.md`：221 個 link/image/autolink destinations（皆為 local；116 個 fragments，其中 115 個 source line
anchors、1
個 Markdown heading fragment），0 個失效 path/fragment；3 處把技術 code span 誤解析為 link 的 delimiter
已修正。warnings-as-errors 完整 suite **164/164**（44 smoke＋120 RE，audit tests 41/41）、完整
`audit_coverage.py`、compileall／py_compile、asset inventory、packet matrix、Lua lineage freshness 與 TCP codec
checks 通過；F/M/D/H 狀態與 H-29 判斷未改。此 scan 不替代原始 bundled API provenance、Windows
stock-client／runtime 或官方
contract 證據；環境仍無 Windows/Wine、capture tools／traces，沒有改 server wire
behavior，亦不宣稱全 repository 的未知已窮盡。

2026-12-05 PID `6200/7012` parser-boundary follow-up：交叉核對 `tcp_layouts.json` 與反編譯 sender
records，當前目標版本可見的
`6200` request payload 為 0B、`7012` 為 4B；本地 handler 現在先檢查長度，錯誤長度 warning/drop，不計入
`finish_votes`，以免 malformed
frame 觸發回房投票。Loopback 在有效 match 中覆蓋短／長錯誤長度，確認無回包、無 vote、`result_timer`
未啟動且比賽仍進行；原 0B／4B vote flow
仍由同一整合測試覆蓋。這是根據目標 client 靜態 sender shape 訂定的本地 malformed-length policy，不證明 sender 的 runtime
reachability、stock-client 行為或官方 server acceptance
contract；M-01/M-15 及其他外部證據 blockers 維持原狀，未新增 issue、未改合法
wire behavior。最終 warnings-as-errors unittest **164/164**（44 smoke＋120 RE；audit tests
41/41），`audit_coverage.py`、asset inventory／packet-matrix／Lua lineage freshness、TCP
codec、`compileall`、`py_compile` 與 authored-whitespace audit 均通過；F/M/D/H 仍 111 IDs／30 個非 ✅。另有 `8263`
target-client static sender 為 13B；loopback 現覆蓋 12/14B malformed input，確認本地 server 會 warning 但仍回 0B `8264`
且不改 match state。這只記錄本地 placeholder 行為，不證明官服接受規則或 stock-client malformed
path；外部語義仍未分類。這些本地 checks 不替代
Windows/Wine、capture、stock-client runtime 或官方 contract 證據。

2026-12-05 ItemShop／BML selector join follow-up：新增 [12 章](12-item-archive-selector-audit.md) 與 read-only
`tools/re/item_archive_join.py`，由 `asset_inventory.json` 完整清單掃描全部 212 個 item archives（逐檔核 archive
hash／entry count），並以 7 個 focused tests 對帳 itemshop／numeric BML、`sub_9A9850` exact／末位改 1／direct
`item2`/`icon2` branches
及 local catalog duplicate behavior。結果：6,414 rows／6,413 unique ItemCodes；9,479 numeric BML occurrences／9,377
IDs；unique exact-code intersection 4,639。PakNum row join 為 4,633 指定 archive 命中、1,777 miss（5 個同碼只在其他
archive、1,772 個全 corpus 無同碼）、4 個空值；selector model 合計 9,341 target-folder matches、31 miss、3 個
duplicate-target ambiguity、2 個 zero/no-folder。Duplicate BML 為 100 groups／102 extra occurrences（9 identical、91
differing）；79 個有唯一非零 PakNum target，local sorted-overwrite winner 與 target 不同 57 個、其中 44 個現存
catalog，metadata 類別為 56 hash／parsed metadata differences、52 mesh/texture references、6 channels、4
asset-resolvable type sets（類別重疊）。`2511381` 具 target/local metadata eligibility 差異，但不在目前 catalog。同步將
`server/catalog.py` 註解明確限定為本地 scan/overwrite policy，不再稱為 client VFS priority。7/7 focused tests（維持
supplemental，不計入 historical suite）、`tools/re/test_audit_coverage.py` 41/41、warnings-as-errors historical combined
suite 164/164（44 smoke＋120 RE；未包含這 7 個 focused tests）、`audit_coverage.py` 與 `py_compile` 通過。這些是
static RE＋checkout inventory＋本地 catalog 的 metadata 比較；runtime table construction/duplicate row order、全域 PAK
mount precedence、stock-client behavior 與官方規則仍未知，沒有選定 canonical duplicate
winner，也沒有完成全資產語義抽取或 packet/asset master audit。

2026-12-05 F-27 文件／稽核回歸續核：以 escaped-pipe-aware `markdown_cells()` 直接檢視 Chapter
08，發現 F-27 的完成狀態欄重複貼入兩段
`P1-A＋R13 全數修復` 敘述，前段又在 `5506` 成功回覆處被後段截斷；已收斂為一段以目前房長／未開局條件及 `/rt`
行為為準的敘述。`check_issue_table()` 現要求 F-27
狀態欄恰有一個完成敘述標題；同一 Markdown parser regression 先驗證現行列，再注入重複標題確認 audit fail-closed。Chapter
09 截止日與本次執行環境日期同為
`2026-12-05`，故保留既有摘要日期；H-31 的固定歷史複核日期亦未改寫。warnings-as-errors 完整 suite
**165/165**、`audit_coverage.py`、`asset_inventory.py --check`、packet matrix／Lua lineage `--check`、TCP
codec、`compileall` 均通過；item-archive join 的補充 suite 另為 **7/7**，不計入 165 個 registered
tests。F/M/D/H 仍為 111 IDs／30 個非 ✅；本次只修正文件與稽核回歸，不改 server handler／wire
behavior，也未取得新的 stock-client、runtime 或官方契約證據。

2026-12-05 TypeScript source-shape scan／incremental-slice revalidation：coverage audit 現遞迴納入 repository 的
`.ts/.tsx/.mts/.cts`，剪除 `.git`、dependency、build/cache 目錄；本 checkout 掃到 24 個 TypeScript files（含
`server-ts/src` 與 tests）。有限 lexical pass 對 comment marker、明確 not-implemented throw、空 function/method/arrow
body 及 `if/while(false)` 作常見形狀檢查，忽略一般字串／template literal 內的 marker；24 檔目前 0 命中。新增 regression
覆蓋新路徑、vendor/cache 剪除、line/block comment markers、string false
positives、空函式／arrow、未實作 throw 及 literal-false mutation。此掃描不是 TypeScript parser、不分析 template
interpolation／動態可達性，也不證明未登錄需求或功能完整；`server-ts/README.md`
的已知未移植子系統與本地 loopback 證據界線維持明列。warnings-as-errors 完整 Python unittest **168/168**（44 smoke＋124
RE；audit tests 45/45），TypeScript `npm run typecheck` 與 Bun `npm test` **29 pass／0 fail／399 expect calls**（6
files），Item archive join supplemental tests **7/7**；`audit_coverage.py`、asset inventory／packet-matrix／Lua-lineage
`--check`、TCP codec 與 `compileall` 通過。本輪使用 freshness `--check`，未重跑完整 source-derived generator
chain。F/M/D/H
仍為 111 IDs／30 個未結案；沒有新增 handler／wire behavior，也未把 source-shape、loopback、靜態 sender 或本地政策升格為
stock-client／官方證據。`2026-12-05` 是本次環境日期，H-31 與 README PID `6200/7012` 歷史日期照舊保留。

2026-12-05 F-43 open-mode fresh-login validation：Python／TypeScript 對 `auth_mode=open` 的 non-loopback fresh
`1003`／`15001` 預設拒絕；僅 `--allow-remote-open-login` 明確 opt-in 才允許忽略密碼的遠端 fresh login。有效 ticket/token
`1003` re-auth 仍先走憑證驗證並可遠端完成，不經 fresh-login gate；`--allow-insecure-reauth` 仍只對應不同的
`6385`／`1023` 風險政策，不會開啟 fresh login。Python loopback／mocked-peer 與 TypeScript in-memory peer-IP
tests 覆蓋 default-deny、loopback、opt-in 與
credential re-auth，並檢查 CLI/default/direct-config wiring。最終 warnings-as-errors Python unittest **169/169**（44
smoke＋125 RE；coverage audit tests 46/46），TypeScript `npm run typecheck` 與 Bun `npm test` **32 pass／0 fail／434
expect calls**（6 files）通過；`audit_coverage.py`、`compileall`、asset inventory、packet-matrix／Lua-lineage freshness
checks、TCP codec 與 authored whitespace checks
通過。`ServerConfig` 67/67；F/M/D/H 維持 112 IDs／82 ✅／30 未結案，F-01..F-43 為 42 ✅／1
🔶。本輪未重跑完整 source-derived generator chain，亦未新增 handler 或改合法 wire
behavior；這些只證明本地 source/config 與 loopback／mocked peer policy，不是
stock-client runtime、外網或官方部署政策證據。

2026-12-05 TypeScript strict `--channels-json` parity closeout：新增 Bun CLI `--channels-json PATH`，接受 Python
schema 的 list／`{"channels":[...]}` 與 snake_case 欄位；共用 `DEFAULT_CHANNEL_INFO`／`MAX_CHAR_LEVEL` 避免
built-in/default drift。讀檔採 strict UTF-8（拒 BOM），自訂 JSON parser 在任意 object depth 拒 duplicate keys、unknown
root／entry fields、fraction／exponent numbers；name normalization 對齊 Python 3.11
`str.strip()`（U+0085／NBSP／全形空白
trims，但不把 U+FEFF 當 whitespace）；共用 `validateChannels()` 檢查 1..10 筆、唯一正 i32
ID、CP950/control／40-byte 名稱及
load/level/u16/u8/i32 bounds，並接受 schema 預設與 `is_open`／`is_mentor` boolean。CLI path 在 `FreeStyleServer`
建構前解析且不洩漏到 `ServerConfig`；空值保留 built-in table。Regression 覆蓋 valid
snake_case／CP950／boolean、defaults、array/object roots、CLI wiring、duplicate（含 escaped key）、unknown fields、JSON
numeric grammar、wire bounds、bad encoding／BOM／missing path，coverage audit 加入 code/doc/test assertions 與
mutation guards。warnings-as-errors registered Python suite **169/169**（44 smoke＋125 RE）、ItemShop/archive
supplemental **7/7**；Bun 1.4.5 **33/33（496 expect calls；6 files）**、TypeScript typecheck
通過；`audit_coverage.py`、`compileall`、asset inventory／packet-matrix／Lua-lineage freshness checks、TCP codec 與
whitespace/diff checks 全通過。TypeScript source scan 現為 25 files、0 heuristic findings。這只結清已確認的 local
configuration-parity gap，不新增 F/M/D/H ID、不改 wire format，也不證明官方頻道 policy、stock-client
runtime 或更大範圍 TypeScript subsystem parity；仍列於獨立 port-gap inventory 的未移植功能與 30 個 F/M/D/H
blockers 不變。

2026-12-05 TypeScript CLI／currency cross-check follow-up：逐欄比對 TS
`ServerConfig`、`parseArgs()`、`resolveConfigOverrides()` 與 README 後，將此前雖有 constructor
validation 但未對外提供 CLI 的
payload／TCP cap／timeout／auth limit／starter name／starting BP-SP options 補為 bounded flags；coverage audit
現結構性比較 interface fields 與 parser/resolver assignments，並鎖定新增 flag bounds、help text、boundary
tests 與文件。PBKDF2 default/max 共用 `auth/password.ts` constants；設定與 CLI 在 `0..1,000,000`
範圍內將低於 1,000 的值 normalize 至有效下限
1,000，help 會明示此行為。`MAX_CURRENCY_I32=0x7fffffff` 集中於 protocol packet module，config、CLI 與 storage
共用；回歸覆蓋最大合法餘額、負值歸零、初始超界拒絕，以及 DB 內角色餘額超界時 fail-closed 且保留原值。首次 Bun full
run 也暴露原 concurrent-registration test
對 KDF 完成順序的錯誤假設；改為驗證唯一 starter-name 集合，不改 production allocation 行為。最終驗證：warnings-as-errors
Python suite **169/169**（44 smoke＋125 RE；audit tests 46/46）、ItemShop/archive supplemental **7/7**、Bun 1.4.5
**35/35（520 expect calls；6 files）**、`npm run typecheck`、`audit_coverage.py`、`compileall` 及
asset／packet-matrix／Lua-lineage freshness checks 通過。F/M/D/H 仍為 112 IDs／82 ✅／30 未結案；source-shape scan 25 個
TypeScript files／0 heuristic findings。本輪只補 configuration usability、KDF reporting/normalization、signed-i32
consistency 與 nondeterministic test assertion，不新增 handler／改 wire format；這些是本地
implementation／tests，不證明官服經濟政策或 stock-client compatibility。

2026-12-05 catalog cache-key recheck：`AccountStore.load_all()` 的預設 root 與舊 equipment fallback 的明確 `ROOT`
呼叫原會因 `lru_cache` 參數形式不同而各自失效；已正規化到同一 catalog cache key，並以 `_scan_vfs`
次數 regression 固定行為。focused corrupt-character test 在本 sandbox
**27.9s→1.0s**（單一 test 量測，非部署效能保證）；無 catalog／wire 語義變更。完整 registered suite
**169/169**、ItemShop/archive **7/7**、TypeScript Bun **35/35（520 expect calls）**、typecheck、coverage
audit、compileall、TCP codec 與 asset／packet／Lua freshness checks 均通過。這只證明本地測試／metadata 一致；既有 **30**
個未結案 ID、外部
runtime／官方資料缺口與其他獨立 inventory 不因此結案。

2026-12-05 configuration/readability maintenance and full local verification：直接 `ServerConfig` 驗證抽為
`_validate_server_config(config)`，並在讀取 catalog／建立 database 前執行；coverage audit 與 mutation tests 鎖住
ordering、KDF normalization 和 F-43 bool policy。README 清理將過時輪次敘事移至
[`review-history.md`](review-history.md)，保留
dated evidence、把目前狀態／證據邊界留在入口頁，並 reflow 非表格敘述；generated
appendices 未手動格式化。最終驗證：warnings-as-errors registered Python/RE suite **170/170**（44 smoke＋126 RE；audit
tests 47/47）、item-archive supplemental tests **7/7**、TypeScript `npm run typecheck`、Bun 1.4.5 **35 pass／0 fail／520
expect calls**、`compileall`、TCP codec、完整
`audit_coverage.py`、`asset_inventory.py --check`、packet-matrix／Lua-lineage freshness checks 均通過；完整
source-derived generator
chain 重跑兩次，32/32 主要產物 SHA-256 穩定。沒有執行 stock-client、外網或官方 server 驗證；未改 wire behavior
或 F/M/D/H 結案狀態。

2026-12-05 Python server CLI/readability revalidation：`build_arg_parser()` 現按 listener、character/room、timer、P2P、
storage/auth、match/reporting 分組；`--help` 輸出與重構前一致。`ServerConfig` keyword mapping 集中於
`_build_server_config_from_args()`，coverage audit 與 smoke regression 確認 main 呼叫此 helper 且 67/67 欄均接線。
最終 warnings-as-errors Python suite **170/170**、ItemShop/archive supplemental **7/7**、TypeScript typecheck 與 Bun
1.4.5 **35/35（520 expect calls）**、`audit_coverage.py`、generated-output freshness、TCP codec 與 Markdown link checks
通過；本地／靜態驗證不提供 stock-client、外網或官方 contract 新證據，112 個 F/M/D/H IDs／30 個未結案維持不變。

2026-12-05 全倉庫交叉稽核續驗：按 `tools/re/README.md` 完整重跑 source-derived chain（59,141-function index、
dispatcher／packet inventory、text_data raw extraction 與 strict sidecars、TCP/P2P layouts、Appendix A/B/C、all-ID
matrix、Lua lineage、asset metadata、TCP codec）兩次；第二次前後比較 32 個 index／generated docs／sidecar outputs，32/32
SHA-256 一致。`asset_inventory.py --check`、packet-matrix `--check`、Lua-lineage `--check`、TCP codec、coverage audit 及
whitespace scan 通過；warnings-as-errors registered Python suite **172/172**（44 smoke＋128 RE，audit tests 49/49）、
supplemental item-archive tests **7/7**、`py_compile`、TypeScript typecheck 與 Bun 1.4.5 **40/40（690 expect calls；6
files）** 均通過。再次以 source、layout/inventory、F/M/D/H tables、tests、audit assertions 與 port ledger 對帳，現有
**112 IDs／82 ✅／30 未結案**、414 numeric C2S keys／954 send records／302 無 handler 差集、41 個有限／降級 handler
IDs，以及獨立 Lua／API-stub／TypeScript gap inventories 的分類未變；沒有從差集、TODO 或靜態 error strings
推新增功能總數，也沒有足夠證據支持新的 wire/runtime 修正。這些結果只確立本 checkout 的靜態可重現性與 local regressions；
stock-client、official data/policy、runtime reachability、真實 NAT、EHsvc ABI/count bounds 及 updater owner/service
狀態等 blockers 仍需文件第 1 節逐項所列證據。

2026-12-05 TypeScript starter-template follow-up：new-account creation 與 startup-backfill 的既有空帳號皆可從
CLI／direct `ServerConfig` 指定 starter type、position、height；依目前 Python 資產過濾 `default_items(1..5)` 對照選擇
type 1–3 與 4–5 的靜態 vectors，並在各自原子 SQLite transaction 中同步持久化角色欄位及兩種 item JSON。
`autoCreateCharacter=false`／`--no-auto-create-character` 保留空帳號；啟用時 startup recovery 會按 UID
順序為既有空帳號補建，而已有角色的帳號不變。CLI 與 direct-store 合法／非法邊界、五種 type outfit vectors、owned-item
persistence、startup wiring 及「invalid 不建帳號」皆有回歸；`audit_coverage.py` 交叉核對 Python constants／runtime
vectors、TS config/CLI/server/storage、測試、README、register 與 port ledger。完整本地驗證列於本節表格；這不代表動態 TS
catalog、官方角色模板、stock-client/runtime parity 或完整 create/delete/lock lifecycle，F/M/D/H 仍維持 112 IDs／82
✅／30 未結案。

2026-12-05 TypeScript `5001` Room-chat／command-boundary follow-up（與前述全倉庫快照分列）：這是同一日、
但在前述「2026-12-05 全倉庫交叉稽核續驗」之後完成的另一個 scope-specific follow-up；該歷史段落的 Bun **40/40（690 expect
calls；6 files）** 保留為當時快照，不是目前 TypeScript 總數。Room／Lobby route 現依 Python whitespace semantics 丟棄
whitespace-only text；既有 per-connection limiter 於 Room→Lobby stage transition 後仍共用；Room public/type-4 same-team
路由保留 membership、stage 與 NUL-inclusive Tournament-layout guards。
對 Python 已知 `/passwd`、`/setgm`、`/ban`、`/unban`、`/announce` exact first token
僅抑制回送，不執行命令、不產生 GM／帳號回覆、不洩漏參數；`/passwd2` 等相似前綴仍是普通文字。
此 follow-up 最終 `npm run typecheck` 通過；
Bun 1.4.5 **46/46（842 expect calls；6 files）**、
warnings-as-errors registered Python suite **172/172**（44 smoke＋128 RE；audit tests 49/49）、supplemental item-archive
tests **7/7** 通過；`audit_coverage.py` 與 `python3 -m py_compile server/*.py tools/re/*.py` 通過。這些是目前 checkout
的本地測試、靜態 audit 與 Python reference 對照；不構成 stock-client、外網或官方 contract 相容性證據，也不代表完整
admin-command／whisper 移植。

2026-12-05 PID `20000` heartbeat parser follow-up：`tcp_layouts.json` 的目標版本 sender record 為 0B、約每 20
秒條件式發送；本地 handler 現只對空 body 回 `20001{0B}`，非空 body 記 debug 後忽略，並由 pre-auth 1B／4B malformed
input、Lobby malformed no-ACK/state-stable 與 valid empty ACK loopback regression 覆蓋。這是目標版本靜態 sender
支持下的本地 shape policy，不證官服對 malformed heartbeat 的 acceptance、其他 client 版本或 runtime reachability；既有
M-15 外部驗證 blocker 與 F/M/D/H 計數不變，未結案 issue 不因此關閉。

2026-12-05 PID `6008/6010` malformed-shape follow-up：`tcp_layouts.json` 的目標版靜態 records 有兩個 4B `6008` sender、
四個 21B `6010` sender；本地 handlers 僅接受精確長度，其他長度記 warning 後 drop、無回覆且不改狀態。Loopback 覆蓋 `6008`
0／3／5B 與 `6010` 0／4／20／22B malformed payload、合法 `6008→6007`，以及含非零 17B tail 的合法 21B `6010`。
尾端不作內容驗證。這是本地 parser policy，不證官服 contract、stock-client malformed behavior 或 runtime reachability；
F/M/D/H issue／外部 evidence blockers 不因而結案。

2026-12-05 persistence-diagnostics／asset-scope follow-up：`AccountStore.close()` 曾忽略
`wal_checkpoint(TRUNCATE)` busy status 並吞 checkpoint exceptions；現在對 busy、no-status、SQLite-error 產生
path-free／exception-text-free warning，仍完成 connection close。F-28 cancelled `save_async()` 的 worker error 原只被
retrieve 後丟棄；現在只 log exception class，不洩漏
SQLite error text；dirty marker 仍可使後續 flush retry。
另，source review 發現 `ClientConnection.run()` disconnect finalizer 曾在 save exception/cancellation 逃逸時跳過
presence／online removal／writer close；現以 nested cleanup `finally` 保證 cleanup，普通 persistence exception
僅記 exception class，retry marker 保持。EOF fake-writer regressions 覆蓋 exception-text privacy、dirty retry，
以及 cancellation 下的 presence／registry／socket cleanup。
另發現 match settlement fire-and-forget task 原只用 `self._settle_tasks.discard` callback 移除追蹤，未取回結果；
背景邏輯若例外，可能在 Task 被釋放時由 asyncio 輸出 exception text／traceback。
現以 named task completion callback retrieve 結果，
記錄 task name 與 exception class，不輸出 exception text；取消中的 task 不記為失敗。Regression 以合成 `RuntimeError`
驗證日誌隱私與 loop exception handler 無未取回例外。這只改變本地非同步錯誤可觀測性，不變更結算公式／wire behavior。
原有回歸仍覆蓋 checkpoint success/busy/no-status/error、worker failure、隱私日誌、dirty-state restore 和 retry。
另一項生成範圍缺失是在首次執行 Ruff 後，asset inventory 把 `.ruff_cache/` 中 5 個工具檔案計入 client-origin files
（2,754，而非 client snapshot）；新增 scanner exclusions 涵蓋標準 cache/tooling/virtualenv directories 及 root
`.gitignore`／`ruff.toml`，regression 覆蓋同類路徑，重生後為 **2,748 files／811 archives／46,369 entries／
1,156 duplicate-path groups**。
這是 inventory scope 修正，不是 client corpus 改動。完整
source-derived generator chain 重跑兩次，32/32 index/generated-doc/sidecar hashes 穩定；full read-only
ItemShop/archive join 也通過。
最終 warnings-as-errors Python suite **180/180**（48 smoke＋132 RE；audit tests 52/52）、supplemental
item-archive tests **7/7**、`py_compile`、`audit_coverage.py`、asset／packet-matrix／Lua／sidecar freshness checks 與
TCP codec self-test 通過；TypeScript `npm run typecheck` 通過，Bun 1.4.5 **46/46（842 expect calls；6 files）**。
README 所列 Ruff 0.17.7 gates（`ruff format --check server/*.py` 與 `ruff check server --select F,E4,E7,E9,I`）亦通過；
另 `ruff check server tools/re --select F` 為 0 findings。更嚴格的 `ruff check server tools/re --select ALL`
exploratory run 產生 **15,500 diagnostics**；這非專案 gate，也非產品缺陷數，未盲目 autofix，因此不宣稱 full-Ruff clean。
Markdown audit 覆蓋 23 份 authored files、286 destinations、120 fragments、135 tables／53,890 data rows；
path／fragment／table-column／raw-HTML-link errors 為 0，prose line-width scan 重新確認為 0 超標。這些仍是 local
source／asset-scope evidence；
不新增 stock-client、official server 或 runtime 證據，112 IDs／30 個非 ✅ blockers 不變。

2026-12-05 ENet maintenance-task reliability follow-up：
`ENetStunProtocol._maintain_loop()` 原只處理取消；若維護工作遇到其他例外會直接結束，沒有 completion callback
取回結果，Task 釋放時可能觸發 asyncio「Task exception was never retrieved」。現在 connection callback 為 task 命名
並掛完成處理器；正常完成或失敗時清除本地 task reference，取消不記為失敗，非預期例外由 `task.exception()`
取回，僅記 task name 與 exception class，不輸出 exception text。retransmit `sendto` 的 transient `OSError`
另於 loop 內攔截並只記類別，保留後續 peer expiry/retry tick；其他 exception 不吞掉，仍由完成處理器診斷。
新增 fail-once fake transport 與合成 `RuntimeError` 回歸，驗證繼續重送、隱私日誌及 loop exception handler 無未取回錯誤；
audit mutation guards 拒絕移除結果取回／callback、改為洩漏例外本文或移除 `OSError` retry。這是本地
fault-injection／task-lifecycle 證據，不是 stock-client、外網或特定 OS socket error 的觀測；不改 ENet wire 行為、
預設 timer／cap 或 F/M/D/H 狀態。
