# 08 — 審計盤點：缺失、有疑慮與硬編碼

> 範圍：將 Stage 1–3 完成後（`30a1215`）的
> `server/protocol.py`、`server/catalog.py`、`server/fs_server.py`、`server/storage.py`、`server/test_smoke.py`、
> `tools/re/pe.py`
> 與 `docs/01..07`／附錄，逐項對照 `FreeStyleU_DEVM.exe.c`（Hex-Rays 9.5）、`objdump -d -M intel`、PE section headers 與
> `tools/re/inventory.json` 進行多輪交叉確認。
>
> **補充複核範圍**：另檢視根目錄 `Option.ini`、`game.cfg` 與 `HackShield/*.ini`；H-31 記錄 client-distribution
> updater 設定內的明文
> credential／HTTP endpoint。hash-pinned `FSLauncher.exe` 的靜態 callsite 已確認會從 `[PATCH]` 讀取 credential
> keys；這仍不代表 updater
> branch 曾在 runtime 執行、遠端服務仍有效或有實際更新流量。不在文件重複 credential 值，也不修改 source-exact
> client 資料。
> 嚴重度定義：
>
> - **P0**：真實客戶端會卡死、崩潰、欄位錯位或絕對無法完成核心流程。
> - **P1**：功能明顯錯誤／與客戶端行為不符（安全／權限／多客戶端同步錯誤）。
> - **P2**：子功能未實作或降級為 stub，不阻斷「進大廳 → 開房 → 收 `6025`」，但實機可見。
> - **P3**：維護性、工具或文件層面的硬編碼與假設。
>
> 狀態標記：✅ 已修復／RE 結案並有回歸測試 ｜ 🔶 部分完成（殘餘子項另立編號） ｜ ⚠️ 尚未修復（盤點在案） ｜ 🔍
> 二進位證據不足／待實機驗證。

---

## 0. 總結、全量總覽（第九輪起；最新交叉複核截至 2026-12-05）與歷輪已修復項目

### 0.1 全量總數儀表板（截至 2026-12-05）

**歷輪盤點與修復索引：**
第九輪窮盡盤點＋
第十輪深度複核＋
第十一輪 P1-A＋
第十二輪再三交叉確認＋
第十三輪 P1-B/P1-C／M-17 主鏈實作＋
第十四輪 R14 P2／M-19 收口＋
第十六輪 M-19 ActionSlot 查詢降級與 S2C wire-layout 勘誤＋
第十七輪 F-19 Room 6077 與動態長度報表修正＋
第十八輪 M-04 `1031` re-auth-only 收斂＋
第十九輪 D-16 Game chat RE 與 team-chat 型別修正＋
第二十輪 F-20/M-08 `8080/8082` 詳情 query RE 更正＋
第二十一輪 H-19/H-21 P2P fallback 與頻寬政策修正＋
第二十二輪 H-25 naming templates／H-27 signed-i16 guard／H-26 部署契約＋
第二十三輪 H-04/H-14/H-16 收口＋
第二十四至二十七輪 D-15／M-17 `7052` receiver、lifecycle 與 parser 下界補證＋
第二十八輪 sidecar regression 測試獨立化＋
第二十九輪 D-12 MyItemShop item-lock 與本地 BP 報價對齊＋
第三十輪 PID 6069 sender 長度回歸與協定語義邊界＋
第三十一輪 PID 6070 op=3 gift-result client reader 補證＋
第三十二輪 Game/P2P PID 7064/7065 no-reply handlers 與總數再核對＋
第三十三輪 H-12 等級常數共用／H-30 商城價格證據界線＋
第三十四輪 M-18 殘餘 PID client sender-flow 複核（只補客戶端觸發路徑；request/reply／服務端語義未證，未新增 handler）＋
第三十五輪 M-18 S2C `10011` reader→PopupRename callback 靜態路徑補證（只補 client dispatch；server status/reply
semantics
未證，未新增 handler）＋
第三十六輪 `10011` mode-2 球團改名 UI 與 status-0 layer-command selector 複核（只補 client 分支證據；保留 PID 分類與
`10010` 雙長度，不推
server 語義，未新增 handler）＋
第三十七輪 F-28 runtime SQLite ID reserve／ACL lookup offload 補洞與外部鎖回歸＋
第三十八輪 6009/6010 layer-specific 對帳、D-08 格式結案與非鄰近回覆欄位修正＋
第三十九輪全量缺失／疑點／硬編碼交叉盤點及文件、coverage-audit 收口＋
第四十輪 M-13 `6895/6896` roster reader 交叉確認與 README 測試清單對帳＋
第四十一輪 P2P IDA-quote tokenizer 修正、`1300` relay layout 核對與 `6501` 靜態孤立證據分級＋
第四十二輪未結案清冊／證據門檻交叉稽核＋
第四十三輪清冊 mutation regressions、目錄順序與完整生成鏈 hash 再核＋
第四十四輪 PID `6330/6343/6345` 的 54 筆條件長度 source 對帳與 Appendix／audit regression＋
第四十五輪 PID `6035/6038/6310/6382` 的 23 筆 symbolic C2S source review 與 77/52 對帳＋
第四十六輪其餘 52 筆 source review／129/129 symbolic records coverage＋
第四十八輪 `3407/3408` response-omission evidence boundary 複核＋
第四十九輪 PID `6382` sender branch/callback 勘誤、H-10 CP950 共用常數與 H-27 地圖循環證據界線＋
第五十輪 catalog repository-root bootstrap 去重、AST regression 與全量再驗＋
第五十一輪 M-16 九 PID source-owner／payload／candidate-reader 重核、Table A 分類與 mutation audit regression＋
第五十二輪 F/M/D/H 清冊、C2S 差集與 Table A 摘要交叉複核，修正 docs/09 過時 61/241 說法並加入防回歸檢查＋
第五十三輪重掃 server／tools/re TODO 與空迴圈，移除 analyze_tcp.py／str2pid.py 兩處無效 placeholder
loop，保留報表所需 XREFS 並重驗生成鏈＋
第五十四輪 Table B log-only／no-op／fallback 全面對帳及 AST coverage regression＋
第五十五輪 Table B fallback rows 與 loopback smoke evidence PID-level 對帳／mutation regression＋
第五十六輪全量商品 BML CP950 解碼對帳、catalog decoder 修復與 H-30 資料證據界線複核＋
第五十七輪認證／握手／未知 PID 日誌敏感資料盤點、`session_token`／`skey`／`ckey`／opaque payload 去洩漏與 runtime＋
AST mutation regression＋
第五十八輪使用者內容日誌資料最小化與 runtime＋
AST mutation regression＋
第五十九輪 argv 密碼移除、POSIX SQLite 檔案權限與 alias-taint audit regression＋
第六十輪 ban-reason argv 移除、共用停權訊息與 NUL 密碼防護＋
第六十一輪 PBKDF2 bounded iterations／canonical credential format＋
第六十二輪 `audit-passwords` read-only 存量預檢＋
第六十三輪 H-27 `--room-maps` 可配置私服循環（官服 pool 仍待證）＋
第六十四輪 map-cycle 離循環 fallback 方向修正與全套再驗＋
第六十五輪 H-03 starter template 設定化、M-16 高度正規化與 audit-guard regression＋
第六十六輪 unfinished-code scan／mutation audit＋
第六十七輪清冊交叉覆核＋
第六十八輪 H-30 私服 shop-policy JSON overlay（官服價格／需求門檻仍待證）＋
第六十九輪全量缺口／硬編碼／未實作交叉覆核與外部證據 blocker 封存界線＋
第七十輪 F-28 disconnect 存檔失敗／取消下的 presence、online registry 與 socket cleanup 回歸＋
2026-12-05 D-18② `6385` 政策／完整生成鏈再對帳＋
2026-12-05 Stage4 IPv4 endpoint／direct P2P config consistency＋
2026-12-05 PID 6038 subtype-size matrix strict parsing、malformed-query drop 與回歸驗證

第九輪對 **`server/` 當時全部 6 個模組共 5,747 行**做 100% 逐行閱讀＋AST 常數掃描，並以 `vtables.json` RTTI 切出各
`CInterfaceLayer_*` 精確
`.text` 方法區間，將 `tcp_layouts.json` 全量 C2S
PID 逐條對帳；第十～十二輪依序完成反向 S2C 對帳（F-31..F-35、D-19、H-27..H-29）、P1-A
核心協定正確性與安全批次（F-17/18/21/22/24/25/29..35、H-08/10/28）與再三交叉確認（F-36..F-41、H-13）。第十三輪 R13 完成
P1-B/P1-C 主鏈、M-17
結算與 schema v2；**第十四輪 R14**收口 P2 與 M-19 精選主鏈：共用房間排序／頁碼與游標切片，接上新版
`3001→3002`、`3007→3008`、逐 frame `3450` ack 與
`8029` 新頁籤刷新；Room quick-bag `5060→5061` 裝卸、房長觀戰 `8750→8751` 並以 `8024 @92` 同步；修正 `6040{0}`
為靜默 no-op、商城 GM op=1/4/5 即時回執與 `6077`＋`6011` 刷新；新增
`--channels-json`、`--initial-bp/--initial-sp`、全路徑 `MAX_CHAR_LEVEL=45` 與統一
account UID
floor。**第十六輪 M-19 續作**已為 ActionSlot 的 5 個無副作用目錄／清單／刷新查詢（`6880/6886/6888/6890/6897`）加入嚴格
0B
請求與空狀態回覆；`6882/6884/6892` 商品選取／購買／裝卸交易仍未實作。另修正 `analyze_tcp.py`
cast-before-pointer-add 的 S2C 位移誤算並重建
`tcp_layouts.json`：55 個 handler 綁定（19 個 PID）的 offset/min-length 對帳更新，M-19 的 `6883` count 從假 `@16` 校正為
`@4`，`6885/6893` 最小讀取分別為 10/9B。**第十七輪 F-19 收口**確認 Room 的 `6077` 雖無 layer-local binding，仍由
`sub_5E77E0→sub_5ECE70→sub_5F5110` 共用 pre-dispatch 處理；Room GM `op=4/5` 因此在存檔後補送 `6077{0,sp,bp}`，並以 smoke
測試驗證。S2C report 不再把 symbolic `min_len_needed` 降為 0：`6883` 顯示
`5+v36*6`（count=0 下界 5B），並新增 report／appendix regression。`server/` 在第十四輪當時為
**7 個正式模組共 12,574 行**（`fs_server.py` 6,208、`protocol.py` 2,496、`storage.py` 1,497、`start_handshake.py`
774、`catalog.py` 618、`p2p_enet.py` 667、`p2p_relay.py` 314，不含 `test_smoke.py`），該階段
`ServerConfig` 當時 **57/57 欄**全數於 `main()` 接線（第六十五輪 H-03 新增三欄後，目前為
**67/67**）。**第十八輪 M-04 修正**：`on_1031`
不再為已綁定 session 建角或回 `1032`，此類請求只記錄並忽略；fresh connection 僅接受恰 172B 的 Slot C 重認證，成功仍回
`1024`。真實建角集中於 M-16
`8036 sub=2`／`6201`→`8037{2,rc}`；煙霧測試改走此正式路徑，並覆蓋 bound-session 無回覆及 fresh
171／173B 長度拒絕。文件附錄已重生成，當前清單／測試行數由
`audit_coverage.py` 自動核對。**第十九輪 D-16**：由 S2C `5002` dispatcher `sub_A28430`／Gameplay slot 66 `sub_97C940`
追至
window 60→`sub_933F60` event 0→`sub_6974D0`；Game `type=4` 落入 generic handler，已知 sender 的 participant-field
equality branch 透過 `T_INFO_CHAT_020`（sidecar `隊>%s> %s`）格式化並顯示非 `type=9` 訊息，不等分支丟棄非 9；`type=9`
為一般聊天／未知
sender（如 System）路徑。伺服器保留 `type=4` 與 same-team server filter，新增 Game 2v2 wire regression 驗證同隊
`type=4`、跨隊排除及
`/announce` `type=9`。參與者欄位名未符號化（同側解讀仍依字串／player-list 脈絡推定）；真實 Windows/Wine
UI 呈現仍留 M-15。**第二十輪 F-20/M-08 RE
更正**：`sub_712E00` 唯一 direct caller 是 `sub_721EE0`，其 `8081` 值用於 `T_TOUR_REMAIN_TIME`，`8083` 三欄用於
`T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`；此為 Lobby 房卡詳情 overlay query，不是列表排序／篩選。伺服器移除 `8080`
key
對清單順序的副作用，保留 `8081`／`8083` echo 相容回覆，清單固定 `room_no` 升冪；detail data
source 仍未知，F-20／M-08／H-09
維持部分完成。累計總數如下（**R14＋第十六輪 M-19 查詢降級與 S2C layout 勘誤＋第十七輪 F-19 Room
6077 收口、S2C 動態長度修正＋第十八輪 M-04 修正＋第十九輪
D-16＋第二十輪 808x RE 修正＋第二十一輪 H-19/H-21 P2P 政策收口＋第二十二輪 H-25 命名模板／H-27 signed-i16 visibility
guard／H-26
部署契約更新＋第二十三輪 H-04/H-14/H-16 收口＋第二十四至二十七輪 D-15/M-17 靜態補證＋第二十八輪 sidecar
regression＋第二十九輪 D-12 item-lock＋第三十輪
PID 6069 sender 長度回歸＋第三十一輪 PID 6070 op=3 client gift-result decoder＋第三十二輪 7064/7065 no-reply
handlers（最新
server handler count）＋第三十四至三十六輪 M-18 client-only RE＋第三十七輪 F-28 runtime SQLite ID reserve/ACL lock
semantics＋第三十八輪 6009/6010 bindings、D-08 text/wire format 與 Appendix B pairing
caveat＋第三十九輪全量複核／coverage-audit 與文件收口＋第四十輪 M-13 `6895/6896` 對帳＋第四十一輪 P2P
tokenizer/layout 與 `6501`
證據重核後最新狀態**）：

第二十四至二十七輪完成 D-15／M-17 的靜態 receiver/lifecycle 與 `7052` parser read-bound 交叉檢查，但未能證明 getter
runtime vptr 或官方
`7052` payload layout；server runtime 仍回 0B placeholder，未改 wire 行為，相關缺口維持未結案。第二十八輪將
`test_text_sidecars`
改為直接讀取 `text_data.pak`、在 temporary directory 產生 sidecar，不再依賴被忽略的 `tools/re/extracted/`；sidecar tests
3/3、合併
smoke＋RE suite 54/54、`py_compile` 與 `audit_coverage.py`
均通過。第二十九輪依 d12 與 6213/6214 靜態 sender/receiver 證據加入本地
one-way item-lock、Room quick-bag 的 6065 refresh、schema-v2 JSON 向後相容鎖定欄位，以及與本地 `ShopItem.sell_bp`
相同的 d8 quote；舊五欄 owned-item rows 預設 unlocked。第三十二輪以 client send sites 確認 `7064`/`7065`
是無 S2C 回覆的 Game/P2P status reports，加入 Game-only、嚴格 4/8B 長度檢查與 debug-only
handler，不改房間／權威比賽狀態；reason 0/1 與本地觸發路徑已由靜態 caller
核對，但玩法含義仍不外推。handler 差集由 304 降至 **302**（主流程 61、周邊 241；layer/global 鄰近 S2C
258/44），第三十二輪時 F/M/D/H 狀態分類不變；真實
Windows client 的 UI／stock policy 與 `7052` Result payload 仍待 M-15／D-15。第三十三輪共用 `MAX_CHAR_LEVEL` 至 storage
載入夾取與 catalog 技能門檻公式，並以回歸驗證；新增 H-30 將商城／技能價格公式明確分類為私服預設、官方值待證；`on_6038`
非零 UserInfo subtype
維持明確拒絕，不在缺少服務端語義／資料時猜造 `6039` 回覆。第三十四輪只追 M-18 殘餘 PID 的 Channel／PopupRename client
sender 與 UI callback
資料流；只確認 sender 呼叫點與條件，未證多數 S2C 配對或 server-side
policy，故未新增 handler／回覆，也未跑伺服器測試。第三十五輪完成 S2C `10011` 的 IDCheck dispatcher→reader→factory
selector 40 (`CInterfaceLayer_PopupRename`)→vtable[40] `sub_7C2830` callback
對帳，並在附錄標明 `10010`／`10011` 僅有 client UI-route 對照、server reply/status
semantics 未證；未改 server 行為或新增
handler。第三十六輪再確認 event mode 2 對應 PopupRename 的球團欄位與字串：`sub_7C2430` 載入
`ui_popup_rename_club.bml`，`sub_7C33E0` 使用
`text_clubid_before`／`textinput_clubid_after`、`T_MSG_CLUB_061/062`、`text_camp` 及 `T_INFO_DATA_388/389`；確認 UI
`sub_7C3E10` 用 `T_MSG_CLUB_063`。但掃描提供的 `.pak` 未找到該 `.bml`（`ui_pop_rename.pak`
只有 rename-buy／rename-confirm BML），所以是程式碼／字串標籤證據，不是直接讀取該頁 BML。status=0 的 reader 在 manager
`+5715!=0 && +5764>1` 時建 command type 1→selector 44 MyClub，否則 type 1→selector 43 ClubList；另建 type 5→selector 14
Background。`+5764` 在 ClubList UI 控制
join/joincancel/myclub/quit 顯示；命令 type 語義仍未知。結論只將 `10011` 的 status=1
callback 路徑標成球團改名 UI 分支；不把整個 `10010` 移至
M-10（其 0B IDCheck 與 17B mode2/3
sender 共存，mode3 未證為球團改名），M-18 十個 PID 清單維持不變；不推導 status／flag 業務語義、server
request/reply 或新增 handler。

第三十八輪追清 S2C `6009` 的三個 layer binding：IDCheck `sub_6AE570` 僅直接讀取 @0 15B、@15 16B、@31
2B，沒有長度檢查；舊 `min_len=132`
是 analyzer 對外層 `(void *)(a2+33)` 錯誤套用 4-byte cast scale，已修為 33B 並新增 regression。Channel／VSLobby reader
的自訂訊息錯誤分支可讀至 240B，不能與 IDCheck binding 合併。C2S sender 證據確認 `6010→6009`；`6008→6007`
是另一流程。Appendix B 的 `6009`
對照改為已確認 `6010`，一般 `PID-1` 欄位明確標示為鄰近候選而非 request/reply 證據；新增配對 regression。D-08 的 `%d`
四位元組欄位與自訂訊息分支完成靜態格式補證，未改 server 回覆政策。當輪驗證：smoke **34/34**、RE **26/26**、合併
**60/60**、`py_compile`、`audit_coverage.py` 與 whitespace scan 均通過。

第三十九輪以 F/M/D/H 表、Table A/B、`tcp_layouts.json`、inventory、目前 server
handlers、回歸測試及三份生成附錄互相對帳；分類與數字維持不變，沒有把近鄰
PID 或未驗證 client-only route 升格成 server reply。已修復的高風險／主流程項目保留對應 loopback regression；Table
B 的 no-op／政策 handler
不代表相應子系統已完成。其餘仍需真實 Windows/Wine、官服資料或尚未閉合的 wire/runtime 證據，故不猜造交易、結果動畫、
賽事詳情、社交、活動或 HackShield
行為。`audit_coverage.py` 新增 current README／合併測試數檢查，並對 `docs/`、`server/`、`tools/re/` 下 49 個 authored
`.py/.md/.json` 檔做尾端空白檢查（0 行）；全 workspace 的原始 client assets、byte-exact
RE 輸入與歷史資料不做格式正規化，workspace-wide scan
的結果不再概括宣稱為「全倉庫無 whitespace」。

第四十輪聚焦 M-13 `6895/6896`：四個 C2S sender `007252D0`、`00843190`、`00AB4530`、`00B0E2D0` 均為 0B；S2C `6896`
有 Lobby `00B0E380`、Room `00843240`、VSLobby `00AB45E0` 與另一 VSLobby `00AB4D50` 四個 reader
binding。前三者以 receiver 物件上的
roster iterator 作外層迴圈，逐 entry 讀 3×i32（36B）、i16 N、再讀 N×13B
`{u8 kind,3×i32}`；payload 沒有外層 roster 項數欄，且無
length-check，故靜態下界 `min_len=0`
不等於空封包，也不能換算成唯一完整長度。第四 reader 是不同格式：無條件讀 i16@0／i16@2 共 4B，再依欄位分支；同樣無
length-check。`6895→6896`
是 roster 資料流、非 ActionSlot；四種 reader 不合併、不據此推造 server 回覆，M-13 仍為部分完成。新增兩個 RE
regressions 鎖定四個 0B senders、四個 layer bindings、source loops／read offsets 與各自無 length-check；另將
`audit_coverage.py` 擴充為 AST 對帳 `server/README.md` 的 34 個編號 smoke-test 名稱，補上先前漏列的 F-28
event-loop／SQLite regression。全量 server smoke **34/34**、RE tests **28/28**、合併 **62/62**、`py_compile`、coverage
audit 通過；不改
server wire behavior 或 M-13 分類。

第四十一輪重跑完整靜態產生鏈 `build_index.py` → `build_inventory.py` → `build_tcp_report.py` → `analyze_p2p.py` →
`gen_docs_tables.py` → TCP codec self-test，並另跑全量 smoke／RE suite 與 coverage
audit（不改 server 或 wire 行為）。來源索引仍為
59,141 函式；inventory 仍有 116 個 TCP dispatcher、501 個 S2C PID／1,242 個 binding、0 個 unresolved range、954 個 C2S
send sites、159 個 P2P `(dir,pid)` handler；TCP report 當時仍為 825/954 靜態長度；報表列出的 813 筆 inventory agreement
後經逐發送點複核證實是粗鍵 Cartesian join 多算 8 次；正確數為 inventory 已知長度 805/805 相符、另解出 20 筆，0
disagreement／越界。完整重建前後的
index/xref/inventory/layout/Appendix hashes 一致（後續 generator 的 P2P 語義文字更新除外）。`audit_coverage.py`
重新對帳 414 個數字
C2S IDs、112 handlers／302 missing、34 policy/no-op/degraded handlers、F/M/D/H 表、56/56 CLI config fields 與 BSS 15
rows/17 addresses；全量測試 34 smoke＋30 RE = 64 通過，49 個 authored `.py/.md/.json`
檔無尾端空白。這些機械對帳不替未處理 PID
推導服務端語義。

P2P path-level 重算為 111
IDs：`exact=81`、`mismatch=1`（`6501`）、`no_counterpart=29`、`relay_verified=49`、`relay_mismatch=0`；Appendix C 的
111 個 row label 亦逐項對照 path-level layouts。回查 `A4D770` 的 `sub_C6F320/sub_C6F0E0` byte reads、按第二 byte 的 read
loop、Composer 的兩個 header-byte writes 與 iterator pair writes；對照 H2C `A1CBE0` 的條件分支後，`1300` 相應 relay/read
path
結構一致。Pseudo-function quote tokenizer 有 synthetic＋source regression。

`6501` 維持兩個彼此不一致的靜態 layout：reader `A25200` 22B，唯一抽出的 sender `A4BB00` 25B。`xrefs.json` 的 direct
caller 是
`A4BB00 ← A4B600`、`A4B600` 無 direct caller；`.text` 完整 `objdump` direct CALL/JMP sweep 未找到指向 `A4B600` 的
transfer，指向 `A4BB00` 的兩處 call 都在 `A4B600`；六個 raw-backed PE sections 的 VA/RVA dword
scan 無命中，569 張抽取 RTTI vtables 無 entry。這是強靜態孤立候選，不足以證明 runtime unreachable/dead
code，也不允許將 22B 定為唯一線上格式；`A4BB00` 的 runtime 可達性、P2P sender
direction/role 與實際線上 layout 均未證，Windows/Wine capture 仍待 M-15。同步修正 `P2P_SEM`、Appendix
C、05 章、README 與
coverage audit 的 path-level checks。另發現最新 RE tests 有 30 個（`analyze_tcp` 22、`switchwalk` 5、sidecars 3），舊
README 的 28/62 是 tokenizer regression 前的歷史數；更新 current totals。驗證：server smoke **34/34**、RE
**30/30**、合併
**64/64**、`py_compile`、`audit_coverage.py` 與 authored whitespace audit 均通過。這輪僅收斂 P2P
靜態分析差異，**不等於全專案未知項已結案，亦不替代 runtime／外部證據**。

第四十三輪再次重跑 `build_index.py` → `build_inventory.py` → `build_tcp_report.py` → `analyze_p2p.py` →
`gen_docs_tables.py` → TCP codec self-test；10 個索引、layout 與附錄產物 SHA-256 全數維持不變。另將 `audit_coverage.py`
的未結案清冊檢查擴至 08/09 章 ID／狀態、F/M/D/H 摘要總數、每列現況與證據欄非空，以及 README 第 09 章索引；新增 3 個
mutation
regression
驗證缺列、重複列、狀態錯置、摘要錯誤與缺證據時必須 fail。README 導覽排序修為 07→08→09。最終 `py_compile`、coverage
audit、server smoke **34/34**、RE **33/33**、合併 **67/67** 通過；51 個 authored `.py/.md/.json`
無尾端空白。這些只核實登錄完整性與靜態產物可重現性，不會消除 29 項需要
runtime／官方資料／身分證據的 blockers，亦未把 loopback 測試說成真實客戶端驗證。

第四十四輪針對 H-29 原列的 C2S 動態長度缺口，依 `tcp_layouts.json` 找出 PID `6330/6343/6345` 各 18 筆、共 54 筆
`v7 - (bool *)&v9` records，逐一檢查其 18 個同構反編譯 sender。三個 switch mode 的 payload size 可由游標起點與 15B
memcpy／`v5==1` 尾端 1B
推得：`6330`（`v13==1`）16/17B；`6343`（`v13==2`）及 `6345`（`v13==4`）各 15/16B。新增 source regression 覆蓋 54 筆、18
個函式、分支與長度；Appendix A 為每 PID 顯示條件長度與選中分支的寫入摘要，layout 仍保留 symbolic cursor
expression，未將條件長度冒充固定值或 server contract。sender 欄位用途、server
handler/reply 與實際 runtime 可達性仍未證，H-29 維持 🔶；未改 server runtime/wire behavior。其餘 75
筆其他 symbolic/non-static records 本輪未逐案重判，仍保留各自公式／unknown。重跑完整 index→inventory→TCP/P2P
report→Appendix／codec
生成鏈，10 個主要產物於本輪再生成後 SHA-256 皆穩定（10/10）；TCP codec self-test、`py_compile`、smoke **34/34**、RE
**34/34**、合併
**68/68**、`audit_coverage.py` 均通過，51 個 authored `.py/.md/.json`
檔無尾端空白。此處只代表靜態 source/產物一致，不等同真實
client/runtime 或 server contract 驗證。

第四十五輪續補 H-29 symbolic C2S length source audit：在先前 75 筆非 conditional symbolic records 中，逐 source 核對 PID
`6035/6038/6310/6382` 的 23 筆（各 1/17/3/2），source regressions 與 Appendix A／coverage audit 一併對帳。PID `6035`
確認
`4+8*count` 與最多掃描 6 個 combo 的 UI caller；`6038` 的 27 個 sender
templates 並非單一 schema（10 個固定 17B、13 個標準
wrapper、3 個窄 wrapper及 `sub_AFBBF0` 特例，分支大小依 sender/subtype 而異）；`6310` 三個 writer 為
`40+strlen(message)`；`6382` 兩個 writer 為 `2+u16 count`，但 count local 的來源／上界在 sender 本文不可見。129 筆
symbolic/non-static records 現為 77 筆已 source-reviewed（54 筆 `6330/6343/6345` conditional＋本輪 23 筆），52
筆仍未逐案重判。Layout 保留 symbolic expression；上述是靜態 client-source 結論，不代表 runtime 可達性、server reply
semantics 或固定
server contract，未改 server wire behavior。完整 index→inventory→TCP/P2P
report→Appendix 生成鏈重跑後 10/10 主要產物 SHA-256
穩定；TCP codec self-test、`py_compile`、server smoke **34/34**、RE tests **39/39**、合併
**73/73**、`audit_coverage.py` 與 51 個 authored `.py/.md/.json` whitespace scan 均通過。

第四十六輪完成 H-29 剩餘 C2S symbolic sender source review：對先前 75 筆非 conditional
records 全集逐筆覆核，除第四十五輪已核的
`6035/6038/6310/6382` 共 23 筆外，再核對其餘 52 筆，涵蓋 33 個數字 PID key 與 2 個 variable-PID
key。新增／補齊回歸檢查 sender 分支、保留的
cursor formula、indexed callers（virtual callback 的空 caller list 不解讀為不可達），並為 PID
6892 驗證兩個 caller 路徑與 6/7-byte stack slot 位移；75 筆 inventory identity 與非 conditional symbolic
records 完整相等。`build_tcp_report.py` 與
`gen_docs_tables.py` 已重生 `tcp_layouts.json`／三份 Appendix，四個產物重跑前後 SHA-256 穩定；`audit_coverage.py`
改為鎖定 75/75 inventory、Appendix 註記和 regression 方法；129 筆 symbolic/non-static records 均有 source-review
coverage、0 筆待覆核。所有
symbolic formula 仍原樣保留；source 只能證明反編譯本文中的寫入／分支／索引，不能推出固定封包長度、runtime
reachability、server reply semantics 或
contract。PID 6382 的 u16 count 賦值／來源／上界及其他 runtime／server-side 證據仍未有，H-29 維持 🔶；未改 server wire
behavior。驗證：server smoke **34/34**、RE regression **62/62**、合併 **96/96**、`py_compile`、TCP codec
self-test、`audit_coverage.py` 與 51 個 authored `.py/.md/.json` whitespace scan 全通過。

第四十九輪交叉核對 C2S PID `6382` 兩個 sender 的完整分支：`sub_C6C387`（`00C6C387`）是先行 callback helper，呼叫
`dword_11FA83C` operation 13；兩個模板都在 callback result 非 0 時走 `6387`，result 為 0 時才呼叫
`sub_C6E600(6382, ...)`。修正 Appendix A
生成語義、增加 source regression 與 coverage guard；兩個 u16 count
locals 在各 sender 本文無可見賦值，來源／上界與 runtime reachability、server reply／acceptance
semantics 均仍未知，`tcp_layouts.json` 的 `2+v6`／`2+v23` symbolic formulas
保留。H-10 盤點確認 `catalog.py` 先前重複定義 `ENCODING="cp950"`；已刪除該定義並匯入唯一
`protocol.ENCODING`，audit 以 AST 檢查全部正式
`server/*.py` 僅有一個 CP950 definition，並以 mutation regression 覆核重複碼／過時文件；CP950 與 Windows Big5 A++
table 的
runtime 差異仍未實測，H-10 相容邊界不作擴張結論。H-27 的 `DEFAULT_ROOM_MAPS=(1..8,10..17)`
原值不變；程式與文件標為私服循環政策。靜態 `6040` sender
只證明方向 ±1，不證明官服完整／合法 map pool；五個 preview widgets 亦非候選池證據，`--map-id` 仍僅驗 signed-i16
range、不做 semantic/asset whitelist。新增 smoke 回歸完整步進私服清單、略過 9 並驗證 17→1 wrap，不等同 stock
client/runtime 驗證。第四十九輪驗證：server smoke **34/34**、RE **64/64**、合併 **98/98**、`py_compile`、TCP codec
self-test、coverage／whitespace audit
通過；index→inventory→TCP/P2P report→Appendix 完整生成鏈 **10/10**
主要產物 SHA-256 重跑穩定。H-27、H-29 與所有 M-15/runtime blockers 維持原未結案狀態，未改 server wire behavior。

第五十輪再以 AST 掃描正式 `server/*.py` 的模組層常數與匯入，發現 `catalog.py` 和 `protocol.py` 重複計算相同的倉庫 `ROOT`
與 RE
工具路徑；`catalog.py` 先匯入 `server.protocol`，因此其額外 `sys.path` bootstrap 不必要。已移除 catalog 的
`sys`／`_RE_DIR` 初始化，改共用
`protocol.ROOT`；新增 AST audit 與 mutation regression，鎖定 protocol 唯一定義、catalog 共用匯入且不重建 RE
path。正式模組總行數同步為
**10,254**（`catalog.py` 446 行）。本輪另重核 TODO/FIXME/NotImplementedError、pass/placeholder、F/M/D/H
登錄、send-site/handler 差集、RE symbolic
layouts、生成產物與文件連結；不新增 handler、不把靜態／loopback 證據升格為 runtime contract。最終驗證：server smoke
**34/34**、RE **64/64**、合併 **98/98**、`py_compile`、TCP codec、`audit_coverage.py`
均通過；完整生成鏈 **10/10** 產物 SHA-256 不變；Markdown link-like target scan **75**
個連結／12 個文件、0 缺失。本輪未改 wire behavior；29 項既有未結案 issue 維持原狀。

| 類別 | 編號範圍 | 已結案 ✅ | 部分完成 🔶 | 未修復／未實作 ⚠️ | 待實機／補證 🔍 | 合計 |
|---|---|---:|---:|---:|---:|---:|
| **F：功能／安全／資料錯誤** | F-01..**F-43** | **42（F-01..19、F-21..43；R13 新結案 F-23/26/27/28；第十七輪結案 F-19；F-42 TCP/auth resource controls；F-43 open-mode fresh-login gate）** | **1（F-20 `6032 @4/@8`、`6040{0}` 已修；8080/8082 房卡詳情資料仍僅相容 echo）** | **0** | 0 | **43** |
| **M：子系統／里程碑缺口** | M-01..**M-19** | 5（M-03/04*/05/09/14） | **11（M-01/02/06/07/08/11/13/16/17/18/19；R14 M-19 新版列表、quick-bag 與觀戰主鏈已接線，尚餘配對／擴充槽等分支）** | **3（M-10/12/15）** | — | **19** |
| **D：協定疑慮／假設** | D-01..**D-19** | **12（D-01..08/10/11/16；R13 D-05 商城 `type=3`；R14 D-19 新舊列表隔離；R38 D-08 6009 格式）** | **1（D-18 ①已結案且 F-26 已接線；②非 loopback 預設拒絕 pending `6385`，僅 `--allow-insecure-reauth` 明確允許單一 pending；多帳號仍 fail-closed，但 0B 身份缺口仍在）** | — | **6（D-09/12..15/17）** | **19** |
| **H：伺服器／客戶端設定硬編碼與隱含預設** | H-01..**H-31** | **23（H-01/02/05/06/07/08/10/11/12/13/14/15/16/17/18/19/20/21/22/23/24/25/28；R14 新結案 H-02/11/12/20/23，第二十一輪 H-19/21、第二十二輪 H-25、第二十三輪 H-14/16）** | **5（H-03/04/09/27/29；H-04 的 signed-i32 wrap 已修，但官服房號回收策略待證；H-27 五個縮圖位置不等同已證地圖池；H-29 工具缺口已部分補正）** | **1（H-26：本地 opt 不可由 server 驗證）** | **2（H-30：官服價格／門檻資料待補；H-31：credential 靜態讀取路徑已確認，runtime 使用狀態待核）** | **31** |
| **`clientoption.opt`／BSS 旗標** | §3.2 表 | — | — | **15 列／17 個 BSS 位址**（PE/BSS image 初值全 0，非 runtime 值保證；伺服器無法感知 client effective flags） | — | **16** |

> \* M-04 為「RE 翻案結案」（`1031` 不含外觀，且不是真實創角 sender），其真實創角實作缺口轉入 **M-16**。目前已核可達
> `1031` sender 均為 Slot C
> 重認證；`00A8DCE0`
> 間接可達性未證，不據此作絕對排除。M-01..M-19 於 §1.1–§1.3、§1.5 全數明列、無缺號（M-16 緊接 M-04
> 翻案之後）（M-01..M-16
> 為既有編號，**M-17..M-19 為第九輪新增**）。
>
> **客戶端全量 C2S PID 對帳（唯一真實分母）**：
>
> - `tcp_layouts.json["c2s"]` 共有 **414 個數字常數 PID key**、**950 筆 numeric-key 發送紀錄**與 **4 個 `var:`
>   key／4 筆變數
>   PID 發送紀錄**，合計 **954 筆 layout 發送紀錄**。主通道 `sub_C6E600` 有 950 筆紀錄（946 numeric＋4
>   `var:`，684 個函式），觀戰通道
>   `sub_C6E8E0` 另有 4 筆 numeric 紀錄（4 個函式）。`32118` 是 `sub_C6E650`
>   的發送失敗回報，**不在這 414 個數字 key、4 個 `var:` key 或
>   954 筆紀錄內**；變數 key 數不等同於額外唯一 PID 數，勿與 `32118` 合併成「415 個 PID」。
> - `fs_server.py` 現有 **113 個 `on_<pid>`**（**112 個在靜態表內**＋動態 `on_32118`；R11 P1-A 新增
>   `5507/7415`，R13 新增 28
>   個，**R14 新增 5 個**：`3001/3007/3450/5060/8750`，第十六輪再新增 5 個 ActionSlot 空狀態查詢 handler，第二十九輪新增
>   `6213` item-lock handler，第三十二輪新增 Game-only `7064/7065` no-reply
>   handlers）。靜態表內 112 個中，**41 個列入「純記錄／no-op ack／固定政策回覆／降級替代」盤點**（詳 §1.5 表 B），其餘
>   **71 個未列入該分類**；Table B 不是「沒有狀態變更」的同義詞，部分列入者仍處理有限狀態（如 `6046`
>   交握中止、`6200/7012` 結算），也不代表表外 handler 已完整實作。另有動態 `on_32118` 錯誤回報。
> - **客戶端會送、但伺服器完全無 handler 的常數 PID：302 個（佔 414 個的 72.9%；R12 343 − R13 28 − R14 5 − 第十六輪 5
>   − 第二十九輪 1 − 第三十二輪
>   2 ＝ 302）**。依客戶端是否註冊 501 個 layer/global S2C
>   PID 表中的鄰近 key（`C2S pid+1`／`pid+2`）作**機械式分類**：**258 個有鄰近
>   layer/global S2C handler、44 個沒有**；此統計不把獨立 base
>   routine 當成每層皆可用的回覆。這不是語義上的 request/reply 對帳；鄰近 PID 不必是該
>   C2S 的回覆（例如 `8027→8028`
>   功能不同），因此不能單憑此數把 46 個稱為 fire-and-forget，或推論其餘 258 個必會等待回覆。
> - **S2C `7071`（0B）→ C2S `7072`（80B）查詢鏈已於 R13 接線（M-17）**：預設 `request_stat_report=False`（相容 loopback
>   bot／不強等回報）直接 `8107{0}` 並於 `--stat-collect-timeout`（預設 2.0s）寬限後依 `settled_seq` 冪等結算；加
>   `--request-stat-report` 則在 `8107{0}` 前對各在場玩家先推 `7071` 蒐集 `7072`。
> - **302 個**未處理 PID 的完整歸屬見 **§1.5**：主流程／常用 UI 直接可觸發者共
>   **56 個**（M-16 創角殘餘 4、M-18 角色管理 10、M-19 剩餘
>   42），周邊子系統（M-10/M-12/M-13 等）**246 個**（含 `<3000` 的 `2/1504` 2 個）。第五十一輪依 sender 所屬 UI/caller
>   source 將原列
>   M-16 的 `6426/6428/6486/6501/7105` 改列社團／UserList 等 M-10/M-12 周邊；球團改名 `10012/10014` 仍屬 M-10、喇叭
>   `10021` 仍屬
>   Global。

### 0.2 歷輪修復沿革（第一～八輪）

交叉審計第一輪找出 **11 項 Stage
1–3 實作／文件錯誤（F-01..F-11，已修復）**；第二輪（接續修復計畫 (a)/(b)/(c)）再找出並修復 **5
項協定／權限錯誤（F-12..F-16）**，完成頻道隔離、轉址 token 驗證、GM 權限閘門、房內設定變更與
`/find`/`/invite`/`/kick`，並以全檔 `objdump` 150
處交叉引用結案 D-01。
第三輪依剩餘嚴重度關閉：**M-02（P0 比賽結束 `8107` 回房重同步／比賽中離房 `8064`
回大廳＋殘局自動拉回＋`--game-duration`）、D-05（GM `/announce` 依層分流
`type=0/9`）、D-06／M-09（`8029` 房間列表）、M-08／D-07／H-09（當時將 `8080/8082`
誤認為列表排序／篩選，後續由第二十輪 RE 改正為房卡詳情 overlay query）**，並修正 GM `40001 op=1`
後大廳頭像等級未刷新問題。
第四輪關閉 **M-03（`6011(@0==1)` 完整角色外觀／BP／SP 同步，9 層共用 `87+4n` B `Process_CharFeature`）** 與
**D-02（`mgr+4056..4268` 覆寫；並實掃 811 個 `.pak` 發現舊預設 `face=2` 與韓服舊基本裝缺模，改為 0-missing 的
`face=0`/`c0.bml`＋男女初始四件裝）**；同時修復 `tools/re/unpack_pgfn.py` 誤從 `@24` 讀 entry header（正確為
`count@24`、entry 自
`@28` 起 16B header），並將 13 個遭錯誤轉碼的 `tools/re/extracted/` 檔案由原 `.pak` bytes 還原；原始 bytes 與 UTF-8
sidecar
分離，`text_data` 的 7 個 CP950／2 個 CP932 sidecar 改由 strict 轉碼器重建。
第五輪關閉 **M-01（前半：Stage 4 開局交握）**：逐指令核對 `FSGameStartProcessMgr` 全部 8 個
state（`AEC030/AEC6B0/AED470/AEDDB0/AEDBA0`），修正一般對戰 Room 長度為 `32102/32114` **22B**、`32112` **44B**、`32106`
**`8+51k`**。先前所稱的 VSLobby `42B/54B` 並非已驗證 wire 長度；client handlers 僅能給出 `32102/32114` 至少
**22B**、`32112` 至少
**44B** 的讀取下界，完整 VSLobby 長度仍待 server builder／協定路徑佐證。新增 `server/p2p_enet.py`（ENet 1.1 變體 UDP
STUN／RTT 端點，預設
`TCP port + 1`）與
`server/start_handshake.py`（`32100→32101→32102→32103→32110/32106→32107→[32108→32109]→
Host 32112(@4=0)/32113→Client 32114(state 6)/32115→6025{0}`，
含最終
Host 評選、hairpin 位址挑選、逾時／錯誤／中途離房原子回房），並新增第 13 個煙霧測試（3 人 2v1、含真實 UDP ENet STUN
client＋`0x0A '1'/'2'` 打洞＋`'a'`
測速＋Host 5B 預打洞＋Client state 6 真實 ENet `CONNECT`→`VERIFY_CONNECT` 連上玩家 Host bot）。
第六輪關閉 **M-01（後半：Stage 4 進場後續伺服器端）**：(1) 查明 `sub_A48EB0` state 2→13→14 與
`CInterfaceLayer_Result::sub_7F7B80`
的結束鏈，實作 `7051→7052`、`7012`/`6200` 全員完成表決（＋Host 完成後 `--p2p-result-timeout` 保底）→ `8107{0}`
回房，並補齊
`8063`/`6085`/`6028`/`6029`/`4131→4132`/`8213→8214`/`8263(13B)→8264`/`8802→8803` 共 11 個 handler（第 14
個測試）；(2) 新增 `server/p2p_relay.py` 對稱 NAT 透明 UDP relay（雙向 `recv_cnt==0` 時重送 `32106→32107`，修正
`_host_endpoint_for` 優先採用 `recv_cnt>0`
實測打通位址以避免 CGNAT 同公網 IP 誤走區網；第 15 個測試以真實 UDP 驗證 relay 打洞、Host
預打洞、Client ENet 握手、遊戲中 `0xD1` Composer `1101` 轉發與 `8107` 釋放）。
第七輪關閉 **M-14（P1 持久化與密碼驗證）＋ H-01／H-03**：新增 `server/storage.py`（SQLite WAL＋PBKDF2-HMAC-SHA256 120k
iters，`asyncio.to_thread` 卸載避免阻塞事件迴圈），預設 CLI 落盤 `server/data/fs_server.db`；`register`
首次登入綁密碼、錯誤回
`1004(-3)`（`T_MSG_NET_008`）、停權回 `1004(-50)` 132B 自訂原因；`strict`
拒絕未知帳號；例行存檔不覆寫外部 CLI 的 ACL 修改且登入／GM 檢查即時
`load_acl`；`char_id` 改全服唯一遞增；當時曾保留的**已綁帳號 `on_1031`
相容創角分支**檢查離線撞名（非真實客戶端創角 sender；該未證實分支現已移除）；新增
`server.storage` CLI 與 `/passwd`（廣播前攔截防洩漏）／`/setgm`／`/ban`／`/unban`，並以 `--client-version`
統一版本檢查。新增第 16、17
個測試（兩次完整重啟持久化、並發外部寫入、錯密碼/停權/strict、KDF 邊界與自訂版本）。
**第八輪（M-11 實作前跨模組再三交叉稽核，基於 `fd16906`）**：以 `tcp_layouts.json` 全層綁定表反向覆查 `server/`
全部 handler 與 M-11
商城／背包／技能鏈，**推翻第七輪前「所有 P1 已結案」的結論**，並翻案 **M-04**：

1. **M-04 翻案 → M-16（P1）**：核定的 `1031` 用途是 Slot C 換服重認證，而非創角。可達 sender 證據包括 Channel
   `6082`（`sub_620760→sub_6208C0→sub_620B10`）、VSLobby `6082` 的 `v40==2`
   分支（`sub_A60CD0→sub_A72F90→sub_A71F70`），以及 base-layer 路徑 `sub_5FC230→sub_5FC500`；`sub_A8DCE0` 雖亦呼叫
   `sub_A71F70`，但 `show.py` direct callers=0；`pe.SECTIONS` section-aware 掃描全部 raw-backed PE sections 未找到
   VA/RVA 指標，`.text` 無 E8/E9 rel32 CALL/JMP，569 張 RTTI vtable 無 entry。這只排除上述靜態引用型態，計算／runtime
   dispatch
   未排除，故執行可達性仍未證，結論保留此限制。`button_create_character` 開啟本地 Win 8，真實創角走
   **`8716→8717`/`8051→8052`/`8043→8044` → Win 9 `8036→8037` → `6201→8037{2,rc}`**；已綁定連線上的 `on_1031`
   建角相容分支已移除；只保留新連線 Slot C 重認證。
2. **新增 F-17..F-23**：含 **F-17（P1 安全：未認證連線可經 `6010`/`6134`/`9184` 綁定 guest 帳號進大廳＋永久不輪替
   `ticket37` 可在 redirect
   過期後免密接管帳號）**、**F-18（P1：比賽中 P2P Host 離房未終止全場，星狀 P2P 失去權威 Host）**、**F-19（商城／技能層
   `5002` 吞掉 `type=0` 且無
   `40000` handler）** 等。
3. **M-11 RE 定案（§1.4）**：補齊兩階段購買第一段 **`6079`→`6080`**、即時餘額推送 **`6077`**、**`6070`
   同部位換裝必須鏈式先脫舊再穿新**、**`6068`
   卡片幣別（0=SP,1=BP）與 `6080`/`6069`/`6107` 下單幣別（0=BP,1=SP）順序相反**、以及 `itemshop.txt` ∩ `i<code>.bml` ∩
   `char_type` 0-missing 僅 **2,656** 件（舊韓服基本裝會通過現有 `filter_known_items` 卻缺模）。

**第九輪（窮盡式全量總盤點，基於 `13ada85`）**：逐行核對 `server/` 全部 5,747 行與 414 個客戶端常數 C2S
PID，**再次推翻「P1 僅剩
F-17/F-18/M-16」的結論**，新發現與勘誤如下：

1. **新增 P1 缺陷 3 項**：
   - **F-24（P1 崩潰）**：`AccountSession.current_char()`（`fs_server.py:225`）在空角色帳號（`chars==[]`，M-16
     `--no-auto-create-char` 必經）算出 `idx=-1` 並存取 `chars[-1]` → `IndexError`。
   - **F-25（P1 安全）**：外部 CLI `server.storage ban` 停權後，`1003/1023/1031` redirect 重連不呼叫
     `refresh_acl`（只讀記憶體
     `acct.banned`），**`on_6385` 更完全沒檢查 `banned`**；且 `_match_redirect_index` 步驟 3（`fs_server.py:970`）對**非
     loopback** 也允許僅憑「帳號名稱」在同 IP 60s TTL 內無憑證領走 redirect。
   - **F-26（P1/P2 功能）**：**密碼房整條鏈未實作**——房長 `button_change_pass` 送 `6053`（17/21B，`sub_81BD40`
     L500864–500896）無
     handler，`GameRoom.password` 恆為 `""`，`join_room` 完全不驗密碼；**M-07 由 ✅ 下修為 🔶**。（附帶勘誤：`8027`
     經查為 `PopCmpt`
     補償彈窗 `{2,flag,this+192}` 12B，**不是**密碼進房封包。）
2. **主流程核心子系統缺口補登**：**M-17（第九輪當時發現的比賽結算／經驗值／BP／勝敗／個人統計缺口；R13
   已完成伺服器端入帳主鏈，含 S2C
   `7071`→C2S `7072` 80B
   查詢鏈）**、**M-18（當時初列刪角／鎖角／改名／PCBang／VIP 角色管理 18 個 PID；後續完成核心並依最新 RE
   將球團改名與喇叭分流，現餘 10 個角色管理
   PID）**、**M-19（房間內快速背包／技能包、ActionSlot 商店／裝配 C2S
   `6880/6882/6884/6886/6888/6890/6892/6897`、自動配隊／自動匹配、觀戰開關
   `8750`；RE 已證明 ActionSlot 並非 `6116.extra_slots`
   購買鏈）**。該輪當時的實作確實未入帳；現況與殘餘見 M-17／D-15／D-17 表列。
3. **新增 P2/P3 缺陷 4 項（F-27..F-30）**：Lobby OnInit 每次送 `7415{-1}` 落入 UNHANDLED 且
   `/changeentrancepw`(`5505`)、GM
   `/kickall`(`5507`)、`/rt`(`40002`) 無 handler（F-27）；SQLite 同步寫入阻塞事件迴圈最長 5s 且例行存檔覆寫
   `ticket`、`busy_timeout=5000` 與 `timeout=10.0` 不一致（F-28）；創角／命名缺 4..14B、禁詞與 `guest*`/`System`
   保留字校驗（F-29）；`on_6081` 先把 `stage` 設為 `"switching"` 導致 `run()` finally 不發
   `6017 op=3`，大廳留下幽靈 3D 角色（F-30）。
4. **歷輪高估狀態下修**：**M-06、M-07、M-08、M-13、M-02** 由 ✅ 改為 **🔶 部分完成**；**H-02** 當時下修為
   **🔶**，後於 R14 加入
   `--channels-json` 與啟動校驗後結案為 **✅**；**H-10** 修正位置（無 `ENCODING` 常數，`"cp950"`
   字面值散落 5 處）；`protocol.py:226`
   註解「28 個特效 ID」實為 **30 個**；新增 **M-17..M-19** 使 M-01..M-19 全部明列於 §1 各表。
5. **硬編碼與疑慮擴充**：新增 **H-19..H-26**（Host 評選七元組權重、頻道 `[:10]`、`bw_kbps=128`
   三處重複、初始裝與 30 個特效 ID、KDF/SQLite
   參數、內部節拍、命名模板、BSS 全 0 假設）與 **D-15..D-18**（Game `70xx`/`8306` 結算鏈、Game `5002` chat_type、Host
   權威自報戰績信任邊界、密碼進房提交封包與同 NAT 0B `6385` 錯配）。

**第十輪（深度交叉複核：反向 S2C 對帳＋builder 欄位機器碼複核＋錯誤碼字串表核對，基於 `99cdc6d`）**：

1. **新 F-31（P1，潛伏八輪的大廳房間隱形 bug）**：`sub_719430 case 0`（L388942–389003）證實 `8002 subcmd=0` **切換
   `this+648=6`
   的欄位是 `@12`（`v50`），不是 `@8`**！`build_8002_begin` 把 `list_mode=1` 放在 `@8`、`@12`
   恆 0，導致真實客戶端一直處於
   `this+648=5`（`sub_7178C0` L388354–388361：`v26 = room_no - 10*page`，僅 `<10` 才渲染）。**自 `room_no=10`
   起所有房間在真實大廳列表完全隱形且無法進房，翻頁也因 `648!=6` 恆送 `{filter,0,1}`
   永遠停在第一頁**。同時推翻 H-08「可縮為 16B」的舊建議（必須維持 20B 並將 `@12`
   改為 1）。
2. **新 F-32 / F-33（錯誤碼語義錯置）**：以 `text.txt.utf8` 核對 `sub_708AE0`／`sub_61FB00`／`sub_818590`：① `join_room`
   **房間已滿回 `-6` 實彈「因被登錄在禁止目錄上，無法入場」（黑名單）**，應回 `-1`（`MATCH_052`
   該球隊已額滿）；`playing` 回 `-2` 實為「不能再進入被強制退出的球局」；② `on_6010` 未知／關閉頻道皆回
   `-1`（`MATCH_034` 頻道人數已滿，僅「頻道滿」適用），無角色回 `-6` 實為「會員帳號錯誤，請重新輸入！」；③
   `_start_room_game`
   拒絕開局回 **`6025{-1}` 實彈 `T_MSG_NET_012`「因虛擬IP問題，無法執行遊戲。」**。
3. **新 F-34（P2，`build_6033` 欄位顛倒）**：`sub_819BF0`（L499340–499371）證實 **`@16` 是 UI 狀態旗標（`v8`），`@20`
   才是
   `sub_mode → mgr+4768`**；`build_6033` 目前寫反（預設皆 0 未爆發，但會讓 F-20 傳入非 0 `sub_mode` 時失效）。
4. **新 F-35（P2）**：大廳聊天第 3 分頁（`sub_702D30` L381071–381074，`v459==2`）送 **`5001 chat_type=12`** 被 `on_5001`
   丟棄；`on_6012` 未限 stage，在 Room／Game 回 `6011` 但這兩層**無 `6011` handler**；聊天無伺服器端 rate-limit。
5. **密碼房 RE 完全結案（F-26／D-18① 翻案）**：客戶端**沒有**密碼驗證封包！`8002 @45`
   明文廣播密碼，`sub_706E70`／`sub_706C00` 開 `RoomJoin` mode 5／mode 2，由 `sub_84A350`／`sub_84A0C0` **客戶端本地
   `strcmp`**（錯誤只清輸入框不送包）。相容原版客戶端就必須接受「明文密碼對全大廳可見」的原版安全限制。
6. **新 D-19（P1 閃退陷阱）與大廳雙軌制**：預設 `button_roomview_radio=0`（`this+644=1`）走
   `8001/8002`＋`8005/8006`；切到新版
   `button_Filter_new`（`radio=1, this+644=0`）改走 **`3001→3002`＋`3007→3008`**。`objdump 0x706c29..0x706d8a` 證實
   `sub_706C00` 在 `this+648∉{1,2,3,4}` 時會解引用 **`NULL+8` 直接閃退**——不可對新版頁籤客戶端發送 `8002 subcmd=0`。
7. **新 H-27..H-29 與 M-17/D-15 補證**：`sub_5BA950` 確認寫入 4B bitmask（`7072`=80B 定案）；`objdump` 排除
   `7073/7075/8306`
   作為一般 Result EXP 表來源；第二十六輪更正：`sub_A2EAD0`/`sub_A2EB60` 是 logic→Game UI selectors 1/2/3，S2C
   `7052`→slot68 `sub_A2E090`→getter index5/selector8→`sub_69F1C0`→getter
   index13/selector1/2 的 dispatch 已追到；factory case13 建構 Result，但 getter runtime vptr 與官方 payload 未證；新增
   `RoomSummary` 五個 map preview 欄位按 signed-i16
   解讀、全負時整列隱藏（`0xFFFF` 為 stock sentinel；H-27）、明交握 `id=10/12` 客戶端恆 `len=0`
   但伺服器無上限且逐次重置 10s 計時（H-28）、RE 工具漏收
   base-layer `sub_5EB290` S2C
   PID 與迴圈寫入長度盲區（H-29；原估 60，現校正為 69）。**已排除假警報**：`parse_5001`（L1186 已有 `<9B`
   檢查）、全檔 30 個 `sub_5E8D70` 呼叫點（僅 `type=3` 帶 target）、`build_6017_add_user` 雙層 layout、`build_32100`
   參數序、`build_8024` 欄位皆核對無誤。

**第十一輪（P1-A 核心協定正確性與安全小修批次實作，基於
`249b691`）**：將第九～十輪盤點中「改動小但直接影響真實客戶端可用性與帳號安全」的 **15 個 F 項（13 項 ✅ 結案、2 項 🔶
部分完成）＋ 3 個 H 項（H-08/H-10/H-28 ✅）** 全數落實於
`server/protocol.py`、`server/storage.py`、`server/fs_server.py`：

1. **大廳與房間 wire 勘誤落地**：**F-31**（`build_8002_begin(club_tab=0, list_mode=1, page=0)` 改打
   `{0,0,club_tab@8,list_mode@12,page@16}`，維持 20B，修復真實客戶端 `room_no>=10` 全部隱形與無法翻頁；`on_8001` 舊
   `v48=` kwarg
   一併修正）＋ **F-34**（`build_6033` 改打 `{1,0,0,max_players,flag@16,sub_mode@20}`）。
2. **錯誤碼與開局／聊天分流**：**F-32**（`8006` 房滿 `-6→-1`；比賽中內部 `-2` 轉 wire `-1` 並補大廳 `5002 type=0`
   說明「比賽中」，房間不存在回
   `-1`＋`5002` 說明，`-2` 保留給強退再進 `MATCH_028`；`6009` 未知頻道／無角色／停權 `-2`、關閉頻道 `-30`、等級不符
   `-23`；查證 `-31` 顯示未翻譯佔位
   `NET_046` 故不用於 join）＋ **F-33**（非房長／人數未平衡／未 Ready 拒絕開局改發房內 `5002 type=9` 具體原因，不再誤彈
   `6025{-1}`「因虛擬IP問題」）＋
   **F-35**（`5001 type=12` 正規化為 `type=0` 對同頻道大廳廣播；新增 `--chat-min-interval` 預設 `0.35s` 伺服器端限流，GM
   指令不受限；`STAGE_ALLOW` 限制 `6012` 等層專屬 PID）。
3. **認證、票證輪替與即時停權**：**F-17**（移除 `6134/6099/6010/9184/6385` 全部 `guest_*`
   後門；未認證非白名單 PID 直接 flush
   後斷線，`PRE_AUTH_PIDS` 補上 Slot C 重連必需的 `1031`；每次 `_do_login` 輪替 `ticket37`＋`session_token` 並以
   `clear_redirects_for_account` 作廢舊 redirect；`1003` 僅在攜帶 ticket/token 時才走 Slot B/C
   interlock，純密碼登入不再因
   loopback 帳號名 fallback 搶走 pending redirect；`1023`/`1031` 於 redirect 過期後分別僅認當次 `session_token`／當前
   `ticket37`）＋ **F-25**（`1003/1023/1031/6010/9184/6385/_enter_lobby` 全部入口先 `refresh_acl` 再查 `banned`；帳號名
   redirect fallback 限 loopback／`--allow-insecure-reauth`；非 loopback 0B `6385` 預設對任何 pending redirect 回
   `1024(-1)` 且不消耗；明確啟用 `--allow-insecure-reauth` 才允許單一 pending
   account，多個不同帳號仍 fail-closed，緩解但不消除 D-18②
   身份缺口）。
4. **資源邊界與明交握**：**F-22 / H-28**（明交握 `10/12` 嚴格要求 `len==0`，整段 `10→11→12` 共用單一 `handshake_timeout`
   deadline
   不再逐次重置；新增 `--max-c2s-payload` 預設 `16384`B（最大靜態 C2S
   `20002`=2049B），超限於讀 body 前即斷線，body 讀取另設
   `min(idle_timeout, 10s)` 上限；`STAGE_ALLOW` 狀態白名單；`_enter_lobby` 檢查 `_bind_account` 失敗回
   `1024(-2)`；`15001`
   固定 197B，`@127` 是由 stock-client sender 複製的密碼，register/strict 經 `authenticate_login`，open 模式另有遠端
   gate；loopback smoke 不等於 stock-client runtime（M-15））。
5. **狀態一致性、命名與字串安全**：**F-24**（`current_char()` 改回傳
   `Optional[CharSummary]`，全站消除裸鏈式解引用；`create_room`/`on_8005`/`on_40001`/`on_6010`/`_enter_lobby`
   空角色安全拒絕）＋
   **F-18**（比賽中當選 P2P Host `host_account` 離房／斷線立即 `end_room_game`→全員 `8107` 回房並移交房長）＋
   **F-30**（抽出冪等
   `_leave_lobby_presence()`，`on_6081` 在改 `stage="switching"` 前先對大廳廣播 `6017 op=3`；被踢回大廳的
   `_leave_current_room` 恢復 `_in_lobby_presence=True`）＋ **F-21 / H-10**（斜線指令改 `parts[0]` 精確比對使 `/banana`
   等一般發言不被誤吞；`/ban` 對自己亦送出停權通知後 `_close_after_flush` 乾淨斷線；新增 `ENCODING="cp950"` 與
   `truncate_cp950_bytes` 供
   `cstr`/`build_5002` 999B 上限共用，不留懸置 Big5 首碼；`verify_password` 改用 `password_bytes` 嚴格拒絕 >32B 不再
   `[:32]`
   截斷）＋ **F-29 / H-25**（集中 `validate_account_name`/`validate_char_name`：角色 4..14 CP950 bytes、帳號
   1..40B，禁控制字元與 `/\:*?"<>|`，保留 `guest*`／`System`／`Unknown`；`_unique_char_name` 改按 CP950
   bytes 截斷後綴，兜底改
   `Plr{uid}` 恆 ≥4B）＋ **F-19 / F-27（部分）**（房內 GM `40001 op=1` 改等級後廣播完整 `6017 op=1` 刷新名單；新增
   `on_7415` 僅記錄
   query、不發 wire reply、`on_5507` GM `/kickall`→`5508{i32 1|0}` 踢同頻道非 GM）。

**第十二輪（再三交叉確認總盤點與 P0/P1／低成本 H 修復，基於 `6f4edca`）**：以 AST 對帳全部 **40 個 `ServerConfig`
欄位**（修復前 `p2p_net_type` 等
9 欄未接 CLI）、全部 `build_*` 呼叫點 `sig.bind` 零參數錯誤、`STAGE_ALLOW`（現 42 項）與 72 個 `on_<pid>`
handler，並對 Room click／Result「回大廳」／Game
`button_exit`／`sub_A28430`／`sub_A2C910`／`sub_5969A0`／`sub_818590`／`sub_B0BE80`／`sub_702D30`／`sub_AEC030`
做反組譯與 `objdump` 交叉驗證。**推翻三項歷輪已標 ✅ 的推論**（F-33 僅回 `5002`、M-02 以 `8064` 回大廳、離房對大廳送 47B
`op=2`），並新立
**F-36..F-41（6 項全數 ✅）**：

1. **F-36（P0 崩潰／競態，推翻 M-02「`8064` 回大廳」）**：`sub_A2C910` 在一般玩家（`dword_11B687C==0`）於 L745355–745358
   `v48=0; goto LABEL_13`，`case 8064`（L745382）將 `(1, NULL)` 推入佇列，消費者 `sub_5969A0` 於
   **`0x596B4D: mov edx,[eax]`** 無 NULL 檢查 → 必閃退。且 Result「回大廳」`sub_7F7B80`（L485772–485774）**先送
   `7012{1}` 再送
   `4001`/`8007`**（`sub_8043B0` L490726/490734），`7012` 可能先把伺服器 stage 轉為 `room` 而舊碼回 `8008`（Game 無
   `8008` handler）。現所有回大廳路徑（Room `8007`/`4001`、Result `7012` 後 `4001`/`8007`、Game `4001{1,0}`
   L628520、觀戰 `8063` L336412、被踢後自送 `8007`）**統一回 `4002{0}`**：Room 同綁 `sub_81AE40`，Game `sub_A28430`
   L744070 → vtable+332 `sub_982FE0`（L665324）→ event 39 → `sub_933F60`（L628231）→
   `sub_936830`（L629313）清三層並推入真實
   BackGround[14]＋Lobby[2]。
2. **F-37（P1 大廳 3D 頭像幽靈／消失）**：Lobby `sub_B0BE80` 與 Room `sub_813C60` 共用同一 `CObserverSystem`
   單例；舊碼進房未從大廳移除頭像（大廳其他人看到已進房者仍站在場邊），離房改送 47B `op=2`
   對已被移除或從未建立的節點會被忽略（被 `/kick` 者更完全沒送）。現
   `create_room`/`join_room` 對同頻道大廳 peers 先送 **`6017 op=3`（23B）** 再送
   `8002`；`leave_room`／被踢回大廳對大廳 peers
   送**完整 `6017 op=1`**（`chief=0/ready=0/slot=0`；空房刪除時排在 `8002{3}`+`8002{4}` 之後）；本人回大廳送 `8001` 時以
   `op=0→1×N→4` 同步**僅含大廳玩家**的名單。
3. **F-38（P1 大廳 GM `/kick` 被階段閘門吞掉）**：`sub_702D30`（L380982–381005）在大廳對 `/kick` 送同一個 15B `5503`，舊
   `STAGE_ALLOW[5503]={"room"}` 直接丟棄。現放寬為 `{"lobby","room"}` 並於伺服器端強制 `_is_gm()`：非 GM 回
   `5002 type=0` 拒絕；GM
   對同頻道非 GM 目標送系統提示後 `writer.close()`（Lobby 無 `4006` handler，不可誤送 `4006`）。
   4. **F-39（P1 UDP DoS／反射防護）**：① `p2p_relay.py` 舊 `_SideSocket` 以 `if allowed and ip not in allowed`
   檢查，空白名單會 fail-open；同 key pair 重用也須清除上一輪學到的 endpoint。現空白名單 fail-closed、pair reuse 清空
   `peer_addr`，`RelayPair.close()` 關閉 transport 並清空 `peer_addr`／`ports`；relay 每個 ingress datagram 上限
   4,096B；② `p2p_enet.py` 區分 half-open（未收 ACK）與 established peer：每 IP 最多 **16** half-open、全表預設
   **512**（滿表優先逐出最舊 half-open，不踢 established），閒置回收分層 **5s／20s**，並加入 4,096B datagram
   ceiling、probe rate bucket 與可靠佇列上限。
   5. **F-40（P1 `32103` 偽造位址 → `32106`
   打洞反射）**：`sub_AEC030`（L835183–835193）收滿 5 次 STUN 回包直接複製伺服器觀測 IP:port 作
   `pub_ip:pub_port`，僅逾時才 fallback 複製 `loc_ip`（L835141–835147）；但改機可任意填 `pub_ip`/`loc_ip` 誘使全房經
   `32106`
   對受害者發 UDP。現 `_normalized_endpoint` 將 `pub_ip` 釘回 canonical IPv4 TCP peer，並要求非零 `pub_port` 命中 30s 內
   ENet STUN 端點實際觀測的 `(handshake seq, TCP peer IPv4, UDP source port)`；`loc_ip` 僅保留明確 IPv4
   RFC1918、loopback、link-local、CGNAT 網段或同一 TCP peer IPv4，其餘（含 IPv6）清空。Static client evidence shows
   AF_INET sockets and `char[16]` endpoints; native IPv6 TCP peers fail-close rather than producing truncated, unusable
   P2P addresses. IPv4-mapped IPv6 server socket peer strings are canonicalized to IPv4.
4. **F-41（P1 房長按鈕永久鎖死，並翻案 F-33「僅回 `5002`」）**：房長按開始（L504078）或 5s 自動開局（L492904）會先設
   `Room+1853=1`
   並**同時停用開始與離房鈕**；`sub_818590`（L499024–499041）對**任意 `res!=0`** 都會將 `Room+1853` 歸零並重啟按鈕（僅
   `-1..-7/-10`
   有彈窗字串）。舊 P1-A 拒絕開局只回 `5002`、交握失敗／逾時／非房長中途離房只回 `5002`、交握中 `6046`
   被忽略，皆讓房長永遠無法再開始或離房（只能斷線）。現拒絕開局回
   `5002 type=9`＋**`6025{-8}`**（無彈窗解鎖）；`_abort_room_start` 統一於交握失敗回 `5002`＋**`6025{-1}`（STUN/ENET）或
   `6025{-2}`（無回應／逾時）**，於房長 `6046` 取消或房員中途離房回 `5002`＋**`6025{-8}`**。
5. **H-13 ✅ ＋ H-18 CLI 補齊**：新增
   `--handshake-timeout`、`--idle-timeout`、`--p2p-init-timeout`、`--p2p-stun-timeout`、`--p2p-punch-timeout`、
   `--p2p-speed-timeout`、`--p2p-host-timeout`、`--p2p-client-timeout`
   與 `--p2p-net-type`（限 `2`）；**40/40 `ServerConfig` 欄位全數於 `main()` 接線**（42 個 CLI dest＝40
   config＋`--no-db`/`--verbose`）。另 `server.storage passwd --create` 補上 `validate_account_name`（保留字／非法字元回
   exit code 2）與 `unique_char_name` 自動改名防撞。
6. **本輪交叉排除之假警報（詳 §2.2 第 6 項）**：Room click 同送 `4001`+`8007`、`Game+972`/`7065` P2P 歸屬、`1031`/`9184`
   閘門、`6025`
   雙送競態、`room.relays` 殘留、`4015` 實為 MVP 投票（非投降）、PBKDF2 已 `to_thread`、短封包 `struct.error`、H-17
   `max_packet`
   其實已於 `p2p_relay.py:82` 接線等 17 項均查證排除，不誤改。

**第十三輪（P1-B／P1-C 主鏈＋M-17 比賽結算＋F-23/27/28/D-05）**：針對第十二輪路線圖的 P1-B、P1-C 與 M-17 主鏈完成實作與
RE 複核，並修正兩處舊文件／舊碼張冠李戴：

1. **`server/catalog.py`（H-22 ✅）＋`curse.txt`（F-29 補強）**：直接掃描全 **811 個 `.pak`**（`itemshop.txt` ∩
   `i<code>.bml` XOR 0xFF ∩ `<character type>` `<mesh>/<texture>` 0-missing），載入 **2,133**
   件資產齊全道具（男 1..3 可用
   1,946、女 4..5 可用 2,100）、**232** 筆技能／訓練（type1 訓練 96、type2 技能 56、type3 freestyle 80）與 **584** 個
   `curse.txt`
   禁詞（過濾單字元標點）；`known_item_ids`／`filter_known_items`／`default_items` 全面改走 catalog。
2. **M-16 創角主鏈 🔶**：`8716→8717`（`<hi>`＋39B×n `669320`）、`8051→8052`（`<hi>`＋54B×n `<i23s3i7hB>`
   `668E70`，ChangeAvatar type15 僅 GM state=1）、`8043→8044`（104B `<26i>` `66A070`）、Win9 `8036`
   sub=0（→128B）／sub=1（34B→`24+4n`B）／sub=2（73B 檢名→`8037{2,rc}`）／sub=5（20B→`{5,allowed}`）與最終
   `6201`（8B）→`8037{2,1}`；`@31` 為 `face_idx`、skin 另存，新增 `char_name_error_code`（`-3` 長度／`-4` 禁詞／`-5`
   符號／`-7`
   空白；伺服器另回 `-1` NOCASE 撞名、`-6` 特殊角未滿 Lv16、`-10` 滿 3 槽）與 `--no-auto-create-char`。尚缺 4 個創角分支
   sender：`8053`（Win 8 `CreateChar_Special1`）及 `8502/8506/8508`（`CreateChar_PCBang`）；第五十一輪已將原誤列的
   `6426/6428/6486/6501/7105` 依 client source
   owner 重分類至 M-10/M-12，不把社交／名單 UI 當創角缺口。空帳號實機導向（D-14）仍待 M-15。
3. **M-18 角色管理核心 🔶＋重大勘誤**：①
   **`6393`（19B）不是刪角封包**——`button_character_left/right`（L279747–279750）→`61E2E0(1/2)`→`61E400`→**`615380`**
   僅為輪播聚焦通知（全檔無 S2C `6393/6394` handler），舊 `on_6393` 轉呼刪角已在 R13 改為**僅同步
   `selected_char`、不回包**（測試以
   `6393`＋`8716→8717` barrier 斷言不刪角）；② 真正刪角為 **`8038`（15B name，`623B20`）→ `8039`（12B
   `<3i {rc,a1,slot0}>`，`622260`）**，成功以 `slot0+1` 刪 map key，前置需 **`8498`（24B
   `<6i {0,0,0,1,0,0}>`，`5EEDF0`）** 開放刪角鈕（於 `6134→6135` 後與刪角成功後推送）；③ **`622260` 尾段送的 `8307{120}`
   是 PCBang
   查詢**（`PopupCash` mode 4 `78EA10` 亦送），對應 **`8308`（`623090`）實讀 8B `<2i {120, pcbang@4}>`** 設
   `mgr+6596`（靜態
   `min_len=26393` 係把重賦值後的 `result=mgr` 誤當 payload），`on_8307` 回 `8308{120,0}`；④ `6211→6212{-1}` 解鎖鎖角
   UI、`8310→6222`＋`6220{0}` 回空補給摘要；刪角即時 `save_async` 落盤並修正 `selected_char`。
4. **M-11 商城／背包／技能主鏈 14 PID 🔶＋F-19／D-05／F-21／F-28**：獨立
   `_SHOP_STAGES`（`itemshop/myitemshop/skillshop/myskillshop`），`STAGE_ALLOW[6061]` 放寬為 `_LOBBY_OR_SHOP`
   允許店間直切；進店先撤大廳 3D 頭像（`6017 op=3`）、離店／回大廳重掛完整 `op=1`，`_send_system`／`broadcast_system`
   對商城四層改送
   **`5002 type=3`**（D-05 ✅），`lobby_peers()` 不再誤投大廳廣播。ItemShop／MyItem：`6066`（每頁 15、39B entry＋尾
   1B）、`6068`（110B entry、≤74/包尾端追加；**勘誤：顯示閘門在 `@93=S[36]`＝49+11×4，非 `@89`**；`@49` 卡片幣別
   `0=SP,1=BP`、`@53`
   價格、`@77` 已購標記）、`6095→6096`、`6079→6080`（成功 61B／失敗 8B）；**`6069` 官方自購為
   `{op@0, -1|coin@4, item_code@8, u8 color@12, i32 opt_cnt@13, ...}`**（`@4` 幣別 `0=BP,1=SP` 與 `6068`
   相反），以「`@8 in catalog.items` 且 `@4 in (-1,0,1,2)`」無歧義相容舊測試 `{op,code@4,coin@8}`；**`6070`
   ItemShop 固定 16B `<4i {op,rc,item_code,-1}>`**（`6D7CB0` 將 `@8` 交 `5E9BF0`
   查名，舊 12B 會把 code 誤當 rc），**MyItem 鏈每步
   `<3i {op,rc,item_code}>`（`@8` 為 code 非 uid）**＋op≤1 附
   `{u8 eq,u8 b188}`，同槽換裝先脫舊再穿新。SkillShop／MySkill：`6106`（16B hdr＋每頁 6×36B）、`6107→6108`（前置未學
   `-3`＋`req_id`）、`6113→6114`、`6115→6116`（`dword_11B6820==0` 精簡
   18B＋8B×n，`min(20,5+extra_slots)`）、`6117/6119→6118`＋補推 `6116`。所有交易後補推
   **`6077{0,sp,bp}`**＋`6011`，貨幣改為**逐角色
   `ch.bp/ch.sp`**（新角 `DEFAULT_NEW_CHAR_BP=5000`、SP=0），`owned_items`（uid 自 `INITIAL_ITEM_UID=100_000`
   起，載入時同事務重鑄 `<100_000` 或跨角重複 uid）／`learned_skills`／`equipped_skills` 延續於 **schema v3**（schema v2
   起的持有物／技能欄位保留；v3 增 Unicode identity keys），runtime 的帳號／角色／道具 ID
   reserve、ACL／撞名查詢及寫入均由 `asyncio.to_thread`
   卸載；寫入先 `acct.snapshot()` 再走 `save_async`／`flush_dirty_async`（F-28）。R14 另已完成 Room `5060→5061`
   快捷裝／卸（拒絕出售及比賽中換裝，並以 `6017 op=1` 刷新）。**殘餘**：送禮 client route `6093→6094→6079{3}→6080`
   與 PopupPresent `6069`
   確認／`6070` gift reply 尚無可信 server 實作（§1.4；`6073` 是另一組 4B `{i32 0}` item/original-view UI
   sends，非送禮）；期限／數量／選配商品語義未實作；ActionSlot 商城／持有／裝卸 C2S
   `6880/6882/6884/6886/6888/6890/6892/6897`（M-19；對應 S2C `6881/6883/6885/6887/6889/6891/6893/6898`，RE 證明與
   `6116.extra_slots` 不同）、真正付費 `extra_slots`
   商品／購買封包尚未定位；D-12 靜態 RE 已證 d12 在符合條件的 renderer 分支控制 item-lock button／sell
   visibility（0=可鎖定且可出售；非零=鎖定鈕停用並隱藏出售），`d13==10` 顯示「此物品為特殊角色專用道具」、`period_type`
   分支供應期限文字，`b188==2` 改變
   accessory-check button state；`d8` 在 `button_sell` 確認文案顯示出售可得的遊戲貨幣數值；本地 `6066` 已以
   `ShopItem.sell_bp` 回
   `d8`、以 `OwnedItem.locked` 回 `d12`；`6213→6214{rc}` 僅接受精確 `{uid,item_code}`
   並鎖定角色目前持有的相符道具，成功後允許
   MyItemShop／Room quick-bag 的 `6065` 刷新；schema-v2 的 optional 第六欄保存 lock bit，舊五欄 rows 預設
   unlocked；`6069 op=4` 對 locked item 回非零 rc、不退款且不移除。這只令本地 quote 與本地 `sell_bp`
   policy 一致，不宣稱官服公式；真實 Windows UI 與官方 policy 留待 M-15；Room GM `40001 op=4/5` 本地 SP/BP 更新已由共用
   `6077` pre-dispatch 收口（F-19）；Room 的 `40000`
   回執仍不可見，但不影響餘額同步。
5. **M-17 比賽結算 🔶＋D-17**：`parse_7072` 嚴格驗 **80B
   `<14i f 5i>`**（`A2A940`），拒 NaN/inf、`sec∉[-1,86400]`、counter
   超出 `[-100,100000]`；每局每人只收一次，`end_room_game` 以 `roster_snapshot`＋`settled_seq` 保證**每 `game_seq`
   最多入帳一次**（`abort=True` 如 Host 中離不發獎）。`_settle_match_now` 依實際牆鐘與
   `--max-match-play-sec`（預設 900s）夾上場秒數、按
   `--max-stat-per-min`（預設 8.0）夾各項數據、`--max-match-team-score`（預設 200）夾隊分，並對實際 P2P Host 自己的逐人
   `7072` 得分套 `2×cap` 上限；這是本地防濫用政策，不是 ±6 Host/Client 分數交叉核對或非 Host 共識 fallback。
   需至少一人上場 ≥20s
   且雙方得分非平手才判勝負；入帳 EXP（`EXP_BASE_TO_LEVEL=600`＋`180×(L-1)`，封頂
   **`MAX_CHAR_LEVEL=45`**）、BP、W/L、season、points、`play_time_sec`、`stat_totals(14)` 與資訊卡
   `stats22(22)`（`6039 @137` `<HHiHii>` 帶入 level/pt），非空入帳才 `save_async` 並推
   `6077`＋`6017 op=1`／`6011`。殘餘：官方
   EXP 表屬官服 DB（現為伺服器自訂曲線）；S2C `7052` 的靜態下游 selector1/2 dispatch 已追到 `sub_A2E090`→getter index5
   selector8→`sub_69F1C0`→getter index13 selector1/2。factory case13 建構 `CInterfaceLayer_Result`，case55 建構
   `CInterfaceLayer_ResultPractice`（slot40=`sub_950710` 空本文）；manager getter index13 的 runtime vptr 尚未證。若
   receiver 為 Result，slot40 parser `sub_7FF510` 不檢查 `a4`；首個 u16@0=0 且兩名單 count=0 時 selector1 讀
   2+4+4+50=60B，selector2 加兩個33B名稱區塊為126B。官方 payload layout／欄位來源未還原，server 仍回0B
   placeholder；Result EXP／`PopupLevelup` 仍待 Windows 實機，另保留 Host 自報信任邊界（D-17）。
6. **F-20 🔶／F-23 ✅／F-26 ✅／F-27 ✅／F-28 ✅／H-13 擴充**：`on_6032` 保存 `game_type`（16→0，夾 0..7）與
   `sub_mode`（夾
   0..15）並依序播 `6033→8024`＋`8002(2)`（R14 已修 `6040{0}`；第二十輪已將 `8080/8082`
   由「清單排序／篩選」更正為房卡詳情 overlay query，保留
   echo placeholder，詳 D-07／F-20／M-08／H-09）；v1→v2 原地遷移 `accounts`/`characters` 為
   **`COLLATE NOCASE`**＋查名／GM／斜線指令 `casefold`（F-23）；`on_6053`（房長 17/21B）→**`6054` 僅 17B
   `char[17]`（`836CC0`，無 rc）**＋`8002(2)` `@45`
   明文同步（F-26）；`on_5505`（`/changeentrancepw`，房長限定未開局）→**`5506{1|0}`（`722670`）**＋`6054`＋`8002(2)`，
   `on_40002`（15B
   `/rt`，無 `40003`）於等待中由房長重播
   `6174`＋`8002(2)`，GM 則將同頻道房內目標拉回大廳（F-27）；runtime 帳號／角色／道具 ID reserve、ACL／撞名查詢與
   `save_async`／`flush_dirty_async` 均卸至 worker thread；寫入以原子快照、不覆寫既有
   `ticket`，`DB_BUSY_TIMEOUT_MS=int(DB_TIMEOUT_SEC*1000)`（F-28）；`ServerConfig` 增至 **46 欄全數接 CLI**（新增
   `--no-auto-create-char`、`--stat-collect-timeout`、`--request-stat-report`、`--max-match-play-sec`、
   `--max-match-team-score`、`--max-stat-per-min`），`on_40001`
   等級變更改用 `dataclasses.replace` 避免遺失 R13 新欄位。

第二十二輪歷史基線：`python3 -m py_compile server/*.py tools/re/*.py`、RE tests **17/17**、smoke **33/33**（無
ResourceWarning）、`audit_coverage.py` 均曾通過；這些是歷史結果。第二十三輪本次完成 M-18
PID 歸屬校正與 RE 表語義更新後，重跑 RE tests **17/17**（`test_analyze_tcp` 11/11、`test_switchwalk`
3/3、`test_text_sidecars` 3/3）、`audit_coverage.py`（全量
305 PID 差集與 Table A 62/243 分組、259/46 鄰接統計通過）、`python3 -m py_compile tools/re/*.py`，並成功重生 TCP/P2P
附錄。未改伺服器邏輯，因此本次未重跑 server smoke；33/33
為前次伺服器測試基線。`build_inventory.py`、`build_tcp_report.py`、`gen_docs_tables.py` 均成功；C2S 954 發送紀錄中
**825** 筆
loop-aware 靜態長度；inventory 已知長度 **805/805** 一對一相符、另解出 **20** 筆、0 矛盾／越界；S2C layer/global **501
PID**（429
有直接讀取、72 無直接讀取），另有 base **69 PID／70 actions**（47 重疊、22 base-only、523
union，不推定逐層呼叫）；Appendix B 完整列出 **104 個依
PID 分組的 symbolic bounds**。`python3 tools/re/audit_coverage.py` 全項通過（含 line-count/test-count
consistency、F-19、6883 與全部 symbolic formulas）；C2S 1031 bound-session 行為、fresh 171／173B 拒絕與 M-16 8036
建角回歸通過；程式碼／文件 whitespace scan 排除保留原始行尾的 manager
sidecars 後通過，sidecars 轉碼重跑前後 byte-identical。

第二十四輪 M-19 ActionSlot client flow 補證：`6887` 的 `type==1`／其他清單分流供 `button_skill_equip` 取 action
id 並送 6892 flag 1；`6889/6891` 經 radio index 5–9／15–19 顯示在兩組清單，`button_skill_remove` 取所選 id 並送 selector
1／2、flag 0。完整
`sub_769B10` 確認 6892 bytes `u8 selector@0, u8 button flag@1, i32 action id@2`；selector 1 另送
`u8(++v14)@6`（7B），selector 非 1 為 6B；remove 對可見 index 5–9 發 wire 值 1–5，equip 掃 internal stride-3 list 的首個
`*i==-1` 並送 index+1（未找到為 0）。這只證明 client sender 編碼，不能推出 server
semantics 或成功交易。圖示路徑差異亦已釐清：持有列 helper `sub_768000` 用 `ActionSlot/a<id>.png`，裝配清單 helper
`sub_769080` 用 `ActionSlot/as<id>.png`；`ActionSlot.pak`
兩種均有 150 個 PNG、id 集合相同，僅據此區分 client 資源路徑、不推論圖像語義。UI XML 各五個控制位置不代表 wire
count／server 上限；`6887` value
的秒數格式化不確定到期／剩餘語義，`2+9N`／`2+8N` 仍是 reader 下界。新增 sender/layout/path regression 與 audit
assertions；RE **21/21**（`test_analyze_tcp` 15/15、`test_switchwalk` 3/3、`test_text_sidecars` 3/3）、coverage
audit、`py_compile` 及 M-19 targeted smoke **1/1** 通過；全量 smoke 33/33 為前輪結果（本輪未改 server
logic）。缺商品／價格／付款及逐角持有裝備資料，`6882/6884/6892` 仍不新增 server 寫入行為。

R13 歷史基線（已由 R14 取代）：`python3 -m py_compile server/*.py`
全綠；`python3 -W error::ResourceWarning -m unittest server.test_smoke -v` **28/28 通過（43.930s，零
ResourceWarning）**（新增 **4 個 R13
專項測試**：`test_r13_create_and_delete_char_chain`、`test_r13_itemshop_and_myitemshop`、
`test_r13_skillshop_and_myskillshop`、`test_r13_room_modes_passwords_and_match_settlement`）；`gen_docs_tables.py`
`TCP_SEM` **更新 24 筆＋新增 17 筆（共 41 筆，總計 237 鍵）** 並重新生成附錄 A/B（附錄 C 無變動）。

~~舊基線（第十二輪）~~：`python3 -W error::ResourceWarning -m unittest server.test_smoke -v`
~~24/24 通過~~（已由上方第十三輪
28/28 取代；R12 新增
`test_r12_result_golobby_race_and_avatar_sync`、`test_r12_handshake_unlock_and_lobby_gm_kick`、
`test_r12_p2p_guards_cli_and_storage`）。

~~舊基線（第十一輪）~~：~~21/21 通過~~（已由 R12／R13 取代）。

> **行號解讀**：`FreeStyleU_DEVM.exe.c` 的 `L...` 是隨倉庫反編譯輸入固定的來源行號；歷史 issue 內 `server/*.py` 的
> `L...`
> 可能指撰寫該筆時的舊快照，後續擴充會漂移。定位現行程式請以模組／函式名稱及目前 workspace 原始碼為準，
> 不要把舊行號當作當前位置。

| ID | 嚴重度 | 問題 | 客戶端證據 | 真實客戶端影響（修復前） | 狀態 |
|---|---|---|---|---|---|
| F-01 | **P0** | `build_8024` 只送 **101B**，漏掉 `@4` 的 `i32`（應為 **105B**） | `sub_8132F0`（`0x008132F0`, L496632, L496669）；`objdump 0x813351..0x81339d` | 房名左移被吃掉前 4B、後續欄位全部位移 −4B；`mgr+4752`（最大人數）讀到 `@86` 的 `room_kind=0` 變成 **0**，`sub_82BA60`/`sub_829260` 槽位重排錯亂 | ✅ |
| F-02 | **P0** | `GameRoom.can_start()` 強制要求非房主 `ready`；但 client 僅在 effective `m_Readybutton != 0` 時顯示 Ready 並可送 `15301`；`=0` 分支會被 server 的強制 Ready 阻塞 | `sub_829260`（`0x00829260`, L506408, L507268–507320）；`sub_81BD40`（L504045–504097）；profile block 對 `0x11B690C` 的 store 在 `0x005C97A6`，但 ordinary `sub_5C8FB0` entry 會跳過該 block（見 §3.2／13 章 §4） | effective flag 為 0 的 client 1v1 以上可能無法開局；本地 `.opt` 缺席與 BSS 初值均不證明 runtime effective value | ✅ 新增 `require_ready=False`（`--require-ready`）；只在各 client 的 effective flag 經驗證非零時才可要求 Ready |
| F-03 | **P0** | `on_6046` 把 `6046` 當成「開始遊戲」 | `sub_812240`（`0x00812240`, L496327）：`a1==1` 送 `6022`，`a1==0` 送 `6046`；`sub_812240(0)` 僅由 `button_gamepause`（L504234）與彈窗 event 32 取消（L508755）呼叫 | 任何人（含非房主）送 `6046` 或按暫停／取消彈窗都會誤觸發開局 | ✅ 改為只記錄，不開局 |
| F-04 | **P1** | `on_6099` 在背景鏈式預載每個角色槽時覆寫 `acct.selected_char = slot` | `sub_61E880`（`0x0061E880`, L280439）自動鏈式送 `6099`；Channel UI `button_multiplay`（L279433）送 `8740`（0B）；`sub_6320D0`（L289954）送 21B `6010`（`i32 channel_id`＋17B tail） | 協定**沒有任何「選角」封包**；多角色帳號永遠被鎖定在最後一個拉取的槽位，`6009 @4` 與客戶端 `mgr+4057` 名字不一致，進大廳後找不到自己 | ✅ 移除副作用 |
| F-05 | **P1** | 房間聊天誤標為 `chat_type=2`（實為社團），未實作隊伍聊天 `4` 隔離 | `sub_825E40`（`0x00825E40`, L504648）：分頁 0→`9`（L506268）、分頁 1→`2`（L506258，需 `sub_654B40(mgr)+200 != 0`）、分頁 2→`4`（L506263）；Room handler `sub_819DD0`（`0x00819DD0`, L499377, L499800–499885） | 客戶端實際送 `type=9`；若對 `type=2` 廣播，客戶端會在 `mgr+4819==0` 時寫入 `textscroll_chat_club`（社團欄）而非房間主聊天欄；隊伍聊天會洩漏給敵隊 | ✅ `9` 全房、`4` 同隊、`2` 回未支援提示 |
| F-06 | **P1** | `RoomSummary` 把 `max_players` 塞 `@62`、`cur_players` 塞 `@90` | `sub_7178C0`（`0x007178C0`, L388270, L388381）：`@90 → Value[20]` 是**地圖縮圖 sprite 顯示開關**；一般大廳列表不渲染人數 | `@62/@90` 語義錯誤；當 `cur_players==0` 時地圖縮圖反而消失 | ✅ `@62=0`、`@90=show_map_thumbnails(1)` |
| F-07 | **P1** | `on_8001` 只在 `filter==0` 時翻頁；但 `list_mode=1` 讓客戶端翻頁改送 `filter=1`（房號游標） | `sub_714170`（`0x00714170`, L387022, L387150–387180）：`this+648==6` 時送 `filter=1, @4=最後房號±1, @8=dir` | 房間超過 10 間後，客戶端按「下一頁／上一頁」永遠只看到前 10 間 | ✅ 實作房號游標上下頁（**惟第十輪發現 `8002 begin @12=0` 使真實客戶端未進入 `648=6`，見 F-31**） |
| F-08 | **P1** | Lobby OnInit 無條件送 `6012{0}` 與 `6167`，伺服器完全無 handler | `sub_6EE640`（`0x006EE640`, L370084）：`6012{0}`（L370558）→ `6011`（`sub_70D5E0`, L384308）；`6167`（L370564）→ `6168`（`sub_7209B0`, L391697） | 每次進大廳產生 `UNHANDLED`；師徒旗標 `mgr+5715` 未明確歸零；本人完整角色同步請求無回應 | ✅ 第四輪起回完整 `6011(@0==1)`（`87+4n` B，見 M-03）與 `6168{i32 -1}`（無師徒） |
| F-09 | **P1** | `on_6010` 不檢查頻道存在性以外的條件（未知頻道回 `-6`、不查 `is_open`/人數/等級）；`on_1023` 重連後誤設 `stage="lobby"` | `sub_6317E0`（`0x006317E0`, L289751, L289800）：等級不在 `[chan+56, chan+60]` 彈 `T_MSG_MATCH_018`；`sub_61FB00`（L281143+）：`-1→T_MSG_MATCH_034`、`-6→T_MSG_CHAR_010`、`-23→T_MSG_MATCH_018`；`sub_620DF0` 回 Channel 層 | 可進入關閉／等級不符頻道；回選角畫面的玩家仍被 `lobby_peers()` 當成在大廳，會收到大廳 `6017/8002/5002` 污染 Channel dispatcher | ✅ 補齊閘門與 `stage="channel_select"` |
| F-10 | **P1** | 已在房間內再次收到 `8005` 時，原實作會靜默 `leave_room` 但不回 `8008`，客戶端仍停在 Room UI | `sub_708AE0`（`0x00708AE0`, L382170）；`sub_81AE40`（L500003） | 伺服器把人移出房間，客戶端畫面卻還在舊房間，狀態永久不同步 | ✅ 拒絕並回 `8006(1, -31)` |
| F-11 | **P3** | `test_smoke.py:434–436` 以 `len(p8024)==101`、`@82==6` 自我驗證錯誤 layout（假陽性）；`server/README.md` 宣稱 `4003/5503/6038` 已實作回執（實為 `LOG.info` 空殼）；`tools/re/pe.py` 用 `VA - 0x400000` 讀取 `.data` BSS（`>=0x11A9000`）會讀到 `.rsrc` 的 bytes | PE headers：`.data` `VirtualSize=0x460000`、`SizeOfRawData` 結束於 VA `0x11A9000`；`0x11A9000..0x1209000` 為零填 BSS | 測試與 RE 工具掩蓋了 `8024` bug；文件誤導後續開發；讀取 `dword_11B5ED8` 等 BSS 全域會拿到 `.rsrc` 非零垃圾 | ✅ 修正測試、README 與 `pe.py` section 對映 |
| F-12 | **P1** | `on_6099` 把 `req_slot=-1` 正規化成 `0` 再傳給 `build_6100 @4`，且 `req_slot=0` 又取 `chars[0]` | `sub_61E880`（`0x0061E880`, L280482–280488, L280534, L280556）：`v15 = 6100@4`、`v19 = v15 + 1` 作為 0-based map key，下一輪送 `v7 - 1` | 多角色帳號第一個角色被插進 key `1`（第 0 槽永遠空白），第二個角色覆寫同一格，選角畫面槽位錯亂 | ✅ `@4` 原樣回傳 `req_slot`（`-1/0/1`），資料取 `chars[req_slot + 1]`；測試驗證雙角色鏈式拉取 |
| F-13 | **P1** | `LoginRequest` 誤把 `@45` 當密碼、`@70` 當 IP、`@225/@209` 當帳號字串；`build_1004_login` 把帳號塞進 `@4`；同 IP 只存最後一筆 redirect | `sub_7117B0`（`0x007117B0`, L386118–386126）／`sub_72AF20`（`0x0072AF20`）：`@70 char_name[15](mgr+4057)`、`@85 pw[33](mgr+1457)`、`@151 ticket37(mgr+1527)`；`1004 @4 session_token[21]→mgr+5602`（唯一寫入 `sub_5A7EA0`），於 `1023 @209`／`1003 @225` 回聲 | 同 NAT 兩人連續換服會互相覆蓋（D-03）；`1023` 免密碼接管（D-04）；從大廳回選角畫面時角色選擇未同步 | ✅ 修正全部 offset；`1004 @4` 改發隨機 `session_token`；per-IP FIFO redirect queue 依 token→ticket→account 匹配；`1023 @70` 同步 `selected_char` |
| F-14 | **P1** | `/find` 假設 C->S `6038` 為 21B 且名字在 `@1`；Lobby 查到線上玩家只回 `5002` 系統聊天 | `sub_711E40`（`0x00711E40`, L386203）：`@0` 為 **`u16` sub**，`sub=0` 時名字在 **`@2`**，總長 **17B**（`sub_825E40` L505067 `_WORD v418[8]`，`v419-v418=0x6A51-0x6A40=17`）；`sub_7188B0`（L388612）將 `6039{1,...}` 交給 `CInterfaceLayer_UserInfo::sub_870320`（L537427） | 真實客戶端送來的 `/find` 名字會被截掉首字；大廳 `/find` 與「我的資訊」永遠不會彈出角色資訊卡 | ✅ 新增 `parse_6038_query`（依 source-audited subtype 精確接受 `0:17B`、`1:21/25B`、`5:21B`、`8:17B`、`10:17/21/25B`；短、錯長度與未識別 subtype fail-closed）與 `build_6039_user_info`（193B，`online@47`、`level@139`、22 筆非負戰績避免 `100*w/(w+l)` 除零）；支援離線角色查詢；Room 仍只用 `5002 type=9` |
| F-15 | **P1** | 頻道負載只更新 ch1、所有頻道共用房間與大廳；GM `40001` 無權限檢查；`6040` 曾被當 `map_id` | `sub_82DAF0`（L508281）：`6040` 為 `button_map_left/right` 的 **`-1/+1` 方向**；`sub_82D530`（L508245）：`6032 @12 ∈ {2,4,6}` | 跨頻道看到彼此房間與玩家（H-02）；任何人可改等級/BP（H-06）；房長無法在房內改圖/房名/1v1~3v3 | ✅ `channel_id` 全面分桶＋各頻道人數統計；`--gm-account`（預設空集合）；房長專屬 `6040/6031/6032/6173/6175`（含 slot repack 與人數上限檢查） |
| F-16 | **P2** | M-05 曾假設「大廳可走動，需轉發位置封包」；文件把 `6017 op=1` 座標寫成 `@130/@134` | 全掃 `InterfaceLayer_Lobby` 所有 `sub_C6E600` 發送點（L368718–387523）：**無任何走動/座標 C->S PID**；`sub_B0BE80` `case 1` 的 `m[230]/m[231]` 在 **`@134+4n/@138+4n`**（`@130` 是 `iSlotNum m[174]`），`case 2` 為 **47B**（`@31/@35` 是 `i32`，非 Room 43B 的 `u16`） | 誤把 Room 43B `op=2` 發給 Lobby 會把 `club_logo/slot` 各讀成 4B 並把 `slot` 當 x 座標；追不存在的移動封包浪費工期 | ✅ 確認 2013 台版大廳 3D 人物為固定場邊觀眾（`CObserverSystem`）；補上 `build_6017_update_lobby_user`（47B）並修正註解 |
| **F-17** | **P1（安全）** | **未認證連線可自動綁定／建立帳號進大廳；永久 `ticket37` 可無限期免密重連** | 歷史發現涉及 `fs_server.py` 的 `on_6134/on_6099/on_6010/on_9184/on_6385/on_1023`（當時的 server.py 行號已隨重構變動）：前五者曾在 `self.account is None` 時直接建立／綁定 guest 帳號；`on_1023` 曾在 redirect 過期後接受與 SQLite 中**永不輪替**的 `accounts.ticket` 比對 | 任意外網 IP 即使 `--auth-mode strict` 也可跳過 `1003` 密碼直接送 `6010`→`6009`→`6385` 進大廳；任何人只要曾見過某帳號一次 `ticket37`（建帳後固定不變），即使對方改密也能永久用 `1023` 接管帳號；固定字串 `guest_char`/`guest_ch` 還會寫入正式 DB | ✅ **P1-A 已修復**：封死全部 `guest_*` 後門與未認證非白名單 PID；每次 `_do_login` 輪替 `ticket37`+`session_token` 並清除舊 redirect；純密碼 `1003` 不搶 redirect；`1023`/`1031` 過期後僅認當次 `session_token`／當前 `ticket37`；第五十七輪發現同一認證鏈的 INFO log 曾輸出 bearer `session_token`，且握手 log 曾輸出可解密連線流量的 `skey/ckey`，現改為只記錄 token 是否存在、不輸出 session token 或 session keys，未知 PID 日誌亦不再 dump 原始 payload hex；由 loopback log-capture＋AST/mutation guard 驗證不洩漏（回歸測試 `test_p1a_preauth_gates_handshake_and_limits`）。第五十八輪將對話／公告內容、ban reason、房間／隊伍名稱改為 metadata-only，不記錄本文，並以 loopback log-capture 與 AST/mutation guard 防止內容寫回一般 log；發件人／對象的帳號／角色及連線標籤等運維 metadata 仍可能留存，這不等同匿名化。第五十九輪另移除 storage CLI 的明文 argv password，並將 POSIX SQLite DB/WAL/SHM 限制為 `0600`；第六十輪再移除自訂停權理由的 argv 入口並共用預設文案，部署與備份邊界見 09 章操作性注意。 |
| **F-18** | **P1** | **比賽中若被選出的 P2P Host 離房／斷線（2v2→2v1、3v3→3v2），全場未終止** | `fs_server.py:leave_room`（L898–908）僅在 `len(in_game)<=1` 或空隊才 `end_room_game`；但一般對戰為**星狀 ENet P2P**（所有 Client 僅連 `32114` 指定的玩家 Host，客戶端無 Host migration）；`note_game_progress` 的 45s `result_timer` 只在 Host 送 `7012/6200` 後才啟動 | Host 一走，其餘 4~5 人失去權威模擬卻仍留在 Game 層，`room.host_account` 仍指向離線者且永不觸發 result timeout，只能各自手動 `8063` 或卡死 | ✅ **P1-A 已修復**：`leave_room` 於 `was_playing and leaving_account == room.host_account` 時無條件 `end_room_game`→其餘成員 `8107{0}` 回房並移交房長（2v2 Host 離場回歸測試 `test_p1a_host_leave_room_level_and_chat_rules`） |
| **F-19** | **P2** | **商城／技能層曾缺獨立 stage 與 GM 本地刷新；Room op=4/5 BP/SP 即時同步** | `CInterfaceLayer::sub_5E77E0`（`0x005E77E0`）每收到封包先呼叫 common `sub_5ECE70`，再交目前 layer 的 slot[43]；common `6077` case 呼叫 `sub_5F5110`，將 payload `SP@4` 寫入 CharManager `+3916`、`BP@8` 寫入 `+3912`。`40000` 仍僅 Lobby 自有 dispatcher 註冊；Room 自有 dispatcher 無 `6077/6011` binding，不代表 common pre-dispatch 不處理 `6077`。 | 過去錯把「Room 自有 dispatcher 無 `6077`」當成無更新路徑，GM 在 Room 執行 `40001 op=4/5` 只改伺服器逐角資料；`40000` 在 Room 不顯示，而缺少餘額推送會使本地 CharManager SP/BP 保留舊值。商城 stage／系統訊息與 Lobby 對象隔離的其餘問題已由 R13/R14 修復。 | ✅ **R13/R14＋第十七輪修復**：商店四層 `40001 op=1/4/5` 送 `5002 type=3` 回執並補 `6077`＋`6011`；Room `op=1` 廣播 `6017 op=1` 更新角色名單；Room `op=4/5` 在存檔後即時送 `6077{0,sp,bp}`，由 `sub_5ECE70` 共用前置分派更新本地 CharManager（smoke 回歸驗證）。Room 仍不顯示 `40000` 回執，且不送完整 `6011`；餘額更新不依賴這兩者。 |
| **F-20** | **P2** | **`6032` 曾丟棄 `game_type`/`sub_mode`；`8080/8082` 房卡詳情 overlay 仍僅相容 echo；`6040` 曾把 `0` 當 `+1`** | `sub_82D530`（L508245+）送 `6032 @4 game_type/@8 sub_mode`；`sub_721EE0` 讀取 `8081` 值並顯示 `T_TOUR_REMAIN_TIME`，另將 `8083` 三欄格式化至 `T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`；`sub_712E00` 唯一 direct caller 為 `sub_721EE0`，其 `8082` 分支需 `this+644==0 && byte_11B6A99!=0`。實際房間列表由 `8001`／`3001` 處理，8080/8082 不是排序／篩選控制 | 伺服器沒有可供房卡賽事／活動詳情使用的 backing data；對 `8080` 保留 4B 單值 echo，對 `8082` 保留 12B 三值相容回覆（真實 4B 請求缺少欄位補 0）。不能把 opaque key 當房間 filter 或排序值 | 🔶 **R13＋R14 部分修復**：R13 保存 `6032 @4 game_type/@8 sub_mode` 並依序同步；**R14** `6040{0}` 靜默忽略。第五十六輪依 generated C2S layouts 收緊邊界：`6032` 僅接受靜態 sender 證實的 8B `kind=0`／16B `kind=1` 組合；`6040` 僅接受 4B `-1/0/+1`（0 no-op）；`8080` 僅接受 4B。`8082` 的 4B static sender 與 server local exact-12B echo shape 分開處理，其他長度不部分解讀；12B 僅是本地相容行為，不是 stock sender／official contract 證據。第二十輪 RE 推翻 `8082` 是 room filter 的假設，並查出 `8080/8082` 為 Lobby 房卡詳情 query；伺服器保留既有相容 echo、不改清單，**殘餘僅**賽事／活動詳情的實際 server-side data 與回覆語意尚未實作／證明（M-08／H-09）。 |
| **F-21** | **P2/P3** | **聊天指令前綴誤吞一般發言；`build_5002` 截斷可能留下懸置 Big5 lead byte；`/ban` 自己不斷線** | `on_5001`（L1649）`text.startswith(("/passwd", "/setgm", "/ban", "/unban"))`；`build_5002`（L1165）`raw.split(b"\x00",1)[0][:999]` 未做 `cstr()` 的 `0x81..0xFE` 尾碼回退；`_handle_admin_command`（L1761）`if victim is not None and victim is not self` | 非 GM 玩家輸入 `/banana`、`/passwd2` 等字首會被攔截吞掉並回「GM permission required」；第 999B 若為 Big5 首碼會造成亂碼尾字；GM 封鎖自己帳號後仍留在線上直到自行斷線 | ✅ **P1-A 已修復**：`on_5001` 改 `parts[0]` 精確比對（`/banana`、`/passwd2` 為一般聊天）；`truncate_cp950_bytes` 統一 `cstr`/`build_5002` 999B Big5 邊界截斷；`/ban` 對自己亦送停權通知並 `_close_after_flush=True` 斷線（回歸測試 `test_p1a_wire_layout_and_name_validation`、`test_p1a_host_leave_room_level_and_chat_rules`） |
| **F-22** | **P3** | **`dispatch` 無 stage 閘門與 C2S 長度上限；`_enter_lobby` 忽略 `_bind_account` 失敗；`15001` 密碼欄位曾漏解析** | `dispatch`（L1189）`getattr(self, f"on_{pid}")` 不驗 `stage`；`run()`（L1145）對 `u16 length`（≤65535B）無上限即 `readexactly`，且每包重置 `idle_timeout=180s`；`_enter_lobby`（L1275）忽略 `_bind_account` 回傳值；client `sub_728BA0`（L395597–395605）將密碼寫入 `mgr+1457`，`sub_728EC0`（L395637）再以 197B 封包送至 `@127`，但舊 `on_15001` 只解析 `@86` 帳號且未傳密碼給 `_do_login` | 任意 stage 送 `7051/8213/8263/8802/4131` 都會收到回包；慢速傳送 64KB 假封包可低成本長佔連線；`--reject-duplicate` 下可能出現 `stage="lobby"` 但 `self.account is None`；register/strict 的 `15001` 忽略 client 已送出的密碼，將有效帳密登入錯誤拒絕為 `1004(-3)`，且沒有 parser length guard；**第十輪補充**：明文交握階段（`_handshake` L1119–1136）對 `id=10/12` 的 `u16 length` 同樣無上限（客戶端實皆 `len=0`，見 H-28），且 `on_6012` 未限 stage（F-35） | ✅ **P1-A＋本輪修正**：`--max-c2s-payload`（預設 16384B）讀 body 前把關＋body 10s 上限；明交握 `len==0`＋單一總 deadline；`STAGE_ALLOW`＋`PRE_AUTH_PIDS` 閘門；`_enter_lobby` 檢查 `_bind_account` 回 `1024(-2)`；`15001` 的 `parse_15001_request` exact 197B parser 解出 `@86` account／`@127` password，register/strict 走 `authenticate_login`，open 模式保留遠端 gate。回歸 `test_p1a_preauth_gates_handshake_and_limits` 驗 parser、register 密碼綁定／錯誤密碼、strict unknown／無密碼既有帳號拒絕與 version gate、open policy；client sender 與 callsites 為靜態證據：Login virtual method `sub_72A910`（L396254）→`sub_727FB0`→`sub_728EC0`，另有 `sub_728BA0`→`sub_728EC0`；這不證明 virtual/runtime dispatch。smoke 是 loopback／mocked-remote，stock-client runtime 仍待 M-15 |
| **F-23** | **P3** | **SQLite 帳號名／角色名 Unicode casefold 唯一性曾未與 runtime 一致** | SQLite `NOCASE`／`LOWER()` 只保證 ASCII 大小寫折疊；schema v2 遷移使用 SQL `LOWER(name)`，不能偵測 CP950 希臘字母等 Python `casefold()` 碰撞；`load_all()` 以 `casefold()` 把角色掛到帳號、`_AccountMap` 曾在碰撞時覆蓋舊 session | schema v3 增加 `name_key = name.casefold()` 與唯一索引／SQLite trigger；帳號及角色保留原始顯示拼法，登入、CLI、ACL、角色撞名與 owner mapping 均用同一 casefold key。v1 重建、v2 回填都先以 Python 檢查碰撞；舊資料有歧義即 fail-closed，不猜測合併；`COLLATE NOCASE` 僅保留作 SQLite ASCII 相容／外鍵用途，不作 Unicode 身分政策 | ✅ **本輪修復**：schema v3 的 accounts/characters `name_key` 唯一索引、CASEFOLD trigger 與 v1/v2 遷移碰撞拒絕；`load_all()` 驗證 key／owner、`_AccountMap` 不再覆蓋、login／`passwd --create`／GM 與 admin SQL 共用 casefold。Greek CP950 帳號／角色、v1 rebuild、v2 backfill、碰撞拒絕及載入／登入均有 regression (`test_unicode_casefold_account_character_keys_and_legacy_migration`) |
| **F-24** | **P1（崩潰）** | **空角色帳號呼叫 `AccountSession.current_char()` 直接拋 `IndexError`** | `fs_server.py:224–226`：`idx = min(max(self.selected_char, 0), len(self.chars) - 1)`；當 `self.chars == []` 時 `idx = -1`，`return self.chars[-1]` 對空 list 拋 `IndexError`。下游未判空呼叫點：`create_room`（L653）、`on_40001 op=1`（L1785）、`RoomMember.char`（L270） | 一旦實作 M-16 `--no-auto-create-char`（或未來刪除最後一隻角色 M-18），空帳號只要觸發 GM 指令或繞過檢查開房就會炸斷整條連線；`ClientConnection._current_char()`（L1546）雖有判空，但 `AccountSession.current_char()` 本身不安全 | ✅ **P1-A 已修復**：`current_char()` 回傳 `Optional[CharSummary]`，全站無裸解引用；`create_room` 回 `None`（`on_8005` 回 `5002`＋`8006(1,-31)`）、`on_40001 op=1` 回 `40000(1,0,0)`、`6010` 回 `6009(-2)`、`_enter_lobby` 回 `1024(-3)`（回歸測試 `test_p1a_empty_char_external_ban_and_gm_kickall`） |
| **F-25** | **P1（安全）** | **外部 CLI 停權可被換服重連繞過；`on_6385` 完全未查 `banned`；非 loopback 可僅憑帳號名領走同 IP redirect** | ① `refresh_acl()`（L451）僅在 `authenticate_login`（L527）與 `_is_gm`（L1261）呼叫；`on_1003` redirect／過期 token 分支（L1296, L1313）、`on_1023`（L1362）、`on_1031`（L1419）只讀記憶體 `acct.banned`；② **`on_6385`（L1620–1637）連記憶體 `acct.banned` 都沒檢查**；③ `_match_redirect_index` 步驟 3（L970–975）對任何 IP（不限 loopback）在無 token/ticket 時僅憑 `@0 account` 字串即配對同 IP 的 armed redirect | 管理員用 `python3 -m server.storage ban <acct>` 停權在線帳號後，該玩家只要不重打密碼、改走 `6010`→`6009`→`6385` 或 `6121`→`6081`→`1023` 換服即可無視停權繼續進大廳；同 NAT 的攻擊者得知受害者帳號名且受害者剛好在 60s 換服視窗內，可送無憑證 `1023`（`token/ticket` 留空）接管其 redirect | ✅ **P1-A 已修復**：所有換服／進頻道入口皆先 `refresh_acl` 查 `banned`（`6385`/`1031`/`_enter_lobby` 回 `1024(-3)`，`1003/1023` 回 `1004(-50)`，`6010/9184` 拒絕）；帳號名 redirect fallback 限 loopback／`--allow-insecure-reauth`；非 loopback 0B `6385` 預設對任何 pending redirect fail-closed，明確 opt-in 僅允許單一 pending 帳號，多帳號始終拒絕（外部 CLI `set_ban` 即時生效與 6385 身份政策回歸測試通過） |
| **F-26** | **P2（功能）＋架構取捨** | **密碼房：房長改密碼 `6053` 無 handler、`room.password` 恆空；第十輪翻案：客戶端根本沒有「密碼驗證封包」，密碼由 `8002 @45` 明文廣播並在客戶端本地 `strcmp`** | 房長 `button_change_pass`（`sub_81BD40` L500864–500896）送 **`6053`**（17B `char[17]`，或 21B）→ S2C `6054`（`sub_836CC0`）。**進房密碼鏈（第十輪閉合）**：① 舊版列表（`this+644!=0`）`sub_706E70`（L381273–381285）／新版列表（`this+644==0`）`sub_706C00`（L381223–381244，機器碼 `0x706d9d`）檢查房間節點中的 **`8002 @45 char[17]` 明文密碼**：非空則開 `RoomJoin` mode 5（舊）／mode 2（新）並以 `sub_848030(win, room_no, plaintext_pw)` 傳入明文密碼（存 `this+200`）；② 玩家按 OK → **`sub_84A350`（L520774–520795）／`sub_84A0C0`（L520721–520730）直接 `strcmp(input, this+200)`**：不符僅清空 `textinput_roompass`、**不發任何封包**；相符才送 UI event → `sub_712AE0`（`8005`）或 `sub_7127C0`（`3007`） | 房長在房內改密碼完全無效（`on_6053` 不存在、`room.password` 恆空）。**重要架構取捨（取代第九輪「待錄包找密碼封包」）**：**原版協定把明文密碼隨 `8002` 廣播給全大廳、由客戶端自行比對**，伺服器無從驗證；同大廳任何人抓包即可看到所有密碼房的明文密碼。若在 `8002 @45` 改填佔位字元隱藏真密碼，**原版客戶端本地 `strcmp` 將永遠失敗而無人能進密碼房** | ✅ **R13 已修復（沿用 D-18① 明文架構）**：新增 `on_6053`（房長限定、未開局，17B `char[17]`／21B 忽略尾 i32）更新 `room.password` → 房內廣播 **`6054`（僅 17B `char[17]`，無 rc，`sub_836CC0` L511976）**＋大廳 `8002(2)` 同步 `@45` 明文密碼供客戶端 `RoomJoin` 本地 `strcmp`（回歸測試 `test_r13_room_modes_passwords_and_match_settlement`）。**安全限制不變**：相容原版即須接受同大廳可自 `8002 @45` 讀到明文密碼 |
| **F-27** | **P2** | **Lobby OnInit 必送 `7415{-1}` 無 handler；聊天斜線指令 `5505`／`5507`／`40002` 全部落入 UNHANDLED** | ① `sub_6EE640`（L370676–370683）每次進 Lobby 無條件送 **`7415{-1}`（4B）**（全檔無 S2C `7415/7416` handler）；② `sub_702D30`：`/changeentrancepw` → **`5505`（17B）** → S2C `5506`（`722670`，`T_MSG_CHANGEENTRANCEPW`）；GM `/kickall`（需 `dword_11B68EC!=0`，L380184–380191）→ **`5507`（0B）** → S2C `5508`（`722530`，`T_MSG_KICKALL`）；`/rt`（Lobby L381034／Room `sub_825E40` L506212–506226，需 `sub_445880()[63]!=0`）→ **`40002`（15B char name）**，無 S2C `40003` handler | 每次進大廳都刷一條 `UNHANDLED pid=7415`；玩家輸入 `/changeentrancepw`、GM 輸入 `/kickall`、房長／玩家輸入 `/rt`（重新比賽）完全無反應 | ✅ **P1-A＋R13 全數修復**：P1-A 已完成 `on_7415` query metadata logging（無 wire reply）與 `on_5507` GM `/kickall`→`5508{1 \| 0}`；**R13** 補齊 `on_5505`（`/changeentrancepw`，房長限定且未開局：非房長／開局回 `5506{0}`，成功更新 `room.password` → 房內 `6054`＋大廳 `8002(2)`＋`5506{1}`）與 `on_40002`（15B `/rt`，全檔無 S2C `40003`：房長於等待中重播 `6174(v20=-1)`＋`8002(2)` 刷新卡住房態；其餘須 `_is_gm()`，可將同頻道商城四層〔送 `6064{0}`〕或 Room／Game 目標拉回大廳）（回歸測試 `test_r13_room_modes_passwords_and_match_settlement`、`test_p1a_empty_char_external_ban_and_gm_kickall`） |
| **F-28** | **P2/P3** | **SQLite 同步等待曾阻塞 asyncio；autocommit 下多語句存檔可部分提交；新帳號與 ID 預約曾漏出 async 路徑；例行存檔覆寫 `ticket`；timeout 不一致** | `isolation_level=None` 時 `with conn` 不會替多語句操作自動開交易；舊 `save_account()` 的帳號更新、角色刪除／upsert、meta counter 更新可逐句 autocommit。外部 writer 亦可讓兩個連線在 `reserve_uid/char_id` 的 SELECT→UPDATE 間取到同值。另有 `save_now()`／`flush_dirty()` event-loop 寫入、`touch_auth=False` 曾更新 ticket 與不一致 busy timeout | 中途 SQL 失敗可能留下帳號／角色／meta 的混合狀態；兩個程序同時 reserve 可能重複發 ID；漏網同步 I/O／RLock 等候可停住遊戲計時器 | ✅ **R13＋第三十七輪＋本輪補完**：DB timeout 統一 10s；runtime I/O 透過 `asyncio.to_thread`，`AccountSession.snapshot()` 固定快照且一般 flush 不覆寫 ACL／ticket。本輪新增 `_immediate_transaction()` 的 `BEGIN IMMEDIATE`／`COMMIT`／`ROLLBACK`：`save_account()` 把帳號、角色刪除／upsert 及三組 meta counter 放入單一交易，`create_only` 防止新帳號競態覆寫；UID／char-ID reserve、啟動 counter seed、migration 與 `load_all()` 正規化多語句修復亦明確交易化。Trigger 注入於第二角色寫入失敗時，回歸確認舊帳號／角色完整保留、新帳號無殘列；兩個 store 並行 reserve 測試無重複 ID。本輪再補 async storage-write lock，令 snapshot 與提交次序一致，避免舊週期快照覆蓋較新的即時存檔；failed sync/async saves remain retryable：batch 失敗會恢復 dirty 名單，並保留 `touch_auth=True` 供 ACL／密碼重試。client disconnect 的存檔錯誤只記 exception class，dirty retry 保留；即使存檔失敗或 cancellation，presence／online registry／socket cleanup 仍執行。回歸以 EOF fake writer 驗證 exception-text privacy、retry 與 cancellation cleanup；match settlement task failures are retrieved and class-only logged，保留 task name 但不輸出 exception text，取消則不當成失敗。Loopback regression 確認不觸發 asyncio unhandled-task handler。取消 waiter 即使收到重複取消也會持續 drain 已啟動的 `to_thread` worker，避免提早釋放 write-lock 或讓 worker 使用中的 DB 被關閉；`stop()` waits for the in-flight SQLite worker 後才關閉 store。回歸涵蓋 `save_now()` 與普通 immediate save 失敗重試、同步／非同步多帳號部分提交後整批 dirty 恢復、ACL retry mode、新舊寫入排序、重複取消下的 worker drain 與 shutdown drain |
| **F-29** | **P2（安全／一致性）** | **命名缺乏 4..14B 長度、禁詞、特殊符號與保留字（`guest*`/`System`）校驗** | 客戶端真實創角 `sub_663280`（L311537–311588）要求名稱 **4..14B**；`6201→8037{2,rc}` 定義 `-4` 禁詞（`T_MSG_CHAR_044`）、`-5/-7` 特殊符號（`045`）；但初期 `fs_server.py:on_1031` 建角分支（後已移除）只查非空／撞名／`<3`，並非真實 client sender；`authenticate_login` 對帳號名亦無保留字檢查；系統內部使用固定字串 `"guest_char"`、`"guest_ch"`、`"guest{uid}"`（L564）、`"System"`（L857）、`"Player_{uid}"`（`storage.py:487`） | 玩家可註冊帳號 `guest_char`（與 F-17 後門撞名）或把角色命名為 **`System`**，在聊天／密語／系統公告中偽裝官方系統訊息詐騙；也可能透過曾保留的 `1031` 相容分支建出 1..3B 或含控制字元的角色名（該未證實入口現已移除） | ✅ **P1-A 已修復**：`protocol.py` 集中 `validate_account_name`（1..40B，禁 `guest*`/`System`/`Unknown`）／`validate_char_name`（4..14 CP950 bytes，禁控制字元與 `/\:*?"<>\|` 及保留字），套用於新帳號、自動建角，以及真實 M-16 `8036 sub=2`／`6201` 創角；已綁定連線送 `1031` 現只記錄並忽略；既有帳號登入不重驗以免鎖死舊資料（回歸測試 `test_p1a_wire_layout_and_name_validation`）；**R13 補強**：`char_name_error_code` 對齊 `8037{2,rc}`（`-3` 非 4..14B、`-4` 保留字＋`.pak` `curse.txt` 584 詞、`-5` `?`/控制字元/禁標點、`-7` 空白；伺服器另回 `-1` NOCASE 撞名、`-6` 特殊角未滿 Lv16、`-10` 滿 3 槽），接於 M-16 `8036 sub=2`／`6201`（`test_r13_create_and_delete_char_chain`） |
| **F-30** | **P2/P3** | **`on_6081` 先把 `stage` 改為 `"switching"`，導致斷線清理不發 `6017 op=3`，大廳殘留幽靈 3D 角色** | `on_6081`（`fs_server.py:1614`）在回 `6082(1)` 後設 `self.stage = "switching"; self._close_after_flush = True`；`run()` 的 `finally`（L1181–1186）以 `was_in_lobby = self.stage == "lobby"` 決定是否對同頻道大廳廣播 `build_6017_remove(name)` | 玩家在大廳按「返回選角／切換頻道」走 `6121→6081→6082` 正常關閉時，`was_in_lobby` 必為 `False`，**其他大廳玩家永遠收不到 `6017 op=3` 移除通知**，場邊留下該玩家的幽靈 3D 角色（直到下次有人觸發 `op=0/4` 全量重刷）；此外 `channel_population`（L599）把 `"switching"` 計入負載，在等待 FIN 的 2s 內多算人頭 | ✅ **P1-A 已修復**：冪等 `_leave_lobby_presence()` 以 `_in_lobby_presence` 旗標追蹤，`on_6081` 在切 `switching` 前先發 `6017 op=3`，且避免舊連線誤刪新登入頭像；被踢回大廳 `_leave_current_room` 恢復旗標（既有 kick 測試已補斷言） |

| **F-31** | **P1** | **`build_8002_begin` 欄位偏移誤解：`@12` 寫死 0 使客戶端實際跑在 `this+648=5`（頁碼模式）而非 6；自第 10 間房（`room_no>=10`）起在真實大廳列表全部隱形，且翻頁永遠重拿第一頁** | `sub_719430 case 0`（L388942–389003）：依序讀 `@0 subcmd`、`@4 v49`（讀後未用）、`@8 v48`（**僅在 `mgr+5708==1` 社團大廳**且 `v48>-1` 時設 `this+644/652`）、**`@12 v50`**（`switch(v50): 1→this+648=6, 2→7, 3→8, else(0)→this+648=5`）、`@16 page`（僅 `648!=6` 時寫入 `this+580`）。`protocol.py:build_8002_begin(v48=0, list_mode=1, page=0)` 回傳 `<5i {0, v48, list_mode, page, 0}>`＝`{0,0,1,0,0}`，把 `list_mode` 放在 **`@8`**、`@12` 恆 0。`sub_7178C0`（L388354–388361）：`if (this+648==5 \|\| this+652==2) v26 = room_no - 10*this+580; else v26 = list_idx;` **`if ((unsigned)v26 < 0xA)`** 才寫入 `this+4*v26+404` 並渲染。`sub_714170`（L387070–387107）：`case 5/6` 只有在 **`this+648==6 && this+384!=0`** 時才送房號游標，否則 `else { @4=0; @8(dir)=1; }` | 第一輪起文件與 `on_8001` 皆自以為 `list_mode=1` 已讓客戶端進入 `648=6`（清單索引＋游標翻頁），**實際真實客戶端一直處於 `648=5` 且 `page=0`**：① 只要 `_next_room_no` 到達 **10**，`v26 = room_no >= 10` 不滿足 `< 0xA`，**所有新房間在大廳列表完全空白、`sub_706E70` 讀 `this+404..==0` 直接 return 無法進房**；② 按「下一頁／上一頁」因 `648!=6` 一律送 `{filter, 0, 1}`，永遠停在第一頁。`test_smoke.py` 只比對 `8002` bytes，從不模擬 `v26 < 10` 截斷而全數假陽性通過 | ✅ **P1-A 已修復**：`build_8002_begin(club_tab=0, list_mode=1, page=0)` 改打 `<5i {0,0,club_tab,list_mode@12,page@16}>`（20B，`@12=1`），`on_8001` 同步改用新參數名；新增 12 間房游標翻頁（含 `room_no=10..12`）與 `@12==1` wire 回歸測試（實機渲染仍列 M-15 驗證） |
| **F-32** | **P1/P2** | **`8006`（進房）與 `6009`（進頻道）多處錯誤碼張冠李戴，玩家看到完全錯誤的原因提示** | 以 `sub_708AE0`（L382328–382440）、`sub_61FB00`（L281157–281287）搭配 `text.txt.utf8` 逐條核對：① `8006` **`-6` → `T_MSG_MATCH_053`「因被登錄在禁止目錄上,無法入場..」**（黑名單），**`-1`/default → `T_MSG_MATCH_052`「該球隊已額滿」**，**`-2` → `T_MSG_MATCH_028`「不能再進入被強制退出的球局！」**，`-5` → `MATCH_037` 等級限制；② `6009` **`-1` → `T_MSG_MATCH_034`「該頻道人數已滿，無法登入。」**、**`-6` → `T_MSG_CHAR_010`「會員帳號錯誤，請重新輸入！」**、`-2` → `LEAGUE_002` 條件不符、`-30` → `CLUB_041`／`-21` → `LEAGUE_001`「目前不是頻道開放時間」、`-23` → `MATCH_018` 等級不符 | `fs_server.py`：① `join_room`（L678–681）**房間已滿回 `-6`** → 玩家誤以為自己被房長加黑名單；`room.playing` 回 `-2` → 誤彈「被強制退出不得再進」；② `on_6010`（L1523–1527）**未知或 `is_open=False` 頻道皆回 `-1`** → 關閉／不存在的頻道卻彈「人數已滿」（頻道滿回 `-1` 本身正確）；**無角色回 `-6`** → 彈「會員帳號錯誤，請重新輸入！」 | ✅ **P1-A 已修復**：`join_room` 房滿回 `-1`；比賽中內部 `-2` 於 `on_8005` 轉 wire `-1`＋大廳 `5002 type=0` 說明，房間不存在回 `-1`＋`5002` 說明（查證 `-31` 為未翻譯 `NET_046` 佔位字串，不用於 join）；`6010` 未知頻道／無角色／停權 `-2`、關閉 `-30`、等級 `-23`（既有錯誤碼測試全數更新並通過） |
| **F-33** | **P2** | **`_start_room_game` 拒絕開局回 `6025{-1}`，在客戶端實為「因虛擬IP問題，無法執行遊戲。」** | Room `6025` handler `sub_818590`（L498886–498990）：外層 `if (res != 0)` 進錯誤處理（L499055 `else` 才切 Game，不會誤進場）；其中 **`res == -1` → `T_MSG_NET_012`「因虛擬IP問題，無法執行遊戲。」**、**`-2` → `T_MSG_NET_025`「其他玩家沒有回應」**、`-3/-4/-5` → `T_MSG_LEAGUE_008/009/010`、`-6` → `NET_013`、`-7` → `NET_014`、`-10` → `NET_025` | `--no-solo-start` 下單人按開始、或 `--require-ready` 尚未全 Ready（`fs_server.py:2017, 2020`）時回 `6025{-1}`，房長會看到莫名其妙的「因虛擬IP問題，無法執行遊戲」彈窗 | ✅ **P1-A 誤彈已修；第十二輪翻案補強（見 F-41）**：P1-A 改發房內 `5002 type=9` 雖消除誤彈，但**完全不送 `6025` 會使房長 `Room+1853=1` 鎖死開始／離房鈕**；R12 起房長遭拒時改送 **`5002 type=9` ＋ `6025{-8}`**（表外負值，`sub_818590` L499024–499041 無彈窗解鎖），非房長僅收 `5002`（其 `Room+1853` 未被設為 1）（回歸測試 `test_room_solo_start_and_join_errors`、`test_room_lifecycle_two_clients`） |
| **F-34** | **P2** | **`build_6033` 的 `@16`／`@20` 欄位對映顛倒：直接傳入非 0 `sub_mode` 不會寫入 `mgr+4768`（將使 F-20 修復無效）** | `sub_819BF0`（L499340–499371）：先驗 `@0==1 && @4==0`；`@8 a2[2]` 未讀；`@12 a2[3] → mgr[1188]=mgr+4752 (max_players)`；**`@16 a2[4] → v8`（UI 狀態切換旗標：`0`→`sub_5A79D0(mgr,0)`（`mgr+4828!=6` 時）、`1` 且 `room+1296==6`→`sub_5A79D0(1)`、`==10`→`sub_5A79D0(2)`，再 `sub_82BA60`/`sub_829260` 刷新）**；**`@20 a2[5] → mgr[1192]=mgr+4768 (sub_mode)`** | `protocol.py:build_6033` 目前打包 `<6i {1, 0, 0, max_players, sub_mode, flag}>`（docstring 亦將 `@16/@20` 寫反）。目前 `fs_server.py` 皆用預設 `sub_mode=0, flag=0` 故未爆發；但一旦實作 F-20 傳入 `sub_mode!=0`，它會被當成 `@16 v8` 旗標，而真正的 `mgr+4768` 永遠收到 `flag=0` | ✅ **P1-A 已修復**：`build_6033` 改打 `<6i {1,0,0,max_players,flag@16,sub_mode@20}>`，並附位元組級回歸測試（供 P1-C F-20 保存 `sub_mode` 後直接使用） |
| **F-35** | **P2** | **大廳第 3 分頁聊天、層專用同步與伺服器限流** | ① `sub_702D30`（L381071–381074）：`button_chat_tab_lobby` radio `v459==2`（第 3 分頁）送 **common-layout `sub_5E8D70(12, Str, nullptr)`**；Lobby `5002` reader `sub_70C350`（L383780+）只有 `v60==12 && sub_70D370() && NumBorrowedCores!=2` 的 GroupBattle UI 分支。全 PID 另有 Tournament `sub_8A8E60→sub_8A8EC0` 的 type 4/7/12 NUL-inclusive layout，以及 Game `sub_69C790` 8B type 6/13 control report；同數字 type 不能代表相同 sender／routing。② 第十輪 S2C 反向對帳：**`6011` 僅註冊於 Lobby／商城四層／ClubLobby／RandomCard／SpecialClothes／Item 共 9 層，`Room` 與 `Game_TCP` 均無 `6011` handler**；③ 客戶端防洗頻 `T_MSG_CHAT_003/006` 僅為本地檢查 | 修復前：①常見 Lobby `type=12` 曾被丟棄；② `on_6012` 無 stage gate，Room/Game 收到無本層 handler 的 `6011`；③伺服器沒有聊天發言間隔限制。另，未識別的 Tournament `type=4/12` 若按數值路由會與 Room team／Lobby GroupBattle chat 撞號 | ✅ **已修復／保守降級**：常見 NUL-excluded Lobby `type=12` 正規化為 `5002 type=0` 同頻道廣播；`parse_5001_with_layout` 將已證 Tournament `Size`-includes-NUL variant 標籤，`on_5001` 在 type-based routing 前 fail-closed 丟棄，避免誤投 room/lobby channel；Game type 6/13 8B control 不進聊天路由。`STAGE_ALLOW[6012]` 限 `lobby`；`--chat-min-interval`（預設 `0.35s`，`0` 關閉）每連線限流（GM commands 除外）。Loopback 回歸覆蓋常見 `type=12`、Tournament `type=4/12` 無跨頻道投遞與 parser variants；特殊 Tournament/Game 業務語義仍未證，不代表已實作（M-12）。 |
| **F-36** | **P0（崩潰／競態）** | **比賽中／結算畫面回大廳送 `8064{0}` 對一般玩家必閃退；Result「回大廳」`7012` 先行造成 `8008`／`8064` 分流競態** | ① `sub_A2C910`（L745355–745358）：`v48=0; if (dword_11B687C==0) goto LABEL_13;` → `case 8064`（L745382）推入 `(1, NULL)`；`sub_5969A0` **`0x596B4D: mov edx,[eax]`** 無 NULL 檢查 → `0xC0000005`；② `sub_7F7B80`（L485772–485774）**先送 `7012{1}` 再 `sub_8043B0`（L490726/490734）送 `4001`/`8007`**；③ Game `sub_A28430` **L744070 `case 4002`** → vtable+332 **`sub_982FE0`**（L665324）→ window 60 event 39 → `sub_933F60`（L628231）→ **`sub_936830`**（L629313）取真實 BackGround[14]+Lobby[2]；Room `sub_80D250`（L494251）將 `4002`/`8008` 同綁 `sub_81AE40` | 一般玩家於 Game 按離開（`4001{1,0}` L628520）或 Result 按回大廳時，舊碼走 `was_in_game` 回 `8064` 直接崩潰；若 `7012` 先觸發 `end_room_game` 把 stage 改為 `room`，接著的 `4001`/`8007` 又改回 `8008`，客戶端仍在 Game／Result 無 `8008` handler 而卡死 | ✅ **第十二輪已修復**：移除全部 `8008`／`8064` 發送，`leave_room` 與 `_leave_current_room`（含被踢分支）對 `4001`/`8007`/`8063` **一律回 `4002{0}`**；`build_game_end` docstring 明訂僅供 `8107` 使用（回歸測試 `test_r12_result_golobby_race_and_avatar_sync` 及全數離房測試） |
| **F-37** | **P1（多客戶端同步）** | **Lobby 與 Room 共用 `CObserverSystem`，但進房未移除大廳頭像、回大廳／被踢未以完整 `op=1` 重建** | `app->vtable[92]()` 回傳同一 `CObserverSystem` 單例，Lobby `sub_B0BE80`（L847941）與 Room `sub_813C60` 皆操作該表；`op=2` 須先 `sub_5A8980` 找到既有節點，查無則忽略（L848232）；`op=3` 刪除、`op=1` 完整新增 | ① 舊碼 `create_room`/`join_room` 未通知大廳，已進房玩家在大廳其他人畫面上仍站場邊（幽靈頭像）；② 舊碼離房送 47B `op=2` 對不存在節點無效，被 `/kick` 者 `_leave_current_room` 更完全未公告，回大廳後在別人畫面消失或保留舊 `chief/ready/slot` | ✅ **第十二輪已修復**：`_remove_lobby_avatar_from_peers` 於建房／入房對大廳 peers 送 `6017 op=3`；`_announce_lobby_avatar` 於離房／被踢回大廳對大廳 peers 送完整 `6017 op=1`（`chief=0/ready=0/slot=0`）；`on_8001` 同步僅含大廳玩家（回歸測試 `test_r12_result_golobby_race_and_avatar_sync`、`test_r12_handshake_unlock_and_lobby_gm_kick`） |
| **F-38** | **P1（功能／權限）** | **`STAGE_ALLOW[5503]` 只允許 `"room"`，導致大廳 GM `/kick` 被靜默丟棄** | Lobby `sub_702D30`（L380982–381005）本地檢查 `sub_445880()[63]`（GM/PCBang）後，對 `/kick <name>` 送出與 Room `sub_825E40`（L506192）完全相同的 **15B `5503`**；Lobby 無 `4006` S2C handler | GM 在大廳輸入 `/kick` 完全無反應；若僅放寬閘門而不分流，會誤走 Room 分支或對大廳送無 handler 的 `4006` | ✅ **第十二輪已修復**：`STAGE_ALLOW[5503]={"lobby","room"}`；`on_5503` 在 `room is None` 時強制驗 `_is_gm()`（非 GM 回 `5002 type=0`），對同頻道非 GM 目標送系統提示後 `writer.close()`（回歸測試 `test_r12_handshake_unlock_and_lobby_gm_kick` (c)） |
| **F-39** | **P1（安全／DoS）** | **UDP relay 空白名單 fail-open＋pair 重用殘留對端位址；ENet STUN 未認證 CONNECT 洪泛無每 IP 上限** | ENet `CONNECT` 需 `VERIFY_CONNECT` 後收到 client `ACK` 才算完成（`p2p_enet.py` 協定狀態機）；STUN 階段在 `32101` 前即可被任意 UDP 來源觸達 | ① `p2p_relay.py` 舊 `if allowed and ip not in allowed` 在 `allowed` 為空集時**不攔任何來源 IP**，且 `release` 後重用同 pair 沿用舊 `addr_a/addr_b`；② 單一 IP 可灌滿 512 個未 ACK peer 長達 20s，且滿表直接丟棄正常玩家的新 CONNECT | ✅ **第十二輪修復＋第七十一輪 hardening**：`_allowed_ips` 過濾空白字串、空名單直接 drop，pair reuse/close 清除已學 endpoint；`p2p_enet.py` 以 `_Peer.established` 區分連線狀態，每 IP 最多 16 half-open（O(1) create／establish／discard 計數）、總表 512（滿表優先逐出 half-open），閒置回收 5s/20s；另加 4,096B datagram ceiling、established-only reliable ch0 STUN probe（ACK 與 echo 共用 20/s、burst 10 token bucket，未知 reliable payload 不回 ACK）及 reliable queue 64/peer、32,768 全域上限（回歸測試 `test_r12_p2p_guards_cli_and_storage`）；本輪另修正 relay `sendto()` 同步失敗仍被計入 forwarded／刷新 idle timestamp 的指標錯誤，改計 dropped 並只在 transport 接受後更新活動／轉送計數；成功／失敗兩路 failure-injection regressions 分別驗證 forwarded、dropped 與 activity。F-39 的 IP whitelist／resource guards 不等於 per-account authentication；共用 public IPv4 的身份限制另列 D-18③ |
| **F-40** | **P1（安全／UDP 反射）** | **信任 `32103` 自報 `pub_ip`／`loc_ip`，改機可令全房經 `32106` 對任意公網受害者打洞** | 原版客戶端 `sub_AEC030` 收滿 5 次 STUN 回包時直接複製伺服器觀測 IP:port（L835183–835193），僅逾時且區網可用才以 `loc_ip` 充當 `pub_ip`（L835141–835147）；本機網卡 `loc_ip` 通常為區網位址或直連公網 IP | 改機在 `32103` 填入受害者公網 IP 作 `pub_ip` 或 `loc_ip`，伺服器會在 `32106` 分發給所有房員（含 Host state 5 預打洞與 `32114` ENet CONNECT），形成反射／掃描跳板 | ✅ **第十二輪＋IPv4 endpoint follow-up**：`_normalized_endpoint` 將 `pub_ip` 釘為 canonical TCP peer IPv4；非零 `pub_port` 須命中 30s 內伺服器所見 `(seq, peer IPv4, UDP source port)`；只保留 IPv4 RFC1918／loopback／link-local／CGNAT 或相同 TCP peer IPv4，IPv6 `loc_ip` 清空；native IPv6 TCP peers fail-close，mapped IPv4 peer 正規化。依據是 client P2P AF_INET sockets 與 `char[16]` endpoint field；回歸測試涵蓋 mapped/native IPv6 與 spoofed endpoint |
| **F-41** | **P1（UI 死鎖）** | **P2P 交握失敗／逾時／中途離房／`6046` 取消只送 `5002`，房長 `Room+1853=1` 永不清零（開始與離房鈕永久灰掉）** | 房長按開始（L504078）或 5s 自動開始（L492904）先設 `Room+1853=1` 並鎖兩鈕才送 `6022`；`sub_818590`（L499024–499041）對**任意 `res!=0`** 將 `Room+1853=0` 並重啟按鈕，僅 `-1/-2/-3/-4/-5/-6/-7/-10` 另有彈窗字串 | 任何一次 STUN 失敗、打洞逾時或隊友在交握中離房，房長都卡死在房間無法再開局也無法離房，只能斷線重連；且 P1-A F-33 對 `--no-solo-start`／未 Ready 拒絕只回 `5002` 亦觸發同樣鎖死 | ✅ **第十二輪已修復**：新增 `_abort_room_start`；交握失敗回 `5002`＋`6025{-1}`（STUN/ENET）或 `{-2}`（無回應／逾時）；房員中途離房、房長 `6046` 取消、`_start_room_game` 拒絕（房長且無交握）回 `5002`＋`6025{-8}` 無彈窗解鎖（回歸測試 `test_r12_handshake_unlock_and_lobby_gm_kick` (a)(b) 及既有開局測試） |

| **F-42** | **P1（安全／資源耗盡）** | **TCP accepted sessions 與 pre-auth authentication work 原無 aggregate admission cap；匿名 idle socket 亦可拖延 shutdown** | `asyncio.start_server` 依賴隱含 backlog，`_on_client` 對每條連線建立 task；per-connection handshake/body deadline 與 payload cap 不限制 aggregate tasks；`authenticate_login` 可無界提交 PBKDF2 至 `to_thread`；`stop()` 只關閉 `online` writers，未關閉 pre-auth sockets。 | 慢速／閒置 TCP flood 可佔滿 socket、task 與 StreamReader buffer；密碼／註冊嘗試可排隊 CPU-bound KDF／SQLite 工作；關機可能等待 anonymous client 的握手／idle timeout。 | ✅ **2026-12-05 本地 hardening**：全 listener 共用 `--max-tcp-connections`（預設 1024，1..65536）及明列 `--tcp-backlog`（100，OS 可裁切）；16 KiB StreamReader watermark；`--max-c2s-payload` 預設 16 KiB 為本地 guard，設定上限 65,535 僅依 encrypted frame u16 length-field representational ceiling，非 stock-client/server 接受長度或官方 wire maximum；同步 callback 在建 task 前拒絕超額連線。Fresh login/password-bind 另用 canonical-IP token bucket（`--auth-attempts-per-minute` 預設 60、burst 64，0 可關閉；最多 4,096 LRU IP entries），PBKDF2 以 semaphore 限併發（預設 4，1..32）；同帳號 auth lock 避免首次密碼綁定 race；shutdown 關閉所有已接受 socket。Loopback regression 覆蓋上限／拒絕／slot 回收、pre-auth shutdown、IPv4-mapped bucket、LRU、KDF concurrency/cancellation 與並行註冊。這些是可調私服政策，不是官服容量／client wire limit；NAT fairness／實際容量須由 operator 壓測，分散式／SYN flood 仍需 OS firewall／upstream 防護。 |
| **F-43** | **P1（安全／認證）** | **`auth_mode=open` 的遠端 fresh-login policy 遺漏 `1003`，且與 `allow-insecure-reauth` 混用** | Python `on_1003` credential/redirect checks miss 時落到 `_do_login`，當時該 fresh-auth path 未檢查 peer；Python `on_15001` 曾以 `allow_insecure_reauth` 作不同 gate。TypeScript `handle1003` 落到 `doFreshLogin` 無 gate，而 `15001` 有獨立 loopback gate。兩個 store 的 open mode 都忽略密碼。 | 非 loopback fresh `1003` 可在忽略密碼的模式下註冊／登入；登入 PID 間政策不一致。`allow_insecure_reauth` 是 0B `6385`／tokenless `1023` 的不同相容風險接受選項，不應打開 fresh open login。 | ✅ **本地防護已落地**：Python 與 TypeScript 共用明確 `allow_remote_open_login`／`allowRemoteOpenLogin`（預設 `false`）gate，CLI `--allow-remote-open-login` 只在 `open` mode opt-in；fresh `1003`／`15001` 一律經 gate，有效 ticket/token redirect/re-auth 保持既有 credential 路徑。Loopback/mocked-remote regressions 覆蓋預設拒絕、明確 opt-in 與 credential re-auth；這驗證本地政策，不證明 stock-client runtime 或官方部署政策。 |

---

## 1. 缺失盤點（Missing）

### 1.1 阻斷「完整打完一場球」的核心缺口（Stage 4）

| ID | 嚴重度 | 缺失內容 | 客戶端證據（VA / 行號） | 影響與建議 | 狀態 |
|---|---|---|---|---|---|
| M-01 | **P0** | **Stage 4：開局 P2P 控制交握（`32100..32115`）與進場後續** | `FSGameStartProcessMgr`（`0x11B1930`）：`32100→32101→32102(22B)→32103(53B)→32110/32106→32107→[32108→32109]→Host 32112(44B @4=0)→32113→Client 32114(22B, state 6)→32115(8B)→6025{0}`；之後 `sub_818590`（`0x00818590`, L498727）推入 `CLogicLayer_GamePlayGround` | **前半（TCP 開局交握＋UDP ENet STUN）已修復**：`server/start_handshake.py`＋`server/p2p_enet.py`，全員就緒才送 `6025{0}`，逾時／離房原子回 Room。進場後 `1101`/`6602`/`6601` 由被選為 Host 的玩家客戶端模擬；**後半已修復**：`server/p2p_relay.py` 對稱 NAT 透明 UDP relay（重送 `32106→32107`）、`6200`/`7012`/`7051` 比賽自然收尾→`8107{0}`、11 個 Game／教學尾端 TCP handler（見 [05](05-p2p-game-protocol.md) §9）。**剩餘**：真實客戶端驗證整場進場與回房（M-15）、可選 RakNet（`net_type=0`）STUN。詳見 [03](03-p2p-transport.md) §1.2、[05](05-p2p-game-protocol.md) §9 | 🔶 伺服器端 TCP/UDP 鏈路完成並有 loopback 測試（Host 中途離房終局 F-18、交握中止解鎖 F-41、STUN 位址綁定 F-40 均已修）；**真實客戶端整場實測（M-15）未完成**；可選 RakNet（`net_type=0`）STUN 未實作 |
| M-02 | **P0** | ~~**比賽結束／放棄回房流程未實作**~~ | `sub_A28430`（L743847）`8107`→`sub_A2C910`（L745282）不讀 payload：彈出 Game 推入 Room 並呼叫 `sub_805F10(room,1)` 設 `room+1228=1`，客戶端自動送 `8023`+`6018`（及 `8710→8711`）；**回大廳改用 `4002`（L744070 → `sub_982FE0` → `sub_936830`）**，~~`8064` 推入 Lobby~~（**F-36 翻案：`dword_11B687C==0` 時 `v48=NULL`，`0x596B4D` 必崩**）。Game 層無 `8008` handler | ~~一旦 `room.playing=True` 永遠卡死在 Game 層；比賽中離房誤送 `8008` 客戶端會忽略~~ | 🔶 **回房／回大廳 UI 與狀態重設已完成**（`end_room_game()` 送 `8107{0}`；**R12 F-36/F-37 修正**：比賽中／Result 離房統一送 **`4002{0}`** 取代必崩的 `8064{0}`，大廳 peers 收完整 **`6017 op=1`** 取代無效的 47B `op=2`；殘餘 ≤1 人、空隊或 P2P Host 離房（F-18 已修）自動 `8107`、`--game-duration` 以 `game_seq` 防舊計時器誤殺；測試 `test_game_end_return_to_room_and_lobby`、`test_r12_result_golobby_race_and_avatar_sync`）。**R13 更新**：伺服器端結算入帳已由 **M-17** 完成（`7072`＋寬限窗→`_settle_match_now` 依 `settled_seq` 冪等入帳 EXP/BP/W-L 並推 `6077`＋`6017`/`6011`）。**殘餘**：Result EXP 條／升級動畫官方觸發鏈（D-15）與真實客戶端實測（M-15） |
| M-03 | **P1** | ~~**`6011` 完整角色／背包／技能／點數同步只回 4B `{i32 0}` no-op stub**~~ | 舊文誤以為後段還有技能／卡片陣列；實核全部 **9 層 handler**（Lobby `70D5E0` L384529–384621、Item `AF68F0`、ItemShop `6D57C0`、MyItemShop `749D20`、MySkillShop `75D610`、SkillShop `859070` L527227–527266、ClubLobby `64C070`、RandomCardShop `454110`、SpecialClothes `4675E0`）皆只讀 **`87+4n` B**：`@35` 等級、`@51` BP→`+3912`（同 GM `40000 op=4`）、`@55` SP→`+3916`（同 `op=5`）、`@43/@59/@73` **必為 0**（否則鎖 UI／教學模式）、`@63 char_type 1..5`、`@67 face`、`@79 n×i32 ItemCode`（未知 ID 非 `sub_8F6090` 豁免會 `Item load failed` 早退）、尾 2×i32 稱號 | 不會崩潰（`@0!=1` 直接 return），但客戶端本地 `mgr` 中的 BP/SP/已穿裝備**全部維持 0 或舊值**，大廳 3D 本人預覽無法組裝 | ✅ `build_6011()`＋`on_6012`＋`filter_known_items()`＋資源完整初始裝（見 [06 章](06-launch-channel-lobby.md) 與第 12 個 smoke test） |

### 1.2 大廳與房間內「客戶端 UI 可按、但伺服器未實作」的功能

> **C2S handler 最新對帳（R14＋第十六輪＋第二十九、三十二輪）**：第一輪「43 個 `on_*`／Channel 16 個／Lobby 45 個／Room
> 46 個」為舊快照；R13 為 100
> 個 `on_<pid>`（99 靜態＋`on_32118`）、315 個未處理；R14 新增 5 個靜態 handler 後為 105 個
> `on_<pid>`（104 靜態＋`on_32118`）、310
> 個未處理；第十六輪新增 5 個 ActionSlot 空狀態查詢後為 110 個
> `on_<pid>`（109 靜態＋`on_32118`）、305 個未處理；第二十九輪新增 `6213` item-lock
> 後為 111 個 `on_<pid>`（110 靜態＋`on_32118`）、304 個未處理；第三十二輪新增 Game-only `7064`/`7065` no-reply status
> handlers
> 後為 **113 個 `on_<pid>`（112 靜態＋`on_32118`）、302 個未處理**。以 RTTI
> vtable 精確切分各 class 方法區間後，表 A/B 與 AST 差集驗證見
> **§1.5**（302 個無 handler；41 個列入記錄／no-op ack／固定政策或降級分類的 handler）。

本表（M-04..M-09，含 M-16；狀態欄按 R14、第十六輪與第二十九輪程式碼核定）

| ID | 嚴重度 | 缺失內容 | 客戶端證據（VA / 行號） | 影響與建議 | 狀態 |
|---|---|---|---|---|---|
| M-04 | **P1** | ~~**`1031` 創角只讀取 `@70 char[15] name`，完全忽略外觀／職業／身高欄位**~~ → **第八輪翻案** | `sub_620B10`（L281396–281425）確為 172B（`@0 i32`、`@4 acct[41]`、`@45 i32`、`@49 token[21]`、`@70 name[15]`、`@85 pw[33]`、`@118 ticket[37]`、`@155 ver[17]`），**不含外觀欄位**。可達 sender 證據包括 Channel `6082`：`sub_620760` case `0x17C2`（L281314）→`sub_6208C0`（L281343）→`sub_620B10`，且 `mgr+5708==2` 時選 Slot C；VSLobby/Logic `sub_A60CD0` 的 `6082` case→`sub_A72F90`（`v40==2` 的 Slot C 分支）→`sub_A71F70`；另有 `sub_5FC230→sub_5FC500` base-layer Slot C/interlock 路徑。`button_create_character`（`sub_61B360` L279367–279420）**只以本地 `CInterfaceLayerCommand` 開啟 Win 8，根本不送 `1031`**。**`sub_A8DCE0` 亦呼叫 `sub_A71F70`，但 `show.py` direct callers=0；以 `pe.SECTIONS` 正確映射掃描全部 raw-backed PE sections 未找到其 VA/RVA 指標，`.text` 無 E8/E9 rel32 CALL/JMP 指向該入口，`vtable.py` 抽出的 569 張 RTTI vtable 也無此 entry。這只排除上述靜態引用型態；計算／runtime dispatch 未排除，執行可達性仍未證，故不作絕對排除。** | 舊結論「Channel 按創角會送 `1031`→`1032`」**錯誤**。曾存在但現已移除的已綁帳號 `on_1031` 建角分支不是已確認的真實 client sender；真實創角鏈見 **M-16**。Slot C 新連線重認證走 `1024`；`1032` 在 VSLobby dispatcher 另有不同 handler，詳 `docs/02` §5。 | ✅（RE 翻案結案）：已核可達的 `1031` sender 用於 Slot C 換服認證（`→1024`）；未達證據強度的 `00A8DCE0` 保留未解；真實創角移至 **M-16** |
| **M-16** | **P1**（`--no-auto-create-char` 時 **P0**） | **Win 8/9 一般創角主鏈已實作；CreateChar_Special1／PCBang 尚有 4 個 client sender 分支** | ① Channel `button_create_character`（L279396–279420）開 Win 8 `CreateChar_Special1`（`sub_667100`/`sub_669320`）：送 **`8716`**（`668030`）→ **`8717`**（`6691F0`，續送 `8051`）、**`8051`**（`668100`）→ **`8052`**（`668E70`，續送 `8043`）、**`8043`**（`668200`）→ **`8044`**（`66A070` L313794–313816：`@0==0` 讀 14×i32＋12×i32 並 `sub_66A2F0` 開 Win 9）；② Win 9 `CreateChar_2::sub_662230`（L310776–310784）收 72B 初始參數後送 **`8036`**：預覽 `sub_664DC0`（**34B** `{1, flag, team(300), char_type, skin, height, upper, d7, u16}`）、檢名 `sub_664730`（**73B** `{2, flag, name[15]@8, pos@23, char_type@27, skin@31, height@35, ..., team300@67, u16@71}`，並停用建立鈕直到回覆）、特殊 `sub_664FE0`（**20B** `{5, flag, a2, a3, a4}`）→ **`8037`**（`sub_665170` L312036–312380：`@0=0` 初始參數 **128B** `{0, pos, char_type, skin, min_h, max_h, height, team, 12×(i32,i32)}`；`@0=1` 3D 預覽重建 **`24+4n` B** `{1, char_type, v59, v60, v61, item_cnt, cnt×i32}`；`@0=2` 創角結果 `{2, rc}`；`@0=5` `{5, i32}`）；③ 按 `button_character_top_create`（`sub_663280` L311537–311588，需名稱 4..14B 且 `this+252!=0`）送 **`6201`（8B `{mgr+6684(=300 一般), this+452}`）** → **`8037{2, rc}`**：`rc=1`（或 `11`＋2×i32 活動獎勵）成功彈回 Channel；`-1` 撞名（`T_MSG_CHAR_012`）、`-4` 禁詞（`044`）、`-5/-7` 特殊符號（`045`）、`-6` 帳號無 Lv16 角色（`046`）；原列 9 PID 的 sender/caller、payload、candidate reader 與 server-side evidence 逐項核對見 §1.5 表 A 後的「M-16 九個原列 PID 來源重核」|R13 一般創角主鏈已有 loopback 回歸；本次分類重核將 ClubManage/PopupClub 的 6426/6428/6501、UserListClub/ClubLobby/MySpecialTeam/UserList 的 6486、UserList/GroupBattleList 的 7105 移出 M-16。剩餘四個 client send sites 屬 Special1／PCBang，但靜態 sender 與相鄰 S2C reader 不構成 server request/reply contract；新帳號空角色的真實 stock-client 導向仍待 D-14／M-15。| 🔶 **R13 一般 Win 8/9 建角主鏈已實作**（`8716/8051/8043/8036/6201`，`test_r13_create_and_delete_char_chain`）；第五十一輪將 M-16 表 A 收斂為 `8053/8502/8506/8508`，並將另五個 PID 分類至 M-10/M-12。四個剩餘 sender 的 client-side payload／可見 UI routes 與 candidate readers 已記錄；官方 server builder、實際 request/reply、錯誤碼與真實客戶端可達時序仍未知，不新增 handler。|
| M-05 | ~~P1~~ → 結案 | **大廳走動假設已翻案**：2013 台版大廳**沒有走動 C->S 封包**，3D 人物為 `CObserverSystem` 場邊固定觀眾 | 全掃 Lobby `sub_C6E600`（L368718–387523）；`sub_B0BE80` `case 2`（L848232）為 47B 屬性更新 | 不需實作走動轉發；已補 `build_6017_update_lobby_user`（47B）供大廳屬性更新（見 F-16） | ✅（見 F-16） |
| M-06 | **P2** | **Room `/invite` 僅有降級通知；`/kick`、`/find` 有本地實作，原生好友邀請及其他 `4003`／`6038` subtype 未結案** | `sub_825E40`：L506046 (`6038` 17B `{u16 sub=0, char[15]}`)、L506129 (`4003` 19B `{i32 mode@0, char[15] target@4}`，此 slash sender 的 mode 為 0/1/2)、L506192 (`5503` 15B `char[15]`)；完整 C2S inventory 還有不同來源的 `4003` 15B／19B senders（含 mode=4），不可一概視為同一交易。客戶端無 S->C `6038/4003/5503` handler；Lobby `/find` 結果走 S->C `6039`（`sub_6F4690` L372584 → `sub_7188B0` L388582：`{u8 0}` 1B 彈 `T_MSG_FRIEND_007`，`{u8 1,...}` 轉交視窗 32 `sub_86DE20`） | 三項已非空殼，但語義有界：`/find` 的 `sub=0` 可於 Lobby 回 193B `6039` 資訊卡＋`5002 type=0` 位置，Room 只回 `5002 type=9`；**Room `6039` 是設定地圖**（`sub_81BAC0`），不可拿來回 `/find`。Room `/invite` 只按已辨識的恰 19B `{i32 mode 0/1/2, char[15]}` sender 路徑處理，降級成同頻道 Lobby 玩家收到含房號的 `5002 type=3` 悄悄話，沒有原生可點擊邀請交易；`/kick` 為房長 Room kick 與 Lobby GM disconnect。非零 `6038` subtype 的 server 資料／回覆未證，不猜造 `6039` 卡片 | 🔶 **已有本地降級／有限支援**：`/find` 僅 `sub=0`；`/invite` parser 僅接受 `sub_825E40` 的 exact 19B mode 0/1/2，其他 15B／mode 等 `4003` sender layout 不映射為此交易；`/kick` exact 15B，房內 `4006` 後由被踢者自送 `8007` 並回單一 `4002{0}`（R12 F-36），Lobby GM kick（R12 F-38）；`/rt`（`40002`）已於 R13 F-27 實作。`6038` parser 僅接受靜態 sender 證實的 subtype/length matrix（`0:17B`、`1:21/25B`、`5:21B`、`8:17B`、`10:17/21/25B`）；短／錯長度／未知 subtype 丟棄，已知非零 subtype 明確拒絕。**殘餘**：原生好友彈窗 `3505/3506`（M-10）、未證實的 `4003` 其他 sender 語義及非零 `6038` server flow；loopback tests 不等同 M-15 stock-client 驗證 |
| M-07 | **P2** | **房間常用設定／房長操作已有部分實作；自動配對／匹配未閉合，密碼驗證受 legacy wire 限制** | 房名廣播 S->C `6174`（41B, `sub_83B980` L513932）/`6176`（33B, `sub_83BB30` L513988）；地圖更新 `6039/6041`；Room C->S `6040` 地圖方向、`6031/6032` 模式／人數、`6173/6175` 名稱、`6053` 密碼變更、`8750` 觀戰開關；仍未處理／另列的匹配流程含 `6141/7093/8009/8011`（M-19）。F-26/D-18 已確認進房密碼為 client-local `strcmp`，不是待定位的 server password packet | 房名、地圖、模式／人數及部分房長操作不再是 CLI-only／空殼。**密碼限制**：入房 `8005{0, room_no}` 僅 8B 不含密碼；原版把明文密碼放在 Lobby `8002 @45`，由 client 本地比對，所以 server 無法獨立驗證，手造 join 可繞過 UI 密碼提示且同 Lobby 可讀明文（D-18/F-26）；修補保密／server auth 需 client/protocol 身份設計，不猜造新封包。自動匹配與 `808x` 房卡詳情分別見 M-19、M-08 | 🔶 **部分已實作**：房長 `6040`（±1 走 operator 設定的 private map cycle，非官服完整／合法地圖池；`6040{0}` 靜默 no-op）、`6031/6032`（設定 refresh／模式與人數）、`6173/6175`（房名／隊名）、`6053→6054`／`5505→5506`（改密碼）、`8750→8751`（觀戰開關＋`8024 @92` state）。第五十六輪收緊並回歸測試 `6032` 8B kind=0／16B kind=1、`6040` 4B direction -1/0/+1、`8750` 恰 1B bool 0/1；不合法 shape 不改 state 或送 update。**殘餘**：密碼仍是 client-local 明文兼容路徑，server 不驗證（D-18/F-26）；自動配隊／匹配 `6141/7093/8009/8011`（M-19）；808x detail query（M-08），真實 client UI／時序待 M-15 |
| M-08 | **P2** | **Lobby 房卡詳情 query `8080→8081`／`8082→8083` 仍只有相容 echo；舊結論曾誤列為列表排序／篩選** | `sub_712E00` 唯一 direct caller `sub_721EE0`；`sub_7075E0` 的 `this+728` 被同 overlay 格式化為 `T_TOUR_REMAIN_TIME`，`sub_707630` 的 `this+736..744` 被格式化為 `T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`。房間列表的 page/cursor 是 `8001`，新版篩選是 `3001`；上述 `808x` 欄位不是 list-order/filter inputs | 沒有 server-side 賽事／活動詳情資料時，回顯 query key／零填充可能令 detail overlay 顯示 placeholder 值；將其用作 `room_sort_key` 會錯誤重排清單 | 🔶 **第二十輪 RE 修正**：`on_8080` 保留 4B→`8081` echo 但不改清單順序；`on_8082` 對 static 4B key 回 `8083{key,0,0}`，另保留測試鎖定的 local exact-12B opaque echo。後者不代表有 stock-client 12B sender 或官方 contract；目前 `on_8082` 只接受 4B／12B，其他長度丟棄，避免 partially decoding 任意長度。清單固定依 `room_no`，`8001/3001` 仍服務真正列表與篩選。第五十六輪加入 `8080` exact-4B／`8082` exact-4B-or-local-12B loopback regression。**殘餘**：overlay 的 query key／三個資料欄位來源與實際值尚未定義，Windows/Wine 呈現仍待 M-15。 |
| M-09 | **P2** | ~~**社團／新版篩選 `8029` 未處理**~~ | `sub_7146F0`（`0x007146F0`, L387187）送 `8029`（12/16B）；一般 Lobby OnInit 於 L370261 先將 `mgr+5708=0`，僅 ClubLobby OnInit（`sub_641790` L296760）設 `mgr+5708=1`；客戶端無 `8030/8031` handler，`sub_7178C0` 仍吃 `8002` 串流 | ~~進入社團大廳改送 `8029` 時伺服器記為 `UNHANDLED`，房間列表空白~~ | ✅ `on_8029` 重用 `on_8001` 送出 `8002(0→1×N→4)` 串流（D-06 已結案） |

### 1.3 整體未實作的子系統（不阻斷最小 TCP 流程）

| ID | 嚴重度 | 子系統 | 代表封包／證據 | 狀態 |
|---|---|---|---|---|
| M-10 | P2 | **好友、黑名單、社團（Club）、師徒（完整資料）** | 好友 `3503/3505`；社團聊天 `5001 type=2`（需 `sub_654B40(mgr)+200 != 0`）；師徒 `6168` 僅回 `-1`（無資料） | ⚠️ |
| M-11 | P2 | **道具／服裝／技能／商城購買交易（含 SQLite schema v2 持有道具／技能落盤）** | `6011(@0==1)` 同步（含 BP/SP 顯示與已穿裝備）已由 M-03 完成；第八輪已將交易鏈 RE 定案（詳 **§1.4**）：層切換 `6061→6062`、`6101→6102`、`6063→6064`；我的道具 `6065→6066`；商城清單 `6067→6068`＋已購標記 `6095→6096`；**購買前查詢 `6079→6080`** → 下單 `6069→6070` → **餘額推送 `6077`**；技能清單 `6105→6106`、購買 `6107→6108`、已學 `6113→6114`、已裝槽 `6115→6116`、裝卸 `6117/6119→6118`（＋重推 `6116`）；RE 另證 `6105` 的第 5 個 radio 走 ActionSlot `6880+`，不是技能擴槽購買。（舊表列的 `6151` 屬社團管理 `sub_65DC00`、ItemShop `6012` 與 `6103` 為全檔零參照死代碼，均已剔除） | 🔶 **R13 主鏈＋R14 Room 快捷背包**：catalog 三重資產過濾、schema v2 逐角色 BP/SP／owned items／skills、14 個商城主鏈 handler、`6077`＋`6011`、同槽先脫後穿；R14 `5060→5061` 支援房內裝／卸並以 `6017 op=1` 刷新，拒絕出售及比賽中換裝。**殘餘**：送禮 client route `6093→6094→6079{3}→6080` 與 PopupPresent `6069` 的 server transaction/reply 尚未實作；第三十一輪已補證 ItemShop `sub_6D7CB0` 的 client-side `6070 op=3` gift-result UI decoder（§1.4），但未直接證明它就是該 PopupPresent sender 的 server reply，也不證 server 成功條件（`6073` 仍是獨立 4B `{i32 0}` item/original-view UI requests，非送禮）；期限／數量／選配商品語義未實作、ActionSlot 動作商品／持有／裝卸 C2S `6880/6882/6884/6886/6888/6890/6892/6897`（M-19；並非 `6116.extra_slots` 擴槽；真正付費擴槽鏈待定位），以及 `d13`/`b188` UI 細節的實機確認。 |
| M-12 | P2 | **非一般對戰模式**：自由球場（`mgr+4740=16`）、練習模式（`128`）、VSLobby／聯賽／錦標賽、觀戰（`8061`）、錄影（`m_Replay`） | `sub_818590` L499055–499081 依 `mgr+4740` 分流；`sub_806050` 觀戰；`sub_AAB260`/`sub_AAB840` VSLobby | ⚠️ |
| M-13 | P2 | **排行榜、信箱、任務、活動、HackShield 主動連動** | `6735/6739/6766/6812/6895`、`5041/5315/5316`、`m_Hsserverinterlock` (`0x11B6844`) | 🔶 **已實作部分**：新手教學／AI 附屬 TCP `8213→8214{0}`、`8263(13B)→8264{}`、`8802→8803{}`（第六輪 M-01 後半）；`3407` 有 startup value 與 post-`3408` local pass-count sender；已認證連線的 server 只記錄 client-supplied value，未實作 `3408` response 或獨立驗證；client reader 的 `cnt==0`／`cnt>0` 分支有靜態證據，但是否完全省略 `3408` 仍能正常登入尚未證實；`3407` 不在 `PRE_AUTH_PIDS`，startup sender 相對於 account binding 的實際時序仍待 capture。**未實作**：排行榜（Rank 層 22 個 PID）、信箱（`PopupMailBox` 6 個）、任務／Episode／補償彈窗（`8027` 等）、活動／VIP／休眠（部分見 M-18）、HackShield 主動連動 `m_Hsserverinterlock=1` 安全校驗（`0x11B6844`；目前僅相容其 `1003/1031` 重連封包格式，無 HackShield 金鑰／心跳驗證） |
| M-14 | P1 | ~~**持久化儲存（帳號／密碼雜湊／角色／數值）**~~ | `server/storage.py` SQLite WAL current schema v3（首版 v1、R13 升至 v2、本輪 v2→v3）；`sub_72AF20` L396534 錯誤碼 `-3`（`T_MSG_NET_008` 認證失敗）／`-50`（132B 自訂停權訊息） | ✅ 第七輪完成（schema v1）：PBKDF2-HMAC-SHA256 120k、`register/open/strict`、帳號／角色／已穿裝備／BP/SP/獎盃/冠軍/GM/停權落盤、全服唯一 `char_id`、離線撞名攔截、`server.storage` CLI＋遊戲內 `/passwd`/`/setgm`/`/ban`/`/unban`（測試 16、17）。**後續延伸狀態**：**R13 已升級 schema v2**（持有道具／技能 M-11、`exp`/W-L/season/points/play_time/stat_totals/stats22 M-17、`skin`/`extra_slots` M-16），本輪升至 **schema v3**（Unicode casefold `name_key`、SQLite triggers、legacy collision fail-closed）；並完成 **F-28**（async snapshot／`to_thread`、`BEGIN IMMEDIATE` 多語句原子存檔／ID reservation、rollback regression、`ticket` 不覆寫、timeout 統一）、**F-25**（P1-A 重連即時重讀停權） |
| M-15 | P1 | **真實客戶端（Windows / Wine）端到端實測與封包錄製** | 目前驗證全為靜態二進位分析 + `test_smoke.py` Python 模擬客戶端 | ⚠️ 沙箱無 Windows/Wine；所有真實 UI/時序細節（D-09/12/14/15/19；D-16 的 Game `type=4` team-chat／`type=9` general-chat 靜態路由與 server payload 已核實，但實際 Game UI 顯示仍待驗；D-18① 密碼本地 `strcmp` 已靜態結案；M-13 conditional startup `3407` 相對於 account binding 的時序未驗，且未有證據顯示完全省略 `3408` 與送 `cnt==0` manifest 對 stock-client login 等價）、Host 權威整場球賽與回房、`15001` 網頁登入 UI 對 `@127` 密碼欄位的實際提交／回覆行為、創角／刪角、商城換裝與 Result 結算動畫皆待實機驗證 |

### 1.4 M-11 第八輪 RE 定案規格與實作陷阱（`fd16906` 交叉核對）

以下皆對照一般 Lobby／ItemShop／MyItemShop／SkillShop／MySkillShop 層（非 VSLobby），並以 `tcp_layouts.json`
全層綁定表＋`.c` 游標＋必要處
`objdump` 交叉核實：

| 功能 | C->S（sender VA） | S->C（reader VA） | 定案格式與**易踩陷阱** |
|---|---|---|---|
| 層切換 | `6061{0\|1}`（Lobby `sub_6FCCB0`）；`6101{0}`；`6063{0}` | `6062{0}`（商城四層＋Lobby 皆註冊）；`6102{0}`；`6064{0}` | `6061` `0`→ItemShop(15)、`1`→MyItemShop(16)；`6101{0}` 依 `this+9480`（1/2）→SkillShop(20)/MySkillShop(27)；`6063` 返回 Lobby。**注意**：`6012`（ItemShop `6DB7A0`/`74C180`）與 `6103`（`85A560`）全檔零參照為死代碼；Lobby 的 `6012{0}` 是請求本人 `6011`，勿混淆 |
| 我的道具分頁 | `6065{kind, page, 0}`（12B） | `6066`（MyItemShop `sub_749330` L410132–410231） | 標頭 `<4i {kind, total, page, pkt_cnt}>`（**每頁 15**）；entry：`i32 uid, i32 code, i32 d8, u16 d12, i32 d13(含已裝備), i32 period_type(@18)`＋依 `period_type`（`1`/`-2`→`+3*i32`；`2`→`+1*i32`；`0`→無）＋**`4*i32`**（`v17, v18, v21[36]=0, v22=0`；`v22` 必為 0，否則每筆再讀 `12B×v22`）＋`u8 v23`，永久 entry **39B**＝`<iiiH6iB`；**勘誤：非 35B**），全部 entry 後再 `u8 → this+188`（`dword_11B6A04` 僅影響本地 list 合併，不改 wire） |
| 商城清單與已購標記 | `6067{gender(0男/1女), kind(預設12), 0}`（12B；Lobby OnInit `sub_6EE640` 亦送）；ItemShop OnInit 送 `6095`（0B） | `6068`（Lobby `718D10`／ItemShop `6D49D0` `0x6d49d0..0x6d4ffb`）；`6096`（`6DCA00`） | `6068` 三段流：`{1, gender}`(8B) 清空 → 多個 `{0, gender, cnt, cnt×110B}`（**尾端 append**，`sub_46BCB0`；每包上限 `⌊(8192-12)/110⌋=74` 筆）→ `{4, gender}`(8B) 設 ready=1（`mode==5` 直接 return）。**逐次 `memcpy` 總長為 `16+20+12+1+56+1+4=110B`（勘誤：非 114B）**，映射至記憶體 `S[0..43]`（`S` 起點＝`ebp-0xdc`）：`@0→S[3] subtab(0)`、`@4→S[2] kind(1髮/2衣/3褲/4套裝/5鞋/6飾/7紋身/8其他)`、`@8→S[4]`、`@12→S[6]`、`@16..35→S[7..11]`（5 個 item_code，`S[7]` 主碼供 `5E9BF0` 查 `itemshop.txt`）、`@36→S[23]`、`@40→S[24]`、`@44/@48→v31/v32`（**死變數，送 0**）、`@49..104→S[25..38]`（14×i32）、`@105→S[40](u8)`、`@106→S[43](i32)`。**關鍵欄位（`sub_6DEBD0`＋`sub_60E2F0`＋`sub_556E30`）**：``S[25](@49)``＝卡片幣別（`0`SP/`1`BP/`2`獎盃，且 mode 2/5 依此分入 `12全部/13推薦/26特殊`）、``S[26](@53)``＝**價格（`<=0` 清空價格！）**、``S[30](@69)``＝`-1`（非 `-1` 會觸發活動角標 `60EB80`）、``S[36](@89)``＝**`1`（`==0` 會被 `556E30` 設 `S[1]=28` 完全隱藏；`6DEBD0` 亦要求 `S[36]&0x13!=0` 才顯示價格）**、``S[40](@105)``＝**`0`（幣別子頁籤：mode 1/2 接受 `{0,1}`，mode 4/5 接受 `{0,2}`，送 `0` 兩邊皆顯示）**。`6096` 回 `{2, cnt, cnt×(code, owned_flag)}`（可送 `<2i {2,0}` 8B）覆寫本地已購表（`60ED00` 讀 `S[32]@77`） |
| **自購第一段（此前遺漏）** | **`6079{op(2\|8), item_code}`（8B，ItemShop `sub_6D0820`→`sub_6CA430`；`CInterfaceLayer_Item` 另有自己的 8B callsite）** | **`6080`**（ItemShop `sub_6D5020` L359094–359112 → `ItemPopup::sub_6B5DB0` L346391–346518） | **不回 `6080`，自購彈窗不會開啟。** `sub_6D5020` 的 op=2/8、flag=0 分支才轉交 ItemPopup。最簡合法 popup 61B：`@0 op`、`@4 flag(0)`、`@8 item_code`、`@12 u8`、`@13..@29 5×i32`（`@29 → this+600` period_type）、`@33 i32 opt_cnt`、`opt_cnt × 5i32 {coin, amount, price, d3, d4}`（`sub_6C0130`；`amount=-1` 永久，`this+600∈{1,-2}` 時為小時、`2` 為個數），再接 `i32 mode`：`-1` 或 `3` 可跳過多色／能力選配變長表。錯誤可送 `6080{-1, -1\|-2}`（`T_MSG_ITEM_073`/`020`）；op=3 不走這個自購 popup，見下一列。 |
| **送禮對象查詢／PopupPresent UI 路由（僅 client 證據）** | `sub_7BF320` 從 `textinput_charid` 發 **`6093` 15B `char[15]`**；ItemShop `sub_6DCC60` 收到 `6094` status `@0=0` 後發 **`6079{3,dword,dword}` 12B**（`@4/@8` 暫不命名） | `6094` 有兩個不可合併 reader：ItemShop `sub_6DCC60` **≥23B**（status@0、char[15]@4、dword@19），SpecialClothesShop `sub_46A010` **≥96B**；ItemShop `6080` reader `sub_6D5020` 的 op=3 分支依 flag 將 payload 轉交 UI command 35／102（PopupPresent 路徑） | 這只證明 `6093→6094→6079{3}→6080` 的客戶端查詢／PopupPresent UI 路由，不證伺服器交易條件或 wire reply contract；`6070 op=3` 的 gift-result UI decoder 是另一條獨立 client-side evidence（下一列），尚未與 PopupPresent `6069` sender 欄位直接對上。`server/` 無 `on_6093`／`on_6094`；`on_6079` 只處理 op=2/8。C2S `6073` 的 7 筆 sender records 均為 4B `{i32 0}`（item/original-view UI branches），不是收禮人或送禮命令。 |
| 自購第二段／穿脫／出售 | ItemShop `sub_6CC280` 下單 `6069{op(2\|8)@0,-1\|coin@4,code@8,u8@12,i32 N@13,N×i32@17}`，長 **`17+4*i`**；MyItem 穿 `{0,uid,-1,-1}`(16B)、脫 `{1,uid}`(8B)、賣 `{4,uid}`(8B)、預覽脫 `{11,code,slot}`(12B) 是另一組格式 | `6070`（ItemShop `sub_6D7CB0` 的 op=2/8 購買結果及 op=3 gift-result reader；`CInterfaceLayer_Item::sub_AF7170` 有獨立 op=3 message-path 佐證；MyItemShop `sub_74B5C0`） | ItemShop `6070` 消費固定 `<4i {op,rc,code,next_op=-1}>` **16B**（`@4=rc`、`@8=code`；`rc∈{11,12}` 再多讀 8B）；常見錯誤碼 `-1` SP、`-2` BP、`-3` 獎盃、`-4` 未知、`-5` 整批錯、`-7` 等級不足。MyItemShop 是**鏈式** `{op, rc, item_code, [u8 equip_flag, u8 b188 if op<=1], [i32 extra if rc∈(11,12)], i32 next_op}`，末筆 `next_op=-1`。**換裝陷阱（L411186–411198）**：客戶端**不會自動清掉同 `<channel>` 舊裝的 `v53[17]`**！同部位換裝必須在同一 `6070` 鏈先送 `{1,0,old_uid,0,b188,next_op=0}`，再送 `{0,0,new_uid,1,b188,next_op=-1}`；本 server `on_6069` 只接自購 op=2/8 與 MyItem op=0/1/4/11 |
| **PopupPresent 送禮確認（獨立 6069 格式）** | PopupPresent `sub_7BAC50` 與 derived `PopupPresentMultiStatItem::sub_B07BA0` 的 `button_ok` 均送 C2S `6069` | ItemShop `sub_6D7CB0` 的 `6070 op=3` client reader 會在共用 cursor fields 後讀 `u8 v252 + 15B v249`；結果碼 0..6 對應 `T_MSG_ITEM_025/026/027/032/031/029`，碼 0 且 `v314==11` 改走 `T_EVENT_DUMNDUM_001/002`，碼 6 且 `v314==-30` 為 `T_MSG_ITEM_122`、否則 `T_MSG_ITEM_030`；`CInterfaceLayer_Item::sub_AF7170` 也讀 byte+15B 並映射同一 gift message family。這證實 client-side gift-result UI branch，不直接證明該 PopupPresent sender 的 server reply。MyItemShop `sub_74B5C0` 仍是不同鏈式 reader。 | 兩個 sender 的 cursor 都是 **`55+4*N+L`**：`@0` 8B、`@8` dword、`@12` u8、`@13` dword N、`@17` N×4B、其後 15B、21B、2B length field、L bytes；最終兩段的游標差確認公式。欄位語義保持未命名，勿改用自購 `17+4*i` 格式。`6070 op=3` 分支提供 gift-result client UI evidence，但目前沒有 sender欄位到該回覆的直接對照，亦不證 server 的成功條件或完整線上長度；`tcp_layouts.json` 的 `4+while(v322!=-1)*8` 是不完整下界，省略共用欄位、status 11/12 的 8B extension、op=3 的 1B+15B suffix 與 code `0x17`/state==1 的額外 DWORD。Server `_shop_buy_item` 不解此 layout；不基於 UI route 或 decoder message mappings 推造送禮交易。 |
| **即時餘額推送（此前遺漏）** | （伺服器主動推；無對應 C2S 請求） | **`6077`**（Global `5F5110` L261468＋Lobby `71A0B0`／ItemShop `6D5450`／MyItemShop `749A70`／SkillShop `858CE0`） | **12B `<3i {flag0, sp @4, bp @8}`**：Global 與各層皆將 `@4 → CharManager+3916 (SP)`、`@8 → +3912 (BP)` 並刷新貨幣文字。**`6070`/`6108` 不會刷新貨幣**，購買／出售成功後必須補推 `6077` |
| **幣別順序相反（重大陷阱）** | `6069 @8`（商城下單 coin）、`6107 @8`（技能購買 coin） | `6068 @49`（**`S[25]`**，勘誤：非 `@40/S[23]`） vs `6080` opt `[0]` | **`6068 @49`（`S[25]`，`sub_60E2F0` 的 `a2`）卡片顯示：`0=SP, 1=BP, 2=獎盃`，價格在 `@53`（`S[26]`，`a3`）**；**`6080` opt、`sub_6C0EE0`（L350540–350548，`T_INFO_DATA_085`=點數/`086`=遊戲貨幣/`509`=獎盃）、`6069 @8`、`6107 @8`：`0=BP, 1=SP, 2=獎盃`**。實作不可共用同一個幣別 enum 直接寫線 |
| 技能清單與購買 | `6105{kind, page}`（8B，1訓練/2技能/3 freestyle/5特殊slot，**每頁 6**）；`6107{type, id, coin}`（12B） | `6106`（`8576F0`）；`6108`（`858540`） | `6106` **標頭 16B `<4i {kind, total, page, cnt}>`（勘誤：非 12B）**＋entry `<7i {type,id,sp,bp,trophy,req_lvl,d24}>`＋（`type==1`：`abil_cnt`+`2i×n`；`type 2/3`：`opt_cnt`+每組 `4i`+`abil_cnt×2i`）＋尾 `1×i32`（最簡合法 **36B** `<8i {type,id,sp,bp,trophy,lvl,0,0,0}>`，故空單 16B、單筆 52B）。`6108` **`rc==0` 只需 12B `<3i {0, id, type}>`**（`min_len=20` 來自 `rc==11` 活動獎勵多讀 2×i32）；錯 `-1` SP、`-2` BP、`-3` 前置未學（後接 `req_id` 16B）、`-4` 獎盃、`-5` 未知 |
| 我的技能與裝卸 | `6113{kind}`；`6115{kind}`；`6117{type,id}`(8B，`766960`)；`6119` 單卸 `{type,0,id}`(12B)／全卸 `{kind,1}`(8B)（`766A90`） | `6114`（`75F860`）；`6116`（`762260`）；`6118`（`763580`） | `6114`：`cnt`＋`cnt×(<4i {type,id,lvl,abil_cnt}> + abil_cnt×2i)`。`6116` **有雙分支（`0x762291` 檢查 `dword_11B6820`，PE `.data` 零填充初值 `0`）**：**預設（`==0`）** 讀 `i32 slot_cnt(基礎5,≤20)`、`i32 ext_cnt`、`ext_cnt×i32`、**固定 `3×i16`**（`0x762a73` 迴圈 3 次，`0` 表示無擴充天數，`-1/-2` 為特殊字串）、`i32 equip_cnt`，接著每筆**僅 `2×i32 {type,id}`（8B）**（L420467–420477，`sub_5EA1A0` 本地查表取名稱）；空裝最小 **18B `<4i3h {5,0,0,0,0,0}>`**。`!=0` 分支（未啟用）才是每筆 `4×i32 + abil_cnt×2i`（≥16B）。`6118` 成功 12B `<3i {0,type,id}>`（`-2` 欄位/點數不足、`-3` 前置未裝 16B）。**`6117`/`6119` 送出後客戶端不主動重拉槽位表**，伺服器應在 `6118` 後補推 `6116` |
| 外觀廣播與資產目錄 | （換裝／購買後） | `6017 op=1`（Lobby `B0BE80`／Room `813C60`） | 換裝只更新本人 MyItemShop 預覽；須對同大廳 peers（或 Room 成員）重發含新 `items` 的 **`6017 op=1`**，他人畫面才會換裝。全掃 `.pak`：`itemshop.txt` 6,414 列（6,413 唯一，**`2115051` 重複 2 次**）；有 exact-code `i<code>.bml` 的唯一 ItemCodes **4,639**（取完整 archive inventory；與 PakNum target-row counts 分開，詳見[12 章](12-item-archive-selector-audit.md)）；**至少 1 個 `char_type` 的 `<mesh>`/`<texture>` 全存在者僅 2,656**（男 1..3 全齊 **1,938**、女 4..5 全齊 **2,091**）。**`<channel>`（1髮/4上衣/8褲/16鞋…）與支援 `<character type="N">` 只存在於 `i<code>.bml`（XOR 0xFF XML）**；舊韓服 `100401/310001/400001/510101` 在 `itemshop.txt` 且有 `.bml`，但 **0 體型資產齊全**，會通過現有 `filter_known_items()`！`catalog.py` 與裝備校驗必須三重過濾（`itemshop.txt` ∩ `i<code>.bml` ∩ 目標 `char_type` 0-missing） |

**第五十六輪商品資產對帳**：目前 212 個 `item*.pak` 商品 archive 含 9,479 個 `i<code>.bml`
entries。舊的 bytes-to-XML 直接交給
ElementTree 會把 CP950 非 ASCII 資產路徑誤判為 UTF-8，`item.pak:i2411121.bml`、`i2411341.bml` 兩項實際可由 CP950
解碼並解析；`server/catalog.py:_decode_bml()` 現先解除可選 XOR-0xFF，再以共用
`protocol.ENCODING`（CP950）解碼後解析，並 fail-closed
跳過無效 bytes／XML。重新掃描後 9,478/9,479 個 XML well-formed，唯一真實格式錯誤是
`item50.pak:i2216173.bml`（`<objet>`／`</object>`
標籤不匹配）；該 BML 沒有 `itemshop.txt` 名稱列，不會進入可售 catalog。前兩項名稱均為
`--`，也不會進入 catalog。商品表、BML 與 client assets
都未改寫；這只修正本地 parser 的 encoding 行為，不新增商品，也不證明官服商品價格／門檻。

#### R13 實作對帳與 §1.4 後續勘誤（第十三輪補遺）

上表保留第八輪 RE 定案原文；R13 進一步追 `sub_6D7CB0`（ItemShop `6070`
reader，L360615）、`sub_74B5C0`／`sub_6CC280`／`sub_7B8550`（下單幣別與 `@4/@8` 槽位）與 `6068` 110B `memcpy`
分段（16+20+12+1+56+1+4）後，實作採以下**最終 wire**（`TCP_SEM` 與 `protocol.py` docstring 已同步）：

| 項目 | 第八輪初判 | R13 最終定案（已落實於 `protocol.py`／`fs_server.py`） |
|---|---|---|
| `6068` 顯示閘門 `S[36]` | `@89` | **`@93`**（`@49..104` 為 `S[25..38]`，`S[36] = 49 + 11×4 = 93`；送 `1`，送 `@89` 只會寫到 `S[35]`） |
| `6069` 自購欄位序與長度 | `@4=-1`、`@8=coin` | ItemShop `sub_6CC280` send **`{op(2\|8)@0,-1\|coin@4,code@8,u8@12,i32 N@13,N×i32@17}`**；cursor difference **`17+4*i`**，`i` 為掃描最多 12 個 dword、遇第一個負 sentinel 停止的 count。只標記 N 個附加 dword，不替其業務內容命名。`@4=-1` 表預設幣別，非 `-1` 時 `0=BP,1=SP,2=獎盃`（與 `6068 @49` **相反**），商品碼在 **`@8`**。Server 支援 self-buy op=2/8，並保留明確無歧義的歷史測試格式 `{op,code@4,coin@8}`（真實商品碼 ≥6 位數，不與 `-1..2` 重疊）；PopupPresent 的 `6069` 另有 `55+4*N+L` 格式，見上表，不走此解析器。 |
| `6070` ItemShop self-buy reply | server modeled response is **16B** `<4i {op,rc,item_code,next_op=-1}>` for success and failure | **`sub_6D7CB0` 固定讀 `<4i {op@0, rc@4, item_code@8, next_op@12}>`（16B）**：`@4` 交錯誤碼 switch、`@8` 交 `sub_5E9BF0` 查商品名；舊 12B `{op,code,-1}` 會把 code 當 `rc`，不是正確 reply |
| `6070` MyItem chain `@8` | `uid_or_code`，鏈內傳 `old_uid/new_uid` | 每步 **`<3i {op,rc,item_code}>`**（`@8` 為 **item_code**，客戶端用以查名與對應清單項；**男角初始上衣 `2313381` 與 `321401/321402` 同屬 `<channel>=4` kind=2**，首次換裝鏈為先脫 `{1,0,2313381,0,b188}` 再穿 `{0,0,321402,1,b188,-1}` 共 **32B**） |
| `6066` entry 關鍵偏移 | `uid@0, code@4, d13@14, period_type@18` | 永久 39B `<iiiH6iB>`：`@0 uid`（≥`100_000`）、`@4 code`、`@12 u16 d12`（renderer qualifying branch：0=鎖定／出售鈕可用，非零=鎖定鈕停用／出售鈕隱藏）、`@14` 已裝備旗標、`@18 period_type=0`、`@34=0`、`@38 u8 v23`；尾端再附 1B `b188=0` |
| `6106` 最簡 entry | `<8i {type,id,sp,bp,trophy,lvl,0,0,0}>`（文字誤寫 8i／36B 矛盾） | 正規化為 **`<9i {type,id,sp,bp,trophy,req_lvl,0,0,0}>`（36B）**，`sp/bp` 依 `SkillDef.price_sp/price_bp` 填入 |
| 初始貨幣與歸屬 | BP/SP=10000（帳號級 mirror） | **R13 F-21 起貨幣逐角色**（`ch.bp=5000`、`ch.sp=0`，`DEFAULT_NEW_CHAR_BP=5000`）；`6077` 送 `{0, ch.sp, ch.bp}`，`6011` `@51=ch.bp`、`@55=ch.sp`；`storage.py` schema v2 落 `characters.points/cash`，舊 v1 帳號 `points/cash` 於遷移時帶入既有角色 |
| 資產目錄規模 | 至少一體型 0-missing 2,656 | `server/catalog.py` 實採「目標 `char_type` 0-missing 且可售／有名稱」聯集共 **2,133** 件（男 1..3 **1,946**、女 4..5 **2,100**）、技能／訓練 **232** 筆、`curse.txt` **584** 詞；商城上限 `MAX_OWNED_ITEMS=500`、已學技能上限 `MAX_OWNED_SKILLS=200` |

---

### 1.5 M-17..M-19 子系統與全量 302 個未處理 C2S PID 對帳（第五十一輪交叉更新）

#### M-17..M-19 明細（接續 §1.3）

| ID | 嚴重度 | 子系統 | 代表封包／客戶端證據 | 實際影響 | 狀態 |
|---|---|---|---|---|---|
| **M-17** | **P1** | **比賽結算：伺服器 EXP／BP／勝敗／統計入帳主鏈已實作，官方 Result EXP 動畫仍待閉合** | ① R13 起 `parse_7072` 嚴格驗證 80B 統計回報，`on_7072` 每局每人只收一次；`end_room_game` 對非 abort 比賽以 `roster_snapshot` 與 grace window 收集資料，`_settle_match_now` 依 `settled_seq` 冪等更新 schema v2。② 客戶端官方鏈為 S2C `7071`（0B，可由 `--request-stat-report` 選擇推送）→ C2S `7072`；Game sender `sub_A2A940` 寫入 14×i32、1×f32、5×i32 共 80B，靜態 analyzer 因迴圈仍誤估為 24B。③ `sub_A28430` 已知分派中，`7073→A29DC0→Game UI selector 69→sub_686EE0`（u16 UI 狀態）、`7075→A29FD0→Game UI selector 70→sub_687040`（`/3` UI 數值）、`8306→A2A6F0→Game UI selector 53→sub_5EF0F0`；這些不是 Result EXP table 事件。**R26 靜態下游 dispatch**：`7052`→logic slot68（Game／GamePlayGround `sub_A2E090`；GamePractice override `sub_9A0800`）→getter index5 selector8→`sub_69F1C0`→getter index13 selector1/2（`mgr+4760==2` 選2，否則選1）。factory cases 5/13/52 分別建構 Game／Result／GamePractice，且 Game UI slot40 (`sub_685F30`) 與 GamePractice slot40 (`sub_937D00`) 的 selector8 均到 `sub_69F1C0`；這些數字吻合是靜態佐證，manager getter 回傳物件的 runtime vptr 尚未直接證明。若 index13 receiver 確為 Result，其 slot40=`sub_7FE1C0`→`sub_7FF510`；該 parser 不檢查 `a4`，payload 首個 u16@0=0 且兩個名單 count=0 時仍分別讀 60/126B。server 的 `on_7051` 目前仍回 `7052` 0B placeholder，與此讀取下界不符，官方 payload layout／欄位來源仍待還原。Result selector 3 的 dispatch 是 Game UI `sub_6974D0`→getter index13 selector3；只有 receiver vptr 為 Result 時才到 `sub_7F4C40` chat render path，非 EXP table；`sub_A2EAD0`／`sub_A2EB60` 只把 selector 1/2/3 送往 Game UI index 5，不是 Result UI handler。**R25 靜態 RE receiver 對帳**曾排除 mapping-record `+0x28` character 的 slot65 呼叫作為 `A2EAD0` 直接 caller：`sub_579380` 的映射記錄 `+0x28`／`v24[10]` 是 `CLogicCharacter*`（mode 0/16/128/64 分支分別建立 Base／PlayGround／Practice／VSLobby character）；`sub_97C4D0`／`sub_98C220`／`sub_A19E20`／`sub_A60BC0` 從該登錄取 character，實際 slot65 目標為 `sub_4D6F50` 或 `sub_AB8F50`。`sub_967900`／`sub_96A950` 也在 character receiver 上；`sub_A60C70` 是 slot66（`+0x108`）。`CLogicLayer_Game` 的 slot64/65 為 `sub_A2EB60`／`sub_A2EAD0`；GamePlayGround 繼承，GamePractice 覆寫為 `sub_9A0C10`／`sub_99FAD0`。這些 direct xref 仍為 0，但現在已知它們不是 Result event1/2 的必要上游。 | 第九輪發現時確實沒有結算入帳；R13 後符合入帳條件的比賽已按伺服器自訂 EXP 曲線更新角色等級、BP、勝敗與個人統計，並推送必要的餘額／角色資料刷新，故「打完球永遠 Lv1、BP=10000、戰績全零」已不是現況。仍待官方 EXP 表、`7052` Result payload／Result EXP 條／`PopupLevelup` 與 Windows 實機驗證；比分及統計仍依玩家客戶端自報與 Host 事件，本地夾取不是權威驗真，須保留 D-17 的信任邊界。 | 🔶 **R13 伺服器端結算已實作**：`parse_7072` 嚴格驗 80B `<14i f 5i>`（拒 NaN/inf、`sec∉[-1,86400]`、counter `<-100` 或 `>100000`），`on_7072` 每 `game_seq` 每人只收一次；`end_room_game` 於非 `abort` 時以 `roster_snapshot`＋`_settle_after_grace`（`--stat-collect-timeout` 預設 2.0s）蒐集，預設不推 `7071`（`--request-stat-report` 才在 `8107{0}` 前先推 `7071`）；`_settle_match_now` 依 **`settled_seq` 冪等**，按牆鐘／`--max-match-play-sec` 夾秒數、`--max-stat-per-min` 夾數據、`--max-match-team-score` 夾隊分，並對實際 P2P Host 自己的逐人 `7072` 得分套 `2×cap` 本地上限（不做 ±6 Host/Client 交叉核對或非 Host 共識 fallback；D-17），需上場 ≥20s 且非平手才判 W/L；入帳 EXP（600＋180×(L−1)，封頂 `MAX_CHAR_LEVEL=45`）、BP、W/L、season、points、`play_time_sec`、`stat_totals(14)`、`stats22(22)` 入 schema v2，非空才 `save_async`＋推 `6077`＋`6017 op=1`／`6011`；無入帳不推多餘封包（回歸測試 `test_r13_room_modes_passwords_and_match_settlement`）。**殘餘**：官方 EXP 表在官服 DB（現為伺服器自訂曲線）、`7052` 官方 Result payload／動畫／`PopupLevelup`（D-15）與 Host 自報信任邊界（D-17）待實機 |
| **M-18** | **P2**（刪角卡死） | **角色管理：刪除角色、角色鎖、角色改名卡、PCBang／VIP／休眠帳號補給** | **R13 靜態勘誤**：① **`6393`（19B，`sub_615380` L277176）是 `button_character_left/right`（L279747–279750 → `61E2E0(1/2)` → `61E400`）輪播聚焦通知**（`{flag@0, name@4}`，全檔無 S2C `6393/6394` handler），**非刪角**；② 真正刪角為 **`8038`（15B name，`623B20`）→ `8039`（12B `<3i {rc,a1,slot0}>`，`622260` L282018）**，需先收 **`8498`（24B `<6i {0,0,0,1,0,0}>`，`5EEDF0`）** 開放刪角鈕；③ **`8307{120}`（4B）是 PCBang 查詢**（`622260` 刪角成功尾段＋`PopupCash` mode4 `78EA10`）→ **`8308`（`623090` L282445）實讀 8B `<2i {120, pcbang@4}>`** 設 `mgr+6596`（`min_len=26393` 為分析器把 `result=mgr` 誤當 payload）；④ `6211`（動態長，`618C30`）→ `6212`（`6242B0` ≥4B rc）；⑤ `8310`（0B，`623CA0`）→ `6222`（`5EC360` ≥32B）＋`6220`（`5EC410` 4B）。**第二十三輪改名／歸屬複核**：`8102/8104` 各 19B（DWORD＋15B 名稱資料）；`10010` 是 IDCheck／PopupRename client sender，兩條 wire 格式分別為 `sub_6AD7E0 case 3` 的 0B 與 `sub_7C4670` mode 2/3 `button_cancel/button_ok` 的 17B，不可合併；S2C `10011` 的 reader 已註冊於 IDCheck，但回覆語義待證；`10012/10014` 雖由 `PopupRename*` 發出，但模式 2 綁 `text_clubid_before`／`textinput_clubid_after` 並使用 `T_MSG_CLUB_063`，屬球團改名，改列 M-10；`10021` 是 `5+Src` 的喇叭／廣播道具 C2S，配套 `10022..10024`，不是角色改名，改列 Global 廣播。**第三十四輪 sender-flow 複核**：Channel `sub_6125F0`（L275309–276083）初始化尾端送 `5201{}`；`button_notifyplaycount` 經 `sub_61B360→sub_61E1F0(50)` 送 `8305{i32 50}` 後隱藏該按鈕／sprite；`button_newmode→sub_625FE0` 送 `8353{}`；`button_pcbang_character` 僅在 `v138[83]<1` 時送 `8504{}`，否則走本地 `T_PCBANG_ERROR_04`；Channel selector 40 在 callback byte 非零時送 `8314{i32 mgr+6872}`，再依 `mgr+6868` 分支清除對應活動／補給控制；selector 45 是 `button_specialavatarsupply` 彈窗確認路徑，送 `8317{}`。`8040` 的 `sub_623BF0` 目前 direct xref caller=0（不據此宣稱不可達）。以上僅閉合 client sender/UI 觸發資料流，不證明 server request/reply、status code、獎勵／消耗品處理或官方改名規則；`5202/8306/8318/8354/8505` 等 reader 未憑 PID 鄰接配對，本輪不新增 handler。**第三十五輪 S2C `10011` reader/callback 複核**：`tcp_layouts.json["s2c"]["10011"]` 註冊在 `CInterfaceLayer_IDCheck` dispatcher `sub_6AD9F0→sub_6AF440`，讀取下界 19B；`@0` 為 byte，僅值 1 再讀 flag `@1` 與 `char[17] @2`。此分支以 factory selector 40 取得 `CInterfaceLayer_PopupRename`（selector 41 才是 Confirm），呼叫其 vtable[40] `sub_7C2830`，內部 event code 0、39B payload `{i32 mode=2,u8 flag,char[17],char[17]}`；`sub_7C2830 case 2` 正好消費 flag 與兩欄，第二欄由 `&Comp` 設為空 C-string。若 `@0==0`，reader 則依 manager state 建立 selectors 14 與 43/44 的 layer commands。這閉合 client reader→factory layer→callback 的靜態路徑，只證 UI route，不證 `10010` 的 server request/reply 關係或 status 語義；未新增 handler。**第三十六輪 mode-2 UI／status-0 路由複核**：`sub_7C2430` 的 mode 2 明確載入程式碼所命名的 `ui_popup_rename_club.bml`；`sub_7C33E0 case 2` 取 `text_clubid_before`、`textinput_clubid_after`、`text_camp` 控制項，顯示 `T_MSG_CLUB_061/062` 及依 `T_INFO_DATA_388/389` 選出的文字（`text_data.pak` 對應「白虎／青龍」）；Confirm `sub_7C3E10` mode 2 使用 `T_MSG_CLUB_063`。這直接支持 **`10011` status=1 的 callback 子分支**是球團改名 UI；但提供的所有 `.pak` 中未找到 `ui_popup_rename_club.bml`，本次只能以載入字串、程式碼控制項和文字鍵判讀，未見該頁實際 XML。status=0 在 manager `+5715!=0 && +5764>1` 時建 type 1→selector 44 `CInterfaceLayer_MyClub`，否則 type 1→selector 43 `CInterfaceLayer_ClubList`；另建 type 5→selector 14 `CInterfaceLayer_BackGround`。selector 身分可由 factory 確認；ClubList 的 `sub_633CF0` 依 `+5764` 顯示 join/joincancel/myclub/quit（state 9 隱藏 quit），但不命名其業務狀態；command type 1/5 的實際執行效果仍未知。`10010` 仍含 IDCheck 0B 與 PopupRenameConfirm mode 2/3 17B 兩種 sender；只 mode 2 有球團改名 UI 證據、mode 3 未能如此歸類，故整個 PID 不由 M-18 移至 M-10，十 PID 清單不變。這些仍是 client-only 證據，不推 status／flag 業務語義或 server request/reply，未新增 handler。 | R13 前刪角鈕無閘門封包且舊 `on_6393` 誤轉刪角；角色改名卡、社團團長交接檢查（`CHAR_019`）、VIP／休眠補給與真 PCBang 加成仍未實作 | 🔶 **R13 核心已實作**：`6134→6135` 後與刪角成功推 `8498{0,0,0,1,0,0}`；`on_6393` **僅同步 `selected_char` 不刪角**（測試以 `8716→8717` barrier 驗證）；`on_8038` 驗名稱與存在性 → `8039{0,0,slot0}`＋`save_async` 刪列＋修正 `selected_char`＋重推 `8498`；`on_8307` cmd=120 回 **`8308{120,0}`**；`on_6211` 回 **`6212{-1}`** 解鎖 UI；`on_8310` 回 `6222`（points/trophies 空徽章）＋`6220{0}`（回歸測試 `test_r13_create_and_delete_char_chain`）。**殘餘 10 個角色管理 PID**：`5201/8040/8102/8104/8305/8314/8317/8353/8504/10010`；球團改名 `10012/10014` 已歸入 M-10，喇叭 `10021` 已歸入 Global 廣播（`6211` 為政策回 `-1`、PCBang 固定非網咖 `0`） |
| **M-19** | **P2** | **房間內快捷面板（快速背包／技能包）、ActionSlot 商店／裝配與付費技能槽來源、自動配隊／自動匹配、房間觀戰開關與合作按鈕** | ① Room `button_quickinventory`/`button_skillbag`（`sub_823C60` L504509/504541）開啟房內 MyItemShop/MySkillShop 面板，送出 MyItemShop 11 個 PID（`5043/5060/6123/6125/6127/6129/6149/6213/7083/7085/7087`，含房內換裝 `5060` 8B、`T_INFO_CHANGE_CHARACTER_06` 特殊角色專用裝）與 ActionSlot 商店／我的動作 8 個 C2S PID（`6880/6882/6884`：目錄查詢(0B)／選取 44B 商品列／購買確認(8B)，分別配對 S2C `6881/6883/6885`；`6886/6888/6890` MySkillShop 動作清單查詢(0B)、`6892` 裝卸(6/7B)、`6897` 刷新(0B)，配對 `6887/6889/6891/6893/6898`）。RE `ui_skillshop`／`ui_myskillshop` 的 `button_ActionSlot_radio`（含 `sub_85CDE0`）證實它是第五個 SkillShop tab；`ActionSlot.txt` 只有 `Code/Name/Description` 三欄與 87 筆非空資料列，屬舞蹈／示威等動作名稱表，沒有價格或持有狀態。MySkillShop 的 `6887` reader `sub_767910` 消費 `u16 count + N×9B {i32 id,u8 type,i32 value}`，依 `type==1`／其他分入兩組；UI 以本地表查 `Name/Description`，持有列由 `sub_768000` 組出資源名 `ActionSlot/a<id>.png`；`6889/6891` 的裝配清單 helper `sub_769080` 則組出 `ActionSlot/as<id>.png`。抽取 `ActionSlot.pak` 可見兩種命名各 150 個 PNG，且數字 id 集合相同（只確認兩條資源路徑均存在，不推論圖像語義）。再將 `value` 交 `sub_769FE0` 以 86400／3600／60 的除數及 `T_INFO_DATA_616/617/618` 格式化為天／小時／分鐘文字。這只證明顯示 formatter 將 value 作為秒數格式化，不確定它是到期戳、剩餘時長或其他計時語義，也未補足價格與逐角持有／裝備真實資料。`tcp_layouts.json` 的 `2+9N` 是 client reader 下界（零筆讀取下界 2B），不可當作完整 wire 長度。`6889`／`6891` 亦各讀 `u16 count + N×8B {i32 id,i32 value}`；兩個 handler 經 `sub_769080(a2=1/2)` 分別以 `button_gameskill_radio` index 5／15 為顯示起點；UI XML 對應各有五個控制位置 5–9／15–19，分別位於 Key_Panel／Ceremoy_Panel 下方。`button_skill_remove` 從這兩組選取 id 後送 `6892 a4=0`；`button_skill_equip` 則從 `6887` 依 type 分出的清單取 id 後送 `6892 a4=1`。這些只證明 client 顯示與 sender 路徑，不足以建立服務端清單／裝備狀態語義，也不能將五個 UI 控制位置當作協定或伺服器 count 上限。`ui_myskillshop.xml` 有 `text_ActionSlot_Inventory_period0..19` 共 20 個顯示控制，MySkillShop UI 初始化將頁面顯示計數設為 20；這是 UI 分頁／顯示數，不是服務端持有上限或 `6116.extra_slots` 上限。C2S `6882` 複製目前選取的 44B 商品列；`6884` 為 8B 兩個未命名 i32，client `case 18` 在確認旗標非零時送出，故只記作確認步驟、不替欄位杜撰語義；完整 `sub_769B10` 本體確認 `6892` 以 `sub_C6E600(6892,v7-v9,v9)` 送 `{u8 selector=a3@0, u8 button flag=a4@1, i32 action id=v8@2}`；`button_skill_equip` 傳 flag 1 與當前 selector，`button_skill_remove` 對 radio index 5–9／15–19 分別傳 selector 1／2、flag 0。selector 1 時 `@6=u8(++v14)` 且 sender 長 7B：remove 設 `v14=a2-5`（可見 index 對應 wire 值 1–5）；equip 走 `this+7423` stride-3 清單，找首個 `*i==-1` 的 index 再加 1（未找到時 wire 值 0）。selector 非 1 時 sender 長 6B。此為 client sender 欄位／分支，不能據此推 server rule 或成功交易。`6885` reader 字串含動作購買及點數／BP／獎盃不足；`6893` reader 的 `T_INFO_DATA_628/629` 對應動作槽位不足／示威動作裝備條件。修正 S2C reader 的 cast 位移後，`6885` 實讀下界為 10B（`i16@0, i32@2, u8@6/@7, i16@8`），`6893` 為 9B（`i16@0, u8@2/@3, i32@4, u8@8`）。因此它是動作商品與裝配流，並非 `6116.extra_slots` 購買鏈。`6895/6896` 是 Lobby／Room roster 後的跨層玩家資料查詢／回覆，不屬 ActionSlot。伺服器 `extra_slots` 目前只決定 `6116` 的 5→20 槽數，付費增加該欄位的商品／封包來源仍未定位；`$buyskillslot` 只出現在 CheatSetting 閘控的開發指令路徑（`sub_AE7E60`→`40001` type 9 `{9,-1,-1}`），不是一般付費購買證據）；② `button_autoteamselect`（L504101）／`button_automatch`（L504114，`7093` 2B）／`button_cancleautomatch`（L504176）／`button_cancelfind`（L504221，`8009` 4B）；③ `button_observer_left/right`（`sub_81BD40` L500770–500772）→ **`8750`（1B u8 bool）**；④ `button_cooperation`（L504279）→ **`8700`（2B i16）**；⑤ Lobby `button_Filter_new`（`3001` 靜態表 13B；R14 handler 接受 12/16B wire）、大廳組隊／尋隊（`8065` 8B、`7076`/`7099` 15B、`3005/3007`、`3450` 1B、`8618` 0B） | R14 已接 Room quick-bag 一般裝／卸；第十六輪為 5 個只讀查詢 `6880/6886/6888/6890/6897` 加入空狀態 handler；`6116` 雖依 `extra_slots` 顯示 5..20 格，實際付費商品與購買封包尚未定位；ActionSlot 商品選取／購買／裝卸 `6882/6884/6892` 仍無 server handler，缺可信 catalog／price 與逐角持有裝備狀態；房長按「自動配隊／自動匹配」及合作按鈕仍無反應；第二十九輪另補 MyItemShop／Room quick-bag `6213→6214` item-lock 與成功後 `6065` 刷新。| 🔶 **R14 精選主鏈已完成（53→48 PID）；第十六輪 ActionSlot 空狀態查詢後主流程剩餘 43 PID；第二十九輪 D-12 `6213` 再移出 1 個，現為 42 PID**：Room `5060→5061` 支援比賽外裝／卸、以 `6017 op=1` 刷新；房長 `8750→8751` 觀戰狀態由 `8024 @92` 同步；第五十六輪依 generated C2S layout 將 `8750` 收緊為恰 1B 且值為 0/1 的 bool，並以 malformed-length／non-bool loopback cases 鎖定；新版 `3001` 四 filter index（0=全部頁碼、1=候房游標、2=篩選全部游標、3=篩選候房游標；1/3 wait-only）以共用排序與游標／頁碼切片輸出安全 `3002`，每個 frame 後收 `3450{kind+1}` ack；`3007→3008` 建／進房；`8029` 新 tab 改走 `3002`。kind=1 球隊／社團列表與一般房分流，普通 room increment 不推入 team tab；嚴守 D-19（新版 tab 絕不送 `8002 subcmd=0`）。**殘餘 42 個 C2S PID**（詳 §1.5）：ActionSlot 8 個請求中 `6880/6886/6888/6890/6897` 已回合法空狀態，商品選取／購買／裝卸 `6882/6884/6892` 仍待 server-side 資料；8 個請求對應 S2C `6881/6883/6885/6887/6889/6891/6893/6898`；`6895→6896` 是 roster 後的跨層玩家資料流，不屬 ActionSlot。真正增加 `extra_slots` 的付費交易鏈尚待定位；其餘仍有自動配隊／匹配／合作等按鈕。**第十輪補證（大廳雙軌制）**：`sub_6F6950`（L373458–373482）證實預設 `button_roomview_radio=0`（`this+644=1`）走舊版 `8001→8002`＋`sub_706E70→8005→8006`；玩家切到 **`radio=1`（`button_Filter_new` 新版篩選，`this+644=0`）** 才改走 **`3001`（13B，`sub_713B10`/`713560`）→ S2C `3002`（`sub_709E00`，填 `this+368`）**，且該頁籤雙擊／`button_join` 改走 **`sub_706C00` → C2S `3007`（20B `{u8 tab2, i32 flag, i32 room_no, i32 -1, i32 -1}`）→ S2C `3008`（16B `{v48, v49, is_create, res}`，`sub_7083E0`：`res==0` 直接 `sub_805F10` 推入 Room，不經 `8006`；`res==-1` 且 join 時彈 `T_MSG_MATCH_038`「球局已滿，無法進入。」）**。實作時務必注意 **D-19**（不可對新版頁籤客戶端發送 `8002 subcmd=0`，否則雙擊會觸發 `sub_706C00` NULL deref 閃退） |

#### 表 A：客戶端 414 個常數 C2S PID 中「伺服器完全無 `on_<pid>`」的 302 個全量清單（第五十一輪交叉更新）

> 歸屬方法：以 `tools/re/vtables.json` RTTI 去除共用 UI 基底虛函式後，取各 `CInterfaceLayer_*` 自身覆寫方法的 `.text`
> 位址錨點，將
> `tcp_layouts.json["c2s"]` 每個發送紀錄的 `fn` 配對最近同層錨點，再按按鈕字串與 `.c`
> 條件人工複核主流程組。欄位中的「有／無鄰近 S2C」是**layer/global
> 範圍內的機械式分類**：只檢查客戶端是否註冊 501 個 layer/global `s2c` PID 表中的 `pid+1` 或 `pid+2` handler；獨立
> `s2c_base`
> 不假設逐層可達。這不是語義上的 request/reply 對帳（例如 `8027` 的 `pid+1=8028` 是自動鄰接結果，不是 `8027`
> 的回覆），因此不能判定
> fire-and-forget，也不能推論有鄰近 handler 的請求一定等待回覆。R14 自 R13 的 315 個未處理 PID 中扣除 5 個
> handler（`3001/3007/3450/5060/8750`）；第十六輪再扣除 5 個無副作用 ActionSlot 查詢
> handler（`6880/6886/6888/6890/6897`），第二十九輪加入 `6213` item-lock handler（`6214{rc}`），並以 AST
> 重算差集零遺漏、零重複。第五十一輪逐一複核原列 M-16 九個 PID 的 C2S 長度、static caller、candidate S2C
> reader 與 server evidence boundary；將 6426/6428/6486/6501/7105 依 client UI/source owner 改列 M-10/M-12 周邊。

| 範疇 | 功能域（對應編號） | PID 數 | 有／無鄰近 layer/global S2C | 完整 PID 清單（升冪） | 備註 |
|---|---|---:|---:|---|---|
| **主流程** | M-16 真實創角族（CreateChar_Special1／PCBang 殘餘） | **4** | 4 / 0 | `8053`, `8502`, `8506`, `8508` | 核心 5 個（`8716/8051/8043/8036/6201`）**已於 R13 實作並移入已處理**；本列餘 4 個為 `CreateChar_Special1`／PCBang 創角分支；本列僅保留 sender-owned PID；原列 6426/6428/6486/6501/7105 依 ClubManage／UserList 等來源移至周邊，逐案證據見下節 |
| **主流程** | M-18 角色管理（刪角／鎖角／角色改名／PCBang／VIP／休眠） | **10** | 9 / 1 | `5201`, `8040`, `8102`, `8104`, `8305`, `8314`, `8317`, `8353`, `8504`, `10010` | 核心 5 個（`6393` 輪播聚焦、`8038→8039` 刪角、`8307→8308{120,0}`、`6211→6212{-1}`、`8310→6222+6220`）**已於 R13 移出**；其餘 10 個含角色改名 `8102/8104`、IDCheck／PopupRenameConfirm `10010` 的 0B／17B 兩種 sender（其中 mode 2 UI 是球團改名分支、mode 3 未證為球團改名），以及 Channel init `5201`、無已知 direct caller 的 `8040`、`button_notifyplaycount`／活動與補給 UI sender `8305/8314/8317/8353`、PCBang button `8504`（第三十四輪補 client sender-flow；第三十五輪補 S2C `10011` reader→PopupRename callback；第三十六輪確認 mode-2 club-rename UI labels 與 status-0 selectors，但命令 type 1/5 效果未知、對應 BML 不在提供的 pak；均只證 client route，不證 server request/reply/status、未新增 handler，10 PID 清單不變）；球團改名 `10012/10014`、喇叭 `10021` 已重分類至周邊 |
| **主流程** | M-19 房間快捷面板／ActionSlot 裝配、自動配隊匹配／其他大廳與房間按鈕（第二十九輪後剩餘） | **42** | 41 / 1 | `3005`, `4005`, `5043`, `5315`, `5316`, `6089`, `6123`, `6125`, `6127`, `6129`, `6131`, `6133`, `6141`, `6143`, `6147`, `6149`, `6185`, `6882`, `6884`, `6892`, `6895`, `7076`, `7083`, `7085`, `7087`, `7091`, `7093`, `7096`, `7099`, `8009`, `8011`, `8013`, `8027`, `8065`, `8074`, `8076`, `8412`, `8600`, `8618`, `8700`, `8702`, `8800` | R14 已移出 `3001/3007/3450/5060/8750`；第十六輪移出 `6880/6886/6888/6890/6897` 五個空狀態查詢 handler；第二十九輪新增 MyItemShop／Room quick-bag item-lock `6213→6214` 與 6065 list refresh（M-19/D-12）；仍未處理的 ActionSlot 子集為 `6882/6884/6892`，`6895` 是 roster 玩家資料請求而非 ActionSlot；其餘含自動配隊／匹配／合作等 |
| **周邊** | M-10／其他 `<3000` 與 `3xxx`（Global／IDCheck／好友／教練卡／社團大廳） | **11** | 9 / 2 | `2`, `1504`, `3003`, `3015`, `3460`, `3501`, `3503`, `3505`, `3507`, `3509`, `3511` | `3503/3505` 好友清單／邀請彈窗；`3501..3511` 部分屬 GroupBattle／教練卡 |
| **周邊** | M-10／M-13 `4xxx..5xxx`（社團／送禮前置／紙條／GM／GroupBattle） | **7** | 7 / 0 | `4017`, `4129`, `5031`, `5033`, `5041`, `5318`, `5509` | `5041`/`5318` 信箱／紙條相關；`5509` 全體紙條 |
| **周邊** | M-10／M-12／M-13 `6000..66xx`（社團管理／信箱／排行／賽事／送禮／抽卡／錄影／死代碼） | **61** | 55 / 6 | `6035`, `6044`, `6058`, `6073`, `6078`, `6093`, `6103`, `6145`, `6151`, `6153`, `6157`, `6159`, `6161`, `6163`, `6165`, `6205`, `6221`, `6305`, `6307`, `6309`, `6310`, `6316`, `6330`, `6335`, `6343`, `6345`, `6347`, `6349`, `6351`, `6353`, `6355`, `6357`, `6359`, `6361`, `6382`, `6384`, `6387`, `6411`, `6413`, `6426`, `6428`, `6440`, `6444`, `6445`, `6450`, `6452`, `6456`, `6460`, `6462`, `6472`, `6486`, `6487`, `6492`, `6495`, `6501`, `6503`, `6505`, `6507`, `6510`, `6512`, `6514` | 含 `6103`（全檔零參照死代碼）、`6058` 錄影、`6073`（7 筆 4B `{0}` item/original-view UI sends，非送禮）、`6093/6094` 送禮對象查詢分支、`6305..6316` 信箱、`6330..6514` 社團／抽卡／錦標賽；6426/6428/6501 的 client sender/callers 屬 ClubManage／PopupClub，6486 屬 UserListClub／ClubLobby／MySpecialTeam／UserList；這是 UI/source-domain 分類，不證明 request/reply |
| **周邊** | M-10／M-13 `6700..69xx`（特殊隊伍／抽卡／特殊服裝店／教練卡／排行／送禮） | **46** | 46 / 0 | `6701`, `6703`, `6705`, `6707`, `6709`, `6713`, `6715`, `6717`, `6719`, `6721`, `6723`, `6727`, `6729`, `6731`, `6733`, `6735`, `6737`, `6739`, `6741`, `6750`, `6752`, `6756`, `6761`, `6764`, `6766`, `6768`, `6774`, `6778`, `6780`, `6800`, `6802`, `6804`, `6806`, `6808`, `6810`, `6812`, `6814`, `6816`, `6818`, `6820`, `6822`, `6824`, `6826`, `6829`, `6830`, `6876` | `6701..6741` MySpecialTeam、`6768..6780` SpecialClothesShop、`6800..6830` CoachCard、`6735/6739` 排行／送禮 |
| **周邊** | M-10／M-12／M-17 相關 `7000..79xx`（UserList 搜尋／Game TCP 非結算事件／AI／社團對戰／教練卡） | **25** | 8 / 17 | `7003`, `7004`, `7006`, `7008`, `7010`, `7014`, `7028`, `7029`, `7030`, `7032`, `7034`, `7036`, `7067`, `7069`, `7070`, `7074`, `7098`, `7101`, `7103`, `7105`, `7107`, `7111`, `7202`, `7303`, `7900` | 7105 的 sender/callers 位於 UserListClub／UserList／GroupBattleList user-find contexts；該分類不證 server reply。`7064`/`7065` 已加入 Game-only、固定長度檢查與 debug-only no-reply handlers；不推測其 server-side 遊戲語義，亦不改房間權威狀態；其餘多為 Host／AI／社團對戰控制 |
| **周邊** | M-10／M-12 `8000..89xx`（社團／觀戰 `8061`／AI 練習 `82xx`／錦標賽 `83xx..84xx`／排行／活動） | **43** | 36 / 7 | `8019`, `8057`, `8061`, `8078`, `8100`, `8201`, `8203`, `8221`, `8251`, `8255`, `8261`, `8360`, `8361`, `8366`, `8368`, `8369`, `8371`, `8374`, `8376`, `8379`, `8380`, `8384`, `8386`, `8389`, `8391`, `8393`, `8396`, `8402`, `8406`, `8409`, `8411`, `8415`, `8423`, `8425`, `8436`, `8438`, `8499`, `8500`, `8616`, `8617`, `8724`, `8726`, `8804` | `8061` 觀戰進場、`8201..8261` Room_AI／練習、`8360..8425` Tournament |
| **周邊** | M-12 `9000+`（觀戰系統／VSLobby 聯賽／小遊戲／`15xxx` 錦標賽與配對） | **50** | 40 / 10 | `9000`, `9002`, `9004`, `9009`, `9100`, `9102`, `9110`, `9130`, `9134`, `9140`, `9146`, `9156`, `9160`, `9170`, `9176`, `9180`, `9190`, `9194`, `9198`, `9200`, `9210`, `9220`, `9226`, `9232`, `9234`, `9236`, `9238`, `9257`, `9270`, `9300`, `9302`, `9315`, `9319`, `9320`, `9323`, `9340`, `9362`, `9444`, `12001`, `15003`, `15004`, `15007`, `15009`, `15011`, `15013`, `15015`, `15017`, `15018`, `15019`, `15020` | `9000..9009` CObserverSystem、`9100..9362` VSLobby／VSLobbyMiniGame、`15003..15020` 錦標賽／配對 |
| **周邊** | M-10 球團改名 UI（`PopupRename*`） | **2** | 2 / 0 | `10012`, `10014` | `10012/10014` 各 17B；`PopupRename` 綁 `text_clubid_before`／`textinput_clubid_after`，確認 UI 有 `T_MSG_CLUB_063`，故不屬角色改名 M-18 |
| **周邊** | Global 全頻／全服喇叭（廣播道具） | **1** | 1 / 0 | `10021` | C->S `10021` 是廣播道具請求（動態 `5+Src`），相鄰 S2C `10022..10024` 為廣播結果／公告，不屬 M-18 |
| **合計** | **主流程 56 ＋ 周邊 246** | **302** | **258 / 44**（見下方註） | — | 與 `set(tcp_layouts.c2s 數字鍵) - set(fs_server.on_*)` **完全相等（腳本斷言零遺漏、零重複）** |

> 註：`258 / 44` 為全量 302 個對 **layer/global** `pid+1`/`pid+2` S2C key 的機械式鄰近統計；base
> routine 不納入，因其是否由各 layer
> 呼叫未證，且此數**不是 request/reply 語義分類**。第三十二輪以 AST 重算
> `set(tcp_layouts.c2s 數字鍵) - set(fs_server.on_*)`＝**302**；原差集 304 再扣除 `7064/7065` 兩個已實作的 no-reply
> status handlers（R12 343 − R13 28 − R14 5 − 第十六輪 5 − 第二十九輪 1 − 第三十二輪 2）。`8027→8028`
> 等異功能相鄰 PID 也說明此統計不能推出是否等待回覆或
> fire-and-forget。

#### M-16 九個原列 PID 來源重核（第五十一輪）

> 「sender」與「reader」均指客戶端靜態反編譯證據；`xrefs.json`
> 的 caller 只證明靜態呼叫邊，虛擬方法與 runtime/UI 可達性仍須實機驗證。下表所列 S2C key 是
> `tcp_layouts.json["s2c"]` 的相鄰 reader inventory，僅是候選 client reader，不宣稱 server reply 配對。九個 PID 在
> `fs_server.py` 均沒有 `on_<pid>`；沒有擷取到官服封包或 server builder。TCP C2S
> `6501`（ClubManage、0B）與數字相同的 P2P `6501` layout mismatch 是兩條獨立路徑。

| PID | source-owner 分類 | 靜態 C2S payload | sender／可達 caller 證據 | 可能的 client S2C reader（僅候選） | server request/reply 語義 |
|---:|---|---|---|---|---|
| `6426` | M-10 ClubManage／PopupClub；非創角 | 2 個 sender 都是 1B：`0065E460` 寫一個 byte；`00791BE0` 寫一個 byte。 | `0065E460` direct callers `0065A270/0065AF50/0065CF50`（ClubManage；`0065AD90` 另為 caller-list 的次層）；`00791BE0` direct callers `0078F430/00790960`（PopupClub）。 | `6427`：ClubManage `0065C090` 讀 `count@0`＋`count×33B`（layout 公式 `1+v12*33`）；MyClub `00732D60` 只轉交 callback、無 payload read。 | 只有同層 reader/key 鄰接；未證 `6427` 是 `6426` 回覆，狀態與 server 行為未知。 |
| `6428` | M-10 ClubManage／PopupClubJoinManage／Dropdown／PopupSelect；非創角 | 10 筆 sender records，全部 16B：byte `@0`＋15B 欄位 `@1..15`。 | `0065E250` 由 ClubManage `0065DF40` 呼叫；`00792DF0` 由 PopupClubJoinManage `00793290` 呼叫。`0067B7C0/00682290` 是 Dropdown、`00893360/00893A60` 是 PopupSelect sender 方法；xrefs 未列出 direct caller，故不可把函式存在當作已證 runtime 到達。 | `6429`：ClubManage `0065C2F0`、MyClub `00732EC0` 都讀 17B（byte＋15B＋byte），有 Club message/status 字串。 | UI 格式相似及鄰接只形成候選；無 server builder／capture 證實回覆關係、欄位或錯誤語義。 |
| `6486` | M-10 UserListClub／ClubLobby／MySpecialTeam／UserList；非創角 | 3 個 sender 各 8B、兩個 dword。`0060AD60` 依狀態寫 `{this+63,a2}`（`a2=-1` 時取 `this+54`；另一分支改送 `3003`）；`0076D4E0` 寫 `{0,a2}`；`0088DD00` 在 `a1>=0` 時寫 `{1,a1}`。 | `0060AD60` direct callers 為 UserListClub `00607250/00608110/00608CA0/00608DA0/00609020/006090A0/00609140` 與 ClubLobby `00646950`；`0076D4E0` 由 MySpecialTeam `0076D840/0076D940` 呼叫；`0088DD00` 由 UserList `00888040/008896E0/0088A320/0088B600` 呼叫。 | `6488`：`CInterfaceLayer_ClubList::006383C0` 讀 18B（byte＋17B）；其 owner 不是上述 sender owner，未找到可證的直接配對。 | 不因 `6488` 鄰接或社交 UI 發送就推出 server reply；request 目的、狀態與 reply contract 未知。 |
| `6501` | M-10 ClubManage；非創角 | TCP C2S `0065E530` 為 0B。 | direct callers `0065A270/0065AF50` 屬 ClubManage；`0065A270` 的 layer 初始化同時發 `6426{0}`、`6501{}`。 | `6502`：ClubManage `0065B5B0` 讀兩個 dword（8B），並更新 `button_modified` 顯示狀態。 | 這只證明 client reader 在同一 ClubManage dispatcher；不證 `6501→6502`。勿與 P2P `6501` 的 25B sender／22B reader mismatch 混淆。 |
| `7105` | M-10／M-12 UserList 搜尋與 GroupBattleList；非創角 | 3 個 sender 都是 4B 零值：`0060AA90`、`0088DF10`、`00901610`。 | `0060AA90` 由 UserListClub `00608DA0` 呼叫；`0088DF10` 由 UserList `008886F0/0088A320` 呼叫；`00901610` 由 GroupBattleList `008FD2C0/008FEB20` 呼叫。 | 在 layer/global `s2c` 中沒有 `7106` 或 `7107` reader key；這不排除非鄰接／runtime 路徑，但目前無候選配對證據。 | 無鄰接 reader 或 server handler；4B 零值 send-site 不證 fire-and-forget、回覆需求或服務端語義。 |
| `8053` | M-16 `CInterfaceLayer_CreateChar_Special1` | `00667F80` 發 0B。 | direct caller `00667100` 是 `CreateChar_Special1` 方法；該路徑在 layer 初始化且 `*(this+512)==15` 時才呼叫 sender。 | `8054`：同層 `00668D90` 讀兩個 dword，之後迴圈讀 12×i32（讀取足跡為 8＋48B；反編譯的 `min_len=8` 未涵蓋迴圈）。 | 同一創角 layer 只使其成為候選 reader；沒有 server builder／capture 證明 `8053→8054` 或 payload 的服務端含義。 |
| `8502` | M-16 `CInterfaceLayer_CreateChar_PCBang` | `00899200` 發 0B。 | direct caller `008976B0` 是 PCBang layer 初始化方法，於建立畫面時呼叫。 | `8503`：同層 `008996E0` 讀固定欄位與 count，再讀可變長清單／巢狀 item IDs（layout 含 `20+v18*4` 及其後變長段）；函式組裝 `customize\item\c*.xml`／`i*.xml` showroom。 | 可能是該 UI 的初始化資料，但 static caller／鄰接 key 不能證明 `8502` 觸發該回覆；完整 server payload／狀態未知。 |
| `8506` | M-16 `CInterfaceLayer_CreateChar_PCBang` | `00899130` 發 4B selector 值（`v6-1`）。 | direct caller `00898E00` 是 PCBang UI handler；`button_select_pos` 分支呼叫 sender，並更新本地選取狀態。 | `8507`：同層 `008995E0` 讀三個 dword（12B），寫 `this+244/248/252`，第一欄用於顯示身高數字。 | client input/output route 候選；無 server reply builder／capture 證明其配對或操作語義。 |
| `8508` | M-16 `CInterfaceLayer_CreateChar_PCBang` | `00898FA0` 發 27B：15B name `@0..14`＋3×i32 `@15/19/23`（取自 `this+64/65/66`）。 | `00898520` 的 `button_create` 分支在名稱非空且長度至少 4 時呼叫 sender；direct caller 是 PCBang owner 方法。 | `8509`：同層 `008992B0` 讀 i16；`0` 關閉/返回，`-1` 顯示 `T_MSG_CHAR_012`，`-2` 顯示 `T_MSG_CHAR_013`。這是 client-side outcome handling。 | 最強的 client-side name/create outcome 候選，但 request operation、三個 i32 欄位、成功條件與 server 回覆配對仍未由 server builder／capture 證實；不可據此新增 handler。 |

> 結論：M-16 從九項縮為四個創角 UI sender（`8053/8502/8506/8508`）；其餘五項確有 C2S static sender，但 owner/caller 落在
> ClubManage、UserList、MySpecialTeam 或 GroupBattleList。分類是 UI/source
> ownership，不表示這五項的 server 功能已完成；九項的
> server request/reply/error semantics 均不得只靠 PID 鄰接推定。未新增任何 server handler。

#### 表 B：常數表內已有 112 個 `on_<pid>`；41 個（34 列）；14 個靜態 log-only handlers；loopback no-reply/privacy 回歸

盤點涵蓋「純記錄／no-op ack／固定政策回覆／降級替代」；有限行為分類不代表完整功能已實作。

| PID | 目前行為（`fs_server.py`） | 性質與殘餘風險 |
|---|---|---|
| `3407` | 已認證連線僅記錄 client-supplied MD5 value；`sub_72BBB0` 的 post-`3408` 路徑回報本地比對通過 count，startup sender 另送 `Login+452`（觀察值 0）；明確記錄 **verification not implemented** | Server 未實作 `3408` manifest response 或獨立 MD5 驗證；`3407` 不在 `PRE_AUTH_PIDS`，startup sender 與 account-binding 次序待 runtime capture（M-13） |
| `15401` | 讀 41B 帳號後**無條件回 `15402(1)`**，不檢查頻道狀態／停權／帳號一致性 | 預檢永遠放行（真正閘門在 `on_6010`） |
| `6006` | 僅接受 4B `{i32 0}`；其他 shape 記 warning 並忽略，不回覆、不改狀態 | `sub_7120E0` 的目標版本 sender 無條件送 4B 零值；這是本地 parser policy，不等同官服 request contract；無 runtime capture |
| `8740` | 僅接受 0B；非空 payload 記 warning 並忽略，不回覆、不改狀態 | `sub_623310` 在開啟 ChannelList 前發送，靜態長度為 0B；這是依單一目標版本 client sender 設定的本地 shape guard，不代表官服 server policy；無 runtime capture |
| `7302` | `LOG.debug` 忽略 | 無 S2C `7303` 一般大廳 handler（合理） |
| `7415` | **P1-A 新增**：`on_7415` 以 `LOG.debug` 記錄 Lobby OnInit 固定 `{-1}` query，不發 wire reply | 全檔無 S2C `7415/7416` handler，純 metadata 記錄／降噪（合理，F-27） |
| `3450` | **R14 新增**：每個新版 `3002` frame 後收到 1B `{kind+1}` ack，只 `LOG.debug` 記錄，不回 S2C | 協定要求的 fire-and-forget flow-control ack；不具其他業務狀態（M-19） |
| `6880/6886/6888/6890/6897` | **第十六輪新增**：嚴格接受 0B 查詢；`6880→6881{i32 cnt=0}`、`6886/6888/6890→6887/6889/6891{u16 cnt=0}`、`6897→6898{i16 status=0}` | 只提供無目錄／無持有資料時的安全空狀態，不購買、不裝卸，亦不改 `6116.extra_slots` |
| `8003` | `LOG.debug` 忽略房間子列表分頁（12B） | 房間內子列表分頁無效果 |
| `8029` | 舊版列表忽略 12/16B 篩選參數並轉呼 `on_8001`；R14 新版 tab 改以 `3002` 安全刷新 | kind=1 球隊 tab 仍為空 namespace；一般新版房間列表可用，舊版篩選條件仍未套用 |
| `6034` | `LOG.debug` 記錄長度；不發 wire reply | Room OnInit 附帶查詢，無 S2C `6035` handler（合理） |
| `6046` | 一般對戰非交握中 `LOG.info`（不開局）；**R12 F-41 起**房長於 P2P 交握中送 `6046` 會中止交握並回 `5002`＋`6025{-8}` 解鎖 | 練習暫停／彈窗取消＋交握取消解鎖（合理） |
| `6024` | `LOG.info` 記錄 | Game OnInit 查詢，無 S2C `6024` handler（合理；勿重送 `6025`） |
| `6197` | 接受任意 payload，只 `LOG.debug` 記錄長度；client sender 為條件式 4B `{i32 0}` | C2S Appendix A 將其標為無需回覆、無專屬 S2C layout；server 不驗證 4B／零值、不改狀態亦不入庫（fire-and-forget candidate；無 runtime capture） |
| `32117` | `LOG.debug` 記錄 12B telemetry | 遙測不入庫（合理） |
| `7064` | Game-only，嚴格驗 4B 後 debug 記錄 client marker；無回覆／房間狀態變更 | client trigger/lifecycle 名稱仍未完全證實，不把它解讀為 server-side transition |
| `7065` | Game-only，嚴格驗 8B `{i32 reason,u32 elapsed_ms}` 後 debug 記錄；reason 0/1 對應靜態可見的 P2P event/local wait sender path；無回覆 | 遙測不能證明伺服器可達或權威比賽狀態，不用於結算／離房 |
| `20000` | 目標 client 靜態 heartbeat sender 為 0B；僅空 payload 回 `20001` 0B；非空 payload 記 debug 並忽略，不回覆、不改狀態 | 這是依單一 client static sender 設定的本地 shape guard，不證官服 server acceptance／stock-client malformed behavior；無 runtime capture |
| `20002` | `LOG.warning` 記錄 error.log／DirectX 報告 | 不落盤保存供診斷 |
| `6028` / `6029` | `LOG.debug` 記錄 Host／Game 模式事件 | 無 S2C handler（合理） |
| `6085` | 只存 `room.last_seed`，從未使用 | 合理（seed 由 Host 經 P2P `6602` 下發） |
| `6105` | `kind==5` 的 legacy 分支回 `6106` 空清單；`kind=1..3` 仍回本地 catalog skill 清單 | client 第五個 SkillShop radio 靜態路徑改走 ActionSlot `6880`；此 fallback 不代表 `6116.extra_slots` 擴槽購買已實作，交易鏈仍待定位 |
| `6121` | 收到 0B request 後固定回 `6122{1}`，不驗證狀態或執行 redirect | Client 將它用作離開目前 server 前置流程；這是固定 ACK，不證明 redirect/account binding；`6081/6082` 另行控制實際切換 |
| `6167` | 恆回 `6168{-1}`（無師徒） | 師徒系統未實作（M-10 降級 stub） |
| `4003` (`/invite`) | 降級為對方收 `5002 type=3` 悄悄話文字（含房號） | 非原生可點擊接受／拒絕的邀請彈窗（M-10/M-06 降級） |
| `4015` | 只回 `4016{1}` 解鎖 `+2357` busy flag，**不送 67B MVP 資料** | MVP 投票／展示未實作（刻意降級避免偽造封包） |
| `4131` | 恆回 `4132{0}`（no-op） | Host state-4 查詢永遠無操作（合理降級） |
| `8263` / `8802` | `8263` target-client static sender 的 13B 合法 request 與 malformed 12/14B 都回 `8264`（0B no-op）；malformed length 僅 warning，`8802` 回 `8803`（0B no-op） | Loopback 鎖定當前本地 ACK 行為且不改 match state；這不證明官方 server 接受 malformed length 或 stock-client 會送錯長度。兩者只讓教學／AI 流程不卡住，未記錄教學進度或發放獎勵；`8263` 外部語義仍未分類 |
| `8213` | 0B tutorial-clear request 固定回 `8214{i32 0}`，不記錄通關／獎勵 | `through.lub` client sender 已知；目前是相容 ACK，不代表伺服器已實作教學進度 |
| `7051` | C2S layout 有 2B／4B sender；handler 僅在 `len>=4` 讀 i32，否則記 `-1`，之後一律回 `7052` 0B | `7052` 是明確 placeholder，非已驗證的有效 reply；特定靜態 Result reader 路徑至少讀 60/126B，但 runtime receiver／官方 payload 仍未知（D-15） |
| `6200` / `7012` | 計入 `finish_votes` 表決 → `end_room_game` → `8107{0}`（**R13 起**銜接 `_settle_after_grace`→`_settle_match_now` 入帳 EXP/BP/W-L）；local parser 僅接受 target-client static shape 6200=0B／7012=4B，其他長度 warning/drop、不計入 `finish_votes` | 回房表決與伺服器端入帳已完成；malformed 長度政策不等同官方 request contract 或 runtime 證據；官方 Result EXP 動畫／`PopupLevelup` 觸發鏈仍待 D-15／M-15 |
| `6211` | **R13 新增**：回 `6212{-1}`（＋名稱）恢復 `button_charlock` | 本服不開放角色鎖，屬固定政策拒絕＋UI 解鎖（M-18 降級） |
| `8307` | **R13 新增**：`cmd==120` 回 `8308{120, 0}`（8B） | 固定回報非 PCBang（清 `mgr+6596`）；無網咖加成（M-18 固定政策） |
| `8310` | **R13 新增**：回 `6222`（points/trophies＋空徽章）＋`6220{0}` | 讓休眠／VIP 補給鈕有合法摘要而不卡 UI，未發放 VIP／休眠獎勵（M-18 降級 stub） |

---

## 2. 有疑慮／未驗證的假設盤點（Doubtful / Unverified）

| ID | 嚴重度 | 有疑慮的假設 | 二進位證據與反證／不確定處 | 風險與驗證方式 | 狀態 |
|---|---|---|---|---|---|
| D-01 | **P0** | **曾假設 `0x11B5ED8` 是 P2P 管理器、`6025` 內含一般對戰 P2P 初始化** | **二輪 `objdump` 全掃 150 處 `0x11b5ed8` 參照已翻案**：全部只呼叫 `A00AA0/A00B40/A00C90/A00DF0/A01000/A01020`——`A00AA0` 建構 `CReplayDataHandle`（`this+264`），`A00C90` 設 `this+268`，即 **`0x11B5ED8` 是 Replay 錄影單例**；`sub_818590`（`6025`）**只讀 `@0 i32 res`**。真正 P2P 引擎是 **`FSGameStartProcessMgr`（`0x11B1930`，getter `sub_808D30`）**，由 Room 的 `32100..32114` 驅動；Host 在 **`32112 @4==0` → `sub_83E120` → `sub_AEEA20` → `sub_AEBDD0(role=2/6)` → `beginthreadex(sub_AEB500)`** 建立 RakNet/ENet Server | RE 已結案（詳見 §2.1）；Stage 4 應直接實作 `32100..32117` 狀態機，不必再追 `0x11B5ED8` | ✅（RE 結案；Stage 4 實作仍屬 M-01） |
| D-02 | **P1** | **假設 `6100` 填滿欄位後客戶端角色結構就是乾淨的** | `sub_5A62B0`（`0x005A62B0`, L219155）在建立 392B 角色結構時**只初始化了前 ~40B 與尾部部分欄位，`+40..+180` 留下未初始化堆疊資料**，隨後 `sub_61F4D0`（`0x0061F4D0`, L280747）將整個 392B 原樣 `memcpy` 至 `mgr+4056` | `6100` 未對應到的欄位（例如未送的裝備／技能／外觀細項）在客戶端內是不定的 stack garbage。第四輪 M-03 已實作 `6011(@0==1)`，於 Lobby OnInit 覆寫 `mgr+4057..4268` 與 `CharManager+3912/3916`，清空並重建 `mgr+4084` 道具容器後呼叫 `sub_90CC30` 組裝角色。另實掃全部 `.pak` 發現舊預設 `face=2`（`c2.bml`）缺 14 個基礎模組，已改預設 `face=0`（`c0.bml`，`char_type 1..5` 全部 0-missing） | ✅（搭配 M-03 完成；商城／技能交易封包屬 M-11） |
| D-03 | **P1** | **以來源 IP 維護換服 redirect；0B `6385` 無憑證，無法識別請求者** | `6385` 為 **0B**（`sub_624070`），不含帳號或一次性 ticket；`ServerConfig.redirect_ttl` 預設 `60.0s`，可用 `--redirect-ttl` 調整。所有 listener 共用 `FreeStyleServer.redirects`，只以 `peer_ip` 分組；`--game-port` 不另建身份資料。`on_6385` 對非 loopback 預設拒絕任何有 pending redirect 的請求，回 `1024(-1)` 且在 `pop_redirect` 前返回；明確開 `--allow-insecure-reauth` 時僅允許 pending 只涉及單一帳號，若有多個不同帳號仍 fail-closed | 非 loopback 預設不會讓未知連線消費 pending redirect；但 operator opt-in 後，來源 IP 上任意連線仍可領走單一帳號 pending，loopback 亦保留原版相容路徑。較安全的 client interlock `m_Hsserverinterlock=1` 走帶 ticket/token 的 `1003`／`1031`；僅分開 listener 的 `--game-port` 不會讓 0B `6385` 可識別。**已緩解而非根治**：D-18② 的身份缺口仍存在於 opt-in／loopback 例外，且 server 無法從該封包還原發送者 | ✅（非 loopback 預設 fail-closed；明確 opt-in／loopback 仍接受協定身份風險） |
| D-04 | **P1** | **`1023` 重連登入直接信任 `@209 char[21]` 的帳號字串** | `on_1023` 只比對版本（`@188:204`）與帳號存在性，未驗證任何 session token／密碼 | **二輪已修復（F-13）**：`1023`（及 Slot B `1003`）驗證 `1004` 核發的 `session_token`（`@209`/`@225`）與 `ticket37`（`@151`），偽造 token 回 `1004(-1)` 且不消耗 redirect queue；僅 loopback（`127.0.0.1`/`::1`）保留本機帳號名 fallback，外網需顯式加 `--allow-insecure-reauth` 才允許無 token 重連 | ✅ |
| D-05 | **P1** | ~~**跨層聊天 `chat_type` 假設通用**~~ | **Lobby `sub_70C350`（L383903–383975）只接受 `0` 或 `12`**；**Room `sub_819DD0` 的 `default` 接受 `9`**；**第八輪補充**：ItemShop `sub_6DD320`（L362794–362840）／SkillShop `sub_85FF20` **只渲染 `3`（密語）與 `2`（社團）**，直接丟棄 `0/9/12` | ~~單一 type 公告必有一層吞掉訊息~~；M-11 若將商城改為獨立 stage，`broadcast_system` 與 `_send_system(type=0)` 在商城層仍會被吞（見 **F-19**） | ✅ **R13 已結案**：Lobby 送 `type=0`、Room／Game 送 `type=9`，`_SHOP_STAGES`（ItemShop／MyItemShop／SkillShop／MySkillShop）於 `_send_system` 與 `broadcast_system` 統一改送 **`type=3`**（密語通道渲染系統提示）；`6079` 購買前檢查失敗另以 `6080{-1, -1\|-2}` 彈窗回報（回歸測試 `test_r13_itemshop_and_myitemshop`） |
| D-06 | **P2** | ~~**大廳快速配對分支 `mgr+5708` 寫入來源不明**~~ | `mgr+5708` 全檔共 6 處寫入（`xref.py 7146F0` ＋ `.c` 掃描）：`sub_6EE640` L370261（一般 Lobby OnInit 強制歸 `0`，覆蓋 `9185`/`1032` 的 `=2`）、`sub_641790` L296760（ClubLobby OnInit 設 `1`）、其餘為初始化歸零／`sub_818590` 錄影旁路；`sub_A2C910` 在 `mgr+5708==0` 走一般對戰（layer 2 Lobby / layer 3 Room） | ~~來源未明~~ | ✅ RE 結案：一般大廳恆為 `0`；`=1` 為社團大廳（已由 `on_8029` 支援）；`sub_719430` 的 `v48` 為 `RoomSummary @62`（伺服器固定送 `0`，不會誤入觀戰子模式） |
| D-07 | **P2** | ~~**`8080/8082` 是否為房間清單排序／篩選，以及 `8081/8083` 的 UI 消費路徑未確認**~~ | `sub_712E00`（L386521/386527；C2S 均為 4B）唯一 direct caller 為 `sub_721EE0`，後者由 `CInterfaceLayer_Lobby::sub_6F7F50` 的房卡 overlay 路徑呼叫；`8082` 另需 `this+644==0 && byte_11B6A99!=0`。`sub_7075E0` 寫 `this+728`，`sub_721EE0` 用於 `T_TOUR_REMAIN_TIME`；`sub_707630` 寫 `this+736..744`，同函式用於 `T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`。`sub_7178C0`／`sub_719430` 未把這些欄位用作列表排序／篩選 | ~~錯把 query argument 當 sort/filter key，可能令 server 清單被 tooltip request 重排~~；真正清單 page/cursor 與新版 filter 分別走 `8001`／`3001` | ✅ RE 結案：`8080/8082` 是 Lobby 房卡詳情 overlay query，不是清單控制；線上實際 detail fields 的 server-side 來源與值仍未證，歸 F-20／M-08／H-09，UI 實機留 M-15 |
| D-08 | **P2** | **`6009` 錯誤碼 `-4/-5` 的 `%d` 參數與 `-41/-42` 自訂訊息分支** | Channel `sub_61FB00` 與 VSLobby_TCP `sub_A72440` 的 `-4/-5` 各讀 @39 4B；`text_data.pak`（CP950）確認 `-4→T_TOUR_ENTER_ERROR_01`（上一季 TOP 錦標賽優勝次數至少 `%d`）、`-5→T_TOUR_ENTER_ERROR_02`（角色最低等級 `%d`）。Hex-Rays 將 varargs 隱去，但 `objdump 0x620062..0x620177`、`0xA72898..0xA72992` 顯示 @39 的 32-bit 值在 `sprintf` 呼叫前壓入 stack 並由 12B cleanup 清除，故為第三個 `%d` 引數；payload 為 43B，非「指標字串」。Channel `-41/-42` 各複製 @39 起 201B（240B）；VSLobby 只有 `-41` 同形 custom-message 分支。IDCheck `sub_6AE570` 是另外的 33B direct-read binding（@0 15B、@15 16B、@31 2B；無長度檢查），不能套用 Channel error switch。舊 `132B` 下界來自 `analyze_tcp.py` 把 `(void *)(a2+33)` 的外層 cast 誤作 cast-before-arithmetic，將 byte cursor 33 錯乘 4；修正 cast precedence 並以 reader regression 鎖定 33B。 | Server `on_6010` 目前只送 `-2/-30/-1/-23`（均為 39B）及成功 39B；未送 `-4/-5/-41/-42`，故不改 server policy。`build_6009` 已保留 43B 數值參數與 240B custom-text builder。新增 RE 回歸鎖定 C2S 6010 四個 21B senders、S2C 6009 三個 layer bindings、text keys／wire variants；Appendix B 改列明確 `6010` 對照，並註明其他鄰近 PID 不代表 request/reply。 | ✅ RE 靜態結案；真實 UI 呈現屬 M-15 外範圍 |
| D-09 | **P2** | **未驗證真實 Windows/Wine 渲染與計時器行為** | 例如：`8024` 與 `6041/6033/6017` 連發是否需要 frame 間隔；在 effective `m_Readybutton==0` 分支下 1v0 開始鈕於 UI 被停用（L507301 `team0 == team1`），單人 raw `6022` 進 Game 層後 AI/對手為空是否會卡住 | 必須用真實客戶端搭配 `fs_server.py -v` 跑一次完整實測；未知 C→S PID 的 `UNHANDLED` log 僅記 PID／長度／stage metadata，不記錄 payload hex | 🔍 |
| **D-10** | **P2** | ~~**`6068` 多包 append 的 `mode` 語意與單包上限**~~ | `objdump 0x6d4a48..0x6d4bda`＋`0x6d4ff1`：`mode==1`（8B `{1,gender}`）清空 list；`mode==4`（8B `{4,gender}`）觸發分類＋排序＋UI ready；`mode==5` 直接 return；**其餘 `mode`（如 `0`）讀 `{gender,cnt,cnt×110B}` 並以 `sub_46BCB0`（`std::list::insert(end, entry)`）尾端追加**，不清空前包 | 110B entry 每包最多 `⌊(8192-12)/110⌋ = 74` 筆（8,152B）；種滿 1,938 件男裝約 27 包可完整累加 | ✅（`objdump` 結案） |
| **D-11** | **P2** | ~~**`6068` 頁籤過濾（`S[40]`、`S[25]`、`S[2] kind`、`S[3] subtab`）的完整對照表**~~ | `objdump 0x556e30..0x556fbf`（參數基址＝`S[0]`）：mode 1：`S[40](byte@0xa0)∈{0,1}` → `S[1]=S[2]`（`+0x08`），否則 `28`；mode 4：`S[40]∈{0,2}` → `S[1]=S[2]`；mode 2/5：`S[40]` 分別限 `{0,1}`/`{0,2}`，再依 `S[25](+0x64)` 給 `1→12(New/全部)`、`2→13(推薦)`、`3→26(特殊)`、`其他→0`；最後 **`S[36](+0x90)==0` 強制 `S[1]=28`（隱藏）**。分類貼圖 `ui_shop.pak:itemshop_button02.png` ＋ `ui_itemshop.bml` rect 對照：`S[2]` 為 `1髮型/2上衣/3褲子/4套裝/5鞋子/6飾品/7紋身/8其他`（對應 `<channel>`：`1`→1、`4`→2、`8`→3、`12`→4、`16`→5、`512`→6、`1024`→7、其他→8）；`sub_556CA0` 再要求 `S[3]==subtab`（送 `0`） | 送 `S[2]=1..8`、`S[3]=0`、`S[25]=0(SP)/1(BP)`、`S[36]=1`、`S[40]=0` 時，SP/BP 子頁籤與各分類頁籤皆可見（`S[25]=2` 僅用於推薦頁籤，但會讓卡片顯示為獎盃，故首版不送 `2`） | ✅（`objdump`＋UI 貼圖結案；M-15 實機複核） |
| **D-12** | **P2** | **`6066`（我的道具）`d8/d12/d13`、末尾 `u8 → this+188` 與 `6070 b188` 的連動語意** | `sub_749330` 永久（`period_type=0`）entry 實為 **39B**（`<iiiH6iB`：`uid, code, d8, u16 d12, d13, period_type, v17, v18, v21=0, v22=0, u8 v23`），entry 後尾 1B 寫 class `this+188`。`sub_74B5C0` 對 `op<=1` 讀 `{u8 eq,u8 b188}`：`eq` 寫入 per-item `node+260`、`d13=(op==0)`，`b188` 寫入 class `this+188`（勿混同 `node+260`）。`sub_74C330` 以 d13 非零／`10` 分支控制 UI；`sub_74EDD0` 遇 `d13==10` 顯示 `T_INFO_CHANGE_CHARACTER_06`「此物品為特殊角色專用道具。」。期限／數量文字則由 `period_type`（renderer `v162[18]`）及後續 `[19..22]` 選取：`無限制`、剩餘天／小時分鐘，或剩餘個數。d12（`u16 @12`）到 renderer 的欄位對應已由 decoder／record-copy 路徑證實：`sub_749330` 將 `LOWORD(Destination[12])` 寫在以 `&v9` 為首的 staging record byte +56；`sub_754DD0`→`sub_755010`→`sub_7557E0` 將 256B record 複製至 list node +8，`sub_74C330` 的 `v162` 指向該 node base，故 record +56 正是 node +64／`*((_WORD *)v162 + 32)`。此值在 `d13==0`、`v21[36]`（`v162[63]`）==1 且 `dword_11B68FC` 開啟時直接控制 `button_itemlock_%d`：0=鎖定鈕可用且出售鈕可見；非零=鎖定鈕仍顯示但停用、出售鈕隱藏。點鎖定鈕會顯示 `T_MSG_ITEM_094`「鎖定後，角色或物品無法刪除或轉賣。另外，也無法解除鎖定。」；按鈕 handler 以 row `uid/code` 建 command 28，確認後發 8B C2S 6213 `{uid,item_code}`；4B S2C 6214 的 rc=0 觸發列表刷新。截至 R28 本地 `fs_server.py` 尚無 `on_6213`；R29 新增處理與持久化（實際本地行為見本列「實際影響」欄）。靜態 client evidence 強力支持 d12 為 item-lock 狀態欄；具體 bitmask／官服策略仍未知。`this+188==2` 在 `byte_11B6B18` 啟用的 accessory-item UI 分支、目錄效果位元與 `node+260` marker==1/2 時，令 `button_accitem_check` 的 `CGUIButtonCheck` state 設為 0（一般為 1；marker==3 走 state 4）；這是 accessory-check 控制，不是上面的 item-lock 鈕。6066 尾 byte 與 6070 `b188` 都寫這個 class byte；初始化設 0。 | 本地 R29 已把永久裝 builder 的 d8 填為同一份 catalog policy 的 `ShopItem.sell_bp`，d12 填為 `int(OwnedItem.locked)`（0/1）；`on_6213` 僅接受精確 8B `{uid,item_code}`，驗證目前角色持有相符 code 的 catalog 物品後設為 one-way lock、落盤並回 `6214{0}`，重複相符請求亦回成功。成功回覆後 client 會送 `6065` 刷新；因此 `STAGE_ALLOW[6065]` 同時允許 `myitemshop` 與 `room`，覆蓋 Room quick-bag overlay。`6069 op=4` 對 locked row 回非零 rc 且不增加 BP 或移除物品。schema v2 的 `owned_items_json` 以可選第六項持久化 lock bit；舊五項 rows 預設 unlocked，向後相容。這只讓本地 d8 quote 與本地自訂 `sell_bp` 退款一致，不宣稱官方退款公式；正式 Windows client UI 呈現／official policy 仍待 M-15。`d13==10` 特殊角色提示與期限 `period_type` 分支維持原實作；`this+188` 僅已證 accessory-check UI state effect，未當作 item-lock flag 或期限。| 🔍（wire 已結案；欄位／UI 語義僅部分靜態釐清，待實機確認） |
| **D-13** | **P2** | **`6032 @4 game_type`（自由球場 16／練習 128）與一般對戰 `32100..32115` 是否完全共用** | `sub_818590`（L499055–499081）依 `mgr+4740` 分流邏輯層；目前伺服器 `on_6032` 丟棄 `@4`、`build_8711` 固定 `room_kind=0` | 未來若開放自由球場／練習模式（M-12），須先實機確認其 P2P 開局交握與 `6025` 分流是否與一般對戰一致 | 🔍 |
| **D-14** | **P2** | **關閉自動建角後，空角色帳號（`char_count=0`）的導向行為** | `build_6013(res=1)`（`sub_6215D0` L281642）彈 `T_MSG_CHAR_002`「點選[創造角色]創造新的角色。」；`button_multiplay` 在 `char_count==0` 時是否自動開 Win 8 或需先回 `6013{1}` 尚未驗證 | 實作 M-16 時需以 `--no-auto-create-char` 實機走一遍「新帳號 → 0 角色 → 創角 → 選角 → 進頻道」 | 🔍 **R13 進度**：`--no-auto-create-char`、空角色 `current_char()` 安全保護（F-24）與 M-16 創角主鏈皆已完成並有 loopback 測試；空角色帳號在真實 Channel UI 按「多人連線／創造角色」的實際導向仍待 M-15 實機走查 |

### 2.1 D-01 結案：一般對戰 P2P 啟動鏈（`objdump` 全掃驗證）

1. **`0x11B5ED8` = Replay 錄影管理單例（非 P2P）**
   - `/tmp/fs_text.asm` 全檔共 **150 處** `mov ecx, 0x11b5ed8`，其後呼叫僅收斂到 6 個函式：
     `sub_A00AA0`（建構，`new(0x354)` → `CReplayDataHandle` 存 `+264`）、`sub_A00B40`（解構）、
     `sub_A00C90`（寫 `+268` 錄影旗標）、`sub_A00DF0`（`GetOpenFileName` 選 `.rep`）、
     `sub_A01000`（讀 `+268`）、`sub_A01020`（讀 `+264`）。
   - Room `6025`（`sub_818590`, L498841）只讀 `@0 i32 res`；L499084 的 `sub_B35720()` 是空函式；
     L499087–499138 的 `dword_11B5ED8` 操作全部包在 `dword_11B69A8 != 0`（`m_Replay`）內，只是寫錄影檔頭。

2. **真正的 P2P 狀態機：`FSGameStartProcessMgr`（`0x11B1930`，lazy singleton `sub_808D30` L492509）** Room
   dispatcher（L494536–494554）綁定與實際行為：

   > **M-01 勘誤（已修正實作）**：舊表將 `32102=42B`/`32112=54B` 當作已知的 VSLobby 長度並混入一般對戰 Room，且誤以為
   > `32108` 才建
   > socket、`32102` 才連 Host。VSLobby `AA5970`/`AA6690` 只讀至 `@21`（≥22B），`AA61B0` 讀至 `@43`（≥44B）；handler
   > 的讀取下界不等於完整 wire 長度，目前未找到 builder／server protocol path 證明 `42B/54B`。實際一般對戰 **Room**
   > 層為：`32102`（**22B**）才是綁 UDP socket 並連 **STUN 端點**（state 1）的起點；`32108`（8B）只是 state
   > 4 上傳測速；**玩家 Host 模式**下
   > Client 連 Host 發生在 **`32114`（state 6，`sub_AEDD10`）→ `32115`**；`32112 @4!=0`（state 7/8，45B `0xD1 '5'`
   > handoff）**僅用於官方專用 HSServer（`32110 host_missing>0`）**，因玩家客戶端 `CLogicLayer_Host`（vtable `0x10B0A18`
   > → `sub_A58E70` → `sub_A4BE60`）只驗 Composer checksum 分派 PID，完全沒有 raw `'5'` 處理分支。完整欄位表見
   > [03 章 §1](03-p2p-transport.md#1-tcp-中繼控制通道3210032118與後端選擇)。

   | 順序 |                                                                              S->C PID |      長度 | `FSGameStartProcessMgr` state                                                                                                                                                                                                 | 客戶端回覆（收齊才推進）                                                                                          |
   | ---: | ------------------------------------------------------------------------------------: | --------: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
   |    0 |                                             （C->S `6022` 4B `{0}` / 可選 `6026` 8B） |         — | 房長按開始（`sub_812240(1)`），伺服器產生 `seq`                                                                                                                                                                               | —                                                                                                                 |
   |    1 |                                               **`32100`** `{seq, arg1=0, net_type=2}` |       12B | `sub_AEF150` 存 `mgr+276/560/552`，印 `T_MSG_NET_002`                                                                                                                                                                         | **全員** `32101` 12B `{seq, 0, mgr+556}`                                                                          |
   |    2 |                                      **`32102`** `{seq, stun_ip[16]@4, stun_port@20}` |   **22B** | `sub_AEE230`：`local_port=0` 啟動 ENetClient（role 5）→ **state 1**，每 300ms reliable 送 9B app payload（含 `0x30`；加 wrapper `0xD1` 後 wire 為 10B）；收滿 5 次 28B echo（`@9` IP、`@25` LE port）後主動 `DISCONNECT` STUN | **全員** `32103` **53B** `{seq, st@4, pub_ip@5, pub_port@21, loc_ip@23, loc_port@39, avg_rtt@41, +548@45, a3@49}` |
   |    3 |                                                            **`32110`** 初選 Host 公告 |      213B | `sub_AF0000` 純 UI（`"%s is hosting"`＋訊號格）                                                                                                                                                                               | —（不需回覆）                                                                                                     |
   |    4 |                                   **`32106`** `{seq, k, k×51B peer(pub/loc ip:port)}` | **8+51k** | `sub_AEE4F0` → **state 2**：對所有其他玩家（排除自己）打洞                                                                                                                                                                    | **全員** `32107` **12+41k** `{seq, +556, k, k×{name, obs_ip, obs_port, recv_cnt, rtt_sum}}`                       |
   |    5 |                                                 **`32108`** `{seq, bw_kbps}`（≥2 人） |        8B | `sub_AEE8E0` → **state 4（1.5s）**：對 peers 單向發 200B `0x0A 'a'...`                                                                                                                                                        | **全員** `32109` **8+19k** `{seq, k, k×{name, speed}}`                                                            |
   |    6 |                            （伺服器端最終 Host 評選；若與初選不同，再送一次 `32110`） |         — | 全員可達 ＞ Open NAT ＞ 可達數 ＞ 低 RTT ＞ 上傳速率 ＞ 房長 ＞ 入房序                                                                                                                                                        | —                                                                                                                 |
   |    7 |                          **`32112`** `{seq, nat_flag=0, 0, 0, 0, opts[4]}`（僅 Host） |   **44B** | `sub_AEEA20` → **state 5**：綁 `mgr+404` 建 `FSP2PNetEnetServer`（role 6），`sub_AEDBA0` 對各 peer `obs_ip:obs_port` 送 5B 零值預打洞                                                                                         | **Host** `32113` 10B `{seq, 0, 0}`                                                                                |
   |    8 |             **`32114`** `{seq, host_ip@4, host_port@20}`（各 Client，玩家 Host 模式） |   **22B** | `sub_AEEB40` → `sub_AEDD10` → **state 6**：重用 `mgr+404` 對玩家 Host 發 ENet `CONNECT`（Host 已於 `sub_AEDBA0` 送 5B 零值預打洞）                                                                                            | **各 Client** `32115` 8B `{seq, 0}`                                                                               |
   |   8' | **`32112`** `{seq, nat_flag=1, hs_ip@10, hs_port@26, opts[4]}`（**僅官方 HSServer**） |   **44B** | `sub_AEECC0` → **state 7**（送 45B `0xD1 '5'+44B 規則`，收 HSServer `0x35` 回覆）→ **state 8**（重連指定 port）                                                                                                               | **各 Client** `32113` 10B `{seq, 0, port}`                                                                        |
   |    9 |                                                              **`6025`** `{i32 res=0}` |        4B | `sub_818590` 切換至 `CLogicLayer_GamePlayGround`                                                                                                                                                                              | 進 Game 層（之後走 P2P `1101` UserLogin 等，見 [05](05-p2p-game-protocol.md)）                                    |

3. **M-01 實作結果（`server/p2p_enet.py`、`server/start_handshake.py`、`server/fs_server.py`）**
   - **UDP ENet STUN（`p2p_enet.py`）**：預設監聽 `TCP port + 1`（`--p2p-port`，`port=0` 時取 OS 指派的第二個 ephemeral
     port，`-1` 關閉）；實作 ENet 1.1 變體 `CONNECT(0x82)`→`VERIFY_CONNECT(0x83)`（嚴格回聲 `chCnt` 與 throttle 三值、LE
     `connectID@36`、BE `peerID|0x8000`＋`sentTime`）、ch0 reliable `rseq`
     去重與 ACK、0.25s 重傳×12、20s 閒置清理（上限 512 peers），並回覆 28B `0xD1 '0'` echo。**不回應未連線 `0x0A`
     探測**以免成為 UDP 放大反射器。
   - **控制狀態機（`start_handshake.py`）**：每房 `game_seq` 遞增，同時只跑一局交握；每階段嚴格檢查 `seq`，任一回覆
     `code!=0` 或逾時即呼叫
     `on_failure`。交握中有人 `8007`/`4001`/`/kick`/斷線時，`leave_room` 原子 `cancel()`、照常交接房長、廣播一次
     `8002(2)`，不會殘留舊交握工作。
   - **CLI**：`--no-p2p-handshake`（除錯用：直接回
     `6025`）、`--p2p-port`、`--p2p-advertise-ip`（公網部署必填）、`--p2p-bw-kbps`（預設 128）。

| **D-15** | **P1** | **Game TCP `70xx`／`8306` 官方結算封包組合與欄位語義未完全閉合** | `sub_A28430`（L743840–743916）：**S2C `7071`→C2S `7072`（80B）**（`sub_A2A940` L744542–744583；14 項統計與 5 項 `sub_5BA950` 數值名稱仍待對照）；`7073` (`A29DC0`→Game UI selector69→`sub_686EE0`)、`7075` (`A29FD0`→Game UI selector70→`sub_687040`) 與 `8306` (`A2A6F0`→Game UI selector53→`sub_5EF0F0`) 是 Game UI handlers，非 Result EXP events；`5002` 另走 layer slot66（`+0x108`）。C2S **`7064`**（4B `{i32 0}`，`sub_A31370` 由 Game／GamePractice update paths 發送；無 S2C 回覆）與 **`7065`**（8B `{i32 reason,u32 elapsed_ms}`；已知 caller 的 `reason=1` 為本地 `this+972` 計時越過門檻〔GamePlayGround／GamePractice >30s；base Game 為 30/60s 條件式門檻〕，`reason=0` 來自 client P2P event type 4 路徑；`elapsed_ms` 為 `timeGetTime()` 差值；無 S2C 回覆）。R32 加入 Game-only exact-length diagnostic handlers，僅 debug 記錄、不改 server state；玩法效果與實機收發仍待 M-15 | **R26 靜態下游 dispatch／receiver 限制**：S2C `7052` 由 pump L743904–743908 呼 slot68；Game／GamePlayGround=`sub_A2E090`，在 `mgr+4740&0x10==0` 時送 manager getter index5 selector8；factory case5 建構 Game，但 getter→factory runtime vptr 未證。Game UI slot40 `sub_685F30` case8→`sub_69F1C0`→manager getter index13 selector1/2（`mgr+4760==2` 選2，否則選1）；factory case13 建構 `CInterfaceLayer_Result`，但 index13 receiver vptr 未證。factory case55 是 `CInterfaceLayer_ResultPractice`，其 slot40=`sub_950710` 空本文；getter index13 的 runtime receiver 未證。R27 對帳把 `sub_69F1C0` 的 getter index13 回傳值，在 selector2 且 `v6+1258==0` 時連到 type1 push command，再到 `sub_5969A0` slot41（具體 vtable 見 [05 章](05-p2p-game-protocol.md) §9）；這是條件式 getter→stack handoff 證據，但仍未連到 factory selector／runtime vptr。`sub_5A10A0`／`sub_B8F200` 也以 0 呼 slot41，故 slot41 不應限定為 add-only callback。若實際 receiver 是 Result，slot40=`sub_7FE1C0`→`sub_7FF510`；parser兩名單 count=0 時 selector1 讀2+4+4+50=60B，selector2 再加兩個33B名稱區塊共126B，其餘分支變長；server 目前 `7052` 為0B placeholder，官方 layout/builder 未還原，未以實機確認越界行為。Practice slot68 override `sub_9A0800` 用 getter index52 selector8；factory case52 建構 GamePractice，該類 slot40=`sub_937D00` case8 同樣到 `sub_69F1C0`，但 getter→factory vptr 仍未證。Result selector3 的來源可追至 `sub_6974D0`→getter index13 selector3；若 receiver 是 Result，`sub_7FE1C0` 會轉 `sub_7F4C40` chat render。`sub_A2EAD0/A2EB60` 是 logic→Game UI selectors1/2/3，並非 Result UI handlers。`CInterfaceLayer_ResultPractice` factory case55 的 slot40=`sub_950710` 為空；目前沒有證據 index13 runtime getter 會回傳哪一個 class | 🔍 `7072` 80B 解析與 server EXP/BP/W-L 入帳已完成。Result selector1/2 的 getter-dispatch 已定位但 receiver、官方 `7052` payload 仍未閉合；Result EXP 動畫／`PopupLevelup` 及 `7064/7065` 的實際 client-side 效果／頻率仍待 Windows 實機錄包（M-15；server handlers 僅嚴格驗長度並 debug 記錄）。R25 排除的 character slot65 mapping-record 候選仍非 `A2EAD0` direct caller；`A2EAD0/A2EB60` 不再視為 Result 上游 |
| **D-16** | **P2** | **Game 層 `5002` 的 `chat_type=4` 隊伍聊天與 `chat_type=9` 一般聊天先前未分清（靜態 RE 已核實）** | S2C dispatcher `sub_A28430` 的 `5002` case（L744049–744054）走 Gameplay vtable slot 66 `sub_97C940`（vtable 對帳：`tools/re/vtable.py CLogicLayer_GamePlayGround`）；該 handler（L662731–662738）送到 window 60 slot 40，GamePlayGround `sub_933F60` event 0 再呼叫 UI slot 69 `sub_6974D0`（L628176–628182）。`sub_6974D0` 讀 `type=*a2`，特殊 case 為 2/3/5/6，`type=4` 落入 default/general path。對已由 `sub_57B310` 找到的發話者，`sub_5815A0` 只可直接證明兩個參與者欄位相等／不等（欄位名未符號化）；相等分支將非 `type=9` 格式化為 `T_INFO_CHAT_020` 並呼叫 `sub_C3CE70`（L334214–334275），strict UTF-8 sidecar 的 key 文本為 `隊>%s> %s`；不等分支對非 `type=9` return（L334328–334337）。因此這是有直接程式碼與字串佐證的 same-side/team-style `type=4` render path，但 side 欄位語義及實機 UI 仍不宣稱已驗；`type=9` 走一般 `%s> %s` 分支（L334228–334290），未知 sender（例如 `System`）走一般顯示分支（L334174–334195），符合 `/announce` payload 選型 | Game 的 `type=4` 並非不支援：在 participant-field equality path 以 Team 標籤格式顯示，且不同欄位時被 client 丟棄；Room `type=4` 則由 `sub_819DD0 case 4` 顯示於 team tab。伺服器應在 Room/Game 都保留 wire `type=4`，並繼續以 `RoomMember.team` 作同隊 server-side filter；`/announce` 保留 `type=9`。若把 Game team-chat 改為 `type=9`，會改成一般聊天格式、繞過上述 client-side team gate | ✅ **第十九輪靜態 RE＋wire regression**：撤回不正確的 type 轉換，保留 Room/Game 同隊過濾與 `type=4` wire。既有 Room 測試確認 `type=4`／跨隊隔離；新增 2v2 Game regression 確認同隊收 `type=4`、跨隊不收，並確認 `/announce` 對 Game 成員發 `type=9`。結案範圍為 binary control-flow/string evidence 與 server payload；**Windows/Wine 真實 Game UI 仍待 M-15** |
| **D-17** | **P1（安全設計）** | **Host 權威 P2P 架構下，戰績與勝負由玩家客戶端自報，伺服器無權威物理模擬可驗真** | [05 章](05-p2p-game-protocol.md) §1：比分、進球判定、違例與 `6601` 結算全部由被選為 Host 的**玩家客戶端**模擬；直連 UDP 完全不經伺服器（即使經 `p2p_relay.py` 也只透傳 bytes 不解析語義）；`7072`（80B）由各玩家客戶端自行填報；TCP `7051`/`6028`/`6029`/`6085` 亦由 Host 單方面宣告 | 修改過的客戶端可自報滿分／全數據 999；若 M-17 直接信任 `7072` 與 Host 勝負，將可無限刷 EXP／BP／排行。這是原版協定的結構性信任假設，單靠 TCP 私服無法根除 | 🔍 **R13 已落地防濫用夾取（結構性信任邊界仍在）**：`parse_7072` 拒 NaN/inf 與越界值；`_settle_match_now` 依 `roster_snapshot`＋`settled_seq` 每局最多入帳一次、未回報或上場 <20s 不計勝負、上場秒數受實際牆鐘×1.5+15s 與 `--max-match-play-sec` 夾取、各項數據按 `--max-stat-per-min` 夾取（得分 3×cap）、隊分受 `--max-match-team-score` 限制，並對實際 P2P Host 本人逐人 `7072` 得分超 `2×cap` 削頂並記 warning；這是本地上限，不作 ±6 Host/Client 比分交叉核對，也不以非 Host 報告回退為共識。因直連 P2P 不經伺服器，改機與全房串謀自報仍屬原版協定固有信任假設，待 M-15 實機觀察 |
| **D-18** | **P2（架構安全）** | **①（已結案）密碼房沒有伺服器端驗證封包，明文密碼由 `8002 @45` 對全大廳廣播並於客戶端本地 `strcmp`；② 預設 `m_Hsserverinterlock=0` 下同 NAT 換服使用 0B `6385`，封包沒有連線身份；③ P2P UDP relay 僅以來源 public IPv4 whitelist，沒有 per-account relay token** | ① **第十輪靜態結案（取代舊「待錄包」）**：`sub_706E70`（L381273，舊版列表）／`sub_706C00`（L381223，新版列表）直接從房間節點取出 **`8002 @45` 明文密碼**，開 `RoomJoin` mode 5／mode 2 並交由 `sub_84A350`（L520781/520792）／`sub_84A0C0`（L520726）**本地 `strcmp`**，密碼錯誤不發任何封包（詳 F-26）；② `ClientConnection.on_6385` 現先拒絕非空 malformed payload（回 `1024(-1)` 並在 prune/pop redirect 前返回），再處理 source-audited 0B request；非 loopback 預設拒絕任何有 pending 的 0B 請求，回 `1024(-1)` 且不消耗佇列；`--allow-insecure-reauth` 明確 opt-in 後，只在 pending 只涉及單一帳號時放行，多帳號始終 fail-closed；loopback 仍為原版相容而不套用此 gate；③ `GameStartHandshake._allowed_ips` 將 canonical TCP peer IPv4 作 whitelist，`_RelaySideProtocol.datagram_received` 只按來源 IP 比對，同 IP port migration 亦允許 | ① **協定級安全疑慮**：原版設計無法防止同大廳玩家直接讀取所有密碼房的明文密碼；私服若要真正保密，必須修改客戶端（停用本地 `strcmp`、改送自訂驗證封包），否則只能接受明文廣播（F-26）；② remote default-deny 是風險緩解，不是身份認證：若 operator 開啟 `--allow-insecure-reauth` 或請求來自 loopback，單一 pending 仍可被同來源 IP 的其他連線領取；`--allow-insecure-reauth` 亦開放 1023 無 token account fallback。靜態 sender 顯示 `m_Hsserverinterlock=1` 可改走帶 ticket/token 的 `1003`／`1031`，但 runtime 相容性仍待 M-15；`--game-port` 共用同一 per-IP redirect queue，不增加 0B 身份；③ relay whitelist 無法辨認共享 public IPv4 後的不同帳號，能向 pair-specific socket 發包的同 IP source 可能先占用或更換 peer endpoint；無 per-player token 時需 client/protocol authentication 才能根治 | 🔶 ① RE 已結案（原版協定取捨，見 F-26）；② 已加入 remote default-deny、明確 opt-in 與單一／多帳號 loopback／non-loopback regressions（`test_redirect_token_isolation_and_char_sync`、`test_game_end_return_to_room_and_lobby`），但 0B 身份缺口仍在 opt-in／loopback 路徑；③ 本地 relay regression 確認同 IP 來源可占用／遷移 learned UDP endpoint，未提供帳號級身份，因此 D-18 仍未結案。 |

| **D-19** | **P1（崩潰陷阱）** | **大廳新舊房間列表雙系統共用 `this+648`：若在新版頁籤（`button_Filter_new`，`this+644=0`）下收到舊版 `8002 subcmd=0` 將 `this+648` 改為 5..8，雙擊進房會觸發 `sub_706C00` 的 `NULL+8` 解引用閃退** | ① `sub_6F6950`（Lobby OnShow L373458–373482）：`button_roomview_radio==0` → `this+644=1`（舊版 `8001→8002`、`sub_706E70→8005→8006`）；**`radio==1` → `this+644=0`＋送 `3001`→收 `3002`（`sub_709E00`，填 `this+368`）**；`radio==2` → `this+644=2`（球隊）。② 雙擊分派 `sub_702B30`（L379119–379160）與 `sub_6F1310 case 10`（L371412）：當 `this+644==0` 時呼叫 **`sub_706C00`**。③ **`objdump 0x706c29..0x706d8a`**：`j`（`[ebp-4]`）初始化為 `0`；`cmp [this+0x288], 1/2/3/4` 皆不等時 **`0x706d01: jne 0x706d75`** 直接落到 `mov ecx,[ebp-4]`（`ecx=0`）→ **`0x706d78: cmp DWORD PTR [ecx+0x8], 3`（讀取 `0x00000008` → Access Violation）** | **R14 修復前** `broadcast_room_upsert` 只單播 `8002 subcmd=2`（不帶 begin），本身不觸發；若在新版 `3001/3002` 未分流時送舊 `8002 begin`，就會污染 `this+648` 並使下一次雙擊閃退。R14 已將新版列表／增量分流，並固定 `3002 mode=1` 的安全列表狀態 | ✅ **R14 已修並有回歸測試**：`3001/8029` 新 tab 全走 `3002`；`build_3002_begin(mode=1)` 固定使 `this+648=2`，避開 `sub_706C00` NULL+8 分支；room upsert/remove 增量依 tab 分流，kind=1 球隊 tab 不收一般房增量；新版 tab 絕不收到 `8002 subcmd=0`（`test_r14_new_tab_page_cursor_ack_and_d19`）。 |

### 2.2 歷輪已排除的疑慮（RE 結案，無需修改）

1. **`6011` 的 BP／SP 沒有顛倒**：Lobby `sub_70D5E0`（L384529+）將 `@51 → CharManager+3912`（GM `40000 op=4` 同欄 →
   `text_lobby_userinfo_bp`）、`@55 → +3916`（`op=5` → `text_lobby_userinfo_sp`）；SkillPopup `sub_851A00`
   `this+1740=text_lobby_userinfo_sp`、`this+1744=text_lobby_userinfo_bp`；`6077`（Global
   `5F5110`＋四層）`@4 → +3916 (SP)`、`@8 → +3912 (BP)`；`storage.py` `points=BP, cash=SP` 全鏈一致（**R13 起落於
   `characters` 逐角色**，`AccountSession.points/cash` 僅作目前角色 mirror）。
2. **`customize\item\c%d.xml`、`i%4d.xml`、`d%d%d.xml` 在所有 `.pak` 中皆不存在，屬正常**：`sub_90CC30`（L608992）先由
   `sub_904100` 載入 `c<face>.bml` 與各件 `i<code>.bml`，之後（L608995–609010）才呼叫 `sub_9041E0` 嘗試載入可選的 XML
   外觀覆寫；`sub_9041E0`（L604750–604756）在 `sub_9A9850` 開檔失敗時僅記錄
   `CharacterLoadBug.log`（`"face LoadXML Fail!0"`）並回傳 `0`，不影響已載入的 `.bml`。伺服器不需產生這些 XML。
3. **`dword_11B6A84` 恆為 `0`（`8005` 開房恆為 4B）**：位於 `.data`
   零填充 BSS 尾段（`>=0x11A9000`）；`objdump -d -M intel` 全檔對
   `0x11b6a84` 僅有 `cmp ds:0x11b6a84, 0x0`，**無任何寫入指令**。
4. **建房對話框的房名／密碼不會上線，非伺服器漏讀**：`RoomJoin` 的 `sub_849B30`（case 4）／`sub_849540`（case
   6）送內部 cmd `4`／`20` 給 Lobby `sub_6F1310`（L371289/L371457），`sub_84A600`（L520816–520820）只把 44B 選項
   `memcpy` 到本地 `mgr+6776`，再對 Lobby 送內部
   cmd `35`（L371501–371506）→ `sub_712AE0(this, -1, v56)`（L386466–386482）→ **`8005{1}`（4B）**。因此 `join_room`
   沒有密碼可驗、`create_room` 只能使用伺服器預設房名（進房後房長可用 `6173` 改名）。
5. **`6108`／`6118` 的 `min_len=20/16`
   是靜態分析跨錯誤分支的下界，成功分支皆只需 12B**：`sub_858540`（L526936–527060）`v68=a2[0]` 為
   `rc`；`rc==0` 只讀 `a2[0..2]`（`{0, id, type}`，12B），只有 **`rc==11`**（活動獎勵）才在成功路徑多讀
   2×i32（`T_EVENT_DUMNDUM_001/002`）；`sub_763580`（L420589–420600）`rc==0` 只讀
   `a2[0..2]`（`{0, type, id}`，12B），16B 來自 `rc==-3`（前置技能未裝，多讀 `req_id`）。
6. **第十二輪交叉排除之 17 項假警報（RE 結案，無需修改）**：
   - **階段與點擊流程**：① Room `sub_81BD40`（L501304+）同送 `4001`＋`8007` 屬客戶端正常雙發，`_leave_current_room`
     已冪等；② `Game+972`／`7065` 為 client-side P2P/local-timer status report，不是 server 可驗證的連線狀態；R32
     加入嚴格長度、Game-only、無回覆 diagnostic handlers，但不改權威狀態；③ `1031`／`9184` 閘門與換服鏈已於 P1-A 閉合；④
     `8005` 維持
     Lobby-only（Game event 17 `sub_69F880` 本就無 `8006` handler，且刻意不收 Game `6017`）；⑤
     大廳回頻道切換（`6010`/`6081`）不會卡死。
   - **封包語義**：⑥ `4015` 為 MVP／介面投票解鎖（回 `4016{1}` 清 `render+2357`），**不是投降投票**；⑦ `sync=True` 於
     `on_8001` 僅在
     Lobby 全量重建 `op=0→1×N→4`，非重複建模；⑧ 解鎖房長不可用 `6026` 或 `6047`（`6026` 非 `6025` handler、`6047`
     無對應通用解鎖路徑），正確解為
     `sub_818590` 的 `6025{res!=0}`（F-41）。
   - **資源與安全**：⑨ `room.relays` 於 `end_room_game`/`_abort_room_start`/`_release_room_relays` 皆釋放，無殘留；⑩
     PBKDF2 120k 已以 `asyncio.to_thread` 卸載，不阻塞事件迴圈；⑪ 短封包解析皆有長度前檢，不會觸發未捕捉
     `struct.error`；⑫ **H-17 `max_packet=4096`
     並非死常數**，已於 `server/p2p_relay.py`
     ingress（`len(data) > self.mgr.max_packet`）強制丟棄超長 datagram；本輪將 ceiling
     收斂至 ENet 4,096B 上限並接上 manager/config validation（舊推測「未接線」翻案）；⑬ `p2p_net_type`
     原本未接 CLI，R12 已補
     `--p2p-net-type`（H-18）；⑭ 原版客戶端正常收滿 STUN 時本就由伺服器觀測值填
     `pub_ip`，真正風險在改機偽造與逾時 fallback，已由 F-40 收緊而非破壞原版；⑮～⑰
     不重立已結案或屬政策取捨之 H-12／H-14／H-25 為新 P1。

---

## 3. 硬編碼與 `clientoption.opt` 旗標依賴盤點（Hardcoded）

### 3.1 伺服器端硬編碼常數與隱含預設值

| ID | 類別 | 位置 | 硬編碼值 | 影響／參數化建議 | 狀態 |
|---|---|---|---|---|---|
| H-01 | 版本字串 | `ServerConfig.client_version` / `--client-version` | 預設 `b"A187FC0631150D53"`（16B） | 與 `sub_5F5330`（L261502）一致；第七輪已開放 `--client-version`（16B ASCII 或 `0x`+32hex），統一套用 `1003`/`1023`/`1031`/`15001` | ✅ |
| H-02 | 頻道清單與容量 | `server/fs_server.py:DEFAULT_CHANNELS`／`--channels-json` | 預設 3 個頻道；`MAX_CHANNEL_COUNT=10`，每頻道 `max_load>=1` | `1004`／`6007` 共用最多 10 頻道；JSON 頻道表驗證唯一正 signed-i32 ID、strict CP950 名稱 ≤40B、等級 1..45、容量與 wire integer widths | ✅ **R14＋R70**：`--channels-json` 啟動前 fail-fast；拒絕 duplicate JSON key／未知 root key、非 CP950/control name、非整數 coercion 與超出 i32/u16/u8 wire widths；合法設定仍為 78B channel entry，不改 wire behavior |
| H-03 | 新角色預設屬性／自動建角模板 | `allocate_char_id()`／`meta.next_char_id`；`ServerConfig.default_char_*`／`--default-char-*`；`_load_from_store()`／`get_or_create_account*()`；`CharSummary` | ~~每帳號重複 `char_id=1`~~ → **全服單調遞增唯一**；自動建角模板 type=1、position=0、height=180 cm，allowed type 1..5、position 0..2、UI height 160..200；level=1、face/skin=0、依 type 做本地資產過濾的四件裝、BP=5000/SP=0（BP/SP 見 H-11）。 | 模板預設屬私服相容政策，已集中並由 `--default-char-type/--default-char-position/--default-char-height` 只對自動建角設定；新帳號與啟用 auto-create 的既有空角色帳號會套用，`--no-auto-create-char` 兩者都留空；M-16 明確創角使用 client 提交值。另有 `120..220` cm 輸入容忍後夾到 `160..200` 的 M-16 正規化，未證為官服規則。 | 🔶（唯一 `char_id` 已修；同步／非同步新帳號、持久化空帳號載入、CLI、無效值與 `--no-auto-create-char` 已有回歸。`1/0/180` 仍只是私服預設，非官方值；空帳號 stock-client 導向、四個 Special1／PCBang 分支與身高輸入正規化仍待實機／官方證據，見 M-15／M-16／D-14） |
| H-04 | UID 與房號計數器 | `storage.py:INITIAL_ACCOUNT_UID`；`fs_server.py:allocate_room_no()`／`protocol.py:MAX_ROOM_NO` | 帳號從 `1001` 起並持久化；Room ID 在正 signed-i32 `1..0x7FFFFFFF` 中遞增 | 到 wire 上限後由 1 繞回並跳過仍佔用 ID，避免 `struct.pack(<i>)` 溢位；不在未用 ID 中主動回收，排序仍按數值，繞回後不代表建立時間。官方 room-ID 回收／排序策略未證 | 🔶 已封住 i32 溢位與活房碰撞；與官服房號回收政策是否一致仍待證 |
| H-05 | 轉址快取 TTL | `ServerConfig.redirect_ttl` / `--redirect-ttl` | 預設 `60.0` 秒 | 二輪已開放 CLI `--redirect-ttl SEC` 調整；慢速網路或 HackShield 初始化較慢時可調大 | ✅ |
| H-06 | GM 權限 | `ServerConfig.gm_accounts` / `--gm-account ACCOUNT` 與 SQLite `is_gm` ACL | **預設 CLI 名單為空；新帳號 DB ACL 預設亦非 GM** | 僅 Unicode `casefold()` 後命中 `--gm-account`（可重複指定）或 DB `is_gm` ACL 才允許 `40001`；帳號比對不區分大小寫；其他人回 `40000(op, 0, 0)` 且不修改數值 | ✅ |
| H-07 | 協定安全邊界 | `protocol.py` / `fs_server.py` | S->C 上限 **8192B**（`sub_5E77E0` L254610 堆疊緩衝）；聊天 `build_5002` 截斷 **999B**（`sub_70C350` L383778 `Destination[1000]`）；`cstr(name, 15)` 上限 **14B** | 這三項是客戶端二進位的真實硬限制，**應保持硬編碼並保留測試**，不可隨意調大 | ✅（合理常數） |
| H-08 | 大廳清單批次與 `8002 begin` 長度 | `fs_server.py:on_8001` / `protocol.py:build_8002_begin` | `page_size = 10`；`8002 subcmd=0` 送 **20B**，但 `list_mode` 放錯在 `@8`、`@12` 恆 0 | `page_size=10` 對應客戶端 10 列 UI 不可調大。**第十輪重要更正**：原建議「20B 可縮為 16B」**作廢**——`sub_719430` 在 `subcmd=0` 且 `648!=6` 時會讀到 `@16`，且 **`@12` 才是切換 `this+648=6` 的欄位**（見 **F-31**）；若只送 16B，`@16` 會讀到緩衝殘留垃圾；正確修法是**維持 20B 並將 `@12` 改為 1** | ✅（**P1-A 已修復**：維持 20B 且 `list_mode=1` 已正確置於 `@12`，`page_size=10` 屬客戶端 10 列 UI 固定協定常數） |
| H-09 | `8083` 房卡詳情 query 回覆 | `fs_server.py:on_8082` / `server/protocol.py:build_8083` | stock C2S `8082` 為 4B query key；伺服器回 12B（三個 i32，短請求缺欄補 0）。客戶端 `sub_721EE0` 會將三值格式化到 `T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`，因此不是無讀取者的 filter echo | 伺服器目前保留相容 echo，未連接賽事／活動 detail data source；不得將該 key 套用至 `on_8001`／`on_3001` 房間列表 | 🔶（wire compatibility 已保留；真實 detail data 與欄位語意待補，見 F-20／M-08） |
| H-10 | 字元編碼與長度截斷 | `protocol.py:ENCODING` 為唯一 CP950 定義；`catalog.py` 匯入並共用 `protocol.ENCODING`，`fs_server.py`／`storage.py` 亦沿用 | wire 字串與 `.pak` 文字表按 CP950 編解碼；名稱／聊天在固定欄位前做 DBCS 邊界截斷，密碼最多 32 CP950 bytes | 一般 wire 字串的不可編碼輸入依相應 builder 的既有 `errors="replace"` 行為處理；密碼 credential 則須可嚴格 CP950 encode，管理端拒絕不可編碼值、解碼後含替代字元的 malformed input 亦 fail-closed，避免不同 Unicode credential 被隱式折疊為同一位元組。Windows Big5 A++ 擴充字的 table 差異仍未由真實 client capture 覆核；不據此改用未證 encoding | ✅ **R11＋第四十九輪＋第六十一輪**：移除 `catalog.py` 的重複 `ENCODING="cp950"`，改匯入 `protocol.ENCODING`；`audit_coverage.py`＋mutation regression 保證唯一定義／共用匯入。`truncate_cp950_bytes` 防懸置 lead byte；`verify_password`／`hash_password` 共用 `password_bytes`，32B 接受、33B 拒絕；第六十一輪在密碼路徑使用 `errors="strict"`，非 CP950 字元拒絕，並以回歸驗證，不改合法 wire password |

| **H-11** | 初始 BP/SP 重複硬編碼與 signed-i32 餘額界限 | `protocol.py:DEFAULT_NEW_CHAR_BP/SP`／`MAX_CURRENCY_I32`、`ServerConfig.initial_bp/initial_sp`、storage schema v2 DDL | 新角色 BP=5000、SP=0 預設；`--initial-bp`／`--initial-sp` 可由營運設定，wire/persistence 範圍為 `0..0x7FFFFFFF` | 舊 DDL `DEFAULT 5000` 保留作 legacy schema fallback；新帳號與真實建角皆顯式使用設定值；match BP 與 item-sale refund 到 signed-i32 上限時飽和，持久化超界 balance fail-closed，6011/6039/6077 builders 不產生溢位值 | ✅ **R14＋2026-12-05 wire-bound follow-up**：建角／建帳路徑使用設定參數；直接 `ServerConfig`、角色與 legacy account DB load/save、6011/6039/6077 builders、settlement/sale credit 均守 `MAX_CURRENCY_I32` signed-i32 上限。回歸由 `test_r12_p2p_guards_cli_and_storage`、`test_invalid_character_json_fails_closed_without_data_loss`、`test_r13_itemshop_and_myitemshop`、`test_r13_room_modes_passwords_and_match_settlement` 涵蓋，未改合法 wire layout |
| **H-12** | 等級上限不一致 | `protocol.py:MAX_CHAR_LEVEL=45`、`ChannelInfo`、`build_6011`、GM／EXP 結算、`storage.py`、`catalog.py` | 角色、持久化載入、SkillDef 等級需求、EXP、GM、頻道範圍與 `6011 @35` 共用上限 45 | 舊 `ChannelInfo=50`／`build_6011` 字面 99 曾與其他路徑不一致；第三十三輪掃描另找到 `storage.py` 與 `catalog.py` 各自硬編碼 `min(45, ...)`，若上限更改會漂移 | ✅ **R14＋第三十三輪**：`MAX_CHAR_LEVEL=45` 單一常數現由 `storage.py` 的 DB 載入夾取及 `catalog.py` 的 skill requirement ceiling 共用；新增測試核對三模組常數、資料庫超界角色回載與 catalog 技能等級皆同受上限控制 |
| **H-13** | 未暴露 CLI 的超時常數 | `ServerConfig` timeout fields／`_validate_server_timeout`／`main()` | `handshake_timeout=10.0`、`idle_timeout=180.0`、`p2p_init_timeout=8.0`、`p2p_stun_timeout=12.0`、`p2p_punch_timeout=10.0`、`p2p_speed_timeout=5.0`、`p2p_host_timeout=10.0`、`p2p_client_timeout=16.0`、`p2p_result_timeout=45.0` | ~~`build_arg_parser()` 未提供這 8 個欄位的 CLI 開關~~ **R12 已補齊 `--handshake-timeout`、`--idle-timeout`、`--p2p-init/stun/punch/speed/host/client-timeout` 共 8 個開關**；CLI 與直接 `ServerConfig` 的必要等待 timeout 下限均為 0.1s，僅接受有限值且上限為 86,400s，`p2p-result-timeout` 另允許 `0` 關閉（範圍 `0..86,400s`）。直接 `ServerConfig` 亦驗證八個 wait timeout 與 result watchdog；NaN、±Inf、負值／零（必要等待）及超界值拒絕。一日上限為本地 asyncio timer 資源政策，非 wire/protocol 限制。 | ✅ **第十二～十三輪已結案**：R12 補齊 8 個超時 CLI＋`--p2p-net-type`（40/40 接線）；**R13 新增 6 欄**（`--no-auto-create-char`、`--stat-collect-timeout`、`--request-stat-report`、`--max-match-play-sec`、`--max-match-team-score`、`--max-stat-per-min`，於 `main()` 附下限／上限夾取），R14 再新增 `--initial-bp`、`--initial-sp`、`--channels-json` 三欄，第二十三輪新增 H-14 六欄與 H-16 一欄，第六十三輪新增 H-27 `room_maps/--room-maps` 後為 **57/57 `ServerConfig` 欄位全數接線**；第六十五輪 H-03 新增三個自動建角模板欄位後為 **60/60**，R68 H-30 新增 `shop_policy_json` 後為 **61/61**；2026-12-05 F-42 再新增五個 TCP/auth resource fields，現為 **66/66**；F-43 新增 `allow_remote_open_login`，現為 **67/67** |
| **H-14** | ENet STUN 傳輸與維護參數 | `ServerConfig.p2p_enet_*`／`server/p2p_enet.py:ENetStunProtocol` | 預設仍為 `RETRANSMIT_INTERVAL=0.25s`、`RETRANSMIT_MAX=12`、half-open `5s/16 per IP`、established idle `20s`、總 peer `512`；CLI 可調 RTO、retry、兩種 idle TTL、總上限與 per-IP half-open 上限（有界）；MTU `576..4096`、window `4096..32768`、維護 tick `0.1s` 固定。額外硬上限：單 datagram `4096B`、reliable queue `64/peer` 與 `32,768` 全域 | STUN request 是 `10B`（9B app payload + `0xD1`）、echo `28B`；只接受 established ENet peer 的 reliable ch0 probe，probe ACK 與 echo 共用 token bucket `20/s, burst 10`，duplicate ACK 亦受限，sequence 去重 window `64`。ch>0 不處理應用資料、`CMD_SEND_FRAGMENT` 不重組，是明確 STUN-only 範圍，不宣稱完整 ENet transport。operational caps 保留 fail-safe 範圍且預設不變；MTU/window 為協定 clamp，維護 tick 為內部節拍。訊號格與 Host 評分另見 **H-19** | ✅ **H-14 收口＋本輪 hardening**：新增六個 `--p2p-enet-*` knobs 與共用 strict validator；CLI 維持既有夾取，直接 `ServerConfig`／`ENetStunProtocol` 拒絕 bool、fractional integer、NaN、string coercion、越界及 half-open>total；smoke 覆蓋自訂值到 live endpoint、直接設定拒絕、per-IP cap、4,096B ceiling、`0x0A` connectID collision、mixed-endian datagram header（僅 `connectID` LE；peerID/flags 與 sentTime BE；fake client 獨立解析並對明確 bytes 回歸）、reliable reorder/dedup、same endpoint/connectID 的 established duplicate CONNECT 重送同一 VERIFY_CONNECT sequence 並經 ACK 確認，不改 peer／half-open counts、ACK/echo token bucket、fragment dataLength field 與 observation port validation、預設基線；maintenance task failures are retrieved and class-only logged；另以回歸驗證 maintenance loop 遇暫時 send `OSError` 後續跑，background task completion 會取回非預期例外並只記錄 task name／exception class，關閉時 cancellation 不當成失敗 |
| **H-15** | 商城／背包／技能 UI 硬限制 | M-11（`749330`、`74B5C0`、`8576F0`、`762260`、`763580`） | MyItem **每頁 15**；SkillShop **每頁 6**；`6116` 基礎技能槽 **5**、上限 **20**（`sub_763580` L420658）；`6066`/`6114` 計數須與陣列實長一致 | 屬客戶端 UI 真實硬限制，**應保持常數並加邊界測試**（>15 件分頁、>6 技能分頁、>5 格無擴充槽時拒裝回 `6118{-2}`） | ✅（協定常數，**R13 已落實**：`MYITEM_PAGE_SIZE=15`、`SKILL_PAGE_SIZE=6`、`MAX_SKILL_SLOTS=5`、`min(20,5+extra_slots)`、`MAX_6068_PER_PACKET=74`、`MAX_OWNED_ITEMS=500`、`MAX_OWNED_SKILLS=200`，`test_r13_itemshop_and_myitemshop`／`test_r13_skillshop_and_myskillshop` 涵蓋多包、分頁、槽位上限與前置 `-3` 邊界） |
| **H-16** | 人數／槽位／撞名後綴上限 | `MAX_CHARACTER_SLOTS`／`--max-characters`／`--channels-json`／`GameRoom.free_slot`／`iter_unique_char_name_suffixes` | 頻道預設 `max_load=100`（可由頻道 JSON 覆寫）；房間 `2/4/6` 人、左隊 slots `0..2`／右隊 `5..7`；每帳號建立上限預設 **3**（CLI 可設 `1..3`）；撞名後綴共用 `2..999` | 2/4/6 與 0..2/5..7 對應客戶端 8 槽 UI，房間大小不可擴；三槽為客戶端最大值，只允許營運下調；suffix `2..999` 是集中且有回歸的有限搜尋政策，避免重複迴圈漂移 | ✅ **H-16 收口**：`MAX_CHARACTER_SLOTS=3` 單一上限；`--max-characters`／`ServerConfig.max_characters_per_account` 同時控制 `6135.can_create` 與 `8036/6201` 建角拒絕；JSON channel max_load 與共用 suffix iterator 已有測試 |
| **H-17** | UDP Relay 資源與安全上限 | `server/p2p_relay.py:P2PRelayManager/RelayPair` | `max_pairs=256`（允許 `1..4096`；每對 2 個 ephemeral UDP socket）、`idle_timeout=180s`（允許 `10..86400s`）、`max_packet=4096B`（不高於 ENet datagram ceiling）、同 canonical IPv4 允許 port migration；direct `idle_timeout` 拒絕 bool／string coercion | 僅雙向打洞皆 `recv_cnt==0` 才分配；空來源 whitelist fail-closed，只接受玩家已驗證 IPv4（IPv4-mapped server peer 正規化、native IPv6 拒絕）；`max_packet=4096` 於 relay ingress 強制丟棄超長 datagram。**已知降級代價**：若 `--no-p2p-relay` 或對稱 NAT 大規模用罄 256 對，`start_handshake` 記 warning 續走直連，該 Client 會等滿 `--p2p-client-timeout`（預設 **16s**）於 `32115` 超時才中止全房（R12 F-41 起會正確送 `6025{-2}` 解鎖） | ✅（設定／CLI bounds、direct timeout type rejection、pair admission、canonical IPv4 whitelist/drop、reuse/reset/close clearing 與 loopback relay 均有 regression） |
| **H-18** | P2P 後端寫死 ENet | `ServerConfig.p2p_net_type = NET_TYPE_ENET (2)`（直接設定亦嚴格拒絕 bool／float／string coercion） | 僅支援 `net_type=2`；RakNet `net_type=0` 無 Python STUN 實作 | 應保持預設 `2` 並在收到非預期配置時明確報錯，不可對客戶端宣稱支援 `0`。**R12 已補 `--p2p-net-type`（`choices=(2,)`）** 並於 `main()` 傳入 `ServerConfig`；最新 direct `ServerConfig`／`GameStartHandshake` validator 亦只接受非 bool 整數 `2`，防止 `2.0` 通過比較後延遲至 `struct.pack` 才中止。CLI 非法值由 argparse 直接拒絕 | ✅（設計取捨；CLI、direct `ServerConfig` 與 `GameStartHandshake` type guard／regression 對齊） |
| **H-19** | Host 評選權重與訊號格門檻（自訂啟發式） | `server/start_handshake.py:_ping_bar/_rtt_ms/_announce_host/_host_score` | `_ping_bar`：`<50ms→5`、`<100→4`、`<180→3`、`<300→2`、其餘 `1`；兩處共用 `UNKNOWN_RTT_MS=999`；`_host_score` 七元組 `(全員可達, open_nat, heard_by, -round(avg_rtt,1), Σbw, chief, -order)` | 全部為**伺服器自訂政策**，非客戶端協定硬限制；正常 `_run` 會先等所有成功 `32103` 才公告／評選，缺失值只是 helper 防禦路徑。`32109` 上傳速率由客戶端回報，會影響次級排序，但不改變連線狀態機 | ✅ 缺失 RTT 由 `_rtt_ms` 同時供訊號格與 Host 評分（999ms 對應 1 格）；文件列明優先序與 client-reported `32109` 之界線，smoke regression 覆蓋 no-STUN fallback。權重／格線是明示的伺服器政策，不宣稱客戶端協定限制 |
| **H-20** | 頻道負載百分比與 `[:10]` 截斷 | `MAX_CHANNEL_COUNT=10`、`live_channels()`、`build_1004_login` | `1004` 負載陣列與 `6007` 頻道清單共限制 1..10；`max_load>=1` 且須能編碼為 signed-i32 | 超過 10 個頻道會令登入負載陣列與列表索引不一致；`max_load<=0` 會造成負載條異常，超界旗標可在回包時觸發 `struct.error`，`is_open="false"` 會被 truthy coercion 意外開放 | ✅ **R14＋R70**：`validate_channels` 嚴格拒絕 bool／float／string coercion、錯誤 open/mentor flags 與 i32/u16/u8 越界值；`channels.json` duplicate/root keys 與 CP950/control name 亦於 startup fail-fast，列表與登入仍共用同一份驗證設定 |
| **H-21** | P2P 頻寬預設值重複與探測上限 | `fs_server.py:ServerConfig/main/build_arg_parser`、`start_handshake.py`、`protocol.py:build_32108` | `DEFAULT_P2P_BW_KBPS=128`；單一 `MAX_P2P_BW_KBPS=4096`；`MAX_P2P_PEERS=64`（只作防禦上限，正常房間每人最多 5 個 peers） | 預設值共用於 config／CLI／handshake／builder；CLI 與 direct `ServerConfig`／`GameStartHandshake` 均將整數設定夾至 `0..4096`，拒絕 bool／float／string coercion；probe wire value 與 `_normalize_speed_results` Host-score ceiling 使用同一個 normalized budget，避免 direct config 超上限只截 wire、不截評分。4096 kbps 與 64 peers 是伺服器政策／解析防線，不是 client wire 上限；`docs/03-p2p-transport.md` 已明確分開兩種界線 | ✅ **第二十一輪＋2026-12-05 direct-config hardening**：預設／上限集中為 protocol constants；新增 128／0／4096／4097 wire-builder 邊界與 direct config -1／4097 clamp、wrong-type fail-fast、Host-score budget regression；`docs/03` 說明 64 peers、4096 kbps 並非客戶端能力保證 |
| **H-22** | 初始裝備、30 個特效豁免 ID 與單一 `itemshop.txt` 白名單 | `server/catalog.py`；`protocol.py:default_items`／`known_item_ids`／`filter_known_items` | `DEFAULT_ITEMS_MALE/FEMALE` 8 個初始 ItemCode（男 1..3／女 4..5 對齊 2013 TW 五體型）＋`_SPECIAL_EFFECT_ITEMS` 30 個 `5211xxxx`（`sub_8F6090`）；`known_item_ids()`／`filter_known_items()`／`default_items()` **R13 起全部委託 `catalog.py` 三重資產過濾**（`itemshop.txt` ∩ `i<code>.bml` ∩ 目標 `char_type` 0-missing） | 舊韓服基本裝 `100401/310001/400001/510101` 與缺模商品已在 catalog 層剔除；`i<code>.bml` 的 `<channel>` 亦用於同槽脫裝判定 | ✅ **R13 已結案**：`server/catalog.py` 掃全 811 `.pak`（2,133 件可用商品、男 1,946／女 2,100），`protocol.py` 三個入口與商城／創角／`6100`/`6011`/`6017` 全走同一過濾器（回歸測試 `test_char_sync_6011_and_starter_assets`、`test_r13_itemshop_and_myitemshop`） |
| **H-23** | 密碼 KDF 與 SQLite 連線／計數器常數 | `storage.py:INITIAL_ACCOUNT_UID`、DB timeout／PBKDF2 常數 | PBKDF2 預設 120,000、最低 1,000、最高 1,000,000；salt 恰 16B、SHA-256 digest 恰 32B、SQLite timeout 一致；帳號 UID 起點 1001 | 帳號 UID 起始 floor 曾在 storage 與 server 分散寫死；hash iterations 缺少上限且 verify 接受非標準 salt/hash 長度，可能造成不受控 KDF 工作量或格式不一致 | ✅ **R14＋第六十一至六十二輪**：帳號起點集中為 `INITIAL_ACCOUNT_UID=1001`，meta seed、`reserve_uid` 與 `FreeStyleServer._next_uid` 共用；R13 已統一 DB timeout 並採非阻塞存檔。另集中 `MAX_PBKDF2_ITERS=1,000,000`（本機資源政策、非 wire 上限），新 hash／載入的 server config 限制 1,000..1,000,000 iterations；CLI 超上限先拒絕，verify 對 iterations、salt、digest 格式 fail-closed，salt/digest 長度共用常數並嚴格驗證；既有 DB 若 `pw_iters` 不在 1,000..1,000,000 或 salt/hash 不是 16B/32B 會拒絕登入，須由管理者重設密碼（不自動降級／重雜湊）；單次 KDF 上限不等同登入速率／連線數限制，公網部署仍需邊界防護。回歸覆蓋上下界、錯誤型別、DB CLI 前置拒絕與格式邊界；`audit-passwords` 以 read-only/query-only aggregate 預檢舊 DB，零輸出帳號名或 credential bytes，不相容 hash 回 exit 1 |
| **H-24** | 連線收尾與背景迴圈節拍（合理內部常數） | `fs_server.py:1170`、`p2p_relay.py`、`start_handshake.py:256` | 關閉前等客戶端 FIN：`reader.read(4096)` 等 **`2.0s`**；Relay `max_packet=4096`、`idle_timeout` bounds `10..86400s`、回收節拍 `min(30.0, idle/2)`；交握 `_wait_for` 最短 `0.01s` | 屬伺服器內部實作常數／資源界線（非 client wire payload 上限）；ENet MTU／relay datagram hard ceiling 均為 4096B，relay 應丟棄任何超界 UDP datagram；`compose_p2p` 的 16KB 是應用層 buffer ceiling，不等同單一 UDP datagram 大小（M-15 可觀察 `pair.dropped` 與真實遊戲流量再驗證） | ✅（合理 server ceiling；loopback 覆蓋 4096/4097 邊界，M-15 仍需實際 client capture 確認流量相容） |
| **H-25** | 預設名稱、後綴模板與系統發話者字串 | `protocol.py` H-25 shared constants／`iter_unique_char_name_suffixes`；`fs_server.py:ServerConfig/_unique_char_name/create_room/_send_system/build_arg_parser`；`storage.py:AccountStore.unique_char_name/main` | `DEFAULT_CHAR_NAME="TestPlayer"`、`DEFAULT_GENERIC_CHAR_NAME="Player"`、`DEFAULT_ROOM_TITLE="Room"`、`SYSTEM_SPEAKER_NAME="System"`；房名 `ROOM_TITLE_TEMPLATE`、管理 CLI `CLI_CREATE_CHAR_TEMPLATE`、兜底 `AUTO_NAME_FALLBACK_TEMPLATE`；`MAX_CHAR_NAME_BYTES=14`、default name 驗證與 base CP950-safe 截斷後查重、共用 suffix range `2..999` | 原先多處字面值／重複後綴迴圈可能漂移；Python 字元切片可能在 CP950 雙位元組字中切半。`guest{uid}` 並非目前建立帳號的路徑；`guest*`／`System` 保留字由 F-29 驗證器維護 | ✅ **第二十二輪**：預設／房名／系統發話者／管理 CLI／fallback 模板集中於 `protocol.py`；`--char-name`／`ServerConfig` 驗證有效 4..14B 名稱，server/storage 先 CP950-safe 正規化 base 再查重並共用 2..999 suffix iterator；`_load_from_store()` 先載入全角色，再為持久化空帳號配置 starter name，以補足 SQLite `NOCASE` 僅折疊 ASCII 而 server policy 使用 Unicode `casefold()` 的差異（含 CP950 Greek case pair regression）；雙位元組截斷與碰撞 smoke regression 覆蓋 |
| **H-26** | `clientoption.opt`／BSS 全域旗標的 runtime value 不可由靜態初值推定 | §3.2 全表（原 11 列＋本輪補 4 列＝**15 列／17 個 BSS 位址**） | 表列的 0 僅為 PE/BSS image 初值；profile-read block 位於 `sub_5C8FB0` entry jump 之後，ordinary entry 會略過全部 119 個 `GetPrivateProfileIntA` calls；伺服器無法讀取／驗證各連線本地 `.opt` 或 effective flag | 混用設定不在支援矩陣；只有在全員 effective `m_Readybutton` 均經 runtime 確認非零時才開 `--require-ready`；`m_Hsserverinterlock=1` 的 `1031` re-auth wire 已支援但 HackShield 主動驗證未實作；`m_Privateroomview`／`m_Replay` 未端到端驗證；`dword_11B68EC` 不構成伺服器授權，GM 仍走 `--gm-account`／DB ACL | ⚠️ 客戶端本地旗標不可由 server 驗證；BSS 初值、profile-read bytes 與缺少本地 `.opt` 都不等於 runtime 值，需以一致的有效旗標實機／capture 證據界定支援矩陣 |
| **H-27** | 房間列表縮圖 signed-i16 硬限制、重複填值與 default map cycle 未證 | `protocol.py:RoomSummary.pack_body/build_8024/pack_room_map_thumbnails`、`server/fs_server.py:DEFAULT_ROOM_MAPS/ServerConfig.room_maps/--room-maps/on_6040`、`sub_7178C0` L388349–388353、`sub_8132F0` L496691 | 共用 helper 將目前 `map_id` 寫入 **5 個 `{i16 map_id, u16 0}`** 預覽 entry；客戶端 `sub_7178C0` 以 signed i16 `> -1` 判斷可見性，五值全負即跳過整列（`0xFFFF` 是 stock unset sentinel）；`sub_8132F0` 將五個第一欄分別映射到五個 thumbnail widget，第二個 u16 讀入但在該函式未再使用。`build_8024` 同格式供 Room preview，`map_id=17`→sprite 1、`20/30→10`、`21/31→11`。Server 的 `DEFAULT_ROOM_MAPS` 為 `(1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17)`，是目前私服 `6040` 方向切換政策；`--room-maps` 可覆寫為逗號分隔的非空、唯一、`0..0x7FFF` 清單；若目前 map 不在循環，向右先選首項、向左先選末項（私服 fallback） | 五個 thumbnail widget 是顯示位置，不足以證明候選池；client 的 `6040` sender 只證明方向 ±1，不證上述清單為官服完整／合法 map pool。`--map-id` 仍只驗非負 signed-i16 範圍 `0..0x7FFF`，不驗 map semantic/asset whitelist；`--room-maps` 只讓營運者設定本服循環，也不建立官服 map-pool 證據；不新增未證 ID，也不宣稱預設清單等同官服設定 | 🔶 **第二十二輪＋第四十九輪＋第六十三／六十四輪**：preview packer 拒絕 signed-i16-invalid map ID（含 `0xFFFF`）；第四十九輪把 default cycle 明列為私服政策，第六十三輪新增 `--room-maps`、重用 preview signed-i16 驗證並拒絕空／重複／非整數清單，讓營運者可設定循環；第六十四輪修正起始 map 不在循環時的 fallback，向右選首項、向左選末項；保留舊預設且不宣稱官服一致。五個縮圖位置與 map cycle 是否等同官服候選池仍待 M-15 capture／可信來源 |

| **H-28** | 明文交握 `10`/`12` 未限制 payload 長度 | `fs_server.py:_handshake`（L1119–1136）vs `docs/01` §2（`sub_C72710` L1024957） | 客戶端明交握 **`id=10` 與 `id=12` 皆恆為 `len=0`**；但伺服器對任何 `u16 length`（`1..65535`）皆執行 `readexactly(length)` 後直接丟棄 | 在 TCP 加密 coder 尚未建立前，攻擊者可以每個 TCP 連線宣告 65535B 並慢速滴水傳送，每次 `handshake_timeout=10s` 重置計時（每次 `wait_for` 獨立計時，非整段 deadline！），長佔檔案描述子與記憶體 | ✅ **P1-A 已修復**：`_handshake_steps` 對 `10`/`12` 嚴格要求 `length == 0`（非 0 立即關閉不讀 body），外層 `_handshake` 以單一 `asyncio.wait_for(..., handshake_timeout)` 作整段總 deadline；加密後 C2S 另由 `--max-c2s-payload`＋10s body timeout 把關（F-22）。已附 `10`/`12` 非零長度真實 socket 回歸測試 |
| **H-29** | RE 工具盲區：base-layer S2C 分派與 C2S 迴圈寫入長度 | `tools/re/switchwalk.py`／`build_inventory.py`／`build_tcp_report.py`／`analyze_tcp.py` → inventory、layout、附錄 A／B | ① `tcp_s2c` 的 **1,242 個 layer/global 綁定、501 個 PID** 仍是 116 個 dispatcher 的範圍；`sub_5EB290` 現以 `tcp_s2c_base` **獨立**記錄 **69 PID／70 actions**（66 個 hex case＋十進位比較 `5002`、`6171`、`8214`），附錄 B 有獨立 base 區段。Base 與 layer/global 重疊 **47**、base-only **22**（`6057, 6171, 6194, 6195, 6196, 6422, 6423, 6828, 6894, 8214, 8365, 8373, 8377, 8378, 8381, 8387, 8403, 8413, 8419, 8430, 8760, 40003`）、聯集 **523**；31 PID 轉交 `sub_5EB9C0`，38 PID 走具名函式／vtable。此 helper 只在 gate `sub_5F7F20(v8+148) != 0` 時呼叫 runtime slot[43]（`+172`）；PID `8370` 在 gate=0 時也會於特殊 setup 後呼叫，其餘 gate=0 路徑轉 `sub_8A9360`；fallback 還需 `sub_603770()+4` 的 gate 非零才進入 11 個 PID cases，其中 `8372` 轉 vtable slot 57（`+228`），target 仍動態。另掃描 **112 個 primary RTTI slot[43] entries**（111 個 `CInterfaceLayer_*` prefix class，另依 PyClassInformer base 關係納入 `CInterfacePopupSelect`）：直接 xref 確認其中 **25 個 slot[43] target functions** 在 entry、第一個控制流程前直接呼叫 `sub_5EB290`；另 **87 個未由 direct xref 證實**（不代表沒有間接呼叫或 runtime 派送路徑）；沿 `xrefs.json` direct-call edges 做 transitive closure 仍只到達 **25/112** 個 slot[43] entry、transitive-only 為 **0**（vtable／function-pointer edges 不在此圖內）。逐項檢查 112 個 entry 對應 **107 個 unique target functions**，且 107 個皆有反編譯本文；其中 4 個 target addresses 被多個 RTTI vtable 共用（5 個額外 class entries，非獨立函式）。entry 分類為 25 個 direct-base call、71 個本文僅 `;`（66 個 unique target）、12 個有本地 PID cases 但無 direct base call、4 個只回傳第一個參數。另 11 個 target functions 有 **20 個 PID-specific runtime vtable routes**（slots 44、45、48、49、56、57）；20 筆反編譯 call expression 均從 handler `this` 讀 vptr 並以 `this` 作 receiver，可對照各 owner primary RTTI vtable 的 **20 個 unique class-specific 靜態候選**（均有反編譯本文、signature owner 相符）。另 `CGameFactoryImp::sub_59B7B0` vtable slot[7] 的 switch cases 對應 11 個 route owner constructor selectors；20/20 個 `(slot[43] dispatcher, inner slot target)` pairs 在目前解析到的 offset=0 primary RTTI tables 中各只匹配一張 owner table。這只是靜態 constructor/RTTI 對照，未連結 selector 的呼叫值或 factory 建立物件與 runtime receiver；此對照不證明 runtime receiver 的動態型別／override，候選函式內後續 indirect calls 亦未解析。其中 3 個已確認 caller 沒有自己的 PID case。Appendix B 列出 25 個 confirmed class／VA／本地 PID case 數；inventory 與 TCP report 保留完整 112 項分類及 vtable route 清單。Base slot 的 `vtable[n]` 以 runtime dynamic target 記錄，`base_vtable_handler` 僅是預設 fallback；不作為衍生 layer 已確認 handler。② loop-aware `analyze_tcp.py` 會在可證明時展開迴圈寫入：C2S **825/954** 筆 loop-aware 靜態長度；inventory 已知長度 **805/805** 逐發送點相符、另解出 **20** 筆，0 矛盾／越界；先前 `813` 為粗鍵 Cartesian join 對重複 sender sites 多算 8 次，已撤銷；`7072` 由 14×4B＋6×4B 回歸驗證為 **80B**，另有動態 stride 與 nested-loop regression；另以 18 個同構 sender templates 核對 PID `6330/6343/6345` 共 54 筆條件長度：`6330` `v13==1` 為 16/17B、`6343` `v13==2` 與 `6345` `v13==4` 為 15/16B（`v5==1` 尾加 1B），layout 仍保留 symbolic cursor expression。第四十五輪先逐 source audit PID `6035/6038/6310/6382` 共 23 筆（各 1/17/3/2）；第四十六輪完成其餘 52 筆覆核，與前 23 筆合計覆核原有 75 筆 non-conditional symbolic records，涵蓋 33 個數字 PID key 與 2 個 variable-PID key，逐案核對 sender 分支、cursor formula、caller list（virtual callback 另註無 direct caller）；`6038` 的 27 個 sender templates 分成 10 個固定 17B、13 個通用與 3 個窄 wrapper、另有 `sub_AFBBF0` 特例，subtype 10 的分支長度依 sender 可為 17/21/25B；`6310` 三筆均為 `40+message_len`；PID `6382` 的兩個 sender 都呼叫 `sub_C6C387`（其本文呼叫 callback operation 13）；非 0 result 走 `6387` 分支，只有 0 result 才呼叫 `sub_C6E600(6382, ...)`。已核實 `2+u16 count` cursor formula；count local 在 sender 本文無賦值，來源／上界未見。本 checkout 的 `HackShield/ehsvc.dll`（SHA-256 `62fb8367873bafdc45e7602e4e60ea641d66b31015e2c30cea50e242aec42ec9`）PE ordinal base 為 10；ordinal 10 的 operation 13 於 RVA `0x32EE` 路由至 RVA `0x4270`。該 binary 的 `objdump` 靜態觀察：RVA `0x42A1` 將第三參數作 output pointer，RVA `0x42A9` 起把其 `0x25A`（602B）清零；RVA `0x42F7` 從第一參數複製 `0x258`（600B input），成功路徑 RVA `0x46DE..0x46E7` 對第三參數複製 150 DWORD（600B）再 1 WORD（2B）。兩個 client sender 分別傳 `&v5`／`&v22` 為 `sub_C6C387` 第三參數；其 `v5[400]`／`v22[400]` 後的 u16 `v6`／`v23` 起點恰為 offset 400（+400B）。若將這份 local DLL 的 602B output extent 套到該 source pointer mapping，範圍會超出 400B local 202B：最先 2B 落在隨後用作 `2+count` 的 u16 local，另 200B 延伸到後續 stack slots。這僅是依 checkout-specific disassembly 與 client source-local layout 的條件式靜態 extent comparison，不證明此 DLL 在目標 client 被載入／由該 callback 呼叫、實際 stack overwrite／memory corruption、count 意義／上界或 server contract。CodeView PDB 字串含 `HackShield-bypass-master`，來源／版本／是否配對目標 client 均未驗證；不作 stock-client ABI/runtime 證據。 | layer/global 的 501 PID 統計刻意不含 base-only routes；`523` 只是兩個範圍聯集，不能視為全 layer 綁定。112 個 primary RTTI slot[43] entries（含 `CInterfacePopupSelect`）中只有 25 個有 direct-xref caller 證據；其餘 87 個未由 direct xref 證實，不代表沒有間接呼叫或 runtime 派送，亦不可據此推定其使用或不使用 base routes。107 個 unique target functions（其中 4 個 target addresses 被 RTTI vtable 共用、另有 5 個 class entries 指向同一函式）的反編譯本文分類為 25 direct-base call、71 個本文僅 `;`（66 個 unique target）、12 個有本地 PID cases 但無 direct base call、4 個只回傳第一參數；另 11 個 target functions 含 20 個 PID-specific runtime vtable routes（slots 44、45、48、49、56、57）；各 route 有 this-bound receiver 證據並可映射至 owner primary RTTI 靜態 candidate；11 個 owner 另各自對應 `CGameFactoryImp::sub_59B7B0` 的 constructor case selector，20/20 個外層 slot[43]／內層 slot target pairs 在解析到的 offset=0 primary RTTI tables 中各只匹配 owner table。此為靜態 metadata；factory selector 的呼叫值及建立物件與 runtime receiver 的關聯仍未解析。direct-call xref closure 只到達 25/112、transitive-only 為 0；此圖不涵蓋 indirect/vtable/function-pointer edges，runtime 動態類別／override 仍未證明。`sub_5EB9C0` 的 slot[43] handoff 受 gate 與 PID 8370 特例控制；runtime object class／slot target 和最終 reader 仍未解析。長度分析只將已能化約的迴圈設為靜態；PID `6330/6343/6345` 的 54 筆 conditional sends 已確認各 mode 的可能長度，但仍保留 symbolic expression、不可當單一固定值。非 conditional family 原有 75 筆 symbolic/non-static records 已全數逐案 source-reviewed（33 個數字 PID key＋2 個 variable-PID key；包括 PID `6035/6038/6310/6382` 的前 23 筆及本輪新增 52 筆），0 筆待覆核；但這只覆核 client source 可見的分支、cursor formula 與 caller 索引，不會補出 `6382` u16 count local 的賦值／來源／上界，也不證明 runtime reachability、server reply semantics 或 contract。不可把未知／動態值當成完整封包長；本地 DLL candidate provenance 未驗證，不作 stock-client ABI/runtime 證據，不代表 count 意義／上界或 server contract。 | 🔶 `switchwalk` fallthrough 漏列與 base route 獨立輸出／文件已補；virtual runtime target 明確保留動態註記。loop/cursor analyzer 與 80B `7072`、動態 stride、nested-loop regression 已加入；`audit_coverage.py` 核對 69/70、47/22/523、完整 112 項 primary RTTI slot[43] 分類（25 direct-xref confirmed、87 未由 direct xref 證實且不推定其間接／runtime 路徑；107 個 unique targets/本文（4 個 shared target addresses／5 個額外 class entries）；entry body 分類 25 direct-base、71 empty、12 local PID 無 direct base、4 return-first-arg；11 個 functions/20 個 owner-primary RTTI candidate routes（receiver binding 20/20 verified；runtime class/override 尚未證實））、direct-call xref closure 25/112、0 transitive-only（vtable／function-pointer edges excluded）、25 個 direct callers、`sub_5EB9C0` slot[43] 的 gate／PID 8370 特例／fallback、appendix scope 與動態 vtable uncertainty；另核對 C2S 129/129 symbolic records 的分組、75/75 non-conditional source-review inventory、Appendix A 註記及 source regressions（含 PID 6892 caller／stack offsets），未覆核數為 0。剩餘其他 layer 呼叫鏈／vtable override、6382 count 來源／上界及 runtime/server semantics 仍待補證，故不宣稱所有層或所有 C2S layout 已完整解析。 |

| **H-30** | 商城／技能價格與需求等級使用私服公式，並非已驗證的官服資料 | `server/catalog.py:CHANNEL_BASE_BP`／`DEFAULT_ACCESSORY_BP`／`SP_PRICE_DIVISOR`／`TRAINING_*`／`SKILL_*`／`load_catalog_with_policy()`／`ServerConfig.shop_policy_json`／`--shop-policy-json` | 未列項目仍由服飾 channel／體型／code 或技能 tier／ID 私服公式產生價格與門檻；可選 version=1 per-item JSON overlay 對 asset-verified item 與 catalog skill 明確覆寫 BP/SP price、需求等級及 skill prerequisite。預設不變；overlay 只改經驗證的數值欄，不改 asset/name/channel/character compatibility。 | 價格會進入 `6068 @49/@53`、`6080` 與交易扣款／`6066` BP refund quote；PAK shop headers 與商品 BML 沒有價格／需求等級，repo 仍無可核實官服表或可信交易 capture。overlay 是營運者提供的私服資料，不代表官服正確；未知值不可由自洽測試補成官方結論。 | 🔍 **R68 可配置政策，不結案證據缺口**：新增嚴格 schema／BP signed-i32 與 SP 換算後 signed-i32 bounds／唯一 ID／existing prerequisite、cycle 驗證；未列值沿用既有公式。未改公式或 wire format；官方價格／level gate 仍待可信資料或 capture |
| **H-31** | Launcher 更新設定的明文 credential／HTTP endpoint（client asset） | `Option.ini:[PATCH]` 的 `FTPID`／`FTPPW`／`FTPIP`／`HTTPIP`；`FSLauncher.exe` PE i386 SHA-256 `4bd672879968a645ca1e76513b592970547f69b6f499cd6b92e7afd6a3278b44`；IAT `0x00419038`=`GetPrivateProfileStringA` | 設定欄位有明文值；`HTTPIP` scheme 為 `http://`；`FTPMODE=0`（語義未證）。靜態 disassembly 在 `0x004043A7..0x004043B6`／`0x00404403..0x00404412` 將 `[PATCH]`、`FTPID`／`FTPPW` 與 `Option.ini` path argument 傳入 `GetPrivateProfileStringA`；成功路徑 `0x004043D3`／`0x0040442F` 再將輸出 buffer 與 `esi+0x120`／`esi+0x11C` destination 傳入 launcher helper，證明該版二進位存在讀取／欄位轉交路徑。 | 靜態讀取路徑不證明 updater branch 在實際執行時被走到、credential 後續是否交給 patch library／傳到 server、其有效性／權限、服務存活或更新流量／完整性。不得以網路探測補證，也不在文件／日誌重複 credential 值。由服務所有者確認退役或撤銷／輪替並核對最小權限；如需更新，於核准 release 使用受控且完整性可驗證機制。本研究 checkout 保留 source-exact `Option.ini`，不擅改 client 資產。 | 🔍 **2026-12-05**：靜態 credential read callsites 已確認；runtime、服務狀態與更新傳輸仍待 owner／隔離實機證據。 |

### 3.2 `clientoption.opt` 全域旗標依賴（伺服器行為會隨客戶端設定改變）

Hex-Rays 對 `sub_5C8FB0`（`0x005C8FB0`, L238058）顯示空函式，但 raw PE 顯示 `0x005C8FB4` 的 unconditional jump 直接跳到
`0x005C9E78` epilogue，略過 `0x005C8FB9..0x005C9E77` profile-read body。該 body 含全部 119 個 `GetPrivateProfileIntA`
IAT calls；`WinMain` 僅見 direct call 到 function entry，whole-file direct CALL/JMP/conditional-branch scan 未找到進入
body 的 direct transfer。非 `.text` sections bytewise dword scan 未找到指向該 function span 的絕對 pointer；
computed／indirect entry 與 runtime writes 仍未證。**本 checkout 未附 `clientoption.opt`**，相關 BSS image 初值是 0，
但都不能證明 client 有讀取該檔或 effective flags 的 runtime 最終值。下表的 `0` 僅表示 PE/BSS 初值；
服務端無法讀取／驗證各連線本地 `.opt`。只有每個 client 的 effective `m_Readybutton` 經 runtime 確認非零時，才可開
`--require-ready`；混用旗標 client 不在已驗證矩陣內。`m_Hsserverinterlock=1` 的 Slot C `1031` re-auth wire 已支援，但
HackShield 主動金鑰／心跳驗證未實作；`m_Privateroomview`／`m_Replay` 尚未端到端驗證；`dword_11B68EC` 只切換客戶端命令
UI，不是授權來源（伺服器以 GM 帳號／ACL 驗權）。下表共 **15 列、涵蓋 17 個 BSS 位址**（前 11 列為既有盤點，末 4
列為第九輪補充，其中 Result 加成列含 3 個位址；部分為無 INI 寫入者或內部狀態的 BSS 旗標，一併列出以標示 server
對本地旗標的驗證邊界，見 H-26）。

| 全域位址（BSS） | 名稱（字串於 `.data`） | PE/BSS image 初值 | 客戶端行為影響（VA / 行號） | 對伺服器的要求 |
|---|---|---:|---|---|
| `0x11B6844` | `m_Hsserverinterlock` | 0 | 換服時可使 Slot C 送 `1031` re-auth；同名旗標也與 HackShield 連動相關 | 伺服器已接受 fresh connection 的 `1031` re-auth；HackShield 主動金鑰／心跳驗證仍未實作（M-13），不可將 re-auth 相容誤稱為 HackShield 驗證 |
| `0x11B687C` | `m_Observer` | 0 | 觀戰者模式相關 UI 與地圖縮圖轉換（`20/30→18` 等） | 需搭配 `8061` 觀戰封包（未實作） |
| `0x11B6904` | `m_Privateroomview` | 0 | `sub_714170`（L387070+）改變 `8001` 房間列表請求分支 | 設 1 時 `8001` 參數組合不同，需實機錄包確認 |
| `0x11B6908` | `m_Publisher` | 0 | 發行商／營運商 UI 差異 | 一般不影響 TCP 核心 |
| `0x11B690C` | `m_Readybutton`（字串 `0x1086160`；profile-read body 的 direct store 在 `0x005C97A6`） | **0** | **effective `=0`：房間不顯示 Ready 按鈕、非房主不由該 UI 送 `15301`，且房主開始鈕需 `team0_count == team1_count`（L507268–507320, L504045–504097）。effective `!=0`：顯示 Ready/ReadyCancel，送 `15301`（0B）。Profile-read block 被 `sub_5C8FB0` ordinary entry 的 jump 跳過，故此欄的 0 是 BSS 初值、不是 runtime flag 結論。** | **伺服器預設不可要求非房主 Ready**（已修 F-02）；僅在全房／全服測試矩陣確認每個 client 的 effective flag 均非零時才開 `--require-ready`；effective `=0` client 會因不送 `15301` 而卡住 |
| `0x11B69A8` | `m_Replay` | **0** | `sub_818590`（L499087–499138）改走錄影／回放 P2P 初始化（`sub_A00C90`/`sub_A02D90`/`sub_A023C0`）；`sub_A13B60`（L734886）寫入錄影時間戳 | effective value 為 0 時走一般對戰分支；值為 1 時不走正常連線對戰流程；runtime value 未由此表確定 |
| `0x11B69AC` | `m_KBLCharacter` | 0 | 特殊角色模型／資源載入 | 若資源缺失可能載入失敗 |
| `0x11B69B0` | `m_LogicTestMode` | 0 | 邏輯測試模式 | 開發用 |
| `0x11B68AC` | （聊天過濾開關） | 0 | `sub_819DD0` / `sub_70C350` 中以 `sub_5B7900` 檢查黑名單／過濾發話者 | 設 1 時被本地黑名單擋下的訊息不顯示（純客戶端行為） |
| `0x11B6ADC` | （聊天顏色開關） | 0 | `5002 @4 u8 v105` 僅在 effective flag 非 0 時才套用 GM／彩色聊天顏色 | effective value 為 0 時 `v105` 不影響顏色；伺服器目前固定送 0 |
| `0x11B6A84` | （未找到 INI read 或 direct store；computed／indirect writes 未排除） | **0** | `sub_712AE0`（`objdump 0x712c90`）依 effective flag 選擇開房 `8005` 的 **4B `{1}`**（flag=0）或 14B 擴充格式（flag!=0）；0 僅為 PE/BSS image 初值，runtime branch 未觀察 | 開房對話框的房名／密碼／人數只寫在客戶端本地 `mgr+6776`（`sub_84A600` L520806），**不會隨 `8005` 傳給伺服器**；因此預設房名／地圖／人數只能由伺服器給定（或透過進房後的變更封包） |

| `0x11B68EC` | （GM 聊天擴充開關，非 INI 標準鍵） | 0 | `sub_702D30`（L380184/380201）僅在此值 `!=0` 時允許 `/kickall`（`5507`）與 `/sendpaperall` | `on_5507` 已於 P1-A 實作（F-27）；以伺服器端 `_is_gm()`（含 DB ACL）為唯一授權依據，不信任客戶端 BSS 旗標 |
| `0x11B6890` / `0x11B69C4` / `0x11B69FC` | （Result 結算加成／稱號／喊話分支） | 0 | `sub_7FF510`（L489343–489355、L489390、L489561）改變結算加成百分比欄位與 `T_MSG_SHOUT_*` 顯示 | effective values 全為 0 時走一般結算表（D-15）；表列 0 僅為 BSS image 初值，runtime final flags 未證 |
| `0x11B6A8C` | （Game OnUpdate 計時累加開關） | 0 | `sub_979240`（L661607–661608）累加 `this+1260` | 開發／除錯用，不影響 TCP 核心 |
| `0x11B13CC` | （`7063` 訊息抑制旗標，`byte`） | 0 | `sub_A2D2A0`（L745509–745510）：effective `==1` 時直接忽略 S2C `7063` | effective value 非 1 時不走該抑制分支；伺服器目前不發 `7063` |

### 3.3 RE 工具與文件層面的硬編碼

- **`tools/re/pe.py`（已修 F-11）**：原本假設所有 VA 滿足 `file_offset = VA - 0x400000`。這只對 `.text`、`.rdata` 與
  `.data`
  前段（`< 0x11A9000`）成立；現改為解析 PE section headers，BSS（`0x11A9000..0x1209000`）正確回傳
  `\x00`，`.export/.import` 亦按
  `PointerToRawData` 對映。
- **`docs/appendix-tcp-{c2s,s2c}.md`**：由 `tools/re/gen_docs_tables.py` 產生，其中 `TCP_SEM`／`P2P_SEM`
  為人工維護的中文註記字典（硬編碼在腳本內）。**任何 layout 修正都必須同步更新 `gen_docs_tables.py`
  並重新生成**，不可只手改
  markdown，否則下次生成會覆蓋回舊錯誤（第一輪同步 `6011/6012/6024/6046/6167/6168/8002/8024`；第二輪同步
  `1003/1004/1023/4006/5503/6017/6022/6025/6026/6031/6032/6038/6039/6040/6099/6100/6173..6176/`
  `8009/8011/8013/32100..32112`；
  第三輪同步
  `4015/4016/6024/6197/8029/8064/8080/8082/8107/8710/8711/32117`；第四輪同步 `6011/6012`；第五輪同步
  `32100..32118`；第六輪同步 `32106/32107/7013` 與
  `4131/4132/6028/6029/6085/6200/7012/7051/7052/8063/8213/8214/8263/8802`；第七輪同步 `1003/1004/1031/1032`；第八輪同步
  `6061..6069`、`6070`、`6077`、`6079/6080`、`6095/6096`、`6101..6119`；**第九輪同步
  `7415`、`5505..5508`、`40002`、`6053/6054`、`7064/7065`、`7071..7073`、`7075`、`8027/8028`、`8306`、`6393`、
  `8307/8308`、`8750/8751`；**第十輪同步
  `8002`（`@12` list_mode 勘誤）、`3001/3002`、`3007/3008`、`6009`、`6025`、`6033`（`@16/@20`
  勘誤）、`5001/5002`（`type=12`）；第十一～十二輪同步 P1-A／F-36..F-41 相關鍵；第十三輪 R13 共 237 鍵；**第十四輪 R14
  更新
  `3001/3002/3007/3008/3450/5060/5061/6040/8024/8750/8751/40001`，`TCP_SEM` 現為 240 鍵****）。**另注意**：舊版
  `unpack_pgfn.py` 曾把 entry header 起點誤寫為 `@24`（20B header），正確格式為 `count@24`、自 `@28` 起
  `16B {nlen,data_off,data_len,next_off} + name[nlen] + data`（EOF-16 footer `'ICUS',1,0,0`），已修復並驗證全 811 個
  `.pak` 共 46,369 entries；`tools/re/extracted/` 中 13 個曾遭錯誤轉碼的原始檔已逐一與所屬 `.pak`
  byte-for-byte 對帳並還原（4 個 `.bml`
  保持 XOR 0xFF 原樣，9 個 `.txt` 為原始編碼：7 CP950、2 CP932）。9 個 UTF-8 sidecar 以
  `tools/re/convert_text_sidecars.py` strict 轉碼，並有回歸測試；無效 bytes 會 fail closed，不以 U+FFFD 靜默替代。

---

## 4. 修復優先順序與目前進度

1. **立即（已完成）**：F-01..F-11 —— 「預設客戶端登入 → 進大廳 → 開房／進房 → 1v1~3v3 平衡隊伍按開始 → 收到
   `6025{0}`」協定層無已知欄位錯位或 Ready 死鎖。
2. **資料正確性與安全（原第二優先，大部分已完成）**：
   - ✅ `1031` 外觀欄位 RE 結案（M-04：`1031` 不含外觀，非伺服器漏讀）；
   - ✅ 依 `channel_id` 隔離大廳玩家與房間、各頻道人數統計（H-02）；
   - ✅ `1023`/`1003` session token＋ticket 驗證、per-IP FIFO redirect（D-03、D-04、F-13）、GM 權限控管（H-06）；
   - ✅ `6100 @4` 回聲與多角色槽位修正、`1023 @70` 選角同步（F-12、F-13）；
   - ✅ `6011(@0==1)` 完整角色同步與 0-missing 初始外觀（M-03、D-02）；
   - ✅ 資料庫持久化、PBKDF2 密碼驗證與全服唯一 `char_id`（M-14、H-03，第七輪）；
   - ✅ M-11 商城／背包／技能 14 PID 主鏈與逐角色資產已於 R13 實作；送禮 route `6093→6094→6079{3}→6080` 與 PopupPresent
     `6069` gift confirmation 尚未有 server 交易／回覆實作，期限／數量／選配商品語義另列殘餘（§1.4）；`6073` 是獨立的 4B
     `{0}` item/original-view UI request，不是送禮。
3. **房間完整度與斜線指令（原第三優先，已完成主體）**：
   - ✅ 房內改地圖方向／人數模式／房名／隊名（`6040`、`6031/6032`、`6173`、`6175`，F-15）；
   - ✅ `/find`（17B `6038` → Lobby 193B `6039` 資訊卡／Room `5002 type=9`）、`/invite`、`/kick`（`4006`→自動
     `8007`→單一
     `4002`，R12 F-36；大廳 GM `/kick` F-38）（M-06、F-14）；
   - ✅ 大廳走動 RE 結案（M-05、F-16：客戶端無走動封包；47B Lobby `6017 op=2`
     僅適用於已存在之大廳玩家屬性更新；進出房改送 `op=3`／完整 `op=1`，R12 F-37）；
   - ✅ 比賽結束／中途離房回房與回大廳（M-02：`8107`/`4002`（R12 起取代必崩的
     `8064`，F-36）、`6024`/`32117`/`6197`、`4015→4016{1}`、`8710→8711`、`--game-duration`）；
   - ✅ GM 跨層公告 `/announce`（D-05：`type=0`/`9` 分流）、`8029`（D-06/M-09）、`8080/8082` 房卡詳情 query
     相容回覆（M-08/D-07/H-09）。
4. **D-01 P2P 啟動點定位（原第四優先前半，已完成）**：
   - ✅ `objdump` 全掃 150 處 `0x11B5ED8` 證實為 Replay 單例；真正一般對戰 P2P 啟動鏈已定位於
     `FSGameStartProcessMgr`（`0x11B1930`）與
     `32112 @4==0 → sub_AEEA20 → sub_AEBDD0 → sub_AEB500`（見 §2.1）。
5. **第四輪已完成**：M-03（`6011(@0==1)` `87+4n`
   B 同步、BP/SP、UI 解鎖旗標歸零、未知道具過濾）＋ D-02（`face=0`/`c0.bml` 與男女 0-missing
   初始四件裝）＋ PGFN v2 解包器與 `extracted/` 原始檔修復。
6. **第五輪已完成（M-01 前半）**：Stage 4 開局交握（`32100..32115` ENet `net_type=2` 控制鏈＋UDP ENet
   STUN／RTT＋最終 Host
   評選＋原子中止回房），13/13 測試通過（見 §2.1）。
7. **第六輪已完成（M-01 後半）**：比賽自然收尾回房（`7051→7052` 的 0B server placeholder、`7012`/`6200`
   全員表決＋`--p2p-result-timeout` 保底 → `8107{0}`）、11 個 Game／教學尾端 TCP handler、對稱 NAT 透明 UDP
   relay（`server/p2p_relay.py`），15/15 測試通過；R26 確認 `7052` 不可再描述為 client no-op，payload 缺口列 D-15。
8. **第七輪已完成（M-14＋H-01＋H-03）**：`server/storage.py` SQLite WAL 持久化＋PBKDF2-HMAC-SHA256
   密碼驗證（`register`/`open`/`strict`）、全服唯一 `char_id`、離線角色撞名檢查、`server.storage` 管理 CLI 與遊戲內
   `/passwd`/`/setgm`/`/ban`/`/unban`、`--client-version` 覆寫，17/17 測試通過。
9. **第八輪交叉稽核（已完成，`5bfb768`/`13ada85`）**：M-04 翻案 → 新增 **M-16**（真實創角鏈）；新增
   **F-17..F-23**、**D-10..D-14**、**H-11..H-18**、**§1.4 M-11 RE 定案** 與 **§2.2 已排除疑慮**；以 `objdump` 勘誤
   **`6068`=110B**、**`6066` 永久 entry=39B**、**`6106` 標頭=16B**、**`6116` 預設分支 entry=8B**，並結案 **D-10/D-11**。
10. **第九輪窮盡式全量總盤點（已完成，`99cdc6d`）**：100% 逐行核對 `server/` 5,747 行＋RTTI
    vtable 精確分層對帳全部 414 個常數 C2S PID（**70 個有
    handler［22 個為記錄／降級］、345 個無 handler**，§1.5 表 A/B 零遺漏斷言）；新增 **F-24..F-30**（含 P1：**F-24**
    空角色
    `IndexError`、**F-25** 重連繞過外部停權／`6385` 未查停權／非 loopback 帳號名 redirect 匹配、**F-26**
    密碼房全缺；以及
    **F-27..F-30**）、**M-17**（比賽結算／EXP／BP／戰績全缺，含 `7071→7072` 80B 鏈）、**M-18**（角色管理 18
    PID）、**M-19**（房間快捷面板／擴充槽／自動匹配 53 PID）、**D-15..D-18**、**H-19..H-26**，並將高估的
    **M-01/02/06/07/08/13、D-05、H-02/03/09/13** 下修為 🔶；勘誤 `8027` 為 `PopCmpt` 補償彈窗（非密碼進房）與
    `_SPECIAL_EFFECT_ITEMS` 實為 30 個。基線 `py_compile`＋17/17 測試全綠（未改動伺服器邏輯）。
11. **第十輪深度交叉複核（已完成，`249b691`）**：反向對帳伺服器全部 38 個常數 S2C PID 之客戶端註冊層、逐欄機器碼複核
    `build_8002_begin`/`build_6033`/`build_8024`/`build_6017_add_user`、`text.txt.utf8`
    錯誤碼全表核對、密碼房與大廳雙軌制靜態閉合；新增 **F-31..F-35**（含潛伏八輪的 **F-31**：`8002 @12=0` 使
    `room_no>=10`
    全部隱形且無法翻頁；**F-32/F-33** 錯誤碼誤彈黑名單／虛擬 IP；
    **F-34** `6033` `@16/@20` 顛倒；**F-35** `chat_type=12`
    被吞）、**D-19**（新版頁籤誤收 `8002 begin` 觸發 `sub_706C00` `NULL+8` 閃退）、**H-27..H-29**（五個 map
    preview 欄位按 signed i16 解讀、全負時房間列隱藏（`0xFFFF` 為 stock unset sentinel）、明交握 `len=0`
    未限長度與逐次重置 timeout、`sub_5EB290` base-layer S2C 數量原估 60、現校正為 69（66 個 hex
    case 標籤＋3 個整數比較））；結案 **D-18①**（密碼房純客戶端本地 `strcmp`，明文隨 `8002 @45` 廣播）；補證
    `7072`=80B（4B bitmask）。**R26 勘誤**：Result selectors1/2 的間接入口為
    `7052→A2E090→Game UI selector8→sub_69F1C0`；`A2EAD0/A2EB60` 是 Game UI events，不是 Result 上游。
12. **第十一輪 P1-A 核心協定正確性與安全小修批次（✅ 已完成，詳見 §0/31/32/33/34/35
    全數結案（13 項
    ✅），F-19（房內 `6017` 等級刷新）與 F-27（`7415`＋`5507→5508`）🔶 部分完成，H-08/H-10/H-28 ✅ 結案、H-25
    🔶；`server.test_smoke`
    擴充至 **21/21 全綠（零 ResourceWarning）**，`gen_docs_tables.py` 17 條註記與附錄 A/B 已同步重生。
13. **第十二輪再三交叉確認總盤點與 P0/P1／低成本 H 修復（✅ 已完成，詳見 §0.2）**：新增 **F-36..F-41 全數 ✅**（`8064`
    NULL 崩潰與 Result `7012`
    競態改統一 `4002{0}`、Lobby/Room `CObserverSystem` `op=3`/`op=1` 生命週期同步、大廳 GM `/kick`、UDP
    relay 空白名單與 ENet half-open 防護、`32103` 位址綁定防打洞反射、交握中止／拒絕 `6025{-8/-1/-2}` 解鎖房長
    `Room+1853`），翻案 F-33 與 M-02 舊推論；**H-13 ✅**（8 個超時 CLI＋`--p2p-net-type`，40/40 `ServerConfig`
    欄位接線）；`server.test_smoke` 擴充至 **24/24 全綠（零
    ResourceWarning）**。
14. **第十三輪 P1-B／P1-C 主鏈＋M-17 比賽結算（✅ 主鏈已完成，詳見 §0.2）**：新增 `server/catalog.py`（**H-22
    ✅**，2,133 道具／232 技能／584
    禁詞）與 `storage.py` **schema v2**（原地 v1→v2 遷移）；完成 **M-16** 創角主鏈 5
    PID＋`--no-auto-create-char`＋`char_name_error_code`（🔶）、**M-18** `8498`／`8038→8039` 刪角、`6393`
    輪播聚焦勘誤（修復誤刪角）、`8307→8308{120,0}`、`6211→6212{-1}`、`8310→6222+6220`（🔶）、**M-11**
    商城／背包／技能主鏈 14 PID＋`6077`＋`6011`＋同槽先脫後穿（🔶，含 `6068 @93`、`6069 @4/@8` 雙格式、`6070`
    16B／item_code 勘誤）、**M-17** `7072` 80B
    驗證＋`settled_seq` 冪等 EXP/BP/W-L/統計入帳（🔶）；結案 **F-23**（`COLLATE NOCASE`）、**F-26**（`6053→6054`
    17B＋`8002 @45`）、**F-27**（`5505→5506`、`40002`）、**F-28**（`snapshot`＋`to_thread` 存檔、`ticket`
    不覆寫、timeout
    統一）、**D-05**（店內 `5002 type=3`）、**H-15**（分頁／槽位邊界）；部分推進 **F-19**（shop
    stage）、**F-20**（`6032 @4/@8`）、**H-11**（`DEFAULT_NEW_CHAR_BP=5000`
    逐角色）、**H-12**（`MAX_CHAR_LEVEL=45`）、**H-13**（**46/46** config 接線）、**H-23**。`server.test_smoke` 擴充至
    **28/28 全綠（43.930s，零 ResourceWarning）**，`gen_docs_tables.py` 41 鍵與附錄 A/B 同步重產。
15. **第十四輪 R14 P2 收口＋M-19 精選主鏈（已完成）**：共用房間排序／頁碼與游標切片；新增新版
    `3001→3002`、`3007→3008`、每個 `3002` frame 後的 `3450` ack，`8029` 新 tab 以 `3002` 安全刷新，普通 room
    increment 僅送 kind=0；遵守 D-19（新版 tab 永不收
    `8002 subcmd=0`），`3002 mode=1` 固定設 `this+648=2`。Room `5060→5061` 裝／卸並以 `6017 op=1` 刷新；`8750→8751`
    房長觀戰開關由 `8024 @92` 同步；`6040{0}` 靜默 no-op；商城 GM op=1/4/5 即時 `6077`＋`6011`；新增
    `--channels-json`、`--initial-bp/--initial-sp`、共用 `MAX_CHAR_LEVEL=45` 與
    `INITIAL_ACCOUNT_UID` floor。R14
    新增 4 個 smoke tests。
16. **第十五輪 M-19 RE 調查（本輪未新增 packet handler）**：以 `FreeStyleU_DEVM.exe.c` 的 `sub_85CDE0`／`sub_765ED0` 與
    `ActionSlot.txt` 核對後，確認 `6880/6882/6884` 是 ActionSlot 動作目錄／選取／購買，`6886/6888/6890/6892/6897`
    是我的動作清單／裝卸／刷新；它們不是 `6116.extra_slots` 擴槽購買鏈。`6895→6896`
    是獨立 roster 玩家資料流。由於 RE 資料未提供可用的 server-side
    商品／價格與逐角色 ActionSlot 持有／裝備資料，沒有假造購買成功或新增空殼 handlers；`extra_slots`
    實際付費取得路徑仍待定位。修正 `6105{5}` 的 RE
    註解、保留其既有空清單相容回覆，並在 `test_r13_skillshop_and_myskillshop` 增加 kind-5 fallback 與 `6116` 5+2／20
    上限回歸斷言。`py_compile` 通過、`python3 -t server.test_smoke`
    **32/32（60.259s）**；靜態對帳仍為 **414 常數 C2S／104 靜態 handlers／310 無 handler＋動態 `on_32118`（共 105
    `on_*`）**。
17. **第十六輪 M-19 空狀態查詢＋S2C 位移勘誤**：新增嚴格 0B handler
    `6880→6881{i32 count=0}`、`6886/6888/6890→6887/6889/6891{u16 count=0}`、`6897→6898{i16 status=0}`；`6882/6884/6892`
    選品／購買／裝卸仍未實作。追查 `tcp_layouts.json` 的 `c2s`／`s2c` 巢狀 schema 後發現，`6883` 的 `@16` 是
    `analyze_tcp.py` 將
    `*((_BYTE *)a2 + 4)` 去掉 cast 後，以原始 `int*` 錯誤縮放造成；修復 cast-before-pointer-add 解析並重建資料，`6883`
    count 回到
    `@4`，而本地商品 44B row 的 byte `@16` 是獨立讀取。修正後另確認 `6885` 最小 10B、`6893` 最小 9B。追 `sub_79E060` 的
    `button_extraslot_first/second` 到 `sub_5F57D0`／`sub_5E9130`：看到的是 popup 本地 UI command 與共用空 payload
    `6121`，未見商品／價格／付款或回寫 `6116.extra_slots`
    的交易欄位；這不構成一般公開擴槽交易證據。依 server 缺乏可信 ActionSlot
    catalog／price／持有裝備資料，僅實作五個無副作用查詢的空狀態，不回報購買成功或裝卸成功；新增 smoke 與 analyzer
    regression tests，handler 對帳為 109
    靜態＋動態 `on_32118`（110 個 `on_*`）、305 個未處理常數 PID。另追 PID `6829` sender `sub_794A70`（4B
    `{i32 0}`）：xref 有 0
    個直接 caller，C
    source 僅有函式定義；PE 全映像未命中其 VA 指標，已抽取 vtable 也沒有該入口；
    仍無已知靜態觸發路徑（不排除未辨識的執行期間接呼叫）；client S2C layout／共用 dispatcher 亦無 PID 6829 reader；
    它也不是 `CInterfaceLayer_PopupCompensation` vtable
    slot（該類 slot 10
    是 `sub_793730`）。`ui_pop_compensation.pak:ui_pop_compensation.bml` 的三個 compensation 按鈕對應
    `sub_793730`，其程式只把本地選擇索引設為 0/1/2、更新兩個 UI 狀態欄位，再呼叫 `sub_7947E0`
    操作按鈕／縮圖可見狀態與計時；未呼叫 `sub_794A70` 或其他封包
    sender。故 PID `6829` 與這三個獎勵選項的關係仍未證實，不能僅憑位址鄰近視為補償流程；亦無創角 popup 或
    `6116.extra_slots` 的連結證據。續查 `00702D30` Lobby 聊天入口：`textinput_chat` 直接輸入
    `$buyskillslot`，僅在 lazy-init 首次 `fopen_s` 可開啟
    `C:\WINDOWS\system32\CheatSetting.txt` 時才解析（不讀檔案內容），再送 PID `40001` 的 12B `{9,-1,-1}`；`40000` case
    9 只讀
    status 並印成功／失敗文字，沒有 client 槽位資料更新。本專案 `on_40001` 僅實作 op 1..5，op 9 不論 GM 權限均回
    `40000{9,0}` 且不改
    `6116.extra_slots`；這是 gated debug/test 指令證據，不足以證明公開付費交易。PID `6896` 的 Room
    binding 亦已獨立核實：`0080D250` 的
    case `0x1AF0` 派送到 `00843240`；reader 只在 `a2!=nullptr` 時依本地 roster iterator 讀每筆 36B、i16 N、再讀
    N×13B，未使N、再讀
    N×13B，未使用長度參數或檢查剩餘 bytes，不能由此推單一完整 wire 長度。P2P 長度複核亦移除 VSLobby
    `32102/32114=42B`、`32112=54B`
    的未證實敘述：client handler 僅證明 `≥22/≥44B` 的讀取下界，`a4` 長度參數未被使用，完整 wire 長度仍待 builder/server
    protocol 證據。
18. **第十八輪 M-04 `1031` Slot C re-auth-only 收斂（已完成）**：`on_1031` 僅允許 fresh Slot C connection 的精確 172B
    重認證；bound-session `1031` 忽略且不回 `1032`，真實創角回歸測試改走 M-16
    `8036 sub=2→8037`，並覆蓋 171/173B 長度拒絕。
19. **第十九輪 D-16 Game chat 靜態 RE＋server 回歸（已完成）**：`sub_A28430` `5002`→GamePlayGround slot 66
    `sub_97C940`→window 60 slot 40 `sub_933F60` event 0→UI slot 69 `sub_6974D0`。`type=4` 落入 generic path：已知
    sender 的 participant-field AT_020`（sidecar
    `隊>%s> %s`）顯示非 9 訊息，不等分支 drop 非
    9；`type=9`
    是一般聊天／unknown-sender 路徑。由於欄位未符號化，只將 equality 解讀為同側依字串／player-list 脈絡推定；server 保留
    `type=4` 並按
    team 過濾。既有 Room test 與新增 Game 2v2 test 驗證 type-4 wire／跨隊隔離，Game `/announce` 為 type
    9。**未做真實 Windows/Wine UI 測試**，仍由 M-15 負責。
20. **第二十輪 F-20／M-08 續查（已完成靜態分類與相容性修正）**：以 `xref.py 712E00/707630/721EE0` 與
    `show.py 721EE0/6F7F50` 證明
    `8080/8082` 是 Lobby 房卡詳情 overlay query：`8081` 用作 `T_TOUR_REMAIN_TIME`，`8083` 三欄進
    `T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`；`8082` 另受 `this+644==0 && byte_11B6A99!=0` gate。修正先前「room-list
    sort/filter」錯誤標記，server 不再用 `8080` query key 排序房間，`8080→8081` echo 與 `8082→8083` 3×i32
    zero-fill/echo 相容行為保留；新增 4B stock query 及 12B legacy echo
    regression。賽事／活動詳情真實資料欄位仍未能由靜態 RE 確定，未假造
    server source 或移除回覆。
21. **第二十一輪 H-19/H-21 P2P fallback 與頻寬常數收口（已完成）**：交叉核對 `_run` 必須先收到所有參與者成功的
    `32103`，才會公告訊號格或進行 Host 評選；缺失
    STUN 的分支在正式 state machine 不可達，但 helper 層仍須一致。新增 `_rtt_ms` 與
    `UNKNOWN_RTT_MS=999`，讓訊號格 fallback 為 1 格、評分
    RTT 同為 999ms；smoke regression 直接驗證此邊界。將 `DEFAULT_P2P_BW_KBPS=128`、`MAX_P2P_BW_KBPS=4096` 集中在
    `protocol.py`，接線 `ServerConfig`、CLI、handshake 與 `build_32108`，CLI／builder 都夾取
    `0..4096`；回歸覆蓋預設、0、4096
    與超上限值。更新 `docs/03`／README，明確 `64 peers` 與 `4096 kbps`
    是伺服器防禦／負載政策，不是客戶端 wire 能力上限。H-19/H-21 轉為
    ✅；`server.test_smoke` 33/33、RE tests 17/17、py_compile、`audit_coverage.py`、Inventory/TCP report/appendix
    生成均通過。
22. **第二十二輪 H-25 完成／H-27 signed-i16 visibility guard 補正與 H-26 部署契約澄清**：在 `protocol.py`
    集中 default/generic character、Room 與 System speaker 名稱、room/CLI/fallback 模板、14B 最大角色名稱、撞名 suffix
    2..999；新增共用 CP950 text truncator 與 `iter_unique_char_name_suffixes`，`--char-name`／`ServerConfig`
    驗證 4..14B，有／無撞名兩路皆先將
    server／SQLite CLI base 安全截斷再查重。H-27 將 `RoomSummary`／`8024` 五個 thumbnail
    widget 共用同一 packer；RE 證實 client
    以 signed i16 判斷 row visibility，任何負值皆視為 unset，故拒絕 `map_id` 不在 `0..0x7FFF` 的值（含
    `0xFFFF`），`ServerConfig`、`--map-id` 皆 fail-fast。仍重複目前已知 map，不臆造未證實的 map
    pool；第二個 u16 雖 wire 填 0，client reader 在 `sub_8132F0` 讀取後未使用，其用途不下結論。H-26 當時將「stock
    。H-26 當時將「stock
    clientoption 全 0」列為部署假設（歷史 operational assumption，非 runtime 讀取／effective-value 證據；後續靜態覆核見
    13 章 §4）；server 無法讀取／驗證本地 opt，只有每位 client 的 effective `m_Readybutton` 均經 runtime 確認非零才使用
    `--require-ready`。該輪亦說明 1031 re-auth 與 HackShield active verification 的界線，以及 GM UI flag 不作授權。
    新增 naming／CP950／signed-i16 map-visibility regression；全 smoke 33/33、RE 17/17、
    audit／py_compile 通過。H-25 結案，H-27 轉 🔶（五槽語義待實機／RE 補證），
    H-26 維持 ⚠️（外部客戶端設定不可由 server 強制）。
23. **第二十三輪 H-04/H-14/H-16**：房號分配使用 `1..0x7FFFFFFF` 正 signed-i32 範圍，到最大值即繞回 `1`
    並跳過仍存活房號，避免
    `struct.pack('<i')` overflow；官服如何戶端或 server-side 證據，H-04 僅部分完成。ENet STUN
    endpoint 的 retransmit interval/max、half-open/established idle timeout、peer total 與每 IP half-open
    cap 改為六項 CLI 可調且有界，stock defaults 維持 `0.25s/12`、`5s/20s`、`512/16`；100ms maintenance tick、MTU/window
    clamp 仍是協定／內部常數，H-14 結案但不宣稱完整
    ENet transport。`MAX_CHARACTER_SLOTS=3` 集中為唯一 client slot ceiling，新增 `--max-characters 1..3`，使
    `6135.can_create` 與實際 `8036 sub=2` 建角拒絕使用同一設定；房型 2/4/6 與角色欄位／槽位 wire
    layout 不變。新增三組 live smoke regression。最後文件／測試／稽核仍未於本輪末次編輯後重跑，待驗證結果另記。
24. **第二十四輪 M-19 ActionSlot client-flow 補證**：完整檢視 `sub_769B10`：6892 以
    `u8 selector=a3@0, u8 button flag=a4@1, i32 action id=v8@2` 送出；selector 1 另帶 `u8(++v14)@6`（7B），其他
    selector 為 6B。Remove radio index 5–9／15–19 映射 selector 1／2 並送 flag 0；selector 1 的 remove
    index 對應 wire 值
    1–5，equip 從 stride-3 清單搜尋首個 `*i==-1` 並送 index+1（未找到為 0），flag 1。`6887` inventory icon 經
    `sub_768000` 用
    `ActionSlot/a<id>.png`；`6889/6891` 的 `sub_769080` 清單用 `ActionSlot/as<id>.png`，抽取的 `ActionSlot.pak` 各有
    150 個 PNG、ID 集合相同，故是兩種 client 資源名而非矛盾。上述只確定 client
    sender/UI，不推出 server 持有／裝備語義、交易成功或 count 上限；仍無可信
    catalog／price／payment／逐角色狀態，未新增 server 寫入 handler。新增 6892 sender、資源路徑與 reader bounds
    regression／audit checks；RE **21/21**（analyze 15、switchwalk 3、sidecars 3）、coverage audit、`py_compile`、M-19
    targeted smoke **1/1** 通過，全量 server smoke 33/33 為前輪結果。
25. **第二十五輪 D-15／M-17 靜態 receiver-vtable 對帳**：`sub_579380` 建立的 mapping value 是
    record；`record+0x28`（`v24[10]`）才是由 mode 0／16／128／64 分支建立的
    `CLogicCharacter`／PlayGround／Practice／VSLobby
    物件，`record+0x2C` 為 DGrpActor，`record+0x30` 為另一個 helper pointer。Game／PlayGround／Practice layer 都由
    `this+884`（`this[221]`）持有 manager，並以該 manager 的 `+48` getter 取各自的 character registry；`sub_97CEB0`
    以 mode 16 填 PlayGround entries，`sub_9883B0` 依 manager mode 填 Practice entries，`sub_A11CB0` 以 mode 0 填 Game
    entries。故 `sub_97C4D0`／`sub_98C220`／`sub_A19E20` 的 `record+40` dispatch 是對 character slot 65，而不是對 Game
    layer vptr：Base／PlayGround／Practice character slot 65=`0x4D6F50`、slot 64=`0x486B30`。`sub_A60BC0` 只有
    `sub_A5E4E0` 直接 caller；VSLobby 的 `sub_A65D30`／`sub_A6A040`／`sub_A6B700` 以 mode 64 建
    `CLogicCharacterVSLobby`，其 slot 65=`0xAB8F50`；`sub_A60C70` 是另一個 slot 66（`+0x108`）呼叫。Character event
    helpers `sub_967900`／`sub_96A950` 的 caller 分別為 PlayGround／Practice character update，
    也不會直接命中 Result
    target。相對地，`CLogicLayer_Game`／`CLogicLayer_GamePlayGround` slot 64/65 才是
    `sub_A2EB60`／`sub_A2EAD0`；GamePractice 對這兩格覆寫為 `sub_9A0C10`／`sub_99FAD0`。直接 xref 仍為 0；network
    dispatcher `sub_A28430` 對 `7071/7073/7075/8306` 明示走前述 helpers，`5002` 走 slot 66（`+0x108`），未顯示對 slot
    64/65 的
    dispatch。故目前只排除上述 receiver 候選與這些已知 packet branches，未找到有效 `CLogicLayer`
    dispatcher／上游 payload
    鏈，也不據此宣稱間接上游不存在。第二十六至二十七輪已沿此方向追查 `7052` 的 logic／UI dispatch、frame
    lifecycle 與 Result parser 讀取下界，但仍未證明
    getter runtime vptr 或取得官方 event 1/2/3
    payload；此鏈目前仍列為 D-15／M-17 未結案。**本輪當時 server logic，亦未重跑
    M-19 或全量測試。**
26. **第二十六輪 D-15／M-17 追查 7052 selector-8 下游並修正文檔**：`sub_A28430` 的 7052 case 呼 logic
    slot68（Game／GamePlayGround=`sub_A2E090`；GamePractice override=`sub_9A0800`），不是 slot80 no-op
    `sub_978B10`。Base Game path `A2E090` 送 getter index5/selector8；factory case5 建構 `CInterfaceLayer_Game`，但
    getter→factory/runtime vptr 未直接證。Game UI slot40 `sub_685F30` case8→`sub_69F1C0`，後者送 getter index13，依
    `mgr+4760==2` 選 selector2、否則 selector1；factory case13 建構 `CInterfaceLayer_Result`，仍未證明 index13 runtime
    vptr。若 index13 receiver 為 Result，slot40=`sub_7FE1C0`→`sub_7FF510`；首個 u16@0=0 且兩名單 count=0
    時最少讀60/126B，parser 不檢查 `a4`。Practice override 送 getter index52/selector8；factory case52 建構
    GamePractice，其 slot40=`sub_937D00` case8 也到 `sub_69F1C0`，但 index52 runtime vptr 同樣未證。`ResultPractice`
    case55 的 slot40=`sub_950710` 是空本文；不推定 getter13/52 的實際類別。Result selector3 從 `sub_6974D0` 送 getter
    index13；只有 receiver 為 Result 時才是 `sub_7F4C40` chat route。`sub_A2EAD0/A2EB60` 實為 logic→Game UI
    selectors1/2/3，不是 Result handlers；`7073/7075/8306` selectors69/70/53 亦屬 Game UI paths，非 Result EXP
    events。Server `on_7051` wire behavior 未變，仍回0B placeholder；官方 payload 欄位／builder、receiver runtime
    vptr、越界後行為皆未證。同步修正 `docs/05`、D-15/M-17、`docs/07`、`TCP_SEM`
    並重生 TCP/P2P 附錄；只更新文件及現況註解，未改 server wire behavior。

27. **第二十七輪 D-15 receiver/lifecycle 對帳與 7052 parser 最短讀取量重驗**：`CFrameTask::sub_595100` 將 context 存入
    `this+15`；`sub_5969A0` type1/2 push 對 layer vtable `+0xA4`（slot41）呼叫（僅 context 非空時，傳 context），type3/4
    remove/clear 呼 `+0xA8`（slot42），type5 replacement 對舊 layer 呼 slot42。靜態 slot41 targets：Game
    `0x6894B0`、GamePlayGround `0x931E50`、GamePractice `0x9387C0`、Result `0x7F1EB0`、ResultPractice `0x94F4E0`；slot42
    targets／繼承見 [05 章 §9](05-p2p-game-protocol.md)。`sub_69F1C0` 已把 getter index13 的值在
    selector2 且 `v6+1258==0` 時排入 type1 push，`sub_5969A0` 再對 layer 呼 slot41；Result `sub_7F1EB0` 非特例路徑及
    ResultPractice `sub_94F4E0` 本文進 base init／載入資源（Result 會依 mode／flag 載入 fullcourt、result 或 halftime
    UI；細節見
    [05 章 §9](05-p2p-game-protocol.md)），但這仍未連到 factory selector/runtime vptr。`sub_5A10A0` 與 `sub_B8F200`
    另條件式以 0 呼 slot41，故 slot41 只標為通用 lifecycle callback。factory cases 5/13/52/55/60 的靜態類別表仍非 getter
    mapping
    證據；runtime vptr 未證。重讀 `sub_7FF510`：selector1/2 分支不檢查 `a4`；first
    `u16@0=0`、兩個列表 count 均 0 時 selector1
    的讀取下界為 `2+4+4+50=60B`，selector2 另有兩個 33B team-name blocks，共 126B。
    Server `on_7051` 仍回 0B
    placeholder，官方
    7052 layout/builder、runtime receiver 與實際 Windows 越界行為未證；未改 wire behavior。同步更新
    `docs/05`、`docs/07`、D-15/M-17、README、`server/README`、`on_7051` 註解、`TCP_SEM` 並重生附錄。驗證：server smoke
    **33/33**、RE regression **21/21**、`py_compile`、`audit_coverage.py` 與 11 個相關檔 whitespace
    scan 均通過；未改 wire behavior。

28. **第二十八輪 sidecar regression 可重現性與盤點文件同步**：將 `test_text_sidecars` 改為直接從 `text_data.pak`
    讀取原始表，並在 temporary directory 產生 UTF-8
    sidecar；以明確的九表 inventory、嚴格 CP950/CP932 解碼、raw-byte 保留與 round-trip 檢查驗證，測試不再依賴被
    `.gitignore` 排除的 `tools/re/extracted/`。同步更新 `tools/re/README.md` 的抽取ME.md`
    的現況與測試範圍，並將本章總覽與歷輪待辦移至第二十七輪之後。驗證：sidecar tests 3/3；合併
    `server.test_smoke`＋三組 RE tests 54/54；`py_compile`
    與 `audit_coverage.py` 通過。本輪只改善測試可重現性與文件一致性，沒有更動伺服器 runtime 或任何協定／政策假設。

29. **第二十九輪 D-12 MyItemShop item-lock／本地報價對齊與全量驗證**：以靜態 `6066 d12` UI branch、command 28 sender 與
    `6213/6214` reader 路徑為依據，`OwnedItem.locked` 已納入 schema-v2 owned-item
    JSON（舊五欄 rows 預設 unlocked）；`on_6213` 驗證持有道具的
    `{uid,item_code}`、one-way lock 並回 `6214{0}`，重複有效請求亦成功；成功後 `6065` 在 MyItemShop／Room quick-bag
    stage
    都可刷新，`6066 d12` 回傳 lock bit，`6069 op=4` 阻擋 locked row 出售。`d8` 改用與本地退款相同的
    `ShopItem.sell_bp`，不推論官服公式。同步更新審計、README 與 `TCP_SEM`，並重新產生 TCP/P2P 附錄。驗證：完整 server
    smoke **33/33**＋RE tests **21/21**，合併 suite
    **54/54**（68.695s）；`python3 -m py_compile server/*.py tools/re/*.py`、`audit_coverage.py`（110 靜態／111
    `on_*`、304 缺項、Table A 61/243、鄰近統計 258/46）、`git diff --check`、12 個未追蹤目標檔的
    `git diff --no-index --check /dev/null` 與 whitespace scan 均通過。Windows/Wine UI 與官方 lock／退款 policy 仍待
    M-15。

30. **第三十輪 M-11 PID 6069 sender 長度回歸與語義邊界**：`analyze_tcp.py` 的 local-array EBP 索引改按元素寬度換算 byte
    offset；ItemShop `sub_6CC280` 的 C2S `6069` 為
    `17+4*i`（i 是最多 12 個 DWORD、遇負 sentinel 停止的有效項數），PopupPresent `sub_7BAC50`／`sub_B07BA0` 則各自為
    `55+4*count+text_len`，不與自購格式混用。新增兩個分析器 regression，重生 `tcp_layouts.json` 與
    TCP/P2P 附錄；`TCP_SEM`／本章補充分清 `6073` 7 筆固定 4B `{0}` UI sends、`6093→6094→6079{3}→6080` client
    route、自購與
    PopupPresent `6069`。`server/fs_server.py`／`server/protocol.py` 僅補說明性 docstring，未改交易邏輯；gift-specific
    成功規則／`6070` 回覆仍未由證據證實，不推定實作。驗證：server smoke **33/33**＋RE tests **23/23**，合併
    **56/56**；`py_compile`、`audit_coverage.py` 與 whitespace scan 通過。

31. **第三十七輪 F-28 SQLite runtime I/O 補漏與回歸**：追查 `authenticate_login` 後確認 async
    snapshot-save 雖已接入大部分寫入，仍漏了新帳號
    `reserve_uid`／`save_now`、starter／M-16／商城的 `char_id/item_uid` 同步預約，以及 handler 內同步
    `refresh_acl`／`char_name_taken` 等候共享 `AccountStore.RLock` 的路徑。新增 async account creation、ID
    allocators、starter builder、ACL／撞名查詢，並將 GM check／Lobby entry 與結算取消保底改用 async；sync helpers 限
    setup/tests／啟動載入／關機 flush。回歸以外部 SQLite `BEGIN IMMEDIATE` 鎖配合 event-loop
    timer 驗證新帳號註冊可在鎖解除後繼續，並以延遲 ACL reader 驗證 timer 不被阻塞。完整驗證：smoke **34/34**、RE
    **24/24**、合併
    **58/58**、`py_compile`、`audit_coverage.py`（10,245 production lines／4,509 test lines／34 smoke cases）與 48
    檔程式碼／文件／JSON whitespace scan 均通過；未更改協定 wire format 或 PID 覆蓋數。

第四十七輪完成 F/M/D/H 文件、handlers、smoke tests 與 RE source／生成附錄交叉核對時，確認 C2S `3407`
有兩個 source-observed sender：startup `sub_727FB0` 送 `Login+452`（該路徑觀察值為 0）；收到 `3408` 後 `sub_72BBB0`
才將本地 MD5 比對通過數放入同一個 4B
欄位。故不能把所有 `3407` 都稱為最終 pass report。Server 沒有可信 manifest，已認證的 `on_3407` 只記錄 client-supplied
value，未實作 `3408` response 或獨立驗證；未認證 `3407` 不在 `PRE_AUTH_PIDS`，startup
send 的 account-binding 時序仍待 runtime capture。原日誌曾輸出可能被誤解為 server 驗證成功的
`MD5 check passed`；現改為 INFO 記錄 server-side verification 未實作；smoke
regression 確認已認證路徑無回包且 log 不宣稱 pass，並鎖住未認證 `3407` 的既有 gate，直到 M-15
capture 證明 startup 時序前不放寬。同步修正 M-13、06／09
章、`TCP_SEM` 與 TCP Appendices A/B，M-13 維持 🔶、不改 wire behavior。驗證：smoke **34/34**、RE regression
**62/62**、合併
**96/96**、`py_compile`、TCP codec、`audit_coverage.py` 與 whitespace audit 通過；完整生成鏈重跑後 10 個產物 hash 穩定。

第四十八輪跨章複核發現 `docs/04` 將 `3407/3408` 概稱「版本 MD5 檢查」不足以區分兩個 C2S `3407`
sender 與 server 的 log-only 行為；另
`docs/06` 原稱「不需要雜湊檢查就不主動發送 `3408` 即可（已驗證）」超出了 client-side static reader 證據。`sub_72BBB0`
可證收到 `cnt==0` manifest 會開啟 `ui_login`、`cnt>0` 才比對檔案並回報本地 count，但不送 `3408`
時的 login/UI 結果未證。已修正 `docs/04`、`docs/06`，在
`docs/09` M-13/M-15 加入省略回覆 vs `cnt==0` manifest 的 capture 條件；新增 `check_3407_3408_doc_boundary` 與 mutation
regression，防止舊概括／確定性措辭回歸。未改 server handler、pre-auth gate、wire behavior 或 generated
layout；F/M/D/H 數字與 29 個非
✅ issue 不變。最終驗證：server smoke **34/34**、RE **63/63**、合併 **97/97**、`py_compile`、TCP codec
self-test、coverage／whitespace audit 通過；完整生成鏈 **10/10** 產物 hash 穩定，本地 Markdown link target scan **76**
個引用／15
個文件皆存在。
第五十一輪對 M-16 原列九 PID 逐一對照 C2S payload、sender caller 與候選 S2C reader：`6426/6428/6501` 屬
ClubManage／PopupClub，`6486` 屬 UserListClub／ClubLobby／MySpecialTeam／UserList，`7105` 屬
UserList／GroupBattleList 搜尋路徑，故移至 M-10/M-12 周邊；只有 `8053`（CreateChar_Special1）及
`8502/8506/8508`（CreateChar_PCBang）保留 M-16。新增 Table A 56/246
exact-set、source-owner、payload-length、candidate-reader 靜態 audit 與 mutation regression；明確標示 S2C 鄰接不證
request/reply，未新增 server handler。四個創角 sender 的 server builder、錯誤／成功 semantics 與 stock-client runtime
flow 仍待
capture，M-16/M-15 不結案。最終驗證：server smoke **34/34**、RE regression **65/65**、合併 **99/99**、`py_compile`、TCP
codec self-test、`audit_coverage.py`、51 個 authored-file whitespace audit 全通過；本地 Markdown link-target／anchor
scan 的 15 個 `.md` 檔共 77 個目標全通過。未新增 server handler、未改 wire behavior。

第五十二輪再由 08 章 F/M/D/H 原始 issue rows、09 章非 ✅ register、Table A/B、TCP/P2P inventories、source-reviewed
symbolic records 與 README 摘要交叉複核：F/M/D/H 分別 41/19/19/30 列，唯一非 ✅ issue 共 29 個（F 1、M 14、D 7、H
7）；C2S 差集仍為 302、Table A
主流程／周邊 56/246、鄰近 S2C 機械統計 258/44、Table B 34 個降級／no-op handler，129/129 symbolic C2S
records 仍有 source-review coverage。發現 docs/09 §3 保留舊 61/241 split，與目前 Table A 56/246 衝突；已更正並在
`check_open_issue_register` 加入摘要與 Table A 引用檢查及 stale-split mutation regression。完整 index→inventory→TCP/P2P
report→Appendix 生成鏈 10/10 SHA-256
重跑穩定；server smoke 34/34、RE 65/65、合併 99/99，`py_compile`、TCP codec self-test、`audit_coverage.py`、51 個
authored-file whitespace audit、15 個 Markdown 檔 77 個本地 link/anchor targets、`git diff --check` 全通過。工作樹沒有
Wine/Wine64/Xvfb，也沒有 pcap/pcapng/cap/ETL trace；M-15 基準執行檔 `FreeStyleU_DEVM.exe` SHA-256 為
`c3c13963c663e24457997b9e83cb1d7ccc79eb4d300f93193cd9a08341813914`。其餘 29 個 issue 仍需 stock-client runtime 證據
或 client/protocol 改動等佐證；本輪不以推測結案、不新增 server handler、不改 wire
behavior。

第五十三輪另以 source scan 與 AST 再檢查 `server/`、`tools/re/` 的 TODO/FIXME/XXX/NotImplemented 標記及空 `for/while`
loop：未發現作為未完成標記的 TODO/FIXME/XXX/NotImplementedError（字面命中僅為文件待辦說明／稽核 boundary）；發現並移除
`analyze_tcp.py` 中從未被讀取的
`CALLERS_BY_IDX` 空迴圈，以及 `str2pid.py` 對 C2S inventory 的無效 `for ...: pass`。保留 `XREFS` module export，因
`build_tcp_report.py` 直接使用 caller graph；`str2pid.py` 的實際 TCP S2C handler map／P2P slot map 不變。完整
index→inventory→TCP/P2P report→Appendix 生成鏈重跑，10/10 SHA-256 與清理前一致；`str2pid.py` CLI smoke
query 正常，完整 99 tests、編譯、codec、coverage 與文件掃描結果依本輪最終驗證記錄。其餘 literal `pass`
均在已核對的取消／I/O／資料解碼錯誤處理或型別保守分支，沒有空函式或空迴圈；cparse 對不明
pointer-minus-constant expression 仍回傳 unknown，不猜測元素大小；另掃描
`inventory.json`、`tcp_layouts.json`、`p2p_layouts.json`，目前生成產物 0 筆符合此未決形式。再以 memory-only PGFN/BML
scan 檢視
`ui_tournament.pak`，確認它提供的是 client tournament UI layouts/textures，沒有可用來推定 server builder／official
data／reply pairing 的證據。29 個外部證據 blockers 維持原狀，不新增 handler、不改 wire behavior。

第五十四輪以 `fs_server.py` AST、`tcp_layouts.json` C2S sender、Appendix A/B 與 Table B 交叉核對：9 個靜態 log-only
handlers
中，原表只列 7 個，漏了 `on_8740`（ChannelList 前 0B ping）與 `on_6197`（條件式 4B `{i32 0}`、約 60 秒 keepalive）；再掃
response-only／fallback branches，補上 `on_20000`→`20001{0B}` heartbeat ACK、`on_6121` 固定 `6122{1}` ACK、`on_8213`
tutorial-clear `8214{0}`、`on_7051` 未驗證 `7052` 0B placeholder，以及 `on_6105 kind=5` legacy empty-list
fallback（`kind=1..3`
正常服務）。各列均區分 server 實際行為、client 靜態 sender/reader 與未知 runtime／官方 contract；尤其不將 `7052`
placeholder 稱為有效回覆。Table B 現為 41 個唯一 PID／34 列；`audit_coverage.py` AST guard 要求所有 9 個靜態 log-only
methods（含純
read-only `if` logger）都在表內，並精確鎖定 log-only inventory、五個 response/fallback entries 與 row
evidence，附有 mutation
regression。同步修正計數語義：41 個列入有限行為／降級分類、餘 71 個只表示未列入該分類，
不推定「有／無狀態變更」或完整度；`6046`、`6200/7012`
仍具有限 stateful behavior。`docs/09` 日期為 2026-12-05；F/M/D/H 非 ✅ 仍 29 項。沒有新增 handler、改 wire
behavior 或生成
layout／Appendix。最終驗證：server smoke 34/34、RE 67/67、合併 101/101、`compileall`、TCP codec
self-test、coverage／51-file whitespace audit、77-target Markdown link/anchor scan
    與 `git diff --check` 通過。

**目前未結案項目與下一步（截至 2026-12-05；逐項 blocker／封存條件另見 [09 章](09-open-items-and-evidence.md)）**：

- **實機驗證優先（M-15，涵蓋 D-08/09/12..15/17，另驗 D-16 實際 Game UI）**：以真實 Windows 客戶端連 `fs_server.py -v`
  走查：① `--no-auto-create-char` 新帳號空槽 → Win8/9 創角 → 第 2/3 槽與 `6393` 輪播 → `8498`＋`8038→8039`
  刪角（D-14）；② ItemShop／MyItemShop／SkillShop／MySkillShop 分頁、購買彈窗 `6079→6080`、官方 `6069`
  下單、同槽換裝 32B `6070` 鏈、`d8`
  出售確認金額、`d12` item-lock UI、`d13`／`b188`（D-12）；③ 密碼房 `6053→6054`＋`RoomJoin` 本地 `strcmp`、`room_no>=10`
  游標翻頁；④ 整場 Host 權威球賽（直連與 relay）→ `--request-stat-report` 下 `7071→7072` → Result EXP 條／`PopupLevelup`
  演出（D-15/17）與回房 `8107`、Game `5002` chat_type（D-16）；同次擷取 `6501`，確認 `A4B600`
  是否 runtime 可達及線上 sender
  實際尾欄位／長度，不能先假設 22B 為唯一格式或 25B sender 為死碼。
- **M-17／M-11／F-19 殘餘收口**：R26 已定位 S2C `7052` 經 logic slot68 `sub_A2E090`→getter
  index5/selector8→`sub_69F1C0`→getter index13 selector1/2 的靜態間接 dispatch。factory case13 建構
  `CInterfaceLayer_Result`，但 getter→factory/runtime vptr 對應尚未證明；若 receiver 是該 Result class，slot40 進
  `sub_7FE1C0`→`sub_7FF510`，而 parser 不檢查 `a4`。Server 仍回 0B，官方變長 payload 尚未還原。Result selector3
  dispatch 由
  Game UI `sub_6974D0` 送 getter index13 selector3；只有 receiver 是 Result 時才轉 `sub_7F4C40`，不屬 EXP
  path。第二十五輪排除 mapping record `+0x28` character slot65 直接呼叫 `A2EAD0` 的結論仍成立；R26 更正 `A2EAD0/A2EB60`
  是 Game UI selector1/2/3，而非 Result 上游。Windows Result EXP／`PopupLevelup` 實機驗證仍待 M-15（D-15）；Room GM
  `40001 op=4/5` 本地 mgr 即時刷新已由第十七輪補 `6077{0,sp,bp}`、走 `sub_5ECE70` common pre-dispatch 結案（Room
  op=1 仍用
  `6017 op=1` 刷新名單；`40000` Room 回執仍不可見）；送禮 server
  transaction/reply 尚未實作（M-11 選配）；第三十一輪已在 client `sub_6D7CB0` 補證 S2C `6070 op=3` 的 gift-result UI
  decoding，但未證該 reader 與 PopupPresent `6069` sender
  的直接回覆關係，也不推出 server 成功條件。`6093→6094→6079{3}→6080` 仍只證 query／PopupPresent UI route；`6073`
  是固定 4B `{0}`
  的另一組 item/original-view UI request；期限／數量／選配型商品語義亦未實作。
- **M-19 其餘房間／大廳子系統**：RE 已將原本誤列為擴充槽購買的 `6880..6893`／`6897`
  證實為 ActionSlot 動作商品與裝配流程（第 5 個 SkillShop tab；`ActionSlot.txt` 列舞蹈／示威），`6895→6896`
  則是獨立的 roster 玩家資料流。第二十四輪已將 `6887` type 分流與
  `button_skill_equip→6892 a4=1`、`6889/6891` 兩個 UI list 與 `button_skill_remove→6892 a4=0` 對上；這只描述 client
  sender path，不提供 server-side 持有／裝備真實資料。ActionSlot 目錄／價格／付款資料仍缺，`6882/6884/6892`
  不假造成功回覆；真正提高
  `6116.extra_slots`
  的付費商品／封包仍未定位。另有自動配隊／匹配／合作及特殊角色裝備流程；R14 已接一般快捷裝卸、觀戰與新版
  `3001→3002`／`3007→3008`，D-19 server-side regression closed。
- **M-16／M-18 其餘分支**：M-16 原列 9 PID 已於第五十一輪重核，僅 `8053/8502/8506/8508` 屬 Special1／PCBang
  創角；`6426/6428/6486/6501/7105` 依 ClubManage／UserList／GroupBattleList source owner 改列 M-10/M-12；M-18
  的角色改名 `8102/8104`、IDCheck／PopupRename `10010`
  雙 wire 長度 sender、社團團長刪角保護（`CHAR_019`）、VIP／休眠及 Channel event/supply
  sender 仍待服務端證據。第三十四輪已追出 `5201` Channel-init、`8305` notify-play-count、`8314` selector-40、`8317`
  selector-45 special-avatar confirm、`8353` newmode、`8504` PCBang-button 路徑；`8040` 目前無
  direct xref caller。這些是 client sender/UI 證據，不證明回覆關係、server status 或獎勵／消耗規則，因此 10
  PID 清單不變、未新增
  handler。第三十五輪另閉合 S2C `10011` IDCheck→PopupRename 的 client reader/callback
  path；第三十六輪確認 status=1 下 mode 2 的球團改名 UI 字串／欄位與 status=0 selectors（type
  1/5 效果仍未知，目標 BML 不在提供的 pak）；server status/reply semantics
  仍未證，`10010` 維持兩種 wire 長度及 M-18 分類。球團改名 `10012/10014` 已歸 M-10；喇叭 `10021` 已歸 Global 廣播。
- **P2/P3 維護性與周邊**：**F-20／M-08／H-09 殘餘**為 Lobby 房卡詳情 query：`8080→8081` 顯示
  `T_TOUR_REMAIN_TIME`、`8082→8083` 顯示 `T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`，但 server-side
  賽事／活動資料來源未實作；保留相容 echo，不再稱為 `room_filter` 或 room-list
  sort（D-07）。**H-02/H-20、H-11/H-12/H-23 均由 R14
  關閉**；**H-19/H-21 已由第二十一輪統一 RTT fallback／P2P bandwidth constants 並文件化政策界線**；**H-27**
  地圖池語義；**H-29** 已補
  base routine 獨立清單及可證明的 loop-length 分析，129 筆 symbolic C2S lengths 均已完成 source
  review（54 筆 conditional＋75
  筆 non-conditional，0 筆待覆核；layout 仍保留 symbolic formula）；剩餘具體 layer 呼叫／vtable
  override 與未化約的動態 writer
  仍未全閉合；以及 M-10（好友／社團／師徒）、M-12（自由球場 `16`／練習 `128`／VSLobby／觀戰 `8061`／錄影、可選 RakNet
  `net_type=0` STUN）、M-13（排行／信箱／任務／HackShield 主動連動）。

第五十五輪再將 Table B 的五個固定回覆／fallback 列與現有 loopback smoke tests 逐 PID 對帳：`6105` 同時核對 `kind=5`
空清單與 `kind=2` catalog 路徑，`6121` 固定 `6122{1}` 並與後續 `6081/6082` 實際切換分開，`7051→7052` 僅鎖定本地 0B
placeholder，`8213→8214{i32 0}`，`20000→20001{0B}`。`audit_coverage.py`
現以 AST 讀取 smoke 測試函式並要求五項 PID 都有對應
request/response 斷言；mutation regression 證明移除 `7052` 空 payload
assertion 會使檢查失敗。再次重算後 F/M/D/H 仍有 29 個非 ✅ issue，C2S 414 IDs／954
sends／112 靜態 handlers／302 無 handler、Table A 56/246、Table B 41 IDs／34 rows、129/129 symbolic records
source-reviewed 均維持原值；另重掃 production Python AST，未見空函式、空迴圈或 `NotImplementedError` stub。其餘
`pass`
均留在已核對的 I/O／取消／資料解碼錯誤處理或刻意保留 unknown 的 parser 分支；無足夠 client/runtime、
官方資料或身份協定證據可安全新增功能，故不把 29 個
blocker 假裝結案，亦不改 server wire behavior。最終驗證：完整 smoke＋RE suite **101/101**、`compileall`、TCP codec
self-test、`audit_coverage.py` 通過；audit 掃描 51 個 authored `.py/.md/.json` 無尾端空白，Markdown link/anchor scan
**78
個本地目標／15 個文件**通過，`.gitignore` 亦無尾端空白。

第五十六輪追查前輪商品 BML 盤點中的三個 XML parse errors：兩筆是把 CP950 資料 bytes 直接交給 ElementTree 所致，另
`item50.pak:i2216173.bml`
確有 `<objet>`／`</object>` 不匹配、且無 `itemshop.txt` 名稱列。`catalog._decode_bml()` 現依 client
encoding 先 XOR 再 CP950 decode，`load_catalog()` 對 malformed/unsupported metadata 保持 fail-closed；在既有
`test_r13_itemshop_and_myitemshop`
加入全量商品資產回歸：掃描並解析全部 212 個商品 archive／9,479 個 BML，鎖定唯一已知 malformed、CP950 非
ASCII 路徑與其 UTF-8 誤解析失敗；同時精確檢查三份 shop table headers。結果為 9,478
well-formed、1 個真實格式錯誤；catalog 維持 2,133 items／232 skills。PAK headers 為 `itemshop.txt`:
`ItemCode/PakNum/ItemName/Comment`、`skillshop.txt`: `SkillNo/Kind/Name/Comment/Description`、`trainingshop.txt`:
`TrainingNo/Name/Comment`，均無價格／需求等級欄位；H-30
的私服定價公式因此維持原樣，官服值仍為 blocker。未改 PAK 原始 bytes、wire behavior 或 29 個非 ✅
issue 集合。最終驗證：完整 smoke＋RE suite **101/101**、`compileall`、TCP codec self-test、`audit_coverage.py`
均通過；51 個 authored `.py/.md/.json` whitespace scan 通過，15 個 Markdown 檔的 61 個本地連結／1 個 fragment
anchor 共 62 項檢查通過，`git diff --check` 無輸出。

第五十七輪再檢查認證／握手日誌與 secret-handling callsites，發現 `on_1003`／`on_1023` 的 INFO log 曾輸出 bearer
`session_token`，握手成功
log 曾輸出可解密同一 TCP session 的 `skey/ckey`。已移除兩處秘密值，只保留 `session_token_present`
布林診斷；ticket、密碼、salt/hash 與
session keys 不得進入 log。既有 `test_p1a_preauth_gates_handshake_and_limits` 加入 loopback log-capture
assertions，確認明確探測 token、握手 key 值與未知 PID payload 不出現在 logs；`audit_coverage.py` 全掃 server
modules 的 AST guard＋四個 mutation cases 鎖定 bearer token、cipher key、raw payload
dump 與 F-17 文件證據。這是 F-17 的安全邊界補強，未新增
issue／handler、改 wire behavior 或改動密碼／token 協定；未結案集合仍為 29 項。此輪完整 smoke＋RE suite
**102/102**、`compileall`、TCP codec self-test、coverage
audit 通過；15 份 Markdown 的 80 個本地 link/anchor 全部解析，53 個 authored text files（含兩份
`.gitignore`）無尾端空白，`git diff --check` clean。

第五十八輪完成全專案高風險日誌複核，將 Lobby／Room／Game chat、online/offline whisper、`/announce`、GM `/ban`
reason、房間／隊伍名稱由本文改為只記
metadata/字數。既有 loopback flow 加入 log-capture assertions，確認 wire/body delivery 不變且 sentinel 本文不進 INFO
logs；`audit_coverage.py` 加入 AST guard＋mutation
cases，並在 08/09 章記錄 metadata-only 的預設及仍保留的帳號／角色／連線標籤
metadata。遞迴掃描 `server/`、`tools/re/` 25 個 production Python files 的 TODO/FIXME/XXX/NotImplemented 與 AST
空函式／空迴圈，無未完成標記、空函式或空迴圈；其他 `pass` 為例外／取消處理、parser unknown
fallback 或字面 prose。完整驗證：smoke 34/34、RE 69/69、合併
**103/103**、`compileall`、TCP codec、coverage audit；完整生成鏈 10/10 SHA-256 穩定；Markdown 15 檔 80 個 local
links/anchors、53 個 authored text files whitespace scan 均通過。未新增 server handler 或改 wire/protocol
behavior；F/M/D/H 非 ✅ issue 仍 29，M-15／官方資料／身份／runtime blockers 依 09 章保持未結案。

第五十九輪再查管理工具與本機 credential persistence：`server.storage passwd` 移除 `--password`，預設 `getpass`
隱藏輸入並二次確認；自動化僅接受
non-TTY `--password-stdin` 一行，不把秘密放入 CLI argv。`AccountStore.open()`
於 POSIX 將 SQLite 主 DB 及現有／建立中的 WAL、SHM
檔案限制為 owner-only `0600`，並拒絕非 regular sidecar；runtime smoke 從 `0644` 起始權限驗證 DB/WAL/SHM 收斂至
`0600`。另強化安全日誌 AST taint checks，追蹤 bearer credential、整個 request object、raw
packet 與 user-content 的直接別名／簡單轉換，新增 alias leak mutation cases；有效 `req.account_input`
與 metadata-only 長度記錄保持允許。管理密碼和本機 DB 的風險面已縮小，但 Windows ACL、備份副本、shell
pipe 上游及一般帳號／角色／IP
metadata 仍由部署者控制；不宣稱匿名化或端點全面安全。F/M/D/H 原 issue 集合不變（29 個非 ✅），沒有新增 packet
handler 或改 wire behavior。最終驗證：smoke＋RE **103/103**（34+69）、`compileall`、TCP codec、`audit_coverage.py`
通過；完整生成鏈 10/10 SHA-256
穩定；Markdown 80 個本地 link/anchor 與 53-file whitespace scan 通過，詳見 09 章。

第六十輪再沿 CLI／C-string credential paths cross-check：發現 `storage ban --reason`
仍會把可含個資的自訂停權理由放進 argv／shell history；已移除該參數，省略時改用 `protocol.DEFAULT_BAN_REASON`
單一共用訊息，自訂理由改由非 TTY `--reason-stdin` 讀一行，拒絕空值與 NUL。另一項
`password_bytes()` 原先允許嵌入 NUL，與客戶端 NUL 結尾 `char[33]`
不一致，可能令 CLI 設定出的密碼與登入解析結果不同；現於 hash／verify 共用入口拒絕
NUL，並加 KDF regression。CLI parser／stdin／資料落盤、NUL guard 與共享預設訊息都有回歸；F/M/D/H 29 個非 ✅
issue 不變，未新增 handler、未改
wire 格式。最終驗證：7 個正式 server modules 共 10,365 行；完整 smoke＋RE suite 103/103（34＋69）、`compileall`、TCP
codec、`audit_coverage.py` 通過；完整生成鏈 10/10 SHA-256 穩定，15 個 Markdown 的 80 個本地 link/anchor 與 52-file
authored whitespace scan 通過。F/M/D/H 的 29 個非 ✅
issue 及需真實 client／官方資料／runtime 證據的邊界不變；未新增 handler、未改 wire behavior。

第六十一輪再次從密碼欄位到管理端落盤交叉核對 H-10/H-23：先前只把 PBKDF2
iterations 設定下限，沒有工作量上界；verify 亦用資料列內任意 digest length 當
`dklen`，並只檢查 salt 非空，與新 hash 的 16B salt／32B SHA-256 hash 格式不完全一致。現新增唯一
`MAX_PBKDF2_ITERS=1,000,000`（預設仍
120,000、下限 1,000），集中 16B salt／32B digest 常數；hash/config/verify 共用 bounded iteration policy，verify 對
bool／非整數、低於下限／超上限及錯誤 salt/hash 長度 fail-closed。ServerConfig 正規化同一個可變 config 物件（保留 start()
寫回 ephemeral
port
的既有行為）；server CLI 先驗上限，storage passwd
CLI 更在開啟／建立 DB 前拒絕超上限，避免失敗指令留下 DB／ID 副作用。另發現 `password_bytes` 用
`errors="replace"`，管理端無法編碼的 Unicode 密碼會被折疊為 `?`；現改為 strict CP950
encode、保留 32B／NUL 邊界並拒絕非文字。這只拒絕
malformed／管理端不支援的 credential，不改合法 client wire 密碼格式。PBKDF2-HMAC-SHA256 單次 probe 在本 sandbox 約為
120k=36ms、1m=298ms；這是單機量測，不是部署效能保證，也不等同登入速率／連線數限制，公網仍需邊界防護。新增 smoke 與
AST/mutation
regressions，H-10/H-23
文件明列政策範圍；完整回歸 **106/106**（server smoke 34＋RE 72）通過。F/M/D/H 非 ✅ issue 仍 29；Windows/Wine
capture、官服資料、身份／reply semantics 等 blocker 未受此改動影響。本輪最終驗證：完整生成鏈 10/10
SHA-256 穩定、`audit_coverage.py` 通過（F/M/D/H 41/19/19/30 rows；29
個非 ✅ issue 與 09 章對帳）、`compileall`／TCP codec 通過；15 份 Markdown 的 46 個本地 path/anchor 與 52 個 authored
text files（含 `.gitignore`）whitespace scan 全通過。這些本機／靜態結果仍不證明 M-15、官方資料或 runtime
semantics；不宣稱全專案沒有未知或疑慮。

第六十二輪延伸 H-23 存量相容性：前輪確認本檢出沒有 account DB，無法實報 `pw_iters` histogram；新增
`server.storage audit-passwords`
只讀預檢，使用 SQLite `mode=ro`＋`query_only`，以 strict path resolve 與 regular-file check 拒絕
missing／directory／device／pipe，不建立主 DB、不跑 AccountStore migration；若讀取 WAL 而 `-shm`
index 不存在，SQLite 可能建立輔助
`-shm` sidecar，但主 DB／WAL／帳號資料不變，只輸出 aggregate iteration distribution、salt/hash
canonical-size 計數與不相容 row
數，絕不輸出帳號名或 credential bytes。Exit 1 表示至少一筆存量 hash 不符合 `1,000..1,000,000` iterations／16B salt／32B
digest，需管理者重設；exit 2 表示 DB/schema error。Regression 刻意保留尚未 checkpoint 的 WAL 測試 read-only
snapshot，並驗證所有 hash rows 的正確分類、output privacy、既存 DB file bytes unchanged、missing
path 不建立及無不相容資料 exit 0。`audit_coverage.py` 加入
mode=ro/query_only/aggregate-only source guard 與 RW／query_only-off mutation cases；`docs/06`／server
README／工具說明補入安全命令與 exit
policy。此工具只讓部署者自行檢查自己的 DB，不能替代本環境缺失的實際資料，也不推論 unknown account
formats；它僅稽核型別／長度／iteration metadata，不驗證 digest 內容、密碼正確性或雜湊前密碼的 CP950 來源。完整 suite
**107/107**（35 smoke＋72 RE）、`compileall`、TCP codec、`audit_coverage.py` 均通過；完整 RE 生成鏈 10/10
SHA-256 穩定，15 份 Markdown 的 80 個本地
link/fragment references 與 52 個 authored text files whitespace scan 通過。不改 wire behavior、不新增 packet
handler，29 個非 ✅ external/runtime issues 維持。

第六十三輪再交叉核對 H-27 的 `6040` map cycle：保留 `DEFAULT_ROOM_MAPS=(1..8,10..17)` 舊預設順序，以
`ServerConfig.room_maps`／`--room-maps ID[,ID...]`
提供本服覆寫。共用驗證拒絕空清單、重複、非整數（含 bool）及超出 preview signed-i16 `0..0x7FFF` 範圍的 ID，並在 CLI
parse 與 server 建構時 fail-fast；`on_6040` 只讀驗證後的設定。Loopback smoke
遍歷整個預設循環並驗證自訂循環正反向，以及初始 map 不在循環時向右首項／向左末項的 fallback；coverage
audit 加入 runtime／CLI／docs/07／08／09／README 交叉
guard，mutation regression 確認不能把私服政策升格為官服 pool 證據。第六十三輪當時 `ServerConfig`
為 57/57 欄接線；H-27 仍 🔶。F/M/D/H 盤點仍為
41/19/19/30 rows、29 個非 ✅ issue；Table A 56/246、Table B 41 個 PID／34 rows 不變。完整回歸 109/109（35 smoke＋74
RE）、`py_compile`、TCP codec self-test、coverage audit、80 個 Markdown 本地 link/fragment
references（15 個文件）及 51 個
authored `.py/.md/.json` whitespace scan 通過。未新增 handler 或改 wire behavior，未宣稱私服 default
cycle 是官服完整／合法 map pool。

第六十四輪 H-27 edge-case audit 找到原本 fallback 用 `idx=-step` 令循環外的起始 `map_id`
在左右兩個方向都跳到首項，與已明列的「右首項／左末項」相反。改為方向明確的起始索引：不在循環時向右從首項前一格開始，
向左從首項開始，因此第一次操作分別選首／末項；正常循環內前後步進、既有預設與 wire
payload 均不變。擴充既有雙 client loopback smoke，覆蓋循環外起始值向右、向左及再進入循環後的步進；coverage
audit 加入 fallback source assertion，mutation
tests 確認退回舊公式或把文件改成錯方向會 fail。同步補充 07／08／09 章及 server README，H-27 仍 🔶，29 個非 ✅
issue 不變，未新增
handler／改 wire behavior。完整 unittest **109/109**（35 smoke＋74 RE）通過；coverage audit、`py_compile`、TCP
codec、Markdown 80 個本地 link／anchor references 及 51 個 authored `.py/.md/.json` whitespace scan 通過；再跑完整
index／inventory／TCP／P2P／Appendix 生成鏈時，10 個生成產物 hash 全數穩定。此修正只界定私服 fallback 行為，
不證明預設或自訂清單是官服 map
pool，也不提供
stock-client runtime evidence。

第六十五輪完成 H-03 starter template 與 M-16 height-input
normalization 的設定化、回歸及文件／coverage 對帳。`protocol.py` 統一 type `1..5`、position `0..2`、height `160..200 cm`
與本地模板預設 `1/0/180`；`ServerConfig`／`main()`／三個 `--default-char-*`
flags 共 60/60 接線並 fail-fast 驗證。這些預設仍只是私服相容政策，不是官服預設或 stock-client 驗證值。同步／非同步
starter
helpers 僅在新帳號或
auto-create 開啟時載入持久化空角色帳號套用模板；`--no-auto-create-char` 兩條路徑都保留空角色，M-16 explicit
Win8/Win9 仍直接採用 client 提交的
type／position／height，不混用 starter defaults。M-16 身高 helper 對 `120..220` cm 作本地輸入容忍，再夾至
`160..200`；bool／非整數／窗外值回退 `180`，此相容規則同樣未由官方資料或 stock client 證實。Smoke
regression 包含 wire-builder defaults、非法型別、設定／CLI bounds、sync／async 新建與 persisted-empty
reload／opt-out、明確 client fields、height boundaries
與空帳號持久化；新增 H-03 AST/documentation audit 及 mutation
tests，鎖住程式接線、明確建角分流和「private/unverified」文件措辭。完整 suite **111/111**（server smoke 35＋RE
76）、`compileall`、TCP codec、coverage audit、生成鏈 10/10 hashes、Markdown local links/anchors 與 authored whitespace
scans 通過。未新增 handler／封包欄位；M-16 height 值的改寫限於明列的未驗證 normalization
policy，H-03 仍 🔶，stock-client 導向／Special1／PCBang／高度規則等外部證據 blocker 維持。

第六十六輪把以往一次性 unfinished-code sweep 固化為 `audit_coverage.py`：以 Python tokenizer 掃描 `server/` 與
`tools/re/` 全部
30 個 `.py`（含測試）中的 TODO/FIXME/XXX comment，並以 AST 偵測空／ellipsis／pass-only function、pass-only
loop、`NotImplementedError`；主 audit 現會 fail closed，mutation regression 覆蓋
marker、空函式、空迴圈、`NotImplementedError` 與 ellipsis 五種 placeholder。當前 30 檔掃描為 0
issue；此檢查只涵蓋常見 stub
樣式，不代表未知規格／runtime 缺口已窮盡。完整 suite **113/113**（server smoke 35＋RE
78）、`compileall -W error::DeprecationWarning`、TCP codec、coverage audit、完整生成鏈 10/10
SHA-256 穩定均通過。同步修正 README
最新測試數為 113；F/M/D/H 統計及 29 個非 ✅ issue 不變，沒有新增 handler 或改 wire
behavior，真實 stock-client／官方資料／capture blockers
仍待外部證據。

第六十七輪對「未知、疑慮、硬編碼與未實作」清冊再作 source／文件／回歸交叉覆核：以 `audit_coverage.py`
重算 F/M/D/H 表，分別為 F 41（40 ✅／1 🔶）、M 19（5 ✅／11 🔶／3 ⚠️）、D 19（12 ✅／1 🔶／6 🔍）、H 30（23 ✅／5 🔶／1
⚠️／1 🔍），共 29 個非 ✅ ID，並與 09 章逐項清單及其唯一分類 11+5+6+4+2+1=29 對帳。C2S 414
個數字 PID／954 筆 sends、825 靜態長度／129 symbolic records（source review 129/129）、302 個無 server
handler 的集合差、Table A 56/246、Table B 41 個有限／降級 PID（涵蓋 14 個靜態 log-only
handler 與 5 個 fallback 的 loopback evidence）均通過 audit；302 不等於
302 個應實作功能。P2P 111 IDs 中 81 exact、`6501` 一筆 mismatch、29 no-counterpart、49 relay/H2C
verified，仍依證據等級保留。完整測試
**113/113**、warnings-as-errors compile、TCP codec、coverage audit 通過；RE 生成鏈 10/10 SHA-256 不變；目前 production
server 為 7 個模組／10,713 行，smoke 為 5,126 行／35 案例。這輪沒有新的客戶端、官方 server/data、身份協定或 runtime
證據，故沒有安全依據新增猜測性 handler
或宣告任何外部 blocker 結案。結果只能確認「已登錄清冊與現有證據對帳完整」，不能證明未知全集已窮盡，
更不能稱「全專案無疑慮」。

第六十八輪 H-30 將既有私服商城／技能公式保留為未列項目的 fallback，新增選配
`ServerConfig.shop_policy_json`／`--shop-policy-json` version=1 JSON per-item overlay。只允許依現有 asset-verified item
code 與 catalog skill `(type,id)` 覆寫 BP/SP
成對價格、`req_level`，以及技能 `req_id`；嚴格拒絕重複 JSON key／override、未知欄位或 catalog
ID、bool／非整數／負價／超上限價格（BP signed-i32，SP
換算 BP quote
signed-i32）、價格缺一側／雙零、無效先修與循環；回歸同時接受兩種貨幣的合法上限。`test_h30_private_shop_policy_overlay`
以 loopback
覆蓋商品列表／popup／實際扣款、inventory BP refund quote、需求等級門檻，以及技能列表／等級／先修／SP 扣款；coverage
audit 加上私服／官服證據邊界與 mutation
regression。這只驗證部署者提供的私服 policy 能被嚴格套用，不驗證其數值為官服資料；未改公式、既有預設或 wire
format，H-30 仍 🔍，可信官方價格／需求門檻仍待資料或交易
capture。`ServerConfig` 為 61/61 接線；第七十輪 H-02/H-20 另嚴格驗證 `--channels-json`
欄位型別、CP950 名稱、duplicate／未知 root keys 與 wire integer widths，新增 loopback／JSON-loader
regressions 及 coverage mutation guards，合法 78B channel layout 不變。warnings-as-errors 完整 suite 116/116（36
smoke＋80 RE）、`compileall`、TCP codec self-test 與
`audit_coverage.py` 通過；audit 的 51 個 authored `.py/.md/.json` whitespace scan 無尾端空白／tab。`git diff --check`
退出碼 0，但此 checkout 的主要專案目錄目前為 untracked，故它不覆蓋那些 untracked 內容；以 coverage audit whitespace
scan 為其格式檢查依據。H-30
官方價格／需求門檻及其他 stock-client/runtime 證據仍待外部資料／capture。

2026-12-05 再作一次 source／inventory／generated appendix／tests／issue-register 交叉複核：完整 RE 生成鏈重跑並重生 TCP
C2S/S2C、P2P
附錄；第二次重跑時 10/10 產物 SHA-256 穩定。`build_index.py` 索引 59,141 個函式；`build_inventory.py` 掃描 116 個 TCP
dispatcher、501 個 S2C PID／1,242 個 bindings、954 個 C2S send sites。`build_tcp_report.py` 當時得 825/954
筆靜態長度；舊報表列出的 813 筆 inventory 相符數後經逐發送點複核證實為粗鍵 Cartesian
join 多計 8 次；正確為 805/805 已知長度相符、另解出 20 筆、0 矛盾／越界；129
筆 symbolic/non-static length 仍保留公式。P2P 維持 111 IDs（81 exact、`6501` 1 mismatch、29 no counterpart；49 relay/H2C
verified）。`audit_coverage.py` 重算 production server 7 個正式模組／11,536 行（`p2p_enet.py` 620 行）、smoke
`test_smoke.py` 5,833 行／36 案例、RE 81 tests／合計 117；ENet `.data` raw command-size DWORD table
`(0, 8, 40, 36, 8, 4, 6, 8, 24, 8, 12, 16)` 與 `FIXED_CMD_SIZES` assertion、half-open per-IP O(1)／probe ACK＋echo token
gating／fragment `dataLength@+6` source guards 均由 smoke 與 audit 覆核；30 個 Python 檔未見
TODO/FIXME/XXX、空函式／pass-only loop 或 `NotImplementedError` 樣式。F/M/D/H 仍為 41/19/19/30 rows、狀態分布
40/1、5/11/3、12/1/6、23/5/1/1；29 個非 ✅
issue 與 09 章完全對帳，證據門檻分類 11+5+6+4+2+1=29。warnings-as-errors 完整 unittest 117/117、`compileall`、TCP
codec、coverage audit 與 51 個 authored `.py/.md/.json` whitespace scan 通過。D-18② 的 0B `6385`
default-deny 是已測本地政策，不會補出連線身份；opt-in／loopback 例外仍保留同 IP 領取單一 pending
redirect 的風險，`--game-port`
亦不改變此限制。這輪沒有取得 Windows/Wine stock-client capture、外網 trace、官方 server
builder/data 或新身份協定；故沒有依鄰近 PID、靜態候選或
loopback 結果新增猜測性 handler／語義，也沒有結案任何原有 29 項。此重核只能確認已登錄清冊與現有材料對帳一致，
**不能證明未知全集已窮盡或全專案「完整且無疑慮」**。

2026-12-05 P2P follow-up（ENet mixed-endian／Stage 4 path 与 relay ownership）：`connectID` 明確按 LE
u32，`peerID/flags` 與可選 `sentTime` 按 BE u16；client static `ntohs(+4)` 證據、server／fake
parser 分欄解讀及獨立 bytes assertions 已對齊，這不是 stock-client capture。docs/03 新增 `32102` ENet
STUN、`32106/32107` raw `0x0A` punch、`32108/32109` 單向 200B `'a'` speed input、Host 5B pre-poke、`32114/32115` ENet
connect 與 `6025{0}` 後
`0xD1` Composer relay path 的逐項責任／證據界線。Stage 4 loopback 現在也在實際分配 relay pair／re-punch 後注入
`32115=-1`，驗證 abort
將 handshake-owned pair 關閉；R12 另直接覆蓋 `GameStartHandshake.cancel()`
回收已配置 pair，symmetric-relay 成功案例驗證 pair 轉交
room ownership 並於 `8107` 釋放。`audit_coverage.py` 對這份路徑矩陣、abort/cancel/success ownership 與 smoke
assertions 加上
fail-closed checks。驗證：warnings-as-errors 全套 unittest **117/117**（36 smoke＋81 RE）、`compileall`、TCP codec
self-test、`audit_coverage.py` 與 51-file authored whitespace scan 均通過；目前 production server **11,551
行**、`test_smoke.py` **5,951 行／36 cases**。以上仍是靜態 client evidence＋Python loopback/fake
peers，未取得 Windows/Wine capture、真實 NAT 或外網 trace；29 個非 ✅ blockers 維持，沒有因此宣稱官服相容或 NAT 可達。

2026-12-05 relay whitelist 文件勘誤：`p2p_relay.py` 模組說明原稱接受 public/LAN/TCP IP，與
`GameStartHandshake._allowed_ips()` 不符；現改為明確記載來源 whitelist 僅含 TCP peer IP，正規化的 STUN `pub_ip`
只有等於 TCP peer
時才加入（不擴大集合），LAN `loc_ip` 留作直連打洞用途但不進 relay whitelist。這與 docs/03 §1.2、server
README 既有說明及現行程式一致。Relay
仍允許同一白名單來源 IP 的 UDP source-port
migration；本輪沒有改動授權行為，也不把「是否應收緊 migration」升格為已證協定缺陷。新增 coverage guard／mutation
regressions，交叉鎖定模組說明、`_allowed_ips`、relay ingress、docs/03 與 README。驗證：定向 P2P loopback 3/3、定向
audit mutation 1/1、warnings-as-errors 完整 suite **118/118**（36 smoke＋82 RE）、`compileall`、TCP codec
self-test、`audit_coverage.py` 通過；audit whitespace scan 51 個 authored `.py/.md/.json` 無尾端空白。仍未取得
stock-client/Wine、真實 NAT 或外網驗證；29 個非 ✅ blockers 維持不變。

2026-12-05 Stage 4 follow-up（P2P config policy／IPv4 endpoint family）：交叉核對 client ENet/RakPeer socket
source（`AF_INET`）與 `char[16]` IP fields 後，Stage 4 現對 native IPv6 TCP peer fail-close、拒收 IPv6 `loc_ip`，並將
IPv4-mapped server peer 正規化為 IPv4；ENet STUN observation keys、half-open per-IP cap、relay whitelist 與
source-port migration 使用一致 canonical IPv4。這只對齊現有 client wire/socket evidence，不宣稱 client
IPv6 支援；loopback regression 涵蓋 IPv4-mapped/native IPv6 與 endpoint sanitizer。直接
`ServerConfig`／`GameStartHandshake`
現嚴格拒絕錯誤型別／未實作 backend，`p2p_bw_kbps` 整數夾至 `0..4096` 後同時作為 `32108` wire budget 與 Host score
cap；relay idle timeout 拒絕 string coercion。這關閉了 direct config 的 2.0 backend 延遲失敗，以及 over-limit
bandwidth 只截 wire、不截 score
的一致性缺陷，沒有改有效 CLI 預設或 client wire layout。RakNet `net_type=0`、`6501`
mismatch、真實 NAT／stock-client／外網與 relay same-IP spoof/migration 風險仍未解；P2P 111-ID inventory 與 29 個非 ✅
issue 結論不變。定向 P2P regression **2/2** 通過；最終
warnings-as-errors unittest **118/118**（36 smoke＋82 RE）、`compileall`、TCP codec self-test、`audit_coverage.py`
均通過；audit 重核 P2P inventory 仍為 111 IDs（81 exact、`6501` 1 mismatch、29 no counterpart），RE inputs/layout
未改故未重生靜態 inventory。工作樹 authored whitespace audit 51 個 `.py/.md/.json` 無尾端空白；`git diff --check` exit
0，但目錄仍為
untracked，故此命令不涵蓋其內容，格式判斷以 audit scan 為準。

2026-12-05 全面交叉複核補記：重跑
`build_index.py → build_inventory.py → build_tcp_report.py → analyze_p2p.py → gen_docs_tables.py → tcp_codec.py`。索引仍
59,141 functions；inventory 116 TCP dispatchers、501 S2C IDs／1,242 bindings、954 C2S sends／414 numeric IDs、159 P2P
handler pairs；TCP report 825/954 靜態長度；逐 site 核對為 inventory 已知長度 805/805 相符、另解出 20 筆、0
mismatch／out-of-range、129 symbolic；舊 813 agreement 是粗鍵 Cartesian 過計數，已撤銷；P2P 111 IDs（81 exact、`6501`
mismatch、29 no counterpart，49 relay/H2C verified）。第一次生成發現 `tcp_layouts.json` 與 TCP C2S/S2C appendices
三個舊產物落後於現行分析器，已重生；第二次 10/10 主要產物 SHA-256 穩定。重生後 warnings-as-errors suite
**118/118**、`compileall`、TCP codec、`audit_coverage.py` 通過；51 個 authored `.py/.md/.json` whitespace
scan 無尾端空白。coverage audit 增加 mutation guard，鎖定 canonical IPv4／IPv4-mapped normalization、native IPv6
fail-close、per-IP/relay same-IP 授權，以及 direct backend type、bandwidth wire budget／Host-score cap 一致性；F/M/D/H
109 rows、29 個非 ✅ blockers 狀態未變。環境確認沒有
Wine/Wine64/Xvfb、pcap tool 或 capture 檔；目標 client exe hash 與既有 M-15 基準相符，但未取得 runtime
evidence，不能把剩餘 issue
宣稱為已完整或無疑慮。

2026-12-05 F-23/F-28 收口：schema v3 `name_key`／casefold uniqueness 同步 SQLite
migration/triggers、login、CLI、GM/ACL、owner mapping 與 `_AccountMap`；v1 rebuild、v2 backfill 的
collision／ambiguous owner fail closed。`save_account()` 與 create-only registration、ID
reservation、migration、load-time repair 使用 `BEGIN IMMEDIATE`
交易，回歸注入第二角色寫入錯誤驗證 rollback，並用兩個 store 並行預約
UID／char ID。coverage audit 加入 source/documentation guards 與 mutation regressions，避免退回 SQLite `LOWER()`、覆蓋
map 或移除 rollback 證據。最終 warnings-as-errors suite **121/121**（38 smoke＋83 RE）、`py_compile`、TCP
codec、`audit_coverage.py` 通過；RE generation 更新原落後的 TCP layouts／appendices，第二次重跑 10/10
SHA-256 穩定。Source metrics：7 個正式 server modules **11,896 行**、smoke **6,304 行／38 cases**、RE **83
tests**；51 個 authored `.py/.md/.json` whitespace scan clean。沒有改 wire format／新增 handler；F/M/D/H 非 ✅
blockers 仍
29，stock-client／外網等外部證據缺口不變。

2026-12-05 全量交叉複核補遺：檢查 F/M/D/H 清冊、Table A/B、TCP/P2P
inventory、handler 差集、ServerConfig 與近期 F-23/F-28 變更後，發現
H-06 的舊說明仍要求 `--gm-account` 與登入名大小寫完全一致，與當前 `casefold()` config 正規化及 DB `is_gm`
ACL 不符。已更正文案為 Unicode `casefold()` 不分大小寫，並在 F-23 loopback regression 加入希臘字母大小寫設定、DB ACL
reload 與 `_is_gm()` runtime
檢查；`audit_coverage.py` 增加 H-06 文件/source mutation guard。F/M/D/H 仍為 41/19/19/30
rows、109 個唯一登錄 IDs；29 個非 ✅ IDs 與 09 章分類不變。最新 smoke 原始碼為 6,304 行／38 cases，7 個正式 server
modules 為 11,896 行。此修正只關閉文件矛盾、補強既有身分政策
regression，沒有改 GM 授權行為、wire format 或新增 handler；stock-client、官方資料、runtime
與協定結構性限制仍不可由本地測試結案。最終驗證：warnings-as-errors unittest **121/121**（38 smoke＋83
RE）、`compileall`、TCP codec self-test、`audit_coverage.py`
全通過；完整 RE 生成鏈重跑兩次，10/10 主要產物 SHA-256 穩定且首輪無產物差異；51 個 authored `.py/.md/.json` whitespace
audit 無尾端空白。

2026-12-05 客戶端設定擴圍複核（H-31）：本輪逐項檢視
`Option.ini`、`game.cfg`、`HackShield/ahnrpt.ini`、`HackShield/bldinfo.ini`，發現 `Option.ini:[PATCH]` 有明文
`FTPID`／`FTPPW` 欄位且 `HTTPIP` 使用 `http://`。續以 PE import table／x86 callsite 對 `FSLauncher.exe`（SHA-256
`4bd672879968a645ca1e76513b592970547f69b6f499cd6b92e7afd6a3278b44`）作靜態覆核：`GetPrivateProfileStringA` IAT
`0x00419038` 的參數／呼叫序列 `0x004043A7..0x004043B6`、`0x00404403..0x00404412` 以 `[PATCH]`、`FTPID`／`FTPPW` 和
`Option.ini` path 取值；成功路徑 `0x004043D3`／`0x0040442F` 將輸出 buffer 與 object-field destination 傳入 launcher
helper，因此該版本靜態讀取／欄位轉交路徑已有證據。這仍不證明 runtime branch 可達／實際執行、credential 被傳給 patch
library
或遠端服務、值有效／權限、服務存活或更新完整性。沒有連線探測、沒有複製 credential 值，也沒有修改原始檔。H-31 保持
🔍；須由所有者確認服務退役或撤銷／輪替，並在核准發布副本使用可驗證的安全更新機制；不影響 server wire protocol。

2026-12-05 C2S 送出點長度對帳更正與回歸：新增 `tools/re/c2s_length_audit.py`，以 function、channel、raw
PID/length、PID、buffer EBP offset 與 buffer expression 建立唯一 send-site
identity；重複 identity 或兩份報告 identity 集合不一致時 fail closed。移除
`(function, PID, len_raw)` 多對多 join：954/954 個 site 一對一配對，inventory 原有整數長度 805/805 相符，loop-aware
analyzer 另解出
20 筆（PID 1003/1023/5033/7072），總靜態長度 825/954、symbolic/non-static 129、矛盾／退回未解／越界皆 0。舊「813
agreements」是兩組重複
sender key 造成 Cartesian overcount 8 次，已從現行摘要撤銷並標示為歷史錯誤。README、Chapter 04、Appendix A 與 coverage
audit
已同步；README 的反編譯 `.c` 行數訂正為 1,898,268。新增三項回歸覆蓋重複粗鍵一對一配對、新解析與未解析分類、identity
mismatch/duplicate fail-closed。完整生成鏈 10/10 SHA-256 穩定；warnings-as-errors unittest **126/126**（38 smoke＋88
RE）、`compileall`、TCP codec self-test、`audit_coverage.py` 通過。只修 RE 對帳與文件，未改 server
handler 或 wire 行為；此為靜態 client-source
分析，並未建立逐封包證據矩陣、證明 runtime reachability/server semantics，亦未開始 TypeScript/Bun/SQLite server 實作。

2026-12-05 文件邊界補正：D-09 已移除 `-v` 會記錄所有 `UNHANDLED` payload hex 的過時說法，改明確記錄未知 C→S
PID 僅輸出 PID／長度／stage metadata；沿用 dispatch AST guard，並新增 D-09 文件 mutation assertion。Chapter 04 的
`10021` sender／`10022` reader
說法也收斂為 client 靜態流程證據，不宣稱 server request/reply contract；coverage guard 與 mutation
regression 綁定 Chapter 04／Appendix 限定語。此輪未改 server handler、wire
behavior 或 RE 生成資料。warnings-as-errors 完整 unittest **127/127**（38 smoke＋89 RE）、`audit_coverage.py`
通過；本地／loopback與靜態證據不替代 stock-client 實測。

2026-12-05 persisted-character JSON fail-closed 與 RE parser 複核：`AccountStore.load_all()` 對六個持久化
character-array JSON 欄位的 malformed／非 array、unsupported item／skill、被 filter 掉的 legacy equipment、無效 equipped
slot 及超過 14/22 項的 stats 均拒絕載入，不再靜默變空／丟資料或截斷 stats；新增 39th smoke case 與 source/mutation
guard，檢查失敗時原始 DB
值保留。另複核 `analyze_tcp.py`／`cparse.py` 曾命中的兩個 `pass`：前者是保持由 pointer type 推得的 read
width、不讓 destination local width 覆蓋；後者是 pointee
scale 未知時刻意不猜 pointer-minus-integer 的 bytes/elements，現改成顯式 unknown 路徑並以
pointer-span／unknown 回歸鎖定；`tcp_codec.py` 其餘 `pass` 是預期 replay `ValueError`
測試分支。這只關閉已檢視候選的分類，不代表未知已窮盡。H-31
日期沿用 2026-12-05；29 項是 H-31 納入前的歷史快照，目前清冊仍為 30 個非 ✅。當前 source metrics：7 個正式 server
modules 11,958 行（storage 1,458）、smoke 6,393 行／39 cases、RE 89、合併 128。warnings-as-errors suite
**128/128**、`compileall`、TCP codec、coverage audit 通過；完整生成鏈首次刷新 `tcp_layouts.json` 與 C2S/S2C
appendices，第二次 11/11 主要 artifacts SHA-256
穩定。未新增 issue／handler、未改合法 wire format；實機／官方資料與 runtime evidence blockers 維持開放。
2026-12-05 F-28 storage retry/order follow-up：重新交叉比對 `mark_dirty`、同步／非同步 immediate save、周期 flush 與
`stop()`，發現失敗的 flush 先前已從 dirty set 移除，但 `_run_flush` 仍宣稱會「下個 interval 重試」；此外
`save_async(touch_auth=True)`
失敗後若只走普通 dirty retry，ACL 欄位會因 `touch_auth=False`
被刻意保留而永遠不落盤。並行 worker 亦可能讓較舊週期 snapshot 晚於較新即時存檔提交；shutdown
取消 `asyncio.to_thread` waiter 不會終止底層 thread，卻可能先關閉 SQLite connection。現以 async write lock 將 snapshot
capture／commit 序列化；sync／async flush 失敗皆恢復 dirty keys，另保留 auth-dirty retry mode；worker waiter
cancellation
會等底層 operation 結束，`stop()` 不再 cancel 週期 flush，而是停止新排程、drain worker 後才 final
flush／close。新 loopback regression 注入 `save_now()`、普通 immediate save 與 sync／async dirty flush
failures；同時覆蓋 sync／async 多帳號 batch
部分提交後整批 dirty 恢復與 replay、ACL retry mode、舊新 snapshot 順序、waiter cancellation dirty recovery 及 shutdown
drain；F-28 表、06 章寫入政策與 server README 已同步。另以新 README line-count audit 揪出並修正
`storage.py`（1,401→1,458）及
`start_handshake.py`（769→774）過期行數，避免維護指標與目前 source 不符。此為本地持久化可靠性補強，未新增 packet
handler／改 wire format／改
F/M/D/H 結案狀態；外部證據 blocker 維持 30 項。最終驗證：warnings-as-errors 全套 **131/131**（41 smoke＋90
RE），`compileall`、TCP codec self-test、`audit_coverage.py` 與 authored-whitespace
scan 通過；完整 RE 生成鏈兩次執行，11 個主要 JSON／附錄產物 SHA-256 **11/11 穩定**。目前 metrics：7 個正式 server
modules 12,050 行、`test_smoke.py` 6,726 行／41 cases；F/M/D/H 清冊仍 30 個非
✅。本地／loopback與靜態生成穩定性不代表 stock-client、runtime reachability 或官服政策已驗證。

2026-12-05 D-18③ relay identity 補記：對照 `GameStartHandshake._allowed_ips()` 與
`_RelaySideProtocol.datagram_received()` 確認，relay 只驗 canonical source IPv4 是否屬該 account 的 TCP-peer IP
allowlist；對同一 IPv4 的 UDP source-port migration 會更新已學 endpoint。新增的 in-process smoke
regression 以共享 public-IP allowlists、預先學習的 endpoint 與第二 source port 驗證 endpoint update／forward
counter，並在 docs/03、server README、09
清冊記明：有權發到 pair-specific relay socket 的同 public-IP source 無法由此 IP-only
gate 分辨帳號。此測試證明本地程式的接受條件，不證真實 NAT exploitability 或 stock-client runtime。F-39 的 fail-closed
non-whitelist、packet ceiling、pair lifecycle 與
accounting 防線仍成立；但不提供 per-account authentication，故把同 IP identity 缺口掛在既有 D-18③，非新增 F/M/D/H
ID、也非改 wire semantics。無 client/protocol token 或其他 per-connection proof 前不猜造來源綁定；目前 110
IDs／30 個非 ✅ 清冊數與 09
章一致，完整未知範圍仍不能宣稱已窮盡。

2026-12-05 F-42 TCP/auth resource-policy closeout：全 listener active TCP cap、per-listener backlog、16 KiB StreamReader
watermark、canonical-IP fresh-login token bucket、PBKDF2 worker semaphore／per-account auth lock 與
pre-auth shutdown cleanup 已以 source／loopback evidence 對帳。wrong-password attempts consume rate tokens；IPv4-mapped
source IP 共桶；取消 KDF waiter 不會提早釋放仍在執行 thread 的 slot。C2S payload 預設 16 KiB 是本地 reader cap；CLI
floor 為 1 KiB，CLI/direct config 上緣 65,535 只取自 encrypted frame u16 length-field representational
ceiling，不代表 stock client/server 接受上限或官方 wire maximum。65,535-byte codec round-trip 與 65,536-byte
rejection、direct config 0／65,535 acceptance、wrong-password limiter、IPv4-mapped bucket、KDF cancellation、TCP
admission 與 shutdown 均有 regression／mutation guards。這些是可調本地資源政策，不宣稱官方容量或外網防洪能力。F-42
closeout 當輪
warnings-as-errors full suite **135/135**（43 smoke＋92 RE）、`compileall`、TCP codec self-test、`audit_coverage.py`
與 54-file authored whitespace scan 通過；current metrics 為 7 個 production modules／12,323 行、`test_smoke.py`
6,931 行／43 cases、`ServerConfig` 66/66；F/M/D/H 共 111 IDs、30 個非 ✅ external-evidence blockers。
2026-12-05 F-42 後續全量盤點／稽核範圍補強：獨立遞迴盤點確認目前 32 個 Python 檔全位於 `server/` 與
`tools/re/`，沒有發現漏掃的現存程式碼；但原
unfinished-code guard 只從這兩個目錄收集，未來新增其他 source root 可能形成盲區。已新增 `collect_python_sources()`
改為遞迴掃描整個 repository
的 Python source，排除 `.git`、bytecode/cache、virtualenv 與 generated/build directories；新增 mutation regression，在
`future_module/nested.py` 注入 FIXME，確認範圍外新 source 也會被掃到，同時確認
`.git`／cache／venv 被略過。現有 32 個 repository Python files 無 TODO/FIXME/XXX comment、空／ellipsis／pass-only
stub、`NotImplementedError` 或 literal-false branch；此
source-shape scan 不判定功能語義，也不宣稱未知規格已窮盡。

同日重跑完整 RE 生成鏈（index→inventory→TCP/P2P report→Appendix A/B/C→packet matrix→codec）；59,141 functions、116 TCP
dispatchers、501 S2C IDs／1,242 bindings、954 C2S send sites／414 numeric keys、159 P2P handler pairs、825/954
靜態長度、805/805 inventory-known site lengths 相符＋另解 20、0 mismatch/out-of-range、129 symbolic lengths，以及 P2P
111 IDs（81 exact、`6501` 1 mismatch、29 no counterpart、49 relay/H2C
verified）均維持。11 個 index/layout/appendix/matrix artifacts 重跑前後 SHA-256 **11/11 穩定**，matrix `--check`
通過。最新 warnings-as-errors suite **137/137**（43 smoke＋94 RE），`compileall`、TCP codec、`audit_coverage.py`
通過；F/M/D/H **111 IDs／30 個非 ✅**、Table A **56/246**、Table B **41 IDs** 未變，沒有新增 handler、改 server
runtime／wire behavior 或結案外部 blocker。環境仍無
Wine/Wine64/Xvfb、tcpdump/tshark/dumpcap 或 pcap/pcapng/cap/ETL；Windows stock-client／真實 NAT、官方資料／server
contract、runtime reachability、protocol identity 與 updater-owner evidence 仍待外部取得。C2S default **16 KiB**
仍是本地
reader resource policy；**65,535** 仍僅為 encrypted frame u16 length-field representational
ceiling，兩者皆非已證官方／stock-client acceptance maximum。

2026-12-05 H-11 BP/SP signed-i32 end-to-end follow-up：以 `MAX_CURRENCY_I32=(1<<31)-1` 鎖定直接 `ServerConfig`
初始餘額、角色／legacy empty-account `points/cash` 的 DB load/save、`6011/6039/6077` builders；storage 的超界既有值
fail-closed 且保留原 DB bytes，寫入超界則拒絕。比賽 BP reward 與 item-sale refund 飽和至 wire 上限，最大合法值的 packet
layout
不變。Regression：`test_r12_p2p_guards_cli_and_storage`、
`test_invalid_character_json_fails_closed_without_data_loss`（含
character 與 account
欄位）、`test_r13_itemshop_and_myitemshop`、`test_r13_room_modes_passwords_and_match_settlement`；H-11 source/test/docs
mutation guard 已對帳。warnings-as-errors suite **137/137**（43 smoke＋94 RE）、`compileall`、TCP codec
self-test、`audit_coverage.py` 與 54-file authored whitespace scan 通過；current metrics：7 個 production modules
**12,520 行**、`test_smoke.py` **7,091 行／43 cases**、`ServerConfig` 66/66；F/M/D/H 仍 111 IDs／30 個非 ✅
external-evidence blockers。未改合法 wire layout，未將本地 policy/test 提升為官服證據。

2026-12-05 第三次跨源 freshness 複核：重跑 index→inventory→TCP/P2P report→Appendix A/B/C→packet matrix→codec
完整生成鏈兩次。第一輪產生更新 `tools/re/tcp_layouts.json`、Appendix A（TCP C2S）與 Appendix B（TCP
S2C），其他 8 個主要產物首輪 hash
未變；第二輪後 11/11 SHA-256 穩定，`gen_packet_audit_matrix.py --check` 與 TCP codec self-test 通過。新產物經
`test_analyze_tcp`、完整 `audit_coverage.py`（含 825/954 靜態長度、805/805 inventory 已知長度、129 symbolic source
review、所有 ID/handler 對帳）核驗，warnings-as-errors suite **139/139**（43 smoke＋96 RE）及 `compileall`
通過。此處確認的是當前
generator 輸出可重現與現有靜態／回歸條件一致；舊生成產物沒有版本庫前快照，首輪 hash 變更的逐欄位舊→新差異無法追溯，
因此不宣稱舊輸出已完成 byte-level
diff。`docs/09` 與
README 已記載此 freshness 發現及測試／runtime 證據界線，`audit_coverage.py` 加入 mutation
guard 防止把本地 139/139 或 loopback 誤報為
stock-client runtime evidence。F/M/D/H 清冊維持 30 個非 ✅ 項目；本輪沒有新增 server handler、猜造協定語義或改 wire
behavior，外部
contract、Windows/Wine capture、真實 NAT、runtime reachability、身份與 updater-owner 證據仍未取得。

2026-12-05 Lua build-lineage supplement（詳 [11 章](11-lua-build-lineage.md)）：以逐檔 SHA-256 和 `.lub` debug
source-name 對帳 71 個 `.lua`／32 個 `.lub`，63 個 source path 有 name hit、8 個沒有；32 個 bytecode header 均為 Lua 5.0
marker／format 1，source 與 bytecode 內容等價仍未證。另盤點 115 個 TODO/FIXME/XXX markers、14 個 scenario/base
檔，將情境表／include／init／Explain-Try-Result／loop-step 註記逐類及逐檔對照；存在空 Explain/StepChange
hooks，但無 client runtime/caller evidence 證明必需行為缺失，不新增 blocker。JCE README claims Lua 5.1、現有 compiler
strings/PDB 與 `.lub` header 指向 Lua 5.0，DLL 為 5.1.1，預期 batch file 缺失；未執行 compiler、未改 Lua
assets。新增 map generator、4 個 RE tests 及
freshness audit guard；最新 warnings-as-errors suite **143/143**（43 smoke＋100
RE）、`compileall`、`audit_coverage.py`、TCP codec、packet matrix／Lua map `--check` 通過，F/M/D/H 狀態維持 111
IDs／30 個非
✅。H-31 的受保護歷史日期仍為 2026-12-05；mutation regression 若改成非當前日期會失敗。

2026-12-05 PID `6038` parser-boundary follow-up：以 27 個 source-audited sender templates 的分支長度 regression 收斂
server parser，精確接受 `sub=0/17B`、`1/21B|25B`、`5/21B`、`8/17B`、`10/17B|21B|25B`；subtype 8 是 case-8
fallback，不能錯當未知型別。短 payload、錯誤 subtype/length 配對及未知 subtype 現記錄 metadata 並丟棄，不再因空 payload
被預設為
`sub=0/name=""` 而觸發假的 `6039/5002` 回覆。加入合法矩陣、錯配／短／未知 parser assertions 與 loopback no-reply
assertion；更新
`docs/04`、本章 F-14/M-06、Appendix A 語義 generator 與
`docs/09`。非零 subtype 的 server 資料／回覆語義仍未證，M-06 不結案。`server/`
現為 **7 個正式模組共 13,054 行**（`fs_server.py` 6,271、`protocol.py` 2,553、`storage.py` 1,857、`start_handshake.py`
774、`catalog.py` 618、`p2p_enet.py` 667、`p2p_relay.py` 314），`test_smoke.py` 7,530 行／44 cases；後續 PID 5001
複核補上不同 sender 的 length convention 與 type 6/13 control wire shape，不新增 handler；合法既有聊天 wire
behavior 不變。

2026-12-05 文件／靜態範圍續核：本次重新檢視本章硬編碼表與 `clientoption.opt`／BSS 表、09 章 30 個非 ✅
register，以及 11 章生成器與其 fresh output。`scan_lua_assets()`／`scan_lua_todos()` 現算為 71 個 `.lua`／32 個
`.lub`、63/71 embedded debug-name hits、8
個未命中、19 組相對路徑 stem exact pairs、32/32 Lua 5.0 header，及 115 個 TODO/FIXME/XXX
markers／14 個檔案／0 個未分類；與 11
章一致。`python3 tools/re/audit_coverage.py` 本輪全項通過；另以
`python3 -W error::ResourceWarning -m unittest tools.re.test_audit_coverage tools.re.test_lua_build_map -v`
定向執行 40/40（19.647s）。重核 F/M/D/H 111 IDs／30 個未結案、Table A 56/246、Table B 41 IDs、C2S 414 numeric keys／954
sends／112 static handlers＋302 差集、P2P 111-ID 分類、Lua 文件 freshness 與證據邊界。完整 warnings-as-errors unittest
**159/159**（44 smoke＋115
RE，184.129s）已於本輪實際重跑通過。這次是文件、範圍計數與現有 audit 的一致性複核，不是逐一重做全部 F/M/D/H 的
binary/source/runtime 證明；沒有新增結案依據。Lua
marker／debug-name 對帳仍不是缺陷、source-bytecode 等價或 runtime 載入證據，外部
stock-client、官方資料、capture、身份與服務所有者 blockers 維持原狀；未修改 Lua assets、server runtime 或 wire
behavior。

2026-12-05 malformed-request follow-up：對照 generated C2S sender layouts，將 `6032`（8B `kind=0`／16B
`kind=1`）、`6040`（4B direction `-1/0/+1`；0 no-op）、`8750`（1B bool `0/1`）、`8080`（4B）及 `8082`（4B
sender；保留僅供本地相容測試的 exact-12B opaque echo）之 strict shape、malformed loopback cases 與 F-20/M-08/M-19
evidence notes 加入 `audit_coverage.py`／mutation regressions；`6385` 非空 malformed payload 亦須先於 redirect
pruning/pop 回
`1024(-1)`。warnings-as-errors full suite **160/160**（44 smoke＋116 RE）通過，`python3 tools/re/audit_coverage.py`
與 `compileall` 通過；README source metrics 已同步至 7 個 production modules 13,037 行及 `test_smoke.py`
7,459 行。這些是本地
source/static-layout 與 loopback regression 結果，不是 stock-client、官方 server contract、真實網路或 Windows/Wine
證據；`6385` 的 0B 身份缺口與 opt-in 風險仍保留。

2026-12-05 PID `8740` malformed-shape follow-up：依 `tcp_layouts.json` 記錄的目標版本 client sender 0B layout，`on_8740`
對非空 body 現記 warning 並忽略、不回覆且不改狀態；0B request 仍只作 debug no-op。Channel-select loopback 逐項驗證
warning、兩種 payload 均無回覆、`AccountSession` snapshot 與連線狀態不變，後續 `6008→6007`
仍成功。`audit_coverage.py`／mutation regression 對帳 source 無副作用 guard、warning/no-reply/state assertions、Table
B、docs/06、server README 與 09
章紀錄。這是依目標 client 靜態 sender shape 設定的本地 malformed-request policy，不證明官服驗證規則或 runtime
reachability；未新增
handler／reply，合法 0B 行為不變，F/M/D/H 維持 111 IDs／30 個非 ✅。

2026-12-05 PID `6006/6016` parser-boundary follow-up：交叉核對 `tcp_layouts.json` 的單一 sender record
與反編譯來源：`sub_7120E0` 無條件送 `6006{i32 0}`（4B），`sub_711D60` 無條件送 `6016{u32 0}`（4B）。本地
`on_6006`／`on_6016` 僅接受精確
4B zero；短 payload／非零值記 warning 後忽略，6006 合法／malformed request 都不回覆，malformed 6016 不觸發
`6017`，合法 6016 roster
response 保持不變。Loopback 覆蓋兩種 PID 的短／非零 shape 與合法零值，並驗證 no-reply、warning、有效 roster
response 及 6006
帳號／連線狀態不變；`audit_coverage.py`／mutation regression 對帳 layout、handler、smoke、Table
B、06/09 章、README。此為依目標版本靜態
sender 設定的本地 parser policy，不證明官服 request acceptance/reply contract 或 stock-client
runtime；外部語義仍未知，不新增
handler、不改 issue 結案狀態。最終 warnings-as-errors full suite **161/161**（44 smoke＋117 RE）、audit tests
**38/38**、`audit_coverage.py`、`compileall`、asset inventory、packet-matrix、Lua-lineage 與 TCP codec checks
通過；metrics 為 13,048 production lines／7,513 smoke lines。

2026-12-05 全 repository scope/status reconciliation：依 `audit_coverage.py` 共用的 `markdown_cells()` 解析 F/M/D/H
表格（尊重 escaped `\|`）重算，F/M/D/H 為 F 42（41 ✅／1 🔶）、M 19（5 ✅／11 🔶／3 ⚠️）、D 19（12 ✅／1 🔶／6 🔍）、H
31（23 ✅／5 🔶／1 ⚠️／2 🔍），合計 111 IDs／81 ✅／30 未結案，與 09 章及 audit 一致。F-27、F-29、D-05 表格列含 escaped
`\|`；不能用一般 `.split('|')` 當作 Markdown cell parser，新增 regression 驗證 escaped pipe 留在同一 cell。另對
`FreeStyleU_DEVM.exe.c` 做 literal scan，找到 193 個不同的
`The method … is not implemented` 訊息（含
`BitmapData`、`NetConnection`、`SharedObject`、`URLRequest`、`Stage`、`Capabilities` 等）；原始 API owner、VM
registration／dispatch 與 packaged script/UI runtime
use 未證，僅作獨立靜態觀察，不將字串數視為遊戲缺陷數，詳見 09 章及其 count/mutation guard。本輪另以 `markdown-it`
15.0.3（GFM tables／strikethrough／autolinks）解析 18 份 Markdown，並用 `github-slugger`
2.0.0 核對標題 fragment：找到 221 個 link/image/autolink destinations（皆為 local targets；116 個 fragments，其中 115 個
source line anchors、1 個 Markdown heading fragment），未見失效路徑或 fragment、亦無 raw-HTML
href/src；解析時發現並修正 3 處
code-span delimiter 令技術表示被當成連結的 Markdown 語法。這是本地 link integrity
check，不替代內容正確性、遠端連結可用性或 client/runtime evidence。warnings-as-errors suite **164/164**（44 smoke＋120
RE，audit tests 41/41）、`audit_coverage.py`、`compileall`／`py_compile`、asset inventory／packet matrix／Lua lineage
freshness checks 與 TCP codec 均通過；F/M/D/H 仍為 111 IDs／30 個未結案。沒有 Windows/Wine、capture
tools 或 traces，H-29 的 DLL provenance、stock-client runtime、official
contract／data 與其他外部 blockers 維持未解；未改 server wire behavior，**不宣稱未知已窮盡或全專案無疑慮**。

2026-12-05 source-driven RE artifact regeneration cross-check：再次執行 `build_index.py` → `build_inventory.py` →
`build_tcp_report.py` → `analyze_p2p.py` → `gen_docs_tables.py` → `gen_packet_audit_matrix.py` → `gen_lua_build_map.py`
→ `asset_inventory.py` → TCP codec；此處未重解包／轉碼 source-exact text sidecars。對 15 個
JSON／文字／Markdown 產物做前後 SHA-256 對照：首輪與工作樹原始快照相比有 3 個輸出不同——`tcp_layouts.json`
`a3d1e6305cce36428099321019d4a85852a0053802718f25bca97d29625bf086`→
`d2160827f316f7498423a187c2cf8a95987507ff71f82a481d716f327263899b`、
Appendix
A
`2a4259229350191d3773b2daa503a843f0187f1e6d543931b1a8de60729de604`→
`d1e455c0da55f5634d2fc8e9c8bb0d90b99ce7be5167e7c7b66c277ff86330be`、
Appendix
B
`cbc2a3702f7608a9a474ae8e0a2b0c9c240c84f5b11457242527a54846c6672d`→
`b251afc5fffb1d94078e1c8bca9777672b91c70878985efd231b3a4b7f793724`；
其餘
12 個未變。第二次相同生成鏈 15/15 hashes 與首輪一致。因工作樹中的 `tools/re/` 與 `docs/`
產物未追蹤，沒有可用的版本庫前置內容 snapshot；只保存了首輪前
hash，故無法重建舊輸出的逐欄位差異，也不據此斷言舊內容錯誤。更新後 `audit_coverage.py`、完整 warnings-as-errors suite
**164/164**（44 smoke＋120 RE）、`compileall`／`py_compile`、asset inventory／packet matrix／Lua lineage `--check`、TCP
codec 與 authored whitespace audit 均通過；F/M/D/H 仍 111 IDs／30 未結案，未新增 handler 或改 server wire
behavior。這是目前生成鏈的重現性與本地一致性證據，不補
stock-client/runtime、官方 contract 或歷史輸出正確性證據。

2026-12-05 PID `6200/7012` parser-boundary follow-up：依 target-version `tcp_layouts.json`／client sender
evidence（`6200` 0B、`7012` 4B）新增本地 payload-length guards，malformed request 記 warning 並在呼叫
`note_game_progress` 前忽略；`7012` 僅檢查長度，未驗證其 4B integer 是否為 `{1}`。Loopback
regression 在有效 match 中涵蓋 6200
的非空短／長 payload、7012 的短／長 payload，確認皆無回包、不新增 `finish_votes`、不啟動 `result_timer`
且 match 繼續；同一測試仍涵蓋合法 0B／4B vote flow。Audit regression 對帳 sender layout、handler ordering、smoke、Table
B、05 章、server README 與本紀錄。這是依靜態
client sender shapes 設定的本地 malformed-input policy，不證明 runtime
reachability、stock-client 行為或官方伺服器 acceptance contract；沒有因此分類為新 protocol defect，F/M/D/H
issue 狀態不變。`8263` static sender 13B；本地 handler 對 malformed 12/14B warning 但仍 ACK，新 loopback
regression 確認不改 match state；這只鎖定 local behavior，官方 acceptance／stock-client runtime
仍未分類、外部證據未取得。補上 layout／handler／loopback／跨文件 audit 與 mutation guard 後，重新執行 warnings-as-errors
unittest **164/164**（44 smoke＋120 RE；audit tests 41/41；`test_smoke.py` 7,544
lines）通過；`audit_coverage.py`（30 個非 ✅ F/M/D/H IDs 維持）、asset inventory `--check`（2,748 files／811
archives／46,369 entries）、packet-matrix `--check`、Lua lineage `--check`、TCP codec
self-test、`compileall`、`py_compile` 與 authored-whitespace audit（62
files）均通過。這些是本地 loopback、靜態／freshness 驗證，未取得 Windows/Wine、capture、stock-client
runtime 或官方 contract 新證據。

2026-12-05 TypeScript direct-config cross-check：逐欄追蹤 `ServerConfig` 至
`FreeStyleServer`、`ClientConnection`、`AccountStore`、channel packet builders 與 Python reference 後，修復 TS
constructor 原先只檢查 port、部分資源值、auth mode 與 channel ID/maxLoad/level
subset 的缺口。現在 validator 在建立 store
前拒絕錯誤型別／NUL path、無效 IPv4 redirect destination、redirect port、boolean、超界／非整數毫秒 timer、rate/burst/KDF
bounds、signed-i32 overflow、無效 CP950／保留字 starter name，以及空／過量／重複或任何 wire
scalar 越界的 channel；channels 以新陣列
normalize name、boolean flags 與 `curLoad=0`，避免外部輸入陣列修改繞過 startup check。負 BP/SP 維持 Python reference 的
normalize-to-zero 行為。TypeScript TCP cap 由 100,000 改與 Python 本地 cap 同為 65,536；共用 rate/burst/KDF
上限，`AuthAttemptLimiter` default LRU 由 8,192 對齊 Python 4,096 並驗證 direct constructor capacity，`AccountStore`
另自我限制 KDF concurrency 1..32。新增 configuration、channel-field、rate refill／mapped-IPv4／LRU、direct KDF
constructor regressions；`npm run typecheck` 與 Bun 1.4.5 `npm test` **29/29（399 expect calls；6
files）**通過。`server-ts/README.md` 已列本地界限、direct-ServerConfig-only settings、目前無 channels-JSON
loader 與未移植
curse catalog；09 章記錄本地測試／source-scan 範圍。這是 config/runtime local regression，不改 wire layout，也不證明
stock-client／官服相容性。TypeScript source-shape audit 覆蓋 24 個 `.ts` files、0 heuristic findings；Python
`ServerConfig` 66/66 wiring、F/M/D/H 111 IDs／30 個非 ✅ 與外部 evidence blockers 均未改變。Node/Bun
loopback與靜態 source
不提供 stock-client、官方 server contract、外網/NAT 或 Windows/Wine 新證據；未知語義不補猜。

2026-12-05 F-43 open-mode fresh-login validation：Python／TypeScript `auth_mode=open` 遠端 fresh `1003`／`15001`
預設拒絕，只有 `--allow-remote-open-login` 明確 opt-in 才允許忽略密碼的 fresh login；有效 ticket/token `1003` re-auth
先走既有憑證驗證、可遠端完成且不經 fresh gate。`--allow-insecure-reauth` 仍是 `6385`／`1023` 的不同風險政策。Python
loopback／mocked peer、TypeScript in-memory peer-IP、CLI/default/direct-config tests 覆蓋拒絕、opt-in 與 credential
re-auth；`audit_coverage.py`／mutation regression 對帳兩個實作、測試、F-43 完成列與本地證據邊界。`ServerConfig`
現為 67/67；`server/`
現為 **7 個正式模組共 13,065 行**（`fs_server.py` 6,277、`protocol.py` 2,553、`storage.py` 1,857、`start_handshake.py`
774、`catalog.py` 623、`p2p_enet.py` 667、`p2p_relay.py` 314），`test_smoke.py` 7,593 行／44 cases。最終
warnings-as-errors unittest **169/169**（44 smoke＋125 RE；audit tests 46/46），TypeScript `npm run typecheck` 與
Bun `npm test` **32 pass／0 fail／434 expect calls**（6 files）通過；`audit_coverage.py`、`compileall`、asset
inventory、packet-matrix／Lua-lineage freshness checks、TCP codec 與 authored whitespace checks 通過。F/M/D/H 共 112
IDs／82 ✅／30 未結案；沒有新增 handler／改合法 wire behavior。本輪證據限本地 source/config 與 loopback／mocked peer
policy，不證明
stock-client runtime、外網可達性或官方部署政策。

2026-12-05 TypeScript `--channels-json` configuration-parity follow-up：依 Python
`load_channels_json()`／`validate_channels()` schema 實作 Bun CLI `--channels-json PATH`，接受 JSON list 或
`{ "channels": [...] }`、snake_case `ChannelInfo` 欄位、集中於 `DEFAULT_CHANNEL_INFO` 並與 built-in table 共用的
defaults／`MAX_CHAR_LEVEL`，及 bool `is_open`／`is_mentor`；新增 UTF-8 strict／BOM rejection、所有深度 duplicate-key
detection、unknown-key rejection、fraction／exponent numeric-token rejection；name trimming 亦以 Python 3.11
`str.strip()` whitespace set 對齊（測試 U+0085、NBSP、全形空白 trim，U+FEFF 不誤 trim，避免 JS `String.trim()`
差異）；並交由同一
`validateChannels()` 驗 CP950/control names、唯一 ID、1..10 筆及 i32/u16/u8／level bounds。CLI-only path 於建構
`FreeStyleServer` 前解析並移出 runtime config；空路徑保留 built-in channels。Bun 1.4.5 focused test **10/10（190 expect
calls）**、全套 **33/33（496 expect calls；6 files）**與 `npm run typecheck` 通過；warnings-as-errors registered Python
suite **169/169**、ItemShop/archive supplemental tests **7/7**，`audit_coverage.py`／mutation
regression、`compileall`、asset／packet-matrix／Lua-lineage freshness checks、TCP codec self-test 與
whitespace／diff checks 亦通過。coverage audit 掃描 25 個 TypeScript files，0 heuristic stub/TODO findings。本地實作
parity 不證明官方頻道政策或 stock-client/runtime 行為，未改 wire format。較早本章 TypeScript direct-config
cross-check 中「尚無
channels-JSON loader」描述是當時快照，現以本追記與 09 章當前摘要更新。

2026-12-05 TypeScript CLI／currency completeness follow-up：交叉比對 `ServerConfig` interface、`parseArgs()`
cases、`resolveConfigOverrides()` 與 CLI help，補上此前只可 direct-config 設定的 payload/TCP cap、三種 timeout、auth
rate/burst/KDF、starter name 與初始 BP/SP 的有界 flags。`audit_coverage.py` 現由 interface 欄位集合對 parser/resolver
assignment 集合，確認所有設定都有 CLI 路徑（`channels` 經 strict JSON resolver），另以 mutation tests 鎖 missing
option、bounds/help/test/doc drift。PBKDF2 default/max 共用 `auth/password.ts` constants；CLI／ServerConfig 的
`0..1,000,000` 值在 constructor 驗證時將低於 1,000 的值 normalize 至 effective
minimum，help 與 README 明示本地政策。新增並共用
`MAX_CURRENCY_I32=0x7fffffff`，config、CLI 與 storage 均使用同一上界；regression 覆蓋最大合法 BP/SP、負值
normalize-to-zero、初始餘額超界拒絕，及 persisted character balance 超界時 fail-closed 且原 DB 值不被覆寫。第一次 full
Bun run 揭露
concurrent-registration test 將 starter-name allocation 的 completion order 誤當 deterministic；只修正 test 為
order-independent set assertion，沒有改 registration production behavior。最終 warnings-as-errors Python suite
**169/169**（44 smoke＋125 RE；audit tests 46/46）、Bun 1.4.5 **35/35（520 expect calls；6
files）**、`npm run typecheck`、ItemShop/archive supplemental tests **7/7**、`audit_coverage.py`、`compileall` 及
asset／packet-matrix／Lua-lineage freshness checks 通過。這只完成 bounded local CLI/config coverage、KDF/currency
consistency 與 test determinism，不新增 handler／改 wire behavior，也不證明官服 BP/SP policy、stock-client 或 subsystem
parity。

2026-12-05 catalog cache-key normalization follow-up：再跑 fail-closed character-storage regression 時，發現
`@lru_cache(maxsize=1)` 對 `load_catalog()`（省略 root，key 為空參數）與 `load_catalog(ROOT)`（明確 root 參數）視為不同
key；`AccountStore.load_all()` 的 implicit call 與 legacy item fallback 的 explicit
call 交替時會互相淘汰快取、重複掃描整套
PAK。現以 public wrapper 將兩種呼叫正規化到單一 cached helper；supplemental regression mock `_scan_vfs`，確認同 root
兩種呼叫只掃一次。相同 sandbox 的 focused corruption test 從 **27.9s** 降到
**1.0s**；這是單項本機測試量測，不是部署效能保證。未改
catalog／價格政策、資產勝出順序或 wire behavior，也不因此新增 protocol issue 或宣稱 client PAK precedence 已知。

2026-12-05 server validation/readability maintenance：直接 `ServerConfig` 驗證抽為
`_validate_server_config(config)`，於 catalog／database 初始化前執行；coverage audit 與 mutation tests 鎖定 KDF
normalization 及此 ordering。`server/` 現為 **7 個正式模組共 13,111 行** （`fs_server.py` 6,323、`protocol.py`
2,553、`storage.py` 1,857、`start_handshake.py` 774、`catalog.py` 623、`p2p_enet.py` 667、`p2p_relay.py` 314）。舊
README 的輪次敘事移到 `docs/review-history.md`；主要 README 改以目前狀態和證據邊界為主。最終驗證：warnings-as-errors
registered suite **170/170**（44 smoke＋126 RE；audit tests 47/47）、item-archive supplemental tests **7/7**、TypeScript
`npm run typecheck`、Bun 1.4.5 **35 pass／0 fail／520 expect calls**、`compileall`、TCP
codec、`asset_inventory.py --check`、packet-matrix／Lua-lineage freshness checks 與本 coverage audit 均通過；完整
source-derived generator chain 重跑兩次，32/32 主要產物 SHA-256 穩定。未新增 stock-client、外網或官方 server evidence。

2026-12-05 Python server readability follow-up：將 P2P endpoint、timer、ENet／relay config validation 從
`_validate_server_config` 提取至
`_validate_p2p_settings(config)`；保留原驗證、執行順序與錯誤行為，仍在 catalog／database／listener side
effects 前完成，未改封包 handler 或 wire format。該次 `server/` 為 **7 個正式模組共 13,119 行**（`fs_server.py`
6,331、`protocol.py` 2,553、`storage.py` 1,857、`start_handshake.py` 774、`catalog.py` 623、`p2p_enet.py`
667、`p2p_relay.py` 314）。

2026-12-05 Python server configuration/readability follow-up：將 CLI option registration 拆成 listener、character/room、
session timers、P2P、storage/auth、match/reporting 六組 helper，`build_arg_parser()`
僅保留 parser 組裝順序；`format_help()`
與重構前 byte-for-byte 相同。將 CLI 到 67 個 `ServerConfig` 欄位的 keyword mapping 集中於
`_build_server_config_from_args()`；驗證呼叫順序與 `ServerConfig(...)` constructor AST 保持不變。`build_arg_parser()`
由 199 行降至
9 行，`main()` 由 151 行降至 85 行；未改 packet handler 或 wire behavior。`server/` 現為 **7 個正式模組共 13,174 行**
（`fs_server.py` 6,386、`protocol.py` 2,553、`storage.py` 1,857、`start_handshake.py` 774、`catalog.py` 623、
`p2p_enet.py` 667、`p2p_relay.py` 314）。最終本機驗證：warnings-as-errors registered Python suite **170/170**（44
smoke＋126 RE；audit tests 47/47；`test_smoke.py` 7,603 行）、item-archive supplemental tests **7/7**，TypeScript
`npm run typecheck` 與 Bun 1.4.5 **35/35（520 expect calls；6 files）** 通過；`audit_coverage.py`、
`compileall`、asset inventory、packet-matrix／Lua-lineage freshness checks、TCP codec 與 259 個 local Markdown links
（22 個文件）均通過。`gen_docs_tables.py` 重生 3 份 TCP/P2P appendices 後 SHA-256
**3/3 不變**；未重跑完整 source-derived generator chain。沒有執行 stock-client、外網或官方 server 驗證；F/M/D/H issue
counts 與 wire behavior 未改。

2026-12-05 Python server formatting/readability follow-up：以根目錄 `ruff.toml` 固定 100 欄格式政策，格式化全部
`server/*.py` 並排序 imports；另將超長協定註解與 docstring 拆行，未改 handler、wire format 或 runtime policy。`server/`
現為 **7 個正式模組共 14,997 行**（`fs_server.py` 7,627、`protocol.py` 2,679、`storage.py` 2,097、`start_handshake.py`
875、`catalog.py` 660、`p2p_enet.py` 688、`p2p_relay.py` 371）；`test_smoke.py` 9,034 行／44 cases。Human-maintained
Markdown prose reflowed at 120 columns while preserving tables; generated matrices, inventories and appendices remain
generator-owned. Post-format verification: warnings-as-errors registered Python suite **171/171**（44 smoke＋127 RE；
audit tests 48/48）、ItemShop/archive supplemental tests **7/7**、TypeScript `npm run typecheck`、Bun 1.4.5 **35/35（520
expect calls）**、`compileall`、TCP codec、完整 `audit_coverage.py`、`asset_inventory.py --check`、
packet-matrix／Lua-lineage `--check`、本地 Markdown table shape scan（54,174 rows／0 mismatch）與設定略過
HTTP(S)／mailto／data links 的本地 link check 均通過；`gen_docs_tables.py` 重生 3 份 appendix 後 SHA-256 **3/3 不變**。
Ruff executable 未安裝，因此未執行也不宣稱 Ruff format/lint 通過。沒有新增 stock-client、外網或官方-server evidence。

2026-12-05 storage readability follow-up: 拆分 `AccountStore.load_all()` 的角色 JSON／技能驗證、角色摘要組裝、owned-item
UID
配置與序列化；主流程保留身分核對、帳戶組裝及單一原子修復交易。Malformed persisted JSON 仍 fail closed；新增 smoke
檢查重複／legacy UID 重鑄、counter 落盤與 reload 穩定。本輪未改 schema、封包、登入政策或伺服器行為。`server/` 現為 **7
個正式模組共 15,058 行**（`fs_server.py` 7,627、`protocol.py` 2,679、`storage.py` 2,158、`start_handshake.py`
875、`catalog.py` 660、`p2p_enet.py` 688、`p2p_relay.py` 371）；`test_smoke.py` 9,099 行／44 cases。

Post-refactor verification: warnings-as-errors registered Python suite **171/171**（44 smoke＋127 RE；audit tests
48/48）、
ItemShop/archive supplemental tests **7/7**、TypeScript `npm run typecheck`、Bun 1.4.5 **35/35（520 expect calls）**、
`compileall`、TCP codec、完整 `audit_coverage.py`、asset inventory／packet-matrix／Lua-lineage freshness checks 均通過；
`gen_docs_tables.py` 重生 3 份 appendix 後 SHA-256 **3/3 不變**。22 份專案 Markdown 的 table-shape scan 無欄數不符，
local link check 通過（HTTP(S)、mailto、data links 略過）。Ruff executable 未安裝，因此未執行也不宣稱 Ruff format/lint
通過。這些是目前 checkout 的本地證據，不替代 Windows/Wine stock-client、外網或官方 server 驗證。

2026-12-05 clientoption Ready-policy wording follow-up：更新 `ServerConfig.require_ready` 註解與 `--require-ready` CLI
help，明列 effective `m_Readybutton` 必須逐 client runtime-confirmed nonzero，且 `.opt` 內容不算確認；loopback smoke
註解不再把「stock clientoption 全 0」當事實。新增 AST audit／mutation regression 鎖住 `False` default、`store_true`
opt-in 與 CLI runtime-evidence threshold。僅修正文案／audit，不改 wire behavior；沒有新 runtime flag evidence。本輪後
`server/` 現為 **7 個正式模組共 15,059 行**（`fs_server.py` 7,628、`protocol.py` 2,679、`storage.py` 2,158、
`start_handshake.py` 875、`catalog.py` 660、`p2p_enet.py` 688、`p2p_relay.py` 371）；`test_smoke.py` **9,100 行／44
cases**。本地 server default 仍是不要求 Ready；只有全員 effective flag 經 runtime 確認後才應啟用 `--require-ready`。

2026-12-05 TypeScript room-settings port and parity-ledger follow-up：加入 `6031` settings refresh、`6032` room
size/game-mode update、`6040` private map-cycle control，並把 default room size/map ID/map cycle 接入經驗證的
`ServerConfig` 與 CLI。保留 Python handler 的兩種 `6032` 形狀、候選大小限制、team-capacity rejection、slot repacking、
Ready reset、mode/sub-mode normalization、`6033/8024/8002` 更新次序、`6040` zero-direction no-op 與 off-cycle map
stepping。新增 direct-room regressions；`npm run typecheck` 通過，Bun 1.4.5 **38/38（620 expectations；6 files）**
通過。新增 [`docs/typescript-port-ledger.md`](typescript-port-ledger.md) 記錄功能／資料／政策對照與 Python runtime
刪除門檻。這些是本機 TypeScript 實作測試，不是 stock-client、外網或官方-server 驗證；未刪除 Python runtime，Ready-policy
門檻維持不變。

2026-12-05 cross-port request-shape／TypeScript title-route revalidation：`tcp_layouts.json` 的 C2S `6031` 三筆 sender
records 均為 4B，`6173`／`6175` 各一筆均為 33B；Python `6031` 固定長度 guard 與 TS room regression 現只接受
source-derived shape，短／長請求均有本地 no-response 覆蓋。已移植的 TS `6173→6176` 房名變更加 lobby `8002(2)` 刷新、
`6175→6174` 隊名廣播，對照 Python reference 的 CP950 truncation／Python whitespace strip、chief／playing gate 及 33B/41B
builder offsets；user-authored title 不進 log。Route audit 對帳 Python AST `on_<PID>` 113 IDs、TS explicit numeric
routes 32 IDs、Python-only 81 IDs 並鎖完整差集；81 是 route-set difference，不是 81 個已證實功能缺陷。重跑後 F/M/D/H
仍為 112 IDs／30 未結案；stock-client、官服與 runtime evidence 未新增。`server/` 現為 **7 個正式模組共 15,068
行**（`fs_server.py` 7,637、`protocol.py` 2,679、`storage.py` 2,158、`start_handshake.py` 875、`catalog.py` 660、
`p2p_enet.py` 688、`p2p_relay.py` 371）；`test_smoke.py` 9,122 行／44 cases。2026-12-05 本地收尾驗證：warnings-as-errors
registered Python suite **172/172**（44 smoke＋128 RE；audit tests 49/49）、supplemental item-archive tests **7/7**、
`item_archive_join.py`、`py_compile`、TypeScript `npm run typecheck`、Bun 1.4.5 **40/40（690 expect calls；6 files）**、
完整 `audit_coverage.py`、asset inventory／packet-matrix／Lua-lineage freshness checks 與 TCP codec 均通過；完整
source-derived generator chain 連跑兩次，32/32 index／generated-doc／sidecar outputs SHA-256 一致；Markdown
link/anchor/table audit（`markdown-it` 15.0.3＋`github-slugger` 2.0.0）覆蓋 23 份 authored Markdown、286 個
destinations、120 個 fragments（115 個 source-line、5 個 heading/HTML anchors）、134 張表／54,028 rows，無失效
path／fragment／欄數；另以 custom whitespace scan 覆蓋 99 個 authored text files，0 trailing spaces/tabs。兩項均排除
ignored `node_modules/`／extracted inputs。此前 2026-12-05 的 dated notes 保留為歷史快照；本段只記本輪重驗，不把 local
evidence 升格為 stock-client、官方 contract、runtime／外網相容或未知已窮盡的證明。

CP950 cross-runtime compatibility follow-up：對照 Python `cp950` 與 TypeScript 目前使用的 `iconv-lite` 0.6.3，65,792
個單／雙 byte decode inputs 中有 249 個差異（全為 `C6xx`／`C7xx`）；Python 嚴格 encoder 的 13,879 個可編碼 Unicode
scalars 中有 260 個輸出差異（258 個 iconv-lite fallback 與 2 個 encoder alias 選擇）。新增 `cp950-overrides.ts`，讓 TS
decode／encode 及 strict password、account-name、config validation 對齊 Python codec；房間標題 `6173→6176` regression
使用 `C6A1`（U+30FE）驗證不再變成 replacement／`?`。Exhaustive local differential comparison：65,792/65,792 decode
inputs、13,879/13,879 encodable scalars，另加 126,990 個含差異 pair 的 3-byte context sequences，均完全符合 Python；
`npm run typecheck` 通過，Bun 1.4.5 **40/40（690 expect calls；6 files）** 通過。Coverage audit 掃描 26 個 TypeScript
files，0 個常見 unfinished-code 命中。此項只更正 TypeScript 對 Python reference codec 的本地相容性；不證明 stock-client
使用相同 codec，不更動 Python server、PID inventory、handler set 或官方 wire contract。

2026-12-05 TypeScript starter-template configuration cross-port follow-up：將 TypeScript `ServerConfig` 的 local starter
type／position／height 接至 bounded CLI（`1..5`／`0..2`／`160..200 cm`），並在 direct config 與 account-storage
建立路徑做同一範圍驗證。新帳號建立與 startup-backfill 的既有空帳號依 type 1–3／4–5 選取 item vectors，將 `char_type`、
height、position、`items_json` 及 `owned_items_json` 同步寫入各自原子交易；
`autoCreateCharacter=false`／`--no-auto-create-character` 不補空帳號，已有角色的帳號保持不變。這不是完整 Win8/Win9
character lifecycle。vectors 是目前資產過濾 Python `default_items(1..5)` 的 checked-in TypeScript snapshot，coverage
audit 會於執行時逐型別重算對照，並核對 Python/TypeScript defaults、bounds、config/server/store wiring、tests 與 port
ledger；不會改成未移植的動態 TypeScript catalog。新增五種 type 的 outfit／欄位／owned-item regression、
existing-empty-account startup recovery、auto-create opt-out、無效 direct-store template fail-before-account-write、CLI
合法/非法 bounds 及 mutation guards。warnings-as-errors registered Python suite **172/172**（44 smoke＋128 RE；audit
tests 49/49）、ItemShop/archive supplemental tests **7/7**、TypeScript `npm run typecheck` 與 Bun 1.4.5 **43/43（764
expect calls；6 files）** 通過；heuristic source-shape scan 現掃 27 個 TypeScript files、0 findings。
這只結清此項已確認的 local TypeScript configuration/bootstrap parity；不新增 F/M/D/H IDs，
不證明官方角色模板、stock-client runtime／外網相容，
也不結清完整 character lifecycle、catalog parity 或既有 30 個未結案 issue。

2026-12-05 後續清冊／freshness 對帳：重建並二次 `--check` 後，當前 asset inventory 為 **2,749 client-origin
files／2,481,165,787 bytes**，其中 **811 個 PGFN v2 archives／46,369 entries**、**1,938 loose files／476,886,337
bytes**；family／path／duplicate 統計仍為 101／43,683／1,156 groups（3,842 references；525 byte-identical、631
differing）。重生了 `tools/re/asset_inventory.json` 與附錄 D，將 Chapter 13 的舊 2,759／1,948 數字改為 current
snapshot。Markdown link/anchor/table audit 重跑為 23 份文件、286 destinations、120 fragments（115 source-line、5
heading/HTML）、134 tables／54,016 rows，0 path／fragment／column-width errors；此前記載的 54,028 是 refresh 前的 parser
snapshot。差異的精確輸入檔案來源未能由先前輸出復原，故不推斷十個檔案是刪除、改名或 scope 變更。完整本地刷新後 Python
172/172、supplemental item-archive 7/7、TypeScript typecheck、Bun 43/43（764 expect calls）、
coverage／asset／packet／Lua freshness、py_compile、TCP codec 均通過；仍未取得 stock-client／官服／外部 runtime 證據，
亦不宣稱 unknowns 已窮盡。


2026-12-05 M-06/M-07 Room crosswalk follow-up：靜態反編譯與 sender metadata 對帳確認 `sub_825E40` Room `/invite` PID
`4003` 為 19B `{i32 mode @0, char[15] target @4}`，該 slash sender 只產生 mode 0/1/2；同 PID 其他 15B／19B senders（含
mode 4）仍不推定為同一交易。Python parser 僅接受此 exact shape，Room handler 對同頻 Lobby 目標降級送 `5002 type=3`，
不是原生好友邀請 UI `3505/3506`；`5503` 亦鎖 exact 15B／非空目標。新增 loopback 覆蓋合法模式解析、錯長／錯
mode／空目標／跨頻拒絕、kick 邊界，以及 M-07 legacy 密碼限制：Lobby `8002 @45` 明文由 client-local `strcmp` 比對，而
`8005{0, room_no}` 的 8B join 不含密碼，local server 因而不能獨立驗證。這些是靜態 RE 與本地 regressions，不是
stock-client/runtime capture 或 official server contract；原生 invite UI、其他 sender 語義與 M-15 仍未結案。`server/`
現為 **7 個正式模組共 15,101 行**（`fs_server.py` 7,650、`protocol.py` 2,699、`storage.py` 2,158、`start_handshake.py`
875、`catalog.py` 660、`p2p_enet.py` 688、`p2p_relay.py` 371）；`test_smoke.py` 9,208 行／45 cases。warnings-as-errors
registered Python suite **175/175**（45 smoke＋130 RE；audit tests 50/50）、supplemental item-archive tests **7/7**
均通過；source-derived generator chain 連跑兩次，37/37 generated/index/sidecar outputs SHA-256 穩定；sidecar、asset
inventory、packet-matrix、Lua-lineage freshness checks、TCP codec 與 `py_compile` 通過。沒有新增 stock-client、runtime、
外網或官方 server 證據，也不將本地 password-bypass regression 描述為官服已確認行為。

2026-12-05 PID `20000` heartbeat parser follow-up：`tcp_layouts.json` 保留一筆目標版 sender record（len=0、條件式約每 20
秒發送）；本地 `on_20000` 僅在空 body 時回 `20001{0B}`，非空 body debug-log 後忽略，不回覆、不改狀態。Loopback 以
pre-auth 1B／4B malformed no-ACK、空 body ACK，以及 Lobby malformed no-ACK／帳號與 stage 不變、25 次正常 ACK 覆蓋。
這是依靜態 sender 形狀設立的本地 parser policy，不證官服接受規則、stock-client malformed behavior 或其他版本相容；未結案
issue／外部證據缺口不因而減少。`server/` 現為 **7 個正式模組共 15,110 行**（`fs_server.py` 7,659、`protocol.py` 2,699、
`storage.py` 2,158、`start_handshake.py` 875、`catalog.py` 660、`p2p_enet.py` 688、`p2p_relay.py` 371）；`test_smoke.py`
9,240 行／45 cases。本輪 registered warnings-as-errors Python suite **175/175**（45 smoke＋130 RE；audit tests 50/50）、
supplemental item-archive tests **7/7**、TypeScript `npm run typecheck` 與 Bun 1.4.5 **46/46（842 expect calls；6
files）** 通過；`audit_coverage.py`、`py_compile`、9/9 text sidecars、asset inventory、packet-matrix／Lua-lineage
freshness checks、TCP codec self-test、authored whitespace audit 與 `git diff --check` 亦通過。未取得 stock-client、
官服或 runtime 新證據；非 ✅ issue 集合不變。

2026-12-05 PID `6008/6010` malformed-shape follow-up：`tcp_layouts.json` 的目標版靜態 records 對應 `6008` 兩個 4B sender
與 `6010` 四個 21B sender；本地 handler 僅接受精確 payload 長度，其他長度 warning/drop、無 reply／無狀態變更。Loopback
以 `6008` 0／3／5B 與 `6010` 0／4／20／22B malformed cases 驗證 no-reply/state stability；合法 `6008` 仍回 `6007`，合法
21B `6010` 即使帶非零 opaque tail 仍進既有 `6009` 分支。`6010` tail 內容不作驗證。這只界定本地 parser policy；不證官服
request contract、stock-client malformed behavior 或 runtime reachability，F/M/D/H issue 計數與外部證據缺口不變。
`server/` 現為 **7 個正式模組共 15,124 行**（`fs_server.py` 7,673、`protocol.py` 2,699、`storage.py` 2,158、
`start_handshake.py` 875、`catalog.py` 660、`p2p_enet.py` 688、`p2p_relay.py` 371）；`test_smoke.py` 9,306 行／46
cases。warnings-as-errors registered Python suite **178/178**（46 smoke＋132 RE；audit tests 52/52）；新增的 M-19
cross-document evidence guard、6008/6010 regression、coverage audit 與 `py_compile` 均通過。未取得 stock-client、
runtime、外網或官方 server 新證據。

2026-12-05 D-17 settlement readability/policy follow-up：將結算整理為獨立的 report-clamp、bounded-score、outcome 與
per-player credit helpers；凍結實際 P2P Host 身分至延遲結算。Host 的個人 `7072` 得分先套 `2×cap` 再套隊分上限，
並在收集寬限及結算持久化期間拒絕新開局，避免覆寫 pending roster/report snapshot。
`7072` 是逐人自報；本地邏輯不做 ±6 Host/Client
交叉核對或非 Host 共識 fallback，也不宣稱權威比分。新增兩個 smoke regressions，涵蓋 elected Host 與 room chief 不同、
team-cap 次序，以及寬限窗開局拒絕。`server/` 現為 **7 個正式模組共 15,194 行**（`fs_server.py` 7,743、
`protocol.py` 2,699、`storage.py` 2,158、`start_handshake.py` 875、`catalog.py` 660、`p2p_enet.py` 688、
`p2p_relay.py` 371）；`test_smoke.py` 9,429 行／48 cases。

2026-12-05 persistence diagnostics／asset-scope follow-up：再次逐一檢查 Python cleanup 中的 swallowed
exceptions 時，發現 `AccountStore.close()` 既忽略 `wal_checkpoint(TRUNCATE)` 的 busy result，也吞掉 SQLite
checkpoint errors；現在會對 busy、no-status 與 SQLite-error paths 發不含 DB path／exception text 的 warning，並照常
關閉連線。F-28
`_run_store_write()` 的 cancellation drain 原只取回 worker exception 以避免未取用警告，會悄悄掩蓋 cancelled
save 的背景寫入失敗；現只記錄 exception class、不輸出 exception text，`save_async()` 仍恢復 dirty marker，之後可重試。
Loopback regression 覆蓋成功／busy／無 status／error 四種 checkpoint 結果，以及取消後 worker failure 的隱私日誌與 dirty
retry。此為本地可靠性／可觀測性修正，不變更 wire behavior 或 F/M/D/H 狀態。

完整生成鏈期間第一次發現 `asset_inventory.py` 將 Ruff 建立的 5 個 `.ruff_cache/` 檔案誤列為 client-origin files；此為
scanner scope bug，非 client asset corpus 增減。現將標準 tooling/cache/virtualenv directory components 加入排除集合，
以 regression 覆蓋 `.ruff_cache`、其他 cache、build 與 virtualenv dirs，重生後回到 **2,748 files／811 PGFN v2
archives／46,369 entries／1,156 duplicate-path groups**，不再列出 `.ruff_cache`。`server/` 現為 **7 個正式模組共
15,255 行**（`fs_server.py` 7,778、`protocol.py` 2,699、`storage.py` 2,164、`start_handshake.py` 875、`catalog.py`
660、`p2p_enet.py` 708、`p2p_relay.py` 371）；`test_smoke.py` **9,709 行／48 cases**。

最終本地驗證：warnings-as-errors Python suite **180/180**（48 smoke＋132 RE；audit tests 52/52）、supplemental
item-archive tests **7/7**、TypeScript typecheck 與 Bun 1.4.5 **46/46（842 expect calls）**、`audit_coverage.py`、
py_compile、asset／packet-matrix／Lua／sidecar freshness checks、TCP codec，以及 Ruff README-prescribed
format/select gates、`ruff check server tools/re --select F`（0 findings）與 Markdown link/table audit 均通過。
`ruff check server tools/re --select ALL` 的 exploratory scan 有 **15,500 diagnostics**；這不是 README gate，也
不是產品缺陷數；未盲目 autofix，不宣稱 full-Ruff clean。
source-derived generator chain 連跑兩次，32/32 selected index/generated-doc/sidecar outputs SHA-256 穩定。
沒有新增 client/server wire semantics；
112 F/M/D/H IDs／30 個非 ✅ blockers 與所有 external/runtime evidence boundaries 維持不變。