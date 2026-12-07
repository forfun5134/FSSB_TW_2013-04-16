# FreeStyle TW 2013-04-16 網路協定逆向工程文件

本目錄記錄台服《FreeStyle 街頭籃球》**2013-04-16** 客戶端（`FreeStyleU_DEVM.exe`）的網路通訊協定逆向結果。
所有結論均以倉庫內的 **PE 執行檔機器碼（`objdump`）** 與 **Hex-Rays 9.5 反編譯輸出（`FreeStyleU_DEVM.exe.c`）** 交叉驗證，並由 `tools/re/` 下的可重現靜態分析腳本自動抽出封包表。

> **狀態**：第一～三階段（協定逆向與文件化；啟動參數、角色槽位、頻道列表與換服進大廳〔06 章〕；房間列表、建房／進房、房長設定、`/kick`、離房與 `8107`/`4002` 回房／回大廳〔07 章〕）、**第四階段伺服器端鏈路**（`32100..32115` 開局 P2P 控制交握＋ENet 1.1 變體 UDP STUN／RTT＋最終 Host 評選＋對稱 NAT 透明 UDP relay〔03 章 §1〕；比賽自然收尾 `7051`/`6200`/`7012 → 8107{0}` 與教學／AI TCP 封包〔05 章 §9〕）、**M-14 SQLite 持久化與 PBKDF2 密碼驗證（06 章 §8；R13 schema v2）**，以及**第十一～十四輪伺服器實作批次**均已落地於 [`server/`](../server/)；R14 收口 P2 與 M-19 精選主鏈，完整 32 個 TCP/UDP loopback smoke tests 通過（`-W error::ResourceWarning`，耗時待本輪完整測試結果更新）：
> - **第十一輪 P1-A**：`8002 @12` 房間隱形勘誤（F-31）、`6033 @16/@20`（F-34）、`8006`/`6009`/`6025` 錯誤碼（F-32/33）、`chat_type=12` 正規化與聊天限流（F-35）、封死未認證後門與 `ticket37` 每次登入輪替（F-17）、即時停權（F-25）、P2P Host 離場終局（F-18）、空角色保護（F-24）、命名與 Big5 截斷校驗（F-21/29）、明交握 `len==0`＋C2S 長度上限（F-22/H-28）。
> - **第十二輪再三交叉確認**：修復 `8064` 對一般玩家 `0x596B4D` NULL 解參考必崩與 Result `7012→4001/8007` 競態（統一回 `4002{0}`，F-36）、Lobby/Room `CObserverSystem` `op=3`／完整 `op=1` 頭像生命週期（F-37）、大廳 GM `/kick`（F-38）、UDP relay 空白名單與 ENet half-open 洪泛防護（F-39）、`32103` 位址綁定防打洞反射（F-40）、拒絕開局／交握中止 `6025{-8/-1/-2}` 解鎖房長 `Room+1853`（F-41）、H-13 超時 CLI。
> - **第十三輪 R13（P1-B／P1-C 主鏈＋M-17 結算）**：新增 [`server/catalog.py`](../server/catalog.py)（掃全 811 `.pak` 三重資產過濾：**2,133** 道具、**232** 技能／訓練、**584** `curse.txt` 禁詞，H-22 ✅）與 **schema v2**（`COLLATE NOCASE` 原地遷移、逐角色 BP/SP、持有道具 uid≥`100_000`、已學／已裝技能、EXP／勝敗／統計）；完成 **M-16 真實創角主鏈**（`8716/8051/8043/8036/6201`＋`--no-auto-create-char`＋`char_name_error_code`）、**M-18 角色管理核心**（`8498` 刪角閘門、`8038→8039` 刪角、**`6393` 輪播聚焦勘誤〔修復誤刪角〕**、`8307→8308{120,0}` 8B PCBang 回覆、`6211→6212{-1}`、`8310→6222+6220`）、**M-11 商城／背包／技能 14 PID 主鏈**（含 `6068 @93` 閘門、官方 `6069 {op,-1|coin@4,code@8}` 雙格式相容、`6070` ItemShop 16B `{op,rc,code,-1}` 與 MyItem `item_code` 同槽先脫後穿鏈、交易後 `6077`＋`6011`、前置技能 `-3`＋`req_id`、`6118` 後補推 `6116`）、**M-17 比賽結算**（`7072` 80B 嚴格驗證、`--request-stat-report` 選配 `7071`、D-17 秒數／數據／Host 夾取、`settled_seq` 冪等入帳 EXP/BP/W-L 並推 `6077`＋`6017`/`6011`），以及 **F-23 ✅、F-26 ✅（`6053→6054` 17B＋`8002 @45` 明文）、F-27 ✅（`5505→5506`、`40002`）、F-28 ✅（快照＋`to_thread` 非阻塞存檔、`ticket` 不覆寫、timeout 統一）、D-05 ✅（店內 `5002 type=3`）、H-15 ✅**。
> - **第十四輪 R14（P2／M-19 精選主鏈＋H 收口）**：共用頻道房間排序、頁碼／游標切片；新版 `3001→3002`（四 filter index、候房 wait-only、逐 frame `3450{kind+1}` ack）、`3007→3008`、`8029` 新 tab 安全刷新，kind=1 球隊頁籤與一般房增量隔離，嚴守 D-19 不送新版 `8002 begin`；Room `5060→5061` 快捷裝／卸、房長 `8750→8751` 並以 `8024 @92` 同步觀戰、`6040{0}` 靜默 no-op；商城 GM op=1/4/5 即時 `6077`＋`6011`。新增 `--channels-json`、`--initial-bp/--initial-sp`、統一 `MAX_CHAR_LEVEL=45` 與 `INITIAL_ACCOUNT_UID`；新增 4 個 R14 測試。
>
> **全量對帳（R14 基準，詳 [08 章](08-audit-gaps-and-hardcoding.md)）**：`server/` 7 個正式模組共 **9,630 行**，`ServerConfig` **49/49 欄接 CLI**；客戶端 **414 個常數 C2S PID** 中 **104 個有靜態 handler**（其中 **27 個為純記錄／no-op ack／固定政策或降級**，77 個具業務狀態變更；另加動態 `on_32118` 共 **105 個 `on_*`**），**310 個完全無 handler（74.9%；主流程 70＋周邊 240，264／46 有無鄰近 S2C）**。累計 **F-01..F-41（39 ✅／2 🔶）**、**M-01..M-19（5 ✅／11 🔶／3 ⚠️）**、**D-01..D-19（10 ✅／1 🔶／8 🔍）**、**H-01..H-29（18 ✅／3 🔶／8 ⚠️）** 與 15 列／17 個 BSS 位址旗標。**下一步**：優先做 **M-15 真實 Windows 客戶端實測**（創刪角、商城換裝、密碼房、整場比賽與 Result EXP 動畫 D-15），再補 F-19 Room GM `op=4/5` 本地 mgr 刷新、F-20 剩餘 `room_filter`、M-19 技能擴充槽／配對等分支及 M-16／M-18 其餘分支。

## 文件導覽

| 章節 | 內容 | 關鍵結論 |
|---|---|---|
| [01 — TCP 傳輸層與封包編解碼](01-tcp-transport.md) | `CTCPClient`、握手 `10/11/12`、滾動 XOR、非對稱 8B 標頭、心跳與 Observer 通道 | C->S 與 S->C 的 **8B 標頭位元組排列不同**；`12` 仍為明文；完整 Python codec 見 [`tools/re/tcp_codec.py`](../tools/re/tcp_codec.py) |
| [02 — 啟動、登入與多伺服器拓撲](02-login-and-topology.md) | `Option.ini`、三組 `(IP,port)` 重連快取、`1003/1023→1004`、`6385→1024`、`6134/6099/6008/15401/6010→6009`、`15001` | `1004` 成功長度 `77 + 8*cnt`；`-50` 附帶 128B 自訂錯誤訊息；`1003` 前 205B 欄位表（選角／頻道流程已修正，見 06 章） |
| [03 — P2P 傳輸層](03-p2p-transport.md) | TCP `32100..32118` 控制、RakNet 3.x、**ENet 1.1/1.2 混合變體**、NAT 打洞、`CPacketComposer` 5B 標頭 | 所有遊戲封包硬編碼 **Reliable**；ENet **不是**標準 1.3（前置 LE `u32 connectID`、無 sessionID/checksum）；自訂 f16 **預設關閉**；**Room 層長度已勘誤**（`32102/32114`=22B、`32112`=44B、`32106`=`8+51k` B）並已實作於 `server/p2p_enet.py`＋`server/start_handshake.py`；**雙向打洞皆 0 時自動改走 `server/p2p_relay.py` 重打洞** |
| [04 — TCP 封包家族與分派架構](04-tcp-packet-families.md) | 116 個 dispatcher、1,242 個綁定、各 ID 區段歸屬、聊天、球團/錦標賽、**72 個無直接讀取 S->C 分類** | `min_len == 0` **不代表空封包**：分為「真空通知 / 轉 UI vslot[40] / 間接佇列」三類 |
| [05 — P2P 球局訊息協定](05-p2p-game-protocol.md) | Host 權威模型、`1101..1103` 生命週期、`1000/6501` 移動、`1007` 投籃、`1300` 球權、`66xx` 賽事流程 | 以 Lua `"call_*"` 字串精確錨定 `6602` 開球、`6606/6614/6615/6618/6630` 各類違例、`6661` 投降、`6601` 結算；**§9 新增 Game 收尾 TCP 鏈（`7051→7052`、`6200`/`7012` 全員表決→`8107`）與 `8213/8263/8802/4131` 回覆** |
| [06 — 啟動參數、分流／角色選擇與換服進大廳](06-launch-channel-lobby.md)（含 §8 M-14 SQLite 持久化與帳號管理） | 命令列參數、Slot A/B/C 讀寫端、`1004` 三種層級格式、`6134→6135→6099⇄6100` 角色槽、`6008→6007` 頻道列表、`15401→15402→6010→6009`、`6121→6122→6081→6082`、`6385→1024`、`6017` 玩家列表 | 直接用 `FreeStyleU_DEVM.exe 127.0.0.1:10001` 啟動手動登入；`6009` 成功只回 39B Slot B 轉址；`6017 @53 char_type` 必須 `1..5` |
| [08 — 審計盤點：缺失、有疑慮與硬編碼](08-audit-gaps-and-hardcoding.md) | 全量總覽儀表板（§0.1）、F-01..F-41 錯誤表、M-01..M-19 子系統缺口、M-11 交易鏈 RE 定案＋R13 wire 勘誤（§1.4）、全量 **310** 個未處理 C2S PID＋**27** 個記錄／降級 handler 對帳（§1.5，R14 更新）、D-01..D-19 疑慮、H-01..H-29 硬編碼與 15 列／17 個 BSS 位址旗標、Stage 4 開局交握鏈（§2.1）、路線圖（§4） | **截至第十四輪（R14）**：F 共 41（**39 ✅／2 🔶**）、M 共 19（**5 ✅／11 🔶／3 ⚠️**）、D 共 19（**10 ✅／1 🔶／8 🔍**）、H 共 29（**18 ✅／3 🔶／8 ⚠️**）；客戶端 414 常數 C2S PID 中 **104 個有靜態 handler（27 個記錄／降級）、310 個無 handler（主流程 70＋周邊 240）**；R14 完成新版房間列表／快捷背包／觀戰／D-19 防崩，以及 H-02/11/12/20/23，`ServerConfig` 49/49，新增 4 個 R14 回歸測試（**32/32 全綠，50.083s，`-W error::ResourceWarning` 未觸發 ResourceWarning**） |
| [07 — 房間生命週期](07-room.md) | `8001→8002` 房間列表、`8005→8006`（13B）開／進房、`6018/8023→8024+6041+6033+6017`、換隊 `6020→6021`、Ready `15301`、離房 `8007/4001/8063→4002`、開局 `6022→32100..32115→6025`、`8107`（回房）／`4002`（回大廳；`8064` 必崩勿用） | `objdump` 證實開房 `8005` 只送 **4B**；必須等 Room OnInit 送 `6018` 再推房間封包；`15301` **沒有** `15302` 回覆；房長設定 `6040/6031/6032/6173/6175` 與 `/find`/`/invite`/`/kick` 已補齊；`6022` 預設先跑開局交握，Host `32113`＋各 Client `32115`（`32114` state 6）全就緒才送 `6025{0}` |
| [附錄 A — TCP C->S 總表](appendix-tcp-c2s.md) | 414 個常數 PID（954 發送點、928 靜態長度） | 自動產生；含 payload 長度、發送 VA/行號、寫入欄位摘要 |
| [附錄 B — TCP S->C 總表](appendix-tcp-s2c.md) | 501 個 PID（0 未解析、0 空 handler） | 自動產生；含綁定層、handler VA/行號、最小讀取下界、無讀取分類 |
| [附錄 C — P2P 總表](appendix-p2p.md) | 111 個 PID（exact 81、no_counterpart 29、relay_verified 48） | 自動產生；含方向、Decomposer 讀取序列、交叉驗證旗標 |

## 信心度分級標準

文件中每項結論標示以下信心度之一：

- **已驗證**：同時符合 (a) 反編譯控制流與 (b) `objdump` 機器碼（或明確字串/Lua 呼叫錨點 + 收發雙方 Decomposer/Composer 一致），無已知矛盾。
- **結構已驗證**：欄位偏移、型別寬度、長度已由收發雙方或指標運算確認，但欄位的業務名稱（例如某個 `u32` 是 VIP 等級還是登入類型）尚未完全確認。
- **部分**：已由所屬 `CInterfaceLayer_*` 類別、錯誤訊息 `T_MSG_*` 或字串推定用途，但尚未逐欄位驗證所有分支。
- **推定／待驗證**：僅有間接證據，需實際封包錄製（pcap）或動態測試確認。

## 逆向方法論與除錯陷阱

1. **PE 對映**：`FreeStyleU_DEVM.exe` 為 i386，ImageBase `0x400000`；本體 `.text` 起始 `0x401000`，`.rdata` `0x106D000`，`.data` `0x1181000`。本體主要區段滿足 `file_offset == VA - 0x400000`（可用 `tools/re/pe.py` 查詢）。
2. **Hex-Rays 9.5 已知誤導**（均已用機器碼排除）：
   - 自動命名錯置：`0x00C733E0`/`0x00C73400` 被標成 RakNet 名稱，實為 `CTCPPacketCoder` 的布林開關 setter。
   - 有號/無號位移：`sub_C73480` 的反編譯型別為 `int`，機器碼實為 `shr`（邏輯右移）。
   - `sub_AEECC0`（TCP `32112` `@4!=0` HSServer `'5'` handoff 分支）：出現 `local variable allocation has failed`，區域變數型別不可信；外層 `sub_83E120`（44B）、`@4==0` Host 分支 `sub_AEEA20` 與 `sub_AEDDB0`（45B `'5'`＋11×i32）已驗證。**玩家 Host 模式 Client 走 `32114`→state 6（`sub_AEDD10`）→`32115`**。
   - 可靠性參數：`sub_A1A8D0` / `sub_A57890` 機器碼直接 `push 1`，忽略呼叫者傳入的 reliability。
   - `sub_A424B0`（自訂 f16 解碼）：反編譯指數偏差值錯誤，機器碼確認 bias 為 `7`。
3. **游標差分陷阱**：在 `analyze_tcp.py` 中推導發送長度時，`&arr[k] - &arr[0]` 必須依 `(T*)var` 轉型與陣列元素型別縮放（例如 `1003` 的 246B 與 226B 分支），否則會產生負長度或錯估 20B。

## 重現分析（Reproducibility）

工具皆為純 Python 3 標準函式庫（不需 `pefile`、IDA 或外部套件）：

```bash
# 1. 重新建立索引（若尚未產生 index.json）
python3 tools/re/build_index.py

# 2. 重建 TCP / P2P 綁定與 payload 佈局（各約 4~30 秒）
python3 tools/re/build_inventory.py
python3 tools/re/build_tcp_report.py
python3 tools/re/analyze_p2p.py

# 3. 重新產生附錄 A/B/C
python3 tools/re/gen_docs_tables.py

# 4. 驗證 TCP 加解密參考實作（雙向 roundtrip + replay 拒絕測試）
python3 tools/re/tcp_codec.py

# 5. 執行伺服器的 TCP/UDP loopback 端到端冒煙測試（28 個測試案例）
python3 -W error::ResourceWarning -m unittest server.test_smoke -v

# 6. 啟動本機私服（預設 0.0.0.0:10001，轉址 IP 127.0.0.1）
python3 -m server.fs_server --port 10001 --advertise-ip 127.0.0.1
```

查詢單一函式或交叉引用：
```bash
python3 tools/re/show.py 72AF20       # 顯示函式反編譯碼（附行號）
python3 tools/re/xref.py C6E600       # 誰呼叫了 TCP 發送函式
python3 tools/re/str2pid.py           # 由錯誤字串反查封包 PID
python3 tools/re/switchwalk.py 80D250 # 追蹤 jump-table / cmp 鏈將 case 值綁定到子函式
```

## 後續實作伺服器時的已知缺口（Known Gaps）

> **R14 更新**：R13 完成 **M-16 創角、M-18 角色管理、M-11 商城／背包／技能主鏈＋schema v2、M-17 結算入帳**；R14 再完成 **M-19 新版房間列表／建進房、Room 快捷裝卸與觀戰開關**、`6040{0}` no-op、商城 GM 即時刷新及 H-02/11/12/20/23 設定收口。相關伺服器主鏈均有 loopback 回歸測試（見 [08 章](08-audit-gaps-and-hardcoding.md) 與 [`server/README.md`](../server/README.md)）；下列為仍待實機或後續擴充的項目：

1. **UI vslot[40] 子命令結構**：`6306/6308/6311/6317/6341` 等球團／商店／大廳同步封包，實際欄位由目標視窗的 vslot[40] 讀取。
2. ~~**`6009` 完整角色資料**~~（**已結案，見 06 章 §5**）：`6009` 成功為 **39B Slot B 轉址**；大廳玩家外觀／道具由 **`6017`（op=1，150 + 4*item_cnt B）** 承載。
3. ~~**Slot A/B/C 的寫入端**~~（**已結案，見 06 章 §2**）：Slot A = `sub_727FB0`、Slot B = `6009`、Slot C = `9185`。
4. ~~**`40000`、`8082→8083`、房間清單與建房／進房流程**~~（**已結案，見 06 章 §6 與 [07 章](07-room.md)**）：`40001→40000`（`sub_AE81E0`）為 GM／除錯數值指令（op 1..11；op 10 無 `break` 需 16B）；`8080→8081`（4B）／`8082→8083`（12B）為房間列表排序／篩選；`8001→8002`（`sub_719430`）為 20/101/8/4B 房間串流；`8005→8006`（13B）開／進房後由 Room OnInit 的 **`6018`/`8023`** 觸發 `8024`（**105B**）+ `6041`（4B）+ `6033`（24B）+ `6017` 名單。
5. ~~**`32100..32115` 開局 Host 選舉與 ENet STUN**~~（**已實作，見 [03 章 §1](03-p2p-transport.md)**）：`server/start_handshake.py`＋`server/p2p_enet.py` 已完成 ENet `net_type=2` 開局交握（選出的 Host 為其中一位玩家的客戶端，負責權威模擬）。**已補齊**：對稱 NAT 打洞失敗時的伺服器端透明 UDP relay（`server/p2p_relay.py`）與 Game 階段尾端 TCP 封包（`6200`/`7012`/`7051`/`8063`/`6085`/`8213`/`8263`/`8802`/`4131`/`6028`/`6029`）。**剩餘**：可選 RakNet（`net_type=0`）STUN 與 P2P `1001..1060` 動作語義對照（供除錯與錄影分析）。
6. **真實客戶端驗證（M-15，最高優先）**：`tools/re/tcp_codec.py` 與 `server/test_smoke.py`（32 tests）已通過協定自洽與 loopback 端到端測試；仍需在 Windows／Wine 下以 `FreeStyleU_DEVM.exe 127.0.0.1:10001` 實連 `server/fs_server.py`（詳見 [`server/README.md`](../server/README.md)）走查創刪角（含 `--no-auto-create-char`）、商城四層購買與同槽換裝、密碼房本地 `strcmp`、`room_no>=10` 翻頁、整場 Host 權威球賽與 `--request-stat-report` 結算演出（D-15/17），並依 `-v` 記錄的 `UNHANDLED C->S pid=...`（現存 310 個常數 PID）逐一補齊。
7. **R14 後續殘餘與周邊子系統**：官方 Result EXP 動畫／`PopupLevelup` 觸發鏈（`sub_A2EAD0`/`sub_A2EB60`，D-15）；Room GM `40001 op=4/5` 本地 mgr 即時刷新（F-19）；`room_filter` 篩選尚未套用至 `on_8001`（F-20）；送禮 `6073`／`6079{3}` 與期限裝販售（M-11）；技能擴充槽 `6880..6897`、自動配隊／匹配／合作及特殊角色裝備分支（M-19）；改名卡與 VIP／休眠補給（M-18）、`CreateChar_1`／PCBang 創角分支（M-16）；好友／社團（M-10）、非一般對戰模式（M-12）、排行／信箱／任務（M-13）。
