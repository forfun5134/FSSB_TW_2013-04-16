# FreeStyle TW 2013-04-16 網路協定逆向工程文件

本目錄記錄台服《FreeStyle 街頭籃球》**2013-04-16** 客戶端（`FreeStyleU_DEVM.exe`）的網路通訊協定逆向結果。
所有結論均以倉庫內的 **PE 執行檔機器碼（`objdump`）** 與 **Hex-Rays 9.5 反編譯輸出（`FreeStyleU_DEVM.exe.c`）** 交叉驗證，並由 `tools/re/` 下的可重現靜態分析腳本自動抽出封包表。

> **狀態**：第一階段（協定逆向與文件化）、第二階段（啟動參數、角色槽位、頻道列表與換服進大廳，第 06 章）、第三階段（房間列表、建房／進房、房長設定、`/kick`、離房與 `8107`/`8064` 回房／回大廳，第 07 章），以及 **第四階段伺服器端鏈路（`32100..32115` 開局 P2P 控制交握＋ENet 1.1 變體 UDP STUN／RTT＋最終 Host 評選＋對稱 NAT 透明 UDP relay，第 03 章 §1；比賽自然收尾 `7051`/`6200`/`7012 → 8107{0}` 與教學／AI TCP 封包，第 05 章 §9）** 以及 **M-14 帳號／角色／數值 SQLite 持久化與 PBKDF2 密碼驗證（第 06 章 §8）** 均已實作於 [`server/`](../server/)，並通過 **17 個 TCP/UDP loopback smoke test（零 ResourceWarning）**。**第九～十輪窮盡式全量總盤點與深度複核**（[08 章 §0.1](08-audit-gaps-and-hardcoding.md)）已 100% 逐行核對 `server/` 全部 5,747 行、對帳客戶端全部 414 個常數 C2S PID（**70 個有 handler［22 個為純記錄／降級］、345 個完全無 handler**：主流程 105＋周邊 240，見 08 章 §1.5 表 A/B），並於第十輪反向對帳全部 38 個常數 S2C PID 之註冊層、以 `objdump`／`text.txt.utf8` 複核 builder 欄位與錯誤碼。累計編列 **F-01..F-35**（16 ✅／**19 ⚠️**）、**M-01..M-19**（5 ✅／6 🔶／8 ⚠️）、**D-01..D-19**（8 ✅／2 🔶／9 🔍）、**H-01..H-29**（8 ✅／4 🔶／17 ⚠️）與 15 列／17 個 BSS 位址旗標。第十輪關鍵新發現：**F-31（P1）** `8002 subcmd=0` 切換 `this+648=6` 的欄位實為 **`@12`**（現碼誤放 `@8`、`@12=0`），導致真實客戶端 **`room_no>=10` 全部隱形且無法翻頁**；**F-32/F-33** 錯誤碼誤彈（房滿回 `-6` 實為黑名單、拒絕開局回 `6025{-1}` 實為「因虛擬IP問題」）；**F-34** `build_6033` 的 `@16`(UI 旗標) 與 `@20`(`sub_mode`) 顛倒；**F-35** 大廳聊天第 3 分頁 `type=12` 被吞；**F-26/D-18①** 密碼房 RE 結案（明文隨 `8002 @45` 廣播、客戶端本地 `strcmp`，無驗證封包）；**D-19** 新版 `button_Filter_new` 頁籤（`3001→3002`＋`3007→3008`）誤收 `8002 begin` 會觸發 `sub_706C00` `NULL+8` 閃退。下一步依序為：**P1-A 核心協定正確性與安全小修（F-31..F-35、H-28、F-17/18/21/22/24/25/27/29/30）** → **M-16 真實創角**（＋M-18 刪角核心、F-26 `6053` 改密碼）→ **M-11 商城／背包／技能交易**（含 schema v2 與 F-19 shop stage）→ **M-17 比賽結算** → **M-15 真實 Windows 客戶端實測**。

## 文件導覽

| 章節 | 內容 | 關鍵結論 |
|---|---|---|
| [01 — TCP 傳輸層與封包編解碼](01-tcp-transport.md) | `CTCPClient`、握手 `10/11/12`、滾動 XOR、非對稱 8B 標頭、心跳與 Observer 通道 | C->S 與 S->C 的 **8B 標頭位元組排列不同**；`12` 仍為明文；完整 Python codec 見 [`tools/re/tcp_codec.py`](../tools/re/tcp_codec.py) |
| [02 — 啟動、登入與多伺服器拓撲](02-login-and-topology.md) | `Option.ini`、三組 `(IP,port)` 重連快取、`1003/1023→1004`、`6385→1024`、`6134/6099/6008/15401/6010→6009`、`15001` | `1004` 成功長度 `77 + 8*cnt`；`-50` 附帶 128B 自訂錯誤訊息；`1003` 前 205B 欄位表（選角／頻道流程已修正，見 06 章） |
| [03 — P2P 傳輸層](03-p2p-transport.md) | TCP `32100..32118` 控制、RakNet 3.x、**ENet 1.1/1.2 混合變體**、NAT 打洞、`CPacketComposer` 5B 標頭 | 所有遊戲封包硬編碼 **Reliable**；ENet **不是**標準 1.3（前置 LE `u32 connectID`、無 sessionID/checksum）；自訂 f16 **預設關閉**；**Room 層長度已勘誤**（`32102/32114`=22B、`32112`=44B、`32106`=`8+51k` B）並已實作於 `server/p2p_enet.py`＋`server/start_handshake.py`；**雙向打洞皆 0 時自動改走 `server/p2p_relay.py` 重打洞** |
| [04 — TCP 封包家族與分派架構](04-tcp-packet-families.md) | 116 個 dispatcher、1,242 個綁定、各 ID 區段歸屬、聊天、球團/錦標賽、**72 個無直接讀取 S->C 分類** | `min_len == 0` **不代表空封包**：分為「真空通知 / 轉 UI vslot[40] / 間接佇列」三類 |
| [05 — P2P 球局訊息協定](05-p2p-game-protocol.md) | Host 權威模型、`1101..1103` 生命週期、`1000/6501` 移動、`1007` 投籃、`1300` 球權、`66xx` 賽事流程 | 以 Lua `"call_*"` 字串精確錨定 `6602` 開球、`6606/6614/6615/6618/6630` 各類違例、`6661` 投降、`6601` 結算；**§9 新增 Game 收尾 TCP 鏈（`7051→7052`、`6200`/`7012` 全員表決→`8107`）與 `8213/8263/8802/4131` 回覆** |
| [06 — 啟動參數、分流／角色選擇與換服進大廳](06-launch-channel-lobby.md)（含 §8 M-14 SQLite 持久化與帳號管理） | 命令列參數、Slot A/B/C 讀寫端、`1004` 三種層級格式、`6134→6135→6099⇄6100` 角色槽、`6008→6007` 頻道列表、`15401→15402→6010→6009`、`6121→6122→6081→6082`、`6385→1024`、`6017` 玩家列表 | 直接用 `FreeStyleU_DEVM.exe 127.0.0.1:10001` 啟動手動登入；`6009` 成功只回 39B Slot B 轉址；`6017 @53 char_type` 必須 `1..5` |
| [08 — 審計盤點：缺失、有疑慮與硬編碼](08-audit-gaps-and-hardcoding.md) | 全量總覽儀表板（§0.1）、F-01..F-35 錯誤表、M-01..M-19 子系統缺口、M-11 交易鏈 RE 定案（§1.4）、全量 345 個未處理 C2S PID＋22 個降級 handler 對帳（§1.5）、D-01..D-19 疑慮、H-01..H-29 硬編碼與 15 列／17 個 BSS 位址旗標、Stage 4 開局交握鏈（§2.1）、路線圖（§4） | **截至第十輪總數**：F 共 35（16 ✅／**19 ⚠️**）、M 共 19（5 ✅／6 🔶／8 ⚠️）、D 共 19（8 ✅／2 🔶／9 🔍）、H 共 29（8 ✅／4 🔶／17 ⚠️）；客戶端 414 常數 C2S PID 中 **345 個無 handler**（主流程 105＋周邊 240）；第十輪新增 **F-31..F-35**（`8002 @12` 偏移錯置致 `room_no>=10` 隱形、錯誤碼誤彈黑名單／虛擬 IP、`6033` `@16/@20` 顛倒、`chat_type=12` 被吞）、**D-19**（`sub_706C00` `NULL+8` 閃退陷阱）、**H-27..H-29**，並結案密碼房本地 `strcmp`（D-18①） |
| [07 — 房間生命週期](07-room.md) | `8001→8002` 房間列表、`8005→8006`（13B）開／進房、`6018/8023→8024+6041+6033+6017`、換隊 `6020→6021`、Ready `15301`、離房 `8007/4001→8008/4002`、開局 `6022→32100..32115→6025`、`8107`/`8064` | `objdump` 證實開房 `8005` 只送 **4B**；必須等 Room OnInit 送 `6018` 再推房間封包；`15301` **沒有** `15302` 回覆；房長設定 `6040/6031/6032/6173/6175` 與 `/find`/`/invite`/`/kick` 已補齊；`6022` 預設先跑開局交握，Host `32113`＋各 Client `32115`（`32114` state 6）全就緒才送 `6025{0}` |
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

# 5. 執行伺服器的 TCP/UDP loopback 端到端冒煙測試（17 個測試案例）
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

進入伺服器開發階段前，建議優先補齊／驗證下列項目（均已在文中標為「部分」）：

1. **UI vslot[40] 子命令結構**：`6306/6308/6311/6317/6341` 等球團／商店／大廳同步封包，實際欄位由目標視窗的 vslot[40] 讀取。
2. ~~**`6009` 完整角色資料**~~（**已結案，見 06 章 §5**）：`6009` 成功為 **39B Slot B 轉址**；大廳玩家外觀／道具由 **`6017`（op=1，150 + 4*item_cnt B）** 承載。
3. ~~**Slot A/B/C 的寫入端**~~（**已結案，見 06 章 §2**）：Slot A = `sub_727FB0`、Slot B = `6009`、Slot C = `9185`。
4. ~~**`40000`、`8082→8083`、房間清單與建房／進房流程**~~（**已結案，見 06 章 §6 與 [07 章](07-room.md)**）：`40001→40000`（`sub_AE81E0`）為 GM／除錯數值指令（op 1..11；op 10 無 `break` 需 16B）；`8080→8081`（4B）／`8082→8083`（12B）為房間列表排序／篩選；`8001→8002`（`sub_719430`）為 20/101/8/4B 房間串流；`8005→8006`（13B）開／進房後由 Room OnInit 的 **`6018`/`8023`** 觸發 `8024`（**105B**）+ `6041`（4B）+ `6033`（24B）+ `6017` 名單。
5. ~~**`32100..32115` 開局 Host 選舉與 ENet STUN**~~（**已實作，見 [03 章 §1](03-p2p-transport.md)**）：`server/start_handshake.py`＋`server/p2p_enet.py` 已完成 ENet `net_type=2` 開局交握（選出的 Host 為其中一位玩家的客戶端，負責權威模擬）。**已補齊**：對稱 NAT 打洞失敗時的伺服器端透明 UDP relay（`server/p2p_relay.py`）與 Game 階段尾端 TCP 封包（`6200`/`7012`/`7051`/`8063`/`6085`/`8213`/`8263`/`8802`/`4131`/`6028`/`6029`）。**剩餘**：可選 RakNet（`net_type=0`）STUN 與 P2P `1001..1060` 動作語義對照（供除錯與錄影分析）。
6. **真實客戶端驗證**：`tools/re/tcp_codec.py` 與 `server/test_smoke.py` 已通過協定自洽與 loopback 端到端測試；仍需在 Windows／Wine 下以 `FreeStyleU_DEVM.exe 127.0.0.1:10001` 實連 `server/fs_server.py`（詳見 [`server/README.md`](../server/README.md)），依客戶端實際送出的未知 PID（目前會以 `UNHANDLED C->S pid=...` 記錄）逐一補齊回應。
