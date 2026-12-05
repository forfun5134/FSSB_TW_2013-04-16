# 缺失與疑慮清單（Known Gaps & Doubts）

本文件是**反向盤點**：不列已完成的事，只列「還缺什麼」「哪裡有疑慮」「哪些數字
只是推定」。所有數字都可用 `python3 tools/check_docs.py` 與
`python3 tools/audit_packets.py` 複驗；ID 分類可用
`tools/packet_ids.py` 直接印出。

判讀強度分三級：

| 級別 | 意義 |
|---|---|
| **A 已交叉確認** | 官方 header、官方 handler、exe 分派／compose 三者至少兩者相符 |
| **B 單一來源** | 只有官方 source **或** 只有 exe 反編譯支持 |
| **C 推定** | 由位移／長度表達式回推，沒有任何一端可直接對照 |

---

## 1. 覆蓋率現況（707 ID）

| 分類 | 數量 | 說明 |
|---|---:|---|
| 全部 ID（聯集） | 707 | `packet_ids.load()['ids']` |
| 有官方名稱 | 431 | 剩下 276 個只有 exe 分派 |
| 有官方 server handler（生效） | 144 | |
| 有官方 client handler（生效） | 196 | |
| 只有「被註解掉的 case」 | server 14 / client 2 | 文件標「(停用)」 |
| 有 exe 分派 | 431 | |
| 有 payload 欄位 | 261 | 其餘 446 個沒有可讀欄位 |
| **有官方名稱但 exe 完全沒有分派** | **271** | 官方有名字、exe 不處理（見 §3） |
| **有 exe 分派但無官方名稱** | **276** | 官方 source 沒有這個號（見 §4） |

> 271 + 431 = 702，其餘 5 個（32109/32111/32113/32115/32117）是 32xxx 特例：
> Nexus 只到 32110，32109 以後是 TW exe 自己延伸的 P2P 號（見 §5）。

---

## 2. 有官方 handler 但**沒有 payload 表**的 46 個 ID（已逐一查核）

`payload` 欄空白的 C→S ID，過去只能寫「(none / not extracted)」。逐一回到官方
函式本體確認後，原因只有三種，**沒有第四種**：

| 原因 | 數量 | 例子 |
|---|---:|---|
| handler 本體是**空函式**（只檢查 `pUser`/`pRoom` 就 return，不 `Read`） | 44 | 6022 `Process_FSRRequestReady`、4001 `Process_FSRExitRoom` |
| 整個本體被 `/* */` 包住 → `case` 生效但什麼都不做 | 5 | 7061 `Process_FSGGameExit`、8029 `Process_FSLClubTeamList`、8025、6424、6037 |
| `Read` 進 `BYTE[]` 緩衝（長度是常數、沒有具名欄位） | 1 | 6382 `Read((PBYTE)byAckMsg, SIZEOF_ACKMSG)` |

也就是說：**「沒有 payload」本身就是官方行為**，不是萃取失敗。上表第三種是唯一
一種「有資料但表上看不到」的情形，實作時要照 §2.1 處理。

### 2.1 6382 / 6385 的長度有兩種版本（**B**）

`CProcessPacket.cpp` 用 `#ifdef _CRCMEMCHK` / `#else` 把 6382 的 handler 寫了兩份：

- `_CRCMEMCHK`：`Read((PBYTE)byAckMsg, ANTICPSVRACKLEN)` = **40 B**
  （`AntiCpSvrFunc.h:23`）。
- 非 `_CRCMEMCHK`：`Read((PBYTE)byAckMsg, SIZEOF_ACKMSG)` = **56 B**
  （client `common/HShield.h:187`）。

出貨版是哪一個 **無法從原始碼判定**（沒有 `.vcproj` 的 define 清單）。目前文件
兩者並列，不寫死位元組數。6385 只在 `#ifndef _CRCMEMCHK` 才存在。

---

## 3. 有官方名稱、exe 卻完全不處理的 271 個 ID（**A**）

判定方式：`dispatch_map_full.json`（11 個分派器）＋ `compose_sites.json`
（`sub_C6E600` 呼叫點）都沒有該 ID 的字面值。

這 271 個裡面有兩種完全不同的東西，**不能一視同仁**：

1. **真的沒用到**（header 殘留）：例如 6029 `S2C_SCORE_ADD_RES` 只 `#define`，
   官方 server 也不送。
2. **走別條路**：例如 5202 `S2C_NOTICE` 由 LoginServer 產生，client 用 32118
   UI 事件轉發，不經過主分派器；6021 `S2C_FS_CLUBMEMBER_CNT` 同理。

> 疑慮：目前無法自動區分這兩類。文件只能保證「exe 主分派器沒有它」，不能保證
> 「client 完全看不到它」。實作時若要送這 271 個封包，請先確認 client 端是否有
> 對應的 `case`（`packet_reference.md` 的 client handler 欄）。

---

## 4. 有 exe 分派但官方沒有名稱的 276 個 ID（**B**）

它們的語意**全部**是從 exe 反編譯推的，官方 source 裡沒有這個號。已在
`packet_semantics.md` §17 分三類（P2P 中繼 / client 直接丟棄 / 有 handler 但非
主流程）。仍有下列疑慮：

- `1038–1047`、`1230`、`1240`、`1242–1245`、`1300/1301/1304`：handler 都是
  「讀 nested id → 重組封包轉發」，屬 host 廣播中繼。**欄位格式沒有官方對照**，
  只能照 exe 的 decomposer 位移推（**C**）。
- `3016–3040`、`5032/5034/5046/5051`、`6076`、`6132`、`6142/6144/6146`、
  `6171`、`6186` 等：`sub_A60CD0` 直接跳 `LABEL_133`（未知 ID 丟棄）。
  **要不要實作都可以**，client 不會有反應。

---

## 5. 32xxx（Nexus UDP / P2P）：半數是推定（**B/C**）

官方只有 `#define`（`Nexus/NexusCommon.h` 到 32110），**沒有任何 handler 原始碼**。

| ID | 狀態 |
|---:|---|
| 32100–32108、32110 | **B**：官方有定義 + exe 有 handler/compose 互相對應 |
| 32109 | **B/C**：官方沒定義，名稱 `C2S_END_P2P` 是**推定**（由 32108 `S2C_END_P2P` 對稱推得） |
| 32111 | **A（否定）**：官方有 `#define`，exe 0 次字面值 → 不送不收 |
| 32112–32117 | **C**：exe 獨有。32117 的 `1000` 前綴已被證實（= `C2H_CHARACTER_INFO`），其餘位移由 IDA 變數推 |

`packet_semantics.md` §15.1/§15.2 已把「Room 層否定回應」與「host 層完整組框」
兩套格式分開列；**兩者長度不同是預期行為**（同一 ID 不同情境送不同內容）。

---

## 6. `S2L_CLUB_MEMBERS_LOCATION` (50211)：唯一「完全沒有 exe 痕跡」的官方封包

- `CommonLib/FSClubCommon.h:18` 定義、`LoginServer/ClubSvrProxy.cpp:63` 有 handler、
  `ClubServer/ClubThread.cpp:276/313` 有送出點。
- exe：`sub_C6E600(50211,…)` 0 次、任何分派器 0 次。
- **不併入 707 聯集**（見 [id_conflicts.md](id_conflicts.md) §3.5）。要實作 Club
  server 才需要。

---

## 7. 名稱層面的疑慮（刻意保留的雙名）

| ID | 情況 | 文件採用的寫法 |
|---:|---|---|
| 6071 / 6075 | client 把 `C2S_AVATAR_SELECT_INITEM_REQ` 定在 **6071**、server 定在 **6075**；兩號在 exe 內都 0 次 | 採 **server 版**（C→S 由 server 解析），並在 `packet_semantics.md` §7 註明 |
| 6083 / 6084 | client 6083 = `S2C_TCP_CONNECT_READY_REQ`、server 6083 = `C2S_CHECK_ALIVE_REQ`；`S2C_CHECK_ALIVE_RES` 其實是 `CommonLib/FSCommon.h` 的 6084 | 兩個名字並列，見 [id_conflicts.md](id_conflicts.md) §3.2 |
| 6020 | client `C2S_TEAM_CHANGE_REQ` vs LoginServer `C2S_FS_CLUBMEMBER_CNT` | 主表用 client 名 |
| 6021 / 8037 / 8041 | LoginServer 名（`S2C_FS_CLUBMEMBER_CNT`、`S2C_FS_AVATAR_CREATE_RES`、`S2C_CHECK_EMPTY_SLOT_RES`）vs client 名 | `host_layer.md` **兩列並列**（讓 LoginServer 送出點不消失） |
| 9001 / 9002 | `C2U_PUB_ADDR_REQ` ≡ `H2U_PUB_ADDR_REQ`（`PacketDef.h:329-332` 雙名） | 兩名並列 |
| 1004 / 1003 / 1013 / 1014 / 1023 / 1024 | host 層與認證層共用號 | 依方向判別，`packet_reference.md` 兩欄都列 |

`SG2S_*`（`SG2S_CHANGE_MEMBERID_INFO`、`SG2S_USER_DB_INFO_REQ`、
`SG2S_USER_SAVEDB`、`SG2S_CHANGE_USERID_INFO`）**不是封包 ID**，是
LoginServer ↔ Center ↔ Club server 之間的記憶體結構，被當 byte blob 送出。
`host_layer.md` §0 已註明。

---

## 8. 已排除的幽靈 ID（重要）

`//#define C2H_CHARACTER_CHARSTATE 1100` 這類**被註解掉的舊定義**，早期用寬鬆
regex 掃到，曾讓 ID 總數虛胖到 710。現在全部排除：

| ID | 名稱 | 處置 |
|---:|---|---|
| 1000–1003 | `C2H_CHARACTER_STATE/STARTPOS/STOPPOS/GONEXTSTATE` | 號碼已被 `C2H_CHARACTER_INFO/MOVE/STOP/PASSOUT` 重用 |
| 1100 | `C2H_CHARACTER_CHARSTATE` | 不進聯集 |
| 6701 | `C2H_PG_SCENEEND` | 不進聯集 |
| 7068 | `S2C_GAME_TIME_RES` | 不進聯集（`game_layer.md` 仍保留說明，因 exe 端有對應討論） |

`tools/check_docs.py` 現在會擋下任何 md 表格裡出現「不在聯集」的 ID → 這類幽靈
列不可能再進文件。

---

## 9. 工具層面的已知限制

| 限制 | 影響 | 現況 |
|---|---|---|
| `tools/gen_game_doc.py` **不可直接重跑** | 會把 `docs/game_layer.md` 從 1310 行洗成 1200 行（掉光手寫的 exe compose 位址、行號、"停用" 註記） | 已加 docstring 警告 + `GAME_DOC_OUT` 環境變數；只當草稿用 |
| `tools/gen_host_doc.py` 是半產生器 | 手寫的 `SG2S_*` 註記在重跑後會消失 | 已加 `HOST_DOC_OUT`，重跑請輸出到暫存路徑再 diff |
| `tools/build_master.py` 的 handler 欄不權威 | 它自己掃 `case`，不剝註解，會把停用 case 算成 live | 已改為讀 `packet_ids` 的 `official`/`official_dead`；輸出 410 ID（不是 707） |
| `tools/extract_structs2.py` 只認 `Class::Method` 形式 | `#ifdef` 內縮排的定義曾漏掉（6382/6385） | 已修正（允許行首空白、允許 `= {0,}` 初始化） |
| `structs2.json` 同一 (file, handler) 可能多筆 | 取「最後一筆」；改成「第一個非空」會動到 10 餘列 | 刻意保持現狀並在文件註明 |
| `dispatch_map_full.json` 的 521 個 case | **不是** ID 聯集（含內部 ID 5011/5013/5552/6140） | 只用來填「exe 分派」欄 |

---

## 9.1 開局握手順序（已勘誤，**A**）

舊版 `room_layer.md` §6 寫「6031 → 6030」「6024 → 6025」，方向是反的。官方
server 的順序（`CRoomProcessPacket.cpp`，`NEXUS_WAITROOM` / `NEXUS_GAMEROOM`
兩個 switch）是：

```
chief 6022 → SetReady(:299) → 6083(iType 0 + 房長 gid)
            → client 6084 iType 0 → 6083 iType 1 + host ip
            → client 6084 iType 1 → ReadyHost(:473) → 6030 (GameLoad)
            → client 6031 → GameStartReady(:1579) → 6025
            → client 6024 → GameStart(:1900)
```

兩個實作要點：

- `6025` 的 `int iNetworkOption` 是 server 的 `GetNetWorkType()`：**0 = TCP、
  1 = UDP**。client 會 `+1` 後再與 1/2 比較（`InterfaceLayer_Room.cpp:2741`），
  所以 wire 上送 `1` 代表 UDP，不是 TCP。
- `SetReady` 有前置條件 `AllUsersCheck(USER_CHECK_WAIT)` +
  `AllUsersCheck(USER_CHECK_START)`，也就是「房間裡現有的人全部 ready」；
  它同時會用目前人數改寫 `GMODE_NORMAL_PLAYER`。模擬器照這個語意判定
  （`allSeatedReady`），所以單人練習房也能開局。

60xx 的 6083 有兩個身份（client `S2C_TCP_CONNECT_READY_REQ` / server
`C2S_CHECK_ALIVE_REQ`），但 TW client **不會主動送 6083**——它只送 6084。
因此模擬器把 6083 當純 S→C，C→S 6083 走既有的 alive 回覆。

## 10. 建議的下一步（依價值排序）

1. **實作層**：`server_ts/` 已涵蓋大廳/房間/道具/技能、**開局握手（6083/6084 →
   6030 → 6031 → 6025 → 6024）**與**遊戲層對局記錄**（6028/7014/7012/7028/
   7030/7032/7034/7003/7067/7303 進、7052/7013/7063/7304/6029 出），見
   `server_ts/README.md`。仍未實作：32xxx P2P 中繼（含 32100–32117）、
   observer 路徑的 7052、EXP/skill point 的實際數值（缺 `CFGCODE_EXP_POINT_*` 設定）。
2. **驗證層**：271 個「有名字但 exe 不處理」的 ID，值得逐一確認 client 端是否有
   對應 `case`（現有 `packet_reference.md` 已列，但沒有標「client 會不會處理」）。
3. **逆向層**：`1038–1047` 等 TW 特有 host 中繼封包的欄位格式仍只有 exe 證據（**C**），
   若要做完整 P2P 需要再從 `sub_A4xxxx` 系列逐一還原。
