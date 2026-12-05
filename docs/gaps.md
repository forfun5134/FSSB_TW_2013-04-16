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
| `dispatch_map_full.json` 的 521 個 case | **不是** ID 聯集（含內部 ID 5011/5013/5552/6140）；且它**只涵蓋 11 個已逐行驗證的分派器**，不是 client 全部分派路徑 | 只用來填「exe 分派」欄。任何「client 不處理某 ID」的結論都必須回到 `FreeStyleU_DEVM.exe.c` 用 `case 0xNNNNu` / 十進位 `case N:` / `( a2 == N )` / `sub_C6E600(N,` 四種形式交叉；反例見 §10.19 |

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

## 10. 三方對照矩陣（官方 server × exe client × 模擬器）

本節把「同一件事在三端各自長什麼樣」並排，只列**三端不一致**或**模擬器刻意
留白**的項目。判讀強度沿用 §0 的 A/B/C。實作權威是 `server_ts/src/handlers.ts`，
每條的來由都寫在對應 handler 的 docstring 裡。

### 10.1 道具頁 6065–6070

| ID | 官方 server（`CItemshopProcessPacket.cpp`） | exe client（`sub_AF63A0` / `sub_AF5B50`） | 模擬器 | 級別 |
|---|---|---|---|---|
| 6065 C→S | 讀 `iCategory, iPage`（`Process_FSIUserItemList:113`） | 送 `iItemKind, iPage`（`SendRequest_UserItemList:1993`） | 同 exe，`iPage < 0` 直接 return | **A** |
| 6066 S→C | `iCategory, iPage, iItemNum` + 每筆 `iItemIdx, iItemCode0, iSellPrice, iState, iPropertyType, …` | 同左，但第一欄存進 `this+59`（kind，9 = 俱樂部頁） | 同 exe，第一欄回填請求的 `iItemKind` | **A** |
| 6066 property 區塊 | `iPropertyKind == 0 或 5 或 6` → 2 int；`1..2` → 各 (stat,value) | `kind == 0` → 2 int；`kind >= 1` → `kind × 2 int` | 同 exe（`kind == 0` → exp/point bonus，其餘 `kind × 2`） | **B** |
| 6067 C→S | 讀成 `iKind, iCategory, iPage`（`:249`） | 送 `iSex, iItemKind, iPage`（`SendRequest_ShopItemList:1984`） | 同 exe | **A** |
| 6068 S→C | `iKind, iCategory, iPage, iItemNum` | `iSex, iItemKind, iPage, iItemNum` | 同 exe | **A** |
| 6069 C→S | 先讀 `iItemNum`，再逐筆 `iOp, iItemIndex`；`3`/`8` 另補參數 | 只送 `iItemNum = 1` + 一筆 | 逐筆解析，但不解 op 參數 | **A** |
| 6070 S→C | 逐筆 `iOp, iSuccess, iItemIndex`（`11`/`12` 補 `iEventPoint`），最後 `iEndOp = -1`；`iOp == 3` 再補 `BYTE res + recvID[15]` | `sub_AF7170` 以 `-1` 收尾 | 同官方版面，但 `iSuccess` 一律 `-1`（沒有道具庫） | **A** |

三端共同的**語意**陷阱：

- 6066 的第一欄官方叫 `iCategory`、exe 當 `iItemKind`；6067/6068 的第一欄官方
  叫 `iKind`、exe 當 `iSex`。名稱不同但寬度相同，所以不會有長度問題，只有
  取值語意不同 —— 模擬器一律跟 exe（唯一的實際消費者）。
- 6066 的 property 區塊是**唯一**會讓 6066 變成 variable-length 的地方；
  官方與 exe 對 `iPropertyKind == 5 / 6`（`ITEM_PROPERTY_KIND_PCROOM_EXP_POINT`
  / `_WIN_TATOO`）的處理不同（官方在**送出的 kind** 先改成 0 再走 2-int 分支）。
  模擬器沒有這兩種道具，所以分支沒被觸發；若日後要支援要回頭補。
- 6070 的 `-1` 是 `iEndOp`，不是「失敗」；舊實作把它當固定 4 int，client 會在
  第二筆 op 開始錯位。

### 10.2 6068 沒有商店目錄（模擬器留白）

`CFSItemShop::GetItemList(iPage, iKind, iCondition, …)` 需要 `SShopItemInfo`
資料表與 `CFGCODE_*` 售價設定，repo 內沒有這份資料，所以模擬器的 6068 只有
4-int 標頭、`iItemNum = 0`。官方在 `iPage > 0 && iItemNum == 0` 時**整個 packet
不送**（`:285`），模擬器目前仍送空清單 —— 這一點是有意的（讓前端一定收到回應、
不會卡住轉圈），但和官方不同，屬於 **B** 級差異。

### 10.3 6116 兩端順序不一致（**B**，刻意跟官方 client）

| 端 | 讀法 |
|---|---|
| 官方 server `CFSGameUserSkill::SendSkillListSlot:1998` | `iSlotCount, iRemainDate0(short), iRemainDate1(short), iUseSkillNum`, 每筆 `iType, iSkillNo`；`iSlotCount == 5 或 10` 時送 `+2` |
| 官方 client `CInterfaceLayer_MySkill::Process_GameSkillList:959` | `iMaxSlotNum, stPeriod, stPeriod2, iNum` —— 與上面**相同** |
| exe `sub_762260`（`CInterfaceLayer_MySkillShop` 的 `0x17E4`） | `int, int, iNum × int, 3 × short, int, …` —— 順序不同 |

三份程式碼裡有兩份（官方 server + 官方 client）一致，只有 exe 的
`sub_762260` 不一樣，且那個函式屬於 `CInterfaceLayer_MySkillShop`（技能**商店**層）
而非 `CInterfaceLayer_MySkill`（我的技能層）。所以模擬器採用官方版面：
`int iSlotCount, short, short, int iUseSkillNum`。這一條留 **B** 是因為無法排除
exe 那份對應的是另一個 ID 分支（`0x17D6` = 6102 已由 `sub_75F650` 處理）。

### 10.4 6086 的觸發條件（模擬器永不送）

```
CFSGameRoom::GameStartOK(seed)        // 6085 進來後呼叫
  └─ CheckGameBonusMode()             // CFSGameRoom 版：空函式！
CFSGameTeam::CheckGameBonusMode()     // 真正的送出點
  └─ if (m_bFiveWinBonusMode) → 6086(int iType = 0)，然後清旗標
       m_bFiveWinBonusMode 由 CFSGameTeamRoom::SetWinContinue() 設定：
       iWinContinue >= 5 && iPowerDiff <= 2
```

也就是說 6086 是**上一場**連勝 5 場以上、且兩隊戰力差 ≤ 2 時，下一場開局才送。
模擬器沒有跨場連勝與戰力值，旗標永遠 false，因此 6085 不回任何封包 —— 這是
正確行為，不是缺功能。

### 10.5 大廳聊天 / 頁面進出 / 房間離開（本輪新實作）

| ID | 官方 server | exe / client | 模擬器 | 級別 |
|---|---|---|---|---|
| 5001 → 5002 | `Process_FSLChat`（`CLobbyProcessPacket.cpp:1815`）/ 房內 `Process_FSRChat`（`CRoomProcessPacket.cpp:1621`） | `sub_5EB9C0` → `sub_5E8E??`；`Process_Chat`（`InterfaceLayer_Lobby.cpp:3041`） | 已實作 iType 0/3/4/6 | **A** |
| 4001 → 4002 | `Process_FSRExitRoom`（`:171`）→ `BroadcastExitTeam`（`CFSGameRoom.cpp:2611`） | `Process_RoomExit`（`InterfaceLayer_Room.cpp:3143`） | 已實作（4002 + 6017 OP3） | **A** |
| 6061 → 6062 | `Process_FSIEnterItemPage`（`:1971`） | `SendRequest` + `Process_EnterItem` | 已實作 6062 + 6077 + 6011 | **A** |
| 6101 → 6102 | `Process_FSSEnterSkillPage`（`:2014`） | — | 已實作 6102 + 6011 + 6110 + 6077 | **A** |
| 6073 → 6011 | `Process_FSIResetFeature`（`:1304`） | — | 已實作 | **B** |
| 6078 → 6077 | `Process_FSCashInfo`（`CProcessPacket.cpp:588`） | — | 已實作（餘額 0） | **B** |
| 6110（S→C） | `SendUserStat`（`:658`） | `Process_StatInfo`（`:5045`） | 已實作 | **A** |
| 7305 → 7306 | `Process_FSRUserPingInfo`（`CRoomProcessPacket.cpp:742`） | — | 已實作（mode 0/1） | **A** |
| 6091 / 7302 | 只寫入狀態、不回包 | — | 接受後丟棄 | **B** |

兩個**容易寫錯**的細節（都已用測試釘住）：

1. **5002 的 `szUserID` 是 15 bytes（`MAX_LOGINID_LENGTH+1`），不是 17。**
   舊實作沿用 17 會讓 `iLen`/文字整段錯位。文字是「長度 + NUL」雙重終止：
   官方送 `Add(&iChatSize)` 後 `Add(szText, iChatSize + 1)`，client 端
   `B_PACKET_GET_CHARS` 是 `strcpy`（按 `strlen + 1` 推進）。
2. **5001 的 `iType == 3` 與 `iType == 6` 是兩個獨立的 `if`。**
   `if (3 == iType) { 讀 recvID }` 之後接的是 `if (6 == iType) { 讀 iMacroNum }
   else { 讀 size + text }`，所以悄悄話**同時**帶 recvID 與 size/text。
   把它們寫成 `else if` 會讓悄悄話的文字永遠讀不到（本輪真的踩到）。

另外，`S2C_PING_CHECK_RES` 在官方 header **不存在**；`Process_FSRUserPingInfo`
直接拿 `C2S_PING_CHECK_RES`（7306）當回應 ID 送出，所以 7306 是雙向常數。

### 10.6 角色等級 / 位置選擇 / 換大廳（本輪新實作）

| ID | 官方 server | 模擬器 | 級別 |
|---|---|---|---|
| 7201（S→C） | `CFSGameUser::CheckPositionSelect`（`CFSGameUser.cpp:1632`）+ `Process_FSLSelectPosition`（`:952`） | 3001 收尾時推 popup；7202 回 iOp 1 | **A** |
| 7202 → 7201 | `SetNewPosition`（`:1365`） | 已實作（等級/位置 gate） | **A** |
| 6004 → 6003 | `Process_FSLChangeLobby`（`:350`） | 已實作（單一大廳 `iErrorCode = iLobbyID`） | **B** |

**7201 的兩種模式**（同一個 ID，靠第一個 int 區分）：

- `iOp = 0 POSITION_TYPE_SEND`：`iOp, iPositionCode1, iPositionCode2`
  —— 伺服器**主動**問，代碼是 `iGamePosition*2+1` / `iGamePosition*2+2`
  （守衛 → 5/6，前鋒 → 3/4），client 依 (3,4) / (5,6) 決定 popup 文案。
- `iOp = 1 POSITION_RESULT`：`iOp, iResult, iPosition` —— 回覆 7202 的結果。

`CheckPositionSelect` 只在 **普通伺服器** 且
`iLv >= GAME_POSITION_UP(15)` 且 `1 <= iGamePosition <= 2` 時才推 popup
（WCG/PCLeague 分支走另一條路，模擬器不建模）。

**7202 只讀一個 int**：exe `sub_6A3B20` 的 `button_pos_p` / `button_pos_s`
把 `Src` 設成 3/4 或 5/6 後 `sub_C6E600(7202, …)`，所以是**最終代碼**，
不是「選了哪一個」。`SetNewPosition` 的 gate：

```
if (iLv < 15 && iGamePosition != 1 && iGamePosition != 2) return FALSE;
if (iPos != position*2+1 && iPos != position*2+2)        return FALSE;
```

**換位置不會改變總能力值**：`SetNewPosition` 存的是 `newBase + (oldTotal - oldBase)`，
而同一位置的兩個代碼共用同一個 `CFGCODE_STAT_*` 列
（3/4 → `CFGCODE_STAT_POWER_FOWARD`/`SMALL_FOWARD`，5/6 → `POINT_GUARD`/`SHOOT_GUARD`），
所以總值不變、只有 base 歸屬改變。模擬器的 `stats` 直接存總值
（`world.ts` `CharacterRecord`），因此 7202 成功時不必改數字。

**6004/6003 的 `iErrorCode` 就是 `iLobbyID`**（不是 0/1）：
`Process_FSLChangeLobby` 找到 lobby 後 `iErrorCode = iLobbyID` 再送出；
找不到則 **完全不回**。注意 TW exe 從不送 6004
（`grep -c "sub_C6E600(6004,"` = 0、無 `case 0x1774`），此路徑只是補協議完整性。

**新增 `characters` 表**：`gameid / level / position / stats(JSON)`，
對應官方 `SAvatarInfo` 的最小集合。6011 的 `Lv` / `iGamePosition`、
6110 的 12 個 `iStat` 現在都由此讀出（先前固定寫 1 / 0）。

### 10.7 三方交叉稽核：這輪修掉的實質錯誤

用「官方 server 的 `PacketComposer.Add` 序列 × client 的 `B_PACKET_GET_*` 序列 × 模擬器
`Writer` 序列」三欄對齊，逐位元組比對。以下都是**真的會讓 client 讀錯**的錯誤，不是風格問題。

| 封包 | 症狀 | 正解 |
|---|---|---|
| **6011** | 送 87 bytes，其中 `iUnkA/iUnkB/sUnkC/sUnkD/iUnkE/iUnkF` 六個欄位**在 client 完全不存在**；`iItemNum` 硬寫 0 但 client 會依它迴圈讀 int | `iResult, iIsEmptySlot, iSlotType, iCurSlotNum, iTotalSlotNum, szGameID[15], Lv, League, Position, Point, Coin, IsClubMember, CharacterType, Face, iItemNum, iItemNum×int`（空衣櫃 = 71 bytes） |
| **6039** | `iGroup` 當成 int(4B)，client 讀 1 byte → **後面全部錯位**；且缺 `iExpMin/iExpMax/Position/Level/League` 共 12+6 bytes | `SvrGroup` 是 `BYTE`；尾巴是 `iExp,iExpMin,iExpMax` 三個 int + `Position,Level,League` 三個 **short** |
| **1004** | 只回 `ErrorCode` 4 bytes；client `Process_UserCertResult` 會再讀 `szUKey[33]`、`szLoginTime[21]`、`szSubstitutionID[131]` | 成功時＝`4+33+21+131 = 189` bytes |
| **6046/6047** | 把請求的 `iTeam` echo 回去、只送給請求者 | 請求**無 payload**；6047 帶 `GetHomeAwayIdx()` 並**全房廣播**；且只在 `ready` 狀態下動作，會 `ResetReadyCount()` |
| **6048/6050** | 6048 被當成「伺服器送 6049」（方向反了），且從不送 6050 | 6049 是**伺服器主動**要求四個位址對；集滿後廣播 6050＝`iNum` + 每人 `gid[15]` + **4 組** `(IP[16], port)` |
| **7101** | 回 `iSuccess=1`（＝失敗）且不送 6251 | `iSuccess=0`，且先送 6251 `S2C_CHANNEL_TYPE(short, short)` |

### 10.8 大廳社交 / 商店 / 公告（本節新實作）

| ID | 官方 server | client consumer | 模擬器 | 級別 |
|---|---|---|---|---|
| 3003 → 3004 | `CFSLobby::SendUserList`（`CFSLobby.cpp:106`） | `CInterfaceLayer_UserList::sub_8886F0` | 已實作 OP0/1/4 | **A** |
| 4003 → 3012 + 4014 | `Process_FSRInviteUser`（`CProcessPacket.cpp:2237`） | `Process_InviteUser`（`:3138`）/ `Process_InviteResult`（`:4507`） | 已實作 iMode 0/2 | **A** |
| 4005 → 4006 | `Process_FSRForceOutUser`（`CRoomProcessPacket.cpp:285`） | `Process_BanUser` | 已實作（首席限定） | **A** |
| 5201 → 5202 | `Process_FSNoticeReq`（`CFSLoginThread.cpp:3480`） | `Process_Notice`（`:1721`） | 已實作 | **A** |
| 6079 → 6080 | `Process_FSIShopItemSelect`（`:965`） | `Command_ShopItemBuy`（`InterfaceLayer_ItemPopup.cpp:43`） | 只回「未上架」 | **B** |
| 3009 / 3011 | 只改旗標，不回包 | — | 接受後丟棄 | **B** |

三個**很容易寫錯**的地方（都已用測試釘住）：

1. **3004 的記錄是 49 bytes，不是官方 server source 的 28 bytes。**
   `CFSGameUser::GetUserInfoLobby`（2006）送 `gid[15]+iGamePosition+iLv+bSex+emblem`
   = 28 bytes；但 TW 2013 client 的 `sub_8886F0` 讀到 **49 bytes**
   （多出 `iLeague`、`iClubNum`、`iEmblem`、`iCharacterType`、`bUnk`、`iFace`、`iUnk`）。
   照 server source 送會讓 client 的 `Src` 指標停在記錄中間、後續全部錯亂。
   → **這條不能用 server source 當權威，必須以 client 為準。**
2. **`C2S_INVITE_USER` 是 `4003`，不是 `3011`。** `3011` 是 `C2S_REJECT_INVITE`
   （只清 popup 旗標、不回包），`4014` 才是 `S2C_INVITE_RESULT`。
3. **5202 不是文字公告。** `NexusCommon.h:237` 的註解
   （`iNoticeTime, strNoticeTitle, strNoticeContent`）是**過期的**：
   實際 handler 只送 `iCode(6), iType(3), iNoticeNumber`，
   而 client 的 `Process_Notice` 只認得 `iCode 3`（PC-bang 旗標）
   與 `iCode 6`（`bRejectPopup = true`）。所以這是「抑制彈窗」旗標。

### 10.9 好友 / 信件 / 禮物（63xx，本節新實作）

| ID | 官方 server | client consumer | 模擬器 | 級別 |
|---|---|---|---|---|
| 6305 → 6306 | `Process_PaperInfo`（`CProcessPacket.cpp:1375`）→ `SendPaperInfo`（`CFSGameUser.cpp:2401`） | `PopupMailBox::Command(0)` | 已實作 | **A** |
| 6307 → 6308 | `Process_PresentInfoReq` → `SendPresentInfo`（`:2462`） | `PopupMailBox::Command(1)` | 已實作（`iPropertyKind = -1` 尾巴） | **A** |
| 6309 → 6341 | `Process_AcceptPresent`（`CProcessPacket.cpp:1395`）→ `AcceptPresent`（`:2512`） | `PopupMailBox::Command(5)` | 已實作；成功後補送 6302 | **B** |
| 6310 → 6311 (+6314) | `Process_SendPaper`（`:1416`） | `Process_SendPaperRes`（`:5428`）/ `sub_4597E0`（6314） | 已實作 | **A** |
| 6316 → 6317 | `Process_DelPaperOrPresent`（`:1502`） | `PopupMailBox::Command(2)` | 已實作 | **A** |
| 6320/6321 → **5002** | `Process_MsgToFriend`（`:1561`）→ `CenterSvrProxy::Process_MsgAtFriend`（`:156`） | `Process_Chat`（5002） | 已實作（走 5002） | **A** |
| 6330 → 6331 (+6340) | `Process_AddFriend`（`:1581`）→ `CenterThread::Process_AddFriend`（`:335`）→ `SendAddFriendRes`（`:729`） | `Process_AddFriend`（`:5245`）、exe `sub_A66810`（opcode 0 = 16 B、**opcode 1 = 27 B**）；6340 → `sub_63D2C0` | 已實作（opcode 0/1 + `FR_RES_*` + 雙向 6340） | **B** |
| 6335 → 6336 | `Process_DelFriend`（`:1610`）→ CenterServer | `Process_DelFriend`（`:5361`） | 已實作（雙向） | **A** |
| 6300 / 6301 / 6302 | 登入時 `SendPaperList`/`SendPresentList`（`CLoginProcessPacket.cpp:800/807`）、`SendFriendList`（`CenterSvrProxy.cpp:150`） | 6300 走 base handler（exe `sub_5FC870`）；6301/6302 為 `Process_PaperList`（`:5389`）/`Process_PresentList`（`:5464`） | 已實作，**6300 為 exe 版面**（`int` 計數 + 28 B 列）；僅在非空時推 | **B** |

四個**很容易寫錯**的地方（都已用測試釘住）：

1. **6306 沒有 NUL、6308 有 NUL。** `SendPaperInfo` 用 `strlen(pText)`，
   `SendPresentInfo` 用 `strlen(pText)+1`；client 兩邊都讀 `short` 長度後 `GET_ARRAY`，
   所以 6308 的長度欄位**包含**結尾 NUL，6306 不包含。寫成一致就會多／少一個 byte。
2. **6314 的 id 欄位是 15 bytes，不是 16。** exe `sub_4597E0` 是
   `memcpy(id, a2+1, 0x0F)` 後 `memcpy(title, a2+16, 0x15)`，
   而 `PacketDef.h` 的 `MAX_USERID_LENGTH+1` 會讓人以為是 16。整包是
   `1+15+21+4 = 41` bytes。
3. **6322 `S2C_MSG_AT_FRIEND` 是死封包。** 官方 `CenterSvrProxy.cpp:170` 的 composer
   被註解掉了，實際回的是 `5002 S2C_CHAT`（密語成功 `iType 3`、失敗 `iType 5 + iResult -1`）。
   照 `FSGameCommon.h` 的定義去送 6322 的話 client 不會有任何反應。
4. **`6310` 的預設答案是 errCode 3，不是 0。** `CFSGameUser` 建構子把
   `m_bEnableOpt` 清成 0，所以**新帳號的信箱是關的**，要等 client 送
   `7103 iType 2, iOp 1` 才會變成可收信。這也是為什麼 `Process_SendPaper`
   在「不是好友」的分支裡預設回 3。模擬器照這個語意實作
   （`test/integration.test.ts` 有一條 dedicated 的 `NOMAIL` 帳號）。
   附註：官方在 `GetGameOption` 失敗時**不 return**，會連續送兩個 6311；
   模擬器只送一次（client popup 只需要一次）。

**好友與「假 success」**：`6330 opcode 0` 在官方是「向對方請求授權」，
真正的加好友要等對方回 `opcode 1`；模擬器沒有 CenterServer，所以自己扮演它
（`CenterThread.cpp:335-470`）：opcode 0 時在兩邊各記一筆 pending
（請求者 `USER_ST_WAIT_RES`、對方 `USER_ST_SHOULD_RES`）再轉發給對方；
opcode 1 的 `res` 是 **C2S** 語意（0 cancel / 1 accept），
但回包的 `btRes` 是 **`FR_RES_*`**（`FSCenterCommon.h:244`：`NONE=0, REJECT=1,
OK=2, MYLISTFULL=3, TARGETLISTFULL=4, NONE_ID=5`），成功必須回 **2**——
回 0（`FR_RES_NONE`）在 exe 的 `sub_A66810` 與 2006 client 都是「沒有任何變動」。
接受後再各推一個 6340，對應 `CUser::SetAfterSendAcceptFriend`（`User.cpp:108`）。
`6335` 則雙向移除並各自回 6336（官方成功／失敗路徑都回）。

**6300 / 6340 的列是 28 B，不是 17 B**，且 **byte 15 是關係類別**（1 公會成員 /
2 待回覆 / 4 好友 / 5 封鎖），**byte 16 才是 `USER_ST_*`**、byte 17 是 position
（以 `objdump` 在指令層改判；`CInterfaceLayer_UserListClub:271318` 先依 byte 15
分支選清單，只有 `1` 的分支才看 byte 16，所以把 status 放 15 會讓整列歸錯類）：
2006 server（`CFSGameUser::SendFriendList`，`CFSGameUser.cpp:2713`）與所有 client
source drop（Current / Current_FreeSytle / Migration / Tournament / V1.1e_2）
都是 `BYTE` 計數 + `id[15]+status+position`（17 B），但出貨 exe 的
`sub_5FC870`（6300，base handler `sub_5ECE70` 的 `0x189C`）與 `sub_63D2C0`
（6340）都是 `push $0x4` 讀計數、`$0xF` + 五個 `$1` + 兩個 `$4` 讀列，
即 `int` 計數 + **28 B 列**。**尾巴 10 B（bytes 18-27）的語意仍未知**，模擬器全填 0；
`sub_6B4000` 只用 id、byte 15、byte 16 與 `btPosition`，
而且它的 `if (v4 != 0)` 測的是 **byte 16**、不是 position，所以 position 0
不會被跳過（先前寫「position 0 會被跳過」是誤讀）。

### 10.10 排行榜（6151–6164，本節新實作）

| ID | 官方 server | client / exe consumer | 模擬器 | 級別 |
|---|---|---|---|---|
| 6151 → 6152 | `CLobbyProcessPacket.cpp:1939` / `CClubProcessPacket.cpp:767`（`iLeague, iYear, iMonth`） | `Process_EnterRanking`（Lobby `:2917`、ClubList `:1559`）；exe `sub_458B20`（`case 0x1808`） | 已實作（**`iYear` 兩位數**） | **A** |
| 6153 → 6154 | `CRankProcessPacket.cpp:80`（`iGameMode, iType, iCategory, iPage, iListNum` + 27 B 列） | `Process_RankList`（`:403`）；exe `sub_7D3550`（`case 0x180A`），**6 int 標頭 + 23 B 列** | 已實作 **exe 版面**（TS + Python） | **B** |
| 6157 → 6158 | `CRankProcessPacket.cpp:255`（`iCode, iGameIDIndex, id[15]`, 每個 total 名次後接 `szAlias[21]`） | `Process_RankerInfo`（`:578`）；exe `sub_7D4820`（`case 0x180E`），**id 在前、六個 type int、無 alias** | 已實作 **exe 版面**（TS + Python），全 `-1` 名次 | **C** |
| 6159 → 6160 | `CProcessPacket.cpp:1286`（`int iSuccess`） | `Process_ExitRanking`（`:559`）；exe `sub_7D46F0`（`case 0x1810`） | 已實作 | **A** |
| 6161 → 6162 | `CProcessPacket.cpp:1024` | `Process_ClubRankList`（`:1463`）；exe `sub_7DA800`（`case 0x1812`） | 已實作 **exe 版面**（3 int 標頭 + 37 B 列） | **B** |
| 6163 → 6164 | `CProcessPacket.cpp:1130` | `Process_ClubRank`（`:1660`）；exe `sub_7DB450`（`case 0x1814`） | **靜默**（俱樂部不存在時官方就是 `return`） | **A** |
| 6155 / 6156 | `CRankProcessPacket.cpp:52` 整段註解掉 | 無 | 不實作（死碼） | — |

**這一區的官方 source 比 TW client 舊**，三處不能照抄：

1. **6152 的 `iYear` 是兩位數。** `GetSeasonInfo` 給的是 `m_iSeason/100`（`26`），
   兩個 consumer 都做 `iYear += 2000` 之後才顯示。照 `int year` 送 `2026` 會顯示 `4026`。
2. **6154 的標頭是 6 個 int（24 B），不是 5 個也不是 7 個。** exe `sub_7D3550`
   依序讀 `iMode, iLeague, iCategory, iPage, iTotalRows, iNumRank`（objdump 看
   `push $0x4`：一個進 `sub_7E69B0`，之後**正好五個**）。官方 source 的
   `iGameMode, iType, iCategory, iPage, iListNum` 兩邊都不對。
   另外 `page == 0` 時一定还会有 **一列「自己」**（`iGrade = -100` → client 顯示
   「無紀錄」字串；官方在查不到名次時送 `-1`）。少送這 23 bytes，client 會把
   `text_rank` 第 13 格留在上一頁的內容；多送第 7 個 int，它會被當成第一列的
   `iGrade`，整份清單錯位。
2b. **6158 的欄位順序是 `iCode, id[15], iCharacterType, iFace, iPosition,
   iTitleIcon, iFameIcon, iItemNum, items…`, 而且 id 在前。** exe `sub_7D4820`
   的讀取序列（`push $4` / `push $0xF` / **六個** `$4` / 每件道具一個 `$4`）就是這樣；
   2006 source 把 type int 放在 `id` **之前**，照抄會讓每個欄位都位移 15 B；source
   還會在每個值為 `1` 的 total 名次後多塞 `szAlias[21]`，exe 完全沒有讀。
   `iPosition`/`iTitleIcon`/`iFameIcon` 中間只讀到 `iItemNum` 為止是常見誤讀 —
   `push $0x4` 長得一樣，少了這三欄會把道具數當成 title sprite index。
3. **6162 是「3 個 int 標頭 + 37 B 列」，而且沒有 `iIsMyClub`。**
   exe `sub_7DA800` 讀 `a2[0]`（iType）、`a2[1]`（iCategory）、`a2[2]`（**列數**）
   之後就進列迴圈（`for (Value = 0; Value < 15; ++Value)`），每列
   `int iClubSN, int iClubMark, char name[17], int iGrade, int iValue, int iUnknown`
   = 37 B；「自己是不是俱樂部成員」不是封包欄位，而是用
   `strcmp(列名, 玩家俱樂部名)` 判斷（`:472592`），頁數則由
   `(iType-1)/15+1` 推。官方 source 寫的是 `iType, iCategory, iPage, iListNum`
   + 31 B 列 + 尾端 `iIsMyClub`，**五處都不同**；照抄會讓 client 把 `iPage`
   當列數（0 → 一列都不畫），尾端的 `iIsMyClub` 也會被當成第 1 列的 `iClubSN`。

**6163 故意不回包**：`Process_FSClubRank` 先 `FindClub(iClubSN)`，找不到就 `return`
（連錯誤碼都沒有）。模擬器沒有俱樂部，所以任何名字都查不到 → 靜默是唯一正確行為；
送一包全 0 的 6164 會讓 client 去載入 `c0.xml` 並把角色清空。

### 10.11 俱樂部（6411–6493，本節新實作）

模擬器**沒有俱樂部資料庫**，但這不是「全部跳過」的藉口：官方把俱樂部放在另一支
`ClubServer` 後面（`ClubServer/ClubThread.cpp` + `CommonLib/FSClubCommon.h`），
而一個全新、尚未有人開團的伺服器，`GetClubSN()` 對每個帳號都是 0、`CClubManager`
是空的。照這個狀態走官方 handler，會得到下面這張表——**其中兩類真的會回包**，
其餘官方在組包之前就 `return`。

| 請求 → 回應 | 官方 server | client / exe consumer | 模擬器 | 級別 |
|---|---|---|---|---|
| 6411 → 6412 | `CLobbyProcessPacket.cpp:2067`（`int iSuccess`，`pLobby->Exit` 成功 = 0） | `Process_EnterClub`（`InterfaceLayer_Lobby.cpp:3009`，只讀 `int`，==0 才換層）；exe `case 0x190A` | 已實作 `iCode = 0` | **A** |
| 6413 → 6414 | `CClubProcessPacket.cpp:104`（`int iSuccess`） | `Process_ClubExit`（`InterfaceLayer_ClubList.cpp:732`） | 已實作 `iCode = 0` | **A** |
| 6440 → 6441 | `CClubProcessPacket.cpp:174`（`BYTE page, BYTE strlen, str[strlen]`；`strlen > 64 → 63`、`<= 1 → 0`） | `Process_ClubList`（`:352`）；exe `sub_637510`（`case 0x1929`） | 已實作（**空清單 + 搜尋字回音**） | **A** |
| 6442 → 6443 | `Process_FSClubPRListReq`（`:245`）+ `CFSGameUser::SendClubPRList`（`CFSGameUser.cpp:2874`） | `Process_ClubPRList`（`:396`）；exe `sub_6377A0`（`case 0x192B`） | 已實作（空清單 + `strlen+1` 回音） | **A** |
| 6450 → 6451 | `Process_FSClubCreateReq`（`:416`）：`CheckID` → 已在團 → `GetUserSkillPoint() < 10000` | `Process_ClubCreate`（`:587`，讀 `name[15]` + `BYTE btResult`） | 已實作：非法名 → **2**、點數不足 → **3** | **A** |
| 6424 → 6425 | `Process_FSClubMemberReq`（`:125`）—— **函式 body 是空的** | `InterfaceLayer_MyClub.cpp:627` → PopupClub | 靜默（官方也不回） | **A** |
| 6426 / 6428 | `:130` / `:140`，`FindClub` / `GetClubSN()==0` 早退 | `Process_ClubMember` / `Process_ClubMemberAdmin` | 靜默 | **A** |
| 6444 `C2S_CLUB_ADD_PR` | `:259`，需要 `adminLev >= CLUB_ADMINISTRATOR` | 無對應 S2C（結果走 6443） | 靜默 | **A** |
| 6445 / 6447 | `:292` / `:368`，`FindClub(clubSerial)` 失敗即 `return` | `Process_ClubInfo`（MyClub `:236`） | 靜默 | **A** |
| 6452 / 6454 / 6456 | `:482` / `:514` / `:531`；6454 把請求轉給 ClubServer，`FindClub` 失敗就沒有回應（`ClubThread.cpp:460`） | `Process_ClubDestroy`（`:708`）/ `Process_ClubJoin`（`:637`）/ `Process_ClubQuit`（`:670`） | 靜默 | **A** |
| 6460 / 6462 / 6470 / 6472 | `:577` / `:587` / `:616` / `:626`；`SendClubNotice` 的 `FindClub` 失敗（`CFSGameUser.cpp:2913` / `:2959`） | `Process_ClubNotice`（MyClub `:319`）/ `Process_ClubBoard`（`:336`） | 靜默 | **A** |
| 6480 / 6482 / 6484 / 6490 / 6492 | `:692` / `:700` / `:713` / `:654` / `:677`，全部 `GetClubSN() == 0` 早退 | `Process_ClubUniform` / `Process_ClubMarkUpload` … | 靜默 | **A** |

**這一區的官方 source 比 TW client 舊，兩處不能照抄：**

1. **6441 / 6443 的俱樂部名稱是 17 bytes。** 官方 composer 寫
   `MAX_CLUB_NAME_LENGTH+1`，而 `FSClubCommon.h:98` 是 `14` → 15 bytes；
   兩個 exe consumer 都是 `memcpy(&v9[1], Src, 0x11u)`（`sub_637510` /
   `sub_6377A0`）。列寬直接決定後面 `dwClubMark` / `szMasterID` 的位置，寫成
   15 會讓整排欄位錯開 2 bytes。→ **照 exe 用 17**。
2. **6441 的 `dwClubMark` 在 `szMasterID` 之前**（exe 讀 `v9[6]`、再讀 15 bytes
   的 master id），官方 source 的 `sp.Add` 順序也是 emblem → masterID，兩者一致；
   但把名稱寫成 15 時，`v9[6]`（byte 24）會吃到名稱尾巴，看起來像「順序不同」。
   寬度修正後順序就回到一致。

**兩個不能省的尾巴**：6441 與 6443 都以「搜尋字回音」結尾。6441 用
`BYTE btLen` + 原字串（client `memcpy` 到 `m_szFindWord`，即 `this+301`，搜尋框
直接顯示它）；6443 用官方的 `strlen+1`（含 NUL，所以空搜尋是 `01 00` 不是 `00`）。
少了 6441 的回音，client 會把上一個搜尋字留在框裡，看起來像「搜尋沒生效」。

**6451 的 `CheckID` 是真的規則，不是裝飾**：`CProcessPacket.cpp:1335` 只放行
ASCII 英數與 `0xB0A1..0xC8FE` 的雙位元組字；空白、標點、落單的 lead byte、空字串
全部失敗 → 結果 **2**（client 顯示「특수문자나 욕설이 포함된…」）。模擬器照抄這段
（`isValidClubName`），並照官方順序**先驗名、後驗點數**，所以「有空白又沒錢」的名字
回 2 而不是 3。

### 10.12 尚未解決的硬編碼 / 缺口清冊

依「會不會讓 client 顯示錯誤」分級：

| 項目 | 位置 | 現況 | 級別 |
|---|---|---|---|
| 商品購買完整目錄 6079→6080 | `onShopItemSelect` | 目前只回 `iOp, itemCode, 0, -1`（未上架）；完整 `Command_ShopItemBuy` 需要商店目錄 | **B** |
| 制服清單 6121→6122 | 已實作 | 衣櫃空 → 只回空清單；無資料來源 | **C** |
| `iExpMin/iExpMax` | `levelUpExp()` | 官方表在 cfg，repo 沒有 → 用 `100×1.25^(lv-2)` 近似 | **C** |
| EXP/skill point 的**數值** | `CFSGameRoom.cpp:5230-5300` | **算式已完整還原**（見下），缺的是 `CFGCODE_EXP_POINT*` 指向的 DB 列 | **C** |
| `GetUserCoin/SkillPoint` | `coinOf()/skillPointOf()` | 硬回 0；DB 無欄位 | **C** |
| `IsClubMember` | 6011/6039 | 硬回 0；無俱樂部模型 | **C** |
| `iLeague` | 6011/6039 | 硬回 0；無聯賽/升降級 | **C** |
| `iCharacterType/iFace` | 6011/6039 | 硬回 1/1；無創角流程（`C2S_FS_AVATAR_CREATE_REQ` 未實作） | **C** |
| 6057 / 7301 / 7308 | 無 case | client 有 consumer，但屬於隊戰房間（模擬器未建模）；7308 的上游 7307 在官方是死碼（§10.13） | **C** |
| 俱樂部 6411–6493 | `src/club.ts` | 版面已照 exe 實作（§10.11）；沒有俱樂部資料庫，所以清單永遠是空的、其餘請求照官方早退而靜默 | **C** |
| 排行榜的**實際名次** | `src/ranking.ts` | 版面已照 exe 實作，但沒有對局記錄表 → 所有清單為空、名次全 `-1` | **C** |
| 團隊區 8001–8041 | `CLobbyProcessPacket.cpp:79-83`（只接 8001/8005/8019/8020/8029）+ `CTeamProcessPacket.cpp` | 8001 空頁、8019 拒絕（`-1`）、其餘靜默；不建模團隊房間 | **C** |
| 好友/信件**持久化** | `src/social.ts` | 只存在 process 記憶體，重開 server 清空（官方存 ODBC / CenterServer） | **C** |
| `world.leave()` | `world.ts:480` | 仍只 `conns.delete`；斷線不會清 seat（4001 才會） | **B** |
| `catalog` / 商店目錄 | 6068 | 6068 只回 4-int 表頭 + 空列表 | **C** |

**EXP / skill point 的官方算法（已還原，缺資料不缺程式）**：

```c
iEstEFF = iESTIMATE_EFF[iTeam][j] + iEstEFFAdd;          // 寫回 GameRecord
iParam  = iLeague;           // <3 用原值
        = (diff >= 16 && 贏方是弱者) ? 3 : 4;            // iLeague == 3
        = 4;                                             // iLeague > 3
training server : GetCfg(CFGCODE_EXP_POINT_BEGINNER, iEstEFF)              -> iParam[0]
game mode 1     : 10 人 -> CFGCODE_EXP_POINT_5_5 / 8 人 -> CFGCODE_EXP_POINT_4_4
                   -> iExp = iParam[iParam]
其他            : GetCfg(CFGCODE_EXP_POINT, iEstEFF)                      -> iParam[iParam]
skill point     : 同一組 CfgCode，索引改成 iEstEFF + 7
```
`CFGCODE_EXP_POINT` = 27、`_BEGINNER` = 45、`_5_5` = 46、`_4_4` = 48
（`CommonLib/FSCommon.h:89/110/112/117`）。每個 CfgCode 對應的 `iParam[0..4]`
五個整數存在 DB 設定表，repo 內沒有 dump；`tools/` 也沒有任何來源。
所以「EXP 是 0」目前是**正確的已知限制**，不是待修的 bug。

**「假 success」檢查**：目前回 `0`/`1` 但不代表真的做了事的地方只剩
`6063→6064`、`6103→6104`（頁面離開，官方也只回 iSuccess）與
`6078→6077`（餘額 0 是真的）。其餘已改為依實際狀態回值。

### 10.13 官方 server「死碼」：不必實作，但**必須知道為什麼**

以下請求在官方 2006 原始碼裡有 handler，看起來像缺口，實際上這版 binary 不會產生
client 可見的結果。實作它們等於送一個官方從不送的封包。

| 請求 | 官方位置 | 為什麼是死的 | 模擬器 |
|---|---|---|---|
| **7307** `C2S_CHANGE_TEAM_MEMBER_NUM_REQ` | `CTeamProcessPacket.cpp:1784` → `CFSGameTeam::ChangeTeamMemberNum`（`CFSGameTeam.cpp:2223`） | 函式**第一行就是 `return false;`**（`//// 통합되면서 …`，韓文註解「整合後不能再改」），整個 body 被註解掉 → 永遠不會 broadcast 7308 | 明列 `case 7307: break;`（不回包） |
| **6314 / 6315** 以外的 6322 | `CenterSvrProxy.cpp:169` | `S2C_MSG_AT_FRIEND` 的 composer 被註解掉，改送 `5002 S2C_CHAT` | 走 5002（見 §10.9） |
| **6153/6157/6159 排行榜** | `CRankProcessPacket.cpp:80/255` | 需要 `CFSRankManager` + 排名 DB；`GetRankPageIdx` 失敗時**直接 return**（連空清單都不送）。`6154` 的 tail（自己的排名 + 14 筆好友排名）沒有資料源 | **未實作**（client 有 consumer，但只能送「什麼都沒有」） |
| **6016** `C2S_FS_AVATAR_INFO_REQ` | 官方 `LoginServer/FSLoginCommon.h` 註解掉；GameServer 沒有 handler | exe 有 compose（`sub_711D60`）但 server 從不回 6015 → 沒有實際流量 | **不回**（照官方） |
| **1005/1006/1100/1200** | Launcher/LoginServer | exe 內完全不存在（`sub_C6E600` 與 `case 0x…u` 命中 0） | N/A |

**教訓**：`master_table.json` 的 `dir = C->S` + `id+1` 有 client handler
**不等於**「該實作」。這一輪逐一回到官方 handler 讀第一行，才發現 7307 是
`return false;`。剩下的 40 個「有 consumer 的缺口」要照同樣方法一個一個確認。

### 10.13b 70xx 的「死請求」（9 個，全部刻意靜默）

官方 2006 source 把 `CRoomProcessPacket.cpp:116-123` 的 `case` 整段註解掉，TW exe
也沒有對應的 `case`。這些 id **不是**「還沒實作」，而是原廠就不要它們了，
所以模擬器寫成明確的 `case ...: break;`，而不是落到 `default`：

| ID | 官方狀態 | 為什麼不能回包 |
|---|---|---|
| 7004 `C2S_PLAY_SCENE_REQ` | `:116` 註解掉 | 場景握手已被 6030 的 load snapshot 取代 |
| 7006 `C2S_PLAY_SCENE_END` | `:117` 註解掉 | 同上 |
| 7008 `C2S_TURN_START_EVENT` | `:118` 註解掉 | 其 S→C 鏡像 7007 在 exe 也是空 case |
| 7010 `C2S_TURN_END_EVENT` | `:119` 註解掉 | 其 S→C 鏡像 7009 無 client handler |
| 7016 `C2S_COUNTER_START` | `:122` 註解掉 | counter popup 走伺服器主動的 7025 |
| 7020 `C2S_TIME_REQ` | `:123` 註解掉（handler 仍讀 `int, BOOL`，但整段在 `/* */` 內） | 投籃計時走 7021 / 7023 |
| 7036 `C2S_PICKUP_BALL` | 無 handler（只有它餵的 rank counter） | 無回包 id |
| 7053 `C2S_GAME_POG_REQ` | 無 handler，7045/7054 也不由它觸發 | 無回包 id |
| 7061 `C2S_GAMEEXIT_REQ` | handler 本體是 `{ }` | 7063 屬於 7065，不是這裡 |

**不要**把 7063 當 7061 的回包：7063 `{ int -1, char szUserID[15] }` 是
`Process_FSGDisconnectedGame`（7065）的廣播。

### 10.15 團隊大廳（80xx）

模擬器**不建模團隊**：`CFSGameTeamManager` + `CFSGameTeamRoom` 是在既有房間狀態機
之上再疊一層，且 client 要按「建立隊伍」才會走進去。因此只做「不讓 client 卡住」
的最小集：

| ID | 做法 | 依據 |
|---|---|---|
| 8001 → 8002 | **空頁 OP stream**：`OP0_CLEAN`（20 B，5 個 int）+ `OP4_END`（4 B） | 官方 `SendWholeTeamListInLobbyInPage`（`CFSGameTeamManager.cpp:229`）；exe `sub_A8B1B0`（`case 0x1F42`） |
| 8019 → 8020 | 拒絕，`int iErrorCode = -1` | 官方只寫 error code（`Process_FSLCreateTeam`） |
| 8003/8005/8007/8009/8011/8013/8015/8017/8021/8023/8025/8027/8029 | 靜默 | 需要團隊房間；官方 lobby dispatch 只接 8001/8005/8019/8020/8029，其餘落到 `CProcessPacket` 也沒有 team case |

**8002 的 `OP0_CLEAN` 是 5 個 int，不是 1 個**：`iOp, iGameMode, iType, iMode, iPage`
（`iGameMode` 是 2006-08-29 加的，同一檔案上方的舊 `SendWaitTeamList` 只寫 `iOp`）。
只送 1 個 int 會讓 client 把 `iGameMode` 當成 `iType`、把 `iMode` 當成頁數，
整頁判斷錯誤。`OP1_CREATE` 的列是 `TEAM_INFO_SIZE` blob（`GetTeamInfoInLobby`），
目前不序列化——沒有隊伍就不會走到。

**8001 的 C2S 是四個 int**：`iType, iDir, iFindStartID, iPage`。exe composer
`sub_714170`（`:387023`）把按鈕 id 5..8 映射成 `iType` 0..4 之後才送出，
所以伺服器收到的 `iType` **不是** `iGameMode`；官方 `Process_FSLTeamList`（`:1100`）
自己也把前兩個 int 當 `iGameMode` / `iReadMode`，再用 `iType` 選清單
（3 = 全部等待、4 = 錦標賽等待 → 回 3 且 `iMode = 0`、5 → 回 3 且 `iMode = 1`）。

### 10.16 開局失敗回滾（6052 → 6025 `-1`）與「刻意不回包」清單

**6052 `C2S_GAME_START_FAIL_REQ` 沒有 payload**：官方
`Process_FSGGameStartFail`（`CRoomProcessPacket.cpp:1579`）連 `Read` 都不呼叫，
整個 body 直接丟掉（送空的合法、送雜訊也無害）。

**回應是 6025，不是新的 id**：`CFSGameRoom::ProcessGameStartFail`
（`CFSGameRoom.cpp:2208`）對**全房**廣播 `S2C_GAMESTART_RES`，`int iErrorCode = -1`，
並把每個成員 `SetUserState(NEXUS_WAITROOM)`、`SetFSRoomStatus(WAIT)`、兩隊
`SetTeamUserState(U_WAIT)`——房間從讀取畫面退回等待房。client 的
`Process_StartGame` 只看第一個 int，所以成功與失敗**共用一个 id、靠 `iErrorCode` 區分**。

- 前置條件：只有 `GetFSRoomStatus() == load`（`R_LOAD` / `R_NETWORK_CHECK_START` /
  `R_NETWORK_CHECK_END`）才受理；在等待房送 6052 會被**靜默丟棄**。
- exe 側 `case 0x17A4` / `case 0x17A5` **都是 0 命中**：client 送得出 6052，但沒有
  reader。仍必須回包，因為**房間狀態機要回滾**，不能靠 client 是否解析。
- 模擬器：`server_ts` `onGameStartFail`（`handlers.ts`）+ `server/emulator.py`
  `on_game_start_fail`，兩邊都把 6025 補滿 26 B（`-1, szIP[16], u16 port, int opt`），
  避免 client 讀到短記錄。

**「讀了但不回包」的三個 id**（本輪從隱性 fall-through 改成顯性 `case …: break;`）：

| ID | 伺服器做什麼 | 為何不回 |
|---|---|---|
| 6042 `C2S_UDP_RESPONSE_RES` | `Process_FSRUDPCheckResponse`（`CRoomProcessPacket.cpp:548`）把 `iResTime` 累加進 `ProcessUDPCheckCount` 並寫 log | 每個分支都直接 return；client 不等 ack |
| 6320 `C2S_MSG_TO_ALLFRIEND` | 讀 `short msgLen` + **固定** `char msg[128]`（整框 130 B），轉給 CentreServer | 由 CentreServer 用它自己的 socket 廣播 5002；單機模擬器沒有好友圖 |
| 6321 `C2S_MSG_TO_FRIEND` | 同上（`recvID[17]` + `msgLen` + `msg`） | 回覆是 5002 `S2C_CHAT`，不是 6322；exe 也確實沒有 `case 0x18B1` |

> 6042 ≠ 6052：前者是網路品質取樣（永遠靜默），後者是讀取失敗回報（一定回 6025）。
> 兩者先前被並列在同一行 no-response 註解裡，是本輪修掉的實質錯誤。

### 10.17 重複 GameID（81xx）與「client 根本不送」的 20 個 C2S

**81xx 是雙向真封包**（`LoginServer/FSLoginCommon.h:80-86`，2006.08.28 加）：

| ID | 方向 | payload | 實作 |
|---|---|---|---|
| 8100 | C2S | **0 B** | `onGetDuplicationGameId` |
| 8101 | S2C | `BYTE btResult[, BYTE bCamp, int slot, char id[15], int lv, int pos]`（29 B）；找不到時**只有 1 B** | 同上 |
| 8102 | C2S | `int iGameIDIndex` + `char szGameID[15]` = 19 B | `onCheckDuplicationGameId` |
| 8103 | S2C | `int iResult`（1 可用 / 0 已存在 / -1 不合法） | 同上 |
| 8104 | C2S | 同 8102 | `onSetDuplicationGameId` |
| 8105 | S2C | `int iResult`（1 改名成功 / 0 拒絕 / -1 不合法） | 同上 |

三個回包**都有 exe reader**（8101 `else if (a2 == 8101)` → `sub_6AE790`、
8103 `case 0x1FA7u` → `sub_6AED50`、8105 `case 0x1FA9u` → `sub_6AF160`），
所以這不是「送出去沒人讀」的死流程。`docs/id_conflicts.md` §3.4 原本寫
「三個 `_RES` 從未在 exe 出現」已更正——8101 用的是 `else if`，不是 `case`，
`grep "case 0x1FA5u"` 會整個漏掉。

**驗證「client 到底送不送」的正確方法**：`sub_C6E600(id, len, buf)` 的第二個
參數就是 payload 長度（已在 `sub_C72AF0` 確認 `a3 + 8` 寫進封包標頭）。
用 `grep "sub_C6E600(<id>,"` 掃全 exe 比對 `case` 可靠得多——`case` 只證明
「有人讀」，`sub_C6E600` 才證明「有人送」。

**剩下 20 個未 handle 的 C2S，其中 11 個 client 根本不送**（`sub_C6E600` 零命中，
且全檔也沒有該數字的任何形式）：6075、6094、6112、6155、6203、7306、8018、
32105，加上在 exe 只作為陣列大小出現的 8040（`_BYTE v1[8196]` 之類）與
8037（`_BYTE v50[8037]`）。這些 id 保留在表裡只是因為官方 header 有定義，
模擬器**不需要**回應——沒有任何 client 會等。

**真的有送、但需要 LoginServer / 道具表 / P2P 才能正確回答的**：

| ID | client 送出 | 為什麼模擬器仍是靜默 |
|---|---|---|
| 6006 `C2S_FS_USERRECORD_LIST_REQ` | `sub_C6E600(6006, 0, …)` | 官方兩個 header 都只有 `//#define`／沒有 `case`，回包由 CenterServer 的戰績庫產生 |
| 6016 `C2S_FS_AVATAR_INFO_REQ` | `sub_C6E600(6016, 0, …)` | 空請求；資料源是 LoginServer 的 avatar 表 |
| 8036 `C2S_CREATE_AVATAR_REQ` | `sub_C6E600(8036, len, …)` | 需要 `CFGCODE_AVATAR_*` 設定表才能算身高/體重/12 項能力；建角流程模擬器不支援 |
| 8038 `C2S_FS_AVATAR_DELETE_REQ` | 19 B（`szGameID[15]` + …） | 需 KS 身分證後 7 碼驗證（`spFSCheckSSN2`），模擬器沒有 |
| 32101/32103/32107 | UDP 直送 | P2P / RakNet 層，走的是遊戲 socket 不是 30000 控制埠 |

> 這 20 個 id **全部**在 `server_ts/src/handlers.ts` 與 `server/emulator.py` 的
> 分派裡都落到 default，也就是「不回應」。本節的作用是把「不回應」從猜測變成
> 有依據的決定。

### 10.18 7025 / 7036 / 7043：三個「有送但不會照預期出現」的封包

用 `tools/server_sends.py` 的實送清單 ∩ exe 的 reader 清單，減掉模擬器已送的，
得到 23 個候選 S2C。逐一追到 send site 之後只剩**一個真缺口**：

| ID | 官方 send site | 結論 |
|---|---|---|
| 7043 `S2C_THUMBNAIL_RECORD` | `CFSGameRoom::SendThumbnailRecord`（`:3008`）← `CheckThumbnailRecord`（`:5947`） | **已實作**（本節） |
| 7025 `S2C_DISPLAY_COUNTER` | `CFSGameRoom::DisplayCounter`（`:1782`），**唯一呼叫點** `:4486`（`ready` 房倒數） | 刻意不送，見下 |
| 6036 `S2C_ATTENTION_PLAYER` | `CFSGameRoom::SendAttentionPlayer`（`:2695`），唯一活著的呼叫點在 `CTeamProcessPacket.cpp` | **官方 lobby 路徑整段註解掉**（`CLobbyProcessPacket.cpp:602-612`），只有團隊房會送 |
| 6086 `S2C_GAME_BONUS_NOTICE_REQ` | `CFSGameTeam::CheckGameBonusMode`（`:1921`） | 需要團隊 5 連勝計數，模擬器沒有團隊 |
| 8017 `S2C_GOTO_TEAM_MODE_REQ` | `CFSGameTeam::SendGameCancel`（`:1679`） | 只從 `CFSGameTeamRoom`/`CFSGameThread` 呼叫（團隊配對取消），無團隊即不可達 |
| 7301 `S2C_TEAM_INFO_IN_ROOM` | `CFSGameTeamRoom.cpp:953/994` | 同上；C2S 方向（7302）已接受，S2C 方向改為顯性 no-op |
| 6021 `S2C_FS_CLUBMEMBER_CNT` | 只有 `LoginServer`（`CFSLoginThread.cpp:3165`、`ClubSvrProxy.cpp:94`） | 走登入伺服器，不在 30000 埠 |

其餘 15 個（8004/8006/8008/8010/8012/8014/8024/8028、6420-6423、6090、6315、
6381）全部只在**團隊房 / 俱樂部 / 防外掛 / 商城**路徑上，模擬器不建模那些物件。

**7025 為什麼不送**：整包只有兩個 int，而 `iCounterType` 永遠是 `2`
（`ready` 倒數）。exe `sub_817990` 第一行就是 `if (type != 2) return;`，接著把
`iCounter` 丟給倒數 UI。模擬器沒有房間計時器——`startNetworkCheck` 在隊長按下
ready 的同一瞬間就發出 6083，倒數已經是 0，送 `{2,0}` 只會被解析後忽略。
`handlers.ts` 仍保留 `READY_COUNTER_TYPE` / `readyCounterPayload()`，接上計時器
時可直接用。

**7043 的觸發條件（已實作）**：`CRoomProcessPacket.cpp:1092-1093` 在 2/3 分進球時
呼叫 `CheckThumbnailRecord(pUser, RANK_POINT|RANK_3POINT)`。該函式先過門檻
（`point2+point3 >= 6`、`point3 >= 9`，其餘四類 `>= 3`，`RANK_3POINT` 未達 9 時
**退回 `RANK_POINT` 判定**），再比 `m_iaMaxGameRecord[]`，每次刷新
`m_iThumbnailTurn++`，只有 `% 3 == 0` 才 `BroadCast` 並歸零。所以 5 顆三分球
（15 分）只會產生 **1 個** 7043，這正是測試裡釘住的行為。

### 10.19 S2C reader 覆蓋率：三方矩陣與它的兩個盲點

用三份資料建矩陣（`tools/dispatch_map_full.json` 的 reader 欄 ×
`tools/server_sends.py` 的 `live_names()` × `server_ts/src` 的 `sendPacket(`），
涵蓋 198 個 S2C 類 ID（不含 32xxx P2P）：

| (exe reader, 官方有 live send, 模擬器有送) | 數量 | 判讀 |
|---|---|---|
| (T, T, T) | 64 | 已完整 |
| (F, T, F) | 32 | 官方會送、exe 無已知 reader、模擬器不送 → 多為 §9 的工具盲點，見下 |
| (F, T, T) | 29 | 模擬器自造（官方不送），需逐筆確認是否有害 |
| (F, F, F) | 27 | 無關 |
| (T, T, F) | **19** | **真缺口候選** = 6036, 6086, 6090, 6315, 6381, 6420-6423, 7025, 7301, 8004/8006/8008/8010/8014/8017/8024/8028 |
| (T, F, F) | 20 | 只有 exe reader，官方不送 → 死 reader |
| 其餘 | 5 | (T,F,T) 3、(F,F,T) 2 |

19 個真缺口候選與 §10.18 的排除表**完全一致**；本輪把它們逐一追完後，
6090 確認**刻意靜默**（無俱樂部球衣），19 個全部已有書面理由。

> 這張表只回答「有沒有送」，**不回答「送得對不對」**。6087 就是反例：它在矩陣裡
> 一直是 `emu = T`，但送出的時機完全錯誤（被當成 6089 的回包），真正的送點
> （進房／建房）從缺——這種「有送但送錯」的缺口用三方矩陣永遠看不出來，
> 必須逐個對回官方 send site。詳見本節末段。

另外兩欄本身也不可信：

1. **`reader = F` 不代表 exe 不處理。** `dispatch_map_full.json` 只涵蓋 11 個
   已逐行驗證的分派器；本輪有 **56 個「官方會送、reader 欄為 F」** 的 ID，
   其中至少 6013 `0x177D`、6164 `0x1814`、6322 `0x18B2`、6427 `0x191B`、
   7110 `0x1BC6` 在全檔用字面 `case 0xNNNNu` 找得到 handler（6013 的 handler
   是 `sub_7DB450`，在 `0x6f4690` 那張表的**另一條**分派路徑上）。
2. **`官方 live send = T` 也不代表 client 會用到。** 反例是 6315
   `S2C_RECV_PAPER` 與 6316 `S2C_RECV_PRESENT`：`CFSGameUser.cpp:2666/2703`
   確實送了，但 client 端是 `case` 還是別的機制從未定位，而模擬器改用 6314
   投遞信件——文件層面必須保留「官方有送、client reader 未定位」的雙重註記，
   不能寫成「client 不支援」。

**本輪順帶修掉的實作錯誤（6089）**：`onSelectUniform` 原本在 `iType == 0` 時
回 6087，`iType == 1` 時靜默——兩者都與官方相反。

| | 官方（`CFSGameUser::SendUniformInfo(1, iType)`，`:3370`） | 修正前模擬器 | 修正後 |
|---|---|---|---|
| `iType = 0` | 旗標沒開 → 什麼都不送 | 送 6087 `iEnable = 0` | 靜默 |
| `iType = 1` | 無俱樂部球衣 → 什麼都不送 | 靜默 | 靜默 |
| 6087 的真正來源 | `SendUniformInfo(0/2)`：建房／進房 `CLobbyProcessPacket.cpp:495/615/706`、改模式 `:1591/1654`、球衣到期 `CFSGameUser.cpp:3482/3513` | 誤當 6089 的回包，真正的送點從缺 | 6089 不送；**建房 3006、進房 3008 之後補送 6087 `iEnable = 0`** |

6087/6090 的 exe reader 都確認過：`0x80d250` → `sub_823BA0`（6087，
`*(this + 1640) = *a2 != 0`）、`sub_823C00`（6090，`*(this + 1641) = *a2 != 0`
後 `sub_82BA60` 刷新 UI）。兩者都只讀 `a2` 第一個 int 的非零性。

測試改動：6089 的兩個 `iType` 都必須**完全靜默**；3005/3007 之後則必須收到
6087 `iEnable = 0`（`integration.test.ts` 與 `test_client.py` 都補上）。

### 10.14 其餘已知差異（摘要）

| 項目 | 差異 | 級別 |
|---|---|---|
| 6045 `iGamePosition` | 官方送 `AvatarInfo.Status.iGamePosition`；模擬器先前寫死 1，現改送 `room_members.position` | **A** |
| 6056 廣播 | 官方 `BroadCast` 全房 + `IsTeamChief()` 前置；模擬器同 | **A** |
| 6030 record | 113 B／筆（官方 `SG2S`/`S2C` snapshot 對齊），欄位值多為 0 | **B** |
| 6025 `iNetworkOption` | 0 = TCP、1 = UDP（client 會 `+1` 再比對） | **A** |
| 7105 離開玩家清單 | `Process_FSLExitUserList`（`:338`）只做 `SetInUserListPage(FALSE)`；exe 無 `case 7105` | **A**（刻意靜默） |
| 7204 → 7203 聯盟升級 | 無 `Process_*`，官方也從不送 7203；雙向死 id | **A**（刻意靜默） |
| 7103 / 7104 選項 | 三個 option 由 `CFSGameUser` 建構子 `memset` 成 **0**；`iType` 未知 → `iResult = -1`；值沒變 → **不回包** | **A** |
| 7052 計分 | `rawEff = Σ w_i × stat` → 隊內排名 → `clamp(rank + iEstEFFAdd, 0, 6)`；權重表缺 `CFGCODE` | **C** |
| 32xxx P2P | 完全未實作（含 32100–32117） | — |
| 6052 開局失敗 | 全房 6025 `iErrorCode = -1` 並回滾到等待房（§10.16）；先前完全靜默 | **A** |

## 11. 建議的下一步（依價值排序）

1. **實作層**：`server_ts/` 已涵蓋大廳/房間/道具/技能、**開局握手（6083/6084 →
   6030 → 6031 → 6025 → 6024）**與**遊戲層對局記錄**（6028/7014/7012/7028/
   7030/7032/7034/7003/7067/7303 進、7052/7013/7063/7304/6029 出），見
   `server_ts/README.md`。仍未實作：32xxx P2P 中繼（含 32100–32117）、
   observer 路徑的 7052。EXP/skill point **算式已完全還原**
   （`CFSGameRoom.cpp:5230-5300`，見 10.12 末段），缺的是 `g_pFSDBCfg->GetCfg()`
   背後的 DB 資料表本身——repo 內沒有任何 dump，所以在補到資料前只能維持 0／佔位，
   這不是程式缺口，再翻 `.cpp` 也找不到數值。
2. **驗證層**：271 個「有名字但 exe 不處理」的 ID，值得逐一確認 client 端是否有
   對應 `case`（現有 `packet_reference.md` 已列，但沒有標「client 會不會處理」）。
   §10.19 已把 S2C 方向量化成 198 列矩陣，並指出 `dispatch_map_full.json` 只涵蓋
   11 個分派器、至少 5 個字面 `case` 被漏掉——下一步應該是把剩下那 56 個
   「reader 未定位」的 ID 用字面 case 補掃一輪。
3. **逆向層**：`1038–1047` 等 TW 特有 host 中繼封包的欄位格式仍只有 exe 證據（**C**），
   若要做完整 P2P 需要再從 `sub_A4xxxx` 系列逐一還原。
