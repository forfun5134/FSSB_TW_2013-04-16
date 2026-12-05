# 官方 ID 衝突與未併入協議層（ID Conflicts）

本文件記錄**同一原始碼樹裡存在的其它官方協議定義**，以及它們與
`FreeStyleU_DEVM.exe`（TW 2013-04-16）實際所用 ID 的衝突。

結論：`docs/packet_reference.md` / `docs/host_layer.md` 的主表**只採用**
**client `GameEx/PacketDef.h` + server `GameServer/FSGameCommon.h`**
這一對（它們互相同意，且與 exe 一致）。其它 header 的封包名稱**故意不併入**，
否則會出現同號不同義。

---

## 1. 已併入的權威來源

| 檔案 | 用途 |
|---|---|
| `program/client/Current/Source/GameEx/PacketDef.h` | client 端方向的權威命名（458 個封包名） |
| `program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h` | server 端方向的權威命名 |

兩者重疊處若同號則名稱一致；唯一實質衝突見 §3。

---

## 2. 未併入的其他協議層

這些 header 也定義了 `C2S_*`/`S2C_*` 名稱，但屬**不同伺服器 / 不同版本**，
與 exe 的 ID 空間重疊或無關：

| 檔案 | ID 範圍 | 說明 |
|---|---|---|
| `Nexus/NexusCommon.h`、`Nexus_New/NexusCommon.h` | 1xxx、2xxx、3xxx、4xxx、5xxx、**32xxx** | Nexus（center/login 轉送）。**32xxx 例外，已併入**（見 [packet_semantics.md](packet_semantics.md) §15） |
| `client/Tournament/Source/GameEx/PacketDef.h` | 11000–11039 | 聯賽（Tournament）專用 client，非 TW 主用戶端 |
| `LoginServer/FSLoginCommon.h` | 5201、6020、6021、6202–6204、8036/8037、8040/8041、8100–8105 | 登入伺服器命名。**只有主表沒用到的 ID（5201、6021、6202–6204、8100–8105）併入聯集**，見 §3.4；8036/8040 為 client 版同名異名（見 §3.3） |
| `CommonLib/FSCommon.h` | 6084（`S2C_CHECK_ALIVE_RES`） | 與 client 版 6084 衝突（見 §3） |
| `CommonLib/FSClubCommon.h` | 50211、50220–（Club server ↔ LoginServer） | Club server 對 LoginServer 的內部通道。唯一「有官方 handler 但 exe 完全沒有分派」的 ID `S2L_CLUB_MEMBERS_LOCATION = 50211` 就在這裡（見 §3.5） |

### 2.1 Nexus 與 exe 的 1xxx–5xxx 衝突範例

| ID | exe / 主表 | Nexus |
|---:|---|---|
| 1001 | `C2H_CHARACTER_MOVE` | `C2S_REQ_CHECK_VERSION` |
| 1002 | `C2H_CHARACTER_STOP` | `S2C_CHECK_VERSION_RESULT` |
| 1005 | `C2H_CHARACTER_PUTBALL` | `C2S_REQ_LOGIN` |
| 1100 | `C2H_CHARACTER_CHARSTATE` | `C2S_REQ_SERVER_IPPORT` |
| 2001 | `H2C_CHARACTER_MOVE` | `C2S_REQ_CHOOSE_CHANNEL` |
| 3009 | （未使用） | `C2S_REQ_QUICK_JOIN` |
| 4004 | （未使用） | `S2C_REJECT_INVITE` |
| 5003 | （未使用） | `C2S_WHISPER` |

→ 同一 ID 在兩邊意思不同，故不可合併。

---

## 3. 主表內部的名稱/同號衝突

### 3.1 `C2S_AVATAR_SELECT_INITEM_REQ`：client 6071 vs server 6075

```
client PacketDef.h:205   #define C2S_AVATAR_SELECT_INITEM_REQ   6071
client PacketDef.h:376   #define S2C_AVATAR_FEATURE_RES          6071
server FSGameCommon.h:175 #define C2S_AVATAR_SELECT_INITEM_REQ   6075
server FSGameCommon.h:171 #define S2C_AVATAR_FEATURE_RES          6071
```

client 版把 C2S 要求與 S2C 回應視為同號（6071），server 版則為 6075。
TW exe 兩個 ID 都沒有字面常數（`grep 6071/6075` 無命中），無法由 exe 判定。
**主表採用 server 版**（6075 = `C2S_AVATAR_SELECT_INITEM_REQ`、
6071 = `S2C_AVATAR_FEATURE_RES`），因為 C2S 由 server 端接收/解析。

### 3.2 6084：`C2S_TCP_CONNECT_READY_RES` vs `S2C_CHECK_ALIVE_RES`

- client / GameServer：`C2S_TCP_CONNECT_READY_RES` = 6084
- `CommonLib/FSCommon.h`：`S2C_CHECK_ALIVE_RES` = 6084

主表採用 client/GameServer 版。exe 在 6084 有完整多層 handler
（`0x6f4690:sub_70BE00`、`0xa28430:sub_A3D320`、`0x80d250:sub_823BA0`…），
與「TCP 連線就緒回應」語意一致。

### 3.3 8036 / 8040 / 8037 / 8041：同號不同名（client vs LoginServer）

| ID | client `PacketDef.h` | LoginServer `FSLoginCommon.h` |
|---:|---|---|
| 8036 | `C2S_CREATE_AVATAR_REQ` | `C2S_FS_AVATAR_CREATE_REQ`（`:51`） |
| 8037 | `S2C_CREATE_AVATAR_RES` | `S2C_FS_AVATAR_CREATE_RES`（`:52`） |
| 8040 | `C2S_CHECK_EMPTYSLOT_REQ` | `C2S_CHECK_EMPTY_SLOT_REQ`（`:56`） |
| 8041 | `S2C_CHECK_EMPTYSLOT_RES` | `S2C_CHECK_EMPTY_SLOT_RES`（`:57`） |

官方 server handler 以 LoginServer 版命名註冊
（`Process_FSCreateAvatar` / `Process_FSCheckEmptySlot`，
見 `LoginServer/CFSLoginThread.cpp`）。`host_layer.md` 已透過
ID→handler 反查把兩者對齊，並在表格中**兩名並列**（`S2C_CREATE_AVATAR_RES`
與 `S2C_FS_AVATAR_CREATE_RES` 各一列），這是刻意的：只認 client 名會讓
LoginServer 的送出點消失。

同樣情形還有 **6020**（client `C2S_TEAM_CHANGE_REQ` vs LoginServer
`C2S_FS_CLUBMEMBER_CNT`，`:37`）與 **6021**（LoginServer 獨有
`S2C_FS_CLUBMEMBER_CNT`，`:38`）——6020 的主表名稱保留 client 版，
LoginServer 的同號定義只在 §3.4 說明；6021 沒有 client 版，故併入聯集。

### 3.4 `FSLoginCommon.h` 的併入規則（只補空號，不改名）

`tools/packet_ids.py` 會載入 `LoginServer/FSLoginCommon.h`，但**只用兩件事**：

1. **解析 handler 名 → ID**（`resolve()`）。沒有這一步，
   `official_handlers.json` 裡 16 個 LoginServer 名（`C2S_FS_AVATAR_CREATE_REQ`、
   `C2S_CHECK_EMPTY_SLOT_REQ`、`C2S_GET_DUPLICATION_GAMEID_REQ`…）無法對到 ID，
   8036/8040 的 server handler 就會整欄空白。
2. **補進主表沒用到的 ID**（`login_only`）。規則很簡單：**該 ID 若已被
   `PacketDef.h` / `FSGameCommon.h` 命名，就跳過**；只有完全沒人用的號才併入。

結果（11 個 ID、`LoginServer` 獨有名稱）：

| ID | 名稱 | exe 端 | 官方 handler |
|---:|---|---|---|
| 5201 | `C2S_NOTICE_REQ` | 送出（`sub_C6E600(5201,…)` @ `006245F0`） | `Process_FSNoticeReq` |
| 6021 | `S2C_FS_CLUBMEMBER_CNT` | 分派 `0x80d250:sub_80E3B0` | —（LoginServer 送出） |
| 6202 | `S2C_CHARACTER_SLOT_INFO_RES` | 分派 `case 0x183Au`（fall-through 群組） | — |
| 6203 | `C2S_BUY_CHARACTER_SLOT_REQ` | — | — |
| 6204 | `S2C_BUY_CHARACTER_SLOT_RES` | 分派 `case 0x183Cu`（fall-through 群組） | — |
| 8100 | `C2S_GET_DUPLICATION_GAMEID_REQ` | 送出（3 處，**0 B payload**） | `Process_FSGetDuplicationGameID` |
| 8101 | `S2C_GET_DUPLICATION_GAMEID_RES` | **有 reader**：`else if (a2 == 8101)` → `sub_6AE790` | — |
| 8102 | `C2S_CHECK_DUPLICATION_GAMEID_REQ` | 送出（19 B） | `Process_FSCheckDuplicationGameID` |
| 8103 | `S2C_CHECK_DUPLICATION_GAMEID_RES` | **有 reader**：`case 0x1FA7u` → `sub_6AED50` | — |
| 8104 | `C2S_SET_DUPLICATION_GAMEID_REQ` | 送出（19 B） | `Process_FSSetDuplicationGameID` |
| 8105 | `S2C_SET_DUPLICATION_GAMEID_RES` | **有 reader**：`case 0x1FA9u` → `sub_6AF160` | — |

被跳過（因為主表已有該號名稱）：6011/6012、6020、6081/6082、6201、
8036/8037、8040/8041。其中 6020 是 `C2S_TEAM_CHANGE_REQ`（主表）vs
`C2S_FS_CLUBMEMBER_CNT`（LoginServer）——同名不同義，**不可**讓它覆寫主表。

> 8100–8105 是 TW 版早期的「重複 GameID 檢查」流程，**雙向都是真的**：
> client 用 `sub_C6E600(8100, 0, …)` / `(8102, 19, …)` / `(8104, 19, …)` 送出，
> 並各自有回包 reader（8101 `sub_6AE790`、8103 `sub_6AED50`、8105 `sub_6AF160`）。
>
> **先前這一節寫「三個 `_RES` 從未在 exe 出現」是錯的**（2026-12 更正）：8101
> 在 `:342991` 是 `else if (a2 == 8101)`，不是 `case`，用 `grep "case 0x1FA5u"`
> 會漏掉；8103/8105 則是 `case 0x1FA7u` / `case 0x1FA9u`。
> 回包不是靠 32118 UI 事件轉發，而是真的走 S2C dispatch。

### 3.5 `S2L_CLUB_MEMBERS_LOCATION` (50211)：唯一「無 exe 痕跡」的官方封包

- 定義：`CommonLib/FSClubCommon.h:18`，`enum { S2L_CLUB_MEMBERS_LOCATION = 50211 }`。
- 官方 handler：`LoginServer/ClubSvrProxy.cpp:63`
  `case S2L_CLUB_MEMBERS_LOCATION: Process_MemberLocation(recvPacket);`
  payload 是 `SS2L_CLUB_MEMBERS_LOCATION`（`FSClubCommon.h:287`）的原始 dump。
- 送出端：`ClubServer/ClubThread.cpp:276`、`:313`
  `CPacketComposer sp(S2L_CLUB_MEMBERS_LOCATION); sp.Add((BYTE*)&ss, sizeof(ss));`
- exe：`sub_C6E600(50211, …)` **0 次**、任何分派器 **0 次** → TW 用戶端完全不碰。
- 判定：**不併入 707 的聯集**。列入文件只是為了讓「官方封包 ↔ exe 封包」的
  差集完整；若你要實作 Club server 側才需要它，屆時應以 5021x 獨立號段處理。

---

## 4. 再生成時注意事項

- `tools/extract_official_handlers.py` 只從 **`case <NAME>:` → `Process*(`**
  擷取，且以 name 為 key；跨 header 同名異義它無法分辨，因此
  `official_handlers.json` 必須搭配 §1 的權威 defs 使用。
- 該工具現在會**先移除註解**再比對：官方原始碼裡有 23 個 server、31 個 client
  的 `case` 是**被 `//` 註解掉的**（例：`CRoomProcessPacket.cpp:131`
  `// case C2S_PICKUP_BALL:`、`LogicLayer_Host.cpp:1922`
  `// case C2H_CHARACTER_PUTBALL:`）。併入的話會變成幽靈 handler、
  也讓 payload 欄位錯誤地填滿。這些另存
  `tools/official_handlers_dead.json`，文件只在沒有 live handler 時
  以「(停用)」標示，**不**參與 ID→handler 對應。
- 若要把 Nexus 1xxx–5xxx 或 Tournament 11xxx 納入，必須先決定的版本基準，
  否則會產生同號不同義的錯誤表格。
- `tools/gen_docs.py` 只產生 `packets_{c2s,s2c,other}.md`；`docs/README.md`
  是**手寫**的（它要索引全部文件，不只這三張表），不要再讓它覆寫。
