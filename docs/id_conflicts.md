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
| `LoginServer/FSLoginCommon.h` | 5201、6020、6021、6202–6204、8036/8037、8040/8041、8100–8105 | 登入伺服器命名；8036/8040 為 client 版同名異名（見 §3） |
| `CommonLib/FSCommon.h` | 6084（`S2C_CHECK_ALIVE_RES`） | 與 client 版 6084 衝突（見 §3） |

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

### 3.3 8036 / 8040：同號不同名

| ID | client 版名稱 | LoginServer 版名稱 |
|---:|---|---|
| 8036 | `C2S_CREATE_AVATAR_REQ` | `C2S_FS_AVATAR_CREATE_REQ` |
| 8040 | `C2S_CHECK_EMPTYSLOT_REQ` | `C2S_CHECK_EMPTY_SLOT_REQ` |

官方 server handler 以 LoginServer 版命名注册
（`Process_FSCreateAvatar` / `Process_FSCheckEmptySlot`，
見 `LoginServer/CFSLoginThread.cpp`）。host_layer.md 已透過
ID→handler 反查把兩者對齊。

---

## 4. 再生成時注意事項

- `tools/extract_official_handlers.py` 只從 **`case <NAME>:` → `Process*(`**
  擷取，且以 name 為 key；跨 header 同名異義它無法分辨，因此
  `official_handlers.json` 必須搭配 §1 的權威 defs 使用。
- 若要把 Nexus 1xxx–5xxx 或 Tournament 11xxx 納入，必須先決定的版本基準，
  否則會產生同號不同義的錯誤表格。
