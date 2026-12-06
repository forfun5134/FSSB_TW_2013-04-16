# 03 — P2P 傳輸層（TCP 中繼控制、RakNet、ENet 變體、NAT 打洞與 Composer）

> 球局內的即時封包不走主 TCP，而是由主 TCP 的 **`32100..32117`** 控制通道協調，透過 **RakNet** 或 **ENet（1.1 相容變體）** 在玩家之間傳輸（Host 中繼或 UDP 打洞直連）。
> 本文所有關鍵行為（後端選擇、可靠性參數、ENet 標頭格式）皆以 `objdump` 機器碼驗證。

## 1. TCP 中繼控制通道（`32100..32117`）與後端選擇

`FSGameStartProcessMgr` 狀態機函式群位於 `0x00AEAFC0..0x00AEF1xx`：

| TCP ID | 方向 | 長度 | Payload / 處理函式 | 作用 | 信心度 |
|---:|---|---:|---|---|---|
| `32100` | S->C | 12 | `{u32 seq@0, u32 arg@4, u32 net_type@8}` → `sub_83D060` (L514650) → `sub_AEF150` (`0x00AEF150`, L836226) | 僅存參數（`mgr+276=seq`、`mgr+560=arg`、`mgr+552=net_type`），印 `T_MSG_NET_002`，尚未建 socket | 已驗證 |
| `32101` | C->S | 12 | `{seq, 0, mgr[139](mgr+556)}`（`sub_83D060` L514723） | **所有玩家（含 Host）皆回覆**，確認後端設定 | 已驗證 |
| `32102` | S->C | 42 | `{u32 flag@0, char[16] ip@4, …, u16 port@40}` → `sub_AEE230` (`0x00AEE230`, L835823) | 指示建立/連接 P2P session | 已驗證 |
| `32103` | C->S | 5 / 53 | 非 Host 回覆 | 回報 P2P 連線結果 | 部分 |
| `32106` | S->C | 0 | — | 狀態切換 | 部分 |
| `32107` | C->S | 4 / 12 | `sub_AEF630` 等 | 狀態回報 | 部分 |
| `32108` | S->C | 8 | `{u32 seq, u32 arg→mgr+532}` → `sub_83DB10` → `sub_AEE8E0` (`0x00AEE8E0`, L835965) | **Client 啟動**：`sub_AEBDD0(role=1/3/5, port=0, mgr+168)` 啟動 worker 執行緒綁 ephemeral UDP 並探測外網位址；`mgr+284=4` | 已驗證 |
| `32109` | C->S | 4 / 8 | `sub_AEFA40` 等（`32108` seq 不符時 `sub_83DB10` 回 4B `{0}`） | P2P 狀態回覆 | 部分 |
| `32110` | S->C | 213 | `{u32 seq, i32 host_missing@4, char[15] host_name@8}` + 10×`{char[15], i32}` → `sub_83DC70` → `sub_AF0000` | 指定 Host 名稱與節點資訊同步 | 已驗證 |
| `32112` | S->C | **44** | `{u32 seq@0, i32 nat_flag@4, u16 port@8, char[16] ip@10, u16 port2@26, 4×i32@28..40}` → `sub_83E120` (L515174) | **`@4==0` → `sub_AEEA20`（一般對戰 Host 啟動點：`role=2/4/6`，`mgr+464=1`，`mgr+284=5`）**；`@4!=0` → `sub_AEECC0` (`0x00AEECC0`, L836082) NAT 打洞；seq 不符回 `32113` 10B | 已驗證* |
| `32113` | C->S | 10 | 字串 `"GoldenBall : %d, 3sce : %d\n"` | 偵錯回報 | 已驗證 |
| `32114` | S->C | 42 | — | 中繼/連線參數 | 部分 |
| `32115` / `32117` | C->S | 8 / 12 | — | 中繼狀態回覆 | 部分 |

\* `sub_AEECC0` 在 Hex-Rays 中標記 `local variable allocation has failed, the output may be wrong!`，欄位解讀需搭配 `objdump`，不可單獨信任 `.c`。

> **D-01 結案補充（二輪 `objdump` 全掃）**：`0x11B5ED8` 經 150 處參照確認為 **Replay 錄影單例**（`CReplayDataHandle`），與 P2P 無關；`6025` 只讀 `@0 i32 res` 負責切場景。真正的 P2P 單例為 **`FSGameStartProcessMgr`（`0x11B1930`，getter `sub_808D30` L492509）**，所有 socket 都由 **`sub_AEBDD0`（L835039）以 `beginthreadex(sub_AEB500)`** 建立，呼叫點即上表的 `32108`（Client）與 `32112 @4==0`（Host）。完整順序見 [08 章 §2.1](08-audit-gaps-and-hardcoding.md)。

### `mgr+552` 後端類型（`sub_AEF150` 於 `0x00AEF246` 寫入）

`sub_AEB500`（`0x00AEB500`, L834793，plugin factory）依 `net_type` 建立 plugin：

| `net_type` | Factory code | Plugin 類別 | 說明 |
|---:|---:|---|---|
| `0` | `1` / `2` | `FSP2PNetRaknetClient` / `FSP2PNetRaknetServer` | **預設後端**：RakNet（最多 12 peers） |
| `1` | — | （無對應 plugin） | 缺少 plugin，不可用 |
| `2` | `5` / `6` | `FSP2PNetEnetClient` / `FSP2PNetEnetServer` | **ENet（1.1 相容變體）** |

Host 端啟動：`sub_AEEA20`（`0x00AEEA20`, L836004）設 `mgr+464 = 1`，並以 `sub_AEAFC0(mgr+60, ev6, …)`（`0x00AEAFC0`, L834642）建立 loopback 收件佇列，由 `sub_AEF090`（`0x00AEF090`, L836194）轉交本機遊戲邏輯。

## 2. 共用應用層事件與可靠性（重要）

RakNet 與 ENet wrapper 都把底層事件轉成同一組回呼事件（`ev`）：

| `ev` | 觸發時機（RakNet `data[0]` / ENet `ENetEventType`） | 備註 |
|---:|---|---|
| `1` | RakNet `0x10` (`ID_CONNECTION_REQUEST_ACCEPTED`)；ENet connect 成功設 `this+4=1` | RakNet 設 timeout `30000` ms |
| `2` | RakNet `0x11` (`ID_NEW_INCOMING_CONNECTION` / `0x12`?) | Server 端新連線 |
| `3` | RakNet `0x12` | 連線階段事件 |
| `4` | RakNet `0x14`/`0x15`（斷線/連線失敗）；ENet `ENET_EVENT_TYPE_DISCONNECT` (`2`) | 斷線 |
| `5` | RakNet `0x2A`；ENet 未連線 UDP 且 `buf[0]==0x0A`（`sub_C6FD50`） | 打洞/探測回應（payload 從 `data+1` 起） |
| `6` | RakNet `0xD1` (`ID_USER_PACKET_ENUM`+…)；ENet receive 且 `data[0]==0xD1` | **遊戲封包**（payload 為 `CPacketDecomposer` 資料） |
| `7` | RakNet/ENet `0xD2` | 次要遊戲/控制封包 |

RakNet 接收入口：`sub_C70A50`（`0x00C70A50`, L1023807，Receive thread callback）。
ENet 接收入口：`IFSP2PNetClient::sub_C6FBE0`（`0x00C6FBE0`, L1023101，呼叫 `enet_host_service`）。

### 所有 P2P 遊戲發送皆為 Reliable（objdump 已驗證）

三個遊戲層發送包裝：
- `sub_A1A8D0`（`0x00A1A8D0`, L737750）
- `sub_A57890`（`0x00A57890`, L762996）
- `sub_A57A80`（`0x00A57A80`, L763051）

雖然部分呼叫點（如 `0x00A4CB90` pid `1038`、`0x00A4E620` pid `1001`）在第 3 參數傳 `0`，但 `objdump` 顯示：
- `0x00A1A9AA`: `push 1`
- `0x00A57A3A`: `push 1`

兩者皆**忽略傳入的可靠性參數**，硬編碼 `reliable = 1`：
- **RakNet**：`sub_C70CE0`（client, L1023899）、`sub_C70FF0`（server broadcast, L1024051）、`sub_C710F0`（server unicast, L1024100，peer 表 `this+56`、stride 12、上限 12）：在 composer 資料前加上 **`0xD1`**，`RakPeer::Send(..., priority=HIGH(3)? /*內部常數*/, reliability=RELIABLE_ORDERED, channel=0, ...)`；broadcast 位址為 `(-1, 0xFFFF, true)`。
- **ENet**：`sub_C77A10(buf, len+1, 1)` = `enet_packet_create(..., ENET_PACKET_FLAG_RELIABLE)`（`0x00C77A10`, L1028916），`sub_C75450(peer, 0, packet)` = `enet_peer_send` channel 0（`0x00C75450`, L1026838），再呼叫 `sub_C77830` = `enet_host_flush`（`0x00C77830`, L1028800）。

> 對私服實作的意義：實作 Host 或中繼時，**不需要**實作 unreliable/unsequenced 遊戲資料通道；所有 `0xD1` 遊戲封包走 reliable ordered channel 0 即可（信心度：已驗證）。

## 3. RakNet 版本線索

`.rdata` 中 RakNet 字串位於 `0x010C2474..0x010C5AD8`，包含：
- `RakNet` command parser、`PacketConsoleLogger`、`PacketLog%i.csv`
- `ID_MODIFIED_PACKET` (`0x010C3C3C`)、`ID_NAT_SEND_OFFLINE_MESSAGE_AT_TIME` (`0x010C41AC`)
- `SEND_TIME` (`0x010C5AD8`)

為早期 RakNet 3.x 世代（含 `ID_NAT_SEND_OFFLINE_MESSAGE_AT_TIME` 等舊枚舉）。由於客戶端預設 `net_type=0` 會連到**房長（Host）玩家的 RakNet**，私服若只做 TCP 中繼而不模擬 RakNet peer，需確保房長端能正常接受其餘玩家的 RakNet 連線（或在 `32100` 指定 `net_type=2` 改用 ENet，並自行實作下節的 ENet 變體）。

## 4. ENet 後端：**不是**標準 ENet 1.2 / 1.3 線上格式（已驗證）

`0x00C74500..0x00C781DF` 是靜態連結的 ENet（含標準 `win32.c`：`sub_C78070` = `enet_socket_send`，`sub_C78110` = `enet_socket_receive`）。但 protocol 屬於 **ENet 1.1 風格標頭 + 1.2 命令集合的過渡／修改版**，與現成 `enet` 1.3 套件**不相容**：

| 特性 | 標準 ENet 1.3 | 本客戶端（`sub_C769D0` / `sub_C77580`） | 證據 |
|---|---|---|---|
| Datagram 前綴 | `u16 peerID`（有 checksum 時前置 4B CRC32） | **固定前置 `u32 connectID`（little-endian，不換位元組序）**；**無 CRC/checksum** | `0x00C769D0` L1028115 比對 `peer+8`；`0x00C77580` L1028773 直接寫入 |
| `peerID` 位置 | `+0` | **`+4`（big-endian u16）** | L1028092 `ntohs(*(u16*)(v4+4))` |
| Flags | `0x8000` sentTime, `0x4000` compressed | 僅使用 **`0x8000` sentTime**；peerID mask `0x7FFF`；`0x7FFF` 為無 peer（connect） | L1028093–1028096 |
| `sentTime` | 可選 `u16 BE` | 有 `0x8000` 時位於 **`+6..7`**；命令從 `+6`（無 sentTime）或 `+8`（有 sentTime）開始 | L1028123；`0x00C77580` L1028776–1028786（iov[0].len = 6 或 8） |
| Session ID / 壓縮 | 有 `incomingSessionID/outgoingSessionID` | **無 session ID、無 range coder 壓縮** | `C75AF0`/`C76580` 無 session 檢查 |
| MTU 欄位 | CONNECT 中為 `u32` | CONNECT / VERIFY_CONNECT 中為 **`u16 BE` @ `cmd+6`**，clamp 到 `[576, 4096]` | `C75AF0` L1027352–1027361；`C76580` L1027819–1027830 |
| 接收緩衝 | `host->packetData` | `host+1876`，最大 **4096 bytes**（`ENET_MTU_MAX=4096`） | `C769D0` L1028066–1028070 |

### ENet 命令大小表（`dword_118D230` @ `0x0118D230`）

所有 command header 皆為 4B（`u8 cmd_and_flags`、`u8 channelID`、`u16 reliableSequenceNumber BE`），body 整數除 `connectID` 外皆為 big-endian：

| cmd | 名稱 | 總大小（bytes） | 與 1.3 差異 |
|---:|---|---:|---|
| 1 | `ACKNOWLEDGE` | 8 | 同 |
| 2 | `CONNECT` | **40 (`0x28`)** | `hdr(4) + outgoingPeerID(u16@4) + mtu(u16@6) + windowSize@8 + channelCount@12 + inBW@16 + outBW@20 + throttleInterval@24 + throttleAccel@28 + throttleDecel@32 + connectID@36 (LE)` |
| 3 | `VERIFY_CONNECT` | **36 (`0x24`)** | `hdr(4) + outgoingPeerID(u16@4) + mtu(u16@6) + windowSize@8 + channelCount@12 + inBW@16 + outBW@20 + throttleInterval@24 + throttleAccel@28 + throttleDecel@32` |
| 4 | `DISCONNECT` | 8 | 同 |
| 5 | `PING` | 4 | 同 |
| 6 | `SEND_RELIABLE` | 6 (+data) | 同 |
| 7 | `SEND_UNRELIABLE` | 8 (+data) | 同 |
| 8 | `SEND_FRAGMENT` | 24 (`0x18`) (+data) | 同 |
| 9 | `SEND_UNSEQUENCED` | 8 (+data) | — |
| 10 | `BANDWIDTH_LIMIT` | 12 (`0x0C`) | 同 |
| 11 | `THROTTLE_CONFIGURE` | 16 (`0x10`) | 同 |

- 命令編號 `>= 12` 直接丟棄（`C769D0` L1028133 `if (v16 >= 0xC) break`）。
- Peer 結構大小 **340 bytes**（`340 * peerID`，`C769D0` L1028105）；channel 結構 **56 bytes**（`C75AF0` L1027327）。
- `channelCount` 合法範圍 `1..255`（`C75AF0` L1027282 `netlong - 1 > 0xFE`）。
- 重複連線檢查：同 IP、Port 且 `connectID == cmd.connectID` 的舊 peer 會拒絕（`C75AF0` L1027290–1027293）。
- 其他對應：`sub_C77880` = `enet_host_service`（L1028818）、`sub_C75790` = dispatch（L1027022）、`sub_C75AF0` = handle_connect（L1027255）、`sub_C76580` = handle_verify_connect（L1027804，驗證 `channelCount`/`inBW`/`outBW`/`throttleInterval` 一致，windowSize clamp `[4096, 32768]`）、`sub_C77CB0` = `enet_time_get`（L1029089）、`sub_C77A90` = `enet_packet_destroy`（L1028946）。

> **實作建議**：若選擇 `net_type=2` 自架 P2P Host/Relay，需 fork ENet 1.2/1.3 並把 protocol header 改回 `u32 connectID + u16 peerID (+ u16 sentTime)`、移除 sessionID 檢查、把 CONNECT/VERIFY_CONNECT 的 `mtu` 改為 `u16` 並對齊上表 40B/36B 結構（信心度：已驗證）。

### 未連線 UDP 探測（`0x0A` 前綴）

`sub_C6FD50`（`0x00C6FD50`, L1023197）：直接在 ENet host socket 上 `WSARecvFrom`，若 `len > 0` 且 **`buf[0] == 0x0A`（10）**，視為打洞/探測回應，觸發 `ev5`（payload 從 `buf+1` 起）並帶回來源 IP/Port。此封包不走 ENet protocol header。

## 5. P2P 路由與 NAT 打洞階段（`sub_AEDDB0` / `sub_AEC030` / `sub_AED470`）

全域路由旗標：`byte_11B1930` 與 `sub_808D30()`（`0x00808D30`, L492508）。`mgr+556` 存放每幀 tick 差值（dt）。

| 函式 | 觸發狀態 | 送出內容（經 P2P plugin raw/unconnected 介面） | 成功條件 | 信心度 |
|---|---|---|---|---|
| `sub_AEDDB0` (`0x00AEDDB0`, L835709) | state 7 | **45B**：`{0x35, u32 mgr[480], mgr[484], mgr[488], mgr[492], mgr[496], mgr[508], mgr[512], mgr[516], mgr[520], mgr[500], mgr[504]}` | 在 state 7 收到 `ev6` 且首碼 `0x35` → 進入 state 8（5 秒逾時） | 已驗證 |
| `sub_AEC030` (`0x00AEC030`, L835109) | 打洞探測 | **9B 或 27B**：`{0x30, u32 mgr+276(自身ID), u32 tick[, u32 mgr+560, char[14] mgr+316]}`（後 18B 僅在 `dword_11B6A60 != 0` 時附加） | 需收到 **5 次** echo 才判定直連可用 | 已驗證 |
| `sub_AED470` (`0x00AED470`, L835489) | 中繼探測 | **200B**：`{0x61, char[15] mgr+316, u32 seq, ...}`，經 vfunc `+36` 送出 | 預期由 `ev5` 收到 `0x61` 回應 | 已驗證 |

## 6. `CPacketComposer` / `CPacketDecomposer` 線上格式

記憶體佈局（`this` 指向 composer/decomposer 物件）：
- `this+0..3`：vtable / 管理欄位
- `this+4`：**線上緩衝起點**（長度 `0x4000`）
- `this+0x4004` (`16388`)：游標（相對於 `this+4`，初始為 `5`）
- `this+0x4008` (`16392`)：有效旗標（`sub_C6EEB0` L1022497 設 1；`sub_C6EED0` L1022504 設 0；`sub_C6EEF0` L1022511 檢查）
- `this+0x400C` (`16396`)：建構時保存的 header 備份

線上格式（放在 `0xD1` 之後，或 Observer TCP `9004` 的 composer 區段）：

| 相對 `this+4` 偏移 | 型別 | 說明 |
|---:|---|---|
| `+0` | `u8 checksum` | `sum(bytes[1 .. len+4]) & 0xFF`（不含自己） |
| `+1` | `u16 id` (LE) | P2P PID（`sub_C6EFF0` L1022544 讀取） |
| `+3` | `u16 len` (LE) | **payload 長度**（不含 5B 標頭） |
| `+5` | `u8[len]` | payload |

驗證邏輯 `sub_C6EF10`（`0x00C6EF10`, L1022517）：
- 收到總長 `a3` 必須滿足 `5 <= a3 <= 0x4000`（16384）。
- 計算 `i = 1 .. len + 4` 的 u8 總和（mod 256），不等於 `byte[0]` 則回傳 0（註：上層 `sub_A28000` L743399 在某些路徑未檢查此回傳值，實作接收端仍應嚴格計算 checksum）。
- `sub_C6F020`（L1022553）回傳總封包長（`len + 5`）。

### 基本型別讀寫函式對照（全部已驗證）

| 型別 | Decomposer（讀） | Composer（寫值 / 寫指標） | 位元組序 |
|---|---|---|---|
| `u8` / `i8` | `sub_C6F0E0` (L1022586) / `sub_C6F320` | `sub_C6F680` (L1022821) / `sub_C6F8C0` / `sub_C6F640` | 1B |
| `u16` | `sub_C6F140` (L1022600) | `sub_C6F5C0` (L1022788) / `sub_C6F600` / `sub_C6F580` | LE |
| `u32` / `i32` | `sub_C6F1A0` (L1022615) / `sub_C6F200` / `sub_C6F260` (L1022645) | `sub_C6F740` / `sub_C6F780` (L1022865) / `sub_C6F800` / `sub_C6F6C0` / `sub_C6F700` / `sub_C6F7C0` | LE |
| `f32`（預設） | `sub_C6F2C0` (L1022660) | `sub_C6F880` (L1022909) / `sub_C6F840` | IEEE-754 binary32 LE |
| `bytes[N]` | `sub_C6F080` (L1022571, `memcpy` + cursor += Size) | `sub_C6F530` (L1022764) | raw |

### 自訂 16-bit float（`sub_9A7F70` / `sub_A424B0`）預設**不啟用**

- `sub_9A7F70`（`0x009A7F70`, L679219，f32→自訂 u16）與 `sub_A424B0`（`0x00A424B0`, L754627，自訂 u16→f32）：格式為 **bit15 sign、bits 11..14 exponent（bias = 7）、bits 0..10 mantissa（11 bits，隱含前導 1）**。Hex-Rays 對 `sub_A424B0` 的指數偏差反編譯曾顯示錯誤，已以 objdump 確認 bias 為 `7`。
- **啟用條件**：`dword_11B696C`（`m_Udpsizepacking`）與 **`dword_11B6A68`**。全程式**沒有任何寫入 `dword_11B6A68` 的位置**（恆為 `.bss` 初值 0），且 `clientoption.opt` 不存在使 `m_Udpsizepacking=0`。因此實際線上所有 `C6F2C0`/`C6F880` 都走 **4-byte `float`**（信心度：已驗證）。

## 7. 錄影（Replay）環狀佇列

- 錄製入口：遊戲層 vslot 63 等 handler 呼叫 `sub_A022C0`（`0x00A022C0`, L725980），在 `mgr+136` 環狀佇列寫入 16B 描述項 `{u16 id, u16 size=C6F020(), u32 tick - mgr[131], void* heap_copy}`。
- 回放消費：`sub_A01D10`（`0x00A01D10`, L725829），當 `m_Replay`（`dword_11B69A8`）開啟且 `sub_A01000()`（`0x00A01000`, L725327）回傳 `2` 時，於 `CLogicLayer_Game::sub_A15760`（`0x00A15760`, L735642）、`0x00979240`、`0x00986C80` 將封包重新餵入同一套 P2P handler。
- 觀察者旗標：`dword_11B687C` = `m_Observer`。
