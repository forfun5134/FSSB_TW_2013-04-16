# 01 — TCP 傳輸層與封包編解碼（`CTCPClient` / `CTCPPacketCoder`）

> 適用版本：`FreeStyleU_DEVM.exe`（台服 2013-04-16，PE i386，ImageBase `0x400000`）。
> 本文所有偏移、排列與位移方向皆已同時對照 Hex-Rays 9.5 輸出（`FreeStyleU_DEVM.exe.c`）與 `objdump -d -M intel`
> 機器碼驗證。
> 可直接使用的 Python 3 參考實作（含自我測試）：[`tools/re/tcp_codec.py`](../tools/re/tcp_codec.py)。

## 1. 通道總覽

客戶端有兩組相同的 `CTCPClient` 包裝（全域函式位於 `0x00C6E450..0x00C6E960`）：

| 功能 | 主通道（Login / Channel / Game / VSLobby） | 第二通道（Observer / Replay 觀戰） | 信心度 |
|---|---|---|---|
| 初始化 / 清理 | `sub_C6E450` (`0x00C6E450`, L1022010) / `sub_C6E540` (`0x00C6E540`, L1022035) | 同前綴區段 `0x00C6E8xx` | 已驗證 |
| 連線（含阻塞握手） | `sub_C6E590(cp, port)` (`0x00C6E590`, L1022047) | `sub_C6E870` (`0x00C6E870`, L1022177) | 已驗證 |
| 中斷連線 | `sub_C6E5C0()` (`0x00C6E5C0`, L1022057) | `sub_C6E8C0()` (`0x00C6E8C0`, L1022198) | 已驗證 |
| 收包 pump | `sub_C6E5E0()` (`0x00C6E5E0`, L1022068) | `sub_C6E8xx` | 已驗證 |
| 發送封包 | `sub_C6E600(id, len, buf)` (`0x00C6E600`, L1022078) | `sub_C6E8E0(id, len, buf)` (`0x00C6E8E0`, L1022208) | 已驗證 |
| 發送錯誤回報 | `sub_C6E650(32118, id, res, err)` (`0x00C6E650`, L1022094) | — | 已驗證 |
| 取出已解碼封包 | `sub_C6E6A0(&id,&len,buf)` (`0x00C6E6A0`, L1022110) | `sub_C6E920` (`0x00C6E920`, L1022220) | 已驗證 |
| 查詢佇列下一包 ID | `sub_C6E6D0(&id)` (`0x00C6E6D0`, L1022120) | `sub_C6E950` (`0x00C6E950`, L1022230) | 已驗證 |
| 取得本機 socket 位址 | `sub_C6E700(sockaddr*)` (`0x00C6E700`, L1022130) | — | 已驗證 |

**重要差異**：

- TCP 線上格式**沒有** P2P 的 5-byte `CPacketComposer` 標頭（`checksum/id/len`）。TCP 每個封包就是 **8-byte
  `CTCPPacketCoder` 標頭 +
  原始 payload**。
- `sub_C6E600` 是主通道發送入口：`tcp_layouts.json["c2s"]`
  記錄主通道 950 筆發送紀錄（684 個發送函式，含 946 筆 numeric-key 紀錄與 4 筆 `var:`
  紀錄），觀察者通道 `sub_C6E8E0` 另有 4 筆 numeric-key 紀錄（4 個函式）；合計 954 筆（950 筆 numeric-key 紀錄＋4 筆
  `var:` 紀錄），涵蓋 414
  個不同數字常數 PID key。`32118` 是 `sub_C6E650` 的發送失敗回報，另計，不屬於這 954 筆或 4 個 `var:` key。

## 2. 連線握手（明文 ID `10` / `11` / `12`）

相關函式：

- `CTCPClient::sub_C72710`（`0x00C72710`, L1024957）：connect 成功後設定 ring buffer（`this+30`，大小 `0x8000` = 32
  KiB），`[this+4]=1`，並送出明文 `id=10, len=0`。隨後在連線迴圈內阻塞等待 `id=11`（`ProcessCoderPacket`）。
- `CTCPClient::ProcessCoderPacket`（`0x00C72F40`, L1025202）：處理 `id=11`。
- `sub_5C8D60`（`0x005C8D60`, L237983）：回傳兩個常數 `0x453D53F9`（1161474809）與 `0x177DD912`（394193426）。

### 時序

```text
Client                                          Server
  | ---- TCP connect ----------------------------> |
  | ---- [明文 hdr] id=10, len=0 -----------------> |
  | <--- [明文 hdr] id=11, len>=16 (payload P) ---- |
  |      skey = LE32(P[3..6])  ^ 0x453D53F9         |
  |      ckey = LE32(P[7..10]) ^ 0x177DD912         |
  |      InitializeInstance(coder, skey, ckey)      |
  |      [coder+8] = 1   (開啟接收解密)             |
  | ---- [明文 hdr] id=12, len=0 -----------------> |
  |      [coder+4] = 1   (開啟發送加密)             |
  | <=== 後續雙向封包全部使用加密標頭 + XOR payload => |
```

- 明文標頭固定 8 bytes little-endian：`{ u32 zero @0, u16 id @4, u16 payload_len @6 }`。
- `id=11` 的 payload 至少 16 bytes：只讀取 `P[3..6]` 與 `P[7..10]`；`P[0..2]` 與 `P[11..15]` 客戶端不讀（補 0 即可）。
- **注意開啟加密的時點**（信心度：已驗證）：
  - `id=12` 本身仍是**明文**（送出 `12` 時 `[coder+4]` 還是 0，送出後才設為 1）。
  - 伺服器在送出 `11` 後、收到 `12` 時，第一個回給客戶端的 S->C 封包就必須使用 **S->C 初始金鑰 + seq 第 1 號**加密。
  - 客戶端在 `12` 之後的第一個 C->S 封包（例如 `1003`/`1023`）使用 **C->S 初始金鑰 + seq 第 1 號**加密。
- 若 `id != 11` 或 `len < 16`，或後續 `CheckTag` 失敗，客戶端寫入 `YYYY_MM_DD_HH_MM_SS_LogOut_*.log` 並呼叫
  `sub_C728F0`（`0x00C728F0`, L1025006）斷線。

## 3. 金鑰推導（`CTCPPacketCoder::InitializeInstance`）

函式：

- `InitializeInstance`：`0x00C73070`, L1025241（填入常數表後依序呼叫下面兩個 setter）。
- `sub_C73420`（設 `skey`）：`0x00C73420`, L1025330。
- `sub_C73480`（設 `ckey` 並計算雙向金鑰）：`0x00C73480`, L1025342。

> **Hex-Rays 陷阱（已用 objdump 排除）**：反編譯將欄位型別標成 `int`，但 `0x00C73480..0x00C735DF` 機器碼全部是
> **`shr`（邏輯右移）**，不是
> `sar`。所有運算請以 **無號 32-bit（`u32`）** 處理。

設：

```text
x = (skey ^ ckey) & 0xFFFFFFFF
A = x ^ 0xAAAAAAAA          // coder+0x8C (初始暫存，之後被 seq_send 覆寫)
B = x ^ 0x55555555          // coder+0x90 (初始暫存，之後被 seq_recv 覆寫)
```

### C->S（客戶端發送／伺服器接收）

| 狀態欄位 | coder 偏移 | 初始值（u32 邏輯位移後截斷） | 每包步進計數器初值 | 計數器寬度 |
|---|---:|---|---:|---:|
| `k8` | `+0x5C` (92) | `(A >> 5) & 0xFF` | `5` (`+0xF8`) | u8 |
| `k16` | `+0x5E` (94) | `(A >> 9) & 0xFFFF` | `1` (`+0xFA`) | u16 |
| `k8b` | `+0x64` (100) | `(A >> 17) & 0xFF` | `9` (`+0xFC`) | u8 |
| `k32` | `+0x68` (104) | `((A << 11) \| (ckey >> 21)) & 0xFFFFFFFF` | `1023` (`+0x108`) | u32 |
| `seq` | `+0x8C` (140) | `(x & 0xFFF) ^ 0xCCC` | 每包 `+1` | u32 |

### S->C（伺服器發送／客戶端接收）

| 狀態欄位 | coder 偏移 | 初始值（u32 邏輯位移後截斷） | 每包步進計數器初值 | 計數器寬度 |
|---|---:|---|---:|---:|
| `k8` | `+0x74` (116) | `(B >> 3) & 0xFF` | `31` (`+0x10C`) | u8 |
| `k16` | `+0x76` (118) | `(B >> 7) & 0xFFFF` | `12` (`+0x10E`) | u16 |
| `k8b` | `+0x78` (120) | `(B >> 2) & 0xFF` | `3` (`+0x114`) | u8 |
| `k32` | `+0x84` (132) | `((B << 27) \| (skey >> 5)) & 0xFFFFFFFF` | `11` (`+0x118`) | u32 |
| `seq` | `+0x90` (144) | `x & 0xFFF` | 每包 `+1` | u32 |

（信心度：已驗證，逐條對照 `0x00C73480..0x00C735DF` 的 `mov`/`shr`/`shl`。）

## 4. 加密標頭排列（C->S 與 S->C **不對稱**）

相關函式：

- C->S 發送封包組裝：`sub_C72AF0`（`0x00C72AF0`, L1025068）：在記憶體建立明文
  `{u32 0 @0, u16 id @4, u16 len @6, payload @8}`，呼叫
  `sub_C78BA0`。
- C->S 編碼：`sub_C78BA0`（`0x00C78BA0`, L1029610）+ `sub_C78E90`（`0x00C78E90`, L1029694，`MakeTag`）。
- S->C 長度預讀：`sub_C78660`（`0x00C78660`, L1029488，`GetPacketSize`，在 32 KiB ring
  buffer 上尚未檢查 tag 前先取出長度）。
- S->C 解碼：`sub_C78740`（`0x00C78740`, L1029510，`DecodePacket`）+ `sub_C78E50`（`0x00C78E50`,
  L1029684，`CheckTag`）。

令：

```text
seq   = (seq + 1) & 0xFFFFFFFF        // 注意：完整 32-bit 遞增，不在 0xFFF 折返
tag   = seq ^ x                       // u32；位元組為 tag.b0(LSB)..tag.b3(MSB)
id_e  = (id  ^ k16) & 0xFFFF          // id_e.lo, id_e.hi
len_e = (len ^ k16) & 0xFFFF          // len_e.lo, len_e.hi（len = payload 長度，不含 8B 標頭）
```

### C->S 線上標頭（8 bytes，`objdump 0x00C78BF6..0x00C78C3B` 驗證）

| wire index | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|---|
| 內容 | `tag.b0` | `id_e.lo` | `tag.b2` | `tag.b1` | `len_e.hi` | `tag.b3` | `id_e.hi` | `len_e.lo` |

伺服器端解析：

```python
tag   = w[0] | (w[3] << 8) | (w[2] << 16) | (w[5] << 24)
pkt_id = (w[1] | (w[6] << 8)) ^ c2s_k16
length = (w[7] | (w[4] << 8)) ^ c2s_k16
```

### S->C 線上標頭（8 bytes，`objdump 0x00C7882F..0x00C7884B`、`0x00C788D8..0x00C78905` 驗證）

| wire index | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|---|
| 內容 | `id_e.hi` | `tag.b2` | `len_e.lo` | `tag.b0` | `len_e.hi` | `tag.b3` | `id_e.lo` | `tag.b1` |

客戶端解析：

```python
length = (w[2] | (w[4] << 8)) ^ s2c_k16        # GetPacketSize 先用此值決定收包邊界
tag    = w[3] | (w[7] << 8) | (w[1] << 16) | (w[5] << 24)
pkt_id = (w[6] | (w[0] << 8)) ^ s2c_k16
```

> **常見實作錯誤**：C->S 與 S->C 的 8-byte 排列**不同**。若把 C->S 的標頭格式原封不動拿來發 S->C，客戶端會在
> `GetPacketSize` 算出錯誤長度，或在 `CheckTag`
> 立即失敗斷線（信心度：已驗證）。

## 5. Payload XOR 與每包金鑰滾動

兩個方向的 payload 演算法相同（只差各自的 `k8/k16/k8b/k32`）：

1. **每 4 bytes（little-endian dword）**：整包所有完整 dword 都 XOR **同一個 `k32`**（`for` 迴圈內不更新
   `k32`；8-byte 展開只是編譯器
   unroll）。
2. **尾端剩餘 `len % 4` bytes**：
   - `1` byte：XOR `k8`（u8）
   - `2` bytes：XOR `k16`（u16 LE）
   - `3` bytes：前 2 bytes XOR `k16`（u16 LE），第 3 byte XOR `k8b`（u8）
3. **整包處理完後（即使 `len == 0` 也會執行）**，依 C 後置遞增 `key += counter++` 更新（`objdump 0x00C78D8x..0x00C78E0A`
   驗證）：
   ```python
   k8  = (k8  + s8)  & 0xFF;        s8  = (s8  + 1) & 0xFF
   k16 = (k16 + s16) & 0xFFFF;      s16 = (s16 + 1) & 0xFFFF
   k8b = (k8b + s8b) & 0xFF;        s8b = (s8b + 1) & 0xFF
   k32 = (k32 + s32) & 0xFFFFFFFF;  s32 = (s32 + 1) & 0xFFFFFFFF
   ```
   也就是累加量本身每包 +1（例如 S->C 的 `k16` 每包依序加 `12, 13, 14, …`）。

## 6. 收包分派、心跳與錯誤回報

- 主收包迴圈：`CInterfaceLayer::sub_5E77E0`（`0x005E77E0`, L254591，信心度：已驗證）。
  - 收包佇列彈出至 **8192-byte 堆疊緩衝**（`v18[8196]`，L254610，`sub_C6E6A0`）：因此伺服器發送的單一 S->C payload
    **不可超過 8192 bytes**（信心度：已驗證）。
  - **心跳與逾時（L254633–254680，已驗證）**：
    - 每 **20 秒**發送一次 C->S `20000`（len=0，`this+152` 記錄最後發送時間）。
    - 若 `sub_C6E600(20000)` 回傳非 0（發送失敗）且 `this+156 == 0`，啟動 `this+156 = timeGetTime()`；發送成功則將
      `this+156` 清
      0。**收到 S->C `20000`**（len=0）也會更新 `this+156 = timeGetTime()` 且不進分派器。`this+156 != 0` 且超過
      **120 秒**才會
      `sub_C6E5C0()` 斷線。
    - 收到 S->C `20001`（len=0）時，僅 **Login 層**（`sub_72AE20` L396372 → `sub_72C230`, `0x0072C230`, L396930）有
      handler：若本機存在 `error.log`，收集 DirectX 版本與錯誤內容回傳 `20002`（2049B）；其他層收到 `20001`
      會落入 switch default 忽略。
  - **本地 server parser boundary**：目標版本 `20000` static sender 為 0B；本倉庫 `on_20000` 僅對空 payload 回
    `20001{0B}`，非空 payload 記 debug 後忽略、不回覆、不改狀態。這是 static sender＋loopback 的 local policy，不證官服
    acceptance 或 stock-client malformed-input runtime behavior。
  - **兩階段分派（L254640–254645，已驗證）**：除 `20000` 外，每個封包**依序**呼叫：
    1. **共通用前處理 `sub_5ECE70`**（`0x005ECE70`, L257488）：所有層都會先執行（處理 `6122→sub_5E9510`、`10023/10024`
       全服廣播等）。
    2. **目前 layer 的 `vslot[43]（`+0xAC`/`+172`）`**：各 UI/Logic 層自己的 switch。基底預設實作為
       `CInterfaceLayer::sub_5EB290`（`0x005EB290`, L256678，處理 `1024`、`6082`、`9185` 等）；子類別（如
       `Lobby::sub_6F4690` L372443）在自己的 switch 前也會先呼叫 `sub_5EB290`。
- UI 子命令路由 **vslot[40]（`+0xA0` / `+160`）**：許多 S->C handler（例如
  `6306/6308/6311/6317/6341`）本身不解析 payload，而是透過
  `GetWindow(id)` 取得目標 UI 視窗後呼叫 `window->vslot[40](subcmd, buf, len)`。分析時**不可**把這些 ID 當成空封包（詳見
  `04-tcp-packet-families.md`）。
- 發送失敗回報：`sub_C6E650`（`0x00C6E650`, L1022094）在 `sub_C6E600` 回傳非 0 時，會用 `sub_C72940`（`0x00C72940`,
  L1025025，固定
  18B 總長 = 8B 標頭 + 10B payload `{u16 orig_id, u32 res, u32 wsa_err}`）發送 **`32118`** 給伺服器。

## 7. Observer TCP（第二通道 `9000..9009`）

觀察者系統（`sub_B0B290` `0x00B0B290`, L847635；`sub_B0BD80` `0x00B0BD80`, L847900）使用第二組
`CTCPClient`（`sub_C6E870`/`sub_C6E8E0`），**同一套握手與加解密**：

- C->S：`9000`（0B，初始化）、`9002`（8B）、`9004`（`u8 kind + u32 tick + P2P composer 原始位元組`，由 `sub_B0BD80`
  發送）、`9009`（0B）。
- S->C：`9001`（十進位 `9001`；轉發主通道 `8061`）、`9005`（延遲播放佇列，`sub_B0EA00` `0x00B0EA00` L849116 /
  `sub_B35720` `0x00B35720` L868734）、`0x232E/0x232F`（`9006/9007`，控制旗標）、`9008`。
- 信心度：通道與編碼已驗證；個別觀察者控制碼語義為「部分」。
