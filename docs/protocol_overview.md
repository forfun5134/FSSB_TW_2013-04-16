# FreeStyle 街頭籃球 (TW 2013-04-16) — 協定總覽

本文件描述 `FreeStyleU_DEVM.exe`（Hex-Rays 9.5 反編譯，1,898,268 行）實際使用的
TCP 封包協定。封包 ID 與語意以 JCE 官方 FSSB 原始碼
（`iurymds/FreeStyleBasketball`）的 `FSGameCommon.h` / `PacketDef.h` 交叉核對。

> 重要：此 TL 版主程式使用的編解碼器與官方用戶端 `Lurker/CTCPPacketCoder.cpp`
> **方向相反**（詳見 [加密](#加密)）。因此不能直接照抄官方 `Encryption.h` 的
> 變數對應；但除了 `s1` 之外的所有常數完全一致。

---

## 1. 連線與握手

主 TCP client 物件為 `dword_11FAA60`（第二個 `dword_11FAA68` 為 P2P/host 用）。
外層 wrapper：`sub_C6E590`(connect)、`sub_C6E600`(送一般封包)、`sub_C6E650`(送
coder 控制封包)、`sub_C6E6A0`(收封包)。

時序（`sub_C72710`，結合 `ProcessCoderPacket`）：

| 步驟 | 方向 | 封包 ID | 內容 | 加密 |
|---|---|---|---|---|
| 1 | C→S | 10 | 空（8-byte header） | 否 |
| 2 | S→C | 11 | 密鑰交換（≥16 bytes） | 否 |
| 3 | C→S | 12 | 空 | 否（`m_bEncrypt` 之後才設 1） |
| 4 | 之後 | — | 一般遊戲封包 | 是 |

`ProcessCoderPacket`（位址 0xC72F40）只在 `usPacketNum == 11 && usPacketLen >= 16`
時動作：

```c
v9 = *(u32*)(payload + 3);
v6 = *(u32*)(payload + 7);
sub_5C8D60(&v8, &v7);          // v8 = 1161474809, v7 = 394193426
skey = v9 ^ v8;                // payload[3..6]  ^ 0x453AB2F9
ckey = v7 ^ v6;                // payload[7..10] ^ 0x177EEA12
CTCPPacketCoder::InitializeInstance(coder, skey, ckey);
```

即伺服器在封包 11 的 payload offset 3 / 7 各放一個 dword：
`*(u32*)(payload+3) = skey ^ 0x453AB2F9`、`*(u32*)(payload+7) = ckey ^ 0x177EEA12`。
其餘 byte（0..2、8..15）主程式未使用，但長度需 ≥16。

`InitializeInstance` 之後：`m_bDecrypt=1` → 送封包 12 → `m_bEncrypt=1`。
`m_bEncrypt`（coder+4）控送方向、`m_bDecrypt`（coder+8）控收方向；兩者為 0 時
對應方向不加密。

---

## 2. 封包框架

送端 `sub_C72AF0` 建立 8-byte header + payload：

```
offset  size  說明
+0      4     保留（0）
+4      2     packet id (u16 LE)
+6      2     payload 長度 (u16 LE)
+8      N     payload
```

送端呼叫 `sub_C78BA0`（加密）後，header 會被打散（見下）。收端由
`sub_C78660`（取長度）+ `sub_C78740`（解密）還原。 Ring buffer：
`this+30`（0x8000）、讀索引 `this+32798`、長度 `this+32800`。

另一端 `sub_C72940`（18-byte coder 控制封包，由 `sub_C6E650(32118, ...)` 觸發）：

```
+4  u16 = 32118
+6  u16 = 10
+8  u16 = id
+10 u32 = a4
+14 u32 = a5
```

---

## 3. 加密

### 3.1 狀態（coder 物件，byte offset）

| offset | 變數 | 說明 |
|---|---|---|
| 4 | `m_bEncrypt` | 送方向是否加密 (BOOL) |
| 8 | `m_bDecrypt` | 收方向是否加密 (BOOL) |
| 24 | `key` | GenKey 結果 |
| 36 | `tag` | 這一次的序號 |
| 52 | `c_key` | |
| 60 | `s_key` | |
| 84 | `cs_key` | = c_key ^ s_key |
| 92 | `c1_key` (u8) | |
| 94 | `c2_key` (u16) | |
| 100 | `c3_key` (u8) | |
| 104 | `c4_key` (u32) | |
| 116 | `s1_key` (u8) | |
| 118 | `s2_key` (u16) | |
| 120 | `s3_key` (u8) | |
| 132 | `s4_key` (u32) | |
| 140 | `c_tag` | 送端遞增序號 |
| 144 | `s_tag` | 收端遞增序號 |
| 152 | `s1` | **1942215** |
| 156 | `s3` | 0xffffff80 |
| 164 | `s3n` | 25 |
| 168 | `s4` | 0x0000007f |
| 176 | `s4n` | 7 |
| 184 | `c1` | 975991 |
| 192 | `c2` | 153 |
| 196 | `c3` | 0xfffff800 |
| 208 | `c4` | 0x000007ff |
| 232/236/240/244 | `t_A/t_B/t_C/t_D` | 9241/9011/123/198（誘餌） |
| 248 | `c1_inc` | 5 |
| 250 | `c2_inc` | 1 |
| 252 | `c3_inc` | 9 |
| 264 | `c4_inc` | 1023 |
| 268 | `s1_inc` | 31 |
| 270 | `s2_inc` | 12 |
| 276 | `s3_inc` | 3 |
| 280 | `s4_inc` | 11 |
| 292 | `c_shift1` | 5 |
| 296 | `c_shift2` | 9 |
| 300 | `c_shift3` | 17 |
| 308 | `c_shift4` | 11 |
| 312 | `c_shift5` | 21 |
| 344 | `s_shift1` | 3 |
| 352 | `s_shift2` | 7 |
| 356 | `s_shift3` | 2 |
| 364 | `s_shift4` | 27 |
| 368 | `s_shift5` | 5 |

（`t_*` 為「誘餌」常數，與官方 `Encryption.h` 相同；官方註解：
"Variables prefixed with t_ are to fake hackers."）

### 3.2 密鑰衍生

```c
// sub_C73420(this, skey)
s_key = skey;
key = s1 ^ s_key;                  // s1 = 1942215
key = (key >> 7) | (key << 25);    // rotate

// sub_C73480(this, ckey)
c_key  = ckey;
cs_key = c_key ^ s_key;
c_tag  = cs_key ^ 0xAAAAAAAA;
s_tag  = cs_key ^ 0x55555555;
c1_key = (c_tag >> 5)  & 0xFF;
c2_key = (c_tag >> 9)  & 0xFFFF;
c3_key = (c_tag >> 17) & 0xFF;
c4_key = (c_tag << 11) | (c_key >> 21);
s1_key = (s_tag >> 3)  & 0xFF;
s2_key = (s_tag >> 7)  & 0xFFFF;
s3_key = (s_tag >> 2)  & 0xFF;
s4_key = (s_tag << 27) | (s_key >> 5);
s_tag  = cs_key & 0xFFF;
c_tag  = s_tag ^ 0x0CCC;
```

> `s1` 官方值為 `1823489`，本 TL 版為 `1942215`。但 `GenKey` 算出的 `key`
> （coder+24）在官方 `CTCPPacketCoder` 與本主程式中**皆只寫不讀**（保送/解碼只
> 用 `cs_key` 與 `c*_key`/`s*_key`），所以 `s1` 的值不影響線上封包，伺服器用哪
> 一個值都可以。

### 3.3 送方向（C→S）：`sub_C78BA0`

使用 **c\*_key** 系列。前置 8-byte header：`[0..3]=0, [4..5]=id, [6..7]=len`。

```c
c_tag++;  tag = cs_key ^ c_tag;
id  ^= c2_key;      // header[4..5]
len ^= c2_key;      // header[6..7]
H[0] = tag.b0;  H[1] = id.b0;  H[2] = tag.b2;  H[3] = tag.b1;
H[4] = len.b1;  H[5] = tag.b3; H[6] = id.b1;   H[7] = len.b0;
// payload 由 offset 8 起：
while (n >= 8) { *(u32*)p ^= c4_key; *(u32*)(p+4) ^= c4_key; p += 8; n -= 8; }
if (n >= 4)    { *(u32*)p ^= c4_key; p += 4; n -= 4; }
switch (n) {
  case 3: *(u16*)p ^= c2_key; p[2] ^= c3_key; break;
  case 2: *(u16*)p ^= c2_key; break;
  case 1: *p ^= c1_key; break;
}
c1_key += c1_inc++;  c2_key += c2_inc++;
c3_key += c3_inc++;  c4_key += c4_inc++;
```

### 3.4 收方向（S→C）：`sub_C78740`

使用 **s\*_key** 系列。伺服器要產生主程式能解回的封包，header 必須寫成：

```c
s_tag++;  tag = cs_key ^ s_tag;
H[3] = tag.b0;  H[7] = tag.b1;  H[1] = tag.b2;  H[5] = tag.b3;
H[6] = id.b0  ^ s2_key.b0;   H[0] = id.b1  ^ s2_key.b1;
H[2] = len.b0 ^ s2_key.b0;   H[4] = len.b1 ^ s2_key.b1;
// payload 由 offset 8 起，同 3.3 但用 s4_key / s2_key / s3_key / s1_key
s1_key += s1_inc++;  s2_key += s2_inc++;
s3_key += s3_inc++;  s4_key += s4_inc++;
```

主程式收端演算法（`sub_C78740` + `sub_C78660`）：

```c
len   = (H[2] | H[4]<<8) ^ s2_key;
tag   = H[3] | H[7]<<8 | H[1]<<16 | H[5]<<24;
if (++s_tag != (tag ^ cs_key)) { CheckTag_Failed; return -1; }
cmd   = (H[6] | H[0]<<8) ^ s2_key;
// payload 由 offset 8 起，用 s4_key / s2_key / s3_key / s1_key 反向 XOR
```

未加密（`m_bDecrypt==0`）時：`len = H[6]|H[7]<<8`、`cmd = H[4]|H[5]<<8`。

### 3.5 方向差異（重要）

官方用戶端 `EncodePacket` 用 `s*_key`、`DecodePacket` 用 `c*_key`；本 TL 版主程式
正好相反：送（`sub_C78BA0`）用 `c*_key`、收（`sub_C78740`）用 `s*_key`，且 header
打散位置不同。因此：

- 伺服器「收」必須實作 3.3 的逆（用 `c*_key`）。
- 伺服器「送」必須實作 3.4（用 `s*_key`）。

---

## 4. 分派器（Dispatcher）

主程式有三個分派點：

| 位址 | 函式 | 用途 | 覆蓋 |
|---|---|---|---|
| 0xA4BE60 | `sub_A4BE60` | UI/介面層（72 case，1000–20005） | 72 |
| 0xA60CD0 | `sub_A60CD0` | 主要遊戲封包（263 key，91 有 handler） | 263 |
| 0x5F5FD0 | `sub_5F5FD0` | 另一群（41 case，10010–20103） | 41 |

`sub_A60CD0` 的 `LABEL_133` 為 fallback：經 vtable `+44`→`+44`→`+172(v7,id,Src,len)`
轉給 UI。`LABEL_96` 特例處理 15010/15012/15014/15016/15021。

> 注意：7001–7110 的「遊戲進行」封包主要是**遊戲層** `CLogicLayer_Game` 在處理：
> - `0xA28430`（`sub_A28430`）= 遊戲層 `ProcessTCPPacket_Decompose`，涵蓋 UI/房間/遊戲
>   的 S2C/C2S（7013/7019/7043/7052/7063/7071/7073/7075/7102/7112 等）。
> - `0xA25300`（`CLogicLayer_Game::sub_A25300`）= C2H/H2C 主機權威封包 handler。
>
> 遊戲層完整整理見 [game_layer.md](game_layer.md)。

完整 ID→handler 映射見 `tools/master_table.json`、`tools/dispatch_map.json`、
`tools/game_dispatch.json`。

---

## 5. 封包 ID 分類

- 1000–1060：登入/認證（`C2S_*` / `S2C_*`）
- 3000–3099：大廳/房間列表
- 6000–6199：頻道/房間/道具/技能/好友/情書
- 6151–6164：排行
- 6200–6299：遊戲模式
- 6300–6342：好友/情書
- 6381–6386：AntiCp（HackShield）
- 6410–6494：俱樂部
- 7001–7110：遊戲進行（quarter/shoot/rebound/…）
- 8001–8029：戰隊配對
- 9001–9002：UDP
- 9010–9013：P2P host/client open
- 10000–20103：系統/其他

詳細個別封包 payload 見 `packets_c2s.md` / `packets_s2c.md` / `packets_other.md`。

---

## 6. AntiCp（HackShield）6381–6386

登入/選頻道後主程式會與 AntiCp 服務器交互；主程式內由
`sub_5F8090` / `sub_5F8190`（基底 `sub_5ECE70`）與遊戲層
`sub_A28430` / `sub_A2F3D0` / `sub_A2F4D0` 處理。

| id | 官方名 | 方向 | payload |
|---|---|---|---|
| 6381 | S2C_ANTICPSVR_REQ | S→C | req message（可變長度，官方 `SIZEOF_REQMSG`，client 端另一處用 164 bytes） |
| 6382 | C2S_ANTICPSVR_ACK | C→S | ack message（官方 `SIZEOF_ACKMSG` = 40 bytes） |
| 6383 | S2C_ANTICPSVR_RES | S→C | `int dwRet` |
| 6385 | C2S_ANTICPGUID_REQ | C→S | 空（官方 client 在 6386 之後才帶 `szUserID/szGameID/szUKey/szGameKey`） |
| 6386 | S2C_ANTICPGUID_ACK | S→C | guid ack（`SIZEOF_GUIDACKMSG`）；exe handler `unknown_libname_244` |

流程：server 送 6381 → client 回 6382 → server 回 6383（`dwRet`）；
另一路 6385 → 6386。

exe 端：
- 6381 → `sub_5F8090`（複製 req、記下 GameID、`SetEvent` 交給 AntiCp 執行緒）
- 6383 → `sub_5F8190`（讀 `int dwRet`，非 0 時顯示 `T_MSG_HS_0xx` 並設
  `byte_11B13CC=1`）
- 6385 compose：`sub_C6E600(6385, 0, v1)`（空）
- 6386 → `unknown_libname_244`

> 模擬器若只需原型，可視 client 是否在Login 階段送出 6382 來判斷要不要實作；
> 官方 server 端用 `_AntiCpSvr_AnalyzeAckMsg` 驗證，_proto 建議直接回
> `dwRet=0`。
