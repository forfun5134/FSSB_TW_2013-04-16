# 02 — 啟動、登入與多伺服器拓撲

> 本章整理從啟動、連接 Login Server、選擇分流（Channel）、重連到進入大廳／球局的完整流程。
> 所有欄位偏移均為 **TCP payload**（不含 8-byte `CTCPPacketCoder` 標頭），多位元組整數皆為 little-endian。

## 1. 設定檔與伺服器位址快取

- `Option.ini`（專案根目錄）：
  - `[PATCH]`：`FTPIP=patch2k8.fsonline.com.tw`、`HTTPIP=http://patch2k8.fsonline.com.tw`、`HTTPPATH=/TWN`（更新設定）。
    同一區段的
    `FTPID`／`FTPPW` 欄位在檢出的
    `Option.ini` 內有明文值；
    本文不複製其值。這證明設定檔中的靜態值。另對 `FSLauncher.exe`（PE i386，SHA-256
    `4bd672879968a645ca1e76513b592970547f69b6f499cd6b92e7afd6a3278b44`）做 import／callsite disassembly：
    IAT `0x00419038` 對應 `GetPrivateProfileStringA`；`0x004043A7..0x004043B6`／`0x00404403..0x00404412` 分別以
    `[PATCH]` 區段、
    `FTPID`／`FTPPW` key 和 launcher 的 `Option.ini` path argument 呼叫 API；
    成功路徑 `0x004043D3`／`0x0040442F` 將對應輸出 buffer 與 destination fields `esi+0x120`／`esi+0x11C` 傳入 launcher
    helper。故此版二進位的靜態 code path 讀取這些設定已有證據；
    但不證明執行時走到 updater branch、credential 之後是否傳給 patch
    library／server、值是否有效／具何權限，或服務仍在運作；`HTTPIP` 也明列為
    `http://`，實際更新流量與完整性未測。未做外網探測，
    未修改這份 source-exact `Option.ini`；若該服務仍啟用，須由服務所有者撤銷／輪替並以受控 release 設定替換，見 H-31。
  - `[GAME]`：`IP=203.73.22.71`、`PORT=10001`（初始 Login Server）。
  - `[LINK]` / `[CLUBLINK]`：官方網站、公告、儲值、球團網頁（`fs.wasabii.com.tw`）。
- 主程式內沒有 `"Option.ini"` 字串常數：**`FSLauncher.exe` 讀取 `Option.ini` 後以命令列參數啟動
  `FreeStyleU_DEVM.exe`**。`sub_7292D0`（`0x007292D0`, L395692）解析 `GetCommandLineA()`；
  直接用 `FreeStyleU_DEVM.exe 127.0.0.1:10001` 啟動即可進入手動帳密登入模式（完整參數格式見
  [`06-launch-channel-lobby.md`](06-launch-channel-lobby.md)，信心度：已驗證）。
- 本 checkout 中沒有 `clientoption.opt`。相關全域旗標的 PE/BSS image 初值為 0，但 `sub_5C8FB0` 的 ordinary entry 於
  `0x005C8FB4` 跳到 `0x005C9E78`，略過該 function body 內全部 119 個 `GetPrivateProfileIntA` calls；因此缺檔與 BSS
  初值都不能證明 runtime 有讀取設定或每個旗標的最終值。靜態路徑與限制見 [08 章 §3.2](08-audit-gaps-and-hardcoding.md) 及
  [13 章 §4](13-protocol-asset-coverage-map.md)。

### 全域資料管理器（`mgr`）中的三組 `(IP[256], u32 port)` 快取

連線重定向時，客戶端會先 `sub_C6E5C0()` 斷線、`sub_C6E540()` / `sub_C6E450()` 重設，再以快取的 `(IP, port)` 呼叫
`sub_C6E590`（信心度：已驗證）：

| 快取槽 | IP 字串偏移 | Port 偏移 | 讀取函式 | 使用場合 |
|---|---:|---:|---|---|
| Slot A | `mgr+336` | `mgr+592` | `sub_5A7CF0` (`0x005A7CF0`, L219847) | `sub_5F2D40` (`0x005F2D40`, L260352，`Process_EnterChannel` 重連) |
| Slot B | `mgr+596` | `mgr+852` | `sub_5A7D50` (`0x005A7D50`, L219863) | `sub_620760` (`0x00620760`, L281314，S->C `6082` 觸發) |
| Slot C | `mgr+1116` | `mgr+1372` | `sub_5A7E10` (`0x005A7E10`, L219895) | `sub_5FC230` (`0x005FC230`, L265083；VSLobby/base 路徑，`m_Hsserverinterlock!=0` 時送 `1031` 重認證) |

> **寫入端已確認（更新）**：Slot A 由啟動連線 `sub_727FB0`（L395474，呼叫 setter `sub_5A7D20` L219855）寫入；Slot B 由
> **S->C `6009`
> 成功分支（39B）** 經 `sub_5A7D80`（L219871）寫入；
> Slot C 由 **S->C `9185` 成功分支（24B）** 經 `sub_5A7E40`（L219903）寫入。完整 getter/setter 與換服流程見
> [`06-launch-channel-lobby.md`](06-launch-channel-lobby.md)。

## 2. 整體登入狀態機（已驗證骨架）

```text
[啟動 / Login UI]
   │ 連接 Login Server (Option.ini 203.73.22.71:10001)，完成 TCP 10/11/12 握手
   ▼
C->S 1003 (246B) 或 1023 (230B)              ← sub_5F5330 (0x005F5330, L261502)
   ▼
S->C 1004 登入結果                            ← sub_72AF20 (0x0072AF20, L396415)
   │ res == 0：寫入帳號(mgr+5602)、UID、票證(mgr+1527, 37B)、各頻道負載率
   ▼
[Channel 選擇畫面]（sub_72B9F0 切換 UI）
   │ C->S 6134 (0B) → S->C 6135 (16B) → C->S 6099{slot} ⇄ S->C 6100 角色槽（83+4n B / 16B）
   │ [點多人連線]（可選 8740 0B）→ C->S 6008{tab} → S->C 6007 頻道列表（每筆 78B）
   │ C->S 15401{acct[41]} → S->C 15402{i32} → C->S 6010{ch_id, 17B} → S->C 6009 (39B：Slot B)
   │ （或 C->S 9184 {u32, u32 ch} ────────────► S->C 9185 (24B：寫入 Slot C IP/Port)）
   ▼
C->S 6121 (0B) → S->C 6122 {u32 1} → C->S 6081 {u32 0} → S->C 6082 {u32 1}
   ▼
[斷線重連至 Slot A/B/C，重新 10/11/12 握手]
   │ Slot A：送 1023 → 等 1004（Channel 20B 格式）
   │ Slot B：預設送 6385 (0B)，若 dword_11B6844!=0 改送 1003 (246B)；Slot C：預設送 6385 (0B)，若 dword_11B6844!=0 改送 1031 (172B)
   ▼
S->C 1024 {i32 0}（UserCertResult2）→ 進入 Lobby / Room / VSLobby（詳見 06 章）
   ▼
[Lobby → Room]（詳見 07 章）
   │ 8001→8002 房間列表；8005→8006 開/進房；6018/8023 → 8024+6041+6033+6017 房間初始化
   │ 6020→6021 換隊；15301→6017(op=2) 準備（effective m_Readybutton!=0 分支）；6040/6032/6173 房長改設定；6022 請求開局
   ▼
[進球局] TCP 32100→32101（後端設定）→ 32102(22B)→32103(53B，ENet STUN 公網位址/RTT)
   │      → 32110(213B 初選 Host 公告) → 32106(8+51k)→32107（peer 打洞）→ [32108→32109 上傳測速]
   │      → 最終 Host 收 32112@4=0(44B)→32113（含 5B 預打洞） → 各 Client 收 32114(22B)→state 6 ENet CONNECT→32115
   │      → FSGameStartProcessMgr(0x11B1930) 全員就緒後 S->C 6025{0} 推入 GamePlayGround
   │      （fs_server.py 預設已啟用上述 ENet net_type=2 開局交握；--no-p2p-handshake 才直接回 6025{0}；詳見 03 章 §1 與 08 章 §2.1）
```

## 3. C->S `1003` / `1023`（登入請求）

主要發送點：`sub_5F5330`（`0x005F5330`, L261502）及同構複本 `0x00623490` (L282583)、`0x00636F30`
(L292097)、`0x00648340`、`0x006883D0`、`0x006ADE60`、`0x007117B0`、`0x00730360`、`0x00A735D0`。
分支條件：`a2 != 0` 發 **`1003`**（帶本機 IP）；`a2 == 0` 發 **`1023`**（不帶本機 IP）。

前 205 bytes 在 `1003` 與 `1023` 完全相同（`sub_7117B0`, `0x007117B0`, L386118–386126）：

| Payload 偏移 | 長度 | 來源（`mgr` 偏移） | 說明 | 信心度 |
|---:|---:|---|---|---|
| `0` | 41 | `mgr+1416` | 登入輸入字串／帳號憑證緩衝（`1004` 中亦對 `mgr+1416` 計算 MD5） | 結構已驗證 |
| `41` | 4 | `mgr+3860` | u32 登入參數 | 結構已驗證 |
| `45` | 21 | `mgr+3864` | 21B 字串（登入輔助欄位，**非密碼**） | 結構已驗證 |
| `66` | 4 | `mgr+4052` | u32 | 結構已驗證 |
| `70` | 15 | `mgr+4057` | **目前選取的角色名稱 `char[15]`**（回 Slot A 時伺服器據此同步 `selected_char`；舊版誤註為 IP） | 已驗證 |
| `85` | 33 | `mgr+1457` | **登入密碼 `char[33]`** | 已驗證 |
| `118` | 33 | `mgr+3613` | 33B 字串 | 結構已驗證 |
| `151` | 37 | `mgr+1527` | 37B 票證：`1004` 成功時由伺服器填入 `mgr+1527`，重連時原樣回送 | 已驗證 |
| `188` | 17 | 常數 `"A187FC0631150D53\0"` | 客戶端版本／認證識別串（16 hex + NUL） | 已驗證 |

之後依 PID 不同：

| PID | 偏移 | 長度 | 內容 | 總長 |
|---|---:|---:|---|---:|
| `1003` | `205` | 16 | `inet_ntoa(本機 socket IPv4)` 的 16B ASCII（`sub_C6E700` 取 `getsockname`） | `246`（`5F5330` 版） |
| `1003` | `221` | 4 | u32（來源為 `*(u8*)(mgr+5600)`） | 〃 |
| `1003` | `225` | 21 | `mgr+5602`（**`session_token[21]`**：原樣回聲 `1004 @4`，唯一寫入者為 `sub_5A7EA0`；精簡版 `636F30` 為 226B） | `246`（或精簡 `226`） |
| `1023` | `205` | 4 | u32（`*(u8*)(mgr+5600)`），不含本機 IP | `230`（`7117B0`/`5F5330` 版） |
| `1023` | `209` | 21 | `mgr+5602`（**`session_token[21]`**，非帳號名；精簡版見附錄 A：`230`/`232`/`160`） | `230` 等 |

## 4. S->C `1004`（登入結果）

Handler：`sub_72AF20`（`0x0072AF20`, L396415）；Channel 層另有 `sub_620DF0`（`0x00620DF0`, L281432，含 `T_MSG_MATCH_034`
頻道已滿）。
前 4 bytes 為 **`i32 result`**（信心度：已驗證）。

### `result != 0`（失敗）

| result | 顯示訊息（`tools/re/extracted/text_data/text.txt.utf8`） | 額外讀取 / 副作用 |
|---:|---|---|
| `-2` | `T_MSG_NET_003`：重覆登入，請結束遊戲後重新登入。 | 呼叫 `sub_C6E5C0()` 斷線，`this+440 = 1` |
| `-3` | `T_MSG_NET_008`：因錯誤的認證資訊而登入失敗，請重新登入。 | — |
| `-11` | `T_MSG_NET_005`：版本不符合，登入失敗。 | — |
| `-31` | `T_MSG_NET_048`（原文即為 `NET_048` 佔位字串） | — |
| `-50` | 伺服器自訂訊息 | **額外讀取 `char[128]` @ offset 4**（總長至少 132B） |
| `-51` | `T_MSG_NET_044`（原文 `NET_044` 佔位字串） | — |
| 其他（非 0） | `T_MSG_NET_004`：登入失敗。 | — |

> **M-14 伺服器對應（已實作）**：`--auth-mode register`（預設）下，首次 fresh `1003` 以 `@85 pw[33]`、`15001` 以
> `@127 pw[33]`（CP950 ≤32B，PBKDF2-HMAC-SHA256）綁定密碼；
> 兩者都走 `authenticate_login`，之後密碼不符或空密碼回 **`-3`**；`strict`
> 模式下未知帳號，以及雖已存在但仍無密碼 hash 的舊帳號亦回
> **`-3`**，不允許首次遠端登入自行綁定密碼。
> 被停權帳號（`server.storage ban` 或 GM `/ban`）回 **`-50`（132B）** 攜 CP950 停權原因。注意 **`-50`
> 的 128B 附加字串僅存在於
> `1004`**，`1024`（`sub_5EB290 → sub_5F2F70`）沒有此格式，
> Slot C `1031` 換服遇停權改回 4B `1024(-3)`。
>
> **`15001` 靜態證據與界線**：`sub_728BA0`（L395597–395605）從 `textinput_login_pass` 將密碼寫入
> `mgr+1457`；`sub_728EC0`（L395637）把該 33B 複製到 payload `@127`、帳號 `[41]` 放在 `@86`，
> 封包固定 197B。伺服器現按一般 fresh-login policy 驗密碼：`register` 可用非空密碼建立／綁定，`strict`
> 只驗既有帳號，`open` 忽略密碼；fresh `1003`／`15001` 的非 loopback 登入預設拒絕，
> 僅 `--allow-remote-open-login` 明確 opt-in 才開放。有效 ticket/token 的 `1003` re-auth 先走 credential
> 檢查；`--allow-insecure-reauth` 仍只控制 0B `6385`／tokenless `1023` 風險，
> 不授權 fresh login。Sender/parser 是本地反編譯靜態證據，smoke 僅為 Python loopback／mocked-remote
> policy 測試；未由 stock-client runtime capture 或外部伺服器驗證，見 M-15。

### `result == 0`（成功，總長 `77 + 8*cnt` bytes）

| Payload 偏移 | 型別 | 寫入目標 / 用途 | 信心度 |
|---:|---|---|---|
| `0` | `i32 = 0` | 成功碼 | 已驗證 |
| `4` | `char[21]` | **`session_token`** → `sub_5A7EA0` 存至 `mgr+5602`（重連 `1003 @225`/`1023 @209` 原樣回送；伺服器核發隨機 token，不應填帳號名） | 已驗證 |
| `25` | `u32` | 帳號 UID → `sub_B25CB0(root_mgr, uid)` | 已驗證 |
| `29` | `u32` | 分級/帳號類型 → `sub_5B86A0`（只接受 `< 4`，存 `mgr+1503`，後續 `sub_5B86D0` 讀取） | 結構已驗證 |
| `33` | `u8` | 若 `1..99` 寫入 `mgr+3857` | 結構已驗證 |
| `34` | `u8` | 若 `1..2` 寫入 `mgr+3858` | 結構已驗證 |
| `35` | `u32 cnt` | 頻道負載筆數（`sub_5A3000` 只接受索引 `< 10`） | 已驗證 |
| `39` | `cnt × {u32 ch_idx, u32 load_pct}` | 頻道負載百分比；第 9 筆後若總和 >100 會等比正規化到 100 | 已驗證 |
| `39 + 8*cnt` | `char[37]` | 二階段票證 → 複製到 `mgr+1527`（重連時放於 `1003`/`1023` 的 `+151`） | 已驗證 |
| `76 + 8*cnt` | `u8` | 若 `==1`，設定全域單例 `sub_603800()` 的旗標（經 `0x00C733E0`，誤名 `SetOwningNode`） | 結構已驗證 |

最小可用成功封包（`cnt=0`）：**77 bytes**（`i32 0` + `21B session_token` + `uid` + `0` + 兩個 `u8` + `u32 0` +
`37B ticket` + `u8 0`）；`fs_server.py` 回傳 3 個頻道即時負載（`cnt=3` → **101B**）。

## 5. Slot C 重認證與真實創角分流（`1031/1032` ≠ M-16）

- **C->S `1031`（172B）目前核可達的 sender 均是 Slot C 換服重認證，不是真實創角**：
  - Channel 的 `6082` 路徑由 `00617160` 派送至 `00620760`；`mgr+5708==2` 時轉 `006208C0`，只有 `m_Hsserverinterlock!=0`
    才經
    `00620B10` 組包送出 `1031`，否則走 `6385`。
  - VSLobby/Logic 的 `6082` 路徑由 `00A60CD0` 經 `00A72F90` 的 `v40==2` Slot C 分支呼叫 `00A71F70`；base-layer 路徑亦有
    `005FC230→005FC500` 的 Slot C/interlock sender。
  - `00A8DCE0` 也呼叫 `00A71F70`，但 `show.py` direct callers=0；以 `pe.SECTIONS` 正確映射掃描全部 raw-backed PE
    sections，未找到其
    VA `00A8DCE0`／RVA `0068DCE0` 指標，
    `.text` 無 E8/E9 rel32 CALL/JMP 指向該入口；`vtable.py` 抽出的 569 張 RTTI
    vtable 亦無此 entry。這只排除上述靜態引用型態，計算／runtime dispatch 未排除，執行期可達性仍未證，不作絕對排除。
  - 封包包含 `@4 acct[41]`、`@70 char[15]`、`@118 ticket[37]`、`@155 ver[17]`（16B 版本＋終止字元）。Slot
    C 新連線以此重認證，伺服器回
    `1024`，不是 `1032`。
- **真實創角走 M-16 Win 8／Win 9 主鏈**：`8716→8717`、`8051→8052`、`8043→8044`，再由 Win 9 `8036` 各 subcommand 接
  `8037`；最終
  C->S `6201` 取得 S->C `8037{2,rc}`。
  `button_create_character` 只開啟本地 Win 8，不送 `1031`；完整流程見 [06 章 §5.2](06-launch-channel-lobby.md)。
- **Server 行為**：只接受新連線上的 Slot C 重認證；已綁定連線送來的 `1031` 只記錄並忽略，不會建角或回
  `1032`。先前未由客戶端 sender 證實的 `1031→1032`
  建角相容分支已移除；真實創角僅走 M-16。
- **S->C `1024`**（`Process_UserCertResult2`，字串位於 `0x010B05C8`）：
  - `CLogicLayer_Game_TCP`：`sub_A2A170`（`0x00A2A170`, L744298）
  - `CLogicLayer_VSLobby_TCP`：`sub_A71AC0`（`0x00A71AC0`, L776363）
  - 讀取 `i32 res @0`；失敗時記錄 `"%s : LogicLayer Process_UserCertResult2 TCPClientDisconnected!"` 並斷線，另會彈出
    `T_MSG_NET_003`（重覆登入）。
- **S->C `1032` 是 layer-scoped dispatch，不是單一創角回覆**：Channel dispatcher `00617160` 的 case
  `0x408`→`006209D0`（4B `{i32 res}`），`res==0` 開啟 Win 4，
  非 0 呼叫 `sub_C6E5C0()` 錯誤處理；VSLobby dispatcher `00A60CD0`→`00A71E80`，`res!=0` 直接返回，
  `res==0` 才呼叫 `00A69BF0` 並進入 `9220`／C->S `9100`／UI command 路徑（`9100` 發送失敗可回報
  `32118`）。兩個 handler 行為不同，均不改寫 M-16
  真實創角主鏈；伺服器不主動送出 `1032`，真實創角回覆為 `8037{2,rc}`。

## 6. 角色槽位、頻道列表與進入頻道（已於 06 章修正）

> **修正說明**：初版本節曾把 `6006→6007` 誤標為「角色列表」、`6008` 誤標為「選角」、`6010`
> 誤標為「創角入口」。經呼叫者 xref 與 `objdump` 核實後，正確配對如下（完整欄位表見
> [`06-launch-channel-lobby.md`](06-launch-channel-lobby.md) §5）：

- **角色槽位**：Channel OnShow 送 **`6134`（0B）** → **`6135`（16B `{char_cnt, can_create, acct_lv, flags}`）** → 鏈式
  **`6099`（4B `{slot0}`）⇄ `6100`**（有角色 `83+4n` B，`@47 char_type` 須 `1..5`；空槽 16B）。點擊角色僅寫入客戶端本地
  `mgr+4056`，不發送封包。
- **頻道列表**：開啟 win 51（ChannelList）送 **`6008`（4B `{i32 tab}`，`sub_631400`, `0x00631400`, L289641）** →
  **`6007`（`sub_6321D0`, `0x006321D0`, L289977）**：
  `{i32 tab @0, u32 count @4, count × 78B @8}`。每筆 78B 為**頻道**條目：`@0 channel_id`、`@4 char[41] name`、
  `@45 cur_load`、`@49 max_load(>0)`、`@53 min_level`、
  `@57 max_level`、`@63 is_open(!=0 才可點)`。
- **進入頻道**：**`15401`（41B 帳號）→ `15402`（4B 預檢）→ `6010`（21B `{i32 channel_id, 17B tail}`）→
  `6009`**（`sub_61FB00`, `0x0061FB00`, L280924）。
  - `6009`
    **成功分支（`res == 0`）總長為 39B**：`{i32 0 @0, char[15] @4, char[16] slotB_ip @19, u32 slotB_port @35}`。僅寫入
    Slot B（`sub_5A7D80`）並呼叫 `sub_5E9130` 發送 `6121 (0B)`，**不讀取角色屬性**（信心度：已驗證，L281303–281309）。
  - 附錄 B 中的 `min_len=240` 來自錯誤分支 **`res == -41` / `-42`**：會在 `@39` 額外讀取 `char[201]`
    自訂彈窗訊息（`39 + 201 = 240B`）；`-4/-5` 附帶 `u32 @39`（43B）。
- **`6006`（4B `{i32 0}`，`sub_7120E0`, `0x007120E0`, L386261）** 與 **`6013`（4B，`sub_6215D0`, `0x006215D0`,
  L281642；僅 `*a2 == 1` 彈 `T_MSG_CHAR_002`）** 均不負責角色列表載入；真實創角走 M-16 的 `8716/8051/8043/8036/6201`
  主鏈，不是
  `1031→1032`。

## 7. 外部／網頁登入（`15001`）

`sub_728EC0`（`0x00728EC0`, L395637）發送固定 **197B** 的 `15001`；反編譯本文確認兩條靜態 caller 路徑：
Login virtual method `sub_72A910`（L396254）→`sub_727FB0`（其 L395530 呼叫 `sub_728EC0`），以及 UI
`sub_728BA0`（其 L395605
呼叫 `sub_728EC0`）。這只確認 source call graph；
不證明 virtual dispatch、stock-client runtime reachability 或外部伺服器互通。`sub_728BA0`（L395557）讀
`textinput_login_id`／`textinput_login_pass`，
將帳號和密碼分別拷貝至 `mgr+1416`／`mgr+1457`，兩欄非空才呼叫 sender；`sub_728EC0` 將下列資料組包：

| 偏移 | 長度 | 來源／目前可證內容 |
|---:|---:|---|
| `0` | 17 | `Src`：`"A187FC0631150D53"` 加 NUL（前 16B 為版本字串） |
| `17` | 36 | `&Src[13]`；該 sender 先將涵蓋這 36B 的 `Src[5..21]` 區域清零，因此此處送出 36 個零位元組；語義未證 |
| `53` | 4 | `mgr+3860`（u32） |
| `57` | 21 | `mgr+3864` |
| `78` | 4 | `this+432`（u32） |
| `82` | 4 | `mgr+3812`（u32） |
| `86` | 41 | `mgr+1416`：登入帳號字串 |
| `127` | 33 | `mgr+1457`：**登入密碼 `char[33]`**（由 `textinput_login_pass` 複製；sender 原樣拷貝完整欄位） |
| `160` | 37 | `mgr+1490`；語義未證，不等同 `1003 @151` 的 `mgr+1527` ticket |

因此 `15001` **不是 passwordless 封包**。本地 server parser 僅解讀版本、帳號與 `@127`
密碼，其他輔助欄位不推定語義。發送端結構屬反編譯靜態證據；server smoke 覆蓋
loopback 與 mocked-remote policy，不等於 stock-client runtime capture 或外部伺服器互通證據，後者仍待 M-15。
