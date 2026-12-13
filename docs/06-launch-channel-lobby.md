# 06 — 客戶端啟動參數、分流／角色選擇與換服進大廳流程

> 本章補齊從 `FSLauncher` 啟動遊戲、Login 認證後切換到 Channel／角色選擇層，再透過 `6121→6122→6081→6082`
> 換服握手進入 Lobby 的完整協定。
> 本章同時**修正**了 `02-login-and-topology.md` 初版對 `6009`（成功時為 39B 轉址封包，而非角色屬性大包）與 `Option.ini`
> 讀取者的推定。

## 1. 命令列參數（`sub_7292D0`，`0x007292D0`, L395692，信心度：已驗證）

`FreeStyleU_DEVM.exe` **不直接讀取 `Option.ini`**；`Option.ini` 由 `FSLauncher.exe`（含
`"File Error (Option.ini) Game IP"` / `"Game Port"` 字串）讀取後，透過命令列傳給遊戲主程式。

`sub_7292D0` 取 `GetCommandLineA()`，移除 `.exe` 與第一個空白後，**先以 `,`
切完整段字串（L395803–395825），再對最後一段剩餘字串以 `:`
切割（L395826–395849）**（最多 15 個 token，共用索引 `v73`），最後 `switch (v73)`（**分隔符數量**，等於 token 數 −
1；`v65[v73]`
存放最後殘餘字串）。因此含密碼的參數必須把 `,` 放在 `:` 之前：

| 格式（範例） | `v73` | 寫入欄位 | 行為 |
|---|---:|---|---|
| `<ip>:<port>`<br>例：`FreeStyleU_DEVM.exe 127.0.0.1:10001` | `1` | `Login+190 = 1`（手動登入 UI 模式）、`mgr+3860 = 0`、`Login+394 = t0`、`Login+412 = atoi(t1)` | **私服測試首選**：連線後若 `dword_11B6918 == 0`，開啟 `ui_login` 帳號密碼輸入視窗 |
| `<t0>,<t1>,<t2>,<t3>:<t4>`（共 5 token） | `4` | `mgr+1416 = t0`（帳號）、`mgr+1457 = t1`（密碼）、`Login+394 = t2`、`Login+412 = atoi(t3)`、`mgr+3860 = atoi(t4)`（L395892–395903） | 自動帳密登入；並計算 `mgr+6081`（下述 XOR hex） |
| `<t0>,<t1>,<t2>:<t3>`（共 4 token） | `3` | `Login+394 = t0`、`Login+412 = atoi(t1)`、`mgr+1416 = t2`（帳號）、`mgr+1457 = t3`（密碼，L395882–395890） | 變體自動登入 |
| 共 8 token（7 個分隔符） | `7` | `mgr+3860=atoi(t0)`、`sub_B25D00(root,t0)`、`mgr+3864=t1`、`mgr+3812=atoi(t2)`、`mgr+1416=t3`、`mgr+1490=t4`、`Login+394=t5`、`Login+412=atoi(t6)`、`mgr+1564=t7` | 網頁啟動模式（`Login+190 == 0` → 連線成功後由 `sub_727FB0` L395530 呼叫 `sub_728EC0` 送 **`15001`**） |
| 共 7 token（6 個分隔符） | `6` | `mgr+3860=atoi(t0)`、`mgr+3812=atoi(t1)`、`mgr+1416=t2`、`mgr+1490=t3`、`Login+394=t4`、`Login+412=atoi(t5)`、`mgr+1564=t6` | 網頁啟動變體（無 `mgr+3864`） |

其他副作用：

- `case 4`（L395907–395917）：`sprintf("%s:%s:%d", mgr+1416, mgr+1457, mgr+3860)`，每 byte `^= 0x64; ^= 0x7A`（等效
  **`^= 0x1E`**），再以大寫 `%02X` 存入 `mgr+6081`。
- 結尾（L395943–395945）：`sub_A752D0(sub_A74ED0(), mgr+3812)`。
- `sub_727FB0`（`0x00727FB0`, L395202，DNS 與連線於 L395465–395476）：`gethostbyname(Login+394)` → `inet_ntoa` 覆寫
  `Login+394` → **`sub_5A7D20(mgr, ip, port)` 寫入 Slot A** → `sub_C6E450()` → `sub_C6E590(ip, u16(Login+412))`。
- 若 `Login+190 != 0` 且 `dword_11B6918 != 0`（L395481–395493），連線後立即發送 **`3407`** startup
  value（4B，`u32 0`）；Login
  的另一個 `3407` sender／`3408` MD5-list 路徑見 §6。

## 2. 四組伺服器位址快取（Getter / Setter 對照，信心度：已驗證）

`mgr` 透過 `layer_mgr->vslot[23] (+92)` 取得。所有 IP 緩衝皆為 256B 以上間距，連線時以 `strcpy`
寫入（**實際封包只讀前 15/16 bytes**，後方補 0）：

| 槽位 | `mgr` 偏移 `(IP, port)` | Getter（VA / `.c` 行） | Setter（VA / `.c` 行） | 誰寫入（來源封包） | 誰讀取（重連目標） |
|---|---|---|---|---|---|
| 初始 (`+288/+320`) | `+288` / `u16 +320` | `sub_5A7C70` (`0x005A7C70`, L219831)（無呼叫者） | `sub_5A7CB0` (`0x005A7CB0`, L219839) | S->C `5202`：`sub_5F1330` (`0x005F1330`, L259542)、`sub_6ADBE0` (`0x006ADBE0`, L343035) | （未使用於主重連） |
| **Slot A** | `+336` / `u32 +592` | `sub_5A7CF0` (`0x005A7CF0`, L219847) | `sub_5A7D20` (`0x005A7D20`, L219855) | 啟動連線 `sub_727FB0` (L395474)、`CGameFactory` 建構 (`0x00598190`, L211942) | `sub_5F2D40` (`0x005F2D40`, L260352)：回分流／大廳重新 `1023` 認證；`620DF0` 錯誤回退 |
| **Slot B** | `+596` / `u32 +852` | `sub_5A7D50` (`0x005A7D50`, L219863) | `sub_5A7D80` (`0x005A7D80`, L219871) | **S->C `6009`**：`sub_61FB00` (L281308)、`sub_6AE570` (`0x006AE570`, L343228)；C->S `6069` 處 `sub_618C30` (`0x00618C30`, L278289) | `sub_620760` (`0x00620760`, L281314)：Channel 層收到 `6082` 且 `mgr+5708 != 2` 時 |
| （備用） | `+856` / `u32 +1112` | `sub_5A7DB0` (`0x005A7DB0`, L219879) | `sub_5A7DE0` (`0x005A7DE0`, L219887) | 無呼叫者 | — |
| **Slot C** | `+1116` / `u32 +1372` | `sub_5A7E10` (`0x005A7E10`, L219895) | `sub_5A7E40` (`0x005A7E40`, L219903) | **S->C `9185`**：`sub_5FBF60` (`0x005FBF60`, L264995)、`sub_617820` (`0x00617820`, L277703)、`sub_A8DED0` (`0x00A8DED0`, L789207) | `sub_5FC230` (`0x005FC230`, L265083)（VSLobby 旗標 `sub_A7C920(layer63)!=0`）；`sub_6208C0` (`0x006208C0`, L281343)（`mgr+5708 == 2`） |

> **私服可單 port 運作**：Slot B / Slot C 的 `(ip, port)` 可以指回與 Login **相同的位址與 port**。客戶端每次都會先
> `sub_C6E5C0()`
> 斷線、`sub_C6E540()` + `sub_C6E450()` 重建 coder（重新握手
> `10/11/12`），伺服器可依新連線的第一個應用封包（`1003`/`1023` vs `6385`）區分階段（信心度：已驗證控制流）。

## 3. `1004` 依「目前 UI 層」有三種不同成功格式（重要）

`1004` 不是單一固定結構，而是由**收到當下所在的 `CInterfaceLayer`** 決定解析方式（信心度：已驗證）：

| 收到時所在層 | Handler（VA / `.c` 行） | `res == 0` 時的 payload 結構 | 成功後動作 |
|---|---|---|---|
| `Login` | `sub_72AF20` (`0x0072AF20`, L396415) | **Login 格式（`77 + 8*cnt` B）**：`i32 0` + `char[21] session_token`（→`mgr+5602`，重連回聲於 `1023 @209`/`1003 @225`） + `u32 uid` + `u32 type<4` + `u8(1..99)` + `u8(1..2)` + `u32 cnt` + `cnt×(u32 ch, u32 load)` + `char[37] ticket` + `u8 gm` | `sub_72B9F0(this, 1 或 106)` (`0x0072B9F0`, L396695)：退出 Login，推入 **layer 14（Channel）**；若 `mgr+4842 == 0` 先推入 `106` |
| `Channel`（layer 14） | `sub_620DF0` (`0x00620DF0`, L281432) | **Channel 格式（20 B）**：`i32 0` + `u32 @4` + `u32 flag5712 @8 (==1→mgr+5712=1)` + `u32 mode @12 (→mgr+4736；4→layer 57，否則 layer 2)` + `u32 flag5713 @16 (!=0→sub_5A79D0(mgr,2), mgr+5713=1)` | 移除 layer 14，推入 **layer 2（Lobby）**（或 `mode==4` 推入 `57`），並對 layer 14 呼叫 `vslot[40](1, {u32 2}, 4)` |
| `Lobby` | `sub_707910` (`0x00707910`, L381566) | **Lobby 格式（8 B）**：`i32 0` + `u32 flag @4 (==1→mgr+5712=1)`；失敗只特判 `-11`（`NET_005`）、`-2`（`NET_003`），其他非 0 直接斷線 | 呼叫 `sub_711D60()`（送 **`6016 {u32 0}`** 4B）與 `sub_7120E0()`（送 **`6006 {u32 0}`** 4B） |

## 4. 換服握手鏈：`6121 → 6122 → 6081 → 6082`（信心度：已驗證）

不論走 Slot B（`6009`）還是 Slot C（`9185`），設定完目標位址後都會呼叫 **`sub_5E9130`**（`0x005E9130`, L255317），送出
**`6121`（len = 0）**。之後的握手順序如下：

```text
Client (目前層)                                  Server
  | <---- 6009 (39B, 寫 Slot B) 或 9185 (24B, 寫 Slot C) |
  | ---- 6121 (0B)  [sub_5E9130 L255383] ---------> |  （若 tournament 狀態不符會先擋下並彈 T_MSG_TOURNAMENT_014/016）
  | <--- 6122 {u32 1} (4B) ------------------------ |
  |      Global: sub_5ECE70 L257638 → sub_5E9510 (L255443, 檢查 *a2==1)
  |      Room:   sub_80EF80 (0x0080EF80, L495019) 清理房間物件並 pop 回上層
  | ---- 6081 {u32 0} (4B)  [sub_5E9510 L255463] -> |
  | <--- 6082 {u32 code} (4B 或 0B*) -------------- |
  |      觸發 sub_C6E5C0/540/450 → sub_C6E590(目標IP, port)（重新 10/11/12 握手）
  | ==== 新 TCP 連線 ============================== |
  |      目標 Slot A（sub_5F2D40, 需 *a2==1）：送 1023 (230B) → 等 1004
  |      目標 Slot B（sub_620760, mgr+5708!=2）：預設送 6385 (0B)；interlock!=0 時送 1003 (246B)
  |      目標 Slot C（sub_6208C0, mgr+5708==2）：預設送 6385 (0B)；interlock!=0 時經 sub_620B10 送 1031 (172B)
  |      Slot C base/VSLobby（sub_5FC230）：interlock==0 時不主動送，等伺服器先送 1024；非零時經 sub_5FC500 送 1031
```

\* `sub_620760` / `sub_6208C0` / `sub_5FC230` **完全不讀 `6082` 的 payload**；只有 Slot A 路徑
`sub_5F2D40`（L260367–260371）要求 `*a2 == 1`。因此統一回 **`6082 {u32 1}`（4B）** 可同時相容三條路徑。
若 `dword_11B6844`（`m_Hsserverinterlock`，預設 0）**不為 0**：Slot B（`sub_620760`，`mgr+5708!=2`）改送
`1003`（246B，`sub_623490(this,1)`）；Channel Slot C（`sub_6208C0`，`mgr+5708==2`）改送
`1031`（172B，`sub_620B10`）；VSLobby/base Slot C（`sub_5FC230`）則經 `sub_5FC500` 送
`1031`。這些都是換服重認證，不是創角；新連線以
`acct/ticket` 驗證並回 `1024`（不是 `1032`）。預設 `=0` 時 Channel 的 Slot B/C 走 `6385`（0B），base/VSLobby Slot
C 等伺服器先送
`1024`。

## 5. 三條進大廳路徑的封包格式

### 路徑 A：角色槽位 → 頻道列表 → 進頻道轉址 Slot B（信心度：已驗證）

> **重要修正（取代初版推定）**：經交叉引用 `sub_C6E600` 實際呼叫者與 `objdump` 核實：
>
> - `6006{i32 0}` 是單獨的 4B-zero metadata/no-reply query；目標 client sender 無條件送出，未見其與 `6007`
>   字元列表回覆的證據；**`6008{tab}→6007` 才是頻道列表**。
> - 角色選擇畫面走的是 **`6134→6135→(6099⇄6100)`**。
> - `15401` **不是**創造特殊角色，而是點擊頻道時送出的 **41B 帳號預檢**（`mgr+1416`）。
> - `6010` **不是**創角入口，而是 **21B 進入頻道請求**，成功回應為 `6009`。
> - 真實創角走 **M-16 Win 8／Win 9 主鏈**（`8716→8717`、`8051→8052`、`8043→8044`、`8036→8037`、`6201→8037{2,rc}`），不是
>   `1031→1032`；`1031` 是 Slot C 換服重認證，已綁定連線送 `1031` 會被忽略，不另建角或回覆 `1032`。`sub_6233C0`
>   在本版本無任何呼叫者（死碼）。

完整時序如下：

```text
Client (Channel layer 14)                         Server
  | ==== 1004 Login 成功 → 推入 Channel (win 2) ====
  | ---- 6134 (0B)  [OnShow sub_6125F0 L275600 → sub_61E480 L280345] -> |
  | <--- 6135 (16B) {char_cnt, can_create, acct_lv, flags} ------------ |
  |      若 char_cnt > 0：自動鏈式請求（最多 3 槽）
  | ---- 6099 {i32 -1} (4B) [sub_61E7A0 L280418] --------------------> |
  | <--- 6100 (83+4n B 或 16B) slot 0 -------------------------------- |
  | ---- 6099 {i32 0..} (4B)（若尚未收滿 char_cnt） ------------------> |
  | <--- 6100 ... ---------------------------------------------------- |
  |      [玩家點擊角色：sub_61F240 L280690 → sub_61F4D0 L280747 複製 392B 至 mgr+4056，不發包]
  |      [玩家點 button_multiplay L279433：若 sub_61F830 無角色 → 彈 T_MSG_CHAR_001 中止]
  | ---- 8740 (0B)  [sub_623310；僅在符合條件時發送，無 S->C 回覆] ----> |
  |      開啟 win 51 CInterfaceLayer_ChannelList
  | ---- 6008 {i32 tab} (4B) [OnShow sub_631060 L289540 → sub_631400 L289641] -> |
  | <--- 6007 (8 + 78*cnt B) {i32 tab, u32 cnt, cnt×78B} --------------- |
  |      [玩家點 button_channel_list_select_1..4（sub_632C50 L290255）]
  | ---- 15401 (41B) {char[41] account=mgr+1416} [sub_6316D0 L289731] -> |
  | <--- 15402 (4B) {i32 res} [sub_6317E0 L289751] -------------------- |
  |      客戶端檢查 mgr+4057 非空、等級 mgr+4236 ∈ [min_lv, max_lv]（res!=0 時）、師徒限制
  | ---- 6010 (21B) {i32 channel_id, 17B tail} [sub_6320D0 L289954] -> |
  | <--- 6009 (39B) {i32 0, char[15] name, char[16] ip, u32 port} ------ |
  |      寫入 Slot B → sub_5E9130 送 6121（見 §4）
```

> **本地伺服器 parser 邊界（不等同官服或 runtime contract）**：目前靜態 sender 記錄為 0B；本地 `on_8740`
> 對合法空 payload 作 no-op，對非空 payload
> 記 warning 後忽略，不回覆且不改變帳號／連線狀態。Channel-select
> loopback 驗證兩種 payload 均無回覆、狀態不變，並繼續完成 `6008→6007`；這些本地測試與靜態 sender
> 證據不證明官方伺服器政策或 stock-client runtime 行為。
>
> **`6008/6010` 本地 shape policy**：`tcp_layouts.json` 記錄兩個 4B `6008` sender 與四個 21B `6010` sender；本地 handler
> 僅接受精確長度，其他長度記 warning 後忽略、不回覆且不改狀態。有效 `6008` 仍回 `6007`；有效 `6010` 才進入既有
> Channel／ACL 檢查及 `6009` 分支。`6010` 的 17B tail 不作內容檢查。Loopback 涵蓋短／長 shape、state stability、合法
> `6008→6007`，以及含非零 tail 的合法長度 `6010`。這只定義本服 parser policy；靜態 sender 與本地測試不證明官服
> contract、stock-client malformed behavior 或 runtime 可達性。

#### 5.1 角色槽摘要與槽位鏈（`6134→6135→6099⇄6100`）

- **S->C `6135`（16B，`sub_61E530`, `0x0061E530`, L280363）**：`<4×i32>`
  - `@0 char_cnt`（→`this+252`）：`<= 0` 清空三個 3D 預覽模型；`> 0` 設 `this+248 = -1` 並立即送 `6099{-1}`。
  - `@4 can_create`（→`this+240`）：`> 0` 時啟用 `button_create_character`。
  - `@8 acct_lv`（→`mgr+6692`）：`>=16 / >=27 / >=41` 分別解鎖特殊角色標記 `mgr+6688/6689/6690`。
  - `@12 flags`（→`this+332`）。
- **C->S `6099`（4B，`sub_61E7A0`, `0x0061E7A0`, L280418）**：`{i32 slot0}`（首次 `-1`，其後為 `0`-based
  槽位）。**此鏈只是背景預載全部槽位，伺服器不可藉此改變 `selected_char`**（協定中沒有任何「選擇角色槽」封包，見
  [08 章](08-audit-gaps-and-hardcoding.md)）。
- **S->C `6100`（`sub_61E880`, `0x0061E880`, L280439）**：
  - `@0 i32 res != 0`：**4B**（若仍在初始請求階段，彈 `T_MSG_ERROR_001`）。
  - `res == 0`：先讀 `@4 i32 slot0`、`@8 i32 state0`、`@12 u32 state1`。
    - **`state1 > 1`（空槽，總長 16B）**：只記錄槽位狀態，不讀後續欄位。
    - **`state1 <= 1`（有角色，總長 `83 + 4*item_cnt` B）**：
      |         偏移 | 型別       | 寫入本地結構  | 說明                                                                   |
      | -----------: | ---------- | ------------- | ---------------------------------------------------------------------- |
      |         `16` | `char[15]` | `v16[0..3]`   | 角色名稱                                                               |
      |         `31` | `i32`      | `v16[4]`      | 等級（複製至 `mgr+4236`）                                              |
      | `35, 39, 43` | `3×i32`    | `v16[5..7]`   | 保留／屬性                                                             |
      |         `47` | `i32`      | `v16[8]`      | **`char_type`（必須 `1..5`**，否則 `sub_57B400` 解參照 NULL 崩潰**）** |
      |         `51` | `i32`      | `v16[9]`      | `face`（有效範例：`2`）                                                |
      |         `55` | `i32`      | `v16[10]`     | 身高 cm（例如 `180`，不可為 0）                                        |
      |     `59, 63` | `2×i32`    | `v16[11..12]` | 保留                                                                   |
      |         `67` | `i32`      | `v16[13]`     | 獎盃數                                                                 |
      |         `71` | `i32`      | `v20`         | `item_cnt` (n)                                                         |
      |         `75` | `n×i32`    | list          | 道具 ID（例：`330001, 410201, 100201, 511301`）                        |
      |      `75+4n` | `2×i32`    | `v17[3..4]`   | 尾端 8B                                                                |
  - **每收一筆 `6100`，客戶端以「封包 `@4` 的值 + 1」作為 0-based 槽位 key 插入 map**（`sub_61E880` L280482–280488
    `v19 = wire_slot + 1` → `sub_6279D0`/`sub_627740`）；當 map 數量 `>= char_cnt` 或 `>= 3` 時呼叫 `sub_61E400`
    結束鏈，否則送 `next_slot - 1`（L280556）自動拉下一個 `6099`。**因此 `6100 @4` 必須原樣回聲 `6099` 的
    `req_slot`（首包 `-1` → `chars[0]`、`0` → `chars[1]`、`1` →
    `chars[2]`），不可正規化成 0**，否則第 0 槽空白且角色互相覆蓋（見 08 章 F-12）。`6099` 亦不得改變伺服器端
    `selected_char`（選角由 `1023 @70`
    角色名同步）。

#### 5.2 真實創造角色（Win 8 → Win 9，M-16）

- 點擊 `button_create_character`（`sub_61B360`，L279367–279420）只以本地 `CInterfaceLayerCommand` 開啟 Win
  8（`CreateChar_Special1`）；這個按鈕**不會送出 `1031`**。
- 真實創角主鏈：Win 8 依序查詢 `8716→8717`（隊伍清單）、`8051→8052`（體型清單）、`8043→8044`（基礎能力並開 Win 9）；Win
  9 以 `8036` 的 sub 0/1/2/5 與
  `8037` 交換初始參數、預覽、名稱檢查及特殊角色資格，最後 C->S `6201` 建立角色並等 S->C
  `8037{2,rc}`。成功回 Channel；錯誤碼由 `char_name_error_code`
  等依 M-16 契約回覆，完整 layout 見上游 M-16／[08 章](08-audit-gaps-and-hardcoding.md)。
- **`1031/1032` 與上述主鏈分開**：目前核可達的 `1031` sender 是 Slot C 換服重認證，回 `1024`；S->C `1032` 另有 Channel
  handler `sub_6209D0` 和 VSLobby handler `sub_A71E80`（dispatch 與行為見
  [02 章 §5](02-login-and-topology.md)）。伺服器只接受新連線上的
  Slot C 重認證；已綁定連線送 `1031` 只記錄並忽略，不建角、不回 `1032`。
- 若伺服器在 `6135` 預先提供 1 名合法角色，玩家可直接點「多人連線」跳過創角流程。

#### 5.3 頻道列表（`6008→6007`）與進頻道預檢（`15401→15402→6010`）

- **C->S `6008`（4B `{i32 tab}`，`sub_631400`, `0x00631400`, L289641）**：
  分頁值來自 `mgr+4248`；點擊分頁按鈕 `sub_632B60`（`0x00632B60`, L290206）會把 UI 分頁 `2→3, 3→2, 4→8` 映射後重新發送
  `6008`。
- **S->C `6007`（`sub_6321D0`, `0x006321D0`, L289977）**：`{i32 tab @0, u32 cnt @4, cnt × 78B @8}`。
  每筆 **78B** 頻道條目（客戶端複製進對齊後 84B 的 `entry`，node+8）：
  | Wire 偏移 | 型別       | `entry` 偏移 | 說明                                                                            |
  | --------: | ---------- | -----------: | ------------------------------------------------------------------------------- |
  |       `0` | `i32`      |         `+0` | `channel_id`                                                                    |
  |       `4` | `char[41]` |         `+4` | 頻道名稱（成功進入後複製至 `mgr+5720`）                                         |
  |      `45` | `i32`      |        `+48` | 目前負載 `cur_load`                                                             |
  |      `49` | `i32`      |        `+52` | 最大負載 `max_load`（**必須 `> 0`**，作為負載條分母）                           |
  |      `53` | `i32`      |        `+56` | `min_level`（`sub_6317E0` 等級下限檢查）                                        |
  |      `57` | `i32`      |        `+60` | `max_level`（等級上限檢查）                                                     |
  |      `61` | `u16`      |        `+64` | 保留                                                                            |
  |      `63` | `u8`       |        `+66` | **`is_open`**：`sub_6324E0`（L290059，L290145）僅在 `!= 0` 時顯示並啟用選擇按鈕 |
  |      `64` | `u8`       |        `+67` | 師徒頻道標記                                                                    |
  |      `65` | `u8`       |        `+68` | 保留                                                                            |
  |      `66` | `i32`      |        `+72` | 圖示／旗標（`entry+68` halfword → `mgr+5714`；`entry+72` 用於師徒檢查）         |
  |      `70` | `i32`      |        `+76` | 旗標（`entry+72` → `mgr+6594`）                                                 |
  |      `74` | `i32`      |        `+80` | 旗標（`entry+80 != 0` 時進頻道改開 win 81；一般頻道填 `0`）                     |
- **C->S `15401`（41B，`sub_6316D0`, `0x006316D0`, L289731）**：`{char[41] account}`（直接複製 `mgr+1416`）。
- **S->C `15402`（4B `{i32 res}`，`sub_6317E0`, `0x006317E0`, L289751）**：
  - 要求 `strlen(mgr+4057) > 0`（已選角色）。
  - `res != 0` 時在客戶端本地檢查 `mgr+4236`（等級）是否在 `[entry+56, entry+60]`（不在則彈
    `T_MSG_MATCH_018`），以及師徒規則（`mgr+3888 % 100 == 2 && entry+72 != 0` → `T_MSG_MENTOR_003`）。
  - 通過後呼叫 **`sub_6320D0`（`0x006320D0`, L289954）**送出 **C->S `6010`（21B：`i32 channel_id @0`
    ＋17B tail）**，並設 `mgr+5714 = (entry+68 != 0)`、`mgr+6594 = (entry+72 != 0)`。目標版另有三個 21B sender
    records；其 wrappers 有的清零 tail、有的複製 caller-provided bytes，因此本地 shape guard 僅檢查總長，
    不限制 tail 內容。
- **S->C `6009`**（`sub_61FB00`, `0x0061FB00`, L280924，游標 L281027–281310）：
  - **前 39 bytes 固定表頭（所有分支都先讀）**：
    | 偏移 | 型別       | 說明                                                                                                                                                                                                                         |
    | ---: | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
    |  `0` | `i32 res`  | `0` 成功；非 0 為錯誤碼                                                                                                                                                                                                      |
    |  `4` | `char[15]` | 角色名稱字串：Channel handler `sub_61FB00` 成功分支不讀（`-42` 複製到 `Channel+304`），但另一個 `6009` handler `sub_6AE570`（`0x006AE570`, L343228）會 `strcpy(mgr+4057, @4)` 作為目前角色名稱；**建議一律填入所選角色名稱** |
    | `19` | `char[16]` | **Slot B IP**（NUL 結尾 IPv4 字串）                                                                                                                                                                                          |
    | `35` | `u32 port` | **Slot B Port**                                                                                                                                                                                                              |
  - **`res == 0`（成功，總長 = 39B）**：僅呼叫 `sub_5A7D80(mgr, ip@19, port@35)` 寫入 Slot B，接著呼叫 `sub_5E9130` 送
    `6121`。**成功分支不讀任何角色屬性！**
  - **`res == -41` 或 `-42`（自訂錯誤，總長 = 240B）**：額外從 `@39` 讀取 **`char[201]`** 訊息彈窗（`-41` 另呼叫
    `sub_6331E0(layer51, 1)`）。
  - **其他錯誤碼（總長通常 = 39B；`-4`/`-5` 為 43B）**：
    `-1` `MATCH_034`（頻道滿）、`-2` `LEAGUE_002`、`-3` `CLUB_022`、`-4` `TOUR_ENTER_ERROR_01(%d)`（`+u32 @39`）、`-5`
    `TOUR_ENTER_ERROR_02(%d)`（`+u32 @39`）、`-6` `CHAR_010`、`-21..-38` 對應
    `LEAGUE_001/005/006/007/012..020`、`MATCH_018`、`CLUB_041`。

### 路徑 B：模式／頻道進場 → Slot C（`9184/9185`）

- **C->S `9184`（8B）**：`sub_600E80`（`0x00600E80`, L267244）發送 `{u32 arg @0, u32 channel_id @4}`，並把 `channel_id`
  存入
  `mgr+1412`。
- **S->C `9185`**（`sub_5FBF60` L264995 / `sub_617820` L277703）：
  - `@0 i32 res`：`1` → `sub_A8DE30(layer62)`；`10` → `MATCH_034`（頻道滿）；其他非 0 → `LEAGUE_004`（無頻道資料）。
  - **`res == 0`（總長 = 24B）**：`i32 0` + `char[16] slotC_ip @4` + `u32 slotC_port @20`。寫入 Slot C、設
    `mgr+5708 = 2`，呼叫 `sub_5E9130` 送 `6121`。

### 路徑 C：新連線送 `6385` → `1024` → 進 Lobby

- **C->S `6385`（0B）**：`sub_624070`（L282835）。
- **S->C `1024`**（預設 handler `sub_5F2F70`, `0x005F2F70`, L260409，由 `sub_5EB290` L256678 分派）：
  - **4 bytes `{i32 res}`**。
  - `res == -2`：彈 `T_MSG_NET_003`（重覆登入）；其他非 0：記錄 `Process_UserCertResult2 TCPClientDisconnected!`
    並斷線。
  - **`res == 0`**：依 `sub_5B8730(mgr) - 1`（即 `1004` 的 `u32 type @29`）選擇推入的大廳層：`1..2, 5..6` → **layer
    8**；`3..4, 15` → **layer 10**；其他（含 `type=0`）→ **layer 1**。同時移除 layer 14，並對 layer 14 呼叫
    `vslot[40](1, {u32 0}, 4)`。
  - （`CLogicLayer_Game_TCP::sub_A2A170` L744298 與 `VSLobby_TCP::sub_A71AC0` L776363 在球局／VSLobby 連線上各自處理
    `1024`。）

## 6. 進 Lobby 後的首批封包（`6016→6017`、`3407/3408`、`40001→40000`）

> **`6006/6016` 本地 parser policy**：目標版本 `tcp_layouts.json`
> 各記錄無條件 4B 零值 sender；本地 handler 僅接受精確 4B zero，其餘長度或非零值記 warning 後忽略。`6006`
> 不回覆；malformed `6016` 不觸發 `6017`，合法 `6016{0}` 維持正常 roster response。這是依靜態
> client sender 設定的本地檢查，不代表官服 contract 或 stock-client runtime evidence。

### `6016`（C->S 4B `{u32 0}`）→ `6017`（S->C，大廳／房間玩家列表）

Handler：Lobby `sub_6F4690`（`0x006F4690`, L372421，case `0x1781` L372566）→ `sub_B0BE80`（`0x00B0BE80`,
L847941，內部字串錨點 `CObserverSystem::Process_RoomUserList`）。
前 8 bytes 為 `{i32 op @0, i32 room_or_uid @4}`：

| `op` | 後續 payload | 作用 | 信心度 |
|---:|---|---|---|
| `0` | 無（**總長 8B**） | 將目前列表所有玩家標記 `dirty=1`（配合 `op=4` 增量同步） | 已驗證 |
| `1` | `char[15] name` + `u32×2` + `u16×2` + `u8×2` + `u32×8`（最後一個為 `item_cnt`）+ `item_cnt × u32 item_id` + `u32×4` + `char[17]` + `u32×6` + `u32×6`（固定部分 `15+8+4+2+32 = 61B`（含前 8B 至 `item_cnt` 共 69B）+ 尾端 `16+17+24+24 = 81B` = **150 + 4*item_cnt B**） | 新增／更新一名大廳玩家（含 3D 模型外觀、位置 `k[229..231]`、道具列表） | 結構已驗證 |
| `2` | Lobby（`B0BE80` L848229）：`char[15] name` + `6×i32`（總長 **47B**）<br>Room（`813C60` L497663）：`char[15] name` + `i32 iChief@23, i32 ready@27, u16@31, u16@33, i32 iClubLogo@35, i32 iSlotNum@39`（總長 **43B**） | 更新單一玩家狀態／位置（Room 用於換隊與 Ready 廣播） | 已驗證 |
| `3` | `char[15] name`（總長 **23B**） | 移除玩家並釋放其 `DGrpActor`（`k[180]`） | 已驗證 |
| `4` | 無（**總長 8B**） | 刪除所有 `dirty != 0` 的玩家，並 log `[ObserverSystem] RoomUser Count : %d` | 已驗證 |

> 最小安全回應：`6017 {i32 4, i32 0}`（8B），可清空殘留列表且不觸發任何模型載入（信心度：已驗證）。
>
> 若要在大廳 3D 場景顯示角色（`op=1`，`sub_B0BE80` L848015–848121，游標逐欄核算總長 **150 + 4\*item_cnt B**）：
>
> - `item_cnt` 位於 `@65`，`item_cnt × u32 item_id` 位於
>   `@69`；其後尾端固定 81B（`4×u32 @off+0`、`char[17] @off+16`、`6×u32 @off+33`、`k[12] @off+57`、`k[230] @off+65`、
> `k[231] @off+69`、`k[248] @off+73`、`k[249] @off+77`，其中
>   `off = 69 + 4*item_cnt`）。
> - **`@4` 欄位語義依層而異**：Lobby 為 `uid`（僅用於日誌／識別），**Room 為隊伍編號
>   `m[4]`（`0`=主隊／左，`1`=客隊／右）**，`sub_834A00`（`0x00834A00`, L510901）以此統計兩隊人數。
> - **`@53 char_type` 必須為 `1..5`**：`sub_57B400`（`0x0057B400`）以 `char_type - 1` 索引 5 項模型表，傳 `0` 或 `>5`
>   會在 `+4`
>   處解參照 NULL 直接崩潰。
> - **`@61 height`（cm）不可為 0**：`sub_813C60` L497458 以 `height / 100.0` 作為 3D 模型縮放（建議 `180`），`@57 face`
>   有效範例為 `2`。
> - **安全不變量**：`k[12] <= 0`（即 `@126 + 4*item_cnt` 填 `0` 或 `-1`，走 `sub_90CC30`
>   分支，不查隊伍槽位）；`k[248] <= 0`（即 `@142 + 4*item_cnt` 填 `0`，不呼叫 `sub_8F5E60` 額外道具查表）。
> - 客戶端以 `sub_5A8980(mgr, mgr+4057)`（`0x005A8980`, L220131，比對玩家物件 `+1` 的
>   `char[15] name`）尋找本地玩家，因此 `6017` 的
>   `name` 必須與 `6100` 所載入的角色名稱一致（CP950 位元組比對）。

### `3407`（C->S 4B `{u32 cnt}`）／`3408`（S->C）

`sub_72BBB0`（`0x0072BBB0`, L396750，Login 層）：

- S->C `3408`：`{u32 @0, u32 cnt @4, cnt × (char[51] text + char[33] md5_hex)}`（總長 `8 + 84*cnt` B）。
- C->S `3407` 有兩個已抽出的 sender：連線初始化 `sub_727FB0` 送 startup value `Login+452`（此處觀察值為 `0`）；收到
  `3408`
  後，`sub_72BBB0` 對每筆 `text`
  計算 MD5 hex 並與 `md5_hex` 比對，不一致則彈 `T_MSG_NET_005` 並中斷，一致才累加
  `Login+452`，再送出本地比對通過數。故不同 `3407` send site
  不應一概稱為最終 pass report。已認證連線進入 `on_3407` 時，server 只記錄收到的 client value，不具可信 checksum
  manifest、不獨立驗證檔案，也不回覆；`3408` checksum-list response 目前未實作。未認證 PID `3407` 不在
  `PRE_AUTH_PIDS`，會先被 auth gate 拒絕。靜態 RE 雖見 startup sender，尚未證明它在真實 flow 中相對於登入／account
  binding 的時序；M-15 capture 前不擴充 pre-auth allowlist。
- **`cnt == 0`**（8B：`{u32 任意, u32 0}`）：直接開啟 `ui_login` 並聚焦 `textinput_login_id`（L396874–396896）。
- **省略 `3408` 是否安全仍未證實**：client-side reader 只證明收到 `cnt==0` 的 `3408` 會直接開啟 `ui_login`，`cnt>0`
  時才逐項比對檔案並在成功後送出本地
  pass count；這些靜態分支不能證明完全不送 `3408` 時 stock client 也會顯示登入 UI／繼續認證。Server 目前沒有 `3408`
  response builder，且尚無
  Windows/Wine runtime capture；此處只記錄目前 server 不送 `3408`，不宣稱省略回覆安全或等價。待 M-15
  capture 比較省略回覆與 `cnt==0` manifest
  的實際流程前，不改 wire behavior（見 09 章）。

### `5001`（C->S 聊天）→ `5002`（S->C 聊天轉發，信心度：已驗證）

- **C->S `5001`**：一般 Lobby／Room 輸入常用 `sub_5E8D70`（`0x005E8D70`, L255233），由
  `Lobby::sub_702D30`（`0x00702D30`,
  L379161，發送於 L381069–381081）等聊天輸入處理呼叫；同 PID 另有不同 wrapper，不能把所有八個 sender
  當成單一格式／語義：
  - 常見 NUL-excluded text
    layout（`sub_5E8D70`、`sub_6A2F30`、`sub_6A3150`、`sub_7C1FB0`、`sub_7F7CE0`、`sub_A68A20`）：一般頻道
    `{i32 chat_type @0, u32 len @4, char[len+1] text}`，總長 `9 + len` B。`sub_5E8D70` 的 `a3 != nullptr` 以及
    `sub_6A3150` 的 `a4 != nullptr` 在已知直接呼叫點都只配 `chat_type==3` 密語；其布局為
    `{i32 3 @0, char[15] target @4, u32 len @19, char[len+1] text @23}`，總長 `24 + len` B。`sub_7F7CE0`
    在目前反編譯 source index 中沒有直接 caller；這只表示未找到詞法直接呼叫，不證明 runtime 不可達。
  - Tournament `sub_8A8E60`→`sub_8A8EC0` 是另一種 text layout：selector 0/1–2/3 分別改送 type
    `4/7/12`；`@4 Size=strlen(text)+1` **包含 NUL**，總長 `8 + Size` B。`parse_5001_with_layout` 將此型態標成
    `tournament`，`on_5001`
    目前明確丟棄而不將撞號的 type 4/12 誤送進 Room team／Lobby GroupBattle 聊天；此為保守降級，Tournament server
    semantics 仍未實作（M-12）。
  - Game virtual sender `sub_69C790`（L334648）固定送 8B
    `{i32 type=6|13 @0, i32 value @4}`，不是帶文字聊天；`parse_5001_with_layout` 標成
    `control`，handler 因空文字不做聊天轉發。這只確認 wire shape，不推斷 value 意義。
  - `chat_type` 觀察值仍須依 sender／UI context 區分：`0` Lobby 一般、`2` client 顯示 Club 的頻道、`3` whisper、Room
    `sub_825E40` 的
    `4` team、`9` 一般房間聊天、Lobby GroupBattle 的 `12` 招募；數字相同不代表 wrapper 與 server routing 相同。
- **S->C `5002`**：Lobby `sub_70C350`（`0x0070C350`, L383685，游標 L383764–383779）與 Room `sub_819DD0`（`0x00819DD0`,
  L499377，游標 L499492–499507）布局完全相同：
  `{i32 chat_type @0, u8 is_gm @4, [u32 extra @5 僅 chat_type==5], char[15] sender, u32 len, char[len+1] text}`。
  - `chat_type != 5` 時總長 `25 + len` B；`chat_type == 3` 會以 `(發話者>本機 mgr+4057:) 內容` 格式顯示密語。
  - 聊天文字會先經 `sub_585E40(buf, 1024)` 過濾，並以 `strcpy` 複製到
    `Destination[1000]`（L383743/383778），伺服器應限制單則訊息 CP950 位元組數
    `< 1000`。
- **斜線指令不是一般聊天**：在 Room 聊天 `sub_825E40`（`0x00825E40`）與 Lobby 聊天 `sub_702D30` 中，`/find <name>` 送
  **`6038`（17B `{u16 0, char[15] name@2}`）**（L506046 / L380886）、`/invite <name>` 送
  **`4003`**（19B `{i32 mode@0, char[15] target@4}`，`sub_825E40` L506129；此 slash sender mode 為 0/1/2）、
  `/kick <name>` 送
  **`5503`**（15B，L506192）、`/rt <name>` 送 **`40002`**（15B，L506226）。PID `4003` 另有 15B／其他 19B sender
  records；未證明為同一交易，見 M-06。此為靜態反編譯 sender 證據；
  本地 loopback regression 不等同 stock-client/runtime capture（M-15）。
  注意 **S->C `6039` 在 Room 層是「選擇球場」**（`sub_81BAC0`, L500326，4B `{i32 map_id}`，與 `6041`
  共用），在 Lobby 層才由
  `sub_7188B0` 處理（`1B {0}` 查無此人；**193B `{1,0,...}` 開 `CInterfaceLayer_UserInfo`
  資訊卡**，見 04 章 §3）；兩者不可混為一談。
- **大廳沒有走動封包（二輪 RE 結案）**：全掃 Lobby 所有 `sub_C6E600` 發送點（L368718–387523）無任何位置/移動 C->S
  PID；大廳 3D 人物為
  `CObserverSystem`（`sub_B0BE80`）場邊固定觀眾。Lobby 的 `6017 op=2` 為 **47B** 屬性更新（`@31/@35` 為
  `i32 club_logo/slot`、`@39/@43` 為
  `m[230]/m[231]`），**不同於 Room 的 43B**（見 08 章 F-16）。**F-37 生命週期同步**：Lobby 與 Room 共用同一
  `CObserverSystem`；玩家建房／入房時伺服器對大廳 peers 送
  `6017 op=3`（23B）移除其大廳頭像，離房／被踢回大廳時對 peers 送**完整
  `op=1`**（`slot=0/chief=0/ready=0`）重建，本人回大廳送 `8001` 時再做 `op=0→1×N→4` 全量同步（僅含大廳玩家）。

### `40001`（C->S 12B GM／除錯指令）→ `40000`（S->C，信心度：已驗證）

- C->S `40001`：`sub_AE7560`（`0x00AE7560`, L833083）至 `sub_AE80A0`（`0x00AE80A0`）共 11 個函式發送
  `{i32 op, i32 arg, i32 arg2}`（12B；`op = 1..11`）。
- S->C `40000`：Lobby `sub_6F4690` L372891 → **`sub_AE81E0`**（`0x00AE81E0`, L833366，`switch (*a4)`
  L833471）。這是**管理員／測試指令回執**，並非公告分頁內容：

| `op` | S->C `40000` 讀取格式 | `res != 0`（op=1 需 `res==1`）效果 | `.c` 行 |
|---:|---|---|---:|
| `1` | `{i32 1, i32 res, i32 level}`（12B；`res==-1` 印等級不合法） | `mgr+4236 = level`，更新 `text_lobby_userinfo_level` | L833473–833516 |
| `2` | `{i32 2, i32 res, i32 n}`（12B） | `mgr+4272 = n`（Trophy，更新 `text_lobby_userinfo_trophy`） | L833517–833545 |
| `3` | `{i32 3, i32 res, i32 n}`（12B） | `mgr+3924 = n`（ChampionCount） | L833546–833578 |
| `4` | `{i32 4, i32 res, i32 bp}`（12B） | `mgr+3912 = bp`（Point/BP，更新 `text_lobby_userinfo_bp`） | L833579–833607 |
| `5` | `{i32 5, i32 res, i32 sp}`（12B） | `mgr+3916 = sp`（Cash/SP，更新 `text_lobby_userinfo_sp`） | L833608–833636 |
| `6..9` | `{i32 op, i32 res}`（8B） | 在 `textscroll_chat` 印出全訓練／全技能／全花式／技能槽購買成功或失敗 | L833637–833696 |
| `10` | **無 `break`，直接落入 `case 11`** → 需 **16B** `{i32 10, i32 res, i32 r11, i32 oneman}` | 先印 `Tournament Setting Complete`，再讀 8B 處理 OneManTeam | L833697–833733 |
| `11` | `{i32 11, i32 res, i32 oneman}`（12B；`oneman==1/0` 印 `OneManTeam On/Off`） | 聊天欄提示 | L833710–833733 |

### 房間清單與房卡詳情（詳見 [07 — 房間生命週期](07-room.md)）

- **`8080→8081`／`8082→8083` 不是房間列表排序／篩選。**交叉 RE（`sub_712E00` 唯一直接 caller 為
  `sub_721EE0`；該 Lobby 卡片 hover/detail overlay 由 `sub_6F7F50` 呼叫）顯示：C->S `8080`、`8082` 均為 **4B
  `{i32 key}`**；`8082` 僅在 `this+644==0 && byte_11B6A99!=0` 時送出。S->C `8081`（`sub_7075E0`）寫
  `this+728`，`sub_721EE0` 將其格式化為 `T_TOUR_REMAIN_TIME`
  分／秒；`8083`（`sub_707630`）寫 `this+736..744`，同一 overlay 用於
  `T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`。這些結果欄位**確有
  UI 讀取**，但 key 與伺服器資料來源尚未定義；目前伺服器保留 `8081` 單值 echo、`8083`
  三個 i32（短 C2S 請求缺少的字以 0 補齊）的相容回覆，不把它們套用到房間清單。
- **實際房間清單**由 `8001→8002`（page/cursor）及新版 `3001→3002`（房間頁籤／wait-room filter）處理；大廳排序固定為
  `room_no`
  升冪。`button_wholeroom`／`button_waitroom`／`button_Filter_new` 的清單分支詳 `on_8001`／`on_3001`
  與 M-19/D-19。`8080/8082`
  的房卡詳情資料仍是相容 placeholder，需有可靠 server-side 賽事／活動資料後再補；不得依封包相鄰或變數舊名推成一般 room
  filter。
- **Lobby OnInit（`sub_6EE640`, `0x006EE640`, L370084）自動初始同步**：
  - L370558 送 **`6012 {i32 0}`（4B）** → 伺服器回完整 S->C **`6011 (@0==1)`（`87 + 4*n` B）**（M-03
    已完成，`protocol.build_6011`；`@0!=1` 為 4B 安全 no-op）。詳見下方專節；
  - L370564 送 **`6167`（0B）** → 期望 S->C **`6168`**（`sub_7209B0` L391697；`4B {i32 -1}` 表示無師徒）；
  - 若 `mgr+5708 != 0`（L370446–370461），改由 `sub_7146F0`（L387187）送 **`8029`（12/16B）**。D-06 已確認一般 Lobby
    OnInit 於
    **L370261 先將 `mgr+5708` 歸 `0`**（覆蓋 `9185`/`1032` 的 `=2`），僅 **ClubLobby OnInit（`sub_641790` L296760）設為
    `1`**；`fs_server.py` 的 `on_8029` 直接重用 `on_8001` 回傳相同的 `8002` 串流（客戶端無 `8030/8031` handler）。
- **C->S `8001`**（`sub_714170`, `0x00714170`, L387022，Lobby OnInit 自動發送）→ **S->C `8002`**（`sub_719430`,
  `0x00719430`, L388883）：房間清單串流（subcmd `0` 為 **20B** 重置、`1/2` 每筆 **101B**、`3` 為 **8B** 刪除、`4` 為
  **4B**
  刷新；信心度：已驗證）。
- **開房／進房**：**`8005` → `8006`（13B）** → Room OnInit 主動送 **`6018` / `8023`** → 伺服器回 **`8024`（105B）+
  `6041`（4B 球場）+ `6033`（24B 模式）+ `6017` 名單**。
- 換隊 **`6020→6021`**、準備 **`15301`（0B，經 `6017 op=2` 廣播）**、離房 **`8007`/`4001` →
  `8008`/`4002`（4B）**、開始遊戲 **`6022` → `6025{0}`（切入 `CLogicLayer_GamePlayGround`）** 的完整欄位與時序陷阱見
  **[07-room.md](07-room.md)**。

### `6011 (@0==1)` 本人角色外觀／BP／SP 同步（M-03，`87 + 4*n` B）

`6011` 由 **9 個介面層**註冊（`inventory.json` 的 `tcp_s2c['6011']`）。每層皆以 `@0 == 1` 進入各自的
`Process_CharFeature`，並讀取完全相同的 **`87 + 4*n` bytes**；沒有任何一層在 `@(87 + 4*n)` 之後繼續讀取。相關 handler
為 Lobby `sub_70D5E0`（L384529–384621）、Item `sub_AF68F0`（L839138–839181）、ItemShop `sub_6D57C0`
（L359460–359505）、MyItemShop `sub_749D20`（L410468–410533）、MySkillShop `sub_75D610`、SkillShop
`sub_859070`（L527227–527266）、ClubLobby `sub_64C070`（L301048–301101）、RandomCardShop `sub_454110`，以及
SpecialClothes `sub_4675E0`。以下 `mgr` 指 `CharManager + 4056`（`SkillShop`／`ClubLobby` 中
`v16 = mgr + 4056`、`v15 = mgr + 1416`）：

| Wire offset | 型別 | 寫入位置 | 語義與安全約束 |
|---:|---|---|---|
| `@0` | i32 | 分派旗標 | 必為 `1`；`!= 1` 直接 return |
| `@4..@16` | 4×i32 | 區域變數 | 9 個 handler 皆為死變數，送 `0` |
| `@20` | char[15] | `mgr+4057` | 角色名（CP950，須與 `6100`/`6017` 一致） |
| `@35` | i32 | `mgr+4236` (`+180`) | 等級（伺服器 clamp `1..99`） |
| `@39` | i32 | `mgr+4436` (`+380`) | 送 `0` |
| `@43` | i32 | `mgr+4248` (`+192`) | **必為 `0`**；非 0 鎖定多數大廳／商城按鈕 |
| `@47` | i32 | `mgr+4252` (`+196`) | 送 `0` |
| `@51` | i32 | `CharManager+3912` | **BP（點數）**：與 GM `40000 op=4`（L833594）寫同一欄 → `text_lobby_userinfo_bp`；商城檢查 `< 1000` |
| `@55` | i32 | `CharManager+3916` | **SP（現金／Cash）**：與 GM `40000 op=5`（L833621）寫同一欄 → `text_lobby_userinfo_sp`；商城檢查 `< 1` |
| `@59` | i32 | `mgr+4256` (`+200`) | **必為 `0`**（模式鎖定旗標）；非 0 鎖定大量 UI 按鈕 |
| `@63` | i32 | `mgr+4072` (`+16`) | **`char_type ∈ 1..5`**：`1..3` 男（`sap\c_common_3.sap`），`4..5` 女（`sap\c_female_1.sap`，`script.pak/char_type_anim.bml`）；`0` 或 `>5` 使 `sub_57B400` 解參考 NULL |
| `@67` | i32 | `mgr+4076` (`+20`) | **`face`**：`sub_90CC30`（L609000）載入 `customize\item\c<face>.xml` → **`c<face>.bml`**；動作查表 `sub_B13DF0`/`sub_B14160` 為 map find，miss 安全 fallback |
| `@71` | i16 | 區域變數 | 死變數，送 `0` |
| `@73` | i16 | `mgr+4268` (`+212`) | **必為 `0`**（一般模式）；`== 0` 才啟用 `button_item`/`button_skill`/`button_club`/`button_mailbox`（L384580–384592），`== 1` 為教學鎖 |
| `@75` | i32 | `n` | 已穿裝備件數 |
| `@79` | n×i32 | `ItemShop` map | 每筆經 `sub_557630`（L177863）查 176B struct；**未知 ID 且非 `sub_8F6090` 28 個特效 ID → 印 `Item load failed : %d` 並早退（不組裝角色）**。伺服器以 `filter_known_items()`（`item_text.pak/itemshop.txt`＋豁免表）預先過濾 |
| `@79+4n` | i32 | `mgr+4240` (`+184`) | 送 `0` |
| `@83+4n` | i32 | `mgr+4244` (`+188`) | 稱號圖示 ID（`sub_5FDE70`）；`0` 走 default 隱藏 |

**初始外觀資源完整性（D-02／M-03 關鍵修正）**：

- 直接對倉庫全部 **811 個 PGFN v2 `.pak`（46,369 entries）**逐一核對 `<mesh>`／`<texture>`（`.bml` payload 為
  **`XOR 0xFF` XML**，`itemshop.txt` 為明文 CP950 TSV）：
  - 舊預設 **`face=2`（`c2.bml`）與 `face=1..8` 全部缺模**（如 `m_face_t02.smd` 等韓服 2005 舊基礎模組已不在本 TW
    2013 封包集）。**唯一支援全部
    `char_type 1..5` 且 0-missing 的基礎臉是 `face = 0`（`item.pak/c0.bml` →
    `res_char_fix\c0_{MT,MN,MF,FT,FN}.smd/.png`）**，故 `CharSummary.face` 與 `build_6017_add_user` 預設均改為 `0`。
  - 舊版基本服裝 `100401/310001/400001/510101` 同樣缺模。`CharSummary(items=None)`
    改用資源 100% 齊全的 4 槽初始裝（髮 ch1／上衣 ch4／褲
    ch8／鞋 ch16）：
    - 男（`type 1..3`）：`(2111221 簡型風髮, 2313381 動感運動上衣, 2411061 襯衫牛仔褲, 2510731 運動鞋)`
    - 女（`type 4..5`）：`(2112881 街頭風髮型, 2313461 二緞式上裝, 426001 迷你裙加長襪, 2510731 運動鞋)`
  - 同一組 `items` 同時供 `6100`、`6017 op=1` 與 `6011` 使用，第 12 個 smoke test 會實際掃描 `.pak` 驗證這些 `.bml`
    對應體型的每個
    mesh/texture 皆存在。

## 7. 補充 `01` 章的兩階段分派與收件上限（`sub_5E77E0` L254610–254680）

- 主迴圈 `sub_5E77E0` 對每個非 `20000` 封包**先呼叫 `sub_5ECE70`（所有層共用的前處理，含 `6122→sub_5E9510`），再呼叫
  `layer->vslot[43]`**（L254640–254645）。因此在 Room 收到 `6122 {u32 1}` 時，會**同時**送出
  `6081`（`sub_5E9510`）並執行 Room
  的清理（`sub_80EF80`）。
- `sub_5EB290`（`0x005EB290`, L256678）則是基底 `CInterfaceLayer` 的預設 `vslot[43]`，負責 `1024`、`6082`、`9185`
  等；`Lobby::sub_6F4690`（L372443）等子類別在自己的 switch 前會主動呼叫它。
- 收包目的緩衝 `v18[8196]`（L254610）僅 **8192 bytes**：伺服器端應硬性限制單一 S->C payload ≤ 8192B。
- `this+156`（120 秒斷線計時器）平時為 0：僅在 C->S `20000` 發送失敗時啟動，或收到 **S->C `20000`** 時重置；S->C `20001`
  僅在 Login 層有
  handler（`sub_72C230` 檢查 `error.log`），其他層會忽略。

## 8. M-14 帳號、角色與數值持久化（`server/storage.py`，已實作）

### 8.1 SQLite Schema v3 與寫入時機

- CLI 預設 `--db-path server/data/fs_server.db`（WAL journal、`foreign_keys=ON`、`busy_timeout=10000`；`--no-db` 或
  `db_path=""` 回到純記憶體模式，`:memory:` 供測試使用）；`server/data/`、`*.db*` 已加入 `.gitignore`。
- 目前 schema v3 使用三張表：
  - `meta`：`schema_version=3`、`next_uid`（自 1001 起）、`next_char_id`（自 1 起，全服唯一且交易式遞增，**修復 H-03
    每帳號
    `char_id=1`
    重複問題**）、`next_item_uid`（自 100000 起）。v1→v2 保留原角色欄位遷移；v2→v3 回填
    `accounts.name_key`／`characters.name_key = name.casefold()`，唯一索引與 SQLite trigger 共用 Unicode
    casefold 身分政策。遷移若發現舊帳號／角色大小寫碰撞即 rollback 並 fail closed，不自動合併或交叉掛載資料。
  - `accounts`：`name`（保留顯示拼法、`COLLATE NOCASE` 主鍵）、`name_key`（Python Unicode
    `casefold()`、唯一索引）、`uid`（UNIQUE）、`ticket`、`pw_salt`(16B)、`pw_hash`(32B)、`pw_iters`、
    `selected_char`、帳號層 `points`(BP)/`cash`(SP)、`trophies`、`champion_count`、`is_gm`、
    `banned`、`ban_reason`、`created_at`、`last_login`、`extra_json`。
  - `characters`：`char_id`（全域 PK）、`account`（FK
    `ON DELETE CASCADE`）、`slot`(0..2；`UNIQUE(account,slot)`)、`name`（保留顯示拼法、全域 `COLLATE NOCASE`
    UNIQUE）、`name_key`（Python Unicode
    `casefold()`、唯一索引）、`level`、`char_type`、`face`、`skin`、`height`、
    `position`、`items_json`（已穿裝備 ItemCode 陣列）、逐角色
    `bp/sp/exp`、`wins/losses`、`season_wins/season_losses/season/season_points`、
    `play_time_sec`、`extra_slots`、`owned_items_json`（持有道具及
    `item_uid`）、`learned_skills_json`、`equipped_skills_json`、`stat_totals_json`（14 項）、`stats22_json`（22 項）與
    `extra_json`。載入時會驗證名稱 key／owner 關係，以 catalog 過濾未知裝備 ID、驗證 `char_type`
    1..5，避免手改 DB 令客戶端崩潰或 Unicode 碰撞交叉掛角。
- 舊 schema v1 先重建至 v2 欄位組；v2→v3 回填 Unicode casefold `name_key`，遷移前用 Python `casefold()`
  檢查帳號／角色碰撞，歧義資料會 rollback
  並 fail closed；不以 SQLite ASCII-only `NOCASE`／`LOWER()` 冒充完整 Unicode 身分政策。`session_token`
  每次全新登入重新隨機產生，**永不落盤**。
- **原子交易（F-28）**：多語句 `save_account()`（帳號、角色刪除／upsert、meta counters）、新帳號
  `create_only`、UID／角色 ID reserve、v1/v2 migration 與 `load_all()` 的 item-UID/key normalization 都在
  `BEGIN IMMEDIATE` 交易中完成；任一步驟失敗即 rollback 全筆，保留舊帳號／角色及
  meta 狀態。Reservation 以資料庫現有最大 ID 作下限，避免舊 counter 或並行 writer 發出重複 ID。
- **即時寫入**：創帳號、M-16 真實創角 `8036 sub=2`／`6201→8037{2,rc}`（檢查線上＋離線全服角色撞名）；GM `40001`
  改等級/BP/SP/獎盃/冠軍、`/passwd`、`/setgm`、`/ban`、`/unban`、帳號最後一條連線斷線、`server.stop()`。
- **防抖寫入**：選角變更等標記 dirty，由 `--save-interval`（預設 5s）週期批次寫入。async 即時存檔與 dirty
  snapshot 以同一 write lock
  排序，避免較舊週期快照後寫覆蓋新狀態；sync／async 寫入失敗會恢復 dirty 標記供重試（含 `save_now()`／普通 immediate
  save）；多帳號批次中途失敗會整批恢復
  dirty，ACL／密碼存檔失敗保留 `touch_auth=True`。`stop()` 會等待不可取消的 SQLite
  worker 結束後再關 DB，避免關機期間 worker 使用已關閉連線。
- **並發管理安全**：例行遊戲存檔（`touch_auth=False`）**不覆寫**既有列的 `pw_*`/`is_gm`/`banned`，避免外部
  `server.storage` CLI
  在伺服器運行中改密碼／停權／授權後被舊記憶體狀態蓋回；每次 `1003` 登入與 GM 權限檢查會以 PK 查詢 `load_acl`
  同步最新 ACL，外部 CLI 修改**免重啟即生效**。
- **P1-A 安全強化（F-17 / F-25 / F-29 / F-22 / H-10）**：
  - **票證輪替與後門封死**：每次 `_do_login` 成功皆重新隨機產生 `ticket37`（落盤）＋`session_token`（不落盤），並呼叫
    `clear_redirects_for_account`
    作廢該帳號所有未消費的舊 redirect；`1003` 僅在攜帶 ticket/token 時才走 Slot B/C
    interlock，純密碼登入不會搶走 pending redirect；`1023` 於
    redirect 過期後僅認當次 `session_token`，`1031` Slot C 無 redirect 時須附當前 `ticket37`；`6134/6099/6010/9184/6385`
    的
    `guest_*`
    自動建帳後門全數移除，未認證連線送非白名單 PID（白名單：`1003/1023/1031/15001/6385/20000/20002/32118`）直接斷線；
    `6385` 無 redirect
    回 `1024(-1)`。
  - **全入口即時停權檢查**：`1003/1023/1031/6010/9184/6385/_enter_lobby` 皆先 `refresh_acl` 再查 `banned`（`1003/1023`
    回
    `1004(-50)`＋128B 原因；`6385/1031/_enter_lobby` 回 `1024(-3)`；`6010` 回 `6009(-2)`；`9184` 回
    `9185(-1)`）；僅憑帳號名匹配
    redirect 的 fallback 僅限 loopback 或 `--allow-insecure-reauth`。非 loopback 0B `6385` 預設對任何 pending
    redirect 回
    `1024(-1)` 且不消耗；`--allow-insecure-reauth`
    明確 opt-in 後僅當 pending 只涉及單一帳號才放行，多帳號歧義即使 opt-in 也
    fail-closed；loopback 保留原版相容行為（D-18②）。單一 pending 的 0B 身份仍無法驗證；`--game-port`
    只分開 listener，共用 per-IP redirect queue，不補身份。可設定 `m_Hsserverinterlock=1`
    讓支援路徑改送帶 ticket/token 的 Slot B `1003`／Slot C `1031`，但預設 client 仍走
    `6385`，真實客戶端相容性待 M-15。
  - **命名校驗（F-29）**：新帳號 1..40 CP950 bytes，禁止 `guest*` 前綴與 `System`/`Unknown`；M-16 真實創角於
    `8036 sub=2`／`6201`
    路徑驗證名稱，並以 `8037{2,rc}` 回覆錯誤碼；已綁定連線的非標準 `1031`
    建角相容分支已移除，防止出現未經 client 協定證實的第二條建角入口。既有帳號登入不重驗名稱以免鎖死舊列。
  - **資源邊界（F-22 / H-28）**：明交握 `10`/`12` 嚴格要求 `len==0` 且整段共用單一 `handshake_timeout`
    deadline；加密後單包上限
    `--max-c2s-payload`（預設 `16384`B），body 讀取上限 `min(idle_timeout, 10s)`；`STAGE_ALLOW`
    按連線階段過濾層專屬封包；`15001` 固定
    197B，帳號 `@86`、密碼 `@127`，由 parser 後交 fresh-auth policy：`register/strict`
    沿用一般密碼綁定／驗證政策；`open` 忽略密碼，fresh `1003` 與 `15001` 的非 loopback 登入預設拒絕，需另開
    `--allow-remote-open-login`。有效 ticket/token re-auth 不走 fresh gate；`--allow-insecure-reauth` 不會打開 fresh
    open login。靜態 call graph 為 Login virtual method `sub_72A910`（L396254）→`sub_727FB0`→`sub_728EC0`，另有
    `sub_728BA0`→`sub_728EC0`；這是 source-level caller evidence，不證明 virtual/runtime dispatch、stock-client
    reachability 或互通，runtime 仍待 M-15。
  - **聊天限流與編碼一致（F-21 / F-35 / H-10）**：`--chat-min-interval`（預設 `0.35` 秒，`0` 關閉）限制每連線 `5001`
    發言頻率（GM 指令不受限）；大廳
    `chat_type=12` 正規化為 `0` 廣播；斜線指令以 `parts[0]` 精確比對（`/banana` 不誤觸發），`/ban`
    對自己亦會斷線；正式碼統一使用
    `protocol.ENCODING`，`build_5002`/`cstr` 以 `truncate_cp950_bytes` 避免截斷出懸置 Big5 首碼，`verify_password`
    對 >32B
    密碼嚴格回 `False`（不再 `[:32]` 截斷）。

### 8.2 密碼雜湊與三種認證模式

- **PBKDF2-HMAC-SHA256**（16B `secrets.token_bytes` salt、32B digest、`hmac.compare_digest` 常數時間比對；新 hash 預設
  `--pbkdf2-iters 120000`、最低 1,000、最高 1,000,000；超上限拒絕，verify 對既存 iteration／salt／digest 格式
  fail-closed；舊 DB 若
  `pw_iters`
  超出 1,000..1,000,000 或 salt/hash 非 16B/32B，須由管理者重設密碼，不會自動降級）。密碼只接受可嚴格以 CP950 編碼且不含
  NUL 的字串，最多 32
  bytes；管理 CLI 不再把不可編碼 Unicode 靜默替換。最大迭代數是本機 CPU／資源政策，非 client
  wire 限制；部署者可依硬體另行選擇較低值。KDF 經 `asyncio.to_thread`
  卸載至工作執行緒，避免多人同時登入阻塞事件迴圈；這不取代網路層登入速率限制或連線數限制。
- `--auth-mode register`（預設）：首次 fresh `1003`（密碼 `@85 char[33]`）或 `15001`（密碼
  `@127 char[33]`）可用非空密碼（CP950 1..32B）綁定；兩者都走 `authenticate_login`，後續密碼錯誤或空密碼回
  `1004(-3)`（`T_MSG_NET_008`）。`15001` remote register 是密碼認證，不是
  0B／passwordless fallback。
- `--auth-mode strict`：`1003`／`15001` 都拒絕未預建帳號，且只接受已有密碼 hash 的帳號；既有 passwordless row 亦回
  `-3`，不讓首次連線者自行認領，須由管理者先用
  `server.storage passwd <acct> --create` 建立／設定。**H-13 補強**：CLI `--create`
  現套用與登入相同的帳號名規則（`validate_account_name`，拒絕 `guest*`/`System` 保留前綴與非法字元，失敗回 exit code
  2），且預建角色名若與既有角色撞名，會經
  `unique_char_name` 自動改為 `<名稱>2..99`（15B 上限內）而非回傳錯誤。
- `--auth-mode open`：不檢查密碼（僅供隔離的本機開發測試）；非 loopback fresh `1003`／`15001` 預設由
  `--allow-remote-open-login` gate
  拒絕，需明確 opt-in 才放行。此選項與 `--allow-insecure-reauth`（0B `6385`／tokenless
  `1023`）分離；帶有效 ticket/token 的 re-auth 仍走
  credential 驗證路徑。

### 8.3 管理工具與線上指令

- 離線／外部 CLI：
  `python3 -m server.storage --db <PATH> {audit-passwords | list | passwd <acct> [--create]
  | passwd <acct> [--password-stdin] | ban <acct> [--reason-stdin]
  | unban <acct> | gm <acct> [--revoke]}`。
  `audit-passwords`
  以既存資料庫的 SQLite read-only URI＋`query_only` 執行，不建立缺失的主 DB、不遷移、不改主 DB/WAL/account
  rows；若讀取含 WAL、但 `-shm` index
  缺失的 DB，SQLite 可能建立輔助 `-shm` sidecar；只輸出帳號總數、未綁密碼數、`pw_iters`
  聚合分布及 salt/hash 欄位型別／長度統計，不輸出帳號名、salt 或 digest
  bytes；此為格式／work-factor 預檢，不驗證 digest 內容、密碼正確性或既有密碼的 CP950 來源；有不相容 hash 時 exit code
  1，無法讀取資料庫／schema 時 exit code 2。建議升級 KDF policy 前先對部署 DB 執行此檢查。密碼預設使用 `getpass`
  隱藏輸入並二次確認；不再接受 `--password` argv 參數。自訂停權理由也不再接受
  `--reason` argv，省略時使用共用預設訊息。自動化分別可用 `--password-stdin`／`--reason-stdin` 從非 TTY
  stdin 讀取一行，請由 secret manager／安全
  pipe 提供，勿把敏感字面值寫進 shell command。
- 遊戲內聊天指令：
  - `/passwd <新密碼>`：任何已登入玩家改自己的密碼；**在 whisper/房間/大廳廣播與明文日誌之前攔截**，密碼不會外洩。
  - GM 專用：`/setgm <帳號> <0|1>`、`/ban <帳號> [原因]`（線上目標收到系統訊息後立即斷線，**含自己**，P1-A
    F-21）、`/unban <帳號>`；客戶端
    `dword_11B68EC!=0` 時另可送 `5507`（`/kickall`，0B，P1-A F-27）→ GM 踢出同頻道所有非 GM 連線並回
    `5508{i32 1}`，非 GM 回
    `5508{0}`＋系統提示。
- **H-01 已參數化**：`--client-version <16B ASCII 或 0x+32hex>` 統一覆寫 `1003`/`1023`（`@188`）、`1031`（`@155`）與
  `15001`（`@0`）的版本檢查。
