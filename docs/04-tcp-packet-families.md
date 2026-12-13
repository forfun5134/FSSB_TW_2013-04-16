# 04 — TCP 封包家族、分派架構與無讀取封包分類

> 本章說明 TCP 封包在客戶端的分派架構、各 ID 區段的功能歸屬，以及 **layer/global 範圍內 72 個不直接讀取 payload 的 S->C
> ID** 如何正確處理。
> 完整逐封包清單請見：[附錄 A（C->S 414 個常數 ID）](appendix-tcp-c2s.md)、[附錄 B（layer/global S->C 501 個 ID，
> 另有獨立 base routine
> 區段）](appendix-tcp-s2c.md)。

## 1. 分派架構與綁定統計

- `tools/re/inventory.json`（由 `switchwalk.py` + `build_inventory.py` 自動靜態走訪 116 個 TCP switch
  dispatcher 產生）：
  - **0** 個未解析 switch 區間；layer/global 範圍有 **501** 個 S->C PID；**1,242** 個 `(owner layer, PID)`
    handler 綁定；**0**
    個空 handler。
  - C->S：`sub_C6E600` 主通道 **950** 筆發送紀錄（946 筆 numeric-key＋4 筆 `var:`；684 個發送函式），`sub_C6E8E0`
    觀戰通道另有 **4** 筆
    numeric-key 發送紀錄（4 個函式）；合計 **954** 筆（**950 筆 numeric-key 紀錄＋4 筆 `var:` 紀錄**），涵蓋
    **414 個不同數字常數 PID key**。`32118` 是 `sub_C6E650` 發送失敗回報，不在該 C2S layout 表或 954 筆內。loop-aware
    `analyze_tcp.py`
    已把可證明的迴圈寫入納入長度，**825 / 954** 筆有靜態長度；inventory 原先有整數長度的 **805**
    筆經逐發送點一對一比對後 **805/805 相符**，另有 **20** 筆由
    loop-aware 分析新增化約，0 矛盾／越界。先前 **813** 是粗鍵 `(function, PID, len_raw)` Cartesian
    join 的重複計數（多 8 次），已撤銷。另有 PID `6330/6343/6345` 共 **54** 筆 symbolic cursor
    records（各 18 筆、共用 18 個 sender functions），已逐一對照 sender source template：`6330` `v13==1` 為
    **16/17B**，`6343` `v13==2` 與 `6345` `v13==4` 均為 **15/16B**（`v5==1` 時尾加
    1B）。`tcp_layouts.json` 仍保留動態 expression，這些不是單一固定長度或已確認的 server
    contract。全體 954 筆中有 129 筆 symbolic/non-static
    長度：54 筆 `6330/6343/6345` conditional records 與其餘 **75** 筆 non-conditional records 均已逐 sender source
    核對分支、cursor formula 及 caller 索引（33 個數字 PID key＋2 個變數 PID key）；報告保留每筆 symbolic
    expression，source review
    不代表單一固定長度、runtime reachability 或 server contract。
  - **PID 相鄰僅是機械線索，不等於 request/reply 配對**：在 501 個 layer/global S->C PID 表中，414 個數字 C->S
    PID 有 323 個可找到 `S2C = C2S + 1` 的鄰居、238 個可找到 `S2C = C2S - 1` 的鄰居（兩集合可重疊）；納入獨立 base
    routine 的數字聯集後分別為 330／245，但 base
    是否由某層呼叫仍須逐案確認。已確認的鄰接例子同時有 `6008→6007`（-1）及
    `6134→6135`、`8005→8006`、`8082→8083`（+1）；其他回覆也可能非相鄰，如
    `15401→15402`、`6010→6009`、`40001→40000`。另有 client 靜態 sender／reader 證據分別涉及 C->S `10021` 與 S->C
    `10022`；PID
    相鄰與客戶端兩端路徑都不證明 server request/reply contract。部分狀態則由廣播完成，如 `15301` Ready 改由 `6017 op=2`
    廣播。

### 分派鏈（信心度：已驗證）

```text
sub_5E77E0 (0x005E77E0, L254591)  [CInterfaceLayer 主迴圈；收件緩衝上限 8192B]
  └─ sub_C6E5E0 / sub_C6E6D0 / sub_C6E6A0  [取出已解碼封包；pid==20000 僅更新計時器]
       ├─ Stage 1（所有層皆先執行）: sub_5ECE70 (0x005ECE70, L257488)
       │   （共通用前處理：6122→sub_5E9510 送 6081、10023/10024 全服廣播、6077→sub_5F5110 更新當前 CharManager SP/BP；故 Room 雖無 layer-local 6077 binding，仍會在此步處理）
       └─ Stage 2: 目前 layer->vslot[43] (+0xAC)  [各 Layer 的 TCP switch dispatcher]
            ├─ 基底預設實作: CInterfaceLayer::sub_5EB290 (0x005EB290, L256678)
            │   （處理 1024、6082、9185 等跨層通用封包；Lobby(6F4690) 等子類別亦主動呼叫）
            ├─ UI 層: Login(72AE20) / Channel(617160) / Lobby(6F4690) / Room / ClubLobby / Tournament / VSLobby …
            └─ Logic 層: CLogicLayer_Game_TCP (sub_A29170 等) / CLogicLayer_VSLobby_TCP
                 └─ 許多 UI handler 僅呼叫 window->vslot[40] (+0xA0)(subcmd, buf, len)
```

> **H-29 工具範圍校正（見 [08 章 H-29](08-audit-gaps-and-hardcoding.md)）**：`inventory.json` 的 **1,242 筆 layer/global
> 綁定、501 個 S2C PID** 仍只描述 116 個 layer/global dispatcher；`sub_5EB290` 現另以獨立 `tcp_s2c_base`
> 記錄，附錄 B 也有獨立 base
> 區段，不把 base route 複製成每個 layer 的 handler。該 routine 有 **69 個 PID／70 個 actions**（66 個十六進位 `case`
> 標籤，加上十進位比較
> `5002`、`6171`、`8214`）；舊 `switchwalk.py` 曾因連續空 `case`
> fallthrough 僅列 42 個，現已修正並與來源集合對帳。Base 與 layer/global 範圍重疊
> **47**、base-only
> **22**（`6057, 6171, 6194, 6195, 6196, 6422, 6423, 6828, 6894, 8214,
> 8365, 8373, 8377, 8378, 8381, 8387, 8403, 8413, 8419, 8430, 8760, 40003`），
> 聯集
> **523 個不同 PID**；不代表每個 layer 都會執行 base dispatcher。Base 有
> **31** 個 PID 轉交 `sub_5EB9C0`，其餘 **38** 個走具名函式／vtable；`vtable[n]`
> 會依執行期物件而異，inventory 的 base-slot 實作僅作 fallback
> 註記，不是衍生 layer 的已確認 handler；`sub_5EB9C0` 的 handoff 有條件：`sub_5F7F20` 讀取 runtime 物件
> `v8+148`（非零）時呼叫其
> slot[43]（`+172`）；PID `8370` 在 gate 為 0 時也會經特殊 setup 後呼叫該 slot；其餘 gate=0 路徑轉到
> `sub_8A9360`；該 fallback 還需
> `sub_603770()+4` 的 gate 非零才進入 11 個 PID cases，`8372` 會再轉 vtable slot 57（`+228`），目標仍動態。runtime
> class／slot target／最終 reader 仍未解析。另掃描 **112 個 primary RTTI slot[43] entries**（111 個 `CInterfaceLayer_*`
> prefix class，另依
> PyClassInformer base 關係納入 `CInterfacePopupSelect`）：xref 確認其中 **25 個 slot[43] target functions**
> 在第一個分支前直接呼叫
> `sub_5EB290`，另 **87 個未由 direct xref 證實**（不代表沒有間接呼叫／runtime 派送路徑）；沿 `xrefs.json` direct-call
> edges 做 transitive closure 仍只到達 **25/112** 個 slot[43] entry，transitive-only 為 **0**（vtable／function-pointer
> edges 不在此圖內）。25 個已確認
> caller 的函式 VA／本地 PID case 數見附錄 B；完整 class／VA／本文分類與 runtime vtable routes 見 `tcp_layouts.json` 的
> `s2c_base_slot43_scope`。逐一檢查 112 個 entry 對應 **107 個 unique target**（107 個本文皆可見）；其中 4 個 target
> addresses 被多個
> RTTI vtable 共用（5 個額外 class entries，非獨立 target functions）。分類為 25 個 direct base call、71 個本文僅
> `;`（66 個 unique target）、12 個有本地 PID cases 但無 direct base call、4 個只回傳第一參數。另有 **11 個 target
> functions、20 個 PID-specific runtime vtable routes**（slots 44、45、48、49、56、57）：20 筆反編譯 call
> expression 均從 handler `this` 取 vptr 並把 `this` 傳作
> receiver；逐 owner 對照 primary RTTI vtable 得到 **20 個 unique
> class-specific 靜態候選**，其本文均有反編譯且 signature owner 與
> route owner 相符。另 `CGameFactoryImp::sub_59B7B0` vtable slot[7] 的 switch cases 對應 11 個 route owner constructor
> selectors；20/20 個 `(slot[43] dispatcher, inner slot target)` pairs 在目前解析到的 offset=0 primary RTTI tables
> 中各只匹配一張 owner
> table（各 selector 見附錄 B）。這只是靜態 constructor/RTTI 對照，未連結 selector 的呼叫值或 factory 建立物件與 runtime
> receiver。此對照不證明執行時 receiver 的動態型別就是該 owner、沒有 subclass override，亦不解析候選函式內後續 indirect
> calls；direct-call closure
> 不跨越這些 vtable/function-pointer edges。判斷特定 layer 支援 PID，仍須確認其實際入口／覆寫，再考慮 `sub_5ECE70`
> 共通前處理（如
> `6122`→`sub_5E9510` 代送 `6081`）及 layer 自身 dispatcher。C->S 方面，loop-aware
> analyzer 現把可證明的迴圈寫入納入長度：**825 / 954** 筆
> loop-aware 靜態長度；inventory 已知長度 **805/805** 逐發送點相符、另解出 **20** 筆，0 矛盾／越界；舊 **813**
> 是重複 sender sites 的粗鍵
> Cartesian 過計數，已撤銷；例如 `7072` 已由 `sub_A2A940` 的 **14×4B + 6×4B = 80B**
> 證實。無法化約的動態／條件寫入仍保留動態，不能將其視為已完整驗證的固定長度。

## 2. 各 PID 區段歸屬總表

下表的「主要處理層」由 `inventory.json` 的 1,242 筆真實綁定統計而來（信心度：已驗證歸屬層；業務名稱對照 `T_MSG_*`
字串者標為「部分」）：

| PID 區段 | 綁定數最多的層（實際類別名） | 功能推定 / 已驗證功能 | 代表 PID（VA 證據） | 信心度 |
|---|---|---|---|---|
| `1003..1032` | `Channel` / `Game_TCP` / `VSLobby_TCP` | 登入、二階段認證、登出 | `1003/1023/1031` C->S；`1004` (`72AF20` L396415)、`1024` (`A2A170` L744298, `A71AC0` L776363) | 已驗證 |
| `1302` | `Global` | 全域通知（空實作） | `sub_5F5080` (`0x005F5080`, L261442) | 已驗證 |
| `1500..1504` | `Channel` / `Global` | 頻道清單／頻道資訊 | `1501` 見 `Channel` handler；`1504` C->S | 部分 |
| `3001..3515` | `Global` / `Lobby` / `PopupInviteTournament` / `Room` | 邀請、好友邀請、快速配對、賽事邀請 | `Global::5ECE70` 含 `6770/6776/8296` 等；`3407` 有 startup `sub_727FB0` 的 `Login+452` sender 與收到 `3408` 後 `sub_72BBB0` 的本地 MD5 pass-count sender；server 僅記錄已認證的 `3407`，不獨立驗證。`3408` 是 client-side manifest reader，server response builder 未實作；startup/account-binding 次序及省略 `3408` 對 stock client 的影響仍待 M-15 capture（見 06／09 章） | 部分 |
| `4001..4132` | `Room` / `VSLobby` / `Game_TCP` | 房間配對與球局準備控制 | `4100..4132` 全綁定於 `Game_TCP` | 部分 |
| `5001..5562` | `Game_TCP` / `Global` / `MyItemShop` / `Lobby` | **聊天（`5001/5002`）**、商店/道具操作、好友名單（`52xx`） | `5001` 有 8 個 client send sites：通用 text、Tournament NUL-inclusive text 與 Game 8B type 6/13 control variant 分開處理；可支援聊天路由見 06 章，Tournament/domain semantics 未實作；`5500..5562` 跨 `Lobby/Game/VSLobby` | 部分（常見聊天已驗證；特殊 sender/context 仍有界降級） |
| `6006..6099` | `Room` / `Lobby` / `ItemShop` / `VSLobby` / `Game_TCP` | 頻道列表、進出頻道、房間控制／名單、轉服 | `6008→6007` 頻道列表；`15401→15402→6010→6009` 進頻道（Slot B）；`6017` 玩家名單（Lobby/Room）；`6020→6021` 換隊；`6022→6025` 開始遊戲；`6033` 模式、`6039/6041` 地圖；`6081→6082` 轉服；`6099⇄6100` 角色槽 | 已驗證（見 06/07 章） |
| `6100..6299` | `MyItemShop` / `SkillShop` / `Room` / `VSLobby` | 我的道具、技能槽、購買/裝備 | `6140` 亦由 `VSLobby_TCP` (`A65D30`) 處理 | 部分 |
| `6300..6399` | `Lobby` / `ClubLobby` / `VSLobby_TCP` / `RandomCardShop` | 隨機卡商店、大廳共用資料同步 | `6305/6306`, `6307/6308`, `6311`, `6317`, `6341`（轉 UI vslot[40]） | 部分 |
| `6400..6599` | `MyClub` / `ClubList` / `ClubManage` / `ClubLobby` | **球團（Club）**系統 | 大量 `T_MSG_CLUB_*` 字串 | 部分 |
| `6700..6799` | `MySpecialTeam` / `SpecialTeamList` | **特殊角色隊伍（Special Team）** | `SpecialTeam` 類別字串 | 部分 |
| `6800..6899` | `MyCoachCard` / `CoachCardShop` / `MySkillShop` | **教練卡（Coach Card）**系統 | `CoachCard` 類別字串 | 部分 |
| `7003..7499` | `Game_TCP` / `Room` / `VSLobby` / `MyItemShop` | 球局內 TCP 事件、道具使用、結算前置 | `7063` (`A2D2A0`)；`7064` C->S；`7013` (`A2C910` 切 PID) | 部分 |
| `8001..8299` | `Room` / `VSLobby` / `Lobby` / `Game_TCP` / `IDCheck` | **房間管理核心**（房間清單/建房/加入/設定/離房） | `8001→8002` (`719430` L388883：20/101/8/4B 房間清單)；`8005→8006` (`708AE0` L382170，13B 開/進房)；`6018/8023→8024` (`8132F0` L496632，**105B**)；`8007→8008` (`81AE40` L500003，4B 離房)；`8080→8081`/`8082→8083` Lobby 房卡詳情查詢（相容 placeholder，非排序／篩選）；`8061` (`B0B290` 觀戰) | 已驗證（見 06/07 章；808x 詳情值未完整實作、8061 部分） |
| `8300..8499` | `Tournament` / `Global` / `Channel` / `Game_TCP` | **官方錦標賽（Tournament）**與比賽結束 | `8405` (`A2C910`)；`Tournament`/`TournamentMatchList` 類別 | 部分 |
| `8500..8599` | `CreateChar_PCBang` / `Global` / `Channel` | **網咖（PCBang）專屬角色創建**與獎勵 | `CreateChar_PCBang` 類別字串 | 部分 |
| `8600..8699` | `VSLobby` / `TournamentMatchList` / `TOTournamentWholeList` | 賽事對戰表與 VSLobby 列表 | 大量 UI 同步 | 部分 |
| `8700..8805` | `Room` / `Global` / `CreateChar_Special1` | 特殊角色創建（`Special1`）與房間通知 | `CreateChar_Special1` 類別字串 | 部分 |
| `9000..9009` | `CObserverSystem_TCP` | **觀戰系統（第二 TCP 通道）** | `9001/9005/9006/9007/9008` S->C；`9000/9002/9004/9009` C->S | 已驗證 |
| `9100..9399` | `VSLobby_TCP` / `VSLobby` | **VSLobby（對戰大廳／模擬聯賽大廳）** | `9111` (`A6A040`), `9136` (`A6D750`), `9191` (`A72240`), `9338` (`A6DD90`) | 已驗證 |
| `9400..9502` | `Global` / `Game_TCP` | 全域／球局附加通知 | — | 部分 |
| `10010..10024` | `IDCheck` / `Game_TCP` / `Global` / `Lobby` | IDCheck／PopupRename client route：C2S `10010` 保留 0B／17B 兩種 sender（17B mode 2 是球團改名 UI 分支，mode 3 未證）；S2C `10011` status=1 handoff 至 PopupRename mode-2 球團改名頁、status=0 依 `+5715!=0 && +5764>1` 選 MyClub selector 44 否則 ClubList selector 43，並建 Background selector 14 command（type 1/5 效果未知；server request/reply/status semantics 未證，對應 BML 不在提供的 pak）；球團改名 UI（`10012/10014`；`10015` 有改名失敗提示）與**全頻／全服喇叭 client 路徑**（C->S `10021` sender、S->C `10022..10024` readers；僅為 client 靜態證據，server request/reply semantics 未證） | `10011` (`6AF440`)；`10015` (`6AFBF0`)；`10022` (`721150`), `10023` (`5F1830`, `A2EFA0`), `10024` (`5F1BF0`) | 部分 |
| `12001..12002` | `VSLobby` | VSLobby 專用查詢 | — | 部分 |
| `15001..15402` | `VSLobby_TCP` / `Global` / `Channel` | 網頁登入票證、任務／成就獎勵 | `15001` C->S 197B (`728EC0` L395637)；對照 `achievereward.txt` | 部分 |
| `20000..20002` | `Login`（實際在 `5E77E0` 攔截） | **心跳與錯誤日誌上報** | `20000` C->S (20s)；`20001` S->C (`72C230` L396930)；`20002` C->S 2049B | 已驗證 |
| `32100..32118` | `Room` / `VSLobby` / `Game_TCP` / `C6E650` | **P2P 建立控制**與發送錯誤回報 | `32100..32117` 見 `03-p2p-transport.md`；`32118` C->S 10B (`C6E650` L1022094) | 已驗證 |
| `40000..40002` | `Lobby` | **GM／除錯數值指令**（C->S `40001` 12B `{i32 op, i32 arg, i32 arg2}` → S->C `40000`） | `sub_AE81E0` (`0x00AE81E0`, L833366)：op 1..5 等級/獎盃/冠軍/BP/SP（12B），op 10 落入 11 需 16B；另 `sub_AE7110` (`0x00AE7110`) | 已驗證 |

## 3. 角色資訊查詢（`6038` / `6039`）與喇叭（`10021..10024`）

> 一般 Lobby／Room 聊天、密語與伺服器系統提示走 **`5001 → 5002`**（見 06/07 章）；`5001` 同 PID 另有 Tournament
> NUL-inclusive text 與 Game 8B control sender，不能按數字 type 擅自改路由。`6038/6039`
> **不是**聊天分流封包（早期草稿曾把 `5002 @0 chat_type` 誤植於 `6039`，已更正）。

- **C->S `6038`**（17 / 21 / 25 bytes，`sub_711E40`, `0x00711E40`, L386203）：角色資訊／好友查詢，亦用於聊天
  `/find <name>`（L380886、L506042）與 `button_myinfo`（L376567）。
  - **`@0` 為 `u16 sub`**；27 個 source-audited sender
    templates 顯示 subtype 與長度依 wrapper 分支變化，不能只看 subtype 推出唯一
    layout：
    - `sub = 0`（`/find`、`button_myinfo`）：**17B** `{u16 0 @0, char[15] name @2}`；
    - `sub = 1`：**21B** 特例 `{u16 1 @0, i32 a3 @2, char[15] name @6}`，或 **25B** 標準 wrapper（另有 `i32 a4 @21`）；
    - `sub = 5`：**21B** `{u16 5 @0, i32 a3 @2, char[15] name @6}`；
    - `sub = 8`：case-8 fallback **17B** `{u16 8 @0, char[15] name @2}`；同一分支可能先送 `sub=10` 再送原始 `sub=8`；
    - `sub = 10`：窄 wrapper **17B**（name @2）、特例 **21B**（a3 @2/name @6），或標準 wrapper **25B**（另有 a4 @21）。
  - 本地 parser 僅接受上述 source-backed subtype/length 組合；短／錯長度／未知 subtype 丟棄。僅 `sub=0`
    的個人資訊／`/find` 服務端資料與本地回覆有
    loopback regression；非零 subtype 的 server-side data/reply semantics 仍未證，不能把這個長度矩陣當作 server
    contract。
- **S->C `6039`（跨層語義不同，嚴禁混用！）**：
  - **Lobby / ClubLobby 等層**（`sub_7188B0`, `0x007188B0`, L388582）：
    - `1B {u8 0}`：查無此人，彈出 `T_MSG_FRIEND_007`；
    - **`193B {u8 1, u16 0, char[15] name@3, i32 uid@18,
      u16 has_club=0@22, char[17] club@24, u16@41, u16@43,
      u16 badge_cnt=0@45, u16 online@47, 22×i32 stats@49,
      u16@137, u16 level@139, …}`**：開啟
      `CInterfaceLayer_UserInfo`（window 32，`sub_870320`, L537427）角色資訊卡。`@47 online`
      為 0 會顯示離線並停用按鈕；`stats` 22 個
      `i32` **必須非負**（UI 在 `w!=0` 時計算 `100*w/(w+l)`）。
  - **Room 層**（`sub_81BAC0`, L500326）：`4B {i32 map_id != 0}`，與 `6041` 同為設定球場。**在 Room 內回 `/find`
    必須改用 `5002 type=9`**。
  - 全服/頻道喇叭另走 **`10021..10024`**：
    - client 靜態路徑可見 C->S `10021` sender（`sub_5F6290`）與 S->C `10022` reader（`sub_721150` L391845
      等，分發至大廳/房間聊天視窗）；這只是 client-side sender／reader 證據，不證明 server 對 `10021` 回覆 `10022`
      或其他 request/reply/status contract。
    - S->C `10023`（`sub_5F1830` L259708 Global、`sub_A2EFA0` L746326 Game_TCP）：系統／全服跑馬燈。
    - S->C `10024`（`sub_5F1BF0` Global）：另一組全域公告。
  - （信心度：`6039` 綁定層與 `u8 @0` 分流已驗證；各 `chat_type` 枚舉值完整對照為部分。）

## 4. 球團、特殊隊伍、教練卡與錦標賽家族

這四個子系統在客戶端各自有獨立的 `CInterfaceLayer_*`，且**大量使用 UI vslot[40] 轉發**：

1. **Club（`63xx`
   後段、`64xx`、`65xx`）**：`CInterfaceLayer_ClubList`、`ClubLobby`、`ClubManage`、`MyClub`。錯誤訊息集中於
   `T_MSG_CLUB_001..xxx`（例如 `0x0107BC5C` `T_MSG_CLUB_017`）。
2. **Special Team（`67xx`）**：`CInterfaceLayer_MySpecialTeam` / `SpecialTeamList`。
3. **Coach Card（`68xx`）**：`CInterfaceLayer_MyCoachCard` / `CoachCardShop`。
4. **Tournament（`83xx`、`84xx`、`86xx`）**：`CInterfaceLayer_Tournament`、`TOTournamentWholeList`、
   `TournamentMatchList`、`PopupInviteTournament`。錯誤訊息為
   `T_MSG_GROUPRESULT_001..006`（`0x0107A430..0x0107A4A8`）。

> 實作提醒：這四個家族合計佔了 S->C ID 的約三分之一。在尚未逆向各 UI 視窗 vslot[40] 之前，**伺服器不能只因
> `min_len == 0`
> 就發空封包**——收到非空預期資料而長度不足時，客戶端通常**不會崩潰**（多數 handler 缺少 `len` 上限檢查，但 ring
> buffer 後方仍有已配置記憶體），卻會讀到殘留資料導致 UI
> 顯示亂碼或狀態錯亂（信心度：已驗證機制）。

## 5. 「不直接讀取 payload」的 72 個 layer/global S->C PID 分類（重要）

靜態分析顯示 501 個 layer/global S->C PID 中有 **72 個**其直接 handler 未解引用 `buf`（`reads`
為空）。依反組譯追蹤，可分為三種截然不同的處置方式（逐項清單見附錄 B
的「無直接讀取」欄）：

### 類別 A：真正的 0-byte 通知 / no-op（可安全發 `len=0`）

| PID | Handler（VA / `.c` 行） | 行為 | 信心度 |
|---:|---|---|---|
| `1302` | `sub_5F5080` (`0x005F5080`, L261442) | 函式本體直接 `return`（Global 層空實作） | 已驗證 |
| `20001` | `sub_72C230` (`0x0072C230`, L396930) | 心跳回覆；不讀 payload，僅檢查本機 `error.log` | 已驗證 |
| `9191` | `sub_A72240` (`0x00A72240`, L776542) | VSLobby `LoadStage` 完成通知，不讀 payload | 已驗證 |
| `7013`, `8064`, `8107`, `8280`, `8405` | `sub_A2C910` (`0x00A2C910`, L745282) | **GameEND 階段狀態切換**：僅依收到的 `pid` 更新 `this` 內狀態機，完全忽略 `buf`（**F-36 警示：`8064` 在一般玩家 `dword_11B687C==0` 時推入 NULL layer，`0x596B4D` 必崩**；回房用 `8107`，回大廳用 `4002`，見 [07 章 §9.1](07-room.md)） | 已驗證 |

### 類別 B：轉發至 UI Window `vslot[40]`（`+0xA0`）—— **payload 由目標視窗讀取，不是空封包**

代表 PID：`6306`、`6308`、`6311`、`6317`、`6341` 等（16 個不同 UI 層共用，如 `sub_639290` `0x00639290`
L293008、`sub_650360` `0x00650360` L302817）。
模式為：

```c
window = GetWindow(this, window_id);
(*window->vftable[40])(window, subcmd, a3 /* buf */, a4 /* len */);
```

（信心度：轉發機制已驗證；各 window vslot[40] 的欄位結構屬「部分／待個別展開」。）

### 類別 C：透過其他 vtable、全域佇列或間接指標消費

例如觀察者通道 `9001`（`0x00B0B290` L847635，轉送 `8061`）、`9005`（放入觀察者延遲佇列 `sub_B0EA00` /
`sub_B35720`）：直接 handler
只負責排程或轉交另一個物件，實際解碼發生在消費端。

## 6. 已知分析器與反編譯器偏差（閱讀附錄時請注意）

1. **已修復的歷史偏差（`8007` @ `8043B0`、觀察者 `8061`/`9001` @ `B0B290`）**：早期 `build_inventory.py` 對
   `&v2[1] - &v2[0]`（`int` 陣列，元素 4B）未做元素縮放，曾分別算出 1B 與 11B。`cparse.py` 修正 `ptr_only`
   與元素大小縮放後，重新執行全套流程已修正 `ptr_only`
   與元素大小縮放偏差；後續以完整 send-site identity 重查時發現舊報表的 **813 筆一致** 是粗鍵 Cartesian
   join 對重複 sender sites 多計 8 次。現確認
   inventory 已知長度 **805/805** 相符、另解出 **20** 筆、總靜態 **825/954**、0 矛盾／越界（觀察者外層含
   `u8 + u32 tick + 內嵌 composer`
   者屬可變長轉發，不在固定長度比較口徑內）。
2. **`CLogicLayer_Game_TCP` vtable 位址**：`build_inventory.py` 必須指向 **`0x010ACF9C`**（`GamePlayGround`
   vtable），否則會漏掉 20 個 handler。`Host`（`0x010B0A20`）與 `VSLobby`（`0x010B0D94`）的 5-slot vtable 在濾掉
   `_purecall`（`0x00FE0D9C`）後確實只有 5 個有效 slot，並非解析錯誤。
3. **Hex-Rays 自動命名不可信**：例如 `0x00C733E0` 與 `0x00C73400` 實為 `coder+8` / `coder+4`
   的 setter，卻被標成 RakNet 的
   `SetOwningNode` 之類名稱；文件中一律以 VA 為準。
