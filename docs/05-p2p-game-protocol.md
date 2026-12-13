# 05 — P2P 球局訊息協定（動作、移動、籃球狀態與 `66xx` 賽事流程）

> 本文涵蓋 `0xD1` 之後的 `CPacketComposer` 應用層 PID（`6025{0}` 進入球場後在玩家與玩家 Host 之間傳輸；`6025` 之前的 TCP
> `32100..32115` 開局交握見
> [03 章 §1](03-p2p-transport.md)，已實作於 `server/start_handshake.py`＋`server/p2p_enet.py`）。
> 完整清單見：[附錄 C（P2P 111 個 ID）](appendix-p2p.md)；原始路由走訪結果：`tools/re/A25300.txt`、
> `tools/re/p2p_layouts.json`。

## 1. 角色模型：Host 權威（Host-authoritative）

一場球局中：

- **被選為 Host 的玩家客戶端**（由伺服器在 `32110`／`32112 @4==0` 依網路品質指派，**不一定是房長
  `iChief`**）同時是 RakNet/ENet 的 server（綁在自己機器的
  `mgr+404` UDP port），也是遊戲規則（時鐘、比分、違例、進球判定、球權轉換、結算）的唯一權威。
- **非房主（Client）**只傳送自己的角色移動、動作請求與登入/登出/就緒狀態給 Host（**C2H**）。
- **Host** 把自己的動作與裁判結果廣播給所有 Client（**H2C**，單播或 broadcast）。
- 許多動作封包（如 `1003`、`1004`、`1007` 投籃）是
  **C2H/H2C 雙向共用同一 PID**：Client 發出動作請求，Host 驗證/執行後再廣播給其他玩家（含錄影與觀察者中繼）。

分派入口（信心度：已驗證）：

- **H2C 主分派**：`CLogicLayer_Game::sub_A25300`（`0x00A25300`, L742526，vslot 掛載於 `GamePlayGround` `0x010ACF9C` /
  `GamePractice` `0x010AD484` / `Game` `0x010B00D4`）：解析出 **66 個常數 PID + 1 個區間**（`tools/re/A25300.txt`）。
- **練習模式分派**：`sub_57B2B0`（`0x0057B2B0`）、`sub_549600`（`0x00549600`）。
- **錄影/觀察者回放**：`sub_989B00`（`0x00989B00`, L668208）、`sub_B35720`（`0x00B35720`, L868734）。
- **C2H 處理**：Host 端在收到非本機來源封包時，走對應 `sub_A47FA0..sub_A4F9xx` / `sub_A1xxxx` 處理函式（共 159 個
  `(dir, pid)` 配對，見
  `inventory.json` `p2p_handlers`）。

## 2. 連線生命週期（`1101` / `1102` / `1103`）

| PID | 方向 | Handler（VA / `.c` 行） | Payload | 說明 | 信心度 |
|---:|---|---|---|---|---|
| `1101` | C2H | `sub_A30320` (`0x00A30320`, L746895) | 玩家識別與角色資訊（結構見附錄 C） | `UserLogin`：Client 連上 Host 後註冊自己 | 已驗證（語義） |
| `1102` | C2H | `sub_A30B50` (`0x00A30B50`, L747101) | `w32`（4B） | `Logout`：玩家離開球局 | 已驗證 |
| `1103` | C2H | `sub_A30BF0` (`0x00A30BF0`, L747119) | `w32`（4B） | `Request`：就緒／狀態請求 | 已驗證（結構） |

## 3. 移動同步（`1000` / `6500` / `6501`）

| PID | 方向 | 代表函式（VA / `.c` 行） | Payload（22B / 20B） | 說明 | 信心度 |
|---:|---|---|---|---|---|
| `1000` | C2H | `sub_A4E430` (`0x00A4E430`, L759619) | `{w32 char_id, w32 flag, f32 x, f32 y, f32 z}`（20B） | `C2H_CHARACTER_MOVE`：Client 上報自身位置與持球/動作旗標 | 已驗證 |
| `6500` | H2C | 見附錄 C | 位置/動作同步 | 對照 VSLobby 錯誤字串 `S2C_MOVE_DATA` | 部分 |
| `6501` | H2C reader／P2P sender candidate（sender direction unresolved） | Reader `sub_A25200` (`0x00A25200`, L742500)；serializer `sub_A4BB00` (`0x00A4BB00`, L758622) | Reader `{w32 id, w32 flag, f32 x, f32 y, f32 z, u8 a, u8 b}`（22B）；serializer `{w32 id, w32 flag, f32 x, f32 y, f32 z, w32 a, u8 b}`（25B） | 欄位寬度／長度不一致，未能以靜態證據化解 | 推定／待 runtime 證據 |

> **`6501` 仍是未結案的靜態差異**：`sub_A25200` 在已確認的 Game P2P dispatcher 路徑被呼叫，讀取
> `w32×2 + f32×3 + u8×2 = 22B`。唯一抽取到的
> composer sender `sub_A4BB00` 則寫入 `w32×2 + f32×3 + w32 + u8 = 25B`；兩者從第 21
> byte 起的欄位寬度與後續偏移不同，不能僅以總長差異推定語義。
>
> 靜態 call xref 顯示 `sub_A4BB00` 唯一 direct-caller function 是 `sub_A4B600`（`0x00A4B600`, L758496）；`sub_A4B600`
> 沒有已知
> direct caller。交叉掃描本 PE 六個 raw-backed sections 中 `A4B600`／`A4BB00` 的 VA 與 RVA
> 32-bit 值均為 0 命中；569 張抽取 RTTI vtables 中兩者皆為 0 個 slot。另對完整 `.text` 做 `objdump` direct CALL/JMP
> target sweep：沒有 direct transfer 指向 `A4B600`；指向
> `A4BB00` 的兩個 direct CALL site（`00A4B963`、`00A4B9B7`）都在 `sub_A4B600`
> 內。這些證據支持「**強靜態孤立候選**」，但只排除已掃描的直接呼叫、絕對
> VA/RVA 指標與已抽取 RTTI slot，不能排除計算式函式指標、未辨識 callback、外部注入或 runtime-only
> dispatch，因此**不能把 sender 標成已證 dead
> code，也不能把 22B 升格為唯一線上格式**。目前 22B 是 reader 的靜態讀取結構，25B 是唯一抽取到的 sender 序列；有效
> sender 可達性、封包實際長度與尾欄位語義仍待
> Windows/Wine runtime／封包錄製證據（M-15）。

## 4. 球員動作（`1001..1060`）與投籃（`1007`）

`1001..1060` 涵蓋運球、傳球、抄截、蓋火鍋、籃板、卡位、補籃、花式動作（Freestyle）與技能動作。多數結構為：

- 前置 `3..6` 個 `u8`（動作子型別、方向、技能槽、持球者/目標 slot、判定結果）；
- 中段數個 `f32`（起手位置、目標點或速度向量）；
- 部分附帶 `w32`（目標球員 ID）或尾端 `u8`（動畫分支）。

以 **`1007` 投籃（Shoot）** 為例（信心度：已驗證）：

- 建立/發送：`CLogicLayer_Game::sub_A1BDA0`（`0x00A1BDA0`, L738320，`SendPacket_Shoot`）；Host
  接收/轉發：`sub_A4F950`（`0x00A4F950`, L760105）。
- Client 接收：`sub_A1C150`（`0x00A1C150`, L738400）。
- 讀取序列（24B 以上，條件分支可變）：
  `u8 × 3`（球員/動作/投籃類型）→ `f32 × 3`（投籃位置 x,y,z）→ `w32`（目標/防守者 ID）→
  `u8 × 5`（判定/命中率區間/動畫參數等）。

## 5. 籃球物理與球權（`1200..1305`）

- `1200..12xx`：球的位置、彈地、籃板落點、傳球軌跡、進球後球狀態重設（由 Host 權威廣播）。
- **`1300`**（C2H/H2C，`sub_A1CBE0` `0x00A1CBE0` L738690 / `sub_A4D770` `0x00A4D770`
  L759359，結構信心度：已交叉驗證；業務語義仍屬候選）：
  ```text
  { u8 field0, u8 count, count × { u8, u8 } }             // 對應分支靜態讀寫為 2 + 2*count
  ```
  用途候選為球權／籃板競爭候選與權重表。`sub_A4D770` L759391–759417 依序以 byte reader `sub_C6F320`／`sub_C6F0E0`
  讀兩個 header bytes，再按第二
  byte 迴圈讀取 `(id, weight)`；Composer `sub_C6F8C0` 輸出兩個 header bytes，並遍歷剛建立的容器逐 entry 寫兩個 byte。H2C
  `sub_A1CBE0`
  先讀第一 byte，只有走到相應狀態分支才讀第二 byte 與 count 個 pair；對應分支的靜態讀寫欄位序可匹配，其他分支讀取較短。
  這是欄位結構對帳，不證明每個 runtime
  state 都使用相同長度。

> **分析器修正（本輪）**：原始 `switchwalk.tokenize_stmts` 把 Hex-Rays 的 `` `eh vector constructor iterator'(...) ``
> 當成含單引號的字元常值，導致 `A4D770` 整個剩餘函式被吞成一個 statement，漏掉兩個迴圈並錯報 `relay↔H2C`
> 差異。現在 tokenizer 先正規化 IDA 的
> backtick/apostrophe pseudo-function 名稱；新增 synthetic parser regression 與 `1300` writer/reader loop layout
> regression。重跑後 `1300` relay↔H2C 對帳一致（不再有 mismatch）。這是靜態分析校正，不等於 runtime packet capture。

## 6. `66xx` 賽事流程與裁判事件（Host → Client，已驗證字串錨點）

以下語義直接由 handler 內呼叫的 Lua 腳本函式（`"call_*"`）或 `T_MSG_*` 字串驗證，**不是猜測**：

| PID | Handler（VA / `.c` 行） | 讀取結構（payload） | 已驗證語義 / 字串錨點 | 信心度 |
|---:|---|---|---|---|
| `6600` | `sub_A31CB0` (`0x00A31CB0`, L747506) | `w32 × 4`（16B 前置，後接場景資料） | 比賽時鐘／比分／狀態定期同步（Client→Host 另有 `6702`） | 結構已驗證 |
| `6601` | `sub_A32A90` (`0x00A32A90`, L747861)；練習 `97FB00` (L664156)、`9A0FE0` | `w32 × 3` + 依旗標條件讀取最多 5 組 `w32` 陣列（個人結算數據） | **比賽結束／延長賽結算**：經 vtable `+36/+40` 觸發 layer 的 `call_endgame` / `call_overtime`（注意：`call_endgame` 是 layer vmethod，不是 P2P PID）。P2P 結算／結算畫面關閉後，真正讓客戶端離開 Game 層的是 **TCP `8107`（回房間）／`4002`（回大廳；`8064` 對一般玩家必崩，F-36）**，見 [07 章 §9.1](07-room.md) | 已驗證 |
| `6602` | `sub_A35060` (`0x00A35060`, L748487) | `w32 × 3 + f32 × 1`（16B） | **開球（StartGame）**：內含 `"StartGame--------------------\n"`、`"SceneType : %d IsSceneEnd : %d\n"`、Lua `"call_start"`、`"call_event_xmas"` | 已驗證 |
| `6603` | `sub_A35800` (`0x00A35800`, L748706) | `u8 × 8`（8B） | 發球／節次切換狀態（8 個位元組參數） | 結構已驗證 |
| `6606` | `sub_A368B0` (`0x00A368B0`, L749153) | 0B（不讀 payload） | **一般違例**：Lua `"call_violation"`（如 24 秒進攻違例） | 已驗證 |
| `6614` | `sub_A36C90` (`0x00A36C90`, L749304) | 0B | **8 秒未過半場違例**：Lua `"call_violation_8sec"` | 已驗證 |
| `6615` | `sub_A36AB0` (`0x00A36AB0`, L749242) | 0B | **5 秒違例**（發球/緊逼）：Lua `"call_violation_5sec"` | 已驗證 |
| `6618` | `sub_A36E80` (`0x00A36E80`, L749368) | 0B | **球回後場違例**：Lua `"call_violation_backcourt"` | 已驗證 |
| `6630` | `sub_A36F70` (`0x00A36F70`, L749432) | 0B | **禁區 3 秒違例**：Lua `"call_violation_3sec"` | 已驗證 |
| `6661` | `sub_A29E20` (`0x00A29E20`, L744210) | 0B | **投降（Give Up）**：顯示 `T_MSG_GIVEUP_01` / `T_MSG_GIVEUP_02` | 已驗證 |

其他 `66xx`（`6604/6605/6607..6613/6616/6617/6619..6633/6640/6660`）涵蓋換邊、節間、跳球、加時、MVP 與結算統計表（例如
`6621` 固定讀取 **12 × 6 = 72 個 `w32` = 288B**，`sub_981850` /
`sub_A58460`，顯然是雙方 6 名球員各 12 項數據的統計表；信心度：結構已驗證，欄位名稱待對照結算 UI）。

## 7. Client → Host 控制與同步回報（`6702..6705`）

| PID | Handler（VA / `.c` 行） | 說明 | 信心度 |
|---:|---|---|---|
| `6702` | `sub_A481F0` (`0x00A481F0`, L757244) | Client 回報本地比分／時間／狀態校驗或就緒狀態 | 部分 |
| `6703` | `sub_A47FA0` (`0x00A47FA0`, L757160) | 進球／阻攻（goal / blocked）確認回報 | 部分 |
| `6704` | `sub_A480B0` (`0x00A480B0`, L757203) | Host ready 相關回覆 | 部分 |
| `6705` | `sub_A48180` (`0x00A48180`, L757224) | 比賽尚未開始（not started）回覆 | 部分 |

## 8. Ping / Pong 與其他（`20005` / `20006` / `5011`）

- **`20005` / `20006`**：P2P 層 ping / pong（RTT 與連線活性量測；與 TCP `20000/20001` 不同）。
- **`5011`**：觸發 Lua `"call_relax"`（罰球前／死球時的放鬆動作事件）。
- **`6623` / `6662`**：存在於 switch case，但沒有獨立 handler 綁定（`no_counterpart` 或空 case），不應假設有 payload。

## 9. 比賽結束 TCP 收尾鏈與教學／AI 附屬封包（M-01 後半，已實作）

P2P `6601` 讓各客戶端進入 `CInterfaceLayer_Result` 結算畫面，但**真正離開 Game 層回到房間由主 TCP 驅動**（Game TCP pump
`sub_A28430` → `sub_A2C910` L745282，完全不讀 payload）：

| 階段 | C->S（客戶端 → 伺服器） | 伺服器行為（`server/fs_server.py`） | 證據（VA / `.c` 行號） |
|---|---|---|---|
| 每節開球 | Host 送 `6085` **4B** `{u32 seed}` | 記錄 `room.last_seed`（Host 已將同一 seed 放進 P2P `6602 @8`，無需 S2C 回覆） | `sub_A48800` L757422；`sub_A47220` L756886 |
| Game update／P2P status | `7064` **4B** `{i32 0}`（`sub_A31370`）；`7065` **8B** `{i32 reason,u32 elapsed_ms}`（`sub_A31450`；六個 direct callsites 全數核對：reason 1 四處為本地 wait timer，GamePlayGround `sub_979240` 與 GamePractice `sub_986C80` 門檻 >30s、base Game `sub_A15760` 為條件式 >30s/>60s；reason 0 兩處為 client P2P event type 4，GamePractice `sub_9898B0` 與 Game `sub_A28000`） | Client reports 無 S2C 回覆；server `STAGE_ALLOW=game`、嚴格驗 4/8B 並 debug 記錄，不改 room／match state。這不證明 client-side trigger 的完整玩法效果或 server 可驗證 peer health | `sub_A31370` L747310；`sub_A31450` L747330；reason 1: L661623/L667015/L735879/L735885；reason 0: L668189/L743437；`7064` callsites: L661823/L667091/L736171 |
| 正規時間到 | Host 送 `7051` **4B** `{i32 1}`（state 2→13，19s 慶祝，並送 P2P `6640`/`6608`） | 伺服器目前回 `7052` **0B placeholder**，客戶端 dispatch 並非 no-op：Game／GamePlayGround logic slot 68=`sub_A2E090`（`mgr+4740&0x10==0`）送 manager getter index 5、selector 8；factory constructor case 5 建構 `CInterfaceLayer_Game`，但 getter index→factory case/runtime vptr 尚未直接證明。Game UI slot 40 selector 8 到 `sub_69F1C0`，再送 getter index 13、selector 1 或 2（`mgr+4760==2` 選 2，否則選 1）。Factory case 13 建構 `CInterfaceLayer_Result`；case 55 建構 `CInterfaceLayer_ResultPractice`，其 slot 40=`sub_950710` 是空本文；兩個 factory case 均不證明 getter index 13 的 runtime receiver。只有 receiver 為 Result 時才會由 slot 40=`sub_7FE1C0` 進 `sub_7FF510`。該 parser 對 selector 1/2 不檢查 `a4`；當首個 `u16@0=0` 且兩個名單 count=0，selector 1 最短讀取為初始 2B＋兩個 u16 4B＋count 4B＋固定尾段 50B＝**60B**；selector 2 另有兩個 33B 名稱區塊，故為 **126B**；其他分支可變長。Practice override `sub_9A0800` 送 getter index 52、selector 8；factory case 52 建構 `CInterfaceLayer_GamePractice`，其 slot 40=`sub_937D00` case 8 也進 `sub_69F1C0`，但 index 52→factory/runtime receiver 關係仍未證。因此 0B 回覆尚未證實安全／正確，官方 payload 欄位與實際 getter vptr 仍待閉合（D-15）。 | `sub_A48EB0` L757747；`sub_A48BD0` L757515；`sub_A28430` L743904–743908；`sub_A2E090` L745896–745929；`sub_9A0800` L676574–676606；`sub_69F1C0` L335948–335993；factory `sub_59B7B0` L214063–215157；GamePractice UI `sub_937D00` L630018–630324；Result parser `sub_7FF510` L488912–489602 |
| 19s 慶祝結束 | Host state 13→14 送 `7012` **4B** `{i32 1}`＋`6200`（**0B**），並廣播 P2P `6601` 結算 | 記入 `room.finish_votes`，並啟動 `--p2p-result-timeout`（預設 45s）保底回房計時器 | `sub_A48EB0` L757714..757725；`sub_A48B00`/`sub_A47E60` |
| 結算畫面按「回房間」 | 玩家按 `button_goroom`（或 Result 逾時自動）送 `6200`（0B）＋`7012{1}`（4B），設 `result+1820=1` 等待伺服器 | **所有仍在 Game 的成員皆送達 `6200` 或 `7012` → 立即 `end_room_game()` 廣播 `8107{0}`**（或 Host 保底計時器到點強制 `8107{0}`）。本地 parser 僅接受 target-client static sender shapes 6200=0B／7012=4B；malformed lengths are ignored locally before voting。這是本地 malformed-input policy，不代表官方伺服器契約；does not establish runtime reachability or an official server contract. | `CInterfaceLayer_Result::sub_7F7B80` L485762；OnUpdate `sub_7F9A60` L486812 |
| 結算畫面按「回大廳」 | 送 `7012{1}` 後呼叫 `sub_8043B0` 送 `4001`/`8007`；一般玩家 Game `button_exit` 送 `4001{1,0}`（L628520）；觀戰／特殊模式 `button_exit` 送 `8063`（0B） | 走 `leave_room` 送 **`4002{0}`** 回大廳（**不可送 `8064`**，`0x596B4D` NULL 解參考必崩，F-36）；若殘局 ≤1 人或空隊，對其餘人送 `8107{0}`；若其餘人皆已表決回房也立即 `8107{0}` | `sub_7F7B80` L485768；`sub_8043B0` L490711；L336412 |

**UI layer lifetime／receiver 限定（R27 靜態對帳）**：`CFrameTask::sub_595100` 把傳入 context 存到
`this+15`（L210608–210621）；`sub_5969A0` 消費 interface commands：type 1/2
push_back/push_front 後，只有 context 非空才對
layer 呼 vtable `+0xA4`（slot 41）並傳該 context；type 3 remove、type 4 clear 呼 `+0xA8`（slot 42），type 5 replacement
會對被替換的舊 layer 呼 slot 42。靜態 primary vtable 的 slot 41／42 如下：

| UI class | vtable | slot 41 (`+0xA4`) | slot 42 (`+0xA8`) |
|---|---:|---:|---:|
| `CInterfaceLayer_Game` | `0x0108EEFC` | `sub_6894B0` (`0x006894B0`) | `sub_68E7D0` (`0x0068E7D0`) |
| `CInterfaceLayer_GamePlayGround` | `0x010AA964` | `sub_931E50` (`0x00931E50`) | `sub_935770` (`0x00935770`) |
| `CInterfaceLayer_GamePractice` | `0x010AAFAC` | `sub_9387C0` (`0x009387C0`) | inherited `sub_68E7D0` (`0x0068E7D0`) |
| `CInterfaceLayer_Result` | `0x0109E324` | `sub_7F1EB0` (`0x007F1EB0`) | `sub_7F43C0` (`0x007F43C0`) |
| `CInterfaceLayer_ResultPractice` | `0x010AC2BC` | `sub_94F4E0` (`0x0094F4E0`) | inherited `sub_7F43C0` (`0x007F43C0`) |

`CInterfaceLayer::sub_5E6EB0` 將呼叫者傳入的 context 存在 layer
`this+144`（L254282–254292）。`CInterfaceLayerCommand::possible_ctor_or_dtor` 配置 12B 命令並記錄 type／layer
pointer（L211051–211078）；`sub_5969A0` 的 push/remove 消費者由 `CFrameTask::sub_5954C0` 與 `sub_5955F0`
呼叫（L210683–210693、L210800–210802）。與 7052 直接相關的更窄連線：`sub_69F1C0`
由已存 context 的 vslot[11] 取子管理物件，再以其
`vslot[11](13)` 取 `v6`、呼 `v6` slot40 selector 1/2；只有 selector 2 分支且 `v6+1258==0` 時，才經 command
queue 排入 type 1 push（L335956–335979）。後續 `sub_5969A0`
將該 layer 放入 stack，context 非空時呼 slot41。這證明 getter index13 的回傳值在該條件分支可交給
interface-layer stack，但沒有把該回傳值連到 `CGameFactoryImp::sub_59B7B0` 的 selector 或某個 runtime vptr。

slot 41 本文也需按類別看：Result `sub_7F1EB0` 特定旗標路徑先改走 `sub_8021A0`；其餘路徑呼 base init，依 mode／flag 載入
`ui_result_fullcourt.bml`、`ui_result.bml` 或
`ui_game/ui_halftime.bml`（L483340–483385、L483571–483650）。ResultPractice `sub_94F4E0` 呼 base init，載入
`ui_singleplay/ui_minigame_result.bml`
並初始化 level-up／EXP 元件（L642243–L642306）。故它們支持「初始化／載入」描述，不證明 slot41 是
add-only callback；`CGControlSys::sub_5A10A0`、`sub_B8F200` 另有條件式
`slot41(layer, 0)`（L216522–216540、L911552–911566）。factory switch case 5/13/52/55/60 的靜態類別表仍未給出 getter
index→factory selector→runtime vptr 的連接證據；不能用 slot41 的存在或數字相同，推定 getter
index13 一定回傳 Result。來源：`FreeStyleU_DEVM.exe.c`
L210608–210621、L211051–211078、L211300–211413、L254282–254292、L335956–335979、L483340–L483650、L642243–L642306；
`tools/re/vtables.json`。

> **注意**：客戶端**沒有 S2C `6201` handler**；S2C `7013`（0B，Game pump L743921）與 `8107`（4B `{i32 0}`）都進
> `sub_A2C910`，一般對戰（`dword_11B687C==0 && mgr+5708==0`）會彈出 Game/Result 三層、重顯示 Room（`sub_805F10(room,1)`
> 設
> `room+1228=1`），客戶端隨即自動送 `8023`＋`6018` 完成回房同步。本伺服器統一以 **`8107{0}`** 收尾。

教學／AI 練習模式附屬 TCP（不再落入 `UNHANDLED`）：

- `8213`（0B，教學 `through.lub` 通關，`sub_998DE0`）→ **`8214` 4B `{i32 0}`**（`sub_5ECAA0` L257387 讀 `@0 i32` 並彈
  `T_MSG_TUTORIAL_REWARD`）。
- `8263`（**13B** `{i32 stage, i32 step+1, i32 sub, u8 op}`，`sub_99F5A0` L676064）→ **`8264`（0B no-op）**。本地
  handler 對非 13B 僅記 warning 仍回 0B ACK；loopback 覆蓋 12/14B 的本地行為且確認不改 match
  state。這不證明官服接受規則或 stock-client malformed path，外部語義仍未分類。
- `8802`（0B，練習／AI 離開或過場）→ **`8803`（0B no-op，`vtbl[81]=sub_978B20`）**。
- `4131`（0B，Host state 4 查詢）→ **`4132` 4B `{i32 0}`**（`sub_A383B0`：`res==0`
  無操作）；`6028`（12B）／`6029`（4B）僅記錄（無 S2C handler）。

## 10. 與 Lua 腳本及 UI vmethod 的界線（除錯重點）

在 `.c` 中搜尋 `"call_win"`、`"call_lose"`、`"call_endgame"`、`"call_overtime"`、`"mg_*"` 時，找到的是 `CLogicLayer_*` /
`CInterfaceLayer_*` 的 **虛函式或 Lua 呼叫點**（由 `6601`/`6602` 等 P2P handler 間接觸發），**它們本身不是 P2P switch
case**。
追蹤某個遊戲事件時，正確順序是：

1. 從 `tools/re/A25300.txt` 或 `inventory.json` 找 **P2P PID → handler VA**；
2. 在 handler 內看 `sub_C6F*` 讀取序列（即線上格式）；
3. 再看 handler 末尾呼叫哪個 layer vmethod / Lua `"call_*"`（即遊戲表現與 UI 更新）。
