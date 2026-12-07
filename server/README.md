# FreeStyle TW 2013-04-16 — 伺服器（登入／創刪角／大廳／房間／商城與技能／P2P 交握與 Relay／比賽結算／SQLite schema v2）

本目錄提供純 Python 3 標準函式庫（`asyncio`，無第三方依賴）實作的 TCP 伺服器、ENet 1.1 變體 UDP STUN 端點與對稱 NAT 透明 UDP relay；
TCP 加解密直接重用經 `objdump` 驗證的 [`tools/re/tcp_codec.py`](../tools/re/tcp_codec.py)，商品／技能／禁詞與資產完整性由 [`catalog.py`](catalog.py) 直接掃描倉庫內 811 個 `.pak` 建立。

> **目前範圍（第十四輪 R14 基準）**：
> 1. **認證與換服**：明文握手 `10/11/12`（嚴格 `len==0`＋單一總 deadline）→ 帳密登入 `1003/1004`（PBKDF2-HMAC-SHA256；每次登入輪替 `ticket37`＋`session_token`；即時重讀外部停權／GM ACL）→ **角色槽位（`6134→6135`＋`8498`、`6099⇄6100`）** → 頻道列表（`6008→6007`）→ 進頻道轉址（`15401→15402→6010→6009`）或模式頻道 `9184→9185`；Slot A/B/C 重連（`1023`、`1031`、`1003`）皆驗 token/ticket，未認證非白名單 PID 一律拒絕。
> 2. **真實創角與角色管理（M-16／M-18 主鏈）**：Win8→Win9 創角鏈 **`8716→8717`、`8051→8052`、`8043→8044`、`8036`（sub 0/1/2/5）→`8037`、`6201→8037{2,rc}`**，支援 `--no-auto-create-char`、`curse.txt`＋保留字／長度／符號校驗、特殊角色 Lv16 門檻與 NOCASE 撞名；**`8498` 刪角閘門＋`8038→8039` 刪角落盤**、**`6393` 輪播聚焦同步（不刪角）**、`8307→8308{120,0}`（非 PCBang）、`6211→6212{-1}`（解鎖鎖角 UI）、`8310→6222＋6220{0}`。
> 3. **大廳與社交**：按 `channel_id` 隔離的大廳（`6385→1024`）、`CObserverSystem` 場邊 3D 頭像生命週期（進房／進店送 `6017 op=3`，回大廳送完整 `op=1`）、大廳聊天（`type=0`，第 3 分頁 `type=12` 正規化）與每連線限流、雙向密語（`type=3`）、`/find` 193B `6039` 角色資訊卡（`@137` 帶等級與點數）、GM `40001` 白名單／DB 授權、GM `/announce` 跨層公告、大廳 GM `/kick`（`5503`）與 `/kickall`（`5507→5508`）、Lobby OnInit `6012→6011`、`6167→6168{-1}`、`7415` 降噪。
> 4. **道具商城／我的道具／技能商城／我的技能（M-11 主鏈 14 PID）**：獨立 `_SHOP_STAGES`（`itemshop/myitemshop/skillshop/myskillshop`），系統提示對店內改送 `5002 type=3`，不再誤收大廳廣播；`6061→6062`、`6063→6064`、`6065→6066`（15/頁，39B 永久 entry）、`6067→6068`（110B entry、60/包尾端追加，`@93=1` 顯示閘門）＋`6095→6096`、`6079→6080`（61B 彈窗／8B 錯誤）、`6069→6070`（官方 `{op,-1|coin@4,code@8}` 與舊格式無歧義相容；ItemShop 16B `{op,rc,code,-1}`；MyItem 同槽先脫後穿 `item_code` 鏈）；`6101→6102`、`6105→6106`（6/頁，36B entry）、`6107→6108`（前置未學 `-3`＋`req_id`）、`6113→6114`、`6115→6116`（18B＋8B×n，`min(20,5+extra_slots)`）、`6117/6119→6118`＋補推 `6116`。交易成功後補推 **`6077{0,sp,bp}`**＋`6011`，外觀變更對同大廳／同房重播 `6017 op=1`。
> 5. **房間生命週期**：房間列表（`8001/8029→8002`，20B begin `@12 list_mode=1` 房號游標翻頁，`8080` 排序、`8082→8083` 回聲）、開房／進房（`8005→8006`）、等 Room OnInit `6018/8023` 再推 `8024(105B)+6041+6033+6017`、房內／隊伍聊天（`type=9/4`）、`/invite`、`/kick`（`4006`）、換隊（`6020→6021`）、Ready（`15301→6017 op=2`，無 `15302`）、房長設定（`6040→6041`、`6031/6032→6033+8024` 保存 `game_type/sub_mode`、`6173→6176`、`6175→6174`、**密碼 `6053→6054` 17B＋`8002 @45` 明文同步**）、`/changeentrancepw`（`5505→5506`）、`/rt`（`40002`）。**所有離房回大廳路徑（Room／Result／Game `8007/4001/8063`）統一回 `4002{0}`**（不再使用 Game 無 handler 的 `8008` 或一般玩家必崩的 `8064`）。
> 6. **Stage 4 開局 P2P 交握與比賽結算**：`6022` → `32100→32101` → `32102→32103`（ENet UDP STUN，`pub_ip` 釘回 TCP 來源 IP）→ `32110` → `32106→32107`（打洞；雙向皆失敗時自動配置透明 UDP relay 重打洞）→ `32108→32109` → 最終 Host 評選 → Host `32112(@4=0)→32113`（5B 預打洞）→ 各 Client **`32114(22B)→state 6 ENet CONNECT→32115(8B)`** → 全員就緒才播 `6025{0}`。拒絕開局／交握取消回 `5002 type=9`＋**`6025{-8}`** 無彈窗解鎖；STUN/ENET 失敗回 `6025{-1}`、逾時／無回應回 `6025{-2}`。自然收尾（`7051→7052`、`6200`/`7012` 全員表決＋`--p2p-result-timeout` 保底）或 `--game-duration` → `8107{0}` 回房；**M-17 結算**以 `parse_7072` 驗 80B 戰績（`--request-stat-report` 可先在 `8107` 前推 `7071`），經 `--stat-collect-timeout` 寬限與 D-17 夾取後由 `_settle_match_now` 依 `settled_seq` 冪等入帳 EXP／等級（≤45）／BP／勝敗／統計並推 `6077`＋`6017`/`6011`；P2P Host 中離立即終局且 `abort=True` 不發獎。教學／AI TCP（`8213→8214`、`8263→8264`、`8802→8803`、`4131→4132`）亦已接線。
> 7. **持久化（M-14＋R13 schema v2）**：預設落盤 `server/data/fs_server.db`（SQLite WAL，`--no-db` 關閉），v1→v2 同事務遷移 `COLLATE NOCASE`；保存帳號密碼雜湊／GM／停權／獎盃／冠軍、全服唯一 `uid`/`char_id`、逐角色外觀（含 `skin`）、`bp/sp/exp/level`、持有道具（`item_uid≥100_000`，載入自動重鑄舊低號或跨角重複 uid）與已學／已裝技能、`extra_slots`、W/L、season、points、`play_time_sec`、`stat_totals(14)`、`stats22(22)`。即時與定期寫入皆以 `AccountSession.snapshot()`＋`asyncio.to_thread` 卸載（F-28），不覆寫外部 ACL 或既有 `ticket`；提供 `python3 -m server.storage` CLI 與遊戲內 `/passwd`、`/setgm`、`/ban`、`/unban`。
>
> 8. **R14 P2／M-19 精選主鏈與設定收口**：共用頻道房間排序及頁碼／游標切片；新版列表 `3001→3002` 支援四個 filter index（0=全房頁碼、1=候房游標、2=篩選全房游標、3=篩選候房游標；1/3 wait-only），每個 `3002` frame 後收 `3450{kind+1}` ack；新版建／進房 `3007→3008`、`8029` 新 tab 改安全刷新 `3002`，球隊 kind=1 不收一般房 increment，嚴守 D-19 不向新版頁籤送 `8002 subcmd=0`。Room quick-bag `5060→5061` 只允許非比賽中的穿／脫，外觀以 `6017 op=1` 刷新；房長觀戰 `8750→8751` 並同步 `8024 @92`（不從 `6018/8023` 反推 `8751`）；`6040{0}` 靜默 no-op。商城 GM op=1/4/5 即時補 `5002 type=3`、`6077`＋`6011`；另加入 `--channels-json`（1..10 筆驗證）、`--initial-bp/--initial-sp`、統一 45 級上限與 account UID floor。

> **尚未實作／待驗證**：① **M-15 真實 Windows 客戶端實測**（沙箱無 Windows/Wine）：創刪角 UI、商城四層彈窗與 `d13`/`b188`、密碼房本地 `strcmp`、Host 權威整場進場及 Result EXP 動畫／`PopupLevelup` 官方觸發鏈（D-15）；② M-11 送禮 `6073`／`6079{3}` 與期限裝；③ **F-19 殘餘**：Room GM `40001 op=4/5` 本地 mgr 即時刷新（店內 op=1/4/5 已補即時回執與 `6077`＋`6011`，Room op=1 已以 `6017 op=1` 刷新）；④ **F-20 殘餘僅 `room_filter` 未套用**；⑤ **M-19 其餘**：技能擴充槽 `6880..6897`、自動配隊／匹配／合作與特殊角色裝備分支。另有 M-16／M-18 其餘分支、M-10 好友／社團、M-12 其他模式與可選 RakNet `net_type=0` STUN、M-13 排行／信箱／任務。完整 **310** 個未處理常數 C2S PID 與 **27** 個記錄／降級 handler 對帳見 [`docs/08`](../docs/08-audit-gaps-and-hardcoding.md) §1.5。

## 檔案說明

| 檔案 | 行數（R14） | 內容 |
|---|---:|---|
| `protocol.py` | 2,270 | 經 VA／`.c` 行號驗證的封包 builder／parser：`ENCODING="cp950"` 與 Big5 安全截斷、帳號／角色命名校驗與 `char_name_error_code`、`OwnedItem`、`CharSummary`（EXP／`level_for_exp`、`MAX_CHAR_LEVEL=45`、可配置 `DEFAULT_NEW_CHAR_BP/SP`）、`ChannelInfo`（頻道數上限 10）、`RoomSummary`；新增新版大廳 `3001/3002`、`3007/3008`、`3450`、房間 `5060/5061`、observer `8750/8751` builders/parsers；創角／刪角、商城技能、`parse_7072`（80B）、`build_32100..32114`／`parse_32101..32115` 與 P2P codec |
| `catalog.py` | 452 | 掃描全 811 個 `.pak`：`itemshop.txt` ∩ `i<code>.bml`（XOR 0xFF）∩ 目標 `char_type` `<mesh>/<texture>` 0-missing → `ShopItem`（**2,133** 件；男 1,946／女 2,100）、`SkillDef`（**232** 筆：訓練 96／技能 56／freestyle 80）、`curse.txt`（**584** 詞）；`filter_items_for_char`、`channel_matches_kind` 與分頁／封包上限常數 |
| `fs_server.py` | 4,832 | `FreeStyleServer`／`ClientConnection`／`AccountSession`／`GameRoom`／`RoomMember`：`ServerConfig`（**49 欄全接 CLI**）、`--channels-json` 驗證、握手與滾動 XOR、`STAGE_ALLOW`／`PRE_AUTH_PIDS`、per-IP FIFO redirect、頻道隔離、共用房間排序／分頁／游標、`_SHOP_STAGES`、**105 個 `on_<pid>`**（104 靜態＋`on_32118`）、`_enter_game_now`、比賽結算與非阻塞 SQLite 存檔 |
| `storage.py` | 865 | SQLite WAL **schema v2**（v1 原地遷移＋`COLLATE NOCASE`、道具 uid floor `INITIAL_ITEM_UID=100_000`、帳號 UID floor `INITIAL_ACCOUNT_UID=1001`、交易式 reserve、PBKDF2-HMAC-SHA256、`load_acl`、`touch_auth=False` 保護 ACL 與 `ticket`、統一 DB timeout）與管理 CLI |
| `start_handshake.py` | 625 | `GameStartHandshake`：`32100..32115` 分階段收齊與 `seq` 校驗、`32103` 位址正規化（F-40）、最終 Host 評選（全員可達＞Open NAT＞可達數＞RTT＞上傳速率＞房長＞入房序）、雙向打洞失敗 relay 重打洞、實測打通位址優先、原子中止與錯誤碼分流（F-41） |
| `p2p_enet.py` | 352 | ENet 1.1 變體 UDP STUN／RTT（`ENetStunProtocol`）：40B/36B `CONNECT`/`VERIFY_CONNECT`、ch0 reliable 去重＋ACK、0.25s×12 重傳、28B `0xD1 '0'` echo；每 IP 限 16 half-open、全表 512（優先逐出 half-open）、half-open 5s／established 20s 分層回收（F-39） |
| `p2p_relay.py` | 234 | `P2PRelayManager`／`RelayPair`：每配對雙 ephemeral UDP socket 雙向透傳；非空白 IP 名單 fail-closed、`max_packet=8192`、pair 重用清零對端位址（F-39）、idle 回收與配對上限 |
| `test_smoke.py` | — | `unittest.IsolatedAsyncioTestCase` loopback 端到端測試（**32 個案例**：真實 TCP/UDP socket＋SQLite temp DB，由 `TCPPacketCoder` 客戶端視角驗證完整封包序） |

## 快速啟動

在**倉庫根目錄**執行（需要 Python 3.10+；型別標註使用 `int | None`）：

```bash
# 本機測試（預設綁定 0.0.0.0:10001，6009/9185 轉址填 127.0.0.1:10001，落盤 server/data/fs_server.db）
python3 -m server.fs_server

# 區網／另一台 Windows 機器連線：--advertise-ip 設為「客戶端連得到的伺服器 IP」
# 同時在 UDP 10002（預設 TCP port + 1）啟動 ENet STUN 供 32102 探測
python3 -m server.fs_server --host 0.0.0.0 --port 10001 --advertise-ip 192.168.1.100 -v

# 指定 GM 帳號（可重複；預設無人有 GM 權限；CLI 白名單字串需與登入帳號一致，或用 server.storage gm 寫入 DB）
python3 -m server.fs_server --gm-account admin01 --gm-account admin02

# 新帳號不自動建角，直接走真實 Win8/Win9 創角（M-16）；比賽結束主動推 7071 蒐集 7072（M-17）
python3 -m server.fs_server --no-auto-create-char --request-stat-report -v
```

> `-v` 會印出每個 C->S / S->C 的 PID 與 payload 長度；尚未支援的封包以 `UNHANDLED C->S pid=<id> len=<n> stage=<stage>: <hex>` 記錄，方便對照 `docs/appendix-tcp-c2s.md` 擴充。
>
> **防火牆／公網部署**：除 **TCP `--port`（預設 10001）**（及雙 Port 模式的 `--game-port`）外，須放行 **UDP `--p2p-port`（預設 TCP port + 1 = 10002）**；對稱 NAT relay 另需允許伺服器高位 UDP 出站／入站。STUN 公告 IP 不同於 TCP 時用 `--p2p-advertise-ip` 單獨指定。同一公網 IP 多人併發僅送 0B `6385` 進大廳時，非 loopback 採 fail-closed 回 `1024(-1)`（F-25／D-18②），外網多人同 NAT 建議使用 `--game-port` 雙 Port。

### 啟動客戶端與操作流程

`FreeStyleU_DEVM.exe` 不自行讀 `Option.ini`（由 `FSLauncher.exe` 轉成命令列，見 [`docs/06`](../docs/06-launch-channel-lobby.md) §1）。最直接的私服啟動方式：

```bat
FreeStyleU_DEVM.exe 127.0.0.1:10001
```

（遠端連線改為 `<伺服器IP>:<port>`，並與 `--advertise-ip` 一致。）建議移除玩家端自訂 `clientoption.opt`，維持 `m_Readybutton=0`、`m_Hsserverinterlock=0` 等預設全 0 旗標（H-26）。

1. **登入**：`register` 模式（預設）首次登入以輸入的密碼建立／綁定帳號（落盤 SQLite），之後密碼錯誤回 `1004(-3)`；停權回 `1004(-50)`（132B 自訂原因）。預設為新帳號建立一名初始角色（`--char-name`，初始 BP=5000、SP=0、資產齊全四件裝）；加 `--no-auto-create-char` 則以 0 角色開始。
2. **創角／選角／刪角**：選角畫面按「創造角色」走 Win8→Win9（體型、位置、身高、預覽、檢名、建立）；左右箭頭輪播送 `6393` 僅更新聚焦角色。刪角鈕在 `8498` 開放後送 `8038`，成功回 `8039{0,0,slot0}`＋重推 `8498`。
3. **進頻道與大廳**：點「多人連線」→ 頻道列表 → 雙擊開放且等級相符的頻道 → 斷線重連（Slot B `6385→1024`）進大廳；各頻道玩家、房間與人數完全隔離。
4. **商城／背包／技能**：大廳進 ItemShop／MyItemShop（`6061`）或 SkillShop／MySkillShop（`6101`）；購買先 `6079→6080` 開彈窗再 `6069→6070`＋`6077` 扣款入包；MyItem 同部位換裝由伺服器在單一 `6070` 鏈先脫舊再穿新；技能購買 `6107→6108`、裝卸 `6117/6119→6118`＋`6116`。返回大廳送 `6063→6064`（技能店內再送 `6101` 亦回大廳）。
5. **開房／進房與設定**：大廳開房（`8005{1}` 4B）或雙擊房間（密碼房由客戶端本地比對 `8002 @45`）；進房後房長可換圖（`6040`）、切 1v1/2v2/3v3（`6032`）、改房名（`6173`）／隊名（`6175`）／密碼（`6053` 或 `/changeentrancepw`）。
6. **開局與結算**：非房長可換隊（`6020`）；預設 `m_Readybutton=0` 不顯示 Ready 鈕，兩隊人數平衡時房長按「開始遊戲」→ `32100..32115` 交握 → `6025{0}` 進 `GamePlayGround`（要嚴禁單人 raw-packet 開局加 `--no-solo-start`）。打完由 Host `7051` 與全員 `6200`/`7012`（或 `--p2p-result-timeout`）觸發 `8107{0}` 回房並結算 EXP/BP/戰績；離房回大廳一律收 `4002{0}`。

## 已實作的封包對照

### 握手、登入、創刪角與轉址（Stage 1–2、M-16、M-18）

| C->S | S->C | 說明（對應客戶端 VA） |
|---:|---:|---|
| `10` / `12` | `11` | 明文握手與金鑰派生（`C71CC0`–`C73060`）；`10`/`12` 嚴格要求 `len==0`，整段共用 `--handshake-timeout`（H-28／F-22） |
| `1003` (246B) | `1004` (`77+8*cnt` B) | Login 層帳密登入（`sub_7117B0` L386118 / `sub_72AF20`）：`@70 char_name[15]`、`@85 pw[33]`、`@151 ticket37`、`@188` 16B 版本（預設 `A187FC0631150D53`，錯回 `-11`）；`1004 @4` 隨機 `session_token[21]`，`@39+8*cnt` 附**每次登入輪替**的 `ticket37[37]`，回前 ≤10 個頻道負載；錯密碼 `-3`、重複登入（`--reject-duplicate`）`-2`、停權 `-50`（132B）；Slot B 亦接受帶 token 的 `1003` |
| `1023` (230B) | `1004` (Login 77+B 或 Slot A 重連 20B) | 回 Slot A 重認證：先 `refresh_acl` 查停權，驗 `@209 session_token[21]` 與 `@151 ticket37`（偽造回 `-1`；帳號名 fallback 限 loopback／`--allow-insecure-reauth`）；`@70 char_name` 同步 `selected_char`；回 20B 相容格式，stage=`channel_select` |
| `1031` (172B) | `1024{0}`（或測試輔助 `1032`） | **M-04 勘誤**：真實客戶端僅於 `m_Hsserverinterlock=1` 的 **Slot C 換服**（`6082` handler `sub_620760` → `sub_6208C0` → `sub_620B10` L281396）送 `1031`：驗 `@4 acct[41]`、`@118 ticket[37]`、`@155 ver[16]`、停權後進大廳回 `1024{0}`；**真實創角不走 `1031`**（走下方 `8716..6201`） |
| `15001` (197B) | `1004` | 網頁啟動票證登入（`sub_728EC0` L395637）；`register/strict` 非本機 insecure 情境回 `1004(-3)` |
| `3407` (4B) | —（記錄） | 版本 MD5 檢查通過筆數（`sub_72BBB0` L396750）；目前只記錄不驗 MD5（M-13） |
| `6134` (0B) | `6135` (16B) ＋ **`8498` (24B)** | 角色槽摘要 `{char_cnt, can_create, acct_max_lv, flags}`（`sub_61E530` L280363），隨後推 `8498{0,0,0,1,0,0}`（`sub_5EEDF0` L258314）使刪角鈕可用（M-18） |
| `6099` (4B `{req_slot}`) | `6100` (`83+4n` B / 16B 空槽) | 角色槽資料（`sub_61E880` L280439）：`@47 char_type∈1..5`、**`@4` 原樣回聲 `req_slot`（`-1/0/1`）**（客戶端以 `wire_slot+1` 為 key），**不覆寫 `selected_char`** |
| **`8716`** (2B) | **`8717`** (`6+39n` B) | M-16 Win8 `CreateChar_Special1` 隊伍清單（`668030` → `669320`）：回 `[(300, "Normal")]` |
| **`8051`** (4B `<hh>`) | **`8052`** (`6+54n` B `<i23s3i7hB>`) | M-16 Win8 體型清單（`668100` → `668E70`）：`@53 u8 state`；`type=15` ChangeAvatar 僅 GM `state=1`，其餘 `state=2` 不可用 |
| **`8043`** (35B / 47B) | **`8044`** (104B `<26i>`) | M-16 基礎能力查詢（`668200` → `66A070`）：記入 `_pending_create`；`[0]=0`、`[14..25]` 為 12 項基礎能力並開 Win9 `CreateChar_2` |
| **`8036`** (24B / 34B / 73B / 20B) | **`8037`** (128B / `24+4n`B / 8B) | M-16 Win9（`662230` → `665170`）：`sub=0` 初始參數（`face=0`）；`sub=1` 3D 預覽重建 `{1,ctype,a,b,c,cnt,codes}`；`sub=2` 檢名（`@8 name[15]`、`@31 face_idx`、`@71 u16 sp_type`）→ `{2, char_name_error_code}`；`sub=5` 特殊角色資格 → `{5, allowed}`（`sub=3` 為死碼不處理） |
| **`6201`** (8B) | **`8037{2, rc}`** (8B) | M-16 最終建立角色（`button_character_top_create` `sub_663280`）：`rc=1` 成功關窗回 Channel 並 `save_async`；`-1` NOCASE 撞名、`-3` 非 4..14B、`-4` 禁詞／保留字、`-5` 非法字元、`-6` 特殊角未滿 Lv16、`-7` 空白、`-10` 滿 3 槽 |
| **`6393`** (19B) | —（無 S2C handler） | **M-18 勘誤**：`button_character_left/right` → `61E2E0(1/2)` → **`sub_615380` L277176** 送 `{flag@0, char[15] name@4}`，**僅為輪播聚焦通知**；伺服器只同步 `selected_char`，**絕不刪角、不回包** |
| **`8038`** (15B name) | **`8039`** (12B `<3i>`) ＋ **`8498`** | M-18 刪除角色（`sub_623B20` → `sub_622260` L282018）：成功回 `{0,0,slot0}`（客戶端以 `slot0+1` 刪槽），即時 `save_async` 刪列、修正 `selected_char` 並重推 `8498`；失敗回負值（`CHAR_016/033/019/036`） |
| **`8307`** (4B `{120}`) | **`8308`** (**8B** `<2i {120, 0}>`) | M-18 PCBang 查詢（`622260` 刪角成功尾段、`PopupCash` mode4 `78EA10` → `sub_623090` L282445）：`@4=0` 清 `mgr+6596` 非網咖旗標（**非舊版 4B**；靜態 `min_len=26393` 為分析器誤判） |
| **`6211`** (動態長) | **`6212`** (`{-1}`＋名稱) | M-18 角色鎖請求（`618C30` → `6242B0`）：本服不開放鎖角，回 `-1` 恢復 `button_charlock` |
| **`8310`** (0B) | **`6222`** (≥32B) ＋ **`6220{0}`** (4B) | M-18 休眠／VIP 補給查詢（`623CA0` → `5EC360`／`5EC410`）：回 points/trophies＋空徽章與歸零摘要（未發放獎勵） |
| `8740` (0B) | — | 點「多人連線」附帶通知（`sub_623310`） |
| `6008` (4B `{tab}`) | `6007` (`8+78*cnt` B) | 頻道列表（`sub_631400` → `sub_6321D0`）：`max_load@49>0`、`is_open@63!=0` |
| `15401` (41B) | `15402` (4B `{1}`) | 進頻道預檢（`sub_6316D0` → `sub_6317E0`）；實際閘門在 `6010` |
| `6010` (21B) | `6009` (39B / 錯誤 4B) | 進頻道寫 Slot B（`sub_6320D0` → `sub_61FB00`）：先驗認證與即時停權；未知頻道／無角色／停權 `-2`、關閉 `-30`、等級不符 `-23`、人數滿 `-1`（F-32） |
| `9184` (8B) | `9185` (24B) | 模式／頻道進場寫 Slot C（`sub_5FBF60` / `sub_617820`） |
| `6121` (0B) | `6122` (4B `{u32 1}`) | 換服第一步（`sub_5E9510` L255443 要求 `1`） |
| `6081` (4B) | `6082` (4B `{u32 1}`) | 換服確認；**切 `switching` 前先對大廳廣播 `6017 op=3`**（F-30），客戶端收後主動斷線重連目標 Slot |
| `20000` (0B) | `20001` (0B) | 心跳回覆 |
| `20002` / `32118` | —（WARNING log） | 客戶端 error.log／DirectX 報告與發送失敗回報 `{u16 orig_pid, u32 res, u32 wsa_err}`（`sub_C72940` L1025026） |

### 大廳、聊天與 GM

| C->S | S->C | 說明 |
|---:|---:|---|
| `6385` (0B) | `1024{0}`（錯誤負值）＋ `6017` | 新連線進大廳（`sub_624070`）：先 `refresh_acl` 查停權（`-3`）與空角色（`-3`）、`_bind_account` 失敗（`-2`）；非 loopback 同 IP 多帳號 pending 時 fail-closed `-1`（F-25）；對同頻道大廳廣播完整 `6017 op=1` |
| `6016` (4B) | `6017` (`op=0→1×N→4`) | 重拉本頻道大廳玩家列表（`sub_B0BE80` L847941；**只含實際在大廳者**，不含房內／店內／switching）；離線／進房／進店以 `op=3`(23B) 移除 |
| `6012` (4B) / `6167` (0B) / `7415` (4B) | `6011(@0==1)` (`87+4n` B) / `6168{-1}` / —（debug ack） | Lobby OnInit（`sub_6EE640`）：`6012` 限 Lobby，回本人等級、`@51 ch.bp`、`@55 ch.sp`、`char_type`、`face`、catalog 過濾後已穿 ItemCode（M-03）；`6167` 無師徒回 `-1`；`7415{-1}` 無 S2C handler，純降噪（F-27） |
| `5001` | `5002` | 大廳 `type=0`（第 3 分頁 **`type=12` 正規化為 `0`**，F-35）、房間／比賽 `type=9` 全房、`type=4` 同隊、密語 `type=3`（15B 目標）；每連線 `--chat-min-interval`（預設 0.35s）限流；`build_5002` 以 Big5 安全邊界截斷 999B（F-21） |
| `6038` (17/21/25B) | `6039` (193B 或 1B) ＋ `5002` | `/find` 與「我的資訊」（`sub_711E40`：`@0 u16 sub`，`sub=0` 名字在 `@2`）：**Lobby** 回 193B `6039`（`870320`；`online@47`、`@137 <HHiHii>`＝`(0, level, 0, 0, pt, pt)`，帶入逐角 W/L 與 22 項非負戰績）＋`5002 type=0` 位置，查無回 1B `{0}`；**Room** 只用 `5002 type=9`（**Room `6039` 是 4B map_id，絕不可混送**） |
| `40001` (12B) | `40000` (8/12/16B)（＋`6017 op=1`） | GM `op=1` 等級（夾 `1..45`，用 `dataclasses.replace` 保留全欄位）、`2` 獎盃、`3` 冠軍、`4` BP、`5` SP、`6..11` 提示；須 `--gm-account` 或 DB `is_gm`。`op=1` 在 Lobby／Room 廣播完整 `6017 op=1` 刷新等級（F-19）；**注意 `40000` 僅 Lobby 註冊**，非 Lobby 層本人本地數值待回 Lobby 或下次 `6077`/`6011` 同步 |
| `5503` (15B) | 房內：`4006` (30B)＋`6017 op=3`；大廳：系統提示＋斷線 | `STAGE_ALLOW={"lobby","room"}`（R12 F-38）：房內限房長 `/kick`，被踢者自送 `8007` 後收**單一 `4002{0}`**；大廳限 GM（Lobby 無 `4006` handler），踢同頻道非 GM 目標 |
| `5507` (0B) | `5508` (4B `{1\|0}`) | GM `/kickall`（P1-A F-27）：驗 `_is_gm()` 踢同頻道所有非 GM 連線；非 GM 回 `0`＋系統拒絕提示 |
| `8080` (4B) / `8082` (4B) | `8081` (4B) / `8083` (12B) | 房間列表排序（`1` 可進房優先、`2` 人數降冪、`3` 地圖、其餘房號）實際影響 `8001` 與游標分頁；`8082` 回聲 3×i32（**`room_filter` 目前只存未用**，F-20／H-09） |
| `/announce`、`/passwd`、`/setgm`、`/ban`、`/unban`（經 `5001`） | 分層 `5002` | 以 `parts[0]` 精確比對（`/banana` 不誤吞）；`/passwd` 在廣播前攔截防洩漏；系統提示依層送 Lobby `0`／Room·Game `9`／**商城四層 `3`**（D-05／F-19）；`/ban` 含對自己送通知後乾淨斷線 |

### 商城、我的道具、技能商城與我的技能（M-11 主鏈）

| C->S | S->C | 說明 |
|---:|---:|---|
| `6061` (4B `{0\|1}`) | `6062{0}` ＋ `6011`（ItemShop 再推 `6096`） | 切 ItemShop(0)／MyItemShop(1)；允許 Lobby↔ItemShop↔MyItemShop 直切（`_LOBBY_OR_SHOP`），離開大廳頭像（`op=3`） |
| `6063` (4B) | `6064{0}` ＋ `6011`（＋大廳重掛 `op=1`） | 道具店返回大廳 |
| `6065` (12B `{kind,page,0}`) | `6066` (16B hdr＋≤15×39B＋1B `b188`) | 我的道具分頁（`sub_749330`）：已穿優先、uid 降冪；永久 entry `@0 uid(≥100000)`、`@4 code`、`@14 equipped`、`@18 period_type=0`、`@34=0` |
| `6067` (12B `{gender,kind,0}`) | `6068` `{1,g}` → `{0,g,cnt,cnt×110B}`×N → `{4,g}` | 商城清單（`sub_6D49D0`）：每包 60 筆（協定上限 74）**尾端追加**；`@4 kind`、`@16` 主 code、`@49` 卡片幣別（`0=SP,1=BP`）、`@53` 價格(>0)、`@69=-1`、`@77` 已購、**`@93=1` 顯示閘門（R13 勘誤，非 `@89`）**、`@105=0` |
| `6095` (0B) | `6096` (`{2,cnt,cnt×(code,1)}`) | ItemShop 已購標記（`sub_6DCA00`） |
| `6079` (8B `{op(2\|8),code}`) | `6080` (61B / 錯誤 8B) | **購買第一段**（`6D5020` → `ItemPopup::6B5DB0`）：不送回覆彈窗不會開；`opt{coin_opt(0=BP,1=SP), -1, price, 0, 0}`＋尾 `mode=-1`；未知道具 `-1`、等級不足 `-2` |
| `6069` (17B+ 自購 / 8B·12B·16B MyItem) | `6070` ＋（數值或外觀變更）`6077`＋`6011`／`6017 op=1` | **官方自購** `{op(2\|8)@0, -1\|coin@4(0=BP,1=SP), item_code@8, u8 color@12, i32 opt_cnt@13, ...}`（無歧義相容 `{op,code@4,coin@8}`）；**ItemShop `6070` 固定 16B `<4i {op,rc,item_code,-1}>`**；**MyItem** 穿 `{0,uid,-1,-1}`／脫 `{1,uid}`／賣 `{4,uid}`／預覽脫 `{11,code,slot}` → 鏈式每步 **`<3i {op,rc,item_code}>`**＋op≤1 附 `{u8 eq,u8 b188}`，**同 `<channel>` 先脫舊再穿新**，尾 `-1` |
| `6101` (4B `{0\|1}`) | `6102{0}`（店外另補 `6011`；店內再送則回大廳） | 切 SkillShop(0)／MySkillShop(1)；已在技能店內收到 `6101` 時返回大廳 |
| `6105` (8B `{kind,page}`) | `6106` (16B hdr＋≤6×36B `<9i>`) | 技能商店分頁（`sub_8576F0`）：`{type,id,sp,bp,trophy,req_lvl,0,0,0}` |
| `6107` (12B `{type,id,coin}`) | `6108` (12B；`-3` 為 16B 附 `req_id`) ＋成功推 `6077`＋`6011` | 購買技能／訓練（`sub_858540`）：`coin 0=BP,1=SP,2=獎盃`；驗等級、前置 `req_id`、重複學習與 `MAX_OWNED_SKILLS=200` |
| `6113` (4B `{kind}`) | `6114` (4B cnt＋cnt×16B) | 我的技能清單（`sub_75F860`） |
| `6115` (4B `{kind}`) | `6116` (**18B** `<2i3hi>`＋n×8B `{type,id}`) | 已裝技能槽（`sub_762260` `dword_11B6820==0` 精簡分支）：槽數 `min(20, 5+extra_slots)` |
| `6117` (8B) / `6119` (8B 全卸或 12B 單卸) | `6118` (12B；`-3` 為 16B) ＋成功補推 `6116` | 裝／卸技能（`766960`／`766A90` → `763580`）：驗前置已裝（`-3`＋`req_id`）、槽位上限（`-2`）；**客戶端不主動重拉槽位表，必須補推 `6116`** |

### 房間生命週期、開局交握與比賽結算（Stage 3–4、F-20/26/27、M-17）

| C->S | S->C | 說明 |
|---:|---:|---|
| `8001` (8/12B) / `8029` (12/16B) | `8002` (`0` **20B** → `1` 101B×N → `4` 4B) | 房間列表串流（`sub_719430`）：`subcmd=0` 打 `{0,0,club_tab@8,list_mode=1@12,page@16}`（F-31，修復 `room_no>=10` 隱形）；`filter=1` 以排序後房號游標翻頁；社團大廳 `8029` 共用同一串流；從房間回大廳重同步僅含大廳玩家的 `6017` |
| `8005` (4B `{1}` 或 8B `{0,room_no}`) | `8006` (13B)（＋大廳 `8002`、`6017 op=3`） | 開房／進房（`sub_708AE0`）：房滿／比賽中／不存在回 **`-1`**（比賽中另附大廳 `5002 type=0` 說明；`-2` 保留給強退再進，F-32）；已在房內重送拒絕；對大廳 peers 送 `6017 op=3` 撤場邊頭像（F-37） |
| `6018` (4B) / `8023` (4B) | `8024` (**105B**) ＋ `6041` ＋ `6033` ＋ `6017` (`op=0/1×N/4`) | **等 Room OnInit 主動詢問才推房間狀態**；新成員以 `6017 op=1` 廣播同房 |
| `6034` / `7302` (4B) | — | Room OnInit 附帶查詢，客戶端無對應 S2C handler |
| `6020` (4B `{team}`) | `6021{0}` ＋ 廣播 `6017 op=2` (43B) | 換隊並重排槽位（`sub_80E3B0`） |
| `15301` (0B) | 廣播 `6017 op=2` (`@27=ready`) | 切換 Ready；**無 `15302` handler** |
| `6040` (4B `{±1}`) | 廣播 `6041{map_id}` ＋ `8002(2)` | 房長限定、未開局：方向切換 `(1..8,10..17)` 循環（`sub_82DAF0`） |
| `6031` (4B) / `6032` (8B/16B) | `6017 op=2`×N（變更人數時）＋ `6033` (24B) ＋ `8024` (105B) ＋ `8002(2)` | 房長限定、未開局：`@12 max_players∈{2,4,6}`；**R13 F-20** 保存 `@4 game_type`（16→0，夾 0..7）與 `@8 sub_mode`（夾 0..15），`6033` 打 `{1,0,0,max_players,flag@16,sub_mode@20}`（F-34） |
| `6173` (33B) / `6175` (33B) | `6176` (33B)＋`8002(2)` / `6174` (41B) | 房長改房名（`83BB30`）／隊名（`83B980`） |
| **`6053`** (17B / 21B) | 廣播 **`6054` (17B `char[17]`)** ＋ `8002(2)` | **F-26**：房長 `button_change_pass`（`81BD40` → `836CC0` L511976，**無 rc**）；明文密碼同步至 `RoomSummary @45`，由客戶端 `RoomJoin` 本地 `strcmp` 把關（D-18①） |
| **`5505`** (17B) | **`5506{1\|0}`** ＋（成功）`6054`＋`8002(2)` | **F-27**：`/changeentrancepw`（`702D30` → `722670`）；房長限定且未開局，效果同 `6053` |
| **`40002`** (15B) | `6174`＋`8002(2)` 或分層 `5002`（無 `40003`） | **F-27**：`/rt`；房長於等待中重播房名／房態刷新卡住客戶端；否則須 GM，可將同頻道店內（`6064{0}`）或房內／比賽目標拉回大廳 |
| `4003` (16B) | 受邀者 `5002 type=3` ＋ 邀請者系統回覆 | `/invite <角色名>`：同頻道大廳玩家以悄悄話收到房號（原生彈窗 `3505/3506` 屬 M-10） |
| `6022` (4B) / `6026` (8B) | `32100..32114` 交握 → `6025{0}`；拒絕／中止見右 | 房長開局（`sub_812240(1)`）：非房長／未平衡（`--no-solo-start`）／未 Ready（`--require-ready`）對房長回 `5002 type=9`＋**`6025{-8}`** 無彈窗解鎖 `Room+1853`（F-33／F-41）；交握失敗回 `5002`＋`6025{-1}`（STUN/ENET）或 `{-2}`（無回應／逾時）；交握中房長 `6046` 取消或房員離房回 `5002`＋`6025{-8}` |
| `32101`/`32103`/`32107`/`32109`/`32113`/`32115` | `32100`(12B)/`32102`(22B)/`32110`(213B)/`32106`(`8+51k`)/`32108`(8B)/`32112`(44B)/`32114`(22B) | Stage 4 控制交握（`FSGameStartProcessMgr` `0x11B1930`；`net_type=2` ENet）；`32103` `pub_ip` 釘回 TCP `peer_ip`、`loc_ip` 僅留私網／CGNAT／同 IP（F-40）；雙向打洞皆 0 自動配 relay 重送 `32106`；Host `32113`＋全 Client `32115` 收齊才 `_enter_game_now` 播 `6025{0}`（完整佈局見 [`docs/03`](../docs/03-p2p-transport.md) §1） |
| `6024` / `32117` / `6197` | —（僅記錄） | Game 進場查詢、初始化遙測、60s keepalive；**不可重送 `6025`** |
| `4015` (0B) | `4016{1}` (4B) | 球局內 MVP／介面投票解鎖（`sub_A2E430`：清 `render+2357`，不送 67B MVP 資料） |
| `7051` (4B) / `4131` (0B) / `6085` / `6028` / `6029` | `7052` (0B) / `4132{0}` / —（記錄） | Host 正規時間結束（state 2→13）、Host state-4 no-op 查詢、開球 seed 與模式事件 |
| `6200` (0B) / `7012` (4B `{1}`) | （收齊或保底）→ 見下方 `8107` 結算鏈 | Result「回房間」／Host state 14 完成表決；Host 完成後啟動 `--p2p-result-timeout` 保底 |
| **`7072`** (**80B** `<14i f 5i>`) | （結算入帳後）`6077` ＋ `6017 op=1`／`6011` | **M-17／D-17**：`--request-stat-report` 時由 `7071` 觸發（`sub_A2A940` L744542–744583）；嚴格驗長度、拒 NaN/inf 與越界值，每局每人收一次；`_settle_match_now` 依 `settled_seq` 冪等夾取後入帳 EXP／等級（≤45）／BP／W-L／season／points／`play_time_sec`／14＋22 項統計，非空入帳才 `save_async`＋推送 |
| （伺服器主動） | ［可選 `7071` 0B］→ **`8107{0}`** (4B) | `end_room_game`：取消交握與計時器、釋放 relay、重排槽位、清 `ready`、大廳 `8002(2)`；非 `abort` 且 `stat_collect_timeout>0` 時於寬限窗後結算。客戶端 `sub_A2C910` 回 Room 設 `room+1228=1` 並自送 `8023`/`8710→8711`/`6018` 重同步；P2P Host 中離、剩 ≤1 人或空隊自動終局（Host 中離 `abort=True` 不發獎，F-18） |
| `8007` (4B) / `4001` (8B) / `8063` (0B) | **一律 `4002{0}`**（＋房內 `6017 op=3`／房長交接 `op=2`、大廳 `8002`＋完整 `6017 op=1`） | **R12 F-36／F-37**：Room、Result（`7012` 後 `4001`/`8007`）、Game `button_exit`（`4001{1,0}`）、觀戰 `8063` 全部統一回 `4002{0}`（Game `sub_A28430` L744070 → `982FE0` → `936830`）；**停用 `8008`（Game 無 handler）與 `8064`（一般玩家 `0x596B4D` NULL 必崩）**；回大廳對 peers 送完整 `op=1` 而非無效的 47B `op=2`；同送 `4001`＋`8007` 由 `_leave_current_room` 冪等吸收 |
| `8213` / `8263` (13B) / `8802` | `8214{0}` / `8264` (0B) / `8803` (0B) | 教學／AI 關卡收尾 no-op ack（未記教學進度或發獎，M-13） |

### 單 Port 與雙 Port 模式

- **單 Port（預設）**：`6009`／`9185` 直接指回 `--advertise-ip:--port`。每次換服客戶端關閉舊 socket 並重新 `10/11/12`；每個來源 IP 維護 **FIFO `PendingRedirect` 佇列**（`--redirect-ttl` 預設 60s），每次 `_do_login` 輪替 `ticket37`＋`session_token` 並作廢該帳號舊 redirect（F-17）。`1003`（攜帶憑證時）／`1023` 依 `session_token → ticket37 → account`（帳號名 fallback 僅 loopback 或 `--allow-insecure-reauth`）領取對應 entry。
  - 殘餘限制：`6385` 為 **0B** 無憑證；非 loopback 同 IP 有多筆不同帳號未決 redirect 時 fail-closed 回 `1024(-1)`（F-25／D-18②），外網同 NAT 多人建議雙 Port。
- **雙 Port**：加 `--game-port 10003`（注意勿與 UDP `--p2p-port` 衝突）時，Login/Channel 聽 `--port`，大廳（Slot B/C）轉址至 `--advertise-ip:--game-port` 另開 listener。

### CLI 參數總表（`ServerConfig` 49/49 欄＋`--no-db`／`-v`）

以下預設值直接對應 `build_arg_parser()`；`main()` 對超時與上限另做下限／上限夾取。

| 分類 | 參數（預設） | 說明 |
|---|---|---|
| 監聽與轉址 | `--host` (`0.0.0.0`)、`--port` (`10001`)、`--advertise-ip` (`127.0.0.1`)、`--game-port` (`None`) | TCP bind、Login/Channel port、寫入 `6009/9185` 的 IP、選配獨立大廳 port |
| 版本與登入政策 | `--client-version` (`A187FC0631150D53`)、`--no-strict-version`、`--reject-duplicate`、`--allow-insecure-reauth`、`--redirect-ttl` (`60.0`) | 16B ASCII 或 `0x`+32hex；關閉版本 `-11` 檢查；重複登入回 `-2` 而非踢舊線；開放非 loopback 無 token fallback；redirect 有效秒數 |
| 角色與創角 | `--char-name` (`TestPlayer`)、`--no-auto-create-char`、`--no-lobby-avatar`、`--initial-bp` (`5000`)、`--initial-sp` (`0`) | 初始角色名（≤14 CP950 bytes）；新帳號 0 角色走 M-16 創角；設定新角起始 BP/SP；不生成大廳 3D 頭像（房間名單不受影響） |
| 頻道（H-02/H-20） | `--channels-json` (`""` 使用預設) | 載入 JSON list 或 `{"channels":[...]}`；啟動驗證 1..10 筆、ID 唯一且為正數、CP950 名稱 ≤40B、`max_load>=1`、`1<=min_level<=max_level<=45`；`1004` 與 `6007` 共用同一份頻道表 |
| 房間與開局門檻 | `--room-size` (`6`，可選 `2/4/6`)、`--map-id` (`1`)、`--no-solo-start`、`--require-ready`、`--game-duration` (`0.0`) | 開房預設人數／地圖；要求兩隊非空且平衡；額外要求非房長 `15301`（**僅限 `clientoption.opt` `m_Readybutton=1`**）；>0 秒自動 `8107` 回房（以 `game_seq` 防舊計時器誤殺） |
| GM | `--gm-account ACCOUNT`（可重複，預設空） | 允許 `40001` 與 GM 斜線指令；亦可用 `server.storage gm`／`/setgm` 寫 DB |
| 連線資源與聊天 | `--handshake-timeout` (`10.0`)、`--idle-timeout` (`180.0`)、`--max-c2s-payload` (`16384`)、`--chat-min-interval` (`0.35`) | 明交握整段 deadline（下限 0.1s）；幀頭閒置秒數；加密 C2S 讀 body 前上限（下限 1024，超過即斷線；body 另有 `min(idle,10s)` 上限）；每連線發言最小間隔（`0` 關閉，GM 指令不受限） |
| P2P 後端與 STUN | `--no-p2p-handshake`、`--p2p-net-type` (`2`)、`--p2p-port` (`--port+1`，`-1` 關閉)、`--p2p-advertise-ip` (沿用 `--advertise-ip`)、`--p2p-bw-kbps` (`128`) | 跳過交握僅供 TCP 測試；僅支援 `2`=ENet（H-18）；UDP STUN port；`32102` 公告 IP；`32108` 上傳探測 kbps |
| P2P 各階段超時（H-13） | `--p2p-init-timeout` (`8.0`)、`--p2p-stun-timeout` (`12.0`)、`--p2p-punch-timeout` (`10.0`)、`--p2p-speed-timeout` (`5.0`)、`--p2p-host-timeout` (`10.0`)、`--p2p-client-timeout` (`16.0`)、`--p2p-result-timeout` (`45.0`) | 分別等待 `32101`／`32103`／每輪 `32107`／`32109`／Host `32113`／Client `32115`（皆下限 0.1s）；`p2p-result-timeout` 為 Host 完成後等待全員按回房的保底（`0` 關閉） |
| UDP Relay | `--no-p2p-relay`、`--p2p-relay-max-pairs` (`256`)、`--p2p-relay-idle-timeout` (`180.0`，下限 `10`) | 雙向打洞失敗時的透明中繼開關、全服配對上限（每對 2 socket，下限 1）、無流量回收秒數 |
| SQLite 與密碼 | `--db-path` (`server/data/fs_server.db`)、`--no-db`、`--auth-mode` (`register`／`open`／`strict`)、`--pbkdf2-iters` (`120000`，下限 `1000`)、`--save-interval` (`5.0`) | DB 路徑（`:memory:` 可用）；純記憶體；首次綁密碼／不驗密碼（僅開發）／拒絕未預建帳號；KDF 迭代（`to_thread`）；定期 `flush_dirty_async` 間隔（`0` 只靠即時存檔與關機 flush） |
| 比賽結算與 D-17 夾取（R13） | `--stat-collect-timeout` (`2.0`，夾 `0..3.0`)、`--request-stat-report`、`--max-match-play-sec` (`900.0`，下限 `60`)、`--max-match-team-score` (`200`，下限 `10`)、`--max-stat-per-min` (`8.0`，下限 `1.0`) | `8107` 前後收 `7072` 寬限秒數（`0` 不結算）；先在 `8107` 前推 `7071` 請客戶端回報；單場可計上場秒數上限（另受實際牆鐘×1.5+15s 限制）；單隊可計得分上限；每分鐘單項數據上限（得分為 3×cap，Host 自貢獻另受 2×cap 削頂） |
| 日誌 | `-v` / `--verbose` | DEBUG 級封包與 `UNHANDLED` hex 記錄 |

### 帳號管理與遊戲內指令（M-14／F-23／F-25）

```bash
# 列出帳號（uid、GM/BANNED/NO_PW 旗標、角色、等級與 BP/SP）
python3 -m server.storage list
# 預建帳號並設定密碼（省略 --password 會以 getpass 隱藏輸入並二次確認；帳號名同樣驗保留字與非法字元）
python3 -m server.storage passwd myaccount --create
# 變更密碼 / 授予或移除永久 GM / 停權與解封（WAL 下運行中執行，於下次登入、換服入口或 GM 檢查即時生效）
python3 -m server.storage passwd myaccount
python3 -m server.storage gm myaccount            # 加 --revoke 移除
python3 -m server.storage ban myaccount --reason "違規停權"
python3 -m server.storage unban myaccount
```

遊戲內：`/passwd <新密碼>`（任何玩家改自己的密碼；即使在密語頁輸入也在廣播前攔截）；GM 另可用 `/setgm <帳號> <0|1>`、`/ban <帳號> [原因]`（線上目標立即斷線）、`/unban <帳號>`、`/announce <訊息>`、`/kick <角色名>`、`/kickall`、`/rt [角色名]`。帳號名與角色名於 schema v2 採 **`COLLATE NOCASE`**，查名與內部索引以 `casefold()` 比對，顯示名稱保留原大小寫。

> **名稱與編碼**：`char[15]` 含 NUL 上限 **14 CP950 bytes**（Big5 中文最多 7 字）；`CharSummary.__post_init__` 與 `truncate_cp950_bytes` 不截半個雙位元組字，確保 `6100`／`6009`／`6017`／`5002` 名稱位元組一致。自動建角撞名以 CP950 byte 安全後綴處理，兜底 `Plr{uid}` 恆 ≥4B；真實創角走 `char_name_error_code`（4..14B、`curse.txt`＋`guest*`/`System`/`Unknown` 保留字、禁 `?`／控制字元／`/\:*?"<>`｜等）。

## 執行自動化測試

```bash
# 加解密單元自測（含 tamper / replay / 邊界長度）
python3 tools/re/tcp_codec.py

# 伺服器 TCP/UDP loopback 端到端測試（R14 共 32 項，不需啟動外部服務；以 `-W error::ResourceWarning` 執行）
python3 -W error::ResourceWarning -m unittest server.test_smoke -v
```

涵蓋 **32 個案例**（多數 TCP／SQLite 案例以 `p2p_handshake=False` 加快；`test_stage4_p2p_start_handshake` 與 `test_stage4_symmetric_nat_udp_relay` 使用真實 UDP ENet STUN／relay 與完整 `32100..32115`）：

1. `test_full_login_char_channel_lobby_flow`：握手 → 心跳 → `1003/1004`（101B、隨機 `session_token`）→ `6134/6135`＋`8498` → `6099⇄6100`（回聲 `req_slot`、`char_type∈1..5`）→ `8740` → `6008/6007` → `15401/15402` → `6010/6009` → 換服 `6385/1024` → `8001/8002`（begin `@12==1`）→ `6017` → 25 次心跳滾動金鑰同步 → `6016/6017`。
2. `test_channel_9184_slot_c_and_back_to_slot_a`：`9184/9185` Slot C → 大廳 → 回 Slot A 以真實 token/ticket `1023` → 20B 相容 `1004`。
3. `test_version_and_char_errors`：版本錯 `-11`；未知頻道 `-2`、關閉 `-30`、等級不符 `-23`；`1031` 測試輔助分支重名 `-3`；`6099{-1}`/`{0}` 回聲與不覆寫 `selected_char`。
4. `test_multi_client_lobby_presence_chat_and_gm`：雙客戶端互見 `6017 op=1`、繁中聊天、密語、未授權 GM `{op,0,0}`、授權後 `40001/40000` 與 Lobby `6017 op=1` 等級刷新、離線 `op=3`。
5. `test_room_lifecycle_two_clients`：開房（`8024` 105B、`@86 max_players`）→ 進房 → `type=9/4` 聊天隔離 → 換隊 → Ready（無 `15302`）→ 非房長 `6022` 拒絕、`6046` 不誤開局、`--require-ready` 拒絕（房長收 `6025{-8}` 解鎖）→ 開局 `6025{0}` → 房長移交與空房刪除。
6. `test_room_solo_start_and_join_errors`：不存在／房滿 `-1`、比賽中 `-1`＋說明、`--no-solo-start` 拒絕解鎖；`8007`＋`4001` 雙發冪等 → `4002{0}`、房長移交、空房 `8002 op=3/4`、回大廳 `op=1` 重掛。
7. `test_lobby_oninit_sync_and_cursor_paging`：`6012→6011(@0==1)`、`6167→6168{-1}`；12 間房（含 `room_no=10..12`）`list_mode=1@12` 游標上下頁；`8082→8083`、`8080 sort_key=1`、`8029`。
8. `test_redirect_token_isolation_and_char_sync`：同 IP Alice/Bob FIFO 隔離、偽造 token `1023→1004(-1)` 不消耗佇列、Slot B `1003`、Slot A `1023 @70` 選角同步、Carol Slot C `1031→1024{0}`、TTL 過期後有效 token 續接。
9. `test_game_end_return_to_room_and_lobby`：Game 查詢封包不多回包、`4015→4016{1}`、Game `/announce` 分層（Game `9`／大廳 `0`）、`8107{0}` 回房重同步再開局、比賽中 `4001{1,0}`→**`4002{0}`**（非 `8064`）＋大廳完整 `op=1`＋殘局自動 `8107`、`--game-duration`。
10. `test_channel_isolation_room_settings_and_kick`：ch1/ch2 完全隔離；非房長拒改；`6040`、`6173`、`6032` 1v1（`8024 @86==2`）；房滿 `-1`；跨／同頻道 `/invite`；Room `/find` 用 `5002 type=9`、Lobby `/find` 193B／1B `6039`；`/kick` `4006` → 被踢者 `8007` → 恰一次 `4002{0}`＋大廳 `op=1`。
11. `test_split_port_mode`：`--game-port` 獨立大廳埠轉址與進場。
12. `test_char_sync_6011_and_starter_assets`：`build_6011` 逐欄位與 `@43/@59/@73=0`；catalog 三重過濾（保留 `sub_8F6090` **30** 個特效豁免）、全 811 `.pak` 驗 `c0.bml` 與男女初始四件裝 0-missing；GM 改 BP/SP 後 `6012→6011` 即時反映。
13. `test_stage4_p2p_start_handshake`：3 人 2v1 builders/parsers 邊界 → 真實 UDP ENet `CONNECT/VERIFY_CONNECT`＋5 次 STUN echo（`0x0A` 不回應）→ `0x0A '1'/'2'` 打洞與 `'a'` 測速 → 可達性優先重選 Host（第二次 `32110`）→ Host `32112 @4=0`＋5B 預打洞 → Client `32114` 同 socket 真實 ENet 連 Host bot → `6025{0}`；交握中離房原子取消、錯誤／逾時 `6025{-1/-2}` 解鎖。
14. `test_game_tcp_result_return_and_tutorial_acks`：`6085`、`7051→7052`、`4131→4132{0}`、`6028/6029`、`8213→8214`、`8263→8264`、`8802→8803`；僅 Host 完成由 `--p2p-result-timeout` 收 `8107`、全員 `6200/7012` 立即回房；`8063`→**`4002{0}`**＋殘局 `8107`。
15. `test_stage4_symmetric_nat_udp_relay`：雙向 `recv_cnt=0` → 自動配 `RelayPair` 重送 `32106` → 真實 UDP 經 relay 打洞、Host 預打洞、Client ENet 握手 → `6025{0}` → 經 relay 送真實 `0xD1` Composer `1101` 並於 Host 端解碼 → `6200` 回房後 relay socket 完全釋放。
16. `test_m14_sqlite_persistence_auth_and_ban`：空密碼 `-3`、兩次完整重啟保留等級／獎盃／冠軍／逐角色 BP/SP／雙角色與遞增 `uid`/`char_id`；運行中外部 `set_gm` WAL 寫入不被關機 flush 覆寫；錯密碼 `-3`、密語 `/passwd` 攔截且舊密碼失效、外部 `set_ban` 132B `1004(-50)`、`strict` 拒陌生帳號。
17. `test_storage_kdf_and_custom_client_version`：120k PBKDF2 繁中密碼、錯鹽／空密碼／>32B／短鹽邊界；自訂 `client_version` 套用 `1003` 與 Slot C `1031 @155`。
18. `test_p1a_wire_layout_and_name_validation`：`8002 begin @12`、`6033 @16/@20`、`/banana` 不誤吞、Big5 999B 安全截斷、`x*32` vs `x*33` 密碼一致拒絕、帳號／角色保留字與長度校驗。
19. `test_p1a_preauth_gates_handshake_and_limits`：封死 `6134/6099/6010/9184/6385` guest 後門、`ticket37` 輪替與舊 redirect 作廢、明交握 `10/12` 非零長度拒絕、`--max-c2s-payload` 讀 body 前斷線、stage 閘門、`15001` 政策。
20. `test_p1a_empty_char_external_ban_and_gm_kickall`：空角色 `current_char()` 安全（開房／GM／`6010`／`_enter_lobby`）、外部 CLI 停權於 `6385`／`1031`／`1003`／`1023` 即時攔截、非 loopback 同 IP 多帳號 `6385` fail-closed、GM `/kickall` `5507→5508`。
21. `test_p1a_host_leave_room_level_and_chat_rules`：2v2 P2P Host 中離立即 `8107` 全場回房、房內 GM `40001 op=1` 播完整 `6017 op=1`、大廳 `chat_type=12` 正規化、`6012` 限 Lobby、`--chat-min-interval` 限流、`/ban` 自己斷線。
22. `test_r12_result_golobby_race_and_avatar_sync`：Result `7012{1}` 先觸發回房再送 `4001`/`8007` 之競態仍回 `4002{0}`（不送 `8008`/`8064`）；進出房大廳 `op=3`／完整 `op=1`（含空房刪除封包序與 `8001` 僅列大廳玩家）。
23. `test_r12_handshake_unlock_and_lobby_gm_kick`：交握失敗／房長 `6046` 取消／房員中途離房分別回 `6025{-1/-2/-8}` 解鎖 `Room+1853`；大廳 GM `/kick`（非 GM 拒絕、Lobby 不誤送 `4006`）。
24. `test_r12_p2p_guards_cli_and_storage`：relay 空白名單 fail-closed＋pair 重用清零、ENet half-open 每 IP／總表逐出、`32103` `pub_ip` 釘回 `peer_ip` 與 `loc_ip` 私網過濾、以 AST 動態比對 `ServerConfig` 全欄位與 `main()` 接線（R14 現為 **49/49**）、`storage passwd --create` 命名校驗。
25. **`test_r13_create_and_delete_char_chain`（R13）**：`--no-auto-create-char` → `8716→8717`／`8051→8052`／`8043→8044`／`8036{0,1,2,5}`／`6201→8037{2,1}` 建角（含禁詞／長度／NOCASE 撞名／特殊角 Lv16 門檻與 `char_name_error_code` 單測）→ **`6393` 輪播聚焦後以 `8716→8717` barrier 斷言角色未被誤刪** → `8498`＋`8038→8039{0,0,slot0}` 刪角落盤 → **`8307{120}→8308{120,0}` 8B** → `6211→6212{-1}`。
26. **`test_r13_itemshop_and_myitemshop`（R13）**：`6061` 店間直切（`_LOBBY_OR_SHOP`）、`6067→6068` 多包（110B、`@93==1`、`@77` owned）、`6065→6066` 39B＋尾 1B、`6095→6096`、`6079→6080` 61B／8B、官方 **`6069{2,-1,321402,0,0}`**→**`6070` 16B**＋`6077`＋`6011`、男角初始上衣 `2313381` 與 `321402` 同槽換裝 **32B 先脫後穿 `item_code` 鏈**、出售與 uid≥`100_000` 重開保留、店內 `5002 type=3` 且不誤收大廳 `8002/type=0`、F-28 `ticket` 不覆寫。
27. **`test_r13_skillshop_and_myskillshop`（R13）**：`6101→6102`、`6105→6106`（16B hdr＋6×36B）、`6107→6108`（含前置未學 `-3`＋`req_id`）＋`6077`、`6113→6114`、`6115→6116`（18B＋8B×n、`5+extra_slots`）、`6117/6119→6118`＋補推 `6116`、槽位上限 `-2` 與重啟持久化。
28. **`test_r13_room_modes_passwords_and_match_settlement`（R13）**：`6032` 16B 保存 `game_type(16→0)/sub_mode` 並按 `6033→8024` 序廣播；`6053→6054` 17B＋`8002 @45`；`5505→5506{0|1}`；房長與 GM `40002 /rt`；GM `replace` 不丟 R13 欄位；`parse_7072` 拒 79B／NaN／越界，`_settle_match_now` D-17 夾取、Host 削頂、`settled_seq` 重入不雙發、`abort=True` 不發獎、無入帳不多推封包，入帳後推 `6077`＋`6017/6011` 並於重啟保留 EXP／等級／W-L／統計。
29. **`test_r14_new_tab_page_cursor_ack_and_d19`（R14）**：`3001` 四 filter index、全部頁碼／候房 cursor／前後切片、每個 `3002` frame 後 `3450{kind+1}` ack；kind=1 球隊列表不混一般房，房間增量只送普通 tab；`8029` 新 tab 安全刷新，保證新版 tab 不收 `8002 begin`（D-19）。
30. **`test_r14_new_tab_create_join_and_observer_toggle`（R14）**：新版 `3007→3008` 建房／加入及錯誤分支；房長 `8750→8751` observer toggle、`8024 @92` 狀態同步與不從 `6018/8023` 形成回圈。
31. **`test_r14_room_quickbag_and_shop_gm_refresh`（R14）**：Room `5060→5061` 穿／脫、出售與比賽中換裝拒絕、`6017 op=1` 外觀刷新；`6040{0}` 無回包且地圖不變；商店 GM op=1/4/5 `5002 type=3`＋`6077`＋`6011` 即時刷新。
32. **`test_r14_channels_initial_currency_level_cap_and_uid_floor`（R14）**：`--channels-json` 筆數／ID／名稱／等級／容量驗證、`--initial-bp/--initial-sp` 真實建角與 DB 持久化、45 級 EXP／GM clamp、帳號 UID floor 單一化。

## 安全與封包大小防護

- **S->C 8192B 上限**：客戶端 `sub_5E77E0`（L254610）以 8192B 堆疊緩衝收包，`ClientConnection.send()` 對所有加密 S->C payload 強制 `<= 8192` bytes（`6068` 每包 60×110B＋12B＝6,612B；協定上限 74 筆）。
- **聊天 999B Big5 安全截斷**：`sub_70C350`（L383778）`strcpy` 至 `Destination[1000]`，`build_5002` 以 `truncate_cp950_bytes(..., 999)` 截斷，不留懸置 lead byte（F-21）。
- **加密幀完整性**：每包 `tag`/`seq` 由 `TCPPacketCoder` 驗證，重送、竄改或金鑰失步即記錄並關閉。
- **認證與資源邊界（P1-A／R12）**：`PRE_AUTH_PIDS`＋`STAGE_ALLOW`、明交握 `10/12` `len==0`＋單一 deadline、`--max-c2s-payload` 讀 body 前把關、body 10s 上限、聊天限流、每入口 `refresh_acl` 查停權、非 loopback 同 IP 多 redirect `6385` fail-closed；UDP relay 非空白名單 fail-closed、`max_packet=8192`、pair 重用清零；ENet 每 IP 16 half-open／全表 512 分層 TTL；`32103` `pub_ip` 釘回 TCP `peer_ip` 防打洞反射（F-39／F-40）。
- **戰績自報信任邊界（D-17）**：Host 權威直連 P2P 不經伺服器模擬物理與比分；`parse_7072`＋`_settle_match_now` 以嚴格型別／範圍檢查、單局 `settled_seq` 冪等、牆鐘與每分鐘速率夾取、隊分上限、Host 自貢獻削頂與最低上場 20s／非平手條件降低單人改機刷分，但**無法根除全房串謀自報**（屬原版協定結構性限制，需於營運規則與 M-15 實機紀錄補強）。
- **密碼房明文限制（D-18①）**：原版由 `8002 @45` 對大廳廣播明文密碼、客戶端本地 `strcmp`；相容原版即無法對同大廳抓包者隱藏密碼。要真正保密須改客戶端改送自訂驗證封包。

> **完整缺失／有疑慮／硬編碼盤點**：見 [`docs/08 — 審計盤點：缺失、有疑慮與硬編碼`](../docs/08-audit-gaps-and-hardcoding.md)（R14：F 39 ✅／2 🔶；M 5 ✅／11 🔶／3 ⚠️；D 10 ✅／1 🔶／8 🔍；H 18 ✅／3 🔶／8 ⚠️；414 常數 C2S 中 104 有靜態 handler、310 無 handler，另有動態 `on_32118`）。
