# FreeStyle TW 2013-04-16 — 伺服器（登入／創刪角／大廳／房間／商城與技能／P2P 交握與 Relay／比賽結算／SQLite schema v3）

本目錄提供純 Python 3 標準函式庫（`asyncio`，無第三方依賴）實作的 TCP 伺服器、ENet 1.1 變體 UDP
STUN 端點與對稱 NAT 透明 UDP relay；
TCP 加解密直接重用經 `objdump` 驗證的
[`tools/re/tcp_codec.py`](../tools/re/tcp_codec.py)，商品／技能／禁詞與資產完整性由
[`catalog.py`](catalog.py) 直接掃描倉庫內 811 個 `.pak` 建立。

> **目前範圍**：以下清單描述本 Python reference private
> server 已實作的路徑與本地測試範圍；它不是 stock-client 相容性或官方 server contract
> 的證明。輪次歷史已移至 [`docs/review-history.md`](../docs/review-history.md)；目前缺口與證據門檻以
> [`docs/08`](../docs/08-audit-gaps-and-hardcoding.md)／[`docs/09`](../docs/09-open-items-and-evidence.md) 為準。

## 目前實作

1. **認證與換服**：明文握手 `10/11/12`（嚴格 `len==0`＋單一總 deadline）→ 帳密登入
   `1003/1004`（PBKDF2-HMAC-SHA256；每次登入輪替 `ticket37`＋`session_token`；即時重讀外部停權／GM ACL）→
   **角色槽位（`6134→6135`＋`8498`、`6099⇄6100`）**
   → 頻道列表（`6008→6007`）→ 進頻道轉址（`15401→15402→6010→6009`）或模式頻道 `9184→9185`；Slot
   A/B/C 重連（`1023`、`1031`、`1003`）皆驗 token/ticket，未認證非白名單 PID 一律拒絕。
2. **真實創角與角色管理（M-16／M-18 主鏈）**：Win8→Win9 創角鏈 **`8716→8717`、`8051→8052`、`8043→8044`、`8036`（sub
   0/1/2/5）→`8037`、`6201→8037{2,rc}`**，支援
   `--no-auto-create-char`、`curse.txt`＋保留字／長度／符號校驗、特殊角色 Lv16 門檻與 NOCASE 撞名；**`8498`
   刪角閘門＋`8038→8039` 刪角落盤**、**`6393`
   輪播聚焦同步（不刪角）**、`8307→8308{120,0}`（非 PCBang）、`6211→6212{-1}`（解鎖鎖角 UI）、`8310→6222＋6220{0}`。
3. **大廳與社交**：按 `channel_id` 隔離的大廳（`6385→1024`）、`CObserverSystem` 場邊 3D 頭像生命週期（進房／進店送
   `6017 op=3`，回大廳送完整 `op=1`）、大廳聊天（`type=0`，第 3 分頁 `type=12`
   正規化）與每連線限流、雙向密語（`type=3`）、`/find` 193B `6039` 角色資訊卡（`@137` 帶等級與點數）、GM `40001`
   白名單／DB 授權、GM `/announce` 跨層公告、大廳 GM `/kick`（`5503`）與 `/kickall`（`5507→5508`）、Lobby OnInit
   `6012→6011`、`6167→6168{-1}`、`7415` 降噪。
4. **道具商城／我的道具／技能商城／我的技能（M-11 主鏈 14 PID）**：獨立
   `_SHOP_STAGES`（`itemshop/myitemshop/skillshop/myskillshop`），系統提示對店內改送
   `5002 type=3`，不再誤收大廳廣播；`6061→6062`、`6063→6064`、`6065→6066`（15/頁，39B 永久 entry；d8 顯示本地
   `ShopItem.sell_bp` 報價，d12 回傳 `OwnedItem.locked`）、`6213→6214`（8B `{uid,item_code}` one-way
   lock，成功後 client 以 `6065` 刷新；MyItemShop 與 Room quick-bag stage 均允許）、`6067→6068`（110B
   entry、60/包尾端追加，`@93=1` 顯示閘門）＋`6095→6096`、`6079→6080`（61B 彈窗／8B 錯誤）、`6069→6070`（官方
   `{op,-1|coin@4,code@8}` 與舊格式無歧義相容；ItemShop 16B `{op,rc,code,-1}`；MyItem 同槽先脫後穿 `item_code`
   鏈，op=4 對 locked item 拒售）；`6101→6102`、`6105→6106`（kind 1..4，6/頁、36B entry；原版第 5 個 tab 走 ActionSlot
   `6880`，非 `6105{5}`／`extra_slots` 擴槽購買）、`6107→6108`（前置未學
   `-3`＋`req_id`）、`6113→6114`、`6115→6116`（18B＋8B×n，`min(20,5+extra_slots)`）、`6117/6119→6118`＋補推
   `6116`。交易成功後補推 **`6077{0,sp,bp}`**＋`6011`，外觀變更對同大廳／同房重播 `6017 op=1`。
5. **房間生命週期**：房間列表（`8001/8029→8002`、`3001→3002`；20B begin
   `@12 list_mode=1`、房號游標翻頁）；開房／進房（`8005→8006`）；Lobby 房卡詳情 query `8080→8081`／`8082→8083`
   保留相容 echo、不參與清單排序／篩選；等 Room OnInit `6018/8023` 再推
   `8024(105B)+6041+6033+6017`、房內／隊伍聊天（`type=9/4`）、`/invite`、`/kick`（`4006`）、換隊（`6020→6021`）、
   Ready（`15301→6017 op=2`，無
   `15302`）、房長設定（`6040→6041`、`6031/6032→6033+8024` 保存 `game_type/sub_mode`、`6173→6176`、`6175→6174`、**密碼
   `6053→6054` 17B＋`8002 @45`
   明文同步**）、`/changeentrancepw`（`5505→5506`）、`/rt`（`40002`）。**所有離房回大廳路徑（Room／Result／Game
   `8007/4001/8063`）統一回 `4002{0}`**（不再使用 Game 無 handler 的 `8008` 或一般玩家必崩的 `8064`）。
6. **Stage 4 開局 P2P 交握與比賽結算**：`6022` → `32100→32101` → `32102→32103`（ENet UDP STUN，`pub_ip`
   釘回 TCP 來源 IP、`pub_port` 需對上 server-observed UDP source tuple）→ `32110` →
   `32106→32107`（打洞；雙向皆失敗時自動配置透明 UDP relay 重打洞）→ `32108→32109` → 最終 Host 評選 → Host
   `32112(@4=0)→32113`（5B 預打洞）→ 各 Client **`32114(22B)→state 6 ENet CONNECT→32115(8B)`** → 全員就緒才播
   `6025{0}`。拒絕開局／交握取消回 `5002 type=9`＋**`6025{-8}`** 無彈窗解鎖；STUN/ENET 失敗回 `6025{-1}`、逾時／無回應回
   `6025{-2}`。自然收尾（Host `7051`→伺服器目前回 `7052` **0B placeholder**，官方 `7052` payload 未還原；`6200`/`7012`
   全員表決＋`--p2p-result-timeout` 保底）或 `--game-duration` → `8107{0}` 回房；**M-17 結算**以 `parse_7072`
   驗 80B 戰績（`--request-stat-report` 可先在 `8107` 前推 `7071`），經 `--stat-collect-timeout` 寬限與 D-17 夾取後由
   `_settle_match_now` 依 `settled_seq` 冪等入帳 EXP／等級（≤45）／BP／勝敗／統計並推 `6077`＋`6017`/`6011`；逐人 `7072`
   是客戶端自報，隊分按本地上限夾取，實際 P2P Host 的個人得分另受 `2×cap` 限制（本地政策，不是 ±6 Host/Client
   交叉核對或非 Host 共識）；寬限收集期間拒絕新開局，以免覆寫快照。P2P Host
   中離立即終局且 `abort=True` 不發獎。Game/P2P client status reports `7064`（4B `{i32 0}`）與 `7065`（8B
   `{i32 reason,u32 elapsed_ms}`）現以 Game-only、嚴格長度檢查與 debug-only no-reply handlers 接線；不改 room／match
   state，也不把 client telemetry 當作 authoritative peer health。教學／AI
   TCP（`8213→8214`、`8263→8264`、`8802→8803`、`4131→4132`）亦已接線。
7. **持久化（M-14＋R13 schema v3）**：預設落盤 `server/data/fs_server.db`（SQLite WAL，`--no-db`
   關閉）；v1→v2 的角色資料遷移後，v2→v3 以 Python Unicode `casefold()` 回填帳號／角色 `name_key`，並以唯一索引＋SQLite
   `unicode_casefold()`
   trigger 強制與 server 同一身分規則。名稱保留原始顯示拼法；登入、redirect、CLI、GM／ACL、角色查名及 owner
   mapping 都以 casefold key 比對。偵測到歷史 collision／孤兒 owner／重複角色槽即 rollback 並 fail
   closed，不猜合併或交叉掛載。保存帳號密碼雜湊／GM／停權／獎盃／冠軍、全服唯一 `uid`/`char_id`、逐角色外觀（含
   `skin`）、`bp/sp/exp/level`、持有道具（`item_uid≥100_000`，載入自動重鑄舊低號或跨角重複 uid；schema-v2 JSON optional
   sixth field 保存 lock
   bit，舊五欄 row 預設 unlocked）與已學／已裝技能、`extra_slots`、W/L、season、points、`play_time_sec`、
   `stat_totals(14)`、`stats22(22)`。多語句帳號／角色／meta 存檔、`create_only`
   建帳、schema 遷移與 ID reserve 均以 `BEGIN IMMEDIATE`
   明確原子交易；rollback 保留舊資料，reserve 以 DB 既有最大 ID 作 counter floor。runtime 的帳號／角色／道具 ID
   reserve、ACL／撞名查詢與即時／定期寫入皆以 `asyncio.to_thread` 卸載（寫入先由 `AccountSession.snapshot()`
   取原子快照；F-28），`touch_auth=False` 不覆寫 ACL 或既有 `ticket`（僅啟動載入／關機最終 flush 保留同步 I/O）；提供
   `python3 -m server.storage` CLI 與遊戲內 `/passwd`、`/setgm`、`/ban`、`/unban`。

Earlier round-by-round implementation notes have been moved to [`docs/review-history.md`](../docs/review-history.md);
they are dated snapshots, not current status.

## 尚未實作／待驗證

① **M-15 真實 Windows 客戶端實測**（沙箱無 Windows/Wine）：創刪角 UI、商城四層彈窗與 `d8`/`d12`
item-lock／報價、`d13`/`b188`、密碼房本地 `strcmp`、Host 權威整場進場及 Result EXP 動畫／`PopupLevelup`
官方觸發鏈（D-15）、Game 隊伍聊天 `type=4` 與 `/announce` `type=9` 的實際 UI 呈現（D-16）；② M-11 送禮 server
transaction/reply 尚未實作：client route `6093→6094→6079{3}→6080` 與 PopupPresent `6069` 確認已確認；`6070 op=3`
是 client-side gift-result UI reader，但目前無直接證據將它連到該 sender 的 server reply，也不證成功條件（`6073`
是 7 筆 4B `{0}` item/original-view UI sends，非送禮），期限／數量／選配型商品亦未實作；③
**F-20／M-08／H-09：Lobby 房卡詳情 `8080/8082` query 的實際賽事／活動資料源未實作，現保留相容 echo（非 room
filter）**；④ **M-19 其餘**：RE 確認 ActionSlot 請求 `6880/6882/6884/6886/6888/6890/6892/6897`（對應
`6881/6883/6885/6887/6889/6891/6893/6898`）是舞蹈／示威等動作商品流，不是 `6116.extra_slots` 擴充購買；目前
`6880/6886/6888/6890/6897` 僅回安全空狀態，商品選取／購買／裝卸 `6882/6884/6892`
仍未實作，因缺價格／商品目錄與逐角持有裝備資料而不假造成功交易。另找到原版 Lobby 聊天測試命令
`$buyskillslot`（`CheatSetting.txt` 可開啟時送 `40001 op=9`），但 `40000` client
reader 僅顯示 status，本專案 server 不處理 op=9／不改
`extra_slots`，故不構成公開付費交易證據；真正公開付費擴槽鏈仍待定位。`6895→6896`
是另一條 roster 玩家資料流。另有自動配隊／匹配／合作與特殊角色裝備分支。另有 M-16／M-18 其餘分支、M-10 好友／社團、M-12
其他模式與可選 RakNet
`net_type=0` STUN、M-13 排行／信箱／任務。**302** 個無 server handler 是 C2S
send-site 差集、不是 302 個已證實缺功能；Table B 列出 **41 個 unique PID／34 rows** 的記錄、固定政策與降級分支，詳見
[`docs/08`](../docs/08-audit-gaps-and-hardcoding.md) §1.5。

## 檔案說明

| 檔案 | 目前行數 | 內容 |
|---|---:|---|
| `protocol.py` | 2,699 | 共用 wire constants 與 packet builders/parsers：TCP/P2P、登入、角色、頻道、房間、商城；CP950 欄位截斷及 `parse_4003_room_invite`／`parse_6038_query`／`parse_7072` 等 source-backed parsers。協定依據見 docs/01–07，codec vectors 見 `tools/re/tcp_codec.py`。 |
| `catalog.py` | 660 | 掃描 811 個 `.pak` 建立本地 item/skill/curse catalog，支援 shop-policy overlay；同一 root 的 default/explicit 呼叫共用 normalized cache key。catalog scan/overwrite 是私服政策，不代表 client PAK precedence。 |
| `fs_server.py` | 7,778 | `FreeStyleServer`／`ClientConnection`／`AccountSession`／`GameRoom`：`ServerConfig` 67/67 欄接 CLI，並在 catalog／database／listener side effects 前驗證；負責登入與認證、握手、113 個 `on_<pid>` handler、頻道／大廳／房間／比賽流程、P2P STUN／relay、商城與結算，以及 SQLite snapshot/write、SQLite failure retry 與 shutdown drain。CLI argument registration 依 listener、character/room、timers、P2P、storage/auth、match/reporting 分組；`main()` 透過 `_build_server_config_from_args()` 集中 CLI→config wiring。旗標見下方 CLI 表；協定缺口與證據限制見 docs/08、docs/09。 |
| `storage.py` | 2,164 | SQLite WAL **schema v3**、Unicode `casefold()` `name_key`、`BEGIN IMMEDIATE` 原子存檔／ID reserve、PBKDF2 credentials、admin CLI；`load_all()` 將 JSON／技能驗證、角色摘要與安全 UID 正規化拆為小型 helper，壞資料 fail closed。`close()` 對 checkpoint busy、無狀態或 SQLite error 發 path-free warning 後仍關閉連線。另有 read-only `audit-passwords` 與 catalog-checked `seed-character`。 |
| `start_handshake.py` | 875 | 協調 `32100..32115` P2P start handshake：peer/IP/port validation、STUN、雙向 punch、Host selection、relay fallback、timeout、abort 與 result ownership。 |
| `p2p_enet.py` | 708 | ENet 1.1 變體 UDP STUN／RTT：連線與 ACK/retry、可靠封包去重、observed endpoint cache；datagram、queue、probe rate 與 half-open peer 數量均有界；ENet maintenance OSError retry and background-task error retrieval（只記 exception class）。 |
| `p2p_relay.py` | 371 | 每組雙向 UDP relay pair 有界；來源 whitelist 僅含已驗證 TCP peer IP，故意排除供直連用的 LAN `loc_ip`；same canonical-IPv4 port migration 有回歸覆蓋。 |
| `test_smoke.py` | 9,709 | `unittest.IsolatedAsyncioTestCase` loopback suite（**48 個案例**），使用真實 TCP/UDP sockets 與暫存 SQLite，從 packet-codec client 視角驗證登入、設定邊界、封包序、房間／比賽、P2P STUN／relay、PID 4003/5503 request guards、M-07 legacy room-password join limitation、PID 20000 heartbeat、PID 6008/6010 exact static sender-length guards、PID 6031／6173／6175 request-shape guards、PID 8263 malformed 12/14B local warning／empty ACK、取消後 SQLite worker failure 的遮蔽日誌／dirty retry、disconnect 存檔錯誤／取消時的 presence／online/socket cleanup、settlement background-task failure retrieval、ENet maintenance OSError retry／task exception retrieval，以及 WAL checkpoint busy/error 診斷；下方逐項列出案例。 |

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

# 僅在接受遠端 tokenless 1023 fallback 與單一 pending 0B 6385 身份風險時啟用；同 IP 多帳號 6385 仍拒絕
# F-43: open mode ignores passwords; remote fresh logins require this explicit risk opt-in
python3 -m server.fs_server --auth-mode open --allow-remote-open-login

python3 -m server.fs_server --allow-insecure-reauth

# 部署者自訂私服商城政策；未列項目保留本地預設，不代表官服資料
python3 -m server.fs_server --shop-policy-json /etc/fs-server/shop-policy.json
```

`auth_mode=open` 會忽略密碼：遠端 fresh `1003`／`15001` 預設拒絕；`--allow-remote-open-login`
僅是明確接受此風險後的 opt-in。Loopback fresh login 仍可用；有效 ticket/token `1003`
re-auth 仍走憑證驗證，不需要此 flag。`--allow-insecure-reauth` 是另一項 `6385`／`1023`
風險政策，**不會**開啟遠端 fresh open login。

`--shop-policy-json` 為選用設定；省略時沿用既有 catalog。version 1 JSON 僅可依現有商品 `code` 或技能 `(type,id)`
覆寫 BP/SP
成對價格、可選需求等級，技能另可覆寫先修 ID。Schema、整數範圍、BP signed-i32 上限與 `SP × SP_PRICE_DIVISOR`
signed-i32 等值上限、重複／不存在的
ID、未知欄位、未成對價格、BP/SP 雙零及技能先修循環均會嚴格拒絕；兩種價格皆為正可接受，兩種價格的合法上限值也可接受。
未列項目不變。資產身分、名稱、channel 及角色相容性仍取自本地
assets。這是私服營運者輸入的 policy overlay，**不能當作官服價格或需求門檻證據**；目前也不改既有公式或封包格式。

> `-v` 會印出每個 C->S / S->C 的 PID 與 payload 長度；尚未支援的封包只記 `UNHANDLED C->S pid=<id> len=<n> stage=<stage>`
> metadata，不記錄原始 payload，方便安全對照 `docs/appendix-tcp-c2s.md`。
>
> **防火牆／公網部署**：除 **TCP `--port`（預設 10001）**（及雙 Port 模式的 `--game-port`）外，須放行
> **UDP `--p2p-port`（預設 TCP port + 1 = 10002）**；對稱 NAT
> relay 另需允許伺服器高位 UDP 出站／入站。STUN 公告 IP 不同於 TCP 時用
> `--p2p-advertise-ip` 單獨指定。非 loopback 的 0B `6385` 預設對任何 pending redirect 回 `1024(-1)`
> 且不消耗；只有明確啟用
> `--allow-insecure-reauth` 才會在 pending 只涉及單一帳號時放行，多帳號始終拒絕（F-25／D-18②）。該選項也允許非 loopback
> `1023` 的 tokenless account fallback，屬風險接受而非身份驗證；若預設 `m_Hsserverinterlock=0` 的遠端 client 需要
> `6385`，必須明確決定是否承擔此風險。可行時改用帶
> ticket/token 的 interlock `1003/1031` 路徑。`--game-port` 只分開 listener、仍共用 per-IP redirect
> queue，不會補出 0B 身份，也不解決同
> NAT 串號。

### 啟動客戶端與操作流程

`FreeStyleU_DEVM.exe` 不自行讀 `Option.ini`（由 `FSLauncher.exe` 轉成命令列，見
[`docs/06`](../docs/06-launch-channel-lobby.md) §1）。最直接的私服啟動方式：

```bat
FreeStyleU_DEVM.exe 127.0.0.1:10001
```

（遠端連線改為 `<伺服器IP>:<port>`，並與 `--advertise-ip` 一致。）伺服器無法讀取或驗證每位玩家本地的 `clientoption.opt`
旗標或 effective runtime flag values，也不能強制其設定。`sub_5C8FB0` ordinary entry 會跳過包含 119 個
`GetPrivateProfileIntA` calls 的 profile-read body；BSS image 初值與 repo 缺檔都不是 runtime flag 證據，
支援矩陣應使用固定 client build 並對 effective flags 做實機／capture 確認（H-26；見 08 章 §3.2、13 章 §4）。
只有在**所有客戶端**的 effective `m_Readybutton` 均經 runtime 確認非零時才開
`--require-ready`；單看 `.opt` 內容不足以證明。`m_Hsserverinterlock=1` 的 Slot C `1031`
重認證格式已支援，但 HackShield 主動金鑰／心跳驗證仍未實作；`m_Privateroomview`／`m_Replay` 分支尚未端到端驗證。客戶端
`dword_11B68EC` 只影響本地 GM 指令
UI，不授權伺服器操作；伺服器授權僅由 `--gm-account`／DB ACL 決定。

1. **登入**：`register` 模式（預設）首次登入以輸入的密碼建立／綁定帳號（落盤 SQLite），之後密碼錯誤回 `1004(-3)`；停權回
   `1004(-50)`（132B
   自訂原因）。預設為新帳號建立一名初始角色（`--char-name`，初始 BP=5000、SP=0、資產齊全四件裝）；加
   `--no-auto-create-char` 則以 0 角色開始。
2. **創角／選角／刪角**：選角畫面按「創造角色」走 Win8→Win9（體型、位置、身高、預覽、檢名、建立）；左右箭頭輪播送 `6393`
   僅更新聚焦角色。刪角鈕在 `8498` 開放後送 `8038`，成功回
   `8039{0,0,slot0}`＋重推 `8498`。
3. **進頻道與大廳**：點「多人連線」→ 頻道列表 → 雙擊開放且等級相符的頻道 → 斷線重連（Slot B
   `6385→1024`）進大廳；各頻道玩家、房間與人數完全隔離。
4. **商城／背包／技能**：大廳進 ItemShop／MyItemShop（`6061`）或 SkillShop／MySkillShop（`6101`）；購買先 `6079→6080`
   開彈窗再
   `6069→6070`＋`6077` 扣款入包；MyItem 同部位換裝由伺服器在單一 `6070` 鏈先脫舊再穿新；技能購買 `6107→6108`、裝卸
   `6117/6119→6118`＋`6116`。返回大廳送
   `6063→6064`（技能店內再送 `6101` 亦回大廳）。
5. **開房／進房與設定**：大廳開房（`8005{1}` 4B）或雙擊房間（密碼房由客戶端本地比對
   `8002 @45`）；進房後房長可換圖（`6040`）、切
   1v1/2v2/3v3（`6032`）、改房名（`6173`）／隊名（`6175`）／密碼（`6053` 或 `/changeentrancepw`）。
6. **開局與結算**：非房長可換隊（`6020`）；effective `m_Readybutton=0` 分支不顯示 Ready 鈕（runtime default 未證），
   兩隊人數平衡時房長按「開始遊戲」→
   `32100..32115` 交握 → `6025{0}` 進
   `GamePlayGround`（要嚴禁單人 raw-packet 開局加 `--no-solo-start`）。打完由 Host `7051` 與全員 `6200`/`7012`（或
   `--p2p-result-timeout`）觸發 `8107{0}` 回房並結算 EXP/BP、勝敗與個人統計。

## 已實作的封包對照

### 握手、登入、創刪角與轉址（Stage 1–2、M-16、M-18）

| C->S | S->C | 說明（對應客戶端 VA） |
|---:|---:|---|
| `10` / `12` | `11` | 明文握手與金鑰派生（`C71CC0`–`C73060`）；`10`/`12` 嚴格要求 `len==0`，整段共用 `--handshake-timeout`（H-28／F-22） |
| `1003` (246B) | `1004` (`77+8*cnt` B) | Login 層帳密登入（`sub_7117B0` L386118 / `sub_72AF20`）：`@70 char_name[15]`、`@85 pw[33]`、`@151 ticket37`、`@188` 16B 版本（預設 `A187FC0631150D53`，錯回 `-11`）；`1004 @4` 隨機 `session_token[21]`，`@39+8*cnt` 附**每次登入輪替**的 `ticket37[37]`，回前 ≤10 個頻道負載；錯密碼 `-3`、重複登入（`--reject-duplicate`）`-2`、停權 `-50`（132B）；Slot B 亦接受帶 token 的 `1003` |
| `1023` (230B) | `1004` (Login 77+B 或 Slot A 重連 20B) | 回 Slot A 重認證：先 `refresh_acl` 查停權，驗 `@209 session_token[21]` 與 `@151 ticket37`（偽造回 `-1`；帳號名 fallback 限 loopback／`--allow-insecure-reauth`）；`@70 char_name` 同步 `selected_char`；回 20B 相容格式，stage=`channel_select` |
| `1031` (172B) | Slot C re-auth on a fresh connection → `1024`; bound-session `1031` is ignored | **M-04 RE 勘誤**：目前核可達 sender 均為 `m_Hsserverinterlock!=0` 的 Slot C 換服重認證：Channel `6082` → `sub_620760→sub_6208C0→sub_620B10`；VSLobby `6082` → `sub_A60CD0→sub_A72F90→sub_A71F70`；base path `sub_5FC230→sub_5FC500`。驗 `@4 acct[41]`、`@118 ticket[37]`、`@155 ver[17]`（比較 16B 版本）；新連線成功回 `1024{0}`。已綁定連線送出的 `1031` 不會建角或回覆，舊的 server-only alternate create path 已移除；真實創角只走下方 M-16 `8716..6201→8037`。`sub_A8DCE0` 的執行可達性仍未證：`show.py` 無 direct caller；依 `pe.SECTIONS` section-aware 掃描全部 raw-backed sections，沒有其 VA/RVA 指標，`.text` 也沒有 E8/E9 rel32 CALL/JMP 指向它；`vtable.py` 抽取的 569 張 RTTI vtable 無此 entry。這只排除上述靜態引用型態，不排除計算／runtime dispatch。 |
| —（不是 M-16 請求） | `1032` (4B `{i32 res}`) | Layer-scoped S2C receiver：Channel `00617160` case `0x408` → `006209D0`（0 開 Win4，非 0 錯誤處理）；VSLobby `00A60CD0→00A71E80`（非 0 返回，0 才進 `9220`／C->S `9100`／UI command 路徑）。兩層行為不同；server 不主動發送 `1032`。真實創角回覆為 `8037{2,rc}`。 |
| `15001` (197B) | `1004` | 網頁啟動登入（`sub_728EC0` L395637）：account `@86[41]`、password `@127[33]`（來自 `textinput_login_pass`／`mgr+1457`），與 fresh `1003` 共用認證政策；register 綁定／strict 僅驗證有 hash 的既有帳號（未設密碼亦拒絕）／open 忽略密碼，fresh `1003`／`15001` 的非 loopback 登入預設拒絕，需 `--allow-remote-open-login` 明確 opt-in。有效 credential re-auth 路徑不受 fresh gate 影響。靜態 caller chain：Login virtual method `sub_72A910`→`sub_727FB0`→`sub_728EC0`，另有 UI `sub_728BA0`→`sub_728EC0`；source call graph 不證明 runtime dispatch。Loopback + mocked-remote regression covered; stock-client runtime remains M-15 unverified. |
| `3407` (4B) | —（記錄） | client-supplied MD5 value（startup `sub_727FB0`；post-`3408` `sub_72BBB0` 回報本地比對通過數）；已認證連線由 server 只記錄，不實作 `3408` response／獨立驗證；pre-auth `3407` 會被 gate 拒絕，startup 時序待 capture（M-13） |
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
| `6006` (4B `{i32 0}`) | — | 登入後 metadata/no-reply query（`sub_7120E0`）；本地僅接受 4B `i32 0`；非 4B `i32 0` 記 warning 並忽略，不回覆、不改狀態 |
| `8740` (0B) | — | 點「多人連線」附帶通知（`sub_623310`）；非空 payload 記 warning 並忽略，不回覆、不改狀態 |
| `6008` (4B `{i32 tab}`) | `6007` (`8+78*cnt` B) | 頻道列表（`sub_631400` → `sub_6321D0`）：本地僅接受精確 4B；其他長度 warning/drop、無回覆且不改狀態；合法路徑檢查 `max_load@49>0`、`is_open@63!=0` |
| `15401` (41B) | `15402` (4B `{1}`) | 進頻道預檢（`sub_6316D0` → `sub_6317E0`）；實際閘門在 `6010` |
| `6010` (21B `{i32 channel_id, 17B tail}`) | `6009` (39B；`-4/-5` 為 43B、`-41/-42` 為 240B) | 進頻道寫 Slot B（`sub_6320D0` → `sub_61FB00`）：本地僅接受精確 21B；其他長度 warning/drop、無回覆且不改狀態，17B tail 不作 shape 約束；合法路徑先驗認證與即時停權，未知頻道／無角色／停權 `-2`、關閉 `-30`、等級不符 `-23`、人數滿 `-1`（F-32） |
| `9184` (8B) | `9185` (24B) | 模式／頻道進場寫 Slot C（`sub_5FBF60` / `sub_617820`） |
| `6121` (0B) | `6122` (4B `{u32 1}`) | 換服第一步（`sub_5E9510` L255443 要求 `1`） |
| `6081` (4B) | `6082` (4B `{u32 1}`) | 換服確認；**切 `switching` 前先對大廳廣播 `6017 op=3`**（F-30），客戶端收後主動斷線重連目標 Slot |
| `20000` (0B) | `20001` (0B) | 僅空 payload 回覆；非空 body 記 debug 並忽略，不回覆、不改狀態。依目標版靜態 sender 的本地 shape guard，不是已驗證官服 contract。 |
| `20002` / `32118` | —（WARNING log） | 客戶端 error.log／DirectX 報告與發送失敗回報 `{u16 orig_pid, u32 res, u32 wsa_err}`（`sub_C72940` L1025026） |

### 大廳、聊天與 GM

| C->S | S->C | 說明 |
|---:|---:|---|
| `6385` (0B) | 成功 `1024{0}`＋`6017`；拒絕 `1024(-1/-2/-3)` | 新連線進大廳（`sub_624070`）：先 `refresh_acl` 查停權／空角色（`-3`）與 `_bind_account` 失敗（`-2`）；非 loopback 預設對任何 pending redirect 回 `-1` 且不消耗，`--allow-insecure-reauth` 僅放行 pending 只涉及單一帳號的情況，多帳號即使 opt-in 也拒絕（D-18）；loopback 維持相容路徑；成功後對同頻道廣播完整 `6017 op=1` |
| `6016` (4B `{u32 0}`) | `6017` (`op=0→1×N→4`) | 重拉本頻道大廳玩家列表（`sub_B0BE80` L847941；**只含實際在大廳者**，不含房內／店內／switching）；malformed/non-zero 6016 request 記 warning 並丟棄，不回覆且不推 `6017`；離線／進房／進店以 `op=3`(23B) 移除 |
| `6012` (4B) / `6167` (0B) / `7415` (4B) | `6011(@0==1)` (`87+4n` B) / `6168{-1}` / —（不發 wire reply；僅 debug 記錄） | Lobby OnInit（`sub_6EE640`）：`6012` 限 Lobby，回本人等級、`@51 ch.bp`、`@55 ch.sp`、`char_type`、`face`、catalog 過濾後已穿 ItemCode（M-03）；`6167` 無師徒回 `-1`；`7415{-1}` 無 S2C handler，純降噪（F-27） |
| `5001` | `5002` | 大廳 `type=0`（第 3 分頁 **`type=12` 正規化為 `0`**，F-35）、房間／比賽 `type=9` 全房、`type=4` 同隊、密語 `type=3`（15B 目標）；每連線 `--chat-min-interval`（預設 0.35s）限流；`build_5002` 以 Big5 安全邊界截斷 999B（F-21） |
| `6038` (17/21/25B) | `6039` (193B 或 1B) ＋ `5002` | `/find` 與「我的資訊」（`sub_711E40`：`@0 u16 sub`，`sub=0` 名字在 `@2`）：**Lobby** 回 193B `6039`（`870320`；`online@47`、`@137 <HHiHii>`＝`(0, level, 0, 0, pt, pt)`，帶入逐角 W/L 與 22 項非負戰績）＋`5002 type=0` 位置，查無回 1B `{0}`；**Room** 只用 `5002 type=9`（**Room `6039` 是 4B map_id，絕不可混送**） |
| `40001` (12B) | `40000` (8/12/16B)（＋`6017 op=1`） | GM `op=1` 等級（夾 `1..45`，用 `dataclasses.replace` 保留全欄位）、`2` 獎盃、`3` 冠軍、`4` BP、`5` SP、`6..11` 提示；須 `--gm-account` 或 DB `is_gm`。`op=1` 在 Lobby／Room 廣播完整 `6017 op=1` 刷新等級（F-19）；**注意 `40000` 僅 Lobby 註冊**：Room 雖無自有 `6077/6011` dispatcher binding，`op=4/5` 存檔後仍直接推 `6077{0,sp,bp}`，由共用 `CInterfaceLayer` pre-dispatch 更新本地 CharManager；Room 不顯示 `40000` 回執，也不送完整 `6011` 刷新 |
| `5503` (15B) | 房內：`4006` (30B)＋`6017 op=3`；大廳：系統提示＋斷線 | `STAGE_ALLOW={"lobby","room"}`（R12 F-38）：房內限房長 `/kick`，被踢者自送 `8007` 後收**單一 `4002{0}`**；大廳限 GM（Lobby 無 `4006` handler），踢同頻道非 GM 目標 |
| `5507` (0B) | `5508` (4B `{1\|0}`) | GM `/kickall`（P1-A F-27）：驗 `_is_gm()` 踢同頻道所有非 GM 連線；非 GM 回 `0`＋系統拒絕提示 |
| `8080` (4B) / `8082` (4B) | `8081` (4B) / `8083` (12B) | Lobby 房卡詳情 overlay query：`8081` 值用於 `T_TOUR_REMAIN_TIME`，`8083` 三欄用於 `T_FORM_TARGET_SCORE`／`T_FORM_REMAIN_SCORE`；server 暫以 echo／零補位維持相容，不用作清單排序或篩選（F-20／M-08／H-09） |
| `/announce`、`/passwd`、`/setgm`、`/ban`、`/unban`（經 `5001`） | 分層 `5002` | 以 `parts[0]` 精確比對（`/banana` 不誤吞）；`/passwd` 在廣播前攔截防洩漏；系統提示依層送 Lobby `0`／Room·Game `9`／**商城四層 `3`**（D-05／F-19）；`/ban` 含對自己送通知後乾淨斷線 |

### 商城、我的道具、技能商城與我的技能（M-11 主鏈）

| C->S | S->C | 說明 |
|---:|---:|---|
| `6061` (4B `{0\|1}`) | `6062{0}` ＋ `6011`（ItemShop 再推 `6096`） | 切 ItemShop(0)／MyItemShop(1)；允許 Lobby↔ItemShop↔MyItemShop 直切（`_LOBBY_OR_SHOP`），離開大廳頭像（`op=3`） |
| `6063` (4B) | `6064{0}` ＋ `6011`（＋大廳重掛 `op=1`） | 道具店返回大廳 |
| `6065` (12B `{kind,page,0}`) | `6066` (16B hdr＋≤15×39B＋1B `b188`) | 我的道具分頁（`sub_749330`）：已穿優先、uid 降冪；永久 entry `@0 uid(≥100000)`、`@4 code`、`@8 d8=ShopItem.sell_bp quote`、`@12 u16 d12=locked`、`@14 equipped`、`@18 period_type=0`、`@34=0`；舊 schema-v2 五欄 rows 預設 unlocked |
| `6213` (8B `{uid,item_code}`) | `6214` (4B `{rc}`)；`rc=0` 後 client 送 `6065` | MyItemShop／Room quick-bag one-way item-lock；只鎖定目前角色持有且 uid/code 相符道具，重複有效請求回成功、錯配拒絕；lock bit 落盤，`6065` refresh 在兩個 stage 均允許，`6069 op=4` 對 locked item 拒售 |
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
| `4003`（Room `/invite` 19B：`i32 mode@0`＋`char[15] target@4`；靜態 sender mode 0/1/2） | 受邀者 `5002 type=3` ＋ 邀請者系統回覆 | 僅實作 `sub_825E40` 的 Room `/invite` sender 路徑，降級為同頻道 Lobby 玩家收房號悄悄話；其他 `4003` 15B／19B sender layouts 未推定為同一交易；此為靜態 sender 與本地 loopback evidence，未驗 stock-client runtime（M-15）；原生彈窗 `3505/3506` 屬 M-10 |
| `6022` (4B) / `6026` (8B) | `32100..32114` 交握 → `6025{0}`；拒絕／中止見右 | 房長開局（`sub_812240(1)`）：非房長／未平衡（`--no-solo-start`）／未 Ready（`--require-ready`）或前一局仍在收集 `7072` 時，對房長回 `5002 type=9`＋**`6025{-8}`** 無彈窗解鎖 `Room+1853`（F-33／F-41）；交握失敗回 `5002`＋`6025{-1}`（STUN/ENET）或 `{-2}`（無回應／逾時）；交握中房長 `6046` 取消或房員離房回 `5002`＋`6025{-8}` |
| `32101`/`32103`/`32107`/`32109`/`32113`/`32115` | `32100`(12B)/`32102`(22B)/`32110`(213B)/`32106`(`8+51k`)/`32108`(8B)/`32112`(44B)/`32114`(22B) | Stage 4 控制交握（`FSGameStartProcessMgr` `0x11B1930`；`net_type=2` ENet）；`32103` `pub_ip` 釘回 TCP `peer_ip`、非零 `pub_port` 僅接受 server-observed `(seq, peer IP, UDP port)`、`loc_ip` 僅留明確可信區網／同 IP（F-40）；雙向打洞皆 0 自動配 relay 重送 `32106`；Host `32113`＋全 Client `32115` 收齊才 `_enter_game_now` 播 `6025{0}`（完整佈局見 [`docs/03`](../docs/03-p2p-transport.md) §1） |
| `6024` / `32117` / `6197` | —（僅記錄） | Game 進場查詢、初始化遙測、60s keepalive；**不可重送 `6025`** |
| `4015` (0B) | `4016{1}` (4B) | 球局內 MVP／介面投票解鎖（`sub_A2E430`：清 `render+2357`，不送 67B MVP 資料） |
| `7051` (4B) / `4131` (0B) / `6085` / `6028` / `6029` | `7052` (0B placeholder) / `4132{0}` / —（記錄） | Host 正規時間結束（state 2→13）；靜態下游送 getter index13 selector1/2，但 getter runtime vptr 未證；factory case13 是 Result，只有 receiver 確為 Result 時 `sub_7FF510` 才適用，且零名單分支最短讀60/126B、不檢查 `a4`；官方 7052 layout 未還原。另含 Host state-4 no-op 查詢、開球 seed 與模式事件 |
| `6200` (0B) / `7012` (4B `{1}`) | （收齊或保底）→ 見下方 `8107` 結算鏈；malformed lengths are dropped before finish voting | Result「回房間」／Host state 14 完成表決；target-client static shapes do not prove an official contract or stock-client runtime |
| **`7072`** (**80B** `<14i f 5i>`) | （結算入帳後）`6077` ＋ `6017 op=1`／`6011` | **M-17／D-17**：`--request-stat-report` 時由 `7071` 觸發（`sub_A2A940` L744542–744583）；嚴格驗長度、拒 NaN/inf 與越界值，每局每人只收首份；settlement 保留實際 P2P Host 身分，按 Host 自己的逐人 `7072` 得分套 `2×cap` 本地上限，再套隊分上限。這不是 ±6 分 Host/Client 交叉核對或非 Host 共識 fallback，亦不構成權威比分；`settled_seq` 冪等入帳 EXP／等級（≤45）／BP／W-L／season／points／`play_time_sec`／14＋22 項統計，非空入帳才 `save_async`＋推送 |
| （伺服器主動） | ［可選 `7071` 0B］→ **`8107{0}`** (4B) | `end_room_game`：取消交握與計時器、釋放 relay、重排槽位、清 `ready`、大廳 `8002(2)`；非 `abort` 且 `stat_collect_timeout>0` 時於寬限窗後結算。客戶端 `sub_A2C910` 回 Room 設 `room+1228=1` 並自送 `8023`/`8710→8711`/`6018` 重同步；P2P Host 中離、剩 ≤1 人或空隊自動終局（Host 中離 `abort=True` 不發獎，F-18） |
| `8007` (4B) / `4001` (8B) / `8063` (0B) | **一律 `4002{0}`**（＋房內 `6017 op=3`／房長交接 `op=2`、大廳 `8002`＋完整 `6017 op=1`） | **R12 F-36／F-37**：Room、Result（`7012` 後 `4001`/`8007`）、Game `button_exit`（`4001{1,0}`）、觀戰 `8063` 全部統一回 `4002{0}`（Game `sub_A28430` L744070 → `982FE0` → `936830`）；**停用 `8008`（Game 無 handler）與 `8064`（一般玩家 `0x596B4D` NULL 必崩）**；回大廳對 peers 送完整 `op=1` 而非無效的 47B `op=2`；同送 `4001`＋`8007` 由 `_leave_current_room` 冪等吸收 |
| `8213` / `8263` (13B) / `8802` | `8214{0}` / `8264` (0B) / `8803` (0B) | 教學／AI 關卡收尾 no-op ack（未記教學進度或發獎，M-13） |

### 單 Port 與雙 Port 模式

- **單 Port（預設）**：`6009`／`9185` 直接指回 `--advertise-ip:--port`。每次換服客戶端關閉舊 socket 並重新
  `10/11/12`；每個來源 IP 維護
  **FIFO `PendingRedirect` 佇列**（`--redirect-ttl` 預設 60s），每次 `_do_login` 輪替 `ticket37`＋`session_token`
  並作廢該帳號舊
  redirect（F-17）。`1003`（攜帶憑證時）／`1023` 依 `session_token → ticket37 → account`（帳號名 fallback 僅 loopback 或
  `--allow-insecure-reauth`）領取對應 entry。
  - **D-18② 限制與部署取捨**：`6385` 為 **0B**，封包沒有連線身份；非 loopback 預設對任何 pending redirect 回 `1024(-1)`
    且不消耗。只有
    `--allow-insecure-reauth` 明確 opt-in 才允許 pending 只涉及單一帳號，多個不同帳號始終 fail-closed；opt-in 後同 IP
    的其他連線仍可能領走單一 pending。loopback 保留相容路徑。此旗標也開放非 loopback `1023` tokenless account
    fallback，不能視為身份驗證；可行時讓 client
    使用 `m_Hsserverinterlock=1` 的帶 ticket/token `1003`／`1031` 路徑。`--game-port` 仍共用同一 per-IP
    queue，不解決 0B 身份缺口。
- **雙 Port**：加 `--game-port 10003`（注意勿與 UDP `--p2p-port` 衝突）時，Login/Channel 聽 `--port`，大廳（Slot
  B/C）轉址至
  `--advertise-ip:--game-port` 另開 listener。

### CLI 參數總表（`ServerConfig` 67/67 欄＋`--no-db`／`-v`）

以下預設值直接對應 `build_arg_parser()`；`main()` 對超時與上限另做下限／上限驗證或夾取。

| 分類 | 參數（預設） | 說明 |
|---|---|---|
| 監聽與轉址 | `--host` (`0.0.0.0`)、`--port` (`10001`)、`--advertise-ip` (`127.0.0.1`)、`--game-port` (`None`) | TCP bind、Login/Channel port、寫入 `6009/9185` 的 IP、選配獨立大廳 port |
| TCP admission（F-42） | `--max-tcp-connections` (`1024`, `1..65536`)、`--tcp-backlog` (`100`, `1..65535`) | 全 TCP listener 共用 active-connection cap；超額 accepted socket 在建立 ClientConnection task 前關閉；backlog 是每個 listener 的 pending queue，OS 可裁切。兩者均為可調本地私服資源政策，非官服容量或 wire limit |
| 版本與登入政策 | `--client-version` (`A187FC0631150D53`)、`--no-strict-version`、`--reject-duplicate`、`--allow-insecure-reauth`、`--redirect-ttl` (`60.0`) | 16B ASCII 或 `0x`+32hex；關閉版本 `-11` 檢查；重複登入回 `-2` 而非踢舊線；明確 opt-in 後開放非 loopback `1023` tokenless account fallback，並允許非 loopback 0B `6385` 消費 pending 只涉及單一帳號的 redirect（多帳號永遠拒絕）；此選項不驗證來源身份；redirect 有效秒數 |
| 角色與創角 | `--char-name` (`TestPlayer`)、`--no-auto-create-char`、`--default-char-type` (`1`, choices `1..5`)、`--default-char-position` (`0`, choices `0..2`)、`--default-char-height` (`180 cm`, choices `160..200`)、`--max-characters` (`3`, choices `1..3`)、`--no-lobby-avatar`、`--initial-bp` (`5000`)、`--initial-sp` (`0`) | 名稱須 4..14 CP950 bytes；auto-create 開啟時，新帳號及載入的既有空角色帳號用這組**私服相容模板**，不是已證的官服預設；三個 `--default-char-*` 只控制自動建角。`--no-auto-create-char` 使兩種空帳號路徑都留 0 角色並走 M-16；明確 Win8/Win9 建角使用 client 提交屬性。`--max-characters` 同時限制 `6135.can_create` 與實際建角，不超過客戶端 3 槽；設定新角起始 BP/SP；不生成大廳 3D 頭像（房間名單不受影響） |
| 頻道（H-02/H-20） | `--channels-json` (`""` 使用預設) | 載入 JSON list 或 `{"channels":[...]}`；strict schema 拒絕 duplicate keys、silent type coercion、未知欄位、非 CP950 names 與 out-of-wire 欄位；啟動驗證 1..10 筆、ID 唯一且為正數、CP950 名稱 ≤40B、`max_load>=1`、`1<=min_level<=max_level<=45`；`1004` 與 `6007` 共用同一份頻道表 |
| 房間與開局門檻 | `--room-size` (`6`，可選 `2/4/6`)、`--map-id` (`1`)、`--room-maps` (`1,2,3,4,5,6,7,8,10,11,12,13,14,15,16,17`)、`--no-solo-start`、`--require-ready`、`--game-duration` (`0.0`) | 開房預設人數／地圖；`--room-maps` 設定私服 `6040` 循環，逗號分隔、不可空／重複，map ID 須為可見 signed-i16 `0..0x7FFF`；若目前 map 不在自訂循環，向右選首項、向左選末項；預設清單僅相容政策，**不代表官服地圖池**；要求兩隊非空且平衡；額外要求非房長 `15301`（**僅限所有客戶端 effective `m_Readybutton` 均已 runtime 確認非零；`.opt` 設定本身不構成確認**）；>0 秒自動 `8107` 回房（以 `game_seq` 防舊計時器誤殺） |
| GM | `--gm-account ACCOUNT`（可重複，預設空） | 允許 `40001` 與 GM 斜線指令；亦可用 `server.storage gm`／`/setgm` 寫 DB |
| 連線資源與聊天 | `--handshake-timeout` (`10.0`)、`--idle-timeout` (`180.0`)、`--max-c2s-payload` (`16384`；CLI `1024..65535`)、`--chat-min-interval` (`0.35`) | 明交握整段 deadline、幀頭閒置秒數（timeout 為有限值 `0.1..86400s`；CLI 保留下限夾取，直接 `ServerConfig` 拒絕 NaN/±Inf／越界）；加密 C2S 讀 body 前上限（CLI 下限 1024、上限 65535，直接 config 接受 `0..65535`）；`65535` 僅依 TCP codec u16 payload-length 欄位可表達範圍，不證明 stock-client/server 接受該大小，也不是官服最大 packet limit；預設 `16384` 是本地 resource policy，最大已知靜態 client send 為 2,049B；body 另有 `min(idle,10s)` 上限；每連線發言最小間隔（`0` 關閉，GM 指令不受限） |
| P2P 後端與 STUN | `--no-p2p-handshake`、`--p2p-net-type` (`2`)、`--p2p-port` (`--port+1`，`-1` 僅可搭配關閉 handshake)、`--p2p-advertise-ip` (沿用 `--advertise-ip`)、`--p2p-bw-kbps` (`128`, max `4096`) | 跳過交握僅供 TCP 測試；僅支援整數 `2`=ENet（H-18）；直接 `ServerConfig` 亦拒絕 bool／float／string backend 型別；P2P bool flags 僅接受 bool；頻寬直接設定須為整數並夾至 `0..4096`，與 client-reported Host-score ceiling 一致；解析後 UDP port 限 `-1` 或 `0..65535`；啟用 STUN/relay 時公告位址必須是可用 IPv4 literal。`32108` 上傳探測是 server policy，非 client wire limit（H-21） |
| ENet STUN 維護（H-14） | `--p2p-enet-retransmit-interval` (`0.25s`, clamp `0.05..10`)、`--p2p-enet-retransmit-max` (`12`, `0..100`)、`--p2p-enet-peer-idle-timeout` (`20s`)、`--p2p-enet-half-open-idle-timeout` (`5s`)、`--p2p-enet-max-peers` (`512`, `1..65,536`)、`--p2p-enet-max-half-open-per-ip` (`16`, bounded by total) | 調整 STUN reliable-command 重傳、分層閒置回收與洪泛／資源上限；額外硬限制 datagram 4,096B、probe transport ACK＋echo 共用 `20/s burst 10`（任意 reliable payload 不回 ACK）、reliable queue `64/peer`／`32,768` 全域。MTU/window clamp 與 100ms 維護 tick 屬內部實作值，不對外承諾完整 ENet transport |
| P2P 各階段超時（H-13） | `--p2p-init-timeout` (`8.0`)、`--p2p-stun-timeout` (`12.0`)、`--p2p-punch-timeout` (`10.0`)、`--p2p-speed-timeout` (`5.0`)、`--p2p-host-timeout` (`10.0`)、`--p2p-client-timeout` (`16.0`)、`--p2p-result-timeout` (`45.0`) | 分別等待 `32101`／`32103`／每輪 `32107`／`32109`／Host `32113`／Client `32115`；wait timeout 為有限 `0.1..86400s`（CLI 下限夾取、直接 `ServerConfig` 嚴格驗證，NaN/±Inf／超界拒絕）。`p2p-result-timeout` 為 Host 完成後等待全員按回房的保底，允許 `0` 關閉（`0..86400s`）。一日上限是本地 timer policy，不是 wire 上限 |
| UDP Relay | `--no-p2p-relay`、`--p2p-relay-max-pairs` (`256`, `1..4096`)、`--p2p-relay-idle-timeout` (`180.0`, `10..86400s`) | 雙向打洞失敗時透明中繼；每對 2 sockets；每 datagram 最多 4,096B，無 CLI override；來源 whitelist fail-closed 並 canonicalize IPv4／IPv4-mapped peer；直接設定拒絕 bool／string timeout coercion；native IPv6 P2P endpoint 不支援，且仍要求有效 IPv4 advertise address |
| SQLite 與密碼 | `--db-path` (`server/data/fs_server.db`)、`--no-db`、`--auth-mode` (`register`／`open`／`strict`)、`--allow-remote-open-login` (default false)、`--auth-attempts-per-minute` (`60`, `0..1000000`)、`--auth-attempt-burst` (`64`, `1..65536`)、`--max-auth-kdf-concurrency` (`4`, `1..32`)、`--pbkdf2-iters` (`120000`, `1000..1000000`)、`--save-interval` (`5.0`) | DB 路徑（`:memory:` 可用）；純記憶體；首次綁密碼／不驗密碼（僅開發）／strict 拒絕未預建與無密碼 hash 帳號；open mode 遠端 fresh `1003`／`15001` 預設拒絕，獨立 opt-in 不改變 credential re-auth；所有 fresh `authenticate_login` 嘗試（包含錯密碼及無效帳號）依 canonical source IP 扣 token，0 關閉此 gate；token-based layer re-auth 不走該 gate；PBKDF2 hash/verify 與 GM `/passwd` 共用 semaphore 限制並行 worker，帳號 auth lock 序列化首次綁定／改密碼；設定是本地 anti-abuse/resource policy，不是官服 limit，NAT 使用者共用 IP bucket；KDF 迭代（worker thread；超過上限拒絕、低於下限夾取）；定期 `flush_dirty_async` 間隔（`0` 只靠即時存檔與關機 flush） |
| 比賽結算與 D-17 夾取（R13） | `--stat-collect-timeout` (`2.0`，夾 `0..3.0`)、`--request-stat-report`、`--max-match-play-sec` (`900.0`，下限 `60`)、`--max-match-team-score` (`200`，下限 `10`)、`--max-stat-per-min` (`8.0`，下限 `1.0`) | `8107` 前後收 `7072` 寬限秒數（`0` 不結算）；可先推 `7071` 請客戶端回報；統計收集與結算持久化期間拒絕新開局以保留快照；上場秒數受設定與實際牆鐘×1.5+15s 夾取；先按實際 P2P Host 自己的 7072 得分套 `2×cap`，再夾單隊總分；分數為逐人自報統計，不作 ±6 交叉核對／非 Host 共識 fallback |
| 商城／技能政策（H-30） | `--shop-policy-json`（選填，預設 `""`） | 嚴格 version 1 per-item JSON 價格／需求門檻覆寫；未列項目沿用現有私服公式，不代表官服資料。格式見快速啟動說明。 |
| 日誌 | `-v` / `--verbose` | DEBUG 級封包 PID／長度；`UNHANDLED` 只記 PID、長度與 stage metadata，不記錄 payload 內容 |

### 帳號管理與遊戲內指令（M-14／F-23／F-25）

```bash
# 唯讀盤點 hash iterations 分布及格式；無主 DB/WAL/account-row 寫入（缺失 WAL -shm 時 SQLite 可能建輔助 sidecar），僅輸出 aggregate
python3 -m server.storage --db server/data/fs_server.db audit-passwords
# 列出帳號（uid、GM/BANNED/NO_PW 旗標、角色、等級與 BP/SP）
python3 -m server.storage list
# 預建帳號並設定密碼（getpass 隱藏輸入並二次確認；帳號名同樣驗保留字與非法字元）
python3 -m server.storage passwd myaccount --create
# 自動化可由 secret manager pipe 一行密碼；--password 不再接受，避免密碼出現在 argv
secret-manager-command | python3 -m server.storage passwd myaccount --create --password-stdin
# 變更密碼 / 授予或移除永久 GM / 停權與解封（WAL 下運行中執行，於下次登入、換服入口或 GM 檢查即時生效）
python3 -m server.storage passwd myaccount
python3 -m server.storage gm myaccount            # 加 --revoke 移除
python3 -m server.storage ban myaccount            # 使用共用預設停權訊息
# 自訂原因由安全 pipe 提供，不放入 argv；此範例文字僅供說明
reason-source | python3 -m server.storage ban myaccount --reason-stdin
python3 -m server.storage unban myaccount

# 離線匯入合成 starter profile（預設 server/examples/starter_guard.json）
# 先停止遊戲伺服器並備份 DB；匯入後重啟以載入新角色
python3 -m server.storage --db server/data/fs_server.db seed-character myaccount SeedGuard
```

`seed-character` 只接受既有帳號、通過 `validate_char_name` 的新名稱及 1..3 個角色槽位；Profile
JSON 採嚴格 schema／duplicate-key rejection，所有商品／技能 ID 與角色型別、等級、前置技能及裝備槽位均依本地 `.pak`
目錄交叉驗證。預設 profile 是**合成的本地範例**，不是官方角色存檔／購買紀錄／官服預設或政策證據；只有本地
server loopback 回歸，未經 Windows stock-client 驗證。標準 `load_all()` 預檢可能重鑄既有 legacy owned-item
UID；請先備份 DB。可用
`--profile PATH` 指向另一份 version 1 JSON。

遊戲內：`/passwd <新密碼>`（任何玩家改自己的密碼；即使在密語頁輸入也在廣播前攔截）；GM 另可用
`/setgm <帳號> <0|1>`、`/ban <帳號> [原因]`（線上目標立即斷線）、`/unban <帳號>`、`/announce <訊息>`、`/kick <角色名>`、
`/kickall`、`/rt [角色名]`。schema
v3
以 Python Unicode `casefold()` 建立帳號／角色 `name_key` 唯一索引，並由 SQLite
trigger 維持同一規則；登入、CLI、GM／ACL、角色撞名與 owner mapping
共用此鍵，名稱顯示仍保留原始拼法。`COLLATE NOCASE` 僅保留給 SQLite ASCII 相容／外鍵用途，不作 Unicode 身分政策。

> **名稱與編碼**：`char[15]` 含 NUL 上限 **14 CP950 bytes**（Big5 中文最多 7 字）；`CharSummary.__post_init__` 與
> `truncate_cp950_bytes` 不截半個雙位元組字，確保 `6100`／`6009`／`6017`／`5002` 名稱位元組一致。自動建角撞名以 CP950
> byte 安全後綴處理，兜底
> `Plr{uid}` 恆 ≥4B；真實創角走 `char_name_error_code`（4..14B、`curse.txt`＋`guest*`/`System`/`Unknown` 保留字、禁
> `?`／控制字元／`/\:*?"<>`｜等）。

## 執行自動化測試

```bash
# 加解密單元自測（含 tamper / replay / 邊界長度）
python3 tools/re/tcp_codec.py

# 伺服器 TCP/UDP loopback 端到端測試（目前 48 個案例，不需啟動外部服務；以 `-W error::ResourceWarning` 執行）
python3 -W error::ResourceWarning -m unittest server.test_smoke -v
```

### 格式與靜態檢查

Python source uses a 100-column Ruff format policy from the repository-root `ruff.toml`. Ruff is an optional development
tool; the server still has no third-party runtime dependencies.

```bash
ruff format --check server/*.py
ruff check server --select F,E4,E7,E9,I
```

涵蓋 **48 個案例**（多數 TCP／SQLite 案例以 `p2p_handshake=False` 加快；`test_stage4_p2p_start_handshake` 與
`test_stage4_symmetric_nat_udp_relay` 使用真實 UDP ENet STUN／relay 與完整 `32100..32115`）：

1. `test_auth_attempt_limits_registration_race_and_kdf_cancellation`：F-42：source-IP token
   bucket 將錯密嘗試也計費並共用
   IPv4-mapped bucket；LRU 狀態有界；驗證 PBKDF2 semaphore 在 waiter
   cancellation 後仍等 thread 完成，兩個首次綁定密碼競爭僅執行一次
   KDF；direct config／CLI 資源與 u16 payload setting boundaries。
2. `test_channel_9184_slot_c_and_back_to_slot_a`：`9184/9185` Slot C → 大廳 → 回 Slot A 以真實 token/ticket `1023` →
   20B 相容 `1004`。
3. `test_channel_isolation_room_settings_and_kick`：ch1/ch2 完全隔離；非房長拒改；`6040`、`6173`、`6032`
   1v1（`8024 @86==2`）；房滿
   `-1`；跨／同頻道 `/invite`；Room `/find` 用 `5002 type=9`、Lobby `/find` 193B／1B `6039`；`/kick` `4006` → 被踢者
   `8007` →
   恰一次 `4002{0}`＋大廳 `op=1`。
4. `test_char_sync_6011_and_starter_assets`：`build_6011` 逐欄位與 `@43/@59/@73=0`；catalog 三重過濾（保留 `sub_8F6090`
   **30** 個特效豁免）、全 811 `.pak` 驗 `c0.bml` 與男女初始四件裝 0-missing；GM 改 BP/SP 後 `6012→6011` 即時反映。
5. `test_f28_new_account_sqlite_work_stays_off_event_loop`: 外部 SQLite `BEGIN IMMEDIATE` 寫鎖期間，以 event-loop timer
   釋放並完成新帳號／starter ID reserve 與存檔；延遲 ACL 讀取不可阻塞 loop，且 concurrent in-memory
   GM 更新不能被舊 ACL 結果覆寫。
6. `test_full_login_char_channel_lobby_flow`：握手 → malformed／valid `20000` heartbeat（pre-auth `1B/4B` no-ACK；僅 0B
   收 `20001`）→
   `1003/1004`（101B、隨機 `session_token`；另測 malformed/valid `6006{i32 0}` shape/no-reply）→ `6134/6135`＋`8498` →
   `6099⇄6100`（回聲
   `req_slot`、`char_type∈1..5`）→ malformed/non-empty and valid 0B `8740` both logged/no-op as appropriate, no reply or
   state change → `6008/6007` → `15401/15402` → `6010/6009` → 換服 `6385/1024` → `8001/8002`（begin `@12==1`）→ `6017` →
   Lobby malformed `20000` no-ACK/state-stable plus 25 valid empty ACKs → malformed/valid `6016{u32 0}` shape/no-reply
   checks → `6016/6017`。
7. `test_game_end_return_to_room_and_lobby`：Game 查詢封包不多回包、`4015→4016{1}`、Game `/announce` 分層（Game
   `9`／大廳
   `0`）、`8107{0}` 回房重同步再開局、比賽中 `4001{1,0}`→**`4002{0}`**（非 `8064`）＋大廳完整 `op=1`＋殘局自動
   `8107`、`--game-duration`。
8. `test_game_tcp_result_return_and_tutorial_acks`：`6085`、`7051→7052`、`4131→4132{0}`、`6028/6029`、`8213→8214`、
   `8263→8264`、`8802→8803`；僅
   Host 完成由 `--p2p-result-timeout` 收 `8107`、全員 `6200/7012` 立即回房；`8063`→**`4002{0}`**＋殘局 `8107`。
9. **`test_h30_private_shop_policy_overlay`（R68 H-30）**：version=1 私服 JSON
   schema、重複 key／未知欄位／未知 ID／bool／負價／BP 或
   SP 換算上限外值／缺單側價格／雙零價格／無效先修與循環拒絕、兩種價格的合法上限值接受及雙正價格接受；
   CLI／`ServerConfig`
   wiring；商品清單／popup／實際購買／inventory BP refund
   quote、商品等級門檻，以及技能清單／等級與先修門檻／SP 扣款回執。未列項目仍用既有公式，測試不宣稱官服價格或門檻。
10. **`test_invalid_character_json_fails_closed_without_data_loss`（M-14 儲存防護）**：對角色 inventory／skills／stats
    六種
    JSON 欄位注入 malformed JSON，並覆核未知 item/skill、無效 equipped
    slot、超長 stats；載入必須拒絕並保留原始 DB 欄位，不得默默改成空清單或 starter outfit。
    另覆蓋跨角色重複與 legacy 低號
    owned-item UID 的全域重鑄、counter 持久化及同一 store 連續 `load_all()` 後的 UID 穩定性。
11. `test_lobby_oninit_sync_and_cursor_paging`：`6012→6011(@0==1)`、`6167→6168{-1}`；12 間房（含
    `room_no=10..12`）`list_mode=1@12` 游標上下頁；`8082→8083` 4B／12B 詳情 query compatibility、`8080→8081`
    不重排清單、`8029`。
12. `test_m14_sqlite_persistence_auth_and_ban`：空密碼
    `-3`、兩次完整重啟保留等級／獎盃／冠軍／逐角色 BP/SP／雙角色與遞增 `uid`/`char_id`；運行中外部
    `set_gm` WAL 寫入不被關機 flush 覆寫；錯密碼 `-3`、密語 `/passwd` 攔截且舊密碼失效、外部 `set_ban` 132B
    `1004(-50)`、`strict` 拒陌生帳號。
13. `test_multi_client_lobby_presence_chat_and_gm`：雙客戶端互見 `6017 op=1`、繁中聊天、密語、`5001`
    common/Tournament/control parser variants、Tournament type 12 不誤投 Lobby、未授權 GM `{op,0,0}`、授權後
    `40001/40000` 與 Lobby `6017 op=1` 等級刷新、離線
    `op=3`。
14. `test_p1a_empty_char_external_ban_and_gm_kickall`：空角色 `current_char()`
    安全（開房／GM／`6010`／`_enter_lobby`）、外部
    CLI 停權於 `6385`／`1031`／`1003`／`1023` 即時攔截、GM `/kickall` `5507→5508`。
15. `test_p1a_host_leave_room_level_and_chat_rules`：2v2 P2P Host 中離立即 `8107` 全場回房、房內 GM `40001 op=1` 播完整
    `6017 op=1`、Game 隊伍聊天保留 `type=4` 並同隊過濾、`/announce` 對 Game 廣播 `type=9`、大廳 `chat_type=12`
    正規化、`6012` 限
    Lobby、`--chat-min-interval` 限流、`/ban` 自己斷線。
16. `test_p1a_preauth_gates_handshake_and_limits`：封死 `6134/6099/6010/9184/6385` guest 後門；`3407`
    startup/account-binding 次序未證前仍維持 pre-auth gate；另驗 `ticket37` 輪替、明交握 `10/12`
    長度、payload 上限、stage 閘門與 `15001` exact 197B parsing、`@127` password auth、register/strict/open
    policy。Stock-client runtime 仍待 M-15。
17. `test_p1a_wire_layout_and_name_validation`：`8002 begin @12`、`6033 @16/@20`、`/banana` 不誤吞、Big5 999B
    安全截斷、`x*32` vs `x*33` 密碼一致拒絕、帳號／角色保留字與長度校驗。
18. `test_r12_handshake_unlock_and_lobby_gm_kick`：交握失敗／房長 `6046` 取消／房員中途離房分別回 `6025{-1/-2/-8}` 解鎖
    `Room+1853`；大廳
    GM `/kick`（非 GM 拒絕、Lobby 不誤送 `4006`）。
19. `test_r12_p2p_guards_cli_and_storage`：relay 空 whitelist fail-closed、same-key reuse reset、`close()` 清除
    peer/ports 與配置競爭上限；ENet 4,096B ceiling、connectID `0x0A` collision、reliable reorder/dedup、established-only
    probe、ACK＋echo token-bucket anti-amplification、O(1) half-open per-IP cap／分層回收、維護 send `OSError` retry／task exception retrieval；`32103` IP/observed-port
    驗證；H-04 room ID signed-i32 wrap、H-14 預設／自訂 ENet tuning、direct-Config type/bounds rejection 與 live
    endpoint cap、H-03 starter type/position/height default、bounds、CLI wiring、sync/async and persisted-empty
    auto-create/no-auto behavior；H-16 `--max-characters` CLI 接線；以 AST 動態比對 `ServerConfig` 全欄位與
    `main()`（**67/67**）、`storage passwd --create` 命名校驗、禁用 `--password`／`--reason` argv；覆蓋
    getpass／`--password-stdin`、共用預設停權理由與 `--reason-stdin` 自訂值落盤，以及 reason
    stdin 的 TTY／空值／NUL 拒絕、NUL 密碼拒絕和 POSIX DB/WAL/SHM `0600` 權限。
20. `test_r12_result_golobby_race_and_avatar_sync`：Result `7012{1}` 先觸發回房再送 `4001`/`8007` 之競態仍回
    `4002{0}`（不送
    `8008`/`8064`）；進出房大廳 `op=3`／完整 `op=1`（含空房刪除封包序與 `8001` 僅列大廳玩家）。
21. **`test_r13_create_and_delete_char_chain`（R13）**：`--no-auto-create-char` →
    `8716→8717`／`8051→8052`／`8043→8044`／`8036{0,1,2,5}`／`6201→8037{2,1}`
    建角（含禁詞／長度／NOCASE 撞名／特殊角 Lv16 門檻與
    `char_name_error_code` 單測）→ **`6393` 輪播聚焦後以 `8716→8717` barrier 斷言角色未被誤刪** →
    `8498`＋`8038→8039{0,0,slot0}`
    刪角落盤 → **`8307{120}→8308{120,0}` 8B** → `6211→6212{-1}`。
22. **`test_r13_itemshop_and_myitemshop`（R13＋D-12）**：`6061` 店間直切（`_LOBBY_OR_SHOP`）、`6067→6068`
    多包（110B、`@93==1`、`@77` owned）、`6065→6066` 39B＋尾 1B（d8 quote／d12 lock）、6213/6214 item-lock／Room
    refresh／拒售／重複
    lock 和錯配 UID-code 測試、`6095→6096`、`6079→6080` 61B／8B、官方
    **`6069{2,-1,321402,0,0}`**→**`6070` 16B**＋`6077`＋`6011`、男角初始上衣 `2313381` 與 `321402` 同槽換裝
    **32B 先脫後穿 `item_code` 鏈**、出售與 uid≥`100_000` 重開保留、店內 `5002 type=3` 且不誤收大廳 `8002/type=0`、F-28
    `ticket`
    不覆寫；另回歸 XOR-0xFF＋CP950 BML XML decoding（非 ASCII asset path）。
23. **`test_r13_room_modes_passwords_and_match_settlement`（R13）**：`6032` 16B 保存 `game_type(16→0)/sub_mode` 並按
    `6033→8024` 序廣播；`6053→6054` 17B＋`8002 @45`；`5505→5506{0|1}`；房長與 GM `40002 /rt`；GM `replace` 不丟 R13
    欄位；`parse_7072` 拒 79B／NaN／越界，`_settle_match_now` D-17 夾取、Host 削頂、`settled_seq`
    重入不雙發、`abort=True`
    不發獎、無入帳不多推封包，入帳後推 `6077`＋`6017/6011` 並於重啟保留 EXP／等級／W-L／統計。
24. **`test_r13_skillshop_and_myskillshop`（R13）**：`6101→6102`、`6105→6106`（16B hdr＋6×36B）、`6107→6108`（含前置未學
    `-3`＋`req_id`）＋`6077`、`6113→6114`、`6115→6116`（18B＋8B×n、`5+extra_slots`）、`6117/6119→6118`＋補推
    `6116`、槽位上限 `-2`
    與重啟持久化。
25. **`test_r14_channels_initial_currency_level_cap_and_uid_floor`（R14）**：`--channels-json`
    筆數／ID／名稱／等級／容量驗證、`--initial-bp/--initial-sp` 真實建角與 DB 持久化、45 級 EXP／GM clamp、帳號 UID
    floor 單一化。
26. **`test_r14_new_tab_create_join_and_observer_toggle`（R14）**：新版 `3007→3008` 建房／加入及錯誤分支；房長
    `8750→8751` observer toggle、`8024 @92` 狀態同步與不從 `6018/8023` 形成回圈。
27. **`test_r14_new_tab_page_cursor_ack_and_d19`（R14）**：`3001` 四 filter index、全部頁碼／候房 cursor／前後切片、每個
    `3002` frame 後 `3450{kind+1}` ack；kind=1 球隊列表不混一般房，房間增量只送普通 tab；`8029`
    新 tab 安全刷新，保證新版 tab 不收 `8002 begin`（D-19）。
28. **`test_r14_room_quickbag_and_shop_gm_refresh`（R14＋第十七輪 F-19＋D-12）**：Room `5060→5061` 穿／脫，`6213→6214`
    item-lock 後從 Room stage 發 `6065` 並確認 d12=1；另測出售與比賽中換裝拒絕、`6017 op=1` 外觀刷新；Room GM
    `40001 op=4/5` 依序收到 `40000`
    後推 `6077{0,sp,bp}` 並驗逐角 BP/SP；`6040{0}` 無回包且地圖不變；商店 GM op=1/4/5 `5002 type=3`＋`6077`＋`6011`
    即時刷新。
29. **`test_r15_m19_action_slot_readonly_fallbacks`（第十六輪 M-19）**：五個 0B 查詢的回覆長度／count 欄位正確；拒絕多餘
    request bytes；只讀空狀態不購買、不裝卸，且 `6116.extra_slots` 不變。
30. `test_redirect_token_isolation_and_char_sync`：同 IP Alice/Bob redirect 隔離；非 loopback 單一 pending 預設
    `6385→1024(-1)`、只有 opt-in 才接受；多帳號在預設／opt-in 下皆 fail-closed 且不消耗；loopback 多帳號在 option
    off/on 都維持原版相容行為；偽造
    token `1023→1004(-1)` 不消耗佇列、Slot B `1003`、Slot A `1023 @70` 選角同步、Carol Slot C
    `1031→1024{0}`、TTL 過期後有效 token
    續接（D-18②）。
31. `test_room_lifecycle_two_clients`：開房（`8024` 105B、`@86 max_players`）→ 進房 → `type=9/4`
    聊天隔離、Tournament-layout type 4 不誤投 Room team chat → 換隊 → Ready（無 `15302`）→ 非房長 `6022` 拒絕、`6046`
    不誤開局、`--require-ready` 拒絕（房長收
    `6025{-8}` 解鎖）→ 開局 `6025{0}` → 房長移交與空房刪除。
32. `test_room_solo_start_and_join_errors`：不存在／房滿 `-1`、比賽中 `-1`＋說明、`--no-solo-start`
    拒絕解鎖；`8007`＋`4001` 雙發冪等 → `4002{0}`、房長移交、空房 `8002 op=3/4`、回大廳 `op=1` 重掛。
33. `test_split_port_mode`：`--game-port` 獨立大廳埠轉址與進場。
34. `test_stage4_p2p_start_handshake`：3 人 2v1 builders/parsers 邊界 → 真實 UDP ENet `CONNECT/VERIFY_CONNECT`＋5 次
    STUN echo（`0x0A` connectID collision）→ binary `.data` 的 `dword_118D230` 12-DWORD
    table、reliable/unreliable/unsequenced/fragment lengths（fragment `dataLength@+6`）與截斷界線 → `0x0A '1'/'2'`
    打洞與
    `'a'` 測速 → 可達性優先重選 Host（第二次 `32110`）→ Host `32112 @4=0`＋5B 預打洞 → Client `32114`
    同 socket 真實 ENet 連 Host bot → `6025{0}`；交握中離房原子取消、錯誤／逾時 `6025{-1/-2}` 解鎖。
35. `test_stage4_symmetric_nat_udp_relay`：雙向 `recv_cnt=0` → 自動配 `RelayPair` 重送 `32106`
    → 真實 UDP 經 relay 打洞、Host
    預打洞、Client ENet 握手 → `6025{0}` → 經 relay 送真實 `0xD1` Composer `1101` 並於 Host 端解碼 → `6200` 回房後 relay
    socket
    完全釋放。
36. `test_storage_kdf_and_custom_client_version`：120k PBKDF2 繁中密碼、NUL／空密碼／>32B、salt/hash 長度、1k..1m
    iteration 與
    CLI 上限邊界；自訂 `client_version` 套用 `1003` 與 Slot C `1031 @155`。
37. **`test_storage_password_hash_audit_is_read_only`（H-23 存量預檢）**：唯讀盤點有效／超上限／錯長度 hash、未綁密碼及
    iteration
    histogram；覆蓋仍有未 checkpoint WAL 的 DB、無帳號名／salt／digest 洩漏、既存檔案位元組不變，以及 missing
    path 不會被建立。
38. **`test_storage_save_is_atomic_and_id_reservations_are_transactional`（F-28）**：在第二角色寫入注入 trigger
    failure，驗證既有帳號／角色完全 rollback、新帳號無殘列；跨兩個 AccountStore 並行預約 UID／char ID，無重複 ID。
39. **`test_storage_write_failures_restore_dirty_and_auth_retry_mode`（F-28）**：注入同步 flush、非同步 flush 與立即 ACL
    save
    失敗，確認 dirty 狀態會恢復，`touch_auth=True` 不會在 retry 時退化成一般存檔，重試可寫入最新值。
40. **`test_storage_writes_are_ordered_and_shutdown_waits_for_worker`（F-28）**：用 gate 控制週期 flush 與即時存檔順序，
    確認舊
    snapshot 不覆蓋新值；asyncio waiter 即使連續收到取消仍等待 SQLite
    worker 結束、保留 write-lock 並恢復 dirty 狀態，server shutdown 會
    drain worker 後才關 DB。
41. `test_tcp_admission_cap_and_shutdown_closes_pre_auth_clients`：F-42：跨 listener active TCP
    cap 在拒絕前不建立 client task、斷線回收 admission slot；匿名 pre-auth socket 即使未進 `online` 仍由 `stop()`
    關閉並在 idle timeout 前完成 shutdown。
42. **`test_unicode_casefold_account_character_keys_and_legacy_migration`（F-23）**：希臘字母 casefold 帳號／角色鍵、v1
    rebuild 與 v2 backfill、legacy collision fail-closed／rollback、canonical owner mapping、`passwd --create`
    不重複建帳、Unicode login/admin lookup 與 `_AccountMap` 碰撞拒絕。
43. `test_version_and_char_errors`：版本錯 `-11`；未知頻道 `-2`、關閉 `-30`、等級不符 `-23`；M-16 `8036 sub=2` 重名
    `8037{2,-1}`；`6099{-1}`/`{0}` 回聲與不覆寫 `selected_char`。
44. **`test_seed_character_profile_catalog_persistence_and_lobby_sync`**：嚴格／重複 JSON key 與 catalog
    相容性驗證、`seed-character` CLI 成功／撞名／滿槽、legacy slot gap 填補後保留原選角、owned item
    UID 與角色技能持久化；本地 Lobby `6011`／`6114`／`6116` 同步回歸（不代表 stock-client runtime 相容）。
45. **`test_m07_room_password_is_client_local_and_8005_join_omits_it`（M-07）**：local loopback 證明 legacy `8002 @45`
    明文與
    `8005{0, room_no}` 8B join 不含密碼、伺服器不作密碼驗證；
    這不是 stock-client/runtime capture 或 official server contract。
46. `test_6008_6010_exact_static_request_shapes`：`6008` 僅接受 4B、`6010` 僅接受 21B；錯長 warning/drop 且
    no-reply/state-stable；有效 `6008→6007` 與非零 17B tail 的有效長度 `6010→6009` 均保留。這是本地 parser policy，
    不證官方 contract 或 runtime malformed behavior。
47. `test_d17_score_caps_use_the_elected_host_report`：以 elected P2P Host 而非 room chief 辨識 Host 個人 `7072`
    得分，先削頂再套 team-score cap；不把逐人自報誤稱 Host/Client 共識核對。
48. `test_d17_settlement_window_blocks_a_new_match`：統計收集與結算持久化期間拒絕新開局，
    回 `5002`＋`6025{-8}` 解鎖，避免新局覆寫待結算 roster/report snapshot；
    另驗證背景結算 task 會取回例外，只記 task name／
    例外類別，且不觸發 loop unhandled-task 記錄。

## 安全與封包大小防護

- **BP/SP signed-i32 範圍**：`MAX_CURRENCY_I32` 限定 direct config、持久化值與 packet
  builders；storage 對既有超界資料 fail closed，settlement／sale credits 飽和至上限。
- **帳號資料檔案權限**：POSIX 上 `AccountStore` 會在 SQLite 寫入前限制主 DB 與既有 WAL/SHM 檔案為 owner-only
  `0600`；新建 sidecars 亦在
  schema 初始化後核對。此政策保護持久化 password hashes／tickets，不替代備份、目錄 ACL 或 Windows ACL 管理。
- **管理 CLI 敏感文字輸入**：不再接受 `--password` 或自訂 `--reason` argv；密碼預設以隱藏 `getpass`
  二次確認，自動化使用非 TTY `--password-stdin`。停權理由可省略以用共用預設訊息，或用非 TTY `--reason-stdin`
  讀一行。pipe 來源仍不得把敏感字面值寫入 shell 命令／history。
- **S->C 8192B 上限**：客戶端 `sub_5E77E0`（L254610）以 8192B 堆疊緩衝收包，`ClientConnection.send()` 對所有加密 S->C
  payload 強制
  `<= 8192` bytes（`6068` 每包 60×110B＋12B＝6,612B；協定上限 74 筆）。
- **聊天 999B Big5 安全截斷**：`sub_70C350`（L383778）`strcpy` 至 `Destination[1000]`，`build_5002` 以
  `truncate_cp950_bytes(..., 999)` 截斷，不留懸置 lead byte（F-21）。
- **加密幀完整性**：每包 `tag`/`seq` 由 `TCPPacketCoder` 驗證，重送、竄改或金鑰失步即記錄並關閉。
- **認證與資源邊界（P1-A／R12）**：`PRE_AUTH_PIDS`＋`STAGE_ALLOW`、明交握 `10/12`
  `len==0`＋單一 deadline、`--max-c2s-payload` 讀
  body 前把關、body 10s 上限、聊天限流、每入口 `refresh_acl_async` 查停權、非 loopback 0B `6385` 預設拒絕任何 pending
  redirect；`--allow-insecure-reauth`
  僅在 pending 只涉及單一帳號時才允許，若多帳號則即使 opt-in 也 fail-closed，loopback
  保留相容（D-18）。由於封包為 0B，身份缺口在 opt-in／loopback 仍存在；`--game-port` 共用 per-IP queue、不提供身份。UDP
  relay whitelist fail-closed、datagram `max_packet=4096`、pair reuse/close 清除已學 endpoint、max-pairs 與 idle
  bounds；但 IP whitelist
  只是反射／來源過濾，不是帳號認證：同一 public IPv4 的不同連線無法區分，能向配對 relay
  socket 發包的同 IP 來源可能占用／更換 peer endpoint；目前 client protocol
  沒有 per-player relay token（D-18③）；ENet datagram 4,096B、valid reliable STUN probe 的 ACK＋echo 共用
  `20/s burst 10`（其他 reliable payload 不回 ACK）、可靠佇列 64/peer／32,768 global、每 IP 16 half-open O(1)
  cap／全表 512 分層
  TTL；`32103` `pub_ip` 釘回 TCP `peer_ip` 且 `pub_port` 必須命中近期 server
  observation，阻止偽造打洞端點（F-39／F-40）。
- **F-42 本地 TCP/auth resource policy**：全 listener 共用 1,024 active connection default（可設
  `1..65536`），每 listener backlog default 100（`1..65535`，OS 可裁切），StreamReader watermark 16 KiB；fresh
  `authenticate_login` 每次嘗試（包括
  wrong-password／invalid-account）按 canonical peer IP token bucket 計費，預設 60/min、burst 64、4,096 LRU
  entries；PBKDF2 verify/hash 及 GM `/passwd` 共用最多 4 個 worker
  slots（`1..32`），同帳號 bind/change-password 序列化。全部是可調本地政策，不是官服容量或已證
  wire limit；同 NAT 使用者共桶、LRU
  churn 可重置最舊來源歷史，需按部署環境壓測並調整，SYN／分散式 flood 仍需 OS/upstream controls。Fresh-login
  throttle 不套在基於 ticket/session token 的 layer re-auth。
- **Payload 設定證據界線（F-22／F-42）**：預設 16 KiB C2S cap 是本地 reader resource policy，最大已知靜態 client send 為
  2,049B；TCP codec 的 encrypted length field 是 u16，故 CLI/direct
  config 的上緣 65,535 只表示欄位可表達範圍，不證明 stock client/server 接受 65,535B
  payload，也不作官方最大值宣稱。CLI 對低於 1 KiB 值保留舊 floor；direct `ServerConfig` 接受 `0..65535`。
- **戰績自報信任邊界（D-17）**：Host 權威直連 P2P 不經伺服器模擬物理與比分；`parse_7072`＋`_settle_match_now`
  以嚴格型別／範圍檢查、單局 `settled_seq` 冪等、牆鐘與每分鐘速率夾取、Host 本人得分上限、隊分上限及最低上場
  20s／非平手條件降低單人改機刷分。`7072` 是逐人自報；本地策略不做 ±6 分 Host/Client 交叉核對，也不以非 Host 共識替代
  Host 結果。這些限制**無法根除全房串謀自報**（屬原版協定結構性限制，需於營運規則與 M-15 實機紀錄補強）。
- **密碼房明文限制（D-18①）**：原版由 `8002 @45` 對大廳廣播明文密碼、客戶端本地
  `strcmp`；相容原版即無法對同大廳抓包者隱藏密碼。要真正保密須改客戶端改送自訂驗證封包。

## 目前狀態與證據邊界

> **完整缺失／有疑慮／硬編碼盤點**：正式 issue 與證據門檻以 [`docs/08`](../docs/08-audit-gaps-and-hardcoding.md) 和
> [`docs/09`](../docs/09-open-items-and-evidence.md) 為準。F 42 ✅／1 🔶；M 5 ✅／11 🔶／3 ⚠️；D 12 ✅／1 🔶／6 🔍；H 23
> ✅／5 🔶／1 ⚠️／2 🔍；合計 112 個 F/M/D/H IDs、30 個非 ✅ issue；目前合併 180/180 warnings-as-errors tests（48
> smoke＋132 RE）。Table B 保守列出
> 41 個有限記錄／no-op／固定政策／降級 handler。C2S 的 302 個無 handler 是 client
> sender 與本地 handler 的靜態集合差，不是 302
> 個已證實缺失功能；symbolic 長度、靜態 reader/sender 與 PID 鄰接均不單獨證明 runtime 可達性或 server contract。

目前 warnings-as-errors Python 回歸為 **180/180**（48 個 server loopback cases＋132 個 RE tests，內含 audit tests
52/52；合併 **180/180**）；TypeScript 另見 [`server-ts/README.md`](../server-ts/README.md)。`ServerConfig`
**67/67 欄位已接到 CLI**，7 個正式 Python 模組共 **15,255 行**；模組行數與 smoke-test 清單由
`tools/re/audit_coverage.py` 對帳。

本地 TCP/UDP loopback、SQLite failure-injection、靜態一致性與 mutation
guards 只證明目前 checkout 內所測範圍。尚未執行 Windows/Wine
stock-client 完整流程、封包捕獲、官方伺服器對照或真實外網／NAT 驗證；不要把「已
review／與文件一致」改寫成「已證明線上完整相容」。舊輪次紀錄見
[`docs/review-history.md`](../docs/review-history.md)。
