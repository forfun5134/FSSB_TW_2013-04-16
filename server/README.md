# FreeStyle TW 2013-04-16 — 伺服器（Stage 1–3：登入／大廳／房間 ＋ Stage 4：P2P 交握／Relay／收尾 ＋ M-14 SQLite 持久化）

本目錄提供純 Python 3 標準函式庫（`asyncio`，無第三方依賴）實作的 TCP 伺服器與 ENet 1.1 變體 UDP STUN 端點，
TCP 協定編解碼直接重用已經 `objdump` 驗證的 [`tools/re/tcp_codec.py`](../tools/re/tcp_codec.py)。

> **目前範圍**：
> 1. 明文握手 → 帳密登入 → **角色槽位（`6134/6135/6099⇄6100`）→ 頻道列表（`6008→6007`）→ 進頻道轉址（`15401→15402→6010→6009`）**（或模式頻道 `9184→9185`）
> 2. 換服重連握手（**per-IP FIFO redirect＋`1004` session token/ticket 驗證**）→ **按 `channel_id` 隔離的大廳**（`6385→1024`／`1003→1024`）→ 大廳場邊 3D 玩家名單、聊天／密語、`/find` 角色資訊卡、GM 數值指令（`--gm-account` 白名單）
> 3. **房間生命週期**：房間列表（`8001/8029→8002`，`8080` 排序）、開房／進房（`8005→8006`）、房間初始化（`6018/8023 → 8024 + 6041 + 6033 + 6017`）、房間聊天／隊聊、`/invite`、`/kick`（`4006`）、GM `/announce` 跨層公告、換隊（`6020→6021`）、準備（`15301→6017 op=2`）、**房長房內設定（換圖 `6040→6041`、1v1/2v2/3v3 `6031/6032→6033+8024`、房名 `6173→6176`、隊名 `6175→6174`）**、離房與房主移交（`8007/4001→8008/4002`）
> 4. **Stage 4 開局 P2P 交握（預設開啟，ENet `net_type=2`）**：`6022` → `32100→32101`（後端設定）→ `32102→32103`（對內建 UDP ENet STUN 端點測公網位址與 RTT）→ `32110`（初選 Host 公告）→ `32106→32107`（peer 打洞）→ `32108→32109`（多人上傳測速）→ 最終 Host 評選 → **[雙向打洞皆失敗時自動配置透明 UDP relay 重打洞 `32106→32107`]** → Host `32112(@4=0)→32113`（Host 先對各 peer 送 5B 零值預打洞）→ 各 Client **`32114(22B)→state 6 ENet CONNECT→32115(8B)`** → **全員就緒才廣播 `6025{0}`** 切入 `CLogicLayer_GamePlayGround`。任一玩家回非 0 錯誤、逾時或中途離房／斷線，整局原子中止回 Room（房內 `5002 type=9` 提示、大廳 `8002(2)` 恢復等待中）。**比賽自然收尾回房（Host `7051→7052`、state 14 與結算畫面 `6200`/`7012` 全員送達 → `8107{0}` → 客戶端自動重送 `8023/8710/6018` 重同步，可再次開局；含 Host 完成後 `--p2p-result-timeout` 保底）**、**比賽中／結算離房（`8007`/`4001`/`8063` → `8064{0}` 回大廳＋殘局自動拉回房間）** 與 **教學／AI 封包（`8213→8214`、`8263→8264`、`8802→8803`、`4131→4132`）** 皆已實作。
> 5. **M-14 持久化**：CLI 預設將帳號（PBKDF2-HMAC-SHA256 密碼雜湊）、全服唯一 `char_id` 的多角色外觀／已穿裝備、BP/SP/獎盃/冠軍、GM 與停權旗標存入 `server/data/fs_server.db`（`--no-db` 關閉），並提供 `python3 -m server.storage` 管理工具與遊戲內 `/passwd`、`/setgm`、`/ban`、`/unban`（見 [`docs/06`](../docs/06-launch-channel-lobby.md) §8）。
>
> **尚未實作／待驗證（真實客戶端實測與可選擴充）**：開局交握選出的 **Host 是其中一位玩家的客戶端**（在自己機器上執行 `FSP2PNetEnetServer` 與籃球權威模擬），進場後 `1101` 登入、`1000/6501` 移動、`6602` 開球、`6601` 結算由玩家之間經 modified ENet 直連交換（見 [`docs/05`](../docs/05-p2p-game-protocol.md)）。伺服器端的開局交握、對稱 NAT UDP relay、比賽收尾回房與教學／AI TCP 回覆皆已完成；尚待：(1) **真實 Windows 客戶端實測（M-15）**驗證 `32114` state 6（直連與 relay）連上玩家 Host 的完整進場、首個 Composer `1101` 與整場打完回房；(2) 可選的 `net_type=0`（RakNet）STUN 離線握手（故預設 `net_type=2` ENet）。測試自動回房可用 `--game-duration SEC` 在送 `6025{0}` 後 SEC 秒送 `8107{0}`；僅做無 P2P TCP 測試時可加 `--no-p2p-handshake` 讓 `6022` 直接回 `6025{0}`。詳見 [`docs/03`](../docs/03-p2p-transport.md) §1、[`docs/08`](../docs/08-audit-gaps-and-hardcoding.md) §2.1、[`docs/07`](../docs/07-room.md) §9。

## 檔案說明

| 檔案 | 內容 |
|---|---|
| `protocol.py` | 依據 `docs/02`、`docs/03`、`docs/06`、`docs/07` 驗證過的封包組裝／解析器（每個函式附 VA 與 `.c` 行號）；CP950 定長字串處理、`CharSummary`、`ChannelInfo`、`RoomSummary`；`build_32100..32114`／`parse_32101..32115` 與 `CPacketComposer`／`CPacketDecomposer`（`compose_p2p`／`decompose_p2p`） |
| `p2p_enet.py` | ENet 1.1 相容變體 UDP STUN／RTT 端點（`ENetStunProtocol`）：40B/36B `CONNECT`/`VERIFY_CONNECT`、reliable ch0 去重＋ACK、重傳與閒置清理，回覆 28B `0xD1 '0'` echo（`@9..24` 觀察 IP、`@25..26` LE 觀察 port） |
| `p2p_relay.py` | `P2PRelayManager`／`RelayPair` 對稱 NAT 透明 UDP 中繼：每配對雙 ephemeral socket 雙向轉發、僅收玩家已知 IP 且雙端就緒才轉發（防反射放大）、idle 回收與配對上限 |
| `start_handshake.py` | `GameStartHandshake` 非同步狀態機：`32100..32115` 分階段收齊與 `seq` 校驗、最終 Host 評選（全員可達＞Open NAT＞可達數＞RTT＞上傳速率＞房長＞入房序）、打洞失敗 relay 重打洞、實測打通位址優先（避免 CGNAT 同公網 IP 誤判區網）、逾時／錯誤／取消處理 |
| `fs_server.py` | `asyncio` TCP 伺服器：握手 `10/11/12`、滾動 XOR 收發、帳號／角色記憶體狀態、Slot A/B/C 轉址與換服、大廳多人同步、`GameRoom`／`RoomMember` 房間狀態機與聊天、開局交握生命週期、結算回房表決（`6200`/`7012`→`8107`）與教學／AI TCP 回覆 |
| `storage.py` | M-14 SQLite WAL 持久化（`meta`/`accounts`/`characters` schema v1、全服唯一 `uid`/`char_id` 交易配置、PBKDF2-HMAC-SHA256 密碼雜湊、`load_acl` 即時同步外部管理變更）與帳號管理 CLI（`list`/`passwd`/`ban`/`unban`/`gm`） |
| `test_smoke.py` | `unittest.IsolatedAsyncioTestCase` loopback 端到端測試（**17 個案例**，以真實 TCP/UDP socket + SQLite temp DB 從 `TCPPacketCoder` 客戶端視角走完整流程） |

## 快速啟動

在**倉庫根目錄**執行（需要 Python 3.8+）：

```bash
# 本機測試（預設綁定 0.0.0.0:10001，6009/9185 轉址填 127.0.0.1:10001）
python3 -m server.fs_server

# 區網／另一台 Windows 機器連線：把 --advertise-ip 設為「客戶端連得到的伺服器 IP」
# 同時會在 UDP 10002（預設 TCP port + 1）啟動 ENet STUN 端點供開局 32102 探測
python3 -m server.fs_server --host 0.0.0.0 --port 10001 --advertise-ip 192.168.1.100 -v

# 指定 GM 帳號（可重複；預設無人有 GM 權限；需與登入帳號大小寫完全一致）
python3 -m server.fs_server --gm-account admin01 --gm-account admin02
```

> `-v` 會印出每個 C->S / S->C 的 PID 與 payload 長度；任何尚未支援的客戶端封包都會以
> `UNHANDLED C->S pid=<id> len=<n> stage=<stage>: <hex>` 記錄，方便對照 `docs/appendix-tcp-c2s.md` 擴充。
>
> **防火牆／公網部署注意**：開局交握（預設啟用）除了放行 **TCP `--port`（預設 10001）** 外，還必須放行 **UDP `--p2p-port`（預設 TCP port + 1 = 10002）**；玩家彼此之間的 UDP 打洞／直連也需要各自 NAT 允許。若 UDP STUN 對外 IP 與 TCP `--advertise-ip` 不同，可用 `--p2p-advertise-ip` 單獨指定（預設沿用 `--advertise-ip`）。

### 啟動客戶端

`FreeStyleU_DEVM.exe` **不會**自己讀 `Option.ini`（由 `FSLauncher.exe` 讀取後轉成命令列，見 [`docs/06`](../docs/06-launch-channel-lobby.md) §1）。
最直接的私服啟動方式為：

```bat
FreeStyleU_DEVM.exe 127.0.0.1:10001
```

（遠端連線時把 `127.0.0.1:10001` 換成 `<伺服器IP>:<port>`，並與 `--advertise-ip` 一致。）

連線後的完整操作流程：
1. **登入**：`ui_login` 輸入任意非空帳號與密碼（首次登入自動建立記憶體帳號與一名預設角色，可用 `--char-name` 修改；重開伺服器後資料會重置）。
2. **選角與頻道**：點擊左／右箭頭或角色選擇預設角色 → 點「多人連線」開啟頻道列表 → 雙擊任一開放頻道 → 自動斷線重連進入大廳（各頻道大廳、房間與人數完全隔離）。
3. **開房／進房**：在大廳點「開設房間」（客戶端 `8005` 僅送 4B `{1}`，初始房名／人數／地圖由伺服器 `--room-size` / `--map-id` 決定）或雙擊房間列表進房；進房後房長可用左右箭頭換圖（`6040`）、切換 1v1/2v2/3v3（`6032`）、修改房名（`6173`）。
4. **準備與開局**：非房主點左／右槽位換隊（`6020`；**預設 `clientoption.opt` 的 `m_Readybutton=0` 不顯示 Ready 鈕**，僅在 `m_Readybutton=1` 時才有 Ready/取消並送 `15301`）；房主在兩隊人數平衡時點「開始遊戲」→ 伺服器執行 `32100..32115` 開局交握（畫面顯示「網路設置中...」與「`%s` is hosting the game.」）→ 全員 Host/Client 就緒後收到 `6025{0}` 進入 `GamePlayGround`。伺服器預設允許單人 raw-packet 開局以便測試進場；要嚴格限制平衡隊伍請加 `--no-solo-start`（注意客戶端 UI 本身也會停用非平衡隊伍的開始鈕）。
5. **離開房間**：點離開回到大廳；若房主離開，自動移交房主給下一位成員。

## 已實作的封包對照

### 握手、登入、角色與轉址（Stage 1–2）

| C->S | S->C | 說明（對應客戶端 VA） |
|---:|---:|---|
| `10` / `12` | `11` | 明文握手與金鑰派生（`C71CC0`–`C73060`；`tools/re/tcp_codec.py`） |
| `1003` (246B) | `1004` (`77+8*cnt` B) | Login 層帳密登入（`sub_7117B0` L386118 / `sub_72AF20`）：`@70 char_name[15]`、`@85 pw[33]`、`@151 ticket37`、`@188` 版本須為 `A187FC0631150D53`（否則 `-11`）；`1004 @4` 核發 `session_token[21]`，`@39+8*cnt` 附 `ticket37[37]`，回傳 3 個頻道即時負載；Slot B 亦接受帶 token 的 `1003` |
| `1023` (230B) | `1004` (Login 77+B 或 Slot A 重連 20B) | 回 Slot A 重新認證：驗證 `@209 session_token[21]` 與 `@151 ticket37`（偽造回 `-1`；僅 loopback 允許本機帳號名 fallback，外網需 `--allow-insecure-reauth`）；`@70 char_name` 同步目前選取角色；回 20B（相容 Channel 20B / Lobby 8B reader），stage 歸 `channel_select` |
| `15001` (197B) | `1004` | 網頁啟動票證登入（`sub_728EC0` L395637） |
| `3407` (4B) | —（不主動送 `3408`） | 版本 MD5 檢查通過筆數（`sub_72BBB0` L396750） |
| `6134` (0B) | `6135` (16B) | 角色槽摘要 `{char_cnt, can_create, acct_lv, flags}`（`sub_61E530` L280363） |
| `6099` (4B `{req_slot}`) | `6100` (`83+4n` B / 16B 空槽) | 角色槽資料（`sub_61E880` L280439）；`@47 char_type` 必須 `1..5`；**`@4` 原樣回聲 `req_slot`（`-1/0/1`）**，客戶端以 `wire_slot+1` 為 0-based 槽位 key；不修改 `selected_char` |
| `1031` (172B) | `1032` (4B `{i32 res}`) **或** `1024` (4B `{0}`) | **雙語境**（`sub_620B10` L281396）：已登入於 Channel 層 → 創造角色（`@70 char[15] name` → `sub_6209D0` L281370）；新連線未綁帳號（`m_Hsserverinterlock=1` 時 Slot C `sub_6208C0` L281366）→ 驗證 `@4 acct[41]`、`@118 ticket[37]`、`@155 ver[16]` 並進大廳回 **`1024{0}`** |
| `8740` (0B) | —（無回覆） | 點「多人連線」附帶通知（`sub_623310`） |
| `6008` (4B `{tab}`) | `6007` (`8 + 78*cnt` B) | **頻道列表**（`sub_631400` L289641 → `sub_6321D0` L289977）；`max_load@49>0`、`is_open@63!=0` |
| `15401` (41B) | `15402` (4B `{i32 0}`) | 進頻道帳號預檢（`sub_6316D0` L289731 → `sub_6317E0` L289751） |
| `6010` (21B `{ch_id, 17B}`) | `6009` (39B / 錯誤 4B) | 進入頻道成功，寫入 Slot B `(ip, port)`，`@4` 帶角色名稱（`sub_6320D0` L289954 → `sub_61FB00` L280924） |
| `9184` (8B) | `9185` (24B) | 模式／頻道進場，寫入 Slot C `(ip, port)`（`sub_5FBF60` L264995 / `sub_617820` L277703） |
| `6121` (0B) | `6122` (4B `{u32 1}`) | 換服第一步；客戶端 `sub_5E9510`（L255443）要求值為 `1` |
| `6081` (4B) | `6082` (4B `{u32 1}`) | 換服確認；客戶端收到後主動斷線並對目標 Slot 重新 TCP 握手 |
| `20000` (0B) | `20001` (0B) | 心跳回覆 |
| `32118` (10B) | — | 客戶端發送失敗回報 `{u16 orig_pid, u32 res, u32 wsa_err}`（`sub_C72940` L1025026），記入 WARNING log |

### 大廳與聊天

| C->S | S->C | 說明 |
|---:|---:|---|
| `6385` (0B) | `1024` (4B `{i32 0}`) ＋ `6017` | 新連線進入大廳（`sub_620760`/`6208C0`/`624070`）；已綁帳號者沿用自身 session，新連線自 per-IP FIFO 領取 redirect；向**同頻道大廳**玩家廣播 `6017 op=1`（150B） |
| `6016` (4B) | `6017` | 重新請求本頻道大廳玩家列表（`sub_B0BE80` L847941；離線玩家以 `op=3` 23B 通知同頻道其他人） |
| `5001` | `5002` | 大廳聊天（`type=0`，同頻道大廳）、房間聊天（`type=9` 同房廣播；`type=4` 同隊可見）、密語（`type=3`，含 15B 目標名稱） |
| `6038` (17/21/25B) | `6039` (193B 或 1B) ＋ `5002` | `/find` 與「我的資訊」（`sub_711E40`：`@0 u16 sub`，`sub=0` 為 17B `{u16 0, char[15] name@2}`）。**Lobby**：找到回 193B `6039{1,0,...}` 開 `CInterfaceLayer_UserInfo` 資訊卡（`online@47`、`level@139`）＋ `5002 type=0` 回報所在頻道/房間；查無此人回 1B `6039{0}`。**Room**：一律用 `5002 type=9` 回報（**Room `6039` 是設地圖，絕不可混用**） |
| `40001` (12B) | `40000` (8/12/16B) | GM／除錯指令（`sub_AE81E0` L833367）：**僅 `--gm-account` 白名單可用**（預設全拒，回 `{op, 0, 0}`）；`op=1` 等級、`2` 獎盃、`3` 冠軍、`4` BP、`5` SP、`6..11` 提示 |
| `8080` / `8082` (各 4B) | `8081` (4B) / `8083` (12B) | 房間列表排序／篩選條件（`sub_7075E0` / `sub_707630`；客戶端不做本地排序，`8080` 排序鍵實際影響 `8001` 順序與游標分頁） |
| `/announce <訊息>`（經 `5001`） | 同頻道 `5002` | **GM 限定**（`--gm-account`）：依接收者所在層分流，大廳收 `type=0`、房間／比賽中收 `type=9`（D-05）；非 GM 收到本層系統拒絕訊息 |

### 房間生命週期（Stage 3，詳見 [`docs/07-room.md`](../docs/07-room.md)）

| C->S | S->C | 說明 |
|---:|---:|---|
| `8001` (8/12B) / `8029` (12/16B) | `8002` (`0` 20B → `1` 101B×N → `4` 4B) | 房間列表串流（`sub_719430` L388883；社團大廳 `mgr+5708==1` 改送 `8029`，客戶端無 `8030/8031` handler，由同一 `8002` 串流承接）；從房間回大廳時亦重同步大廳 `6017` |
| `8005` (4B `{1}` 或 8B `{0, room_no}`) | `8006` (13B) | 開房／進房（`sub_708AE0` L382170）；錯誤回 `-1` 不存在、`-2` 進行中、`-6` 已滿 |
| `6018` (4B) / `8023` (4B) | `8024` (**105B**) + `6041` (4B) + `6033` (24B) + `6017` (`op=0/1×N/4`) | **等 Room OnInit 主動詢問後才推送**（避免 Lobby dispatcher 吞掉）；新成員以 `6017 op=1` 廣播給同房玩家 |
| `6034` / `7302` (4B) | —（客戶端無對應 S->C handler） | Room OnInit 附帶查詢（`sub_811E20` / `sub_811FE0`） |
| `6020` (4B `{team}`) | `6021` (4B `{0}`) + 廣播 `6017 op=2` (43B) | 換隊並重排槽位（`sub_80E3B0` L494562） |
| `15301` (0B) | 廣播 `6017 op=2` (43B，`@27=ready`) | 切換準備狀態；**客戶端沒有 `15302` handler，不可回 `15302`** |
| `6022` (4B) | `32100..32114` 交握（見下） → Host `32113{seq,0,0}`＋全 Client `32115{seq,0}` 後廣播 `6025` (4B `{i32 0}`) | 房主開始遊戲（`sub_812240(1)`）：預設先跑 `GameStartHandshake`，全員就緒才切 `CLogicLayer_GamePlayGround`（`sub_818590` L498727）；逾時／錯誤／中途離房回 `5002 type=9` + `8002(2)` 留在房間；`6046` 為暫停/取消，不觸發開局 |
| `32101` / `32103` / `32107` / `32109` / `32113` / `32115` | `32100` (12B) / `32102` (22B) / `32110` (213B) / `32106` (`8+51k` B) / `32108` (8B) / `32112` (44B) / `32114` (22B) | **Stage 4 開局控制交握**（`FSGameStartProcessMgr` `0x11B1930`，`server/start_handshake.py`＋`server/p2p_enet.py`）：ENet `net_type=2`、UDP STUN 測公網位址／RTT、peer 打洞與上傳測速、最終 Host 指派；完整佈局見 [`docs/03`](../docs/03-p2p-transport.md) §1 |
| `6012` (4B) / `6167` (0B) | `6011(@0==1)` (**87+4n B**) / `6168{-1}` (4B) | Lobby OnInit 本人完整角色同步（M-03：9 層共用 `Process_CharFeature`；帶入等級、`@51` BP、`@55` SP、`char_type`、`face=0`→`c0.bml` 與已過濾 ItemCode；`@43/@59/@73=0` 避免鎖 UI）與師徒資訊（無師徒） |
| `8007` (4B) / `4001` (8B) | **房間內**：`8008` (4B `{0}`) + 對同房廣播 `6017 op=3` (23B)<br>**比賽中**：`8064` (4B `{0}`) | 離房；空房刪除（`8002 op=3`），房主離開以 `6017 op=2` 移交 `iChief=1`；回大廳後對同頻道大廳送 47B `6017 op=2` 清旗標。**Game 層無 `8008` handler**，比賽中離房必須用 `8064`（`sub_A28430`→`sub_A2C910`），且剩餘 ≤1 人或空隊時自動對其餘人送 `8107` 拉回房間 |
| （伺服器主動） | `8107` (4B `{0}`) → 客戶端重送 `8023` / `8710` / `6018` | **比賽結束回房**（`FreeStyleServer.end_room_game`）：重設 `playing=False`、清 `ready`、重排槽位；客戶端 `sub_A2C910` 推入 Room 並設 `room+1228=1` 後自動重送 `8023`+`6018`（及 `8710→8711{0}`）完成重同步，可立即再次 `6022` 開局 |
| `6024` (0B) / `32117` (12B) / `6197` (4B) | —（僅記錄） | Game 進場房間狀態查詢（`sub_A0B870` L731407）、初始化遙測（L731211）、60 秒 keepalive（`sub_A15760` L736140）；客戶端無 S->C `6024` handler，**不可重送 `6025`** |
| `4015` (0B) | `4016` (4B `{i32 1}`) | 球局內投票／MVP 解鎖（`sub_A2E430` L746020：`@0!=0` 僅清 `render+2357=0`，不讀 67B MVP 資料） |
| `6040` (4B `{±1}`) | 廣播 `6041` (4B `{map_id}`) ＋ 大廳 `8002(2)` | **房長限定、未開局**：地圖左右切換方向（`sub_82DAF0` L508281，`button_map_left=-1` / `right=+1`），於合法球場表 `(1..8, 10..17)` 循環 |
| `6031` (4B) / `6032` (16B) | 廣播 `6017 op=2`×N ＋ `6033` (24B) ＋ `8024` (105B) ＋ `8002(2)` | **房長限定、未開局**：`6032 @12 max_players ∈ {2,4,6}`（`sub_82D530` L508245）；超過每隊人數上限時拒絕，成功則重排槽位並清除 Ready |
| `6173` (33B) | 廣播 `6176` (33B) ＋ 大廳 `8002(2)` | **房長限定**：修改房名（`sub_81BD40` L501110 → `sub_83BB30`） |
| `6175` (33B) | 廣播 `6174` (41B) | **房長限定**：修改隊名／俱樂部名（→ `sub_83B980` L513933，`T_MSG_MATCH_054`） |
| `4003` (16B) | 對受邀者 `5002 type=3` ＋ 對邀請者 `5002` | `/invite <角色名>`：邀請**同頻道大廳**玩家，以悄悄話（`type=3`）送達房號；好友彈窗邀請 `3505/3506` 尚未實作 |
| `5503` (15B) | 廣播 `4006` (30B) ＋ 對同房 `6017 op=3`；被踢者送 `8007` 後收單一 `8008{0}` | **房長限定** `/kick <角色名>`（`sub_8306A0`）：客戶端收到 `4006` 會自行送 `8007`，Lobby 無 `8008` handler，故伺服器先移除成員（`notify_self=False`），待其 `8007` 才回一次 `8008{0}` |

### 單 Port 與雙 Port 模式

- **單 Port（預設）**：`6009` / `9185` 的目標位址直接指回 `--advertise-ip:--port`。每次換服客戶端都會關閉舊 socket 並重新 `10/11/12` 握手；伺服器為每個來源 IP 維護 **FIFO `PendingRedirect` 佇列**（預設 60 秒有效，可用 `--redirect-ttl` 調整）。攜帶憑證的 `1003`/`1023` 依 `session_token → ticket37 → account` 精確領取對應 entry，同 NAT 多人連續換服不會互相覆蓋。
  - 殘餘限制：`6385` 為 **0B**，本身不帶任何憑證；若同一外部 IP 有多人僅靠 0B `6385` 入場，仍建議外網部署使用雙 Port。
- **雙 Port**：加 `--game-port 10002`，Login/Channel 聽 `--port`，大廳（Slot B/C）轉址至 `--advertise-ip:10002` 並在該 port 另開 listener。

### 其他參數

| 參數 | 說明 |
|---|---|
| `--no-strict-version` | 不檢查 `1003/1023` 的 16B 客戶端版本字串 |
| `--reject-duplicate` | 同帳號重複登入時回 `1004(-2)`，而非預設的踢掉舊連線 |
| `--no-lobby-avatar` | 進大廳只送 `6017 {i32 4, i32 0}`（8B 清空列表），不生成大廳 3D 角色模型（房間名單不受影響） |
| `--char-name <名稱>` | 新帳號預設第一名角色的名稱（`char[15]` 上限 14B，建議使用純 ASCII ≤ 14 字元） |
| `--room-size {2,4,6}` | 開房預設最大人數（預設 `6` = 3v3） |
| `--map-id <id>` | 開房預設球場 ID（預設 `1`，寫入 `8024` 與 `6041`） |
| `--no-solo-start` | 禁止房主在兩隊人數不等或空隊時單人開始遊戲（預設允許單人開局方便 raw-packet 驗證；注意預設客戶端 UI 在 `m_Readybutton=0` 下本來就會停用非平衡隊伍的開始鈕） |
| `--require-ready` | 開局前額外要求所有非房主送過 `15301` Ready（**預設關閉**；僅在客戶端 `clientoption.opt` 設 `m_Readybutton=1` 時才可開啟，否則預設客戶端沒有 Ready 鈕會死鎖） |
| `--gm-account <帳號>` | 允許使用 `40001` GM 指令與 `/announce` 跨層頻道公告的帳號白名單（可重複指定；**預設為空，所有人都不能用 GM**；大小寫需與登入帳號一致） |
| `--game-duration <秒>` | >0 時在**全員進入 Game（送 `6025{0}`）後**指定秒數自動送 `8107{0}` 將全員拉回房間（預設 `0` = 關閉）；以 `room.game_seq` 防止舊局計時器誤殺新局，便於在 Stage 4 球局邏輯完成前用真實客戶端驗證 Room→交握→Game→Room |
| `--no-p2p-handshake` | 跳過 `32100..32115` 開局交握，`6022` 直接回 `6025{0}`（預設**關閉**，即預設**會**跑開局交握；僅供無 P2P TCP 冒煙測試，真實多人客戶端進 Game 後沒有 Host） |
| `--p2p-port <PORT>` | ENet STUN／RTT UDP 監聽埠（`32102` 目標）；預設 `TCP --port + 1`（`--port 0` 時取 OS 指派的 UDP ephemeral port），`-1` 關閉 STUN listener |
| `--p2p-advertise-ip <IP>` | `32102` 下發給客戶端的 STUN 伺服器 IP（預設沿用 `--advertise-ip`；NAT 後方部署時須設為公網可達 IP） |
| `--p2p-bw-kbps <KBPS>` | `32108 @4` 上傳測速目標速率（單位 **kbps**，客戶端以 `arg*1024/8` B/s 平均分配給各 peer 發 200B 探測包；預設 `128`） |
| `--p2p-result-timeout <SEC>` | Host 完成比賽（送 `7012`/`6200`）後，若仍有玩家未在結算畫面按「回房間」，最多再等 SEC 秒即強制廣播 `8107{0}` 帶全員回房（預設 `45`；`0` = 關閉保底） |
| `--no-p2p-relay` | 關閉對稱 NAT／雙向打洞失敗時的伺服器端透明 UDP relay（預設**開啟**；relay 使用與 `--p2p-advertise-ip` 相同的公告 IP 與 OS ephemeral UDP port，部署時須允許伺服器高位 UDP 出站／入站或設定防火牆） |
| `--p2p-relay-max-pairs <N>` | 全服同時存在的 UDP relay 配對上限（每對佔 2 個 UDP socket，預設 `256`） |
| `--p2p-relay-idle-timeout <SEC>` | 無轉發流量達 SEC 秒即回收該 relay 配對（預設 `180`，下限 `10`） |
| `--db-path <PATH>` | SQLite 資料庫路徑（預設 `server/data/fs_server.db`；`:memory:` 為記憶體 SQLite） |
| `--no-db` | 關閉持久化，回到純記憶體模式（重啟清空） |
| `--auth-mode <MODE>` | `register`（預設：首次 `1003` 綁定 `@85` 密碼，之後錯誤回 `1004(-3)`）、`open`（不驗密碼，僅供開發）、`strict`（拒絕未預建帳號） |
| `--pbkdf2-iters <N>` | 新密碼 PBKDF2-HMAC-SHA256 迭代次數（預設 `120000`，下限 `1000`；以 `asyncio.to_thread` 計算不阻塞遊戲迴圈） |
| `--save-interval <SEC>` | dirty 帳號週期 flush 間隔（預設 `5.0`；創帳/創角/GM/改密碼/斷線/關閉皆立即寫入） |
| `--client-version <VER16>` | 覆寫預期客戶端 16B 版本字串（16B ASCII 或 `0x`+32hex，預設 `A187FC0631150D53`；套用 `1003`/`1023`/`1031`/`15001`） |
| `--allow-insecure-reauth` | 允許非 loopback 連線在 `1023`/`6385` 無有效 `1004` token 時以帳號名 fallback（**預設關閉**；loopback 永遠允許本機 fallback 方便開發） |
| `--redirect-ttl <秒>` | 轉址暫存 entry 的有效秒數（預設 `60.0`；HackShield 初始化較慢時可調大） |

### 帳號管理與遊戲內指令（M-14）

```bash
# 列出帳號（uid、BP/SP、GM/BANNED/NO_PW 旗標、角色與 char_id）
python3 -m server.storage list
# 預建帳號並設定密碼（省略 --password 會以 getpass 隱藏輸入並二次確認）
python3 -m server.storage passwd myaccount --create
# 變更密碼 / 授予或移除永久 GM / 停權與解封（伺服器運行中執行亦於下次登入或 GM 檢查即時生效）
python3 -m server.storage passwd myaccount
python3 -m server.storage gm myaccount            # 加 --revoke 移除
python3 -m server.storage ban myaccount --reason "違規停權"
python3 -m server.storage unban myaccount
```

遊戲內聊天視窗指令：`/passwd <新密碼>`（任何玩家改自己的密碼；即使在密語頁輸入也會在廣播前攔截，不會外洩）；GM 另可用 `/setgm <帳號> <0|1>`、`/ban <帳號> [原因]`（線上目標立即斷線）、`/unban <帳號>`。

> **注意（角色名稱編碼）**：大廳／房間 `6017` 與密語 `5002` 的 `char[15] sender/name` 欄位只有 **15 bytes（含 NUL 結尾，最多 14 bytes）**，中文 Big5 最多 7 個字；`CharSummary.__post_init__` 會統一以 `cstr(name, 15)` 規範化（不截半個 Big5 雙位元組字元），確保 `6100`（15B）、`6009`（15B）與 `6017`（15B）送出的名稱位元組完全一致，客戶端 `sub_5A8980` 比對 `mgr+4057` 不會因長度截斷不一致而失敗。同一頻道內角色名稱重複時會自動加後綴（如 `TestPlayer2`）。

## 執行自動化測試

```bash
# 加解密單元自測（含 tamper / replay / 邊界長度）
python3 tools/re/tcp_codec.py

# 伺服器 TCP/UDP loopback 端到端測試（約 3.5 秒，不需啟動外部服務）
python3 -W error::ResourceWarning -m unittest server.test_smoke -v
```

涵蓋 **17 個案例**（第七輪 M-14 更新；案例 1–12、14、16、17 以 `p2p_handshake=False` 測 TCP／SQLite 流程，案例 13、15 啟用真實 UDP ENet STUN／relay 與完整 `32100..32115` 交握）：
1. `test_full_login_char_channel_lobby_flow`：握手 → `20000/20001` → `1003/1004`（**101B**：3 頻道負載，`@4` 為隨機 `session_token` 非帳號名）→ `6134/6135` → `6099⇄6100`（驗證 `@4` 回聲 `req_slot`、`char_type∈1..5`、`height!=0`）→ `8740` → `6008/6007` → `15401/15402` → `6010/6009` → 換服 → `6385/1024` → `8001/8002` → `6017` → 連續 25 次心跳確認滾動金鑰同步 → `6016/6017`。
2. `test_channel_9184_slot_c_and_back_to_slot_a`：`9184/9185`（24B Slot C）→ 換服進大廳 → 再換服回 Slot A → 以真實 `1004` token/ticket 送 `1023` → `1004`（20B 相容格式）。
3. `test_version_and_char_errors`：錯誤版本回 `1004(-11)`；未知／關閉頻道回 `6009(-1)`、等級不符回 `6009(-23)`；`1031` 建立第二角色與重名 `-3`；**回歸測試：`6099{-1}`、`6099{0}` 分別取回 `chars[0]`、`chars[1]` 且 `@4` 原樣回聲，不可覆寫 `selected_char`**。
4. `test_multi_client_lobby_presence_chat_and_gm`：兩名客戶端同在大廳互見 `6017 op=1`、大廳繁中聊天廣播、雙向密語、**未授權 GM 先被拒（`{op,0,0}` 且等級不變）**、授權後 `40001/40000` 等級與 BP 更新、離線 `6017 op=3` 移除。
5. `test_room_lifecycle_two_clients`：雙客戶端大廳 → A 開房（`8005{1}`→`8006` 13B，`6018` 觸發 **`8024` 105B**（驗證 `@86 max_players=6`）`+6041+6033+6017`）→ B 進房 → 房間聊天 `type=9` 全房廣播與 `type=4` 僅同隊可見 → B 換隊（`6020→6021+6017 op=2`）→ B Ready（`15301→6017 op=2`，**無 `15302`**）→ 非房主 `6022` 拒絕 `-1`、`6046` 不觸發開局、`--require-ready` 未 Ready 拒絕開局 → A 開局（雙方收 `6025{0}`）→ 房主離開移交與空房刪除。
6. `test_room_solo_start_and_join_errors`：不存在房間 `-1`、房滿 `-6`、非房主開局 `-1`、`--no-solo-start` 拒絕單人開局；預設允許單人開局後拒絕中途加入 `-2`；離房（連送 `8007`+`4001` 冪等）→ 房主移交（`6017 op=2 iChief=1`）→ 空房刪除（`8002 op=3`）→ 回大廳 `8001` 重同步大廳頭像。
7. `test_lobby_oninit_sync_and_cursor_paging`：Lobby OnInit 的 `6012→6011(@0==1)` 與 `6167→6168{-1}`；12 間房在 `list_mode=1` 下的房號游標翻頁（`filter=1` 下一頁／上一頁）；`8082`→`8083` 12B 回聲、`8080 sort_key=1`（進行中的房間排到最後）下的游標分頁不遺漏房間、`8029` 回傳相同 `8002` 串流。
8. `test_split_port_mode`：`--game-port` 獨立大廳埠轉址與進場。
9. `test_redirect_token_isolation_and_char_sync`：同 IP 的 Alice/Bob 先後 armed redirect（FIFO 長度 2）→ 偽造 token 的 `1023` 回 `1004(-1)` 且不消耗佇列 → Alice 以帶 token 的 `1003`（`m_Hsserverinterlock=1` Slot B 路徑）領回自己的 entry 進大廳 → Bob 經 Slot B→A 以 `1023 @70="BobAlt"` 同步 `selected_char=1`。 → Carol 經 Slot C（`m_Hsserverinterlock=1`）以 `1031`（172B）換服認證收 `1024{0}`（非 `1032`）→ redirect TTL 過期後以有效 `1003` token 續接大廳而不誤判新登入。
10. `test_channel_isolation_room_settings_and_kick`：ch1（Alice/Bob/Dave）與 ch2（Carol）房間列表、房間加入、人數完全隔離 → 非房長 `6040/6173` 拒絕 → 房長 `6040{+1/-1}` 循環換圖、`6173` 改房名（`6176`）、`6032` 改 1v1（`6017 op=2`×2 + `6033` + `8024 @86==2`）→ 房滿 `-6` → 跨頻道 `/invite` 拒絕、同頻道 `/invite` 送 `5002 type=3` → Room `/find` 走 `5002 type=9`、Lobby `/find` 回 193B `6039` 資訊卡＋`5002 type=0`、查無此人回 `6039{0}`、47B Lobby `6017 op=2` builder → `/kick` 廣播 `4006{kicker,target}`，被踢者送 `8007` 後恰收一次 `8008{0}` 且 stage 回 `lobby`。
11. `test_game_end_return_to_room_and_lobby`：Alice（GM）與 Bob 1v1 開局 → 送 `6024`/`32117`/`6197` 不產生多餘回包 → `4015→4016{1}` → 非 GM `/announce` 拒絕、GM 從 Game `/announce` 時 Alice/Bob 收 `type=9`、大廳 Dave 收 `type=0` → `end_room_game` 雙方收 `8107{0}` 並重送 `8023`/`8710→8711{0}`/`6018` 完成房間重同步（全員 `ready=0`）→ 再次 `6022` 開局 → Bob 在比賽中送 `4001{1,0}` 收 **`8064{0}`**（非 `8008`）回大廳並以 `8001` 看到等待中的房間，Dave 收 47B `6017 op=2`，獨留 Game 的 Alice 自動收 `8107{0}` 回房 → `--game-duration` 短秒數自動 `8107{0}` 回房。
12. `test_char_sync_6011_and_starter_assets`（M-03／D-02）：`build_6011` 逐欄位斷言（`87+4n` B、`@51` BP、`@55` SP、`@43/@59/@73=0`、尾 2×i32）、未知 ItemCode 過濾（保留 `sub_8F6090` 28 個特效豁免）、男女 `default_items` 分派；**實際掃描全部 811 個 `.pak`** 驗證 `c0.bml` 與男女初始四件裝對應體型的所有 `<mesh>/<texture>` 0-missing（杜絕舊 `face=2`／舊韓服基本裝缺模）；真實 socket 經 GM `40001 op=4/5` 改 BP/SP 後送 `6012{0}` 驗證 `6011` 即時反映。
13. `test_stage4_p2p_start_handshake`（M-01）：3 名客戶端 2v1 同房 → 驗證 `32100..32115` builders/parsers 邊界（22B/44B/53B/`8+51k`/`12+41k`/`8+19k`、LE port、排除本人、`net_type=1` 拒絕、Composer checksum 與 0x4000 上限）→ `6022` 觸發交握：`FakeENetStunClient` 以真實 UDP socket 對 `ENetStunProtocol` 完成 40B/36B ENet 握手、收滿 5 次 28B `'0'` echo、未連線 `0x0A` 探測不獲回應 → `P2PWireBot` 以真實 UDP `0x0A '1'/'2'` 完成 `32106` 雙向打洞（收滿 8 次）與 `32108` 200B `0x0A 'a'` 測速 → 驗證 RTT 較低但不可達者會讓賢給可達者並觸發第二次 `32110`、Host 先收 `32112 @4==0` 並發 5B 預打洞後回 `32113` → Client 收 `32114` 以**同一 UDP socket** 對 Host bot 完成真實 ENet `CONNECT`→`VERIFY_CONNECT`→`ACK` 並回 `32115{seq,0}` → 全員就緒同時收 `6025{0}`（交握期間不可中途加入）→ 第二局交握途中房長離房，驗證原子取消、`iChief` 交接、房間恢復 `playing=False`、只送一次 `8002(2)` 且無人收到 `6025`。
14. `test_game_tcp_result_return_and_tutorial_acks`（M-01 後半）：1v1 進 Game → Host `6085` seed 記錄、`7051→7052`、`4131→4132{0}`、`6028`/`6029`、`8213→8214{0}`、`8263`（13B）`→8264`、`8802→8803` → 僅 Host 送 `6200`/`7012` 不提前結束，由 `--p2p-result-timeout` 觸發雙方 `8107{0}` → 回房重同步再開局，全員 `7012`/`6200` **立即**觸發 `8107{0}`（不等 timeout）→ 第三局 Bob 送 `8063` 收 `8064{0}` 回大廳、獨留 Alice 自動收 `8107{0}` 回房。
15. `test_stage4_symmetric_nat_udp_relay`（M-01 後半）：模擬雙向打洞皆 `recv_cnt=0` → 伺服器自動配置 `RelayPair` 並重送 `32106` → 雙方以**真實 UDP 經 relay** 收滿 8 次 `'2'` 回 `32107` → Host 對觀察到的 relay port 發 5B 預打洞並回 `32113` → Client 收 `32114` 經 relay 完成真實 ENet `CONNECT/VERIFY_CONNECT/ACK` → 收 `6025{0}` 後經 relay 送出真實 `0xD1` Composer `1101` 並於 Host 端 `decompose_p2p` 驗證 → 雙方 `6200` 觸發 `8107{0}`，驗證 relay socket 完全釋放。
16. `test_m14_sqlite_persistence_auth_and_ban`（M-14／H-03）：空密碼拒絕 `-3` → Alice 綁定密碼並以 GM 改等級/獎盃/冠軍/BP/SP → 撞 Bob 角色名（含離線檢查）回 `1032(-3)`、創第二角取得全服唯一 `char_id` → **伺服器運行中外部 `AccountStore.set_gm` 併發寫入 WAL** → 第一次完整重啟（無 CLI `--gm-account`）：驗證關機 flush 未覆寫外部 GM 授權、全部數值與雙角色保留、錯密碼 `-3`、DB GM 可改 BP=99999、密語 `/passwd` 攔截且舊密碼失效、新帳號 `uid`/`char_id` 接續遞增、外部 `set_ban` 免重啟回 132B `1004(-50)` 繁中原因、`strict` 拒絕陌生帳號 → 第二次重啟驗證 BP、Carol 與停權旗標仍在。
17. `test_storage_kdf_and_custom_client_version`（M-14／H-01）：以預設 **120,000 次** PBKDF2-HMAC-SHA256 測試繁中密碼雜湊／比對／錯鹽拒絕與空密碼、>32B、短鹽 `ValueError`；自訂 `client_version=b"0123456789ABCDEF"` 時舊版 `1003` 回 `-11`、新版通過，Slot C `1031 @155` 亦套用自訂版本。

> **完整缺失／有疑慮／硬編碼盤點**：見 [docs/08 — 審計盤點：缺失、有疑慮與硬編碼](../docs/08-audit-gaps-and-hardcoding.md)。真實 Windows/Wine 客戶端尚未在本環境連線實測（M-15）；Stage 4 **伺服器端開局控制交握（ENet `net_type=2`）、對稱 NAT UDP relay 與比賽收尾／教學 TCP 封包皆已完成**，尚待真實 Windows 客戶端實測整場進場與回房；商城／背包交易（M-11）與好友／社團（M-10）尚未實作（M-14 SQLite 持久化與密碼驗證已完成）（`6011(@0==1)` 角色同步與 TCP `8107`/`8064` 回房／回大廳路徑已完成）。

## 安全與封包大小防護

- 客戶端 `sub_5E77E0`（L254610）將解碼後的封包彈入 **8192-byte 堆疊緩衝**，因此 `ClientConnection.send()` 對所有加密 S->C payload 強制檢查 `<= 8192` bytes。
- 聊天 `5002` 會被客戶端 `strcpy` 至 `Destination[1000]`（`sub_70C350` L383778），伺服器在 `build_5002` 將聊天內容硬性截斷至 **999 bytes**（加 NUL 恰好 1000B）。
- 每個封包的 `tag` 與 `seq` 皆由 `TCPPacketCoder` 驗證，不符（重送、竄改或金鑰失步）即記錄並關閉連線。
