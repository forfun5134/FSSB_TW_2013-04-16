# 08 — 審計盤點：缺失、有疑慮與硬編碼

> 範圍：將 Stage 1–3 完成後（`30a1215`）的 `server/protocol.py`、`server/fs_server.py`、`server/test_smoke.py`、`tools/re/pe.py` 與 `docs/01..07`／附錄，逐項對照 `FreeStyleU_DEVM.exe.c`（Hex-Rays 9.5）、`objdump -d -M intel`、PE section headers 與 `tools/re/inventory.json` 進行多輪交叉確認。
>
> 嚴重度定義：
> - **P0**：真實客戶端會卡死、崩潰、欄位錯位或絕對無法完成核心流程。
> - **P1**：功能明顯錯誤／與客戶端行為不符（安全／權限／多客戶端同步錯誤）。
> - **P2**：子功能未實作或降級為 stub，不阻斷「進大廳 → 開房 → 收 `6025`」，但實機可見。
> - **P3**：維護性、工具或文件層面的硬編碼與假設。
>
> 狀態標記：✅ 本次已修復並有回歸測試 ｜ ⚠️ 尚未修復（盤點在案） ｜ 🔍 二進位證據不足／待實機驗證。

---

## 0. 總結與本次已修復項目

交叉審計第一輪找出 **11 項 Stage 1–3 實作／文件錯誤（F-01..F-11，已修復）**；第二輪（接續修復計畫 (a)/(b)/(c)）再找出並修復 **5 項協定／權限錯誤（F-12..F-16）**，完成頻道隔離、轉址 token 驗證、GM 權限閘門、房內設定變更與 `/find`/`/invite`/`/kick`，並以全檔 `objdump` 150 處交叉引用結案 D-01。
第三輪依剩餘嚴重度關閉：**M-02（P0 比賽結束 `8107` 回房重同步／比賽中離房 `8064` 回大廳＋殘局自動拉回＋`--game-duration`）、D-05（GM `/announce` 依層分流 `type=0/9`）、D-06／M-09（`8029` 房間列表）、M-08／D-07／H-09（`8080` 排序影響 `8001` 游標分頁、`8082` 4B→`8083` 12B 回聲）**，並修正 GM `40001 op=1` 後大廳頭像等級未刷新問題。
第四輪關閉 **M-03（`6011(@0==1)` 完整角色外觀／BP／SP 同步，9 層共用 `87+4n` B `Process_CharFeature`）** 與 **D-02（`mgr+4056..4268` 覆寫；並實掃 811 個 `.pak` 發現舊預設 `face=2` 與韓服舊基本裝缺模，改為 0-missing 的 `face=0`/`c0.bml`＋男女初始四件裝）**；同時修復 `tools/re/unpack_pgfn.py` 誤從 `@24` 讀 entry header（正確為 `count@24`、entry 自 `@28` 起 16B header）及 13 個被 Latin-1→UTF-8 轉碼污染的 `tools/re/extracted/` 原始檔。
第五輪關閉 **M-01（前半：Stage 4 開局交握）**：逐指令核對 `FSGameStartProcessMgr` 全部 8 個 state（`AEC030/AEC6B0/AED470/AEDDB0/AEDBA0`），修正舊文件把 VSLobby 42B/54B 誤當一般對戰 Room 長度（正確為 `32102/32114` **22B**、`32112` **44B**、`32106` **`8+51k`**）、新增 `server/p2p_enet.py`（ENet 1.1 變體 UDP STUN／RTT 端點，預設 `TCP port + 1`）與 `server/start_handshake.py`（`32100→32101→32102→32103→32110/32106→32107→[32108→32109]→Host 32112(@4=0)/32113→Client 32114(state 6)/32115→6025{0}`，含最終 Host 評選、hairpin 位址挑選、逾時／錯誤／中途離房原子回房），並新增第 13 個煙霧測試（3 人 2v1、含真實 UDP ENet STUN client＋`0x0A '1'/'2'` 打洞＋`'a'` 測速＋Host 5B 預打洞＋Client state 6 真實 ENet `CONNECT`→`VERIFY_CONNECT` 連上玩家 Host bot）。
第六輪關閉 **M-01（後半：Stage 4 進場後續伺服器端）**：(1) 查明 `sub_A48EB0` state 2→13→14 與 `CInterfaceLayer_Result::sub_7F7B80` 的結束鏈，實作 `7051→7052`、`7012`/`6200` 全員完成表決（＋Host 完成後 `--p2p-result-timeout` 保底）→ `8107{0}` 回房，並補齊 `8063`/`6085`/`6028`/`6029`/`4131→4132`/`8213→8214`/`8263(13B)→8264`/`8802→8803` 共 11 個 handler（第 14 個測試）；(2) 新增 `server/p2p_relay.py` 對稱 NAT 透明 UDP relay（雙向 `recv_cnt==0` 時重送 `32106→32107`，修正 `_host_endpoint_for` 優先採用 `recv_cnt>0` 實測打通位址以避免 CGNAT 同公網 IP 誤走區網；第 15 個測試以真實 UDP 驗證 relay 打洞、Host 預打洞、Client ENet 握手、遊戲中 `0xD1` Composer `1101` 轉發與 `8107` 釋放）。
第七輪關閉 **M-14（P1 持久化與密碼驗證）＋ H-01／H-03**：新增 `server/storage.py`（SQLite WAL＋PBKDF2-HMAC-SHA256 120k iters，`asyncio.to_thread` 卸載避免阻塞事件迴圈），預設 CLI 落盤 `server/data/fs_server.db`；`register` 首次登入綁密碼、錯誤回 `1004(-3)`（`T_MSG_NET_008`）、停權回 `1004(-50)` 132B 自訂原因；`strict` 拒絕未知帳號；例行存檔不覆寫外部 CLI 的 ACL 修改且登入／GM 檢查即時 `load_acl`；`char_id` 改全服唯一遞增；`1031` 檢查離線撞名；新增 `server.storage` CLI 與 `/passwd`（廣播前攔截防洩漏）／`/setgm`／`/ban`／`/unban`，並以 `--client-version` 統一版本檢查。新增第 16、17 個測試（兩次完整重啟持久化、並發外部寫入、錯密碼/停權/strict、KDF 邊界與自訂版本）。
**第八輪（M-11 實作前跨模組再三交叉稽核，基於 `fd16906`）**：以 `tcp_layouts.json` 全層綁定表反向覆查 `server/` 全部 handler 與 M-11 商城／背包／技能鏈，**推翻第七輪前「所有 P1 已結案」的結論**，並翻案 **M-04**：
1. **M-04 翻案 → M-16（P1）**：`1031` 在真實客戶端**僅用於 Slot C 換服重認證**（`sub_6208C0` 唯一呼叫者為 Channel `6082` handler `sub_620760` L281324）；`button_create_character` 走的是 **Win 8 `8716→8717`/`8051→8052`/`8043→8044` → Win 9 `8036→8037` → `6201→8037{2,rc}`**，目前完全未實作，被登入自動塞 `TestPlayer` 掩蓋。
2. **新增 F-17..F-23**：含 **F-17（P1 安全：未認證連線可經 `6010`/`6134`/`9184` 綁定 guest 帳號進大廳＋永久不輪替 `ticket37` 可在 redirect 過期後免密接管帳號）**、**F-18（P1：比賽中 P2P Host 離房未終止全場，星狀 P2P 失去權威 Host）**、**F-19（商城／技能層 `5002` 吞掉 `type=0` 且無 `40000` handler）** 等。
3. **M-11 RE 定案（§1.4）**：補齊兩階段購買第一段 **`6079`→`6080`**、即時餘額推送 **`6077`**、**`6070` 同部位換裝必須鏈式先脫舊再穿新**、**`6068` 卡片幣別（0=SP,1=BP）與 `6080`/`6069`/`6107` 下單幣別（0=BP,1=SP）順序相反**、以及 `itemshop.txt` ∩ `i<code>.bml` ∩ `char_type` 0-missing 僅 **2,656** 件（舊韓服基本裝會通過現有 `filter_known_items` 卻缺模）。

最新基線：`python3 -W error::ResourceWarning -m unittest server.test_smoke -v` **17/17 通過（零警告）**（針對既有測試覆蓋範圍）。**尚未結案的新增 P1：F-17、F-18、M-16**；其餘依序為 M-11 商城／背包／技能交易（RE 已定案，待實作 schema v2 與 handler）、M-15 真實 Windows 客戶端實測、M-10 好友／社團（P2）與可選 RakNet `net_type=0` STUN。

| ID | 嚴重度 | 問題 | 客戶端證據 | 真實客戶端影響（修復前） | 狀態 |
|---|---|---|---|---|---|
| F-01 | **P0** | `build_8024` 只送 **101B**，漏掉 `@4` 的 `i32`（應為 **105B**） | `sub_8132F0`（`0x008132F0`, L496632, L496669）；`objdump 0x813351..0x81339d` | 房名左移被吃掉前 4B、後續欄位全部位移 −4B；`mgr+4752`（最大人數）讀到 `@86` 的 `room_kind=0` 變成 **0**，`sub_82BA60`/`sub_829260` 槽位重排錯亂 | ✅ |
| F-02 | **P0** | `GameRoom.can_start()` 強制要求非房主 `ready`；但預設客戶端 **`m_Readybutton == 0`** 根本不顯示 Ready 鈕、也**從不發送 `15301`** | `sub_829260`（`0x00829260`, L506408, L507268–507320）；`sub_81BD40`（L504045–504097）；`m_Readybutton` (`0x11B690C`) 唯一寫入在 `sub_5C8FB0` `0x5c9796` | 原始客戶端（無 `clientoption.opt`）1v1 以上**永遠無法開局**；加 `--no-solo-start` 也會死鎖 | ✅ 新增 `require_ready=False`（`--require-ready`） |
| F-03 | **P0** | `on_6046` 把 `6046` 當成「開始遊戲」 | `sub_812240`（`0x00812240`, L496327）：`a1==1` 送 `6022`，`a1==0` 送 `6046`；`sub_812240(0)` 僅由 `button_gamepause`（L504234）與彈窗 event 32 取消（L508755）呼叫 | 任何人（含非房主）送 `6046` 或按暫停／取消彈窗都會誤觸發開局 | ✅ 改為只記錄，不開局 |
| F-04 | **P1** | `on_6099` 在背景鏈式預載每個角色槽時覆寫 `acct.selected_char = slot` | `sub_61E880`（`0x0061E880`, L280439）自動鏈式送 `6099`；Channel UI `button_multiplay`（L279433）送 `8740`（0B）；`sub_6320D0`（L289954）送 `6010` 後 17B 全為 0 | 協定**沒有任何「選角」封包**；多角色帳號永遠被鎖定在最後一個拉取的槽位，`6009 @4` 與客戶端 `mgr+4057` 名字不一致，進大廳後找不到自己 | ✅ 移除副作用 |
| F-05 | **P1** | 房間聊天誤標為 `chat_type=2`（實為社團），未實作隊伍聊天 `4` 隔離 | `sub_825E40`（`0x00825E40`, L504648）：分頁 0→`9`（L506268）、分頁 1→`2`（L506258，需 `sub_654B40(mgr)+200 != 0`）、分頁 2→`4`（L506263）；Room handler `sub_819DD0`（`0x00819DD0`, L499377, L499800–499885） | 客戶端實際送 `type=9`；若對 `type=2` 廣播，客戶端會在 `mgr+4819==0` 時寫入 `textscroll_chat_club`（社團欄）而非房間主聊天欄；隊伍聊天會洩漏給敵隊 | ✅ `9` 全房、`4` 同隊、`2` 回未支援提示 |
| F-06 | **P1** | `RoomSummary` 把 `max_players` 塞 `@62`、`cur_players` 塞 `@90` | `sub_7178C0`（`0x007178C0`, L388270, L388381）：`@90 → Value[20]` 是**地圖縮圖 sprite 顯示開關**；一般大廳列表不渲染人數 | `@62/@90` 語義錯誤；當 `cur_players==0` 時地圖縮圖反而消失 | ✅ `@62=0`、`@90=show_map_thumbnails(1)` |
| F-07 | **P1** | `on_8001` 只在 `filter==0` 時翻頁；但 `list_mode=1` 讓客戶端翻頁改送 `filter=1`（房號游標） | `sub_714170`（`0x00714170`, L387022, L387150–387180）：`this+648==6` 時送 `filter=1, @4=最後房號±1, @8=dir` | 房間超過 10 間後，客戶端按「下一頁／上一頁」永遠只看到前 10 間 | ✅ 實作房號游標上下頁 |
| F-08 | **P1** | Lobby OnInit 無條件送 `6012{0}` 與 `6167`，伺服器完全無 handler | `sub_6EE640`（`0x006EE640`, L370084）：`6012{0}`（L370558）→ `6011`（`sub_70D5E0`, L384308）；`6167`（L370564）→ `6168`（`sub_7209B0`, L391697） | 每次進大廳產生 `UNHANDLED`；師徒旗標 `mgr+5715` 未明確歸零；本人完整角色同步請求無回應 | ✅ 第四輪起回完整 `6011(@0==1)`（`87+4n` B，見 M-03）與 `6168{i32 -1}`（無師徒） |
| F-09 | **P1** | `on_6010` 不檢查頻道存在性以外的條件（未知頻道回 `-6`、不查 `is_open`/人數/等級）；`on_1023` 重連後誤設 `stage="lobby"` | `sub_6317E0`（`0x006317E0`, L289751, L289800）：等級不在 `[chan+56, chan+60]` 彈 `T_MSG_MATCH_018`；`sub_61FB00`（L281143+）：`-1→T_MSG_MATCH_034`、`-6→T_MSG_CHAR_010`、`-23→T_MSG_MATCH_018`；`sub_620DF0` 回 Channel 層 | 可進入關閉／等級不符頻道；回選角畫面的玩家仍被 `lobby_peers()` 當成在大廳，會收到大廳 `6017/8002/5002` 污染 Channel dispatcher | ✅ 補齊閘門與 `stage="channel_select"` |
| F-10 | **P1** | 已在房間內再次收到 `8005` 時，原實作會靜默 `leave_room` 但不回 `8008`，客戶端仍停在 Room UI | `sub_708AE0`（`0x00708AE0`, L382170）；`sub_81AE40`（L500003） | 伺服器把人移出房間，客戶端畫面卻還在舊房間，狀態永久不同步 | ✅ 拒絕並回 `8006(1, -31)` |
| F-11 | **P3** | `test_smoke.py:434–436` 以 `len(p8024)==101`、`@82==6` 自我驗證錯誤 layout（假陽性）；`server/README.md` 宣稱 `4003/5503/6038` 已實作回執（實為 `LOG.info` 空殼）；`tools/re/pe.py` 用 `VA - 0x400000` 讀取 `.data` BSS（`>=0x11A9000`）會讀到 `.rsrc` 的 bytes | PE headers：`.data` `VirtualSize=0x460000`、`SizeOfRawData` 結束於 VA `0x11A9000`；`0x11A9000..0x1209000` 為零填 BSS | 測試與 RE 工具掩蓋了 `8024` bug；文件誤導後續開發；讀取 `dword_11B5ED8` 等 BSS 全域會拿到 `.rsrc` 非零垃圾 | ✅ 修正測試、README 與 `pe.py` section 對映 |
| F-12 | **P1** | `on_6099` 把 `req_slot=-1` 正規化成 `0` 再傳給 `build_6100 @4`，且 `req_slot=0` 又取 `chars[0]` | `sub_61E880`（`0x0061E880`, L280482–280488, L280534, L280556）：`v15 = 6100@4`、`v19 = v15 + 1` 作為 0-based map key，下一輪送 `v7 - 1` | 多角色帳號第一個角色被插進 key `1`（第 0 槽永遠空白），第二個角色覆寫同一格，選角畫面槽位錯亂 | ✅ `@4` 原樣回傳 `req_slot`（`-1/0/1`），資料取 `chars[req_slot + 1]`；測試驗證雙角色鏈式拉取 |
| F-13 | **P1** | `LoginRequest` 誤把 `@45` 當密碼、`@70` 當 IP、`@225/@209` 當帳號字串；`build_1004_login` 把帳號塞進 `@4`；同 IP 只存最後一筆 redirect | `sub_7117B0`（`0x007117B0`, L386118–386126）／`sub_72AF20`（`0x0072AF20`）：`@70 char_name[15](mgr+4057)`、`@85 pw[33](mgr+1457)`、`@151 ticket37(mgr+1527)`；`1004 @4 session_token[21]→mgr+5602`（唯一寫入 `sub_5A7EA0`），於 `1023 @209`／`1003 @225` 回聲 | 同 NAT 兩人連續換服會互相覆蓋（D-03）；`1023` 免密碼接管（D-04）；從大廳回選角畫面時角色選擇未同步 | ✅ 修正全部 offset；`1004 @4` 改發隨機 `session_token`；per-IP FIFO redirect queue 依 token→ticket→account 匹配；`1023 @70` 同步 `selected_char` |
| F-14 | **P1** | `/find` 假設 C->S `6038` 為 21B 且名字在 `@1`；Lobby 查到線上玩家只回 `5002` 系統聊天 | `sub_711E40`（`0x00711E40`, L386203）：`@0` 為 **`u16` sub**，`sub=0` 時名字在 **`@2`**，總長 **17B**（`sub_825E40` L505067 `_WORD v418[8]`，`v419-v418=0x6A51-0x6A40=17`）；`sub_7188B0`（L388612）將 `6039{1,...}` 交給 `CInterfaceLayer_UserInfo::sub_870320`（L537427） | 真實客戶端送來的 `/find` 名字會被截掉首字；大廳 `/find` 與「我的資訊」永遠不會彈出角色資訊卡 | ✅ 新增 `parse_6038_query`（17/21/25B）與 `build_6039_user_info`（193B，`online@47`、`level@139`、22 筆非負戰績避免 `100*w/(w+l)` 除零）；支援離線角色查詢；Room 仍只用 `5002 type=9` |
| F-15 | **P1** | 頻道負載只更新 ch1、所有頻道共用房間與大廳；GM `40001` 無權限檢查；`6040` 曾被當 `map_id` | `sub_82DAF0`（L508281）：`6040` 為 `button_map_left/right` 的 **`-1/+1` 方向**；`sub_82D530`（L508245）：`6032 @12 ∈ {2,4,6}` | 跨頻道看到彼此房間與玩家（H-02）；任何人可改等級/BP（H-06）；房長無法在房內改圖/房名/1v1~3v3 | ✅ `channel_id` 全面分桶＋各頻道人數統計；`--gm-account`（預設空集合）；房長專屬 `6040/6031/6032/6173/6175`（含 slot repack 與人數上限檢查） |
| F-16 | **P2** | M-05 曾假設「大廳可走動，需轉發位置封包」；文件把 `6017 op=1` 座標寫成 `@130/@134` | 全掃 `InterfaceLayer_Lobby` 所有 `sub_C6E600` 發送點（L368718–387523）：**無任何走動/座標 C->S PID**；`sub_B0BE80` `case 1` 的 `m[230]/m[231]` 在 **`@134+4n/@138+4n`**（`@130` 是 `iSlotNum m[174]`），`case 2` 為 **47B**（`@31/@35` 是 `i32`，非 Room 43B 的 `u16`） | 誤把 Room 43B `op=2` 發給 Lobby 會把 `club_logo/slot` 各讀成 4B 並把 `slot` 當 x 座標；追不存在的移動封包浪費工期 | ✅ 確認 2013 台版大廳 3D 人物為固定場邊觀眾（`CObserverSystem`）；補上 `build_6017_update_lobby_user`（47B）並修正註解 |
| **F-17** | **P1（安全）** | **未認證連線可自動綁定／建立帳號進大廳；永久 `ticket37` 可無限期免密重連** | `fs_server.py:on_6134`（L1467）、`on_6010`（L1519）、`on_9184`（L1597）在 `self.account is None` 時直接呼叫 `get_or_create_account("guest_char"/"guest_ch")`；`on_1023`（L1353–1360）在 redirect 過期後接受與 SQLite 中**永不輪替**的 `accounts.ticket` 比對 | 任意外網 IP 即使 `--auth-mode strict` 也可跳過 `1003` 密碼直接送 `6010`→`6009`→`6385` 進大廳；任何人只要曾見過某帳號一次 `ticket37`（建帳後固定不變），即使對方改密也能永久用 `1023` 接管帳號 | ⚠️ 第八輪新發現：未認證連線應拒絕 `6010/6134/9184`；`ticket37` 應於每次 `_do_login` 輪替，或過期後僅接受當次 `session_token` |
| **F-18** | **P1** | **比賽中若被選出的 P2P Host 離房／斷線（2v2→2v1、3v3→3v2），全場未終止** | `fs_server.py:leave_room`（L898–908）僅在 `len(in_game)<=1` 或空隊才 `end_room_game`；但一般對戰為**星狀 ENet P2P**（所有 Client 僅連 `32114` 指定的玩家 Host，客戶端無 Host migration）；`note_game_progress` 的 45s `result_timer` 只在 Host 送 `7012/6200` 後才啟動 | Host 一走，其餘 4~5 人失去權威模擬卻仍留在 Game 層，`room.host_account` 仍指向離線者且永不觸發 result timeout，只能各自手動 `8063` 或卡死 | ⚠️ `was_playing and leaving_account == room.host_account` 應直接 `end_room_game`（並加回歸測試） |
| **F-19** | **P2** | **商城／技能層收不到系統訊息與 GM `40000` 回執；GM 改等級未刷新 Room 名單** | ItemShop `sub_6DD320`（L362794–362840）與 SkillShop `sub_85FF20`（L530111+）的 `5002` **只處理 `chat_type==3`（密語）與 `==2`（社團）**；`tcp_layouts.json` 中 **`40000` 僅 `CInterfaceLayer_Lobby` 註冊**（`00AE7110`/`00AE81E0`）；商城四層無 `sub_5E8D70` 聊天輸入 | `_send_system` 送 `type=0`（`self.room is None`），在 ItemShop/MyItemShop/SkillShop/MySkillShop 完全被吞：`/passwd`、`/setgm`、`/ban` 提示隱形；`40001` 在非 Lobby 層回 `40000` 被丟棄且未推 `6077`；`op=1` 只刷新 Lobby `6017`、未刷新 Room `6017` | ⚠️ M-11 需新增獨立 shop stage／layer 追蹤；商城系統提示改用 `5002 type=3`（System 密語）或 `6080{-1,-2}` 彈窗；`40001` 改幣補推 `6077`、改等級同步刷新 Room `6017 op=1` |
| **F-20** | **P2** | **`6032` 丟棄 `game_type`/`sub_mode`；`8082` 篩選條件存而不用；`6040` 把 `0` 當 `+1`** | `fs_server.py:on_6032`（L2266–2285）只讀 `@12 max_players`，回 `build_6033` 時 `sub_mode` 恆 `0`；`on_8082` 寫入 `self.room_filter` 但 `on_8001` 從未讀取；`on_6040`（L2249）`step = 1 if delta >= 0 else -1`；`RoomSummary.mode` 恆 `0` | `sub_82D530`（L508245+）送出的 `@4 game_type`（`mgr+4740`）與 `@8 sub_mode`（`mgr+4768`）被抹平；H-09 只修回聲未修篩選；異常 `6040{0}` 會誤切下一張圖 | ⚠️ 一般對戰至少保留 `sub_mode`／檢查 `game_type`；`on_8001` 套用 `room_filter` 或明確忽略；`delta==0` 應 no-op |
| **F-21** | **P2/P3** | **聊天指令前綴誤吞一般發言；`build_5002` 截斷可能留下懸置 Big5 lead byte；`/ban` 自己不斷線** | `on_5001`（L1649）`text.startswith(("/passwd", "/setgm", "/ban", "/unban"))`；`build_5002`（L1165）`raw.split(b"\x00",1)[0][:999]` 未做 `cstr()` 的 `0x81..0xFE` 尾碼回退；`_handle_admin_command`（L1761）`if victim is not None and victim is not self` | 非 GM 玩家輸入 `/banana`、`/passwd2` 等字首會被攔截吞掉並回「GM permission required」；第 999B 若為 Big5 首碼會造成亂碼尾字；GM 封鎖自己帳號後仍留在線上直到自行斷線 | ⚠️ 改用 `parts[0]` 精確比對；`build_5002` 截斷複用 Big5 邊界保護；`/ban` 命中在線帳號（含自己）一律關閉連線 |
| **F-22** | **P3** | **`dispatch` 無 stage 閘門與 C2S 長度上限；`_enter_lobby` 忽略 `_bind_account` 失敗；`15001` 新帳號矛盾** | `dispatch`（L1189）`getattr(self, f"on_{pid}")` 不驗 `stage`；`run()`（L1145）對 `u16 length`（≤65535B）無上限即 `readexactly`，且每包重置 `idle_timeout=180s`；`_enter_lobby`（L1275）忽略 `_bind_account` 回傳值；`on_15001` 對不存在帳號放行後，`_do_login` 空密碼必被 `authenticate_login` 回 `-3` | 任意 stage 送 `7051/8213/8263/8802/4131` 都會收到回包；慢速傳送 64KB 假封包可低成本長佔連線；`--reject-duplicate` 下可能出現 `stage="lobby"` 但 `self.account is None`；`register` 模式下 `15001` 只對「已存在且未設密碼」的本機帳號有效 | ⚠️ 加 `MAX_C2S_PAYLOAD`、關鍵 handler 的 stage/account 閘門、檢查 `_enter_lobby` 綁定結果，並於文件註明 `15001` 限制 |
| **F-23** | **P3** | **SQLite 帳號名與角色名唯一性區分大小寫** | `storage.py:_SCHEMA` `accounts.name TEXT PRIMARY KEY`、`characters.name TEXT NOT NULL UNIQUE` 皆為預設 `BINARY` collation；`find_character`／`accounts.get` 亦區分大小寫 | `Alice` 與 `alice` 可同時存在；客戶端 `strcmp` 雖亦區分大小寫，但 GM CLI、`/setgm`、`/ban`、`/kick`、密語極易指錯人 | ⚠️ 明確規範是否採 `COLLATE NOCASE`（需評估既有 DB 遷移與客戶端顯示一致性） |

---

## 1. 缺失盤點（Missing）

### 1.1 阻斷「完整打完一場球」的核心缺口（Stage 4）

| ID | 嚴重度 | 缺失內容 | 客戶端證據（VA / 行號） | 影響與建議 | 狀態 |
|---|---|---|---|---|---|
| M-01 | **P0** | **Stage 4：開局 P2P 控制交握（`32100..32115`）與進場後續** | `FSGameStartProcessMgr`（`0x11B1930`）：`32100→32101→32102(22B)→32103(53B)→32110/32106→32107→[32108→32109]→Host 32112(44B @4=0)→32113→Client 32114(22B, state 6)→32115(8B)→6025{0}`；之後 `sub_818590`（`0x00818590`, L498727）推入 `CLogicLayer_GamePlayGround` | **前半（TCP 開局交握＋UDP ENet STUN）已修復**：`server/start_handshake.py`＋`server/p2p_enet.py`，全員就緒才送 `6025{0}`，逾時／離房原子回 Room。進場後 `1101`/`6602`/`6601` 由被選為 Host 的玩家客戶端模擬；**後半已修復**：`server/p2p_relay.py` 對稱 NAT 透明 UDP relay（重送 `32106→32107`）、`6200`/`7012`/`7051` 比賽自然收尾→`8107{0}`、11 個 Game／教學尾端 TCP handler（見 [05](05-p2p-game-protocol.md) §9）。**剩餘**：真實客戶端驗證整場進場與回房（M-15）、可選 RakNet（`net_type=0`）STUN。詳見 [03](03-p2p-transport.md) §1.2、[05](05-p2p-game-protocol.md) §9 | ✅ 伺服器端鏈路完成／⚠️ 實測待辦 |
| M-02 | **P0** | ~~**比賽結束／放棄回房流程未實作**~~ | `sub_A28430`（L743840/743842）`8064`/`8107`→`sub_A2C910`（L745282）不讀 payload：`8107` 彈出 Game 推入 Room 並呼叫 `sub_805F10(room,1)` 設 `room+1228=1`，客戶端自動送 `8023`+`6018`（及 `8710→8711`）；`8064` 推入 Lobby。Game 層無 `8008` handler，Game UI `sub_933F60` 丟棄 event 1(`6017`)/8(`4002`) | ~~一旦 `room.playing=True` 永遠卡死在 Game 層；比賽中離房誤送 `8008` 客戶端會忽略~~ | ✅ `end_room_game()` 送 `8107{0}` 重設 `playing/ready` 並重排槽位；`leave_room` 比賽中離房改送 `8064{0}`＋Lobby 47B `6017 op=2` 清旗標，殘餘 ≤1 人或空隊自動 `8107`；`6024`/`32117`/`6197` 不再誤觸發；`4015→4016{1}` 解鎖；`room.broadcast_6017` 只送 Room 層成員；`--game-duration SEC` 可用 `game_seq` 防舊計時器誤殺新局；回歸測試 `test_game_end_return_to_room_and_lobby` |
| M-03 | **P1** | ~~**`6011` 完整角色／背包／技能／點數同步只回 4B `{i32 0}` no-op stub**~~ | 舊文誤以為後段還有技能／卡片陣列；實核全部 **9 層 handler**（Lobby `70D5E0` L384529–384621、Item `AF68F0`、ItemShop `6D57C0`、MyItemShop `749D20`、MySkillShop `75D610`、SkillShop `859070` L527227–527266、ClubLobby `64C070`、RandomCardShop `454110`、SpecialClothes `4675E0`）皆只讀 **`87+4n` B**：`@35` 等級、`@51` BP→`+3912`（同 GM `40000 op=4`）、`@55` SP→`+3916`（同 `op=5`）、`@43/@59/@73` **必為 0**（否則鎖 UI／教學模式）、`@63 char_type 1..5`、`@67 face`、`@79 n×i32 ItemCode`（未知 ID 非 `sub_8F6090` 豁免會 `Item load failed` 早退）、尾 2×i32 稱號 | 不會崩潰（`@0!=1` 直接 return），但客戶端本地 `mgr` 中的 BP/SP/已穿裝備**全部維持 0 或舊值**，大廳 3D 本人預覽無法組裝 | ✅ `build_6011()`＋`on_6012`＋`filter_known_items()`＋資源完整初始裝（見 [06 章](06-launch-channel-lobby.md) 與第 12 個 smoke test） |

### 1.2 大廳與房間內「客戶端 UI 可按、但伺服器未實作」的功能

以 `inventory.json` 的 `tcp_c2s_sites` 掃描客戶端各層實際會送出的 C->S PID，與 `fs_server.py` 已實作的 43 個 `on_*` 比對：

- **Channel 層**（`0x612000..0x634000`）：26 個 PID 中 **16 個未處理**（`3503/3505` 好友、`5201`、`6069`、`6205`、`6211`、`6393`、`8038/8040`、`8305..8353`、`8504`）。
- **Lobby 層**（`0x6EE000..0x727000`）：55 個靜態 PID 中 **45 個未處理**（其中 `6167` 本次已補；其餘多為好友/社團/商城/排行/信箱/教練卡/賽事）。
- **Room 層**（`0x805000..0x850000`）：61 個靜態 PID 中 **46 個未處理**（`4003/5503/6038` 為空殼，其餘為觀戰/練習/快速裝備/技能包/改設定/錦標賽等）。

其中**與一般對戰最直接相關**的缺失：

| ID | 嚴重度 | 缺失內容 | 客戶端證據（VA / 行號） | 影響與建議 | 狀態 |
|---|---|---|---|---|---|
| M-04 | **P1** | ~~**`1031` 創角只讀取 `@70 char[15] name`，完全忽略外觀／職業／身高欄位**~~ → **第八輪翻案** | `sub_620B10`（L281396–281425）確為 172B（`@0 i32`、`@4 acct[41]`、`@45 i32`、`@49 token[21]`、`@70 name[15]`、`@85 pw[33]`、`@118 ticket[37]`、`@155 ver[17]`），**不含外觀欄位**；但第八輪追 `sub_620B10` 呼叫鏈發現：`sub_6208C0`（L281344）**唯一呼叫者是 Channel S2C `6082` handler `sub_620760`（L281324，`mgr+5708==2`）**！`button_create_character`（`sub_61B360` L279367–279420）**只以本地 `CInterfaceLayerCommand` 開啟 Win 8，根本不送 `1031`** | 舊結論「Channel 按創角會送 `1031`→`1032`」**錯誤**（僅 `test_smoke.py` 自己這樣送）。`on_1031` 的「已綁帳號創角」分支真實客戶端永不觸發；真實創角鏈見 **M-16** | ⚠️ **翻案**：`on_1031` 僅 Slot C 換服認證（`→1024`）為真實路徑；真實創角移至 **M-16** |
| **M-16** | **P1**（停用自動建角時 **P0**） | **真實客戶端創角鏈（Win 8 `CreateChar_Special1` → Win 9 `CreateChar_2`）整組未實作** | ① Channel `button_create_character`（L279396–279420）開 Win 8 `CreateChar_Special1`（`sub_667100`/`sub_669320`）：送 **`8716`**（`668030`）→ **`8717`**（`6691F0`，續送 `8051`）、**`8051`**（`668100`）→ **`8052`**（`668E70`，續送 `8043`）、**`8043`**（`668200`）→ **`8044`**（`66A070` L313794–313816：`@0==0` 讀 14×i32＋12×i32 並 `sub_66A2F0` 開 Win 9）；② Win 9 `CreateChar_2::sub_662230`（L310776–310784）收 72B 初始參數後送 **`8036`**：預覽 `sub_664DC0`（**34B** `{1, flag, team(300), char_type, skin, height, upper, d7, u16}`）、檢名 `sub_664730`（**73B** `{2, flag, name[15]@8, pos@23, char_type@27, skin@31, height@35, ..., team300@67, u16@71}`，並停用建立鈕直到回覆）、特殊 `sub_664FE0`（**20B** `{5, flag, a2, a3, a4}`）→ **`8037`**（`sub_665170` L312036–312380：`@0=0` 初始參數 **128B** `{0, pos, char_type, skin, min_h, max_h, height, team, 12×(i32,i32)}`；`@0=1` 3D 預覽重建 **`24+4n` B** `{1, char_type, v59, v60, v61, item_cnt, cnt×i32}`；`@0=2` 創角結果 `{2, rc}`；`@0=5` `{5, i32}`）；③ 按 `button_character_top_create`（`sub_663280` L311537–311588，需名稱 4..14B 且 `this+252!=0`）送 **`6201`（8B `{mgr+6684(=300 一般), this+452}`）** → **`8037{2, rc}`**：`rc=1`（或 `11`＋2×i32 活動獎勵）成功彈回 Channel；`-1` 撞名（`T_MSG_CHAR_012`）、`-4` 禁詞（`044`）、`-5/-7` 特殊符號（`045`）、`-6` 帳號無 Lv16 角色（`046`） | 目前因 `get_or_create_account` 登入即自動塞 `TestPlayer` 而未被發現；玩家只要按「創造角色」（第 2/3 隻角色，或未來關閉自動建角的新帳號），就會因 `8716/8051/8043/8036/6201` 全為 `UNHANDLED` 而**卡死在創角畫面**；且所有角色都被迫固定為 `char_type=1, height=180, position=0` | ⚠️ 第八輪新盤點：需補 `8716/8051/8043/8036/6201` handler、`build_8037_*` builder、`this+252` 檢名解鎖條件（待 objdump 補 `sub_662930`/`6666C0`）、並提供 `--no-auto-create-char` 與空槽新帳號回歸測試 |
| M-05 | ~~P1~~ → 結案 | **大廳走動假設已翻案**：2013 台版大廳**沒有走動 C->S 封包**，3D 人物為 `CObserverSystem` 場邊固定觀眾 | 全掃 Lobby `sub_C6E600`（L368718–387523）；`sub_B0BE80` `case 2`（L848232）為 47B 屬性更新 | 不需實作走動轉發；已補 `build_6017_update_lobby_user`（47B）供大廳屬性更新（見 F-16） | ✅（見 F-16） |
| M-06 | **P2** | **`/invite` (`4003`)、`/kick` (`5503`)、`/find` (`6038`) 只是 `LOG.info` 空殼** | `sub_825E40`：L506046 (`6038` 21B)、L506129 (`4003` 16B)、L506192 (`5503` 15B)；**客戶端沒有 S->C `6038/4003/5503` handler**！Lobby 的 `/find` 結果走 **S->C `6039`**（`sub_6F4690` L372584 → `sub_7188B0` L388582：`{u8 0}` 1B 彈 `T_MSG_FRIEND_007`，`{u8 1, ...}` 轉交視窗 32 `sub_86DE20`） | 三個斜線指令完全無效果。**特別陷阱**：Room 層的 `6039` 是設定地圖（`sub_81BAC0`），**絕不能在 Room 層回 `6039` 當作 `/find` 回覆**；Room 內應改用 `5002` 系統訊息回報 | ✅ 已實作：`/find`（Lobby 回 193B `6039` 資訊卡＋`5002 type=0` 位置；Room 回 `5002 type=9`）、`/invite`（同頻道大廳玩家收 `5002 type=3` 悄悄話帶房號）、`/kick`（房長廣播 `4006` 30B，被踢者自動送 `8007` 後回單一 `8008{0}`）。好友彈窗邀請 `3505/3506`、GM 強踢 `5504{-10}` 仍未實作 |
| M-07 | **P2** | **房間內修改房名／地圖／模式／人數、密碼驗證、踢人按鈕未實作** | 房名廣播 S->C `6174`（41B, `sub_83B980` L513932）/`6176`（33B, `sub_83BB30` L513988）；地圖 `6039/6041`；對應 C->S 於 Room 未處理清單：`8009`（4B）、`8011`（4B）、`8013`（4B）、`6173/6175`（33B 房名請求）、`6040`（4B）、`6031/6032`（模式變更）等 | `GameRoom.password` 欄位存在但 `8005{0, room_no}`（8B）根本不含密碼（密碼輸入走另一組封包，尚未對齊）；房名、地圖只能由 CLI 固定；`--room-size` 開房後不能在房內改 1v1/2v2/3v3 | ✅ 房長專屬 `6040`（±1 換圖→`6041`）、`6031/6032`（2/4/6 人＋重排槽位→`6033`+`8024`+`6017 op=2`）、`6173`（→`6176`）、`6175`（→`6174`）已實作並更新 `8002(2)`；非房長或開局後拒絕。密碼進房驗證仍未實作（`8005` 不帶密碼） |
| M-08 | **P2** | ~~**`8080→8081` / `8082→8083` 排序篩選只回顯 key，不實際排序或篩選**~~ | `sub_7075E0`（L381483）寫 `this+728=key`；`sub_707630`（L381491）寫 `this+736..744`；D-07 已證實客戶端 `sub_7178C0` 不讀這三個欄位，排序完全由伺服器負責 | ~~`on_8001` 一律按 `room_no` 升冪，`8080` 排序無效~~ | ✅ `on_8080` 儲存 `room_sort_key`：`1`=可進房優先（等待中、未滿在前，進行中／已滿在後）、`2`=人數降冪、`3`=地圖 ID，其餘=房號；`filter=1` 游標分頁改以排序後索引切片 |
| M-09 | **P2** | ~~**社團／新版篩選 `8029` 未處理**~~ | `sub_7146F0`（`0x007146F0`, L387187）送 `8029`（12/16B）；一般 Lobby OnInit 於 L370261 先將 `mgr+5708=0`，僅 ClubLobby OnInit（`sub_641790` L296760）設 `mgr+5708=1`；客戶端無 `8030/8031` handler，`sub_7178C0` 仍吃 `8002` 串流 | ~~進入社團大廳改送 `8029` 時伺服器記為 `UNHANDLED`，房間列表空白~~ | ✅ `on_8029` 重用 `on_8001` 送出 `8002(0→1×N→4)` 串流（D-06 已結案） |

### 1.3 整體未實作的子系統（不阻斷最小 TCP 流程）

| ID | 嚴重度 | 子系統 | 代表封包／證據 | 狀態 |
|---|---|---|---|---|
| M-10 | P2 | **好友、黑名單、社團（Club）、師徒（完整資料）** | 好友 `3503/3505`；社團聊天 `5001 type=2`（需 `sub_654B40(mgr)+200 != 0`）；師徒 `6168` 僅回 `-1`（無資料） | ⚠️ |
| M-11 | P2 | **道具／服裝／技能／商城購買交易（含 SQLite schema v2 持有道具／技能落盤）** | `6011(@0==1)` 同步（含 BP/SP 顯示與已穿裝備）已由 M-03 完成；第八輪已將交易鏈 RE 定案（詳 **§1.4**）：層切換 `6061→6062`、`6101→6102`、`6063→6064`；我的道具 `6065→6066`；商城清單 `6067→6068`＋已購標記 `6095→6096`；**購買前查詢 `6079→6080`** → 下單 `6069→6070` → **餘額推送 `6077`**；技能清單 `6105→6106`、購買 `6107→6108`、已學 `6113→6114`、已裝槽 `6115→6116`、裝卸 `6117/6119→6118`（＋重推 `6116`）。（舊表列的 `6151` 屬社團管理 `sub_65DC00`、ItemShop `6012` 與 `6103` 為全檔零參照死代碼，均已剔除） | ⚠️ RE 定案完成；程式碼／schema v2／測試待實作 |
| M-12 | P2 | **非一般對戰模式**：自由球場（`mgr+4740=16`）、練習模式（`128`）、VSLobby／聯賽／錦標賽、觀戰（`8061`）、錄影（`m_Replay`） | `sub_818590` L499055–499081 依 `mgr+4740` 分流；`sub_806050` 觀戰；`sub_AAB260`/`sub_AAB840` VSLobby | ⚠️ |
| M-13 | P2 | **排行榜、信箱、任務、活動、HackShield 主動連動** | `6735/6739/6766/6812/6895`、`5041/5315/5316`、`m_Hsserverinterlock` (`0x11B6844`) | ⚠️ |
| M-14 | P1 | ~~**持久化儲存（帳號／密碼雜湊／角色／數值）**~~ | `server/storage.py` SQLite WAL schema v1；`sub_72AF20` L396534 錯誤碼 `-3`（`T_MSG_NET_008` 認證失敗）／`-50`（132B 自訂停權訊息） | ✅ 第七輪完成：PBKDF2-HMAC-SHA256（120k iters，`asyncio.to_thread` 不卡事件迴圈）、`register/open/strict` 三模式、帳號／多角色／已穿裝備／BP/SP/獎盃/冠軍/GM/停權跨重啟保留、全服唯一 `char_id`（H-03）、離線角色撞名攔截、外部 CLI 寫入不被舊記憶體覆寫、`server.storage` 管理 CLI＋遊戲內 `/passwd`、`/setgm`、`/ban`、`/unban`。好友/社團/戰績明細仍屬 M-10 |
| M-15 | P1 | **真實客戶端（Windows / Wine）端到端實測與封包錄製** | 目前驗證全為靜態二進位分析 + `test_smoke.py` Python 模擬客戶端 | ⚠️ |

### 1.4 M-11 第八輪 RE 定案規格與實作陷阱（`fd16906` 交叉核對）

以下皆對照一般 Lobby／ItemShop／MyItemShop／SkillShop／MySkillShop 層（非 VSLobby），並以 `tcp_layouts.json` 全層綁定表＋`.c` 游標＋必要處 `objdump` 交叉核實：

| 功能 | C->S（sender VA） | S->C（reader VA） | 定案格式與**易踩陷阱** |
|---|---|---|---|
| 層切換 | `6061{0\|1}`（Lobby `sub_6FCCB0`）；`6101{0}`；`6063{0}` | `6062{0}`（商城四層＋Lobby 皆註冊）；`6102{0}`；`6064{0}` | `6061` `0`→ItemShop(15)、`1`→MyItemShop(16)；`6101{0}` 依 `this+9480`（1/2）→SkillShop(20)/MySkillShop(27)；`6063` 返回 Lobby。**注意**：`6012`（ItemShop `6DB7A0`/`74C180`）與 `6103`（`85A560`）全檔零參照為死代碼；Lobby 的 `6012{0}` 是請求本人 `6011`，勿混淆 |
| 我的道具分頁 | `6065{kind, page, 0}`（12B） | `6066`（MyItemShop `sub_749330`） | 標頭 `<4i {kind, total, page, pkt_cnt}>`（**每頁 15**）；entry：`i32 uid, i32 code, i32 d8, u16 d12, i32 d13(含已裝備), i32 period_type(@18)`＋依 `period_type`（`1`/`-2`→`+3*i32`；`2`→`+1*i32`；`0`→無）＋`4*i32`（永久 entry **35B**），封包末尾 `u8 → this+188` |
| 商城清單與已購標記 | `6067{gender(0男/1女), kind(預設12), 0}`（12B；Lobby OnInit `sub_6EE640` 亦送）；ItemShop OnInit 送 `6095`（0B） | `6068`（Lobby `718D10`／ItemShop `6D49D0`）；`6096`（`6DCA00`） | `6068` 三段流：先 `{1, gender}`(8B) 清空 → 一或多個 `{mode, gender, cnt, cnt×114B}` → 最後 `{4, gender}`(8B) 設 ready=1（`mode==5` 直接 return）。**wire entry 是 114B（`<12iB15iBi`），不是記憶體的 176B！** 名稱／說明由客戶端 `5E9BF0/5E9F10` 依 `S[7]` 主碼查 `itemshop.txt`。`6096` 回 `{2, cnt, cnt×(code, owned_flag)}`（可送 `<2i {2,0}` 8B）覆寫 `S[26]` |
| **購買第一段（此前遺漏）** | **`6079{op(2\|8), item_code}`（8B，`6D0820`→`6CA430` L355063）**；送禮 `6079{3, code, unk}`（12B，L362705） | **`6080`**（ItemShop `sub_6D5020` L359094–359112 → `ItemPopup::sub_6B5DB0` L346391–346518） | **不回 `6080`，購買彈窗不會開啟！** `6D5020` 檢查 `@0 op∈{2,8}`、`@4 flag==0` 後轉交彈窗。彈窗 payload：`@0 op`、`@4 flag(0)`、`@8 item_code`、`@12 u8`、`@13..@29 5×i32`（`@29 → this+600` period_type）、`@33 i32 opt_cnt`、`opt_cnt × 5i32 {coin, amount, price, d3, d4}`（`sub_6C0130`；`amount=-1` 永久，`this+600∈{1,-2}` 時為小時、`2` 為個數），再接 `i32 mode`：**送 `-1` 或 `3` 即可跳過後面所有多色／能力選配變長表**（若不在 `-1/3/4100..4200` 還要讀 `u8 v18` 等巢狀結構）。錯誤可送 `6080{-1, -1\|-2}`（彈 `T_MSG_ITEM_073`/`020`） |
| 購買第二段／穿脫／出售 | 商城下單 `6069{op(2\|8), -1, code, u8 color_idx, i32 cnt, cnt×i32}`（17B+，`6CC280`）；MyItem 穿 `{0, uid, -1, -1}`(16B)、脫 `{1, uid}`(8B)、賣 `{4, uid}`(8B)、預覽脫 `{11, code, slot}`(12B) | `6070`（ItemShop `sub_6D7CB0`；MyItemShop `sub_74B5C0`） | ItemShop 購買成功 `<3i {2, code, -1}`(12B)；失敗 `<4i {2, code, err, -1}`(16B)（`-1` SP、` -2` BP、`-3` 獎盃、`-4` 未知、`-5` 整批錯、`-7` 等級不足）。MyItemShop 為**鏈式** `{op, rc, uid_or_code, [u8 equip_flag, u8 b188 if op<=1], [i32 extra if rc∈(11,12)], i32 next_op}`，末筆 `next_op=-1`。**換裝陷阱（L411186–411198）**：客戶端**不會自動清掉同 `<channel>` 舊裝的 `v53[17]`**！同部位換裝必須在同一 `6070` 鏈先送 `{1,0,old_uid,0,b188, next_op=0}`，再送 `{0,0,new_uid,1,b188, next_op=-1}` |
| **即時餘額推送（此前遺漏）** | （伺服器主動推；無對應 C2S 請求） | **`6077`**（Global `5F5110` L261468＋Lobby `71A0B0`／ItemShop `6D5450`／MyItemShop `749A70`／SkillShop `858CE0`） | **12B `<3i {flag0, sp @4, bp @8}`**：Global 與各層皆將 `@4 → CharManager+3916 (SP)`、`@8 → +3912 (BP)` 並刷新貨幣文字。**`6070`/`6108` 不會刷新貨幣**，購買／出售成功後必須補推 `6077` |
| **幣別順序相反（重大陷阱）** | `6069 @8`（商城下單 coin）、`6107 @8`（技能購買 coin） | `6068 @40`（`S[23]`） vs `6080` opt `[0]` | **`6068 @40` 卡片顯示：`0=SP, 1=BP, 2=獎盃`**；**`6080` opt、`sub_6C0EE0`（L350540–350548，`T_INFO_DATA_085`=點數/`086`=遊戲貨幣/`509`=獎盃）、`6069 @8`、`6107 @8`：`0=BP, 1=SP, 2=獎盃`**。實作不可共用同一個幣別 enum 直接寫線 |
| 技能清單與購買 | `6105{kind, page}`（8B，1訓練/2技能/3 freestyle/5特殊slot，**每頁 6**）；`6107{type, id, coin}`（12B） | `6106`（`8576F0`）；`6108`（`858540`） | `6106` `<3i {kind,page,cnt}`＋entry `<7i {type,id,sp,bp,trophy,req_lvl,d24}>`＋（`type==1`：`abil_cnt`+`2i×n`；`type 2/3`：`opt_cnt`+每組 `4i`+`abil_cnt×2i`）＋尾 `1×i32`（最簡合法 **36B** `<8i {type,id,sp,bp,trophy,lvl,0,0,0}>`）。`6108` **`rc==0` 只需 12B `<3i {0, id, type}>`**（`tcp_layouts.json min_len=20` 來自 `rc==11` 活動獎勵多讀 2×i32，非 `rc==0`！）；錯 `-1` SP、`-2` BP、`-3` 前置未學（後接 `req_id` 16B）、`-4` 獎盃、`-5` 未知 |
| 我的技能與裝卸 | `6113{kind}`；`6115{kind}`；`6117{type,id}`(8B，`766960`)；`6119` 單卸 `{type,0,id}`(12B)／全卸 `{kind,1}`(8B)（`766A90`） | `6114`（`75F860`）；`6116`（`762260`）；`6118`（`763580`） | `6114`：`cnt`＋`cnt×(<4i {type,id,lvl,abil_cnt}> + abil_cnt×2i)`。`6116`：**18B `<iihhhi {slot_cnt(基礎5,≤20), ext_cnt(0), -2,-2,-2, equip_cnt}>`＋`equip_cnt×2i {type,id}`（`ext_cnt=0` 仍須送 3×i16）**。`6118` 成功 12B `<3i {0,type,id}>`（`-2` 欄位/點數不足、`-3` 前置未裝 16B）。**`6117`/`6119` 送出後客戶端不主動重拉槽位表**，伺服器應在 `6118` 後補推 `6116` |
| 外觀廣播與資產目錄 | （換裝／購買後） | `6017 op=1`（Lobby `B0BE80`／Room `813C60`） | 換裝只更新本人 MyItemShop 預覽；須對同大廳 peers（或 Room 成員）重發含新 `items` 的 **`6017 op=1`**，他人畫面才會換裝。全掃 `.pak`：`itemshop.txt` 6,414 列（6,413 唯一，**`2115051` 重複 2 次**）；有 `i<code>.bml` **4,628**；**至少 1 個 `char_type` 的 `<mesh>`/`<texture>` 全存在者僅 2,656**（男 1..3 全齊 **1,938**、女 4..5 全齊 **2,091**）。**`<channel>`（1髮/4上衣/8褲/16鞋…）與支援 `<character type="N">` 只存在於 `i<code>.bml`（XOR 0xFF XML）**；舊韓服 `100401/310001/400001/510101` 在 `itemshop.txt` 且有 `.bml`，但 **0 體型資產齊全**，會通過現有 `filter_known_items()`！`catalog.py` 與裝備校驗必須三重過濾（`itemshop.txt` ∩ `i<code>.bml` ∩ 目標 `char_type` 0-missing） |

---

## 2. 有疑慮／未驗證的假設盤點（Doubtful / Unverified）

| ID | 嚴重度 | 有疑慮的假設 | 二進位證據與反證／不確定處 | 風險與驗證方式 | 狀態 |
|---|---|---|---|---|---|
| D-01 | **P0** | **曾假設 `0x11B5ED8` 是 P2P 管理器、`6025` 內含一般對戰 P2P 初始化** | **二輪 `objdump` 全掃 150 處 `0x11b5ed8` 參照已翻案**：全部只呼叫 `A00AA0/A00B40/A00C90/A00DF0/A01000/A01020`——`A00AA0` 建構 `CReplayDataHandle`（`this+264`），`A00C90` 設 `this+268`，即 **`0x11B5ED8` 是 Replay 錄影單例**；`sub_818590`（`6025`）**只讀 `@0 i32 res`**。真正 P2P 引擎是 **`FSGameStartProcessMgr`（`0x11B1930`，getter `sub_808D30`）**，由 Room 的 `32100..32114` 驅動；Host 在 **`32112 @4==0` → `sub_83E120` → `sub_AEEA20` → `sub_AEBDD0(role=2/6)` → `beginthreadex(sub_AEB500)`** 建立 RakNet/ENet Server | RE 已結案（詳見 §2.1）；Stage 4 應直接實作 `32100..32117` 狀態機，不必再追 `0x11B5ED8` | ✅（RE 結案；Stage 4 實作仍屬 M-01） |
| D-02 | **P1** | **假設 `6100` 填滿欄位後客戶端角色結構就是乾淨的** | `sub_5A62B0`（`0x005A62B0`, L219155）在建立 392B 角色結構時**只初始化了前 ~40B 與尾部部分欄位，`+40..+180` 留下未初始化堆疊資料**，隨後 `sub_61F4D0`（`0x0061F4D0`, L280747）將整個 392B 原樣 `memcpy` 至 `mgr+4056` | `6100` 未對應到的欄位（例如未送的裝備／技能／外觀細項）在客戶端內是不定的 stack garbage。第四輪 M-03 已實作 `6011(@0==1)`，於 Lobby OnInit 覆寫 `mgr+4057..4268` 與 `CharManager+3912/3916`，清空並重建 `mgr+4084` 道具容器後呼叫 `sub_90CC30` 組裝角色。另實掃全部 `.pak` 發現舊預設 `face=2`（`c2.bml`）缺 14 個基礎模組，已改預設 `face=0`（`c0.bml`，`char_type 1..5` 全部 0-missing） | ✅（搭配 M-03 完成；商城／技能交易封包屬 M-11） |
| D-03 | **P1** | **單 Port 模式以「來源 IP + 60 秒 TTL」辨識換服階段，`6385` 無憑證 fallback 取該 IP 最後一個 redirect** | `6385` 為 **0B**（`sub_624070`），不含帳號或一次性 ticket；`fs_server.py:390` 硬編碼 `60.0` 秒 | 同一個 NAT／校網／家用 IP 若有兩人在 60 秒內先後換服，晚連線者或重連者可能被綁到別人的帳號（**串號風險**）。**二輪已緩解**：redirect 改為 per-IP FIFO 佇列（`PendingRedirect` 含 `channel_id`/`ticket`/`token`）；有憑證的 `1003`/`1023` 依 token→ticket→account 精確領取自己的 redirect，不再取「最後一筆」。唯 `6385` 本身為 0B，若同 IP 兩人只靠 0B `6385` 且無法以其他訊號區分時仍有殘餘限制；外網建議雙 Port（`--game-port`） | ✅（已大幅緩解；`6385` 0B 本質限制仍在） |
| D-04 | **P1** | **`1023` 重連登入直接信任 `@209 char[21]` 的帳號字串** | `on_1023` 只比對版本（`@188:204`）與帳號存在性，未驗證任何 session token／密碼 | **二輪已修復（F-13）**：`1023`（及 Slot B `1003`）驗證 `1004` 核發的 `session_token`（`@209`/`@225`）與 `ticket37`（`@151`），偽造 token 回 `1004(-1)` 且不消耗 redirect queue；僅 loopback（`127.0.0.1`/`::1`）保留本機帳號名 fallback，外網需顯式加 `--allow-insecure-reauth` 才允許無 token 重連 | ✅ |
| D-05 | **P1** | ~~**跨層聊天 `chat_type` 假設通用**~~ | **Lobby `sub_70C350`（L383903–383975）只接受 `0` 或 `12`**；**Room `sub_819DD0` 的 `default` 接受 `9`**；**第八輪補充**：ItemShop `sub_6DD320`（L362794–362840）／SkillShop `sub_85FF20` **只渲染 `3`（密語）與 `2`（社團）**，直接丟棄 `0/9/12` | ~~單一 type 公告必有一層吞掉訊息~~；M-11 若將商城改為獨立 stage，`broadcast_system` 與 `_send_system(type=0)` 在商城層仍會被吞（見 **F-19**） | ⚠️ Lobby/Room 已分流；**商城／技能層待 M-11 改用 `type=3` 或 `6080{-1,-2}` 彈窗** |
| D-06 | **P2** | ~~**大廳快速配對分支 `mgr+5708` 寫入來源不明**~~ | `mgr+5708` 全檔共 6 處寫入（`xref.py 7146F0` ＋ `.c` 掃描）：`sub_6EE640` L370261（一般 Lobby OnInit 強制歸 `0`，覆蓋 `9185`/`1032` 的 `=2`）、`sub_641790` L296760（ClubLobby OnInit 設 `1`）、其餘為初始化歸零／`sub_818590` 錄影旁路；`sub_A2C910` 在 `mgr+5708==0` 走一般對戰（layer 2 Lobby / layer 3 Room） | ~~來源未明~~ | ✅ RE 結案：一般大廳恆為 `0`；`=1` 為社團大廳（已由 `on_8029` 支援）；`sub_719430` 的 `v48` 為 `RoomSummary @62`（伺服器固定送 `0`，不會誤入觀戰子模式） |
| D-07 | **P2** | ~~**`8081`/`8083` 是否在客戶端本地過濾未確認**~~ | `sub_7178C0`（L388270–388455）與 `sub_719430` 均未讀取 `this+728..744`；另 `sub_712E00`（L386521/386527）實測 C->S `8080` 與 **`8082` 皆為 4B**（`v3 - &v2 == 4`），`8082` 需 `this+644==0 && byte_11B6A99!=0`，唯一 caller `sub_721EE0` 為錦標賽計時器 | ~~雙重過濾風險與 `8082` 長度假設~~ | ✅ RE 結案：客戶端不做本地排序／過濾，完全由伺服器 `on_8001` 排序；修正 `8082` C2S 為 4B（S2C `8083` 仍為 12B） |
| D-08 | **P2** | **`6009` 錯誤碼 `-4/-5`（43B）與 `-41/-42`（240B）的額外字串格式** | `sub_61FB00`（L281143+）在 `-4/-5` 多讀 4B 指標後呼叫 `sprintf(Buffer, Format)`，Hex-Rays 隱藏了 varargs | 目前伺服器只送 `-1/-6/-23`（皆為 39B 無附加字串），不受影響；未來若要回「頻道已滿／維護中自訂訊息」需先以 `objdump` 補齊 `sprintf` 參數 | 🔍 |
| D-09 | **P2** | **未驗證真實 Windows/Wine 渲染與計時器行為** | 例如：`8024` 與 `6041/6033/6017` 連發是否需要 frame 間隔；`m_Readybutton==0` 下 1v0 開始鈕在 UI 被停用（L507301 `team0 == team1`），單人 raw `6022` 進 Game 層後 AI/對手為空是否會卡住 | 必須用真實客戶端搭配 `fs_server.py -v`（會記錄所有 `UNHANDLED` PID 與 hex）跑一次完整實測 | 🔍 |
| **D-10** | **P2** | **`6068` 多包 append 的 `mode` 語意與單包上限** | S2C 上限 8192B（`sub_5E77E0`）下，114B entry 每包最多 `⌊(8192-12)/114⌋ = 71` 筆（8,106B）；若種滿 1,938 件男裝需分約 28 包；`sub_6D49D0`/`sub_718D10` 中 `mode==5` 直接 return，其餘 `mode`（0/1/2/3）在連續多包間是「覆寫」還是「追加」未逐一驗完 | 若 `mode` 會清空前一包，玩家只能看到最後一批。建議首版種子控制每頁籤數十件，並於 M-15 實機驗證跨包累加 | 🔍 |
| **D-11** | **P2** | **`6068` 頁籤過濾（`S[40]@102`、`S[25]@46`、`S[2] kind`、`S[3] subkind`）的完整對照表** | `sub_556E30`、`sub_6E52D0` 在 `.c` 主體為空 `{}`（先前由 `objdump` 推得 `S[25]=1→tab12全部、2→tab13、3→tab26`、`S[40]=2` 隱藏 kind=28、`S[1]==tab_kind && S[3]==subtab(0)`） | 若 `S[2]/S[25]` 配錯，道具雖已傳給客戶端卻不會出現在任何可點頁籤。需實機逐頁籤（12..26）核對各分類歸屬 | 🔍 |
| **D-12** | **P2** | **`6066`（我的道具）`d8/d12/d13`、末尾 `u8 → this+188` 與 `6070 b188` 的連動語意** | `sub_749330` 對 `period_type@18`：`1/-2` 多讀 3×i32、`2` 多讀 1×i32、`0` 不讀，再加 4×i32；`sub_74B5C0` 對 `op<=1` 讀 `u8 b188` 覆寫 `this+188` | 永久裝統一用 `period_type=0`（35B entry）最穩；但 `b188` 非 0 時的 UI 狀態（例如期間／鎖定／新獲得標記）與期限顯示需實機確認 | 🔍 |
| **D-13** | **P2** | **`6032 @4 game_type`（自由球場 16／練習 128）與一般對戰 `32100..32115` 是否完全共用** | `sub_818590`（L499055–499081）依 `mgr+4740` 分流邏輯層；目前伺服器 `on_6032` 丟棄 `@4`、`build_8711` 固定 `room_kind=0` | 未來若開放自由球場／練習模式（M-12），須先實機確認其 P2P 開局交握與 `6025` 分流是否與一般對戰一致 | 🔍 |
| **D-14** | **P2** | **關閉自動建角後，空角色帳號（`char_count=0`）的導向行為** | `build_6013(res=1)`（`sub_6215D0` L281642）彈 `T_MSG_CHAR_002`「點選[創造角色]創造新的角色。」；`button_multiplay` 在 `char_count==0` 時是否自動開 Win 8 或需先回 `6013{1}` 尚未驗證 | 實作 M-16 時需以 `--no-auto-create-char` 實機走一遍「新帳號 → 0 角色 → 創角 → 選角 → 進頻道」 | 🔍 |

### 2.1 D-01 結案：一般對戰 P2P 啟動鏈（`objdump` 全掃驗證）

1. **`0x11B5ED8` = Replay 錄影管理單例（非 P2P）**
   - `/tmp/fs_text.asm` 全檔共 **150 處** `mov ecx, 0x11b5ed8`，其後呼叫僅收斂到 6 個函式：
     `sub_A00AA0`（建構，`new(0x354)` → `CReplayDataHandle` 存 `+264`）、`sub_A00B40`（解構）、
     `sub_A00C90`（寫 `+268` 錄影旗標）、`sub_A00DF0`（`GetOpenFileName` 選 `.rep`）、
     `sub_A01000`（讀 `+268`）、`sub_A01020`（讀 `+264`）。
   - Room `6025`（`sub_818590`, L498841）只讀 `@0 i32 res`；L499084 的 `sub_B35720()` 是空函式；
     L499087–499138 的 `dword_11B5ED8` 操作全部包在 `dword_11B69A8 != 0`（`m_Replay`）內，只是寫錄影檔頭。

2. **真正的 P2P 狀態機：`FSGameStartProcessMgr`（`0x11B1930`，lazy singleton `sub_808D30` L492509）**
   Room dispatcher（L494536–494554）綁定與實際行為：

   > **M-01 勘誤（已修正實作）**：舊表把 **VSLobby 聯賽層**（`AA5970`/`AA61B0`/`AA6690`）的 `32102=42B`/`32112=54B` 混入一般對戰，且誤以為 `32108` 才建 socket、`32102` 才連 Host。實際一般對戰 **Room** 層為：`32102`（**22B**）才是綁 UDP socket 並連 **STUN 端點**（state 1）的起點；`32108`（8B）只是 state 4 上傳測速；**玩家 Host 模式**下 Client 連 Host 發生在 **`32114`（state 6，`sub_AEDD10`）→ `32115`**；`32112 @4!=0`（state 7/8，45B `0xD1 '5'` handoff）**僅用於官方專用 HSServer（`32110 host_missing>0`）**，因玩家客戶端 `CLogicLayer_Host`（vtable `0x10B0A18` → `sub_A58E70` → `sub_A4BE60`）只驗 Composer checksum 分派 PID，完全沒有 raw `'5'` 處理分支。完整欄位表見 [03 章 §1](03-p2p-transport.md#1-tcp-中繼控制通道3210032118與後端選擇)。

   | 順序 | S->C PID | 長度 | `FSGameStartProcessMgr` state | 客戶端回覆（收齊才推進） |
   |---:|---:|---:|---|---|
   | 0 | （C->S `6022` 4B `{0}` / 可選 `6026` 8B） | — | 房長按開始（`sub_812240(1)`），伺服器產生 `seq` | — |
   | 1 | **`32100`** `{seq, arg1=0, net_type=2}` | 12B | `sub_AEF150` 存 `mgr+276/560/552`，印 `T_MSG_NET_002` | **全員** `32101` 12B `{seq, 0, mgr+556}` |
   | 2 | **`32102`** `{seq, stun_ip[16]@4, stun_port@20}` | **22B** | `sub_AEE230`：`local_port=0` 啟動 ENetClient（role 5）→ **state 1**，每 300ms reliable 送 `0xD1 '0'+seq+tick`（9B）；收滿 5 次 28B echo（`@9` IP、`@25` LE port）後主動 `DISCONNECT` STUN | **全員** `32103` **53B** `{seq, st@4, pub_ip@5, pub_port@21, loc_ip@23, loc_port@39, avg_rtt@41, +548@45, a3@49}` |
   | 3 | **`32110`** 初選 Host 公告 | 213B | `sub_AF0000` 純 UI（`"%s is hosting"`＋訊號格） | —（不需回覆） |
   | 4 | **`32106`** `{seq, k, k×51B peer(pub/loc ip:port)}` | **8+51k** | `sub_AEE4F0` → **state 2**：對所有其他玩家（排除自己）打洞 | **全員** `32107` **12+41k** `{seq, +556, k, k×{name, obs_ip, obs_port, recv_cnt, rtt_sum}}` |
   | 5 | **`32108`** `{seq, bw_kbps}`（≥2 人） | 8B | `sub_AEE8E0` → **state 4（1.5s）**：對 peers 單向發 200B `0x0A 'a'...` | **全員** `32109` **8+19k** `{seq, k, k×{name, speed}}` |
   | 6 | （伺服器端最終 Host 評選；若與初選不同，再送一次 `32110`） | — | 全員可達 ＞ Open NAT ＞ 可達數 ＞ 低 RTT ＞ 上傳速率 ＞ 房長 ＞ 入房序 | — |
   | 7 | **`32112`** `{seq, nat_flag=0, 0, 0, 0, opts[4]}`（僅 Host） | **44B** | `sub_AEEA20` → **state 5**：綁 `mgr+404` 建 `FSP2PNetEnetServer`（role 6），`sub_AEDBA0` 對各 peer `obs_ip:obs_port` 送 5B 零值預打洞 | **Host** `32113` 10B `{seq, 0, 0}` |
   | 8 | **`32114`** `{seq, host_ip@4, host_port@20}`（各 Client，玩家 Host 模式） | **22B** | `sub_AEEB40` → `sub_AEDD10` → **state 6**：重用 `mgr+404` 對玩家 Host 發 ENet `CONNECT`（Host 已於 `sub_AEDBA0` 送 5B 零值預打洞） | **各 Client** `32115` 8B `{seq, 0}` |
   | 8' | **`32112`** `{seq, nat_flag=1, hs_ip@10, hs_port@26, opts[4]}`（**僅官方 HSServer**） | **44B** | `sub_AEECC0` → **state 7**（送 45B `0xD1 '5'+44B 規則`，收 HSServer `0x35` 回覆）→ **state 8**（重連指定 port） | **各 Client** `32113` 10B `{seq, 0, port}` |
   | 9 | **`6025`** `{i32 res=0}` | 4B | `sub_818590` 切換至 `CLogicLayer_GamePlayGround` | 進 Game 層（之後走 P2P `1101` UserLogin 等，見 [05](05-p2p-game-protocol.md)） |

3. **M-01 實作結果（`server/p2p_enet.py`、`server/start_handshake.py`、`server/fs_server.py`）**
   - **UDP ENet STUN（`p2p_enet.py`）**：預設監聽 `TCP port + 1`（`--p2p-port`，`port=0` 時取 OS 指派的第二個 ephemeral port，`-1` 關閉）；實作 ENet 1.1 變體 `CONNECT(0x82)`→`VERIFY_CONNECT(0x83)`（嚴格回聲 `chCnt` 與 throttle 三值、LE `connectID@36`、BE `peerID|0x8000`＋`sentTime`）、ch0 reliable `rseq` 去重與 ACK、0.25s 重傳×12、20s 閒置清理（上限 512 peers），並回覆 28B `0xD1 '0'` echo。**不回應未連線 `0x0A` 探測**以免成為 UDP 放大反射器。
   - **控制狀態機（`start_handshake.py`）**：每房 `game_seq` 遞增，同時只跑一局交握；每階段嚴格檢查 `seq`，任一回覆 `code!=0` 或逾時即呼叫 `on_failure`。交握中有人 `8007`/`4001`/`/kick`/斷線時，`leave_room` 原子 `cancel()`、照常交接房長、廣播一次 `8002(2)`，不會殘留舊交握工作。
   - **CLI**：`--no-p2p-handshake`（除錯用：直接回 `6025`）、`--p2p-port`、`--p2p-advertise-ip`（公網部署必填）、`--p2p-bw-kbps`（預設 128）。

### 2.2 第八輪已排除的疑慮（RE 結案，無需修改）

1. **`6011` 的 BP／SP 沒有顛倒**：Lobby `sub_70D5E0`（L384529+）將 `@51 → CharManager+3912`（GM `40000 op=4` 同欄 → `text_lobby_userinfo_bp`）、`@55 → +3916`（`op=5` → `text_lobby_userinfo_sp`）；SkillPopup `sub_851A00` `this+1740=text_lobby_userinfo_sp`、`this+1744=text_lobby_userinfo_bp`；`6077`（Global `5F5110`＋四層）`@4 → +3916 (SP)`、`@8 → +3912 (BP)`；`storage.py` `points=BP, cash=SP` 全鏈一致。
2. **`customize\item\c%d.xml`、`i%4d.xml`、`d%d%d.xml` 在所有 `.pak` 中皆不存在，屬正常**：`sub_90CC30`（L608992）先由 `sub_904100` 載入 `c<face>.bml` 與各件 `i<code>.bml`，之後（L608995–609010）才呼叫 `sub_9041E0` 嘗試載入可選的 XML 外觀覆寫；`sub_9041E0`（L604750–604756）在 `sub_9A9850` 開檔失敗時僅記錄 `CharacterLoadBug.log`（`"face LoadXML Fail!0"`）並回傳 `0`，不影響已載入的 `.bml`。伺服器不需產生這些 XML。
3. **`dword_11B6A84` 恆為 `0`（`8005` 開房恆為 4B）**：位於 `.data` 零填充 BSS 尾段（`>=0x11A9000`）；`objdump -d -M intel` 全檔對 `0x11b6a84` 僅有 `cmp ds:0x11b6a84, 0x0`，**無任何寫入指令**。
4. **建房對話框的房名／密碼不會上線，非伺服器漏讀**：`RoomJoin` 的 `sub_849B30`（case 4）／`sub_849540`（case 6）送內部 cmd `4`／`20` 給 Lobby `sub_6F1310`（L371289/L371457），`sub_84A600`（L520816–520820）只把 44B 選項 `memcpy` 到本地 `mgr+6776`，再對 Lobby 送內部 cmd `35`（L371501–371506）→ `sub_712AE0(this, -1, v56)`（L386466–386482）→ **`8005{1}`（4B）**。因此 `join_room` 沒有密碼可驗、`create_room` 只能使用伺服器預設房名（進房後房長可用 `6173` 改名）。
5. **`6108`／`6118` 的 `min_len=20/16` 是靜態分析跨錯誤分支的下界，成功分支皆只需 12B**：`sub_858540`（L526936–527060）`v68=a2[0]` 為 `rc`；`rc==0` 只讀 `a2[0..2]`（`{0, id, type}`，12B），只有 **`rc==11`**（活動獎勵）才在成功路徑多讀 2×i32（`T_EVENT_DUMNDUM_001/002`）；`sub_763580`（L420589–420600）`rc==0` 只讀 `a2[0..2]`（`{0, type, id}`，12B），16B 來自 `rc==-3`（前置技能未裝，多讀 `req_id`）。

---

## 3. 硬編碼與 `clientoption.opt` 旗標依賴盤點（Hardcoded）

### 3.1 伺服器端硬編碼常數與隱含預設值

| ID | 類別 | 位置 | 硬編碼值 | 影響／參數化建議 | 狀態 |
|---|---|---|---|---|---|
| H-01 | 版本字串 | `ServerConfig.client_version` / `--client-version` | 預設 `b"A187FC0631150D53"`（16B） | 與 `sub_5F5330`（L261502）一致；第七輪已開放 `--client-version`（16B ASCII 或 `0x`+32hex），統一套用 `1003`/`1023`/`1031`/`15001` | ✅ |
| H-02 | 頻道清單 | `server/fs_server.py` `DEFAULT_CHANNELS` | `1: Free 1`、`2: Free 2`、`3: Rookie 1 (Lv 1..15)`；`max_load = 100` | **二輪已修復**：`rooms`、`lobby_peers(channel_id)`、`channel_population(channel_id)`、`live_channels()` 皆按 `channel_id` 分桶；`6007` 與 `1004` 回傳各頻道即時人數，`6010` 依該頻道人數與等級檢查。頻道清單本身仍為常數（可再參數化） | ✅（隔離與人數已修；頻道表常數保留） |
| H-03 | 新角色預設屬性 | `allocate_char_id()` / `meta.next_char_id`；`get_or_create_account()`；`CharSummary` | ~~`char_id=1` 每帳號重複~~ → **全服單調遞增唯一**；`level=1`、`char_type=1`、`face=0`、`height=180`、`position=0`、初始四件裝、BP/SP=10000（見 H-11）、登入自動建 `TestPlayer` | 第七輪隨 M-14 改為交易式全服唯一 `char_id`；第八輪發現「登入自動建角」掩蓋了真實創角鏈（**M-16**），且預設體型／身高／位置無法由玩家選擇 | ⚠️（`char_id` 已修；需補 `--no-auto-create-char` 並由 M-16 寫入真實外觀） |
| H-04 | UID 與房號計數器 | `fs_server.py` `_next_uid=1001`、`_next_room_no` 遞增 | 帳號從 `1001` 起；房號只增不減（不回收已刪除房號） | 長時間運行房號會無限增長（`i32` 不會溢位，但與官方重用空房號行為不同）；`list_mode=1` 下游標翻頁不受房號不連續影響 | ⚠️ |
| H-05 | 轉址快取 TTL | `ServerConfig.redirect_ttl` / `--redirect-ttl` | 預設 `60.0` 秒 | 二輪已開放 CLI `--redirect-ttl SEC` 調整；慢速網路或 HackShield 初始化較慢時可調大 | ✅ |
| H-06 | GM 權限 | `ServerConfig.gm_accounts` / `--gm-account ACCOUNT` | **預設空集合（無人有 GM 權限）** | 二輪已加閘門：僅 `--gm-account`（可重複指定，需與登入帳號大小寫完全一致）允許 `40001`；其他人回 `40000(op, 0, 0)` 且不修改數值 | ✅ |
| H-07 | 協定安全邊界 | `protocol.py` / `fs_server.py` | S->C 上限 **8192B**（`sub_5E77E0` L254610 堆疊緩衝）；聊天 `build_5002` 截斷 **999B**（`sub_70C350` L383778 `Destination[1000]`）；`cstr(name, 15)` 上限 **14B** | 這三項是客戶端二進位的真實硬限制，**應保持硬編碼並保留測試**，不可隨意調大 | ✅（合理常數） |
| H-08 | 大廳清單批次 | `fs_server.py:on_8001` | `page_size = 10`、`list_mode = 1`、`8002 subcmd=0` 送 **20B**（客戶端最小只讀 16B，多 4B pad 不讀） | `page_size=10` 對應客戶端 10 列 UI（`sub_7178C0` 僅渲染索引 `0..9`），不可調大；20B 可縮為 16B 以完全貼合 wire（無功能差異） | ⚠️（低優先） |
| H-09 | `8083` 回覆與篩選 | `fs_server.py:on_8082` / `on_8001` | ~~固定回 `build_8083(key, 0, 0)`~~ → 回聲 3×i32；但 `self.room_filter` **從未被 `on_8001` 讀取** | C2S `8082` 實為 4B（D-07），S2C `8083` 為 12B；第八輪確認篩選值只存不用（見 **F-20**） | ⚠️（回聲已修；實際過濾未套用） |
| H-10 | 字元編碼 | `protocol.py` `ENCODING = "cp950"` | Big5/CP950 | 符合台版 2013 客戶端；創角／聊天若含 Big5 擴充字（`cp950` 與 Windows Big5 A++ 差異字）可能 `UnicodeEncodeError` 被拒絕；`build_5002` 截斷未防懸置首碼（見 F-21） | ⚠️ |
| **H-11** | 初始 BP/SP 重複硬編碼 | `storage.py:64–65`、`fs_server.py:215–216`、`fs_server.py:2129–2130`、`protocol.py:828–829` | **4 處各自寫死 `10000`**（DDL DEFAULT、`AccountSession` 預設、`on_6012` fallback、`build_6011` 預設參數） | 改初始貨幣須同步改 4 處，極易漏改導致新帳號與 fallback 不一致；應集中為單一常數並加 `--initial-bp` / `--initial-sp` | ⚠️ 第八輪新盤點 |
| **H-12** | 等級上限不一致 | `protocol.py:867`（`build_6011`）、`fs_server.py:1784`（`40001 op=1`）、`storage.py:243` vs `protocol.py:180`（`ChannelInfo.max_level`） | 角色等級夾在 **`1..99`**，但頻道 `max_level=50`；成就字串 `T_ACHIEVEMENT_DESC100004/100005` 為 **Lv 45 / Lv 50**，`6135 account_level` 特殊角色門檻為 **16 / 27 / 41** | 客戶端顯示層不強制截斷 99，但 GM 設到 51..99 會超過所有頻道上限進不去，且與遊戲封頂設計（45+5=50）不符；應定義單一 `MAX_LEVEL`（預設 50，GM 可覆寫） | ⚠️ 第八輪新盤點 |
| **H-13** | 未暴露 CLI 的超時常數 | `ServerConfig`（`fs_server.py:126–127, 153–158`） | `handshake_timeout=10.0`、`idle_timeout=180.0`、`p2p_init_timeout=8.0`、`p2p_stun_timeout=12.0`、`p2p_punch_timeout=10.0`、`p2p_speed_timeout=5.0`、`p2p_host_timeout=10.0`、`p2p_client_timeout=16.0` | `build_arg_parser()` **未提供這 8 個欄位的 CLI 開關**（僅 `redirect_ttl`/`game_duration`/`p2p_result_timeout=45s`/`p2p_relay_idle_timeout` 有暴露）；公網高延遲部署無法不修改碼調整；另 `idle_timeout` 每收到任意封包就重置（見 F-22） | ⚠️ 第八輪新盤點 |
| **H-14** | ENet STUN 傳輸與評分參數 | `server/p2p_enet.py:60–90, 284`、`server/start_handshake.py:313–323` | `RETRANSMIT_INTERVAL=0.25s`（固定、無 RTT 自適應 RTO）、`RETRANSMIT_MAX=12`、`PEER_IDLE_TIMEOUT=20.0s`、上限 `512` peers、MTU 夾 `576..4096`、window 夾 `4096..32768`；`_ping_bar` 門檻 `50/100/180/300ms` | STUN probe 僅 9B/28B，ch0 reliable 足夠（ch>0 只 ACK 不去重、`CMD_SEND_FRAGMENT` 僅跳過不重组屬合理簡化）；固定 0.25s 重傳在高延遲鏈路較積極；訊號格門檻為伺服器自訂近似值，客戶端只負責畫 1..5 格 | ⚠️（合理簡化，需文件明示） |
| **H-15** | 商城／背包／技能 UI 硬限制 | M-11（`749330`、`74B5C0`、`8576F0`、`762260`、`763580`） | MyItem **每頁 15**；SkillShop **每頁 6**；`6116` 基礎技能槽 **5**、上限 **20**（`sub_763580` L420658）；`6066`/`6114` 計數須與陣列實長一致 | 屬客戶端 UI 真實硬限制，**應保持常數並加邊界測試**（>15 件分頁、>6 技能分頁、>5 格無擴充槽時拒裝回 `6118{-2}`） | ✅（協定常數，待 M-11 落實） |
| **H-16** | 人數／槽位／撞名後綴上限 | `DEFAULT_CHANNELS`、`GameRoom.free_slot`、`on_1031`/`on_6134`、`_unique_char_name` | 頻道 `max_load=100`；房間 `2/4/6` 人、左隊 slots `0..2`／右隊 `5..7`；每帳號最多 **3** 角色；撞名後綴嘗試 `2..999` | 2/4/6 與 0..2/5..7 對應客戶端 `sub_82BA60` 8 槽 UI（不可改）；`max_load=100`、3 角色與 999 為伺服器政策常數，可參數化 | ⚠️（低優先） |
| **H-17** | UDP Relay 資源與安全上限 | `server/p2p_relay.py:119–123` | `max_pairs=256`（每對 2 個 ephemeral UDP socket）、`idle_timeout=180s`、`max_packet=8192`、同 IP 允許 port migration | 僅雙向打洞皆 `recv_cnt==0` 才分配，正常情況用量極低；若同公網 CGNAT 大規模失敗且達 256 對，`start_handshake` 只記 warning 繼續直連（該 Client 最終會在 `32115` 階段超時中止全房，屬預期降級） | ✅（已有 CLI 與降級路徑） |
| **H-18** | P2P 後端寫死 ENet | `ServerConfig.p2p_net_type = NET_TYPE_ENET (2)` | 僅支援 `net_type=2`；RakNet `net_type=0` 無 Python STUN 實作 | 應保持預設 `2` 並在收到非預期配置時明確報錯，不可對客戶端宣稱支援 `0` | ✅（設計取捨，文件已註明） |

### 3.2 `clientoption.opt` 全域旗標依賴（伺服器行為會隨客戶端設定改變）

客戶端啟動時由 **`sub_5C8FB0`（`0x005C8FB0`, L238058；Hex-Rays 顯示空函式，已以 `objdump 0x5c8fb0..0x5c9e7f` 還原）** 讀取 **`.\clientoption.opt` 的 `[CLIENTOPTION]` 區段**。**本 repo 未附 `clientoption.opt`**，所有 `GetPrivateProfileInt` 預設值皆為 **`0`**；伺服器實作必須以「全 0」為基準情境，並考慮玩家自行開啟開發者旗標的情況。

| 全域位址（BSS） | 名稱（字串於 `.data`） | 預設 | 客戶端行為影響（VA / 行號） | 對伺服器的要求 |
|---|---|---:|---|---|
| `0x11B6844` | `m_Hsserverinterlock` | 0 | HackShield 伺服器連動檢查 | 設 1 時可能要求額外安全握手／心跳（未實作，M-13） |
| `0x11B687C` | `m_Observer` | 0 | 觀戰者模式相關 UI 與地圖縮圖轉換（`20/30→18` 等） | 需搭配 `8061` 觀戰封包（未實作） |
| `0x11B6904` | `m_Privateroomview` | 0 | `sub_714170`（L387070+）改變 `8001` 房間列表請求分支 | 設 1 時 `8001` 參數組合不同，需實機錄包確認 |
| `0x11B6908` | `m_Publisher` | 0 | 發行商／營運商 UI 差異 | 一般不影響 TCP 核心 |
| `0x11B690C` | `m_Readybutton`（字串 `0x1086160`，唯一寫入 `0x5c9796`） | **0** | **`=0`：房間不顯示任何 Ready 按鈕、非房主不送 `15301`，且房主開始鈕需 `team0_count == team1_count`（L507268–507320, L504045–504097）。`!=0`：顯示 Ready/ReadyCancel，送 `15301`（0B）** | **伺服器預設不可要求非房主 Ready**（已修 F-02）；`m_Readybutton=1` 的客戶端與 `=0` 的客戶端混進同一房時，行為不同步 |
| `0x11B69A8` | `m_Replay` | **0** | `sub_818590`（L499087–499138）改走錄影／回放 P2P 初始化（`sub_A00C90`/`sub_A02D90`/`sub_A023C0`）；`sub_A13B60`（L734886）寫入錄影時間戳 | 一般對戰為 0；設 1 時不會走正常連線對戰流程 |
| `0x11B69AC` | `m_KBLCharacter` | 0 | 特殊角色模型／資源載入 | 若資源缺失可能載入失敗 |
| `0x11B69B0` | `m_LogicTestMode` | 0 | 邏輯測試模式 | 開發用 |
| `0x11B68AC` | （聊天過濾開關） | 0 | `sub_819DD0` / `sub_70C350` 中以 `sub_5B7900` 檢查黑名單／過濾發話者 | 設 1 時被本地黑名單擋下的訊息不顯示（純客戶端行為） |
| `0x11B6ADC` | （聊天顏色開關） | 0 | `5002 @4 u8 v105` 僅在此旗標非 0 時才套用 GM／彩色聊天顏色 | 預設 0 時 `v105` 不影響顏色；伺服器目前固定送 0 |
| `0x11B6A84` | （無 INI 讀取、全檔無寫入者 → 恆為 **0**） | **0** | `sub_712AE0`（`objdump 0x712c90`）決定開房 `8005` 送 **4B `{1}`**（恆走此路徑）還是 14B 擴充格式 | 開房對話框的房名／密碼／人數只寫在客戶端本地 `mgr+6776`（`sub_84A600` L520806），**不會隨 `8005` 傳給伺服器**；因此預設房名／地圖／人數只能由伺服器給定（或透過進房後的變更封包） |

### 3.3 RE 工具與文件層面的硬編碼

- **`tools/re/pe.py`（已修 F-11）**：原本假設所有 VA 滿足 `file_offset = VA - 0x400000`。這只對 `.text`、`.rdata` 與 `.data` 前段（`< 0x11A9000`）成立；現改為解析 PE section headers，BSS（`0x11A9000..0x1209000`）正確回傳 `\x00`，`.export/.import` 亦按 `PointerToRawData` 對映。
- **`docs/appendix-tcp-{c2s,s2c}.md`**：由 `tools/re/gen_docs_tables.py` 產生，其中 `NOTE_OVERRIDES` 為人工維護的中文註記字典（硬編碼在腳本內）。**任何 layout 修正都必須同步更新 `gen_docs_tables.py` 並重新生成**，不可只手改 markdown，否則下次生成會覆蓋回舊錯誤（第一輪同步 `6011/6012/6024/6046/6167/6168/8002/8024`；第二輪同步 `1003/1004/1023/4006/5503/6017/6022/6025/6026/6031/6032/6038/6039/6040/6099/6100/6173..6176/8009/8011/8013/32100..32112`；第三輪同步 `4015/4016/6024/6197/8029/8064/8080/8082/8107/8710/8711/32117`；第四輪同步 `6011/6012`；第五輪同步 `32100..32118`；第六輪同步 `32106/32107/7013` 與 `4131/4132/6028/6029/6085/6200/7012/7051/7052/8063/8213/8214/8263/8802`；第七輪同步 `1003/1004/1031/1032`）。**另注意**：舊版 `unpack_pgfn.py` 曾把 entry header 起點誤寫為 `@24`（20B header），正確格式為 `count@24`、自 `@28` 起 `16B {nlen,data_off,data_len,next_off} + name[nlen] + data`（EOF-16 footer `'ICUS',1,0,0`），已修復並驗證全 811 個 `.pak` 共 46,369 entries；`tools/re/extracted/` 中 13 個曾被 Latin-1→UTF-8 轉碼污染的原始 `.txt`/`.bml` 已還原為 `.pak` 原始 bytes（`.bml` 需 `XOR 0xFF` 解碼，`.txt` 為 CP950）。

---

## 4. 修復優先順序與目前進度

1. **立即（已完成）**：F-01..F-11 —— 「預設客戶端登入 → 進大廳 → 開房／進房 → 1v1~3v3 平衡隊伍按開始 → 收到 `6025{0}`」協定層無已知欄位錯位或 Ready 死鎖。
2. **資料正確性與安全（原第二優先，大部分已完成）**：
   - ✅ `1031` 外觀欄位 RE 結案（M-04：`1031` 不含外觀，非伺服器漏讀）；
   - ✅ 依 `channel_id` 隔離大廳玩家與房間、各頻道人數統計（H-02）；
   - ✅ `1023`/`1003` session token＋ticket 驗證、per-IP FIFO redirect（D-03、D-04、F-13）、GM 權限控管（H-06）；
   - ✅ `6100 @4` 回聲與多角色槽位修正、`1023 @70` 選角同步（F-12、F-13）；
   - ✅ `6011(@0==1)` 完整角色同步與 0-missing 初始外觀（M-03、D-02）；
   - ✅ 資料庫持久化、PBKDF2 密碼驗證與全服唯一 `char_id`（M-14、H-03，第七輪）；
   - ⚠️ 仍待補：商城／背包／技能交易封包（M-11）。
3. **房間完整度與斜線指令（原第三優先，已完成主體）**：
   - ✅ 房內改地圖方向／人數模式／房名／隊名（`6040`、`6031/6032`、`6173`、`6175`，F-15）；
   - ✅ `/find`（17B `6038` → Lobby 193B `6039` 資訊卡／Room `5002 type=9`）、`/invite`、`/kick`（`4006`→自動 `8007`→單一 `8008`）（M-06、F-14）；
   - ✅ 大廳走動 RE 結案（M-05、F-16：客戶端無走動封包；已補 47B Lobby `6017 op=2` builder）；
   - ✅ 比賽結束／中途離房回房與回大廳（M-02：`8107`/`8064`、`6024`/`32117`/`6197`、`4015→4016{1}`、`8710→8711`、`--game-duration`）；
   - ✅ GM 跨層公告 `/announce`（D-05：`type=0`/`9` 分流）、`8029`（D-06/M-09）、`8080/8082` 排序與回聲（M-08/D-07/H-09）。
4. **D-01 P2P 啟動點定位（原第四優先前半，已完成）**：
   - ✅ `objdump` 全掃 150 處 `0x11B5ED8` 證實為 Replay 單例；真正一般對戰 P2P 啟動鏈已定位於 `FSGameStartProcessMgr`（`0x11B1930`）與 `32112 @4==0 → sub_AEEA20 → sub_AEBDD0 → sub_AEB500`（見 §2.1）。
5. **第四輪已完成**：M-03（`6011(@0==1)` `87+4n` B 同步、BP/SP、UI 解鎖旗標歸零、未知道具過濾）＋ D-02（`face=0`/`c0.bml` 與男女 0-missing 初始四件裝）＋ PGFN v2 解包器與 `extracted/` 原始檔修復。
6. **第五輪已完成（M-01 前半）**：Stage 4 開局交握（`32100..32115` ENet `net_type=2` 控制鏈＋UDP ENet STUN／RTT＋最終 Host 評選＋原子中止回房），13/13 測試通過（見 §2.1）。
7. **第六輪已完成（M-01 後半）**：比賽自然收尾回房（`7051→7052`、`7012`/`6200` 全員表決＋`--p2p-result-timeout` 保底 → `8107{0}`）、11 個 Game／教學尾端 TCP handler、對稱 NAT 透明 UDP relay（`server/p2p_relay.py`），15/15 測試通過。
8. **第七輪已完成（M-14＋H-01＋H-03）**：`server/storage.py` SQLite WAL 持久化＋PBKDF2-HMAC-SHA256 密碼驗證（`register`/`open`/`strict`）、全服唯一 `char_id`、離線角色撞名檢查、`server.storage` 管理 CLI 與遊戲內 `/passwd`/`/setgm`/`/ban`/`/unban`、`--client-version` 覆寫，17/17 測試通過。
9. **第八輪交叉稽核完成（本次）**：M-04 翻案 → 新增 **M-16**（真實創角鏈）；新增 **F-17..F-23**、**D-10..D-14**、**H-11..H-18**、**§1.4 M-11 RE 定案** 與 **§2.2 五項已排除疑慮**。基線 17/17 綠（既有測試範圍）。
10. **下一步（依嚴重度與依賴關係）**：
   - **P1-A 安全與比賽完整性（小修，先行）**：**F-17**（拒絕未認證連線走 `6010/6134/9184` guest 後門；每次登入輪替 `ticket37` 或嚴格限制過期 redirect 回退）＋ **F-18**（比賽中 P2P Host 離房立即 `end_room_game`）＋ **F-21/F-22**（斜線指令精確比對、`MAX_C2S_PAYLOAD`、關鍵 handler stage 閘門），各附回歸測試。
   - **P1-B 真實創角鏈（M-16，M-04 翻案後續）**：實作 `8716→8717`、`8051→8052`、`8043→8044`、`8036`（預覽／檢名解鎖／初始參數）→`8037`、`6201`→`8037{2,rc}`，加入 `--no-auto-create-char`，讓新帳號與第 2/3 槽可選性別體型、身高、位置。
   - **P2 商城／背包／技能交易（M-11，RE 已定案見 §1.4）**：新增 `server/catalog.py`（三重資產過濾 `itemshop.txt` ∩ `i<code>.bml` ∩ 目標 `char_type` 0-missing＋價格／頁籤種子表）、`storage.py` **schema v2**（`character_items`／`character_skills`／`equipped_skills`，唯一遞增 `item_uid`）、完整 `6061..6119` builders/handlers（**含 `6079→6080`、成功後推 `6077`、換裝鏈式先脫後穿、`6118` 後補推 `6116`、大廳／房間 `6017 op=1` 外觀廣播**）、`gen_docs_tables.py` 附錄同步，以及商城層系統提示（**F-19**）。
   - **P3 硬編碼收斂**：**H-11** 初始 BP/SP 單一常數化＋CLI、**H-12** 等級上限統一（50 vs 99）、**H-13** 交握超時 CLI、**H-08** `8002 begin` 20B→16B 對齊、**F-20** `6032` 模式欄位與 `8082` 篩選。
   - **實機驗證（M-15、D-09..D-14）**：以 Windows 客戶端實連驗證創角、商城／換裝／技能、`6068` 跨包 append（D-10）、頁籤對照（D-11）與 `32100..32115 → 整場比賽 → 8107`；可選再補 RakNet `net_type=0` STUN 與送禮（`6079/6080/6069 op=3` layer 35、`6094`）。
