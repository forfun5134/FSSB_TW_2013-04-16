# FreeStyle TW 2013-04-16 — 伺服器（登入／創刪角／大廳／房間／商城與技能／P2P 交握與 Relay／比賽結算／SQLite schema v2）

本目錄提供純 Python 3 標準函式庫（`asyncio`，無第三方依賴）實作的 TCP 伺服器、ENet 1.1 變體 UDP STUN 端點與對稱 NAT 透明 UDP relay；
TCP 加解密直接重用經 `objdump` 驗證的 [`tools/re/tcp_codec.py`](../tools/re/tcp_codec.py)，商品／技能／禁詞與資產完整性由 [`catalog.py`](catalog.py) 直接掃描倉庫內 811 個 `.pak` 建立。

> **目前範圍（第二十三輪後伺服器邏輯基準；第二十四至二十八輪為 RE／文件／測試補強；第二十九輪依 D-12 靜態證據補上本地 item-lock 與本地 BP quote/refund 對齊；第三十輪修正 C2S sender 長度分析；第三十一輪補證 client-side S2C 6070 op=3 gift-result UI branch；第三十二輪依靜態 sender callsites 加入 7064/7065 Game-only 固定長度 no-reply diagnostic handlers，不推測協定狀態含義；第三十九輪完成全量盤點、current-count/whitespace audit guard 與文件收口，未改 wire behavior；第四十輪交叉確認 M-13 `6895/6896` roster 資料流並新增兩個 RE regressions，未新增 server reply；第四十二至四十六輪重核 issue register／生成報告並完成 129/129 symbolic C2S source review，保留 runtime／server contract 限制、未改 wire behavior；第四十七輪將 `3407` 診斷從誤稱「MD5 check passed」改為明確記錄未實作驗證並加入回歸；第四十八輪修正 `docs/04` 對 `3407/3408` 的過度概括，並將「省略 `3408` 即可」改列未證假設；新增文件邊界 mutation regression，未改 server logic／wire behavior；第四十九輪移除 `catalog.py` 重複 CP950 常數、明標 `DEFAULT_ROOM_MAPS` 為私服政策並增加完整循環 loopback regression，未改 wire behavior；第五十輪 `catalog.py` 改共用 `protocol.ROOT`、刪除重複 RE path bootstrap 並新增 AST mutation regression，未改 wire behavior；第五十一輪依 sender/caller 重分類 M-16 五個社交／名單 PID 並加 payload／candidate-reader regression，不新增 handler；第五十二輪修正 docs/09 Table A 過時 61/241 摘要並加入 coverage-audit mutation guard，未改 server logic／wire behavior；第五十三輪再掃工具原始碼並移除 analyze_tcp.py／str2pid.py 兩處無效空迴圈，保留 build_tcp_report 所需 XREFS，生成鏈 10/10 hashes 穩定，未改 server logic／wire behavior；第五十四至六十輪補強 RE、資料解碼、稽核文件與 CLI 安全；第六十輪移除自訂停權理由 argv、共用 `DEFAULT_BAN_REASON` 並拒絕 NUL 密碼，未新增 handler／改 wire behavior；第十四輪 R14 功能保留）**：
> 1. **認證與換服**：明文握手 `10/11/12`（嚴格 `len==0`＋單一總 deadline）→ 帳密登入 `1003/1004`（PBKDF2-HMAC-SHA256；每次登入輪替 `ticket37`＋`session_token`；即時重讀外部停權／GM ACL）→ **角色槽位（`6134→6135`＋`8498`、`6099⇄6100`）** → 頻道列表（`6008→6007`）→ 進頻道轉址（`15401→15402→6010→6009`）或模式頻道 `9184→9185`；Slot A/B/C 重連（`1023`、`1031`、`1003`）皆驗 token/ticket，未認證非白名單 PID 一律拒絕。
> 2. **真實創角與角色管理（M-16／M-18 主鏈）**：Win8→Win9 創角鏈 **`8716→8717`、`8051→8052`、`8043→8044`、`8036`（sub 0/1/2/5）→`8037`、`6201→8037{2,rc}`**，支援 `--no-auto-create-char`、`curse.txt`＋保留字／長度／符號校驗、特殊角色 Lv16 門檻與 NOCASE 撞名；**`8498` 刪角閘門＋`8038→8039` 刪角落盤**、**`6393` 輪播聚焦同步（不刪角）**、`8307→8308{120,0}`（非 PCBang）、`6211→6212{-1}`（解鎖鎖角 UI）、`8310→6222＋6220{0}`。
> 3. **大廳與社交**：按 `channel_id` 隔離的大廳（`6385→1024`）、`CObserverSystem` 場邊 3D 頭像生命週期（進房／進店送 `6017 op=3`，回大廳送完整 `op=1`）、大廳聊天（`type=0`，第 3 分頁 `type=12` 正規化）與每連線限流、雙向密語（`type=3`）、`/find` 193B `6039` 角色資訊卡（`@137` 帶等級與點數）、GM `40001` 白名單／DB 授權、GM `/announce` 跨層公告、大廳 GM `/kick`（`5503`）與 `/kickall`（`5507→5508`）、Lobby OnInit `6012→6011`、`6167→6168{-1}`、`7415` 降噪。
> 4. **道具商城／我的道具／技能商城／我的技能（M-11 主鏈 14 PID）**：獨立 `_SHOP_STAGES`（`itemshop/myitemshop/skillshop/myskillshop`），系統提示對店內改送 `5002 type=3`，不再誤收大廳廣播；`6061→6062`、`6063→6064`、`6065→6066`（15/頁，39B 永久 entry；d8 顯示本地 `ShopItem.sell_bp` 報價，d12 回傳 `OwnedItem.locked`）、`6213→6214`（8B `{uid,item_code}` one-way lock，成功後 client 以 `6065` 刷新；MyItemShop 與 Room quick-bag stage 均允許）、`6067→6068`（110B entry、60/包尾端追加，`@93=1` 顯示閘門）＋`6095→6096`、`6079→6080`（61B 彈窗／8B 錯誤）、`6069→6070`（官方 `{op,-1|coin@4,code@8}` 與舊格式無歧義相容；ItemShop 16B `{op,rc,code,-1}`；MyItem 同槽先脫後穿 `item_code` 鏈，op=4 對 locked item 拒售）；`6101→6102`、`6105→6106`（kind 1..4，6/頁、36B entry；原版第 5 個 tab 走 ActionSlot `6880`，非 `6105{5}`／`extra_slots` 擴槽購買）、`6107→6108`（前置未學 `-3`＋`req_id`）、`6113→6114`、`6115→6116`（18B＋8B×n，`min(20,5+extra_slots)`）、`6117/6119→6118`＋補推 `6116`。交易成功後補推 **`6077{0,sp,bp}`**＋`6011`，外觀變更對同大廳／同房重播 `6017 op=1`。
> 5. **房間生命週期**：房間列表（`8001/8029→8002`、`3001→3002`；20B begin `@12 list_mode=1`、房號游標翻頁）；開房／進房（`8005→8006`）；Lobby 房卡詳情 query `8080→8081`／`8082→8083` 保留相容 echo、不參與清單排序／篩選；等 Room OnInit `6018/8023` 再推 `8024(105B)+6041+6033+6017`、房內／隊伍聊天（`type=9/4`）、`/invite`、`/kick`（`4006`）、換隊（`6020→6021`）、Ready（`15301→6017 op=2`，無 `15302`）、房長設定（`6040→6041`、`6031/6032→6033+8024` 保存 `game_type/sub_mode`、`6173→6176`、`6175→6174`、**密碼 `6053→6054` 17B＋`8002 @45` 明文同步**）、`/changeentrancepw`（`5505→5506`）、`/rt`（`40002`）。**所有離房回大廳路徑（Room／Result／Game `8007/4001/8063`）統一回 `4002{0}`**（不再使用 Game 無 handler 的 `8008` 或一般玩家必崩的 `8064`）。
> 6. **Stage 4 開局 P2P 交握與比賽結算**：`6022` → `32100→32101` → `32102→32103`（ENet UDP STUN，`pub_ip` 釘回 TCP 來源 IP）→ `32110` → `32106→32107`（打洞；雙向皆失敗時自動配置透明 UDP relay 重打洞）→ `32108→32109` → 最終 Host 評選 → Host `32112(@4=0)→32113`（5B 預打洞）→ 各 Client **`32114(22B)→state 6 ENet CONNECT→32115(8B)`** → 全員就緒才播 `6025{0}`。拒絕開局／交握取消回 `5002 type=9`＋**`6025{-8}`** 無彈窗解鎖；STUN/ENET 失敗回 `6025{-1}`、逾時／無回應回 `6025{-2}`。自然收尾（Host `7051`→伺服器目前回 `7052` **0B placeholder**，官方 `7052` payload 未還原；`6200`/`7012` 全員表決＋`--p2p-result-timeout` 保底）或 `--game-duration` → `8107{0}` 回房；**M-17 結算**以 `parse_7072` 驗 80B 戰績（`--request-stat-report` 可先在 `8107` 前推 `7071`），經 `--stat-collect-timeout` 寬限與 D-17 夾取後由 `_settle_match_now` 依 `settled_seq` 冪等入帳 EXP／等級（≤45）／BP／勝敗／統計並推 `6077`＋`6017`/`6011`；P2P Host 中離立即終局且 `abort=True` 不發獎。Game/P2P client status reports `7064`（4B `{i32 0}`）與 `7065`（8B `{i32 reason,u32 elapsed_ms}`）現以 Game-only、嚴格長度檢查與 debug-only no-reply handlers 接線；不改 room／match state，也不把 client telemetry 當作 authoritative peer health。教學／AI TCP（`8213→8214`、`8263→8264`、`8802→8803`、`4131→4132`）亦已接線。
> 7. **持久化（M-14＋R13 schema v2）**：預設落盤 `server/data/fs_server.db`（SQLite WAL，`--no-db` 關閉），v1→v2 同事務遷移 `COLLATE NOCASE`；保存帳號密碼雜湊／GM／停權／獎盃／冠軍、全服唯一 `uid`/`char_id`、逐角色外觀（含 `skin`）、`bp/sp/exp/level`、持有道具（`item_uid≥100_000`，載入自動重鑄舊低號或跨角重複 uid；schema-v2 JSON optional sixth field 保存 lock bit，舊五欄 row 預設 unlocked）與已學／已裝技能、`extra_slots`、W/L、season、points、`play_time_sec`、`stat_totals(14)`、`stats22(22)`。runtime 的帳號／角色／道具 ID reserve、ACL／撞名查詢與即時／定期寫入皆以 `asyncio.to_thread` 卸載（寫入先由 `AccountSession.snapshot()` 取原子快照；F-28），`touch_auth=False` 不覆寫 ACL 或既有 `ticket`（僅啟動載入／關機最終 flush 保留同步 I/O）；提供 `python3 -m server.storage` CLI 與遊戲內 `/passwd`、`/setgm`、`/ban`、`/unban`。
>
> 8. **R14 P2／M-19 精選主鏈與設定收口**：共用頻道房間排序及頁碼／游標切片；新版列表 `3001→3002` 支援四個 filter index（0=全房頁碼、1=候房游標、2=篩選全房游標、3=篩選候房游標；1/3 wait-only），每個 `3002` frame 後收 `3450{kind+1}` ack；新版建／進房 `3007→3008`、`8029` 新 tab 改安全刷新 `3002`，球隊 kind=1 不收一般房 increment，嚴守 D-19 不向新版頁籤送 `8002 subcmd=0`。Room quick-bag `5060→5061` 只允許非比賽中的穿／脫，外觀以 `6017 op=1` 刷新；房長觀戰 `8750→8751` 並同步 `8024 @92`（不從 `6018/8023` 反推 `8751`）；`6040{0}` 靜默 no-op。商城 GM op=1/4/5 即時補 `5002 type=3`、`6077`＋`6011`；另加入 `--channels-json`（1..10 筆驗證）、`--initial-bp/--initial-sp`、統一 45 級上限與 account UID floor。
> 9. **第十六輪 M-19 ActionSlot 只讀降級＋S2C reader 位移修正**：`6880→6881{i32 count=0}`、`6886/6888/6890→6887/6889/6891{u16 count=0}`、`6897→6898{i16 status=0}` 僅回空目錄／持有清單狀態，不購買、不裝卸且不改 `6116.extra_slots`；`6882/6884/6892` 交易仍未實作。修正 `analyze_tcp.py` cast-before-pointer-add，重產的 55 個 handler binding／19 個 PID 對帳中，`6883` count 從錯誤 `@16` 回到 `@4`；byte `@16` 是 handler 搜尋的本地 44B 商品 row，不是 payload。`6885/6893` 實讀最小長度為 10/9B；全量 smoke 33/33 與 RE regression 17/17 通過（`test_analyze_tcp` 11/11、`test_switchwalk` 3/3、`test_text_sidecars` 3/3）。
> 10. **第十七輪 F-19／S2C 動態長度報表收口**：確認 Room 雖無自有 `6077` binding，通用 `CInterfaceLayer::sub_5E77E0` 仍會先呼 `sub_5ECE70`，其 `6077` case 進 `sub_5F5110` 更新本地 CharManager SP/BP；GM `40001 op=4/5` 存檔後因此補送 `6077{0,sp,bp}`，Room `40000` 回執與完整 `6011` 仍不提供。回歸涵蓋 wire 順序。S2C 報表不再把 symbolic read bound 當零：`6883` 為 `5+v36*6`，Appendix B 保留全部 104 個動態公式；smoke 33/33、RE regression 17/17（`test_analyze_tcp` 11/11、`test_switchwalk` 3/3、`test_text_sidecars` 3/3）、coverage audit 與 `py_compile` 通過。

> 11. **第二十四輪 M-19 ActionSlot client-flow 補證**：完整 `sub_769B10` 確認 6892 為 `{u8 selector@0, u8 button flag@1, i32 action id@2}`；selector 1 另帶 `u8(++v14)@6`（7B），其他 selector 為 6B。Equip 傳 flag 1；若 selector 1，slot byte 由首個空標記決定。Remove 傳 flag 0，radio index 5–9／15–19 對應 selector 1／2，selector 1 的可見 index 轉成 wire 值 1–5。`6887` 持有列表圖示為 `ActionSlot/a<id>.png`；`6889/6891` 裝配列表為 `ActionSlot/as<id>.png`，`ActionSlot.pak` 內兩種各有 150 張、ID 集合一致。這些只確定 client UI／sender 路徑，不視為服務端持有／裝備狀態、交易成功或 count 上限；`6887` `2+9N`、`6889/6891` `2+8N` 是 reader 下界。仍無商品／價格／付款與逐角狀態資料，維持既有空狀態查詢，不新增購買／裝卸成功 handler；RE 21/21、audit／compile 通過，M-19 targeted smoke 1/1。
> 12. **第二十五至二十七輪 D-15／M-17 靜態補證；第二十八輪 regression 可重現性修復**：進一步追蹤 `7052` 的靜態 dispatch、Result layer lifecycle callback 與 selector 1/2 parser 的最短讀取下界，仍未證明 getter 的 runtime vptr 對應或官方 payload layout；`on_7051` 保持 0B placeholder，沒有把未知協定猜成已實作。sidecar regression 現直接從 `text_data.pak` 讀取 9 張原始文字表並於 temporary directory 驗證 strict decode／round-trip，不再依賴被忽略的 `tools/re/extracted/`；合併 server＋RE suite 54/54、`py_compile` 與 coverage audit 通過。
> 13. **第二十九輪 D-12 MyItemShop item-lock 與本地報價對齊**：根據 `6066 d12` 的 UI 分支、command 28 sender 與 6213/6214 靜態路徑，新增 `OwnedItem.locked` 持久化（schema-v2 舊五欄 JSON 預設 false）、`on_6213` `{uid,item_code}` 驗證／one-way lock／`6214{0}`，並允許 MyItemShop／Room quick-bag 成功後觸發的 `6065` refresh；6066 d12 回傳鎖定狀態，6069 op=4 阻擋鎖定物品出售。本地 d8 使用與退款一致的 `ShopItem.sell_bp`，不推論官服 payout 公式；實機 Windows UI 與 stock policy 仍待 M-15。
> 14. **第三十輪 M-11 PID 6069 sender 長度回歸**：ItemShop `sub_6CC280` 自購 `6069` 確認為 `17+4*i`（最多 12 個 DWORD、至負 sentinel 前），PopupPresent `sub_7BAC50`／`sub_B07BA0` 則是獨立 `55+4*count+text_len`；新增兩個 analyzer regressions 並重生 TCP layouts／附錄。`6073` 七筆固定 4B `{0}` UI sends 與送禮 client route `6093→6094→6079{3}→6080` 分開記錄；server gift transaction/reply 仍未證實，server handler behavior unchanged。
> 15. **第三十一輪 M-11 PID 6070 op=3 gift-result client reader 補證**：ItemShop `sub_6D7CB0` 的 S2C chained reader 在共用欄位後讀取 `u8 result + char[15]`；結果碼 0..6、`v314==11`／`-30` 分支及 `0x17`／state==1 額外 DWORD 均加入 source regression。`CInterfaceLayer_Item::sub_AF7170` 獨立讀取相同 byte+15B 形狀，並映射同一訊息 family。更新 `TCP_SEM`、Appendix、審計與 server 說明；`tcp_layouts.json` 的 chained lower bound 不完整，不作完整長度解讀。這證明 client-side result UI path，未將其綁定至 PopupPresent `6069` sender，也未推定成功條件；server transaction behavior unchanged。驗證：smoke 33/33、RE 24/24、合併 57/57。

> **尚未實作／待驗證**：① **M-15 真實 Windows 客戶端實測**（沙箱無 Windows/Wine）：創刪角 UI、商城四層彈窗與 `d8`/`d12` item-lock／報價、`d13`/`b188`、密碼房本地 `strcmp`、Host 權威整場進場及 Result EXP 動畫／`PopupLevelup` 官方觸發鏈（D-15）、Game 隊伍聊天 `type=4` 與 `/announce` `type=9` 的實際 UI 呈現（D-16）；② M-11 送禮 server transaction/reply 尚未實作：client route `6093→6094→6079{3}→6080` 與 PopupPresent `6069` 確認已確認；`6070 op=3` 是 client-side gift-result UI reader，但目前無直接證據將它連到該 sender 的 server reply，也不證成功條件（`6073` 是 7 筆 4B `{0}` item/original-view UI sends，非送禮），期限／數量／選配型商品亦未實作；③ **F-20／M-08／H-09：Lobby 房卡詳情 `8080/8082` query 的實際賽事／活動資料源未實作，現保留相容 echo（非 room filter）**；④ **M-19 其餘**：RE 確認 ActionSlot 請求 `6880/6882/6884/6886/6888/6890/6892/6897`（對應 `6881/6883/6885/6887/6889/6891/6893/6898`）是舞蹈／示威等動作商品流，不是 `6116.extra_slots` 擴充購買；目前 `6880/6886/6888/6890/6897` 僅回安全空狀態，商品選取／購買／裝卸 `6882/6884/6892` 仍未實作，因缺價格／商品目錄與逐角持有裝備資料而不假造成功交易。另找到原版 Lobby 聊天測試命令 `$buyskillslot`（`CheatSetting.txt` 可開啟時送 `40001 op=9`），但 `40000` client reader 僅顯示 status，本專案 server 不處理 op=9／不改 `extra_slots`，故不構成公開付費交易證據；真正公開付費擴槽鏈仍待定位。`6895→6896` 是另一條 roster 玩家資料流。另有自動配隊／匹配／合作與特殊角色裝備分支。另有 M-16／M-18 其餘分支、M-10 好友／社團、M-12 其他模式與可選 RakNet `net_type=0` STUN、M-13 排行／信箱／任務。完整 **302** 個未處理常數 C2S PID 與 **34** 個記錄／降級 handler 對帳見 [`docs/08`](../docs/08-audit-gaps-and-hardcoding.md) §1.5。

## 檔案說明

| 檔案 | 目前行數 | 內容 |
|---|---:|---|
| `protocol.py` | 2,404 | 經 VA／`.c` 行號驗證的封包 builder／parser：`ENCODING="cp950"` 與 Big5 安全截斷、H-03 私服 starter 預設／合法建立欄位共用常數、H-25 預設名驗證、speaker template 與 CP950-safe base truncate／suffix iterator、帳號／角色命名校驗與 `char_name_error_code`、`OwnedItem`（含 item-lock bit）、`CharSummary`（EXP／`level_for_exp`、`MAX_CHAR_LEVEL=45`、可配置 `DEFAULT_NEW_CHAR_BP/SP`）、`ChannelInfo`（頻道數上限 10）、`RoomSummary`（H-27 五個 thumbnail widget；signed-i16 map ID 限 `0..0x7FFF`）；新版大廳 `3001/3002`、`3007/3008`、`3450`、房間 `5060/5061`、observer `8750/8751` builders/parsers；創角／刪角、商城技能、`parse_7072`（80B）、`build_32100..32114`／`parse_32101..32115` 與 P2P codec；Stage 4 `DEFAULT_P2P_BW_KBPS=128`／`MAX_P2P_BW_KBPS=4096` 共用常數 |
| `catalog.py` | 448 | 掃描全 811 個 `.pak`：`itemshop.txt` ∩ `i<code>.bml`（XOR 0xFF）∩ 目標 `char_type` `<mesh>/<texture>` 0-missing → `ShopItem`（**2,133** 件；男 1,946／女 2,100）、`SkillDef`（**232** 筆：訓練 96／技能 56／freestyle 80）、`curse.txt`（**584** 詞）；`filter_items_for_char`、`channel_matches_kind` 與分頁／封包上限常數 |
| `fs_server.py` | 5,430 | `FreeStyleServer`／`ClientConnection`／`AccountSession`／`GameRoom`／`RoomMember`：`ServerConfig`（**60 欄全接 CLI**）、H-03 私服 auto-starter template 與 `--default-char-*` 驗證、H-16 `--max-characters` (1..3) 與有界 room-ID wrap、H-14 六個 `--p2p-enet-*` knobs、H-25 default-name validation、speaker template 與 CP950-safe uniqueness base normalization、H-27 `--map-id` signed-i16 range guard＋validated `--room-maps` 私服循環、`--channels-json` 驗證、PBKDF2 KDF policy bounds (`1000..1000000`)、握手與滾動 XOR、`STAGE_ALLOW`／`PRE_AUTH_PIDS`、per-IP FIFO redirect、頻道隔離、共用房間排序／分頁／游標、`_SHOP_STAGES`、**113 個 `on_<pid>`**（112 靜態＋動態 `on_32118`）、Game-only `7064/7065` strict-length no-reply status logging、D-12 `6213→6214` lock/refresh 與 `6065` Room stage、M-19 ActionSlot 五個只讀空狀態查詢、`_enter_game_now`、比賽結算與非阻塞 SQLite 存檔 |
| `storage.py` | 1,158 | SQLite WAL **schema v2**（v1 原地遷移＋`COLLATE NOCASE`、道具 uid floor `INITIAL_ITEM_UID=100_000`、帳號 UID floor `INITIAL_ACCOUNT_UID=1001`、交易式 reserve、PBKDF2-HMAC-SHA256 with strict 16B salt/32B hash and bounded iterations, H-25 CP950-safe character-name base truncation＋shared suffix iterator、`load_acl`、`touch_auth=False` 保護 ACL 與 `ticket`、統一 DB timeout、POSIX DB/WAL/SHM `0600` owner-only permissions）與管理 CLI，含 aggregate-only read-only `audit-passwords` preflight |
| `start_handshake.py` | 635 | `GameStartHandshake`：`32100..32115` 分階段收齊與 `seq` 校驗、`32103` 位址正規化（F-40）、最終 Host 評選（全員可達＞Open NAT＞可達數＞RTT＞上傳速率＞房長＞入房序）、共用 `UNKNOWN_RTT_MS=999` fallback（訊號格／評分一致，H-19）、雙向打洞失敗 relay 重打洞、實測打通位址優先、原子中止與錯誤碼分流（F-41） |
| `p2p_enet.py` | 404 | ENet 1.1 變體 UDP STUN／RTT（`ENetStunProtocol`）：40B/36B `CONNECT`/`VERIFY_CONNECT`、ch0 reliable 去重＋ACK、預設 0.25s×12 重傳、28B `0xD1 '0'` echo；每 IP 16 half-open、全表 512（滿表優先逐出 half-open）、half-open 5s／established 20s 分層回收；H-14 將 RTO／retry／TTL／peer caps 暴露為有界設定，預設不變（F-39） |
| `p2p_relay.py` | 234 | `P2PRelayManager`／`RelayPair`：每配對雙 ephemeral UDP socket 雙向透傳；非空白 IP 名單 fail-closed、`max_packet=8192`、pair 重用清零對端位址（F-39）、idle 回收與配對上限 |
| `test_smoke.py` | 5,126 | `unittest.IsolatedAsyncioTestCase` loopback 端到端測試（**35 個案例**：真實 TCP/UDP socket＋SQLite temp DB，由 `TCPPacketCoder` 客戶端視角驗證完整封包序；H-03 starter template defaults/bounds/CLI and sync/async/persisted-empty auto-create/no-auto regressions、M-16 create-height normalization; H-04 signed-i32 room-ID wrap、H-14 live ENet tuning/per-IP cap、H-16 configurable character cap、H-25 CP950 name/suffix、H-27 signed-i16 map-visibility and 6040 private-policy-cycle、F-28 外部 SQLite 寫鎖／ACL async regression、D-12 `6213/6214` MyItemShop／Room lock-refresh／拒售／持久化、Table B log-only no-reply/privacy and Game/P2P `7064/7065` status-length regression、H-23 PBKDF2 bound/format/CLI rejection、read-only legacy DB audit/WAL/privacy regression、商品 BML 全量 CP950/XML corpus 對帳與 PAK shop-schema 限制回歸） |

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
> **防火牆／公網部署**：除 **TCP `--port`（預設 10001）**（及雙 Port 模式的 `--game-port`）外，須放行 **UDP `--p2p-port`（預設 TCP port + 1 = 10002）**；對稱 NAT relay 另需允許伺服器高位 UDP 出站／入站。STUN 公告 IP 不同於 TCP 時用 `--p2p-advertise-ip` 單獨指定。同一公網 IP 有多個不同帳號 pending redirect 時，非 loopback 的 0B `6385` 會 fail-closed 回 `1024(-1)` 且不消耗 redirect（F-25／D-18②）；`6385` 本身沒有身份，單一 pending 時仍無法驗證連線歸屬，外網多人同 NAT 建議使用 `--game-port` 雙 Port。

### 啟動客戶端與操作流程

`FreeStyleU_DEVM.exe` 不自行讀 `Option.ini`（由 `FSLauncher.exe` 轉成命令列，見 [`docs/06`](../docs/06-launch-channel-lobby.md) §1）。最直接的私服啟動方式：

```bat
FreeStyleU_DEVM.exe 127.0.0.1:10001
```

（遠端連線改為 `<伺服器IP>:<port>`，並與 `--advertise-ip` 一致。）伺服器無法讀取或驗證每位玩家本地的 `clientoption.opt` 旗標，也不能強制其設定；支援基線是所有客戶端使用未自訂的全 0 預設，勿混用自訂設定（H-26）。只有在**所有客戶端**都將 `m_Readybutton=1` 時才開 `--require-ready`；`m_Hsserverinterlock=1` 的 Slot C `1031` 重認證格式已支援，但 HackShield 主動金鑰／心跳驗證仍未實作；`m_Privateroomview`／`m_Replay` 分支尚未端到端驗證。客戶端 `dword_11B68EC` 只影響本地 GM 指令 UI，不授權伺服器操作；伺服器授權僅由 `--gm-account`／DB ACL 決定。

1. **登入**：`register` 模式（預設）首次登入以輸入的密碼建立／綁定帳號（落盤 SQLite），之後密碼錯誤回 `1004(-3)`；停權回 `1004(-50)`（132B 自訂原因）。預設為新帳號建立一名初始角色（`--char-name`，初始 BP=5000、SP=0、資產齊全四件裝）；加 `--no-auto-create-char` 則以 0 角色開始。
2. **創角／選角／刪角**：選角畫面按「創造角色」走 Win8→Win9（體型、位置、身高、預覽、檢名、建立）；左右箭頭輪播送 `6393` 僅更新聚焦角色。刪角鈕在 `8498` 開放後送 `8038`，成功回 `8039{0,0,slot0}`＋重推 `8498`。
3. **進頻道與大廳**：點「多人連線」→ 頻道列表 → 雙擊開放且等級相符的頻道 → 斷線重連（Slot B `6385→1024`）進大廳；各頻道玩家、房間與人數完全隔離。
4. **商城／背包／技能**：大廳進 ItemShop／MyItemShop（`6061`）或 SkillShop／MySkillShop（`6101`）；購買先 `6079→6080` 開彈窗再 `6069→6070`＋`6077` 扣款入包；MyItem 同部位換裝由伺服器在單一 `6070` 鏈先脫舊再穿新；技能購買 `6107→6108`、裝卸 `6117/6119→6118`＋`6116`。返回大廳送 `6063→6064`（技能店內再送 `6101` 亦回大廳）。
5. **開房／進房與設定**：大廳開房（`8005{1}` 4B）或雙擊房間（密碼房由客戶端本地比對 `8002 @45`）；進房後房長可換圖（`6040`）、切 1v1/2v2/3v3（`6032`）、改房名（`6173`）／隊名（`6175`）／密碼（`6053` 或 `/changeentrancepw`）。
6. **開局與結算**：非房長可換隊（`6020`）；預設 `m_Readybutton=0` 不顯示 Ready 鈕，兩隊人數平衡時房長按「開始遊戲」→ `32100..32115` 交握 → `6025{0}` 進 `GamePlayGround`（要嚴禁單人 raw-packet 開局加 `--no-solo-start`）。打完由 Host `7051` 與全員 `6200`/`7012`（或 `--p2p-result-timeout`）觸發 `8107{0}` 回房並結算 EXP/BP、勝敗與個人統計。

## 已實作的封包對照

### 握手、登入、創刪角與轉址（Stage 1–2、M-16、M-18）

| C->S | S->C | 說明（對應客戶端 VA） |
|---:|---:|---|
| `10` / `12` | `11` | 明文握手與金鑰派生（`C71CC0`–`C73060`）；`10`/`12` 嚴格要求 `len==0`，整段共用 `--handshake-timeout`（H-28／F-22） |
| `1003` (246B) | `1004` (`77+8*cnt` B) | Login 層帳密登入（`sub_7117B0` L386118 / `sub_72AF20`）：`@70 char_name[15]`、`@85 pw[33]`、`@151 ticket37`、`@188` 16B 版本（預設 `A187FC0631150D53`，錯回 `-11`）；`1004 @4` 隨機 `session_token[21]`，`@39+8*cnt` 附**每次登入輪替**的 `ticket37[37]`，回前 ≤10 個頻道負載；錯密碼 `-3`、重複登入（`--reject-duplicate`）`-2`、停權 `-50`（132B）；Slot B 亦接受帶 token 的 `1003` |
| `1023` (230B) | `1004` (Login 77+B 或 Slot A 重連 20B) | 回 Slot A 重認證：先 `refresh_acl` 查停權，驗 `@209 session_token[21]` 與 `@151 ticket37`（偽造回 `-1`；帳號名 fallback 限 loopback／`--allow-insecure-reauth`）；`@70 char_name` 同步 `selected_char`；回 20B 相容格式，stage=`channel_select` |
| `1031` (172B) | Slot C re-auth on a fresh connection → `1024`; bound-session `1031` is ignored | **M-04 RE 勘誤**：目前核可達 sender 均為 `m_Hsserverinterlock!=0` 的 Slot C 換服重認證：Channel `6082` → `sub_620760→sub_6208C0→sub_620B10`；VSLobby `6082` → `sub_A60CD0→sub_A72F90→sub_A71F70`；base path `sub_5FC230→sub_5FC500`。驗 `@4 acct[41]`、`@118 ticket[37]`、`@155 ver[17]`（比較 16B 版本）；新連線成功回 `1024{0}`。已綁定連線送出的 `1031` 不會建角或回覆，舊的 server-only alternate create path 已移除；真實創角只走下方 M-16 `8716..6201→8037`。`sub_A8DCE0` 的執行可達性仍未證：`show.py` 無 direct caller；依 `pe.SECTIONS` section-aware 掃描全部 raw-backed sections，沒有其 VA/RVA 指標，`.text` 也沒有 E8/E9 rel32 CALL/JMP 指向它；`vtable.py` 抽取的 569 張 RTTI vtable 無此 entry。這只排除上述靜態引用型態，不排除計算／runtime dispatch。 |
| —（不是 M-16 請求） | `1032` (4B `{i32 res}`) | Layer-scoped S2C receiver：Channel `00617160` case `0x408` → `006209D0`（0 開 Win4，非 0 錯誤處理）；VSLobby `00A60CD0→00A71E80`（非 0 返回，0 才進 `9220`／C->S `9100`／UI command 路徑）。兩層行為不同；server 不主動發送 `1032`。真實創角回覆為 `8037{2,rc}`。 |
| `15001` (197B) | `1004` | 網頁啟動票證登入（`sub_728EC0` L395637）；`register/strict` 非本機 insecure 情境回 `1004(-3)` |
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
| `4003` (16B) | 受邀者 `5002 type=3` ＋ 邀請者系統回覆 | `/invite <角色名>`：同頻道大廳玩家以悄悄話收到房號（原生彈窗 `3505/3506` 屬 M-10） |
| `6022` (4B) / `6026` (8B) | `32100..32114` 交握 → `6025{0}`；拒絕／中止見右 | 房長開局（`sub_812240(1)`）：非房長／未平衡（`--no-solo-start`）／未 Ready（`--require-ready`）對房長回 `5002 type=9`＋**`6025{-8}`** 無彈窗解鎖 `Room+1853`（F-33／F-41）；交握失敗回 `5002`＋`6025{-1}`（STUN/ENET）或 `{-2}`（無回應／逾時）；交握中房長 `6046` 取消或房員離房回 `5002`＋`6025{-8}` |
| `32101`/`32103`/`32107`/`32109`/`32113`/`32115` | `32100`(12B)/`32102`(22B)/`32110`(213B)/`32106`(`8+51k`)/`32108`(8B)/`32112`(44B)/`32114`(22B) | Stage 4 控制交握（`FSGameStartProcessMgr` `0x11B1930`；`net_type=2` ENet）；`32103` `pub_ip` 釘回 TCP `peer_ip`、`loc_ip` 僅留私網／CGNAT／同 IP（F-40）；雙向打洞皆 0 自動配 relay 重送 `32106`；Host `32113`＋全 Client `32115` 收齊才 `_enter_game_now` 播 `6025{0}`（完整佈局見 [`docs/03`](../docs/03-p2p-transport.md) §1） |
| `6024` / `32117` / `6197` | —（僅記錄） | Game 進場查詢、初始化遙測、60s keepalive；**不可重送 `6025`** |
| `4015` (0B) | `4016{1}` (4B) | 球局內 MVP／介面投票解鎖（`sub_A2E430`：清 `render+2357`，不送 67B MVP 資料） |
| `7051` (4B) / `4131` (0B) / `6085` / `6028` / `6029` | `7052` (0B placeholder) / `4132{0}` / —（記錄） | Host 正規時間結束（state 2→13）；靜態下游送 getter index13 selector1/2，但 getter runtime vptr 未證；factory case13 是 Result，只有 receiver 確為 Result 時 `sub_7FF510` 才適用，且零名單分支最短讀60/126B、不檢查 `a4`；官方 7052 layout 未還原。另含 Host state-4 no-op 查詢、開球 seed 與模式事件 |
| `6200` (0B) / `7012` (4B `{1}`) | （收齊或保底）→ 見下方 `8107` 結算鏈 | Result「回房間」／Host state 14 完成表決；Host 完成後啟動 `--p2p-result-timeout` 保底 |
| **`7072`** (**80B** `<14i f 5i>`) | （結算入帳後）`6077` ＋ `6017 op=1`／`6011` | **M-17／D-17**：`--request-stat-report` 時由 `7071` 觸發（`sub_A2A940` L744542–744583）；嚴格驗長度、拒 NaN/inf 與越界值，每局每人收一次；`_settle_match_now` 依 `settled_seq` 冪等夾取後入帳 EXP／等級（≤45）／BP／W-L／season／points／`play_time_sec`／14＋22 項統計，非空入帳才 `save_async`＋推送 |
| （伺服器主動） | ［可選 `7071` 0B］→ **`8107{0}`** (4B) | `end_room_game`：取消交握與計時器、釋放 relay、重排槽位、清 `ready`、大廳 `8002(2)`；非 `abort` 且 `stat_collect_timeout>0` 時於寬限窗後結算。客戶端 `sub_A2C910` 回 Room 設 `room+1228=1` 並自送 `8023`/`8710→8711`/`6018` 重同步；P2P Host 中離、剩 ≤1 人或空隊自動終局（Host 中離 `abort=True` 不發獎，F-18） |
| `8007` (4B) / `4001` (8B) / `8063` (0B) | **一律 `4002{0}`**（＋房內 `6017 op=3`／房長交接 `op=2`、大廳 `8002`＋完整 `6017 op=1`） | **R12 F-36／F-37**：Room、Result（`7012` 後 `4001`/`8007`）、Game `button_exit`（`4001{1,0}`）、觀戰 `8063` 全部統一回 `4002{0}`（Game `sub_A28430` L744070 → `982FE0` → `936830`）；**停用 `8008`（Game 無 handler）與 `8064`（一般玩家 `0x596B4D` NULL 必崩）**；回大廳對 peers 送完整 `op=1` 而非無效的 47B `op=2`；同送 `4001`＋`8007` 由 `_leave_current_room` 冪等吸收 |
| `8213` / `8263` (13B) / `8802` | `8214{0}` / `8264` (0B) / `8803` (0B) | 教學／AI 關卡收尾 no-op ack（未記教學進度或發獎，M-13） |

### 單 Port 與雙 Port 模式

- **單 Port（預設）**：`6009`／`9185` 直接指回 `--advertise-ip:--port`。每次換服客戶端關閉舊 socket 並重新 `10/11/12`；每個來源 IP 維護 **FIFO `PendingRedirect` 佇列**（`--redirect-ttl` 預設 60s），每次 `_do_login` 輪替 `ticket37`＋`session_token` 並作廢該帳號舊 redirect（F-17）。`1003`（攜帶憑證時）／`1023` 依 `session_token → ticket37 → account`（帳號名 fallback 僅 loopback 或 `--allow-insecure-reauth`）領取對應 entry。
  - 殘餘限制：`6385` 為 **0B** 無憑證；非 loopback 同 IP 有多個不同帳號未決 redirect 時會在消費前 fail-closed 回 `1024(-1)`（F-25／D-18②）。若只剩一個帳號 pending，伺服器仍無法由封包驗證連線歸屬；外網同 NAT 多人建議雙 Port。
- **雙 Port**：加 `--game-port 10003`（注意勿與 UDP `--p2p-port` 衝突）時，Login/Channel 聽 `--port`，大廳（Slot B/C）轉址至 `--advertise-ip:--game-port` 另開 listener。

### CLI 參數總表（`ServerConfig` 60/60 欄＋`--no-db`／`-v`）

以下預設值直接對應 `build_arg_parser()`；`main()` 對超時與上限另做下限／上限夾取。

| 分類 | 參數（預設） | 說明 |
|---|---|---|
| 監聽與轉址 | `--host` (`0.0.0.0`)、`--port` (`10001`)、`--advertise-ip` (`127.0.0.1`)、`--game-port` (`None`) | TCP bind、Login/Channel port、寫入 `6009/9185` 的 IP、選配獨立大廳 port |
| 版本與登入政策 | `--client-version` (`A187FC0631150D53`)、`--no-strict-version`、`--reject-duplicate`、`--allow-insecure-reauth`、`--redirect-ttl` (`60.0`) | 16B ASCII 或 `0x`+32hex；關閉版本 `-11` 檢查；重複登入回 `-2` 而非踢舊線；開放非 loopback 無 token fallback；redirect 有效秒數 |
| 角色與創角 | `--char-name` (`TestPlayer`)、`--no-auto-create-char`、`--default-char-type` (`1`, choices `1..5`)、`--default-char-position` (`0`, choices `0..2`)、`--default-char-height` (`180 cm`, choices `160..200`)、`--max-characters` (`3`, choices `1..3`)、`--no-lobby-avatar`、`--initial-bp` (`5000`)、`--initial-sp` (`0`) | 名稱須 4..14 CP950 bytes；auto-create 開啟時，新帳號及載入的既有空角色帳號用這組**私服相容模板**，不是已證的官服預設；三個 `--default-char-*` 只控制自動建角。`--no-auto-create-char` 使兩種空帳號路徑都留 0 角色並走 M-16；明確 Win8/Win9 建角使用 client 提交屬性。`--max-characters` 同時限制 `6135.can_create` 與實際建角，不超過客戶端 3 槽；設定新角起始 BP/SP；不生成大廳 3D 頭像（房間名單不受影響） |
| 頻道（H-02/H-20） | `--channels-json` (`""` 使用預設) | 載入 JSON list 或 `{"channels":[...]}`；啟動驗證 1..10 筆、ID 唯一且為正數、CP950 名稱 ≤40B、`max_load>=1`、`1<=min_level<=max_level<=45`；`1004` 與 `6007` 共用同一份頻道表 |
| 房間與開局門檻 | `--room-size` (`6`，可選 `2/4/6`)、`--map-id` (`1`)、`--room-maps` (`1,2,3,4,5,6,7,8,10,11,12,13,14,15,16,17`)、`--no-solo-start`、`--require-ready`、`--game-duration` (`0.0`) | 開房預設人數／地圖；`--room-maps` 設定私服 `6040` 循環，逗號分隔、不可空／重複，map ID 須為可見 signed-i16 `0..0x7FFF`；若目前 map 不在自訂循環，向右選首項、向左選末項；預設清單僅相容政策，**不代表官服地圖池**；要求兩隊非空且平衡；額外要求非房長 `15301`（**僅限所有客戶端 `clientoption.opt` 均設 `m_Readybutton=1`**）；>0 秒自動 `8107` 回房（以 `game_seq` 防舊計時器誤殺） |
| GM | `--gm-account ACCOUNT`（可重複，預設空） | 允許 `40001` 與 GM 斜線指令；亦可用 `server.storage gm`／`/setgm` 寫 DB |
| 連線資源與聊天 | `--handshake-timeout` (`10.0`)、`--idle-timeout` (`180.0`)、`--max-c2s-payload` (`16384`)、`--chat-min-interval` (`0.35`) | 明交握整段 deadline（下限 0.1s）；幀頭閒置秒數；加密 C2S 讀 body 前上限（下限 1024，超過即斷線；body 另有 `min(idle,10s)` 上限）；每連線發言最小間隔（`0` 關閉，GM 指令不受限） |
| P2P 後端與 STUN | `--no-p2p-handshake`、`--p2p-net-type` (`2`)、`--p2p-port` (`--port+1`，`-1` 關閉)、`--p2p-advertise-ip` (沿用 `--advertise-ip`)、`--p2p-bw-kbps` (`128`, max `4096`) | 跳過交握僅供 TCP 測試；僅支援 `2`=ENet（H-18）；UDP STUN port；`32102` 公告 IP；`32108` 上傳探測 kbps（server policy，非 client wire limit；H-21） |
| ENet STUN 維護（H-14） | `--p2p-enet-retransmit-interval` (`0.25s`, clamp `0.05..10`)、`--p2p-enet-retransmit-max` (`12`, `0..100`)、`--p2p-enet-peer-idle-timeout` (`20s`)、`--p2p-enet-half-open-idle-timeout` (`5s`)、`--p2p-enet-max-peers` (`512`, `1..65,536`)、`--p2p-enet-max-half-open-per-ip` (`16`, bounded by total) | 調整 STUN reliable-command 重傳、分層閒置回收與洪泛／資源上限；預設保持已測 baseline。MTU/window clamp 與 100ms 維護 tick 屬協定／內部實作值，不對外承諾完整 ENet transport |
| P2P 各階段超時（H-13） | `--p2p-init-timeout` (`8.0`)、`--p2p-stun-timeout` (`12.0`)、`--p2p-punch-timeout` (`10.0`)、`--p2p-speed-timeout` (`5.0`)、`--p2p-host-timeout` (`10.0`)、`--p2p-client-timeout` (`16.0`)、`--p2p-result-timeout` (`45.0`) | 分別等待 `32101`／`32103`／每輪 `32107`／`32109`／Host `32113`／Client `32115`（皆下限 0.1s）；`p2p-result-timeout` 為 Host 完成後等待全員按回房的保底（`0` 關閉） |
| UDP Relay | `--no-p2p-relay`、`--p2p-relay-max-pairs` (`256`)、`--p2p-relay-idle-timeout` (`180.0`，下限 `10`) | 雙向打洞失敗時的透明中繼開關、全服配對上限（每對 2 socket，下限 1）、無流量回收秒數 |
| SQLite 與密碼 | `--db-path` (`server/data/fs_server.db`)、`--no-db`、`--auth-mode` (`register`／`open`／`strict`)、`--pbkdf2-iters` (`120000`，夾至 `1000..1000000`)、`--save-interval` (`5.0`) | DB 路徑（`:memory:` 可用）；純記憶體；首次綁密碼／不驗密碼（僅開發）／拒絕未預建帳號；KDF 迭代（`to_thread`；超過上限拒絕、低於下限夾取）；定期 `flush_dirty_async` 間隔（`0` 只靠即時存檔與關機 flush） |
| 比賽結算與 D-17 夾取（R13） | `--stat-collect-timeout` (`2.0`，夾 `0..3.0`)、`--request-stat-report`、`--max-match-play-sec` (`900.0`，下限 `60`)、`--max-match-team-score` (`200`，下限 `10`)、`--max-stat-per-min` (`8.0`，下限 `1.0`) | `8107` 前後收 `7072` 寬限秒數（`0` 不結算）；先在 `8107` 前推 `7071` 請客戶端回報；單場可計上場秒數上限（另受實際牆鐘×1.5+15s 限制）；單隊可計得分上限；每分鐘單項數據上限（得分為 3×cap，Host 自貢獻另受 2×cap 削頂） |
| 日誌 | `-v` / `--verbose` | DEBUG 級封包與 `UNHANDLED` hex 記錄 |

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
```

遊戲內：`/passwd <新密碼>`（任何玩家改自己的密碼；即使在密語頁輸入也在廣播前攔截）；GM 另可用 `/setgm <帳號> <0|1>`、`/ban <帳號> [原因]`（線上目標立即斷線）、`/unban <帳號>`、`/announce <訊息>`、`/kick <角色名>`、`/kickall`、`/rt [角色名]`。帳號名與角色名於 schema v2 採 **`COLLATE NOCASE`**，查名與內部索引以 `casefold()` 比對，顯示名稱保留原大小寫。

> **名稱與編碼**：`char[15]` 含 NUL 上限 **14 CP950 bytes**（Big5 中文最多 7 字）；`CharSummary.__post_init__` 與 `truncate_cp950_bytes` 不截半個雙位元組字，確保 `6100`／`6009`／`6017`／`5002` 名稱位元組一致。自動建角撞名以 CP950 byte 安全後綴處理，兜底 `Plr{uid}` 恆 ≥4B；真實創角走 `char_name_error_code`（4..14B、`curse.txt`＋`guest*`/`System`/`Unknown` 保留字、禁 `?`／控制字元／`/\:*?"<>`｜等）。

## 執行自動化測試

```bash
# 加解密單元自測（含 tamper / replay / 邊界長度）
python3 tools/re/tcp_codec.py

# 伺服器 TCP/UDP loopback 端到端測試（目前 35 個案例，不需啟動外部服務；以 `-W error::ResourceWarning` 執行）
python3 -W error::ResourceWarning -m unittest server.test_smoke -v
```

涵蓋 **35 個案例**（多數 TCP／SQLite 案例以 `p2p_handshake=False` 加快；`test_stage4_p2p_start_handshake` 與 `test_stage4_symmetric_nat_udp_relay` 使用真實 UDP ENet STUN／relay 與完整 `32100..32115`）：

1. `test_full_login_char_channel_lobby_flow`：握手 → 心跳 → `1003/1004`（101B、隨機 `session_token`）→ `6134/6135`＋`8498` → `6099⇄6100`（回聲 `req_slot`、`char_type∈1..5`）→ `8740` → `6008/6007` → `15401/15402` → `6010/6009` → 換服 `6385/1024` → `8001/8002`（begin `@12==1`）→ `6017` → 25 次心跳滾動金鑰同步 → `6016/6017`。
2. `test_channel_9184_slot_c_and_back_to_slot_a`：`9184/9185` Slot C → 大廳 → 回 Slot A 以真實 token/ticket `1023` → 20B 相容 `1004`。
3. `test_version_and_char_errors`：版本錯 `-11`；未知頻道 `-2`、關閉 `-30`、等級不符 `-23`；M-16 `8036 sub=2` 重名 `8037{2,-1}`；`6099{-1}`/`{0}` 回聲與不覆寫 `selected_char`。
4. `test_multi_client_lobby_presence_chat_and_gm`：雙客戶端互見 `6017 op=1`、繁中聊天、密語、未授權 GM `{op,0,0}`、授權後 `40001/40000` 與 Lobby `6017 op=1` 等級刷新、離線 `op=3`。
5. `test_room_lifecycle_two_clients`：開房（`8024` 105B、`@86 max_players`）→ 進房 → `type=9/4` 聊天隔離 → 換隊 → Ready（無 `15302`）→ 非房長 `6022` 拒絕、`6046` 不誤開局、`--require-ready` 拒絕（房長收 `6025{-8}` 解鎖）→ 開局 `6025{0}` → 房長移交與空房刪除。
6. `test_room_solo_start_and_join_errors`：不存在／房滿 `-1`、比賽中 `-1`＋說明、`--no-solo-start` 拒絕解鎖；`8007`＋`4001` 雙發冪等 → `4002{0}`、房長移交、空房 `8002 op=3/4`、回大廳 `op=1` 重掛。
7. `test_lobby_oninit_sync_and_cursor_paging`：`6012→6011(@0==1)`、`6167→6168{-1}`；12 間房（含 `room_no=10..12`）`list_mode=1@12` 游標上下頁；`8082→8083` 4B／12B 詳情 query compatibility、`8080→8081` 不重排清單、`8029`。
8. `test_redirect_token_isolation_and_char_sync`：同 IP Alice/Bob FIFO 隔離；模擬非 loopback 時兩個帳號 pending 的 0B `6385→1024(-1)` 且 queue 不消耗（D-18②）；偽造 token `1023→1004(-1)` 不消耗佇列、Slot B `1003`、Slot A `1023 @70` 選角同步、Carol Slot C `1031→1024{0}`、TTL 過期後有效 token 續接。
9. `test_game_end_return_to_room_and_lobby`：Game 查詢封包不多回包、`4015→4016{1}`、Game `/announce` 分層（Game `9`／大廳 `0`）、`8107{0}` 回房重同步再開局、比賽中 `4001{1,0}`→**`4002{0}`**（非 `8064`）＋大廳完整 `op=1`＋殘局自動 `8107`、`--game-duration`。
10. `test_channel_isolation_room_settings_and_kick`：ch1/ch2 完全隔離；非房長拒改；`6040`、`6173`、`6032` 1v1（`8024 @86==2`）；房滿 `-1`；跨／同頻道 `/invite`；Room `/find` 用 `5002 type=9`、Lobby `/find` 193B／1B `6039`；`/kick` `4006` → 被踢者 `8007` → 恰一次 `4002{0}`＋大廳 `op=1`。
11. `test_split_port_mode`：`--game-port` 獨立大廳埠轉址與進場。
12. `test_char_sync_6011_and_starter_assets`：`build_6011` 逐欄位與 `@43/@59/@73=0`；catalog 三重過濾（保留 `sub_8F6090` **30** 個特效豁免）、全 811 `.pak` 驗 `c0.bml` 與男女初始四件裝 0-missing；GM 改 BP/SP 後 `6012→6011` 即時反映。
13. `test_stage4_p2p_start_handshake`：3 人 2v1 builders/parsers 邊界 → 真實 UDP ENet `CONNECT/VERIFY_CONNECT`＋5 次 STUN echo（`0x0A` 不回應）→ `0x0A '1'/'2'` 打洞與 `'a'` 測速 → 可達性優先重選 Host（第二次 `32110`）→ Host `32112 @4=0`＋5B 預打洞 → Client `32114` 同 socket 真實 ENet 連 Host bot → `6025{0}`；交握中離房原子取消、錯誤／逾時 `6025{-1/-2}` 解鎖。
14. `test_game_tcp_result_return_and_tutorial_acks`：`6085`、`7051→7052`、`4131→4132{0}`、`6028/6029`、`8213→8214`、`8263→8264`、`8802→8803`；僅 Host 完成由 `--p2p-result-timeout` 收 `8107`、全員 `6200/7012` 立即回房；`8063`→**`4002{0}`**＋殘局 `8107`。
15. `test_stage4_symmetric_nat_udp_relay`：雙向 `recv_cnt=0` → 自動配 `RelayPair` 重送 `32106` → 真實 UDP 經 relay 打洞、Host 預打洞、Client ENet 握手 → `6025{0}` → 經 relay 送真實 `0xD1` Composer `1101` 並於 Host 端解碼 → `6200` 回房後 relay socket 完全釋放。
16. `test_m14_sqlite_persistence_auth_and_ban`：空密碼 `-3`、兩次完整重啟保留等級／獎盃／冠軍／逐角色 BP/SP／雙角色與遞增 `uid`/`char_id`；運行中外部 `set_gm` WAL 寫入不被關機 flush 覆寫；錯密碼 `-3`、密語 `/passwd` 攔截且舊密碼失效、外部 `set_ban` 132B `1004(-50)`、`strict` 拒陌生帳號。
17. `test_f28_new_account_sqlite_work_stays_off_event_loop`: 外部 SQLite `BEGIN IMMEDIATE` 寫鎖期間，以 event-loop timer 釋放並完成新帳號／starter ID reserve 與存檔；延遲 ACL 讀取不可阻塞 loop，且 concurrent in-memory GM 更新不能被舊 ACL 結果覆寫。
18. `test_storage_kdf_and_custom_client_version`：120k PBKDF2 繁中密碼、NUL／空密碼／>32B、salt/hash 長度、1k..1m iteration 與 CLI 上限邊界；自訂 `client_version` 套用 `1003` 與 Slot C `1031 @155`。
19. `test_p1a_wire_layout_and_name_validation`：`8002 begin @12`、`6033 @16/@20`、`/banana` 不誤吞、Big5 999B 安全截斷、`x*32` vs `x*33` 密碼一致拒絕、帳號／角色保留字與長度校驗。
20. `test_p1a_preauth_gates_handshake_and_limits`：封死 `6134/6099/6010/9184/6385` guest 後門；`3407` startup/account-binding 次序未證前仍維持 pre-auth gate；另驗 `ticket37` 輪替、明交握 `10/12` 長度、payload 上限、stage 閘門與 `15001` 政策。
21. `test_p1a_empty_char_external_ban_and_gm_kickall`：空角色 `current_char()` 安全（開房／GM／`6010`／`_enter_lobby`）、外部 CLI 停權於 `6385`／`1031`／`1003`／`1023` 即時攔截、GM `/kickall` `5507→5508`。
22. `test_p1a_host_leave_room_level_and_chat_rules`：2v2 P2P Host 中離立即 `8107` 全場回房、房內 GM `40001 op=1` 播完整 `6017 op=1`、Game 隊伍聊天保留 `type=4` 並同隊過濾、`/announce` 對 Game 廣播 `type=9`、大廳 `chat_type=12` 正規化、`6012` 限 Lobby、`--chat-min-interval` 限流、`/ban` 自己斷線。
23. `test_r12_result_golobby_race_and_avatar_sync`：Result `7012{1}` 先觸發回房再送 `4001`/`8007` 之競態仍回 `4002{0}`（不送 `8008`/`8064`）；進出房大廳 `op=3`／完整 `op=1`（含空房刪除封包序與 `8001` 僅列大廳玩家）。
24. `test_r12_handshake_unlock_and_lobby_gm_kick`：交握失敗／房長 `6046` 取消／房員中途離房分別回 `6025{-1/-2/-8}` 解鎖 `Room+1853`；大廳 GM `/kick`（非 GM 拒絕、Lobby 不誤送 `4006`）。
25. `test_r12_p2p_guards_cli_and_storage`：relay 空白名單 fail-closed＋pair 重用清零、ENet half-open 每 IP／總表逐出、`32103` `pub_ip` 釘回 `peer_ip` 與 `loc_ip` 私網過濾；H-04 room ID signed-i32 wrap、H-14 預設／自訂 ENet tuning 與 live endpoint cap、H-03 starter type/position/height default、bounds、CLI wiring、sync/async and persisted-empty auto-create/no-auto behavior；H-16 `--max-characters` CLI 接線；以 AST 動態比對 `ServerConfig` 全欄位與 `main()`（**60/60**）、`storage passwd --create` 命名校驗、禁用 `--password`／`--reason` argv；覆蓋 getpass／`--password-stdin`、共用預設停權理由與 `--reason-stdin` 自訂值落盤，以及 reason stdin 的 TTY／空值／NUL 拒絕、NUL 密碼拒絕和 POSIX DB/WAL/SHM `0600` 權限。
26. **`test_r13_create_and_delete_char_chain`（R13）**：`--no-auto-create-char` → `8716→8717`／`8051→8052`／`8043→8044`／`8036{0,1,2,5}`／`6201→8037{2,1}` 建角（含禁詞／長度／NOCASE 撞名／特殊角 Lv16 門檻與 `char_name_error_code` 單測）→ **`6393` 輪播聚焦後以 `8716→8717` barrier 斷言角色未被誤刪** → `8498`＋`8038→8039{0,0,slot0}` 刪角落盤 → **`8307{120}→8308{120,0}` 8B** → `6211→6212{-1}`。
27. **`test_r13_itemshop_and_myitemshop`（R13＋D-12）**：`6061` 店間直切（`_LOBBY_OR_SHOP`）、`6067→6068` 多包（110B、`@93==1`、`@77` owned）、`6065→6066` 39B＋尾 1B（d8 quote／d12 lock）、6213/6214 item-lock／Room refresh／拒售／重複 lock 和錯配 UID-code 測試、`6095→6096`、`6079→6080` 61B／8B、官方 **`6069{2,-1,321402,0,0}`**→**`6070` 16B**＋`6077`＋`6011`、男角初始上衣 `2313381` 與 `321402` 同槽換裝 **32B 先脫後穿 `item_code` 鏈**、出售與 uid≥`100_000` 重開保留、店內 `5002 type=3` 且不誤收大廳 `8002/type=0`、F-28 `ticket` 不覆寫；另回歸 XOR-0xFF＋CP950 BML XML decoding（非 ASCII asset path）。
28. **`test_r13_skillshop_and_myskillshop`（R13）**：`6101→6102`、`6105→6106`（16B hdr＋6×36B）、`6107→6108`（含前置未學 `-3`＋`req_id`）＋`6077`、`6113→6114`、`6115→6116`（18B＋8B×n、`5+extra_slots`）、`6117/6119→6118`＋補推 `6116`、槽位上限 `-2` 與重啟持久化。
29. **`test_r13_room_modes_passwords_and_match_settlement`（R13）**：`6032` 16B 保存 `game_type(16→0)/sub_mode` 並按 `6033→8024` 序廣播；`6053→6054` 17B＋`8002 @45`；`5505→5506{0|1}`；房長與 GM `40002 /rt`；GM `replace` 不丟 R13 欄位；`parse_7072` 拒 79B／NaN／越界，`_settle_match_now` D-17 夾取、Host 削頂、`settled_seq` 重入不雙發、`abort=True` 不發獎、無入帳不多推封包，入帳後推 `6077`＋`6017/6011` 並於重啟保留 EXP／等級／W-L／統計。
30. **`test_r14_new_tab_page_cursor_ack_and_d19`（R14）**：`3001` 四 filter index、全部頁碼／候房 cursor／前後切片、每個 `3002` frame 後 `3450{kind+1}` ack；kind=1 球隊列表不混一般房，房間增量只送普通 tab；`8029` 新 tab 安全刷新，保證新版 tab 不收 `8002 begin`（D-19）。
31. **`test_r14_new_tab_create_join_and_observer_toggle`（R14）**：新版 `3007→3008` 建房／加入及錯誤分支；房長 `8750→8751` observer toggle、`8024 @92` 狀態同步與不從 `6018/8023` 形成回圈。
32. **`test_r14_room_quickbag_and_shop_gm_refresh`（R14＋第十七輪 F-19＋D-12）**：Room `5060→5061` 穿／脫，`6213→6214` item-lock 後從 Room stage 發 `6065` 並確認 d12=1；另測出售與比賽中換裝拒絕、`6017 op=1` 外觀刷新；Room GM `40001 op=4/5` 依序收到 `40000` 後推 `6077{0,sp,bp}` 並驗逐角 BP/SP；`6040{0}` 無回包且地圖不變；商店 GM op=1/4/5 `5002 type=3`＋`6077`＋`6011` 即時刷新。
33. **`test_r14_channels_initial_currency_level_cap_and_uid_floor`（R14）**：`--channels-json` 筆數／ID／名稱／等級／容量驗證、`--initial-bp/--initial-sp` 真實建角與 DB 持久化、45 級 EXP／GM clamp、帳號 UID floor 單一化。
34. **`test_r15_m19_action_slot_readonly_fallbacks`（第十六輪 M-19）**：五個 0B 查詢的回覆長度／count 欄位正確；拒絕多餘 request bytes；只讀空狀態不購買、不裝卸，且 `6116.extra_slots` 不變。
35. **`test_storage_password_hash_audit_is_read_only`（H-23 存量預檢）**：唯讀盤點有效／超上限／錯長度 hash、未綁密碼及 iteration histogram；覆蓋仍有未 checkpoint WAL 的 DB、無帳號名／salt／digest 洩漏、既存檔案位元組不變，以及 missing path 不會被建立。
## 安全與封包大小防護

- **帳號資料檔案權限**：POSIX 上 `AccountStore` 會在 SQLite 寫入前限制主 DB 與既有 WAL/SHM 檔案為 owner-only `0600`；新建 sidecars 亦在 schema 初始化後核對。此政策保護持久化 password hashes／tickets，不替代備份、目錄 ACL 或 Windows ACL 管理。
- **管理 CLI 敏感文字輸入**：不再接受 `--password` 或自訂 `--reason` argv；密碼預設以隱藏 `getpass` 二次確認，自動化使用非 TTY `--password-stdin`。停權理由可省略以用共用預設訊息，或用非 TTY `--reason-stdin` 讀一行。pipe 來源仍不得把敏感字面值寫入 shell 命令／history。
- **S->C 8192B 上限**：客戶端 `sub_5E77E0`（L254610）以 8192B 堆疊緩衝收包，`ClientConnection.send()` 對所有加密 S->C payload 強制 `<= 8192` bytes（`6068` 每包 60×110B＋12B＝6,612B；協定上限 74 筆）。
- **聊天 999B Big5 安全截斷**：`sub_70C350`（L383778）`strcpy` 至 `Destination[1000]`，`build_5002` 以 `truncate_cp950_bytes(..., 999)` 截斷，不留懸置 lead byte（F-21）。
- **加密幀完整性**：每包 `tag`/`seq` 由 `TCPPacketCoder` 驗證，重送、竄改或金鑰失步即記錄並關閉。
- **認證與資源邊界（P1-A／R12）**：`PRE_AUTH_PIDS`＋`STAGE_ALLOW`、明交握 `10/12` `len==0`＋單一 deadline、`--max-c2s-payload` 讀 body 前把關、body 10s 上限、聊天限流、每入口 `refresh_acl_async` 查停權、非 loopback 同 IP 多個不同帳號 pending 的 `6385` fail-closed（單一 pending 身份仍無法由 0B 封包驗證）；UDP relay 非空白名單 fail-closed、`max_packet=8192`、pair 重用清零；ENet 每 IP 16 half-open／全表 512 分層 TTL；`32103` `pub_ip` 釘回 TCP `peer_ip` 防打洞反射（F-39／F-40）。
- **戰績自報信任邊界（D-17）**：Host 權威直連 P2P 不經伺服器模擬物理與比分；`parse_7072`＋`_settle_match_now` 以嚴格型別／範圍檢查、單局 `settled_seq` 冪等、牆鐘與每分鐘速率夾取、隊分上限、Host 自貢獻削頂與最低上場 20s／非平手條件降低單人改機刷分，但**無法根除全房串謀自報**（屬原版協定結構性限制，需於營運規則與 M-15 實機紀錄補強）。
- **密碼房明文限制（D-18①）**：原版由 `8002 @45` 對大廳廣播明文密碼、客戶端本地 `strcmp`；相容原版即無法對同大廳抓包者隱藏密碼。要真正保密須改客戶端改送自訂驗證封包。

> **完整缺失／有疑慮／硬編碼盤點**：以 [`docs/08`](../docs/08-audit-gaps-and-hardcoding.md) 為主索引。第三十九輪已將 F/M/D/H 表、Table A/B、RE inventories、handlers、回歸測試與 README／附錄交叉對帳；第四十輪核對 M-13 `6895/6896`：四個 `6895` sender 均為 0B，四個 `6896` bindings 中三個依本地 roster 逐筆讀取動態欄位且無長度檢查，另一個 VSLobby handler 是獨立 4B 雙 i16 reader，證據不足以合併格式或新增 server reply；第四十一輪修正 P2P tokenizer 的 IDA pseudo-function quote 誤解析並重生附錄 C，`1300` loop layout 對帳一致，`6501` 25B sender／22B reader discrepancy 與靜態孤立候選狀態仍未結案。可由程式碼與協定證據安全完成的主鏈均已有實作／loopback 回歸，其餘保留為有界降級或待證，未依 PID 鄰近關係猜造 server reply。最新分類：F 40 ✅／1 🔶；M 5 ✅／11 🔶／3 ⚠️；D 12 ✅／1 🔶／6 🔍；H 23 ✅／5 🔶／1 ⚠️／1 🔍；clientoption/BSS 15 列／17 位址。C2S 有 414 個數字 PID key、950 個 numeric＋4 個 `var:` 發送紀錄（共 954；825 靜態長度、813 與 inventory 一致）；共有 129 筆 symbolic/non-static C2S lengths，其中 PID `6330/6343/6345` 54 筆 conditional sends（18 個 sender templates）的 16/17B、15/16B、15/16B 分支長度已 source-verified；其餘 75 筆 non-conditional records 亦已全數 source-review（33 個數字 PID key＋2 個 variable-PID key；23 筆既有＋52 筆本輪，0 筆待覆核）。全部 129 筆 layouts 均保留 symbolic expression，非單一固定長度／server contract；PID `6382` u16 count local 的來源／上界以及 runtime/server semantics 仍未證；112/414 個數字 PID 有 handler、302 無 handler，另有動態 `on_32118`（合計 113 個 `on_*`）；Table A 主流程 56／周邊 246（第五十一輪將 6426/6428/6486/6501/7105 依 sender 所屬 ClubManage/UserList/CreateChar UI source 重分類；302 個未處理 handler 差集不變），Table B 保守列出 41 個記錄／no-op／政策／降級 handler／fallback branch。`ServerConfig` 60/60 欄接線。第四十四輪新增 54 筆 conditional C2S length source regressions／Appendix 對帳，未改 server runtime 或 wire behavior。驗證：server smoke 34/34、RE regression 34/34、合併 68/68、`py_compile`、`audit_coverage.py` 均通過；audit 另檢查 `docs/`、`server/`、`tools/re/` 的 51 個 authored `.py/.md/.json` 檔，無行尾空白。原始 client assets／source-exact RE data 不做 whitespace 正規化；此結果不宣稱全 workspace 每個檔案皆無尾端空白。第四十五輪新增 23 筆 symbolic C2S source-review regressions／Appendix／coverage 對帳，總數為 77/129 已覆核、52 未逐案重判，未改 server runtime 或 wire behavior；第四十六輪完成其餘 52 筆，使 129/129 symbolic records 均有 source-review coverage，PID 6892 caller／stack-offset regression 亦已納入。第四十八輪交叉文件稽核後驗證：smoke 34/34、RE regression 63/63、合併 97/97、`py_compile`、TCP codec self-test、coverage audit 與 authored whitespace scan 通過；docs/04 與 docs/06 的 `3407/3408` 說法已用 source-backed boundaries 和 mutation regression 鎖定。第四十九輪更正 PID `6382` sender branch 附錄／source regression（callback operation 13；非 0→6387、0→6382，count source/bound 未知），移除 `catalog.py` 重複 `ENCODING` 並共用 `protocol.ENCODING`；H-27 保留 `DEFAULT_ROOM_MAPS` 為私服政策，full-cycle test 不代表官服地圖池。第四十九輪驗證：smoke 34/34、RE regression 64/64、合併 98/98、`py_compile`、TCP codec self-test、coverage／authored whitespace audit 通過；完整生成鏈 10/10 SHA-256 重跑穩定。第五十輪再收斂 `catalog.py` 的 repository-root／RE path bootstrap，加入 AST mutation regression；第五十一輪逐項核對 M-16 九個原列 PID 的 sender／payload／candidate reader，僅保留四個創角 PID，加入分類與 mutation audit；server smoke 34/34、RE regression 65/65、合併 99/99。最新生成 hash 與 audit 結果見 docs/08、docs/09。第五十二輪全量重核後將 docs/09 §3 過時的 61/241 修正為 56/246，新增 current-count／Table A reference mutation guard；完整生成鏈 10/10 SHA-256 穩定，server smoke 34/34、RE 65/65、合併 99/99、py_compile、codec、coverage、51-file whitespace audit、77-target Markdown link/anchor scan 與 `git diff --check` 通過。未改 wire behavior；真實 Windows/Wine、官服地圖池、官方商城／賽事資料與其他 wire/runtime semantics 仍待外部證據。第五十三輪重掃 Python 原始碼未見空函式／空迴圈或未完成 handler，已刪除兩處 RE 工具空迴圈 placeholder，完整生成鏈 10/10 SHA-256 穩定、`str2pid.py` CLI smoke 通過；全套 99/99 測試與其餘 audit 重跑通過。第五十四輪擴大 Table B 複核並補列 `6197/8740`、`20000/6121/8213/7051` 與 `6105 kind=5` fallback；AST coverage guard 鎖定全部靜態 log-only handlers 及固定回覆／placeholder rows。Table B 為 41 IDs／34 rows；目前 server smoke 34/34、RE 67/67、合併 101/101。第五十五輪再以 audit guard 把五個 Table B fallback rows 對應到 `test_smoke.py` 的實際 loopback assertions，並加入 mutation regression；29 個非 ✅ issue 與 41/34 Table B 基線未變，沒有新增 handler 或改 wire behavior。第五十八輪新增一般使用者內容日誌最小化 guard；RE regression 69/69、合併 103/103。 第六十一輪 H-23 加入 PBKDF2 max-work bound、strict CP950 credential encoding 與 salt/hash exact-size checks；完整回歸 smoke 34/34、RE 72/72、合併 106/106。第六十二輪新增 `audit-passwords` 部署端唯讀存量預檢（只讀聚合、拒絕 missing/non-regular path、WAL 資料不變；SQLite 可能建立缺失的輔助 `-shm` index）；第六十二輪驗證為 server smoke 35/35、RE 72/72、合併 107/107，沒有新增封包 handler 或改 wire behavior。第六十三輪 H-27 保留既有 `DEFAULT_ROOM_MAPS` 作相容私服政策，新增非空／唯一／signed-i16 驗證的 `--room-maps ID[,ID...]` 覆寫及雙向 loopback regression；第六十四輪修正目前 map 不在循環時的方向性 fallback：向右選首項、向左選末項，且覆蓋後續正常步進。靜態 `6040` sender 只證方向 ±1，預設清單仍不是官服 map pool 證據，H-27 維持 🔶。coverage audit 與 mutation regression 對帳 code、smoke、docs/07／08／09 及設定摘要；第六十五輪 H-03 將 starter type／position／height 設定化並覆蓋同步／非同步新帳號、持久化空帳號 auto-create/no-auto 與高度正規化；私服模板及高度容忍仍待官方／stock-client 證據。本地完整 suite 最新結果為 server smoke 35/35、RE 78/78、合併 113/113；H-03 未新增 handler／封包欄位，M-16 height 值改寫限於私有未驗證 normalization policy。

第五十六輪修正 catalog 商品 BML parser：解除 XOR 後先用 CP950 解碼再交 XML parser，保留 malformed asset fail-closed；`test_r13_itemshop_and_myitemshop` 現逐一解析 212 個商品 archive 的 9,479 個 BML、鎖定 CP950 非 ASCII regression／唯一 malformed 例外，並驗證三份 shop-table headers 無價格／需求等級欄。唯一 malformed entry `item50.pak:i2216173.bml` 沒有商城名稱列；商品／技能 catalog 仍為 2,133／232。H-30 未結案；最終完整 suite 101/101、compileall、codec、coverage、whitespace 與 Markdown link/anchor scans 通過，無 wire behavior 變更。

第五十七輪延伸 F-17 安全複核：移除 `on_1003`／`on_1023` INFO log 的 raw bearer `session_token`，以及握手成功時的 `skey/ckey` 明文輸出；只保留 token-present 布林診斷。`test_p1a_preauth_gates_handshake_and_limits` 用 loopback log capture 驗證 probe token、key 欄位均不出現在 log；`dispatch` 的未知 PID 日誌不再 dump 前 64B payload；loopback log capture 同時斷言真實握手 key 與 opaque payload bytes 未出現在輸出。`audit_coverage.py` 全掃 server modules 的敏感欄位 AST guard，加 token/key/raw-payload/docs 四種 mutation regression。未新增 PID handler、未改 wire behavior，29 個非 ✅ issue 維持；完整 suite 102/102、compileall、codec、coverage 與 whitespace audit 通過。

第五十八輪再盤 server log callsites，將 user chat／whisper／`/announce`、GM `/ban` reason 與 room/team titles 改為只記路由及字數 metadata。Smoke log-capture 保證 chat body wire delivery 不變但 sentinel 不進 INFO log；`audit_coverage.py` 新增 AST/mutation checks。帳號／角色／連線 label 等運維 metadata 仍可能記錄，不等同匿名化；管理 CLI 當時仍接受明確 `--password`，第五十九輪已移除該 argv 入口。第五十九輪預設以 getpass 二次確認，自動化只接受非 TTY `--password-stdin`；POSIX AccountStore 將 DB/WAL/SHM 限制為 owner-only `0600`，測試從 0644 起始權限驗證。`audit_coverage.py` 增加直接別名／簡單轉換 taint checks 與 mutation regressions。完整 smoke＋RE suite **103/103**（34+69）、compileall、TCP codec、coverage、10/10 generated hashes、53-file whitespace 和 80-link Markdown checks 通過；29 個未結案 blocker、wire behavior 不變。Windows ACL、備份與 shell pipe 上游仍由部署者負責；不宣稱匿名化或實機驗證。

第六十輪移除管理 CLI 自訂停權理由的 `--reason` argv 入口；不指定理由時使用共用 `protocol.DEFAULT_BAN_REASON`，自訂值限非 TTY `--reason-stdin`，並拒絕空值／NUL。另將遊戲內 `/ban` 與登入停權 fallback 統一到同一常數，`password_bytes()` 對含 NUL 密碼 fail closed；測試覆蓋預設／自訂理由落盤、TTY／空值／NUL 拒絕、共用預設及 duplicate-literal mutation guard。最新 full suite 103/103，compileall／TCP codec／coverage、10/10 generated hashes、80 個本地 Markdown targets 與 52-file authored whitespace scan 均通過。29 個非 ✅ issue 不變，未新增 handler／改 wire behavior；Windows ACL、備份副本與 stdin 上游風險仍屬部署邊界。

第六十一輪再查密碼 KDF 的設定、hash／verify 格式、伺服器 config 與管理 CLI：新增 `MAX_PBKDF2_ITERS=1,000,000` 本機資源上限，低值仍夾到 1,000、超上限在開 DB／進服務前拒絕；verify 對不合規 iteration（舊帳戶低於 1,000 或高於 1,000,000 均拒絕）、salt≠16B、digest≠32B fail-closed；需以 `server.storage passwd` 管理者重設，沒有自動降級。密碼只接受 strict CP950、≤32B、無 NUL，避免管理端把無法編碼字元靜默折疊成 `?`；此處不改合法 client wire credential。加入 hash/verify／config／兩種 CLI／format／非 CP950／max-work regressions 與 AST mutation guard，並更新 H-10/H-23 文件。這是本機 KDF／資料格式防線，不等於登入速率／連線數限制；公網部署仍需邊界限流。完整 suite 106/106（smoke 34＋RE 72）；本輪完整生成鏈 10/10 SHA-256 穩定、TCP codec 與 coverage audit 通過，15 份 Markdown 的 46 個本地 path/anchor 及 52 個 authored text files（含 `.gitignore`）whitespace scan 全通過。F/M/D/H 非 ✅ blocker 仍 29，未新增 handler、未改合法 wire 行為。

第六十五輪 H-03 將 auto-starter 的 type／position／height defaults 設為可配置：共用 protocol constants，`ServerConfig`／`main()` 和 `--default-char-type`／`--default-char-position`／`--default-char-height` 60/60 接線並做嚴格 bounds 驗證。同步／非同步 auto-create 涵蓋新帳號及開啟 auto-create 時載入的持久化空角色帳號；`--no-auto-create-char` 兩條路徑都保留空槽，M-16 explicit Win8/Win9 建角仍只採 client 提交的欄位。M-16 height normalization 對 `120..220 cm` 作本地輸入容忍後夾至 `160..200 cm`，無效值回退 `180`。新增 loopback／storage／CLI tests 與 H-03 AST/documentation audit＋mutation regressions。`1/0/180` starter defaults 和身高容忍均為私服、未驗證政策，不是官方預設或 stock-client 相容證據；H-03 維持 🔶。全套 **111/111**（35 smoke＋76 RE）、`compileall`、TCP codec、coverage audit 與 RE 生成鏈驗證通過；沒有新增 handler／封包欄位，M-16 height 值改寫限於明列的私有未驗證 normalization policy。
