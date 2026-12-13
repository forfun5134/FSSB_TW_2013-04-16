# Historical project review notes

> Archive only. Each test count, status total, and source metric below is a point-in-time record from its original note;
> it is not the current project status. For current issue status use [Chapter 08](08-audit-gaps-and-hardcoding.md) and
> [Chapter 09](09-open-items-and-evidence.md). For the present Python server/test snapshot see
> [`server/README.md`](../server/README.md).

This file keeps the former README chronologies available without making the main documentation index carry a duplicate
change log. Historical claims retain their original evidence boundaries.

## Protocol documentation status and review notes

> **狀態**：第一～三階段（協定逆向與文件化；啟動參數、角色槽位、頻道列表與換服進大廳〔06 章〕；房間列表、建房／進房、
> 房長設定、`/kick`、離房與
> `8107`/`4002` 回房／回大廳〔07
> 章〕）、**第四階段伺服器端鏈路**（`32100..32115` 開局 P2P 控制交握＋ENet 1.1 變體 UDP
> STUN／RTT＋最終 Host 評選＋對稱 NAT 透明 UDP relay〔03 章
> §1〕；比賽自然收尾 `7051`/`6200`/`7012 → 8107{0}` 與教學／AI TCP 封包〔05 章 §9〕）、**M-14
> SQLite 持久化與 PBKDF2 密碼驗證（06 章
> §8；R13 schema v3：保留 v2 資料欄位並加入 Unicode casefold
> `name_key`）**，以及**第十一～十四輪伺服器實作批次**均已落地於
> [`server/`](../server/)；R14
> 收口 P2 與 M-19 精選主鏈；第十五輪 M-19 RE 調查確認 `6880..6893`／`6897` 為 ActionSlot 商品／裝配而非
> `6116.extra_slots`
> 擴槽購買；第十六輪接上五個只讀查詢的空狀態回覆，並修正 S2C cast-before-pointer-add 位移；第十七輪確認 Room GM `op=4/5`
> 經共用 `6077` pre-dispatch
> 更新本地 CharManager，並修正動態 `min_len` 報表保留公式（PID
> `6883`=`5+v36*6`）。**第十八輪 M-04 修正**移除已綁定 session 未經 client sender
> 證實的 `1031` 建角與 `1032` 回覆；fresh 172B Slot C re-auth 仍回 `1024`，真實創角僅走 M-16 `8036 sub=2`／`6201`
> 主鏈。**第十九輪
> D-16 靜態
> RE**追到 Game `5002` `type=4` 的 `T_INFO_CHAT_020`（`隊>%s> %s`）same-side/team-style 顯示分支，確認 Game/Room
> 都應保留同隊過濾後的
> wire `type=4`；一般聊天與 Game `/announce` 使用 `type=9`。server wire regression 已驗證，真實 Windows/Wine UI 仍待
> M-15。真正付費擴槽交易鏈仍待定位。**第二十輪 F-20/M-08 RE**確認 `8080/8082`
> 是 Lobby 房卡詳情 query、相容 echo 保留且不控制清單；**第二十一輪
> H-19/H-21**確認正常交握必須先收齊成功 `32103`，統一缺失 RTT 的 `999ms` 顯示／評分 fallback，並將測速預設／上限集中為
> `128/4096 kbps` constants（明確標示是 server policy，不是 wire
> limit）。**第二十二輪 H-25/H-27**集中 wire-visible 名稱與 CP950-safe 撞名模板，並依
> signed-i16 可見性拒絕負值／越界 map preview ID（`0xFFFF` 為 stock unset
> sentinel）；H-26 當時以全員 stock clientoption
> 作部署基線（歷史 operational assumption，不是 runtime 讀取／有效值證據；後續靜態覆核見 13 章 §4），客戶端 GM flag
> 不是伺服器授權。驗證：第二十二輪 `server.test_smoke` **33/33**（`-W error::ResourceWarning`
> 無
> ResourceWarning）、RE 回歸測試 **17/17**（`test_analyze_tcp` 11/11、`test_switchwalk` 3/3、`test_text_sidecars`
> 3/3）、`py_compile`、`audit_coverage.py`、RE 附錄重生及 whitespace
> scan 均通過；第四十二輪重建完整 index→inventory→TCP/P2P
> report→Appendix 產生鏈，10 個主要產物 SHA-256 前後一致；第四十三輪再重跑同鏈，10 個 hash 仍完全一致。
> 第四十四輪再交叉核對 C2S
> PID `6330/6343/6345` 的
> 54
> 筆 symbolic cursor sends（18 個 sender template）：`6330` 為 16/17B、`6343/6345` 為 15/16B conditional
> lengths，Appendix A／source regression／coverage audit 同步鎖定，未改 server wire behavior；其餘 75 筆其他
> symbolic/non-static lengths 保留公式／unknown。TCP codec self-test、`py_compile`、`server.test_smoke`
> **34/34**、RE 回歸 **34/34**、合併
> **68/68** 與 `audit_coverage.py` 全通過；新增 3 個清冊稽核 mutation
> regressions，覆蓋缺列、重複列、狀態錯置、分類摘要及證據欄空缺。新增 [09
> 章](09-open-items-and-evidence.md) 當時（H-31 納入前）列出並由 audit 對帳全部 29 個非 ✅ F/M/D/H issue；P2P 仍為 111
> IDs（81 exact、1 mismatch `6501`、29 無對照、49 relay/H2C verified、0 relay mismatch），`1300`
> 靜態 layout 對帳一致、`6501` sender
> 可達性未定；authored scan 共 51 個 `.py/.md/.json` 檔且無尾端空白。第四十五輪續審 PID `6035/6038/6310/6382`
> 的 23 筆 symbolic send records，併同第四十四輪 54 筆 conditional
> lengths 共 77/129 筆已 source-reviewed，52 筆仍待逐案重判；維持 symbolic formula，不推成固定長度、runtime
> reachability 或 server contract。第四十六輪完成其餘 52 筆 source review：75/75 non-conditional
> records 涵蓋 33 個數字 PID key＋2 個 variable-PID key，129/129 symbolic/non-static records 均有 source-review
> coverage；`build_tcp_report.py`／三份 Appendix 已重生且四個產物 SHA-256 穩定；PID 6892 caller／stack-offset regression
> 通過；第四十七輪驗證結果為 server smoke **34/34**、RE 回歸 **62/62**、合併
> **96/96**，`py_compile`、`audit_coverage.py` 與
> whitespace scan 均通過；第四十八輪修正 `docs/04` 對 `3407/3408` 的過度概括，將 `docs/06`「省略 `3408`
> 即可」改列為未證假設，並在 `docs/09`
> 明列省略回覆與空 manifest 的 M-15 比較；當輪驗證 `server.test_smoke` **34/34**、RE 回歸 **63/63**、合併
> **97/97**，`py_compile`、coverage／whitespace audit 通過。第四十九輪更正 PID `6382` 附錄：兩個 sender 呼叫 callback
> operation 13
> 後，非 0 分支送 `6387`、0 分支才呼叫 `sub_C6E600(6382,...)`；count local 的來源／上界仍未證。H-10 移除 `catalog.py`
> 重複 CP950 常數並共用
> `protocol.ENCODING`；H-27 明確標示 `DEFAULT_ROOM_MAPS`
> 為私服政策，新增全循環 loopback 回歸而不宣稱官服地圖池。第五十一輪將五個非創角 sender 從
> M-16
> 移至 M-10/M-12，並新增 PID payload／candidate-reader source audit 與 mutation regression；最終驗證 `server.test_smoke`
> **34/34**、RE 回歸 **65/65**、合併 **99/99**、`py_compile`、TCP codec 與 coverage audit 通過。第五十輪完整生成鏈
> **10/10** 產物
> SHA-256 穩定；所有 symbolic formulas 保留，runtime reachability/server semantics、count bounds、官服 map pool 與 M-15
> capture blocker 仍未結案，未改 wire
> behavior。全 workspace 原始資產／輸入資料不做格式正規化。原始 sidecars 保留封包中的空白與行尾。第五十四輪 current test
> snapshot：`server.test_smoke` **34/34**、RE 回歸 **67/67**、合併 **101/101**；第五十五輪再把 Table B 五個
> fixed-ACK/fallback rows 對回 loopback smoke assertions，`audit_coverage.py` 新增 AST evidence guard＋mutation
> regression，並重算確認 29
> 個非 ✅ issue 與各盤點基線未變；完整 101/101 測試、compileall／codec／coverage 與 78-target Markdown link/anchor
> scan 均通過。第五十六輪修正
> `catalog._decode_bml()` 的 CP950 XML 解碼，並將 212 個 item
> archive／9,479 個 BML 全量解析、唯一 malformed 與三份 shop-table
> header 限制納入既有 regression；結果為 9,478 個合法 XML、1 個原始標籤錯誤，H-30 仍待官方／交易證據；smoke＋RE
> **101/101**、`compileall`／codec／coverage 與 Markdown／whitespace
> checks 均通過。第五十七輪再盤認證／握手日誌，移除 1003/1023 bearer `session_token` 與握手 `skey/ckey`
> 明文輸出，未知 PID log 改為 metadata-only（不 dump raw payload），加入 loopback log-capture＋AST mutation
> guard，未改 wire behavior；完整 smoke **34/34**、RE 回歸 **68/68**、合併
> **102/102**，compileall／codec／audit 通過；29 個非 ✅ blockers 維持。第五十八輪重新掃描待辦標記及 log callsites，將
> chat／whisper／announce／ban reason／房間／隊伍名稱改為 metadata-only；loopback log-capture＋AST/mutation regression
> 鎖定本文不回流，未改 wire behavior。最終 smoke **34/34**、RE 回歸 **69/69**、合併 **103/103**，完整 RE 生成鏈 10/10
> hash 穩定，29
> 個外部證據
> blockers 維持。詳見
> [08 章](08-audit-gaps-and-hardcoding.md)／[09 章](09-open-items-and-evidence.md)。第五十九輪移除管理密碼
> `--password` argv 參數、以 getpass／非 TTY stdin 安全輸入，並在 POSIX 將 SQLite DB/WAL/SHM 限制為 `0600`；alias-taint
> audit
> 加入別名洩漏 mutation
> regressions。完整 suite 仍為 103/103；10/10 生成產物 hash 穩定，80 個 Markdown 本地 link/anchor 與 53 個
> authored text files whitespace scan 通過。F/M/D/H 仍有 29 個非 ✅ blockers，沒有新增 handler 或改 wire
> behavior。第六十輪再移除管理
> CLI
> 自訂停權理由的 `--reason` argv，改用非 TTY `--reason-stdin` 或共用 `DEFAULT_BAN_REASON`，並讓管理 CLI 與登入／遊戲
> `/ban`
> 共用預設文案；hash／verify 拒絕含 NUL 密碼。增加 reason
> stdin 的預設、自訂落盤、TTY／空值／NUL 拒絕，以及共用常數 duplicate-literal mutation
> regressions。第六十一輪 H-23 將 PBKDF2 iterations 限於 1,000..1,000,000、固定 16B salt／32B hash，密碼改為 CP950
> strict encoding；server config 與兩種 CLI 共用邊界，verify 對不合格式資料 fail-closed，並以 mutation
> audit 固定政策。完整 smoke 34/34、RE 回歸
> **72/72**、合併 **106/106**，compileall、TCP codec、coverage audit 通過；RE 72/72、合併 106/106；完整生成鏈 10/10
> SHA-256
> 穩定、coverage audit pass、15 份 Markdown 的 46 個本地 path/anchor 全通過，52 個 authored text files（含
> `.gitignore`）無尾端空白。未新增 handler 或改合法 wire behavior；29 個非 ✅
> blockers 維持。第六十二輪補上缺少實庫時可供部署者自行預檢的
> `python3 -m server.storage --db <PATH> audit-passwords`：用 SQLite
> `mode=ro`＋`query_only`，拒絕不存在檔案（不建主 DB）、不遷移、不改主
> DB/WAL/account rows（若 WAL 缺少 `-shm` index，SQLite 可能建立輔助 `-shm`
> sidecar），只輸出帳號／未綁密碼數、`pw_iters` histogram 與
> salt/hash 格式計數，不輸出帳號名或 credential bytes；不相容 hash exit 1，DB/schema error exit
> 2。Regression 覆蓋合法、低／超界／不可解析
> iterations、salt/hash 長度與型別錯誤、未綁密碼、WAL 尚未 checkpoint 的讀取、輸出隱私、主 DB/WAL
> bytes 不變、錯誤 schema／non-regular path exit 2 與 missing
> path 不建立。實際部署 DB 仍不在此工作樹，未能代替部署者盤存量；預檢只驗存量欄位型別／長度／iterations，不驗證 digest
> 內容、密碼正確性或既有密碼的 CP950
> provenance。第六十五輪 H-03 完成可配置 auto-starter
> template、同步／非同步新帳號與持久化空帳號自動建角／opt-out 回歸，以及 M-16 建角高度輸入正規化；私服
> starter
> 值與容忍規則仍非已證官服政策，Stock-client 導向／高度相容性仍待實測。本地完整測試最新結果：`server.test_smoke`
> **38/38**、RE 回歸 **89/89**、合併
> **127/127**（含 3 個 C2S send-site 長度比對回歸）；`py_compile`、TCP codec self-test 與 warnings-as-errors
> suite 通過；新增
> F-23 Unicode casefold migration／login／CLI tests、F-28 原子 rollback／ID-reservation tests 與 audit mutation
> regression；完整 RE 生成鏈重跑後首次修復了過期的 `tcp_layouts.json`／TCP C2S/S2C appendices；第二次重跑 10/10
> SHA-256 穩定，coverage audit whitespace scan 51 個 authored
> files 全綠。未改封包格式；M-16 高度欄位正規化仍是未驗證私服政策，H-31 納入後共有 30 個非 ✅ blockers。
> 第六十八輪
> H-30 新增嚴格可選私服商城／技能 per-item JSON
> overlay；未列項目保留原私服公式且不構成官服價格／門檻證據。第七十一輪 P2P hardening：ENet/relay datagram
> ceiling 統一為 4,096B，`32103.pub_port` 必須命中 30s 內 server-observed `(seq, peer IP, UDP source port)`；補齊
> established-only STUN probe、20/s burst-10 rate cap、reliable queue bounds、relay pair teardown/reset 与 P2P
> CLI/config validation。完整回歸仍為 server smoke 36/36＋RE 81/81（117/117），compileall、TCP codec、coverage audit
> 通過；真實
> Windows/Wine client、NAT 與外網驗證仍待 M-15。 第七十二輪修正 D-09 的 UNHANDLED logging 描述，並把 Chapter 04
> `10021`／`10022`
> 嚴格限定為
> client 靜態 sender／reader 證據；加入文件 mutation guards。該輪 `server.test_smoke` **39/39**，RE 回歸 **89/89**、合併
> **128/128**（39 smoke＋89 RE；30 個非 ✅ blockers），warnings-as-errors suite 現為 128/128，`audit_coverage.py`
> 通過；M-15 與
> server-side `10021/10022` semantics 仍未結案。2026-12-05 F-28 storage follow-up 修復失敗 dirty write 遺失、立即 ACL
> save
> 重試不保留 `touch_auth=True`、舊週期 snapshot 覆蓋新存檔，以及 shutdown 關閉仍在執行的 SQLite
> worker 等本地一致性問題。最新
> `server.test_smoke` **41/41**、RE 回歸 **90/90**、合併 **131/131**；新增迴歸涵蓋 `save_now()`／普通 immediate save
> retry 及 sync／async 多帳號
> batch
> 部分提交後 dirty 恢復與 replay；`ServerConfig` 61/61；F/M/D/H 仍有 30 個非 ✅ blockers，沒有改 wire format，也沒有消除
> stock-client／官方資料／runtime evidence 限制。；2026-12-05 F-42 local TCP/auth resource
> policy 已完成：F-01..F-42 為 41 ✅／1 🔶；最新 warnings-as-errors suite `server.test_smoke` **43/43**、RE 回歸
> **94/94**、合併 **137/137**，test_smoke.py 6,931
> 行，7 個 production modules 12,323 行，`ServerConfig` 66/66。65,535 僅為 encrypted frame u16 length-field
> representational ceiling，不宣稱為官方／stock server 接受上限。 2026-12-05 15001 認證修正：parser 固定讀取 197B
> payload 的帳號
> `@86`
> 與密碼 `@127`；strict 拒絕未知帳號及既有無密碼 hash 帳號。warnings-as-errors suite `server.test_smoke`
> **43/43**、RE 回歸
> **96/96**、合併 **139/139** 通過；目前 `fs_server.py` 6,208、`protocol.py` 2,496、`test_smoke.py` 7,177 行。`15001`
> sender/欄位仍屬 client 靜態證據，Python loopback 測試不等於 stock-client runtime；靜態 caller chain
> `sub_72A910`→`sub_727FB0`→`sub_728EC0` 已複核；virtual dispatch/runtime reachability 未證，M-15
> capture 未完成。另以完整
> index→inventory→TCP/P2P→Appendix→packet-matrix→codec 生成鏈重跑兩次，第二次後 11/11 artifacts SHA-256 穩定；首輪更新
> `tcp_layouts.json` 與 TCP C2S/S2C 附錄，詳見 [09 章](09-open-items-and-evidence.md)。2026-12-05 F-43 open-mode
> fresh-login closeout：Python／TypeScript 的 non-loopback `auth_mode=open` fresh `1003`／`15001` 預設拒絕，僅
> `--allow-remote-open-login` 明確 opt-in 才放行；有效 ticket/token `1003` re-auth 不經 fresh
> gate，`--allow-insecure-reauth` 不會授權 fresh login。Python loopback/mocked-peer 與 TS in-memory peer-IP regressions
> 覆蓋拒絕／opt-in／credential re-auth；這是本地 policy 證據，不是 stock-client
> runtime 或官方部署 policy 證據。F-01..F-43 為 42 ✅／1 🔶，F/M/D/H 共 112 IDs／30 未結案，`ServerConfig`
> 67/67。2026-12-05 Lua source／bytecode provenance follow-up：新增 [11
> 章](11-lua-build-lineage.md)，以 SHA-256、Lua 5.0 header、embedded source-name map 與逐檔 TODO 工作流程盤點（71
> source／32 bytecode／115 markers）；未重編譯、未聲稱 source/bytecode 等價，H-31 仍維持原始 2026-12-05 日期。最新
> `-W error::ResourceWarning` unittest：`server.test_smoke` **44/44**、RE 回歸
> **125/125**（含 13 個客戶端清冊測試、3 個 audit/crosswalk-scope regression tests 及 3 個 TypeScript source-shape scan
> tests；audit tests 46/46）、合併 **169/169**；本輪 Chapter 13 reader/caller crosswalk 加入
> `curse`／`macroanim`、`ev_environment`、`macro`／`ui_boost` 的靜態例子，並以 audit/mutation regression 保留
> exact／case-only／absent／dynamic 的分界；`asset_inventory.py --check`、`audit_coverage.py`、`compileall`、TCP
> codec、packet-matrix `--check` 與 Lua lineage `--check` 通過。清冊維持本 checkout metadata/signature-only 範圍，不輸出
> payload；不代表歷史／官方／runtime 資產全集、reader semantics 或 PAK mount precedence。另有離線 `seed-character`
> 合成範例：須停服與備份，僅經本地
> catalog 驗證；非官服資料或 stock-client 相容宣稱。
>
> - **第十一輪 P1-A**：`8002 @12` 房間隱形勘誤（F-31）、`6033 @16/@20`（F-34）、`8006`/`6009`/`6025`
>   錯誤碼（F-32/33）、`chat_type=12`
>   正規化與聊天限流（F-35）、封死未認證後門與 `ticket37` 每次登入輪替（F-17）、即時停權（F-25）、P2P
>   Host 離場終局（F-18）、空角色保護（F-24）、命名與 Big5
>   截斷校驗（F-21/29）、明交握 `len==0`＋C2S 長度上限（F-22/H-28）。
> - **第十二輪再三交叉確認**：修復 `8064` 對一般玩家 `0x596B4D` NULL 解參考必崩與 Result `7012→4001/8007` 競態（統一回
>   `4002{0}`，F-36）、Lobby/Room `CObserverSystem` `op=3`／完整 `op=1` 頭像生命週期（F-37）、大廳 GM
>   `/kick`（F-38）、UDP relay
>   空白名單與 ENet half-open 洪泛防護（F-39）、`32103` `pub_ip`/observed `pub_port` 綁定與可信 `loc_ip`
>   防打洞反射（F-40）、拒絕開局／交握中止
>   `6025{-8/-1/-2}` 解鎖房長 `Room+1853`（F-41）、H-13 超時 CLI。
> - **第十三輪 R13（P1-B／P1-C 主鏈＋M-17 結算）**：新增 [`server/catalog.py`](../server/catalog.py)（掃全 811 `.pak`
>   三重資產過濾：**2,133** 道具、**232** 技能／訓練、**584** `curse.txt` 禁詞，H-22 ✅）與 **schema
>   v2**（`COLLATE NOCASE`
>   原地遷移、逐角色
>   BP/SP、持有道具 uid≥`100_000`、已學／已裝技能、EXP／勝敗／統計）；完成 **M-16
>   真實創角主鏈**（`8716/8051/8043/8036/6201`＋`--no-auto-create-char`＋`char_name_error_code`）、**M-18
>   角色管理核心**（`8498`
>   刪角閘門、`8038→8039` 刪角、**`6393` 輪播聚焦勘誤〔修復誤刪角〕**、`8307→8308{120,0}` 8B PCBang
>   回覆、`6211→6212{-1}`、`8310→6222+6220`）、**M-11 商城／背包／技能 14 PID 主鏈**（含 `6068 @93` 閘門、官方
>   `6069 {op,-1|coin@4,code@8}` 雙格式相容、`6070` ItemShop 16B `{op,rc,code,-1}` 與 MyItem `item_code`
>   同槽先脫後穿鏈、交易後
>   `6077`＋`6011`、前置技能 `-3`＋`req_id`、`6118` 後補推 `6116`）、**M-17 比賽結算**（`7072` 80B
>   嚴格驗證、`--request-stat-report` 選配
>   `7071`、D-17 秒數／數據／Host 夾取、`settled_seq` 冪等入帳 EXP/BP/W-L 並推 `6077`＋`6017`/`6011`），以及 **F-23
>   ✅（schema v3 Unicode casefold `name_key`／collision-safe v1、v2 migration）、F-26 ✅（`6053→6054` 17B＋`8002 @45`
>   明文）、F-27 ✅（`5505→5506`、`40002`）、F-28 ✅（快照＋`to_thread` 非阻塞存檔、`ticket`
>   不覆寫、timeout 統一；`BEGIN IMMEDIATE`
>   明確交易保證多語句存檔／ID reserve 原子性）、D-05 ✅（店內 `5002 type=3`）、H-15 ✅**。
> - **第十四輪 R14（P2／M-19 精選主鏈＋H 收口）**：共用頻道房間排序、頁碼／游標切片；新版 `3001→3002`（四 filter
>   index、候房 wait-only、逐 frame `3450{kind+1}` ack）、`3007→3008`、`8029`
>   新 tab 安全刷新，kind=1 球隊頁籤與一般房增量隔離，嚴守 D-19 不送新版 `8002 begin`；Room `5060→5061` 快捷裝／卸、房長
>   `8750→8751` 並以 `8024 @92` 同步觀戰、`6040{0}` 靜默 no-op；商城 GM op=1/4/5 即時
>   `6077`＋`6011`。新增
>   `--channels-json`、`--initial-bp/--initial-sp`、統一 `MAX_CHAR_LEVEL=45` 與 `INITIAL_ACCOUNT_UID`；新增 4 個 R14
>   測試。
> - **第十七輪 F-19／RE 報表收口**：Room GM `40001 op=4/5` 存檔後推 `6077{0,sp,bp}`；追到
>   `sub_5E77E0→sub_5ECE70→sub_5F5110`
>   的
>   common pre-dispatch 證實 Room 層亦更新本地 CharManager `SP/BP`，並新增 wire smoke 回歸。`build_tcp_report.py` 保留
>   symbolic read bound，S2C `6883` 從舊 `min_len=0` 改報 `5+v36*6`；Appendix B 與 `audit_coverage.py` 一併鎖定公式。
> - **第十八輪 M-04／創角流程收斂**：`1031` 僅作 fresh-connection Slot C re-auth（172B→`1024`）；已綁定 session 的
>   `1031`
>   只警告並忽略，不建角、不回 `1032`。移除 server-only alternate create path；回歸改走 M-16
>   `8036 sub=2→8037{2,rc}`，並覆蓋
>   bound-session 無回覆及 fresh 171／173B 拒絕；TCP appendices 已從 `gen_docs_tables.py` 重生。
>
> - **第二十二輪 H-25/H-27/H-26**：將預設／generic 名稱、System speaker、Room/CLI/fallback 模板及 14B／2..999 suffix
>   policy
>   集中於
>   `protocol.py`，`--char-name` 與 `ServerConfig` 驗證名稱範圍，server／SQLite
>   CLI 均先 CP950-safe 正規化 base 再查重並共用
>   suffix helper；RoomSummary／8024 preview 共用 packer，依 client signed-i16 可見條件拒絕不在 `0..0x7FFF` 的 map
>   ID（含 `0xFFFF` unset），並在 `ServerConfig`／`--map-id` fail-fast。五個縮圖仍只重複已知 active map，不臆造 map
>   pool；H-26 當時明示全員 stock `clientoption.opt` 作為部署假設、Ready opt-in 必須全員一致、HackShield／GM
>   flag 邊界（該 stock 全 0 假設不是 runtime evidence，後續由 13 章 §4 加上 static entry-path 限制）。驗證：smoke
> **33/33**、RE **17/17**、audit／compile 通過。
>
> - **第二十三輪 H-04/H-14/H-16 收口**：房號以正 signed-i32 `1..0x7FFFFFFF` 遞增，到上限後繞回並略過 live IDs，避免 wire
>   pack
>   溢位；官服是否會提早回收空房號仍未證，H-04 保持 🔶。ENet STUN 的重傳間隔／重試數／half-open 與 established
>   TTL／全表及 per-IP cap 新增六個有界 CLI knobs，預設仍 `0.25s×12`、`5s/16`、`20s/512`，100ms tick 與 MTU/window
>   clamp 保留為內部／協定值（H-14 ✅）。`MAX_CHARACTER_SLOTS=3` 集中成唯一 client 上限，新增
>   `--max-characters 1..3`，同時驅動 `6135.can_create` 與建角拒絕；新增
>   H-04 wrap、H-14 live endpoint／洪泛 cap、H-16 cap regressions。
>
> - **第二十四輪 M-19 ActionSlot client-flow 補證**：完整核對 `sub_769B10`：6892 為
>   `{u8 selector@0, u8 button flag@1, i32 action id@2}`，selector 1 另送 `u8(++v14)@6`（7B；remove radio index
>   5–9 對應 wire 1–5，equip 找首個空標記並送
>   index+1）；其他
>   selector 為 6B。`6887` 持有列使用 `ActionSlot/a<id>.png`，`6889/6891` 裝配清單使用
>   `ActionSlot/as<id>.png`，`ActionSlot.pak` 各含 150 個同 ID 集合圖檔。此只證明 client
>   sender／資源流程，不建立 server-side
>   持有、裝備或交易資料；缺 catalog／價格／付款與逐角狀態，故不新增寫入 handler。RE **21/21**（analyze 15、switchwalk
>   3、sidecars 3）、audit、`py_compile` 與 M-19 smoke **1/1** 通過；全量 smoke 33/33 為前輪驗證。
> - **第二十九輪 D-12 MyItemShop item-lock／本地報價修復**：依 `6066 d12` 的靜態 UI branch、command 28 sender 與
>   `6213{uid,item_code}`／`6214{rc}` reader evidence，新增可落盤且不可解鎖的
>   `OwnedItem.locked`，舊 schema-v2 五欄 JSON 預設
>   unlocked；本地 `6066 d12` 回傳 lock bit，`6069 op=4` 阻擋鎖定道具出售，`6214{0}` 後允許 MyItemShop 及 Room
>   quick-bag 的
>   `6065`
>   刷新。`d8` 改使用本地同一 `ShopItem.sell_bp` policy，僅消除私服 quote/refund
>   mismatch，不代表官服退款公式。回歸測試涵蓋 MyItemShop 與
>   Room-stage lock/refresh、拒售及重啟持久化；真實 Windows client UI／官服政策仍待 M-15。
> - **第三十輪 M-11 PID 6069 sender 長度回歸**：修正分析器按元素寬度推導 local-array byte offset，確認 ItemShop
>   `sub_6CC280` 自購為
>   `17+4*i`（最多 12 個 DWORD、負 sentinel 前的有效項數），PopupPresent `sub_7BAC50`／`sub_B07BA0` 則是獨立的
>   `55+4*count+text_len`。加入兩個 regression 並重生 TCP layout／附錄；分清 `6073` 固定 4B `{0}` UI requests 與
>   `6093→6094→6079{3}→6080` 的 client UI route。Server 僅更新說明，未新增 gift transaction／reply；規則缺少證據不臆測。
> - **第三十一輪 M-11 PID 6070 op=3 client gift-result decoder 補證**：ItemShop `sub_6D7CB0` 的鏈式 reader 在
>   `v314∈{11,12}`
>   時先多讀兩個 DWORD，op=3 再讀 `u8 result + char[15]`；碼 0..6 對應的 message IDs 已逐支核對（該 message family
>   含送禮相關成功／錯誤提示），碼 0
>   的活動分支、碼 6 的 `v314==-30` 例外、以及碼
>   `0x17`／state==1 的額外 DWORD 亦逐支核實。`CInterfaceLayer_Item::sub_AF7170` 有獨立
>   op=3 message-path 佐證。`tcp_layouts.json` 的 `4+while(v322!=-1)*8`
>   是不完整下界，不是 record/封包完整長度；此 client decoder
>   仍未證明與
>   PopupPresent `6069` sender 的直接回覆關係或 server 成功條件。新增 RE source regression、同步
>   `TCP_SEM`／附錄及 server 說明性
>   docstring，未改交易行為。驗證：smoke **33/33**、RE **24/24**、合併 **57/57**、`py_compile`／`audit_coverage.py`
>   通過。
>
> - **第三十七輪 F-28 SQLite I/O 補漏**：複核發現 R13 的 `save_async` 尚未涵蓋新帳號
>   `reserve_uid`／`save_now`、runtime 角色／道具 ID reserve，以及同步 ACL／撞名查詢可能等待 worker 持有的
>   `AccountStore.RLock`；登入、M-16 創角、商城購買及 handler 查詢現統一使用 async
>   wrapper＋`asyncio.to_thread`，同步操作僅留啟動載入、關機最終 flush 與 setup/test helper。新增外部 `BEGIN IMMEDIATE`
>   寫鎖＋loop timer、延遲 ACL reader＋併發欄位合併回歸（確認不阻塞 loop 且不回退本地 ACL）；當輪驗證 smoke
>   **34/34**、RE **24/24**、合併
>   **58/58**，`py_compile`、coverage audit 與 whitespace scan 通過。
> - **第三十八輪 S2C `6009` reader bound／PID 對照修正**：IDCheck `sub_6AE570`
>   的讀取恰為 15+16+2=33B、無長度檢查；舊 132B 是
>   analyzer
>   誤把外層 `(void *)(a2+33)` 當作 cast-before-add 後把游標乘 4，已修正並新增 reader regression。C2S
>   sender/handler 路徑確認
>   `6010→6009`，而 `6008→6007` 是另一流程；Appendix B 將 6009 原本由 `PID-1` 推得的 `6008` 取代為已確認的
>   `6010`，並將全欄預設 `PID-1`
>   限定為候選索引、不是 request/reply 證據。D-08 的 43B 數值參數與 240B 自訂訊息分支已由文字資源、反編譯與 objdump
> 靜態交叉核實；未改 server 回覆政策。驗證
>   smoke **34/34**、RE **26/26**、合併 **60/60**、`py_compile`、`audit_coverage.py` 與修改檔 whitespace scan 通過。
> - **第四十輪 M-13 `6895/6896` roster 資料流交叉確認**：對照四個 `6895` sender（皆 0B）、四個 `6896` layer
>   binding 與 source-exact reader；Lobby／Room／VSLobby 三個 reader 依本地 roster iterator 逐項讀 36B＋i16 N＋13N
>   B，無總項數欄且無 payload 長度檢查，VSLobby
>   第四
>   reader 是獨立的 4B（兩個 i16）狀態訊息格式。確認其非 ActionSlot；格式與最低讀取量不能跨四個 handler 合併，
> 也不足以推造 server
>   reply。新增兩個 RE regressions，未改 server 行為或 M-13 分類。當輪 smoke **34/34**、RE **28/28**、合併
>   **62/62**、`py_compile`、`audit_coverage.py` 通過。
> - **第四十一輪 P2P tokenizer／證據分級修正**：Hex-Rays `` `pseudo-function' ``
>   被 tokenizer 當字元常值的缺陷已補 regression；重跑
>   `analyze_p2p.py` 前後 `p2p_layouts.json` SHA-256 相同，結果
>   `exact=81 / mismatch=1 (6501) / no_counterpart=29 / relay_verified=49 / relay_mismatch=0`。`1300` count-loop
>   relay/write 與 H2C 對帳一致；`6501` 的 25B sender／22B reader 差異保留。direct xref、全 PE raw-backed section
>   VA/RVA 指標、569 張 RTTI vtables 與完整 `.text` direct CALL/JMP sweep 僅支持強靜態孤立候選，不證明 sender
>   dead/unreachable；未改 server 或協定行為。完整 smoke **34/34**、RE **30/30**、合併
>   **64/64**、`py_compile`、coverage audit 通過；Windows/Wine runtime capture 仍待 M-15。
>
> **全量對帳（第七十輪 H-02/H-20 修補 `--channels-json` strict schema、duplicate-key／未知 root
> key、欄位型別、CP950/control name
> 與
> wire-width 驗證；loopback／mutation regression 覆蓋且完整 suite 116/116（36 smoke＋80
> RE）；第六十八輪 H-30 新增可選、嚴格驗證的私服
> shop-policy JSON overlay；loopback 覆蓋 item/skill list、門檻、報價、交易及 BP/SP 邊界（BP signed-i32、SP 換算 BP
> quote 不超
> signed-i32）；官方商城價格／需求門檻仍待可信資料或 capture；第六十五輪 H-03 將 auto-starter type／position／height
> 設定化，涵蓋新帳號／持久化空帳號同步及非同步
> auto-create、opt-out 與 M-16 height normalization；`1/0/180` starter
> defaults 與高度容忍規則仍是私服／未驗證政策；本輪完整 suite
> 111/111）；第六十四輪 H-27 修正循環外 map 起始時向左選末項／向右選首項（第六十三輪已新增 `--room-maps` 可配置私服
> `6040` 循環，預設保留；官服 map pool／mode
> 與
> stock-client UI/runtime 仍待外部證據；H-27 維持 🔶；第六十四輪當時完整 suite 109/109）；第六十二輪 `audit-passwords`
> read-only
> 存量預檢；第六十一輪
> H-23 PBKDF2 bounded iterations／canonical credential format；第五十四輪交叉核對 `fs_server.py` AST
> handlers、`tcp_layouts.json` sender 與 docs/08 Table B，補列漏掉的 log-only `6197/8740`、固定／降級回覆
> `20000/6121/8213/7051`
> 與 `6105` 的 kind=5 fallback，Table B 由 34 增至 41；coverage audit 現要求涵蓋全部 9 個靜態 log-only handlers 與明列
> fallback，新增
> mutation regression；docs/09 日期核對為 2026-12-05；server smoke 34/34、RE 67/67、合併 101/101；第五十三輪重掃
> server／tools/re TODO 與空迴圈，移除 analyze_tcp.py／str2pid.py 兩處無效 placeholder
> loop；保留 build_tcp_report 所需 XREFS，完整生成鏈 10/10 SHA-256
> 不變、str2pid CLI smoke 通過、全套測試 99/99；第五十二輪重新比對 F/M/D/H 原表與 09 章：29 個非 ✅
> issue、C2S 差集 302、Table A 56/246、鄰近統計
> 258/44 均對帳；修正 09 章 §3 殘留的 61/241 舊 split，增加摘要／引用 mutation guard；完整生成鏈 10/10
> SHA-256 穩定、全套測試 99/99；第五十一輪依
> client source owner 將 6426/6428/6486/6501/7105 從 M-16 改列 M-10/M-12，修正主流程／周邊為 56/246，加入 sender
> payload／candidate-reader audit 與 mutation regression；smoke 34/34、RE 65/65、合併 99/99；第五十輪合併 `catalog.py`
> repository-root bootstrap、加入 AST mutation guard，10/10 生成 hash 再驗通過；第四十九輪更正 `6382`
> sender 分支文件、共用 CP950
> 常數並標記
> H-27 map pool 私服政策邊界；第四十八輪釐清 `3407/3408` 省略回覆行為仍待實機驗證；第四十七輪修正 `3407` MD5
> report 語義；第四十六輪完成 C2S symbolic-length source audit，詳
> [08 章](08-audit-gaps-and-hardcoding.md)；未結案清冊見 [09
> 章](09-open-items-and-evidence.md)）**：`server/` 7 個正式模組共 **13,065 行**，`ServerConfig`
> **67/67 欄接 CLI**；客戶端
> **414
> 個數字 C2S PID key** 中 **112 個有靜態 handler**（其中 **41 個列入記錄／no-op ack／固定政策或降級分類**，其餘 71
> 個不列入該分類；此分類不代表有無狀態變更或完整度；另加動態 `on_32118` 共 **113 個
> `on_*`**），**302 個完全無 handler（72.9%；主流程 56＋周邊 246，258／44 layer/global
> S2C 鄰近 key 機械統計；M-18 餘 10 個角色管理 PID；第二十九輪實作 6213 item-lock、第三十二輪接線 7064/7065 no-reply
> telemetry，球團改名 `10012/10014` 已歸 M-10、喇叭 `10021` 已歸 Global 廣播）**。累計 **F-01..F-43（42 ✅／1
> 🔶）**、**M-01..M-19（5 ✅／11 🔶／3 ⚠️）**、**D-01..D-19（12 ✅／1 🔶／6 🔍）**、**H-01..H-31（23 ✅／5 🔶／1 ⚠️／2
> 🔍；H-31 靜態 disassembly 已證 launcher
> 讀取
> credential keys，但 runtime／network
> use 仍待證；第二十一輪 H-19/H-21、第二十二輪 H-25、第二十三輪 H-14/H-16 結案，第三十三輪共用 H-12
> 等級常數並將
> H-30 價格來源標為待證）** 與 15 列／17 個 BSS 位址旗標。RE 工具補正：C2S 有 **414 個數字 PID key**；發送紀錄為
> **950 筆 numeric-key＋4 筆
> `var:`＝954 筆**，其中 **825 靜態長度發送紀錄／954 筆總紀錄**；inventory 已知長度 **805/805** 一對一相符、另解出
> **20** 筆，0
> 矛盾／越界（`7072`=80B）；129 筆 symbolic/non-static lengths 中，54 筆 `6330/6343/6345` conditional sends 的分支長度已
> source-verified；其餘 75 筆非 conditional records 已全數逐案 source-reviewed（33 個數字 PID key＋2 個 variable-PID
> key，前
> 23
> 筆＋本輪新增 52 筆，0 筆待覆核）。所有 layout 保留 symbolic expression；PID `6382` u16 count
> local 的來源／上界及 runtime/server semantics 仍未證，source findings 不等同固定長度、runtime reachability 或 server
> contract；base S2C 獨立列出 **69 PID／70 actions**，與 501 layer/global PID 聯集 **523**；primary RTTI
> slot[43] 的 112 個 layer-family entries（含
> `CInterfacePopupSelect`）中，25 個有 direct-xref caller 證據、87 個未由 direct
> xref 證實（不代表沒有間接／runtime 路徑）；107 個
> unique target functions 皆有反編譯本文（其中 4 個 address 由多個 RTTI vtable 共用、5 個額外 class entries；25
> direct-base、71 empty、12 local PID 無 direct base、4 return-first-arg），另 11 個 functions 含 20 個 PID-specific
> runtime vtable routes；20
> 筆反編譯
> call expression 均以 handler `this` 讀 vptr 並作 receiver，可對照 20 個 unique owner-primary
> RTTI 靜態候選（本文皆存在），但
> runtime
> 動態型別／override 仍未證實；direct-call xref closure 到達 25/112，transitive-only 為 0，vtable／function-pointer
> edges
> 未涵蓋。**下一步**：優先做 **M-15 真實 Windows 客戶端實測**（創刪角、商城換裝、密碼房、整場比賽與 Result
> EXP 動畫 D-15/17、`6501` sender runtime
> 可達性與實際 payload 長度，以及 Game 隊伍聊天與 `/announce` 的實際 UI 顯示 D-16），再補 F-20／M-08 的 `8080/8082`
> 房卡詳情資料來源（不是
> `room_filter`）、M-19 ActionSlot 商品／裝配與自動配隊等分支（RE 已證明 `6880..6893`／`6897` 不等於 `6116.extra_slots`
> 擴槽購買；真正付費擴槽鏈仍待定位）及 M-16 四個 Special1／PCBang
> sender（`8053/8502/8506/8508`）與 M-18 其餘分支；五個原列社交／名單 PID 已依
> client source owner 分類，不推 server reply。

> **2026-12-05 PID `8740` parser follow-up**：目標版本 client
> sender 靜態長度為 0B；本地 server 僅允許空 payload，非空 body 記
> warning 後忽略，不回覆、不改狀態。Loopback 驗證 warning、no-reply、帳號／連線狀態不變，並接續
> `6008→6007`；audit/mutation guards 對帳
> code、測試與文件。這是本地 malformed-request policy，不代表官服 contract 或 stock-client runtime evidence。

> **2026-12-05 PID `6006/6016` parser follow-up**：目標版本兩個 static sender 都是無條件 4B
> zero；本地 server 僅接受精確 4B zero，malformed／非零 payload 記 warning 並忽略，6006 不回覆、malformed 6016 不發
> `6017`，合法 roster response 不變。Loopback 與
> audit/mutation guards 對帳 sender layout、handler、no-reply/state assertions 與文件。這是 local shape policy；官服
> request semantics 與 stock-client runtime 仍待外部證據。最終 warnings-as-errors suite **164/164**（44 smoke＋120
> RE）、audit tests **41/41**、`audit_coverage.py`、`compileall`、asset inventory、packet matrix、Lua lineage 與 TCP
> codec checks
> 通過；metrics **13,048 production lines／7,513 smoke lines**，F/M/D/H 仍 111 IDs／30 個非 ✅。
> **2026-12-05 PID `6200/7012` parser-boundary follow-up**：依 target-client static sender
> shapes（6200=0B、7012=4B）加上本地 exact-length guard；錯誤長度 warning/drop，不計入
> `finish_votes`。Loopback 覆蓋兩個 PID 的短／長
> malformed payload，並確認 no-reply、無 vote／timer、match 仍進行；合法 0B／4B flow 保留。`7012` 只驗長度，不驗 4B
> value。在 PID `8263` malformed-ACK loopback regression 後重新執行 warnings-as-errors 完整 suite **164/164**（44
> smoke＋120 RE；audit tests 41/41），`audit_coverage.py`、asset inventory、packet-matrix、Lua lineage、TCP
> codec、compileall／py_compile 與
> whitespace checks 通過；metrics **13,054 production lines／7,544 smoke lines**。`8263` target-client static sender
> 為 13B；本地 loopback 對 12/14B malformed payload 驗證 warning 仍回 0B `8264` ACK 且 match
> state 不變。這只記錄目前 local placeholder 行為，不證明官服接受規則或 stock-client malformed
> path；外部語義仍未分類。`6200/7012` 仍是依 target-client 靜態 shape 設定的
> local malformed-input policy，不證明 runtime reachability、stock-client 行為或官方 server contract；F/M/D/H 維持 111
> IDs／30
> 個非 ✅。
> **2026-12-05 F-43 fresh-login validation**：遠端 open-mode fresh `1003`／`15001` 預設拒絕，只有明確
> `--allow-remote-open-login` 才忽略密碼放行；有效 ticket/token `1003` re-auth 不受 gate 限制，`--allow-insecure-reauth`
> 仍是不同的
> `6385`／`1023` 政策。Python warnings-as-errors unittest **169/169**（44 smoke＋125 RE；audit 46/46）與 TypeScript
> typecheck／Bun **32 pass／0 fail／434 expect calls** 通過。Loopback／mocked-peer 與 in-memory tests 是 local policy
> evidence，不等同 stock-client/runtime 或官方部署政策。

> **2026-12-05 TypeScript strict channels-JSON parity follow-up**：補上 Python-compatible `--channels-json PATH` 與
> strict UTF-8／BOM、遞迴 duplicate-key、未知欄位、JSON integer-token、CP950/control、channel
> uniqueness/count/wire-bounds
> 驗證；`DEFAULT_CHANNEL_INFO`／`MAX_CHAR_LEVEL` 與 built-in table 共用，CLI-only path 於 server 建構前移除。Bun
> 1.4.5 全套
> **33 pass／0 fail／496 expect calls**、`npm run typecheck` 通過；Python/TS source audit 現掃 25 個 TypeScript
> files。這是
> local config parity，不證明官方頻道政策或 stock-client/runtime 行為，不改 wire format。詳見
> [08 章](08-audit-gaps-and-hardcoding.md)
> 與
> [09 章](09-open-items-and-evidence.md)。

> - **第四十七輪 `3407` client MD5 sender 雙路徑與日誌校正**：startup `sub_727FB0` 傳 `Login+452`（觀察值 0）；收到
>   `3408` 後
>   `sub_72BBB0` 才回報本地 MD5 比對通過數。Server 在已認證連線上僅記錄 client-supplied value，不實作 `3408`
>   response 或獨立驗證；`3407` 不在
>   `PRE_AUTH_PIDS`，startup sender 與 account-binding 的實際順序待 capture，因此不擴充 pre-auth allowlist。同步
>   `TCP_SEM`／TCP Appendices A/B、06／08／09 章與 server README；smoke
>   regression 鎖定已認證流程無回包、日誌不宣稱 pass，並維持未認證 `3407` 的
>   gate。M-13 仍為
>   🔶，未改 wire behavior。當輪驗證：smoke **34/34**、RE **62/62**、合併 **96/96**、`py_compile`、TCP codec、coverage
>   audit
>   與完整生成鏈均通過。
> - **第四十八輪 `3407/3408` 跨章措辭與證據邊界複核**：`docs/04` 舊表格將兩個 PID 籠統稱為 MD5 check，補成兩個不同
>   `3407` client sender、server
>   僅記錄且不獨立驗證、`3408` 為 client-side reader 且 server response builder 未實作。`docs/06` 原「不需要雜湊就不送
>   `3408`」沒有
>   runtime
>   證據；雖靜態 reader 證明 `cnt==0` manifest 會開 login
>   UI，不能據此證明完全不送 response 也可正常登入。現將省略回覆標為未證，`docs/09` M-13/M-15
>   明列
>   capture 比較條件。新增 audit cross-document guard 及 stale-claim mutation regression；不改 server／wire
>   behavior。驗證：smoke **34/34**、RE **63/63**、合併 **97/97**、`py_compile`、coverage／whitespace
>   audit 通過；完整生成鏈
>   hash
>   重跑結果待本輪驗證。

## Python server README history

> **目前範圍（第二十三輪後伺服器邏輯基準；第二十四至二十八輪為 RE／文件／測試補強；第二十九輪依 D-12 靜態證據補上本地
> item-lock 與本地 BP
> quote/refund 對齊；第三十輪修正
> C2S sender 長度分析；第三十一輪補證 client-side S2C 6070 op=3 gift-result UI branch；第三十二輪依靜態 sender
> callsites 加入 7064/7065 Game-only 固定長度 no-reply diagnostic
> handlers，不推測協定狀態含義；第三十九輪完成全量盤點、current-count/whitespace audit guard
> 與文件收口，未改 wire behavior；第四十輪交叉確認 M-13 `6895/6896` roster 資料流並新增兩個 RE
> regressions，未新增 server reply；第四十二至四十六輪重核
> issue register／生成報告並完成 129/129 symbolic C2S source review，保留 runtime／server contract 限制、未改 wire
> behavior；第四十七輪將 `3407` 診斷從誤稱「MD5 check passed」改為明確記錄未實作驗證並加入回歸；第四十八輪修正 `docs/04`
> 對 `3407/3408` 的過度概括，並將「省略
> `3408` 即可」改列未證假設；新增文件邊界 mutation regression，未改 server logic／wire behavior；第四十九輪移除
> `catalog.py` 重複 CP950
> 常數、明標
> `DEFAULT_ROOM_MAPS` 為私服政策並增加完整循環 loopback regression，未改 wire behavior；第五十輪 `catalog.py` 改共用
> `protocol.ROOT`、刪除重複 RE path bootstrap 並新增 AST mutation regression，未改 wire
> behavior；第五十一輪依 sender/caller
> 重分類
> M-16 五個社交／名單 PID 並加 payload／candidate-reader regression，不新增 handler；第五十二輪修正 docs/09 Table
> A 過時 61/241
> 摘要並加入
> coverage-audit mutation guard，未改 server logic／wire
> behavior；第五十三輪再掃工具原始碼並移除 analyze_tcp.py／str2pid.py
> 兩處無效空迴圈，保留 build_tcp_report 所需 XREFS，生成鏈 10/10 hashes 穩定，未改 server logic／wire
> behavior；第五十四至六十輪補強
> RE、資料解碼、稽核文件與 CLI 安全；第六十輪移除自訂停權理由 argv、共用 `DEFAULT_BAN_REASON`
> 並拒絕 NUL 密碼，未新增 handler／改 wire behavior；第六十一至六十八輪持續補強 KDF／credential、read-only
> audit、私服 map／starter／shop 設定與 mutation guards；第六十九輪重做
> open-issue／hardcoding／unimplemented cross-check，確認 29 個外部／runtime
> blockers 尚無新證據可結案，不新增推測性 handler／改 wire behavior；第十四輪 R14 功能保留）**：

> **完整缺失／有疑慮／硬編碼盤點**：以 [`docs/08`](../docs/08-audit-gaps-and-hardcoding.md)
> 為主索引。第三十九輪已將 F/M/D/H 表、Table A/B、RE
> inventories、handlers、回歸測試與 README／附錄交叉對帳；第四十輪核對 M-13 `6895/6896`：四個 `6895`
> sender 均為 0B，四個 `6896` bindings
> 中三個依本地 roster 逐筆讀取動態欄位且無長度檢查，另一個 VSLobby handler 是獨立 4B 雙 i16
> reader，證據不足以合併格式或新增 server reply；第四十一輪修正 P2P tokenizer 的 IDA pseudo-function
> quote 誤解析並重生附錄 C，`1300` loop layout 對帳一致，`6501` 25B sender／22B reader
> discrepancy 與靜態孤立候選狀態仍未結案。可由程式碼與協定證據安全完成的主鏈均已有實作／loopback 回歸，
> 其餘保留為有界降級或待證，未依 PID 鄰近關係猜造 server
> reply。最新分類：F 42 ✅／1 🔶；M 5 ✅／11 🔶／3 ⚠️；D 12 ✅／1 🔶／6 🔍；H 23 ✅／5 🔶／1 ⚠️／2 🔍；clientoption/BSS
> 15 列／17 位址。 另新增 H-31：根目錄
> `Option.ini` 有明文 updater credential 欄位與 `http://` scheme；hash-pinned launcher disassembly 已證明靜態讀取
> `[PATCH]` keys，但 runtime／network use、有效性與服務狀態未知；不作外網探測，詳見 docs/08
> §3 與 docs/09。C2S 有 414 個數字 PID key、950 個 numeric＋4
> 個
> `var:` 發送紀錄（共 954；825
> loop-aware 靜態長度、inventory 已知長度 805/805 一對一相符，另解出 20 筆；舊 813 為粗鍵 join 多算 8 次，已撤銷）；共有
> 129
> 筆 symbolic/non-static C2S lengths，其中 PID `6330/6343/6345` 54 筆 conditional sends（18 個 sender templates）的
> 16/17B、15/16B、15/16B 分支長度已 source-verified；其餘 75 筆 non-conditional
> records 亦已全數 source-review（33 個數字 PID key＋2
> 個 variable-PID key；23 筆既有＋52 筆本輪，0 筆待覆核）。全部 129 筆 layouts 均保留 symbolic
> expression，非單一固定長度／server contract；PID `6382` u16 count local 的來源／上界以及 runtime/server
> semantics 仍未證；112/414 個數字 PID 有 handler、302 無 handler，另有動態
> `on_32118`（合計 113 個 `on_*`）；Table A 主流程 56／周邊 246（第五十一輪將 6426/6428/6486/6501/7105 依 sender 所屬
> ClubManage/UserList/CreateChar UI source 重分類；302 個未處理 handler 差集不變），Table
> B 保守列出 41 個記錄／no-op／政策／降級
> handler／fallback branch。`ServerConfig` 67/67 欄接線。第四十四輪新增 54 筆 conditional C2S length source
> regressions／Appendix 對帳，未改 server runtime 或 wire behavior。驗證：server smoke 34/34、RE regression 34/34、合併
> 68/68、`py_compile`、`audit_coverage.py` 均通過；audit 另檢查 `docs/`、`server/`、`tools/re/` 的 51 個 authored
> `.py/.md/.json` 檔，無行尾空白。原始 client assets／source-exact RE
> data 不做 whitespace 正規化；此結果不宣稱全 workspace
> 每個檔案皆無尾端空白。第四十五輪新增 23 筆 symbolic C2S source-review
> regressions／Appendix／coverage 對帳，總數為 77/129 已覆核、52
> 未逐案重判，未改
> server runtime 或 wire behavior；第四十六輪完成其餘 52 筆，使 129/129 symbolic records 均有 source-review
> coverage，PID 6892 caller／stack-offset regression 亦已納入。第四十八輪交叉文件稽核後驗證：smoke 34/34、RE regression
> 63/63、合併
> 97/97、`py_compile`、TCP codec self-test、coverage audit 與 authored whitespace scan 通過；docs/04 與 docs/06 的
> `3407/3408` 說法已用
> source-backed boundaries 和 mutation regression 鎖定。第四十九輪更正 PID `6382` sender branch 附錄／source
> regression（callback operation 13；非 0→6387、0→6382，count source/bound 未知），移除 `catalog.py` 重複 `ENCODING`
> 並共用
> `protocol.ENCODING`；H-27 保留 `DEFAULT_ROOM_MAPS` 為私服政策，full-cycle test 不代表官服地圖池。第四十九輪驗證：smoke
> 34/34、RE regression 64/64、合併 98/98、`py_compile`、TCP codec self-test、coverage／authored whitespace
> audit 通過；完整生成鏈
> 10/10 SHA-256 重跑穩定。第五十輪再收斂 `catalog.py` 的 repository-root／RE path bootstrap，加入 AST mutation
> regression；第五十一輪逐項核對
> M-16 九個原列 PID 的 sender／payload／candidate reader，僅保留四個創角 PID，加入分類與 mutation audit；server smoke
> 34/34、RE regression 65/65、合併 99/99。最新生成 hash 與 audit 結果見 docs/08、docs/09。第五十二輪全量重核後將 docs/09
> §3 過時的 61/241 修正為
> 56/246，新增 current-count／Table A reference mutation guard；完整生成鏈 10/10 SHA-256 穩定，server smoke 34/34、RE
> 65/65、合併
> 99/99、py_compile、codec、coverage、51-file whitespace audit、77-target Markdown link/anchor scan 與
> `git diff --check` 通過。未改 wire behavior；真實 Windows/Wine、官服地圖池、官方商城／賽事資料與其他 wire/runtime
> semantics 仍待外部證據。第五十三輪重掃
> Python
> 原始碼未見空函式／空迴圈或未完成 handler，已刪除兩處 RE 工具空迴圈 placeholder，完整生成鏈 10/10
> SHA-256 穩定、`str2pid.py` CLI smoke 通過；全套
> 99/99
> 測試與其餘 audit 重跑通過。第五十四輪擴大 Table B 複核並補列 `6197/8740`、`20000/6121/8213/7051` 與 `6105 kind=5`
> fallback；AST coverage guard 鎖定全部靜態 log-only handlers 及固定回覆／placeholder rows。Table B 為 41 IDs／34
> rows；目前 server smoke 34/34、RE 67/67、合併 101/101。第五十五輪再以 audit guard 把五個 Table B fallback rows 對應到
> `test_smoke.py` 的實際 loopback assertions，並加入 mutation regression；29 個非 ✅ issue 與 41/34 Table
> B 基線未變，沒有新增 handler 或改 wire behavior。第五十八輪新增一般使用者內容日誌最小化 guard；RE regression
> 69/69、合併 103/103。 第六十一輪 H-23 加入 PBKDF2 max-work bound、strict CP950 credential encoding 與 salt/hash
> exact-size checks；完整回歸 smoke 34/34、RE 72/72、合併 106/106。第六十二輪新增
> `audit-passwords` 部署端唯讀存量預檢（只讀聚合、拒絕 missing/non-regular path、WAL 資料不變；SQLite 可能建立缺失的輔助
> `-shm` index）；第六十二輪驗證為
> server smoke 35/35、RE 72/72、合併 107/107，沒有新增封包 handler 或改 wire behavior。第六十三輪 H-27 保留既有
> `DEFAULT_ROOM_MAPS`
> 作相容私服政策，新增非空／唯一／signed-i16 驗證的 `--room-maps ID[,ID...]` 覆寫及雙向 loopback
> regression；第六十四輪修正目前 map 不在循環時的方向性
> fallback：向右選首項、向左選末項，且覆蓋後續正常步進。靜態 `6040` sender 只證方向 ±1，預設清單仍不是官服 map
> pool 證據，H-27 維持 🔶。coverage audit 與
> mutation regression 對帳 code、smoke、docs/07／08／09 及設定摘要；第六十五輪 H-03 將 starter type／position／height
> 設定化並覆蓋同步／非同步新帳號、持久化空帳號 auto-create/no-auto 與高度正規化；
> 私服模板及高度容忍仍待官方／stock-client 證據。本地完整 suite 最新結果為 server
> smoke 35/35、RE 78/78、合併 113/113；H-03 未新增 handler／封包欄位，M-16 height 值改寫限於私有未驗證 normalization
> policy。 第六十八輪 H-30
> 僅新增可選私服 per-item policy JSON
> overlay：loopback 覆蓋商品／技能交易及嚴格拒絕路徑；未列值沿用公式，官服價格／需求門檻仍待證，未改公式或 wire
> behavior。第七十輪
> H-02/H-20 嚴格驗證 `--channels-json` 的 duplicate／未知 root keys、欄位型別、strict CP950/control name 與 i32/u16/u8
> wire bounds；loopback、JSON-loader regression 及 coverage mutation guards 通過，合法 78B channel
> entry 不變；該輪完整 suite 116/116（36 smoke＋80 RE）。D-18② remote `6385` 現為 non-loopback
> default-deny，`--allow-insecure-reauth` 僅讓單一
> pending-account 情況 opt-in 通過，多帳號仍 fail-closed；這是風險緩解而非身份認證，0B sender identity
> gap 在 opt-in／loopback
> 仍存在，且該旗標也開放 non-loopback tokenless `1023` fallback。前一輪完整 suite 128/128（39 smoke＋89 RE；合併
> 128/128）、`compileall`、TCP codec self-test、`audit_coverage.py` 與 warnings-as-errors 測試通過；新增 32109 4B
> stale-sequence sentinel regression，seq=0 fallback 不會完成 SPEED gate，完整 8B zero-peer report
> 仍可接受。這些是本地／loopback
> 驗證，非外網或 stock-client 證據。`ServerConfig` 67/67；F-43 closeout 後共 112 個 F/M/D/H IDs、30 個非 ✅
> issue，未改合法 wire format
> 或官服政策結論。2026-12-05 F-28 storage follow-up：sync／async dirty-write retry（保留 auth retry
> mode）、snapshot/write serialization 與 shutdown worker drain 已實作；最新 server smoke 41/41、RE
> 90/90、合併 131/131，7 個 production modules 12,050 lines；storage failure-injection regressions include `save_now()`
> and ordinary immediate retries, synchronous/asynchronous partial multi-account batch dirty restoration/replay,
> auth-dirty preservation, cancellation and shutdown drain. 最新 F-42 驗證 snapshot：`server.test_smoke` 43/43、RE
> 94/94、合併 137/137；7 個正式模組
> 12,323 行、`test_smoke.py` 6,931 行、`ServerConfig` 66/66。65,535 是 encrypted frame u16 length-field
> 的表示界線，不是已證實的官方
> payload acceptance maximum。 2026-12-05 15001 認證修正回歸：warnings-as-errors suite `server.test_smoke` 43/43、RE
> 回歸
> 96/96、合併 139/139 通過；`15001` 197B/@86 account/@127 password 是 client 靜態證據，loopback 不構成 stock-client
> runtime
> 證明；靜態 caller chain `sub_72A910`→`sub_727FB0`→`sub_728EC0` 已複核；virtual dispatch/runtime reachability
> 未證，M-15
> capture 未完成。另以完整 index→inventory→TCP/P2P→Appendix→packet-matrix→codec 生成鏈重跑兩次，第二次後 11/11 artifacts
> SHA-256
> 穩定；首輪更新 `tcp_layouts.json` 與 TCP C2S/S2C 附錄，詳見 docs/09。2026-12-05 Lua source／bytecode static
> follow-up：docs/11
> 加入 71 `.lua`／32 `.lub` embedded-name 對照、content fingerprints 與 115 TODO
> marker 的逐情境／流程複核；只作靜態盤點，未編譯 Lua、未改
> server/wire behavior。latest F-43 `-W error::ResourceWarning` unittest：server smoke 44/44、RE 125/125（含 13 個
> client-asset inventory tests、3 個 audit/crosswalk-scope regressions、3 個 TypeScript source-shape scan
> regressions 與 audit tests 46/46），合併 169/169；coverage audit 遞迴掃描 38 個 Python 與 24 個 TypeScript
> files，heuristic TypeScript lexical scan 只排除常見 markers／empty stub shapes，不是 TypeScript
> parser 或需求完整性證明；本輪 Chapter 13 static crosswalk 新增三組 reader/caller examples，audit/mutation
> regression 鎖定 exact／case-only／absent／dynamic 與
> runtime boundary；client-asset JSON/Markdown
> regenerated，`asset_inventory.py --check`、`audit_coverage.py`、`compileall`、TCP codec、packet-matrix 與 Lua lineage
> freshness checks
> 通過。Inventory remains metadata/signature-only, emits no payload, and does not prove a complete
> historical/official/runtime asset set or PAK mount precedence.

第五十六輪修正 catalog 商品 BML parser：解除 XOR 後先用 CP950 解碼再交 XML parser，保留 malformed asset
fail-closed；`test_r13_itemshop_and_myitemshop` 現逐一解析 212 個商品 archive 的 9,479 個 BML、鎖定 CP950 非 ASCII
regression／唯一 malformed 例外，並驗證三份 shop-table headers 無價格／需求等級欄。唯一 malformed entry
`item50.pak:i2216173.bml`
沒有商城名稱列；商品／技能 catalog 仍為 2,133／232。H-30 未結案；最終完整 suite
101/101、compileall、codec、coverage、whitespace 與
Markdown link/anchor scans 通過，無 wire behavior 變更。

第五十七輪延伸 F-17 安全複核：移除 `on_1003`／`on_1023` INFO log 的 raw bearer `session_token`，以及握手成功時的
`skey/ckey` 明文輸出；只保留
token-present 布林診斷。`test_p1a_preauth_gates_handshake_and_limits` 用 loopback log capture 驗證 probe token、key
欄位均不出現在 log；`dispatch` 的未知 PID 日誌不再 dump 前 64B payload；loopback log
capture 同時斷言真實握手 key 與 opaque payload bytes
未出現在輸出。`audit_coverage.py` 全掃 server modules 的敏感欄位 AST guard，加 token/key/raw-payload/docs 四種 mutation
regression。未新增 PID handler、未改 wire behavior，29 個非 ✅ issue 維持；完整 suite
102/102、compileall、codec、coverage 與
whitespace audit 通過。

第五十八輪再盤 server log callsites，將 user chat／whisper／`/announce`、GM `/ban` reason 與 room/team
titles 改為只記路由及字數
metadata。Smoke log-capture 保證 chat body wire delivery 不變但 sentinel 不進 INFO log；`audit_coverage.py` 新增
AST/mutation checks。帳號／角色／連線 label 等運維 metadata 仍可能記錄，不等同匿名化；管理 CLI 當時仍接受明確
`--password`，第五十九輪已移除該 argv
入口。第五十九輪預設以 getpass 二次確認，自動化只接受非 TTY `--password-stdin`；POSIX
AccountStore 將 DB/WAL/SHM 限制為 owner-only `0600`，測試從 0644 起始權限驗證。`audit_coverage.py`
增加直接別名／簡單轉換 taint checks 與 mutation regressions。完整 smoke＋RE suite **103/103**（34+69）、compileall、TCP
codec、coverage、10/10 generated hashes、53-file whitespace 和 80-link Markdown checks 通過；29 個未結案 blocker、wire
behavior 不變。Windows ACL、備份與 shell pipe 上游仍由部署者負責；不宣稱匿名化或實機驗證。

第六十輪移除管理 CLI 自訂停權理由的 `--reason` argv 入口；不指定理由時使用共用
`protocol.DEFAULT_BAN_REASON`，自訂值限非 TTY `--reason-stdin`，並拒絕空值／NUL。另將遊戲內 `/ban`
與登入停權 fallback 統一到同一常數，`password_bytes()` 對含 NUL 密碼 fail
closed；測試覆蓋預設／自訂理由落盤、TTY／空值／NUL 拒絕、共用預設及 duplicate-literal mutation guard。最新 full suite
103/103，compileall／TCP codec／coverage、10/10 generated hashes、80 個本地 Markdown targets 與 52-file authored
whitespace scan 均通過。29 個非 ✅ issue 不變，未新增 handler／改 wire behavior；Windows
ACL、備份副本與 stdin 上游風險仍屬部署邊界。

第六十一輪再查密碼 KDF 的設定、hash／verify 格式、伺服器 config 與管理 CLI：新增 `MAX_PBKDF2_ITERS=1,000,000`
本機資源上限，低值仍夾到 1,000、超上限在開
DB／進服務前拒絕；verify 對不合規 iteration（舊帳戶低於 1,000 或高於 1,000,000 均拒絕）、salt≠16B、digest≠32B
fail-closed；需以
`server.storage passwd` 管理者重設，沒有自動降級。密碼只接受 strict
CP950、≤32B、無 NUL，避免管理端把無法編碼字元靜默折疊成 `?`；此處不改合法 client wire
credential。加入 hash/verify／config／兩種 CLI／format／非 CP950／max-work regressions 與 AST mutation guard，並更新
H-10/H-23
文件。這是本機 KDF／資料格式防線，不等於登入速率／連線數限制；公網部署仍需邊界限流。完整 suite 106/106（smoke 34＋RE
72）；本輪完整生成鏈 10/10 SHA-256 穩定、TCP codec
與 coverage audit 通過，15 份 Markdown 的 46 個本地 path/anchor 及 52 個 authored text files（含
`.gitignore`）whitespace scan
全通過。F/M/D/H 非 ✅ blocker 仍 29，未新增 handler、未改合法 wire 行為。

第六十五輪 H-03 將 auto-starter 的 type／position／height defaults 設為可配置：共用 protocol
constants，`ServerConfig`／`main()` 和
`--default-char-type`／`--default-char-position`／`--default-char-height` 60/60 接線並做嚴格 bounds 驗證。同步／非同步
auto-create 涵蓋新帳號及開啟 auto-create 時載入的持久化空角色帳號；`--no-auto-create-char` 兩條路徑都保留空槽，M-16
explicit Win8/Win9
建角仍只採
client 提交的欄位。M-16 height normalization 對 `120..220 cm` 作本地輸入容忍後夾至 `160..200 cm`，無效值回退 `180`。新增
loopback／storage／CLI tests 與 H-03 AST/documentation audit＋mutation regressions。`1/0/180` starter defaults
和身高容忍均為私服、未驗證政策，不是官方預設或 stock-client 相容證據；H-03 維持 🔶。全套 **111/111**（35 smoke＋76
RE）、`compileall`、TCP codec、coverage audit 與 RE 生成鏈驗證通過；沒有新增 handler／封包欄位，M-16
height 值改寫限於明列的私有未驗證 normalization policy。

## Round-by-round implementation notes formerly embedded in server/README.md

> Dated implementation notes retained for traceability. They record historical scope and test snapshots; consult Chapter
> 08/09 and the current server README for present status.

> 8. **R14 P2／M-19 精選主鏈與設定收口**：共用頻道房間排序及頁碼／游標切片；新版列表 `3001→3002` 支援四個 filter
>    index（0=全房頁碼、1=候房游標、2=篩選全房游標、3=篩選候房游標；1/3 wait-only），每個 `3002` frame 後收
>    `3450{kind+1}` ack；新版建／進房
>    `3007→3008`、`8029` 新 tab 改安全刷新 `3002`，球隊 kind=1 不收一般房 increment，嚴守 D-19 不向新版頁籤送
>    `8002 subcmd=0`。Room quick-bag `5060→5061` 只允許非比賽中的穿／脫，外觀以 `6017 op=1` 刷新；房長觀戰 `8750→8751`
>    並同步 `8024 @92`（不從 `6018/8023` 反推
>    `8751`）；`6040{0}` 靜默 no-op。商城 GM op=1/4/5 即時補 `5002 type=3`、`6077`＋`6011`；另加入
>    `--channels-json`（1..10
>    筆驗證）、`--initial-bp/--initial-sp`、統一 45 級上限與 account UID floor。
> 9. **第十六輪 M-19 ActionSlot 只讀降級＋S2C reader
>    位移修正**：`6880→6881{i32 count=0}`、`6886/6888/6890→6887/6889/6891{u16 count=0}`、`6897→6898{i16 status=0}`
>    僅回空目錄／持有清單狀態，不購買、不裝卸且不改 `6116.extra_slots`；`6882/6884/6892`
>    交易仍未實作。修正
>    `analyze_tcp.py` cast-before-pointer-add，重產的 55 個 handler binding／19 個 PID 對帳中，`6883` count 從錯誤 `@16`
>    回到
>    `@4`；byte `@16` 是 handler 搜尋的本地 44B 商品 row，不是 payload。`6885/6893` 實讀最小長度為 10/9B；全量 smoke
>    33/33 與 RE regression 17/17 通過（`test_analyze_tcp` 11/11、`test_switchwalk` 3/3、`test_text_sidecars` 3/3）。
> 10. **第十七輪 F-19／S2C 動態長度報表收口**：確認 Room 雖無自有 `6077` binding，通用 `CInterfaceLayer::sub_5E77E0`
>     仍會先呼
>     `sub_5ECE70`，其 `6077` case 進 `sub_5F5110` 更新本地 CharManager SP/BP；GM `40001 op=4/5` 存檔後因此補送
>     `6077{0,sp,bp}`，Room `40000` 回執與完整 `6011` 仍不提供。回歸涵蓋 wire 順序。S2C 報表不再把 symbolic read
>     bound 當零：`6883` 為
>     `5+v36*6`，Appendix B 保留全部 104 個動態公式；smoke 33/33、RE regression 17/17（`test_analyze_tcp`
>     11/11、`test_switchwalk` 3/3、`test_text_sidecars` 3/3）、coverage audit 與 `py_compile` 通過。

> 11. **第二十四輪 M-19 ActionSlot client-flow 補證**：完整 `sub_769B10` 確認 6892 為
>     `{u8 selector@0, u8 button flag@1, i32 action id@2}`；selector 1 另帶
>     `u8(++v14)@6`（7B），其他 selector 為 6B。Equip 傳 flag 1；若 selector 1，slot byte
>     由首個空標記決定。Remove 傳 flag 0，radio index 5–9／15–19 對應 selector 1／2，selector
>     1 的可見 index 轉成 wire 值
>     1–5。`6887`
>     持有列表圖示為 `ActionSlot/a<id>.png`；`6889/6891` 裝配列表為 `ActionSlot/as<id>.png`，`ActionSlot.pak`
>     內兩種各有 150
>     張、ID
>     集合一致。這些只確定 client UI／sender 路徑，不視為服務端持有／裝備狀態、交易成功或 count 上限；`6887`
>     `2+9N`、`6889/6891` `2+8N` 是 reader
>     下界。仍無商品／價格／付款與逐角狀態資料，維持既有空狀態查詢，不新增購買／裝卸成功 handler；RE
>     21/21、audit／compile 通過，M-19 targeted smoke 1/1。
> 12. **第二十五至二十七輪 D-15／M-17 靜態補證；第二十八輪 regression 可重現性修復**：進一步追蹤 `7052`
>     的靜態 dispatch、Result layer lifecycle callback 與 selector 1/2 parser 的最短讀取下界，仍未證明 getter 的 runtime
>     vptr 對應或官方 payload layout；`on_7051` 保持 0B placeholder，沒有把未知協定猜成已實作。sidecar
>     regression 現直接從 `text_data.pak` 讀取 9 張原始文字表並於 temporary directory 驗證
>     strict decode／round-trip，不再依賴被忽略的 `tools/re/extracted/`；合併 server＋RE suite 54/54、`py_compile` 與
>     coverage audit 通過。
> 13. **第二十九輪 D-12 MyItemShop item-lock 與本地報價對齊**：根據 `6066 d12` 的 UI 分支、command 28
>     sender 與 6213/6214
>     靜態路徑，新增
>     `OwnedItem.locked` 持久化（schema-v2 舊五欄 JSON 預設 false）、`on_6213` `{uid,item_code}` 驗證／one-way
>     lock／`6214{0}`，並允許 MyItemShop／Room quick-bag 成功後觸發的 `6065` refresh；6066 d12 回傳鎖定狀態，6069 op=4
>     阻擋鎖定物品出售。本地
>     d8 使用與退款一致的 `ShopItem.sell_bp`，不推論官服 payout 公式；實機 Windows UI 與 stock policy 仍待 M-15。
> 14. **第三十輪 M-11 PID 6069 sender 長度回歸**：ItemShop `sub_6CC280` 自購 `6069` 確認為
>     `17+4*i`（最多 12 個 DWORD、至負
>     sentinel
>     前），PopupPresent `sub_7BAC50`／`sub_B07BA0` 則是獨立 `55+4*count+text_len`；新增兩個 analyzer
>     regressions 並重生 TCP layouts／附錄。`6073` 七筆固定 4B `{0}` UI sends 與送禮 client route
>     `6093→6094→6079{3}→6080` 分開記錄；server gift transaction/reply 仍未證實，server handler behavior unchanged。
> 15. **第三十一輪 M-11 PID 6070 op=3 gift-result client reader 補證**：ItemShop `sub_6D7CB0` 的 S2C chained reader
>     在共用欄位後讀取 `u8 result + char[15]`；結果碼 0..6、`v314==11`／`-30` 分支及
>     `0x17`／state==1 額外 DWORD 均加入 source regression。`CInterfaceLayer_Item::sub_AF7170`
>     獨立讀取相同 byte+15B 形狀，並映射同一訊息 family。更新
>     `TCP_SEM`、Appendix、審計與
>     server 說明；`tcp_layouts.json` 的 chained lower bound 不完整，不作完整長度解讀。這證明 client-side result UI
>     path，未將其綁定至
>     PopupPresent `6069` sender，也未推定成功條件；server transaction behavior unchanged。驗證：smoke 33/33、RE
>     24/24、合併
>     57/57。

> **2026-12-05 clientoption static-entry follow-up**: Whole-file `objdump` direct-call/branch scan found no direct
> transfer into `sub_5C8FB0`'s body; its normal WinMain entry jumps from `0x005C8FB4` to epilogue `0x005C9E78`, skipping
> all 119 `GetPrivateProfileIntA` calls. No absolute dword pointer to the function span appeared in non-`.text` PE
> sections. Computed/indirect entry, runtime profile reads, effective flags and final global values remain unverified.
> Earlier “stock clientoption all-zero” wording is retained only as historical deployment assumption, not as a runtime
> conclusion; see [Chapter 13 §4](13-protocol-asset-coverage-map.md) and the revised H-26 discussion.

> **2026-12-05 clientoption flag-evidence validation**: The PE import-table guard verifies `GetPrivateProfileIntA` at
> expected IAT `0x0106D16C`, alongside the `_initterm` invariant; this remains static artifact evidence only. The
> Ready-policy AST guard pins the `False` default, `store_true` opt-in, and all-client runtime-confirmation CLI
> guidance; no stock `.opt` values are assumed by the test comment. Final local checks passed: warnings-as-errors
> registered Python suite **172/172** (44 smoke + 128 RE; audit tests 49/49), supplemental archive tests **7/7**, Python
> compilation, TypeScript typecheck, Bun 1.4.5 **35/35** (520 expectations), full coverage audit,
> packet-matrix/Lua/asset freshness checks, TCP codec self-test, and authored-whitespace scan (67 files). Re-running
> `gen_docs_tables.py` left all three TCP/P2P appendices SHA-256 stable. The evidence boundary is unchanged: no
> effective client flags or runtime `m_Readybutton` value was established; computed/indirect entry and later writes
> remain unverified; the server cannot inspect local `.opt`; `--require-ready` remains gated on runtime confirmation for
> every client.
