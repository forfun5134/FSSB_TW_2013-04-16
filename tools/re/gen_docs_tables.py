#!/usr/bin/env python3
"""Generate Markdown packet appendices in docs/ from tcp_layouts.json & p2p_layouts.json.
Run AFTER build_inventory.py / analyze_p2p.py / build_tcp_report.py.
"""
import os as _os, sys, json, re
from collections import defaultdict
HERE = _os.path.dirname(_os.path.abspath(__file__))
ROOT = _os.path.dirname(_os.path.dirname(HERE))
DOCS = _os.path.join(ROOT, 'docs')
sys.path.insert(0, HERE)
from cparse import FUNCS, BODIES, ADDR2IDX
from analyze_p2p import norm_lsig
from c2s_length_audit import compare_c2s_length_records

with open(_os.path.join(HERE, 'tcp_layouts.json'), encoding='utf-8') as f:
    TCP = json.load(f)
with open(_os.path.join(HERE, 'p2p_layouts.json'), encoding='utf-8') as f:
    P2P = json.load(f)
with open(_os.path.join(HERE, 'inventory.json'), encoding='utf-8') as f:
    INVENTORY = json.load(f)

# Manually verified semantic annotations (see docs/02, docs/04, docs/05 for VA & line evidence)
TCP_SEM = {
    10: ('C->S 握手請求（明文，len=0）', '已驗證'),
    11: ('S->C 握手金鑰（明文，len>=16；skey/ckey XOR）', '已驗證'),
    12: ('C->S 握手確認（明文，len=0；之後啟動加密）', '已驗證'),
    2: ('C->S 內部 UI 觸發（replay/observer camera guide 字串）', '部分'),
    1003: ('C->S 登入（sub_7117B0/5F5330：246B；@0 acct[41], @70 char_name[15], @85 pw[33], @151 ticket37[37], @188 ver[16], @205 local_ip[16], @225 session_token[21]；M-14 `register` 模式首次登入以 PBKDF2-HMAC-SHA256 綁定 @85 密碼，之後密碼錯誤回 1004(-3)；P1-A 起每次密碼登入輪替 ticket37+session_token 並清除舊 redirect，僅攜帶 ticket/token 才走 Slot B/C interlock，純密碼不搶 redirect F-17/F-29）', '已驗證'),
    1004: ('S->C 登入結果（Login 72AF20 L396415：成功 77+8*cnt B，@4 session_token[21]→mgr+5602，@39+8i (ch,load)×cnt，@39+8n ticket37[37]→mgr+1527；Channel 20B / Lobby 8B，見 docs/06 §3。失敗 4B {i32 code}：-2=T_MSG_NET_003 重複登入並斷線、**-3=T_MSG_NET_008 認證/密碼錯誤**、-11=T_MSG_NET_005 版本不符、-31=NET_048、-51=NET_044、**-50=132B {@4 char[128] 自訂訊息，M-14 停權通知用}**、其他=T_MSG_NET_004 登入失敗）', '已驗證'),
    1023: ('C->S 回 Slot A 重連（sub_7117B0 a2=0：230B；@209 session_token[21]，其餘同 1003 前 205B；P1-A 起 redirect 過期後僅認當次 session_token 不認舊 ticket37，且入口即 refresh_acl 查停權 F-17/F-25）', '已驗證'),
    1024: ('S->C 二階段認證結果 UserCertResult2（{i32 res} 4B；0 成功推入 Lobby 層）', '已驗證'),
    1031: ('C->S Slot C 換服重認證（172B；已核可達 sender `005FC500`/`00620B10`/`00A71F70` 均在 `m_Hsserverinterlock` 路徑組包；Channel/VSLobby 的 `6082` handler 分別經 `620760→6208C0→620B10`、`A60CD0→A72F90→A71F70`。`A8DCE0` 也呼叫 `A71F70`，但 `show.py` direct callers=0；以 `pe.SECTIONS` 正確映射的全部 raw-backed PE sections 未找到其 VA `00A8DCE0`／RVA `0068DCE0` 指標，`.text` 無 E8/E9 rel32 CALL/JMP 指向該入口；`vtable.py` 抽出的 569 張 RTTI vtable 也無此 entry。這只排除上述靜態引用型態，計算／runtime dispatch 未排除，執行可達性未證。Server 僅對 fresh connection 上通過 redirect/current-ticket 驗證的 Slot C re-auth 回 `1024`；已綁定 session 的 `1031` 忽略，不建角、不送 `1032`。真實創角只走 M-16 `8716/8051/8043/8036/6201`。', '部分'),
    1032: ('S->C `1032` 為 layer-scoped dispatch，非真實創角主鏈回覆：Channel `00617160` case `0x408`→`006209D0`（4B `{i32 res}`；0 開 Win4，非 0 呼叫 `C6E5C0`）；VSLobby/Logic `00A60CD0` 亦有 `1032` case→`00A71E80`，`res==0` 另走 `9220`/C->S `9100`/UI command，非 Channel 創角行為。Server 不再以 `1031` 回 `1032`；真實創角使用 `6201→8037{2,rc}`。', '部分'),
    1302: ('S->C 通知（Global 5F5080 直接 return，不讀 payload）', '已驗證'),
    1501: ('S->C 伺服器/分流清單或入場回應（u32 res @0, u32 @4）', '部分'),
    1502: ('S->C 入場/認證相關（u32 res @0；T_MSG_ENTH_012）', '部分'),
    1503: ('S->C 入場/認證相關通知（T_MSG_ENTH_013）', '部分'),
    1504: ('C->S 入場/認證相關請求（len=0）', '部分'),
    3001: ('Client source only: `sub_713560` / `sub_713B10` branch on list selectors and `button_Filter_new`; the two cursor paths keep separate symbolic expressions, with source-local branch-dependent stack endpoints. No runtime reachability or server response/contract is inferred.', '部分'),
    3003: ('C->S 邀請球局回覆（ui_pop_invite）', '部分'),
    3012: ('S->C 球局邀請（T_MSG_MATCH_003 "%s邀請您到%d球局"）', '已驗證'),
    3407: ('C->S 版本檔案 MD5 client value（4B：startup `sub_727FB0` sends `Login+452`，post-3408 `sub_72BBB0` sends locally matched count）；server 僅記錄、不獨立驗證', '已驗證'),
    3408: ('S->C client-side 版本檔案 MD5 manifest reader（{u32, u32 cnt, cnt×(char[51]+char[33])}；cnt=0 直接開 ui_login）；server response builder 未實作', '已驗證'),
    4001: ('C->S 離開房間回大廳（8B {is_mode5, 0}，Room 8123D0 / Result button_golobby 8043B0 L490726 / **Game button_exit 934870 L628520 送 {1,0}**）→ 統一回 **S->C 4002{0}**（Room 與 Game 皆有 handler，F-36）', '已驗證'),
    4002: ('S->C 離開回大廳結果（4B {i32 res}；**Room 與 Game/Result 雙層通用，F-36**：Room 80D250 L494251 將 4002(0xFA2)/8008(0x1F48) 同綁 81AE40；Game A28430 **L744072 case 4002** → vtable+332 **982FE0** L665324 清 Room 單例並對 window 60 投 event 39 → 933F60 L628231 → **936830** L629313 清三層並推入真實 BackGround[14]+Lobby[2]，無 8064 的 NULL 崩潰；0 回 Lobby，1 彈 MATCH_060）', '已驗證'),
    4003: ('Room `/invite` at `sub_825E40` L506129 is 19B `{i32 mode @0, char[15] target @4}` with sender values 0/1/2; the local route degrades it to a `5002` whisper. PID 4003 also has distinct 15B and other 19B sender records (including mode 4); their semantics are not inferred or routed as this slash command.', '部分'),
    4006: ('S->C 房長踢人廣播（30B {char[15] kicker, char[15] target}，8306A0；被踢者自動送 8007，Lobby 無 8008 handler，伺服器勿預先推 8008）', '已驗證'),
    5001: ('C->S has 8 send sites with distinct wrappers: common text layouts count bytes before NUL; `8A8E60→8A8EC0` Tournament types 4/7/12 count the NUL; `69C790` emits fixed 8B type 6/13 control data. `5E8D70`/`6A3150` direct callers supply the optional 15B target only for type 3. Server tags and drops the unsupported Tournament variant to prevent numeric-type cross-routing. Static caller/layout evidence is not runtime reachability or a server contract; see 06章.', '部分'),
    5002: ('S->C 聊天訊息（Lobby 70C350（渲染 0/12/2/3 等，含 v60==12 分支）/ Room 819DD0（9 房間/4 隊伍/2 社團）/ 商城四層（**僅渲染 type 2/3**，type 5 只多讀 4B 不渲染）/ Game 97C940（D-16）：{i32 type, u8 gm, [u32 僅 type==5], char[15] sender, u32 len, char[len+1] text}；P1-A 起 fs_server 以 truncate_cp950_bytes 截斷至 ≤999B 不留懸置 Big5 首碼 F-21）', '已驗證'),
    5503: ('C->S /kick（15B char[15] target）：**Room** 825E40 L506192 限房長 → 廣播 S->C 4006；**Lobby** 702D30 L380982 限 GM/PCBang（本地查 sub_445880()[63]）→ 伺服器驗 GM 後系統提示＋斷線（**Lobby 無 4006 handler**，F-38 前曾被 STAGE_ALLOW 誤丟）', '已驗證'),
    6006: ('C->S 4B {i32 0}（7120E0；非角色列表，角色槽走 6134/6099）', '已驗證'),
    6007: ('S->C 頻道列表（6321D0：{i32 tab, u32 cnt, cnt×78B}；每筆 max_load@49>0 且 is_open@63!=0 才可點）', '已驗證'),
    6008: ('C->S 請求頻道列表（4B {i32 tab}，631400；由 ChannelList OnShow 631060 / 分頁 632B60 發送 → S->C 6007）', '已驗證'),
    6009: ('S->C layer-scoped packet；C2S 6010→S2C 6009 是明確 Channel enter flow（非鄰近 PID 推論）。三個 reader 不可合併：Channel `sub_61FB00` 與 Logic:VSLobby_TCP `sub_A72440` 各有 39B header `{i32 res@0, char[15]@4, char[16] ip@19, u32 port@35}`；IDCheck `sub_6AE570` 的直接讀取為 @0 15B、@15 16B、@31 2B（共 33B；無 length check）；舊 132B 是分析器把外層 cast `(void *)(a2+33)` 誤當成 `((void *)a2)+33`、將位移乘 4，已修正為 33B。Channel/VSLobby `res==0` 走 Slot B 轉址；`-4/-5` 各於 @39 附 4B（43B），分別使用 `T_TOUR_ENTER_ERROR_01`（上一季 TOP 錦標賽優勝次數至少 `%d`）／`T_TOUR_ENTER_ERROR_02`（角色等級至少 `%d`）；雖 Hex-Rays 將 varargs 隱去，`objdump` `0x620062..0x620177`／`0xA72898..0xA72992` 顯示此 32-bit 欄位作 `sprintf` 第三參數。Channel `-41/-42` 為 @39 起 201B 自訂訊息（240B）；VSLobby 有 `-41` 同形分支，IDCheck 不套用這組錯誤 switch。其他 Channel 錯誤：**-1=MATCH_034 頻道人數已滿**、-2=LEAGUE_002、-3=CLUB_022、**-6=CHAR_010**、-21=LEAGUE_001、-30=CLUB_041、-23=MATCH_018、-22=LEAGUE_006、-24..-38 為聯賽限制（F-32）。', '已驗證'),
    6010: ('C->S 進入頻道請求（21B `{i32 channel_id @0, 17B tail}`；四個 client sender `00623930/00623A30/00631E60/006320D0` 均組 21B，但 tail 有清零與複製 caller bytes 等不同路徑；Channel enter path 回 S2C 6009；P1-A 起須已登入、有角色且 refresh_acl 未停權，否則拒絕/回 -2；未知頻道 -2、關閉 -30、等級不符 -23、人滿 -1 F-17/F-25/F-32）', '已驗證'),
    6011: ('S->C 本人角色/外觀/BP/SP 同步 Process_CharFeature（87+4n B：9 層共用 @0==1 前段；@35 等級、@51 BP→mgr+3912、@55 SP→mgr+3916、@43/@59/@73=0 防 UI 鎖、@63 char_type 1..5、@67 face=0→c0.bml、@79 n×i32 已驗證 ItemCode、尾 2×i32 稱號；protocol.build_6011）', '已驗證'),
    6012: ('C->S 請求本人完整角色同步（4B {i32 0}；Lobby OnInit 6EE640 L370558 → S->C 6011(@0==1)；ItemShop 6DB7A0 購買/職業變更後亦重送刷新）', '已驗證'),
    6013: ('S->C 創角提示結果（4B；僅 ==1 彈 T_MSG_CHAR_002，6215D0）', '已驗證'),
    6016: ('C->S 請求大廳玩家列表（{u32 0} 4B，711D60）', '已驗證'),
    6017: ('S->C 大廳/房間玩家列表（op=1 為 150+4n B（@134/@138 為 m[230/231]）；**Lobby B0BE80 op=2 為 47B**（@31 club_logo/@35 slot 為 i32，@39/@43 為 m[230/231]）；Room 813C60 op=2 為 43B（@31/@33 u16，@39 slot）；op=3 為 23B，op=0/4 為 8B；@53 char_type 須 1..5。2013 客戶端無大廳走動 C->S 封包；**F-37**：Lobby/Room 共用同一 CObserverSystem 單例，進房對大廳 peers 送 op=3，回大廳/被踢對 peers 送完整 op=1（op=2 對已移除者會被忽略），本人於 Lobby OnInit 8001 做 op=0→1×N→4 全量同步）', '已驗證'),
    6018: ('C->S Room OnInit 請求房間名單（4B {i32 0}，806050→811900 → S->C 8024/6041/6033/6017）', '已驗證'),
    6020: ('C->S 房間換隊請求（4B {i32 team}，8120C0 → S->C 6021 + 6017 op=2）', '已驗證'),
    6021: ('S->C 換隊/練習房回執（4B {i32 res}，80E3B0；-4/-5/-6 彈 PRACTICEROOM_ERR_02..04）', '已驗證'),
    6022: ('C->S 開始遊戲請求（4B {i32 0}，812240(1)；伺服器執行 32100→32101→32102→32103→32110/32106→32107→[32108→32109]→[必要時 UDP relay 重打洞]→Host 32112(@4=0)→32113→Client 32114→32115 全員就緒後才回 6025{0}；--no-p2p-handshake 直接回 6025；拒絕開局回房內 5002 type=9＋**6025{-8}**（無彈窗解鎖 Room+1853，F-33/F-41）；交握失敗/逾時回 5002＋**6025{-1 STUN/-2 無回應}** 解鎖（F-41）；比賽中 P2P Host 離開立即 end_room_game→8107 F-18）', '已驗證'),
    6024: ('C->S Game OnInit 房間狀態查詢（0B，A2AF90 L744670；6025{0} 進場後 CLogicLayer_Game::A0B870 L731407 必定發送；客戶端無 S->C 6024 handler，伺服器僅記錄、不可重送 6025）', '已驗證'),
    6025: ('S->C 開始遊戲結果（**僅讀 @0 i32 res**，818590 L498833/498886：res==0 才切 CLogicLayer_GamePlayGround；res!=0 彈窗不進場：**-1=T_MSG_NET_012 因虛擬IP問題無法執行遊戲****-2/-10=NET_025 其他玩家沒有回應**、-3/-4/-5=LEAGUE_008..010、-6=NET_013、-7=NET_014；**L499024..499041 對任意 res!=0 皆會將房長 Room+1853 歸零並重啟開始/離房鈕**，故 **-8** 等表外負值為無彈窗解鎖（搭配 5002 說明原因，F-33/F-41））', '已驗證'),
    6030: ('S->C LoadGame／玩家狀態同步（6 個 reader、8 個 layer bindings；Club `sub_64CA30`：22B header + N×113B row + i32 M + M×8B + i32（path read formula 30+113N+8M）；Lobby/Room/VSLobby `sub_70FC30`/`816B00`/`A8BEE0`：12+113N+8M；共用 tournament-list `sub_B0D6D0`：8+113N；Game `sub_9822F0`：4+113N，無尾段讀取。長度參數未用；各 reader 只在 player lookup 非空分支消耗 row 剩餘欄位，部分 reader 會先解參照 lookup 結果。這些是 code-path read formulas，不證明所有分支或完整 wire 長度；`tcp_layouts.json` `min_len=0` 不代表空封包）', '部分'),
    6033: ('S->C 房間人數/模式廣播（**24B {1, 0, unused@8(未讀), max_players@12→mgr+4752, flag(v8)@16(UI 狀態旗標，全分支皆 goto LABEL_12 刷新 UI), sub_mode@20→mgr+4768}**，819BF0 L499340–499372；勘誤 F-34：舊碼 @16/@20 寫反）', '已驗證'),
    6720: ('S->C MySpecialTeam 資料列（`sub_76F220`：i32 @0、u8 count @4、count×23B `{i32 id, char[15] name, 4×u8}`；payload consumption = `5+23N`，`a3` 長度參數未使用。count 驅動讀取，`tcp_layouts.json` `min_len=0` 代表分析器未化簡動態游標，不代表 0B）', '部分'),
    6722: ('S->C SpecialTeam 變長列（`sub_76ECE0`：i32 N@0；每列固定段共 19B，兩個 tag 各為 1 時加讀 17B、為 2 時加讀 20B、其他值不讀該區塊；總讀取為 `4 + Σ(19+P+Q)`，P/Q∈{0,17,20}。`a3` 長度參數未使用；`min_len=0` 不是 0B 封包證據，列結構語義未命名）', '部分'),
    6724: ('S->C SpecialTeam 狀態相關數值列（`sub_76EFE0`：沒有 payload header；`this+456==0` 時讀 14×i32=56B，`==1` 時讀 12×i32=48B，其他值沒有直接 payload read。`a3` 未使用；`tcp_layouts.json` `min_len=0` 涵蓋無讀取分支，不能代表所有狀態均為 0B）', '部分'),
    6726: ('S->C SpecialTeam counted rows（ClubLobby `sub_64FFB0`／Lobby `sub_71D510`：u8 count@0，count×42B `{u8,u8,char[15],char[21],i32}`；總讀取 `1+42N`，`a3` 長度參數未使用。count=0 時僅讀 1B；表列 `min_len=0` 是分析器沒有把 count loop 化約成整數下界）', '部分'),
    6730: ('S->C SpecialTeam 操作結果（多數 handlers：i16 status@0、u8@2；status=0 才再讀 i32@3 + 20B + 15B + 2×u8，共 44B；Lobby `sub_71D790` 少讀 @2，成功分支為 i32@2 +20B+15B+2×u8，共 43B。非零狀態只讀 2/3B，-1..-6 對應錯誤提示。`a3` 長度參數未使用；43/44B 是成功分支讀取下界，不是完整 wire 長度）', '部分'),
    6034: ('C->S Room OnInit 附帶請求（4B {i32 0}，811E20；客戶端無 6035 handler）', '已驗證'),
    6031: ('C->S 房間模式切換請求（4B {i32 1}，82DBC0 case 1；與 6032 搭配變更 1v1/2v2/3v3，僅房長）', '部分'),
    6035: ('`button_teamchange_ok` sender `sub_935240`: cursor formula `4+8*count`; caller scans at most six combo slots, counts non-empty entries, but writes using each original slot index. This is client-source evidence only; sparse-slot semantics and server contract are not inferred.', '部分'),
    6038: ('Client source has 27 sender templates with distinct subtype-dependent writes: 10 fixed-source templates, 13 standard wrappers, 3 narrow wrappers, plus `sub_AFBBF0`; case-8 branches may send subtype 10 then original subtype 8. The source-backed size matrix is `0:17B`, `1:21/25B`, `5:21B`, `8:17B`, `10:17/21/25B`; field offsets vary by wrapper. The local server parser enforces these exact pairs and drops malformed/unknown layouts; nonzero-subtype server semantics remain unverified. Keep records separate and symbolic; no runtime reachability or reply contract is inferred.', '部分'),
    6310: ('Three client sender templates: two use switch cases 2/7 and a flag gate; `sub_7B6E10` uses `button_ok` with recipient/title/message checks. The source cursor is `40+message_len`; this is not a single fixed size, runtime reachability, or a server contract.', '部分'),
    6382: ('Two client sender templates copy a u16 count followed by that many bytes (`2+count`) under a `dword_11B6844` gate. They invoke `sub_C6C387` (which calls callback operation 13); a nonzero result takes the `6387` send branch, while the zero-result branch calls `sub_C6E600(6382, ...)`. The count local source/bound is not visible in these senders. This does not establish runtime reachability, a server reply contract, or success/acceptance semantics.', '部分'),
    6046: ('C->S 練習暫停 button_gamepause（L504234）或彈窗取消（event 32, L508755）：sub_812240(0) 送 4B；**非開始遊戲**（開局為 sub_812240(1)→6022）；F-41 起若房長於 P2P 交握中送 6046 則中止交握並回 5002＋6025{-8} 解鎖）', '已驗證'),
    6099: ('C->S 請求角色槽資料（4B {i32 req_slot}，首次 -1，之後 next_slot-1；61E7A0 → S->C 6100，鏈式取滿 char_cnt 或 3 槽）', '已驗證'),
    6100: ('S->C 角色槽資料（61E880：res!=0 為 4B；空槽 state1>1 為 16B；有角色為 83+4n B，@47 char_type 須 1..5；**@4 必須原樣回傳 6099 req_slot（-1/0/1）**，客戶端 L280488 以 `wire_slot + 1` 為 0-based 槽位 key）', '已驗證'),
    6134: ('C->S Channel OnShow 請求角色槽摘要（0B，6125F0→61E480 → S->C 6135）', '已驗證'),
    6135: ('S->C 角色槽摘要（16B {i32 char_cnt, i32 can_create, i32 acct_lv, i32 flags}，61E530；char_cnt>0 觸發 6099）', '已驗證'),
    6081: ('C->S 確認換服（{u32 0} 4B，由 S->C 6122{u32 1} 觸發 5E9510）', '已驗證'),
    6082: ('S->C 伺服器轉接/重連觸發（建議 {u32 1} 4B；依狀態連 Slot A/B/C 重新握手）', '已驗證'),
    6065: ('C->S 我的道具分頁請求（12B {i32 kind, i32 page, i32 0}；每頁 15 筆）→ S->C 6066', '已驗證'),
    6066: ('S->C 我的道具分頁（749330 L410132：標頭 16B <4i {kind,total,page,cnt}>；永久 entry **39B** <iiiH6iB {uid,code,d8,u16 d12,d13,period_type=0,v17,v18,v21,v22=0,u8 v23}>（period_type 1/-2 多讀 3i、2 多讀 1i；v22!=0 再多讀 12B×v22）；d12@12（749330 staged record+56；7557E0 copies 256B to list node+8，故 renderer v162 node+64 / *((_WORD*)v162+32) 即此 u16）在 d13==0、v21[36]==1、dword_11B68FC 開啟時控制 item-lock UI：0 為鎖定鈕可用且出售鈕可見，非零則鎖定鈕停用且出售鈕隱藏；button_itemlock confirmation 顯示 T_MSG_ITEM_094（不可刪除／轉賣／解鎖），command 28 確認後送 8B C2S 6213 {uid,item_code}、S2C 6214 rc=0 刷新。本地實作將 OwnedItem.locked 回填 d12；6213 驗證持有道具後 one-way lock／持久化並回 6214{0}（重複有效請求亦成功），MyItemShop／Room quick-bag stage 均允許刷新 6065，6069 op=4 拒絕出售 locked row；schema-v2 optional 第六欄保存 lock bit，舊五欄預設 unlocked。d8@8→row node[15]，button_sell 路徑將其作 T_MSG_ITEM_016 的 %d 銷售所得參數（text_data/text.txt：「出售%s可獲得%d遊戲貨幣。確定要出售嗎?」）；本地 builder 以 ShopItem.sell_bp 作 d8，與本地 6069 op=4 退款一致，並非官方 payout 公式證據；末尾 1B u8→this+188，this+188==2 在 accessory-check branch 改變 button_accitem_check 的 CGUIButtonCheck state）', '已驗證'),
    6067: ('C->S 請求商城商品清單（12B {i32 gender(0男/1女), i32 kind(預設12), i32 0}；Lobby OnInit 6EE640 亦送）→ S->C 6068 三段流', '已驗證'),
    6073: ('C->S 非送禮請求：7 筆靜態 sender records 均送 **4B `{i32 0}`**；可見於 `button_lobby_characterinfo_original`、`button_item_restore`、`button_original` 等 item UI 分支。不可與 `6093→6094→6079{3}` 的送禮對象／PopupPresent 路由混為一談', '結構已抽出'),
    6079: ('C->S 多用途 popup query：ItemShop 自購 `op=2|8` 為 8B `{op, item_code}`（`sub_6CA430`；`CInterfaceLayer_Item` 另有 8B 呼叫點）；**送禮分支是另一筆 12B `{3, dword, dword}`**，只由 ItemShop `sub_6DCC60` 的 `6094` status=0 分支發送。ItemShop `6080` reader `sub_6D5020` 將 op=3 路由至 PopupPresent UI；這是 client UI flow，不代表 server 已支援交易。server `on_6079` 僅處理 op=2/8', '已驗證'),
    6080: ('S->C ItemShop popup dispatcher：`sub_6D5020` 的 op=2/8 走 ItemPopup 自購彈窗（最簡 **61B** `<ii i B 6i 5i i>`；錯誤 8B `{-1,-1|-2}`）；**op=3 另走 PopupPresent UI command（依 flag 選 layer 35/102），不是自購成功回覆**。handler 的 12B 只是讀取下界；本 server `on_6079` 只回 op=2/8', '已驗證'),
    6093: ('C->S ItemShop 送禮對象查詢：`sub_7BF320` 從 `textinput_charid` 複製固定 **15B char[15]** 到 payload；→ S2C 6094。Server 無 `on_6093` handler', '結構已抽出'),
    6094: ('S->C PID 6094 有兩種不可合併的 reader：ItemShop `sub_6DCC60` 至少 23B（status@0、char[15]@4、dword@19；status=0 後送 12B `6079{3,dword,dword}`）；SpecialClothesShop `sub_46A010` 至少 96B，是另一種格式。這些 client readers 不證明 server 端送禮成功規則；server 無 `on_6094` handler', '結構已抽出'),
    6095: ('C->S ItemShop OnInit 請求已購標記（0B）→ S->C 6096', '已驗證'),
    6102: ('S->C 准許切換技能商城層（4B {i32 0}）', '已驗證'),
    6115: ('C->S 請求已裝技能槽（4B {i32 kind}）→ S->C 6116', '已驗證'),
    6121: ('C->S 請求離開目前伺服器準備轉址（0B，5E9130）', '已驗證'),
    6122: ('S->C 准許換服（Global 需 {u32 1} 4B → 觸發 C->S 6081；Room 清理房間物件）', '已驗證'),
    6385: ('C->S 新連線入場通知（0B，624070；P1-A 起必須有 armed redirect（移除 guest{port} 後門 F-17），入口 refresh_acl 查停權回 1024(-3) F-25，非 loopback 同 IP 多帳號 pending 時 fail-closed 回 1024(-1) D-18②；成功回 1024{0} 進 Lobby）', '已驗證'),
    6140: ('S->C VSLobby 更換道具套用 Process_ChangeItemInfoApply', '已驗證'),
    6306: ('S->C 共用資料同步（轉交 UI window vslot[40] +160）', '部分'),
    6308: ('S->C 共用資料同步（轉交 UI window vslot[40] +160）', '部分'),
    6311: ('S->C 共用資料同步（轉交 UI window vslot[40] +160）', '部分'),
    6317: ('S->C 共用資料同步（轉交 UI window vslot[40] +160）', '部分'),
    6330: ('C->S 未命名的條件式 client payload（18 個同構 sender）：外層 guard `v5!=0 || v8!=0`；`v13==1` 時送前置 `v12`＋15B local buffer，長度 16B（`v5!=1`）或 17B（`v5==1`）；此分支另於 `v5==1` 時尾加 `u8(v8!=0)`。這是條件長度，不可壓成單一固定值；sender 欄位業務語義及 server contract 未證', '部分'),
    6343: ('C->S 未命名的條件式 client payload（同 6330 的 18 個 sender template）：`v13==2` 時送 15B local buffer，若 `v5==1` 再尾加 `u8(v8!=0)`，故長度 15B／16B；不替欄位命名、不推 server reply', '部分'),
    6345: ('C->S 未命名的條件式 client payload（同 6330 的 18 個 sender template）：`v13==4` 時送 15B local buffer，若 `v5==1` 再尾加 `u8(v8!=0)`，故長度 15B／16B；不替欄位命名、不推 server reply', '部分'),
    6341: ('S->C 共用資料同步（轉交 UI window vslot[40] +160）', '部分'),
    6390: ('S->C T_MSG_HS_026（HackShield/安全提示）', '部分'),
    6167: ('C->S 請求師徒資訊（Lobby OnInit 6EE640 L370564 無條件送 0B → S->C 6168；另有 Club 相關發送點）', '已驗證'),
    6168: ('S->C 師徒資訊（Lobby 7209B0 L391697：4B {i32 -1} 清空 mgr+5715/5764 不讀後續欄位；!= -1 時讀 ≥47B 師徒結構）', '已驗證'),
    7013: ('S->C GameENDPacket 之一（Game pump L743921→A2C910，不讀 payload；同 8107 切回 Room；本伺服器統一以 8107{0} 收尾）', '已驗證'),
    7063: ('S->C 比賽/反外掛警告（T_MSG_MATCH_002 / T_MSG_HACK_001）', '已驗證'),
    7302: ('C->S Room OnInit 附帶請求（4B {i32 0}，811FE0；客戶端無 7303 handler）', '已驗證'),
    8001: ('Two client senders use different selector/cursor branches; `00714170` includes `button_Filter_new` and a mode gate, while `00A99430` selects between two forms and an optional dword. Source stack endpoints permit different branch sizes, but both layout formulas remain symbolic; no fixed contract or server reply is inferred.', '部分'),
    8002: ('S->C 大廳房間列表（719430：subcmd 0 應送 **20B** {0, v49@4(未用), club_tab v48@8(僅社團大廳 mgr+5708==1), **list_mode v50@12**(1→this+648=6 按串列序號 0..9 渲染；0→648=5 按 room_no-10*page[@16]，僅 <10 顯示！)，page@16}，F-31 已於 P1-A 修正為 @12=1（舊碼誤放 @8 致 room_no>=10 隱形）；1/2 每筆 101B（@45 明文密碼供本地 strcmp、@86 state、@90 地圖縮圖旗標；五個 map ID 欄位由 client 按 signed i16 判斷，至少一個 `>=0` 才顯示房間列、全負即隱藏（`0xFFFF` 是 stock unset sentinel）；五個位置不證明地圖池），3 為 8B 刪除，4 為 4B 刷新；**勿對新版 button_Filter_new 頁籤客戶端送 subcmd=0，防 sub_706C00 NULL+8 閃退 D-19**）', '已驗證'),
    8003: ('`00830360` has a selector byte and a cursor branch that may include an additional caller-supplied dword; its caller set is preserved from the source index. Keep the extracted cursor formula symbolic; no fixed length or server contract is inferred.', '部分'),
    8004: ('S->C 房間內子列表更新（834150：op 1/2 為 73B，op 3 為 8B 離線標記，op 4 為 4B）', '已驗證'),
    8005: ('Two dynamic client templates remain distinct: `00712AE0` uses `a2==-1` and a legacy flag to select a tail; `00AAD920` additionally gates on `a3/a2` and `this+2240`, with two legacy-format branches. Other PID 8005 senders use separate static buffers. Preserve each layout record; do not infer runtime reachability or server reply semantics.', '部分'),
    8006: ('S->C 開房/進房結果（13B {i32 req_type, i32 res, i32 extra, u8 room_kind→mgr+4828}，708AE0；res==0 切 win 3 Room；join 錯誤碼：**-1/default=MATCH_052 該球隊已額滿**、-2=MATCH_028 被強退不得再進、-5=MATCH_037 等級限制、**-6=MATCH_053 禁止目錄/黑名單**（P1-A 起 fs_server 房滿已改回 -1，比賽中回 -1+5002 說明 F-32）、-7=OBSERVE_004、-15..-18 師徒、-20 錦標賽、-21=MATCH_072；create res==-1 開窗 18 mode 4）', '已驗證'),
    8007: ('C->S 離開房間回大廳請求（4B {i32 0}，Room 8124F0 / Result button_golobby 8043B0 L490734；**Result 先送 7012{1} 再送 8007/4001**，L485772..485774）→ 統一回 **S->C 4002{0}**（F-36）', '已驗證'),
    8008: ('S->C 離開房間結果（4B {i32 res}，僅 Room/VSLobby 81AE40；0 彈出 Room 回 Lobby，1 彈 MATCH_060 閒置關房；**Game A28430 無 8008 case**，故 fs_server 統一改回 4002，F-36）', '已驗證'),
    8023: ('C->S 請求完整房間資訊（4B {i32 0}，811F00 → S->C 8024）', '已驗證'),
    8024: ('S->C 完整房間資訊（**105B**，8132F0+objdump 0x813351：@0 room_no, @4 i32→room+1960, @8 title[33], @41 pass[17], @58 flag→room+212, @62 5×(i16 map_id,u16 第二欄；`sub_8132F0` 讀取後未再使用), @82 skip4, @86 max_players→mgr+4752, @90 u16 room_kind→mgr+4828, **@92 u8→room+224 observer-enabled**, @93/@97/@101 i32；R14 重進房同步 observer 狀態）', '已驗證'),
    8028: ('S->C 自動配對結果（81ECC0：op 0/1/3 為 53B，op 2 為 41B MATCH_008，其餘 4B）', '已驗證'),
    6026: ('S->C 開局對戰參數（8B {i32, i32} → mgr+6768/6772，80EEF0）', '已驗證'),
    6173: ('C->S 房長修改房名（33B char[33]，81BD40 L501110 → S->C 6176 + 8002(2)）', '已驗證'),
    6174: ('S->C 隊名變更廣播（41B {i32, i32 v20, char[33] title}，83B980 L513933；印 T_MSG_MATCH_054，v20!=-1 時更新 textinput_roomtitle）', '已驗證'),
    6175: ('C->S 房長修改俱樂部/隊名（33B char[33]，L501045，需 mgr+4824!=0 → S->C 6174）', '已驗證'),
    6176: ('S->C 房名變更廣播（33B char[33]，83BB30 → textinput_roomtitle）', '已驗證'),
    8009: ('C->S button_cancelfind 取消尋找配對（4B，823C60 L504229）', '已驗證'),
    8011: ('C->S button_cancelregister 取消隊伍戰報名（4B，823C60）', '已驗證'),
    8013: ('C->S button_teamregister 隊伍戰報名（4B {i32 1}，8119E0 ← 823C60 L504285）', '已驗證'),
    8740: ('C->S 進頻道列表前置通知（0B，623310；button_multiplay 於開啟 win 51 前發送，無對應 S->C 回覆）', '已驗證'),
    8061: ('C->S 8B 觀察者/房間回報（B0B290；由 9001 觸發轉發）', '部分'),
    8064: ('S->C GameEND→回大廳（A28430 L743844→A2C910 L745282；**F-36 勘誤：一般玩家必崩潰，勿送！** m_Observer(0x11B687C)==0 時 v48=NULL，case 8064 推入 (1, NULL)，佇列消費者 sub_5969A0 於 **0x596B4D** 無 NULL 檢查解參考 [eax] → 0xC0000005；Game→大廳請用 **4002{0}**（936830 取真實 Lobby[2]），Game→房間用 **8107{0}**）', '已驗證'),
    8107: ('S->C GameEND→回房間（A28430 L743842→A2C910 L745282，不讀 payload，送 4B {i32 0}；清 mgr+6604/4824，推入 layer 3 Room 並呼叫 805F10(room,1) 設 room+1228=1、清本人 Ready；Room 重顯示後客戶端自動送 8023+6018 重新同步）', '已驗證'),
    4015: ('C->S 球局內投票/MVP 請求（0B，4D1C40 L118665→A2C7F0 L745254，僅 mgr+4740==0；鎖定 +2357 等待 4016 解鎖）', '已驗證'),
    4016: ('S->C 4015 回覆（A2E430 L746002）：@0!=0 時 4B {i32 1} 僅清除 +2357 忙碌旗標；@0==0 時為 67B {0, char[15] name, 12×i32} MVP 資料', '已驗證'),
    6197: ('C->S 球局內 60 秒 keepalive（4B {i32 0}，CLogicLayer_Game::A15760 L736140 每累積 60s 發送；無需回覆）', '已驗證'),
    8029: ('C->S 社團頻道/新版篩選房間列表（12/16B，7146F0 L387187）：僅 ClubLobby OnInit（641790 L296760 設 mgr+5708=1）使用；一般 Lobby OnInit 於 L370261 先將 mgr+5708 歸 0；客戶端無 8030/8031 handler，仍由 7178C0 吃同一組 8002 串流', '已驗證'),
    8080: ('C->S Lobby 房卡詳情 query key（4B {i32}，唯一 direct caller `sub_721EE0`；S->C 8081 寫 Lobby+728 並由同 overlay 格式化為 T_TOUR_REMAIN_TIME；非清單排序鍵）', '已驗證'),
    8082: ('C->S gated Lobby 房卡詳情 query key（4B {i32}，712E00 L386527，需 this+644==0 且 byte_11B6A99!=0；S->C 8083 三欄由 sub_721EE0 格式化為 T_FORM_TARGET_SCORE/T_FORM_REMAIN_SCORE；非清單篩選）', '已驗證'),
    8102: ('C->S 角色改名 UI 初始提交（19B：i32 context key@0 + char[15] 新名稱@4，PopupRename）', '結構已抽出'),
    8104: ('C->S 角色改名 UI 確認提交（19B：i32 context key@0 + char[15] 新名稱@4，PopupRenameConfirm）', '結構已抽出'),
    8710: ('C->S Room 重顯示模式查詢（4B {0/4/6}，82D530 L508153，僅 room+1228==1 且 mgr+6701!=0 時發送）', '已驗證'),
    8711: ('S->C 8710 回覆（1B {u8 room_kind}，80F040 L495040）：寫 mgr+4828；0→mgr+4740=0 並刷新 text_players 為 T_INFO_DATA_049 與槽位', '已驗證'),
    32117: ('C->S Game 初始化遙測（12B {1000, op, val}，A2B040 L744688；Game OnInit A0B870 L731211 發送，無需回覆）', '已驗證'),
    8280: ('S->C GameENDPacket（A2C910，T_MSG_NET_045，不讀 payload）', '已驗證'),
    8405: ('S->C S2C_TOURNAMENT_GAME_END（A2C910，不讀 payload）', '已驗證'),
    9000: ('C->S Observer 連線初始化（0B）', '已驗證'),
    9001: ('S->C Observer 初始化回應（0x2329，轉發 8061）', '部分'),
    9002: ('C->S Observer 請求（8B）', '部分'),
    9004: ('Observer-channel client sender `00B0BD80` requires its object fields and non-null a3, then uses `sub_C6F920` to copy composer bytes and calls `sub_C6E8E0` with `v5+5`. This is a source cursor formula, not server reply semantics or runtime reachability.', '部分'),
    9005: ('S->C Observer 延遲佇列 P2P frame（`0x232D`）：`sub_B0B290` 以 `sub_C6EF10` 複製動態 `v25-5` payload，`sub_B0EA00` 加入佇列；同一個 case 的三個時間／backoff 分支各呼叫一次 `sub_B35720`（三筆 inventory record 是三個 callsite，不是三個不同 PID binding）。`min_len=0` 僅表示 memcpy 長度動態、分析器沒有正下界，不代表 0B frame', '部分'),
    9009: ('C->S Observer 離開（0B）', '部分'),
    9184: ('C->S 進入頻道/模式請求（{u32 arg, u32 channel_id} 8B，600E80）', '已驗證'),
    9185: ('S->C 頻道/模式轉址 Slot C（24B: {i32 0, char[16] ip, u32 port}；10=頻道滿）', '已驗證'),
    9111: ('S->C VSLobby ProcessTCPPacket_CharacterInfo / NPCInfo', '已驗證'),
    9135: ('S->C VSLobby object update（觀察到 8B 讀取：i32 key@0、f32@4；`sub_A6D4D0` 經 `sub_581290`/`sub_57B2B0` 篩選並查物件，呼叫物件 vtable+200 傳入該 float、以 `sub_B3BAC0(float)` 計算 3 個值後傳入 vtable+196。`a3` 長度參數未使用。與 C->S `9134` 相連：`sub_ABAA30` 在指定模式、約 0.2s 節點送出 float 的 4B bit pattern；PID 的正式語義名稱未證實）', '已驗證'),
    9136: ('S->C VSLobby ProcessTCPPacket_NPCLeaveSight', '已驗證'),
    9157: ('S->C 悄悄話失敗/回覆（T_MSG_CHAT_001）', '已驗證'),
    9191: ('S->C VSLobby ProcessTCPPacket_LoadStage 觸發（0B）', '已驗證'),
    9199: ('S->C VSLobby 進入結果（T_MSG_LEAGUE_002 / MATCH_066）', '已驗證'),
    9233: ('S->C VSLobby 小遊戲參加結果（T_MSG_VL_MINIGAME_*）', '已驗證'),
    9301: ('S->C 檢舉回應（T_MSG_SWEARREPORT_03/04）', '已驗證'),
    9338: ('S->C VSLobby ProcessTCPPacket_CharacterChangeTeam', '已驗證'),
    10010: ('C->S IDCheck／PopupRenameConfirm client sender branches（不命名 server 語義）：IDCheck `sub_6AD7E0 case 3` 送 0B；PopupRenameConfirm `sub_7C4670` mode 2/3 的 button_cancel/button_ok 送 char[17]（17B）。mode 2 是球團改名 UI 分支，但 mode 3 未證為球團改名；整個 PID 保留 M-18，兩種 wire 長度不可合併', '部分'),
    10011: ('S->C IDCheck reader／PopupRename UI route：`sub_6AD9F0→sub_6AF440`（讀取下界 19B），@0 為 status；僅 status==1 時讀 flag@1 與 char[17]@2，組 39B 內部 event 0 `{i32 mode=2,u8 flag,char[17],char[17]}` 送至 selector 40 `CInterfaceLayer_PopupRename`（factory case 40，vtable[40]=`sub_7C2830`）。mode 2 載入程式碼所命名的 `ui_popup_rename_club.bml`；`sub_7C33E0` 使用 `text_clubid_before`／`textinput_clubid_after`，兩個 comment rectangles 設為 `T_MSG_CLUB_061/062`，而 `text_camp` 對應 `T_INFO_DATA_388/389`（文字為「白虎／青龍」）；確認視窗 `sub_7C3E10` 使用 `T_MSG_CLUB_063`。提供的 `.pak` 集合未含 `ui_popup_rename_club.bml`（`ui_pop_rename.pak` 僅見 rename-buy／rename-confirm BML），故此 UI 判讀來自程式碼／字串，不是該 BML 的直接內容。status==0 時若 manager `+5715!=0 && +5764>1` 則建立 command type 1／selector 44 `CInterfaceLayer_MyClub`，否則 type 1／selector 43 `CInterfaceLayer_ClubList`；另建立 type 5／selector 14 `CInterfaceLayer_BackGround`。`+5764` 在 ClubList UI 控制 join/joincancel/myclub/quit 顯示；command type 1/5 的執行語義未解析。這是 client UI path；不證 10010 的 server request/reply 關係或 status／flag 業務語義', '部分'),
    10012: ('C->S PopupRename 球團改名輸入（17B 固定名稱欄；textinput_clubid_after）', '結構已抽出'),
    10013: ('S->C 加入球團結果（T_MSG_CLUB_056/057）', '已驗證'),
    10014: ('C->S PopupRenameConfirm 球團改名確認（17B 固定名稱欄；T_MSG_CLUB_063）', '結構已抽出'),
    10021: ('`005F6290` requires non-null Source and retains the `v21`/`Src` guards before copying `Src+1` bytes after the cursor header; title text references `T_MSG_SHOUT_*`. Preserve `5+Src`; this does not prove runtime reachability or server semantics.', '部分'),
    10022: ('S->C 廣播結果（T_MSG_SHOUT_*）', '已驗證'),
    10023: ('S->C 廣播訊息（T_MSG_SHOUT_007）', '已驗證'),
    12001: ('C->S SNSD 活動/CharId（snsd.txt）', '部分'),
    15001: ('C->S 網頁啟動登入（197B：@0 version[17]、@86 acct[41]、**@127 password[33]=mgr+1457**；@17[36] 在 sender 中零填充、@160[37] 語義未證。靜態 callers：`sub_72A910`→`sub_727FB0`→`sub_728EC0`，另有 UI `sub_728BA0`→`sub_728EC0`；這是 source call graph，不證明 virtual dispatch/runtime reachability。register 綁定／strict 只驗已有 hash 且拒絕 passwordless row；open 忽略密碼並保留 remote gate。Sender 是靜態證據，stock-client runtime 待 M-15）', '已驗證'),
    15018: ('C->S VSLobby 任務 cheat（"clear %d"）', '已驗證'),
    15301: ('C->S 房間準備切換（0B，812190；客戶端無任何 1530x S->C handler，準備狀態經 6017 op=2 @27 廣播）', '已驗證'),
    15401: ('C->S 進頻道帳號預檢（41B {char[41] account=mgr+1416}，6316D0 → S->C 15402）', '已驗證'),
    15402: ('S->C 進頻道預檢回應（4B {i32 res}，ChannelList 6317E0；通過等級/師徒檢查後客戶端送 6010）', '已驗證'),
    20000: ('C->S 心跳（20s 間隔，0B）', '已驗證'),
    20001: ('S->C 心跳回覆（0B；若本機有 error.log 則回報 20002）', '已驗證'),
    20002: ('C->S DirectX 診斷/error.log 回報（2049B）', '已驗證'),
    32100: ('S->C P2P 後端設定 **12B {u32 seq@0→mgr+276, u32 arg1@4→mgr+560, u32 net_type@8→mgr+552}**（83D060 L514699→AEF150：0=RakNet, 2=ENet, 1 無 plugin；僅存參數不建 socket，印 T_MSG_NET_002）', '已驗證'),
    32101: ('C->S P2P 後端設定回覆（**12B {u32 seq, i32 code, i32 mgr+556}**；83D060 L514721 所有玩家含 Host 皆立即回覆）', '已驗證'),
    32102: ('S->C STUN/RTT 探測目標：一般對戰 Room `83D320` 為 **22B {u32 seq@0, char[16] ip@4, u16 port@20}**；VSLobby `AA5970` 僅讀至 `@21`（handler 下界 ≥22B），實際 wire 長度未由 client handler 證實；→AEE230 state 1 綁 ephemeral UDP 供整場重用，每 300ms 送 9B `0xD1 "0"+seq+tick`；seq 不符回 32103 5B {0,-3}', '已驗證'),
    32103: ('C->S STUN/RTT 位址回報（**53B** {u32 seq@0, i8 status@4, char[16] pub_ip@5, u16 pub_port@21, char[16] loc_ip@23, u16 loc_port@39, i32 avg_rtt@41, i32 +548@45, i32 a3@49}；seq 不符或早期中止為 **5B** {seq,status}；AEF220 L836285；原版收滿 5 次 STUN 回包直接抄伺服器觀測 IP:port（L835183..835203），僅逾時 fallback 抄 loc（L835144）；**F-40** 起伺服器將 pub_ip 綁定 TCP peer_ip，並丟棄非公網直連的偽造公網 loc_ip 防 32106 打洞反射）', '已驗證'),
    32106: ('S->C Peer 打洞清單 **8+51*k B** {u32 seq@0, u32 k@4, k×{char[15] name@0, char[16] pub_ip@15, u16 pub_port@31, char[16] loc_ip@33, u16 loc_port@49}}（排除收信者本人；83D520→AEE4F0 **整表覆寫**／AEE7D0 進 state 2；k=0 立即回 32107；雙向打洞皆 0 時伺服器可重送代入 UDP relay 位址的 32106 重打洞）', '已驗證'),
    32107: ('`00AEF630` derives a row count from a local table span divided by 148 and advances the output cursor through 41B entries; layout formula `12+41*v17` stays symbolic. Source evidence does not prove a count bound, runtime reachability, or a server contract.', '部分'),
    32108: ('S->C Peer 上傳測速 **8B {u32 seq@0, u32 bw_kbps@4→mgr+532}**（83DB10→AEE8E0 state 4：1500ms 內以 vtbl[9] raw `0x0A` 對各 peer 打洞位址單向發 200B `0x61` 封包；seq 不符回 32109 4B {0}）', '已驗證'),
    32109: ('`00AEFA40` derives a row count from a local table span divided by 148 and advances the cursor through 19B entries; layout formula `8+19*v13` stays symbolic. Source evidence does not prove a count bound, runtime reachability, or a server contract.', '部分'),
    32110: ('S->C Host 公告與訊號格（**固定 213B** {u32 seq@0, i32 host_missing@4, char[15] host_name@8, 10×{char[15] name, i32 ping_bar}@23}；83DC70→AF0000 純 UI 公告，不改變交握狀態）', '已驗證'),
    32112: ('S->C Host/Client 角色指派：Room `83E120` 為 **44B** {u32 seq@0, i32 nat_flag@4, u16 port1@8, char[16] ip@10, u16 port2@26, 4×i32 opts@28..40(rule0,golden_ball,rule_3sec,rule2)}；VSLobby `AA61B0` 的 client handler 讀至 `@43`（下界 ≥44B），實際 wire 長度未證；**@4==0 → AEEA20 state 5 建 Host Server 綁 mgr+404**；**@4!=0 僅供官方專用 HSServer（host_missing>0）**走 AEECC0 state 7/8 `0xD1 「5」` handoff；**玩家 Host 只吃 Composer，Client 必須改用 `32114`（state 6）**', '已驗證'),
    32113: ('C->S Host／HSServer-Client 就緒回報 **10B {u32 seq@0, i32 res@4, u16 port@8}**（AEFD10：玩家 Host state 5 送 {seq,0,0}；HSServer 模式 Client state 8 送 {seq,0,port}；錯誤 -1 Host 綁定逾時 / -2 state 7 `0xD1 「5」` 逾時 / -3 state 8 逾時）', '已驗證'),
    32114: ('S->C **連上玩家 Host**：Room `83E6C0` 為 **22B {u32 seq@0, char[16] ip@4, u16 port@20}**；VSLobby `AA6690` 僅讀至 `@21`（handler 下界 ≥22B），實際 wire 長度未由 client handler 證實；→AEEB40/AEDD10 **state 6** 以 `mgr+404` 對玩家 Host 發 ENet CONNECT（Host 已於 sub_AEDBA0 對各 peer `obs_ip:obs_port` 送 5B 零值預打洞），5s 內 `IsConnected` 即回 `32115{seq,0}`；seq 不符回 `{0,-2}`', '已驗證'),
    32115: ('C->S state 6 連線結果 **8B {u32 seq@0, i32 res@4}**（AEFE90：0=已 ENet 連上玩家 Host，6025 後於此 peer 送 Composer `1101`；-1=5s 逾時）', '已驗證'),
    32118: ('C->S TCP 發送錯誤回報 **10B {u16 orig_pid@0, i32 res@2, i32 wsa_err@6}**（僅在 C6E600 失敗時由 C6E650 發送）', '已驗證'),
    40000: ('S->C GM/除錯指令回執（AE81E0：op 1..5 為 12B 等級/獎盃/冠軍/BP/SP，op 6..9 為 8B，op 10 落入 11 需 16B。client 對 op=9 顯示 `Buying SkillSlot succeeded/failed`，但只由需 `C:\\WINDOWS\\system32\\CheatSetting.txt` 可開啟的 `$` 測試命令觸發；client 只顯示 status、不更新槽資料；本專案 server 對 op=9 回 `{9,0}`，非付費交易成功證據）', '已驗證'),
    3002: ('S->C 新版房間／球隊列表串流（sub_709E00，R14）：begin 16B `<4i {kind,0,mode=1,page=0}>`；upsert 99B+10B×n（n≤6，state@8/title@12[33]/password@45[17]/room_no@62/cur@66/max@70/mode@74/observer_badge@82/map@91、每人 team+sprite）；remove 12B `{kind,3,room_no}`；end 8B `{kind,4}`。mode=1→this+648=2，按清單序顯示並避開 D-19；每個 3002 frame 後 C->S 3450 1B ack', '已驗證'),
    3007: ('C->S 新版列表建立／雙擊進房（sub_7127C0 ← 706C00：20B `<5i {club_tab, is_create, room_no, -1, -1}>`；a2=-1 為 create（flag=1, room_no=-1），雙擊以 is_create=0/room_no 傳房號；R14 → 3008，成功不經 8006）', '已驗證'),
    3008: ('S->C 新版建立／進房結果（sub_7083E0：16B `<4i {kind,slot/-1,is_create,res}>`；res==0 直接 sub_805F10 推入 Room（不經 8006，接著 C->S 6018/8023）；join 錯誤走 MATCH_038 等提示；R14 已實作）', '已驗證'),
    3450: ('C->S 新版大廳 3002 frame acknowledgement（**1B `{u8 kind+1}`**，sub_709BA0；每收到一個 S->C 3002 begin/upsert/remove/end 後送出；**fire-and-forget，無 S2C 回包**；R14 僅記錄不回覆）', '已驗證'),
    5060: ('C->S Room quick-inventory/MyItemShop apply（**8B `<2i {op, arg}>`**，sub_74EDD0 L412329..412341；op=0 穿上、op=1 脫下；房內快捷背包僅允許裝卸，非出售；比賽／交握中拒絕；→ S->C 5061 chain，Room 以 `6017 op=1` 刷新外觀；R14）', '已驗證'),
    5508: ('S->C /kickall 結果（Lobby 722530 L392509–392520：**4B {i32 res}**，1→T_MSG_KICKALL、其他→T_MSG_KICKALL_ERROR；P1-A 起 fs_server 已實作 GM 驗權與同頻道踢出 F-27）', '已驗證'),
    5061: ('S->C 房內快速背包／MyItemShop mutation chain（Room sub_80F3E0 / MyItemShop sub_741C20：與 6070 同格式 `{i32 op,rc,item_code; op<=1 再 u8 eq,u8 b188; rc=11/12 再 i32 extra; ...; i32 -1}`；R14 以 5060 回覆，Room 自身 dispatcher 有 5061、無 layer-local 6070/6011/6077；6077 另由所有 CInterfaceLayer 共用 pre-dispatch 處理）', '已驗證'),
    8751: ('S->C Room 觀戰開關狀態（**1B u8**，sub_811D00 L496201–496206 寫 room+224，並呼 sub_831840 自動送 C->S 6018；R14 只回請求端，勿全房廣播以免 6018 回圈；8024 @92 亦重播此值）', '已驗證'),
    8027: ('C->S PopCmpt 補償／獎勵彈窗回報（**12B {i32 2, i32 flag(0|-1|…), i32 this+192}**，781AF0 L434043 3s 逾時 / 781EA0 L434134 button_cancel；**非密碼進房封包**；另有 4B/8B 分支；fs_server 未實作 M-13）', '已驗證'),
    7064: ('C->S Game/Practice update marker（**4B {i32 0}**，client update/lifecycle paths → A31370；具體觸發語義未完全命名；無 S2C 回覆；server 僅驗長度並 debug 記錄、不改房間狀態）', '結構已驗證'),
    7065: ('C->S Game/P2P client status（**8B {i32 reason, u32 elapsed_ms}**；reason=1 來自四個本地等待 timer callsites（GamePlayGround/GamePractice >30s；base Game 為條件式 >30s/>60s），reason=0 來自兩個 client P2P event type 4 callsites；A31450 以 timeGetTime() 差值寫 elapsed；無 S2C 回覆；server 僅驗長度並 debug 記錄，不作權威狀態判定）', '結構已驗證'),
    7075: ('S->C Game UI selector 70（A29FD0 L744265：先讀 u16@0；非零且 A38A50()!=0 時先發 P2P 6660，再送 manager index 5／Game UI slot 40；`sub_685F30` case 70→`sub_687040` 讀 u16@0＋i32@2 並更新 `this+1928/+1924` 的 `/3` 顯示；非 Result EXP table）', '已驗證'),
    8306: ('S->C Game UI selector 53（A2A6F0 L744447：`mgr+4740&0x10` 選 index 60，其他非零選 52，零選 5；UI slot 40 case 53→`sub_687D60`→generic `sub_5EF0F0`；不是 Result EXP table）', '已驗證'),
    4131: ('C->S Host state-4 查詢（0B，A48EB0 L757997）→ S->C 4132{i32 0}（0 為 no-op）', '已驗證'),
    5505: ('C->S 聊天 /changeentrancepw 修改入場／房間密碼（**17B char[17]**，702D30 L380468；R13 F-27 已實作：房長限定且未開局，成功改密碼並播 6054＋大廳 8002(2) 後回 5506{1}，非房長／比賽中回 5506{0}）→ S->C 5506', '已驗證'),
    5507: ('C->S GM 聊天 /kickall（**0B**，702D30 L380184–380191，需 dword_11B68EC!=0；P1-A 起 fs_server `_is_gm()` 驗權，GM 踢同頻道所有非 GM 連線並回 5508{1}，非 GM 回 5508{0}+系統提示 F-27）→ S->C 5508', '已驗證'),
    6028: ('C->S Host 模式事件（**12B {i32 a, i32 b, i32 c}**，A489A0 L757448；mgr+4740==0 或規則==128 時送出；無 S2C 回覆）', '已驗證'),
    6029: ('C->S Game 模式事件（**4B {i32 code}**，A2BCC0 L744980；mgr+4740==0 或規則==16 時送出；無 S2C 回覆）', '已驗證'),
    6032: ('C->S 房間人數/模式變更（16B {1, game_type(mgr+4740), sub_mode, max_players@12∈2/4/6}，82D530/8127A0；僅房長 → S->C 6033 + 8024 + 6017 op=2 + 8002(2)；R13 F-20 起持久保存 game_type(16→0)/sub_mode/max_players 並依序播 6033→8024）', '已驗證'),
    6040: ('C->S 房長切換地圖**方向**（4B `{i32 dir}`，sub_82DAF0；button_map_left=-1/right=+1 L500701 → 循環地圖並廣播 S->C 6041{map_id}；0 不在客戶端 ±1 發送契約內，R14 嚴格忽略（不改圖、不回 6041／不廣播），F-20）', '已驗證'),
    6053: ('`0081BD40` is a Room virtual callback for `button_change_pass`: it compares the edited text with the stored text, copies the 17B local text array, and appends one dword only when `v75[307]` is 0 or 5. This describes the client cursor branch only; retain the symbolic formula and do not infer runtime reachability or server reply semantics.', '部分'),
    6061: ('C->S 切換道具商城層（4B {i32 target}：0=ItemShop(15)、1=MyItemShop(16)，Lobby 6FCCB0）→ S->C 6062{0}＋6011（ItemShop 再推 6096）；R13 F-19/M-11：先撤大廳 3D 頭像，允許 Lobby↔ItemShop↔MyItemShop 直切（_LOBBY_OR_SHOP）', '已驗證'),
    6063: ('C->S 離開商城／技能層返回大廳（4B {i32 0}）→ S->C 6064{0}＋6011，R13 F-19/F-37 起重掛大廳頭像（op=3＋完整 op=1）', '已驗證'),
    6069: ('Three symbolic client templates are not one schema: `006CC280` writes a three-dword prefix, byte, count, and up to 12 scanned dwords (`17+4*i`); virtual PopupPresent `button_ok` senders `007BAC50`/`00B07BA0` copy count×4B, 15B, 21B, a 16-bit length, and that many bytes (`55+4*N+L`). `callers_1=[]` for the virtual callbacks is not proof of unreachability; no server reply/contract is inferred.', '部分'),
    6085: ('C->S Host 每節開球亂數種子（**4B {u32 seed}**，A48800 L757422：srand(seed)、寫 dword_11B6078 並隨 P2P 6602 @8 廣播；伺服器記錄即可）', '已驗證'),
    6101: ('C->S 切換技能商城層（4B {i32 0}；依 this+9480(1/2)→SkillShop(20)/MySkillShop(27)）→ S->C 6102', '已驗證'),
    6105: ('C->S 技能商店分頁（8B {i32 kind, i32 page}；RE `sub_85CDE0` 的五個 radio 分支：前四項送 6105{kind=1..4}，第 5 個 ActionSlot 頁送 6880、不送 6105{5}；kind=5 僅保留伺服器空清單相容回覆，與 `6116.extra_slots` 購買無已證實關聯）', '已驗證'),
    6107: ('C->S 購買技能（12B {i32 type, i32 id, i32 coin(0=BP,1=SP,2=獎盃)}）→ S->C 6108', '已驗證'),
    6113: ('C->S 請求我的技能清單（4B {i32 kind}）→ S->C 6114', '已驗證'),
    6117: ('C->S 裝備技能（8B {i32 type, i32 id}，766960）→ S->C 6118', '已驗證'),
    6119: ('C->S 卸下技能（單卸 12B {type,0,id}／全卸 8B {kind,1}，766A90）→ S->C 6118＋補推 6116', '已驗證'),
    6880: ('C->S SkillShop ActionSlot 目錄查詢（0B，sub_861140；原版第五個 skill tab → ActionSlot panel）→ S->C 6881；伺服器目前無經證實的 ActionSlot 商品／定價目錄，實作回 `6881{ i32 cnt=0 }`，不連動 `6116.extra_slots`', '已驗證'),
    6881: ('S->C SkillShop ActionSlot 商品目錄（sub_8611F0：i32 cnt＋cnt 筆 **39B 緊密 wire row**；client 逐欄解包到 44B/11×i32 內部 stride，row byte@4 分兩類；零筆回覆為 4B）', '已驗證'),
    6882: ('`008628E0` starts with an empty cursor and copies a 44B internal row only for selectors 1 or 2 from two separate tables; its sole indexed direct caller is `0085A9A0`. `dyn(v4-v5)` remains symbolic and is not a fixed server contract.', '部分'),
    6883: ('S->C ActionSlot 選取商品明細（`sub_862A00`：i32 code@0、u8 cnt@4、cnt×6B `{i16 action/type,i32 value}` 自@5起；直接 payload reads 為 `5+6N`，`a3` 長度參數未使用。後續依 code 尋找本地 44B 商品列並讀其 byte@16（非 payload；所示程式碼在讀該欄前未見 null guard）。`tcp_layouts.json` 現保留動態 `min_len=5+v36*6`；count=0 時讀取下界為 5B，不是零長度回覆）', '已驗證'),
    6884: ('C->S ActionSlot 購買確認（8B {i32, i32}，sub_862FC0，由 SkillShop event 18 送出）→ S->C 6885；伺服器尚無可信商品／價格／付款資料，交易未實作', '已驗證'),
    6885: ('S->C ActionSlot 購買結果（`sub_8630B0` 先讀完 i16 status@0、i32@2、u8@6/@7、i16@8，再分 status 分支；錯誤分支也會讀到 10B，`a3` 長度參數未用。-4/-5/-6 分別點數/BP/獎盃不足，-10 顯示 `T_MSG_ITEM_043`；-1/-2/-3 不進入這些提示分支。status=0 成功時重查 6880 並顯示動作名稱。10B 是 reader 下界，不是完整 wire 長度）', '已驗證'),
    6886: ('C->S MySkillShop ActionSlot 持有清單查詢（0B，sub_767860）→ S->C 6887；伺服器目前無逐角色 ActionSlot 持有資料，實作回 `u16 cnt=0`', '已驗證'),
    6887: ('S->C MySkillShop ActionSlot 持有清單（sub_767910：u16 cnt＋cnt×9B {i32 id, u8 type, i32 value}；type=1/其他分入兩組；UI 以 id 查本地 Name/Description，由 sub_768000 組出持有列資源路徑 `ActionSlot/a<id>.png`，並用除數 86400/3600/60 把 value 格式化成天／小時／分鐘文字；button_skill_equip 的 sender 從對應組取 id，送 6892 並設 a4=1；只證明 UI 將 value 當秒數格式化，不判定到期戳、剩餘時長或其他計時語義；此為 reader 下界 2+9N，不能視為完整 wire 長度；零筆讀取下界為 2B）', '已驗證'),
    6888: ('C->S MySkillShop ActionSlot 清單查詢（0B，sub_767AA0）→ S->C 6889；對應 S2C handler sub_767B50 讀完列表後呼 sub_769080(a2=1)，從 `ActionSlot/as<id>.png` 建立顯示列，radio index 5 為起始（XML 位置 5–9 在 Key_Panel 下方）；button_skill_remove 從該組選取 id 後送 6892 a4=0，此為 client sender 關聯而非服務端狀態判定', '已驗證'),
    6889: ('S->C MySkillShop ActionSlot 清單（sub_767B50：u16 cnt＋cnt×8B {i32 id, i32 value}；後續 sub_769080(a2=1) 以 button_gameskill_radio index 5 為起始，XML 對應 5–9 五個控制位於 `sprite_ActionSlot_Key_Panel` 下方，圖示路徑為 `ActionSlot/as<id>.png`，並將 value 交 sub_769FE0 作天／小時／分鐘格式化；button_skill_remove 從此組取 id 送 6892 a4=0；僅確認 client 顯示／sender 路徑，不推定服務端狀態語義或 count 上限；此為 reader 下界 2+8N，非完整 wire 長度；零筆讀取下界 2B）', '已驗證'),
    6890: ('C->S MySkillShop ActionSlot 清單查詢（0B，sub_767D60）→ S->C 6891；對應 S2C handler sub_767E10 讀完列表後呼 sub_769080(a2=2)，從 `ActionSlot/as<id>.png` 建立顯示列，radio index 15 為起始（XML 位置 15–19 在 Ceremoy_Panel 下方）；button_skill_remove 從該組選取 id 後送 6892 a4=0，此為 client sender 關聯而非服務端狀態判定', '已驗證'),
    6891: ('S->C MySkillShop ActionSlot 清單（sub_767E10：u16 cnt＋cnt×8B {i32 id, i32 value}；後續 sub_769080(a2=2) 以 button_gameskill_radio index 15 為起始，XML 對應 15–19 五個控制位於 `sprite_ActionSlot_Ceremoy_Panel` 下方，圖示路徑為 `ActionSlot/as<id>.png`，並將 value 交 sub_769FE0 作天／小時／分鐘格式化；button_skill_remove 從此組取 id 送 6892 a4=0；僅確認 client 顯示／sender 路徑，不推定服務端狀態語義或 count 上限；此為 reader 下界 2+8N，非完整 wire 長度；零筆讀取下界 2B）', '已驗證'),
    6892: ('`00769B10` client sender fields: selector a3/u8@0, button flag a4/u8@1, action id i32@2=v8; selector==1 conditionally appends one byte. Source stack endpoints are 6B/7B (`v14=a2-5`); preserve `dyn(v7-v9)`, caller branches, and do not infer runtime reachability or a server rule.', '部分'),
    6893: ('S->C MySkillShop ActionSlot 裝卸結果（`sub_769E20` 先讀完 i16 status@0、u8@2/@3、i32@4、u8@8，再分 status 分支；錯誤分支也會讀到 9B，`a3` 長度參數未用。status=0 成功後客戶端重查 6886/6888/6890；-2=動作欄位不足、-3=取消動作前置條件。9B 是 reader 下界，不是完整 wire 長度）', '已驗證'),
    6829: ('C->S `sub_794A70` 發送4B `{i32 0}`；靜態 xref 0 個 caller，PE 全映像未命中該函式 VA 指標、亦不在已抽取 vtable；該函式只有定義、無已知靜態觸發路徑。client S2C layout／共用 dispatcher 亦無 PID 6829 reader。錯誤回報分支的旗標預設 0；server 回覆與業務語義仍未證實，不與 `6116.extra_slots`／付費擴槽交易建立關聯', '部分'),
    6895: ('C->S 多層 roster 玩家資料補充查詢（0B；Lobby roster handler sub_70FC30 後送，Room/VSLobby 亦有 sender）→ S->C 6896；非 ActionSlot', '部分'),
    6896: ('S->C 多層 roster 玩家資料補充同步（Lobby `00B0E380`／Room `00843240`／VSLobby `00AB45E0` 三 handler 僅在 `a2!=nullptr` 時依本地 roster iterator 逐項讀取：Room `0080D250` 的 case `0x1AF0` 直接派送至 `00843240`。每項固定 3×(3×i32)=36B，再讀 i16 N 與 N×13B `{u8 kind,3×i32}`，即每項 `38+13N`；外層項數由 client 本地容器決定、payload 無總項數欄，reader 不檢查可用長度，故不能推成單一完整 wire 長度。另 VSLobby `00AB4D50` 無條件讀 i16@0、i16@2 共4B，後續依欄值分支。四綁定格式不可合併，且與 688x ActionSlot 分離）', '部分'),
    6897: ('C->S MySkillShop ActionSlot 刷新查詢（0B，sub_76A2A0）→ S->C 6898；實作回 `i16 status=0`，原版 client 隨後自行送出 6886/6888/6890 清單請求', '已驗證'),
    6898: ('S->C MySkillShop ActionSlot 刷新回覆（2B i16 status；status=0 使 client 發出 6886/6888/6890；伺服器回覆空清單）', '已驗證'),
    6200: ('C->S 結算完成／請求回房（**0B**，Host state 13→14 A47E60 L757130；Result `button_goroom`／逾時 sub_5EC450 L257215；客戶端無 S2C 6201 handler，全員送達後伺服器以 8107 帶回房）', '已驗證'),
    6393: ('C->S Channel 角色輪播聚焦通知（**19B {i32 flag@0=(this+2168==0), char[15] focused_name@4}**，**button_character_left/right** L279747–279750 → 61E2E0(1/2) → **615380 L277176–277186**；**勘誤：非刪除角色封包**，全檔無 S2C 6393/6394 handler；R13 `on_6393` 僅同步 `selected_char`，已修復誤轉 `on_8038` 刪角問題 M-18）', '已驗證'),
    7012: ('C->S 結算完成／回房或回大廳（**4B {i32 1}**，Host state 14 A48B00 L757495；Result `button_goroom`/`button_golobby`/逾時 sub_5EC500 L257233；全員送達 → S->C 8107{0}）', '已驗證'),
    7051: ('C->S Host 正規時間結束（**4B {i32 1}**，A48BD0 L757515，state 2→13 進 19s 慶祝並送 P2P 6640/6608）→ S->C 7052；目前 server 回 0B placeholder；client slot68→UI selector8→getter index13 selector1/2 dispatch 已確認，但 getter index13→factory/runtime vptr 未證（factory case13=Result，case55=ResultPractice，其 slot40 `sub_950710` 空本文）；若 receiver 為 Result，`sub_7FF510` 零名單分支最短讀 60/126B，official reply 尚未實作', '部分'),
    7072: ('C->S 個人比賽統計回報（**80B `<14i f 5i>`**：14×i32 數據(+0..+52)＋1×f32 出場秒數(+56)＋5×i32 counters(+60..+76)，A2A940 L744551–744583；analyzer 現以 `14×4B + 6×4B` regression 證明總長 80B；R13 M-17 `parse_7072` 嚴格驗 80B、拒 NaN/inf、sec∉[-1,86400]、counter<-100 或 >100000，每局每人收一次，D-17 夾取後由 `_settle_match_now` 依 `settled_seq` 冪等入帳 EXP/BP/勝敗並推 6077＋6017/6011）', '已驗證'),
    7415: ('C->S Lobby OnInit 固定查詢（**4B {i32 -1}**，6EE640 L370676–370683 每次進大廳必送；全檔無 S2C 7415/7416 handler；P1-A 起 `on_7415` 僅記錄 query，不發 wire reply F-27）', '已驗證'),
    8063: ('C->S Game 中離開回大廳（**0B**，觀戰/回放 button_exit L336412 / A28230 L743496；一般玩家 Game button_exit 實送 4001{1,0} L628520）→ **S->C 4002{0}**（**不可回 8064**，F-36）', '已驗證'),
    8213: ('C->S 新手教學通關（**0B**，998DE0 L673716，through.lub）→ S->C 8214', '已驗證'),
    8263: ('C->S 教學／AI 關卡步驟回報（**13B {i32 stage, i32 step+1, i32 sub, u8 op}**，99F5A0 L676064）→ S->C 8264（0B no-op）', '已驗證'),
    8307: ('C->S PCBang 狀態查詢（**4B {i32 cmd=120}**，**622260 L282196** 於刪角成功後發送，以及 PopupCash mode 4 **78EA10**；**勘誤：622260 是 S2C 8039 handler，8307 只是其成功分支尾端補發**；R13 `on_8307` 回 **8308{120,0}** 非網咖狀態 M-18）→ S->C 8308', '已驗證'),
    8750: ('C->S Room 觀戰開關請求（**1B `{u8 enable}`**，button_observer_left/right → sub_811BF0 L496178–496196；客戶端 sender 本身不作房長檢查，伺服器 R14 限房長、比賽中拒絕；只回請求端 S->C 8751）', '已驗證'),
    8802: ('C->S 練習／AI 模式離開或過場（**0B**，95D660 L649352 / 942570 / 994950 / 99E700）→ S->C 8803（0B no-op，vtbl[81]=978B20）', '已驗證'),
    40001: ('C->S GM/除錯指令（12B `{i32 op,arg,arg2}`，AE7560..AE80A0 → 40000；R13 逐角色更新 BP/SP/等級；R14 四個 shop stage 為 op=1/4/5 在 40000 後補 `5002 type=3`＋`6077`＋`6011`，Room op=1 以 `6017 op=1` 更新本人/名單；第十七輪 Room op=4/5 另推 `6077{0,sp,bp}`，由所有 `CInterfaceLayer` 共用 pre-dispatch 更新本地 CharManager。`40000` 本身只在 Lobby 註冊，Room 無可見 `40000` 回執或 layer-local `6011`。原版 Lobby 聊天 `$buyskillslot` 僅在 `C:\\WINDOWS\\system32\\CheatSetting.txt` 首次檢查可開啟時解析（只測試 fopen，不讀檔案內容），發 `{9,-1,-1}`；目前 server 僅實作 op=1..5，op=9 即使 GM 也回 `40000{9,0}`，不改 `6116.extra_slots`，不構成公開付費流程）', '已驗證'),
    40002: ('C->S 聊天 /rt（15B char[15] name，Lobby 702D30 L381034 / Room 825E40 L506226；**無 S2C 40003 handler**；R13 F-27 已實作：房長於等待中房間刷新 6174＋8002(2)；GM `/rt <name>` 將目標自商城以 6064＋重掛頭像、自房間／比賽以 4002{0} 拉回大廳，並以分層正確的 5002 回覆）', '已驗證'),
    4132: ('S->C 4131 回覆（**4B {i32 res}**，A383B0 L749962：res==0 無操作，!=0 彈提示框）', '已驗證'),
    5506: ('S->C /changeentrancepw 結果（Lobby **722670 L392540：4B {i32 rc}**，1→T_MSG_CHANGEENTRANCEPW、其他→T_MSG_CHANGEENTRANCEPW_ERROR；R13 F-27 已接線）', '已驗證'),
    6039: ('**跨層不同**！Lobby 7188B0/870320：/find 與角色資訊卡（1B {0}=查無此人 T_MSG_FRIEND_007；**193B** {u8 1, u16 0, char[15] name@3, ..., u16 online@47, ..., **@137 <HHiHii>＝(0, u16 level@139≤65535, 0, 0, i32 pt@147, i32 pt@151)**} 開 UserInfo win 32；R13 起帶入 M-17 逐角 W/L）；Room 81BAC0：4B {i32 map_id!=0} 設球場（Room 內絕不可送 Lobby 格式！）', '已驗證'),
    6041: ('S->C 選擇球場廣播（4B {i32 map_id}，81BAC0；6025 開局時以 mgr+4756 載入球場）', '已驗證'),
    6054: ('S->C 房間密碼變更廣播／回執（Room **836CC0 L511976：僅 17B char[17]，無 rc**，寫入 textinput_roompass 與 this+1269，非空提示 T_MSG_CHAR_005、清空提示 T_MSG_MATCH_020；VSLobby AAD110；R13 F-26/F-27 已接線）', '已驗證'),
    6062: ('S->C 准許切換道具商城層（4B {i32 0}，商城四層＋Lobby 皆註冊）', '已驗證'),
    6064: ('S->C 准許返回大廳（4B {i32 0}）', '已驗證'),
    6068: ('S->C 商城清單（6D49D0 `0x6d49d0..0x6d4ffb`：{1,gender}(8B) 清空 → {0,gender,cnt,cnt×**110B**}（**list::insert 尾端追加**，每包≤74 筆）→ {4,gender}(8B) ready；mode=5 忽略。110B：**@4 S[2] kind(1髮/2衣/3褲/4套裝/5鞋/6飾/7紋身/8其他)**、**@16 S[7] 主 item_code**、**@49 S[25] 卡片幣別(0=SP,1=BP,2=獎盃)**、**@53 S[26] 價格(>0 才顯示)**、@69 S[30]=-1、**@77 S[32] 已購旗標(6096 覆寫)**、**@93 S[36]=49+11*4=1(=0 則 sub_556E30 改 tab28 完全隱藏；舊註 @89 勘誤)**、**@105 S[40] u8=0**；R13 M-11 由 811 paks catalog 供給 2,670 筆（非空 2,133；男 1,946／女 2,100）', '已驗證'),
    6070: ('S->C ItemShop `sub_6D7CB0`：op=2/8 的單一終止購買結果為 16B `<4i {op@0, rc@4, item_code@8, next_op=-1@12}>`（@8 交 `sub_5E9BF0` 查名；`rc∈{11,12}` 會在 next-op 前多讀 2 DWORD）。獨立 op=3 分支在共用 cursor fields 後另讀 `u8 result + char[15]`；結果碼 0..6 分別觸發 `T_MSG_ITEM_025/026/027/032/031/029`，但碼 0 且 `v314==11` 改走 `T_EVENT_DUMNDUM_001/002`，碼 6 且 `v314==-30` 顯示 `T_MSG_ITEM_122`、否則 `T_MSG_ITEM_030`；碼 `0x17` 且 client-state==1 再讀 1 DWORD。`CInterfaceLayer_Item::sub_AF7170` 也有 op=3 的 byte+15B gift-message path（碼 6 固定 `T_MSG_ITEM_030`），作為獨立 reader 佐證。**`tcp_layouts.json` 目前 `4+while(v322!=-1)*8` 是不完整的分析下界，漏掉共用欄位、條件 extension 與 op=3 suffix，不能當完整長度或固定 record 大小。**這些是 client-side gift result UI 證據，不單獨建立 PopupPresent sender 的 server transaction/reply contract。MyItemShop 鏈式每步 **`<3i {op,rc,item_code}>`（@8 是 item_code 非 uid）**＋op≤1 附 `{u8 eq,u8 b188}`（eq→per-item node+260；b188→class this+188，this+188==2 在 accessory-check branch 改變 button_accitem_check state，非 d12 item-lock field）＋rc∈(11,12) 附 i32 extra，尾 i32 -1；**同部位換裝須先 {1,0,old_code,0,b188} 再 {0,0,new_code,1,b188,-1}**（R13 M-11）', '已驗證'),
    6077: ('S->C 即時餘額推送（**12B <3i {0, sp@4, bp@8}>**；`CInterfaceLayer::sub_5E77E0` 先呼 common pre-dispatch `sub_5ECE70` 再進目前 layer 的 slot[43]，`6077` 由此轉 `sub_5F5110`，Room 亦會更新 CharManager `SP@3916/BP@3912`；Lobby/ItemShop/MyItemShop/SkillShop 另有各自 dispatcher binding。`6070/6108` 不會刷新貨幣，交易後必推）', '已驗證'),
    6096: ('S->C 已購商品標記（6DCA00：{i32 2, i32 cnt, cnt×(i32 code, i32 owned)}，可送 8B {2,0}；R13 M-11 依當前角色 owned_items 產生，進 ItemShop 主動推一次）', '已驗證'),
    6106: ('S->C 技能商店清單（8576F0：**標頭 16B <4i {kind,total,page,cnt}>**；最簡 entry **36B <9i {type,id,sp,bp,trophy,req_lvl,d24,opt_cnt=0,尾i32}>**；type1 另讀 abil_cnt+2i×n，type2/3 opt_cnt=0 跳過；R13 M-11 已實作）', '已驗證'),
    6108: ('S->C 購買技能結果（858540：**rc==0 為 12B <3i {0,id,type}>**；rc=11 活動獎勵才多讀 2i（min_len=20 來源）；錯 -1 SP/-2 BP/**-3 前置未學(16B 附 req_id)**/-4 獎盃/-5 未知；R13 M-11 成功後補推 6077＋6011）', '已驗證'),
    6114: ('S->C 我的技能清單（75F860：i32 cnt＋cnt×(<4i {type,id,lvl,abil_cnt}> + abil_cnt×2i)）', '已驗證'),
    6116: ('S->C 已裝技能槽（762260 L420240：`0x762291` 依 **dword_11B6820** 分支；raw profile-read body 含 `GetPrivateProfileIntA` 對 `./clientoption.opt` `[CLIENTOPTION] m_Basicskillslotextension` 的呼叫與 `0x005C9079` store，但 `sub_5C8FB0` ordinary entry 在 `0x005C8FB4` 跳至 `0x005C9E78`、略過該 body。此全域 PE/BSS image 初值為 0，runtime key load／effective value 未證。0 分支：i32 slot_cnt（基礎5；R13 `min(20,5+extra_slots)`）、i32 ext_cnt=0、固定 3×i16、i32 equip_cnt、每筆 2×i32 `{type,id}`（8B），空裝最小18B、R13上限≤24槽；非0分支為4×i32+abil_cnt×2i。此 client option/parser 分支不證明公開付費擴槽交易）', '已驗證'),
    6118: ('S->C 裝／卸技能結果（763580：**成功 12B <3i {0,type,id}>**；-2 槽位/點數不足、**-3 前置未裝(16B 多讀 req_id)**；客戶端不主動重拉槽位表，R13 M-11 起補推 6116）', '已驗證'),
    7052: ('S->C 7051 回覆；Game pump `sub_A28430` L743904–743908 以 **slot68** 分派，Game／GamePlayGround=`sub_A2E090`（`mgr+4740 & 0x10 == 0`）→getter index5 selector8（factory case5 建構 `CInterfaceLayer_Game`，但 getter index→factory/runtime vptr 未證）→Game UI slot40 selector8=`sub_69F1C0`→getter index13 selector1/2（`mgr+4760==2` 選2，否則選1）。Factory case13=`CInterfaceLayer_Result`；case55=`CInterfaceLayer_ResultPractice` 且其 slot40=`sub_950710` 空本文；兩者皆未證明 getter index13 的 runtime vptr。若 receiver 為 Result，slot40=`sub_7FE1C0`→`sub_7FF510`；該 parser 對 selector1/2 不檢查 `a4`，首個 u16@0=0、兩名單 count=0 時 selector1 為 2+4+4+50=60B，selector2 再加兩個 33B 名稱區塊共126B，其他分支變長。GamePractice slot68 override `sub_9A0800` 用 getter index52 selector8；factory case52 建構 GamePractice，slot40=`sub_937D00` case8 也到 `sub_69F1C0`，但 getter index52→factory/runtime vptr 未證。7052 path 可靜態追到 `sub_69F1C0` getter index13；selector2 且 `v6+1258==0` 時排入 type1 push，再由 `sub_5969A0` 呼 slot41。這仍不連出 getter→`CGameFactoryImp::sub_59B7B0` selector/runtime vptr。Generic layer stack push/remove 另呼 slot41/42（`+0xA4/+0xA8`）。Server 現回 **0B placeholder**；本列 analyzer 的 `0` 只代表 `A2E090` 自身無直接讀取，不代表端到端 0B 有效', '部分(間接／receiver與payload待證)'),
    7071: ('S->C 伺服器查詢個人比賽統計（**0B**，Game pump L743913 → **A2A940 L744542：客戶端收到 7071 後才會回送 C->S 7072**；R13 M-17 採雙軌：預設 `request_stat_report=False` 不推 7071、直接 8107{0} 結算；加 `--request-stat-report` 才先推 7071 並於 `--stat-collect-timeout` 寬限後結算）', '已驗證'),
    7073: ('S->C Game UI selector 69（A29DC0 L744200 → manager index 5／Game UI slot 40；`sub_685F30` case 69→`sub_686EE0`，讀 u16 並更新 Game UI `this+1916/+1920`，不是 Result UI／EXP table）', '已驗證'),
    8081: ('S->C Lobby 房卡詳情 query 回覆（4B {i32}，7075E0；sub_721EE0 顯示為 T_TOUR_REMAIN_TIME 分／秒）', '已驗證'),
    8083: ('S->C Lobby 房卡詳情 query 回覆（12B {i32×3}，707630；sub_721EE0 以三欄格式化 T_FORM_TARGET_SCORE/T_FORM_REMAIN_SCORE）', '已驗證'),
    8308: ('S->C PCBang 狀態回覆（Channel **623090 L282445：cmd==120 僅讀 8B `<2i {120, pcbang@4}>`**，@4==1 設 `mgr+6596=1`、其他設 0；**`min_len=26393` 為分析器誤把重賦值後的 `result=mgr` 當成 payload**；R13 M-18 已接線）', '已驗證'),
    6201: ('C->S 特殊隊伍／ChangeAvatar 創角提交（**8B {mgr+6684 team, this+452 mode}**，663280 L311575 / 671560 / 672A00；**無 S2C 6202 handler**，改由 **S->C 8037{2,rc}** 回覆；R13 M-16 已實作）', '已驗證'),
    6211: ('`00618C30` Channel virtual handler case 28 is gated by `dword_11B68BC` and a nonzero input byte; it selects a local row using a 396-byte source stride, copies a string, and sends via `&v91[v4+1]-v94`. No direct caller was found in the indexed source; do not infer runtime reachability, reply semantics, or a fixed contract.', '部分'),
    6212: ('S->C 角色鎖定結果（Channel **6242B0**：至少 **4B `{i32 rc}`**，錯誤僅讀 @0 並恢復 button_charlock/button_delete_character；R13 M-18 回 `-1`）', '已驗證'),
    6213: ('C->S MyItemShop item-lock（**8B `<2i {uid,item_code}>`**；MyItemShop/Room quick-bag command 28 確認後送出；server 驗證目前角色持有相符道具後 one-way lock 並持久化，回 S->C 6214{0}；重複有效請求亦成功，uid/code 不符或不存在則拒絕）', '已驗證'),
    6214: ('S->C MyItemShop item-lock 結果（**4B `{i32 rc}`**；rc=0 時 client 隨後送 6065 刷新 MyItemShop/Room quick-bag；本地對有效或已鎖定道具回 0，無效 uid/code 回非零）', '已驗證'),
    6220: ('S->C 角色管理數值同步（**5EC410：4B `<i>`** → CharManager+3920；多層註冊，R13 M-18 配合 8310 送 0）', '已驗證'),
    6222: ('S->C 賽季點數／徽章摘要（Global 5FBBC0 → **5EC360**：`<i v22; if >-1: 3i; i v16; if >-1: 3i, i cnt(≤3), cnt×2i; i pcroom, i v25>`，v22≥0、v16=-1、無徽章時 **32B**；R13 M-18 配合 8310 回 points/trophies）', '已驗證'),
    8036: ('C->S Win9 CreateChar_2 子封包（662230 分派）：**sub=0 24B** `<6i {0,flag,pos,ctype,face,height}>`(664590)→8037{0} 128B；**sub=1 34B `<8iH>`**（**@12=ctype,@16=pos**,@20/24/28 preview items,@32 u16 sp_type，**664DC0**）→8037{1}；**sub=2 73B**（@8 name[15],@23 pos,@27 ctype,**@31 face_idx 索引非 skin**,@35 height,@39/43/47 items,@63 +452,@67 team,@71 u16 sp_type(6=特殊角)，**664730**）→正常創角提交 8037{2,rc}；**sub=3 4B 為死碼 sender 664CC0(0 callers)**；**sub=5 20B**→8037{5,allowed}（R13 M-16 已實作）', '已驗證'),
    8037: ('S->C Win9 CreateChar_2 回覆（**665170** L312345+）：**sub=0 128B** `<8i {0,pos,ctype,face(c<face>.xml 須為 0),min_h,max_h,height(/100),team}>`＋12×`<2i {val,100}>`（初始化能力條）；**sub=1** `<6i {1,ctype,a,b,c,cnt}>`＋cnt×i32 items；**sub=2 8B `<2i {2,rc}>`**（**rc=1 成功關 Win9 回 Channel**；R13：-1 NOCASE 撞名、-3 非 4..14B、-4 保留字/curse.txt、-5 非法字元/體型、-6 特殊角未滿 Lv16、-7 含空白、-10 滿 3 槽；rc=11 多附 2i）；**sub=5 8B `{5,allowed}`**', '已驗證'),
    8038: ('C->S 刪除角色請求（**15B char[15] name**，**623B20** ← 刪角確認彈窗；需先有 `8498{0,0,0,1,0,0}` 解鎖按鈕）→ S->C **8039**（R13 M-18 已實作，含持久化與 selected_char 修正）', '已驗證'),
    8039: ('S->C 刪除角色結果（Channel **622260 L282018：12B `<3i {rc@0, a1@4, slot0@8}>`**；**rc==0 以 `slot0+1` 為 key 刪除本地角色**（L282141），故 @8 必為 **0-based 槽位**，隨後客戶端送 **C2S 8307{120}**；錯誤：-1=CHAR_016 刪除失敗、-2=CHAR_033、-3=CHAR_019 球團長須先交接、-4=CHAR_036、-5=SPECIALTEAM_031；R13 M-18 成功後補推 8498）', '已驗證'),
    8043: ('C->S Win8→Win9 基礎能力請求（**35B `<i23s2i>`**（673C70 變體 47B @0=1），668200；@27 char_type、@31 sel）→ S->C 8044（R13 M-16 記入 `_pending_create`）', '已驗證'),
    8044: ('S->C 開啟 Win9 CreateChar_2（66A070 L313794–313816：**104B `<26i>`**，[0] 必為 0（非 0 彈錯不開窗），[1..13] 寫 Win9 this[79..96]，[14..25] 為 12 項基礎能力；R13 M-16 已實作）', '已驗證'),
    8051: ('C->S Win8 角色體型清單查詢（**4B `<hh {id, type}>`**，668100；type=15 為 ChangeAvatar）→ S->C 8052（R13 M-16：一般回 ctype 1..5 state=1；ChangeAvatar 僅 GM state=1、其餘 state=2 不可用）', '已驗證'),
    8052: ('S->C Win8 角色體型清單（668E70 L312700：標頭 **`<hi>` 6B**＋cnt×**54B `<i23s3i7hB>`**：@0 char_type、@4 label[23]、@53 u8 state；R13 M-16 已實作）', '已驗證'),
    8310: ('C->S Channel 休眠／VIP／賽季補給查詢（**0B**，623CA0）；R13 M-18 回 `6222`（points/trophies 空徽章）＋`6220{0}`（PCBang/獎盃欄歸零）', '已驗證'),
    8498: ('S->C 帳號角色管理閘門推送（**5EEDF0 L258314：24B `<6i>`** → CharManager+3888/3892/3896/3900/3904/3908；**@12(+3900) 必須為 1 且 +3888%100==0**，否則 61FB00 L279673 點刪角鈕毫無反應；R13 M-18 於 `6134→6135` 後與 `8038→8039` 成功後送 `{0,0,0,1,0,0}`）', '已驗證'),
    8716: ('C->S Win8 CreateChar_Special1 初始化查詢（**2B**，668030）→ S->C 8717 隊伍清單（R13 M-16 已實作）', '已驗證'),
    8717: ('S->C Win8 特殊隊伍清單（669320 L313054：標頭 **`<hi>` 6B**＋cnt×**39B `<ih33s>`**；R13 M-16 回 `[(300,"Normal")]`）', '已驗證'),

    3005: ('Three client templates: `00655180` and `007125E0` copy the 33B/17B name fields plus dword fields; `007121C0` keeps an optional trailing byte gated by `byte_11B6A99`. Keep its cursor formula symbolic; these source writes do not establish runtime reachability or a server contract.', '部分'),
    5509: ('`006111E0` sends from the `button_ok` path only after title/message checks; source truncates title to 20 bytes and message to 256 bytes, then appends the message length and NUL-terminated text. The layout remains `24+Src`; no reply semantics or fixed contract is inferred from this client sender.', '部分'),
    6143: ('Four client sender paths retain their distinct count variables: three case-24 writers use a 2-byte prefix plus nested count-driven 4B/10B rows; `00AAC7D0` is reached through `00A91D30` case 24 and its 10B row writes 2B, 4B, then 4B. Preserve the formulas and loop values; no common fixed length, count bound, reachability, or server contract is inferred.', '部分'),
    6147: ('Three case-25 client templates iterate signed 16-bit counts and skip zero/negative-one entries; `0082DBC0` additionally gates its branch on `a2>900`, while the other two inspect two entries and may append a byte. Keep each cursor symbolic; source does not prove a count bound, runtime reachability, or server contract.', '部分'),
    6316: ('Four symbolic client writes across `007AB0D0`/`007AE380`: case 4 filters up to six input bytes equal to 255; `button_del_choice` has separate state 2/1/0 paths that append selected-slot values. Keep all four cursor expressions distinct; `callers_1=[]` does not establish unreachability or server semantics.', '部分'),
    6440: ('`00639970` writes a2 and a presence byte, then `strlen(Str)+1` bytes when non-empty; five direct caller addresses match the extracted list. Keep the cursor expression symbolic; no runtime reachability or server contract is inferred.', '部分'),
    6444: ('`00634CD0` case 3 copies `Destination` as a NUL-terminated string and sends from the cursor after `v5+1`; no direct lexical caller appears in the index. Preserve `2+v5` as the extracted expression and do not infer runtime reachability or a server contract.', '部分'),
    6450: ('`00790960` `button_ok` path reads club-name, URL, introduction, and join-type controls; it builds two separately length-prefixed strings, each including its NUL. Keep the cursor formula symbolic; this is client-source evidence only, and the virtual callback has no indexed direct caller, which does not prove unreachability or a server contract.', '部分'),
    6462: ('`007387B0` switch case writes a flag and a NUL-terminated `Destination` with a length field; the same function also emits PID 6472 from a separate buffer. Preserve the distinct PID cursor expressions and do not infer runtime reachability or server semantics.', '部分'),
    6472: ('`007387B0` switch case writes its own flag and NUL-terminated `Str` with a length field, distinct from the PID 6462 `Destination` branch. Preserve the symbolic cursor and do not infer runtime reachability or server semantics.', '部分'),
    6701: ('`00865950` writes `Src`, a `strlen(Str)!=0` flag, and includes the NUL-terminated string only when non-empty; direct caller addresses match the extracted list. Keep `dyn(v3-v4)` symbolic; no server contract or runtime reachability is inferred.', '部分'),
    7900: ('`00A2B7F0` splits a source count into 200-entry chunks, then each send uses its own `Src[j]` count and copies four bytes per row; direct callers are `00A2D2A0` and `00A37120` with different source gates. Preserve `4+4*Src[j]`; count bounds, runtime reachability, and server semantics are not inferred.', '部分'),
    8019: ('Three client templates share `58+2*a4`; they copy fixed name/title fields, `2*a4` bytes from a5, and conditionally write a dword at the cursor. The symbolic count expression is retained; it does not establish a single fixed packet size, runtime reachability, or server contract.', '部分'),
    9156: ('`00A690C0` client source copies a 15B prefix, stores `strlen(Destination)` as a dword, and includes the NUL-terminated string only when the length is positive; one indexed direct caller is preserved. Keep `20+v8` symbolic and do not infer a server reply contract.', '部分'),
    9302: ('`005FD010` copies a 15B prefix, stores `Src` as a dword, and copies `Src+1` bytes from the source buffer; indexed direct callers are retained. The `20+Src` expression is client-source evidence only, not a fixed contract or proof of reachability.', '部分'),
}

TCP_VAR_SEM = {
    "var:009898B0": ("`009898B0` client-source sender has dynamic PID local `v8`; only `v12==7 && v15>=2` copies `v15-2` bytes and sends under the `v8` PID expression. The caller index is empty; this does not prove unreachability or a server relay contract.", "部分"),
    "var:00A28000": ("`00A28000` is a separate virtual Game client-source callback with dynamic PID local `v8`; only `v12==7 && v15>=2` copies `v15-2` bytes and sends under the `v8` PID expression. No runtime reachability or server relay semantics are inferred.", "部分"),
}

P2P_SEM = {
    1000: ('C2H_CHARACTER_MOVE：{u32 charID, u32 flag(持球), f32 x, y, z}（20B）', '已驗證'),
    1007: ('SendPacket_Shoot 投籃動作（A1BDA0 建立 1007）', '已驗證'),
    1101: ('ProcessPacket_UserLogin（P2P 房間玩家登入/資料同步）', '已驗證'),
    1102: ('ProcessPacket_UserLogout（u32 charID）', '已驗證'),
    1103: ('ProcessPacket_UserRequest（u32 req）', '已驗證'),
    1300: ('候選權重／pair list（業務用途僅推定；結構 `{u8 field0, u8 count, count×{u8, u8}}`，相應讀取分支為 2+2*count B；A4D770 的 count-bounded read loop 與 iterator write loop 均被解析，並與 H2C 對應分支 layout 對上；未做 runtime capture）', '結構已交叉驗證'),
    5011: ('Lua call_relax（罰球/放鬆動作事件）', '已驗證'),
    6501: ('H2C reader A25200 讀取 {u32 id, u32 flag, f32 x,y,z, u8 a, u8 b}（22B）；目前唯一抽出的 P2P sender candidate A4BB00 寫入 {u32 id, u32 flag, f32 x,y,z, u32 a, u8 b}（25B），其 runtime 可達性及 P2P sender direction/role 均未證。A4BB00 只有 direct caller A4B600；A4B600 無 direct caller，完整 raw-backed PE sections 的 VA/RVA scan 未命中指標，抽出的 RTTI vtables 亦無 entry，故是強靜態 orphan 候選，非已證 runtime dead code。6501 的有效線上 sender／layout 留待 runtime 證據', '推定／待驗證'),
    6500: ('S2C_MOVE_DATA 移動同步（對照 VSLobby 同名錯誤字串）', '部分'),
    6600: ('比賽時間/節次狀態（4×u32；呼叫 Game.v[9] +36）', '部分'),
    6601: ('比賽結束/延長賽與結算（呼叫 v[9] overtime / v[10] endgame -> call_endgame/call_overtime）', '已驗證'),
    6602: ('開賽/跳球/節慶事件（call_start, call_event_xmas, call_straight_victory）', '已驗證'),
    6606: ('一般違例（call_violation）', '已驗證'),
    6611: ('比賽時間/狀態（u32；呼叫 Game.v[9] +36）', '部分'),
    6614: ('8 秒違例（call_violation_8sec）', '已驗證'),
    6615: ('5 秒違例（call_violation_5sec）', '已驗證'),
    6618: ('回場違例（call_violation_backcourt）', '已驗證'),
    6630: ('3 秒違例（call_violation_3sec）', '已驗證'),
    6633: ('比賽狀態切換（呼叫 Game.v[9] +36）', '部分'),
    6661: ('投降/認輸（T_MSG_GIVEUP_01/02；呼叫 Game.v[9] +36）', '已驗證'),
    6702: ('C2H 比分/時間/狀態校驗（"Home: %d, Away: %d", "Time Wrong", "State Wrong"）', '已驗證'),
    6703: ('C2H 進球請求/阻攻（"Goal Reqest..!!" / "Goal Blocked..!!"）', '已驗證'),
    6704: ('C2H Host 準備完成（"Host m_bIsGameReady is true"）', '已驗證'),
    6705: ('C2H 開賽前請求（"Game didn\'t started yet."）', '已驗證'),
    20005: ('P2P Ping/RTT 請求（2×u32）', '部分'),
    20006: ('P2P Ping/RTT 回覆（3×u32）', '部分'),
}

FAMILY_DESC = {
    1: '登入、二階段認證、入場（1003..1504）',
    3: '大廳 / 房間列表 / 邀請 / 錦標賽邀請（30xx..35xx）',
    4: '房間前置 / 狀態（40xx..41xx）',
    5: '好友、紙條、邀請、社交（50xx..55xx）',
    6: '角色、頻道、房間、聊天、道具/技能/球團同步（60xx..69xx，數量最多）',
    7: '比賽流程、商城/背包/通知（70xx..79xx）',
    8: '球團、錦標賽、比賽結束、排行榜、特殊服裝（80xx..88xx）',
    9: '觀察者（900x）與 VSLobby / 互動小遊戲 / 檢舉 / 活動（91xx..95xx）',
    10: 'ID 檢查、球團名稱、廣播道具（1001x..1002x）',
    12: '活動（1200x）',
    15: '外部/網頁認證、任務與 VSLobby cheat（1500x..1540x）',
    20: '心跳與客戶端診斷回報（20000..20002）',
    32: 'P2P 中繼控制通道（走主 TCP，32100..32118）',
    40: '大廳擴充（40000..40002）',
}


def esc(s):
    s = str(s).replace('\r', ' ').replace('\n', ' ').replace('\t', ' ')
    return s.replace('|', '\\|').strip()


def fn_ref(addr):
    if not addr or addr not in ADDR2IDX:
        return esc(addr or '-')
    fn = FUNCS[ADDR2IDX[addr]]
    return f"`0x{addr}` (L{fn['line']})"


def s2c_min_len_display(records, has_reads):
    """Render numeric lower bounds and symbolic reader formulas without zeroing them."""
    numeric = sorted({record.get('min_len') for record in records
                      if isinstance(record.get('min_len'), int)})
    formulas = sorted({record.get('min_len') for record in records
                       if isinstance(record.get('min_len'), str) and record.get('min_len')})
    if has_reads:
        labels = [f'≥{numeric[0]}'] if numeric else []
        labels.extend(f'≥`{esc(formula)}`' for formula in formulas)
        return ' / '.join(labels) or '—'
    if numeric == [0]:
        return '0'
    return ' / '.join(map(str, numeric[:3])) or '—'


def s2c_c2s_pid_label(pid, c2s_ids):
    """Render an evidence-qualified C2S PID reference for an S2C row.

    The numerical-neighbor fallback is only an indexing hint; direct sender/UI
    paths must be stated as such and are not inferred from PID arithmetic.
    """
    if pid == 6009:
        return '`6010`（已確認 Channel enter flow）'
    if pid == 1032:
        return '`1031`（client PID 關聯；server 不以此流程回覆）'
    if pid == 10011:
        return '`10010`（僅客戶端 UI 路由對照；未證伺服器回覆關係）'
    candidate = pid - 1
    return f'`{candidate}`' if candidate in c2s_ids else ''


def fam_of(pid):
    return pid // 1000


def short_strings(strs, limit=3, maxlen=48):
    out = []
    for s in strs or []:
        if s.startswith('T_MSG') or '=' in s:
            t = s if len(s) <= maxlen else s[:maxlen - 1] + '…'
        elif re.match(r'^(call_|[A-Za-z]:|.*\.(cpp|bml|lub|log|txt)$|sprite_|button_|cv_|st_)', s):
            t = s
        else:
            continue
        if t not in out:
            out.append(t)
        if len(out) >= limit:
            break
    return '<br>'.join(esc(x) for x in out) if out else ''


def s2c_zero_disposition(recs):
    cats = set()
    for r in recs:
        fa = r.get('handler')
        if not fa or fa not in ADDR2IDX:
            continue
        if fa == '00A2C910':
            cats.add('GameEND（不讀取）')
            continue
        if fa == '0072C230':
            cats.add('空通知(心跳)')
            continue
        if fa == '00A72240':
            cats.add('空通知(LoadStage)')
            continue
        b = BODIES[ADDR2IDX[fa]]
        if '+ 160)' in b:
            cats.add('轉 UI vslot[40]')
        elif len(b) < 450:
            cats.add('空通知/no-op')
        else:
            cats.add('未直接解引用')
    return '、'.join(sorted(cats)) if cats else '無直接讀取'


def gen_c2s():
    all_sends = [record for records in TCP['c2s'].values() for record in records]
    numeric_keys = [key for key in TCP['c2s'] if key.isdigit()]
    variable_keys = [key for key in TCP['c2s'] if not key.isdigit()]
    numeric_send_count = sum(len(TCP['c2s'][key]) for key in numeric_keys)
    variable_send_count = sum(len(TCP['c2s'][key]) for key in variable_keys)
    main_sends = [record for record in all_sends if record.get('channel') == 'main']
    observer_sends = [record for record in all_sends if record.get('channel') == 'observer']
    main_functions = {record['fn'] for record in main_sends}
    observer_functions = {record['fn'] for record in observer_sends}
    static_send_count = sum(isinstance(record.get('len'), int) for record in all_sends)
    length_audit = compare_c2s_length_records(INVENTORY['tcp_c2s_sites'], all_sends)
    conditional_pids = (6330, 6343, 6345)
    conditional_records = [
        record for record in all_sends
        if record.get('pid') in conditional_pids
        and record.get('len_raw') == 'v7 - (bool *)&v9'
    ]
    conditional_pid_counts = {
        pid: sum(record.get('pid') == pid for record in conditional_records)
        for pid in conditional_pids
    }
    conditional_functions = {record['fn'] for record in conditional_records}
    symbolic_send_count = len(all_sends) - static_send_count
    other_symbolic_count = symbolic_send_count - len(conditional_records)
    reviewed_symbolic_pids = (
        3001, 3005, 5001, 5509, 6035, 6038, 6053, 6069, 6143, 6147,
        6211, 6310, 6316, 6382, 6440, 6444, 6450, 6462, 6472, 6701,
        6882, 6892, 7900, 8001, 8003, 8005, 8019, 9004, 9156, 9302,
        10021, 32107, 32109,
    )
    reviewed_symbolic_var_keys = ("var:009898B0", "var:00A28000")
    reviewed_symbolic_keys = tuple(str(pid) for pid in reviewed_symbolic_pids) + reviewed_symbolic_var_keys
    reviewed_symbolic_records = [
        record for key in reviewed_symbolic_keys
        for record in TCP['c2s'].get(key, [])
        if not isinstance(record.get('len'), int)
    ]
    reviewed_symbolic_identities = {
        (record.get('pid'), record['fn'], record.get('len_raw'))
        for record in reviewed_symbolic_records
    }
    nonconditional_symbolic_records = [
        record for record in all_sends
        if not isinstance(record.get('len'), int)
        and not (record.get('pid') in conditional_pids
                 and record.get('len_raw') == 'v7 - (bool *)&v9')
    ]
    nonconditional_symbolic_identities = {
        (record.get('pid'), record['fn'], record.get('len_raw'))
        for record in nonconditional_symbolic_records
    }
    previous_reviewed_pids = (6035, 6038, 6310, 6382)
    previous_reviewed_counts = {
        pid: sum(record.get('pid') == pid for record in reviewed_symbolic_records)
        for pid in previous_reviewed_pids
    }
    previous_reviewed_records = sum(previous_reviewed_counts.values())
    newly_reviewed_records = len(reviewed_symbolic_records) - previous_reviewed_records
    newly_reviewed_key_count = len(reviewed_symbolic_keys) - len(previous_reviewed_pids)
    unreviewed_symbolic_count = other_symbolic_count - len(reviewed_symbolic_records)
    if (len(reviewed_symbolic_pids) != 33 or len(reviewed_symbolic_var_keys) != 2
            or len(reviewed_symbolic_records) != 75
            or reviewed_symbolic_identities != nonconditional_symbolic_identities
            or previous_reviewed_counts != {6035: 1, 6038: 17, 6310: 3, 6382: 2}
            or previous_reviewed_records != 23 or newly_reviewed_records != 52
            or newly_reviewed_key_count != 31 or unreviewed_symbolic_count != 0):
        raise AssertionError(
            'unexpected non-conditional source-review inventory: '
            f'keys={len(reviewed_symbolic_keys)}, records={len(reviewed_symbolic_records)}, '
            f'previous={previous_reviewed_counts}, new={newly_reviewed_records}, '
            f'unreviewed={unreviewed_symbolic_count}')
    lines = [
        '# 附錄 A：TCP C->S 封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）',
        '',
        f'> 來源：`tools/re/tcp_layouts.json`（`sub_C6E600` 主通道 {len(main_sends)} 筆發送紀錄／{len(main_functions)} 個發送函式，`sub_C6E8E0` 觀察者通道 {len(observer_sends)} 筆發送紀錄／{len(observer_functions)} 個發送函式；合計 {len(all_sends)} 筆發送紀錄）。',
        '> 長度為 payload 位元組數（**不含** 8-byte `CTCPPacketCoder` 標頭；線上不會出現額外 5-byte composer 標頭）。',
        '> 多個長度代表不同發送點或不同條件分支；`動態` 代表含 `strlen`/迴圈計數之可變長封包。所有靜態長度皆通過 `0 <= len <= 65535` 檢查。',
        '',
        f'- 數字常數 PID key：**{len(numeric_keys)}**；numeric-key 發送紀錄：**{numeric_send_count}**；另有 **{len(variable_keys)} 個 `var:` key／{variable_send_count} 筆變數 PID 發送紀錄**；合計 **{len(all_sends)}** 筆。',
        '- `32118` 是 `sub_C6E650` 的 TCP 發送失敗回報，**不在 `tcp_layouts.json["c2s"]` 的 4 個 `var:` key 或本附錄 954 筆中**。',
        f'- 靜態長度發送紀錄：**{static_send_count} / {len(all_sends)}**（其餘含動態游標差分或可變長來源；loop write 的重複次數／stride 在欄位摘要中標示）',
        f'- 與 inventory 的逐發送點長度對帳：先前已有整數長度的 **{length_audit["inventory_static_count"]}** 筆全數 **{len(length_audit["agreements"])}/{length_audit["inventory_static_count"]}** 相符；loop-aware analyzer 另解出 **{len(length_audit["newly_static"])}** 筆，故合計 {static_send_count} 筆靜態長度、{len(length_audit["unresolved"])} 筆仍為 symbolic/non-static；長度矛盾 **{len(length_audit["disagreements"])}**、先前靜態但現未解 **{len(length_audit["lost_static"])}**。更早的 **813** 是以 `(function, PID, len_raw)` 做重複鍵 Cartesian 比對的錯誤計數（兩組重複 sender sites 多算 8 次），不是一致紀錄數；現以 channel、raw PID/length、buffer stack offset/raw expression 建立一對一 identity。',
        f'- 非靜態／symbolic 長度發送紀錄：**{symbolic_send_count} / {len(all_sends)}**；其中 PID `6330/6343/6345` 共 **{len(conditional_records)}** 筆（各 {conditional_pid_counts[6330]}/{conditional_pid_counts[6343]}/{conditional_pid_counts[6345]} 筆、共用 {len(conditional_functions)} 個 sender functions）已逐 source 對帳：`6330` 的 `v13==1` 為 **16/17B**，`6343` 的 `v13==2` 與 `6345` 的 `v13==4` 均為 **15/16B**（`v5==1` 時加尾端 u8）。其餘 **{other_symbolic_count}** 筆均逐一核對 sender source 的分支、cursor formula 與 caller 索引（無 direct caller 的 virtual callback 仍不據此推定不可達），涵蓋 **{len(reviewed_symbolic_pids)} 個數字 PID key 與 {len(reviewed_symbolic_var_keys)} 個 `var:` key**；其中既有 PID `6035/6038/6310/6382` 的 **{previous_reviewed_records}** 筆與本輪新增 **{newly_reviewed_records}** 筆。所有 **{symbolic_send_count}** 筆 symbolic/non-static records 均有 source-review coverage；未覆核 **{unreviewed_symbolic_count}** 筆。保留每筆原有 symbolic expression；已核分支大小仍不等於單一固定封包長度、runtime reachability 或 server contract。',
        '',
    ]
    by_fam = defaultdict(list)
    for k, rs in TCP['c2s'].items():
        if k.isdigit():
            by_fam[fam_of(int(k))].append((int(k), rs))
        else:
            by_fam[-1].append((k, rs))
    for fam in sorted(by_fam):
        title = FAMILY_DESC.get(fam, '其他 / 變數 PID 轉發' if fam == -1 else f'{fam*1000} 段')
        lines.append(f'## {title}')
        lines.append('')
        lines.append('| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |')
        lines.append('|---:|---|---|---|---|---|---|')
        for pid, rs in sorted(by_fam[fam], key=lambda x: x[0] if isinstance(x[0], int) else 999999):
            stat_lens = sorted({r['len'] for r in rs if isinstance(r['len'], int)})
            has_dyn = any(not isinstance(r['len'], int) for r in rs)
            len_s = ', '.join(str(x) for x in stat_lens[:6])
            if len(stat_lens) > 6:
                len_s += f'…({len(stat_lens)})'
            if has_dyn:
                dyn_ex = next((r['len_raw'] for r in rs if not isinstance(r['len'], int)), '')
                len_s = (len_s + ' + ' if len_s else '') + f'動態 (`{esc(dyn_ex)[:32]}`)'
            if pid in (6330, 6343, 6345):
                modes = {6330: (16, 17, 'v13==1'), 6343: (15, 16, 'v13==2'), 6345: (15, 16, 'v13==4')}
                low, high, mode = modes[pid]
                len_s = f'{low}B / {high}B（{mode} 條件式）'
            fns = []
            for r in rs:
                if r['fn'] not in fns:
                    fns.append(r['fn'])
            fn_s = '<br>'.join(fn_ref(a) for a in fns[:2])
            if len(fns) > 2:
                fn_s += f'<br>（共 {len(fns)} 處）'
            # pick record with most writes as field example
            best = max(rs, key=lambda r: len(r.get('writes', [])))
            wparts = []
            for w in best.get('writes', [])[:8]:
                wd = w['width']
                wd_s = str(wd) if isinstance(wd, int) else esc(str(wd)[:12])
                src = esc(w['src'][:22])
                repeat_s = ''
                for repeat in w.get('repeat', []):
                    repeat_s += f"×{repeat['count']}@{repeat.get('stride')}"
                wparts.append(f"+{w['off']}[{wd_s}]{repeat_s}={src}")
            if len(best.get('writes', [])) > 8:
                wparts.append(f"…共{len(best['writes'])}欄")
            w_s = '<br>'.join(wparts) if wparts else '（無 stack 寫入／直接轉發）'
            if pid in (6330, 6343, 6345):
                # The generic write collector sees v12 at the start of 6330,
                # but misses the mode-dependent 15-byte memcpy and optional
                # tail byte. Render only the source-verified selected branch.
                w_s = {
                    6330: '+0[1]=v12（v13==1）<br>+1[15]=memcpy(this+offset)<br>+16[1]=u8(v8!=0)（v5==1）',
                    6343: '+0[15]=memcpy(this+offset)<br>+15[1]=u8(v8!=0)（v5==1）',
                    6345: '+0[15]=memcpy(this+offset)<br>+15[1]=u8(v8!=0)（v5==1）',
                }[pid]
            strs = []
            for r in rs:
                strs.extend(r.get('strings', []))
            st_s = short_strings(strs)
            if isinstance(pid, int):
                sem, conf = TCP_SEM.get(pid, ('（未個別命名，請參照欄位與字串）', '結構已抽出' if stat_lens else '部分'))
            else:
                sem, conf = TCP_VAR_SEM.get(str(pid), ('變數 PID 轉發（P2P/replay/observer relay）', '部分'))
            pid_s = f'`{pid}`' if isinstance(pid, int) else f'`{esc(pid)}`'
            lines.append(f'| {pid_s} | {len_s} | {fn_s} | {esc(w_s)} | {st_s} | {esc(sem)} | {conf} |')
        lines.append('')
    with open(_os.path.join(DOCS, 'appendix-tcp-c2s.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


def gen_s2c():
    base_callers = TCP.get('s2c_base_callers', [])
    base_slot43_scope = TCP.get('s2c_base_slot43_scope', {})
    base_call_graph = TCP.get('s2c_base_call_graph', {})
    base_forwarder_meta = TCP.get('s2c_base_forwarder_meta', {})
    forwarder_gate = base_forwarder_meta.get('dispatch_gate', {})
    forwarder_vcall = base_forwarder_meta.get('dynamic_vtable_dispatch', {})
    forwarder_fallback = base_forwarder_meta.get('fallback', {})
    fallback_global_gate = forwarder_fallback.get('global_gate', {})
    fallback_case_list = '、'.join(f'`{pid}`' for pid in forwarder_fallback.get('pid_cases', []))
    fallback_vtable_list = '、'.join(
        f"PID `{item['pid']}`→vtable[{item['slot']}] (+{item['byte_offset']})"
        for item in forwarder_fallback.get('runtime_vtable_dispatches', [])
    ) or '無'
    slot43_class_count = base_slot43_scope.get('primary_derived_class_count', 0)
    slot43_scope_additions = base_slot43_scope.get('pyclassinformer_direct_base_additions', [])
    slot43_scope_additions_list = '、'.join(f'`{owner}`' for owner in slot43_scope_additions) or '無'
    slot43_confirmed_count = base_slot43_scope.get('confirmed_direct_caller_class_count', 0)
    slot43_unconfirmed_count = base_slot43_scope.get('not_confirmed_by_direct_xref_class_count', 0)
    slot43_call_graph_reachable = base_call_graph.get('reachable_slot43_entry_count', 0)
    slot43_call_graph_total = base_call_graph.get('slot43_entry_count', 0)
    slot43_call_graph_transitive_only = base_call_graph.get('transitive_only_entry_count', 0)
    slot43_target_analysis = base_slot43_scope.get('target_analysis', {})
    slot43_body_counts = slot43_target_analysis.get('target_entry_body_classification_counts', {})
    slot43_unique_body_counts = slot43_target_analysis.get('unique_target_body_classification_counts', {})
    slot43_runtime_slots = slot43_target_analysis.get('runtime_vtable_slots', [])
    slot43_runtime_dispatches = slot43_target_analysis.get('runtime_vtable_dispatches', [])
    slot43_runtime_candidate_count = slot43_target_analysis.get('runtime_vtable_primary_rtti_candidate_count', 0)
    slot43_runtime_candidate_bodies = slot43_target_analysis.get('runtime_vtable_primary_rtti_candidate_body_count', 0)
    slot43_runtime_unique_candidates = slot43_target_analysis.get('runtime_vtable_primary_rtti_unique_candidate_count', 0)
    slot43_runtime_receiver_verified = slot43_target_analysis.get('runtime_vtable_receiver_binding_verified_count', 0)
    slot43_runtime_factory_method = slot43_target_analysis.get('runtime_vtable_owner_factory_method', 'unknown')
    slot43_runtime_factory_vtable_slot = slot43_target_analysis.get('runtime_vtable_owner_factory_vtable_slot')
    slot43_runtime_factory_case_routes = slot43_target_analysis.get('runtime_vtable_owner_factory_case_route_count', 0)
    slot43_runtime_factory_case_owners = slot43_target_analysis.get('runtime_vtable_owner_factory_case_owner_count', 0)
    slot43_runtime_route_pair_unique = slot43_target_analysis.get('runtime_vtable_primary_rtti_route_pair_unique_count', 0)
    slot43_body_summary = (
        f"{slot43_target_analysis.get('unique_target_function_count', 0)} 個 slot[43] target functions "
        f"均有反編譯本文；entry 分類為 {slot43_body_counts.get('direct_base_call', 0)} 個 direct-base call、"
        f"{slot43_body_counts.get('empty_body', 0)} 個本文僅 `;`（{slot43_unique_body_counts.get('empty_body', 0)} 個 unique target）、"
        f"{slot43_body_counts.get('local_pid_dispatch_without_direct_base_call', 0)} 個有本地 PID cases 但無 direct base call、"
        f"{slot43_body_counts.get('returns_first_argument', 0)} 個僅回傳第一個參數。"
        f"其中 {slot43_target_analysis.get('shared_target_function_count', 0)} 個 target addresses 被多個 RTTI vtable 共用"
        f"（{slot43_target_analysis.get('shared_target_extra_class_entry_count', 0)} 個額外 class entries，不是獨立 target functions）。"
    )
    slot43_runtime_summary = (
        f"另 {slot43_target_analysis.get('runtime_vtable_dispatch_function_count', 0)} 個 target body 有 "
        f"{slot43_target_analysis.get('runtime_vtable_dispatch_route_count', 0)} 個 PID-specific runtime vtable routes "
        f"（slots {', '.join(map(str, slot43_runtime_slots))}）；其中 {slot43_runtime_receiver_verified} 筆反編譯 call expression 均以 handler `this` 讀取 vptr 並作為 receiver；"
        f"{slot43_runtime_candidate_count} 筆可由各 owner 的 primary RTTI vtable 對照到 {slot43_runtime_unique_candidates} 個 unique slot candidate，"
        f"{slot43_runtime_candidate_bodies} 筆有反編譯本文。另 {slot43_runtime_factory_case_routes}/"
        f"{slot43_target_analysis.get('runtime_vtable_dispatch_route_count', 0)} 筆 route 可對上 "
        f"`CGameFactoryImp::sub_{str(slot43_runtime_factory_method).lstrip('0')}` vtable[{slot43_runtime_factory_vtable_slot}] "
        f"中的 owner constructor selector（{slot43_runtime_factory_case_owners} 個 owner）；"
        f"{slot43_runtime_route_pair_unique}/{slot43_target_analysis.get('runtime_vtable_dispatch_route_count', 0)} 個 "
        "(slot[43] dispatcher, inner slot target) pair 在已解析的 offset=0 RTTI vtables 中各只匹配一個 owner table。"
        "這只是靜態 constructor/RTTI metadata 對照，不連結 factory selector 呼叫值或建立的物件與 runtime receiver；"
        "這些仍是 class-specific 靜態候選；不證明執行時 receiver 的動態型別/override，也不解析候選函式內後續 indirect calls。"
    )
    base_callers_without_local_cases = [
        caller.get('owner', '').removeprefix('CInterfaceLayer_')
        for caller in base_callers if caller.get('local_dispatch_pid_count') == 0
    ]
    base_callers_without_local_cases_list = '、'.join(
        f'`{name}`' for name in base_callers_without_local_cases
    ) or '無'
    lines = [
        '# 附錄 B：TCP S->C 封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）',
        '',
        '> 來源：`tools/re/tcp_layouts.json` + `tools/re/inventory.json`（116 個 TCP dispatcher，0 未解析區間，1,242 個 handler 綁定，0 個空 handler）。',
        '> `最小讀取` 為各綁定 handler（含直接呼叫的 helper）實際解引用 payload 的最大位元組下界；**不等於固定封包長**。',
        '> `C->S PID 對照` 欄預設只列存在的數字相鄰 PID（通常為 `PID-1`），是機械索引線索、**不是 request/reply 證據**；只有語義註記另列直接 sender/handler 路徑時才標示已確認關聯。',
        '> 若列出讀取欄位但顯示 `≥0`，表示靜態分析未能化約出正的位移下界；**不是**封包可為 0B 的證據，應以原始讀取欄位、條件路徑與人工公式為準。',
        '> `無直接讀取` 共分三類，**不可一律當作 0-byte 封包**：',
        '> 1. `空通知/no-op`、`空通知(心跳)`、`空通知(LoadStage)` 或 `GameEND（不讀取）`：確實不使用 payload（如 `1302`、`20001`、`7013/8064/8107/8280/8405`）。',
        '> 2. `轉 UI vslot[40]`：轉交 UI window 的 `vtable[40]`（`+0xA0`/`+160`）解析（如 `6306/6308/6311/6317/6341`），payload 由目標視窗讀取。',
        '> 3. `未直接解引用`：經由其他 vtable/成員指標或全域緩衝間接使用。',
        '',
        f'- Layer/global dispatcher：**{len(TCP["s2c"])} PID**；有抽出直接讀取：**{sum(1 for recs in TCP["s2c"].values() if any(r.get("reads") for r in recs))}**；無直接讀取：**{sum(1 for recs in TCP["s2c"].values() if not any(r.get("reads") for r in recs))}**',
        f'- Base routine `sub_5EB290`（獨立範圍）：**{len(TCP.get("s2c_base", {}))} PID / {sum(len(actions) for actions in TCP.get("s2c_base", {}).values())} actions**；與 layer/global 重疊 **{TCP.get("s2c_base_meta", {}).get("layer_overlap_pid_count", 0)}**、base-only **{TCP.get("s2c_base_meta", {}).get("base_only_pid_count", 0)}**、兩範圍聯集 **{TCP.get("s2c_base_meta", {}).get("union_pid_count", len(TCP["s2c"]))} PID**。primary RTTI slot[43] 掃描 **{slot43_class_count} 個 layer-family entries**（額外依 PyClassInformer base 關係納入：{slot43_scope_additions_list}），其中 **{slot43_confirmed_count} 個**有 direct-xref caller 證據，另 **{slot43_unconfirmed_count} 個**未由 direct xref 證實（不代表沒有間接／runtime 路徑）；direct-call xref closure 到達 **{slot43_call_graph_reachable}/{slot43_call_graph_total}** 個 slot[43] entry（transitive-only **{slot43_call_graph_transitive_only}**，不含 vtable／function-pointer edge）；已確認的 **{len(base_callers)} 個** entry callers 列於 base 區段，**不可推定每個 layer 都會呼叫**。{slot43_body_summary}{slot43_runtime_summary}',
        '',
        '| PID | C->S PID 對照（鄰近候選，非回覆證據） | 代表處理層與函式（VA / `.c` 行） | 最小讀取 | 讀取欄位摘要（節錄） | 字串線索 | 語義註解 / 無讀取原因 | 信心度 |',
        '|---:|---|---|---:|---|---|---|---|',
    ]
    c2s_ids = {int(k) for k in TCP['c2s'] if k.isdigit()}
    for pid_s, recs in sorted(TCP['s2c'].items(), key=lambda x: int(x[0])):
        pid = int(pid_s)
        pair = s2c_c2s_pid_label(pid, c2s_ids)
        owners = []
        fns = []
        for r in recs:
            ow = (r.get('owner') or '').replace('CInterfaceLayer_', 'UI:').replace('CLogicLayer_', 'Logic:')
            if ow and ow not in owners:
                owners.append(ow)
            if r.get('handler') and r['handler'] not in fns:
                fns.append(r['handler'])
        own_s = ', '.join(owners[:3]) + (f' 等{len(owners)}層' if len(owners) > 3 else '')
        fn_s = '<br>'.join(fn_ref(a) for a in fns[:2])
        if len(fns) > 2:
            fn_s += f'<br>（共 {len(fns)} 綁定）'
        has_reads = any(r.get('reads') for r in recs)
        ml_s = s2c_min_len_display(recs, has_reads)
        best = max(recs, key=lambda r: len(r.get('reads') or []))
        rparts = []
        for rd in (best.get('reads') or [])[:8]:
            lp = '*loop' if rd.get('loop') else ''
            rparts.append(f"+{rd['off']}:{rd['kind']}[{rd['width']}]{lp}")
        if len(best.get('reads') or []) > 8:
            rparts.append(f"…共{len(best['reads'])}讀取")
        rd_s = '<br>'.join(esc(x) for x in rparts) if rparts else s2c_zero_disposition(recs)
        strs = []
        for r in recs:
            strs.extend(r.get('strings', []))
        st_s = short_strings(strs)
        sem, conf = TCP_SEM.get(pid, ('', '結構已抽出' if has_reads else '待追蹤'))
        if not sem and not has_reads:
            sem = s2c_zero_disposition(recs)
            if '空通知' in sem or 'GameEND' in sem:
                conf = '已驗證(無讀取)'
            elif '轉 UI' in sem:
                conf = '部分(間接)'
        lines.append(f'| `{pid}` | {pair} | {esc(own_s)}<br>{fn_s} | {ml_s} | {rd_s} | {st_s} | {esc(sem)} | {conf} |')

    base_routes = TCP.get('s2c_base', {})
    base_meta = TCP.get('s2c_base_meta', {})
    if base_routes:
        base_action_count = sum(len(actions) for actions in base_routes.values())
        lines.extend([
            '',
            '## Base routine 補充分派：`CInterfaceLayer::sub_5EB290`（不視為每層綁定）',
            '',
            f'> 本節以獨立 owner/scope 記錄 `sub_5EB290` 本身的 69 個 PID 分派與 action routes，不把它複製到 116 個 layer/global dispatcher。primary RTTI vtable slot[43] 共掃描 **{slot43_class_count} 個 primary RTTI slot[43] entries**（以 `CInterfaceLayer_*` prefix 為主，另依 PyClassInformer base 關係納入 {slot43_scope_additions_list}）：**{slot43_confirmed_count} 個**有直接 xref caller 證據，另 **{slot43_unconfirmed_count} 個**未由 direct xref 證實；後者不代表沒有間接呼叫或 runtime 派送。direct-call xref closure 到達 **{slot43_call_graph_reachable}/{slot43_call_graph_total}** 個 slot[43] entries，transitive-only 為 **{slot43_call_graph_transitive_only}**（直接 xref 圖中沒有額外 helper-only path；vtable／function-pointer edges 不在圖內）。已確認的 **{len(base_callers)} 個 slot[43] target functions** 在函式 entry、第一個 if/switch/loop 前直接呼叫 base；函式 VA 與本地 PID case 數見下表，完整 slot[43] class／VA／本文分類／vtable routes 見 `tcp_layouts.json` 的 `s2c_base_slot43_scope`。本文盤點：{slot43_body_summary}{slot43_runtime_summary}這只證明列出的直接 caller 確實經過 base，不代表每個 layer 都會呼叫（本地 PID case 數為 0 者：{base_callers_without_local_cases_list}）。特別是 `sub_5EB9C0` 的 runtime handoff 有條件：`{forwarder_gate.get("function")}` 檢查 `v8+{forwarder_gate.get("object_field_offset_bytes")}`（非零）時呼叫 `v8` 的 `vtable[{forwarder_vcall.get("slot")}]`（`+{forwarder_vcall.get("byte_offset")}`）；PID `{forwarder_vcall.get("special_case_pid")}` 在 gate 為 0 時也會於特殊 setup 後呼叫該 slot；其餘 gate=0 路徑轉到 `{forwarder_fallback.get("handler")}`；fallback 還要求 `{fallback_global_gate.get("function")}()+{fallback_global_gate.get("object_field_offset_bytes")}` 的 gate 非零，才會進入其 {len(forwarder_fallback.get("pid_cases", []))} 個 PID case（{fallback_case_list}）；其中 {fallback_vtable_list}，slot target 仍動態。runtime class／最終 reader 仍未解析。下列 `≥N` 只是已解析目標函式的讀取下界，不等於完整 wire 長度。',
            '',
            f'- Base PID：**{len(base_routes)}**；action/call records：**{base_action_count}**；對 layer/global PID 重疊 **{base_meta.get("layer_overlap_pid_count", 0)}**、base-only **{base_meta.get("base_only_pid_count", 0)}**；聯集 **{base_meta.get("union_pid_count", len(TCP["s2c"]))}** 個不同 PID。',
            '',
            '### Slot[43] target bodies 的 runtime vtable routes（owner primary RTTI 靜態候選）',
            '',
            '> 下列列出 handler body 中按 PID 靜態可見的間接 vtable call site。`sub_59B7B0`（`CGameFactoryImp` vtable slot[7]）的 switch case 會直接呼叫對應 `CInterfaceLayer_*` constructor；表中列出 owner case。20 筆 route 的 `(slot[43] dispatcher, inner slot target)` pair，在目前解析到的 offset=0 primary RTTI tables 中各只匹配一個 owner table。這仍是靜態 constructor／RTTI metadata 對照，不連結 factory selector 的實際呼叫值、建立的物件與 runtime receiver；不證明該時刻動態型別／無 subclass override，候選函式內後續 indirect calls 亦未解析。xref closure 不跨越 function-pointer edges。',
            '',
            '| slot[43] owner | `sub_59B7B0` factory case | 函式 VA | PID | 間接 vtable slot | 位移 | receiver/vptr binding | owner primary RTTI candidate | candidate body | candidate method owner | direct-xref graph distance to base | matching offset=0 RTTI route-pair table(s) | resolution limit |',
            '|---|---:|---:|---:|---:|---:|---|---:|---|---|---:|---|---|',
        ])
        for route in slot43_runtime_dispatches:
            candidate_addr = route.get('primary_rtti_vtable_target')
            candidate_method_owners = ', '.join(route.get('primary_rtti_vtable_target_pyclassinformer_method_owners', [])) or '—'
            candidate_graph_depth = route.get('primary_rtti_vtable_target_direct_call_graph_min_edges_to_base')
            receiver_arg = route.get('primary_rtti_candidate_receiver_argument') or 'unverified'
            vptr_base = route.get('primary_rtti_candidate_vptr_base') or 'unverified'
            receiver_binding = f'vptr base: {vptr_base}; call arg: {receiver_arg}'
            factory_selector = route.get('owner_factory_case_selector')
            factory_case = f'case {factory_selector}' if factory_selector is not None else 'unresolved'
            pair_owners = ', '.join(route.get('primary_rtti_route_pair_match_owners', [])) or 'none'
            pair_matches = f'{route.get("primary_rtti_route_pair_match_count", 0)}: {pair_owners}'
            lines.append(
                f'| `{esc(route["owner"])}` | `{factory_case}` | `0x{route["dispatcher"]}` | '
                f'`{route["pid"]}` (`0x{route["pid"]:04X}`) | '
                f'`vtable[{route["slot"]}]` | `+{route["byte_offset"]}` | '
                f'{esc(receiver_binding)} | {fn_ref(candidate_addr) if candidate_addr else "unavailable"} | '
                f'{route.get("primary_rtti_vtable_target_body_status", "unknown")} | '
                f'{esc(candidate_method_owners)} | '
                f'{candidate_graph_depth if candidate_graph_depth is not None else "not found"} | '
                f'{esc(pair_matches)} | `'
                f'{esc(route.get("target_resolution", "unresolved"))}` |'
            )
        lines.extend([
            '',
            '| 已確認直接呼叫 base 的 derived layer | vtable slot[43] 函式 VA | 本地 PID case 數 | 呼叫位置 |',
            '|---|---:|---:|---|',
        ])
        for caller in base_callers:
            layer_name = caller.get('owner', '').removeprefix('CInterfaceLayer_')
            call_order = 'entry（第一個控制流程前）' if caller.get('base_call_before_first_control_flow') else '需逐案確認'
            lines.append(
                f'| `CInterfaceLayer_{esc(layer_name)}` | `0x{caller.get("dispatcher", "")}` | '
                f'{caller.get("local_dispatch_pid_count", 0)} | {call_order} |'
            )
        lines.extend([
            '',
            '| PID | Base action route(s) → 目標函式 | 直接目標的 payload 讀取摘要（下界／節錄） | Scope |',
            '|---:|---|---|---|',
        ])
        for pid_s, actions in sorted(base_routes.items(), key=lambda item: int(item[0])):
            action_routes = []
            read_summaries = []
            for action_index, action in enumerate(actions, 1):
                call_routes = []
                action_reads = []
                for call in action.get('calls', []):
                    via = call.get('via') or 'unresolved'
                    handler = call.get('handler')
                    if handler:
                        target_ref = fn_ref(handler)
                    elif call.get('base_vtable_handler'):
                        target_ref = f"runtime target varies (base default `{call['base_vtable_handler']}`)"
                    else:
                        target_ref = 'indirect target'
                    call_routes.append(f'`{esc(via)}` → {target_ref}')
                    if call.get('note'):
                        action_reads.append(esc(call['note']))
                    elif call.get('n_reads', 0):
                        rdparts = []
                        for rd in call.get('reads', [])[:5]:
                            loop = '*loop' if rd.get('loop') else ''
                            rdparts.append(f"+{rd.get('off')}:{rd.get('kind')}[{rd.get('width')}]{loop}")
                        if call.get('n_reads', 0) > 5:
                            rdparts.append(f"…共{call['n_reads']}讀取")
                        low = call.get('min_len')
                        low_s = f'≥{low}B；' if isinstance(low, int) else ''
                        action_reads.append(low_s + ', '.join(esc(part) for part in rdparts))
                    else:
                        action_reads.append('目標函式未抽出直接 payload 讀取（不等於完整封包長度 0B）')
                action_routes.append(f'A{action_index}: ' + ('<br>'.join(call_routes) if call_routes else 'unresolved route'))
                read_summaries.append(f'A{action_index}: ' + ('<br>'.join(action_reads) if action_reads else '無直接 read summary'))
            route_cell = '<br>'.join(action_routes)
            reads_cell = '<br>'.join(read_summaries)
            lines.append(
                f'| `{int(pid_s)}` | {route_cell} | {reads_cell} | `CInterfaceLayer_base` only; caller layer must be verified |'
            )

    with open(_os.path.join(DOCS, 'appendix-tcp-s2c.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


def _p2p_crosscheck_counts():
    """Recompute sender/receiver and relay/H2C counts used in the appendix header."""
    counts = {"exact": 0, "mismatch": 0, "no_counterpart": 0,
              "relay_verified": 0, "relay_mismatch": 0}
    for pid_s, entry in P2P.items():
        pid = int(pid_s)
        c2h_layouts = {
            norm_lsig(path["layout"])
            for handler in entry["c2h"]
            for path in handler.get("paths", [])
            if path.get("layout")
        }
        h2c_layouts = {
            norm_lsig(path["layout"])
            for handler in entry["h2c"]
            for path in handler.get("paths", [])
            if path.get("layout")
        }
        sender_layouts = {
            norm_lsig(path["layout"])
            for sender in entry.get("senders", [])
            for path in sender.get("write_paths", [])
            if path.get("layout")
        }
        relay_layouts = {
            norm_lsig(path["layout"])
            for handler in entry["c2h"]
            for path in handler.get("write_paths", [])
            if path.get("layout")
            and any(op.get("pid") in (None, pid) for op in path.get("ops", []))
            and not any(op.get("pid") not in (None, pid) for op in path.get("ops", []))
        }

        if c2h_layouts and sender_layouts:
            receiver_layouts = c2h_layouts
        elif h2c_layouts and sender_layouts:
            receiver_layouts = h2c_layouts
        else:
            receiver_layouts = set()
        if receiver_layouts:
            if receiver_layouts & sender_layouts:
                counts["exact"] += 1
            else:
                counts["mismatch"] += 1
        else:
            counts["no_counterpart"] += 1

        if relay_layouts and h2c_layouts:
            key = "relay_verified" if relay_layouts & h2c_layouts else "relay_mismatch"
            counts[key] += 1
    return counts


def gen_p2p():
    counts = _p2p_crosscheck_counts()
    lines = [
        '# 附錄 C：P2P 遊戲封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）',
        '',
        '> 來源：`tools/re/p2p_layouts.json`（159 個 `(dir,pid)` handler 綁定：72 C2H + 87 H2C，0 未解析區間）。',
        '> 下表結構為 `CPacketDecomposer` 的 **payload 部分**（不含 5-byte `{u8 checksum, u16 id, u16 len}` 標頭，也不含 RakNet/ENet 的 `0xD1` 前綴）。',
        '> 前綴 `?` 代表該欄位只在特定條件分支讀取；`*loop<N>` 代表迴圈重複；`-` 代表 0-byte payload（無 decomposer 讀取）。',
        '> 所有 P2P 發送皆為 **reliable**（RakNet `RELIABLE_ORDERED` ch0 / ENet `ENET_PACKET_FLAG_RELIABLE` ch0；objdump 驗證 `sub_A1A8D0`/`sub_A57890` 忽略可靠性參數並硬編碼 `push 1`）。',
        '',
        f'- 唯一 P2P PID 數：**{len(P2P)}**（sender↔handler exact={counts["exact"]}、mismatch={counts["mismatch"]}、no_counterpart={counts["no_counterpart"]}；host-relay↔H2C verified={counts["relay_verified"]}、mismatch={counts["relay_mismatch"]}；6501 的靜態 sender discrepancy 未定案，見 [05-p2p-game-protocol.md](05-p2p-game-protocol.md)）',
        '',
        '| PID | 方向 | Handler（VA / `.c` 行） | Payload 結構 | 靜態長度 | 交叉驗證 | 字串 / Lua 事件 | 語義註解 | 信心度 |',
        '|---:|---|---|---|---:|---|---|---|---|',
    ]
    for pid_s, e in sorted(P2P.items(), key=lambda x: int(x[0])):
        pid = int(pid_s)
        dirs = []
        if e['c2h']:
            dirs.append('C2H')
        if e['h2c']:
            dirs.append('H2C')
        if e.get('senders') and not dirs:
            dirs.append('SendOnly')
        hrecs = e['h2c'] or e['c2h']
        # prefer handlers that actually decompose payload over replay/practice sinks
        def _max_sl(r):
            sl = r.get('static_len')
            vals = [v for v in (sl if isinstance(sl, list) else [sl]) if isinstance(v, int)]
            return max(vals) if vals else -1
        hrecs_sorted = sorted(hrecs, key=lambda r: (not bool(r.get('ops') or r.get('nested')), -_max_sl(r)))
        fns = []
        for r in hrecs_sorted + (e['c2h'] if e['h2c'] else []):
            if r['handler'] not in fns:
                fns.append(r['handler'])
        fn_s = '<br>'.join(fn_ref(a) for a in fns[:2])
        if len(fns) > 2:
            fn_s += f'<br>（共 {len(fns)}）'
        lays = []
        for r in hrecs_sorted:
            lay = r.get('layout') or (r.get('nested') or {}).get('layout') or '-'
            if lay not in lays:
                lays.append(lay)
        nonempty_lays = [l for l in lays if l != '-']
        show_lays = nonempty_lays if nonempty_lays else lays
        lay_s = '<br>'.join(f'`{esc(l)}`' for l in show_lays[:2])
        if nonempty_lays and '-' in lays:
            lay_s += '<br>（另有 sink 不讀取）'
        slens = sorted({v for r in hrecs for v in (r['static_len'] if isinstance(r.get('static_len'), list) else [r.get('static_len')]) if isinstance(v, int) and (v > 0 or not nonempty_lays)})
        slen_s = ', '.join(str(x) for x in slens) if slens else ('0' if not nonempty_lays else '可變/條件')
        # cross-check (same logic as analyze_p2p.py)
        h2c_l = {norm_lsig(p['layout']) for r in e['h2c'] for p in r.get('paths', []) if p['layout']}
        c2h_l = {norm_lsig(p['layout']) for r in e['c2h'] for p in r.get('paths', []) if p['layout']}
        s_l = {norm_lsig(p['layout']) for s in e.get('senders', []) for p in s.get('write_paths', []) if p['layout']}
        rel_l = {
            norm_lsig(p['layout'])
            for r in e['c2h']
            for p in r.get('write_paths', [])
            if p['layout']
            and any(op.get('pid') in (None, pid) for op in p['ops'])
            and not any(op.get('pid') not in (None, pid) for op in p['ops'])
        }
        checks = []
        if s_l and c2h_l:
            checks.append('send↔recv 一致' if (c2h_l & s_l) else '**send↔recv 差異**')
        elif s_l and h2c_l:
            checks.append('send↔recv 一致' if (h2c_l & s_l) else '**send↔recv 差異**')
        if rel_l and h2c_l:
            checks.append('relay↔H2C 一致' if (rel_l & h2c_l) else '**relay↔H2C 差異**')
        chk_s = '<br>'.join(checks) if checks else '無對照端'
        strs = []
        for r in e['c2h'] + e['h2c'] + e.get('senders', []):
            strs.extend(r.get('strings', []))
        st_s = short_strings(strs, limit=4, maxlen=42)
        sem, conf = P2P_SEM.get(pid, ('', '結構已交叉驗證' if '一致' in chk_s else '結構已抽出'))
        lines.append(f'| `{pid}` | {"/".join(dirs)} | {fn_s} | {lay_s} | {slen_s} | {chk_s} | {st_s} | {esc(sem)} | {conf} |')
    with open(_os.path.join(DOCS, 'appendix-p2p.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


if __name__ == '__main__':
    _os.makedirs(DOCS, exist_ok=True)
    gen_c2s()
    gen_s2c()
    gen_p2p()
    print('Generated docs/appendix-tcp-c2s.md, docs/appendix-tcp-s2c.md, docs/appendix-p2p.md')
