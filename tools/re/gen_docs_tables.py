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

with open(_os.path.join(HERE, 'tcp_layouts.json'), encoding='utf-8') as f:
    TCP = json.load(f)
with open(_os.path.join(HERE, 'p2p_layouts.json'), encoding='utf-8') as f:
    P2P = json.load(f)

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
    1031: ('C->S 創造角色請求（172B，@70 char[15] name；620B10 → S->C 1032；M-14 起檢查全服線上+離線角色撞名並分配全服唯一 char_id；未綁帳號時亦為 Slot C 換服認證→1024；P1-A 起角色名限 4..14 CP950 bytes、禁保留字 System/Unknown 與控制/斜線符號（違者 1032(-2) F-29），無 redirect 之 Slot C 須附當前 ticket37 F-17）', '已驗證'),
    1032: ('S->C 創造角色結果（Channel 層 4B {i32 res}；6209D0：0 成功，-2 名稱空，-3 全服重名（含離線角色），-4 已滿 3 角，!=0 呼叫 C6E5C0 報錯）', '已驗證'),
    1302: ('S->C 通知（Global 5F5080 直接 return，不讀 payload）', '已驗證'),
    1501: ('S->C 伺服器/分流清單或入場回應（u32 res @0, u32 @4）', '部分'),
    1502: ('S->C 入場/認證相關（u32 res @0；T_MSG_ENTH_012）', '部分'),
    1503: ('S->C 入場/認證相關通知（T_MSG_ENTH_013）', '部分'),
    1504: ('C->S 入場/認證相關請求（len=0）', '部分'),
    3001: ('C->S 新版大廳房間／球隊列表請求（sub_713B10/713560：16B `<4i {kind@0, filter_index@4, cursor_or_page@8, dir@12}>` 或 12B `<3i {kind,filter_index,dir}>`；wire filter index 0..3 分別映射 wholeroom/waitroom/Filter_new-all/Filter_new-wait；kind=1 為社團列表；R14 → S->C 3002，D-19 禁送 8002 begin）', '已驗證'),
    3003: ('C->S 邀請球局回覆（ui_pop_invite）', '部分'),
    3012: ('S->C 球局邀請（T_MSG_MATCH_003 "%s邀請您到%d球局"）', '已驗證'),
    3407: ('C->S 版本檔案 MD5 檢查通過筆數（{u32 cnt} 4B，72BBB0）', '已驗證'),
    3408: ('S->C 版本檔案 MD5 清單（{u32, u32 cnt, cnt×(char[51]+char[33])}；cnt=0 直接開 ui_login）', '已驗證'),
    4001: ('C->S 離開房間回大廳（8B {is_mode5, 0}，Room 8123D0 / Result button_golobby 8043B0 L490726 / **Game button_exit 934870 L628520 送 {1,0}**）→ 統一回 **S->C 4002{0}**（Room 與 Game 皆有 handler，F-36）', '已驗證'),
    4002: ('S->C 離開回大廳結果（4B {i32 res}；**Room 與 Game/Result 雙層通用，F-36**：Room 80D250 L494251 將 4002(0xFA2)/8008(0x1F48) 同綁 81AE40；Game A28430 **L744072 case 4002** → vtable+332 **982FE0** L665324 清 Room 單例並對 window 60 投 event 39 → 933F60 L628231 → **936830** L629313 清三層並推入真實 BackGround[14]+Lobby[2]，無 8064 的 NULL 崩潰；0 回 Lobby，1 彈 MATCH_060）', '已驗證'),
    4003: ('C->S 房間聊天 /invite（16B {u8 mode, char[15] target}，825E40）', '已驗證'),
    4006: ('S->C 房長踢人廣播（30B {char[15] kicker, char[15] target}，8306A0；被踢者自動送 8007，Lobby 無 8008 handler，伺服器勿預先推 8008）', '已驗證'),
    5001: ('C->S 聊天發送（5E8D70 L255234：{i32 type, [char[15] target 僅 type==3（全檔 30 呼叫點核實）], u32 len, char[len+1] text}；type：0 大廳、2 社團、3 密語、4 隊伍、9 房間、**12 大廳第 3 分頁**（P1-A 起因一般對戰 sub_70D370() 為假，正規化為 type=0 對同頻道大廳廣播 F-35；`--chat-min-interval` 預設 0.35s 伺服器端限流，斜線指令改 parts[0] 精確比對且 /ban 含自己斷線 F-21）、7 VSLobby）', '已驗證'),
    5002: ('S->C 聊天訊息（Lobby 70C350（渲染 0/12/2/3 等，含 v60==12 分支）/ Room 819DD0（9 房間/4 隊伍/2 社團）/ 商城四層（**僅渲染 type 2/3**，type 5 只多讀 4B 不渲染）/ Game 97C940（D-16）：{i32 type, u8 gm, [u32 僅 type==5], char[15] sender, u32 len, char[len+1] text}；P1-A 起 fs_server 以 truncate_cp950_bytes 截斷至 ≤999B 不留懸置 Big5 首碼 F-21）', '已驗證'),
    5503: ('C->S /kick（15B char[15] target）：**Room** 825E40 L506192 限房長 → 廣播 S->C 4006；**Lobby** 702D30 L380982 限 GM/PCBang（本地查 sub_445880()[63]）→ 伺服器驗 GM 後系統提示＋斷線（**Lobby 無 4006 handler**，F-38 前曾被 STAGE_ALLOW 誤丟）', '已驗證'),
    6006: ('C->S 4B {i32 0}（7120E0；非角色列表，角色槽走 6134/6099）', '已驗證'),
    6007: ('S->C 頻道列表（6321D0：{i32 tab, u32 cnt, cnt×78B}；每筆 max_load@49>0 且 is_open@63!=0 才可點）', '已驗證'),
    6008: ('C->S 請求頻道列表（4B {i32 tab}，631400；由 ChannelList OnShow 631060 / 分頁 632B60 發送 → S->C 6007）', '已驗證'),
    6009: ('S->C 進入頻道轉址 Slot B（61FB00，回應 6010；res==0 為 39B {0, char[15], char[16] ip, u32 port}；-4/-5 附 u32=43B，-41/-42 附 201B=240B；錯誤碼：**-1=MATCH_034 頻道人數已滿**、-2=LEAGUE_002 條件不符、-3=CLUB_022、**-6=CHAR_010 會員帳號錯誤**、-21/-30=非頻道開放時間、-23=MATCH_018 等級不符、-22=性別不符、-24..-38 聯賽限制；F-32）', '已驗證'),
    6010: ('C->S 進入頻道請求（21B {i32 channel_id, char[17] zeros}，6320D0/623930/623A30 → S->C 6009；P1-A 起須已登入、有角色且 refresh_acl 未停權，否則拒絕/回 -2；未知頻道 -2、關閉 -30、等級不符 -23、人滿 -1 F-17/F-25/F-32）', '已驗證'),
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
    6033: ('S->C 房間人數/模式廣播（**24B {1, 0, unused@8(未讀), max_players@12→mgr+4752, flag(v8)@16(UI 狀態旗標，全分支皆 goto LABEL_12 刷新 UI), sub_mode@20→mgr+4768}**，819BF0 L499340–499372；勘誤 F-34：舊碼 @16/@20 寫反）', '已驗證'),
    6034: ('C->S Room OnInit 附帶請求（4B {i32 0}，811E20；客戶端無 6035 handler）', '已驗證'),
    6031: ('C->S 房間模式切換請求（4B {i32 1}，82DBC0 case 1；與 6032 搭配變更 1v1/2v2/3v3，僅房長）', '部分'),
    6038: ('C->S 查詢角色資訊 / 聊天 /find / button_myinfo（sub_711E40 L386203：**@0 為 u16 sub**；sub=0 為 **17B** {u16 0, char[15] name@2}（L506042 `_WORD v418[8]`）；sub=5 為 21B、sub=1/10 為 25B（@2 i32, name@6））', '已驗證'),
    6046: ('C->S 練習暫停 button_gamepause（L504234）或彈窗取消（event 32, L508755）：sub_812240(0) 送 4B；**非開始遊戲**（開局為 sub_812240(1)→6022）；F-41 起若房長於 P2P 交握中送 6046 則中止交握並回 5002＋6025{-8} 解鎖）', '已驗證'),
    6099: ('C->S 請求角色槽資料（4B {i32 req_slot}，首次 -1，之後 next_slot-1；61E7A0 → S->C 6100，鏈式取滿 char_cnt 或 3 槽）', '已驗證'),
    6100: ('S->C 角色槽資料（61E880：res!=0 為 4B；空槽 state1>1 為 16B；有角色為 83+4n B，@47 char_type 須 1..5；**@4 必須原樣回傳 6099 req_slot（-1/0/1）**，客戶端 L280488 以 `wire_slot + 1` 為 0-based 槽位 key）', '已驗證'),
    6134: ('C->S Channel OnShow 請求角色槽摘要（0B，6125F0→61E480 → S->C 6135）', '已驗證'),
    6135: ('S->C 角色槽摘要（16B {i32 char_cnt, i32 can_create, i32 acct_lv, i32 flags}，61E530；char_cnt>0 觸發 6099）', '已驗證'),
    6081: ('C->S 確認換服（{u32 0} 4B，由 S->C 6122{u32 1} 觸發 5E9510）', '已驗證'),
    6082: ('S->C 伺服器轉接/重連觸發（建議 {u32 1} 4B；依狀態連 Slot A/B/C 重新握手）', '已驗證'),
    6065: ('C->S 我的道具分頁請求（12B {i32 kind, i32 page, i32 0}；每頁 15 筆）→ S->C 6066', '已驗證'),
    6066: ('S->C 我的道具分頁（749330 L410132：標頭 16B <4i {kind,total,page,cnt}>；永久 entry **39B** <iiiHi6iB {uid,code,d8,u16 d12,d13,period_type=0,v17,v18,v21,v22=0,u8 v23}>（period_type 1/-2 多讀 3i、2 多讀 1i；v22!=0 再多讀 12B×v22）；末尾再 1B u8→this+188）', '已驗證'),
    6067: ('C->S 請求商城商品清單（12B {i32 gender(0男/1女), i32 kind(預設12), i32 0}；Lobby OnInit 6EE640 亦送）→ S->C 6068 三段流', '已驗證'),
    6079: ('C->S 購買第一段：請求開啟購買彈窗（8B {i32 op(2|8), i32 item_code}，6D0820→6CA430；送禮 op=3 為 12B）→ S->C 6080', '已驗證'),
    6080: ('S->C 購買彈窗資料（6D5020→ItemPopup 6B5DB0：最簡 **61B** <ii i B 6i 5i i＝{op,0,code,u8 0, d13..d25(4i), period_type@29, opt_cnt@33, 5i{coin(0=BP,1=SP,2=獎盃),amount(-1永久),price,0,0}, mode=-1}>；錯誤 8B {-1,-1|-2}）', '已驗證'),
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
    6341: ('S->C 共用資料同步（轉交 UI window vslot[40] +160）', '部分'),
    6390: ('S->C T_MSG_HS_026（HackShield/安全提示）', '部分'),
    6167: ('C->S 請求師徒資訊（Lobby OnInit 6EE640 L370564 無條件送 0B → S->C 6168；另有 Club 相關發送點）', '已驗證'),
    6168: ('S->C 師徒資訊（Lobby 7209B0 L391697：4B {i32 -1} 清空 mgr+5715/5764 不讀後續欄位；!= -1 時讀 ≥47B 師徒結構）', '已驗證'),
    7013: ('S->C GameENDPacket 之一（Game pump L743921→A2C910，不讀 payload；同 8107 切回 Room；本伺服器統一以 8107{0} 收尾）', '已驗證'),
    7063: ('S->C 比賽/反外掛警告（T_MSG_MATCH_002 / T_MSG_HACK_001）', '已驗證'),
    7302: ('C->S Room OnInit 附帶請求（4B {i32 0}，811FE0；客戶端無 7303 handler）', '已驗證'),
    8001: ('C->S 大廳房間列表請求（8B/12B {filter 0..3, [cursor/page], dir}，714170；Lobby OnInit 自動發送 → S->C 8002）', '已驗證'),
    8002: ('S->C 大廳房間列表（719430：subcmd 0 應送 **20B** {0, v49@4(未用), club_tab v48@8(僅社團大廳 mgr+5708==1), **list_mode v50@12**(1→this+648=6 按串列序號 0..9 渲染；0→648=5 按 room_no-10*page[@16]，僅 <10 顯示！)，page@16}，F-31 已於 P1-A 修正為 @12=1（舊碼誤放 @8 致 room_no>=10 隱形）；1/2 每筆 101B（@45 明文密碼供本地 strcmp、@86 state、@90 地圖縮圖旗標、5 個 u16 map 不可全 0xFFFF），3 為 8B 刪除，4 為 4B 刷新；**勿對新版 button_Filter_new 頁籤客戶端送 subcmd=0，防 sub_706C00 NULL+8 閃退 D-19**）', '已驗證'),
    8003: ('C->S 房間子列表分頁（12B {kind, cursor, dir}，830360）', '已驗證'),
    8004: ('S->C 房間內子列表更新（834150：op 1/2 為 73B，op 3 為 8B 離線標記，op 4 為 4B）', '已驗證'),
    8005: ('C->S 開房/加入房間（712AE0/69F880：加入 8B {0, room_no}；開房 4B {1}（dword_11B6A84!=0 時 14B）→ S->C 8006；P1-A 起房滿回 -1、比賽中/房不存在回 wire -1 並補大廳 5002 type=0 說明真實原因（-2 保留給強退再進 MATCH_028）F-32，空角色開房回 5002+8006(1,-31) F-24）', '已驗證'),
    8006: ('S->C 開房/進房結果（13B {i32 req_type, i32 res, i32 extra, u8 room_kind→mgr+4828}，708AE0；res==0 切 win 3 Room；join 錯誤碼：**-1/default=MATCH_052 該球隊已額滿**、-2=MATCH_028 被強退不得再進、-5=MATCH_037 等級限制、**-6=MATCH_053 禁止目錄/黑名單**（P1-A 起 fs_server 房滿已改回 -1，比賽中回 -1+5002 說明 F-32）、-7=OBSERVE_004、-15..-18 師徒、-20 錦標賽、-21=MATCH_072；create res==-1 開窗 18 mode 4）', '已驗證'),
    8007: ('C->S 離開房間回大廳請求（4B {i32 0}，Room 8124F0 / Result button_golobby 8043B0 L490734；**Result 先送 7012{1} 再送 8007/4001**，L485772..485774）→ 統一回 **S->C 4002{0}**（F-36）', '已驗證'),
    8008: ('S->C 離開房間結果（4B {i32 res}，僅 Room/VSLobby 81AE40；0 彈出 Room 回 Lobby，1 彈 MATCH_060 閒置關房；**Game A28430 無 8008 case**，故 fs_server 統一改回 4002，F-36）', '已驗證'),
    8023: ('C->S 請求完整房間資訊（4B {i32 0}，811F00 → S->C 8024）', '已驗證'),
    8024: ('S->C 完整房間資訊（**105B**，8132F0+objdump 0x813351：@0 room_no, @4 i32→room+1960, @8 title[33], @41 pass[17], @58 flag→room+212, @62 5×(u16 map,u16), @82 skip4, @86 max_players→mgr+4752, @90 u16 room_kind→mgr+4828, **@92 u8→room+224 observer-enabled**, @93/@97/@101 i32；R14 重進房同步 observer 狀態）', '已驗證'),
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
    8080: ('C->S 房間列表排序鍵（4B {i32 key}，712E00 L386521，來自錦標賽計時器 721EE0；S->C 8081 僅寫 Lobby+728，客戶端不本地排序）', '已驗證'),
    8082: ('C->S 房間列表篩選（wire 為 4B {i32}，712E00 L386527，需 this+644==0 且 byte_11B6A99!=0；S->C 8083 回聲 3×i32 寫 Lobby+736..744，客戶端無本地過濾讀取者）', '已驗證'),
    8710: ('C->S Room 重顯示模式查詢（4B {0/4/6}，82D530 L508153，僅 room+1228==1 且 mgr+6701!=0 時發送）', '已驗證'),
    8711: ('S->C 8710 回覆（1B {u8 room_kind}，80F040 L495040）：寫 mgr+4828；0→mgr+4740=0 並刷新 text_players 為 T_INFO_DATA_049 與槽位', '已驗證'),
    32117: ('C->S Game 初始化遙測（12B {1000, op, val}，A2B040 L744688；Game OnInit A0B870 L731211 發送，無需回覆）', '已驗證'),
    8280: ('S->C GameENDPacket（A2C910，T_MSG_NET_045，不讀 payload）', '已驗證'),
    8405: ('S->C S2C_TOURNAMENT_GAME_END（A2C910，不讀 payload）', '已驗證'),
    9000: ('C->S Observer 連線初始化（0B）', '已驗證'),
    9001: ('S->C Observer 初始化回應（0x2329，轉發 8061）', '部分'),
    9002: ('C->S Observer 請求（8B）', '部分'),
    9004: ('C->S Observer 轉發 P2P 封包（u8 + u32 tick + composer bytes）', '已驗證'),
    9005: ('S->C Observer 延遲佇列 P2P 封包（0x232D）', '部分'),
    9009: ('C->S Observer 離開（0B）', '部分'),
    9184: ('C->S 進入頻道/模式請求（{u32 arg, u32 channel_id} 8B，600E80）', '已驗證'),
    9185: ('S->C 頻道/模式轉址 Slot C（24B: {i32 0, char[16] ip, u32 port}；10=頻道滿）', '已驗證'),
    9111: ('S->C VSLobby ProcessTCPPacket_CharacterInfo / NPCInfo', '已驗證'),
    9136: ('S->C VSLobby ProcessTCPPacket_NPCLeaveSight', '已驗證'),
    9157: ('S->C 悄悄話失敗/回覆（T_MSG_CHAT_001）', '已驗證'),
    9191: ('S->C VSLobby ProcessTCPPacket_LoadStage 觸發（0B）', '已驗證'),
    9199: ('S->C VSLobby 進入結果（T_MSG_LEAGUE_002 / MATCH_066）', '已驗證'),
    9233: ('S->C VSLobby 小遊戲參加結果（T_MSG_VL_MINIGAME_*）', '已驗證'),
    9301: ('S->C 檢舉回應（T_MSG_SWEARREPORT_03/04）', '已驗證'),
    9338: ('S->C VSLobby ProcessTCPPacket_CharacterChangeTeam', '已驗證'),
    10010: ('C->S 球團/名稱檢查（IDCheck）', '部分'),
    10013: ('S->C 加入球團結果（T_MSG_CLUB_056/057）', '已驗證'),
    10021: ('C->S 廣播道具使用（T_MSG_SHOUT_*）', '已驗證'),
    10022: ('S->C 廣播結果（T_MSG_SHOUT_*）', '已驗證'),
    10023: ('S->C 廣播訊息（T_MSG_SHOUT_007）', '已驗證'),
    12001: ('C->S SNSD 活動/CharId（snsd.txt）', '部分'),
    15001: ('C->S 網頁/外部認證登入（197B，@0 ver[16]、@86 acct[41]，**無密碼欄位**；P1-A 起僅 `open` 模式之本機/`--allow-insecure-reauth` 或 loopback insecure 放行，其餘直接回 1004(-3) 並斷線 F-22）', '已驗證'),
    15018: ('C->S VSLobby 任務 cheat（"clear %d"）', '已驗證'),
    15301: ('C->S 房間準備切換（0B，812190；客戶端無任何 1530x S->C handler，準備狀態經 6017 op=2 @27 廣播）', '已驗證'),
    15401: ('C->S 進頻道帳號預檢（41B {char[41] account=mgr+1416}，6316D0 → S->C 15402）', '已驗證'),
    15402: ('S->C 進頻道預檢回應（4B {i32 res}，ChannelList 6317E0；通過等級/師徒檢查後客戶端送 6010）', '已驗證'),
    20000: ('C->S 心跳（20s 間隔，0B）', '已驗證'),
    20001: ('S->C 心跳回覆（0B；若本機有 error.log 則回報 20002）', '已驗證'),
    20002: ('C->S DirectX 診斷/error.log 回報（2049B）', '已驗證'),
    32100: ('S->C P2P 後端設定 **12B {u32 seq@0→mgr+276, u32 arg1@4→mgr+560, u32 net_type@8→mgr+552}**（83D060 L514699→AEF150：0=RakNet, 2=ENet, 1 無 plugin；僅存參數不建 socket，印 T_MSG_NET_002）', '已驗證'),
    32101: ('C->S P2P 後端設定回覆（**12B {u32 seq, i32 code, i32 mgr+556}**；83D060 L514721 所有玩家含 Host 皆立即回覆）', '已驗證'),
    32102: ('S->C STUN/RTT 探測目標：一般對戰 Room `83D320` 為 **22B {u32 seq@0, char[16] ip@4, u16 port@20}**（VSLobby `AA5970` 聯賽版為 42B，屬 M-12）；→AEE230 state 1 綁 ephemeral UDP 供整場重用，每 300ms 送 9B `0xD1 "0"+seq+tick`；seq 不符回 32103 5B {0,-3}', '已驗證'),
    32103: ('C->S STUN/RTT 位址回報（**53B** {u32 seq@0, i8 status@4, char[16] pub_ip@5, u16 pub_port@21, char[16] loc_ip@23, u16 loc_port@39, i32 avg_rtt@41, i32 +548@45, i32 a3@49}；seq 不符或早期中止為 **5B** {seq,status}；AEF220 L836285；原版收滿 5 次 STUN 回包直接抄伺服器觀測 IP:port（L835183..835203），僅逾時 fallback 抄 loc（L835144）；**F-40** 起伺服器將 pub_ip 綁定 TCP peer_ip，並丟棄非公網直連的偽造公網 loc_ip 防 32106 打洞反射）', '已驗證'),
    32106: ('S->C Peer 打洞清單 **8+51*k B** {u32 seq@0, u32 k@4, k×{char[15] name@0, char[16] pub_ip@15, u16 pub_port@31, char[16] loc_ip@33, u16 loc_port@49}}（排除收信者本人；83D520→AEE4F0 **整表覆寫**／AEE7D0 進 state 2；k=0 立即回 32107；雙向打洞皆 0 時伺服器可重送代入 UDP relay 位址的 32106 重打洞）', '已驗證'),
    32107: ('C->S Peer 打洞結果 **12+41*k B** {u32 seq@0, i32 +556@4, i32 k@8, k×{char[15] name@0, char[16] obs_ip@15, u16 obs_port@31, i32 recv_cnt@33, i32 rtt_sum@37}}（AEF630 L836365；`obs_ip:obs_port` 為收到 `0x0A 「1」` 的來源位址、`recv_cnt` 為收到 `「2」` 次數；seq 不符 12B 全 0）', '已驗證'),
    32108: ('S->C Peer 上傳測速 **8B {u32 seq@0, u32 bw_kbps@4→mgr+532}**（83DB10→AEE8E0 state 4：1500ms 內以 vtbl[9] raw `0x0A` 對各 peer 打洞位址單向發 200B `0x61` 封包；seq 不符回 32109 4B {0}）', '已驗證'),
    32109: ('C->S Peer 上傳測速結果 **8+19*k B** {u32 seq@0, i32 k@4, k×{char[15] name@0, i32 speed@15}}（speed=1600*recv_cnt/0.8 **bits/s**，統計對端首包後 500..1300ms 窗口；AEFA40 L836420；seq 不符 4B {0}）', '已驗證'),
    32110: ('S->C Host 公告與訊號格（**固定 213B** {u32 seq@0, i32 host_missing@4, char[15] host_name@8, 10×{char[15] name, i32 ping_bar}@23}；83DC70→AF0000 純 UI 公告，不改變交握狀態）', '已驗證'),
    32112: ('S->C Host/Client 角色指派：Room `83E120` 為 **44B** {u32 seq@0, i32 nat_flag@4, u16 port1@8, char[16] ip@10, u16 port2@26, 4×i32 opts@28..40(rule0,golden_ball,rule_3sec,rule2)}（VSLobby `AA61B0` 為 54B）；**@4==0 → AEEA20 state 5 建 Host Server 綁 mgr+404**；**@4!=0 僅供官方專用 HSServer（host_missing>0）**走 AEECC0 state 7/8 `0xD1 「5」` handoff；**玩家 Host 只吃 Composer，Client 必須改用 `32114`（state 6）**', '已驗證'),
    32113: ('C->S Host／HSServer-Client 就緒回報 **10B {u32 seq@0, i32 res@4, u16 port@8}**（AEFD10：玩家 Host state 5 送 {seq,0,0}；HSServer 模式 Client state 8 送 {seq,0,port}；錯誤 -1 Host 綁定逾時 / -2 state 7 `0xD1 「5」` 逾時 / -3 state 8 逾時）', '已驗證'),
    32114: ('S->C **連上玩家 Host**：Room `83E6C0` 為 **22B {u32 seq@0, char[16] ip@4, u16 port@20}**（VSLobby `AA6690` 為 42B）；→AEEB40/AEDD10 **state 6** 以 `mgr+404` 對玩家 Host 發 ENet CONNECT（Host 已於 sub_AEDBA0 對各 peer `obs_ip:obs_port` 送 5B 零值預打洞），5s 內 `IsConnected` 即回 `32115{seq,0}`；seq 不符回 `{0,-2}`', '已驗證'),
    32115: ('C->S state 6 連線結果 **8B {u32 seq@0, i32 res@4}**（AEFE90：0=已 ENet 連上玩家 Host，6025 後於此 peer 送 Composer `1101`；-1=5s 逾時）', '已驗證'),
    32118: ('C->S TCP 發送錯誤回報 **10B {u16 orig_pid@0, i32 res@2, i32 wsa_err@6}**（僅在 C6E600 失敗時由 C6E650 發送）', '已驗證'),
    40000: ('S->C GM/除錯指令回執（AE81E0：op 1..5 為 12B 等級/獎盃/冠軍/BP/SP，op 6..9 為 8B，op 10 落入 11 需 16B）', '已驗證'),
    3002: ('S->C 新版房間／球隊列表串流（sub_709E00，R14）：begin 16B `<4i {kind,0,mode=1,page=0}>`；upsert 99B+10B×n（n≤6，state@8/title@12[33]/password@45[17]/room_no@62/cur@66/max@70/mode@74/observer_badge@82/map@91、每人 team+sprite）；remove 12B `{kind,3,room_no}`；end 8B `{kind,4}`。mode=1→this+648=2，按清單序顯示並避開 D-19；每個 3002 frame 後 C->S 3450 1B ack', '已驗證'),
    3007: ('C->S 新版列表建立／雙擊進房（sub_7127C0 ← 706C00：20B `<5i {club_tab, is_create, room_no, -1, -1}>`；a2=-1 為 create（flag=1, room_no=-1），雙擊以 is_create=0/room_no 傳房號；R14 → 3008，成功不經 8006）', '已驗證'),
    3008: ('S->C 新版建立／進房結果（sub_7083E0：16B `<4i {kind,slot/-1,is_create,res}>`；res==0 直接 sub_805F10 推入 Room（不經 8006，接著 C->S 6018/8023）；join 錯誤走 MATCH_038 等提示；R14 已實作）', '已驗證'),
    3450: ('C->S 新版大廳 3002 frame acknowledgement（**1B `{u8 kind+1}`**，sub_709BA0；每收到一個 S->C 3002 begin/upsert/remove/end 後送出；**fire-and-forget，無 S2C 回包**；R14 僅記錄不回覆）', '已驗證'),
    5060: ('C->S Room quick-inventory/MyItemShop apply（**8B `<2i {op, arg}>`**，sub_74EDD0 L412329..412341；op=0 穿上、op=1 脫下；房內快捷背包僅允許裝卸，非出售；比賽／交握中拒絕；→ S->C 5061 chain，Room 以 `6017 op=1` 刷新外觀；R14）', '已驗證'),
    5508: ('S->C /kickall 結果（Lobby 722530 L392509–392520：**4B {i32 res}**，1→T_MSG_KICKALL、其他→T_MSG_KICKALL_ERROR；P1-A 起 fs_server 已實作 GM 驗權與同頻道踢出 F-27）', '已驗證'),
    5061: ('S->C 房內快速背包／MyItemShop mutation chain（Room sub_80F3E0 / MyItemShop sub_741C20：與 6070 同格式 `{i32 op,rc,item_code; op<=1 再 u8 eq,u8 b188; rc=11/12 再 i32 extra; ...; i32 -1}`；R14 以 5060 回覆，Room dispatcher 有 5061、無 6070/6011/6077）', '已驗證'),
    8751: ('S->C Room 觀戰開關狀態（**1B u8**，sub_811D00 L496201–496206 寫 room+224，並呼 sub_831840 自動送 C->S 6018；R14 只回請求端，勿全房廣播以免 6018 回圈；8024 @92 亦重播此值）', '已驗證'),
    8027: ('C->S PopCmpt 補償／獎勵彈窗回報（**12B {i32 2, i32 flag(0|-1|…), i32 this+192}**，781AF0 L434043 3s 逾時 / 781EA0 L434134 button_cancel；**非密碼進房封包**；另有 4B/8B 分支；fs_server 未實作 M-13）', '已驗證'),
    7064: ('C->S GamePlayGround 階段通知（**4B {i32 0}**，OnUpdate 979240 L661823 → A31370；無 S2C 回覆；fs_server 未實作 D-15）', '結構已驗證'),
    7065: ('C->S GamePlayGround 30s 等待逾時回報（**8B {i32 reason(1), i32 elapsed_ms}**，OnUpdate 979240 L661617–661624 → A31450；無 S2C 回覆；fs_server 未實作 D-15）', '已驗證'),
    7075: ('S->C Game → Result event 70（A29FD0 L744265：@0 u16!=0 且 A38A50()!=0 時先呼叫 A15430；結算相關，M-17 / D-15）', '結構已驗證'),
    8306: ('S->C Game → Result event 53（Game pump case 8204+102 → A2A6F0 L744447，依 mgr+4740 分流 Result/自由球場；另有 Global 5EF0F0；M-17 / D-15）', '結構已驗證'),
    4131: ('C->S Host state-4 查詢（0B，A48EB0 L757997）→ S->C 4132{i32 0}（0 為 no-op）', '已驗證'),
    5505: ('C->S 聊天 /changeentrancepw 修改入場／房間密碼（**17B char[17]**，702D30 L380468；R13 F-27 已實作：房長限定且未開局，成功改密碼並播 6054＋大廳 8002(2) 後回 5506{1}，非房長／比賽中回 5506{0}）→ S->C 5506', '已驗證'),
    5507: ('C->S GM 聊天 /kickall（**0B**，702D30 L380184–380191，需 dword_11B68EC!=0；P1-A 起 fs_server `_is_gm()` 驗權，GM 踢同頻道所有非 GM 連線並回 5508{1}，非 GM 回 5508{0}+系統提示 F-27）→ S->C 5508', '已驗證'),
    6028: ('C->S Host 模式事件（**12B {i32 a, i32 b, i32 c}**，A489A0 L757448；mgr+4740==0 或規則==128 時送出；無 S2C 回覆）', '已驗證'),
    6029: ('C->S Game 模式事件（**4B {i32 code}**，A2BCC0 L744980；mgr+4740==0 或規則==16 時送出；無 S2C 回覆）', '已驗證'),
    6032: ('C->S 房間人數/模式變更（16B {1, game_type(mgr+4740), sub_mode, max_players@12∈2/4/6}，82D530/8127A0；僅房長 → S->C 6033 + 8024 + 6017 op=2 + 8002(2)；R13 F-20 起持久保存 game_type(16→0)/sub_mode/max_players 並依序播 6033→8024）', '已驗證'),
    6040: ('C->S 房長切換地圖**方向**（4B `{i32 dir}`，sub_82DAF0；button_map_left=-1/right=+1 L500701 → 循環地圖並廣播 S->C 6041{map_id}；0 不在客戶端 ±1 發送契約內，R14 嚴格忽略（不改圖、不回 6041／不廣播），F-20）', '已驗證'),
    6053: ('C->S 房長 button_change_pass 修改房間密碼（**17B char[17]**，room+1228 in {0,5} 時 **21B** 多 i32；81BD40 L500864–500896；R13 F-26 已實作：房長限定，更新 GameRoom.password）→ S->C 6054＋大廳 8002(2) 同步 @45 明文密碼（D-18①）', '已驗證'),
    6061: ('C->S 切換道具商城層（4B {i32 target}：0=ItemShop(15)、1=MyItemShop(16)，Lobby 6FCCB0）→ S->C 6062{0}＋6011（ItemShop 再推 6096）；R13 F-19/M-11：先撤大廳 3D 頭像，允許 Lobby↔ItemShop↔MyItemShop 直切（_LOBBY_OR_SHOP）', '已驗證'),
    6063: ('C->S 離開商城／技能層返回大廳（4B {i32 0}）→ S->C 6064{0}＋6011，R13 F-19/F-37 起重掛大廳頭像（op=3＋完整 op=1）', '已驗證'),
    6069: ('C->S 商城下單：官方自購 **17B+ `{op(2|8)@0, -1|coin@4, item_code@8, u8 color@12, i32 opt_cnt@13, opt_cnt×i32@17}`**（`@4=-1` 用預設幣別；coin `0=BP,1=SP,2=獎盃` 與 `6068 @49` **相反**；真實 code 為 ≥6 位整數，R13 亦無歧義相容 `{op,code@4,coin@8}`）；MyItem 穿 `{0,uid,-1,-1}`(16B)/脫 `{1,uid}`(8B)/賣 `{4,uid}`(8B)/預覽脫 `{11,code,slot}`(12B) → S->C 6070＋交易後補推 6077＋6011（R13 M-11 已實作）', '已驗證'),
    6085: ('C->S Host 每節開球亂數種子（**4B {u32 seed}**，A48800 L757422：srand(seed)、寫 dword_11B6078 並隨 P2P 6602 @8 廣播；伺服器記錄即可）', '已驗證'),
    6101: ('C->S 切換技能商城層（4B {i32 0}；依 this+9480(1/2)→SkillShop(20)/MySkillShop(27)）→ S->C 6102', '已驗證'),
    6105: ('C->S 技能商店分頁（8B {i32 kind(1訓練/2技能/3 freestyle/5特殊slot), i32 page}；每頁 6 筆）→ S->C 6106（R13 M-11 已接 catalog.skills）', '已驗證'),
    6107: ('C->S 購買技能（12B {i32 type, i32 id, i32 coin(0=BP,1=SP,2=獎盃)}）→ S->C 6108', '已驗證'),
    6113: ('C->S 請求我的技能清單（4B {i32 kind}）→ S->C 6114', '已驗證'),
    6117: ('C->S 裝備技能（8B {i32 type, i32 id}，766960）→ S->C 6118', '已驗證'),
    6119: ('C->S 卸下技能（單卸 12B {type,0,id}／全卸 8B {kind,1}，766A90）→ S->C 6118＋補推 6116', '已驗證'),
    6200: ('C->S 結算完成／請求回房（**0B**，Host state 13→14 A47E60 L757130；Result `button_goroom`／逾時 sub_5EC450 L257215；客戶端無 S2C 6201 handler，全員送達後伺服器以 8107 帶回房）', '已驗證'),
    6393: ('C->S Channel 角色輪播聚焦通知（**19B {i32 flag@0=(this+2168==0), char[15] focused_name@4}**，**button_character_left/right** L279747–279750 → 61E2E0(1/2) → **615380 L277176–277186**；**勘誤：非刪除角色封包**，全檔無 S2C 6393/6394 handler；R13 `on_6393` 僅同步 `selected_char`，已修復誤轉 `on_8038` 刪角問題 M-18）', '已驗證'),
    7012: ('C->S 結算完成／回房或回大廳（**4B {i32 1}**，Host state 14 A48B00 L757495；Result `button_goroom`/`button_golobby`/逾時 sub_5EC500 L257233；全員送達 → S->C 8107{0}）', '已驗證'),
    7051: ('C->S Host 正規時間結束（**4B {i32 1}**，A48BD0 L757515，state 2→13 進 19s 慶祝並送 P2P 6640/6608）→ S->C 7052', '已驗證'),
    7072: ('C->S 個人比賽統計回報（**實為 80B `<14i f 5i>`**：14×i32 數據(+52..+104)＋1×f32 出場秒數(+1224)＋5×i32(sub_5BA950 索引 3,4,0,1,2)，A2A940 L744551–744583；**靜態游標差分因 14 次迴圈誤估為 24B**；R13 M-17 `parse_7072` 嚴格驗 80B、拒 NaN/inf、sec∉[-1,86400]、counter<-100 或 >100000，每局每人收一次，D-17 夾取後由 `_settle_match_now` 依 `settled_seq` 冪等入帳 EXP/BP/勝敗並推 6077＋6017/6011）', '已驗證'),
    7415: ('C->S Lobby OnInit 固定查詢（**4B {i32 -1}**，6EE640 L370676–370683 每次進大廳必送；全檔無 S2C 7415/7416 handler；P1-A 起 fs_server `on_7415` debug ack 降噪 F-27）', '已驗證'),
    8063: ('C->S Game 中離開回大廳（**0B**，觀戰/回放 button_exit L336412 / A28230 L743496；一般玩家 Game button_exit 實送 4001{1,0} L628520）→ **S->C 4002{0}**（**不可回 8064**，F-36）', '已驗證'),
    8213: ('C->S 新手教學通關（**0B**，998DE0 L673716，through.lub）→ S->C 8214', '已驗證'),
    8263: ('C->S 教學／AI 關卡步驟回報（**13B {i32 stage, i32 step+1, i32 sub, u8 op}**，99F5A0 L676064）→ S->C 8264（0B no-op）', '已驗證'),
    8307: ('C->S PCBang 狀態查詢（**4B {i32 cmd=120}**，**622260 L282196** 於刪角成功後發送，以及 PopupCash mode 4 **78EA10**；**勘誤：622260 是 S2C 8039 handler，8307 只是其成功分支尾端補發**；R13 `on_8307` 回 **8308{120,0}** 非網咖狀態 M-18）→ S->C 8308', '已驗證'),
    8750: ('C->S Room 觀戰開關請求（**1B `{u8 enable}`**，button_observer_left/right → sub_811BF0 L496178–496196；客戶端 sender 本身不作房長檢查，伺服器 R14 限房長、比賽中拒絕；只回請求端 S->C 8751）', '已驗證'),
    8802: ('C->S 練習／AI 模式離開或過場（**0B**，95D660 L649352 / 942570 / 994950 / 99E700）→ S->C 8803（0B no-op，vtbl[81]=978B20）', '已驗證'),
    40001: ('C->S GM/除錯指令（12B `{i32 op,arg,arg2}`，AE7560..AE80A0 → 40000；R13 逐角色更新 BP/SP/等級；R14 四個 shop stage 為 op=1/4/5 在 40000 後補 `5002 type=3`＋`6077`＋`6011`，Room op=1 以 `6017 op=1` 更新本人/名單；40000 本身只在 Lobby 註冊，Room 無 6011/6077）', '已驗證'),
    40002: ('C->S 聊天 /rt（15B char[15] name，Lobby 702D30 L381034 / Room 825E40 L506226；**無 S2C 40003 handler**；R13 F-27 已實作：房長於等待中房間刷新 6174＋8002(2)；GM `/rt <name>` 將目標自商城以 6064＋重掛頭像、自房間／比賽以 4002{0} 拉回大廳，並以分層正確的 5002 回覆）', '已驗證'),
    4132: ('S->C 4131 回覆（**4B {i32 res}**，A383B0 L749962：res==0 無操作，!=0 彈提示框）', '已驗證'),
    5506: ('S->C /changeentrancepw 結果（Lobby **722670 L392540：4B {i32 rc}**，1→T_MSG_CHANGEENTRANCEPW、其他→T_MSG_CHANGEENTRANCEPW_ERROR；R13 F-27 已接線）', '已驗證'),
    6039: ('**跨層不同**！Lobby 7188B0/870320：/find 與角色資訊卡（1B {0}=查無此人 T_MSG_FRIEND_007；**193B** {u8 1, u16 0, char[15] name@3, ..., u16 online@47, ..., **@137 <HHiHii>＝(0, u16 level@139≤65535, 0, 0, i32 pt@147, i32 pt@151)**} 開 UserInfo win 32；R13 起帶入 M-17 逐角 W/L）；Room 81BAC0：4B {i32 map_id!=0} 設球場（Room 內絕不可送 Lobby 格式！）', '已驗證'),
    6041: ('S->C 選擇球場廣播（4B {i32 map_id}，81BAC0；6025 開局時以 mgr+4756 載入球場）', '已驗證'),
    6054: ('S->C 房間密碼變更廣播／回執（Room **836CC0 L511976：僅 17B char[17]，無 rc**，寫入 textinput_roompass 與 this+1269，非空提示 T_MSG_CHAR_005、清空提示 T_MSG_MATCH_020；VSLobby AAD110；R13 F-26/F-27 已接線）', '已驗證'),
    6062: ('S->C 准許切換道具商城層（4B {i32 0}，商城四層＋Lobby 皆註冊）', '已驗證'),
    6064: ('S->C 准許返回大廳（4B {i32 0}）', '已驗證'),
    6068: ('S->C 商城清單（6D49D0 `0x6d49d0..0x6d4ffb`：{1,gender}(8B) 清空 → {0,gender,cnt,cnt×**110B**}（**list::insert 尾端追加**，每包≤74 筆）→ {4,gender}(8B) ready；mode=5 忽略。110B：**@4 S[2] kind(1髮/2衣/3褲/4套裝/5鞋/6飾/7紋身/8其他)**、**@16 S[7] 主 item_code**、**@49 S[25] 卡片幣別(0=SP,1=BP,2=獎盃)**、**@53 S[26] 價格(>0 才顯示)**、@69 S[30]=-1、**@77 S[32] 已購旗標(6096 覆寫)**、**@93 S[36]=49+11*4=1(=0 則 sub_556E30 改 tab28 完全隱藏；舊註 @89 勘誤)**、**@105 S[40] u8=0**；R13 M-11 由 811 paks catalog 供給 2,670 筆（非空 2,133；男 1,946／女 2,100）', '已驗證'),
    6070: ('S->C 購買／穿脫／出售結果：ItemShop **固定 16B `<4i {op@0, rc@4, item_code@8, next_op=-1@12}>`**（6D7CB0 L360615：**@8 交 sub_5E9BF0 查名**，舊 12B `{2,code,-1}` 會把 code 誤當 rc；rc∈(11,12) 才多讀 2i）；MyItemShop 鏈式每步 **`<3i {op,rc,item_code}>`（@8 是 item_code 非 uid）**＋op≤1 附 `{u8 eq,u8 b188}`＋rc∈(11,12) 附 i32 extra，尾 i32 -1；**同部位換裝須先 {1,0,old_code,0,b188} 再 {0,0,new_code,1,b188,-1}**（R13 M-11）', '已驗證'),
    6077: ('S->C 即時餘額推送（**12B <3i {0, sp@4, bp@8}>**，Global 5F5110＋Lobby/ItemShop/MyItemShop/SkillShop；6070/6108 不會刷新貨幣，交易後必推）', '已驗證'),
    6096: ('S->C 已購商品標記（6DCA00：{i32 2, i32 cnt, cnt×(i32 code, i32 owned)}，可送 8B {2,0}；R13 M-11 依當前角色 owned_items 產生，進 ItemShop 主動推一次）', '已驗證'),
    6106: ('S->C 技能商店清單（8576F0：**標頭 16B <4i {kind,total,page,cnt}>**；最簡 entry **36B <9i {type,id,sp,bp,trophy,req_lvl,d24,opt_cnt=0,尾i32}>**；type1 另讀 abil_cnt+2i×n，type2/3 opt_cnt=0 跳過；R13 M-11 已實作）', '已驗證'),
    6108: ('S->C 購買技能結果（858540：**rc==0 為 12B <3i {0,id,type}>**；rc=11 活動獎勵才多讀 2i（min_len=20 來源）；錯 -1 SP/-2 BP/**-3 前置未學(16B 附 req_id)**/-4 獎盃/-5 未知；R13 M-11 成功後補推 6077＋6011）', '已驗證'),
    6114: ('S->C 我的技能清單（75F860：i32 cnt＋cnt×(<4i {type,id,lvl,abil_cnt}> + abil_cnt×2i)）', '已驗證'),
    6116: ('S->C 已裝技能槽（762260 L420240：`0x762291` 依 **dword_11B6820**(.data==0) 走精簡格式：i32 slot_cnt(基礎5,R13 `min(20,5+extra_slots)`)、i32 ext_cnt=0、**固定 3×i16**、i32 equip_cnt、**每筆 2×i32 {type,id}(8B)**，空裝最小 **18B**，R13 上限 ≤24 槽；!=0 未啟用分支才是 4×i32+abil_cnt×2i）', '已驗證'),
    6118: ('S->C 裝／卸技能結果（763580：**成功 12B <3i {0,type,id}>**；-2 槽位/點數不足、**-3 前置未裝(16B 多讀 req_id)**；客戶端不主動重拉槽位表，R13 M-11 起補推 6116）', '已驗證'),
    7052: ('S->C 7051 回覆（**0B**，Game pump L743906 → GamePlayGround vtbl[68]=978B10 no-op）', '已驗證'),
    7071: ('S->C 伺服器查詢個人比賽統計（**0B**，Game pump L743913 → **A2A940 L744542：客戶端收到 7071 後才會回送 C->S 7072**；R13 M-17 採雙軌：預設 `request_stat_report=False` 不推 7071、直接 8107{0} 結算；加 `--request-stat-report` 才先推 7071 並於 `--stat-collect-timeout` 寬限後結算）', '已驗證'),
    7073: ('S->C Game → Result event 69（A29DC0 L744200 → sub_7FF510；objdump 證實 event 69 無對應 case、不讀 payload；D-15）', '已驗證'),
    8081: ('S->C 房間列表排序模式（4B {i32 sort_key}，7075E0）', '已驗證'),
    8083: ('S->C 房間列表自訂篩選（12B {i32×3}，707630）', '已驗證'),
    8308: ('S->C PCBang 狀態回覆（Channel **623090 L282445：cmd==120 僅讀 8B `<2i {120, pcbang@4}>`**，@4==1 設 `mgr+6596=1`、其他設 0；**`min_len=26393` 為分析器誤把重賦值後的 `result=mgr` 當成 payload**；R13 M-18 已接線）', '已驗證'),
    6201: ('C->S 特殊隊伍／ChangeAvatar 創角提交（**8B {mgr+6684 team, this+452 mode}**，663280 L311575 / 671560 / 672A00；**無 S2C 6202 handler**，改由 **S->C 8037{2,rc}** 回覆；R13 M-16 已實作）', '已驗證'),
    6211: ('C->S 角色鎖定請求（動態長 `char[] name[+mode]`，618C30 L278819，button_charlock）→ S->C 6212（R13 M-18 未開放鎖角，回 `6212{-1}` 解鎖 UI）', '已驗證'),
    6212: ('S->C 角色鎖定結果（Channel **6242B0**：至少 **4B `{i32 rc}`**，錯誤僅讀 @0 並恢復 button_charlock/button_delete_character；R13 M-18 回 `-1`）', '已驗證'),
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

}

P2P_SEM = {
    1000: ('C2H_CHARACTER_MOVE：{u32 charID, u32 flag(持球), f32 x, y, z}（20B）', '已驗證'),
    1007: ('SendPacket_Shoot 投籃動作（A1BDA0 建立 1007）', '已驗證'),
    1101: ('ProcessPacket_UserLogin（P2P 房間玩家登入/資料同步）', '已驗證'),
    1102: ('ProcessPacket_UserLogout（u32 charID）', '已驗證'),
    1103: ('ProcessPacket_UserRequest（u32 req）', '已驗證'),
    1300: ('球權/籃板候選權重表 {u8 slot, u8 cnt, cnt×(u8 id, u8 weight)}（2+2*cnt B；relay 差異為分析器迴圈展開所致）', '已驗證'),
    5011: ('Lua call_relax（罰球/放鬆動作事件）', '已驗證'),
    6501: ('移動/位置同步 {u32 id, u32 flag, f32 x,y,z, u8 a, u8 b}（22B；25B sender A4BB00 經查無任何引用，屬死碼）', '已驗證'),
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
    lines = [
        '# 附錄 A：TCP C->S 封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）',
        '',
        '> 來源：`tools/re/tcp_layouts.json`（掃描 `sub_C6E600` 主通道與 `sub_C6E8E0` 觀察者通道共 954 個發送點）。',
        '> 長度為 payload 位元組數（**不含** 8-byte `CTCPPacketCoder` 標頭；線上不會出現額外 5-byte composer 標頭）。',
        '> 多個長度代表不同發送點或不同條件分支；`動態` 代表含 `strlen`/迴圈計數之可變長封包。所有靜態長度皆通過 `0 <= len <= 65535` 檢查。',
        '',
        f'- 常數 PID 數：**{sum(1 for k in TCP["c2s"] if k.isdigit())}**（另有 4 個變數 PID 轉發點：`9898B0`/`A28000` 等）',
        '- 靜態長度發送紀錄：**928 / 954**（其餘 26 筆為字串/陣列可變長或觀察者轉發）',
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
                wparts.append(f"+{w['off']}[{wd_s}]={src}")
            if len(best.get('writes', [])) > 8:
                wparts.append(f"…共{len(best['writes'])}欄")
            w_s = '<br>'.join(wparts) if wparts else '（無 stack 寫入／直接轉發）'
            strs = []
            for r in rs:
                strs.extend(r.get('strings', []))
            st_s = short_strings(strs)
            sem, conf = TCP_SEM.get(pid, ('（未個別命名，請參照欄位與字串）', '結構已抽出' if stat_lens else '部分')) if isinstance(pid, int) else ('變數 PID 轉發（P2P/replay/observer relay）', '已驗證')
            pid_s = f'`{pid}`' if isinstance(pid, int) else f'`{esc(pid)}`'
            lines.append(f'| {pid_s} | {len_s} | {fn_s} | {esc(w_s)} | {st_s} | {esc(sem)} | {conf} |')
        lines.append('')
    with open(_os.path.join(DOCS, 'appendix-tcp-c2s.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


def gen_s2c():
    lines = [
        '# 附錄 B：TCP S->C 封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）',
        '',
        '> 來源：`tools/re/tcp_layouts.json` + `tools/re/inventory.json`（116 個 TCP dispatcher，0 未解析區間，1,242 個 handler 綁定，0 個空 handler）。',
        '> `最小讀取` 為各綁定 handler（含直接呼叫的 helper）實際解引用 payload 的最大位元組下界；**不等於固定封包長**。',
        '> `無直接讀取` 共分三類，**不可一律當作 0-byte 封包**：',
        '> 1. `空通知/no-op`、`空通知(心跳)`、`空通知(LoadStage)` 或 `GameEND（不讀取）`：確實不使用 payload（如 `1302`、`20001`、`7013/8064/8107/8280/8405`）。',
        '> 2. `轉 UI vslot[40]`：轉交 UI window 的 `vtable[40]`（`+0xA0`/`+160`）解析（如 `6306/6308/6311/6317/6341`），payload 由目標視窗讀取。',
        '> 3. `未直接解引用`：經由其他 vtable/成員指標或全域緩衝間接使用。',
        '',
        f'- S->C 唯一 ID 數：**{len(TCP["s2c"])}**；有抽出直接讀取：**429**；無直接讀取：**72**',
        '',
        '| PID | 常見 C->S 配對 | 代表處理層與函式（VA / `.c` 行） | 最小讀取 | 讀取欄位摘要（節錄） | 字串線索 | 語義註解 / 無讀取原因 | 信心度 |',
        '|---:|---|---|---:|---|---|---|---|',
    ]
    c2s_ids = {int(k) for k in TCP['c2s'] if k.isdigit()}
    for pid_s, recs in sorted(TCP['s2c'].items(), key=lambda x: int(x[0])):
        pid = int(pid_s)
        pair = f'`{pid-1}`' if (pid - 1) in c2s_ids else ''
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
        min_lens = sorted({r.get('min_len', 0) for r in recs if isinstance(r.get('min_len'), int)})
        has_reads = any(r.get('reads') for r in recs)
        ml_s = ('≥' + str(min_lens[0])) if has_reads and min_lens else ('0' if min_lens == [0] else ' / '.join(map(str, min_lens[:3])))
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
    with open(_os.path.join(DOCS, 'appendix-tcp-s2c.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


def gen_p2p():
    lines = [
        '# 附錄 C：P2P 遊戲封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）',
        '',
        '> 來源：`tools/re/p2p_layouts.json`（159 個 `(dir,pid)` handler 綁定：72 C2H + 87 H2C，0 未解析區間）。',
        '> 下表結構為 `CPacketDecomposer` 的 **payload 部分**（不含 5-byte `{u8 checksum, u16 id, u16 len}` 標頭，也不含 RakNet/ENet 的 `0xD1` 前綴）。',
        '> 前綴 `?` 代表該欄位只在特定條件分支讀取；`*loop<N>` 代表迴圈重複；`-` 代表 0-byte payload（無 decomposer 讀取）。',
        '> 所有 P2P 發送皆為 **reliable**（RakNet `RELIABLE_ORDERED` ch0 / ENet `ENET_PACKET_FLAG_RELIABLE` ch0；objdump 驗證 `sub_A1A8D0`/`sub_A57890` 忽略可靠性參數並硬編碼 `push 1`）。',
        '',
        f'- 唯一 P2P PID 數：**{len(P2P)}**（sender↔handler 完全一致 81；host-relay↔H2C 一致 48；2 個已知差異（`6501` 死碼 sender、`1300` 迴圈展開）見 [05-p2p-game-protocol.md](05-p2p-game-protocol.md)）',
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
        all_h = e['h2c'] + e['c2h']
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
        rel_l = {norm_lsig(p['layout']) for r in e['c2h'] for p in r.get('write_paths', []) if p['layout'] and all(op.get('pid') in (None, pid) for op in p['ops'])}
        checks = []
        if s_l and ((h2c_l | c2h_l) & s_l):
            checks.append('send↔recv 一致')
        elif s_l and (h2c_l or c2h_l):
            checks.append('**send↔recv 差異**')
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
