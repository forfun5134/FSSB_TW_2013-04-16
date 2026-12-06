# 附錄 B：TCP S->C 封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）

> 來源：`tools/re/tcp_layouts.json` + `tools/re/inventory.json`（116 個 TCP dispatcher，0 未解析區間，1,242 個 handler 綁定，0 個空 handler）。
> `最小讀取` 為各綁定 handler（含直接呼叫的 helper）實際解引用 payload 的最大位元組下界；**不等於固定封包長**。
> `無直接讀取` 共分三類，**不可一律當作 0-byte 封包**：
> 1. `空通知/no-op`、`空通知(心跳)`、`空通知(LoadStage)` 或 `GameEND（不讀取）`：確實不使用 payload（如 `1302`、`20001`、`7013/8064/8107/8280/8405`）。
> 2. `轉 UI vslot[40]`：轉交 UI window 的 `vtable[40]`（`+0xA0`/`+160`）解析（如 `6306/6308/6311/6317/6341`），payload 由目標視窗讀取。
> 3. `未直接解引用`：經由其他 vtable/成員指標或全域緩衝間接使用。

- S->C 唯一 ID 數：**501**；有抽出直接讀取：**429**；無直接讀取：**72**

| PID | 常見 C->S 配對 | 代表處理層與函式（VA / `.c` 行） | 最小讀取 | 讀取欄位摘要（節錄） | 字串線索 | 語義註解 / 無讀取原因 | 信心度 |
|---:|---|---|---:|---|---|---|---|
| `1004` | `1003` | UI:Channel, UI:ClubList, UI:ClubLobby 等10層<br>`0x00620DF0` (L281432)<br>`0x00636A60` (L291935)<br>（共 10 綁定） | ≥0 | +0:read[4]<br>+4:memcpy[128]<br>+4:memcpy[21]<br>+25:read_cast[4]<br>+29:read_cast[4]<br>+33:read_cast[1]<br>+34:read_cast[1]<br>+35:read_cast[4]<br>…共12讀取 | T_MSG_NET_003="重覆登入，請結束遊戲後重新登入。 "<br>T_MSG_MATCH_034="該頻道人數已滿，無法登入。"<br>T_MSG_NET_043="讀取DB角色資料失敗。" | S->C 登入結果（依所在層不同：Login 77+8*cnt B / Channel 20B / Lobby 8B，見 docs/06 §3） | 已驗證 |
| `1024` | `1023` | Logic:Game_TCP, Logic:VSLobby_TCP<br>`0x00A2A170` (L744298)<br>`0x00A71AC0` (L776363) | ≥4 | +0:read[4] | T_MSG_NET_003="重覆登入，請結束遊戲後重新登入。 " | S->C 二階段認證結果 UserCertResult2（{i32 res} 4B；0 成功推入 Lobby 層） | 已驗證 |
| `1032` | `1031` | UI:Channel<br>`0x006209D0` (L281370) | ≥4 | +0:expr_deref[4] |  | S->C UserCert 回應（Channel 層，i32 res @0） | 部分 |
| `1302` |  | UI:Global<br>`0x005F5080` (L261442) | 0 | 空通知/no-op |  | S->C 通知（Global 5F5080 直接 return，不讀 payload） | 已驗證 |
| `1501` |  | UI:Channel, UI:ClubList, UI:ClubLobby 等16層<br>`0x00625F30` (L283663)<br>`0x0063F180` (L295454)<br>（共 16 綁定） | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_NET_048="NET_048" | S->C 伺服器/分流清單或入場回應（u32 res @0, u32 @4） | 部分 |
| `1502` |  | UI:Channel, UI:Global<br>`0x00602DA0` (L268335) | ≥4 | +0:read[4] | T_MSG_ENTH_012="ENTH_012" | S->C 入場/認證相關（u32 res @0；T_MSG_ENTH_012） | 部分 |
| `1503` |  | UI:Channel, UI:Global<br>`0x00602ED0` (L268369) | 0 | 未直接解引用 | T_MSG_ENTH_013="ENTH_013" | S->C 入場/認證相關通知（T_MSG_ENTH_013） | 部分 |
| `3002` | `3001` | UI:Lobby<br>`0x00709E00` (L382715) | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_cast[4]<br>+12:expr_deref[4]<br>+12:read_cast[4]<br>+12:expr_deref[4]<br>+12:read_cast[4]<br>+8:read_cast[4]<br>…共31讀取 | button_room_prev<br>button_room_next |  | 結構已抽出 |
| `3004` | `3003` | UI:ClubLobby, UI:Lobby, UI:Room<br>`0x00644670` (L297785)<br>`0x005FFB60` (L266642) | ≥0 | +0:memcpy[4] |  |  | 結構已抽出 |
| `3006` | `3005` | UI:Lobby<br>`0x00707E00` (L381733) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_TOURNAMENT_014="現在參加錦標賽中. 無法使用該功能."<br>T_MSG_MATCH_072="正在搜尋隊伍。" |  | 結構已抽出 |
| `3008` | `3007` | UI:Lobby, Logic:Game_TCP<br>`0x007083E0` (L381930)<br>`0x00A2D5E0` (L745587) | ≥8 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4] | T_MSG_MATCH_027="不能再進入被強制退出的球局！"<br>T_MSG_MATCH_037="因等級限制，所以無法進入。"<br>T_MSG_MATCH_053="因被登錄在禁止目錄上,無法入場.." |  | 結構已抽出 |
| `3012` |  | UI:ClubLobby, UI:Lobby, UI:VSLobby 等4層<br>`0x0064C6E0` (L301186)<br>`0x0070CD10` (L384068)<br>（共 4 綁定） | ≥0 | +0:read[4]<br>+4:memcpy[33]<br>+37:read_cast[4]<br>+41:read_cast[2]<br>+43:expr_deref[2]*loop<br>+43:read_cast[2]*loop<br>+45:read_cast[2]*loop<br>+63:read_cast[4]<br>…共10讀取 | T_MSG_MATCH_003="%s邀請您到%d球局，同意加入嗎？" | S->C 球局邀請（T_MSG_MATCH_003 "%s邀請您到%d球局"） | 已驗證 |
| `3016` | `3015` | UI:PopupInviteTournament, UI:Global<br>`0x0089EBD0` (L558518)<br>`0x004562C0` (L64416) | 0 | 未直接解引用、空通知/no-op |  | 未直接解引用、空通知/no-op | 已驗證(無讀取) |
| `3017` |  | UI:PopupInviteTournament, UI:Global<br>`0x0089EDB0` (L558576)<br>`0x004562C0` (L64416) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `3018` |  | UI:PopupInviteTournament, UI:Global<br>`0x0089EE10` (L558587)<br>`0x0089F320` (L558730)<br>（共 3 綁定） | ≥0 | +292:expr_deref[4]<br>+196:expr_deref[4]*loop<br>+300:expr_deref[4] |  |  | 結構已抽出 |
| `3052` |  | UI:Room<br>`0x0080F640` (L495248) | 0 | 未直接解引用 | T_MSG_MATCH_018="等級不符合，無法進入該頻道。" | 未直接解引用 | 待追蹤 |
| `3408` | `3407` | UI:Login<br>`0x0072BBB0` (L396750) | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[51]*loop<br>+59:memcpy[33]*loop | T_MSG_NET_030="正在確認版本... %s"<br>T_MSG_NET_005="版本不符合，登入失敗。 "<br>T_MSG_NET_031="版本確認正確" | S->C 版本檔案 MD5 清單（{u32, u32 cnt, cnt×(char[51]+char[33])}；cnt=0 直接開 ui_login） | 已驗證 |
| `3451` | `3450` | UI:Lobby<br>`0x00709B10` (L382660) | ≥5 | +1:expr_deref[4]<br>+1:read_cast[4] |  |  | 結構已抽出 |
| `3461` | `3460` | UI:ClubLobby, UI:Lobby, UI:Room<br>`0x006481D0` (L299242)<br>`0x00709C90` (L382687)<br>（共 3 綁定） | ≥5 | +1:expr_deref[4]<br>+1:read_cast[4] |  |  | 結構已抽出 |
| `3502` | `3501` | UI:Lobby<br>`0x00722FD0` (L392834) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `3504` | `3503` | UI:Channel<br>`0x00625680` (L283382) | ≥8 | +0:read[4]<br>+4:read_idx[4] | button_groupbattleinfo<br>button_groupbattleselect |  | 結構已抽出 |
| `3506` | `3505` | UI:Channel, UI:Lobby, UI:VSLobby<br>`0x006258A0` (L283472)<br>`0x00722EF0` (L392809)<br>（共 3 綁定） | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>+24:read_cast[4]*loop<br>+28:read_cast[4]*loop<br>…共22讀取 | button_groupbattleinfo<br>button_groupbattleselect |  | 結構已抽出 |
| `3508` | `3507` | UI:Channel<br>`0x00625E00` (L283628) | ≥24 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:read_idx[4] |  |  | 結構已抽出 |
| `3510` | `3509` | UI:Channel<br>`0x00625CE0` (L283592) | ≥44 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>+24:read_cast[4]*loop<br>+28:read_cast[4]*loop<br>…共11讀取 |  |  | 結構已抽出 |
| `3512` | `3511` | UI:Channel<br>`0x00625D70` (L283610) | ≥8 | +0:read[4]<br>+4:read_cast[4]*loop |  |  | 結構已抽出 |
| `3514` |  | UI:Channel, UI:Lobby, UI:Room 等5層<br>`0x00625E90` (L283646)<br>`0x0070D480` (L384273)<br>（共 5 綁定） | 0 | 未直接解引用、空通知/no-op | button_groupbattleinfo_open<br>button_chat_tab_lobby | 未直接解引用、空通知/no-op | 已驗證(無讀取) |
| `3515` |  | UI:Global, Logic:Game_TCP<br>`0x00602980` (L268228)<br>`0x00A3DE30` (L752451) | ≥0 | +0:read[4] |  |  | 結構已抽出 |
| `4002` | `4001` | UI:Room, Logic:Game_TCP<br>`0x0081AE40` (L500003)<br>`0x00982FE0` (L665322) | ≥4 | +0:read[4] | T_MSG_MATCH_060="15分鐘之內比賽還沒開始進行的話，房間就會自動關閉。"<br>T_MSG_MENTOR_006="MENTOR_006"<br>T_MSG_MATCH_019="被室長強迫退場。 " |  | 結構已抽出 |
| `4006` | `4005` | UI:Room, UI:VSLobby<br>`0x008306A0` (L509358)<br>`0x00A865F0` (L785882) | ≥120 | +0:memcpy[15]<br>+60:memcpy[15] | T_MSG_MATCH_006="室長請%s 退場。" |  | 結構已抽出 |
| `4010` |  | UI:Lobby, UI:Room, UI:TOTournamentWholeList 等5層<br>`0x00B0CDE0` (L848326)<br>`0x00812930` (L496479)<br>（共 3 綁定） | ≥0 | +0:expr_deref[4]<br>+0:read_cast[4]<br>+16:memcpy[33]<br>+148:memcpy[17]<br>+54:expr_deref[4]<br>+54:read_cast[4]<br>+58:expr_deref[4]<br>+58:read_cast[4]<br>…共42讀取 |  |  | 結構已抽出 |
| `4014` |  | UI:Room, UI:VSLobby<br>`0x008239F0` (L503780)<br>`0x00A8D340` (L788942) | ≥92 | +0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[15] | T_MSG_MATCH_040="無法傳送邀請訊息。" |  | 結構已抽出 |
| `4016` | `4015` | Logic:Game_TCP<br>`0x00A2E430` (L746002) | ≥67 | +0:read[4]<br>+4:memcpy[15]<br>+19:read[4]*loop |  |  | 結構已抽出 |
| `4018` | `4017` | Logic:Game_TCP<br>`0x00A2E2F0` (L745966) | ≥19 | +0:read[4]<br>+4:memcpy[15] |  |  | 結構已抽出 |
| `4130` | `4129` | Logic:Game_TCP<br>`0x00A382A0` (L749934) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `4132` | `4131` | Logic:Game_TCP<br>`0x00A383B0` (L749961) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `5002` | `5001` | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等23層<br>`0x0063CD70` (L294485)<br>`0x0064B890` (L300688)<br>（共 23 綁定） | ≥0 | +0:read_cast[4]<br>+4:read_cast[1]<br>+20:read_cast[4]<br>+20:memcpy[15]<br>+35:read_cast[4]<br>+39:strcpy[strz]<br>+0:read_cast[4]<br>+4:read_cast[1]<br>…共12讀取 | T_INFO_DATA_025="(%s>%s:) %s"<br>T_MSG_MATCH_036="您必須退出等待室，才能傳送悄悄話給玩家- %s！"<br>button_chat_tab_lobby | S->C 聊天訊息（70C350：{i32 type, u8 gm, [u32 僅 type==5], char[15] sender, u32 len, char[len+1] text}） | 已驗證 |
| `5032` | `5031` | UI:Global, Logic:Game_TCP<br>`0x005F1FE0` (L259967)<br>`0x00A2F0A0` (L746359) | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_cast[4]<br>+8:memcpy[15]<br>+23:memcpy[101] | T_MSG_SHOUT_%03d<br>ui_chatshout.bml<br>sprite_shoutmbg1 |  | 結構已抽出 |
| `5034` | `5033` | UI:Global<br>`0x005F6620` (L262014) | ≥8 | +0:expr_deref[4]<br>+0:read[4]<br>+4:read_idx[4] | T_MSG_SHOUT_010="紅色廣播剩下數量%d個.按下快速鍵F11的話可使用廣播."<br>T_MSG_SHOUT_012="橘色廣播剩下數量%d個. 按下快速鍵F10的話可使用廣播."<br>T_MSG_SHOUT_008="廣播剩下數量%d個. 按下快速鍵F12的話可使用廣播." |  | 結構已抽出 |
| `5042` | `5041` | UI:Lobby, Logic:Game_TCP<br>`0x006F75C0` (L373802)<br>`0x00A2ACC0` (L744590) | ≥0 | +16:read_idx[4]<br>+20:read_idx[4]<br>+24:read_idx[4]<br>+0:expr_deref[4]<br>+12:expr_idx[4]<br>+8:expr_idx[4]<br>+4:expr_idx[4] |  |  | 結構已抽出 |
| `5044` | `5043` | UI:MyItemShop<br>`0x00741D50` (L406232) | ≥4 | +0:read[4] | T_MSG_ITEM_093="物品不存在。"<br>T_MSG_CHAR_031="發生不可知的錯誤."<br>T_EVENT_BATTERY_02="STEP LV %d未使用道具。" |  | 結構已抽出 |
| `5046` |  | UI:Global, Logic:Game_TCP<br>`0x005F0990` (L259179)<br>`0x00A2AD80` (L744612) | ≥0 | +0:read[4]<br>+4:read[4]*loop<br>+32:read_cast[4]*loop |  |  | 結構已抽出 |
| `5051` |  | UI:Global<br>`0x005F0610` (L259113) | ≥24 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:expr_idx[4] |  |  | 結構已抽出 |
| `5057` |  | UI:Channel<br>`0x00622F90` (L282402) | ≥4 | +0:read[4] | T_EVENT_LOGIN_01="LOGIN_01" |  | 結構已抽出 |
| `5061` | `5060` | UI:MyItemShop, UI:Room, UI:TOTournamentWholeList 等5層<br>`0x00741C20` (L406201)<br>`0x0080F3E0` (L495157)<br>（共 5 綁定） | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `5202` | `5201` | UI:Channel, UI:ClubLobby, UI:IDCheck 等8層<br>`0x00622D10` (L282319)<br>`0x0064D4A0` (L301471)<br>（共 8 綁定） | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:expr_deref[4]<br>+8:read_cast[4]<br>+12:expr_deref[4]<br>+12:read_cast[4]<br>+16:read_cast[4]<br>+20:read_cast[4]<br>…共31讀取 | T_INFO_SYS_001="<公告> %s"<br>T_DESC_CMD_005="<公告> 想要查詢快速指令可輸入 /h、 /help 、 /指…<br>T_MSG_NOTICE_001="<告知> 這裡是Freestyle 優質網咖.  優質網咖… |  | 結構已抽出 |
| `5203` |  | UI:Global<br>`0x005F4CC0` (L261321) | ≥28 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:read_idx[4]<br>+24:read_idx[4] | T_MSG_NOTICE_008="NOTICE_008" |  | 結構已抽出 |
| `5205` |  | UI:Channel, UI:Global<br>`0x005F50A0` (L261448) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `5314` |  | UI:Global<br>`0x00601480` (L267411) | ≥94 | +0:read[4]<br>+1:read_idx[4]<br>+2:read_idx[4]<br>+3:read_idx[4]<br>+16:memcpy[33]<br>+49:memcpy[15]<br>+64:memcpy[15]<br>+79:memcpy[15] | T_MSG_GROUPBATTLE_010="現在 '%s'勢力以 '%d'分衝向第 1名!!"<br>T_MSG_GROUPBATTLE_011="現在 '%s'勢力以 '%d'分差領先 '%s'…<br>T_MSG_GROUPBATTLE_012="%s'領先了 '%s'並提升至第 1名了!!" |  | 結構已抽出 |
| `5317` | `5316` | UI:Lobby, UI:VSLobby<br>`0x0070D1A0` (L384181)<br>`0x00AB3AC0` (L806172) | ≥16 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4]<br>+12:expr_idx[4]<br>+12:read_idx[4] | button_groupbattleinfo_open<br>sprite_balloon_open<br>sprite_balloon_groupbattle |  | 結構已抽出 |
| `5319` | `5318` | UI:Lobby<br>`0x00723040` (L392849) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `5504` | `5503` | UI:Lobby, UI:Global<br>`0x005F5F60` (L261767) | ≥4 | +0:expr_deref[4] | T_MSG_GM_001="GM_001" |  | 結構已抽出 |
| `5506` | `5505` | UI:Lobby<br>`0x00722670` (L392539) | ≥4 | +0:read[4] | T_MSG_CHANGEENTRANCEPW="CHANGEENTRANCEPW"<br>T_MSG_CHANGEENTRANCEPW_ERROR="CHANGEENTRANCEPW_… |  | 結構已抽出 |
| `5508` | `5507` | UI:Lobby<br>`0x00722530` (L392484) | ≥4 | +0:read[4] | T_MSG_KICKALL="KICKALL"<br>T_MSG_KICKALL_ERROR="KICKALL_ERROR" |  | 結構已抽出 |
| `5510` | `5509` | UI:Lobby<br>`0x007223F0` (L392429) | ≥4 | +0:read[4] | T_MSG_SENDPAPERALL="SENDPAPERALL"<br>T_MSG_SENDPAPERALL_ERROR="SENDPAPERALL_ERROR" |  | 結構已抽出 |
| `5552` |  | UI:Global, Logic:Game_TCP, Logic:VSLobby_TCP<br>`0x005E7E20` (L254774)<br>`0x00A37EE0` (L749801)<br>（共 3 綁定） | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `5555` |  | UI:Channel, UI:Login<br>`0x00622A10` (L282236)<br>`0x0072C140` (L396901) | ≥0 | +0:read[1]<br>+1:read_cast[1]*loop<br>+2:memcpy[300]*loop | button_notice_icon_%d |  | 結構已抽出 |
| `5562` |  | UI:Global, Logic:Game_TCP, Logic:VSLobby_TCP<br>`0x005F15E0` (L259631)<br>`0x00A2F1A0` (L746392)<br>（共 3 綁定） | ≥8 | +0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[dyn(Size)]<br>+0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[dyn(Size)]<br>+0:read[4]<br>+4:read_idx[4]<br>…共9讀取 | T_INFO_SYS_001="<公告> %s" |  | 結構已抽出 |
| `6007` | `6006` | UI:Channel, Logic:VSLobby_TCP<br>`0x006181C0` (L277987)<br>`0x00A6C920` (L773806) | ≥86 | +0:read[4]<br>+4:read_idx[4]<br>+8:expr_deref[4]*loop<br>+8:read_cast[4]*loop<br>+12:memcpy[41]*loop<br>+53:expr_deref[4]*loop<br>+53:read_cast[4]*loop<br>+57:expr_deref[4]*loop<br>…共40讀取 |  | S->C 角色列表（i32 res, u32 cnt, cnt×78B 角色摘要） | 已驗證 |
| `6009` | `6008` | UI:Channel, UI:IDCheck, Logic:VSLobby_TCP<br>`0x0061FB00` (L280924)<br>`0x006AE570` (L343228)<br>（共 3 綁定） | ≥132 | +0:read[4]<br>+4:memcpy[15]<br>+19:expr_deref[16]<br>+19:read_cast[16]<br>+35:read_cast[4]<br>+39:memcpy[201]<br>+39:read[4]<br>+39:read[4] | T_MSG_LEAGUE_012="因職業不符合，無法入場"<br>T_MSG_LEAGUE_020="因球團的勝率不符合而無法進入該頻道"<br>T_MSG_LEAGUE_019="因球團的勝利點數不符而無法進入該頻道" | S->C 選角成功轉址 Slot B（39B: {i32 0, char[15], char[16] ip, u32 port}；-41/-42 附 201B 訊息=240B） | 已驗證 |
| `6011` | `6010` | UI:ClubLobby, UI:Item, UI:ItemShop 等9層<br>`0x0064C070` (L301011)<br>`0x00AF68F0` (L839052)<br>（共 9 綁定） | ≥0 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:read_cast[4]<br>+20:memcpy[15]<br>+35:expr_deref[4]<br>+35:read_cast[4]<br>…共33讀取 | InterfaceLayer_ClubLobby.cpp<br>InterfaceLayer_Item.cpp<br>T_INFO_DATA_022="%s (lv.%d)" | S->C 角色/道具/技能初始同步（大型結構） | 部分 |
| `6013` | `6012` | UI:Channel<br>`0x006215D0` (L281642) | ≥4 | +0:read[4] | T_MSG_CHAR_002="點選[創造角色]創造新的角色。" | S->C 創角提示結果（4B；僅 ==1 彈 T_MSG_CHAR_002，6215D0） | 已驗證 |
| `6017` | `6016` | UI:Lobby, UI:Room, UI:TOTournamentWholeList 等6層<br>`0x00B0BE80` (L847941)<br>`0x00813C60` (L496815)<br>（共 4 綁定） | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[15]<br>+23:read_cast[4]<br>+27:read_cast[4]<br>+31:expr_deref[2]<br>+31:read_cast[2]<br>+33:expr_deref[2]<br>…共47讀取 | ObserverSystem.cpp<br>InterfaceLayer_Room.cpp<br>button_mailbox | S->C 大廳/房間玩家列表 Process_RoomUserList（op 0..4；op=1 新增 150+4*item_cnt B，op=0/4 為 8B） | 已驗證 |
| `6021` | `6020` | UI:Room<br>`0x0080E3B0` (L494562) | ≥4 | +0:read[4] | T_MSG_PRACTICEROOM_ERR_02="房長與AI NPC無法更換隊伍。"<br>T_MSG_PRACTICEROOM_ERR_03="各隊成員數限制為5人。"<br>T_MSG_PRACTICEROOM_ERR_04="變更隊伍時發生錯誤。" |  | 結構已抽出 |
| `6025` | `6024` | UI:Room, UI:VSLobby<br>`0x00818590` (L498727)<br>`0x00AAB840` (L802337) | 4 | 轉 UI vslot[40] | T_MSG_MATCH_077="即使取消隊伍戰，也不會遭受處罰。"<br>T_MSG_NET_012="因虛擬IP問題，無法執行遊戲。 "<br>T_MSG_NET_025="其他玩家沒有回應" | S->C 開始遊戲/隊伍戰前置（T_MSG_NET_012 虛擬 IP 錯誤） | 部分 |
| `6026` |  | UI:Room, UI:VSLobby<br>`0x0080EEF0` (L495004)<br>`0x00A88DA0` (L786966) | ≥8 | +4:read_idx[4]<br>+0:read[4] |  |  | 結構已抽出 |
| `6030` | `6029` | UI:ClubLobby, UI:Lobby, UI:Room 等7層<br>`0x0064CA30` (L301283)<br>`0x00B0D6D0` (L848543)<br>（共 6 綁定） | ≥0 | +0:read[4]<br>+128:read[2]<br>+18:read_cast[4]<br>+22:memcpy[15]*loop<br>+37:expr_deref[1]*loop<br>+37:read_cast[1]*loop<br>+38:expr_deref[1]*loop<br>+38:read_cast[1]*loop<br>…共24讀取 | InterfaceLayer_ClubLobby.cpp<br>InterfaceLayer_VSLobby.cpp |  | 結構已抽出 |
| `6033` | `6032` | UI:Room, UI:VSLobby<br>`0x00819BF0` (L499329)<br>`0x00AAC620` (L802664) | ≥24 | +0:read[4]<br>+4:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:read_idx[4] |  |  | 結構已抽出 |
| `6036` | `6035` | Logic:Game_TCP<br>`0x00984A30` (L665984) | ≥0 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop | T_MSG_PRACTICEROOM_ERR_02="房長與AI NPC無法更換隊伍。"<br>T_MSG_PRACTICEROOM_ERR_03="各隊成員數限制為5人。"<br>T_MSG_PRACTICEROOM_ERR_04="變更隊伍時發生錯誤。" |  | 結構已抽出 |
| `6039` | `6038` | UI:ClubList, UI:ClubLobby, UI:ClubManage 等17層<br>`0x006390D0` (L292942)<br>`0x0064C520` (L301119)<br>（共 17 綁定） | ≥1 | +0:read[1]<br>+1:read_cast[2] | T_MSG_FRIEND_007="目前尚未登入或不存在的帳號。" | S->C 聊天廣播（u8 type @0...） | 已驗證 |
| `6041` | `6040` | UI:Lobby, UI:Room, UI:VSLobby<br>`0x006F74F0` (L373779)<br>`0x0081BAC0` (L500326)<br>（共 3 綁定） | ≥4 | +0:read[4]<br>+19028:expr_deref[4] |  |  | 結構已抽出 |
| `6045` | `6044` | UI:ClubLobby, UI:Lobby<br>`0x0064ACF0` (L300354)<br>`0x0070B630` (L383354) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6047` | `6046` | UI:Room, UI:VSLobby<br>`0x00819600` (L499145)<br>`0x00AA68A0` (L800157) | ≥4 | +0:read[4] | T_MSG_MATCH_056="因RIGHT SIDE隊的需求終止遊戲."<br>T_MSG_MATCH_024="客隊要求終止比賽！"<br>T_MSG_MATCH_012="遊戲即將停止！" |  | 結構已抽出 |
| `6054` | `6053` | UI:Room, UI:VSLobby<br>`0x00836CC0` (L511975)<br>`0x00AAD110` (L802909) | ≥68 | +0:memcpy[17] | T_MSG_CHAR_005="密碼變更  "%s"  "<br>T_MSG_MATCH_020="解除密碼，成為公開的球局。 " |  | 結構已抽出 |
| `6055` |  | UI:Room, UI:VSLobby<br>`0x0080EB90` (L494895)<br>`0x00A88E30` (L786981) | 0 | 未直接解引用 | T_MSG_MATCH_067="比賽失敗正重新進行。取消設定為迴避隊，才有辦法更快進行對戰。" | 未直接解引用 | 待追蹤 |
| `6056` |  | UI:Global<br>`0x005ECBA0` (L257426) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_LEVELUP_BONUS="恭喜你！獲得%d點數的Lv.%d紀念禮物。" |  | 結構已抽出 |
| `6059` | `6058` | Logic:Game_TCP<br>`0x00A2FC10` (L746732) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6060` |  | Logic:Game_TCP<br>`0x00A2FC90` (L746745) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6062` | `6061` | UI:ClubLobby, UI:CoachCardShop, UI:ItemShop 等10層<br>`0x0064AF20` (L300416)<br>`0x008DC980` (L587380)<br>（共 10 綁定） | ≥4 | +0:read[4]<br>+4:read_idx[4] | T_MSG_NET_033="NET_033"<br>T_MSG_NET_029="NET_029" |  | 結構已抽出 |
| `6064` | `6063` | UI:Item, UI:ItemShop, UI:MyItemShop<br>`0x00AF8F80` (L840148)<br>`0x006DB4E0` (L361941)<br>（共 3 綁定） | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6066` | `6065` | UI:Item, UI:MyItemShop<br>`0x00AF63A0` (L838949)<br>`0x00749330` (L410105) | ≥0 | +0:expr_deref[4]<br>+0:read[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4]<br>+12:read_cast[4]<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>…共27讀取 |  |  | 結構已抽出 |
| `6068` | `6067` | UI:ClubLobby, UI:Item, UI:ItemShop 等4層<br>`0x00643D60` (L297558)<br>`0x00AF5B50` (L838777)<br>（共 4 綁定） | ≥0 | +0:read[4]<br>+4:expr_deref[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[4]*loop<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>+24:read_cast[4]*loop<br>…共29讀取 |  |  | 結構已抽出 |
| `6070` | `6069` | UI:Channel, UI:CreateChar_2, UI:Item 等6層<br>`0x00621AE0` (L281800)<br>`0x006666C0` (L312381)<br>（共 6 綁定） | ≥0 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:expr_deref[4]*loop<br>+12:read_cast[4]*loop<br>+16:expr_deref[4]*loop<br>+16:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>…共16讀取 | T_MSG_ITEM_010="遊戲貨幣不足，無法購買道具。"<br>T_MSG_ITEM_024="您的剩餘點數不足，無法購買該道具。"<br>T_MSG_ITEM_020="等級未達標準，無法購買道具。" |  | 結構已抽出 |
| `6076` |  | UI:Room, UI:VSLobby<br>`0x00817690` (L498417)<br>`0x00AAAEA0` (L802145) | 0 | 未直接解引用 |  | 未直接解引用 | 待追蹤 |
| `6077` |  | UI:Channel, UI:ClubList, UI:ClubLobby 等17層<br>`0x006216D0` (L281687)<br>`0x00639750` (L293168)<br>（共 15 綁定） | ≥0 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_deref[4]<br>+8:read_cast[4] | T_TOUR_CHAMPION_COUNT="總計錦標賽優勝 : %d" |  | 結構已抽出 |
| `6080` | `6079` | UI:Channel, UI:CreateChar_2, UI:CreateChar_Special2 等6層<br>`0x00621A30` (L281783)<br>`0x00666CA0` (L312567)<br>（共 6 綁定） | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_cast[4] | T_MSG_ITEM_020="等級未達標準，無法購買道具。"<br>T_MSG_ITEM_073="您所選擇之道具中有包含不能購買的道具." |  | 結構已抽出 |
| `6082` | `6081` | UI:Channel, UI:IDCheck, Logic:Game_TCP 等4層<br>`0x00620760` (L281314)<br>`0x006AE650` (L343254)<br>（共 4 綁定） | 0 | 未直接解引用、轉 UI vslot[40] | T_MSG_NET_009="無法連線相關伺服器，即將結束遊戲。 " | S->C 伺服器轉接/重連觸發（建議 {u32 1} 4B；依狀態連 Slot A/B/C 重新握手） | 已驗證 |
| `6084` |  | UI:Lobby, UI:MySkillShop, UI:Room 等6層<br>`0x006F66E0` (L373359)<br>`0x00763AE0` (L420693)<br>（共 6 綁定） | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `6086` | `6085` | Logic:Game_TCP<br>`0x00445920` (L57355)<br>`0x0058BC10` (L205953) | ≥0 | +0:expr_deref[1]<br>+0:memcpy[dyn(*(_DWORD *)(this + 4))] |  |  | 結構已抽出 |
| `6087` |  | UI:Room<br>`0x00823BA0` (L503842) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6090` | `6089` | UI:Room<br>`0x00823C00` (L503849) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6094` | `6093` | UI:ItemShop, UI:SpecialClothesShop<br>`0x006DCC60` (L362548)<br>`0x0046A010` (L73103) | ≥23 | +0:read[4]<br>+4:memcpy[15]<br>+19:read_cast[4]<br>+92:read[4]<br>+27:memcpy[4] | T_MSG_ITEM_026="玩家 -%s 不存在，無法傳送禮物。"<br>T_MSG_HEIGHT_001="特殊角色無法執行送禮。"<br>T_MSG_CHAR_037="CHAR_037" |  | 結構已抽出 |
| `6096` | `6095` | UI:ItemShop, UI:SpecialClothesShop<br>`0x006DCA00` (L362499)<br>`0x00462620` (L69951) | ≥0 | +0:read[4]<br>+0:expr_deref[4]<br>+4:read_idx[4]<br>+8:read[4]*loop<br>+12:read[4]*loop |  |  | 結構已抽出 |
| `6100` | `6099` | UI:Channel<br>`0x0061E880` (L280439) | ≥0 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:memcpy[15]<br>+31:read_cast[4]<br>+35:read_cast[4]<br>+39:read_cast[4]<br>…共19讀取 | T_MSG_ERROR_001="ERROR_001" |  | 結構已抽出 |
| `6102` | `6101` | UI:ClubLobby, UI:CoachCardShop, UI:ItemShop 等10層<br>`0x0064B440` (L300548)<br>`0x008DCF00` (L587518)<br>（共 10 綁定） | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6104` | `6103` | UI:MySkillShop, UI:SkillShop<br>`0x0075D410` (L418360)<br>`0x00857580` (L526523) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6106` | `6105` | UI:SkillShop<br>`0x008576F0` (L526564) | ≥0 | +0:expr_deref[4]<br>+0:read[4]<br>+4:read_cast[4]<br>+8:expr_deref[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>…共30讀取 | button_skillslot_radio |  | 結構已抽出 |
| `6108` | `6107` | UI:SkillShop<br>`0x00858540` (L526863) | ≥20 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_cast[4]<br>+12:expr_deref[4]<br>+12:read_cast[4]<br>+16:expr_deref[4]<br>+16:read_cast[4] | T_MSG_ITEM_009="遊戲貨幣不足，無法購買技術。"<br>T_MSG_ITEM_023="您的剩餘點數不足，無法購買技術。"<br>T_MSG_ITEM_018="學%s之前必須先學習%s。" |  | 結構已抽出 |
| `6110` |  | UI:ItemShop, UI:MyItemShop, UI:SkillShop 等5層<br>`0x006DE9C0` (L363412)<br>`0x00750BE0` (L413055)<br>（共 5 綁定） | ≥0 | +0:memcpy[15]<br>+15:expr_deref[4]<br>+15:read_cast[4]<br>+19:read_cast[4]<br>+92:memcpy[4]<br>+108:expr_deref[4]*loop<br>+108:read_cast[4]*loop<br>+156:expr_deref[4]*loop<br>…共11讀取 |  |  | 結構已抽出 |
| `6114` | `6113` | UI:MySkillShop<br>`0x0075F860` (L419304) | ≥4 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:expr_deref[4]*loop<br>+12:read_cast[4]*loop<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>+24:read_cast[4]*loop |  |  | 結構已抽出 |
| `6116` | `6115` | UI:MySkillShop<br>`0x00762260` (L420177) | ≥0 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_deref[4]*loop<br>+8:read_cast[4]*loop<br>+8+*((_DWORD *)v24 + 7144)*4:expr_deref[2]*loop<br>+8+*((_DWORD *)v24 + 7144)*4:read_cast[2]*loop<br>+8+*((_DWORD *)v24 + 7144)*4:read_cast[4]<br>…共25讀取 | button_gameskill_radio<br>T_INFO_DATA_084="無限制"<br>T_INFO_DATA_293="%d天" |  | 結構已抽出 |
| `6118` | `6117` | UI:MySkillShop<br>`0x00763580` (L420543) | ≥16 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_cast[4] | T_MSG_ITEM_111="技能點數不足。"<br>T_MSG_ITEM_012="裝備%s之前，請先裝備%s。"<br>T_MSG_ITEM_072="每個腳色的技能槽最大使用數量為15個, 請確認後購買." |  | 結構已抽出 |
| `6122` | `6121` | UI:Room, UI:VSLobby, UI:Global 等4層<br>`0x0080EF80` (L495019)<br>`0x00AA3830` (L798689)<br>（共 6 綁定） | ≥0 | +240:expr_idx[4]<br>+240:expr_idx[4]<br>+236:expr_idx[4]<br>+240:expr_idx[4]<br>+240:expr_idx[4]<br>+240:expr_idx[4]<br>+240:expr_idx[4]<br>+240:expr_idx[4]<br>…共11讀取 | T_MSG_MATCH_065="對戰取消移往到待機隊。"<br>T_MSG_MATCH_063="正在搜尋可進行對戰的隊伍。"<br>T_MSG_MATCH_064="搜尋到可對戰的隊伍，移動到對戰房間。" | S->C 准許換服（Global 需 {u32 1} 4B → 觸發 C->S 6081；Room 清理房間物件） | 已驗證 |
| `6124` | `6123` | UI:MyItemShop<br>`0x007523F0` (L413675) | ≥4 | +0:read[4] | T_MSG_CHAR_013="暱稱限使用英文、數字、中文。"<br>T_MSG_CHAR_012="這個暱稱已被使用，請重新輸入其它暱稱！" |  | 結構已抽出 |
| `6126` | `6125` | UI:MyItemShop<br>`0x00752D30` (L413911) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6128` | `6127` | UI:MyItemShop<br>`0x00752B90` (L413853) | ≥4 | +0:read[4] | T_MSG_ITEM_069="身高變更完畢." |  | 結構已抽出 |
| `6130` | `6129` | UI:MyItemShop<br>`0x007527D0` (L413771) | ≥1 | +0:read[1] | T_MSG_CHAR_020="帳號變更失敗." |  | 結構已抽出 |
| `6132` | `6131` | UI:Room, UI:VSLobby<br>`0x0083BDF0` (L514065)<br>`0x00A8A010` (L787602) | ≥15 | +0:memcpy[15] | T_MSG_CHIEF_001="室長要求委讓室長權限, 要接受室長權限嗎?" |  | 結構已抽出 |
| `6135` | `6134` | UI:Channel<br>`0x0061E530` (L280363) | ≥16 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:expr_idx[4]<br>+12:read_idx[4] | button_create_character |  | 結構已抽出 |
| `6140` |  | Logic:VSLobby_TCP<br>`0x00A65D30` (L770749) | ≥0 | +0:read[1]<br>+4:read_cast[4]<br>+32:memcpy[15]<br>+23:read_cast[4]<br>+27:read_cast[4]<br>+31:read_cast[4]<br>+140:read_cast[4]<br>+144:read_cast[4]*loop<br>…共10讀取 | LogicLayer_VSLobby.cpp | S->C VSLobby 更換道具套用 Process_ChangeItemInfoApply | 已驗證 |
| `6142` | `6141` | UI:Room, UI:TOTournamentWholeList, UI:TournamentMatchList 等4層<br>`0x0081ADD0` (L499991)<br>`0x008CD6E0` (L580470)<br>（共 4 綁定） | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6144` | `6143` | UI:MyItemShop, UI:Room, UI:TOTournamentWholeList 等5層<br>`0x00752D90` (L413922)<br>`0x0083C210` (L514245)<br>（共 5 綁定） | ≥0 | +0:read[4]<br>+4:memcpy[41]<br>+45:read_cast[4]<br>+49:read_cast[4]*loop<br>+53:read_cast[4]*loop<br>+4:memcpy[41]<br>+4:memcpy[41]<br>+45:read_cast[4]<br>…共16讀取 | T_MSG_SETITEM_001="[%s 道具套裝優惠]"<br>T_MSG_SETITEM_002="%s 能力值 +%d了."<br>T_MSG_SETITEM_003="[注意]" |  | 結構已抽出 |
| `6146` | `6145` | UI:Room, UI:TOTournamentWholeList, UI:TournamentMatchList 等4層<br>`0x0083BC90` (L514031)<br>`0x008CD680` (L580459)<br>（共 4 綁定） | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6150` | `6149` | UI:MyItemShop<br>`0x007414B0` (L405983) | ≥10 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[1]<br>+4:read_cast[4]<br>+8:read_cast[1]<br>+9:expr_deref[1]<br>+9:read_cast[1] |  |  | 結構已抽出 |
| `6152` | `6151` | UI:ClubList, UI:ClubLobby, UI:ClubManage 等15層<br>`0x0063D7E0` (L294782)<br>`0x0064ADC0` (L300385)<br>（共 15 綁定） | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] |  |  | 結構已抽出 |
| `6154` | `6153` | UI:Rank<br>`0x007D3550` (L468656) | ≥47 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read[4]<br>+16:read[4]<br>+20:read[4]<br>+24:read[4]*loop<br>+28:memcpy[15]*loop<br>…共12讀取 | sprite_category_back<br>button_category_dropdown<br>button_rankerselect |  | 結構已抽出 |
| `6158` | `6157` | UI:Rank<br>`0x007D4820` (L469344) | ≥0 | +0:read_cast[4]<br>+4:memcpy[15]<br>+19:read_cast[4]<br>+23:read_cast[4]<br>+27:read_cast[4]<br>+31:read_cast[4]<br>+35:read_cast[4]<br>+39:read_cast[4]<br>…共11讀取 |  |  | 結構已抽出 |
| `6160` | `6159` | UI:Rank<br>`0x007D46F0` (L469310) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6162` | `6161` | UI:Rank<br>`0x007DA800` (L472421) | ≥48 | +0:read[4]<br>+4:read[4]<br>+8:read_cast[4]<br>+48:read[4]*loop<br>+52:read[4]*loop<br>+56:read_cast[4]*loop<br>+60:read[4]*loop<br>+64:memcpy[17]*loop<br>…共10讀取 | button_rankerselect<br>sprite_clubmark_%d<br>T_INFO_DATA_018="第%d名" |  | 結構已抽出 |
| `6164` | `6163` | UI:Rank<br>`0x007DB450` (L472665) | ≥0 | +0:read[4]<br>+4:memcpy[15]<br>+19:memcpy[11]<br>+30:read_cast[4]<br>+34:read_cast[4]<br>+38:read_cast[4]<br>+42:read_cast[4]*loop<br>+42+v26*4:read_cast[4]<br>…共24讀取 | sprite_selected_clubmark<br>button_rankerselect |  | 結構已抽出 |
| `6166` | `6165` | UI:MyClub<br>`0x00730B80` (L399015) | ≥12 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4] |  |  | 結構已抽出 |
| `6168` | `6167` | UI:ClubList, UI:ClubLobby, UI:Lobby<br>`0x00636270` (L291722)<br>`0x00650E40` (L303103)<br>（共 3 綁定） | ≥47 | +0:expr_deref[4]<br>+0:read[4]<br>+4:memcpy[17]<br>+21:expr_deref[4]<br>+21:read_cast[4]<br>+25:expr_deref[1]<br>+25:read_cast[1]<br>+26:expr_deref[1]<br>…共17讀取 |  |  | 結構已抽出 |
| `6172` |  | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等16層<br>`0x0063DAB0` (L294855)<br>`0x0064F520` (L302400)<br>（共 16 綁定） | ≥0 | +0:memcpy[15]<br>+15:read_cast[1]<br>+16:read_cast[1] | T_MSG_CLUB_017="<通知> %s已上線" |  | 結構已抽出 |
| `6174` | `6173` | UI:Room, UI:VSLobby<br>`0x0083B980` (L513932)<br>`0x00A89E90` (L787549) | ≥41 | +0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[33] | T_MSG_MATCH_054="房間名字 %s成功變更." |  | 結構已抽出 |
| `6176` | `6175` | UI:Room<br>`0x0083BB30` (L513988) | ≥132 | +0:memcpy[33] | T_MSG_MATCH_054="房間名字 %s成功變更." |  | 結構已抽出 |
| `6186` | `6185` | UI:Room, UI:VSLobby<br>`0x0081AA60` (L499875)<br>`0x00AAF810` (L804041) | ≥4 | +0:read[2]<br>+2:read_idx[2] |  |  | 結構已抽出 |
| `6190` |  | UI:ItemShop<br>`0x006DDDA0` (L363030) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_ITEM_020="等級未達標準，無法購買道具。"<br>T_MSG_ITEM_024="您的剩餘點數不足，無法購買該道具。"<br>T_MSG_ITEM_099="總計錦標賽優勝次數不足。" |  | 結構已抽出 |
| `6192` |  | UI:ItemShop<br>`0x006DE530` (L363280) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_ITEM_098="獎盃不足，無法購買物品。"<br>T_MSG_ITEM_020="等級未達標準，無法購買道具。"<br>T_MSG_ITEM_024="您的剩餘點數不足，無法購買該道具。" |  | 結構已抽出 |
| `6199` |  | UI:Room, Logic:Game_TCP<br>`0x00842490` (L517212)<br>`0x00A3DFC0` (L752491) | ≥0 | +0:memcpy[4]<br>+16:memcpy[15]*loop<br>+31:read_cast[1]*loop |  |  | 結構已抽出 |
| `6206` | `6205` | UI:Channel<br>`0x00621840` (L281719) | ≥2 | +0:read[2] |  |  | 結構已抽出 |
| `6212` | `6211` | UI:Channel<br>`0x006242B0` (L282911) | ≥4 | +0:read[4]<br>+4:strcpy[strz] | button_charlock<br>button_delete_character |  | 結構已抽出 |
| `6214` | `6213` | UI:MyItemShop<br>`0x00741F50` (L406316) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6220` |  | UI:ClubLobby, UI:CoachCardShop, UI:ItemShop 等8層<br>`0x0064E710` (L302027)<br>`0x008DD7A0` (L587784)<br>（共 8 綁定） | ≥4 | +0:expr_deref[4]<br>+0:read[4] |  |  | 結構已抽出 |
| `6222` | `6221` | Logic:Game_TCP<br>`0x005FBBC0` (L264880) | ≥0 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:read_cast[4]<br>…共13讀取 |  |  | 結構已抽出 |
| `6300` |  | UI:Global<br>`0x005FC870` (L265206) | ≥0 | +0:read[4]<br>+4:memcpy[15]*loop<br>+19:read_cast[1]*loop<br>+20:read_cast[1]*loop<br>+21:read_cast[1]*loop<br>+22:read_cast[1]*loop<br>+23:read_cast[1]*loop<br>+24:read_cast[4]*loop<br>…共9讀取 |  |  | 結構已抽出 |
| `6301` |  | UI:ClubLobby, UI:Lobby, Logic:VSLobby_TCP<br>`0x0064FDB0` (L302646)<br>`0x0071D350` (L390567)<br>（共 3 綁定） | ≥0 | +0:read[1]<br>+1:read_cast[1]*loop<br>+2:read_cast[1]*loop<br>+3:memcpy[15]*loop<br>+18:memcpy[21]*loop<br>+39:read_cast[4]*loop |  |  | 結構已抽出 |
| `6302` |  | UI:ClubLobby, UI:Lobby, Logic:VSLobby_TCP<br>`0x00650170` (L302754)<br>`0x0071E030` (L390915)<br>（共 3 綁定） | ≥0 | +0:read[4]<br>+4:memcpy[1]<br>+5:read_cast[1]*loop<br>+6:read_cast[1]*loop<br>+7:memcpy[15]*loop<br>+22:memcpy[21]*loop<br>+43:read_cast[4]*loop |  |  | 結構已抽出 |
| `6306` | `6305` | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等16層<br>`0x00639290` (L293008)<br>`0x00650360` (L302817)<br>（共 16 綁定） | 0 | 轉 UI vslot[40] |  | S->C 共用資料同步（轉交 UI window vslot[40] +160） | 部分 |
| `6308` | `6307` | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等17層<br>`0x0063CCB0` (L294463)<br>`0x00650D20` (L303070)<br>（共 17 綁定） | 0 | 轉 UI vslot[40] |  | S->C 共用資料同步（轉交 UI window vslot[40] +160） | 部分 |
| `6311` | `6310` | UI:ClubList, UI:ClubLobby, UI:ClubManage 等18層<br>`0x0063C7F0` (L294372)<br>`0x00650820` (L302977)<br>（共 18 綁定） | 0 | 轉 UI vslot[40] |  | S->C 共用資料同步（轉交 UI window vslot[40] +160） | 部分 |
| `6314` |  | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等17層<br>`0x0063C850` (L294383)<br>`0x00650880` (L302988)<br>（共 17 綁定） | ≥41 | +0:read[1]<br>+1:memcpy[15]<br>+16:memcpy[21]<br>+37:read_cast[4] |  |  | 結構已抽出 |
| `6315` |  | UI:Global, Logic:Game_TCP<br>`0x005EEA30` (L258226)<br>`0x00A3E790` (L752698) | ≥164 | +0:read_cast[1]<br>+4:memcpy[15]<br>+64:memcpy[21]<br>+37:read_cast[4] |  |  | 結構已抽出 |
| `6317` | `6316` | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等16層<br>`0x0063CD10` (L294474)<br>`0x00650D80` (L303081)<br>（共 16 綁定） | 0 | 轉 UI vslot[40] |  | S->C 共用資料同步（轉交 UI window vslot[40] +160） | 部分 |
| `6331` | `6330` | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等17層<br>`0x0063D120` (L294602)<br>`0x0064EDE0` (L302231)<br>（共 17 綁定） | ≥16 | +0:read[1]<br>+1:memcpy[15]<br>+16:read_cast[1]<br>+17:read_cast[1]<br>+18:read_cast[1]<br>+19:read_cast[4]<br>+23:read_cast[4] | T_MSG_FRIEND_004="玩家-%s邀請您登錄至好友名單中。"<br>T_MSG_FRIEND_002="因為玩家%s以及玩家 %s 的好友名單已經額滿，所以無法登…<br>T_MSG_FRIEND_024="無此使用者。請再確認" |  | 結構已抽出 |
| `6336` | `6335` | UI:ClubLobby, UI:Lobby, UI:MyClub 等5層<br>`0x0064FB80` (L302596)<br>`0x0071C020` (L390129)<br>（共 5 綁定） | ≥60 | +0:memcpy[15] | T_MSG_FRIEND_005="已從好友名單中刪除玩家-%s。" |  | 結構已抽出 |
| `6340` |  | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等18層<br>`0x0063D2C0` (L294646)<br>`0x0064F6C0` (L302461)<br>（共 18 綁定） | ≥0 | +0:memcpy[15]<br>+15:read_cast[1]<br>+16:read_cast[1]<br>+17:read_cast[1]<br>+18:read_cast[1]<br>+19:read_cast[1]<br>+20:read_cast[4]<br>+24:read_cast[4] | T_MSG_FRIEND_016="<通知> %s已上線" |  | 結構已抽出 |
| `6341` |  | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等17層<br>`0x0063D780` (L294771)<br>`0x00650DE0` (L303092)<br>（共 17 綁定） | 0 | 轉 UI vslot[40] |  | S->C 共用資料同步（轉交 UI window vslot[40] +160） | 部分 |
| `6344` | `6343` | UI:ClubLobby, UI:Lobby, UI:Room 等4層<br>`0x006559C0` (L305319)<br>`0x0071C480` (L390228)<br>（共 4 綁定） | ≥65 | +0:memcpy[15]<br>+15:read_cast[1]<br>+64:read_cast[1]<br>+65:read_cast[1] | T_MSG_FRIEND_028="已登錄在關心目錄裡了."<br>T_MSG_FRIEND_002="因為玩家%s以及玩家 %s 的好友名單已經額滿，所以無法登…<br>T_MSG_FRIEND_024="無此使用者。請再確認" |  | 結構已抽出 |
| `6346` | `6345` | UI:ClubLobby, UI:Lobby, UI:Room 等4層<br>`0x00656190` (L305488)<br>`0x0071CDC0` (L390437)<br>（共 4 綁定） | ≥65 | +0:memcpy[15]<br>+15:read_cast[1]<br>+64:read_cast[1] | T_MSG_FRIEND_030="已登錄在拒絕目錄裡了."<br>T_MSG_CHAR_034="CHAR_034"<br>T_MSG_CHAR_035="CHAR_035" |  | 結構已抽出 |
| `6348` | `6347` | UI:ClubLobby, UI:Lobby, UI:Room 等4層<br>`0x00655790` (L305270)<br>`0x0071C250` (L390179)<br>（共 4 綁定） | ≥60 | +0:memcpy[15] | T_MSG_FRIEND_032="已從關心目錄中刪除了." |  | 結構已抽出 |
| `6350` | `6349` | UI:ClubLobby, UI:Lobby, UI:Room 等4層<br>`0x00655F60` (L305439)<br>`0x0071CB90` (L390388)<br>（共 4 綁定） | ≥60 | +0:memcpy[15] | T_MSG_FRIEND_034="已從拒絕目錄中刪除了." |  | 結構已抽出 |
| `6352` | `6351` | UI:Global<br>`0x005E9320` (L255392) | ≥8 | +0:read[4]<br>+4:read_cast[4] |  |  | 結構已抽出 |
| `6354` | `6353` | UI:Lobby, UI:RandomCardShop<br>`0x006F5F90` (L373161)<br>`0x00452CE0` (L62829) | ≥20 | +0:expr_deref[1]<br>+0:read_cast[1]<br>+1:read_cast[4]<br>+20:expr_deref[4]*loop<br>+20:read_cast[4]*loop<br>+24:expr_deref[1]*loop<br>+24:read_cast[1]*loop<br>+25:memcpy[41]*loop<br>…共23讀取 |  |  | 結構已抽出 |
| `6358` | `6357` | UI:RandomCardShop<br>`0x00453810` (L63164) | ≥13 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[1]<br>+9:read_cast[4] | T_MSG_ITEM_039="禮物箱已滿。請先清空裡物箱後才可在接受禮物"<br>T_MSG_CHAR_031="發生不可知的錯誤."<br>T_MSG_ITEM_097="獎盃不足，無法購買物品。" |  | 結構已抽出 |
| `6360` | `6359` | UI:RandomCardShop<br>`0x00453190` (L62929) | 0 | 未直接解引用 |  | 未直接解引用 | 待追蹤 |
| `6362` | `6361` | UI:RandomCardShop<br>`0x00453320` (L62969) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_ITEM_039="禮物箱已滿。請先清空裡物箱後才可在接受禮物"<br>T_MSG_CHAR_031="發生不可知的錯誤."<br>T_MSG_ITEM_097="獎盃不足，無法購買物品。" |  | 結構已抽出 |
| `6381` |  | UI:Global, Logic:Game_TCP, Logic:VSLobby_TCP<br>`0x005F8090` (L262843)<br>`0x00A2F3D0` (L746454)<br>（共 3 綁定） | ≥0 | +0:read[4]<br>+2:memcpy[dyn(v29)] | T_MSG_HS_030="因外掛程序,結束遊戲.請與紅心辣椒客服中心聯繫." |  | 結構已抽出 |
| `6383` | `6382` | UI:Global, Logic:Game_TCP, Logic:VSLobby_TCP<br>`0x005F8190` (L262873)<br>`0x00A2F4D0` (L746484)<br>（共 3 綁定） | ≥4 | +0:read[4] | T_MSG_HS_036="FreeStyle.exe 檔案已被更動，遊戲連線失敗。\n目前可…<br>T_MSG_HS_025="主程式的執行檔被破解."<br>T_MSG_HS_023="在主程式中, HackShield無法正常運作." |  | 結構已抽出 |
| `6390` |  | Logic:Game_TCP, Logic:VSLobby_TCP<br>`0x00A2F650` (L746534)<br>`0x00A68380` (L771734) | ≥76 | +0:memcpy[15]<br>+15:read_cast[4] | T_MSG_HS_023="在主程式中, HackShield無法正常運作."<br>T_MSG_HS_024="主程式所傳送的封包為不正常."<br>T_MSG_HS_026="無法分析主程式的回應訊息." | S->C T_MSG_HS_026（HackShield/安全提示） | 部分 |
| `6392` |  | Logic:Game_TCP, Logic:VSLobby_TCP<br>`0x00A2F910` (L746633)<br>`0x00A685E0` (L771828) | ≥60 | +0:memcpy[15] | T_MSG_HS_013="偵測到疑似為Speed Hack的動作." |  | 結構已抽出 |
| `6412` | `6411` | UI:ClubLobby, UI:CoachCardShop, UI:ItemShop 等11層<br>`0x0064B710` (L300649)<br>`0x008DD120` (L587578)<br>（共 11 綁定） | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6414` | `6413` | UI:ClubList, UI:ClubManage, UI:IDCheck 等4層<br>`0x00638E70` (L292872)<br>`0x0065B330` (L307883)<br>（共 4 綁定） | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6420` |  | UI:ClubLobby, UI:Lobby, UI:MyClub 等4層<br>`0x00644610` (L297773)<br>`0x00720D80` (L391783)<br>（共 4 綁定） | ≥0 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:read_cast[4]<br>+12:read_cast[1]<br>+13:memcpy[15]*loop<br>+28:read_cast[1]*loop<br>+29:read_cast[1]*loop<br>…共11讀取 |  |  | 結構已抽出 |
| `6421` |  | UI:ClubLobby, UI:Lobby<br>`0x006510C0` (L303161)<br>`0x00720DE0` (L391795) | ≥92 | +0:memcpy[15]<br>+15:read_cast[1]<br>+16:read_cast[1]<br>+17:read_cast[1]<br>+18:expr_deref[4]<br>+18:read_cast[4]<br>+22:read_cast[1] |  |  | 結構已抽出 |
| `6427` | `6426` | UI:ClubManage, UI:MyClub<br>`0x0065C090` (L308321)<br>`0x00732D60` (L399904) | ≥0 | +0:read[1]<br>+1:memcpy[15]*loop<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>+24:read_cast[4]*loop<br>+28:read_cast[4]*loop<br>+32:expr_deref[2]*loop<br>+32:read_cast[2]*loop |  |  | 結構已抽出 |
| `6429` | `6428` | UI:ClubManage, UI:MyClub<br>`0x0065C2F0` (L308384)<br>`0x00732EC0` (L399938) | ≥17 | +0:read[1]<br>+1:memcpy[15]<br>+16:read_idx[1] | T_MSG_CLUB_024="加入確認失敗"<br>T_MSG_CLUB_011="若刪除球隊，剩餘的球隊物品會隨球隊一起消滅。您仍要刪除球隊嗎?"<br>T_INFO_DATA_133="公告" |  | 結構已抽出 |
| `6441` | `6440` | UI:ClubList<br>`0x00637510` (L292171) | ≥0 | +0:read[1]<br>+1:read_cast[4]*loop<br>+5:memcpy[17]*loop<br>+22:read_cast[4]*loop<br>+26:read_cast[1]*loop<br>+27:memcpy[15]*loop<br>+42:read_cast[1]*loop<br>+43:read_cast[1]*loop<br>…共12讀取 |  |  | 結構已抽出 |
| `6443` |  | UI:ClubList<br>`0x006377A0` (L292228) | ≥1 | +0:read[1]<br>+1:read_cast[4]*loop<br>+5:memcpy[17]*loop<br>+22:read_cast[4]*loop<br>+26:read_cast[1]*loop<br>+27:memcpy[dyn(v11)]*loop<br>+27+v11*1:read_cast[1]<br>+27+v11*1+1:memcpy[dyn(v11)] |  |  | 結構已抽出 |
| `6446` | `6445` | UI:ClubList, UI:ClubManage, UI:MyClub<br>`0x00637AC0` (L292289)<br>`0x0065B650` (L307966)<br>（共 3 綁定） | ≥51 | +0:read[1]<br>+1:expr_deref[4]<br>+1:read_cast[4]<br>+5:memcpy[17]<br>+22:expr_deref[4]<br>+22:read_cast[4]<br>+26:memcpy[15]<br>+41:read_cast[1]<br>…共28讀取 | T_INFO_CLUB_001="隊長 : %s"<br>T_INFO_CLUB_002="創團日期 : %d.%d.%d"<br>T_INFO_CLUB_003="勝分 : %d分" |  | 結構已抽出 |
| `6448` |  | UI:MyClub<br>`0x00732BC0` (L399856) | ≥3 | +0:read[1]<br>+1:read_idx[1]<br>+2:expr_deref[1]<br>+2:read_cast[1]<br>+2:read_cast[1]<br>+3:memcpy[dyn(v8)]<br>+2:read_cast[1]<br>+3:memcpy[dyn(v6)] |  |  | 結構已抽出 |
| `6451` | `6450` | UI:ClubList<br>`0x00635C10` (L291536) | ≥72 | +0:memcpy[17]<br>+17:read_cast[1] | T_MSG_CLUB_001="恭喜您，%s球隊創立完成"<br>button_myclub<br>T_MSG_CLUB_002="已有相同名稱的球隊存在" |  | 結構已抽出 |
| `6453` | `6452` | UI:ClubList, UI:MyClub<br>`0x00638D30` (L292834)<br>`0x00732440` (L399659) | 0 | 未直接解引用 | T_MSG_CLUB_043="%s 球團已經解散。"<br>button_myclub | 未直接解引用 | 待追蹤 |
| `6457` | `6456` | UI:ClubList, UI:MyClub<br>`0x006386E0` (L292684)<br>`0x00731EA0` (L399509) | ≥1 | +0:read[1] | T_MSG_CLUB_075="退出%s球團."<br>button_myclub<br>T_MSG_CLUB_010="隊長不可退出，無球隊會員時可刪除" |  | 結構已抽出 |
| `6461` | `6460` | UI:MyClub<br>`0x007312C0` (L399143) | ≥1 | +0:read[1]<br>+1:memcpy[dyn(v15)] |  |  | 結構已抽出 |
| `6471` |  | UI:MyClub<br>`0x007313F0` (L399187) | ≥1 | +0:read[1]<br>+1:read_cast[2]*loop<br>+3:memcpy[15]*loop<br>+18:read_cast[1]*loop<br>+19:memcpy[dyn(v10)]*loop |  |  | 結構已抽出 |
| `6488` | `6487` | UI:ClubList<br>`0x006383C0` (L292588) | ≥18 | +0:read[1]<br>+1:memcpy[17] | T_MSG_CLUB_006="已成功加入%s球隊"<br>button_myclub<br>T_MSG_CLUB_007="已向%s球隊提出加入申請了" |  | 結構已抽出 |
| `6491` |  | UI:MyClub<br>`0x00732570` (L399695) | ≥5 | +0:read[1]<br>+1:expr_deref[4]<br>+1:read_cast[4] | T_URL_EMBLEM_T="EMBLEM_T"<br>T_URL_EMBLEM_01="EMBLEM_01"<br>T_URL_LOGO_T="LOGO_T" |  | 結構已抽出 |
| `6493` | `6492` | UI:MyClub<br>`0x007329C0` (L399821) | ≥5 | +0:read[1]<br>+1:read_cast[4] |  |  | 結構已抽出 |
| `6496` | `6495` | UI:ClubLobby, UI:MyClub<br>`0x006445B0` (L297762)<br>`0x00730AC0` (L398992) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6502` | `6501` | UI:ClubManage<br>`0x0065B5B0` (L307948) | ≥8 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4] | button_modified |  | 結構已抽出 |
| `6504` | `6503` | UI:MyClub<br>`0x0072FB50` (L398575) | ≥13 | +0:read[2]<br>+2:read_idx[2]<br>+4:read_idx[2]<br>+12:read[1] | Process_ClubJoinList::btCount = %d\n<br>ClubMemberList.log<br>T_MSG_CLUB_077="目前並無等待加入俱樂部的玩家" |  | 結構已抽出 |
| `6506` | `6505` | UI:MyClub<br>`0x0072FA70` (L398532) | ≥4 | +0:read[4] | T_MSG_CLUB_077="目前並無等待加入俱樂部的玩家" |  | 結構已抽出 |
| `6508` | `6507` | UI:ClubList<br>`0x0063DBE0` (L294897) | ≥0 | +0:read_cast[4]<br>+4:read_cast[4]<br>+8:memcpy[21]<br>+29:read_cast[4]<br>+33:read_cast[4]*loop<br>+37:memcpy[21]*loop | T_INFO_DATA_425="DATA_425"<br>T_INFO_DATA_426="DATA_426" |  | 結構已抽出 |
| `6511` | `6510` | UI:ClubList<br>`0x006361B0` (L291704) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6513` | `6512` | UI:ClubList<br>`0x00635F70` (L291631) | ≥4 | +0:read[4] | T_MSG_CLUB_056="因其他原因, 沒有加入到球團."<br>T_MSG_CHAR_031="發生不可知的錯誤."<br>T_MSG_CLUB_084="CLUB_084" |  | 結構已抽出 |
| `6515` | `6514` | UI:ClubManage<br>`0x0065AF50` (L307758) | ≥4 | +0:read[4] | T_MSG_CHAR_031="發生不可知的錯誤." |  | 結構已抽出 |
| `6702` | `6701` | UI:SpecialTeamList<br>`0x00866370` (L533022) | ≥0 | +0:read[1]<br>+1:read_cast[4]*loop<br>+5:memcpy[20]*loop<br>+25:memcpy[15]*loop<br>+40:read_cast[4]*loop<br>+44:memcpy[17]*loop<br>+61:read_cast[1]*loop<br>+62:read_cast[1]*loop<br>…共11讀取 |  |  | 結構已抽出 |
| `6704` | `6703` | UI:SpecialTeamList<br>`0x00865BA0` (L532776) | ≥44 | +0:expr_deref[4]<br>+0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:read_idx[4]<br>+24:read_idx[4]<br>…共12讀取 | T_INFO_DATA_429="DATA_429"<br>T_INFO_DATA_430="DATA_430"<br>T_INFO_DATA_431="DATA_431" |  | 結構已抽出 |
| `6706` | `6705` | UI:SpecialTeamList<br>`0x008681A0` (L533942) | ≥43 | +0:read[2]<br>+2:expr_deref[4]<br>+2:read_cast[4]<br>+6:memcpy[20]<br>+26:memcpy[15]<br>+41:expr_deref[1]<br>+41:read_cast[1]<br>+42:expr_deref[1]<br>…共9讀取 | T_MSG_SPECIALTEAM_038="SPECIALTEAM_038"<br>T_MSG_GACHA_003="因為SP不足"<br>T_MSG_SPECIALTEAM_004="SPECIALTEAM_004" |  | 結構已抽出 |
| `6708` | `6707` | UI:MySpecialTeam<br>`0x0076E490` (L425574) | ≥2 | +0:read[2] | T_MSG_SPECIALTEAM_034="SPECIALTEAM_034"<br>T_MSG_SPECIALTEAM_035="SPECIALTEAM_035"<br>T_MSG_SPECIALTEAM_018="SPECIALTEAM_018" |  | 結構已抽出 |
| `6710` | `6709` | UI:MySpecialTeam<br>`0x0076E780` (L425672) | ≥17 | +0:read[2]<br>+2:memcpy[15] | T_MSG_SPECIALTEAM_034="SPECIALTEAM_034"<br>T_MSG_CHAR_003="尚未創造角色！"<br>T_MSG_SPECIALTEAM_035="SPECIALTEAM_035" |  | 結構已抽出 |
| `6712` |  | UI:ClubList, UI:ClubLobby, UI:ItemShop 等12層<br>`0x0063CA90` (L294423)<br>`0x00650B00` (L303030)<br>（共 12 綁定） | ≥164 | +0:read_cast[1]<br>+4:memcpy[15]<br>+64:memcpy[21]<br>+37:read_cast[4] |  |  | 結構已抽出 |
| `6714` | `6713` | UI:MySpecialTeam<br>`0x0076E1C0` (L425439) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6716` | `6715` | UI:MySpecialTeam<br>`0x0076E220` (L425450) | ≥6 | +0:read[2]<br>+2:read_cast[4] | T_MSG_SPECIALTEAM_034="SPECIALTEAM_034"<br>T_MSG_CHAR_003="尚未創造角色！" |  | 結構已抽出 |
| `6718` | `6717` | UI:MySpecialTeam<br>`0x0076E340` (L425511) | ≥10 | +0:read[2]<br>+4:read[1]<br>+6:read[4] | T_MSG_SPECIALTEAM_022="SPECIALTEAM_022"<br>T_MSG_SPECIALTEAM_033="SPECIALTEAM_033" |  | 結構已抽出 |
| `6720` | `6719` | UI:MySpecialTeam<br>`0x0076F220` (L425982) | ≥0 | +0:expr_deref[4]<br>+0:read[4]<br>+16:read[1]<br>+5:expr_deref[4]*loop<br>+5:read_cast[4]*loop<br>+9:memcpy[15]*loop<br>+24:read_cast[1]*loop<br>+25:read_cast[1]*loop<br>…共10讀取 |  |  | 結構已抽出 |
| `6722` | `6721` | UI:MySpecialTeam<br>`0x0076ECE0` (L425857) | ≥0 | +0:read[4]<br>+4:expr_deref[1]*loop<br>+4:read_cast[1]*loop<br>+5:expr_deref[1]*loop<br>+5:read_cast[1]*loop<br>+6:read_cast[4]*loop<br>+10:memcpy[17]*loop<br>+10:memcpy[20]*loop<br>…共15讀取 |  |  | 結構已抽出 |
| `6724` | `6723` | UI:MySpecialTeam<br>`0x0076EFE0` (L425935) | ≥0 | +0:expr_deref[4]*loop<br>+0:expr_deref[4]*loop |  |  | 結構已抽出 |
| `6726` |  | UI:ClubLobby, UI:Lobby<br>`0x0064FFB0` (L302704)<br>`0x0071D510` (L390617) | ≥0 | +0:read[1]<br>+1:read_cast[1]*loop<br>+2:read_cast[1]*loop<br>+3:memcpy[15]*loop<br>+18:memcpy[21]*loop<br>+39:read_cast[4]*loop |  |  | 結構已抽出 |
| `6728` | `6727` | UI:ClubList, UI:ClubLobby, UI:ItemShop 等12層<br>`0x006392F0` (L293019)<br>`0x006503C0` (L302828)<br>（共 12 綁定） | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `6730` | `6729` | UI:ClubList, UI:ClubLobby, UI:ItemShop 等12層<br>`0x00639350` (L293030)<br>`0x00650420` (L302839)<br>（共 12 綁定） | ≥43 | +0:read[2]<br>+4:read[1]<br>+3:expr_deref[4]<br>+3:read_cast[4]<br>+7:memcpy[20]<br>+27:memcpy[15]<br>+42:expr_deref[1]<br>+42:read_cast[1]<br>…共10讀取 | T_MSG_SPECIALTEAM_034="SPECIALTEAM_034"<br>T_MSG_SPECIALTEAM_036="SPECIALTEAM_036"<br>T_MSG_SPECIALTEAM_013="SPECIALTEAM_013" |  | 結構已抽出 |
| `6732` | `6731` | UI:Rank<br>`0x007D9C00` (L472146) | ≥44 | +4:read_idx[4]<br>+8:read[4]<br>+12:read[4]<br>+16:read[4]*loop<br>+20:memcpy[20]*loop<br>+40:read_cast[4]*loop<br>+16:read[4]<br>+20:memcpy[20]<br>…共9讀取 | button_rankerselect<br>T_INFO_DATA_018="第%d名"<br>T_INFO_DATA_098="榜上無名" |  | 結構已抽出 |
| `6734` | `6733` | UI:Rank<br>`0x007DA260` (L472312) | ≥0 | +0:read_cast[4]<br>+4:memcpy[15]<br>+19:read_cast[4]<br>+23:read_cast[4]<br>+27:read_cast[4]<br>+31:read_cast[4]*loop<br>+31+v17*4:expr_deref[4]*loop<br>+31+v17*4:read_cast[4]*loop<br>…共10讀取 |  |  | 結構已抽出 |
| `6736` | `6735` | UI:ItemShop, UI:Lobby, UI:MyItemShop 等5層<br>`0x006D3D00` (L358482)<br>`0x0070C1D0` (L383645)<br>（共 5 綁定） | ≥1 | +0:read[1] |  |  | 結構已抽出 |
| `6738` | `6737` | UI:MySpecialTeam<br>`0x0076F0A0` (L425957) | ≥54 | +0:memcpy[20]<br>+20:memcpy[15]<br>+35:memcpy[17]<br>+52:expr_idx[1]<br>+52:read_idx[1]<br>+53:expr_idx[1]<br>+53:read_idx[1] |  |  | 結構已抽出 |
| `6740` | `6739` | UI:ClubLobby, UI:Lobby<br>`0x00644390` (L297704)<br>`0x00720C40` (L391760) | ≥40 | +0:expr_deref[4]<br>+0:read[4]<br>+4:memcpy[36] |  |  | 結構已抽出 |
| `6742` | `6741` | UI:MySpecialTeam, UI:SpecialTeamList<br>`0x0076F620` (L426082)<br>`0x00868600` (L534085) | ≥4 | +0:read[4] | T_MSG_SPECIALTEAM_020="SPECIALTEAM_020" |  | 結構已抽出 |
| `6751` | `6750` | UI:Global<br>`0x005FD5A0` (L265614) | ≥0 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop |  |  | 結構已抽出 |
| `6753` | `6752` | UI:Global<br>`0x005FD970` (L265689) | ≥0 | +0:memcpy[dyn(a3)] |  |  | 結構已抽出 |
| `6757` | `6756` | UI:Global<br>`0x005FDB60` (L265726) | ≥48 | +8:read_cast[4] |  |  | 結構已抽出 |
| `6758` |  | UI:Global<br>`0x005EDC50` (L257817) | ≥0 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:expr_deref[2]*loop<br>+12:read_cast[2]*loop<br>+14:expr_deref[2]*loop<br>+14:read_cast[2]*loop<br>+16:expr_deref[2]*loop<br>…共13讀取 |  |  | 結構已抽出 |
| `6760` |  | UI:Global<br>`0x005EDFA0` (L257938) | ≥0 | +0:memcpy[15]<br>+15:read_cast[4]<br>+76:read_cast[4]*loop |  |  | 結構已抽出 |
| `6762` | `6761` | UI:Global<br>`0x005EE1E0` (L258001) | ≥0 | +0:memcpy[dyn(a3)] |  |  | 結構已抽出 |
| `6763` |  | UI:Room, UI:VSLobby<br>`0x0080E780` (L494743)<br>`0x00A88C70` (L786927) | ≥76 | +0:memcpy[15]<br>+15:read[4] |  |  | 結構已抽出 |
| `6765` | `6764` | UI:ItemShop<br>`0x006E1540` (L364383) | ≥0 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop |  |  | 結構已抽出 |
| `6767` | `6766` | UI:CoachCardShop, UI:ItemShop, UI:Lobby 等8層<br>`0x008DFB60` (L588716)<br>`0x006E20B0` (L364730)<br>（共 8 綁定） | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6769` | `6768` | UI:SpecialClothesShop<br>`0x00462470` (L69905) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6771` |  | UI:SpecialClothesShop<br>`0x00462440` (L69899) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `6773` |  | UI:Lobby, UI:SpecialClothesShop<br>`0x00725140` (L393744)<br>`0x004627E0` (L69996) | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>+24:read_cast[4]*loop<br>+28:read_cast[4]*loop<br>…共19讀取 |  |  | 結構已抽出 |
| `6775` | `6774` | UI:SpecialClothesShop<br>`0x00469570` (L72831) | ≥16 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:read[4]<br>+12:read[4]<br>+12:read[4] | T_MSG_ITEM_039="禮物箱已滿。請先清空裡物箱後才可在接受禮物" |  | 結構已抽出 |
| `6779` | `6778` | UI:SpecialClothesShop<br>`0x00469170` (L72737) | ≥16 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>+24:read_cast[4]*loop<br>…共23讀取 |  |  | 結構已抽出 |
| `6781` | `6780` | UI:SpecialClothesShop<br>`0x0046ADF0` (L73496) | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop<br>+16:read_cast[4]*loop |  |  | 結構已抽出 |
| `6801` | `6800` | UI:CoachCardShop<br>`0x008D8B90` (L585983) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_ITEM_013="購買%s成功。 "<br>T_MSG_CHAR_031="發生不可知的錯誤."<br>T_MSG_COACHCARD_004="無提出邀請的道具." |  | 結構已抽出 |
| `6803` | `6802` | UI:MyCoachCard, UI:Room, UI:VSLobby<br>`0x008E9410` (L592835)<br>`0x00840E80` (L516594)<br>（共 3 綁定） | ≥0 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:read_cast[1]<br>+9:expr_deref[4]<br>+9:read_cast[4]<br>+13:read_cast[4]<br>+17:read_cast[4]*loop<br>…共13讀取 |  |  | 結構已抽出 |
| `6805` | `6804` | UI:CoachCardShop<br>`0x008D8FA0` (L586126) | ≥0 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[1]*loop<br>+9:read_cast[4]*loop<br>+13:read_cast[1]*loop<br>+14:read_cast[4]*loop<br>+18:read_cast[4]*loop<br>+22:read_cast[1]*loop<br>…共11讀取 |  |  | 結構已抽出 |
| `6807` | `6806` | UI:CoachCardShop, UI:MyCoachCard, UI:Room 等4層<br>`0x008D9320` (L586205)<br>`0x008E9B80` (L592988)<br>（共 4 綁定） | ≥0 | +0:read[4]<br>+4:read[4]*loop<br>+8:read[4]*loop<br>+12:read[4]*loop<br>+16:read[4]*loop<br>+20:read[4]*loop |  |  | 結構已抽出 |
| `6809` | `6808` | UI:MyCoachCard<br>`0x008EADE0` (L593602) | ≥16 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:expr_idx[4]<br>+12:read_idx[4] | button_itemkind_radio<br>T_MSG_COACHCARD_005="BP不足,無法進行合成." |  | 結構已抽出 |
| `6811` | `6810` | UI:MyCoachCard<br>`0x008E9E90` (L593061) | ≥8 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6813` | `6812` | UI:ClubLobby, UI:ItemShop, UI:Lobby 等8層<br>`0x006438C0` (L297453)<br>`0x006CDA20` (L355816)<br>（共 8 綁定） | ≥8 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `6815` | `6814` | UI:MyCoachCard<br>`0x008E9F00` (L593076) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_COACHCARD_003="非教練卡."<br>T_MSG_COACHCARD_004="無提出邀請的道具."<br>T_MSG_COACHCARD_001="無法再多裝備教練卡. 請解除後再行裝備." |  | 結構已抽出 |
| `6817` | `6816` | UI:MyCoachCard<br>`0x008EAB80` (L593528) | ≥8 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4] | T_MSG_COACHCARD_010="教練卡合成需要消耗 %d BP. 要進行合成嗎?" |  | 結構已抽出 |
| `6819` | `6818` | UI:MyCoachCard<br>`0x008EA390` (L593229) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_COACHCARD_002="無法裝備其他 Lv的合成道具."<br>T_MSG_COACHCARD_003="非教練卡."<br>T_MSG_COACHCARD_004="無提出邀請的道具." |  | 結構已抽出 |
| `6821` | `6820` | UI:MyCoachCard<br>`0x008E9100` (L592739) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_ITEM_014="丟棄%s。"<br>T_MSG_COACHCARD_003="非教練卡." |  | 結構已抽出 |
| `6823` | `6822` | UI:MyCoachCard<br>`0x008EA770` (L593363) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_COACHCARD_004="無提出邀請的道具." |  | 結構已抽出 |
| `6825` | `6824` | UI:MyCoachCard<br>`0x008EA9A0` (L593455) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_COACHCARD_004="無提出邀請的道具." |  | 結構已抽出 |
| `6827` | `6826` | UI:MyCoachCard<br>`0x008E8F60` (L592701) | ≥48 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] |  |  | 結構已抽出 |
| `6831` | `6830` | UI:CoachCardShop, UI:MyCoachCard<br>`0x008DD800` (L587791)<br>`0x008EB180` (L593704) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_CHAR_031="發生不可知的錯誤." |  | 結構已抽出 |
| `6835` |  | UI:Lobby, UI:Room, UI:TOTournamentWholeList 等5層<br>`0x00B0D500` (L848485)<br>`0x0070FA50` (L385292)<br>（共 4 綁定） | ≥0 | +0:read[4]<br>+4:memcpy[15]*loop<br>+19:read_cast[4]*loop<br>+23:read_cast[4]*loop<br>+27:read_cast[4]*loop<br>+31:read_cast[4]*loop<br>+35:read_cast[4]*loop<br>+4+7 * LODWORD(v9) + 27 + LODWORD(v10)*4:expr_idx[4]*loop |  |  | 結構已抽出 |
| `6877` | `6876` | UI:SpecialClothesShop, UI:Global<br>`0x00469EE0` (L73060)<br>`0x005EDC30` (L257811) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `6881` | `6880` | UI:SkillShop<br>`0x008611F0` (L530569) | ≥0 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:expr_deref[1]*loop<br>+8:read_cast[1]*loop<br>+9:expr_deref[1]*loop<br>+9:read_cast[1]*loop<br>+10:expr_deref[1]*loop<br>+10:read_cast[1]*loop<br>…共21讀取 |  |  | 結構已抽出 |
| `6883` | `6882` | UI:SkillShop<br>`0x00862A00` (L531254) | ≥0 | +0:read[4]<br>+16:read[1]<br>+5:expr_deref[2]*loop<br>+5:read_cast[2]*loop<br>+7:read_cast[4]*loop |  |  | 結構已抽出 |
| `6885` | `6884` | UI:SkillShop<br>`0x008630B0` (L531413) | ≥15 | +0:read[2]<br>+2:read_cast[4]<br>+12:read[1]<br>+14:read[1]<br>+8:read_idx[2] | T_INFO_DATA_630="點數不足，無法購買動作。"<br>T_INFO_DATA_631="BP不足，無法購買動作。"<br>T_INFO_DATA_632="獎盃不足，無法購買動作。" |  | 結構已抽出 |
| `6887` | `6886` | UI:MySkillShop<br>`0x00767910` (L422367) | ≥0 | +0:read[2]<br>+2:read_cast[4]*loop<br>+6:expr_deref[1]*loop<br>+6:read_cast[1]*loop<br>+7:read_cast[4]*loop |  |  | 結構已抽出 |
| `6889` | `6888` | UI:MySkillShop<br>`0x00767B50` (L422423) | ≥0 | +0:read[2]<br>+2:read_cast[4]*loop<br>+6:read_cast[4]*loop |  |  | 結構已抽出 |
| `6891` | `6890` | UI:MySkillShop<br>`0x00767E10` (L422501) | ≥0 | +0:read[2]<br>+2:read_cast[4]*loop<br>+6:read_cast[4]*loop |  |  | 結構已抽出 |
| `6893` | `6892` | UI:MySkillShop<br>`0x00769E20` (L423411) | ≥17 | +0:read[2]<br>+4:read[1]<br>+6:read[1]<br>+2:read[4]<br>+16:read[1] | T_INFO_DATA_628="動作欄位不足，無法繼續裝備動作。"<br>T_INFO_DATA_629="示威動作必須要裝備上取消中的一個。" |  | 結構已抽出 |
| `6896` | `6895` | UI:Lobby, UI:Room, UI:VSLobby<br>`0x00B0E380` (L848868)<br>`0x00843240` (L517623)<br>（共 4 綁定） | ≥0 | +0:read[4]*loop<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+36:read_cast[2]*loop<br>+38:read_cast[1]*loop<br>+39:read[4]*loop<br>+43:read[4]*loop<br>+47:read_cast[4]*loop | T_MSG_MATCH_073="MATCH_073"<br>T_MSG_MATCH_074="MATCH_074"<br>T_MSG_MATCH_075="報隊失敗。" |  | 結構已抽出 |
| `6898` | `6897` | UI:MySkillShop<br>`0x0076A350` (L423600) | ≥2 | +0:read[2]<br>+0:expr_deref[2] |  |  | 結構已抽出 |
| `6901` |  | UI:Global<br>`0x005FE6A0` (L266087) | ≥32 | +0:read[4]<br>+4:read_cast[4]<br>+8:expr_deref[4]<br>+8:read_cast[4]<br>+12:expr_deref[4]<br>+12:read_cast[4]<br>+16:read_cast[4]<br>+20:expr_deref[4]<br>…共24讀取 | T_EVENT_REWARD_SEASON="< FS 勢力大戰季賽N %d 回數活動>"<br>T_EVENT_REWARD_STEP="- %d 階段禮物 -"<br>T_INFO_DATA_010="%d 點數" |  | 結構已抽出 |
| `7013` | `7012` | Logic:Game_TCP<br>`0x00A2C910` (L745282) | 0 | GameEND（不讀取） | T_MSG_NET_045="NET_045" | S->C GameENDPacket 之一（A2C910，不讀 payload） | 已驗證 |
| `7018` |  | UI:Room, UI:VSLobby<br>`0x00817470` (L498364)<br>`0x00AB2AC0` (L805631) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `7019` |  | Logic:Game_TCP<br>`0x00A2DBC0` (L745782) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `7025` |  | UI:Room, UI:VSLobby<br>`0x00817990` (L498478)<br>`0x00AA7260` (L800435) | ≥8 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4] | button_icon_swear<br>button_mailbox<br>button_quickinventory |  | 結構已抽出 |
| `7043` |  | Logic:Game_TCP<br>`0x00A2E5E0` (L746051) | ≥156 | +0:memcpy[15]<br>+15:read_cast[4]<br>+19:read_cast[4]<br>+23:read_cast[4]<br>+27:read_cast[4]<br>+31:read_cast[4]<br>+35:read_cast[4] |  |  | 結構已抽出 |
| `7052` | `7051` | Logic:Game_TCP<br>`0x00A2E090` (L745896) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `7063` |  | Logic:Game_TCP<br>`0x00A2D2A0` (L745485) | ≥19 | +0:read[4]<br>+4:memcpy[15] | T_MSG_HACK_001="?%s 試圖使用外掛軟體，遊戲將結束。%s的經驗值和遊戲貨幣已…<br>T_MSG_MATCH_002="%s退出遊戲，%s被扣經驗值和遊戲貨幣" | S->C 比賽/反外掛警告（T_MSG_MATCH_002 / T_MSG_HACK_001） | 已驗證 |
| `7071` | `7070` | Logic:Game_TCP<br>`0x00A2A940` (L744518) | 0 | 未直接解引用 |  | 未直接解引用 | 待追蹤 |
| `7073` | `7072` | Logic:Game_TCP<br>`0x00A29DC0` (L744199) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `7075` | `7074` | Logic:Game_TCP<br>`0x00A29FD0` (L744264) | ≥2 | +0:expr_deref[2] |  |  | 結構已抽出 |
| `7077` | `7076` | UI:Lobby<br>`0x006F7270` (L373669) | ≥8 | +0:read[2]<br>+2:read_idx[2]<br>+2:read[4] | button_Filter_new<br>T_MSG_FRIENDUP_02="該玩家目前正在比賽中。"<br>T_MSG_FRIENDUP_04="該玩家正在相同的頻道大廳上等待中。" |  | 結構已抽出 |
| `7084` | `7083` | UI:MyItemShop<br>`0x00753A90` (L414284) | ≥12 | +0:read[4]<br>+4:read_cast[4]<br>+8:expr_deref[4]<br>+8:read_cast[4] | T_MSG_TREASURE_004="TREASURE_004"<br>T_MSG_TREASURE_001="可獲得%d遊戲幣。"<br>T_MSG_TREASURE_002="從紅色袋子收到 %d點數." |  | 結構已抽出 |
| `7086` | `7085` | UI:MyItemShop<br>`0x00749150` (L410067) | ≥0 | +0:memcpy[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop |  |  | 結構已抽出 |
| `7088` | `7087` | UI:MyItemShop<br>`0x00748FB0` (L410010) | ≥4 | +0:read[4] | T_MSG_TREASURE_005="TREASURE_005" |  | 結構已抽出 |
| `7090` |  | UI:MyItemShop<br>`0x00749130` (L410061) | ≥12 | +0:read[4]<br>+4:read_cast[4]<br>+8:expr_deref[4]<br>+8:read_cast[4] |  |  | 結構已抽出 |
| `7092` | `7091` | UI:Room, UI:VSLobby<br>`0x0081EAC0` (L501506)<br>`0x00A8ACE0` (L787952) | ≥1435 | +0:expr_deref[2]<br>+0:read[4]<br>+2:expr_idx[2]<br>+1194:expr_idx[4]<br>+1431:expr_idx[4]<br>+4:expr_deref[4]<br>+4:expr_deref[4] |  |  | 結構已抽出 |
| `7094` | `7093` | UI:Room, UI:VSLobby<br>`0x0081E9D0` (L501473)<br>`0x00A8AB90` (L787914) | ≥4 | +2:read_idx[2]<br>+0:expr_deref[2] |  |  | 結構已抽出 |
| `7097` | `7096` | UI:Room, UI:VSLobby<br>`0x0083F3A0` (L515771)<br>`0x00A8AB50` (L787907) | ≥4 | +0:expr_deref[4]<br>+0:read[4] |  |  | 結構已抽出 |
| `7100` | `7099` | UI:Lobby, UI:Room, UI:VSLobby<br>`0x00725AF0` (L394044)<br>`0x00843AA0` (L517922)<br>（共 3 綁定） | ≥4 | +0:read[2]<br>+2:memcpy[2] | T_MSG_MATCH_073="MATCH_073"<br>T_MSG_MATCH_074="MATCH_074"<br>T_MSG_MATCH_075="報隊失敗。" |  | 結構已抽出 |
| `7101` |  | UI:Lobby, UI:Room<br>`0x00725D10` (L394126)<br>`0x00843900` (L517861) | 0 | 未直接解引用、空通知/no-op | T_MSG_MATCH_080="組隊成功。" | 未直接解引用、空通知/no-op | 已驗證(無讀取) |
| `7102` | `7101` | Logic:Game_TCP<br>`0x00A2BBA0` (L744950) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `7108` | `7107` | UI:ClubLobby, UI:Lobby, UI:VSLobby<br>`0x0064E770` (L302034)<br>`0x0071A320` (L389285)<br>（共 3 綁定） | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:expr_deref[4]<br>+8:read_cast[4]<br>+12:memcpy[33]<br>+45:memcpy[17]<br>+62:read_cast[4]<br>+66:read_cast[4]<br>…共40讀取 | T_MSG_MATCH_045="沒有這個隊伍球局。"<br>T_MSG_CLUB_023="非所屬球隊的球局不可進入"<br>T_MSG_MATCH_042="您所邀請的玩家目前正在進行遊戲，所以無法進入您的球局。" |  | 結構已抽出 |
| `7110` |  | UI:Channel<br>`0x006228E0` (L282205) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `7112` | `7111` | UI:Channel, UI:ClubList, UI:ClubLobby 等27層<br>`0x00618140` (L277973)<br>`0x00779C80` (L430947)<br>（共 6 綁定） | ≥0 | +0:memcpy[4] |  |  | 結構已抽出 |
| `7114` |  | UI:Channel, UI:Login<br>`0x00624420` (L282948)<br>`0x0072C5F0` (L397019) | ≥172 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:read_idx[4]<br>+24:read_idx[4]<br>+28:read_idx[4]<br>…共13讀取 |  |  | 結構已抽出 |
| `7201` |  | UI:ClubLobby, UI:Lobby, UI:VSLobby<br>`0x0064E200` (L301900)<br>`0x007112E0` (L385968)<br>（共 3 綁定） | ≥12 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:expr_deref[4]<br>+12:read_cast[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+4:read_cast[4]<br>…共9讀取 | T_MSG_MATCH_007="位置變更為%s " |  | 結構已抽出 |
| `7301` |  | UI:Lobby, UI:Room, UI:TOTournamentWholeList 等5層<br>`0x00B0D220` (L848418)<br>`0x00835420` (L511249)<br>（共 3 綁定） | ≥368 | +0:memcpy[33]<br>+33:expr_deref[4]<br>+33:read_cast[4]<br>+37:expr_deref[4]<br>+37:read_cast[4]<br>+41:expr_deref[4]<br>+41:read_cast[4]<br>+180:memcpy[33]<br>…共19讀取 | T_INFO_DATA_544="(%d勝%d敗)%d連勝"<br>sprite_rivalmatch<br>sprite_rivalmatch2 |  | 結構已抽出 |
| `7304` | `7303` | UI:Room, UI:VSLobby<br>`0x00835F40` (L511528)<br>`0x00AAB1D0` (L802211) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `7418` |  | UI:Channel<br>`0x00624120` (L282853) | ≥0 | +0:read[2]<br>+2:read_idx[2]<br>+4:read_idx[2]<br>+6:read_cast[4]*loop |  |  | 結構已抽出 |
| `7420` |  | UI:ClubList, UI:ClubLobby, UI:Item 等12層<br>`0x0063D930` (L294813)<br>`0x006566C0` (L305602)<br>（共 12 綁定） | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `7422` |  | UI:ClubList, UI:ClubLobby, UI:Item 等12層<br>`0x0063D9F0` (L294834)<br>`0x00656780` (L305623)<br>（共 12 綁定） | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `8002` | `8001` | UI:ClubLobby, UI:Lobby, UI:VSLobby<br>`0x00649F70` (L299962)<br>`0x00719430` (L388883)<br>（共 3 綁定） | ≥101 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:expr_deref[4]<br>+16:read_cast[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>…共23讀取 | button_room_prev<br>button_room_next |  | 結構已抽出 |
| `8004` | `8003` | UI:Room<br>`0x00834150` (L510682) | ≥73 | +0:read[4]<br>+4:read_cast[4]<br>+8:expr_deref[4]<br>+8:read_cast[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:memcpy[33]<br>…共15讀取 | button_team_prev<br>button_team_next |  | 結構已抽出 |
| `8006` | `8005` | UI:ClubLobby, UI:Lobby, UI:VSLobby 等4層<br>`0x0064A7E0` (L300171)<br>`0x00708AE0` (L382170)<br>（共 4 綁定） | ≥49 | +0:read[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4]<br>+48:read[1] | T_MSG_SPECIALTEAM_023="SPECIALTEAM_023"<br>T_MSG_MATCH_028="不能再進入被強制退出的球局！"<br>T_MSG_CLUB_023="非所屬球隊的球局不可進入" |  | 結構已抽出 |
| `8008` | `8007` | UI:Room, UI:VSLobby<br>`0x0081AE40` (L500003)<br>`0x00AA87D0` (L801020) | ≥4 | +0:read[4] | T_MSG_MATCH_060="15分鐘之內比賽還沒開始進行的話，房間就會自動關閉。"<br>T_MSG_MENTOR_006="MENTOR_006"<br>T_MSG_MATCH_019="被室長強迫退場。 " |  | 結構已抽出 |
| `8010` | `8009` | UI:Room, UI:VSLobby<br>`0x008350E0` (L511116)<br>`0x00AA9B10` (L801714) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_FRIENDLYMATCH_01="以「友誼賽」進行的比賽只會獲得50%的經驗值和…<br>T_MSG_CLUB_039="沒有可進行比賽的隊伍。" |  | 結構已抽出 |
| `8012` | `8011` | UI:Room, UI:VSLobby<br>`0x00836890` (L511842)<br>`0x00AA9C30` (L801763) | ≥37 | +0:read[4]<br>+1:memcpy[33] | T_MSG_MATCH_009="%s 隊取消對戰"<br>button_Ready<br>button_ReadyCancel |  | 結構已抽出 |
| `8014` | `8013` | UI:Room, UI:VSLobby, Logic:Game_TCP<br>`0x00834A90` (L510928)<br>`0x00A8A130` (L787644)<br>（共 3 綁定） | ≥8 | +0:expr_deref[4]<br>+4:expr_idx[4] |  |  | 結構已抽出 |
| `8017` |  | UI:Room, UI:VSLobby, Logic:Game_TCP<br>`0x00835400` (L511242)<br>`0x00A8A110` (L787637)<br>（共 3 綁定） | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `8020` | `8019` | UI:ClubLobby, UI:Lobby, UI:VSLobby<br>`0x00649C20` (L299867)<br>`0x00708170` (L381840)<br>（共 3 綁定） | ≥4 | +0:read[4] | T_MSG_CLUB_046="無法進入尚未加入之球隊的隊伍房間.."<br>T_MSG_MATCH_072="正在搜尋隊伍。"<br>T_MSG_LEAGUE_010="無法進行3:3 對戰的頻道." |  | 結構已抽出 |
| `8024` | `8023` | UI:Room, UI:VSLobby<br>`0x008132F0` (L496632)<br>`0x00AA8140` (L800886) | ≥105 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:memcpy[33]<br>+41:memcpy[17]<br>+58:expr_deref[4]<br>+58:read_cast[4]<br>+62:expr_deref[2]*loop<br>…共19讀取 | sprite_Ready_Left01<br>sprite_Ready_Left02<br>sprite_Ready_Left03 |  | 結構已抽出 |
| `8028` | `8027` | UI:Room, UI:VSLobby<br>`0x0081ECC0` (L501544)<br>`0x00AA8A60` (L801107) | ≥53 | +0:read[4]<br>+4:read[4]<br>+8:memcpy[33]<br>+41:read[4]<br>+45:read[4]<br>+49:read[4]<br>+4:read[4]<br>+8:memcpy[33]<br>…共13讀取 | T_MSG_MATCH_016="申請對戰失敗。"<br>T_INFO_DATA_153="絕對優勢 "<br>T_INFO_DATA_147="優勢" |  | 結構已抽出 |
| `8037` | `8036` | UI:CreateChar_2<br>`0x00665170` (L311910) | ≥0 | +0:read[4]<br>+4:read[4]<br>+8:read[4]<br>+12:read[4]<br>+16:read[4]<br>+20:read[4]<br>+24:read_cast[4]*loop<br>+4:read_cast[4]<br>…共22讀取 | T_EVENT_DUMNDUM_001="您在「好禮雙重送活動」期間成功購買了 %s \n*因…<br>T_EVENT_DUMNDUM_002="您在「好禮雙重送活動」期間成功購買道具 \n*因符合…<br>button_character_top_create |  | 結構已抽出 |
| `8039` | `8038` | UI:Channel<br>`0x00622260` (L282017) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_CHAR_016="刪除角色失敗！"<br>T_MSG_CHAR_033="CHAR_033"<br>T_MSG_CHAR_019="將球團長職位交接給其他玩家後才可以刪除角色" |  | 結構已抽出 |
| `8044` | `8043` | UI:CreateChar_Special1, UI:CreateChar_Special2<br>`0x0066A070` (L313788)<br>`0x006746A0` (L318315) | ≥0 | +0:expr_deref[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4]<br>+12:expr_idx[4]<br>+12:read_idx[4]<br>+16:expr_idx[4]<br>…共28讀取 | T_EVENT_DUMNDUM_001="您在「好禮雙重送活動」期間成功購買了 %s \n*因…<br>T_EVENT_DUMNDUM_002="您在「好禮雙重送活動」期間成功購買道具 \n*因符合…<br>button_character_top_create |  | 結構已抽出 |
| `8050` |  | UI:Room<br>`0x0083CF10` (L514607) | ≥4 | +0:expr_deref[4] |  |  | 結構已抽出 |
| `8052` | `8051` | UI:CreateChar_Special1<br>`0x00668E70` (L313418) | ≥0 | +2:expr_deref[4]<br>+2:read_cast[4]<br>+12:read_cast[4]*loop<br>+16:memcpy[23]*loop<br>+39:read_cast[4]*loop<br>+43:read_cast[4]*loop<br>+47:read_cast[4]*loop<br>+51:read_cast[2]*loop<br>…共15讀取 |  |  | 結構已抽出 |
| `8054` | `8053` | UI:CreateChar_Special1<br>`0x00668D90` (L313396) | ≥8 | +0:expr_deref[4]<br>+0:read[4]<br>+4:memcpy[4]<br>+8:expr_deref[4]*loop |  |  | 結構已抽出 |
| `8056` |  | UI:Room<br>`0x0080F530` (L495195) | ≥4 | +0:expr_deref[4]<br>+0:read[4] |  |  | 結構已抽出 |
| `8058` | `8057` | Logic:Game_TCP<br>`0x00A2AE10` (L744631) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `8060` |  | UI:Room<br>`0x0080F490` (L495174) | ≥19 | +0:expr_deref[4]<br>+4:memcpy[15] |  |  | 結構已抽出 |
| `8064` | `8063` | Logic:Game_TCP<br>`0x00A2C910` (L745282) | 0 | GameEND（不讀取） | T_MSG_NET_045="NET_045" | S->C GameENDPacket（A2C910，不讀 payload） | 已驗證 |
| `8066` | `8065` | UI:Lobby, UI:TOTournamentWholeList, UI:Tournament 等4層<br>`0x00709670` (L382515)<br>`0x008CFD80` (L581829)<br>（共 4 綁定） | ≥136 | +0:read_cast[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[16]<br>+28:read_cast[2]<br>+30:read_cast[4] | T_MSG_MATCH_072="正在搜尋隊伍。"<br>T_MSG_TOURNAMENT_014="現在參加錦標賽中. 無法使用該功能."<br>T_MSG_OBSERVE_003="比賽剩餘時間太短，無法觀戰。" |  | 結構已抽出 |
| `8070` |  | UI:Lobby, UI:Room, UI:TOTournamentWholeList 等4層<br>`0x00B0DE60` (L848736)<br>`0x00818590` (L498727) | ≥4 | +0:read[4] | T_MSG_MATCH_077="即使取消隊伍戰，也不會遭受處罰。"<br>T_MSG_NET_012="因虛擬IP問題，無法執行遊戲。 "<br>T_MSG_NET_025="其他玩家沒有回應" |  | 結構已抽出 |
| `8072` |  | UI:Room, Logic:VSLobby_TCP<br>`0x0083CFA0` (L514625)<br>`0x00A74120` (L777449) | ≥130 | +0:read[4]<br>+128:read[2] |  |  | 結構已抽出 |
| `8073` |  | UI:Room<br>`0x0083E8D0` (L515426) | ≥4 | +0:expr_deref[4]<br>+0:read[4] |  |  | 結構已抽出 |
| `8075` | `8074` | UI:Room<br>`0x0083E990` (L515443) | ≥4 | +0:read[4] | T_MSG_CHALLENGE_03="%s隊伍向%s申請挑戰。"<br>T_MSG_CHALLENGE_04="%s和他的隊伍向%s和他的隊伍申請挑戰。"<br>T_MSG_CHALLENGE_01="對方申請挑戰了。請問要允許嗎？" |  | 結構已抽出 |
| `8077` | `8076` | UI:Room<br>`0x0083EDE0` (L515565) | ≥4 | +0:read[4] | T_MSG_CHALLENGE_05="%s隊伍允許%s隊伍的挑戰。"<br>T_MSG_CHALLENGE_06="%s的隊伍允許%s的隊伍挑戰。"<br>T_MSG_CHALLENGE_07="%s隊伍拒絕%s隊伍的挑戰。" |  | 結構已抽出 |
| `8079` | `8078` | UI:Room<br>`0x0083F090` (L515657) | ≥4 | +0:read[4] | T_MSG_CHALLENGE_09="%s隊伍向%s隊伍進行挑戰並獲得勝利。"<br>T_MSG_CHALLENGE_10="%s隊伍向%s隊伍進行挑戰但卻敗北了。"<br>T_MSG_CHALLENGE_11="%s和他的隊伍向%s和他的隊伍進行挑戰並獲得勝利了。" |  | 結構已抽出 |
| `8081` | `8080` | UI:Lobby<br>`0x007075E0` (L381482) | ≥4 | +0:expr_deref[4]<br>+0:read[4] |  | S->C 房間列表排序模式（4B {i32 sort_key}，7075E0） | 已驗證 |
| `8083` | `8082` | UI:Lobby<br>`0x00707630` (L381490) | ≥12 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4] |  | S->C 房間列表自訂篩選（12B {i32×3}，707630） | 已驗證 |
| `8101` | `8100` | UI:IDCheck<br>`0x006AE790` (L343290) | ≥29 | +0:read[1]<br>+1:read_cast[1]<br>+2:expr_deref[4]<br>+2:read_cast[4]<br>+6:memcpy[15]<br>+21:read_cast[4]<br>+25:read_cast[4] |  |  | 結構已抽出 |
| `8103` | `8102` | UI:IDCheck<br>`0x006AED50` (L343396) | ≥4 | +0:read[4] | T_MSG_CHAR_013="暱稱限使用英文、數字、中文。"<br>T_MSG_CHAR_012="這個暱稱已被使用，請重新輸入其它暱稱！" |  | 結構已抽出 |
| `8105` | `8104` | UI:IDCheck<br>`0x006AF160` (L343492) | ≥1 | +0:read[1] | T_MSG_CHAR_020="帳號變更失敗." |  | 結構已抽出 |
| `8107` |  | Logic:Game_TCP<br>`0x00A2C910` (L745282) | 0 | GameEND（不讀取） | T_MSG_NET_045="NET_045" | S->C GameENDPacket（A2C910，不讀 payload） | 已驗證 |
| `8202` | `8201` | UI:Room_AI, Logic:Game_TCP<br>`0x00951530` (L643102)<br>`0x00978AD0` (L661307) | ≥0 | +2:expr_deref[4]<br>+6:expr_deref[4]<br>+0:expr_deref[1]<br>+1:expr_idx[1] |  |  | 結構已抽出 |
| `8204` | `8203` | Logic:Game_TCP<br>`0x00978AF0` (L661321) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `8206` |  | Logic:Game_TCP<br>`0x00978B00` (L661328) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `8212` |  | UI:Lobby<br>`0x006F6790` (L373373) | ≥4 | +0:expr_deref[4]<br>+0:expr_deref[4] |  |  | 結構已抽出 |
| `8222` | `8221` | UI:Room_AI<br>`0x009515D0` (L643108) | ≥20 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4] |  |  | 結構已抽出 |
| `8252` | `8251` | UI:Room_AI, Logic:Game_TCP<br>`0x00951350` (L643059)<br>`0x00978AE0` (L661314) | ≥0 | +0:expr_deref[1]<br>+0:read[1]<br>+1:read[1]*loop<br>+2:read_cast[4]*loop<br>+6:read[1]*loop |  |  | 結構已抽出 |
| `8262` | `8261` | UI:Lobby<br>`0x006F6660` (L373345) | ≥16 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_deref[4]*loop<br>+8:read[4]*loop<br>+12:expr_deref[4]*loop<br>+12:expr_deref[4]*loop<br>…共9讀取 |  |  | 結構已抽出 |
| `8264` | `8263` | Logic:Game_TCP<br>`0x00978B10` (L661335) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `8280` |  | UI:ClubLobby, UI:Lobby, UI:Room 等8層<br>`0x006439D0` (L297482)<br>`0x006F67F0` (L373390)<br>（共 8 綁定） | 0 | GameEND（不讀取）、未直接解引用、轉 UI vslot[40] | T_MSG_NET_045="NET_045" | S->C GameENDPacket（A2C910，T_MSG_NET_045，不讀 payload） | 已驗證 |
| `8281` |  | UI:ClubLobby, UI:Lobby, UI:VSLobby<br>`0x00643C00` (L297525)<br>`0x006F6950` (L373432)<br>（共 3 綁定） | 0 | 未直接解引用 | button_roomview_radio<br>button_clubview_radio | 未直接解引用 | 待追蹤 |
| `8304` |  | UI:Global, Logic:VSLobby_TCP<br>`0x005EEFA0` (L258369)<br>`0x00A73FE0` (L777428) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] |  |  | 結構已抽出 |
| `8306` | `8305` | UI:Global, Logic:Game_TCP<br>`0x005EF0F0` (L258390)<br>`0x00A2A6F0` (L744446) | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4]<br>+12:memcpy[41]<br>+53:read_cast[4]<br>+12:read_cast[4]<br>+16:read_cast[4]<br>…共17讀取 | T_EVENT_TYPE_ITEM="恭喜！謝謝參與活動，禮物已經發送給您！"<br>T_EVENT_TYPE_POINT="恭喜！謝謝參與活動，將送 %d 積分給您！"<br>T_EVENT_TYPE_UNION_01="感謝參與活動！恭喜你獲得活動獎勵，獎勵是 %d … |  | 結構已抽出 |
| `8308` | `8307` | UI:Channel<br>`0x00623090` (L282444) | ≥26393 | +4:read_idx[4]<br>+0:expr_deref[4]<br>+26392:expr_deref[1]<br>+26392:expr_deref[1] |  |  | 結構已抽出 |
| `8309` |  | UI:Global<br>`0x005FE0C0` (L265885) | ≥36 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:expr_idx[4]<br>+16:read_idx[4]<br>+20:read_idx[4]<br>+24:read_idx[4]<br>…共10讀取 |  |  | 結構已抽出 |
| `8311` | `8310` | UI:Channel<br>`0x00617DA0` (L277894) | ≥0 | +0:read[4]<br>+4:read[4]*loop<br>+8:read[4]*loop | sprite_notifyplaycount<br>button_notifyplaycount<br>sprite_dormancyevent |  | 結構已抽出 |
| `8313` |  | UI:Global<br>`0x005EDAC0` (L257778) | ≥8 | +4:read_idx[4]<br>+0:read[4] |  |  | 結構已抽出 |
| `8316` |  | UI:Room<br>`0x0080EA90` (L494849) | ≥4 | +0:expr_deref[4]<br>+0:read[4] | T_EVENT_TESTSVR_POINT="TESTSVR_POINT" |  | 結構已抽出 |
| `8318` | `8317` | UI:Channel<br>`0x0061B200` (L279048) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `8322` |  | UI:Global<br>`0x005EECB0` (L258278) | ≥0 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop |  |  | 結構已抽出 |
| `8352` |  | UI:Global<br>`0x005EEF70` (L258356) | 0 | 空通知/no-op | T_MSG_HS_029="與Hackshield和伺服器回應時間超過,遊戲結束." | 空通知/no-op | 已驗證(無讀取) |
| `8354` | `8353` | UI:Channel<br>`0x00626090` (L283716) | ≥4 | +0:read[4] | T_EVENT_POPUP_COMP_032=""<br>T_EVENT_POPUP_COMP_027="" |  | 結構已抽出 |
| `8362` | `8361` | UI:Tournament<br>`0x008AA110` (L563821) | ≥0 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4]<br>+12:expr_idx[4]<br>+12:read_idx[4]<br>…共16讀取 |  |  | 結構已抽出 |
| `8363` |  | UI:Tournament<br>`0x008AA7E0` (L563970) | ≥0 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+12:read_cast[4]<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>+24:read_cast[4]*loop<br>…共12讀取 |  |  | 結構已抽出 |
| `8367` | `8366` | UI:Tournament<br>`0x008AB4C0` (L564311) | ≥0 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:read_cast[4]*loop<br>…共17讀取 |  |  | 結構已抽出 |
| `8370` | `8369` | UI:Tournament<br>`0x008AAC70` (L564082) | ≥78 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:read_idx[4]<br>+24:read_idx[4]<br>+28:memcpy[33]<br>…共9讀取 | T_MSG_MATCH_045="沒有這個隊伍球局。" |  | 結構已抽出 |
| `8372` | `8371` | UI:TOTournamentWholeList, UI:Tournament, UI:TournamentMatchList 等4層<br>`0x008CD470` (L580408)<br>`0x008AE5E0` (L565778)<br>（共 4 綁定） | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `8375` | `8374` | UI:Tournament<br>`0x008AC440` (L564740) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_TOURNAMENT_037="現在無法參加錦標賽."<br>T_MSG_CAMPCOMPETION_001="這是隊長戰錦標賽. 一般的勢力隊員可以藉由同…<br>T_MSG_CAMPCOMPETION_003="沒有勢力的玩家 或 已是隊長的玩家無法參加" |  | 結構已抽出 |
| `8385` | `8384` | UI:Tournament<br>`0x008ABB80` (L564467) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `8388` |  | UI:Tournament<br>`0x008AAB50` (L564047) | 0 | 未直接解引用 | T_MSG_TOURNAMENT_001="%s成為房主了." | 未直接解引用 | 待追蹤 |
| `8390` | `8389` | UI:Tournament<br>`0x008ABE40` (L564555) | ≥132 | +0:memcpy[33] | T_MSG_TOURNAMENT_002="錦標賽名稱變更了." |  | 結構已抽出 |
| `8392` | `8391` | UI:Tournament<br>`0x008AC0C0` (L564626) | ≥68 | +0:memcpy[17] | T_MSG_TOURNAMENT_003="錦標賽密碼變更了." |  | 結構已抽出 |
| `8394` | `8393` | UI:Tournament<br>`0x008AC5F0` (L564822) | ≥19 | +0:read[4]<br>+4:memcpy[15] |  |  | 結構已抽出 |
| `8395` |  | UI:Tournament<br>`0x008AD7C0` (L565335) | ≥4 | +0:read[4] | T_MSG_TOURNAMENT_013="遊戲開始 %d秒前..." |  | 結構已抽出 |
| `8397` | `8396` | UI:Tournament<br>`0x008AC2E0` (L564690) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_TOURNAMENT_004="隊伍變更完成." |  | 結構已抽出 |
| `8398` |  | UI:Tournament<br>`0x008AD2A0` (L565167) | ≥41 | +0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[33] | T_MSG_TOURNAMENT_011="隊伍登入完成." |  | 結構已抽出 |
| `8399` |  | UI:Tournament<br>`0x008AD490` (L565235) | ≥60 | +0:memcpy[15] | T_MSG_TOURNAMENT_012="%s退出隊伍了."<br>T_MSG_TOURNAMENT_019="隊伍解除了."<br>T_MSG_TOURNAMENT_015="%s退出隊伍了.\n重新提出邀請嗎?" |  | 結構已抽出 |
| `8400` |  | UI:Tournament<br>`0x008AC830` (L564872) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_TOURNAMENT_005="募集錦標賽隊員中."<br>T_MSG_TOURNAMENT_006="完成募集錦標賽隊員."<br>T_MSG_TOURNAMENT_022="%s(Season %d) 比賽開始了." |  | 結構已抽出 |
| `8401` |  | UI:TOTournamentWholeList, UI:Tournament, UI:TournamentMatchList<br>`0x008CD750` (L580482)<br>`0x008ACDF0` (L565079)<br>（共 3 綁定） | ≥4 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `8404` |  | UI:TOTournamentWholeList, UI:TournamentMatchList<br>`0x008CEE80` (L581377)<br>`0x008BF960` (L574063) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_TOUR_VICTORY_02="恭喜您!! 在TOT(Top Of Tournament…<br>T_TOUR_VICTORY_01="恭喜！您獲得對戰勝利。"<br>T_TOUR_LOSE_03="很可惜，您在錦標賽的優勝戰被淘汰了。稍後將回到房間。如果想要觀… |  | 結構已抽出 |
| `8405` |  | Logic:Game_TCP<br>`0x00A2C910` (L745282) | 0 | GameEND（不讀取） | T_MSG_NET_045="NET_045" | S->C S2C_TOURNAMENT_GAME_END（A2C910，不讀 payload） | 已驗證 |
| `8407` | `8406` | UI:Tournament<br>`0x008AE560` (L565746) | ≥4 | +0:read[4] | T_MSG_TOURNAMENT_007="稍後 %d強戰即將開始." |  | 結構已抽出 |
| `8408` |  | UI:Room<br>`0x00834E10` (L511048) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `8410` | `8409` | UI:Tournament<br>`0x008AE250` (L565660) | ≥0 | +0:memcpy[33]<br>+33:read_cast[4]<br>+148:read_cast[4]*loop<br>+152:read_cast[4]*loop<br>+156:memcpy[15]*loop |  |  | 結構已抽出 |
| `8414` |  | UI:Tournament<br>`0x008A9090` (L563322) | ≥132 | +0:memcpy[33] | T_MSG_TOURNAMENT_028="在%s(Season %d)中得到優勝了."<br>T_MSG_TOURNAMENT_029="在%s(Season %d)中 %s 獲得優勝了." |  | 結構已抽出 |
| `8416` | `8415` | UI:Tournament<br>`0x008A98D0` (L563559) | ≥8 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `8417` |  | UI:Tournament<br>`0x008A9040` (L563304) | 0 | 未直接解引用 | T_MSG_TOURNAMENT_023="超過預定參加隊伍數申請了下個Season." | 未直接解引用 | 待追蹤 |
| `8418` |  | UI:Tournament<br>`0x008A9260` (L563379) | 0 | 未直接解引用 | T_MSG_TOURNAMENT_032="%d強 %dSeason錦標賽因玩家數不足無法進行… | 未直接解引用 | 待追蹤 |
| `8421` |  | UI:Tournament<br>`0x008B3380` (L568069) | 0 | 未直接解引用 | T_MSG_TOURNAMENT_037="現在無法參加錦標賽." | 未直接解引用 | 待追蹤 |
| `8422` |  | UI:Tournament<br>`0x008B45C0` (L568671) | ≥180 | +0:memcpy[15]<br>+60:memcpy[15]<br>+120:memcpy[15] | T_MSG_TOURNAMENT_045="TOURNAMENT_045" |  | 結構已抽出 |
| `8424` | `8423` | UI:Tournament<br>`0x008B4CF0` (L568894) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_CHAR_031="發生不可知的錯誤."<br>T_MSG_TOURNAMENT_044="TOURNAMENT_044"<br>T_MSG_TOURNAMENT_043="TOURNAMENT_043" |  | 結構已抽出 |
| `8426` | `8425` | UI:Tournament<br>`0x008B4A70` (L568835) | ≥8 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4] | ui_tournament_totticketcnt.bml<br>sprite_totticketbg<br>sprite_totticket_balloon |  | 結構已抽出 |
| `8431` |  | Logic:Game_TCP<br>`0x00601100` (L267319) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `8432` |  | Logic:Game_TCP<br>`0x00A3DA70` (L752331) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_GROUPBATTLE_029="恭喜你. 被選為%s 勢力的隊長了. 從今日起至… |  | 結構已抽出 |
| `8433` |  | Logic:Game_TCP<br>`0x00A29B20` (L744122) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `8437` | `8436` | UI:Lobby<br>`0x007230B0` (L392864) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `8439` | `8438` | UI:Rank<br>`0x007DC3A0` (L473033) | ≥8 | +4:read_idx[4] | T_MSG_TOURNAMENT_041="TOURNAMENT_041" |  | 結構已抽出 |
| `8450` |  | Logic:Game_TCP<br>`0x00A38DF0` (L750259) | ≥16394 | +16388:expr_deref[2]<br>+16392:read_cast[2]<br>+16388:expr_deref[2] |  |  | 結構已抽出 |
| `8496` |  | UI:Room, UI:VSLobby<br>`0x0080F5C0` (L495212)<br>`0x00A86780` (L785940) | ≥4 | +0:read[4] | T_MSG_MATCH_058="在新手頻道裡,無法使用驅逐功能." |  | 結構已抽出 |
| `8497` |  | UI:Global<br>`0x005EEEE0` (L258338) | ≥1 | +0:expr_deref[1] |  |  | 結構已抽出 |
| `8498` |  | UI:Global<br>`0x005EEDF0` (L258313) | ≥24 | +0:read[4]<br>+4:read_cast[4]*loop |  |  | 結構已抽出 |
| `8500` | `8499` | UI:Global<br>`0x005EEC50` (L258266) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `8501` | `8500` | Logic:Game_TCP<br>`0x00A380E0` (L749876) | ≥19 | +0:read[4]<br>+4:read_cast[4]<br>+4:memcpy[15] |  |  | 結構已抽出 |
| `8503` | `8502` | UI:CreateChar_PCBang<br>`0x008996E0` (L556136) | ≥0 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4]<br>+12:expr_idx[4]<br>+12:read_idx[4]<br>…共18讀取 |  |  | 結構已抽出 |
| `8505` | `8504` | UI:Channel<br>`0x00623140` (L282471) | ≥2 | +0:read[2] | T_PCBANG_ERROR_01="ERROR_01"<br>T_PCBANG_ERROR_02="ERROR_02"<br>T_PCBANG_ERROR_03="ERROR_03" |  | 結構已抽出 |
| `8507` | `8506` | UI:CreateChar_PCBang<br>`0x008995E0` (L556124) | ≥12 | +0:expr_deref[4]<br>+0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4] |  |  | 結構已抽出 |
| `8509` | `8508` | UI:CreateChar_PCBang<br>`0x008992B0` (L556037) | ≥2 | +0:read[2] | T_MSG_CHAR_012="這個暱稱已被使用，請重新輸入其它暱稱！"<br>T_MSG_CHAR_013="暱稱限使用英文、數字、中文。" |  | 結構已抽出 |
| `8551` |  | UI:Channel, UI:Global<br>`0x00617B30` (L277801)<br>`0x005EE900` (L258200) | ≥16 | +0:read[4]<br>+0:expr_deref[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4] | sprite_channel_top_textinfo_5_1<br>sprite_channel_top_textinfo_5_2 |  | 結構已抽出 |
| `8601` | `8600` | UI:Room, UI:VSLobby<br>`0x00834B00` (L510935)<br>`0x00AAF050` (L803798) | ≥20 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:memcpy[4] | T_TOUR_ERROR_01="無法進入對戰。"<br>T_TOUR_ERROR_02="對戰隊伍已滿。"<br>T_TOUR_ERROR_04="對戰只有在晚間7點到12點才可以進行。" |  | 結構已抽出 |
| `8602` |  | UI:TOTournamentWholeList, UI:TournamentMatchList, UI:VSLobby<br>`0x007218A0` (L392114)<br>`0x008C2090` (L575087)<br>（共 4 綁定） | ≥0 | +0:read[2]<br>+2:read[2]*loop<br>+4:memcpy[33]*loop<br>+70:expr_deref[2]*loop<br>+70:read[2]*loop<br>+72:expr_deref[2]*loop<br>+72:read[2]*loop<br>+73:memcpy[15]*loop |  |  | 結構已抽出 |
| `8603` |  | UI:TOTournamentWholeList, UI:TournamentMatchList, UI:VSLobby<br>`0x007218A0` (L392114)<br>`0x008C2230` (L575124)<br>（共 5 綁定） | ≥0 | +0:read[2]<br>+2:read[2]*loop<br>+4:expr_deref[2]*loop<br>+4:expr_deref[2]*loop<br>+4:expr_deref[2]*loop<br>+4:expr_deref[2]*loop<br>+4:expr_deref[2]*loop<br>+4:expr_deref[2]*loop<br>…共12讀取 | T_TOUR_COMPANY_01="%c組進行中"<br>T_TOUR_COMPANY_02="%c組"<br>T_TOUR_ERROR_03="對戰資料錯誤。" |  | 結構已抽出 |
| `8604` |  | UI:TOTournamentWholeList, UI:TournamentMatchList, UI:VSLobby<br>`0x007218A0` (L392114)<br>`0x008C2410` (L575157)<br>（共 4 綁定） | ≥0 | +0:read[2]<br>+2:read[2]*loop<br>+4:expr_deref[2]*loop<br>+4:read[4]*loop |  |  | 結構已抽出 |
| `8605` |  | UI:TOTournamentWholeList, UI:TournamentMatchList, UI:VSLobby<br>`0x007218A0` (L392114)<br>`0x008C1F90` (L575061)<br>（共 4 綁定） | ≥0 | +0:expr_deref[2]<br>+0:read[4]<br>+2:memcpy[33]<br>+35:expr_deref[2]<br>+35:read_cast[2]<br>+74:expr_deref[2]*loop<br>+74:read[4]*loop<br>+75:memcpy[15]*loop |  |  | 結構已抽出 |
| `8606` |  | UI:TOTournamentWholeList, UI:TournamentMatchList, UI:VSLobby<br>`0x008CF350` (L581530)<br>`0x008BFD70` (L574198)<br>（共 3 綁定） | ≥12 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4]<br>+8:expr_idx[4]<br>+8:read_idx[4] | button_chat_tab_room<br>button_icon_goback<br>button_icon_gomain |  | 結構已抽出 |
| `8610` |  | UI:Room, UI:VSLobby<br>`0x00834F10` (L511072)<br>`0x00AAF4D0` (L803944) | 0 | 未直接解引用、空通知/no-op |  | 未直接解引用、空通知/no-op | 已驗證(無讀取) |
| `8613` |  | UI:Lobby, UI:TournamentMatchList, UI:VSLobby<br>`0x00721D10` (L392244)<br>`0x008C1370` (L574797)<br>（共 3 綁定） | ≥16 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+20:read_idx[4] | T_TOUR_NOTICE_01="進行中的錦標賽 %d Season"<br>T_TOUR_NOTICE_02="每日 %d時~%d時開放副本錦標賽." |  | 結構已抽出 |
| `8614` |  | UI:TOTournamentWholeList, UI:TournamentMatchList, UI:VSLobby<br>`0x008CF820` (L581715)<br>`0x008C04C0` (L574429)<br>（共 3 綁定） | ≥4 | +0:expr_deref[4]<br>+0:read[4] | T_TOUR_JOIN_06="現在 %d隊伍完成登錄了登錄." |  | 結構已抽出 |
| `8615` |  | UI:TOTournamentWholeList, UI:TournamentMatchList, UI:VSLobby<br>`0x007218A0` (L392114)<br>`0x008C24B0` (L575182)<br>（共 5 綁定） | ≥0 | +0:expr_deref[4]<br>+268:expr_idx[4]<br>+0:expr_deref[4]<br>+268:expr_idx[4]<br>+308:expr_idx[4]<br>+308:expr_idx[4]<br>+192:expr_idx[4]<br>+308:expr_idx[4]<br>…共31讀取 | T_TOUR_PROGRESS_02="TOP錦標賽複賽正在進行中。"<br>T_TOUR_PROGRESS_01="TOP錦標賽預賽正在進行中。"<br>T_TOUR_PROGRESS_03="TOP錦標賽準決賽及優勝賽正在進行中。" |  | 結構已抽出 |
| `8619` | `8618` | UI:Lobby<br>`0x00721470` (L391984) | ≥20 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4] | T_TOUR_ERROR_01="無法進入對戰。"<br>T_TOUR_ERROR_02="對戰隊伍已滿。"<br>T_TOUR_ERROR_04="對戰只有在晚間7點到12點才可以進行。" |  | 結構已抽出 |
| `8701` | `8700` | UI:Room, UI:VSLobby<br>`0x0080F340` (L495133)<br>`0x00A8A5C0` (L787753) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `8703` | `8702` | UI:Room, UI:VSLobby<br>`0x0080F370` (L495139)<br>`0x00A8A5F0` (L787759) | ≥2 | +0:expr_deref[2] |  |  | 結構已抽出 |
| `8711` | `8710` | UI:Room, UI:VSLobby<br>`0x0080F040` (L495040)<br>`0x00AAD360` (L802999) | ≥1 | +0:read[1] | T_INFO_DATA_049="3 on 3"<br>T_INFO_DATA_496="錦標賽 "<br>T_INFO_DATA_497="合作模式 " |  | 結構已抽出 |
| `8713` |  | UI:Global<br>`0x005F0850` (L259145) | ≥0 | +0:read[2]<br>+2:read[2]*loop<br>+4:read[2]*loop |  |  | 結構已抽出 |
| `8715` |  | Logic:Game_TCP<br>`0x00A29D60` (L744187) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `8717` | `8716` | UI:CreateChar_Special1<br>`0x006691F0` (L313515) | ≥0 | +0:read[2]<br>+2:expr_deref[4]<br>+2:read_cast[4]<br>+6:expr_deref[4]*loop<br>+6:read_cast[4]*loop<br>+10:read_cast[2]*loop<br>+12:memcpy[33]*loop |  |  | 結構已抽出 |
| `8719` |  | UI:Global<br>`0x005F51B0` (L261473) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `8725` | `8724` | UI:Global<br>`0x005EE440` (L258053) | ≥1 | +0:expr_deref[1]<br>+0:read[1] |  |  | 結構已抽出 |
| `8727` | `8726` | UI:Global<br>`0x005EE6F0` (L258130) | ≥5 | +0:read[1]<br>+1:read_cast[4] |  |  | 結構已抽出 |
| `8741` | `8740` | UI:Channel<br>`0x00618070` (L277961) | ≥6 | +0:read[4]<br>+2:read_idx[2]<br>+4:read_idx[2] |  |  | 結構已抽出 |
| `8751` | `8750` | UI:Room<br>`0x00811D00` (L496200) | ≥1 | +0:expr_deref[1]<br>+0:read[1] |  |  | 結構已抽出 |
| `8801` | `8800` | UI:Lobby<br>`0x006F6450` (L373288) | ≥1 | +0:read[1]<br>+0:expr_deref[1] |  |  | 結構已抽出 |
| `8803` | `8802` | UI:Room_AI, Logic:Game_TCP<br>`0x00951220` (L643023)<br>`0x00978B20` (L661342) | 0 | 未直接解引用、空通知/no-op | button_icon_goback<br>button_icon_gomain<br>button_icon_swear | 未直接解引用、空通知/no-op | 已驗證(無讀取) |
| `8805` | `8804` | UI:Global<br>`0x00602C40` (L268283) | ≥12 | +8:read_cast[4]<br>+4:read_cast[4] |  |  | 結構已抽出 |
| `9001` | `9000` | CObserverSystem_TCP<br>`0x00C6E600` (L1022078)<br>`0x00C6E650` (L1022094) | ≥0 | +0:memcpy[dyn(a3)] |  | S->C Observer 初始化回應（0x2329，轉發 8061） | 部分 |
| `9005` | `9004` | CObserverSystem_TCP<br>`0x00C6EF10` (L1022517)<br>`0x00B0EA00` (L849116)<br>（共 3 綁定） | ≥0 | +0:memcpy[dyn(a3)] |  | S->C Observer 延遲佇列 P2P 封包（0x232D） | 部分 |
| `9101` | `9100` | Logic:VSLobby_TCP<br>`0x00A65B80` (L770709) | ≥8 | +4:read_cast[4] |  |  | 結構已抽出 |
| `9111` | `9110` | Logic:VSLobby_TCP<br>`0x00A6A040` (L772619) | ≥0 | +0:read[1]<br>+1:expr_deref[4]<br>+1:read[4]<br>+5:read_idx[4]<br>+9:memcpy[15]<br>+24:read_cast[4]<br>+28:read_cast[4]<br>+32:read_cast[4]<br>…共35讀取 | LogicLayer_VSLobby.cpp | S->C VSLobby ProcessTCPPacket_CharacterInfo / NPCInfo | 已驗證 |
| `9120` |  | Logic:VSLobby_TCP<br>`0x00A69E60` (L772561) | ≥5 | +0:read[1]<br>+1:read[4]<br>+1:read_cast[4] |  |  | 結構已抽出 |
| `9132` |  | Logic:VSLobby_TCP<br>`0x00A6C9E0` (L773826) | ≥38 | +0:read[1]<br>+0:read_cast[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+12:read_cast[4]<br>+16:read_cast[4]<br>+20:read_cast[4]<br>+24:read_cast[4]<br>…共21讀取 |  |  | 結構已抽出 |
| `9135` | `9134` | Logic:VSLobby_TCP<br>`0x00A6D4D0` (L774133) | ≥8 | +0:read[4]<br>+4:read[4] |  |  | 結構已抽出 |
| `9136` |  | Logic:VSLobby_TCP<br>`0x00A6D750` (L774213) | ≥8 | +0:expr_deref[1]<br>+4:read[4]<br>+4:read[4] |  | S->C VSLobby ProcessTCPPacket_NPCLeaveSight | 已驗證 |
| `9141` | `9140` | Logic:VSLobby_TCP<br>`0x00A6E4D0` (L774682) | ≥20 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4]<br>+0:read[4] |  |  | 結構已抽出 |
| `9142` |  | Logic:VSLobby_TCP<br>`0x00A71950` (L776310) | ≥20 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4]<br>+16:read_idx[4] |  |  | 結構已抽出 |
| `9143` |  | Logic:VSLobby_TCP<br>`0x00A71550` (L776167) | ≥8 | +0:read_cast[4]<br>+4:read_cast[4] |  |  | 結構已抽出 |
| `9147` | `9146` | Logic:VSLobby_TCP<br>`0x00A6E770` (L774755) | ≥9 | +1:read_cast[4]<br>+5:read_cast[4]<br>+0:expr_deref[1] |  |  | 結構已抽出 |
| `9157` | `9156` | Logic:VSLobby_TCP<br>`0x00A68BA0` (L771992) | ≥24 | +0:read[1]<br>+1:read_cast[4]<br>+5:memcpy[15]<br>+20:read[4]<br>+24:strcpy[strz] | T_MSG_CHAT_001="傳送給%s 的悄悄話失敗！" | S->C 悄悄話失敗/回覆（T_MSG_CHAT_001） | 已驗證 |
| `9158` |  | Logic:Game_TCP, Logic:VSLobby_TCP<br>`0x00A3D700` (L752268)<br>`0x00A68E50` (L772089) | ≥16 | +0:read[1]<br>+1:memcpy[15]<br>+4:read[4]<br>+20:strcpy[strz] |  |  | 結構已抽出 |
| `9161` | `9160` | Logic:VSLobby_TCP<br>`0x00A713A0` (L776118) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `9171` | `9170` | Logic:VSLobby_TCP<br>`0x00A695A0` (L772288) | ≥4 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:memcpy[dyn(Size)]*loop |  |  | 結構已抽出 |
| `9177` | `9176` | Logic:VSLobby_TCP<br>`0x00A697B0` (L772337) | ≥4 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop<br>+16:memcpy[dyn(Size)]*loop<br>+16+Size*1:read_cast[4]*loop<br>+16+Size*1+4:read_cast[4]*loop<br>+16+Size*1+4:read_cast[4]*loop<br>…共12讀取 |  |  | 結構已抽出 |
| `9181` | `9180` | UI:Channel<br>`0x00617AA0` (L277783) | ≥65 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop<br>+16:memcpy[41]*loop<br>+57:read_cast[4]*loop<br>+61:read_cast[4]*loop |  |  | 結構已抽出 |
| `9185` | `9184` | UI:Channel<br>`0x00617820` (L277703) | ≥24 | +0:read[4]<br>+4:read_cast[16]<br>+20:read_cast[4] | T_MSG_MATCH_034="該頻道人數已滿，無法登入。"<br>T_MSG_LEAGUE_004="無頻道資料." | S->C 頻道/模式轉址 Slot C（24B: {i32 0, char[16] ip, u32 port}；10=頻道滿） | 已驗證 |
| `9191` | `9190` | Logic:VSLobby_TCP<br>`0x00A72240` (L776542) | 0 | 空通知(LoadStage) |  | S->C VSLobby ProcessTCPPacket_LoadStage 觸發（0B） | 已驗證 |
| `9195` | `9194` | UI:VSLobby<br>`0x00A996D0` (L794368) | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:expr_deref[4]*loop<br>+8:read_cast[4]*loop<br>+12:memcpy[41]*loop<br>+53:expr_deref[4]*loop<br>+53:read_cast[4]*loop<br>+57:expr_deref[4]*loop<br>…共20讀取 |  |  | 結構已抽出 |
| `9199` | `9198` | UI:VSLobby<br>`0x00A8ADF0` (L787983) | ≥205 | +0:read[4]<br>+4:memcpy[201]<br>+4:read[4]<br>+8:read[4] | T_MSG_LEAGUE_002="因條件不符合, 無法連線."<br>T_MSG_MATCH_066="伺服器有問題無法正常進入。" | S->C VSLobby 進入結果（T_MSG_LEAGUE_002 / MATCH_066） | 已驗證 |
| `9201` | `9200` | UI:VSLobby<br>`0x00AAD550` (L803069) | ≥2309 | +2308:expr_deref[1]<br>+2308:expr_deref[1]<br>+1068:expr_deref[4]<br>+1068:expr_deref[4]<br>+1184:expr_deref[4] |  |  | 結構已抽出 |
| `9211` | `9210` | UI:VSLobby<br>`0x00A8A1C0` (L787658) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `9230` |  | Logic:VSLobby_TCP<br>`0x00A64E90` (L769946) | ≥6 | +0:read[4]<br>+4:read_cast[2] | T_MSG_VL_MINIGAME_016="OX"<br>T_MSG_VL_MINIGAME_006="%s遊戲就要開始了。請問要參加嗎？"<br>T_MSG_VL_MINIGAME_017="捉迷藏" |  | 結構已抽出 |
| `9233` | `9232` | Logic:VSLobby_TCP<br>`0x00A64710` (L769462) | ≥22 | +0:read[4]<br>+8:read[2]<br>+6:read_cast[4]<br>+20:read[2] | T_MSG_VL_MINIGAME_014="現在沒有可以進入的互動小遊戲。"<br>T_MSG_VL_MINIGAME_012="參加人數已超過，無法進入。"<br>T_MSG_VL_MINIGAME_004="遊戲正進行當中無法進入。" | S->C VSLobby 小遊戲參加結果（T_MSG_VL_MINIGAME_*） | 已驗證 |
| `9235` | `9234` | Logic:VSLobby_TCP<br>`0x00A65900` (L770516) | ≥6 | +0:read[4]<br>+4:read_cast[2] | T_MSG_VL_MINIGAME_014="現在沒有可以進入的互動小遊戲。"<br>T_MSG_VL_MINIGAME_012="參加人數已超過，無法進入。"<br>T_MSG_VL_MINIGAME_009="Loading中無法進入。" |  | 結構已抽出 |
| `9237` | `9236` | Logic:VSLobby_TCP<br>`0x00A65600` (L770218) | ≥6 | +0:read[4]<br>+4:read_cast[2] | T_MSG_VL_MINIGAME_014="現在沒有可以進入的互動小遊戲。"<br>T_MSG_VL_MINIGAME_012="參加人數已超過，無法進入。"<br>T_MSG_VL_MINIGAME_004="遊戲正進行當中無法進入。" |  | 結構已抽出 |
| `9239` | `9238` | Logic:VSLobby_TCP<br>`0x00A65220` (L770078) | ≥4 | +0:read[4] | T_MSG_VL_MINIGAME_010="退出互動小遊戲失敗。" |  | 結構已抽出 |
| `9240` |  | Logic:VSLobby_TCP<br>`0x00A65470` (L770167) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9242` |  | Logic:VSLobby_TCP<br>`0x00A64670` (L769423) | ≥2 | +0:read[2] | T_MSG_VL_MINIGAME_002="遊戲人數不足時，遊戲就會取消。" |  | 結構已抽出 |
| `9250` |  | Logic:VSLobby_TCP<br>`0x00A652C0` (L770115) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9254` |  | Logic:VSLobby_TCP<br>`0x00A64480` (L769336) | ≥4 | +0:read[4] | T_MSG_VL_MINIGAME_002="遊戲人數不足時，遊戲就會取消。"<br>call_endgame |  | 結構已抽出 |
| `9256` |  | Logic:VSLobby_TCP<br>`0x00A65B60` (L770702) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `9259` |  | Logic:VSLobby_TCP<br>`0x00A642D0` (L769287) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] |  |  | 結構已抽出 |
| `9261` |  | Logic:VSLobby_TCP<br>`0x00A62C20` (L768555) | ≥0 | +0:read[4]<br>+4:read[4]*loop<br>+8:read_cast[4]*loop<br>+12:read_cast[4]*loop<br>+16:memcpy[15]*loop |  |  | 結構已抽出 |
| `9263` |  | Logic:VSLobby_TCP<br>`0x00A62DB0` (L768602) | ≥136 | +0:memcpy[15]<br>+60:memcpy[15]<br>+30:read_cast[4] |  |  | 結構已抽出 |
| `9265` |  | Logic:VSLobby_TCP<br>`0x00A62D50` (L768593) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `9267` |  | Logic:VSLobby_TCP<br>`0x00A6DB20` (L774332) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `9269` |  | Logic:VSLobby_TCP<br>`0x00A62B70` (L768535) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9271` | `9270` | Logic:VSLobby_TCP<br>`0x00A63450` (L768834) | ≥8 | +0:read[4]<br>+4:expr_idx[4] |  |  | 結構已抽出 |
| `9273` |  | Logic:VSLobby_TCP<br>`0x00A63410` (L768828) | 0 | 空通知/no-op |  | 空通知/no-op | 已驗證(無讀取) |
| `9301` | `9300` | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等13層<br>`0x005FCCF0` (L265319) | ≥4 | +0:read[4] | T_MSG_SWEARREPORT_03="同個玩家一天只能檢舉一次。(每天凌晨00:00重新…<br>T_MSG_SWEARREPORT_04="目前遊戲異常，無法進行檢舉。請稍後在檢舉。"<br>T_MSG_SWEARREPORT_05="該角色名稱不存在。" | S->C 檢舉回應（T_MSG_SWEARREPORT_03/04） | 已驗證 |
| `9303` | `9302` | UI:ClubList, UI:ClubLobby, UI:CoachCardShop 等19層<br>`0x005FD2F0` (L265502)<br>`0x00A3DC90` (L752402) | ≥4 | +0:read[4] | T_MSG_SWEARREPORT_03="同個玩家一天只能檢舉一次。(每天凌晨00:00重新…<br>T_MSG_SWEARREPORT_05="該角色名稱不存在。"<br>T_MSG_SWEARREPORT_13="SWEARREPORT_13" |  | 結構已抽出 |
| `9310` |  | Logic:VSLobby_TCP<br>`0x00A63EB0` (L769155) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9311` |  | Logic:VSLobby_TCP<br>`0x00A64160` (L769242) | ≥305 | +0:expr_deref[4]<br>+0:read[4]<br>+4:memcpy[301] |  |  | 結構已抽出 |
| `9312` |  | Logic:VSLobby_TCP<br>`0x00A63D90` (L769116) | ≥1 | +0:read[1] |  |  | 結構已抽出 |
| `9313` |  | Logic:VSLobby_TCP<br>`0x00A64010` (L769198) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `9314` |  | Logic:VSLobby_TCP<br>`0x00A63F70` (L769173) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9316` | `9315` | Logic:VSLobby_TCP<br>`0x00A63880` (L768971) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9317` |  | Logic:VSLobby_TCP<br>`0x00A63930` (L768996) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `9318` |  | Logic:VSLobby_TCP<br>`0x00A635B0` (L768871) | ≥16 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:read_idx[4] | T_MSG_VL_MINIGAME_016="OX"<br>T_MSG_VL_MINIGAME_017="捉迷藏"<br>T_MSG_VL_MINIGAME_018="躲貓貓" |  | 結構已抽出 |
| `9322` |  | Logic:VSLobby_TCP<br>`0x00A6D930` (L774269) | 0 | 未直接解引用 |  | 未直接解引用 | 待追蹤 |
| `9326` |  | Logic:VSLobby_TCP<br>`0x00A6DC20` (L774365) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9327` |  | Logic:VSLobby_TCP<br>`0x00A6D6C0` (L774197) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `9330` |  | Logic:VSLobby_TCP<br>`0x00A62EB0` (L768631) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  |  | 結構已抽出 |
| `9332` |  | Logic:VSLobby_TCP<br>`0x00A63340` (L768799) | ≥12 | +0:read[4]<br>+8:read_idx[4] |  |  | 結構已抽出 |
| `9334` |  | Logic:VSLobby_TCP<br>`0x00A62F60` (L768660) | ≥8 | +0:read[4]<br>+4:read_idx[4] | call_mg_good<br>call_mg_nice<br>call_mg_excellent |  | 結構已抽出 |
| `9338` |  | Logic:VSLobby_TCP<br>`0x00A6DD90` (L774414) | ≥32 | +0:read[4]<br>+4:read_cast[4] | LogicLayer_VSLobby.cpp | S->C VSLobby ProcessTCPPacket_CharacterChangeTeam | 已驗證 |
| `9346` |  | Logic:VSLobby_TCP<br>`0x00A639D0` (L769015) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_MSG_VL_MINIGAME_REWORD_02="可獲得%d Point。"<br>T_MSG_VL_MINIGAME_REWORD_03="可獲得%d Cash。"<br>T_MSG_VL_MINIGAME_REWORD_01="可獲得%d個獎盃。" |  | 結構已抽出 |
| `9348` |  | Logic:VSLobby_TCP<br>`0x00A63C70` (L769085) | ≥4 | +0:read[4] | T_MSG_VL_MINIGAME_REWORD_04="可獲得%s 道具。" |  | 結構已抽出 |
| `9350` |  | Logic:VSLobby_TCP<br>`0x00A62A40` (L768498) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9351` |  | Logic:VSLobby_TCP<br>`0x00A62AC0` (L768514) | ≥12 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] |  |  | 結構已抽出 |
| `9352` |  | Logic:VSLobby_TCP<br>`0x00A625E0` (L768340) | ≥0 | +0:read[4]<br>+4:memcpy[15]*loop<br>+4+v38*15:read_cast[4]<br>+4+v38*15+4:read_cast[4] | T_INFO_DATA_028="+%d遊戲貨幣"<br>T_INFO_DATA_299="%d 點數"<br>T_INFO_DATA_510="%d 獎盃" |  | 結構已抽出 |
| `9363` | `9362` | UI:VSLobby<br>`0x00AB22B0` (L805328) | ≥8 | +0:read[4]<br>+4:read_idx[4] | T_EVENT_VS_ATTENDANCE_04="廣場活動正在進行當中，快去找活動NPC吧！" |  | 結構已抽出 |
| `9365` |  | UI:VSLobby<br>`0x00AB23E0` (L805368) | ≥4 | +0:read[4] | T_EVENT_VS_ATTENDANCE_03="感謝你參加活動。道具已經以禮物盒的方式贈送…<br>T_MSG_ITEM_039="禮物箱已滿。請先清空裡物箱後才可在接受禮物" |  | 結構已抽出 |
| `9366` |  | UI:Global<br>`0x005FBEB0` (L264973) | 0 | 轉 UI vslot[40] |  | 轉 UI vslot[40] | 部分(間接) |
| `9445` | `9444` | UI:Global<br>`0x005FF820` (L266541) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `9450` |  | UI:Global<br>`0x00602930` (L268205) | 0 | 未直接解引用 | T_MSG_NOTICE_014="NOTICE_014" | 未直接解引用 | 待追蹤 |
| `9500` |  | Logic:Game_TCP<br>`0x00A40E70` (L754002) | ≥23 | +0:read[4]<br>+4:memcpy[15]<br>+19:read_cast[4] |  |  | 結構已抽出 |
| `9502` |  | Logic:Game_TCP<br>`0x00A40CC0` (L753968) | ≥38 | +0:read[4]<br>+4:memcpy[15]<br>+19:memcpy[15]<br>+34:read_cast[4] |  |  | 結構已抽出 |
| `10011` | `10010` | UI:IDCheck<br>`0x006AF440` (L343563) | ≥19 | +0:read[1]<br>+1:read_cast[1]<br>+2:memcpy[17] |  |  | 結構已抽出 |
| `10013` | `10012` | UI:IDCheck<br>`0x006AF810` (L343640) | ≥4 | +0:read[4] | T_MSG_CLUB_057="加入球團失敗."<br>T_MSG_CLUB_056="因其他原因, 沒有加入到球團." | S->C 加入球團結果（T_MSG_CLUB_056/057） | 已驗證 |
| `10015` | `10014` | UI:IDCheck<br>`0x006AFBF0` (L343735) | ≥1 | +0:read[1] | T_MSG_CLUB_058="球團名稱修改失敗。" |  | 結構已抽出 |
| `10022` | `10021` | UI:ClubLobby, UI:Lobby, UI:MyClub 等9層<br>`0x006578E0` (L306013)<br>`0x00721150` (L391845)<br>（共 9 綁定） | ≥0 | +0:read[4]<br>+4:expr_idx[4]<br>+4:read_idx[4] | T_MSG_SHOUT_002="沒有裝備中的廣播道具"<br>T_MSG_SHOUT_004="待命人員已滿. 請於待命人員20名以下時使用."<br>T_MSG_SHOUT_017="SHOUT_017" | S->C 廣播結果（T_MSG_SHOUT_*） | 已驗證 |
| `10023` |  | UI:Global, Logic:Game_TCP<br>`0x005F1830` (L259708)<br>`0x00A2EFA0` (L746326) | ≥0 | +0:memcpy[15]<br>+15:read_cast[4]<br>+19:read_cast[1]<br>+80:memcpy[dyn(v27 + 1)]<br>+80+v27*1+1:read_cast[4] | ui_chatshout.bml<br>sprite_shoutmbg1<br>sprite_shoutmbg2 | S->C 廣播訊息（T_MSG_SHOUT_007） | 已驗證 |
| `10024` |  | UI:Global<br>`0x005F1BF0` (L259825) | ≥61 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4]<br>+12:memcpy[15]<br>+27:memcpy[15]<br>+42:memcpy[15]<br>+57:read_cast[4] | ui_chatshout.bml<br>sprite_shoutmbg1<br>sprite_shoutmbg2 |  | 結構已抽出 |
| `12002` | `12001` | UI:VSLobby<br>`0x005E9920` (L255566) | ≥1 | +0:expr_deref[1]<br>+0:memcpy[dyn(*(_DWORD *)(this + 4))]<br>+0:expr_deref[1]<br>+0:memcpy[dyn(*(_DWORD *)(this + 4))] |  |  | 結構已抽出 |
| `15005` | `15004` | UI:Global, Logic:VSLobby_TCP<br>`0x005F4290` (L261022)<br>`0x00A70070` (L775541) | ≥2 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:expr_deref[2]*loop<br>+12:read_cast[2]*loop<br>+14:expr_deref[2]*loop<br>+14:read_cast[2]*loop<br>+16:expr_deref[2]*loop<br>…共212讀取 |  |  | 結構已抽出 |
| `15006` |  | UI:Global, Logic:VSLobby_TCP<br>`0x005F4800` (L261198)<br>`0x00A70070` (L775541) | ≥18 | +0:read[4]<br>+4:read_cast[4]*loop<br>+8:read_cast[4]*loop<br>+12:expr_deref[2]*loop<br>+12:read_cast[2]*loop<br>+14:expr_deref[2]*loop<br>+14:read_cast[2]*loop<br>+16:expr_deref[2]*loop<br>…共212讀取 |  |  | 結構已抽出 |
| `15008` | `15007` | Logic:VSLobby_TCP<br>`0x00A6F3E0` (L775171) | ≥0 | +0:read[4]<br>+4:read_cast[2]<br>+6:read[4]<br>+10:read_cast[2]<br>+12:read_cast[2]<br>+14:read_cast[2]*loop<br>+16:read_cast[4]*loop<br>+20:read_cast[4]*loop<br>…共14讀取 |  |  | 結構已抽出 |
| `15010` | `15009` | UI:Global<br>`0x005F4970` (L261239) | ≥6 | +0:expr_deref[4]<br>+4:read_cast[2] |  |  | 結構已抽出 |
| `15012` | `15011` | Logic:VSLobby_TCP<br>`0x00A6FAA0` (L775385) | ≥0 | +0:read[4]<br>+4:read_cast[2]<br>+6:read[4]<br>+10:read_cast[2]<br>+12:read_cast[2]<br>+14:read_cast[2]*loop<br>+16:read[4]*loop<br>+20:read[4]*loop<br>…共9讀取 | T_MSG_QUEST_12="%s已收到。恭喜你。" |  | 結構已抽出 |
| `15014` | `15013` | Logic:VSLobby_TCP<br>`0x00A6EDE0` (L774982) | ≥4 | +0:read[4]<br>+2:read_cast[2]*loop<br>+4:read_cast[4]*loop<br>+8:read_cast[2]*loop<br>+10:read_cast[2]*loop<br>+12:expr_deref[2]*loop<br>+12:read_cast[2]*loop<br>+14:read_cast[4]*loop<br>…共19讀取 |  |  | 結構已抽出 |
| `15016` | `15015` | Logic:VSLobby_TCP<br>`0x00A6EBF0` (L774921) | ≥6 | +0:read_cast[4]<br>+4:read_cast[2] |  |  | 結構已抽出 |
| `15021` | `15020` | Logic:VSLobby_TCP<br>`0x00A701B0` (L775573) | ≥4 | +0:read[4] |  |  | 結構已抽出 |
| `15402` | `15401` | UI:Channel, Logic:VSLobby_TCP<br>`0x00618250` (L278005)<br>`0x00A723B0` (L776580) | ≥4 | +0:read_cast[4] |  | S->C 4B 回應（Channel/VSLobby） | 部分 |
| `20001` | `20000` | UI:Login<br>`0x0072C230` (L396930) | 0 | 空通知(心跳) | error.log<br>\\error.log | S->C 心跳回覆（0B；若本機有 error.log 則回報 20002） | 已驗證 |
| `32100` |  | UI:Lobby, UI:Room, UI:VSLobby 等4層<br>`0x00722AF0` (L392701)<br>`0x0083D060` (L514649)<br>（共 4 綁定） | ≥8 | +0:read[4]<br>+4:read_idx[4]<br>+8:read_idx[4] | T_MSG_NET_002="網路設置中..." | S->C P2P 網路後端設定 {u32 a, u32 b, u32 net_type}（12B） | 已驗證 |
| `32102` | `32101` | UI:Room, UI:VSLobby<br>`0x0083D320` (L514738)<br>`0x00AA5970` (L799679) | ≥42 | +0:read[4]<br>+4:read_cast[16]<br>+40:read[2] |  | S->C P2P 連線指示 {u32 flag, char[16] ip, ..., u16 port@40}（42B） | 已驗證 |
| `32106` |  | UI:Room, UI:VSLobby<br>`0x0083D520` (L514803)<br>`0x00AA5B70` (L799744) | ≥0 | +0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[15]*loop<br>+23:read_cast[16]*loop<br>+39:read_cast[2]*loop<br>+41:read_cast[16]*loop<br>+57:read_cast[2]*loop |  | S->C P2P 狀態切換（0B） | 部分 |
| `32108` | `32107` | UI:Room, UI:VSLobby<br>`0x0083DB10` (L514955)<br>`0x00AA5F20` (L799846) | ≥8 | +0:read[4]<br>+4:read_idx[4] |  | S->C P2P Host 通知（8B -> AEE8E0） | 已驗證 |
| `32110` | `32109` | UI:Room, UI:VSLobby<br>`0x0083DC70` (L514994)<br>`0x00AA6080` (L799885) | ≥213 | +0:read[4]<br>+4:read_idx[4]<br>+8:memcpy[15]<br>+23:memcpy[15]*loop<br>+38:read_cast[4]*loop |  | S->C P2P 節點資訊（213B） | 部分 |
| `32112` |  | UI:Room, UI:VSLobby<br>`0x0083E120` (L515173)<br>`0x00AA61B0` (L799927) | ≥54 | +0:read[4]<br>+4:read_idx[4]<br>+16:read[2]<br>+10:read_cast[16]<br>+52:read[2]<br>+28:read_idx[4]<br>+32:read_idx[4]<br>+36:read_idx[4]<br>…共9讀取 |  | S->C NAT 打洞指示（54B -> AEECC0） | 已驗證 |
| `32114` | `32113` | UI:Room, UI:VSLobby<br>`0x0083E6C0` (L515359)<br>`0x00AA6690` (L800090) | ≥42 | +0:read[4]<br>+4:read_cast[16]<br>+40:read[2] |  | S->C P2P 連線/中繼參數（42B） | 部分 |
| `40000` |  | UI:Lobby<br>`0x00AE7110` (L832953)<br>`0x00AE81E0` (L833366) | ≥0 | +0:read[4]<br>+4:read_cast[4]<br>+8:read_cast[4]<br>+4:read_cast[4]<br>+8:expr_deref[4]<br>+8:read_cast[4]<br>+4:read_cast[4]<br>+8:expr_deref[4]<br>…共22讀取 | T_INFO_DATA_228="Lv.%d"<br>T_TOUR_TROPHY="%d 獎盃 "<br>T_TOUR_CHAMPION_COUNT="總計錦標賽優勝 : %d" | S->C GM/除錯指令回執（AE81E0：op 1..5 為 12B 等級/獎盃/冠軍/BP/SP，op 6..9 為 8B，op 10 落入 11 需 16B） | 已驗證 |