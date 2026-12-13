# 附錄 A：TCP C->S 封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）

> 來源：`tools/re/tcp_layouts.json`（`sub_C6E600` 主通道 950 筆發送紀錄／684 個發送函式，`sub_C6E8E0` 觀察者通道 4 筆發送紀錄／4 個發送函式；合計 954 筆發送紀錄）。
> 長度為 payload 位元組數（**不含** 8-byte `CTCPPacketCoder` 標頭；線上不會出現額外 5-byte composer 標頭）。
> 多個長度代表不同發送點或不同條件分支；`動態` 代表含 `strlen`/迴圈計數之可變長封包。所有靜態長度皆通過 `0 <= len <= 65535` 檢查。

- 數字常數 PID key：**414**；numeric-key 發送紀錄：**950**；另有 **4 個 `var:` key／4 筆變數 PID 發送紀錄**；合計 **954** 筆。
- `32118` 是 `sub_C6E650` 的 TCP 發送失敗回報，**不在 `tcp_layouts.json["c2s"]` 的 4 個 `var:` key 或本附錄 954 筆中**。
- 靜態長度發送紀錄：**825 / 954**（其餘含動態游標差分或可變長來源；loop write 的重複次數／stride 在欄位摘要中標示）
- 與 inventory 的逐發送點長度對帳：先前已有整數長度的 **805** 筆全數 **805/805** 相符；loop-aware analyzer 另解出 **20** 筆，故合計 825 筆靜態長度、129 筆仍為 symbolic/non-static；長度矛盾 **0**、先前靜態但現未解 **0**。更早的 **813** 是以 `(function, PID, len_raw)` 做重複鍵 Cartesian 比對的錯誤計數（兩組重複 sender sites 多算 8 次），不是一致紀錄數；現以 channel、raw PID/length、buffer stack offset/raw expression 建立一對一 identity。
- 非靜態／symbolic 長度發送紀錄：**129 / 954**；其中 PID `6330/6343/6345` 共 **54** 筆（各 18/18/18 筆、共用 18 個 sender functions）已逐 source 對帳：`6330` 的 `v13==1` 為 **16/17B**，`6343` 的 `v13==2` 與 `6345` 的 `v13==4` 均為 **15/16B**（`v5==1` 時加尾端 u8）。其餘 **75** 筆均逐一核對 sender source 的分支、cursor formula 與 caller 索引（無 direct caller 的 virtual callback 仍不據此推定不可達），涵蓋 **33 個數字 PID key 與 2 個 `var:` key**；其中既有 PID `6035/6038/6310/6382` 的 **23** 筆與本輪新增 **52** 筆。所有 **129** 筆 symbolic/non-static records 均有 source-review coverage；未覆核 **0** 筆。保留每筆原有 symbolic expression；已核分支大小仍不等於單一固定封包長度、runtime reachability 或 server contract。

## 其他 / 變數 PID 轉發

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `var:00647D60` | 4 | `0x00647D60` (L299140) | +0[4]=Src |  | 變數 PID 轉發（P2P/replay/observer relay） | 部分 |
| `var:00836BF0` | 4 | `0x00836BF0` (L511955) | +0[4]=Src |  | 變數 PID 轉發（P2P/replay/observer relay） | 部分 |
| `var:009898B0` | 動態 (`&v5[v15 - 2] - v5`) | `0x009898B0` (L668149) | +0[dyn(v15 - 2)]=Src |  | `009898B0` client-source sender has dynamic PID local `v8`; only `v12==7 && v15>=2` copies `v15-2` bytes and sends under the `v8` PID expression. The caller index is empty; this does not prove unreachability or a server relay contract. | 部分 |
| `var:00A28000` | 動態 (`&v5[v15 - 2] - v5`) | `0x00A28000` (L743399) | +0[dyn(v15 - 2)]=Src |  | `00A28000` is a separate virtual Game client-source callback with dynamic PID local `v8`; only `v12==7 && v15>=2` copies `v15-2` bytes and sends under the `v8` PID expression. No runtime reachability or server relay semantics are inferred. | 部分 |

## 0 段

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `2` | 0 | `0x00693B40` (L330185) | （無 stack 寫入／直接轉發） | sprite_observer_camera_guide<br>button_replay_start<br>button_replay_stop | C->S 內部 UI 觸發（replay/observer camera guide 字串） | 部分 |

## 登入、二階段認證、入場（1003..1504）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `1003` | 176, 226, 246 | `0x005F5330` (L261502)<br>`0x00623490` (L282583)<br>（共 9 處） | +0[41]=Src<br>+45[21]=(char *)Src + 2448<br>+70[15]=(const void *)(v10 + 1<br>+85[33]=(char *)Src + 41<br>+118[33]=(char *)Src + 2197<br>+151[37]=(char *)Src + 111<br>+188[17]=v11<br>+205[16]=v5<br>…共10欄 |  | C->S 登入（sub_7117B0/5F5330：246B；@0 acct[41], @70 char_name[15], @85 pw[33], @151 ticket37[37], @188 ver[16], @205 local_ip[16], @225 session_token[21]；M-14 `register` 模式首次登入以 PBKDF2-HMAC-SHA256 綁定 @85 密碼，之後密碼錯誤回 1004(-3)；P1-A 起每次密碼登入輪替 ticket37+session_token 並清除舊 redirect，僅攜帶 ticket/token 才走 Slot B/C interlock，純密碼不搶 redirect F-17/F-29） | 已驗證 |
| `1023` | 160, 230, 232 | `0x005F5330` (L261502)<br>`0x00623490` (L282583)<br>（共 9 處） | +0[41]=Src<br>+45[21]=(char *)Src + 2448<br>+70[15]=(const void *)(v10 + 1<br>+85[33]=(char *)Src + 41<br>+118[33]=(char *)Src + 2197<br>+151[37]=(char *)Src + 111<br>+188[17]=v11<br>+205[4]=v8<br>…共9欄 |  | C->S 回 Slot A 重連（sub_7117B0 a2=0：230B；@209 session_token[21]，其餘同 1003 前 205B；P1-A 起 redirect 過期後僅認當次 session_token 不認舊 ticket37，且入口即 refresh_acl 查停權 F-17/F-25） | 已驗證 |
| `1031` | 172 | `0x005FC500` (L265156)<br>`0x00620B10` (L281396)<br>（共 3 處） | +4[41]=v3 |  | C->S Slot C 換服重認證（172B；已核可達 sender `005FC500`/`00620B10`/`00A71F70` 均在 `m_Hsserverinterlock` 路徑組包；Channel/VSLobby 的 `6082` handler 分別經 `620760→6208C0→620B10`、`A60CD0→A72F90→A71F70`。`A8DCE0` 也呼叫 `A71F70`，但 `show.py` direct callers=0；以 `pe.SECTIONS` 正確映射的全部 raw-backed PE sections 未找到其 VA `00A8DCE0`／RVA `0068DCE0` 指標，`.text` 無 E8/E9 rel32 CALL/JMP 指向該入口；`vtable.py` 抽出的 569 張 RTTI vtable 也無此 entry。這只排除上述靜態引用型態，計算／runtime dispatch 未排除，執行可達性未證。Server 僅對 fresh connection 上通過 redirect/current-ticket 驗證的 Slot C re-auth 回 `1024`；已綁定 session 的 `1031` 忽略，不建角、不送 `1032`。真實創角只走 M-16 `8716/8051/8043/8036/6201`。 | 部分 |
| `1504` | 0 | `0x00602FC0` (L268407) | （無 stack 寫入／直接轉發） |  | C->S 入場/認證相關請求（len=0） | 部分 |

## 大廳 / 房間列表 / 邀請 / 錦標賽邀請（30xx..35xx）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `3001` | 動態 (`(char *)(v9 + 1) - (char *)v11`) | `0x00713560` (L386659)<br>`0x00713B10` (L386825) | +8[4]=a3<br>+8[4]=v8<br>+8[4]=v7<br>+8[4]=a3<br>+8[4]=v6 | button_Filter_new | Client source only: `sub_713560` / `sub_713B10` branch on list selectors and `button_Filter_new`; the two cursor paths keep separate symbolic expressions, with source-local branch-dependent stack endpoints. No runtime reachability or server response/contract is inferred. | 部分 |
| `3003` | 0, 4, 8 | `0x0060A9C0` (L271859)<br>`0x0060AD60` (L271957)<br>（共 6 處） | +0[4]=2 | ui_popup_invite.bml<br>button_userview_radio<br>button_dropdown_groupbattleoption | C->S 邀請球局回覆（ui_pop_invite） | 部分 |
| `3005` | 74 + 動態 (`(char *)(v7 + 1) - v8`) | `0x00655180` (L305092)<br>`0x007121C0` (L386281)<br>（共 3 處） | +0[4]=0<br>+8[33]=a1<br>+41[17]=a2<br>+66[1]=a5 |  | Three client templates: `00655180` and `007125E0` copy the 33B/17B name fields plus dword fields; `007121C0` keeps an optional trailing byte gated by `byte_11B6A99`. Keep its cursor formula symbolic; these source writes do not establish runtime reachability or a server contract. | 部分 |
| `3007` | 14, 20 | `0x00648920` (L299344)<br>`0x0069F880` (L336127)<br>（共 4 處） | +12[1]=-1<br>+13[1]=-1 |  | C->S 新版列表建立／雙擊進房（sub_7127C0 ← 706C00：20B `<5i {club_tab, is_create, room_no, -1, -1}>`；a2=-1 為 create（flag=1, room_no=-1），雙擊以 is_create=0/room_no 傳房號；R14 → 3008，成功不經 8006） | 已驗證 |
| `3015` | 8 | `0x0089E960` (L558443) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `3407` | 4 | `0x00727FB0` (L395202)<br>`0x0072BBB0` (L396750) | +0[4]=*((_DWORD *)v44 + 113) | T_MSG_HS_011="執行情報錯誤, 結束遊戲."<br>T_MSG_NET_031="版本確認正確"<br>ui_pop_login.bml | C->S 版本檔案 MD5 client value（4B：startup `sub_727FB0` sends `Login+452`，post-3408 `sub_72BBB0` sends locally matched count）；server 僅記錄、不獨立驗證 | 已驗證 |
| `3450` | 1 | `0x00709BA0` (L382669) | +0[1]=Src + 1 |  | C->S 新版大廳 3002 frame acknowledgement（**1B `{u8 kind+1}`**，sub_709BA0；每收到一個 S->C 3002 begin/upsert/remove/end 後送出；**fire-and-forget，無 S2C 回包**；R14 僅記錄不回覆） | 已驗證 |
| `3460` | 1 | `0x00648260` (L299251)<br>`0x00709D20` (L382696)<br>（共 3 處） | +0[1]=1 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `3501` | 4 | `0x00901440` (L603294)<br>`0x009031D0` (L604089) | +0[4]=Src | button_groupbattleinfo_close<br>button_groupbattle_list<br>button_groupbattle_result | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `3503` | 4 | `0x006254E0` (L283342)<br>`0x008FB9A0` (L600740) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `3505` | 4 | `0x006255B0` (L283362)<br>`0x00722E10` (L392789)<br>（共 4 處） | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `3507` | 8 | `0x008FB890` (L600717) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `3509` | 0 | `0x008FB730` (L600681) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `3511` | 0 | `0x008FB7E0` (L600699) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |

## 房間前置 / 狀態（40xx..41xx）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `4001` | 8 | `0x005E0FA0` (L250659)<br>`0x008043B0` (L490711)<br>（共 4 處） | （無 stack 寫入／直接轉發） | button_option<br>button_exit<br>button_teamchange | C->S 離開房間回大廳（8B {is_mode5, 0}，Room 8123D0 / Result button_golobby 8043B0 L490726 / **Game button_exit 934870 L628520 送 {1,0}**）→ 統一回 **S->C 4002{0}**（Room 與 Game 皆有 handler，F-36） | 已驗證 |
| `4003` | 15, 19 | `0x006B2D10` (L344910)<br>`0x00825E40` (L504648)<br>（共 4 處） | +0[15]=v11 + 3 | button_chat_tab_room<br>T_MSG_CHAT_003="您已重複輸入達5次，請稍候再輸入"<br>T_MSG_CLUB_038="正在尋找對手隊伍。" | Room `/invite` at `sub_825E40` L506129 is 19B `{i32 mode @0, char[15] target @4}` with sender values 0/1/2; the local route degrades it to a `5002` whisper. PID 4003 also has distinct 15B and other 19B sender records (including mode 4); their semantics are not inferred or routed as this slash command. | 部分 |
| `4005` | 15 | `0x00830090` (L509200)<br>`0x00A86800` (L785976) | +0[15]=Destination |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `4015` | 0 | `0x00A2C7F0` (L745254) | （無 stack 寫入／直接轉發） |  | C->S 球局內投票/MVP 請求（0B，4D1C40 L118665→A2C7F0 L745254，僅 mgr+4740==0；鎖定 +2357 等待 4016 解鎖） | 已驗證 |
| `4017` | 15 | `0x00A48D70` (L757555) | +0[15]=Buffer |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `4129` | 0 | `0x00693B40` (L330185) | （無 stack 寫入／直接轉發） | sprite_observer_camera_guide<br>button_replay_start<br>button_replay_stop | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `4131` | 0 | `0x00A48EB0` (L757582) | （無 stack 寫入／直接轉發） |  | C->S Host state-4 查詢（0B，A48EB0 L757997）→ S->C 4132{i32 0}（0 為 no-op） | 已驗證 |

## 好友、紙條、邀請、社交（50xx..55xx）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `5001` | 8 + 動態 (`(_BYTE *)v5 + v7 + 1 - (_BYTE *)`) | `0x005E8D70` (L255233)<br>`0x0069C790` (L334648)<br>（共 8 處） | +0[4]=Src<br>+4[15]=a3 |  | C->S has 8 send sites with distinct wrappers: common text layouts count bytes before NUL; `8A8E60→8A8EC0` Tournament types 4/7/12 count the NUL; `69C790` emits fixed 8B type 6/13 control data. `5E8D70`/`6A3150` direct callers supply the optional 15B target only for type 3. Server tags and drops the unsupported Tournament variant to prevent numeric-type cross-routing. Static caller/layout evidence is not runtime reachability or a server contract; see 06章. | 部分 |
| `5031` | 120 | `0x005E8BC0` (L255203) | +0[15]=(const void *)(v5 + 40 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `5033` | 0, 4 | `0x005E9060` (L255297)<br>`0x00693B40` (L330185) | +0[4]=Src | sprite_observer_camera_guide<br>button_replay_start<br>button_replay_stop | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `5041` | 0 | `0x0068E700` (L327923)<br>`0x00721C60` (L392226) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `5043` | 0 | `0x00746100` (L408766) | （無 stack 寫入／直接轉發） | button_itemshop<br>button_myitem<br>button_item_prev | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `5060` | 8 | `0x0074EDD0` (L412214)<br>`0x0082DBC0` (L508300)<br>（共 5 處） | （無 stack 寫入／直接轉發） | T_INFO_CHANGE_CHARACTER_06="此物品為特殊角色專用道具。"<br>start.log<br>T_MSG_MENTOR_001="MENTOR_001" | C->S Room quick-inventory/MyItemShop apply（**8B `<2i {op, arg}>`**，sub_74EDD0 L412329..412341；op=0 穿上、op=1 脫下；房內快捷背包僅允許裝卸，非出售；比賽／交握中拒絕；→ S->C 5061 chain，Room 以 `6017 op=1` 刷新外觀；R14） | 已驗證 |
| `5201` | 0 | `0x006245F0` (L282992) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `5315` | 4 | `0x00714E00` (L387366)<br>`0x00AB39D0` (L806150) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `5316` | 0 | `0x00714D50` (L387348)<br>`0x00AB3920` (L806132) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `5318` | 0 | `0x0044AD60` (L60038) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `5503` | 15 | `0x00702D30` (L379161)<br>`0x00825E40` (L504648)<br>（共 3 處） | +0[15]=v477 | button_chat_tab_lobby<br>T_MSG_CHAT_003="您已重複輸入達5次，請稍候再輸入"<br>button_chat_all | C->S /kick（15B char[15] target）：**Room** 825E40 L506192 限房長 → 廣播 S->C 4006；**Lobby** 702D30 L380982 限 GM/PCBang（本地查 sub_445880()[63]）→ 伺服器驗 GM 後系統提示＋斷線（**Lobby 無 4006 handler**，F-38 前曾被 STAGE_ALLOW 誤丟） | 已驗證 |
| `5505` | 17 | `0x00702D30` (L379161) | +0[17]=v499 | button_chat_tab_lobby<br>T_MSG_CHAT_003="您已重複輸入達5次，請稍候再輸入"<br>button_chat_all | C->S 聊天 /changeentrancepw 修改入場／房間密碼（**17B char[17]**，702D30 L380468；R13 F-27 已實作：房長限定且未開局，成功改密碼並播 6054＋大廳 8002(2) 後回 5506{1}，非房長／比賽中回 5506{0}）→ S->C 5506 | 已驗證 |
| `5507` | 0 | `0x00702D30` (L379161) | （無 stack 寫入／直接轉發） | button_chat_tab_lobby<br>T_MSG_CHAT_003="您已重複輸入達5次，請稍候再輸入"<br>button_chat_all | C->S GM 聊天 /kickall（**0B**，702D30 L380184–380191，需 dword_11B68EC!=0；P1-A 起 fs_server `_is_gm()` 驗權，GM 踢同頻道所有非 GM 連線並回 5508{1}，非 GM 回 5508{0}+系統提示 F-27）→ S->C 5508 | 已驗證 |
| `5509` | 動態 (`&v34[Src + 1] - v33`) | `0x006111E0` (L274713) | +0[21]=Destination<br>+23[dyn(Src + 1)]=Str | button_ok<br>T_MSG_FRIEND_014="請輸入您要傳送的簡訊內容！"<br>T_MSG_FRIEND_015="請輸入簡訊的標題！" | `006111E0` sends from the `button_ok` path only after title/message checks; source truncates title to 20 bytes and message to 256 bytes, then appends the message length and NUL-terminated text. The layout remains `24+Src`; no reply semantics or fixed contract is inferred from this client sender. | 部分 |

## 角色、頻道、房間、聊天、道具/技能/球團同步（60xx..69xx，數量最多）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `6006` | 4 | `0x007120E0` (L386261) | +0[4]=0 |  | C->S 4B {i32 0}（7120E0；非角色列表，角色槽走 6134/6099） | 已驗證 |
| `6008` | 4 | `0x006233C0` (L282563)<br>`0x00631400` (L289641) | +0[4]=Src |  | C->S 請求頻道列表（4B {i32 tab}，631400；由 ChannelList OnShow 631060 / 分頁 632B60 發送 → S->C 6007） | 已驗證 |
| `6010` | 21 | `0x00623930` (L282650)<br>`0x00623A30` (L282673)<br>（共 4 處） | +4[17]=v6 |  | C->S 進入頻道請求（21B `{i32 channel_id @0, 17B tail}`；四個 client sender `00623930/00623A30/00631E60/006320D0` 均組 21B，但 tail 有清零與複製 caller bytes 等不同路徑；Channel enter path 回 S2C 6009；P1-A 起須已登入、有角色且 refresh_acl 未停權，否則拒絕/回 -2；未知頻道 -2、關閉 -30、等級不符 -23、人滿 -1 F-17/F-25/F-32） | 已驗證 |
| `6012` | 4 | `0x006DB7A0` (L362009)<br>`0x00714EF0` (L387388)<br>（共 5 處） | +0[4]=Src | T_MSG_MATCH_007="位置變更為%s " | C->S 請求本人完整角色同步（4B {i32 0}；Lobby OnInit 6EE640 L370558 → S->C 6011(@0==1)；ItemShop 6DB7A0 購買/職業變更後亦重送刷新） | 已驗證 |
| `6016` | 4 | `0x00711D60` (L386182) | +0[4]=0 |  | C->S 請求大廳玩家列表（{u32 0} 4B，711D60） | 已驗證 |
| `6018` | 4 | `0x00811900` (L496083)<br>`0x00AAE060` (L803341) | +0[4]=0 |  | C->S Room OnInit 請求房間名單（4B {i32 0}，806050→811900 → S->C 8024/6041/6033/6017） | 已驗證 |
| `6020` | 4 | `0x008120C0` (L496288) | +0[4]=Src |  | C->S 房間換隊請求（4B {i32 team}，8120C0 → S->C 6021 + 6017 op=2） | 已驗證 |
| `6022` | 4 | `0x00812240` (L496326)<br>`0x008BC4A0` (L572292)<br>（共 4 處） | +0[4]=Src |  | C->S 開始遊戲請求（4B {i32 0}，812240(1)；伺服器執行 32100→32101→32102→32103→32110/32106→32107→[32108→32109]→[必要時 UDP relay 重打洞]→Host 32112(@4=0)→32113→Client 32114→32115 全員就緒後才回 6025{0}；--no-p2p-handshake 直接回 6025；拒絕開局回房內 5002 type=9＋**6025{-8}**（無彈窗解鎖 Room+1853，F-33/F-41）；交握失敗/逾時回 5002＋**6025{-1 STUN/-2 無回應}** 解鎖（F-41）；比賽中 P2P Host 離開立即 end_room_game→8107 F-18） | 已驗證 |
| `6024` | 0 | `0x00A2AF90` (L744670) | （無 stack 寫入／直接轉發） |  | C->S Game OnInit 房間狀態查詢（0B，A2AF90 L744670；6025{0} 進場後 CLogicLayer_Game::A0B870 L731407 必定發送；客戶端無 S->C 6024 handler，伺服器僅記錄、不可重送 6025） | 已驗證 |
| `6028` | 12 | `0x00A489A0` (L757466) | （無 stack 寫入／直接轉發） |  | C->S Host 模式事件（**12B {i32 a, i32 b, i32 c}**，A489A0 L757448；mgr+4740==0 或規則==128 時送出；無 S2C 回覆） | 已驗證 |
| `6029` | 4 | `0x00A2BCC0` (L744979) | +0[4]=Src |  | C->S Game 模式事件（**4B {i32 code}**，A2BCC0 L744980；mgr+4740==0 或規則==16 時送出；無 S2C 回覆） | 已驗證 |
| `6031` | 4 | `0x006E9BA0` (L368410)<br>`0x008125D0` (L496411)<br>（共 3 處） | +0[4]=1 | st_cv_gamestart<br>cv_gamestart<br>T_MSG_LOAD_001="正在下載遊戲地圖..." | C->S 房間模式切換請求（4B {i32 1}，82DBC0 case 1；與 6032 搭配變更 1v1/2v2/3v3，僅房長） | 部分 |
| `6032` | 8, 16 | `0x008126A0` (L496431)<br>`0x008127A0` (L496452)<br>（共 3 處） | （無 stack 寫入／直接轉發） |  | C->S 房間人數/模式變更（16B {1, game_type(mgr+4740), sub_mode, max_players@12∈2/4/6}，82D530/8127A0；僅房長 → S->C 6033 + 8024 + 6017 op=2 + 8002(2)；R13 F-20 起持久保存 game_type(16→0)/sub_mode/max_players 並依序播 6033→8024） | 已驗證 |
| `6034` | 4 | `0x00811E20` (L496228)<br>`0x00AACCD0` (L802820) | +0[4]=0 |  | C->S Room OnInit 附帶請求（4B {i32 0}，811E20；客戶端無 6035 handler） | 已驗證 |
| `6035` | 動態 (`(char *)v5 - (char *)&v7`) | `0x00935240` (L628653) | +0[4]=Src<br>+4[4]×Src@8=*(_DWORD *)(a2 + 4 * i<br>+8[4]×Src@8=*(_DWORD *)(a3 + 4 * i |  | `button_teamchange_ok` sender `sub_935240`: cursor formula `4+8*count`; caller scans at most six combo slots, counts non-empty entries, but writes using each original slot index. This is client-source evidence only; sparse-slot semantics and server contract are not inferred. | 部分 |
| `6038` | 17 + 動態 (`v6 - (char *)&v7`) | `0x0045A560` (L66209)<br>`0x00469980` (L72956)<br>（共 27 處） | +0[2]=Src<br>+2[4]=a3 | button_chat_tab_lobby<br>T_MSG_CHAT_003="您已重複輸入達5次，請稍候再輸入"<br>T_MSG_CLUB_033="<公告> 沒有加入俱樂部" | Client source has 27 sender templates with distinct subtype-dependent writes: 10 fixed-source templates, 13 standard wrappers, 3 narrow wrappers, plus `sub_AFBBF0`; case-8 branches may send subtype 10 then original subtype 8. The source-backed size matrix is `0:17B`, `1:21/25B`, `5:21B`, `8:17B`, `10:17/21/25B`; field offsets vary by wrapper. The local server parser enforces these exact pairs and drops malformed/unknown layouts; nonzero-subtype server semantics remain unverified. Keep records separate and symbolic; no runtime reachability or reply contract is inferred. | 部分 |
| `6040` | 4 | `0x0082DAF0` (L508280) | +0[4]=Src |  | C->S 房長切換地圖**方向**（4B `{i32 dir}`，sub_82DAF0；button_map_left=-1/right=+1 L500701 → 循環地圖並廣播 S->C 6041{map_id}；0 不在客戶端 ±1 發送契約內，R14 嚴格忽略（不改圖、不回 6041／不廣播），F-20） | 已驗證 |
| `6044` | 8 | `0x00646280` (L298497)<br>`0x00713470` (L386638) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6046` | 4 | `0x00812240` (L496326)<br>`0x00AADED0` (L803299) | +0[4]=Src |  | C->S 練習暫停 button_gamepause（L504234）或彈窗取消（event 32, L508755）：sub_812240(0) 送 4B；**非開始遊戲**（開局為 sub_812240(1)→6022）；F-41 起若房長於 P2P 交握中送 6046 則中止交握並回 5002＋6025{-8} 解鎖） | 已驗證 |
| `6053` | 17 + 動態 (`(_BYTE *)v175 - v177`) | `0x0081BD40` (L500383)<br>`0x00A95C90` (L792775) | +8200[4]=sub_C3B7F0((_DWORD **)<br>+8208[strz]=v10<br>+8228[4]=-1<br>+8228[4]=1<br>+8228[4]=0<br>+8192[4]=0<br>+8196[4]=0<br>+0[17]=Destination<br>…共9欄 | button_icon_goback<br>button_icon_gomain<br>T_MSG_CLUB_040="只有加入球隊才可以進入球隊頻道。請加入球隊。" | `0081BD40` is a Room virtual callback for `button_change_pass`: it compares the edited text with the stored text, copies the 17B local text array, and appends one dword only when `v75[307]` is 0 or 5. This describes the client cursor branch only; retain the symbolic formula and do not infer runtime reachability or server reply semantics. | 部分 |
| `6058` | 0 | `0x007F7BF0` (L485780) | （無 stack 寫入／直接轉發） | button_quickstart | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6061` | 4 | `0x00457080` (L64749)<br>`0x00463520` (L70307)<br>（共 10 處） | +0[4]=1 | button_skill<br>button_myitem<br>T_MSG_MENTOR_001="MENTOR_001" | C->S 切換道具商城層（4B {i32 target}：0=ItemShop(15)、1=MyItemShop(16)，Lobby 6FCCB0）→ S->C 6062{0}＋6011（ItemShop 再推 6096）；R13 F-19/M-11：先撤大廳 3D 頭像，允許 Lobby↔ItemShop↔MyItemShop 直切（_LOBBY_OR_SHOP） | 已驗證 |
| `6063` | 4 | `0x006DB870` (L362029)<br>`0x0074C250` (L411337)<br>（共 3 處） | +0[4]=0 |  | C->S 離開商城／技能層返回大廳（4B {i32 0}）→ S->C 6064{0}＋6011，R13 F-19/F-37 起重掛大廳頭像（op=3＋完整 op=1） | 已驗證 |
| `6065` | 8, 12 | `0x006BCD20` (L349152)<br>`0x00725140` (L393744)<br>（共 5 處） | +0[12]=memset(0) | button_ok<br>button_cancel<br>button_exit | C->S 我的道具分頁請求（12B {i32 kind, i32 page, i32 0}；每頁 15 筆）→ S->C 6066 | 已驗證 |
| `6067` | 12 | `0x00643C50` (L297536)<br>`0x006DB690` (L361987)<br>（共 4 處） | （無 stack 寫入／直接轉發） |  | C->S 請求商城商品清單（12B {i32 gender(0男/1女), i32 kind(預設12), i32 0}；Lobby OnInit 6EE640 亦送）→ S->C 6068 三段流 | 已驗證 |
| `6069` | 8, 12, 16, 20, 24 + 動態 (`(char *)&v9[i] - (char *)v6`) | `0x0045AF10` (L66575)<br>`0x004658E0` (L71225)<br>（共 22 處） | +0[4]=*(_QWORD *)(v25 + 285)<br>+12[1]=*((_BYTE *)v25 + 1468)<br>+17[dyn(4 * (_DW]=v25 + 343<br>+17 + 4*v25[341][15]=(char *)v25 + 999<br>+32 + 4*v25[341][21]=(char *)v25 + 1014<br>+53 + 4*v25[341][2]=*((_WORD *)v25 + 478)<br>+55 + 4*v25[341][dyn(*((__int]=(char *)v25 + 1055 | button_itemselet_radio<br>button_buy<br>button_formation | Three symbolic client templates are not one schema: `006CC280` writes a three-dword prefix, byte, count, and up to 12 scanned dwords (`17+4*i`); virtual PopupPresent `button_ok` senders `007BAC50`/`00B07BA0` copy count×4B, 15B, 21B, a 16-bit length, and that many bytes (`55+4*N+L`). `callers_1=[]` for the virtual callbacks is not proof of unreachability; no server reply/contract is inferred. | 部分 |
| `6073` | 4 | `0x00456890` (L64575)<br>`0x00462BE0` (L70080)<br>（共 6 處） | +0[4]=0 | button_vslobby<br>button_view_male_item<br>button_view_female_item | C->S 非送禮請求：7 筆靜態 sender records 均送 **4B `{i32 0}`**；可見於 `button_lobby_characterinfo_original`、`button_item_restore`、`button_original` 等 item UI 分支。不可與 `6093→6094→6079{3}` 的送禮對象／PopupPresent 路由混為一談 | 結構已抽出 |
| `6078` | 4 | `0x005F5210` (L261482) | +0[4]=0 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6079` | 8, 12 | `0x006CA430` (L354586)<br>`0x006DCC60` (L362548)<br>（共 3 處） | （無 stack 寫入／直接轉發） | T_MSG_WEBITEM_001="WEBITEM_001"<br>T_MSG_ITEM_046="球隊物品必須要有加入球隊才可購買"<br>T_MSG_ITEM_006="性別不符，無法試穿。 " | C->S 多用途 popup query：ItemShop 自購 `op=2\|8` 為 8B `{op, item_code}`（`sub_6CA430`；`CInterfaceLayer_Item` 另有 8B 呼叫點）；**送禮分支是另一筆 12B `{3, dword, dword}`**，只由 ItemShop `sub_6DCC60` 的 `6094` status=0 分支發送。ItemShop `6080` reader `sub_6D5020` 將 op=3 路由至 PopupPresent UI；這是 client UI flow，不代表 server 已支援交易。server `on_6079` 僅處理 op=2/8 | 已驗證 |
| `6081` | 4 | `0x005E9510` (L255443) | +0[4]=0 | T_MSG_ERROR_001="ERROR_001" | C->S 確認換服（{u32 0} 4B，由 S->C 6122{u32 1} 觸發 5E9510） | 已驗證 |
| `6085` | 4 | `0x00A48800` (L757421) | +0[4]=Src |  | C->S Host 每節開球亂數種子（**4B {u32 seed}**，A48800 L757422：srand(seed)、寫 dword_11B6078 並隨 P2P 6602 @8 廣播；伺服器記錄即可） | 已驗證 |
| `6089` | 4 | `0x0083B7C0` (L513894) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6093` | 15 | `0x007BF320` (L459983) | +0[15]=Destination |  | C->S ItemShop 送禮對象查詢：`sub_7BF320` 從 `textinput_charid` 複製固定 **15B char[15]** 到 payload；→ S2C 6094。Server 無 `on_6093` handler | 結構已抽出 |
| `6095` | 0 | `0x0045F6D0` (L68829)<br>`0x006C7E90` (L353746) | （無 stack 寫入／直接轉發） | ui_specialclothesshop.bml<br>ui_userinfo_item.bml<br>ui_icon_button.bml | C->S ItemShop OnInit 請求已購標記（0B）→ S->C 6096 | 已驗證 |
| `6099` | 4 | `0x0061E7A0` (L280418) | +0[4]=Src |  | C->S 請求角色槽資料（4B {i32 req_slot}，首次 -1，之後 next_slot-1；61E7A0 → S->C 6100，鏈式取滿 char_cnt 或 3 槽） | 已驗證 |
| `6101` | 4 | `0x00457080` (L64749)<br>`0x00463520` (L70307)<br>（共 10 處） | +0[4]=0 | button_skill<br>button_myitem<br>T_MSG_MENTOR_001="MENTOR_001" | C->S 切換技能商城層（4B {i32 0}；依 this+9480(1/2)→SkillShop(20)/MySkillShop(27)）→ S->C 6102 | 已驗證 |
| `6103` | 4 | `0x00763C20` (L420722)<br>`0x0085A560` (L527724) | +0[4]=0 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6105` | 8 | `0x0085A640` (L527744) | （無 stack 寫入／直接轉發） |  | C->S 技能商店分頁（8B {i32 kind, i32 page}；RE `sub_85CDE0` 的五個 radio 分支：前四項送 6105{kind=1..4}，第 5 個 ActionSlot 頁送 6880、不送 6105{5}；kind=5 僅保留伺服器空清單相容回覆，與 `6116.extra_slots` 購買無已證實關聯） | 已驗證 |
| `6107` | 12 | `0x0085A730` (L527765) | （無 stack 寫入／直接轉發） |  | C->S 購買技能（12B {i32 type, i32 id, i32 coin(0=BP,1=SP,2=獎盃)}）→ S->C 6108 | 已驗證 |
| `6113` | 0, 4 | `0x00763D00` (L420742)<br>`0x0085A840` (L527787) | +0[4]=Src |  | C->S 請求我的技能清單（4B {i32 kind}）→ S->C 6114 | 已驗證 |
| `6115` | 0, 4 | `0x00763DD0` (L420762)<br>`0x007AE380` (L452887)<br>（共 3 處） | +0[4]=Src | button_whole_choose<br>button_left<br>button_right | C->S 請求已裝技能槽（4B {i32 kind}）→ S->C 6116 | 已驗證 |
| `6117` | 8 | `0x00766960` (L421952) | +0[4]=*(_QWORD *)(this + 155 |  | C->S 裝備技能（8B {i32 type, i32 id}，766960）→ S->C 6118 | 已驗證 |
| `6119` | 8, 12 | `0x00766A90` (L421976) | （無 stack 寫入／直接轉發） |  | C->S 卸下技能（單卸 12B {type,0,id}／全卸 8B {kind,1}，766A90）→ S->C 6118＋補推 6116 | 已驗證 |
| `6121` | 0 | `0x005E9130` (L255317)<br>`0x00A72440` (L776598) | （無 stack 寫入／直接轉發） | T_MSG_TOURNAMENT_014="現在參加錦標賽中. 無法使用該功能."<br>T_MSG_TOURNAMENT_016="現在參加錦標賽中. 要取消參加錦標賽嗎?"<br>T_MSG_LEAGUE_012="因職業不符合，無法入場" | C->S 請求離開目前伺服器準備轉址（0B，5E9130） | 已驗證 |
| `6123` | 15 | `0x00751F10` (L413560) | +0[15]=Source |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6125` | 4 | `0x00746100` (L408766)<br>`0x00751F10` (L413560) | +0[4]=*(_DWORD *)(v138 + 24) | button_itemshop<br>button_myitem<br>button_item_prev | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6127` | 8 | `0x00751F10` (L413560) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6129` | 19 | `0x00751F10` (L413560) | +4[15]=Source |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6131` | 15 | `0x0083BCF0` (L514042) | +0[15]=Destination |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6133` | 15 | `0x0082DBC0` (L508300)<br>`0x00A91D30` (L790959) | +0[15]=(char *)v23 + 1703 | start.log<br>T_MSG_MENTOR_001="MENTOR_001"<br>T_MSG_MATCH_067="比賽失敗正重新進行。取消設定為迴避隊，才有辦法更快進行對戰。" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6134` | 0 | `0x0061E480` (L280345) | （無 stack 寫入／直接轉發） |  | C->S Channel OnShow 請求角色槽摘要（0B，6125F0→61E480 → S->C 6135） | 已驗證 |
| `6141` | 4 | `0x00823C60` (L503856)<br>`0x008B8760` (L570371)<br>（共 4 處） | +0[4]=0 | button_teamchange<br>button_gamestart<br>button_Ready | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6143` | 動態 (`(_BYTE *)v77 - &v83`) | `0x0082DBC0` (L508300)<br>`0x008B66C0` (L569556)<br>（共 4 處） | +8200[36]=memset(-1)<br>+8248[4]=0<br>+0[1]=v78<br>+1[2]×v78@10=*((_WORD *)&v85[1] + j<br>+3[4]×v78@10=v82[j]<br>+7[4]×v78@10=v79[j]<br>+1 + 10*v78[1]=v81<br>+2 + 10*v78[4]×v81@4=v85[m + 10] | start.log<br>T_MSG_MENTOR_001="MENTOR_001" | Four client sender paths retain their distinct count variables: three case-24 writers use a 2-byte prefix plus nested count-driven 4B/10B rows; `00AAC7D0` is reached through `00A91D30` case 24 and its 10B row writes 2B, 4B, then 4B. Preserve the formulas and loop values; no common fixed length, count bound, reachability, or server contract is inferred. | 部分 |
| `6145` | 0, 4 | `0x008B8760` (L570371)<br>`0x008C9120` (L578273)<br>（共 3 處） | +0[4]=0 | button_back<br>button_skillbag<br>button_quickinventory | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6147` | 動態 (`(_BYTE *)v62 - v69`) | `0x0082DBC0` (L508300)<br>`0x008B66C0` (L569556)<br>（共 3 處） | +0[1]×2@None=v63[n]<br>+1[2]×2@None=v64[n]<br>+3[1]×(__int16)v64[n]@1×2@None=*((_BYTE *)&v72[13 * n | start.log<br>T_MSG_MENTOR_001="MENTOR_001" | Three case-25 client templates iterate signed 16-bit counts and skip zero/negative-one entries; `0082DBC0` additionally gates its branch on `a2>900`, while the other two inspect two entries and may append a byte. Keep each cursor symbolic; source does not prove a count bound, runtime reachability, or server contract. | 部分 |
| `6149` | 4 | `0x00745EF0` (L408708) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6151` | 4 | `0x00457080` (L64749)<br>`0x00463520` (L70307)<br>（共 14 處） | +0[4]=0 | button_skill<br>button_myitem<br>T_MSG_MENTOR_001="MENTOR_001" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6153` | 16 | `0x007DEBA0` (L474305)<br>`0x007E0390` (L475094)<br>（共 4 處） | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6157` | 19 | `0x007D4F70` (L469515)<br>`0x007DED10` (L474331)<br>（共 5 處） | +4[15]=a1 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6159` | 4 | `0x007D4E90` (L469495) | +0[4]=0 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6161` | 8 | `0x007D9860` (L472063) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6163` | 17 | `0x007D9950` (L472084) | +0[17]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6165` | 0 | `0x0072E480` (L397930) | （無 stack 寫入／直接轉發） | ui_myclub.bml<br>ui_club_manage_button.bml<br>mission_icon6.bml | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6167` | 0 | `0x006383C0` (L292588)<br>`0x00641790` (L296655)<br>（共 3 處） | （無 stack 寫入／直接轉發） | T_MSG_CLUB_006="已成功加入%s球隊"<br>button_myclub<br>T_MSG_CLUB_007="已向%s球隊提出加入申請了" | C->S 請求師徒資訊（Lobby OnInit 6EE640 L370564 無條件送 0B → S->C 6168；另有 Club 相關發送點） | 已驗證 |
| `6173` | 33 | `0x0081BD40` (L500383) | +0[33]=Str2 | button_icon_goback<br>button_icon_gomain<br>T_MSG_CLUB_040="只有加入球隊才可以進入球隊頻道。請加入球隊。" | C->S 房長修改房名（33B char[33]，81BD40 L501110 → S->C 6176 + 8002(2)） | 已驗證 |
| `6175` | 33 | `0x0081BD40` (L500383) | +0[33]=Str | button_icon_goback<br>button_icon_gomain<br>T_MSG_CLUB_040="只有加入球隊才可以進入球隊頻道。請加入球隊。" | C->S 房長修改俱樂部/隊名（33B char[33]，L501045，需 mgr+4824!=0 → S->C 6174） | 已驗證 |
| `6185` | 4 | `0x00837080` (L512091)<br>`0x00AAF720` (L804020) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6197` | 4 | `0x00979240` (L661558)<br>`0x00986C80` (L666943)<br>（共 4 處） | +0[4]=0 |  | C->S 球局內 60 秒 keepalive（4B {i32 0}，CLogicLayer_Game::A15760 L736140 每累積 60s 發送；無需回覆） | 已驗證 |
| `6200` | 0 | `0x005EC450` (L257214)<br>`0x00A2B4C0` (L744789)<br>（共 3 處） | （無 stack 寫入／直接轉發） |  | C->S 結算完成／請求回房（**0B**，Host state 13→14 A47E60 L757130；Result `button_goroom`／逾時 sub_5EC450 L257215；客戶端無 S2C 6201 handler，全員送達後伺服器以 8107 帶回房） | 已驗證 |
| `6201` | 8 | `0x00663280` (L311252)<br>`0x00671560` (L317156)<br>（共 3 處） | （無 stack 寫入／直接轉發） | button_character_top_charactertype_left<br>button_character_top_charactertype_right<br>button_character_top_skincolor_left | C->S 特殊隊伍／ChangeAvatar 創角提交（**8B {mgr+6684 team, this+452 mode}**，663280 L311575 / 671560 / 672A00；**無 S2C 6202 handler**，改由 **S->C 8037{2,rc}** 回覆；R13 M-16 已實作） | 已驗證 |
| `6205` | 2, 4 | `0x00623E10` (L282760)<br>`0x0079DD80` (L445880) | +0[2]=Src | button_option_tab | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6211` | 動態 (`&v91[v4 + 1] - v94`) | `0x00618C30` (L278289) | +8211[1]=*(_BYTE *)a3<br>+8196[4]=0<br>+8200[4]=0<br>+0[strz]=Destination | T_MSG_CHAR_011="會員帳號僅能輸入7個字"<br>T_MSG_CHAR_031="發生不可知的錯誤."<br>T_MSG_DEL_CONFIRM_01="DEL_CONFIRM_01" | `00618C30` Channel virtual handler case 28 is gated by `dword_11B68BC` and a nonzero input byte; it selects a local row using a 396-byte source stride, copies a string, and sends via `&v91[v4+1]-v94`. No direct caller was found in the indexed source; do not infer runtime reachability, reply semantics, or a fixed contract. | 部分 |
| `6213` | 8 | `0x0073F650` (L405056) | +0[4]=v33 |  | C->S MyItemShop item-lock（**8B `<2i {uid,item_code}>`**；MyItemShop/Room quick-bag command 28 確認後送出；server 驗證目前角色持有相符道具後 one-way lock 並持久化，回 S->C 6214{0}；重複有效請求亦成功，uid/code 不符或不存在則拒絕） | 已驗證 |
| `6221` | 0 | `0x005E9460` (L255425) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6305` | 1 | `0x007B0350` (L453623) | +0[1]=v69 | button_view_radio<br>T_MSG_ITEM_039="禮物箱已滿。請先清空裡物箱後才可在接受禮物"<br>button_receive_gift | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6307` | 1 | `0x007AB0D0` (L451805)<br>`0x007AE380` (L452887)<br>（共 3 處） | +0[1]=v167 | button_receive_gift<br>button_message_reply<br>button_stinvite_ok | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6309` | 1 | `0x007AE380` (L452887) | +0[1]=v114 | button_whole_choose<br>button_left<br>button_right | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6310` | 動態 (`(_BYTE *)v37 - v42`) | `0x0065C2F0` (L308384)<br>`0x00732EC0` (L399938)<br>（共 3 處） | +1[15]=v50<br>+16[21]=Destination<br>+39[dyn(v45 + 1)]=Str | T_MSG_CLUB_024="加入確認失敗"<br>T_MSG_CLUB_011="若刪除球隊，剩餘的球隊物品會隨球隊一起消滅。您仍要刪除球隊嗎?"<br>T_INFO_DATA_133="公告" | Three client sender templates: two use switch cases 2/7 and a flag gate; `sub_7B6E10` uses `button_ok` with recipient/title/message checks. The source cursor is `40+message_len`; this is not a single fixed size, runtime reachability, or a server contract. | 部分 |
| `6316` | 動態 (`(_BYTE *)v154 - v156`) | `0x007AB0D0` (L451805)<br>`0x007AE380` (L452887) | +8207[1]=*(_BYTE *)a3<br>+8206[1]=*(_BYTE *)v165<br>+8219[1]=*(_BYTE *)v165<br>+8192[4]=0<br>+8200[4]=0<br>+2[1]×6@None=v163[n] | button_receive_gift<br>button_message_reply<br>button_stinvite_ok | Four symbolic client writes across `007AB0D0`/`007AE380`: case 4 filters up to six input bytes equal to 255; `button_del_choice` has separate state 2/1/0 paths that append selected-slot values. Keep all four cursor expressions distinct; `callers_1=[]` does not establish unreachability or server semantics. | 部分 |
| `6330` | 16B / 17B（v13==1 條件式） | `0x0045B170` (L66634)<br>`0x0063EEA0` (L295389)<br>（共 18 處） | +0[1]=v12（v13==1）<br>+1[15]=memcpy(this+offset)<br>+16[1]=u8(v8!=0)（v5==1） |  | C->S 未命名的條件式 client payload（18 個同構 sender）：外層 guard `v5!=0 \|\| v8!=0`；`v13==1` 時送前置 `v12`＋15B local buffer，長度 16B（`v5!=1`）或 17B（`v5==1`）；此分支另於 `v5==1` 時尾加 `u8(v8!=0)`。這是條件長度，不可壓成單一固定值；sender 欄位業務語義及 server contract 未證 | 部分 |
| `6335` | 15 | `0x00657690` (L305961)<br>`0x006F34B0` (L371880)<br>（共 6 處） | +0[15]=this + 640 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6343` | 15B / 16B（v13==2 條件式） | `0x0045B170` (L66634)<br>`0x0063EEA0` (L295389)<br>（共 18 處） | +0[15]=memcpy(this+offset)<br>+15[1]=u8(v8!=0)（v5==1） |  | C->S 未命名的條件式 client payload（同 6330 的 18 個 sender template）：`v13==2` 時送 15B local buffer，若 `v5==1` 再尾加 `u8(v8!=0)`，故長度 15B／16B；不替欄位命名、不推 server reply | 部分 |
| `6345` | 15B / 16B（v13==4 條件式） | `0x0045B170` (L66634)<br>`0x0063EEA0` (L295389)<br>（共 18 處） | +0[15]=memcpy(this+offset)<br>+15[1]=u8(v8!=0)（v5==1） |  | C->S 未命名的條件式 client payload（同 6330 的 18 個 sender template）：`v13==4` 時送 15B local buffer，若 `v5==1` 再尾加 `u8(v8!=0)`，故長度 15B／16B；不替欄位命名、不推 server reply | 部分 |
| `6347` | 15 | `0x00657690` (L305961)<br>`0x006F34B0` (L371880)<br>（共 6 處） | +0[15]=this + 640 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6349` | 15 | `0x00657690` (L305961)<br>`0x006F34B0` (L371880)<br>（共 6 處） | +0[15]=this + 640 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6351` | 20 | `0x006BCD20` (L349152) | （無 stack 寫入／直接轉發） | button_ok<br>button_cancel<br>button_exit | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6353` | 1 | `0x004592C0` (L65683)<br>`0x00719360` (L388862) | +0[1]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6355` | 0 | `0x004593D0` (L65706) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6357` | 4 | `0x0044C5E0` (L60738)<br>`0x0044F1D0` (L61287) | +0[4]=*(_DWORD *)(this + 192 | button_cardselect_radio | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6359` | 0 | `0x00459490` (L65731) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6361` | 4 | `0x006BCD20` (L349152) | （無 stack 寫入／直接轉發） | button_ok<br>button_cancel<br>button_exit | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6382` | 動態 (`&v9[v6] - (_BYTE *)&v8`) | `0x008D04B0` (L582115)<br>`0x00A67EC0` (L771611) | +0[2]=v6<br>+2[dyn(v6)]=v5 | T_MSG_HS_030="因外掛程序,結束遊戲.請與紅心辣椒客服中心聯繫." | Two client sender templates copy a u16 count followed by that many bytes (`2+count`) under a `dword_11B6844` gate. They invoke `sub_C6C387` (which calls callback operation 13); a nonzero result takes the `6387` send branch, while the zero-result branch calls `sub_C6E600(6382, ...)`. The count local source/bound is not visible in these senders. This does not establish runtime reachability, a server reply contract, or success/acceptance semantics. | 部分 |
| `6384` | 8 | `0x00A2F2D0` (L746433) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6385` | 0 | `0x00624070` (L282835)<br>`0x006AE6E0` (L343272)<br>（共 5 處） | （無 stack 寫入／直接轉發） |  | C->S 新連線入場通知（0B，624070；P1-A 起必須有 armed redirect（移除 guest{port} 後門 F-17），入口 refresh_acl 查停權回 1024(-3) F-25，非 loopback 同 IP 多帳號 pending 時 fail-closed 回 1024(-1) D-18②；成功回 1024{0} 進 Lobby） | 已驗證 |
| `6387` | 4 | `0x008D04B0` (L582115)<br>`0x00A67EC0` (L771611) | +0[4]=v14 | T_MSG_HS_030="因外掛程序,結束遊戲.請與紅心辣椒客服中心聯繫." | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6393` | 19 | `0x00615380` (L276596) | +4[15]=Str | InterfaceLayer_Channel.cpp<br>sprite_notice_newchar<br>sprite_notice_newextrachar | C->S Channel 角色輪播聚焦通知（**19B {i32 flag@0=(this+2168==0), char[15] focused_name@4}**，**button_character_left/right** L279747–279750 → 61E2E0(1/2) → **615380 L277176–277186**；**勘誤：非刪除角色封包**，全檔無 S2C 6393/6394 handler；R13 `on_6393` 僅同步 `selected_char`，已修復誤轉 `on_8038` 刪角問題 M-18） | 已驗證 |
| `6411` | 4 | `0x00457080` (L64749)<br>`0x00463520` (L70307)<br>（共 10 處） | +0[4]=0 | button_skill<br>button_myitem<br>T_MSG_MENTOR_001="MENTOR_001" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6413` | 0 | `0x00636530` (L291785)<br>`0x0063AEC0` (L293744)<br>（共 8 處） | （無 stack 寫入／直接轉發） | button_myclub<br>button_clubrank<br>button_back | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6426` | 1 | `0x0065E460` (L309267)<br>`0x00791BE0` (L440477) | +0[1]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6428` | 16 | `0x0065E250` (L309221)<br>`0x0067B7C0` (L320847)<br>（共 6 處） | +0[1]=v24<br>+1[15]=v11 + 62 | button_all<br>button_c<br>button_f | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6440` | 動態 (`v5 - (_BYTE *)&v7`) | `0x00639970` (L293232) | +0[4]=Src<br>+4[1]=a2<br>+5[1]=v12<br>+6[dyn(v12 + 1)]=Str |  | `00639970` writes a2 and a presence byte, then `strlen(Str)+1` bytes when non-empty; five direct caller addresses match the extracted list. Keep the cursor expression symbolic; no runtime reachability or server contract is inferred. | 部分 |
| `6444` | 動態 (`&v33[v5 + 1] - &v32`) | `0x00634CD0` (L291178) | +8511[1]=strlen(Destination)<br>+8512[4]=0<br>+0[1]=v36<br>+1[strz]=Destination |  | `00634CD0` case 3 copies `Destination` as a NUL-terminated string and sends from the cursor after `v5+1`; no direct lexical caller appears in the index. Preserve `2+v5` as the extracted expression and do not infer runtime reachability or a server contract. | 部分 |
| `6445` | 5 | `0x00639B90` (L293285)<br>`0x0065E340` (L309244)<br>（共 3 處） | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6450` | 動態 (`(_BYTE *)v99 - v106`) | `0x00790960` (L439967) | +0[17]=Destination<br>+19[dyn(v97)]=Str<br>+19 + v97[1]=v109<br>+20 + v97[dyn(v109)]=v98 | button_ok<br>button_close<br>button_next | `00790960` `button_ok` path reads club-name, URL, introduction, and join-type controls; it builds two separately length-prefixed strings, each including its NUL. Keep the cursor formula symbolic; this is client-source evidence only, and the virtual callback has no indexed direct caller, which does not prove unreachability or a server contract. | 部分 |
| `6452` | 0 | `0x00634CD0` (L291178)<br>`0x007387B0` (L402306) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6456` | 0 | `0x006368A0` (L291859)<br>`0x00639C80` (L293308)<br>（共 3 處） | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6460` | 1 | `0x007337C0` (L400209) | +0[1]=a1 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6462` | 1 + 動態 (`&v67[v4 + 1] - v66`) | `0x00735DE0` (L401268)<br>`0x007387B0` (L402306) | +8202[1]=1<br>+8203[1]=strlen(Destination) +<br>+8196[4]=0<br>+8204[4]=0<br>+2[strz]=Destination | button_chat_whisper<br>button_vslobby<br>button_chat_all | `007387B0` switch case writes a flag and a NUL-terminated `Destination` with a length field; the same function also emits PID 6472 from a separate buffer. Preserve the distinct PID cursor expressions and do not infer runtime reachability or server semantics. | 部分 |
| `6472` | 3 + 動態 (`&v58[v5 + 1] - v57`) | `0x00735DE0` (L401268)<br>`0x007387B0` (L402306) | +2[strz]=Str | button_chat_whisper<br>button_vslobby<br>button_chat_all | `007387B0` switch case writes its own flag and NUL-terminated `Str` with a length field, distinct from the PID 6462 `Destination` branch. Preserve the symbolic cursor and do not infer runtime reachability or server semantics. | 部分 |
| `6486` | 8 | `0x0060AD60` (L271957)<br>`0x0076D4E0` (L425129)<br>（共 3 處） | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6487` | 4 | `0x006367C0` (L291837) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6492` | 1 | `0x0078EA10` (L439074) | +0[1]=1 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6495` | 4 | `0x00606C70` (L270203) | +0[4]=Concurrency::details:: | button_view_all_myclub | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6501` | 0 | `0x0065E530` (L309287) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6503` | 1 | `0x0065C220` (L308364)<br>`0x00732DF0` (L399918)<br>（共 3 處） | +0[1]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6505` | 0 | `0x00733B00` (L400284) | （無 stack 寫入／直接轉發） | button_clublist<br>button_clubrank<br>button_back | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6507` | 0 | `0x00639AE0` (L293267) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6510` | 0 | `0x0063AE10` (L293726) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6512` | 99 | `0x00790960` (L439967) | +0[98]=v49 + 314 | button_ok<br>button_close<br>button_next | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6514` | 82 | `0x00790960` (L439967) | +0[81]=v18 | button_ok<br>button_close<br>button_next | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6701` | 動態 (`v3 - v4`) | `0x00865950` (L532722) | +2[1]=v8<br>+3[dyn(v8 + 1)]=Str |  | `00865950` writes `Src`, a `strlen(Str)!=0` flag, and includes the NUL-terminated string only when non-empty; direct caller addresses match the extracted list. Keep `dyn(v3-v4)` symbolic; no server contract or runtime reachability is inferred. | 部分 |
| `6703` | 4 | `0x00865AD0` (L532754) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6705` | 20 | `0x00868BF0` (L534279) | +0[20]=Str | T_MSG_SPECIALTEAM_006="SPECIALTEAM_006"<br>T_MSG_SPECIALTEAM_005="SPECIALTEAM_005" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6707` | 0 | `0x0076D6C0` (L425174) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6709` | 15 | `0x0076D5F0` (L425154) | +0[15]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6713` | 0 | `0x007CF470` (L466885) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6715` | 23 | `0x007CF520` (L466903) | +0[4]=*(this + i + 81)<br>+4[15]=(char *)this + 24 * i |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6717` | 1 | `0x0076D770` (L425192) | +0[1]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6719` | 4 | `0x0076D300` (L425087) | +0[4]=*Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6721` | 0 | `0x0076D1A0` (L425051) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6723` | 4 | `0x0076D410` (L425109) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6727` | 1 | `0x007B0350` (L453623) | +0[1]=v55 | button_view_radio<br>T_MSG_ITEM_039="禮物箱已滿。請先清空裡物箱後才可在接受禮物"<br>button_receive_gift | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6729` | 5 | `0x007AE380` (L452887) | +0[5]=v40 + 1012 | button_whole_choose<br>button_left<br>button_right | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6731` | 12 | `0x007D9A20` (L472104) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6733` | 20 | `0x007D9B30` (L472126) | +0[20]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6735` | 0 | `0x006D2230` (L357802)<br>`0x006FCCB0` (L376156)<br>（共 5 處） | （無 stack 寫入／直接轉發） | button_skill<br>button_myitem<br>T_MSG_MENTOR_001="MENTOR_001" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6737` | 0 | `0x0076D250` (L425069) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6739` | 0 | `0x006461D0` (L298479)<br>`0x006F3700` (L371932) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6741` | 0 | `0x0076D940` (L425255)<br>`0x0076E490` (L425574)<br>（共 5 處） | （無 stack 寫入／直接轉發） | button_icon_goback<br>button_icon_gomain<br>button_vslobby | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6750` | 0 | `0x005FD4F0` (L265596) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6752` | 15 | `0x005FD8A0` (L265669) | +0[15]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6756` | 4 | `0x005FDA90` (L265706) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6761` | 19 | `0x005EE0F0` (L257980) | +0[15]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6764` | 0 | `0x006D43B0` (L358686) | （無 stack 寫入／直接轉發） | button_itemkind_radio | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6766` | 4 | `0x00457080` (L64749)<br>`0x006D2230` (L357802)<br>（共 8 處） | +0[4]=0 | button_skill<br>button_myitem<br>T_MSG_MENTOR_001="MENTOR_001" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6768` | 4 | `0x00460D20` (L69309) | +0[4]=0 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6774` | 16, 20 | `0x00465000` (L71001)<br>`0x00465630` (L71162) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6778` | 12 | `0x00469860` (L72932) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6780` | 4 | `0x0046AD10` (L73476) | +0[4]=1 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6800` | 9 | `0x008D7980` (L585517) | +8[1]=v6 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6802` | 9 | `0x008EB350` (L593778)<br>`0x008F37E0` (L597234) | +0[4]=Src<br>+4[1]=a1 != -1<br>+5[4]=a1 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6804` | 0 | `0x008DD9D0` (L587865) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6806` | 0 | `0x008DDA80` (L587883)<br>`0x008EB470` (L593804)<br>（共 3 處） | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6808` | 0 | `0x008ED570` (L594554) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6810` | 0 | `0x008EB520` (L593822) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6812` | 0 | `0x00457080` (L64749)<br>`0x00463520` (L70307)<br>（共 8 處） | （無 stack 寫入／直接轉發） | button_skill<br>button_myitem<br>T_MSG_MENTOR_001="MENTOR_001" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6814` | 8 | `0x008ED1B0` (L594470)<br>`0x008F3900` (L597260) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6816` | 0 | `0x008ED620` (L594572) | （無 stack 寫入／直接轉發） | T_MSG_COACHCARD_015="教練卡合成需要 3張卡片." | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6818` | 8 | `0x008ED2A0` (L594491) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6820` | 8 | `0x008E4CD0` (L590913) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6822` | 8 | `0x008ED390` (L594512)<br>`0x008F39F0` (L597281) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6824` | 8 | `0x008ED480` (L594533) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6826` | 8 | `0x008E5F70` (L591446) | （無 stack 寫入／直接轉發） | button_vslobby<br>button_myitem_<br>button_mycoachcardslot_image | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6829` | 4 | `0x00794A70` (L441854) | +0[4]=0 |  | C->S `sub_794A70` 發送4B `{i32 0}`；靜態 xref 0 個 caller，PE 全映像未命中該函式 VA 指標、亦不在已抽取 vtable；該函式只有定義、無已知靜態觸發路徑。client S2C layout／共用 dispatcher 亦無 PID 6829 reader。錯誤回報分支的旗標預設 0；server 回覆與業務語義仍未證實，不與 `6116.extra_slots`／付費擴槽交易建立關聯 | 部分 |
| `6830` | 0 | `0x008DDB30` (L587901)<br>`0x008EB5D0` (L593840) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6876` | 0 | `0x005EDB80` (L257793) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `6880` | 0 | `0x00861140` (L530551) | （無 stack 寫入／直接轉發） |  | C->S SkillShop ActionSlot 目錄查詢（0B，sub_861140；原版第五個 skill tab → ActionSlot panel）→ S->C 6881；伺服器目前無經證實的 ActionSlot 商品／定價目錄，實作回 `6881{ i32 cnt=0 }`，不連動 `6116.extra_slots` | 已驗證 |
| `6882` | 動態 (`v4 - v5`) | `0x008628E0` (L531223) | +0[44]=(const void *)(*(this<br>+0[44]=(const void *)(*(this |  | `008628E0` starts with an empty cursor and copies a 44B internal row only for selectors 1 or 2 from two separate tables; its sole indexed direct caller is `0085A9A0`. `dyn(v4-v5)` remains symbolic and is not a fixed server contract. | 部分 |
| `6884` | 8 | `0x00862FC0` (L531392) | （無 stack 寫入／直接轉發） |  | C->S ActionSlot 購買確認（8B {i32, i32}，sub_862FC0，由 SkillShop event 18 送出）→ S->C 6885；伺服器尚無可信商品／價格／付款資料，交易未實作 | 已驗證 |
| `6886` | 0 | `0x00767860` (L422349) | （無 stack 寫入／直接轉發） |  | C->S MySkillShop ActionSlot 持有清單查詢（0B，sub_767860）→ S->C 6887；伺服器目前無逐角色 ActionSlot 持有資料，實作回 `u16 cnt=0` | 已驗證 |
| `6888` | 0 | `0x00767AA0` (L422405) | （無 stack 寫入／直接轉發） |  | C->S MySkillShop ActionSlot 清單查詢（0B，sub_767AA0）→ S->C 6889；對應 S2C handler sub_767B50 讀完列表後呼 sub_769080(a2=1)，從 `ActionSlot/as<id>.png` 建立顯示列，radio index 5 為起始（XML 位置 5–9 在 Key_Panel 下方）；button_skill_remove 從該組選取 id 後送 6892 a4=0，此為 client sender 關聯而非服務端狀態判定 | 已驗證 |
| `6890` | 0 | `0x00767D60` (L422483) | （無 stack 寫入／直接轉發） |  | C->S MySkillShop ActionSlot 清單查詢（0B，sub_767D60）→ S->C 6891；對應 S2C handler sub_767E10 讀完列表後呼 sub_769080(a2=2)，從 `ActionSlot/as<id>.png` 建立顯示列，radio index 15 為起始（XML 位置 15–19 在 Ceremoy_Panel 下方）；button_skill_remove 從該組選取 id 後送 6892 a4=0，此為 client sender 關聯而非服務端狀態判定 | 已驗證 |
| `6892` | 動態 (`v7 - v9`) | `0x00769B10` (L423346) | +2[4]=v8<br>+6[1]=++v14 |  | `00769B10` client sender fields: selector a3/u8@0, button flag a4/u8@1, action id i32@2=v8; selector==1 conditionally appends one byte. Source stack endpoints are 6B/7B (`v14=a2-5`); preserve `dyn(v7-v9)`, caller branches, and do not infer runtime reachability or a server rule. | 部分 |
| `6895` | 0 | `0x007252D0` (L393773)<br>`0x00843190` (L517605)<br>（共 4 處） | （無 stack 寫入／直接轉發） |  | C->S 多層 roster 玩家資料補充查詢（0B；Lobby roster handler sub_70FC30 後送，Room/VSLobby 亦有 sender）→ S->C 6896；非 ActionSlot | 部分 |
| `6897` | 0 | `0x0076A2A0` (L423582) | （無 stack 寫入／直接轉發） |  | C->S MySkillShop ActionSlot 刷新查詢（0B，sub_76A2A0）→ S->C 6898；實作回 `i16 status=0`，原版 client 隨後自行送出 6886/6888/6890 清單請求 | 已驗證 |

## 比賽流程、商城/背包/通知（70xx..79xx）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `7003` | 0 | `0x00A488F0` (L757448) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7004` | 8 | `0x00A2B570` (L744807) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7006` | 8 | `0x00A2B150` (L744710) | +0[4]=*(this + 114) |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7008` | 0 | `0x00A2B250` (L744730) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7010` | 8 | `0x00A2B300` (L744748) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7012` | 4 | `0x005EC500` (L257232)<br>`0x00A2B3F0` (L744769)<br>（共 3 處） | +0[4]=1 |  | C->S 結算完成／回房或回大廳（**4B {i32 1}**，Host state 14 A48B00 L757495；Result `button_goroom`/`button_golobby`/逾時 sub_5EC500 L257233；全員送達 → S->C 8107{0}） | 已驗證 |
| `7014` | 4 | `0x009A77B0` (L679010)<br>`0x00A2BED0` (L745031) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7028` | 0 | `0x009A7910` (L679043)<br>`0x00A2C180` (L745091) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7029` | 0 | `0x00A2C280` (L745117) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7030` | 4 | `0x009A7A10` (L679067)<br>`0x00A2C380` (L745142) | +0[4]=a2 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7032` | 0 | `0x009A7C40` (L679119)<br>`0x00A2C6F0` (L745228) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7034` | 0, 2 | `0x009A7B40` (L679095)<br>`0x00A2C4B0` (L745172) | +0[2]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7036` | 0 | `0x00A2C5F0` (L745202) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7051` | 2, 4 | `0x00A2B660` (L744828)<br>`0x00A48BD0` (L757515) | +0[4]=0 |  | C->S Host 正規時間結束（**4B {i32 1}**，A48BD0 L757515，state 2→13 進 19s 慶祝並送 P2P 6640/6608）→ S->C 7052；目前 server 回 0B placeholder；client slot68→UI selector8→getter index13 selector1/2 dispatch 已確認，但 getter index13→factory/runtime vptr 未證（factory case13=Result，case55=ResultPractice，其 slot40 `sub_950710` 空本文）；若 receiver 為 Result，`sub_7FF510` 零名單分支最短讀 60/126B，official reply 尚未實作 | 部分 |
| `7064` | 4 | `0x00A31370` (L747310) | +0[4]=0 |  | C->S Game/Practice update marker（**4B {i32 0}**，client update/lifecycle paths → A31370；具體觸發語義未完全命名；無 S2C 回覆；server 僅驗長度並 debug 記錄、不改房間狀態） | 結構已驗證 |
| `7065` | 8 | `0x00A31450` (L747330) | （無 stack 寫入／直接轉發） |  | C->S Game/P2P client status（**8B {i32 reason, u32 elapsed_ms}**；reason=1 來自四個本地等待 timer callsites（GamePlayGround/GamePractice >30s；base Game 為條件式 >30s/>60s），reason=0 來自兩個 client P2P event type 4 callsites；A31450 以 timeGetTime() 差值寫 elapsed；無 S2C 回覆；server 僅驗長度並 debug 記錄，不作權威狀態判定） | 結構已驗證 |
| `7067` | 4 | `0x00A48CA0` (L757535) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7069` | 0 | `0x00A2BDE0` (L745006)<br>`0x00A6BE80` (L773526) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7070` | 12 | `0x00A2C000` (L745059) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7072` | 80 | `0x00A2A940` (L744518) | +0[4]×14@4=*(_DWORD *)(v16 + 4 *<br>+56[4]=Src<br>+60[4]=v18<br>+64[4]=v12<br>+68[4]=v24<br>+72[4]=v14<br>+76[4]=v19 |  | C->S 個人比賽統計回報（**80B `<14i f 5i>`**：14×i32 數據(+0..+52)＋1×f32 出場秒數(+56)＋5×i32 counters(+60..+76)，A2A940 L744551–744583；analyzer 現以 `14×4B + 6×4B` regression 證明總長 80B；R13 M-17 `parse_7072` 嚴格驗 80B、拒 NaN/inf、sec∉[-1,86400]、counter<-100 或 >100000，每局每人收一次，D-17 夾取後由 `_settle_match_now` 依 `settled_seq` 冪等入帳 EXP/BP/勝敗並推 6077＋6017/6011） | 已驗證 |
| `7074` | 0 | `0x0069FDA0` (L336271) | （無 stack 寫入／直接轉發） | button_option<br>button_back<br>button_macrochat_on | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7076` | 15 | `0x00712000` (L386239) | +0[15]=Destination |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7083` | 16 | `0x00754550` (L414558) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7085` | 0 | `0x0074BF90` (L411272) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7087` | 4 | `0x00746100` (L408766) | +0[4]=v95[2] | button_itemshop<br>button_myitem<br>button_item_prev | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7091` | 2 | `0x0082DBC0` (L508300) | +0[2]=v35 | start.log<br>T_MSG_MENTOR_001="MENTOR_001" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7093` | 2 | `0x00808DB0` (L492521)<br>`0x00823C60` (L503856)<br>（共 3 處） | +0[2]=1 | sprite_balloon_icoinfo_goback<br>sprite_balloon_icoinfo_gomain<br>sprite_balloon_icoinfo_option | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7096` | 0 | `0x0083F2F0` (L515753)<br>`0x00AACB40` (L802782) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7098` | 8 | `0x00A31600` (L747359) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7099` | 13, 15 | `0x00725840` (L393991)<br>`0x00843700` (L517823)<br>（共 3 處） | +0[2]=a2<br>+2[1]=v20<br>+3[4]=v16<br>+11[4]=v6 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7101` | 0 | `0x0069FDA0` (L336271)<br>`0x00942570` (L635465)<br>（共 3 處） | （無 stack 寫入／直接轉發） | button_option<br>button_back<br>button_macrochat_on | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7103` | 8 | `0x00656CC0` (L305747)<br>`0x00714FC0` (L387408)<br>（共 4 處） | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7105` | 4 | `0x0060AA90` (L271881)<br>`0x0088DF10` (L551374)<br>（共 3 處） | +0[4]=0 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7107` | 8 | `0x00647E30` (L299160)<br>`0x00654B60` (L304915)<br>（共 5 處） | （無 stack 寫入／直接轉發） | snsd.txt<br>button_matchroommode_prev<br>button_emotionShortCut_OK | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7111` | 172 | `0x0077DBF0` (L432376) | +48[31]=this + 7 | button_macrooption_image_<br>button_macrooption_scroll_up<br>button_macrooption_scroll_down | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7202` | 4 | `0x007D0730` (L467534) | +0[4]=Src | button_skip<br>T_MSG_CHAR_008="選擇新的位置前不能獲得經驗值與遊戲貨幣，要保留選擇位置嗎？"<br>button_pos_p | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7302` | 4 | `0x00811FE0` (L496268)<br>`0x00AACBF0` (L802800) | +0[4]=0 |  | C->S Room OnInit 附帶請求（4B {i32 0}，811FE0；客戶端無 7303 handler） | 已驗證 |
| `7303` | 4 | `0x006EB7A0` (L369003) | +0[4]=v46 | T_MSG_LOAD_003="正在下載遊戲角色..."<br>T_MSG_LOAD_002="正在下載遊戲介面..." | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `7415` | 4 | `0x006EE640` (L370084) | +0[4]=-1 | button_club<br>button_gacha<br>button_singleplay | C->S Lobby OnInit 固定查詢（**4B {i32 -1}**，6EE640 L370676–370683 每次進大廳必送；全檔無 S2C 7415/7416 handler；P1-A 起 `on_7415` 僅記錄 query，不發 wire reply F-27） | 已驗證 |
| `7900` | 動態 (`(char *)v5 - (char *)&v7`) | `0x00A2B7F0` (L744866) | +0[4]=Src[j]<br>+4[1]×Src[j]@4=*(_BYTE *)(v17 + 4 * k<br>+5[1]×Src[j]@4=*(_BYTE *)(v17 + 4 * k<br>+6[1]×Src[j]@4=*(_BYTE *)(v17 + 4 * k<br>+7[1]×Src[j]@4=*(_BYTE *)(v17 + 4 * k |  | `00A2B7F0` splits a source count into 200-entry chunks, then each send uses its own `Src[j]` count and copies four bytes per row; direct callers are `00A2D2A0` and `00A37120` with different source gates. Preserve `4+4*Src[j]`; count bounds, runtime reachability, and server semantics are not inferred. | 部分 |

## 球團、錦標賽、比賽結束、排行榜、特殊服裝（80xx..88xx）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `8001` | 動態 (`(_BYTE *)v10 - (_BYTE *)&v13`) | `0x00714170` (L387022)<br>`0x00A99430` (L794304) | +0[4]=Src<br>+4[4]=a3<br>+4[4]=v9<br>+4[4]=v8<br>+4[4]=a3<br>+4[4]=v7 | button_Filter_new | Two client senders use different selector/cursor branches; `00714170` includes `button_Filter_new` and a mode gate, while `00A99430` selects between two forms and an optional dword. Source stack endpoints permit different branch sizes, but both layout formulas remain symbolic; no fixed contract or server reply is inferred. | 部分 |
| `8003` | 動態 (`(char *)(v6 + 1) - (char *)&v7`) | `0x00830360` (L509266) | +0[4]=Src<br>+4[4]=v5<br>+4[4]=a3 |  | `00830360` has a selector byte and a cursor branch that may include an additional caller-supplied dword; its caller set is preserved from the source index. Keep the extracted cursor formula symbolic; no fixed length or server contract is inferred. | 部分 |
| `8005` | 8, 12 + 動態 (`v7 - (char *)&v8`) | `0x00645C50` (L298349)<br>`0x0069F880` (L336127)<br>（共 4 處） | +8192[4]=0<br>+8196[4]=0<br>+0[4]=1<br>+4[4]=7<br>+4[1]=v25<br>+5[8]=&v25[3]<br>+13[8]=&v25[5]<br>+21[4]=*(_QWORD *)&v25[1]<br>…共10欄 |  | Two dynamic client templates remain distinct: `00712AE0` uses `a2==-1` and a legacy flag to select a tail; `00AAD920` additionally gates on `a3/a2` and `this+2240`, with two legacy-format branches. Other PID 8005 senders use separate static buffers. Preserve each layout record; do not infer runtime reachability or server reply semantics. | 部分 |
| `8007` | 4 | `0x005E10A0` (L250680)<br>`0x008043B0` (L490711)<br>（共 4 處） | +0[4]=0 |  | C->S 離開房間回大廳請求（4B {i32 0}，Room 8124F0 / Result button_golobby 8043B0 L490734；**Result 先送 7012{1} 再送 8007/4001**，L485772..485774）→ 統一回 **S->C 4002{0}**（F-36） | 已驗證 |
| `8009` | 4 | `0x00823C60` (L503856) | +0[4]=3 | button_teamchange<br>button_gamestart<br>button_Ready | C->S button_cancelfind 取消尋找配對（4B，823C60 L504229） | 已驗證 |
| `8011` | 4 | `0x00823C60` (L503856)<br>`0x0082DBC0` (L508300)<br>（共 3 處） | +0[4]=0 | button_teamchange<br>button_gamestart<br>button_Ready | C->S button_cancelregister 取消隊伍戰報名（4B，823C60） | 已驗證 |
| `8013` | 4 | `0x008119E0` (L496103) | +0[4]=Src |  | C->S button_teamregister 隊伍戰報名（4B {i32 1}，8119E0 ← 823C60 L504285） | 已驗證 |
| `8019` | 動態 (`(char *)(v11 + 1) - v12`) | `0x00645A70` (L298318)<br>`0x00712400` (L386323)<br>（共 3 處） | +0[33]=Src<br>+33[17]=a3<br>+54[dyn(2 * a4)]=a5<br>+54 + 2*a4[4]=a6 |  | Three client templates share `58+2*a4`; they copy fixed name/title fields, `2*a4` bytes from a5, and conditionally write a dword at the cursor. The symbolic count expression is retained; it does not establish a single fixed packet size, runtime reachability, or server contract. | 部分 |
| `8023` | 4 | `0x00811F00` (L496248)<br>`0x00AAE140` (L803361) | +0[4]=0 |  | C->S 請求完整房間資訊（4B {i32 0}，811F00 → S->C 8024） | 已驗證 |
| `8027` | 4, 8, 12 | `0x00781AF0` (L434015)<br>`0x00781EA0` (L434111)<br>（共 6 處） | +0[4]=3 | button_cancel<br>button_close<br>button_icon_goback | C->S PopCmpt 補償／獎勵彈窗回報（**12B {i32 2, i32 flag(0\|-1\|…), i32 this+192}**，781AF0 L434043 3s 逾時 / 781EA0 L434134 button_cancel；**非密碼進房封包**；另有 4B/8B 分支；fs_server 未實作 M-13） | 已驗證 |
| `8029` | 16 | `0x00647F20` (L299181)<br>`0x007146F0` (L387187) | （無 stack 寫入／直接轉發） |  | C->S 社團頻道/新版篩選房間列表（12/16B，7146F0 L387187）：僅 ClubLobby OnInit（641790 L296760 設 mgr+5708=1）使用；一般 Lobby OnInit 於 L370261 先將 mgr+5708 歸 0；客戶端無 8030/8031 handler，仍由 7178C0 吃同一組 8002 串流 | 已驗證 |
| `8036` | 4, 20, 24, 34, 73 | `0x00664590` (L311710)<br>`0x00664730` (L311737)<br>（共 5 處） | +0[4]=Src<br>+8[15]=Destination | button_character_top_create | C->S Win9 CreateChar_2 子封包（662230 分派）：**sub=0 24B** `<6i {0,flag,pos,ctype,face,height}>`(664590)→8037{0} 128B；**sub=1 34B `<8iH>`**（**@12=ctype,@16=pos**,@20/24/28 preview items,@32 u16 sp_type，**664DC0**）→8037{1}；**sub=2 73B**（@8 name[15],@23 pos,@27 ctype,**@31 face_idx 索引非 skin**,@35 height,@39/43/47 items,@63 +452,@67 team,@71 u16 sp_type(6=特殊角)，**664730**）→正常創角提交 8037{2,rc}；**sub=3 4B 為死碼 sender 664CC0(0 callers)**；**sub=5 20B**→8037{5,allowed}（R13 M-16 已實作） | 已驗證 |
| `8038` | 15 | `0x00623B20` (L282694) | +0[15]=Src |  | C->S 刪除角色請求（**15B char[15] name**，**623B20** ← 刪角確認彈窗；需先有 `8498{0,0,0,1,0,0}` 解鎖按鈕）→ S->C **8039**（R13 M-18 已實作，含持久化與 selected_char 修正） | 已驗證 |
| `8040` | 0 | `0x00623BF0` (L282714) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8043` | 4, 35, 47, 51, 82 | `0x00668200` (L313073)<br>`0x00673AA0` (L318099)<br>（共 7 處） | +0[4]=Src<br>+4[15]=Destination<br>+19[23]=(const void *)(this + | button_character_top_create | C->S Win8→Win9 基礎能力請求（**35B `<i23s2i>`**（673C70 變體 47B @0=1），668200；@27 char_type、@31 sel）→ S->C 8044（R13 M-16 記入 `_pending_create`） | 已驗證 |
| `8051` | 4 | `0x00668100` (L313052) | （無 stack 寫入／直接轉發） |  | C->S Win8 角色體型清單查詢（**4B `<hh {id, type}>`**，668100；type=15 為 ChangeAvatar）→ S->C 8052（R13 M-16：一般回 ctype 1..5 state=1；ChangeAvatar 僅 GM state=1、其餘 state=2 不可用） | 已驗證 |
| `8053` | 0 | `0x00667F80` (L313014) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8057` | 0 | `0x0069FDA0` (L336271)<br>`0x00934870` (L628454) | （無 stack 寫入／直接轉發） | button_option<br>button_back<br>button_macrochat_on | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8061` | 8 | `0x00B0B290` (L847635) | （無 stack 寫入／直接轉發） |  | C->S 8B 觀察者/房間回報（B0B290；由 9001 觸發轉發） | 部分 |
| `8063` | 0 | `0x0069FDA0` (L336271)<br>`0x00A28230` (L743455) | （無 stack 寫入／直接轉發） | button_option<br>button_back<br>button_macrochat_on | C->S Game 中離開回大廳（**0B**，觀戰/回放 button_exit L336412 / A28230 L743496；一般玩家 Game button_exit 實送 4001{1,0} L628520）→ **S->C 4002{0}**（**不可回 8064**，F-36） | 已驗證 |
| `8065` | 8 | `0x00712F50` (L386537)<br>`0x00713080` (L386561)<br>（共 4 處） | （無 stack 寫入／直接轉發） | button_icon_goback<br>button_icon_gomain<br>button_icon_mission | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8074` | 0 | `0x008305F0` (L509340) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8076` | 4 | `0x0082DBC0` (L508300) | +0[4]=v44 | start.log<br>T_MSG_MENTOR_001="MENTOR_001" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8078` | 101 | `0x005E8F20` (L255271) | +0[101]=Destination |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8080` | 4 | `0x00712E00` (L386506) | +0[4]=Src |  | C->S Lobby 房卡詳情 query key（4B {i32}，唯一 direct caller `sub_721EE0`；S->C 8081 寫 Lobby+728 並由同 overlay 格式化為 T_TOUR_REMAIN_TIME；非清單排序鍵） | 已驗證 |
| `8082` | 4 | `0x00712E00` (L386506) | +0[4]=Src |  | C->S gated Lobby 房卡詳情 query key（4B {i32}，712E00 L386527，需 this+644==0 且 byte_11B6A99!=0；S->C 8083 三欄由 sub_721EE0 格式化為 T_FORM_TARGET_SCORE/T_FORM_REMAIN_SCORE；非清單篩選） | 已驗證 |
| `8100` | 0 | `0x006AD420` (L342789)<br>`0x006AD7E0` (L342894)<br>（共 3 處） | （無 stack 寫入／直接轉發） | button_submit<br>button_cancel<br>button_ok | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8102` | 19 | `0x007C2B00` (L461527) | +4[15]=v27 + 221 | button_ok<br>T_MSG_RENAME_005="名字要中文2個字. 英文4個字."<br>button_cancel | C->S 角色改名 UI 初始提交（19B：i32 context key@0 + char[15] 新名稱@4，PopupRename） | 結構已抽出 |
| `8104` | 19 | `0x007C4670` (L462343) | +4[15]=(const void *)(this + | button_submit<br>button_cancel<br>button_ok | C->S 角色改名 UI 確認提交（19B：i32 context key@0 + char[15] 新名稱@4，PopupRenameConfirm） | 結構已抽出 |
| `8201` | 2, 5 | `0x0095CF00` (L648858)<br>`0x009A7590` (L678963) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8203` | 5 | `0x0094E010` (L641616) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8213` | 0 | `0x00998DE0` (L673716) | （無 stack 寫入／直接轉發） | dreamAI/Script/tutorial/through.lub<br>call_start | C->S 新手教學通關（**0B**，998DE0 L673716，through.lub）→ S->C 8214 | 已驗證 |
| `8221` | 0 | `0x00951DD0` (L643265) | （無 stack 寫入／直接轉發） | button_arrow_right_%d<br>button_chat_tab_lobby<br>button_chat_tab_room | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8251` | 0 | `0x00951DD0` (L643265)<br>`0x009A4BE0` (L678208) | （無 stack 寫入／直接轉發） | button_arrow_right_%d<br>button_chat_tab_lobby<br>button_chat_tab_room | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8255` | 3 | `0x00A57EE0` (L763185) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8261` | 4 | `0x0092B560` (L624183) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8263` | 13 | `0x0099F5A0` (L676063) | +12[1]=a2 |  | C->S 教學／AI 關卡步驟回報（**13B {i32 stage, i32 step+1, i32 sub, u8 op}**，99F5A0 L676064）→ S->C 8264（0B no-op） | 已驗證 |
| `8305` | 4 | `0x0061E1F0` (L280268) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8307` | 4 | `0x00622260` (L282017)<br>`0x0078EA10` (L439074) | +0[4]=120 | T_MSG_CHAR_016="刪除角色失敗！"<br>T_MSG_CHAR_033="CHAR_033"<br>T_MSG_CHAR_019="將球團長職位交接給其他玩家後才可以刪除角色" | C->S PCBang 狀態查詢（**4B {i32 cmd=120}**，**622260 L282196** 於刪角成功後發送，以及 PopupCash mode 4 **78EA10**；**勘誤：622260 是 S2C 8039 handler，8307 只是其成功分支尾端補發**；R13 `on_8307` 回 **8308{120,0}** 非網咖狀態 M-18）→ S->C 8308 | 已驗證 |
| `8310` | 0 | `0x00623CA0` (L282732) | （無 stack 寫入／直接轉發） | sprite_dormancyevent<br>button_dormancyevent<br>sprite_vipsupply | C->S Channel 休眠／VIP／賽季補給查詢（**0B**，623CA0）；R13 M-18 回 `6222`（points/trophies 空徽章）＋`6220{0}`（PCBang/獎盃欄歸零） | 已驗證 |
| `8314` | 4 | `0x00618C30` (L278289) | +0[4]=v46 | T_MSG_CHAR_011="會員帳號僅能輸入7個字"<br>T_MSG_CHAR_031="發生不可知的錯誤."<br>T_MSG_DEL_CONFIRM_01="DEL_CONFIRM_01" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8317` | 0 | `0x0061B150` (L279030) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8353` | 0 | `0x00625FE0` (L283698) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8360` | 12 | `0x008A9FA0` (L563793) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8361` | 16 | `0x008AA4A0` (L563909) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8366` | 8 | `0x008AB390` (L564284) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8368` | 58 | `0x008A4E30` (L561310) | +0[4]=v27<br>+8[33]=v34<br>+41[17]=v29 | T_TOUR_FORCEOUT_MSG="%s被隊長強制踢出了." | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8369` | 29 | `0x008AB0C0` (L564220) | +12[17]=a3 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8371` | 0 | `0x005E1180` (L250700)<br>`0x005E7720` (L254566) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8374` | 0 | `0x008AC390` (L564722) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8376` | 19 | `0x008A0F10` (L559592) | +4[15]=a1 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8379` | 23 | `0x00600210` (L266875) | +8[15]=a3 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8380` | 0 | `0x005F9870` (L263547) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8384` | 4 | `0x008ABA70` (L564437) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8386` | 41 | `0x008A15F0` (L559773) | +0[33]=Destination |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8389` | 33 | `0x008ABBC0` (L564474) | +0[33]=Destination | T_MSG_CURSE_002="因不雅的內容, 導致變更球隊名稱失敗." | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8391` | 17 | `0x008ABF60` (L564592) | +0[17]=Destination |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8393` | 0 | `0x008A1750` (L559800) | （無 stack 寫入／直接轉發） | button_register<br>button_cancel<br>button_close | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8396` | 8 | `0x008AC1C0` (L564663) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8402` | 15 | `0x008A1C70` (L559960) | +0[15]=Destination |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8406` | 0 | `0x008AE4B0` (L565728) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8409` | 0 | `0x008AE1A0` (L565642) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8411` | 0 | `0x008AD8F0` (L565374) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8412` | 0 | `0x006F6B20` (L373488)<br>`0x00A8AAA0` (L787889) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8415` | 0 | `0x0089CC50` (L557697) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8423` | 12 | `0x008B4850` (L568785) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8425` | 0 | `0x008B49C0` (L568817) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8436` | 4 | `0x00901540` (L603331) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8438` | 27 | `0x007DEE10` (L474353)<br>`0x007E0600` (L475142)<br>（共 4 處） | +0[15]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8499` | 43 | `0x00A37200` (L749517) | +0[4]=*(_DWORD *)(this + 122<br>+16[15]=v7<br>+31[4]=v12 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8500` | 19 | `0x006A9340` (L340599) | +0[4]=Src<br>+4[15]=a3 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8502` | 0 | `0x00899200` (L556019) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8504` | 0 | `0x00623EE0` (L282780) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8506` | 4 | `0x00899130` (L555999) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8508` | 27 | `0x00898FA0` (L555962) | +0[15]=Destination<br>+15[4]=*(this + 64)<br>+19[4]=*(this + 65)<br>+23[4]=*(this + 66) |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8600` | 0 | `0x00811AB0` (L496123)<br>`0x00AAE4A0` (L803441) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8616` | 0 | `0x008B50F0` (L569069)<br>`0x008C6780` (L577194)<br>（共 3 處） | （無 stack 寫入／直接轉發） | T_INFO_DATA_523="大廳"<br>button_icon_goback<br>button_icon_gomain | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8617` | 0 | `0x008B50F0` (L569069)<br>`0x008C6780` (L577194)<br>（共 3 處） | （無 stack 寫入／直接轉發） | T_INFO_DATA_523="大廳"<br>button_icon_goback<br>button_icon_gomain | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8618` | 0 | `0x00715560` (L387513) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8700` | 2 | `0x00811D50` (L496208)<br>`0x00AAE3D0` (L803421) | +0[2]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8702` | 0 | `0x00823C60` (L503856)<br>`0x00A80D40` (L783371) | （無 stack 寫入／直接轉發） | button_teamchange<br>button_gamestart<br>button_Ready | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8710` | 1 | `0x0082D530` (L508089)<br>`0x00A95760` (L792601) | +0[1]=Src |  | C->S Room 重顯示模式查詢（4B {0/4/6}，82D530 L508153，僅 room+1228==1 且 mgr+6701!=0 時發送） | 已驗證 |
| `8716` | 2 | `0x00668030` (L313032) | +0[2]=Src |  | C->S Win8 CreateChar_Special1 初始化查詢（**2B**，668030）→ S->C 8717 隊伍清單（R13 M-16 已實作） | 已驗證 |
| `8724` | 1 | `0x005EE370` (L258033) | +0[1]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8726` | 1 | `0x005EE620` (L258110) | +0[1]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8740` | 0 | `0x00623310` (L282545) | （無 stack 寫入／直接轉發） |  | C->S 進頻道列表前置通知（0B，623310；button_multiplay 於開啟 win 51 前發送，無對應 S->C 回覆） | 已驗證 |
| `8750` | 1 | `0x00811BF0` (L496178) | +0[1]=Src |  | C->S Room 觀戰開關請求（**1B `{u8 enable}`**，button_observer_left/right → sub_811BF0 L496178–496196；客戶端 sender 本身不作房長檢查，伺服器 R14 限房長、比賽中拒絕；只回請求端 S->C 8751） | 已驗證 |
| `8800` | 1 | `0x006F2A40` (L371627)<br>`0x0092D500` (L625029) | +0[1]=Src | button_episode_exit<br>button_cancel<br>sprite_episode_plainback_1 | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `8802` | 0 | `0x00942570` (L635465)<br>`0x0095D660` (L649111)<br>（共 4 處） | （無 stack 寫入／直接轉發） | button_option<br>button_back<br>button_cancel | C->S 練習／AI 模式離開或過場（**0B**，95D660 L649352 / 942570 / 994950 / 99E700）→ S->C 8803（0B no-op，vtbl[81]=978B20） | 已驗證 |
| `8804` | 8 | `0x00602B50` (L268261) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |

## 觀察者（900x）與 VSLobby / 互動小遊戲 / 檢舉 / 活動（91xx..95xx）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `9000` | 0 | `0x00B0AEE0` (L847545) | （無 stack 寫入／直接轉發） |  | C->S Observer 連線初始化（0B） | 已驗證 |
| `9002` | 8 | `0x00B0B0A0` (L847584) | （無 stack 寫入／直接轉發） |  | C->S Observer 請求（8B） | 部分 |
| `9004` | 動態 (`v5 + 5`) | `0x00B0BD80` (L847900) | +0[1]=a2<br>+1[4]=GetTickCount()<br>+5[dyn(v6)]=v4 |  | Observer-channel client sender `00B0BD80` requires its object fields and non-null a3, then uses `sub_C6F920` to copy composer bytes and calls `sub_C6E8E0` with `v5+5`. This is a source cursor formula, not server reply semantics or runtime reachability. | 部分 |
| `9009` | 0 | `0x00B0BE50` (L847930) | （無 stack 寫入／直接轉發） |  | C->S Observer 離開（0B） | 部分 |
| `9100` | 0 | `0x00A69440` (L772252)<br>`0x00A71E80` (L776477) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9102` | 0 | `0x00A694F0` (L772270) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9110` | 4 | `0x00A6B630` (L773285) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9130` | 53 | `0x00A6CEE0` (L773997) | +44[1]=v26<br>+45[4]=v37<br>+49[4]=v30 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9134` | 4 | `0x00A6D5F0` (L774177) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9140` | 16 | `0x00A6E610` (L774726) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9146` | 4 | `0x00A6E860` (L774785) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9156` | 動態 (`&v4[v8 + 1] - v3`) | `0x00A690C0` (L772174) | +0[15]=Src<br>+19[dyn(v8 + 1)]=Destination |  | `00A690C0` client source copies a 15B prefix, stores `strlen(Destination)` as a dword, and includes the NUL-terminated string only when the length is positive; one indexed direct caller is preserved. Keep `20+v8` symbolic and do not infer a server reply contract. | 部分 |
| `9160` | 4 | `0x00A71480` (L776147) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9170` | 0 | `0x00AAD870` (L803166) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9176` | 0 | `0x00AAD7C0` (L803148) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9180` | 0 | `0x00A7B7F0` (L781251) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9184` | 8 | `0x00600E80` (L267244) | （無 stack 寫入／直接轉發） |  | C->S 進入頻道/模式請求（{u32 arg, u32 channel_id} 8B，600E80） | 已驗證 |
| `9190` | 4 | `0x00A722D0` (L776559) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9194` | 4 | `0x00AAD040` (L802889) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9198` | 4 | `0x00A999D0` (L794446) | +0[4]=v9[0] |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9200` | 0 | `0x00AAD6A0` (L803119) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9210` | 0 | `0x006EAD60` (L368808) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9220` | 16 | `0x00A69BF0` (L772491) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9226` | 0 | `0x00A8A510` (L787735) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9232` | 0 | `0x00913250` (L611974)<br>`0x00AE5940` (L832157)<br>（共 3 處） | （無 stack 寫入／直接轉發） | button_minigame_join<br>button_minigame_waitlist_exit<br>T_MSG_VL_MINIGAME_008="請問要從等待隊伍當中退出嗎？" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9234` | 4 | `0x00AE5870` (L832137) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9236` | 0 | `0x00AE57C0` (L832119) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9238` | 0 | `0x00AE5710` (L832101) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9257` | 0 | `0x00A5E4E0` (L766553) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9270` | 4 | `0x00A634E0` (L768851) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9300` | 15 | `0x005FCAE0` (L265269) | +0[15]=Buffer |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9302` | 動態 (`(_BYTE *)v16 - v22`) | `0x005FD010` (L265425) | +0[15]=Buffer<br>+19[dyn(Src + 1)]=v21 |  | `005FD010` copies a 15B prefix, stores `Src` as a dword, and copies `Src+1` bytes from the source buffer; indexed direct callers are retained. The `20+Src` expression is client-source evidence only, not a fixed contract or proof of reachability. | 部分 |
| `9315` | 0 | `0x00AE59F0` (L832175) | （無 stack 寫入／直接轉發） | button_minigame_join<br>button_minigame_waitlist_exit<br>T_MSG_VL_MINIGAME_008="請問要從等待隊伍當中退出嗎？" | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9319` | 8 | `0x00ADE6E0` (L828579) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9320` | 0 | `0x00A6D880` (L774251) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9323` | 0 | `0x00A6DA70` (L774314) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9340` | 8 | `0x00A6D360` (L774100) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9362` | 0 | `0x00AB20C0` (L805278) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `9444` | 0, 4 | `0x00603290` (L268518)<br>`0x00725D50` (L394135)<br>（共 4 處） | +0[4]=52 | sprite_pcbang<br>sprite_pcbang_done<br>button_retry | （未個別命名，請參照欄位與字串） | 結構已抽出 |

## ID 檢查、球團名稱、廣播道具（1001x..1002x）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `10010` | 0, 17 | `0x006AD7E0` (L342894)<br>`0x007C4670` (L462343) | +0[17]=(const void *)(this + | button_submit<br>button_cancel<br>button_ok | C->S IDCheck／PopupRenameConfirm client sender branches（不命名 server 語義）：IDCheck `sub_6AD7E0 case 3` 送 0B；PopupRenameConfirm `sub_7C4670` mode 2/3 的 button_cancel/button_ok 送 char[17]（17B）。mode 2 是球團改名 UI 分支，但 mode 3 未證為球團改名；整個 PID 保留 M-18，兩種 wire 長度不可合併 | 部分 |
| `10012` | 17 | `0x007C2B00` (L461527) | +0[17]=v27 + 221 | button_ok<br>T_MSG_RENAME_005="名字要中文2個字. 英文4個字."<br>button_cancel | C->S PopupRename 球團改名輸入（17B 固定名稱欄；textinput_clubid_after） | 結構已抽出 |
| `10014` | 17 | `0x007C4670` (L462343) | +0[17]=(const void *)(this + | button_submit<br>button_cancel<br>button_ok | C->S PopupRenameConfirm 球團改名確認（17B 固定名稱欄；T_MSG_CLUB_063） | 結構已抽出 |
| `10021` | 動態 (`&v18[Src + 1] - (_BYTE *)&v17`) | `0x005F6290` (L261910) | +0[4]=Src<br>+4[dyn(Src + 1)]=Destination | T_MSG_SHOUT_003="已經使用廣播道具了. 若要再使用請等 %d秒."<br>T_MSG_SHOUT_006="廣播使用失敗"<br>T_MSG_SHOUT_005="因不良訊息 使用廣播失敗" | `005F6290` requires non-null Source and retains the `v21`/`Src` guards before copying `Src+1` bytes after the cursor header; title text references `T_MSG_SHOUT_*`. Preserve `5+Src`; this does not prove runtime reachability or server semantics. | 部分 |

## 活動（1200x）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `12001` | 4 | `0x00A95C90` (L792775) | +0[4]=1 | snsd.txt<br>button_matchroommode_prev<br>button_emotionShortCut_OK | C->S SNSD 活動/CharId（snsd.txt） | 部分 |

## 外部/網頁認證、任務與 VSLobby cheat（1500x..1540x）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `15001` | 197 | `0x00728EC0` (L395637) | +0[17]=Src<br>+17[36]=&Src[13]<br>+57[21]=(const void *)(v8 + 38<br>+86[41]=(const void *)(v7 + 14<br>+127[33]=(const void *)(v6 + 14<br>+160[37]=(const void *)(v5 + 14 |  | C->S 網頁啟動登入（197B：@0 version[17]、@86 acct[41]、**@127 password[33]=mgr+1457**；@17[36] 在 sender 中零填充、@160[37] 語義未證。靜態 callers：`sub_72A910`→`sub_727FB0`→`sub_728EC0`，另有 UI `sub_728BA0`→`sub_728EC0`；這是 source call graph，不證明 virtual dispatch/runtime reachability。register 綁定／strict 只驗已有 hash 且拒絕 passwordless row；open 忽略密碼並保留 remote gate。Sender 是靜態證據，stock-client runtime 待 M-15） | 已驗證 |
| `15003` | 4 | `0x00597000` (L211440)<br>`0x00784100` (L434831)<br>（共 4 處） | +0[4]=0 | button_retry<br>button_ok<br>button_exit | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15004` | 0 | `0x005F4750` (L261179) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15007` | 10 | `0x00A6F920` (L775353) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15009` | 6 | `0x005F4A70` (L261266) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15011` | 10 | `0x00A6FEF0` (L775509) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15013` | 4 | `0x00A6F310` (L775151) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15015` | 4 | `0x005F4B70` (L261288)<br>`0x00A6ECA0` (L774946) | +0[4]=Src |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15017` | 6 | `0x00A700C0` (L775552) | （無 stack 寫入／直接轉發） |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15018` | 10 | `0x00A70250` (L775601) | （無 stack 寫入／直接轉發） |  | C->S VSLobby 任務 cheat（"clear %d"） | 已驗證 |
| `15019` | 2 | `0x00A70250` (L775601) | +0[2]=v28 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15020` | 10 | `0x00A70250` (L775601) | +0[4]=v19 |  | （未個別命名，請參照欄位與字串） | 結構已抽出 |
| `15301` | 0 | `0x00812190` (L496308) | （無 stack 寫入／直接轉發） |  | C->S 房間準備切換（0B，812190；客戶端無任何 1530x S->C handler，準備狀態經 6017 op=2 @27 廣播） | 已驗證 |
| `15401` | 41 | `0x006316D0` (L289731) | +0[41]=(const void *)(v3 + 14 |  | C->S 進頻道帳號預檢（41B {char[41] account=mgr+1416}，6316D0 → S->C 15402） | 已驗證 |

## 心跳與客戶端診斷回報（20000..20002）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `20000` | 0 | `0x005E77E0` (L254591) | （無 stack 寫入／直接轉發） |  | C->S 心跳（20s 間隔，0B） | 已驗證 |
| `20002` | 2049 | `0x0072C230` (L396930) | +0[2049]=Destination | error.log<br>\\error.log | C->S DirectX 診斷/error.log 回報（2049B） | 已驗證 |

## P2P 中繼控制通道（走主 TCP，32100..32118）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `32101` | 12 | `0x00722AF0` (L392701)<br>`0x0083D060` (L514649)<br>（共 4 處） | （無 stack 寫入／直接轉發） | T_MSG_NET_002="網路設置中..." | C->S P2P 後端設定回覆（**12B {u32 seq, i32 code, i32 mgr+556}**；83D060 L514721 所有玩家含 Host 皆立即回覆） | 已驗證 |
| `32103` | 5, 53 | `0x0083D320` (L514738)<br>`0x00AA5970` (L799679)<br>（共 3 處） | +0[4]=Src<br>+4[1]=a2<br>+5[4]=Destination<br>+21[2]=v11<br>+23[4]=v18<br>+39[2]=v13<br>+41[4]=v17 |  | C->S STUN/RTT 位址回報（**53B** {u32 seq@0, i8 status@4, char[16] pub_ip@5, u16 pub_port@21, char[16] loc_ip@23, u16 loc_port@39, i32 avg_rtt@41, i32 +548@45, i32 a3@49}；seq 不符或早期中止為 **5B** {seq,status}；AEF220 L836285；原版收滿 5 次 STUN 回包直接抄伺服器觀測 IP:port（L835183..835203），僅逾時 fallback 抄 loc（L835144）；**F-40** 起伺服器將 pub_ip 綁定 TCP peer_ip，並丟棄非公網直連的偽造公網 loc_ip 防 32106 打洞反射） | 已驗證 |
| `32107` | 4 + 動態 (`(_BYTE *)v10 - (_BYTE *)v14`) | `0x0083D520` (L514803)<br>`0x00AA5B70` (L799744)<br>（共 3 處） | +12[15]×v17@41=Destination<br>+27[16]×v17@41=v4<br>+43[2]×v17@41=v8<br>+45[4]×v17@41=v5<br>+49[4]×v17@41=v7 |  | `00AEF630` derives a row count from a local table span divided by 148 and advances the output cursor through 41B entries; layout formula `12+41*v17` stays symbolic. Source evidence does not prove a count bound, runtime reachability, or a server contract. | 部分 |
| `32109` | 4 + 動態 (`(_BYTE *)v6 - (_BYTE *)v10`) | `0x0083DB10` (L514955)<br>`0x00AA5F20` (L799846)<br>（共 3 處） | +8[15]×v13@19=Destination<br>+23[4]×v13@19=v4 |  | `00AEFA40` derives a row count from a local table span divided by 148 and advances the cursor through 19B entries; layout formula `8+19*v13` stays symbolic. Source evidence does not prove a count bound, runtime reachability, or a server contract. | 部分 |
| `32113` | 10 | `0x0083E120` (L515173)<br>`0x00AA61B0` (L799927)<br>（共 3 處） | +0[4]=0 |  | C->S Host／HSServer-Client 就緒回報 **10B {u32 seq@0, i32 res@4, u16 port@8}**（AEFD10：玩家 Host state 5 送 {seq,0,0}；HSServer 模式 Client state 8 送 {seq,0,port}；錯誤 -1 Host 綁定逾時 / -2 state 7 `0xD1 「5」` 逾時 / -3 state 8 逾時） | 已驗證 |
| `32115` | 8 | `0x0083E6C0` (L515359)<br>`0x00AA6690` (L800090)<br>（共 3 處） | （無 stack 寫入／直接轉發） |  | C->S state 6 連線結果 **8B {u32 seq@0, i32 res@4}**（AEFE90：0=已 ENet 連上玩家 Host，6025 後於此 peer 送 Composer `1101`；-1=5s 逾時） | 已驗證 |
| `32117` | 12 | `0x00A2B040` (L744688) | （無 stack 寫入／直接轉發） |  | C->S Game 初始化遙測（12B {1000, op, val}，A2B040 L744688；Game OnInit A0B870 L731211 發送，無需回覆） | 已驗證 |

## 大廳擴充（40000..40002）

| PID | Payload 長度 | 代表發送函式（VA / `.c` 行） | 寫入欄位摘要（節錄） | 字串線索 | 語義註解 | 信心度 |
|---:|---|---|---|---|---|---|
| `40001` | 12 | `0x00AE7560` (L833083)<br>`0x00AE7680` (L833108)<br>（共 11 處） | （無 stack 寫入／直接轉發） |  | C->S GM/除錯指令（12B `{i32 op,arg,arg2}`，AE7560..AE80A0 → 40000；R13 逐角色更新 BP/SP/等級；R14 四個 shop stage 為 op=1/4/5 在 40000 後補 `5002 type=3`＋`6077`＋`6011`，Room op=1 以 `6017 op=1` 更新本人/名單；第十七輪 Room op=4/5 另推 `6077{0,sp,bp}`，由所有 `CInterfaceLayer` 共用 pre-dispatch 更新本地 CharManager。`40000` 本身只在 Lobby 註冊，Room 無可見 `40000` 回執或 layer-local `6011`。原版 Lobby 聊天 `$buyskillslot` 僅在 `C:\WINDOWS\system32\CheatSetting.txt` 首次檢查可開啟時解析（只測試 fopen，不讀檔案內容），發 `{9,-1,-1}`；目前 server 僅實作 op=1..5，op=9 即使 GM 也回 `40000{9,0}`，不改 `6116.extra_slots`，不構成公開付費流程） | 已驗證 |
| `40002` | 15 | `0x00702D30` (L379161)<br>`0x00825E40` (L504648) | +0[15]=v468 | button_chat_tab_lobby<br>T_MSG_CHAT_003="您已重複輸入達5次，請稍候再輸入"<br>button_chat_all | C->S 聊天 /rt（15B char[15] name，Lobby 702D30 L381034 / Room 825E40 L506226；**無 S2C 40003 handler**；R13 F-27 已實作：房長於等待中房間刷新 6174＋8002(2)；GM `/rt <name>` 將目標自商城以 6064＋重掛頭像、自房間／比賽以 4002{0} 拉回大廳，並以分層正確的 5002 回覆） | 已驗證 |
