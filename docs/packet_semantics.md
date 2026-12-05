# 封包語意與用途（Packet Semantics）

本文件解釋 `FreeStyleU_DEVM.exe`（TW 2013-04-16）↔ 伺服器之間**每一個封包的
語意與用途**。完整的 ID/方向/handler/payload 索引請先看
[packet_reference.md](packet_reference.md)；分層的逐欄剖析請看
[login_flow.md](login_flow.md) / [lobby_room.md](lobby_room.md) /
[room_layer.md](room_layer.md) / [game_layer.md](game_layer.md)。

> **權威順序**：凡 exe 與 JCE 官方 source 不一致時，以 **exe 的 compose/
> decomposer** 為準（TW 版協定與官方 source 不同版）。官方 source 用來確認
> 語意與欄位意義。

---

## 0. 協定架構

```
client ──TCP──> login server (1003/1004, 1023/1024, 1013/1014, 6385/6386)
       ──TCP──> game server  (6008/6007, 6010/6009, 6012/6011, 3001.., 60xx, 70xx)
       ──UDP──> host / P2P   (C2H 1000-1035, H2C 6600-6620, 1101-1106)
```

- **伺服器權威（TCP）**：request/response 配對，ID 7001–7110 為遊戲進行期。
- **主機權威（P2P）**：角色動作由 host 轉發，不經 server。
- 封包框架：8-byte header（`+0..3` tag、`+4..5` id、`+6..7` len）；遊戲層
  9-byte（`+4` checksum、`+5..6` id、`+7..8` len）。詳見
  [protocol_overview.md](protocol_overview.md)。

### 封包前綴與方向

| 前綴 | 方向 | 意義 |
|---|---|---|
| `C2S_` | client → game/login server | 請求 |
| `S2C_` | server → client | 回覆/廣播/通知 |
| `C2H_` | client → host | 主機權威動作 |
| `H2C_` | host → client | 主機權威廣播 |
| `C2L_/L2C_` | client ↔ login server | （官方保留，TW 版少用） |

---

## 1. 連線與握手

| 方向 | ID | 用途 |
|---|---|---|
| C→S | 10 | 連線請求（空） |
| S→C | 11 | 傳送加密種子（≥16B） |
| C→S | 12 | 握手完成（空） |

握手後所有封包加密。加密為 XOR + 遞增，密鑰由 id 11 的 payload 衍生
（`s1=1942215`，與官方 client 的 `1823489` 不同 → TW 版專有）。

---

## 2. 認證（LoginServer）

### C2S_REQ_USERCERT (1003) / S2C_USERCERT_RESULT (1004)
- **用途**：client 向伺服器證明身份，取得 `szUKey` 工作階段密鑰。
- **exe compose（`005F5330`/`00623490`，固定 205B + 選用 41B tail）**：

| offset | size | 語意（exe） |
|---:|---:|---|
| 0 | 41 | `szUserID[15]` + 11B + 15B（base+1416 起） |
| 41 | 4 | `iSiteCode`（base+3860） |
| 45 | 21 | `szLoginTime[21]`（base+3864） |
| 66 | 4 | int（base+4052） |
| 70 | 15 | `szGameID[15]`（base+4057） |
| 85 | 33 | `szUKey[33]`（base+1457） |
| 118 | 33 | 33B（base+3613） |
| 151 | 37 | 37B（base+1527） |
| 188 | 17 | `szGameKey[17]` = `"A187FC0631150D53"` |
| 205 | 16 | `szIPAddress[16]`（tail，`bGameServer=true`） |
| 221 | 4 | `usPort` |
| 225 | 21 | `szLoginTime[21]` |

- **官方 GameServer `CLoginProcessPacket.cpp:91 Process_FSLogin`** 讀：
  `szUserID[15], szGameID[15], szUKey[33], szGameKey[17], szLocalIPAddress[16],
  iPCStation(int), bGroup(BYTE), pbyGuidAckMsg[SIZEOF_GUIDACKMSG=20]`（121B）。
- ⚠️ **LoginServer `CFSLoginThread.cpp:271` 有同名 `Process_FSLogin`**，但讀
  `int iUserIndex` + `szUserID[15], szGameID[15], szUKey[37], szGameKey[17],
  iPCStation, szLoginTime[], 36B VersionData` → **與 client 1003 不符**；
  1003 對應 **GameServer** 版。
- **1004**：`int iErrorCode`（0=成功）。exe handler `sub_A37FD0` 只在
  -18/-19 時顯示錯誤訊息。
- ⚠️ exe 1003 的欄位邊界仍應以真實 client 抓封包最終確認（目前由 compose
  程式碼推斷，205B base 已多處比對官方登入欄位）。

### C2S_REQ_USERCERT2 (1023) / S2C_USERCERT_RESULT2 (1024)
- **用途**：第二版認證（full-court；同一 compose 函式，`bGameServer=false`）。
- 1023：`szUserID[15], szGameID[15], szUKey[33], szGameKey[17],
  iIsPCRoom(int), szLoginTime[21], swGameMode(short)`（官方
  `SendRequest_UserCert`，`InterfaceLayer_Channel.cpp:1990`）。
- 1024：`int iErrorCode`。

### C2S_REQ_USERLOGIN (1013) / S2C_USERLOGIN_RESULT (1014)
- **用途**：另一版登入流程。1014 = `int iErrorCode, int iBeginner`。

### C2S_ANTICPGUID_REQ (6385) / S2C_ANTICPGUID_ACK (6386)
- **用途**：HackShield/AntiCp GUID 交換。6385 空；6386 官方 adds
  `iIsPCRoom, bySvrGroup, pUserIDInfo[], pGameIDInfo[], szGameKey[],
  szIPAddress[], byAckMsg[]`。
- 注意：`C2S_ANTICPSVR_ACK (6382)` → `S2C_ANTICPSVR_RES (6383)` 是**另一條**
  AntiCp 流程（見 §6 與 protocol_overview §6）。
- **長度有兩種，無法從原始碼判定出貨版**：伺服器 `CProcessPacket.cpp` 把 6382
  寫成兩份、用 `#ifdef _CRCMEMCHK` / `#else` 分岔，client 也對應分成
  HShield 版與 `#else` 版：
  - `_CRCMEMCHK`：`Read((PBYTE)byAckMsg, ANTICPSVRACKLEN)` = **40 B**
    （`AntiCpSvrFunc.h:23`），client 側 `BYTE byAckMsg[40]`。
  - 非 `_CRCMEMCHK`：`Read((PBYTE)byAckMsg, SIZEOF_ACKMSG)` = **56 B**
    （client `common/HShield.h:187`），即完整 HackShield ack。
  即使 6382 走 56 B 版，exe 的組框是迴圈 `memcpy`，長度仍是動態的，所以本文件
  不寫死位元組數。6385 則只在 `#ifndef _CRCMEMCHK` 才存在（另一份 `#ifdef`
  版本不存在，因此 `official_handlers.json` 只看到一份）。

---

## 3. 頻道 / 伺服器選擇

### C2S_FS_GAMESVR_LIST_REQ (6008) → S2C_FS_GAMESVR_LIST_RES (6007)
- **用途**：取得遊戲伺服器（頻道）列表。
- 6008：`int iLeague`。
- 6007（exe layout）：`iCode, iNum, N×(iProcessID, szChannelName[41],
  iCurUser, iMaxUser, iLevelMin, iLevelMax, stClubMemNum(short),
  bUnk1..3, iUnk4..6)`（每筆 78B）。

### C2S_FS_GAMESVR_SELECT_REQ (6010) → S2C_FS_GAMESVR_SELECT_RES (6009)
- **用途**：選擇頻道，server 回傳要連的遊戲伺服器位址。
- 6010：`int iProcessID`。
- 6009（exe layout）：`iCode, szGameID[15], szIP[16], int port`。
  官方 client 讀順序為 `sPort, szGameID, szIPAddress`（**相反**）→ 以 exe 為準。

### C2S_FS_AVATAR_SELECT_REQ (6012) → S2C_FS_AVATAR_SELECT_RES (6011)
- **用途**：選擇角色插槽。6012：`int iDir`。
- 6011：角色列表（`iCode, iIsChar, iSlotType, iCurSlotNum, iTotalSlotNum,
  szGameID[15], Lv, League, Position, Point, Coin, …`）。

### S2C_FS_AVATAR_INFO_RES (6015) / C2S_FS_AVATAR_INFO_REQ (6016)
- TW 版停用（ exe 無 6016 送出）。

### S2C_CHANNEL_TYPE (6251)
- **用途**：通知頻道類型（`short swType, short swMode`）。

### S2C_NOTICE (5202)
- **用途**：系統公告。`int iCode, int iType, int iPC`。

---

## 4. 大廳（Lobby）

### C2S_REQ_ROOMLIST (3001) → S2C_ROOM_INFO (3002)
- **用途**：分頁取得房間列表。
- 3001：`int iRoomType, int iReadMode, int iPage, int iDir, int iFindStartID`。
- 3002：多筆封包：OP0 標頭（`iRoomType, iCode, iMode, iPage`）+ OP1 每房一筆
  + OP4 結尾。

### C2S_REQ_CREATE_ROOM (3005) → S2C_CREATE_ROOM_RESULT (3006)
- **用途**：開房。3005：`int iRoomType, SRoomInfo, int iRoomLv`。
- 3006：`iErrorCode, RoomInfo`。

### C2S_REQ_JOIN_ROOM (3007) → S2C_JOIN_ROOM_RESULT (3008)
- **用途**：加入房間。3007：`int iRoomType, int iMode, UINT uRoomID`。
- 3008：`iErrorCode, RoomInfo`。

### C2S_REQ_L_USERLIST (3003) → S2C_L_USER_INFO (3004)
- **用途**：取得大廳使用者列表。

### C2S_CHAT (5001) → S2C_CHAT (5002)
- **用途**：大廳/房間聊天。
- 5001：`int iType, char szToGameID[], int iChatSize, char szText[]`
  （`iType==3` 為悄悄話，帶 `szToGameID`；`iType==6` 為巨集）。
- 5002：`iType, iResult, iLen, szChat, szGameID[]`。

### C2S_USER_INFO_REQ (6038) → S2C_USER_INFO_RES (6039)
- **用途**：查詢其他玩家資料。
- 6038：`short sType, char szGameID[], BYTE bGroup, short sRankType`。
- 6039：`btOk` + avatar/戰績（官方 adds `AvatarInfo, pMyUser, sIsFriend,
  szClubName, iMinExp, iMaxExp, sRankType, UserAvatarInfo, bGroup, pServer`）。

### C2S_ROOM_MEMBER_REQ (6044) → S2C_ROOM_MEMBER_RES (6045)
- **用途**：檢視房間成員（旁觀/等待隊）。6044：`int iMode, int iRoomID`。

### C2S_CHANGE_LOBBY_REQ (6004) → S2C_CHANGE_LOBBY_RES (6003)
- **用途**：切換大廳分頁。6004：`int iLobbyID`。

### S2C_INVITE_USER (3012)
- **用途**：被邀請通知。

### C2S_SELECT_GAMEMODE_REQ (6205) → S2C_SELECT_GAMEMODE_RES (6206)
- **用途**：選擇遊戲模式。6206：`short swMode, short swSuccess`。

### S2C_POSITION_SELECT_REQ (7201) / C2S_POSITION_SELECT_RES (7202)
- **用途**：選擇位置（SG/PG…）。7202：`int iPosition`。

### S2C_ATTENTION_PLAYER (6036) / S2C_CONNECT_HOST_REQ (6037)
- 6036：`iCode, iType, iCategory, iRank, szGameID[]`（熱門玩家）。
- 6037：通知連到 host。**注意：client handler `Process_ConnectToHost`
  （`InterfaceLayer_Room.cpp`）本體整段被 `/* */` 註解**，TW exe 收到後
  不會有任何反應；要不要實作看你的 client 版本。

---

## 5. 房間（Room）

### C2S_TEAM_MEMBER_REQ (6018) → S2C_TEAM_MEMBER_RES (6017)
- **用途**：取得房內成員名單。
- 6017 為**多筆封包**：OP0 `iTeamIdx`；OP1 `iTeamIdx` + 142B 記錄；
  OP2 `iTeamIdx, szGameID[15], iReady`；OP4 `iTeamIdx`。
- **exe 記錄為 142B**（官方只送 53B）→ 詳 `room_layer.md §4.1`。

### C2S_TEAM_CHANGE_REQ (6020)
- **用途**：換隊。6020：`int iDestTeamIdx`。

### C2S_READY_REQ (6022) → S2C_READY_RES (6023)
- **用途**：準備/取消準備。6023：`int iErrorCode`。

### C2S_GAME_READY_OK_REQ (6024)
- **用途**：客戶端載入完成（PlayReadyOk）。

### C2S_READYHOST_RES (6026) → S2C_READYHOST_REQ (6027)
- **用途**：host 端準備。6026 官方 reads `iSuccess, szIPAddress, usPort`；
  6027 client reads `cReadChar, szUserID, szIPAddress, usPort`。

### C2S_SCORE_ADD_REQ (6028) → S2C_SCORE_ADD_RES (6029)
- **用途**：加分。6028：`DWORD dwUserID, DWORD dwDeltaScore, int iShootSuccessTime`。
- 6029：官方 server 只 `#define` 不送（**死封包**）。

### S2C_INITIALGAME_REQ (6030) / C2S_INITIALGAME_RES (6031)
- **用途**：遊戲初始資料（名字/隊/位置）。6030：`iCount, N×113B, iPairCount,
  pairs, iUnk`；6031：`int iSuccess`。

### C2S_CHANGE_GAME_MODE_REQ (6032) → S2C_CHANGE_GAME_MODE_RES (6033)
- **用途**：房主變更遊戲模式。6032：`int iOp, SFSGameModeInfo, int iParamIdx,
  int iParamValue`；6033：`iCode, iGameMode, iParamNum, pGameModeInfo, iFullCourt`。

### C2S_ROOM_INFO_IN_ROOM_REQ (6034) → 4010 + S2C_CHANGE_COURT_RES (6041)
- **用途**：取得房內房間資訊。6034 空；server 送 4010（135B@2人）+ 6041
  （`int iCourtIdx`）。

### C2S_CHANGE_COURT_REQ (6040) → 6041
- **用途**：換場地。6040：`int iDir`。

### C2S_GAMESTART_PAUSE_REQ (6046) → S2C_GAMESTART_PAUSE_RES (6047)
- **用途**：暫停。6047：`int iTeam`。

### C2S_USER_IPADDRESS_RES (6048) → S2C_USER_IPADDRESS_REQ (6049) / C2S_ROOM_IPADDRESS_RES (6050)
- **用途**：網路檢查（UDP relay 位址）。
- 6048：4×(`szIP[16], usPort`)；6049：`iNetworkCode[, szIP[16], usPort]`；
  6050：`iNum, N×(szGameID[15], 4×(szIP[16]+usPort))`。

### C2S_CHANGE_ROOM_PASS_REQ (6053) → S2C_CHANGE_ROOM_PASS_RES (6054)
- **用途**：改房鎖。6053：`char szPassWord[17]`；6054：`szPassword[]`。

### C2S_CHANGE_POSITION_REQ (6055) → 6056 / 6057
- **用途**：換位置。6055：`short sSlotNumber, short sNewPosition`；
  6056：`stSlotNum, stPos`；6057：`stUserNum, stNewSlotNum, szGameID[]`。

### C2S_GAME_START_HALFTIME_REQ (6058) → 6059 / 6060
- **用途**：要求下半場開始。6059：`BYTE byStatus`；6060：空。

### C2S_REQ_EXIT_ROOM (4001) → S2C_EXIT_ROOM_RESULT (4002)
- **用途**：離開房間。4001 空；4002：`int iCode`。

### C2S_INVITE_USER (4003) → S2C_INVITE_RESULT (4014)
- **用途**：邀請玩家。4003：`int iMode, char szInviteUserID[]`；
  4014：`iMode, iRes, szUserID[]`。

### C2S_MAKE_USER_EXIT (4005) → S2C_MAKE_USER_EXIT (4006)
- **用途**：房主踢人。4005：`char szBannedUserID[]`；4006：`szGameID[]`。

### C2S_TEAM_INFO_IN_ROOM (7302) → S2C_TEAM_INFO_IN_ROOM (7301)
- **用途**：房內隊伍資訊。7301：`m_TeamHome, m_TeamAway`。

### C2S_LOADING_PROGRESS_SND (7303) → S2C_LOADING_PROGRESS_RES (7304)
- **用途**：載入進度。7303：`int iLoadProgress`。

### C2S_PING_CHECK_REQ (7305)
- **用途**：ping/影格資訊。`iMode, iTick, iFrameTime`。

### C2S_CHANGE_TEAM_MEMBER_NUM_REQ (7307) → S2C_CHANGE_TEAM_MEMBER_NUM_RES (7308)
- **用途**：變更隊伍人數。7307：`int iMemberNum, char szGameID[]`；7308：`iNumber`。

### C2S_GAMESTART_FAIL (6052)
- **用途**：遊戲啟動失敗通知。

---

## 6. 前置流程（進遊戲前）

### S2C_TCP_CONNECT_READY_REQ (6083) / C2S_TCP_CONNECT_READY_RES (6084)
- **用途**：Server 要求 client 準備 TCP（P2P 準備）。6083：`int iType,
  char szIP[16]`；6084：`int iType`（0=請求 host, 1=準備好）。
- **exe 無 6083 literal**（不送不收）。

### 6083 的雙重身分（`C2S_CHECK_ALIVE_REQ` = `S2C_TCP_CONNECT_READY_REQ`）
- 官方 header 把同一個號給了兩個名字：client 版 `S2C_TCP_CONNECT_READY_REQ`、
  server 版 `C2S_CHECK_ALIVE_REQ`（server `Process_FSCheckAlive`）。
  **不是** `S2C_CHECK_ALIVE_RES` —— 那個名字屬 `CommonLib/FSCommon.h` 的 6084
  （見 [id_conflicts.md](id_conflicts.md) §3.2）。

### C2S_GAME_START_OK_REQ (6085) → S2C_GAME_BONUS_NOTICE_REQ (6086)
- **用途**：client 通知開始（帶 shoot seed）。6085：`int iShootSeed`；
  6086：花式進球通知。

### S2C_UNIFORM_ENABLE (6087)
- **用途**：球衣功能啟用。6087：`int iEnable`（exe 讀 1 byte）。
- **送點**：`SendUniformInfo(0)`（建立/進入房間，`CLobbyProcessPacket.cpp:492-495`
  等 5 處）與 `SendUniformInfo(2)`（球衣到期）。模擬器在 3006/3008 之後補送
  `iEnable = 0`。

### C2S_SELECT_UNIFORM_REQ (6089) → S2C_SELECT_UNIFORM_RES (6090)
- **用途**：選擇球衣。6089：`int iType`；6090：`int iType`（exe 讀 1 byte）。
- **6087 不是 6089 的回包**：`SendUniformInfo(1, iType)` 只送 6090，且要旗標真的
  翻轉（`iType 1` 需 `m_iClubUniformCode > 0`、`iType 0` 需 `m_bUseClubUniform`）。
  6087 `iEnable` 屬於 mode 0/2（進房、球衣到期）。
- 模擬器沒有俱樂部球衣，兩個方向都不翻旗標 → 6089 **完全靜默**。

### C2S_SELECT_CHAT_TAB_REQ (6091)
- **用途**：聊天模式。`int iMode`。

### C2S_SEND_CHARACTER_CHECK_REQ (6094)
- **用途**：檢查舊角色。6094：`char szGameID[]`；server 回
  `iSuccess, bSvr, iGameIDIndex, szGameIDOld`。

---

## 7. 道具頁（Item Page）

### C2S_ENTER_ITEMPAGE_REQ (6061) → S2C_ENTER_ITEMPAGE_RES (6062)
- **用途**：進入道具頁。6062：`iCode, iCategory`（官方 adds
  `iSuccess, iSpecialItemTab`；client reads `bPPLNike, bPPLAgain2006`）。

### C2S_EXIT_ITEMPAGE_REQ (6063) → S2C_EXIT_ITEMPAGE_RES (6064)
- **用途**：離開道具頁。6064：`iCode`（官方 adds `iSuccess`）。

### C2S_USERITEM_LIST_REQ (6065) → S2C_USERITEM_LIST_RES (6066)
- **用途**：我的道具清單。6065：`int iCategory, int iPage`（exe 多送 `int 0`）。
- 6066：`iItemKind, iPage, iItemNum, N×(iItem, iStatus, iDay, iHour, iMin,
  iSellPrice, iPropertyKind)`。

### C2S_SHOPITEM_LIST_REQ (6067) → S2C_SHOPITEM_LIST_RES (6068)
- **用途**：商店清單。6067：`int iKind, int iCategory, int iPage`。
- 6068：`iSex, iItemKind, iPage, iItemNum, N×(iSlotNo, iItemCode, iSellType,
  iBuyPrice, iIsNew, iIsInMyItem, iLevel, iPropertyKind, btPCBang, iSellOut)`。

### C2S_ITEM_SELECT_REQ (6069) → S2C_ITEM_SELECT_RES (6070)
- **用途**：道具操作（使用/購買/出售/送禮）。
- 6069：`int iItemNum, N×(int iOp, int iItemIndex[, iSelectParam0..3,
  iLvCondition, recvID, title, textLen, text, szSSN2])`。
- 6070：`iOpCode, [iSuccess, iItem, iPointBonus, iOpCodeNext]`。

### C2S_RESET_FEATURE_REQ (6073) / C2S_AVATAR_SELECT_INITEM_REQ (6075)
- 6075：`int iDir`（在道具頁選角色）。**注意**：client `PacketDef.h` 把
  `C2S_AVATAR_SELECT_INITEM_REQ` 定在 **6071**、server `FSGameCommon.h` 定在 **6075**
  （見 [id_conflicts.md](id_conflicts.md) §3.1），且 server 端 `case` 已被註解。
  本文件採 server 版；若客戶端是 TW exe，送出的號要再以 exe 驗（兩號在 exe 內
  都沒有字面值）。

### S2C_MONEY_CHANGE_RES (6077)
- **用途**：金錢變動。`iCode, iCoin, iPoint`。

### C2S_CASH_INFO_REQ (6078) / C2S_SHOPITEM_SELECT_REQ (6079) → S2C_SHOPITEM_SELECT_RES (6080)
- 6079：`int iOp, int iItemCode`；6080：`iOpCode`。

### C2S_GOBACK_CHANNEL_PAGE_REQ / C2S_LOGOUT_REQ (6081) → S2C_GOBACK_CHANNEL_PAGE_RES / S2C_LOGOUT_RES (6082)
- **用途**：刪除角色位置紀錄。

### C2S_UNIFORM_LIST_REQ (6121) → S2C_UNIFORM_LIST_RES (6122)
- **用途**：球衣清單。6121：`int iPage`；6122：`iPage, iItemNum, N×sUniform`。

### C2S_SET_USE_UNIFORM_REQ (6123) → S2C_SET_USE_UNIFORM_RES (6124)
- **用途**：設定球衣。6123：`int iOp, int iItemIdx`；6124：`iSuccess, iItemIdx`。

---

## 8. 技能商店（Skill Shop）

### C2S_ENTER_SKILLPAGE_REQ (6101) → S2C_ENTER_SKILLPAGE_RES (6102)
- **用途**：進入技能頁。6102：`iCode`（官方 adds `iSuccess`）。

### C2S_EXIT_SKILLPAGE_REQ (6103) → S2C_EXIT_SKILLPAGE_RES (6104)
- **用途**：離開技能頁。6104：`iCode`。

### C2S_SKILL_LIST_REQ (6105) → S2C_SKILL_LIST_RES (6106)
- **用途**：可學技能列表。6105：`int iCategory, int iPage`。
- 6106：`iCategory, iPage, iTrainingNum, N×(skill), iSkillNum, iFreeStyleNum`。

### C2S_BUY_SKILL_REQ (6107) → S2C_BUY_SKILL_RES (6108)
- **用途**：購買技能。6107：`int iCategory, int iTrainingNo, int iSellType,
  int iSkillNo, int iFreestyleNo`。
- 6108：`iSuccess, iCategory, iTrainingNo, iSkillNo, iConditionSkillNo,
  iPointBonus, iFreestyleNo, iConditionFreestyleNo`（失敗僅 `iSuccess=-14`）。

### S2C_STAT_CHANGE_REQ (6110)
- **用途**：能力值資訊。`iSkillParam1, iSkillParam2, pGameIDInfo[]`。

### C2S_USER_SKILL_INVENTORY_REQ (6113) → S2C_USER_SKILL_INVENTORY_RES (6114)
- **用途**：我的技能清單。6113：`int iType`；6114：`iNum, SkillSlot[]`。

### C2S_USER_SKILL_SLOT_REQ (6115) → S2C_USER_SKILL_SLOT_RES (6116)
- **用途**：裝備技能槽。6115：`int iType`；6116：`iMaxSlotNum, stPeriod,
  stPeriod2, iNum, m_aGameSkillSlot[]`。

### C2S_INSERT_TO_SLOT_REQ (6117) → S2C_INSERT_TO_SLOT_RES (6118)
- **用途**：技能裝備。6117：`int iType, int iSkillNo`；6118：`iSuccess,
  iSkillKind, iSkillIndex, iPrevSkillIndex`（官方 adds `iSuccessCode, iType,
  iSkillNo, iConditionSkillNo`）。

### C2S_INSERT_TO_INVENTORY_REQ (6119) → S2C_INSERT_TO_INVENTORY_RES (6120)
- **用途**：技能放回倉庫。6119：`int iKind, int iOp, int iSkillNo`；
  6120：`iSuccessCode, iKind, iOp, iSkillNo`。

---

## 9. 排名（Rank）

### C2S_ENTER_RANKING_REQ (6151) → S2C_ENTER_RANKING_RES (6152)
- **用途**：進入排行頁。6152：`iLeague, iYear, iMonth`。

### C2S_TOTAL_RANKING_REQ (6153) → S2C_TOTAL_RANKING_RES (6154)
- **用途**：總排行。6153：`iGameMode, iType, iCategory, iPage`；
  6154：`iRankType, iCategory, iPage, iNumRank, N×(iGrade, iValue, szGameID)`。

### C2S_CHANGE_RANK_COMMENT_REQ (6155)
- **用途**：改簽名。`iType, iCategory, szGameID, szComment`。

### C2S_USER_RANKING_REQ (6157) → S2C_USER_RANKING_RES (6158)
- **用途**：玩家排行資料。6157：`iGameMode, iGameIDIndex, szGameID`；
  6158：`iCode, iCharacterType, iFaceID, iItemNum, m_aSeasonRecord,
  m_aTotalRecord, m_RankerID[], szAlias[]`。

### C2S_EXIT_RANKING_REQ (6159) → S2C_EXIT_RANKING_RES (6160)
- 6160：`iCode`。

### C2S_CLUB_RANK_LIST_REQ (6161) → S2C_CLUB_RANK_LIST_RES (6162)
- **用途**：俱樂部排行。6161：`iType, iCategory, iPage`。

### C2S_CLUB_RANK_REQ (6163) → S2C_CLUB_RANK_RES (6164)
- **用途**：俱樂部排行資料。6163：`szClubName`。

### C2S_USER_ALL_RANK_REQUEST (10002/10004/10006)
- **用途**：全民排行（三個_mode_）。reads `szRequestGameID, szGameID, iLeague,
  iSeasonUserRank, iSeasonUserValue, iTotalUserRank, iTotalUserValue`。
- **方向更正**：10002/10004/10006 是 `R2G_*_RES`（Rank→Game 回包），
  請求端 10001/10003/10005 是 `G2R_*_REQ`。GameServer 的
  `CRankProcessPacket.cpp:60-62` 把這三個 `case` **整段包在 `/* */` 裡**，
  所以官方伺服器根本不處理——`Process_UserAllRankRequest` 只是括號內的死碼。
- **注意**：`1002`/`1023` 這種四位數 ID（host 層動作）與 `10001`–`10006`
  五位數 ID 是兩個完全不同的號段，別因為長得像就併在一起看。

---

## 10. 社群：好友 / 信件 / 禮物

| ID | 方向 | 用途 |
|---|---|---|
| 6300 | S2C | 好友名單 `btNumFriend, sGameFriendInfo[]` |
| 6301 | S2C | 信件清單 `btPaperNum, N×(btIndex, btIsCheck, dwDate, szSendID, szMsgTitle)` |
| 6302 | S2C | 禮物清單 `btPresentNum, N×(btIndex, btIsCheck, dwDate, szSendID, szTitle)` |
| 6305 | C2S | 信件內容請求 `index` |
| 6306 | S2C | 信件內容 |
| 6307 | C2S | 禮物內容請求 `index` |
| 6308 | S2C | 禮物內容 |
| 6309 | C2S | 接受禮物 `index` → 6341 |
| 6310 | C2S | 送信 `recvID, title, textLen, text` → 6311 |
| 6311 | S2C | 送信結果 |
| 6314 | S2C | 收到信件 `btIndex, dwDate, szSenderID, szTitle` |
| 6315 | S2C | 收到禮物 |
| 6316 | C2S | 刪信/禮 `Opcode, indexCnt, index[]` → 6317 |
| 6320 | C2S | 群發好友訊息 `msgLen, msg` |
| 6321 | C2S | 單獨傳訊 `recvID, msgLen, msg` |
| 6330 | C2S | 加好友 `OpCode, friendID, res` → 6331 |
| 6335 | C2S | 刪好友 `friendID` → 6336 |
| 6340 | S2C | 好友狀態更新 `btStatus, btPosition, szFindID` |
| 6341 | S2C | 接受禮物結果 `index` |
| 6342/6344/6346/6348/6350 | S2C | 好友/俱樂部 ID 變更（exe 分派 `sub_A672D0` 等） |

---

## 11. 俱樂部（Club）

| ID | 方向 | 用途 |
|---|---|---|
| 6411 | C2S | 進入俱樂部 |
| 6413 | C2S | 退出俱樂部 |
| 6420 | S2C | 俱樂部會員名單 |
| 6421 | S2C | 會員更新 |
| 6422 | S2C | 管理者更新 |
| 6423 | S2C | 會員刪除 |
| 6424 | C2S | 會員請求 |
| 6426 | C2S | 管理者會員請求 `page` |
| 6428 | C2S | 會員管理更新 `OPCode, targetID, uniformNum` → 6429 |
| 6440 | C2S | 俱樂部清單 `page` → 6441 |
| 6442 | C2S | 俱樂部招募清單 → 6443 |
| 6444 | C2S | 新增招募 `szPRText` |
| 6445 | C2S | 俱樂部資訊 `OpCode, clubSerial` → 6446 |
| 6447 | C2S | 修改俱樂部資訊 `OpCode, type, szURL, szIntro` → 6448 |
| 6450 | C2S | 創建俱樂部 `szClubName, type, szURL, szIntro` → 6451 |
| 6452 | C2S | 解散俱樂部 → 6453 |
| 6454 | C2S | 加入俱樂部 `CSN` → 6455 |
| 6456 | C2S | 退出俱樂部 → 6457 |
| 6460 | C2S | 俱樂部公告 `page` → 6461 |
| 6462 | C2S | 新增公告 `OPCode, szText` |
| 6470 | C2S | 俱樂部版 `page` → 6471 |
| 6472 | C2S | 新增留版 `OPCode, szText, index` |
| 6480 | C2S | 球衣清單 → 6481 |
| 6482 | C2S | 球衣使用 `itemIndex` |
| 6484 | C2S | 球衣試用 `itemcode` → 6485 |
| 6490 | C2S | 上傳隊標 `OPCode` → 6491 |
| 6492 | C2S | 隊標完成 `OPCode` → 6493 |
| 10010 | C2S | 改名建議 `pClub` |
| 10012 | C2S | 重複名檢查 `szClubName_After` → `iResult` |
| 10014 | C2S | 設定重複名 `szClubName_After` → `iResult` |

---

## 12. 組隊 / 對戰比對（Team Match，8xxx）

| ID | 名稱 | 用途 |
|---|---|---|
| 8001/8002 | `C2S_WAIT_TEAM_LIST_REQ` / `S2C_WAIT_TEAM_LIST_RES` | 等待中的隊伍清單 |
| 8003/8004 | `C2S_READY_TEAM_LIST_REQ` / `S2C_READY_TEAM_LIST_RES` | 已準備的隊伍清單 |
| 8005/8006 | `C2S_ENTER_WAIT_TEAM_REQ` / `S2C_ENTER_WAIT_TEAM_RES` | 加入等待隊 |
| 8007/8008 | `C2S_EXIT_WAIT_TEAM_REQ` / `S2C_EXIT_WAIT_TEAM_RES` | 離開等待隊 |
| 8009/8010 | `C2S_ENTER_READY_TEAM_REQ` / `S2C_ENTER_READY_TEAM_RES` | 進入已準備隊 |
| 8011/8012 | `C2S_CANCEL_TEAM_MATCH_REQ` / `S2C_CANCEL_TEAM_MATCH_RES` | 取消配對 |
| 8013/8014 | `C2S_REG_TEAM_REQ` / `S2C_REG_TEAM_RES` | 登記隊伍 |
| 8015/8016 | `C2S_CANCEL_REG_TEAM_REQ` / `S2C_CANCEL_REG_TEAM_RES` | 取消登記 |

> 這一區有 6 個 ID 的**官方 server `case` 被註解**（`C2S` 側全滅）：8009
> (`Process_FSTEnterTeamRoom`)、8015 (`Process_FSTRExitTeamRoom`)，加上遊戲層的
> 7004/7006/7008/7010/7036。其中 8009、7004、7006、7008、7010、7036 的
> **exe 仍有 compose 點**（client 照送）；8015 連 compose 都沒有。
> 實作伺服器時若要「照官方行為」，這幾支應該收下封包但不回應。
| 8017/8018 | `S2C_GOTO_TEAM_MODE_REQ` / `C2S_GOTO_TEAM_MODE_RES` | 切到組隊模式 |
| 8019/8020 | `C2S_CREATE_TEAM_REQ` / `S2C_CREATE_TEAM_RES` | 建立隊伍 |
| 8021/8022 | `C2S_TEAM_POWER_REQ` / `S2C_TEAM_POWER_RES` | 隊伍戰力 |
| 8023/8024 | `C2S_TEAMINFO_IN_TEAM_REQ` / `S2C_TEAMINFO_IN_TEAM_RES` | 隊內隊伍資訊 |
| 8025 | `C2S_CHANGE_TEAM_INFO_REQ` | 變更隊伍資訊 |
| 8027/8028 | `C2S_REQUEST_TEAM_MATCH_REQ` / `S2C_REQUEST_TEAM_MATCH_RES` | 請求配對 |
| 8029 | `C2S_CLUB_TEAM_LIST_REQ` | 俱樂部隊清單 |
| 8036/8037 | `C2S_CREATE_AVATAR_REQ` / `S2C_CREATE_AVATAR_RES` | 創角 |
| 8038/8039 | `C2S_FS_AVATAR_DELETE_REQ` / `S2C_FS_AVATAR_DELETE_RES` | 刪角 |
| 8040/8041 | `C2S_CHECK_EMPTYSLOT_REQ` / `S2C_CHECK_EMPTYSLOT_RES` | 空插槽查詢 |

---

## 13. P2P 公開位址（9xxx）

| ID | 名稱 | 用途 |
|---|---|---|
| 9001/9002 | `H2U_PUB_ADDR_REQ` / `U2H_PUB_ADDR_RES` | host 向 UDP relay 問自己的公開位址 |
| 9010/9011 | `H2C_CLIENT_OPEN_REQ` / `C2H_CLIENT_OPEN_RES` | host 通知 client 開啟 P2P |
| 9012/9013 | `C2H_HOST_OPEN_REQ` / `H2C_HOST_OPEN_RES` | client 通知 host 開啟 P2P |

---

## 14. 任務系統（15xxx，TW 版專有）

官方 source **無** 15xxx 定義（grep 0 hit）→ 為 TW 版新增的「任務」子系統。
client 端的 `CDataMyQuest` 物件證實。

| ID | 用途（從 exe 上下文推斷） |
|---|---|
| 15001 | 任務資料同步（90B，含 UserID/QuestID/進度） |
| 15003 | 完成任務（按 `Ctrl+S`：`WM_KEYDOWN` 260 / scancode 115） |
| 15004 | 請求任務清單 |
| 15007/15009/15011/15013 | 任務操作（開始/放棄/完成/查詢） |
| 15015 | 任務清單更新（server → client 推送） |
| 15017/15018/15019/15020 | 任務事件 / 通知 |
| 15301 | 任務相關（少量） |
| 15401/15402 | 任務報酬 / 完成回報 |

> **15008 server handler `sub_A6F3E0`** 建立 `CDataMyQuest` 物件，讀
> `int iOp, short wQuestID, int iParam, short wCount` → 確認是任務資料。

---

## 15. UDP/P2P 中繼（32xxx，官方 Nexus 協議）

> **更正（2026-12-05）**：此前把 `32xxx` 判為「client 內部 UI 事件匯流排」
> 是錯的。`32xxx` 是官方 **Nexus**（center/login 轉送伺服器）的
> **UDP / P2P 中繼協議**，TW exe 有完整實作。證據：exe 收到 32100 後會
> 立刻組成 32101 回傳（`sub_722AF0`：`if (a2==32100) { ... sub_C6E600(32101,...) }`），
> 與 `S2C_REQUIRE_UDP_PACKET → C2S_UDP_DATA` 語意完全吻合；
> 32103/32107 由 client 組成、32102/32108/32110 由 client 處理，皆在
> `CInterfaceLayer_Room::sub_80D250`。

官方定義（`program/server/FSServer_Ver_0_8/Nexus/NexusCommon.h`）：

| ID | 官方名稱 | 方向 | exe |
|---:|---|---|---|
| 32100 | `S2C_REQUIRE_UDP_PACKET` | S→C | `sub_722AF0`（讀 2 int → 送 32101）；Room `sub_83D060`；game `sub_A29BD0` |
| 32101 | `C2S_UDP_DATA` | C→S | client 組成（`sub_722AF0` / `sub_A29BD0` / `sub_AA5670`） |
| 32102 | `S2C_ADD_UDP_PEER` | S→C | Room `sub_83D320`（→ 32103） |
| 32103 | `C2S_ADD_UDP_PEER_FAIL` | C→S | `sub_83D320` 組成 |
| 32104 | `S2C_REMOVE_PEER` | S→C | —（未見獨立 handler） |
| 32105 | `C2S_P2P_READY` | C→S | — |
| 32106 | `S2C_P2P_All_READY` | S→C | Room `sub_83D520`（→ 32107） |
| 32107 | `C2S_START_P2P` | C→S | `sub_83D520` 組成 |
| 32108 | `S2C_END_P2P` | S→C | Room `sub_83DB10`（→ 32109） |
| 32109 | `C2S_END_P2P`（官方未定義，推定） | C→S | `sub_83DB10` 組成 |
| 32110 | `S2C_REMOVEALL_PEER` | S→C | Room `sub_83DC70` |
| 32112 | 官方未定義 | S→C | Room `sub_83E120`（→ 32113） |
| 32113 | 官方未定義 | C→S | `sub_83E120` 組成 |
| 32114 | 官方未定義 | S→C | Room `sub_83E6C0`（→ 32115） |
| 32115 | 官方未定義 | C→S | `sub_83E6C0` 組成 |
| 32117 | 官方未定義 | C→S | 遊戲層 `sub_A2B040`（`1000, type, value`） |

- 32104 / 32105 / 32111 在 exe 中**完全沒有** literals（不送也不收），
  只有官方 `#define`；32109 / 32113 / 32115 / 32117 為 exe 獨有
  （官方 Nexus 只到 32110）。
- 32xxx 的全部 **C→S 組框點**：`sub_C6E600(321xx, …)` 只出現在
  `sub_722AF0` / `sub_83D060` / `sub_A29BD0` / `sub_AA5670`（32101）、
  `sub_83D320` / `sub_AA5970` / `sub_AEF220`（32103）、
  `sub_83D520` / `sub_AA5B70` / `sub_AEF630`（32107）、
  `sub_83DB10` / `sub_AA5F20` / `sub_AEFA40`（32109）、
  `sub_83E120` / `sub_AA61B0` / `sub_AEFD10`（32113）、
  `sub_83E6C0` / `sub_AA6690` / `sub_AEFE90`（32115）、
  `sub_A2B040`（32117）— 每個 ID 在 **UI / Room(VSLobby) / game 三層各有一組**
  （32101 另外多一個 `sub_722AF0`，因為它也是 32100 的直接回應）。

- `32118` **不是封包 ID**：它是 client 內部 UI 事件通道，
  `sub_C6E650(32118, <封包 id>, buf, len)` 把「剛送出的封包」包成 UI 事件
  （例：`sub_C6E600(32101,…) → sub_C6E650(32118, 32101,…)`）。

### 15.1 exe 端讀寫位移（反向推定）

官方 source 沒有 32xxx 的 handler 程式碼（Nexus 只有 `#define`），所以下列
位移/長度是由 exe 反編譯的 `Src = a2 + N`／`memcpy` 與組框的 length 表達式
回推，**尚未由官方 handler 證實**。方向＝exe 收到（S→C）或送出（C→S）。

> 本表是 **Room 層**（`sub_80D250`）的簡短／否定版；host 與遊戲層組成的
> **完整長度版本**（32103/32107/32109/32113/32115/32117）見 §15.2。

| ID | 方向 | 佈局 |  bytes |
|---:|---|---|---:|
| 32100 | S→C 收 | `int @0`（要求序號） | ≥8 |
| 32101 | C→S 送 | `int 序號; int type; int value`（type = -1 / -2 / 0） | 12 |
| 32102 | S→C 收 | `int userID @0`；`char[16] @4`；`short @20` | 22 |
| 32103 | C→S 送 | `int 0; char -3` | 5 |
| 32106 | S→C 收 | `int userID @0`；`int count @4`；之後 **count × 51B**：`char[15]`＋`char[16]`＋`short`＋`char[16]`＋`short` | 8+51n |
| 32107 | C→S 送 | `int 0` | 4 |
| 32108 | S→C 收 | `int userID @0`；`int value @4` | 8 |
| 32109 | C→S 送 | `int 0` | 4 |
| 32110 | S→C 收 | `int userID @0`；`int @4`；`char[15] @8` | 23 |
| 32112 | S→C 收 | `int @0`；`int @4`；`short @8`；`char[16] @10`；`short @26`；`int @28`；`int @32`；`int @36`；`int @40` | 44 |
| 32113 | C→S 送 | `short 0; short 0; short -1; short -1; short 0` | 10 |
| 32114 | S→C 收 | `int userID @0`；`char[16] @4`；`short @20`（與 32102 同構） | 22 |
| 32115 | C→S 送 | `int 0; int -2` | 8 |

處理細則（`sub_808D30()[69]` 是「自己的 user id」）：

- **32102 / 32108 / 32114 是同一模式**：`@0` 是自己 → 本地執行
  （`sub_AEE230` / `sub_AEE8E0` / `sub_AEEB40`）；否則代表「這則公告不是
  給我的」，於是組一個**否定回應**封包轉送出去
  （32102→32103、32108→32109、32114→32115）。
- **32106 是變動長度**：`@4` 是元素數，每個元素 51B（兩組
  `char[16] + short`，即「成員＋位址」配對）。全部解析完後若 `*@0` 是自己
  就更新本地 P2P 清單，否則組 32107（4B 的 `int 0`）轉傳。
- **32100 為「要求上報」**：`sub_722AF0` 讀 `@0`（序號）＋`@4`，立刻組
  32101 `(序號, -1, 0)`。
- **32101 有三個變體**：`sub_722AF0`（UI 層）送 `(序號, -1, 0)`；
  `sub_A29BD0`（遊戲層）送 `(序號, -2, 0)`；`sub_AA5670`（房間層）送
  `(輸入[0], 0, this[+139])` — 第二個欄位像是有意義的**狀態碼**，
  第三個是附帶的 id。

> 32113 / 32115 為 exe 獨有（官方 Nexus 只到 32110），語意由相鄰的
> 32102→32103 / 32108→32109 推斷為「同型態的失敗／否定回應」封包。
>
> 模擬器實作建議：先做 **32100→32101** 與 **32102/32108/32114 的否定
> 回應**（`32103/32109/32115`），即可讓 client 走完 P2P 協商；32106 的
> 51B 元素需再對照 server 端 Nexus 的組框才能完全對齊。
- `0xa60cd0` 主分派器把 32xxx 丟到 `LABEL_133`（未知 ID）**不代表它是內部
  事件** — 真正的處理在 Room 層（見上表）與 game 層。
- Nexus 的 **1xxx–5xxx**（`C2S_REQ_CHECK_VERSION` 1001、`C2S_REQ_LOGIN` 1005、
  `C2S_REQ_CHOOSE_CHANNEL` 2001、`C2S_REQ_QUICK_JOIN` 3009、
  `C2S_WHISPER` 5003、`C2S_REQ_FRIEND_LIST` 5009、`C2S_NOTICE_REQ` 5201…）
  與 SW exe 的 1xxx/2xxx/3xxx/4xxx/5xxx 版**互相冲突**（例：exe 1001 =
  `C2H_CHARACTER_MOVE`，Nexus 1001 = `C2S_REQ_CHECK_VERSION`），屬不同
  伺服器/版本層，**未併入**本文件的主表（見 [id_conflicts.md](id_conflicts.md)）。

### 15.2 exe 送出的完整形式（host / 遊戲層）

上表是 **Room 層**（`CInterfaceLayer_Room::sub_80D250`）收到 S→C 時的解析。
C→S 的部分由 **host / 遊戲層**（`sub_AEF220` / `sub_AEF630` / `sub_AEFA40` /
`sub_AEFD10` / `sub_AEFE90`，均在 game-start 管理器內，`this[69]` = 自己的
user id）組成，格式比 Room 層的「否定回應」完整版得多：

| ID | 組成函式 | 佈局 | bytes |
|---:|---|---|---:|
| 32103 | `sub_AEF220(this, char a2, int a3)` | `int myID`；`char a2`；`char[16]`；`short`；`char[16]`；`short`；`int`（`this[444]/this[448]`）；`int`（`this[548]`）；`int a3` | 53 |
| 32107 | `sub_AEF630(this)` | `int myID`；`int this[139]`；`int count`；`count × 41B`：`char[15]`＋`char[16]`＋`short`＋`int`＋`int` | 12+41n |
| 32109 | `sub_AEFA40(this)` | `int myID`；`int count`；`count × 19B`：`char[15]`＋`int`（`1600 * rec[+140] / 0.8`，即 0–2000 的百分比） | 8+19n |
| 32113 | `sub_AEFD10(this, int a2, short a3)` | `int myID`；`int a2`；`short a3` | 10 |
| 32115 | `sub_AEFE90(this, int a2)` | `int myID`；`int a2` | 8 |
| 32117 | `sub_A2B040(1000, int type, int value)` | `int 1000`；`int type`（1–4）；`int value` | 12 |

對應關係：

- **32103** 的 `a2` 由 caller 傳入：`sub_AEC030` 送 `(this, 0, -1)`、
  `(this, 0, v13)`、`(this, -1, -2)` — 即「本端 P2P 端點＋結果碼」。
  兩個 `char[16] + short` 推測是**兩組端點**（公開／內部位址＋埠）。
- **32107** 是**完整 P2P 清單**（41B／人），房內每個 member 一筆；
  Room 層的 4B `int 0` 只是「我不是目標」的簡版。
- **32109** 是**個人百分比清單**（19B／人），與 32107 同源（同樣讀
  `this+75` 的 148B member record），但只帶 `name + ratio`。
- **32113 / 32115** 的 `a2` 是**結果碼**：`sub_AEDB20` 送 `0` / `-1`，
  `sub_AEDDB0` 送 `0` / `-2` / `-3`（`-3` 時 `a3` 帶
  `*(WORD*)(a2+80)`）；`sub_AEDD10` 送 `0` / `-1`。
  與 Room 層否定回應的 `int -1` / `int -2` 完全一致 → 二者是同一個欄位。
- **32117** 的 `1000` 是固定值（= `C2H_CHARACTER_INFO` 的 ID），
  `type` 1–4 由 `CLogicLayer_Game::sub_A0B870` 依遊戲事件傳入。

> 這些都是 **exe 端**的組框；官方 Nexus 只有 `#define`，沒有 handler，
> 所以無法從 source 交叉驗證。 Length 由 IDA 的區域變數位移推算
> （例：`sub_C6E600(32107, v10 - v14, v14)`，`v10` 每元素推進 41）。

---

## 16. 遊戲層（7xxx）

見 [game_layer.md](game_layer.md) 與 [packet_reference.md](packet_reference.md)。
摘要：7001–7110 為遊戲進行期，`7003–7036` 為 client→host/game 輸入，
`7041/7052/7063/7070/7102/7104/7108` 為結果/統計，`7101–7107` 為遊戲結束
Control（換邊/重開/離開）。7001/7005/7007/7009/7011/7017/7021/7023/7025/7037/
7039/7043/7045/7054/7066 官方查無 send site（dead ID）；7068
（`S2C_GAME_TIME_RES`）連 header 的 `#define` 都被註解掉，不在 707 聯集內；
7019/7071/7073/7075/7112 為 exe 內部 ID。**7061（`C2S_GAMEEXIT_REQ`）的 server handler
`Process_FSGGameExit` 本體整段被 `/* */` 註解**，官方伺服器收到不做任何事；
TW exe 仍會送（compose 點存在），所以這一支是「送了但沒人處理」。

---

## 17. 未命名 ID（276 個）

`docs/packet_reference.md §3` 列出所有「有 exe 分派但官方 header 未定義」的
ID。它們**全部是 client 端不送出的封包**（對 `sub_C6E600(<id>, ...)` 全檔
搜尋 0 命中），因此屬 **S2C 推送 / 中繼 / 內部** 性質，官方 source 沒有
對應 handler。依 exe 行為分三類：

### (a) P2P 位置／動作中繼（10xxx）

`1038–1047`、`1230`、`1240`、`1242–1245`、`1300/1301/1304`：handler 都是
「由 decomposer 讀出 nested id（`sub_C6EFF0`）與參數，組成新封包轉發」的
relay（會再呼叫 `sub_C6E600`）。語意與 1000–1035 的 C2H/H2C 位置同步相同
（角色座標、動作狀態、球狀態），即 **host 廣播给其他 client 的中繼框架**。
官方 JCE source 把 1000–1035 命名，1038+ 為 TW 版新增的延伸動作。

### (b) client 不處理（`LABEL_133`）

`3016–3040`、`3506/3513/3514/3515`、`5032/5034/5046/5051`、`5314/5317`、
`6076`、`6132`、`6142/6144/6146`、`6171`、`6186` 等在 `sub_A60CD0` 的分支
全部落到 `LABEL_133`（未知 ID，client 直接丟棄）→ 這些是 **TW 版停用或
保留的 ID**，server 送也不會有反應。

### (c) 有 handler 但非協定主流程

| ID | exe handler | 行為（從 exe 推斷） |
|---|---|---|
| 5014/5015 | `sub_A58DE0`/`sub_A58E00` | 載入/倒數進度（`this+245/248`，比對 `v4+4752`） |
| 5552/5562 | `sub_A68700`/`sub_A687F0` | 時間戳（`clock()/1000`）/ ping 延遲紀錄 |
| 6140 | `sub_A65D30` | 大批緩衝（2984B stack）— UI/檔案類 |
| 6199 | `game:sub_A3DFC0` | 遊戲內 UI 事件 |

> 這些 ID 已列入主索引（`docs/packet_reference.md`）的缺口段，SM server 原型
> 不實作它們（送了 client 也不會處理）。

---
