# 登入 / 大廳 / 房間 流程

本文件整理 Client 從連線到進入房間的封包時序。資料來自 JCE 官方 FSSB 原始碼
（`program/server/FSServer_Ver_0_8/GameServer/*.cpp`、
`program/client/Current/Source/GameEx/InterfaceLayer_*.cpp`），
並以 `FreeStyleU_DEVM.exe` 反編譯交叉核對。

> ⚠️ 官方 source 的 **client 與 server 版本不一致**：例如 server 的
> `SendLoginResult`（1004）只 compose `iErrorCode` + `int`，而 client 的
> `Process_UserCertResult` 會再讀 `szUKey` / `szLoginTime` / `szSubstitutionID`。
> 因此下方 payload 以 **server 端實際 compose 的欄位**為準，並標註差異。

## 0. 連線與握手

見 [protocol_overview.md](protocol_overview.md#1-連線與握手)：
C→S `10`（空）→ S→C `11`（密鑰）→ C→S `12`（空）→ 之後全部加密。

## 1. 認證（LoginServer，state = NEXUS_INITIAL）

server 端 `CLoginProcessPacket::ProcessPacket`：

| 方向 | ID | 名稱 | 說明 |
|---|---|---|---|
| C→S | 1003 | `C2S_REQ_USERCERT` | 認證請求（一般） |
| C→S | 1023 | `C2S_REQ_USERCERT2` | 認證請求（full-court / 第二版） |
| S→C | 1004 | `S2C_USERCERT_RESULT` | `int iErrorCode`（+成功時 `int`） |
| S→C | 1024 | `S2C_USERCERT_RESULT2` | `int iErrorCode` |
| C→S | 1013 | `C2S_REQ_USERLOGIN` | 登入（另一版流程） |
| S→C | 1014 | `S2C_USERLOGIN_RESULT` | `int iErrorCode`（+ `int iBeginner`） |

- 1003 的 client 端 compose（`CInterfaceLayer_Channel::SendRequest_UserCert`，`bGameServer=true`）：
  `szUserID[]`, `szGameID[]`, `szUKey[]`, `szGameKey[17]`, `szIPAddress[]`,
  `iIsPCRoom(int)`, `bySvrGroup(BYTE)`。
- 1023（同函式 `bGameServer=false`）：
  `szUserID[]`, `szGameID[]`, `szUKey[]`, `szGameKey[17]`,
  `iIsPCRoom(int)`, `szLoginTime[]`, `swGameMode(short)`。
- server 端 `Process_FSLogin`（處理 1003）讀：
  `szUserID[]`, `szGameID[]`, `szUKey[]`, `szGameKey[]`, `szLocalIPAddress[]`,
  `iPCStation(int)`, `bGroup(BYTE)`, `pbyGuidAckMsg[]`。
  → 與 client compose 欄位接近（`iPCStation`↔`iIsPCRoom`、`bGroup`↔`bySvrGroup`），
  但 server 版多讀 `pbyGuidAckMsg`（AntiCp）。

exe 觀察：`sub_5F5330`（0x5F5330）為 1003/1023 的 compose 主體，
內含硬編碼 `szGameKey = "A187FC0631150D53"`，並從 game system 複製
userid / gameid / ukey / IP 等，最後加 `iIsPCRoom` 與 `bySvrGroup`（1003）
或 `swGameMode`（1023）。

## 2. 選伺服器（Channel）

> 本層（含 3001–3012、6007–6012、6038–6039）的**逐欄 payload 與 exe layout**
> 請見 [lobby_room.md](lobby_room.md)。

server 端 `CFSGameThread` / `CLoginProcessPacket`：

| 方向 | ID | 名稱 | 說明 |
|---|---|---|---|
| C→S | 6008 | `C2S_FS_GAMESVR_LIST_REQ` | `int iLeague` |
| S→C | 6007 | `S2C_FS_GAMESVR_LIST_RES` | 遊戲伺服器列表 |
| C→S | 6010 | `C2S_FS_GAMESVR_SELECT_REQ` | `int iProcessID` |
| S→C | 6009 | `S2C_FS_GAMESVR_SELECT_RES` | 選定結果 |
| S→C | 6015 | `S2C_FS_AVATAR_INFO_RES` | 角色資訊 |
| S→C | 6005 | `S2C_FS_USERRECORD_LIST` | 战绩列表 |
| S→C | 6251 | `S2C_CHANNEL_TYPE` | 頻道類型 |

## 3. 大廳（Lobby，state = NEXUS_LOBBY）

server 端 `CLobbyProcessPacket::ProcessPacket`：

| 方向 | ID | 名稱 | server handler |
|---|---|---|---|
| C→S | 6038 | `C2S_USER_INFO_REQ` | `Process_FSLRequestUserInfo` → 6039 |
| S→C | 6039 | `S2C_USER_INFO_RES` | （userinfo + avatar） |
| C→S | 3001 | `C2S_REQ_ROOMLIST` | `Process_FSLRequestRoomList` → 3002 |
| S→C | 3002 | `S2C_ROOM_INFO` | 房間列表 |
| C→S | 3005 | `C2S_REQ_CREATE_ROOM` | `Process_FSLCreateRoom` → 3006 |
| S→C | 3006 | `S2C_CREATE_ROOM_RESULT` | `iErrorCode, RoomInfo` |
| C→S | 3007 | `C2S_REQ_JOIN_ROOM` | `Process_FSLJoinRoom` → 3008 |
| S→C | 3008 | `S2C_JOIN_ROOM_RESULT` | `iErrorCode, RoomInfo` |
| C→S | 6012 | `C2S_FS_AVATAR_SELECT_REQ` | `Process_FSChooseAvatarInfo` → 6011 |
| S→C | 6011 | `S2C_FS_AVATAR_SELECT_RES` | 角色列表 |
| C→S | 6061 | `C2S_ENTER_ITEMPAGE_REQ` | `Process_FSIEnterItemPage` → 6062 |
| C→S | 6101 | `C2S_ENTER_SKILLPAGE_REQ` | `Process_FSSEnterSkillPage` → 6102 |
| C→S | 6300 區 | 好友/情書 | `CFriendProcessPacket` |
| C→S | 6411 區 | 俱樂部 | `CClubProcessPacket` |
| C→S | 6151 區 | 排行 | `CRankProcessPacket` |
| C→S | 6381–6386 | AntiCp（HackShield） | `Process_FSR…` |

## 4. 房間 / 遊戲（state = NEXUS_ROOM / NEXUS_GAME）

server 端 `CRoomProcessPacket::ProcessPacket`，遊戲層詳見
[game_layer.md](game_layer.md)：

| 方向 | ID | 名稱 | server handler |
|---|---|---|---|
| C→S | 6017 區 | 房間成員/準備 | `Process_FSR…` |
| C→S | 7004 | `C2S_PLAY_SCENE_REQ` | `Process_FSGPlaySceneRequest` |
| C→S | 7006 | `C2S_PLAY_SCENE_END` | `Process_FSGPlaySceneEnd` |
| C→S | 7008 | `C2S_TURN_START_EVENT` | `Process_FSGTurnStartEvent` |
| C→S | 7010 | `C2S_TURN_END_EVENT` | `Process_FSGTurnEndEvent` |
| C→S | 7012 | `C2S_QUARTER_END_ACK` | `Process_FSGQuarterEndAck` |
| C→S | 7014 | `C2S_SHOOT` | `Process_FSGShoot` |
| C→S | 7020 | `C2S_TIME_REQ` | `Process_FSGTimeRequest` |
| C→S | 7028/7030/7032/7034/7036 | 籃板/助攻/抄截/阻攻/撿球 | `Process_FSGRebound/Asist/Steal/Block/PickupBall` |
| C→S | 7051 | `C2S_GAME_RESULT_REQ` | `Process_FSGSendGameResult` |
| C→S | 7061 | `C2S_GAMEEXIT_REQ` | `Process_FSGGameExit` |
| C→S | 7064 | `C2S_GAME_TERMINATED_RES` | `Process_FSGTerminateGame` |
| C→S | 7065 | `C2S_PEER_DISCONNECTED_REQ` | `Process_FSGDisconnectedGame` |
| C→S | 7067 | `C2S_GAME_TIME_RES` | `Process_FSGSetGameTime` |
| C→S | 7069 | `C2S_CHECK_GAME_PLAY_REQ` | `Process_FSRCheckGamePlayInput` |

## 5. exe 分派對應（快速對照）

- 遊戲層 S2C/C2S 分派：`sub_A28430`（0xA28430）→ 見 [game_layer.md](game_layer.md#3-sub_a28430-id--handler)。
- UI/房間層：`sub_A60CD0`（0xA60CD0）、`sub_A4BE60`（0xA4BE60）。
- 大廳/房間的 `S2C_CHAT`(5002)、`S2C_NOTICE`(5202)、`S2C_JOIN_ROOM_RESULT`(3008)、
  `S2C_INVITE_USER`(3012) 等由 `sub_A28430` 轉 vtable（`vtbl+66/71/70…`）。

## 6. 版本差異備註

- 官方 server 的 `SendLoginResult` 與 client 的 `Process_UserCertResult` 欄位不一致。
- exe 的 1004 handler（`sub_A37FD0`，0xA37FD0）只讀 `int`（-18/-19 時顯示錯誤訊息），
  與 server 的 `iErrorCode + int` 相符。
- 6009 `S2C_FS_GAMESVR_SELECT_RES`：server `SendDestGameSvr` compose 順序為
  `szGameID[]`, `szIP[]`, `usPort`；client `Process_GameServerSelect` 讀
  `sPort`, `szGameID[]`, `szIPAddress[]`（**順序相反**）。實作時以 exe 的
  decomposer 順序為準。
- 7019/7071/7073/7075/7112 不在官方 header，屬 TW 2013-04-16 版特有。
