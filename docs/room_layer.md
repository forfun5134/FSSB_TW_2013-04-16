# 房內（in-room）層协议 — 6015–6070

本文件記錄 FreeStyle 街頭籃球 TW 2013-04-16 主執行檔（`FreeStyleU_DEVM.exe`，
Hex-Rays 輸出 `FreeStyleU_DEVM.exe.c`）在 **房間內** 使用的 TCP 封包，並以官方
JCE 原始碼（`program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h`、
`CRoomProcessPacket.cpp`、`CTeamProcessPacket.cpp`、`CFSGameRoom.cpp`、
`CFSGameTeam.cpp`、`CFSGameUser.cpp`；client `GameEx/InterfaceLayer_Room.cpp`）
為權威對照。

> 前提：8-byte header（`+0..3` tag、`+4..5` id、`+6..7` len、payload `+8`），
> 加密規則見 `docs/protocol_overview.md`。本層所有封包皆在加密通道上傳送。

---

## 1. 分派鏈

exe 的封包分派是「基底表 + 畫面層表」兩段式。房間內會同時命中多個界面層，
關鍵鏈如下（`/` 後為 exe 案例所在行）：

| 層 | 函式 | 說明 |
|---|---|---|
| 基底 | `sub_5EB290` (行 256678) | 66 個 case，兜底（6057、6082、6220、6222…） |
| 基底 | `sub_5ECE70` (行 257488) | 另一個兜底表（6056 → `sub_5ECBA0`） |
| 房間 | `CInterfaceLayer_Room::sub_80D250` (行 494225) | 主房間層，30+ case |
| 俱樂部大廳 | `CInterfaceLayer_ClubLobby::sub_642EC0` (行 297279) | 6030/6045/6039 |
| 大廳 | `CInterfaceLayer_Lobby::sub_6F4690` (行 372421) | 6017/6030/6039/6041/6045 |
| VS 大廳 | `CInterfaceLayer_VSLobby::sub_A879E0` (行 ~785k) | 6017/6025/6026/6030/6033/6041/6047/6054/6055… |
| 遊戲邏輯 | `sub_A28430` (行 743505) | 6017/6030/6036/6059/6060 + 7001–7110 |

`sub_80D250` 的房間層 case 表（性值 → handler）：

| id | handler | 意義 |
|---|---|---|
| 4010 (0xFA6) | `sub_80F640` | |
| 6017 (0x1781) | `sub_813C60` | Process_RoomUserList |
| 6021 (0x1785) | `sub_80E3B0` | 練習房錯誤碼（-4/-5/-6） |
| 6025 (0x1789) / 8070 (0x1F86) | `sub_818590` | Process_StartGame |
| 6026 (0x178A) | `sub_80EEF0` | Process_ReadyHostResult |
| 6030 (0x178E) | `sub_816B00` | Process_LoadGame |
| 6033 (0x1791) | `sub_819BF0` | Process_GameModeChange |
| 6039 (0x1797) | `sub_81B900` | Process_UserInfo |
| 6041 (0x1799) | `sub_81BAC0` | Process_CourtChange |
| 6047 (0x179F) | `sub_819600` | Process_PauseGame |
| 6054 (0x17A6) | `sub_836CC0` | Process_ChangeRoomPass |
| 6055 (0x17A7) | `sub_80EB90` | 換位置要求（C2S 5002?） |
| 6076 (0x17BC) | `sub_817690` | |
| 6087 (0x17C7) | `sub_823BA0` | 讀取 1 byte（* a2 != 0） |
| 6090 (0x17CA) | `sub_823C00` | 讀取 1 byte |
| 6122 (0x17EA) | `sub_80EF80` | 清除陣列 |
| 6132 (0x17F4) | `sub_83BDF0` | 複製 15 bytes 到 `this+1703` |
| 6142 (0x17FE) | `sub_81ADD0` | 轉送到 command pool |
| 6144 (0x1800) | `sub_83C210` | 讀 41-byte 條目 ×N |
| 6146 (0x1802) | `sub_83BC90` | |

> **重要**：6023、6027、6029、6036、6037、6049、6050、6056、6059、6060 在
> exe 中 **沒有** client handler（全檔連 literal 都搜不到，只有 6036 在遊戲層
> `sub_A28430` 出現）。這些 ID 在官方 header 有定義，但此版 client 不加處理；
> 詳見 §5「缺口」。

---

## 2. C2S 表（客戶端 → 伺服器）

官方 ID 定義出自 `GameServer/FSGameCommon.h`；exe 端 compose 位址由
`sub_C6E600(id, ...)` 反查。

| id | 官方名 | exe compose | payload | server handler |
|---|---|---|---|---|
| 6016 | C2S_FS_AVATAR_INFO_REQ | `sub_711D60` | — | `CProcessPacket` |
| 6018 | C2S_TEAM_MEMBER_REQ | `sub_811900` | 空 | `Process_FSRRequestTeamMemberList` |
| 6020 | C2S_TEAM_CHANGE_REQ | `sub_8120C0` | `int iTeamID` | `Process_FSRRequestTeamChange` |
| 6022 | C2S_READY_REQ | `sub_812240(1)` | `int iCode` (0/1) | `Process_FSRRequestReady` |
| 6024 | C2S_PLAY_READY_OK_REQ | `sub_A2AF90` | 空 | `Process_FSGPlayReadyOk` |
| 6026 | C2S_READYHOST_RES | `sub_80EEF0`路徑 | `int iCode` | `Process_FSLStartTraining` / `Process_FSGHostReady` |
| 6028 | C2S_SCORE_ADD_REQ | `sub_A489A0` | `int dwCharID, int nGoalPoint, int nAttemptCnt` | `Process_FSGRequestScoreChange` |
| 6031 | C2S_INITIALGAME_RES | `sub_8125D0` | `int iSuccess` | `Process_FSGInitialGame` |
| 6032 | C2S_CHANGE_GAME_MODE_REQ | `sub_8126A0` / `sub_8127A0` | `int iOp, int iGameMode` [, `int iParamIdx, int iParam`] | `Process_FSRChangeGameMode` |
| 6034 | C2S_ROOM_INFO_IN_ROOM_REQ | `sub_811E20` | 空（官方多帶 `iCode` int） | `Process_FSRRequestRoomInfoInRoom`（回 **4010** + 6041） |
| 6038 | C2S_USER_INFO_REQ | 多處 | `short sType, char szGameID[15], BYTE bGroup` | `Process_FSLRequestUserInfo` |
| 6040 | C2S_CHANGE_COURT_REQ | `sub_82DAF0` | `int iDir` (0/-1/1) | `Process_FSRChangeGameCourt` |
| 6042 | C2S_UDP_RESPONSE_RES | — | — | `Process_FSRUDPCheckResponse` |
| 6044 | C2S_ROOM_MEMBER_REQ | `sub_713470` | `int iMode, int iUnk` | `Process_FSLRoomMemberList` |
| 6046 | C2S_GAMESTART_PAUSE_REQ | `sub_812240(0)` | `int iCode` | `Process_FSRRequestGameStartPause` |
| 6048 | C2S_USER_IPADDRESS_RES | — | 4×(`char szIP[16], u16 usPort`) | `Process_FSRUserIPAddress` |
| 6052 | C2S_GAME_START_FAIL_REQ | — | — | `Process_FSGGameStartFail` |
| 6053 | C2S_CHANGE_ROOM_PASS_REQ | `sub_81BD40` | `char szPass[17]` | `Process_FSRChanageRoomPassword` |
| 6055 | C2S_CHANGE_POSITION_REQ | 無（官方 client 有） | `short sSlotNum, short sNewPos` | `Process_FSTChangeUserPosition` |
| 6058 | C2S_GAME_START_HALFTIME_REQ | `sub_7F7BF0` | 空 | `Process_FSRGameStartHalfTime` |

### 2.1 6032 ChangeGameMode 專題

官方 client（`InterfaceLayer_Room.cpp:1825/1844`）：

```
SendRequest_GameModeSelect(iGameMode):  iCode=0, iGameMode
SendRequest_GameModeOption(idx,param):  iCode=1, iGameMode, iParamIdx, iParam
```

server `Process_FSRChangeGameMode`：`Read(iOp); Read(iGameMode);`
`if (iOp==1) { Read(iParamIdx); Read(iParamValue); }`，且只有房主
（`pUser->IsChief()`）可改。成功後 `pRoom->BroadcastChangeGameMode()` 送 6033。

exe 的兩個 compose：
- `sub_8126A0`：`{int iOp, int iParam}`（2 int）
- `sub_8127A0`：`{int iOp=1, int iGameMode, int iParamIdx, int iParam}`（4 int）
  （由 `*(this+4740)==16 → 0` 決定 `iGameMode`）

### 2.2 6048 UserIPAddress 專題

官方 client 回傳 4 個位址（`SendResult_UDPAddr`）：

```
szIPFromAddressHost[16]  usPortHost(u16)
szIPFromAddressClient[16] usPortClient(u16)
szIPLocalAddressHost[16]  usPortLocalHost(u16)
szIPLocalAddressClient[16] usPortLocalClient(u16)
```

server `Process_FSRUserIPAddress` 依序 Read 4 組（IP[16] + u16），再送 6049。

---

## 3. S2C 表（伺服器 → 客戶端）

| id | 官方名 | exe handler | payload |
|---|---|---|---|
| 4010 | S2C_ROOM_INFO_IN_ROOM | `sub_812930` | exe 房間資訊（名稱/密碼/ID/人數/等級限制…），由 6034 觸發 |
| 6015 | S2C_FS_AVATAR_INFO_RES | — | — |
| 6017 | S2C_TEAM_MEMBER_RES | `sub_813C60` | `int OP, int iTeamIdx`；OP1 再加 user record（見 §4） |
| 6023 | S2C_READY_RES | **無** | `int iErrorCode`（-1 = 無 host） |
| 6025 | S2C_GAMESTART_RES | `sub_818590` | `int iErrorCode, char szIP[16], u16 usPort, int iNetworkOption` |
| 6027 | S2C_READYHOST_REQ | **無** | 官方 client 不讀 payload |
| 6029 | S2C_SCORE_ADD_RES | **無** | 未使用 |
| 6030 | S2C_INITIALGAME_REQ | `sub_816B00` | `int iCount` + N×load record + 3 int + 1 int（見 §4.2） |
| 6033 | S2C_CHANGE_GAME_MODE_RES | `sub_819BF0` | `int iCode, int iGameMode, int iParamNum, int iParam[]` |
| 6036 | S2C_ATTENTION_PLAYER | 遊戲層 `sub_A28430` | `int iCode, char szGameID[15], int iType, int iCategory, int iRank` |
| 6037 | S2C_CONNECT_HOST_REQ | **無** | `int iErrorCode, char szIP[16], u16 usPort, int iNetworkOption` |
| 6039 | S2C_USER_INFO_RES | `sub_81B900` | 見 `docs/lobby_room.md` |
| 6041 | S2C_CHANGE_COURT_RES | `sub_81BAC0` | `int iCourtIdx` |
| 6045 | S2C_ROOM_MEMBER_RES | `sub_70B630`（大廳）/ `sub_64ACF0`（俱樂部） | `int iMode, int uRoomID, int iCount, N×(szGameID[15], int iPos)` |
| 6047 | S2C_GAMESTART_PAUSE_RES | `sub_819600` | `int iTeam` |
| 6049 | S2C_USER_IPADDRESS_REQ | **無** | `int iNetworkCode` [, `char szIP[16], u16 usPort`] |
| 6050 | S2C_ROOM_IPADDRESS_RES | **無** | `int iNum, N×(szGameID[15], 4×(szIP[16]+u16))` |
| 6054 | S2C_CHANGE_ROOM_PASS_RES | `sub_836CC0` | `char szPass[17]` |
| 6056 | S2C_CHANGE_POSITION_RES | 基底 `sub_5ECBA0` | `short sSlotNum, short sNewPos` |
| 6057 | S2C_CHANGE_POSITION_SLOTNUM_REQ | 基底 `sub_5EC5E0` | `char szGameID[15], short sNewSlotNum` |
| 6059 | S2C_GAME_START_HALFTIME_RES | 遊戲層 | `BYTE bStatus` |
| 6060 | S2C_GAME_START_HALFTIME_NOW_RES | 遊戲層 | 空 |

---

## 4. 關鍵 payload 細節

### 4.1 6017 S2C_TEAM_MEMBER_RES（房內使用者清單）

官方 `CFSGameRoom::SendTeamMember` / `CFSGameTeam::SendTeamMember`：

```
OP0_CLEAN : int OP, int iTeamIdx
OP1_CREATE: int OP, byte[] USER_INFO (GetUserInfoRoom)
OP2_UPDATE: int OP, int iTeamIdx, char szGameID[15], int iReady
OP4_END   : int OP, int iTeamIdx
```

官方 `GetUserInfoRoom`（`CFSGameUser.cpp:803`）欄位：
`iTeamIdx(int), szGameID[15], iIsChief(int), bSex(byte), bPCBang(byte),
iLv(int), iGamePosition(int), iCharacterType(int), iFace(int), iHeight(int),
iFeatureNum(int), iFeature[iFeatureNum]`（型別 int）。
`GetUserInfoTeam` 另有 `iReady` 等；`MAX_LOGINID_LENGTH=14` → `szGameID[15]`。

**exe 版與官方不同**：exe 的 user record（自 `sub_813C60` 反推，日誌字串
`RoomUserList.log` 可對照）為：

```
char  szGameID[15]
int   iChief            // 0/1/2
int   iUnkA             // m[176]
short sUnkB, sUnkC      // m+354, m+355
byte  btUserSex         // m+700
byte  btInPCRoom        // m+701
int   iLevel
int   iUnkD             // m[244]
int   iPosition
int   iUnkE             // m[172]
int   iCharacterType
int   iFace
int   iHeight
int   iFeatureNum
int   iFeature[iFeatureNum]
int   iClubNum
int   iEmblemNum
int   iClubGrade
int   iUniformNum
char  szClubName[17]
int   iMission[6]
int   iClubLogo
int   iSlotNum
int   iUnkF, iUnkG, iUnkH, iUnkI   // m[230],m[231],m[248],m[249]
```

固定部長度（iFeatureNum=0）= 15+4+4+2+2+1+1+4×7+4+4×4+17+4×6+4×6 = **142 bytes**
（官方固定部 53 bytes）。因此 **exe 與官方 server 的 6017 不相容**，
模擬器必須照 exe 版面實作（見 `server/emulator.py::send_team_member`）。

逐 offset（OP1，payload 起始＝OP 之後）：

| off | 型別 | 欄位 |
|---|---|---|
| 0 | char[15] | szGameID |
| 15 | int | iChief |
| 19 | int | iUnkA |
| 23 | short | sUnkB |
| 25 | short | sUnkC |
| 27 | byte | btUserSex |
| 28 | byte | btInPCRoom |
| 29 | int | iLevel |
| 33 | int | iUnkD |
| 37 | int | iPosition |
| 41 | int | iUnkE |
| 45 | int | iCharacterType |
| 49 | int | iFace |
| 53 | int | iHeight |
| 57 | int | iFeatureNum |
| 61 | int[] | iFeature[iFeatureNum] |
| 61+4n | int | iClubNum |
| +4 | int | iEmblemNum |
| +4 | int | iClubGrade |
| +4 | int | iUniformNum |
| +4 | char[17] | szClubName |
| +21 | int[6] | iMission |
| +45 | int | iClubLogo |
| +49 | int | iSlotNum |
| +53 | int | iUnkF |
| +57 | int | iUnkG |
| +61 | int | iUnkH |
| +65 | int | iUnkI |

OP 由 `int` 決定；OP0/OP4 只帶 `iTeamIdx`，OP1 帶上述 record。

### 4.2 6030 S2C_INITIALGAME_REQ（讀取角色）

官方 `CFSGameRoom::GameLoad`（`CFSGameRoom.cpp:914`）+ `MakeLoadData`
（`:1159`）送的序列是 **`iPlayerNum(int)` 之後直接逐員 `MakeLoadData`**——沒有
`szIP[16]`/`usPort`，那兩個欄位包在 `#ifdef _RakNet_` 裡，TW 非 RakNet build 不送：

```
int iPlayerNum
iPlayerNum × MakeLoadData:
    char szGameID[MAX_USERID_LENGTH+1]      // 15（不是 16）
    [BYTE iObserver]                        // 只有 IsTotalLeagueServer()
    int  iID                                // 1-based，跨隊遞增
    int  iTeamIdx                           // GetHomeAwayIdx()
    int  iHeight, int iWeight
    int  iaStat[14]
    int  iSkill0, iSkill1, iFreestyle0, iFreestyle1
    int  iSeasonRank[17]
    for (j < 10) { int iTotalRank[j]; 若 == 1 再 char szAlias[21]; }
```

`MakeLoadData` 裡那段起始座標（`fStartX/Y/Z`、`fFStartX/Y/Z`）整段在 `/* */`
內（`CFSGameRoom.cpp:1466` 附近），所以 **起始座標不進 6030**。

exe `sub_816B00` 的讀法（**與官方不同**）：
```
int   iCount
N × ( char szGameID[15]
       byte bUnk1, byte bUnk2
       int  iA, iB, iC, iD, iE
       int  iStat[14]
       int  iF, iG, iH, iI, iJ )
int   iPairCount
iPairCount × ( int iKey, int iValue )
int   iUnk
```
記錄固定長 = 15+1+1+4×5+4×14+4×5 = **113 bytes**。逐 offset：

| off | 型別 | 欄位 |
|---|---|---|
| 0 | char[15] | szGameID |
| 15 | byte | bUnk1 |
| 16 | byte | bUnk2 |
| 17 | int[5] | iA, iB, iC, iD, iE |
| 37 | int[14] | iStat（Run/Jump/Str/Pass/Dribble/Rebound/Block/Steal/2P/3P/Drive/Close/Stam/Rec） |
| 93 | int[5] | iF, iG, iH, iI, iJ |

整包 = `int iCount` + N×113B + `int iPairCount` + pairs(`int iKey,int iValue`) + `int iUnk`。

**兩版的對應**（`server_ts/src/handlers.ts: loadRecord` 依此實作）：exe 的
`iA` = 官方 `iID`、`iB` = `iTeamIdx`、`iC` = `iHeight`、`iD` = `iWeight`、`iE` 官方無
對應（恆 0）；`iF..iJ` 對應官方 4 個 skill/freestyle 位元 + 1 個保留（exe 的
`sub_5B9560` 用索引 0/1/2 寫 0x54-byte 技能區、3/4 寫 0x40-byte freestyle 區，
即此版是 3+2 個 32-bit 字，官方只有 2+2）。exe **不讀** 官方尾段的
`iSeasonRank[17]`/`iTotalRank[10]`/`szAlias[21]`，所以模擬器也不送。

> 俱乐部大廳的 6030（`sub_64CA30`，Process_LoadGame）版面又不同：
> `int iPlayerNum, 16-byte 區塊, u16, int iCount, N×(szGameID[15]+2 byte+4 int+14 int+5 int),
> int iPairCount, pairs, int`。

### 4.3 6025 / 6037 （開始遊戲 / 連上 host）

```
int   iErrorCode      // 0 = 成功
char  szIPAddress[16] // MAX_IPADDRESS_LENGTH+1
u16   usPort
int   iNetworkOption  // 1 = TCP, 2 = UDP
```
官方 `Process_StartGame`（`InterfaceLayer_Room.cpp:2741`）與
`Process_ConnectToHost`（9510）皆依此解析。

### 4.4 6033 / 6041 / 6054 / 6056 / 6057 / 6059 / 6060

| id | payload | 官方送出點 |
|---|---|---|
| 6033 | `int iCode, int iGameMode, int iParamNum, int iParam[iParamNum]` | 官方 server 只定義未送出（`BroadcastChangeGameMode` 實送 6034） |
| 6041 | `int iCourtIdx` | `CFSGameRoom::SendGameCourt` |
| 6054 | `char szPass[17]`（`MAX_ROOM_PASS_LENGTH+1`） | `Process_FSRChanageRoomPassword` |
| 6056 | `short sSlotNum, short sNewPos` | `CTeamProcessPacket::Process_FSTChangeUserPosition` |
| 6057 | `char szGameID[15], short sNewSlotNum` | `CFSGameTeam::SendChangePosSlotNum` |
| 6059 | `BYTE bStatus`（0=我方, 1=對方） | `CFSGameTeam::SendStartHalfTime`（第一次） |
| 6060 | 空 | 同上（第二次） |

### 4.5 6045 S2C_ROOM_MEMBER_RES

```
int iMode          // 0
int uRoomID
int iCount
iCount × ( char szGameID[15], int iGamePosition )
```
（`CFSGameRoom::SendRoomMemberList`，`CFSGameTeam.cpp:1808`）

### 4.6 6049 / 6050

- 6049 `S2C_USER_IPADDRESS_REQ`：`int iNetworkCode`；`iNetworkCode==1` 時再讀
  `char szIP[16], u16 usPort`（官方 `Process_UDPAddrCheck`）。
- 6050 `S2C_ROOM_IPADDRESS_RES`：`int iNum`，之後每員
  `char szGameID[15]` + 4 組 `char szIP[16] + u16 usPort`（官方
  `Process_NetworkCheck`）。
- **6050 有前置條件**：官方 `CFSGameRoom::SendUserIPInfo`（`CFSGameRoom.cpp:3095`）
  整段包在 `if ( AllUsersCheck(USER_CHECK_IP) )` 裡 —— 只有**全員**都回報過
  位址才會送。單人回報的兩人房必須**靜默**，先送 6050 會讓 client 提前進入
  network check 的下一階段。
- **6059 / 6060 是 per-team 狀態機**：`CFSGameTeam::SendStartHalfTime`
  （`CFSGameTeam.cpp:2400`）用 `m_iHalfTimeStatus` 0→1→2，
  `0` 送 `6059 BYTE bStatus`、`1` 送空 `6060`、`2` 靜默；
  `CFSGameRoom::SendStartHalfTime`（`:8213`）只讓隊chief 觸發，且
  `bStatus` 是「哪一隊」的旗標（home=0 / away=1）。
  每次都回 6059+6060 是錯的。
- **6083 有三段**：`6022` 全員就緒 → 廣播 `6083 int iType=0 + hostID[15]`
  （`CFSGameRoom.cpp:344`）→ host 回 `6084 iType=1` →
  `SendTCPReady`（`:419`）再廣播 `6083 iType=1 + IP[16]`。
  `6084 iType=1` 本身只做 `SetTCPCheck(TRUE)`（`CRoomProcessPacket.cpp:668`）。
- **6030 來自 `GameLoad()`**：`AllUsersCheck(USER_CHECK_TCPREADY)` 成立後由
  `CFSGameRoom::GameLoad`（`:914`）推 `6030`；`6031` 不是它的應答，
  `6031` 走 `Process_FSGInitialGame`（`CRoomProcessPacket.cpp:917`）→
  `GameStartReady` → **`6025`**。把 `6030` 當 `6031` 的回包會讓整條
  `6025 → 6024` 鏈斷掉。
- **6089 不是 6087 + 6090**：官方 `Process_FSClubSelectUniform`
  （`CProcessPacket.cpp:1627`）→ `CFSGameUser::SendUniformInfo(1, iType)`
  （`CFSGameUser.cpp:3370`）只會送 **6090**，而且只在旗標翻轉時送
  （`iType==1` 需 `m_iClubUniformCode > 0`、`iType==0` 需 `m_bUseClubUniform`）。
  `6087 iEnable` 來自 `SendUniformInfo(0/2)`：建房/進房
  （`CLobbyProcessPacket.cpp:495/615/706`）、改模式（`:1591/1654`）、
  球衣到期（`CFSGameUser.cpp:3482/3513`）。模擬器無俱樂部球衣 → 6089 完全靜默、
  3006/3008 之後補送 `6087 iEnable = 0`。
- **6085 沒有應答**：`CFSGameRoom::GameStartOK`（`:2010`）只擲
  `CheckGameBonusMode` 與活動抽籤，`6086 S2C_GAME_BONUS_NOTICE_REQ`
  不是從這裡送的。

---

## 5. 缺口與版本差異

1. **6023 / 6027 / 6029 / 6036 / 6037 / 6049 / 6050 / 6056 / 6059 / 6060**
   在 exe 中無 client handler（payload 由 `docs/host_layer.md` §8 表列）。
   - 6029（S2C_SCORE_ADD_RES）在官方 server **只定義未送出**（死碼）。
   - 6047（S2C_GAMESTART_PAUSE_RES）官方 server **有送**（`CFSGameRoom.cpp`、
     `CFSGameTeamRoom.cpp`），exe 端無 handler → 屬 client 不處理的保留封包。
   - 6033（S2C_CHANGE_GAME_MODE_RES）官方 server **無送**（由 6034 替代），
     但 TW exe client 會處理（見 §3）。
2. **6021** 在官方 header 未定義，exe 用它傳練習房錯誤碼（-4/-5/-6）。
3. **6017 / 6030 的 record 版面** exe 與官方不同（§4.1/§4.2），是此版本
   與 JCE 原始碼最大的分歧；模擬器需照 exe。
4. **6034** exe 送空 payload，官方 client 送 `int iCode`；server 不讀，無害。
5. **6018** exe 送空，官方 client 送 `int iCode=0`；server 不讀。
6. **6056/6057** 由基底表 `sub_5EB290`/`sub_5ECE70` 處理，不在房間層表。
7. **6015/6016**（S2C_FS_AVATAR_INFO_RES / C2S_FS_AVATAR_INFO_REQ）在官方
   `LoginServer/FSLoginCommon.h` 是 **註解掉的死碼**，exe 端 6016 有 compose
   （`sub_711D60`）但 6015 無 handler；兩者皆無實際流量。
8. **ID 對應以官方 `FSGameCommon.h` 為準**；`master_table.json` 中
   6025 的 `cli_handler` 標為 `Process_StartGame`、6026 標為
   `Process_FSLStartTraining`，但 server 端 6026 在 `NEXUS_GAMEROOM`
   狀態是 `Process_FSGHostReady`，分派依 `m_iRoomState` 而定。

### 5.1 官方 client `Read` ↔ exe 版面（60xx S2C）

以下是**官方 client** 端解析（`InterfaceLayer_*`）與 **exe/TW** 版模擬器
（見 `server_ts/src/handlers.ts`）的差異彙整；未列出的 ID 兩者一致。

| ID | 官方 client `Read` | exe / 模擬器版面 | 影響 |
|---|---|---|---|
| 6049 | `iNetworkCode, m_addrUDPRelayServer` | `int + szIP[16] + usPort`（22B） | 相同 |
| 6060 | （`adds bOnOff`） | 空 | 官方 client 會補 `bOnOff`；exe 不讀 |
| 6062 | `iCode, iCategory`（`adds bPPLNike, bPPLAgain2006`） | `iCode, iCategory`（8B） | 相同 |
| 6066 | `m_iItemKind, m_iPage, iItemNum, MyItem` | `iItemKind, iPage, iItemNum`（12B） | 等價（無item時） |
| 6068 | `m_iSex, m_iItemKind, m_iPage, iItemNum, [14 欄]` | 4 欄精簡 | **不同**；模擬器仍需補 `iSlotNo` 等 |
| 6083 | `iCode, szGameID[], szIPAddress[]` | `int iType + szIP[16]`（20B） | **不同**；以 exe 為準 |
| 6086 | （`adds byAckMsg[]`） | `int`（4B） | 不同；exe 只讀 4B |
| 6090 | `iUniformType` | `int iType` | 等價 |
| 6106 | `m_iCategory, m_iPage, iSkillNum, SkillSlot, iStatNum, …` | 3 欄（12B） | **不同**；exe 版 |
| 6110 | `iSkillParam1, iSkillParam2, pGameIDInfo[]` | （未送） | server 主動推送 |

> 模擬器目前對 6068/6106 回精簡版面（與 Python 原型相同）。若未來要對真實
> client 驗證，需照 **exe decomposer** 補齊（見 `docs/host_layer.md` §8）。

---

## 6. 時序（房內）

```
client                          server
  |--- 6018 TEAM_MEMBER_REQ --->|  SendTeamMember: 6017(OP0) + 6017(OP1)×N + 6017(OP4)
  |--- 6020 TEAM_CHANGE_REQ --->|  ChangeTeam → 6017 全體
  |--- 6022 READY_REQ --------->|  6023(iErrorCode)；房長且全員到齊 → SetReady（見下）
  |--- 6032 CHANGE_GAME_MODE -->|  BroadcastChangeGameMode → 6033
  |--- 6034 ROOM_INFO_IN_ROOM ->|  4010(ROOM_INFO) + 6041(court)
  |--- 6040 CHANGE_COURT ----->|  SendGameCourt → 6041
  |--- 6044 ROOM_MEMBER_REQ --->|  SendRoomMemberList → 6045
  |--- 6046 GAMESTART_PAUSE --->|  SetPause → 6047
  |--- 6048 USER_IPADDRESS ---->|  6049 → client 回 6048(6050?)
  |--- 6053 CHANGE_ROOM_PASS -->|  6054 + BroadCastUpdatedRoom(3002)
  |--- 6055 CHANGE_POSITION ---->|  6056
  |--- 6058 GAME_START_HALFTIME >|  SendStartHalfTime → 6059 → 6060
```

### 6.1 開局握手（6022 → … → 6024，**順序已勘誤**）

舊版本此處寫成「6031 → 6030」與「6024 → 6025」，那是把回覆方向讀反。
官方 server 的實際鏈路（`CRoomProcessPacket.cpp` 的 `NEXUS_WAITROOM` /
`NEXUS_GAMEROOM` 兩個 switch）是：

```
client                                  server
  |--- 6022 READY_REQ (房長) ---------->|  SetReady(CFSGameRoom.cpp:299)
  |                                     |    AllUsersCheck(WAIT|START) 才繼續
  |<-- 6083 S2C_TCP_CONNECT_READY_REQ --|  int iType=0 + 房長 szGameID[15]
  |                                     |  (無 real IP → 6049 + 6027 UDP 路徑)
  |--- 6084 C2S_TCP_CONNECT_READY_RES ->|  iType=0：要求 ip
  |<-- 6083 (iType=1) + host ip --------|  SendTCPReady(CFSGameRoom.cpp:419)
  |--- 6084 (iType=1) ----------------->|  SetTCPCheck(TRUE)
  |                                     |  全員 TCPREADY → ReadyHost(:473)
  |<-- 6030 S2C_INITIALGAME_REQ --------|  GameLoad(:914) / MakeLoadData
  |--- 6031 C2S_INITIALGAME_RES ------->|  GameStartReady(:1579)
  |<-- 6025 S2C_GAMESTART_RES ----------|  int0 + ip[16] + u16 port + iNetworkOption
  |--- 6024 C2S_PLAY_READY_OK_REQ ----->|  GameStart(:1900)，開始計時
```

要點：

- **6030 在 6025 之前**（`ReadyHost` → `GameLoad`，`GameStartReady` 才發 6025）。
- `6025` 的 `iNetworkOption` 是 server 的 `GetNetWorkType()`：**0 = TCP、1 = UDP**。
  client 端存成 `iNetworkOption + 1` 再與 1/2 比較（`InterfaceLayer_Room.cpp:2741`），
  所以 TCP 房長送 `0`。舊文件寫「1 = TCP, 2 = UDP」是 client 端編號，不是 wire 值。
- 6024 沒有任何回覆；它只是「playground 載入完成」，`GameStart` 只設狀態與計時器。
- exe 端 6083/6084 都走 `sub_A28430` 的 `LABEL_133`（收到就丟），實機上這條鏈
  只有在 **VS 大廳**（`sub_A879E0`）才會被處理。

---

## 7. 房內前置流程（6083–6090）

開始遊戲前的 TCP/UDP 協商與球衣（uniform）流程。官方
`CRoomProcessPacket` 的 `NEXUS_WAITROOM` / `NEXUS_GAMEROOM` 兩個 switch
都涵蓋這批 ID。

| id | 官方名 | 方向 | payload | exe |
|---|---|---|---|---|
| 6083 | S2C_TCP_CONNECT_READY_REQ / C2S_CHECK_ALIVE_REQ | 雙向 | S→C：`int iType, char szIP[16]`（`SendTCPReady`）；C→S：空（`Process_FSCheckAlive` 回空 6083） | **exe 無 6083 literal**（不實作） |
| 6084 | C2S_TCP_CONNECT_READY_RES | C→S | `int iType`（0=請求 host 發言, 1=準備好） | 遊戲層 `sub_A28430` case 6084 → `LABEL_133`；送出經 `sub_A3D320(v22, 6084, Src, len)` |
| 6085 | C2S_GAME_START_OK_REQ | C→S | `int iShootSeed` | compose `sub_A48800` |
| 6086 | S2C_GAME_BONUS_NOTICE_REQ | S→C | 花式進球提示（client `LogicLayer_Game`） | 無 |
| 6087 | S2C_UNIFORM_ENABLE | S→C | `int iEnable`（官方）；exe `sub_823BA0` 讀 1 byte | `sub_823BA0` |
| 6089 | C2S_SELECT_UNIFORM_REQ | C→S | `int iType` | compose `sub_83B7C0` |
| 6090 | S2C_SELECT_UNIFORM_RES | S→C | `int iType`（官方）；exe `sub_823C00` 讀 1 byte | `sub_823C00` |

時序：

```
6084(iType=0) -> 6083(iType=1, hostIP) 廣播
6084(iType=1) -> 雙方就緒
6089(iType)   -> 6090(iType)（僅在球衣旗標翻轉時；6087 屬建房/進房的 mode 0）
6085(iShootSeed) -> 遊戲開始（服務端 GameStartOK）
```

> 6083 在 exe 中完全沒有 literal（既不送也不收），但 6084/6085/6089 有；
> 代表此版 client 以 6084 取代 6083 的 check-alive 用途。

---

## 8. 技能商店（6101–6124）

exe 分派：`CInterfaceLayer_SkillShop::sub_856660`（行 526173）與
`CInterfaceLayer_MySkillShop::sub_75C0F0`（行 417962）。

| id | 官方名 | 方向 | exe handler | payload |
|---|---|---|---|---|
| 6101 | C2S_ENTER_SKILLPAGE_REQ | C→S | — | — |
| 6102 | S2C_ENTER_SKILLPAGE_RES | S→C | `sub_859B60` / `sub_75F650` | — |
| 6103 | C2S_EXIT_SKILLPAGE_REQ | C→S | — | `int iDir` |
| 6104 | S2C_EXIT_SKILLPAGE_RES | S→C | `sub_857580` / `sub_75D410` | `int iSuccess` |
| 6105 | C2S_SKILL_LIST_REQ | C→S | — | `int iCategory, int iPage` |
| 6106 | S2C_SKILL_LIST_RES | S→C | `sub_8576F0` | `int iCategory, int iPage, int iTrainingNum, N×training` |
| 6107 | C2S_BUY_SKILL_REQ | C→S | — | `int iCategory, int iTrainingNo, int iSellType` |
| 6108 | S2C_BUY_SKILL_RES | S→C | `sub_858540` | `int iSuccess, int iCategory, int iTrainingNo`（失敗時只有 `iSuccess=-14`） |
| 6110 | S2C_STAT_CHANGE_REQ | S→C | `sub_859050` | 能力值變更 |
| 6112 | C2S_AVATAR_SELECT_INSKILL_REQ | C→S | — | — |
| 6113 | C2S_USER_SKILL_INVENTORY_REQ | C→S | — | `int iType` |
| 6114 | S2C_USER_SKILL_INVENTORY_RES | S→C | `sub_75F860` | 技能清單（`SendSkillListInventory` + `SendFreestyleListInventory`） |
| 6115 | C2S_USER_SKILL_SLOT_REQ | C→S | — | `int iType` |
| 6116 | S2C_USER_SKILL_SLOT_RES | S→C | `sub_762260` | 技能清單（`SendSkillListSlot` + `SendFreestyleListSlot`） |
| 6117 | C2S_INSERT_TO_SLOT_REQ | C→S | — | `int iType, int iSkillNo` |
| 6118 | S2C_INSERT_TO_SLOT_RES | S→C | `sub_763580` | `int iSuccessCode, int iType, int iSkillNo, int iConditionSkillNo` |
| 6119 | C2S_INSERT_TO_INVENTORY_REQ | C→S | — | `int iKind, int iOp [, int iSkillNo]` |
| 6120 | S2C_INSERT_TO_INVENTORY_RES | S→C | — | `int iSuccessCode, int iKind, int iOp [, int iSkillNo]` |
| 6121 | C2S_UNIFORM_LIST_REQ | C→S | — | `int iType` |
| 6122 | S2C_UNIFORM_LIST_RES | S→C | `sub_80EF80`（房間層） | 球衣清單 |
| 6123 | C2S_SET_USE_UNIFORM_REQ | C→S | — | `int iType` |
| 6124 | S2C_SET_USE_UNIFORM_RES | S→C | `sub_80EB90`（房間層） | `int iType` |

server 端：`CSkillShopProcessPacket.cpp`（`Process_FSSSkillList` /
`Process_FSSBuySkill` / `Process_FSSExitSkillPage` /
`Process_FSSSkillInventoryList` / `Process_FSSSkillSlotList` /
`Process_FSSInsertToSlot` / `Process_FSSInsertToInventory`）。

---

## 9. 房內道具頁（6061–6070）

item 頁在多層之間跳轉（大廳 `CInterfaceLayer_Lobby` → `CInterfaceLayer_Item`），
exe 分派見 `CInterfaceLayer_Item::sub_AF4640`（行 838269）：

| id | 官方名 | 方向 | exe handler / compose | payload（官方） |
|---|---|---|---|---|
| 6061 | C2S_ENTER_ITEMPAGE_REQ | C→S | compose 見 00646020/006D2230/0085B960… | — |
| 6062 | S2C_ENTER_ITEMPAGE_RES | S→C | 006F4690 / 00740BF0 / 00856660… | `int iCode, int iCategory` |
| 6063 | C2S_EXIT_ITEMPAGE_REQ | C→S | `sub_AF9340` | 空 |
| 6064 | S2C_EXIT_ITEMPAGE_RES | S→C | `sub_AF8F80`（讀 `int`） | `int iSuccess` |
| 6065 | C2S_USERITEM_LIST_REQ | C→S | `sub_AF9150` | `int iCategory, int iPage, int iOp(0)`（官方讀 2 int，exe 送 3） |
| 6066 | S2C_USERITEM_LIST_RES | S→C | `sub_AF63A0` | `int iItemKind, int iPage, int iItemNum, N×(iItemIndex, iItemCode, iSellPrice, iState, iPropertyType, [iDay,iHour,iMin,iRemainCount], iPropertyKind, [iExpBonus,iPointBonus], N2×(iStat,iValue))` |
| 6067 | C2S_SHOPITEM_LIST_REQ | C→S | `sub_AF9040` | `int iKind, int iCategory, int iPage` |
| 6068 | S2C_SHOPITEM_LIST_RES | S→C | `sub_AF5B50` | `int iSex, int iItemKind, int iPage, int iItemNum, N×(iSlotNo, aiItemCode[5], iSellType, iBuyPrice, iIsNew, iIsInMyItem, iLevel, iPropertyKind, btPCBang, iSellOut, iItemKind)` |
| 6069 | C2S_ITEM_SELECT_REQ | C→S | `sub_AFA670`/`sub_AF27B0` | `int iItemNum, N×(int iOp, int iItemIndex)` |
| 6070 | S2C_ITEM_SELECT_RES | S→C | `sub_AF7170` | `int iOpCode, [int iSuccess, int iItem, int iPointBonus, int iOpCodeNext]` |

server 端處理在 `CItemshopProcessPacket.cpp`（`Process_FSIExitItemPage`/
`Process_FSIUserItemList`/`Process_FSIShopItemList`/`Process_FSIItemSelect`），
其余 6077/6080 為泳池/球褲等延伸（`sub_AF6790`/`sub_AF6220`）。

> 6066/6068 的 item 記錄在 exe 中複製到 149-byte 元素（`this + 149*i + 61`），
> 與官方 `SShopItemInfo`/`SUserItemInfo` 版面相近但不完全相同；且 6065 exe 多送
> 一個 `int 0`。實作前需再以 exe 逐欄核對。

---

## 10. 模擬器實作

`server_ts/`（TypeScript 版，權威實作）已實作：6018→6017、6020→6017、
6022→6023(+6083)、6032→6033、6034→4010+6041、6040→6041、6044→6045、
6046→6047、6048→6049、6053→6054、6055→6056、6058→6059/6060、
**6083/6084→6030→6031→6025→6024**（§6.1）、6028→6029、
6063→6064、6065→6066、6067→6068、6069→6070、6089→6087+6090。
`server/test_client.py` 與 `server_ts/test/integration.test.ts` 都有對應的往返測試。

`6089 → 6087 + 6090` 已依官方 `CFSGameUser::SendUniformInfo` 收斂：6087
`S2C_UNIFORM_ENABLE(int iEnable)` 只在 `iMode == 0`（進房／換頁時）送出，**不是**
6089 的回應；6089 進來的 `iMode == 1` 只有在 `iType` 真的改變狀態時才回 6090
（`iType == 1` 需要 `m_iClubUniformCode > 0`、`iType == 0` 需要目前是開著的）。
模擬器沒有俱樂部球衣，所以 6089 不回任何封包。

`6085 → 6086` 同理：`GameStartOK` 只呼叫空的 `CFSGameRoom::CheckGameBonusMode`，
6086 來自 `CFSGameTeam::CheckGameBonusMode` 且需要 `m_bFiveWinBonusMode`（由
`CFSGameTeamRoom::SetWinContinue` 在連勝 ≥ 5 且戰力差 ≤ 2 時設定），所以 1v1
永遠看不到 6086。

`6055 → 6056` 是**房間廣播**且有三道前置：`IsTeamChief()`、`ChangePosition()`
回 0、以及 `CFSGameTeam` 內部的座位表狀態；通過後 `BroadCast` 給全房，不是只回
發送者。`6056` 的 `sSlotNum` 是「該隊座位表的索引」，`sPos` 是**座位的新位置**
（不是請求值，`ChangePosition` 失敗時兩者可能不同）。
