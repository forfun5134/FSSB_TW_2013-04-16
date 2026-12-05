# 大廳 / 房間 層協定（3001–3012、6007–6012、6038–6039）

本文件涵蓋「選頻道 → 選角色 → 大廳 → 房間列表 / 建立 / 加入」的封包細節。
官方對照：`program/client/Current/Source/GameEx/InterfaceLayer_{Channel,Lobby,ClubLobby}.cpp`、
`InterfaceLayer_Channel.h`、`InfoSys.h`、`program/server/FSServer_Ver_0_8/GameServer/CLobbyProcessPacket.cpp`、
`CFSRoomManager.cpp`、`CFSGameRoom.{h,cpp}`、`LoginServer/CFSLoginThread.cpp`。
exe 對照：`FreeStyleU_DEVM.exe.c`（Hex-Rays）。

> ⚠️ TW 2013-04-16 的 exe 與官方 source **版版不同**，多處 payload 比官方多欄位。
> 下面每段都標明「官方」與「exe」兩種 layout；server 端實作應以 **exe** 為準
> （我們的目標是讓這支 exe 能跑）。

---

## 1. exe 分派器位置

| 分派器 | 位址 | 說明 |
|---|---|---|
| `CInterfaceLayer_Lobby::sub_6F4690` | `0x6F4690`（行 372421） | 大廳 UI 層，S2C 入場 |
| `CInterfaceLayer_ClubLobby::sub_642EC0` | `0x642EC0`（行 297279） | 俱樂部大廳，8xxx 與 6011 |
| `sub_A60CD0` | `0x6A6CD0` → 實際 `0xA60CD0`（行 767675） | 通用 S2C 分派（263 key / 91 handler） |

`sub_6F4690` 先呼叫 `sub_5EB290`（`0x5EB290`，>0x2016 的 8xxx 分派），
再依 `a2` 大小寫 switch。與本層相關的 case：

| ID | handler | 方向 | 備註 |
|---|---|---|---|
| 3002 `0xBBA` | `sub_709E00` | S→C | `Process_RoomList`（OP 0/1/2/3/4） |
| 3004 `0xBBC` | `sub_5FFB60` | S→C | `Process_UserList`（轉 vtable） |
| 3006 `0xBBE` | `sub_707E00` | S→C | `Process_RoomCreateResult` |
| 3008 `0xBC0` | `sub_7083E0` | S→C | `Process_RoomJoinResult` |
| 3012 `0xBC4` | `sub_70CD10` | S→C | `Process_InviteUser` |
| 1004 `0x3EC` | `sub_707910` | S→C | `Process_UserCertResult` |
| 1501 `0x5DD` | `sub_723EA0` | S→C | 聊天/通知類（`T_MSG_NET_048`） |
| 3451 | `sub_709B10` | S→C | 分頁（`this+576`） |
| 3461 | `sub_709C90` | S→C | 分頁（`this+584`） |
| 3502 | `sub_722FD0` | S→C | 轉 vtable `+160` |
| 5002 | `sub_70C350` | S→C | `Process_Chat` |
| 5504 | `sub_5F5F60` | S→C | — |
| 6301 | `sub_71D350` | S→C | 情書/好友 |

`sub_A60CD0` 對本層的對應：6007→`sub_A6C920`、6009→`sub_A72440`、
6039→`sub_A6C560`、5002→`sub_A68840`、1024→`sub_A71AC0`、1032→`sub_A71E80`；
3012/1004/1501/6300/8xxx 走 `LABEL_133` → vtable `+172`（`sub_5EB290` 的 UI 指令）。
6011 由 `sub_642EC0` 分派到 `sub_64C070`。

---

## 2. 選頻道：6008 / 6007 / 6010 / 6009

### 6008 `C2S_FS_GAMESVR_LIST_REQ`（C→S）
```
int iLeague;    // 0 = 一般（官方 Process_FSRequestGameSvrList 只讀這個）
```
（exe `sub_6233C0` / `sub_631400`：單 int。）

### 6007 `S2C_FS_GAMESVR_LIST_RES`（S→C）

官方 client `Process_GameServerList`：
```
int  iNumGameServer;
SServerInfo { int iProcessID; char szChannelName[41];
              int iCurUser, iMaxUser, iLevelMin, iLevelMax;
              short stClubMemNum; }  // 63 bytes on wire（packed）
```
exe `sub_A996D0`（6007 handler）**多一個前導 int**，且每筆多 15 bytes：
```
int  iCode;                 // exe 獨有（官方無）
int  iNumGameServer;
entry {
  int   iProcessID;
  char  szChannelName[41];
  int   iCurUser;
  int   iMaxUser;
  int   iLevelMin;
  int   iLevelMax;
  short stClubMemNum;
  byte  bUnk1, bUnk2, bUnk3;   // exe 獨有
  int   iUnk4, iUnk5, iUnk6;   // exe 獨有
}   // 78 bytes
```
> 官方 server 的 `Process_FSRequestGameSvrList`（LoginServer）又是第三種 compose：
> `iGameSvrNum` + `{iProcessID, iChannelType, szGameName[], uUserCount, uMaxUser}`。
> 而 GameServer 的 `CLobbyProcessPacket::Process_FSLRequestGameSvrList` 版本（已註解）
> 用 `iChannelType` 過濾。**結論：6007 沒有單一權威格式，需依連到的 server 類型而定。**

### 6010 `C2S_FS_GAMESVR_SELECT_REQ`（C→S）
```
int iProcessID;
```
（exe `sub_C6E600(6010, …)` 只帶一個 int；官方 `Process_FSChooseGameSvr` 同。）

### 6009 `S2C_FS_GAMESVR_SELECT_RES`（S→C）

官方 `SendDestGameSvr`：`szGameID[15]`、`szIP[16]`、`usPort(short)`。
官方 client `Process_GameServerSelect` 讀：`szGameID[15]`、`sPort(short)`、`szIPAddress[16]`
（**順序與 server 相反** —— 官方自身的 bug／版版不同）。

exe `sub_A72440`（6009 handler）：
```
int  iCode;          // exe 獨有（-41 時為錯誤訊息字串）
char szGameID[15];   // offset 4
char szIP[16];       // offset 19
int  iPort;          // offset 35（官方為 short）
```
错误碼：`-38/-37/-36/-35/-34/-32/-31/-30/-28…` 對應 `T_MSG_LEAGUE_*`；
`-41` 直接把後面的字串（201 bytes）當訊息顯示。

---

## 3. 角色：6012 / 6011

### 6012 `C2S_FS_AVATAR_SELECT_REQ`（C→S）
```
int iDir;    // -1 = 左 / 1 = 右
```
（exe `sub_714EF0`、`sub_6DB7A0`；官方 `Process_FSChooseAvatarInfo` 同。）

### 6011 `S2C_FS_AVATAR_SELECT_RES`（S→C）

官方 `Process_FSChooseAvatarInfo`：
```
int   iResult;        // 1 = 有角色, 0 = 空槽
int   iIsEmptySlot;   // m_iIsChar
int   iSlotType;
int   iCurSlotNum;
int   iTotalSlotNum;
char  szGameID[15];
int   iLv, iLeague, iPosition, iPoint, iCoin;
int   iCharacterType, iFace;
int   iItemNum;
int   iItem[iItemNum];
```
exe `sub_64C070`（iResult==1 分支）在中間多 2 個 int 與 2 個 short：
```
int   iCode;                  // = iResult
int   iIsChar;                // m_iIsChar
int   iSlotType;
int   iCurSlotNum;
int   iTotalSlotNum;
char  szGameID[15];
int   iLevel;                 // v13+180
int   iLeague;                // v13+380
int   iPosition;              // v13+192
int   iPoint;                 // v13+196
int   iCoin;                  // v12+2496
int   iUnkA;                  // v12+2500  ← exe 獨有
int   iCharacterType;         // v13+200
int   iFace;                  // v13+16
int   iUnkB;                  // v13+20   ← exe 獨有
short sUnkC;                  // ← exe 獨有
short sUnkD;                  // v13+212 ← exe 獨有
int   iItemNum;
int   iItem[iItemNum];
int   iUnkE, iUnkF;           // ← exe 獨有（item 後的 2 個 int）
```

---

## 4. 房間列表：3001 / 3002

### 3001 `C2S_REQ_ROOMLIST`（C→S）

官方 client `SendRequest_RoomList`：
```
int iRoomType;   // 0 = 一般, 1 = 練習
int iMode;       // 0 = 分頁(whole), 1 = 等待室(wait)
int iPage;       // iMode==0 時
int iRoomID;     // iMode==1 時（等待室起始 ID）
int iDir;        // 0 → 強制變 1
```
exe 有兩個 compose 點（`sub_713560` @ `0x713560`、`sub_713B10` @ `0x713B10`），
組出相同的 4~5 個 int：`iRoomType`、`iMode`、`page`/`iRoomID`、`iDir`，
最後 `sub_C6E600(3001, …)`。官方 server `Process_FSLRequestRoomList` 讀
`iRoomType, iReadMode`，再由 `iReadMode` 分支讀 `iPage,iDir` 或 `iFindStartID,iDir`。

### 3002 `S2C_ROOM_INFO`（S→C）

官方 client `Process_RoomList` 開頭 `int iCode`（OP），switch：
| OP | 官方 client 行為 | 官方 server 發送處 |
|---|---|---|
| 0 `OP0_CLEAN` | 讀 `iRoomType, iMode`，(`view_wholeroom`/`view_wholepractice` 時再讀 `m_iRoomPage`) | `CFSRoomManager::SendRoomListPage` |
| 1 `OP1_CREATE` | 讀 `SRoomInfo`，插入/更新 list（>7 筆 pop_back） | 同上 |
| 2 `OP2_UPDATE` | 同 1 | （server 端保留） |
| 3 `OP3_DELETE` | 讀 `int iRoomID`，把該房清空成 `empty` | `BroadCastCloseRoom` |
| 4 `OP4_END` | 只刷新 UI | `SendRoomListPage` 尾 |

官方 `SRoomInfo`（`InfoSys.h`）：
```
ROOM_STATUS Status;          // int: empty / wait / full / game
char szName[33];
char szPass[17];
UINT uRoomID;
UINT uCurrentUserCount;
UINT uMaxUser;
UINT uRoomType;
int  iLevelRestrict;
```
官方 server 端 `_ROOM_INFO`（`CFSGameRoom.h`）去掉 `iLevelRestrict`，
`GetRoomInfo` 再補 `iRoomLv`、`SFSGameModeInfo{iGameMode, iParamNum, iParam[5]}`：
```
_ROOM_INFO (70) + iRoomLv(4) + iGameMode(4) + iParamNum(4) + iParam[5](20) = 102 bytes
```

exe `sub_709E00`（3002 handler）layout（**與官方不同**）：
```
int   iCode;                 // OP
int   iRoomType;             // OP!=0 時不存在
// OP == 0:
int   iMode;                 // (this+648) 憶測為 ViewStatus
int   iPage;                 // 當 ViewStatus==9 時读到
// OP == 1 / 2:
int   Status;                // v109[0]
char  szName[33];            // v109[1]
char  szPass[17];            // &v109[9]+1
int   uRoomID;               // v109[14]
int   uCurrentUserCount;     // v109[15]
int   uMaxUser;              // v109[16]
int   uRoomType;             // v109[17]
int   iLevelRestrict;        // v109[42]
byte  bUnk;                  // LOBYTE(v109[39])
int   iUnk1, iUnk2;          // v109[40], v109[41]
int   iUnk3;                 // v109[19]
short sUnk1, sUnk2;          // LOWORD/HIWORD(v109[18])
for (i = 0; i < uCurrentUserCount; ++i) {
    int   iUserID;           // v109[3i+20]
    short sUnk;              // v109[3i+21]
    int   iUnk;              // v109[3i+22]
}
```
> 即 exe 的 OP1/OP2 之後還帶「房內使用者清單」（數量 = uCurrentUserCount）。
> list node 前 172 bytes 會被 `qmemcpy(v108+2, v109, 172)` 複寫。

---

## 5. 建立房間：3005 / 3006

### 3005 `C2S_REQ_CREATE_ROOM`（C→S）

官方 `Process_FSLCreateRoom` 讀：
```
int  iRoomType;        // 0 一般 / 1 練習
char szName[33];
char szPass[17];
int  uMaxUser;
int  iRoomLv;
```
exe 有三個 compose 點，带度不同（但前 5 欄一致）：
- `sub_7121C0`（`0x7121C0`，一般房）：
  `int iRoomType=0; char szName[33]; char szPass[17]; int uMaxUser; int iRoomLv; int iGameMode=-1; int iParamNum=-1;` + 選擇性 `char` + `int -1, int -1`
- `sub_7125E0`（`0x7125E0`，練習房）：`int iRoomType=1; int iUnk=a7;` 之後同上 5 欄 + 4 個 int
- `sub_655180`（`0x655180`，ClubLobby）：同 `sub_7121C0` 但 `iRoomType=0` 且尾部 2 個 `-1`
- `sub_712400` 為 8019（team）使用，非 3005

### 3006 `S2C_CREATE_ROOM_RESULT`（S→C）

官方 `Process_RoomCreateResult`只讀 `int iResult`；
官方 server `Process_FSLCreateRoom` 成功時 `ErrorCode = -4`、失敗（無空房）時 `iRoomID`（負值）。
exe `sub_707E00` 讀 **3 個 int**：
```
int iResult;    // v30
int iErrorCode; // v31  → -20 = T_MSG_TOURNAMENT_014, -21 = T_MSG_MATCH_072, -31 = 一般錯誤
int iUnk;       // v32
```
（`iResult==1 && iErrorCode==0` 與 `iResult==0 && iErrorCode==0` 分支各不同。）

---

## 6. 加入房間：3007 / 3008

### 3007 `C2S_REQ_JOIN_ROOM`（C→S）

官方 `Process_FSLJoinRoom` 讀 `iRoomType, iMode, uRoomID`。
exe `sub_648920`（`0x648920`）組 **5 個 int**：
```
int iRoomType;   // v5[0] = Src
int iMode;       // v5[1] = 0 / 1
int uRoomID;     // v5[2] = a1（-1 時為「快速加入」）
int iUnk1;       // v5[3] = a3
int iUnk2;       // v5[4] = a4
```
> `a1 == -1` 是快速配對（`v14=1`），否則為指定房號。

### 3008 `S2C_JOIN_ROOM_RESULT`（S→C）

官方 `Process_RoomJoinResult`讀 `int iMode, int iResult`。
exe `sub_7083E0` 讀 **4 個 int**：
```
int iMode;       // v48
int iResult;     // v49
int iUnk1;       // v51
int iErrorCode;  // v50 → -2 = T_MSG_MATCH_027, -5 = T_MSG_MATCH_037, -6 = T_MSG_MATCH_053
```

---

## 7. 邀請：3012 `S2C_INVITE_USER`

官方 `Process_InviteUser`。exe `sub_70CD10`：
```
int iType;            // v21（0 / 1 / 2 分支）
// iType == 1:
char  szName[33];     // &v24[10]
int   iRoomID;        // v23
short sUnk;           // &v24[8]
for (i=0;i<5;++i) { short sPos; short sLevel; }   // v24[i+28], v22[1+2i]
```
錯誤碼 `T_MSG_*` 由 `sub_5E9130` 處理。

---

## 8. 使用者資訊：6038 / 6039

### 6038 `C2S_USER_INFO_REQ`（C→S）
官方 `Process_FSLRequestUserInfo` 讀：
```
short sType;            // 0 = 基本, 1 = 對戰紀錄...
char  szGameID[15];
BYTE  bGroup;           // server 端會忽略，改用自己所屬 group
```
exe `sub_C6E600(6038, …)` 多處.payload 為 `int` + 15 bytes + `byte`（與官方一致）。

### 6039 `S2C_USER_INFO_RES`（S→C）
官方：
```
BYTE  btOk;             // 0 = 找不到 → T_MSG_FRIEND_007
// btOk == 1:
short sType;
char  szGameID[15];
int   iGroup;
// sType == 0:
short sIsFriend;
char  szClubName[21];
short iCharacterType;
short iFace;
short iItemNum;
int   iItem[iItemNum];
short iSex;
int   iWin, iLose;              // SeasonRecord
int   iTotalWin, iTotalLose;    // TotalRecord
int   iFullWin, iFullLose;      // SeasonRecordFullCrt
int   iTotalFullWin, iTotalFullLose;
int   iDisconnectPoint;
int   iExp;
...
```
exe `sub_A6C560` 只讀 `BYTE btOk`，btOk==1 時把整包丟給 `UserInfo` UI
（`sub_86DE20(..., 6)`），與官方相符。

---

## 9. 版本差異總表

| ID | 官方 | TW 2013-04-16 exe | 影響 |
|---|---|---|---|
| 6007 | `iNum` + 63B/筆 | `iCode` + `iNum` + 78B/筆 | 前導 int + 3B + 3 int |
| 6009 | `szGameID,szIP,short port` | `iCode,szGameID,szIP,int port` | 多前導 int、port 4 bytes |
| 6011 | 7 int + items | 9 int + 2 short + items + 2 int | 角色能力值欄位expansion |
| 3002 OP1/2 | `SRoomInfo`(74B) | 172B + 房內使用者清單 | list node 172B |
| 3005 | 5 欄 | 5 欄 + 2~4 int | server 忽略尾部仍可跑 |
| 3006 | `iResult` | 3 int | 第 2 個是錯誤碼 |
| 3007 | 3 int | 5 int | 快速加入旗標 |
| 3008 | 2 int | 4 int | 第 4 個是錯誤碼 |
| 1004 | `iErrorCode` + 3 字串 | 只讀 1 int | exe 不解析 ukey/time/subID |

---

## 10. server 端實作建議

1. 影音／資料欄位以 **exe** 為準；官方 server 的 compose 可產生「最小相容」封包，
   但 exe 會把尾部当好餘欄位讀掉（不致 crash，但值會錯）。
2. 失敗路徑的錯誤碼要放 **第 2 個 int**（3006/3008），exe 用 `T_MSG_*` 對照。
3. 3002 的 OP 切換要成對送出：`OP0` → 每房 `OP1` → `OP4`。
4. 6007 的 entry 大小如果送 63B 而 exe 預期 78B，會把下一筆讀錯位 → 務必送 78B。
