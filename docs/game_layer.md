# 遊戲層封包（7001–7110、C2H/H2C）

本文件整理**遊戲進行期**的封包：伺服器權威的 `S2C_*` / `C2S_*`（7001–7110），
以及主機權威的 `C2H_*`（1000–1035、1050、1060、1101–1106、1200–1201）與
`H2C_*`（2001、6500–6501、6600–6620）。
資料來自 `FreeStyleU_DEVM.exe` 反編譯 + JCE 官方 FSSB 原始碼。

## 1. 架構

遊戲進行時有**兩條**封包路徑：

1. **伺服器權威（TCP）**：`S2C_*` 7001–7110 由 server 發給所有 client；
   `C2S_*` 7003–7108 由 client 發給 server。server 端 handler 在
   `GameServer/CRoomProcessPacket.cpp`、`CProcessPacket.cpp`、`CLobbyProcessPacket.cpp`。
2. **主機權威（P2P / host）**：`C2H_*`（client→host，1000–1035 等）與
   `H2C_*`（host→client，2001、6600–6620）。角色移動/投籃/籃板/抄截等
   由 host 轉發，不經 server。handler 在 `GameEx/LogicLayer_Game.cpp`、
   `LogicLayer_Host.cpp`。

> 官方 client 的 `CLogicLayer_Game::ProcessTCPPacket_Decompose` 只 switch 了
> 一小部分 `S2C_*`；其餘 `S2C_*` 在官方 source 中沒有對應 handler（dead code），
> 因此 **7001–7110 的 payload 以 server 端的 send/compose 程式碼為準**。

## 2. 分派器（exe）

| 位址 | 函式 | 用途 |
|---|---|---|
| 0xA25300 | `CLogicLayer_Game::sub_A25300` | 遊戲層 C2H/H2C 封包 handler（`this, id, buf`） |
| 0xA28430 | `sub_A28430` | 遊戲層 `ProcessTCPPacket_Decompose`：UI 層 + 房間/遊戲 S2C/C2S |
| 0x5ECE70 | `sub_5ECE70` | UI fallback（`LABEL_53` 展開的目標） |
| 0xA4BE60 | `sub_A4BE60` | UI/介面層（72 case） |
| 0xA60CD0 | `sub_A60CD0` | 主要遊戲封包（263 key / 91 handler） |

`sub_A28430` 分兩層：第一層 `v21`（UI/介面，6017–15010），第二層 `v14`
（房間/遊戲，3008–10023、7013–7112），且 `*(this+352) != 1` 才走第二層
（推測 `this+352` 為 `m_nPlayerNum`，對應官方 `ProcessTCPPacket_Decompose` 的
`if( m_nPlayerNum == 1 ) break;`，即 observer 不處理第二層）。

## 3. `sub_A28430` ID → handler

由 `tools/parse_game_dispatch.py` 剖析 0xA28430 的 switch/if 產生
（`tools/game_dispatch.json`）。`vtbl+N` 為 `(*this)[N]` virtual call。

| ID | 官方名稱 | handler |
|---|---|---|
| 1004 | `S2C_USERCERT_RESULT` | `sub_A37FD0` |
| 1024 | `S2C_USERCERT_RESULT2` | `sub_A2A170` |
| 1501 | — | `sub_A3D920` |
| 3008 | `S2C_JOIN_ROOM_RESULT` | `sub_A2D5E0` |
| 3012 | `S2C_INVITE_USER` | `vtbl+70` |
| 3514 | — | `vtbl+11`, `sub_5F7F20`, `sub_5ECE70` |
| 3515 | — | `sub_A3DE30` |
| 4002 | `S2C_EXIT_ROOM_RESULT` | `vtbl+83` |
| 4016 | — | `sub_A2E430` |
| 4018 | — | `sub_A2E2F0` |
| 4130 | — | `sub_A382A0` |
| 4132 | — | `sub_A383B0` |
| 5002 | `S2C_CHAT` | `vtbl+66` |
| 5032 | — | `sub_A2F0A0` |
| 5042 | — | `sub_A2ACC0` |
| 5046 | — | `sub_A2AD80` |
| 5202 | `S2C_NOTICE` | `vtbl+71` |
| 5552 | — | `sub_A37EE0` |
| 5562 | — | `sub_A2F1A0` |
| 6017 | `S2C_TEAM_MEMBER_RES` | `vtbl+82` |
| 6030 | `S2C_INITIALGAME_REQ` | `vtbl+84` |
| 6036 | `S2C_ATTENTION_PLAYER` | `vtbl+108` |
| 6059 | `S2C_GAME_START_HALFTIME_RES` | `sub_A2FC10` |
| 6060 | `S2C_GAME_START_HALFTIME_NOW_RES` | `vtbl+75` |
| 6082 | `S2C_LOGOUT_RES` | `sub_A2A0A0` |
| 6084 | `C2S_TCP_CONNECT_READY_RES` | `sub_A3D320` |
| 6086 | `S2C_GAME_BONUS_NOTICE_REQ` | `sub_445920`, `sub_58BC10` |
| 6110 | `S2C_STAT_CHANGE_REQ` | `sub_A2A7F0` |
| 6172 | — | `vtbl+73` |
| 6199 | — | `sub_A3DFC0` |
| 6220 | — | `sub_A3D3C0` |
| 6222 | — | `vtbl+11`, `sub_5FBBC0` |
| 6314 | `S2C_RECV_PAPER` | `sub_A3E550` |
| 6315 | `S2C_RECV_PRESENT` | `sub_A3E790` |
| 6340 | `S2C_USER_STATUS_UPDATE` | `vtbl+72` |
| 6381 | `S2C_ANTICPSVR_REQ` | `sub_A2F3D0` |
| 6383 | `S2C_ANTICPSVR_RES` | `sub_A2F4D0` |
| 6390 | — | `sub_A2F650` |
| 6392 | — | `sub_A2F910` |
| 6758 | — | `UI(LABEL_53)` |
| 6760 | — | `UI(LABEL_53)` |
| 7013 | `S2C_GAME_END` | `sub_A2C910` |
| 7019 | — | `sub_A2DBC0` |
| 7043 | `S2C_THUMBNAIL_RECORD` | `vtbl+69` |
| 7052 | `S2C_GAME_RESULT_RES` | `vtbl+68` |
| 7063 | `S2C_GAME_TERMINATED_REQ` | `sub_A2D2A0` |
| 7071 | — | `sub_A2A940` |
| 7073 | — | `sub_A29DC0` |
| 7075 | — | `sub_A29FD0` |
| 7102 | `S2C_EXIT_TRAINING_RES` | `sub_A2BBA0` |
| 7112 | — | `sub_A2E1F0` |
| 8006 | `S2C_ENTER_WAIT_TEAM_RES` | `sub_A2D860` |
| 8014 | `S2C_REG_TEAM_RES` | `sub_A3DF30` |
| 8017 | `S2C_GOTO_TEAM_MODE_REQ` | `sub_A3DEF0` |
| 8058 | — | `sub_A2AE10` |
| 8064 | — | `sub_A2C910` |
| 8107 | — | `sub_A2C910` |
| 8202 | — | `vtbl+76` |
| 8204 | — | `vtbl+78` |
| 8206 | — | `vtbl+79` |
| 8252 | — | `vtbl+77` |
| 8264 | — | `vtbl+80` |
| 8280 | — | `sub_A2C910` |
| 8306 | — | `sub_A2A6F0` |
| 8405 | — | `sub_A2C910` |
| 8431 | — | `vtbl+109`, `sub_601100` |
| 8432 | — | `sub_A3DA70` |
| 8433 | — | `sub_A29B20` |
| 8450 | — | `vtbl+109`, `vtbl+59` |
| 8501 | — | `sub_A380E0` |
| 8715 | — | `vtbl+85` |
| 8803 | — | `vtbl+81` |
| 8805 | — | `UI(LABEL_53)` |
| 9158 | — | `vtbl+67` |
| 9303 | — | `UI(LABEL_53)`, `sub_A3DC90` |
| 9450 | — | `UI(LABEL_53)` |
| 9500 | — | `sub_A40E70` |
| 9502 | — | `sub_A40CC0` |
| 10022 | — | `sub_A2EEA0` |
| 10023 | — | `sub_A2EFA0` |
| 15010 | — | `UI(LABEL_53)` |
| 32100 | — | `sub_A29BD0` |
| range ('<=', 1503) | — | `UI(LABEL_53)` |
| range ('>', 1500) | — | `UI(LABEL_53)` |
| range ('>=', 15005) | — | `UI(LABEL_53)` |

> 註：`('> 1500)` / `('<= 1503)` 為 `1500 < v21 <= 1503`（即 1501–1503）→ UI；
> `('>= 15005)` 為 `15005–15006` → UI；`15007–15009` 無 handler。

## 4. C->S 遊戲封包（7003–7108）

### 7003 — C2S_EXTRA_QUARTER_START
- client 端名稱: `C2S_START_GAMEDARW`
- server handler: `Process_FSGChangeGameStatus (CRoomProcessPacket.cpp:1536)`
- request payload: 空（官方 handler 不 `Read`，只把 room status 設為 `GS_EXTRA`）
- exe compose: `sub_A488F0` → `sub_C6E600(7003, 0, buf)`（0 byte）

### 7004 — C2S_PLAY_SCENE_REQ
- server handler: `Process_FSGPlaySceneRequest (CRoomProcessPacket.cpp)` — **(停用)**
- 官方 `case C2S_PLAY_SCENE_REQ:` 被註解（`CRoomProcessPacket.cpp:131`），函式本體
  仍在、`Read` 也還在，所以欄位可信；但**官方伺服器不會呼叫它**。
- exe compose: `sub_A2B570`（2 int）
- request payload:
```c
  int iSceneType;
  int iSceneIdx;
```

### 7006 — C2S_PLAY_SCENE_END
- server handler: `Process_FSGPlaySceneEnd (CRoomProcessPacket.cpp)` — **(停用)**
- exe compose: `sub_A2B150`（2 int）
- request payload:
```c
  int iSceneType;
  int iSceneIdx;
```

### 7008 — C2S_TURN_START_EVENT
- server handler: `Process_FSGTurnStartEvent (CRoomProcessPacket.cpp)` — **(停用)**
- request payload: 空
- exe compose: `sub_A2B250`（0 byte）→ **client 照送、伺服器不處理**；欄位只能由
  exe 端推（本封包 0 byte）

### 7010 — C2S_TURN_END_EVENT
- server handler: `Process_FSGTurnEndEvent (CRoomProcessPacket.cpp:1053)` — **(停用)**
- exe compose: `sub_A2B300`（2 int）→ client 照送、伺服器不處理；下面是 exe 的格式
- request payload（官方 `Read` 為條件式，exe 固定送 2 int）:
```c
  int iType;      // 0 = 得分, 1 = 其它
  int iValue;     // iType==0 → iDeltaPoint(2/3); iType==1 → iScoredTeamIdx
```
- exe compose: `sub_A2B300(iType, iValue)` → `sub_C6E600(7010, 8, buf)`

### 7012 — C2S_QUARTER_END_ACK
- server handler: `Process_FSGQuarterEndAck (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iQuarterNo;
```

### 7014 — C2S_SHOOT
- server handler: `Process_FSGShoot (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iShootType;
  float fShootProb;
  int iShootSeed;
  int iShootTrialTime;
```

### 7016 — C2S_COUNTER_START
- server handler: `Process_FSGCounterStart (CRoomProcessPacket.cpp)` — **(停用)**
- request payload: 空
- exe：**沒有 compose 點**（client 也不送）→ 兩端都不使用，純 header 殘留

### 7020 — C2S_TIME_REQ
- server handler: `Process_FSGTimeRequest (CRoomProcessPacket.cpp)` — **(停用)**
- exe：**沒有 compose 點**（client 不送），官方 `case` 也被註解 → 兩端都不用
- request payload（僅供參考）:
```c
  int iTeamIdx;
  BOOL bOffense;
```

### 7028 — C2S_REBOUND
- server handler: `Process_FSGRebound (CRoomProcessPacket.cpp)`
- request payload: 空（只記 `GAME_RECORD_REBOUND`）

### 7030 — C2S_ASIST
- client 端名稱: `C2S_ASSIST`
- server handler: `Process_FSGAsist (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iUserID;
```

### 7032 — C2S_STEAL
- server handler: `Process_FSGSteal (CRoomProcessPacket.cpp)`
- request payload: 空（只記 `GAME_RECORD_STEAL`）

### 7034 — C2S_BLOCK
- server handler: `Process_FSGBlock (CRoomProcessPacket.cpp:1364)`
- request payload: 空（官方不 `Read`，只記 `GAME_RECORD_BLOCK`）
- exe compose: `sub_A2C4B0` 送 **2 byte**（`sub_A3E120()` 的 short），官方不讀

### 7036 — C2S_PICKUP_BALL
- server handler: `Process_FSGPickupBall (CRoomProcessPacket.cpp)` — **(停用)**
- request payload: 空
- exe compose: `sub_A2C5F0`（0 byte）→ client 照送、伺服器不處理

### 7051 — C2S_GAME_RESULT_REQ
- server handler: `Process_FSGSendGameResult (CRoomProcessPacket.cpp)`
- request payload:
```c
  short sMode;
```

### 7053 — C2S_GAME_POG_REQ
- server handler: (無)
- client handler: (無)
- 狀態: **dead ID** — 官方 server/client 原始碼除了 `FSGameCommon.h:471` 的 `#define` 外完全沒有使用；exe 也沒有 `sub_C6E600(7053,…)` compose 點。僅保留定義。

### 7061 — C2S_GAMEEXIT_REQ
- server handler: `Process_FSGGameExit (CRoomProcessPacket.cpp)` — **handler body 停用**
- `case C2S_GAMEEXIT_REQ:` 生效，但函式本體整段被 `/* */` 包住 → 官方伺服器
  收到後什麼都不做
- request payload: 空
- exe：**沒有 compose 點**（client 也不送）

### 7064 — C2S_GAME_TERMINATED_RES
- server handler: `Process_FSGTerminateGame (CRoomProcessPacket.cpp)`
- request payload: 空（處理後 `SendGameResult`）

### 7065 — C2S_PEER_DISCONNECTED_REQ
- client 端名稱: `C2S_DISCONNECTED_REQ`
- server handler: `Process_FSGDisconnectedGame (CRoomProcessPacket.cpp:1465)`
- request payload: 官方不 `Read`；exe `sub_A31450(Src)` 送 2 int（`int iUserID, int iElapsedMs`）
- server 廣播 7063：`int iErrorCode=-1, char szUserID[15]`

### 7067 — C2S_GAME_TIME_RES
- server handler: `Process_FSGSetGameTime (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iPlayTime;
```

### 7069 — C2S_CHECK_GAME_PLAY_REQ
- server handler: `Process_FSRCheckGamePlayInput (CRoomProcessPacket.cpp)`
- request payload: 空（只 `SetPacketEvent`）

### 7101 — C2S_EXIT_TRAINING_REQ
- server handler: `Process_FSLExitTraining (CLobbyProcessPacket.cpp)`
- request payload: 空；server 回 `int ChannelType, int GameMode`

### 7103 — C2S_SET_OPTION_REQ
- server handler: `Process_FSSetOption (CProcessPacket.cpp)`
- request payload:
```c
  int iType;
  int iOp;
```
- 回應 ID: 7104 (S2C_SET_OPTION_RES)
```c
  int iType;
  int iOp;
  int iResult;
```

### 7105 — C2S_EXIT_USERLIST
- server handler: `Process_FSLExitUserList (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iLobbyID;
```

### 7107 — C2S_QUICK_ROOM_INFO_REQ
- server handler: `Process_FSLRequestRoomORTeamInfo (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iType;
  int iRoomID;
```
- 回應 ID: 7108 (S2C_QUICK_ROOM_INFO_RES)
```c
  int iType;
  int iSuccess;
  BYTE Buffer[TEAM_INFO_SIZE];
```

## 5. S->C 遊戲封包（7001–7110）

> **7007 / 7041 的送出點是死的。** `tools/server_sends.py` 的
> `strip_comments(preserve_len=True)` 檢查發現這兩個 ID 在官方 server 只有
> **被註解掉的 `CPacketComposer`**：
> - `7007 S2C_TURN_START_EVENT_REQ` — `CFSGameRoom.cpp:4083`
> - `7041 S2C_QUARTER_END_EVENT_REQ` — `CFSGameRoom.cpp:6068`
>
> 但 `//CPacketComposer PacketComposer(...)` 之後的 `.Add(...)` 仍是活碼，所以
> 「有 compose 卻沒送出」——不要把它們算進實送清單，模擬器也不送。
> 同理 7041 的 `int iWin, int iLose` 是那個死物件的欄位，不是真的 wire 格式。

### 7001 — S2C_QUARTER_START
- client handler: (無；官方 source 未實作)

### 7005 — S2C_PLAY_SCENE_START
- client handler: (無；官方 source 未實作)

### 7007 — S2C_TURN_START_EVENT_REQ
- client handler: (無；官方 source 未實作)

### 7009 — S2C_TURN_END_EVENT_REQ
- client handler: (無；官方 source 未實作)

### 7011 — S2C_QUARTER_END
- client handler: (無；官方 source 未實作)

### 7013 — S2C_GAME_END
- client 端名稱: `S2C_END_GAME`
- client handler: `ProcessTCPPacket_GameEnd (LogicLayer_Game.cpp:6401)`
- payload:
```c
  BYTE byGroup;   // 「對方的」伺服器群組 GetSvrGroup()
  int  iTeam;     // 自己的能力值索引：0 = home、1 = away
```
- 送出點：`CFSGameRoom::GameEnd`（`CFSGameRoom.cpp:2293`）**逐隊送**
  - `m_aTeam[0]` → `(bAwayGroup, 0)`
  - `m_aTeam[1]` → `(bHomeGroup, 1)`
- 語意勘誤：`byGroup` **不是勝負旗標**，是 `CFSGameUser::GetSvrGroup()`
  （多站台時選擇 club/rank ODBC 用的群組代號）。client 把它與自己的
  `GetSiteCode()` 比較（2→0、3→1），不同才換背景貼圖；同站台時完全沒作用。
  單站台模擬器一律送 `0`，`iTeam` 仍照隊別送 0/1。

### 7017 — S2C_TURN_START
- client handler: (無；官方 source 未實作)

### 7021 — S2C_TIME_START
- client handler: (無；官方 source 未實作)

### 7023 — S2C_TIME_END
- client handler: (無；官方 source 未實作)

### 7025 — S2C_DISPLAY_COUNTER
- client handler: `Process_DisplayCounter (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iType;
  int iCounter;
```
- 分派: `0xa60cd0` → `None` (via `LABEL_133`)

### 7037 — S2C_PLAY_READY_REQ
- client 端名稱: `S2C_SET_PLAY_READY`
- client handler: (無；官方 source 未實作)

### 7039 — S2C_TURN_END
- client handler: (無；官方 source 未實作)

### 7041 — S2C_QUARTER_END_EVENT_REQ
- client handler: (無；官方 source 未實作)
- server send site: `CFSGameRoom.cpp:6068` → `int iWin, int iLose`

### 7043 — S2C_THUMBNAIL_RECORD
- client handler: `ProcessTCPPacket_ThumNailRecord (LogicLayer_Game.cpp)`
- payload:
```c
  int nLv;
  int nPosition;
  int nCategory;
  int nValue;
  char szGameID[];
```

### 7045 — S2C_DRAW_GAME
- client handler: (無；官方 source 未實作)

### 7052 — S2C_GAME_RESULT_RES
- client handler: `ProcessTCPPacket_GameResult` → `Command_GameResult` → `CInterfaceLayer_Result::Command(Com_HalfCourtInit|Com_FullCourtInit)`（`InterfaceLayer_Result.cpp:1711`）
- server send site: `CFSGameRoom::SendGameResult` / `CFSGameRecord::SendGameResult` + `GetGameResultInfo`（`CFSGameRoom.cpp:6428/6619/6792/6879`、`CFSGameRecord.cpp:57/80`）
- payload（官方 send 端 + client `B_COM_GET_*` 對照，little-endian）:
```c
  short swType;                 // 0 = 自己的成績, 1 = 觀戰/全場
  short sHomeScore;
  short sAwayScore;
  // FullCourt (nID==Com_FullCourtInit) 才有佇列:
  char  szHomeTeamName[33];     // MAX_TEAM_NAME_LENGTH+1
  short sHomeMemberNum;
  for (i < sHomeMemberNum) {
      char  szGameID[15];       // MAX_LOGINID_LENGTH+1
      short swPoint;
      short swRebound;
      short swAssist;
      short swSteal;
      short swBlock;
      short swEFF;              // GetEstPoint()
  }
  // FullCourt 才有:
  char  szAwayTeamName[33];
  short sAwayMemberNum;
  for (i < sAwayMemberNum) { ...same record... }

  if (swType) {                 // 觀戰/全場成績區
      short swWin;              // 1:勝, 0:敗
      int   iSkillPoint;        // 獲得技能點 (GAME_RECORD_SKILLPOINT)
      short sWinContinuePoint;
      short sTeamPowerPoint;
      short iItemBonusPoint;
      short iPCStationBonusPoint;
      short iEvtBonusPoint;
      int   iExpInc;
      short sWinContinueExp;
      short sTeamPowerExp;
      short iItemBonusExp;
      short iPCStationBonusExp;
      short iEvtBonusExp;
      int   iExpCur;
      int   iExpMin;
      int   iExpMax;
      BYTE  bIsLvUp;            // 0/1
      if (bIsLvUp) {
          int   iNextMaxExp;
          short iLv;
          short iStatUpNum;
          for (i < iStatUpNum) { short iStat; short iStatUp; }
      }
      char  szGameIDPOG[15];    // POG GameID
  }
```
- 註：`CFSGameRecord::SendGameResult` 另有精簡版只送 `int iWin, int iHomeScore, int iAwayScore`（POG/observer 路徑），完整結果走 `GetGameResultInfo`。exe 端由 `sub_A28430` 的 `case 33`（7052）→ vtbl+272 收。

- **官方 server 端實際 send 順序**（`CFSGameRoom.cpp:6419/6610`）：
```c
  short sMode;                  // 固定 1（全場結果）
  UserGameResult (iSize bytes)  // 見下
  GetGameResultInfo(...)        // = 上表 swType 之後那段
```
`UserGameResult`（`CFSGameRoom.cpp:6350-6415`、`CFSGameRecord::GetGameResultRecord`）：
```c
  short sHomeScore;
  short sAwayScore;
  short sHomeMemberNum;         // = 1
  // 每隊員：
  char  szGameID[15];           // MAX_USERID_LENGTH+1
  short sPoint;                 // POINT2 + POINT3
  short sRebound;
  short sAssist;
  short sSteal;
  short sBlock;
  short sEFF;                   // GetEstPoint()
  short sHomeMemberNum2;        // = 0（另一隊）
```
> **官方 client 的 `B_COM_GET_*` 表格與 server send 順序在此處並不一致**（client 讀
> `szHomeTeamName[33]` 時 server 送的是 memberNum + 隊員記錄）→ 與 6017 相同，
> 屬官方 source 與 TW client 版本差；實作時以 **exe client 實際解析**為準。

#### 7052 三條容易寫錯的規則（已定案）

1. **隊名區塊由「全場模式」決定，不是 `sMode`**。client 走
   `Command_GameResult`（`InterfaceLayer_Game.cpp:2573`）→
   `if (GetGameModeInfo()->bFullCourt) Com_FullCourtInit else Com_HalfCourtInit`，
   server 走 `CFSGameServer::GetGameMode() == 0 ? HalfCourt : FullCourt`
   （`CFSGameRoom.cpp:6228`）。`sMode` 只決定尾段 `GetGameResultInfo` 要不要送。
2. **半場的最終成績只放「自己的記錄」**。`SendGameResultHalfCourt`
   （`CFSGameRoom.cpp:6332`）對每位玩家都是 `TeamMemberNum = 1` + **他自己的**
   record + 另一格 `0`——即使他是 team 1。client 的 `Com_HalfCourtInit` 只對
   home 清單跑 `SetGameRecord`，所以自己的成績必須在 slot 0。中場成績
   （`SendHalfTimeRecord`，`:6897`）才是「兩隊全員」都送。
3. **`sMode` 的 0/1 與 7052 開頭那個 `short` 是同一顆值**：`SendHalfTimeRecord`
   送 `0`（`:6982`），半場/全場最終成績送 `1`（`:6422/6612/6874`）。玩家自己的
   戰績（record + 尾段 EXP/POG）是 **unicast**，因為尾段是「這個人」的
   win/EXP/POG，不可能廣播。

`server_ts/src/game.ts: gameResult()` 就是照這三條實作（`selfSeq` 參數決定
半場最終成績要塞誰）。

### 7054 — S2C_GAME_POG_RES
- client handler: (無；官方 source 未實作)

### 7063 — S2C_GAME_TERMINATED_REQ
- client handler: `ProcessTCPPacket_DisconnectUser (LogicLayer_Game.cpp)`
- payload:
```c
  int iErrorCode;
  char szGameID[];
```

### 7066 — S2C_PEER_DISCONNECTED_RES
- client handler: (無；官方 source 未實作)

### 7068 — S2C_GAME_TIME_RES
- client handler: (無；官方 source 未實作)

### 7070 — S2C_OBSERVER_LOG_RES
- client handler: `ProcessTCPPacket_ObserverRes`（`LogicLayer_Game.cpp:6924`，只把 buffer 轉交 `Command(Com_ObserverRes)`）
- server send site: `CFSGameRoom.cpp:6693`（`SendGameResult` 內，發送給 `m_pObserver[]`）
- payload:
```c
  for (i < MAX_TEAM_NUM /*2*/) {
      char szTeamName[33];      // MAX_TEAM_NAME_LENGTH+1
      int  iMemberNum;
      for (j < iMemberNum) {
          char szUserID[15];    // MAX_USERID_LENGTH+1
          int  iAsist;
          int  iRebound;
          int  iBlock;
          int  iSteal;
          int  iPoint;          // POINT2 + POINT3
          char szGrade[5];      // "AAA"/"AA"/"A"/"B"/"C"/"D"/"F" + NUL
      }
  }
```
- exe 端無 `case 7070` 接收（client 不解析此封包，純紀錄用）。

### 7102 — S2C_EXIT_TRAINING_RES
- client handler: `ProcessTCPPacket_ExitTrainRoomRes (LogicLayer_Game.cpp)`
- payload:
```c
  int nSucess;
```

### 7104 — S2C_SET_OPTION_RES
- client handler: (無；官方 source 未實作)

### 7108 — S2C_QUICK_ROOM_INFO_RES
- client handler: `Process_QuickRoomJoin (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iType;
  int iSuccess;
  SRoomInfo RoomInfo;
  SLobbyTeamInfo TeamInfo;
  SLobbyTeamInfo TeamInfo[];
```
- 分派: `0xa60cd0` → `None` (via `LABEL_133`)

### 7110 — S2C_SET_OPTION_LIST
- client handler: `Process_Notice (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iCode;
  int iType;
  int iPC;
```

## 6. 主機權威封包（C2H / H2C）

由 `tools/extract_structs2.py` 從官方 client `LogicLayer_Game.cpp` /
`LogicLayer_Host.cpp` 的 `SendPacket_*`（adds）與 `ProcessPacket_*` /
`ProcessPGPacket_*`（reads）萃取。

### C2H_BROADCAST_SOUND (1035) — SendPacket_BroadcastSound
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nSoundIndex;
```
- 處理欄位 (reads, `ProcessPacket_BroadcastSound`):
```c
  dword dwUserID;
  int nSoundIndex;
```

### C2H_CHARACTER_ALLYOOP (1018) — SendPacket_Allyoop
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  float fAniTime;
  int nIsGoal;
  int nSectorNum;
  int nCurveType;
```
- 處理欄位 (reads, `ProcessPacket_Allyoop`):
```c
  dword dwUserID;
  SVector vecPos;
  float fAniTime;
  int nIsGoal;
  int nSectorNum;
  int nCurveType;
```

### C2H_CHARACTER_BACKDOWN (1025) — SendPacket_BackDown
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  dword dwDestUserID;
  SVector vecPos;
```
- 處理欄位 (reads, `ProcessPacket_BackDown`):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecPos;
```

### C2H_CHARACTER_BALLCLEAR (1032) — SendPacket_BallClear
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nTrue;
```
- 處理欄位 (reads, `ProcessPacket_BallClear`):
```c
  dword dwUserID;
  int nTrue;
```

### C2H_CHARACTER_BLOCK (1008) — SendPacket_Block
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  dword dwDestUserID;
  int nSucess;
  SVector vecPosition;
  SVector vecBallPos;
  SVector vecBallVelocity;
  int nAfterAction;
```
- 處理欄位 (reads, `ProcessPacket_Block`):
```c
  dword dwUserID;
  dword dwDestUserID;
  int nSucess;
  SVector vecPosition;
  SVector vecBallPos;
  SVector vecBallVelocity;
  int nAfterAction;
```

### C2H_CHARACTER_BLOCK2 (1029) — SendPacket_Block2
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPosition;
```
- 處理欄位 (reads, `ProcessPacket_Block2`):
```c
  dword dwUserID;
  SVector vecPos;
```

### C2H_CHARACTER_BLOCKRESULT (1030) — SendPacket_BlockResult
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nSucess;
  SVector vecBallPos;
  SVector vecBallVelocity;
```
- 處理欄位 (reads, `ProcessPacket_BlockResult`):
```c
  dword dwUserID;
  int nSuccess;
  SVector vecBallPos;
  SVector vecBallVelocity;
```

### C2H_CHARACTER_CATCH (1013) — SendPacket_Catch
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nSuccess;
  SVector vecPos;
```
- 處理欄位 (reads, `ProcessPacket_Catch`):
```c
  dword dwUserID;
  int nSucess;
  SVector vecPos;
```

### C2H_CHARACTER_CHECK (1020) — SendPacket_Check
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  float fRotate;
  int nDriveInIndex;
```
- 處理欄位 (reads, `ProcessPacket_Check`):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
  int nDriveInIndex;
```

### C2H_CHARACTER_COLLISION (1021) — SendPacket_Collsion
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  dword dwDestUserID;
  SVector vecPos;
  SVector vecDestPos;
```
- 處理欄位 (reads, `ProcessPacket_Collsion`):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecPos;
  SVector vecDestPos;
```

### C2H_CHARACTER_CROSSOVER (1019) — SendPacket_CrossOver
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  dword dwDestUserID;
  int nHandIndex;
```
- 處理欄位 (reads, `ProcessPacket_CrossOver`):
```c
  dword dwUserID;
  SVector vecPos;
  dword dwDestUserID;
  int nHandIndex;
```

### C2H_CHARACTER_DOWN (1028) — SendPacket_Down
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  ? svPos;
```
- 處理欄位 (reads, `ProcessPacket_Down`):
```c
  dword dwUserID;
  SVector vecPos;
```

### C2H_CHARACTER_DRIVEIN (1012) — SendPacket_DriveIn
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  dword dwDestUserID;
  SVector vecPos;
  int nHandIndex;
```
- 處理欄位 (reads, `ProcessPacket_DriveIn`):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecPos;
  int nHandIndex;
```

### C2H_CHARACTER_FACEUP (1023) — SendPacket_BoxOut
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  float fRotate;
```
- 處理欄位 (reads, `ProcessPacket_BoxOut`):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
```

### C2H_CHARACTER_FACEUP (1023) — SendPacket_FaceUp
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  float fRotate;
```
- 處理欄位 (reads, `ProcessPacket_FaceUp`):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
```

### C2H_CHARACTER_GOALINAFTER (1031) — SendPacket_GoalInAfter
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  int nAfter;
  int nAfterAdd;
```
- 處理欄位 (reads, `ProcessPacket_GoalInAfter`):
```c
  dword dwUserID;
  SVector vecPos;
  int nAfterNum;
  int nAfterNumAdd;
```

### C2H_CHARACTER_HANDCHANGE (1015) — SendPacket_HandChange
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
```
- 處理欄位 (reads, `ProcessPacket_HandChange`):
```c
  dword dwUserID;
  SVector vecPos;
```

### C2H_CHARACTER_INFO (1000) — SendPacket_CharacterInfo
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  long nWithBall;
  SVector vecPos;
```

### C2H_CHARACTER_MOVE (1001) — SendPacket_CharacterMove
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nDir;
  float fRotate;
  ? svPos;
```
- 處理欄位 (reads, `ProcessPacket_CharacterMove`):
```c
  dword dwUserID;
  int nDir;
  float fRotate;
  SVector vecPos;
  dword dwBallHaveID;
```

### C2H_CHARACTER_PASSIN (1004) — SendPacket_PassIn
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
```
- 處理欄位 (reads, `ProcessPacket_PassIn`):
```c
  dword dwUserID;
  SVector vecPos;
```

### C2H_CHARACTER_PASSOUT (1003) — SendPacket_PassOut
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  dword dwDestUserID;
  int nSuccess;
  SVector vecPos;
  float fRotateTime;
  float fPassTime;
  float fBallFlyTime;
  SVector vecBallVelocity;
  int nPassType;
```
- 處理欄位 (reads, `ProcessPacket_PassOut`):
```c
  dword dwUserID;
  dword dwDestUserID;
  int nSuccess;
  SVector vecPos;
  float fRotateTime;
  float fPassTime;
  float fBallFlyTime;
  SVector vecBallVelocity;
  int nPassType;
```

### C2H_CHARACTER_PASSREQ (1026) — SendPacket_PassReq
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  float fRotate;
```
- 處理欄位 (reads, `ProcessPacket_PassReq`):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
```

### C2H_CHARACTER_PIVOT (1027) — SendPacket_Pivot
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  float fAniRatio;
```
- 處理欄位 (reads, `ProcessPacket_Pivot`):
```c
  dword dwUserID;
  SVector vecPos;
  float fAniRatio;
```

### C2H_CHARACTER_POSINFO (1033) — SendPacket_PosInfo
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  float fRotate;
```
- 處理欄位 (reads, `ProcessPacket_PosInfo`):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
```

### C2H_CHARACTER_REBOUND (1011) — SendPacket_Rebound
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nSuccess;
  SVector vecPos;
  SVector vecBallPos;
```
- 處理欄位 (reads, `ProcessPacket_Rebound`):
```c
  dword dwUserID;
  int nSucess;
  SVector vecPos;
  SVector vecBallPos;
```

### C2H_CHARACTER_SCREEN (1022) — SendPacket_Screen
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  dword dwDestUserID;
  SVector vecPos;
  float fRotate;
```
- 處理欄位 (reads, `ProcessPacket_Screen`):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecPos;
  float fRotate;
```

### C2H_CHARACTER_SETSTATE (1034) — SendPacket_SetCharacterState
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPos;
  float fRotate;
  dword dwDestUserID;
```
- 處理欄位 (reads, `ProcessPacket_SetCharacterState`):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
  dword dwDestUserID;
```

### C2H_CHARACTER_SHOOT (1007) — SendPacket_Shoot
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  SVector vecPosition;
  float fRotateTime;
  float fAniTime;
  int nIsGoal;
  int nSectorNum;
  int nCurveType;
  int nGoalPoint;
  int nNicePass;
```
- 處理欄位 (reads, `ProcessPacket_Shoot`):
```c
  dword dwUserID;
  SVector vecPosition;
  float fRotateTime;
  float fAniTime;
  int nIsGoal;
  int nSectorNum;
  int nCurveType;
  int nGoalPoint;
  int nNicePass;
```

### C2H_CHARACTER_STEALIN (1009) — SendPacket_StealIn
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  dword dwDestUserID;
  int nSuccess;
  SVector vecPos;
```
- 處理欄位 (reads, `ProcessPacket_StealIn`):
```c
  dword dwUserID;
  dword dwDestUserID;
  int nSucess;
  SVector vecPos;
```

### C2H_CHARACTER_TIPIN (1016) — SendPacket_TipIn
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nSuccess;
  SVector vecPos;
  float fAniTime;
  int nIsGoal;
  int nSectorNum;
  int nCurveType;
```
- 處理欄位 (reads, `ProcessPacket_TipIn`):
```c
  dword dwUserID;
  int nSucess;
  SVector vecPos;
  float fAniTime;
  int nIsGoal;
  int nSectorNum;
  int nCurveType;
```

### C2H_CHARACTER_TIPOUT (1017) — SendPacket_TipOut
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nSuccess;
  SVector vecPos;
  SVector vecBallVelocity;
  SVector vecBallPos;
  dword dwDestUserID;
```
- 處理欄位 (reads, `ProcessPacket_TipOut`):
```c
  dword dwUserID;
  int nSucess;
  SVector vecPos;
  SVector vecBallVelocity;
  SVector vecBallPos;
  dword dwDestUserID;
```

### C2H_DASHDRIBBLE_INFO (1060) — SendPacket_DashDribble
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwUserID;
  int nEventID;
  int nSuccess;
  float fRotate;
```
- 處理欄位 (reads, `ProcessPacket_DashDribble`):
```c
  dword dwCharID;
  int nEventID;
  int nSuccess;
  float fRotate;
```

### C2H_PG_5SECVIOLATION_CANCEL (6613) — SendPGPacket_5SecViolation_Cancel
- file: `LogicLayer_Game.cpp`

### C2H_PG_8SECVIOLATION_CANCEL (6612) — ProcessPGPacket_8SecViolation_Cancel
- file: `LogicLayer_Host.cpp`

### C2H_PG_8SECVIOLATION_CANCEL (6612) — SendPGPacket_8SecViolation_Cancel
- file: `LogicLayer_Game.cpp`

### C2H_PG_8SECVIOLATION_START (6620) — ProcessPGPacket_8SecViolation_Start
- file: `LogicLayer_Host.cpp`

### C2H_PG_8SECVIOLATION_START (6620) — SendPGPacket_8SecViolation_Start
- file: `LogicLayer_Game.cpp`

### C2H_PG_BACKCOURTVIOLATION (6611) — SendPGPacket_BackCourtViolation
- file: `LogicLayer_Game.cpp`

### C2H_PG_CONNECTION_CERT (6705) — SendPGPacket_ConnectionCert
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
```

### C2H_PG_GAMEREADY (6704) — SendPGPacket_GameReady
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
```

### C2H_PG_GOALIN (6702) — SendPGPacket_GoalIn
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nGoalPoint;
  int nShootConfirmValue;
```

### C2H_PG_GOALREQ (6703) — SendPGPacket_GoalReq
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
  int nGoalPoint;
```

### C2H_USER_LOGIN (1101) — SendPacket_UserLogIn
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  ? CQuickConnection;
  unsigned int size;
```

### C2H_USER_LOGOUT (1102) — SendPacket_UserLogOut
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
```

### C2H_USER_REQUEST (1103) — SendPacket_UserRequest
- file: `LogicLayer_Game.cpp`
- 送出欄位 (adds):
```c
  ? CQuickConnection;
```
- 處理欄位 (reads, `ProcessPacket_UserRequest`):
```c
  int nCount;
  dword dwUserID;
  dword dwTeamID;
  int nSize;
  unsigned char Buffer[256];
  int nIsHost;
  int nCharID;
  int nCharType;
  float fScale;
  int nItemCnt;
  int nItemNameSize;
  unsigned char Buffer2[256];
  int nWithBall;
  SVector vecStartPos;
```

### H2C_AI_CHARACTER (6500) — SendPacket2Client
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  dword dwUserID;
  int nEventNum;
  SVector vecPos;
  float fRotate;
  SVector vecDestPos;
```

### H2C_AI_STATEFIX (6501) — SendStateFixPacket2Client
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  dword dwUserID;
  int nEventNum;
  SVector vecPos;
  CHARACTER_STATE eCurState;
  STATE_TYPE eCurStateType;
```

### H2C_NETWORK_CHECK_RES (1106) — ProcessHost_UDPPacket
- file: `InterfaceLayer_Room.cpp`
- 送出欄位 (adds):
```c
  int iCode;
  dword dwTimeSend;
  char szGameID[MAX_LOGINID_LENGTH+1];
```
- 處理欄位 (reads, `ProcessHost_UDPPacket`):
```c
  int iCode;
  dword dwTimeSend;
  char szGameID[MAX_LOGINID_LENGTH+1];
  char szIPAddress[MAX_IPADDRESS_LENGTH+1];
  unsigned short usPort;
```

### H2C_PG_5SECTIME (6617) — SendPGPacket2C_5SecCounter
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int nTime;
  int iState;
```

### H2C_PG_BACKCOURT_VIOLATION (6618) — SendPGPacket2C_Violation_Backcourt
- file: `LogicLayer_Host.cpp`

### H2C_PG_COUNTER (6605) — SendPGPacket2C_Counter
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int nTime;
```

### H2C_PG_GAMEDRAW (6609) — SendPGPacket2C_GameDraw
- file: `LogicLayer_Host.cpp`

### H2C_PG_GAMEEND (6608) — SendPGPacket2C_GameEnd
- file: `LogicLayer_Host.cpp`

### H2C_PG_NEXTQUARTERREADY (6611) — SendPGPacket2C_QuarterReady
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int nQuarterInfo;
```

### H2C_PG_PLAYSCENE (6601) — SendPGPacket2C_PlayScene
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int nSceneNum;
  int m_nQuarterTime;
  int nBallHave;
  int nPosIndex1;
  int nPosIndex2;
  int nPosIndex4;
  int nPosIndex3;
  int nWinInfo;
```

### H2C_PG_PLAYSCENE_FULL (6600) — SendPGPacket2C_PlayScene_Full
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int nSceneNum;
  int m_nQuarterTime;
  int nAttackTeam;
  int nWinInfo;
```

### H2C_PG_PLAYWAITING_FULL (6619) — SendPGPacket2C_Playwaiting_Full
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  dword dwCharID;
```

### H2C_PG_QUARTEREND (6607) — SendPGPacket2C_QuarterEnd
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int m_nQuarterTime;
```

### H2C_PG_QUARTERTIME (6604) — SendPGPacket2C_QuarterTime
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int m_nQuarterTime;
  CLogicBall m_LogicBall;
```

### H2C_PG_SCENECNT (6610) — SendPGPacket2C_SceneCnt
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int nTime;
```

### H2C_PG_SCORE (6603) — SendPGPacket2C_Score
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int nTeamID;
  int m_nHomeScore;
  int m_nAwayScore;
```

### H2C_PG_STARTGAME (6602) — SendPGPacket2C_StartGame
- file: `LogicLayer_Host.cpp`
- 送出欄位 (adds):
```c
  int nQuarterTime;
  int nShootConfirmValue;
  int nDecideHost;
  int nAttemptCnt;
```

### H2C_PG_VIOLATION (6606) — SendPGPacket2C_Violation
- file: `LogicLayer_Host.cpp`

### H2C_PG_VIOLATION_5SEC (6615) — SendPGPacket2C_Violation_5Sec
- file: `LogicLayer_Host.cpp`

### H2C_PG_VIOLATION_8SEC (6614) — SendPGPacket2C_Violation_8Sec
- file: `LogicLayer_Host.cpp`

## 7. 已知缺口

- 7001/7005/7007/7009/7011/7017/7021/7023/7037/7039/7041/7045/7054/7066/7068/7104/7110 等
  `S2C_*` 在官方 client 中**沒有 handler**，payload 只能由 server 端 compose 程式碼推斷
  （本文件 Chapter 5 標記「未實作」）。
- exe 的 `sub_A28430` 只涵蓋部分 7001–7110（7013/7019/7043/7052/7063/7071/7073/7075/7102/7112），
  其餘 game `S2C_*` 可能在未辨識的 vtable 路徑。
- 7019/7071/7073/7075/7112 不在官方 `FSGameCommon.h`/`PacketDef.h`，屬 exe 版特有 ID。
- **開局握手順序**已勘誤（見 `room_layer.md` §6.1）：`6083 → 6084 → 6030 →
  6031 → 6025 → 6024`，也就是 **6030 在 6025 之前**，且 6025 的
  `iNetworkOption` 是 server 的 `GetNetWorkType()`（0 = TCP、1 = UDP），
  不是 client 端的 1/2 編號。
- **7052 已實作**於 `server_ts/src/game.ts`（`gameResult`），並有端對端測試
  （`server_ts/test/integration.test.ts` 的 `match flow` 測 7052 半場/最終、
  7013 per-team、7063）。仍未實作：observer（`m_pObserver`）路徑的 7052、
  `SendGameResultToObserver`、以及 EXP/skill point 的實際數值
  （`CFGCODE_EXP_POINT_*` 不在 repo 內，模擬器一律送 0）。
- **EstPoint**（7052 每人的 `swEFF`）：`ProcessGameResult` 先算
  `EFF = Σ(iEFF_* × 次數)`，再用同隊排名查 `iESTIMATE_EFF[team][rank]`
  （`CFGCODE_ESTIMATE_EFF`，依人數 2/4/6/8/10 分成不同 iParam）加
  `iWinPlus/iLosePlus`，`SetEstPoint` 夾在 0..6（AAA..F）。模擬器用
  「排名 = 等級、無勝負加成、權重全 1」，形狀一致但數值不是官方值。
