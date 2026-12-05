# 其他方向封包

### 0 — H2C_HOST_CONNECT
- name: `H2C_HOST_CONNECT`
- client handler: `ProcessPacket_HostConnect (LogicLayer_Game.cpp)`
- payload (Host->C): (none / not extracted)

### 1000 — C2H_CHARACTER_INFO
- name: `C2H_CHARACTER_INFO`
- client handler: `Process_CharInfo (LogicLayer_Host.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  int nWithBall;
  SVector svStartPos;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A4E430` via `None`

### 1001 — C2H_CHARACTER_MOVE
- name: `C2H_CHARACTER_MOVE`
- client handler: `ProcessPacket_CharacterMove (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  int nDir;
  float fRotate;
  SVector vecPos;
  dword dwBallHaveID;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A4E620` via `None`

### 1002 — C2H_CHARACTER_STOP
- name: `C2H_CHARACTER_STOP`
- payload (C->Host): (none / not extracted)

### 1005 — C2H_CHARACTER_PUTBALL
- name: `C2H_CHARACTER_PUTBALL`
- payload (C->Host): (none / not extracted)

### 1006 — C2H_CHARACTER_GETBALL
- name: `C2H_CHARACTER_GETBALL`
- payload (C->Host): (none / not extracted)

### 1007 — C2H_CHARACTER_SHOOT
- name: `C2H_CHARACTER_SHOOT`
- client handler: `ProcessPacket_Shoot (LogicLayer_Game.cpp)`
- payload (C->Host):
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
- decompiled: dispatcher `0xa4be60` handler `sub_A4F950` via `None`

### 1008 — C2H_CHARACTER_BLOCK
- name: `C2H_CHARACTER_BLOCK`
- client handler: `ProcessPacket_Block (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  dword dwDestUserID;
  int nSucess;
  SVector vecPosition;
  SVector vecBallPos;
  SVector vecBallVelocity;
  int nAfterAction;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A50180` via `None`

### 1009 — C2H_CHARACTER_STEALIN
- name: `C2H_CHARACTER_STEALIN`
- client handler: `ProcessPacket_StealIn (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  dword dwDestUserID;
  int nSucess;
  SVector vecPos;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A50C40` via `None`

### 1010 — C2H_CHARACTER_STEALOUT
- name: `C2H_CHARACTER_STEALOUT`
- client handler: `Process_StealOut (LogicLayer_Host.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
```

### 1011 — C2H_CHARACTER_REBOUND
- name: `C2H_CHARACTER_REBOUND`
- client handler: `ProcessPacket_Rebound (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  int nSucess;
  SVector vecPos;
  SVector vecBallPos;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A512D0` via `None`

### 1012 — C2H_CHARACTER_DRIVEIN
- name: `C2H_CHARACTER_DRIVEIN`
- client handler: `ProcessPacket_DriveIn (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecPos;
  int nHandIndex;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A52810` via `None`

### 1015 — C2H_CHARACTER_HANDCHANGE
- name: `C2H_CHARACTER_HANDCHANGE`
- client handler: `ProcessPacket_HandChange (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A57590` via `None`

### 1016 — C2H_CHARACTER_TIPIN
- name: `C2H_CHARACTER_TIPIN`
- client handler: `ProcessPacket_TipIn (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  int nSucess;
  SVector vecPos;
  float fAniTime;
  int nIsGoal;
  int nSectorNum;
  int nCurveType;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A55C20` via `None`

### 1017 — C2H_CHARACTER_TIPOUT
- name: `C2H_CHARACTER_TIPOUT`
- client handler: `ProcessPacket_TipOut (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  int nSucess;
  SVector vecPos;
  SVector vecBallVelocity;
  SVector vecBallPos;
  dword dwDestUserID;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A56210` via `None`

### 1018 — C2H_CHARACTER_ALLYOOP
- name: `C2H_CHARACTER_ALLYOOP`
- client handler: `ProcessPacket_Allyoop (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
  float fAniTime;
  int nIsGoal;
  int nSectorNum;
  int nCurveType;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A51AC0` via `None`

### 1019 — C2H_CHARACTER_CROSSOVER
- name: `C2H_CHARACTER_CROSSOVER`
- client handler: `ProcessPacket_CrossOver (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
  dword dwDestUserID;
  int nHandIndex;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A52CC0` via `None`

### 1020 — C2H_CHARACTER_CHECK
- name: `C2H_CHARACTER_CHECK`
- client handler: `ProcessPacket_Check (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
  int nDriveInIndex;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A52FA0` via `None`

### 1021 — C2H_CHARACTER_COLLISION
- name: `C2H_CHARACTER_COLLISION`
- client handler: `ProcessPacket_Collsion (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecPos;
  SVector vecDestPos;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A556D0` via `None`

### 1022 — C2H_CHARACTER_SCREEN
- name: `C2H_CHARACTER_SCREEN`
- client handler: `ProcessPacket_Screen (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecPos;
  float fRotate;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A53220` via `None`

### 1025 — C2H_CHARACTER_BACKDOWN
- name: `C2H_CHARACTER_BACKDOWN`
- client handler: `ProcessPacket_BackDown (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecPos;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A53B60` via `None`

### 1026 — C2H_CHARACTER_PASSREQ
- name: `C2H_CHARACTER_PASSREQ`
- client handler: `ProcessPacket_PassReq (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A54090` via `None`

### 1027 — C2H_CHARACTER_PIVOT
- name: `C2H_CHARACTER_PIVOT`
- client handler: `ProcessPacket_Pivot (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
  float fAniRatio;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A542D0` via `None`

### 1028 — C2H_CHARACTER_DOWN
- name: `C2H_CHARACTER_DOWN`
- client handler: `ProcessPacket_Down (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A4E9A0` via `None`

### 1029 — C2H_CHARACTER_BLOCK2
- name: `C2H_CHARACTER_BLOCK2`
- client handler: `ProcessPacket_Block2 (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
```

### 1030 — C2H_CHARACTER_BLOCKRESULT
- name: `C2H_CHARACTER_BLOCKRESULT`
- client handler: `ProcessPacket_BlockResult (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  int nSuccess;
  SVector vecBallPos;
  SVector vecBallVelocity;
```

### 1031 — C2H_CHARACTER_GOALINAFTER
- name: `C2H_CHARACTER_GOALINAFTER`
- client handler: `ProcessPacket_GoalInAfter (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
  int nAfterNum;
  int nAfterNumAdd;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A54CB0` via `None`

### 1032 — C2H_CHARACTER_BALLCLEAR
- name: `C2H_CHARACTER_BALLCLEAR`
- client handler: `ProcessPacket_BallClear (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  int nTrue;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A54FB0` via `None`
- decompiled: dispatcher `0xa60cd0` handler `sub_A71E80` via `None`

### 1033 — C2H_CHARACTER_POSINFO
- name: `C2H_CHARACTER_POSINFO`
- client handler: `ProcessPacket_PosInfo (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A55090` via `None`

### 1034 — C2H_CHARACTER_SETSTATE
- name: `C2H_CHARACTER_SETSTATE`
- client handler: `ProcessPacket_SetCharacterState (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  SVector vecPos;
  float fRotate;
  dword dwDestUserID;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A55450` via `None`

### 1035 — C2H_BROADCAST_SOUND
- name: `C2H_BROADCAST_SOUND`
- client handler: `ProcessPacket_BroadcastSound (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  int nSoundIndex;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A55250` via `None`

### 1050 — C2H_INPUT_SIGNAL
- name: `C2H_INPUT_SIGNAL`
- payload (C->Host): (none / not extracted)

### 1060 — C2H_DASHDRIBBLE_INFO
- name: `C2H_DASHDRIBBLE_INFO`
- client handler: `ProcessPacket_DashDribble (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwCharID;
  int nEventID;
  int nSuccess;
  float fRotate;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A55330` via `None`

### 1101 — C2H_USER_LOGIN
- name: `C2H_USER_LOGIN`
- client handler: `ProcessPacket_UserLogin (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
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
- decompiled: dispatcher `0xa4be60` handler `sub_A4DA90` via `None`

### 1102 — C2H_USER_LOGOUT
- name: `C2H_USER_LOGOUT`
- client handler: `ProcessPacket_UserLogout (LogicLayer_Game.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A4E2A0` via `None`

### 1103 — C2H_USER_REQUEST
- name: `C2H_USER_REQUEST`
- client handler: `ProcessPacket_UserRequest (LogicLayer_Game.cpp)`
- payload (C->Host):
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
- decompiled: dispatcher `0xa4be60` handler `sub_A4DEE0` via `None`

### 1104 — C2H_WITHBALL_REQUEST
- name: `C2H_WITHBALL_REQUEST`
- payload (C->Host): (none / not extracted)

### 1105 — C2H_NETWORK_CHECK
- name: `C2H_NETWORK_CHECK`
- payload (C->Host): (none / not extracted)

### 1106 — H2C_NETWORK_CHECK_RES
- name: `H2C_NETWORK_CHECK_RES`
- payload (Host->C): (none / not extracted)

### 1200 — C2H_BALL_BLOCK
- name: `C2H_BALL_BLOCK`
- client handler: `Process_BallBlock (LogicLayer_Host.cpp)`
- payload (C->Host):
```c
  dword dwUserID;
  dword dwDestUserID;
  SVector vecStartPosition;
  SVector vecStartVelocity;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A572F0` via `None`

### 1201 — C2H_BALL_STEAL
- name: `C2H_BALL_STEAL`
- payload (C->Host): (none / not extracted)

### 2001 — H2C_CHARACTER_MOVE
- name: `H2C_CHARACTER_MOVE`
- payload (Host->C): (none / not extracted)

### 6500 — H2C_AI_CHARACTER
- name: `H2C_AI_CHARACTER`
- client handler: `ProcessPacket_AI_Character (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  dword dwUserID;
  int nEventNum;
  SVector vecPos;
  float fRotate;
  SVector vecDestPos;
```

### 6501 — H2C_AI_STATEFIX
- name: `H2C_AI_STATEFIX`
- client handler: `ProcessPacket_AI_StateFix (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  dword dwUserID;
  int nEventNum;
  SVector vecPos;
```

### 6600 — H2C_PG_PLAYSCENE_FULL
- name: `H2C_PG_PLAYSCENE_FULL`
- client handler: `ProcessPGPacket_PlayScene_Full (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nSceneNum;
  int nQuarterTime;
  int nAttackTeam;
  int nWinInfo;
```

### 6601 — H2C_PG_PLAYSCENE
- name: `H2C_PG_PLAYSCENE`
- client handler: `ProcessPGPacket_PlayScene (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nSceneNum;
  int nQuarterTime;
  int nCharCnt;
  dword dwCharID;
  int nBallHave;
  int nPosIndex1;
  int nPosIndex2;
  int nWinInfo;
```

### 6602 — H2C_PG_STARTGAME
- name: `H2C_PG_STARTGAME`
- client handler: `ProcessPGPacket_StartGame (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nQuarterTime;
  int nShootConfirmValue;
  int nDecideValue;
  int nShootTryCnt;
```

### 6603 — H2C_PG_SCORE
- name: `H2C_PG_SCORE`
- client handler: `ProcessPGPakcet_Score (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nTeamID1;
  int nScore1;
  int nTeamID2;
  int nScore2;
```

### 6604 — H2C_PG_QUARTERTIME
- name: `H2C_PG_QUARTERTIME`
- client handler: `ProcessPGPakcet_QuarterTime (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nQuarterTime;
  dword dwBallHaveID;
```

### 6605 — H2C_PG_COUNTER
- name: `H2C_PG_COUNTER`
- client handler: `ProcessPGPakcet_Counter (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nTime;
```

### 6606 — H2C_PG_VIOLATION
- name: `H2C_PG_VIOLATION`
- client handler: `ProcessPGPakcet_Viloation (LogicLayer_Game.cpp)`
- payload (Host->C): (none / not extracted)

### 6607 — H2C_PG_QUARTEREND
- name: `H2C_PG_QUARTEREND`
- client handler: `ProcessPGPakcet_QuarterEnd (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nQuarterNum;
```

### 6608 — H2C_PG_GAMEEND
- name: `H2C_PG_GAMEEND`
- client handler: `ProcessPGPakcet_GameEnd (LogicLayer_Game.cpp)`
- payload (Host->C): (none / not extracted)

### 6609 — H2C_PG_GAMEDRAW
- name: `H2C_PG_GAMEDRAW`
- client handler: `ProcessPGPakcet_GameDraw (LogicLayer_Game.cpp)`
- payload (Host->C): (none / not extracted)

### 6610 — H2C_PG_SCENECNT
- name: `H2C_PG_SCENECNT`
- client handler: `ProcessPGPakcet_SceneCnt (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nTime;
```

### 6611 — C2H_PG_BACKCOURTVIOLATION
- name: `C2H_PG_BACKCOURTVIOLATION`
- client handler: `ProcessPGPacket_BackCourtViolation (LogicLayer_Host.cpp)`
- payload (C->Host): (none / not extracted)

### 6612 — C2H_PG_8SECVIOLATION_CANCEL
- name: `C2H_PG_8SECVIOLATION_CANCEL`
- client handler: `ProcessPGPacket_8SecViolation_Cancel (LogicLayer_Game.cpp)`
- payload (C->Host): (none / not extracted)
- decompiled: dispatcher `0xa4be60` handler `sub_A48700` via `None`

### 6613 — C2H_PG_5SECVIOLATION_CANCEL
- name: `C2H_PG_5SECVIOLATION_CANCEL`
- client handler: `ProcessPGPacket_5SecViolation_Cancel (LogicLayer_Host.cpp)`
- payload (C->Host): (none / not extracted)
- decompiled: dispatcher `0xa4be60` handler `sub_A487A0` via `None`

### 6614 — H2C_PG_VIOLATION_8SEC
- name: `H2C_PG_VIOLATION_8SEC`
- client handler: `ProcessPGPakcet_Viloation_8Sec (LogicLayer_Game.cpp)`
- payload (Host->C): (none / not extracted)

### 6615 — H2C_PG_VIOLATION_5SEC
- name: `H2C_PG_VIOLATION_5SEC`
- client handler: `ProcessPGPakcet_Viloation_5Sec (LogicLayer_Game.cpp)`
- payload (Host->C): (none / not extracted)

### 6616 — H2C_PG_8SECTIME
- name: `H2C_PG_8SECTIME`
- client handler: `ProcessPGPacket_8SecTime (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nTime;
  int nState;
```

### 6617 — H2C_PG_5SECTIME
- name: `H2C_PG_5SECTIME`
- client handler: `ProcessPGPacket_5SecTime (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nTime;
  int nState;
```

### 6618 — H2C_PG_BACKCOURT_VIOLATION
- name: `H2C_PG_BACKCOURT_VIOLATION`
- client handler: `ProcessPGPacket_Violation_BackCourt (LogicLayer_Game.cpp)`
- payload (Host->C): (none / not extracted)

### 6619 — H2C_PG_PLAYWAITING_FULL
- name: `H2C_PG_PLAYWAITING_FULL`
- client handler: `ProcessPGPacket_Playwaiting_Full (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  dword dwCharID;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A485D0` via `None`

### 6620 — C2H_PG_8SECVIOLATION_START
- name: `C2H_PG_8SECVIOLATION_START`
- client handler: `ProcessPGPacket_8SecViolation_Start (LogicLayer_Game.cpp)`
- payload (C->Host): (none / not extracted)
- decompiled: dispatcher `0xa4be60` handler `sub_A57FF0` via `None`

### 6702 — C2H_PG_GOALIN
- name: `C2H_PG_GOALIN`
- client handler: `ProcessPGPacket_GoalIn (LogicLayer_Host.cpp)`
- payload (C->Host):
```c
  dword dwCharID;
  int nGoalPoint;
  int nShootConfirmValue;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A481F0` via `None`

### 6703 — C2H_PG_GOALREQ
- name: `C2H_PG_GOALREQ`
- client handler: `ProcessPGPacket_GoalReq (LogicLayer_Host.cpp)`
- payload (C->Host):
```c
  dword dwCharID;
  int nGoalPoint;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A47FA0` via `None`

### 6704 — C2H_PG_GAMEREADY
- name: `C2H_PG_GAMEREADY`
- client handler: `ProcessPGPacket_GameReady (LogicLayer_Host.cpp)`
- payload (C->Host):
```c
  dword dwCharID;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A480B0` via `None`

### 6705 — C2H_PG_CONNECTION_CERT
- name: `C2H_PG_CONNECTION_CERT`
- client handler: `ProcessPGPacket_ConnectCert (LogicLayer_Host.cpp)`
- payload (C->Host):
```c
  dword dwCharID;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A48180` via `None`

### 6706 — H2C_PG_CHARINFO
- name: `H2C_PG_CHARINFO`
- client handler: `ProcessPGPacket_GetCharInfo_Full (LogicLayer_Game.cpp)`
- payload (Host->C):
```c
  int nCharCnt;
  dword dwCharID;
  int nStartCharacter;
```

### 9001 — H2U_PUB_ADDR_REQ
- name: `H2U_PUB_ADDR_REQ`
- payload (Host->UDP): (none / not extracted)

### 9002 — U2H_PUB_ADDR_RES
- name: `U2H_PUB_ADDR_RES`
- payload (UDP->Host): (none / not extracted)

### 9010 — H2C_CLIENT_OPEN_REQ
- name: `H2C_CLIENT_OPEN_REQ`
- payload (Host->C): (none / not extracted)

### 9011 — C2H_CLIENT_OPEN_RES
- name: `C2H_CLIENT_OPEN_RES`
- payload (C->Host): (none / not extracted)

### 9012 — C2H_HOST_OPEN_REQ
- name: `C2H_HOST_OPEN_REQ`
- payload (C->Host): (none / not extracted)

### 9013 — H2C_HOST_OPEN_RES
- name: `H2C_HOST_OPEN_RES`
- payload (Host->C): (none / not extracted)

### 10001 — G2R_USER_SEASONRANK_REQ
- name: `G2R_USER_SEASONRANK_REQ`
- payload (Game->Rank): (none / not extracted)

### 10002 — R2G_USER_SEASONRANK_RES
- name: `R2G_USER_SEASONRANK_RES`
- payload (Rank->Game): (none / not extracted)

### 10003 — G2R_USER_TOTALRANK_REQ
- name: `G2R_USER_TOTALRANK_REQ`
- payload (Game->Rank): (none / not extracted)

### 10004 — R2G_USER_TOTALRANK_RES
- name: `R2G_USER_TOTALRANK_RES`
- payload (Rank->Game): (none / not extracted)

### 10005 — G2R_USER_RANK_REQ
- name: `G2R_USER_RANK_REQ`
- payload (Game->Rank): (none / not extracted)

### 10006 — R2G_USER_RANK_RES
- name: `R2G_USER_RANK_RES`
- payload (Rank->Game): (none / not extracted)
