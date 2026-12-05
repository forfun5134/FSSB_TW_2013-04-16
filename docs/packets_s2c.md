# S->C 封包（Server → Client）

### 1004 — S2C_USERCERT_RESULT
- name: `S2C_USERCERT_RESULT`
- client handler: `Process_UserCertResult (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iErrorCode;
  int iBeginner;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A4F3E0` via `None`
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 1014 — S2C_USERLOGIN_RESULT
- name: `S2C_USERLOGIN_RESULT`
- client handler: `Process_UserLoginResult (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iErrorCode;
  int iBeginner;
```

### 1024 — S2C_USERCERT_RESULT2
- name: `S2C_USERCERT_RESULT2`
- client handler: `Process_UserCertResult2 (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iErrorCode;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A536E0` via `None`
- decompiled: dispatcher `0xa60cd0` handler `sub_A71AC0` via `None`

### 3002 — S2C_ROOM_INFO
- name: `S2C_ROOM_INFO`
- client handler: `Process_RoomList (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iCode;
  int iRoomType;
  int iMode;
  int m_iRoomPage;
  SRoomInfo RoomInfo;
  int iRoomID;
```

### 3004 — S2C_L_USER_INFO
- name: `S2C_L_USER_INFO`
- client handler: `Process_UserList (InterfaceLayer_Lobby.cpp)`
- payload: (none / not extracted)

### 3006 — S2C_CREATE_ROOM_RESULT
- name: `S2C_CREATE_ROOM_RESULT`
- client handler: `Process_RoomCreateResult (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iResult;
```

### 3008 — S2C_JOIN_ROOM_RESULT
- name: `S2C_JOIN_ROOM_RESULT`
- client handler: `Process_RoomJoinResult (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iMode;
  int iResult;
```

### 3012 — S2C_INVITE_USER
- name: `S2C_INVITE_USER`
- client handler: `Process_InviteUser (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iType;
  int iRoomID;
  int iTeamID;
  short swUserNum;
  short aUserPosition[5];
  short aUserLevel[5];
  char szGameID[];
  char szTeamName[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 4002 — S2C_EXIT_ROOM_RESULT
- name: `S2C_EXIT_ROOM_RESULT`
- client handler: `Process_RoomExit (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iCode;
```

### 4006 — S2C_MAKE_USER_EXIT
- name: `S2C_MAKE_USER_EXIT`
- client handler: `Process_BanUser (InterfaceLayer_Room.cpp)`
- payload:
```c
  char szGameID[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 4010 — S2C_ROOM_INFO_IN_ROOM
- name: `S2C_ROOM_INFO_IN_ROOM`
- client handler: `Process_RoomInfo (InterfaceLayer_Room.cpp)`
- payload:
```c
  SRoomInfo m_RoomInfo;
  ? pGameModeInfo;
  int iParamNum;
  int iFullCourt;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 4014 — S2C_INVITE_RESULT
- name: `S2C_INVITE_RESULT`
- client handler: `Process_InviteResult (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iMode;
  int iRes;
  char szUserID[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 5002 — S2C_CHAT
- name: `S2C_CHAT`
- client handler: `Process_Chat (InterfaceLayer_ClubList.cpp)`
- payload:
```c
  int iType;
  int iResult;
  int iLen;
  char szChat[1000];
  char szGameID[];
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A68840` via `None`

### 5202 — S2C_NOTICE
- name: `S2C_NOTICE`
- client handler: `Process_Notice (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iCode;
  int iType;
  int iPC;
```

### 6003 — S2C_CHANGE_LOBBY_RES
- name: `S2C_CHANGE_LOBBY_RES`
- payload: (no client handler)

### 6005 — S2C_FS_USERRECORD_LIST
- server name: `S2C_FS_USERRECORD_LIST`
- client name: `S2C_FS_USERRECORD_LIST`
- payload: (no client handler)

### 6007 — S2C_FS_GAMESVR_LIST_RES
- name: `S2C_FS_GAMESVR_LIST_RES`
- client handler: `Process_GameServerList (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iNumGameServer;
  SServerInfo ServerInfo;
  SServerInfo ServerInfo[];
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A6C920` via `None`

### 6009 — S2C_FS_GAMESVR_SELECT_RES
- name: `S2C_FS_GAMESVR_SELECT_RES`
- client handler: `Process_GameServerSelect (InterfaceLayer_Channel.cpp)`
- payload:
```c
  short sPort;
  char szGameID[];
  char szIPAddress[];
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A72440` via `None`

### 6011 — S2C_FS_AVATAR_SELECT_RES
- server name: `S2C_FS_AVATAR_SELECT_RES`
- client name: `S2C_FS_AVATAR_SELECT_RES`
- client handler: `Process_CharacterList (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iCode;
  int m_iIsChar;
  int m_iSlotType;
  int m_iCurSlotNum;
  int m_iTotalSlotNum;
  ? pGameIDInfo;
  int iItemNum;
  int iItem;
  ? pGameIDInfo[];
```

### 6013 — S2C_FS_LOGINSVR_ERROR
- name: `S2C_FS_LOGINSVR_ERROR`
- client handler: `Process_LoginServerError (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iCode;
```

### 6015 — S2C_FS_AVATAR_INFO_RES
- server name: `S2C_FS_AVATAR_INFO_RES`
- client name: `S2C_FS_AVATAR_INFO_RES`
- payload: (no client handler)

### 6017 — S2C_TEAM_MEMBER_RES
- server name: `S2C_TEAM_MEMBER_RES`
- client name: `S2C_TEAM_MEMBER_RES`
- client handler: `Process_RoomUserList (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iCode;
  int iTeamID;
  ? pGameIDInfo;
  int iItemNum;
  int iItem;
  BYTE btObserver;
  int iChief;
  ? GameIDInfo[];
  char szGameID[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6023 — S2C_READY_RES
- server name: `S2C_READY_RES`
- client name: `S2C_READY_RES`
- client handler: `Process_ReadyResult (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iErrorCode;
```

### 6025 — S2C_GAMESTART_RES
- server name: `S2C_GAMESTART_RES`
- client name: `S2C_STARTGAME_REQ`
- client handler: `Process_StartGame (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iErrorCode;
  unsigned short usPort;
  int iNetworkOption;
  char szIPAddress[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6027 — S2C_READYHOST_REQ
- server name: `S2C_READYHOST_REQ`
- client name: `S2C_READY_HOST_REQ`
- client handler: `Process_HostReadyReq (InterfaceLayer_Room.cpp)`
- payload:
```c
  unsigned char cReadChar;
  char szUserID[MAX_LOGINID_LENGTH+1];
  char szIPAddress[MAX_IPADDRESS_LEN+1];
  unsigned short usPort;
```

### 6029 — S2C_SCORE_ADD_RES
- server name: `S2C_SCORE_ADD_RES`
- client name: `S2C_SCORE_ADD_RES`
- payload: (no client handler)

### 6030 — S2C_INITIALGAME_REQ
- server name: `S2C_INITIALGAME_REQ`
- client name: `S2C_INITIALGAME_REQ`
- client handler: `Process_LoadGame (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  unsigned short usPort;
  int iNumUser;
  ? pGameIDInfo;
  int iWeight;
  char szIPAddress[];
  char szGameID[];
  char szAlias[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6033 — S2C_CHANGE_GAME_MODE_RES
- server name: `S2C_CHANGE_GAME_MODE_RES`
- client name: `S2C_CHANGE_GAME_MODE_RES`
- client handler: `Process_GameModeChange (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iCode;
  int iGameMode;
  int iParamNum;
  ? pGameModeInfo;
  int iFullCourt;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6036 — S2C_ATTENTION_PLAYER
- server name: `S2C_ATTENTION_PLAYER`
- client name: `S2C_ATTENTION_PLAYER`
- client handler: `Process_HotPlayer (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iCode;
  int iType;
  int iCategory;
  int iRank;
  char szGameID[];
```

### 6037 — S2C_CONNECT_HOST_REQ
- server name: `S2C_CONNECT_HOST_REQ`
- client name: `S2C_CONNECT_HOST_REQ`
- client handler: `Process_ConnectToHost (InterfaceLayer_Room.cpp)`
- payload: (none / not extracted)

### 6039 — S2C_USER_INFO_RES
- server name: `S2C_USER_INFO_RES`
- client name: `S2C_USER_INFO_RES`
- client handler: `Process_UserInfo (InterfaceLayer_ClubList.cpp)`
- payload:
```c
  BYTE btOk;
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A6C560` via `None`

### 6041 — S2C_CHANGE_COURT_RES
- server name: `S2C_CHANGE_COURT_RES`
- client name: `S2C_CHANGE_COURT_RES`
- client handler: `Process_CourtChange (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iCourtIndex;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6043 — S2C_UDP_RESPONSE_REQ
- server name: `S2C_UDP_RESPONSE_REQ`
- client name: `S2C_UDP_RESPONSE_REQ`
- payload: (no client handler)

### 6045 — S2C_ROOM_MEMBER_RES
- server name: `S2C_ROOM_MEMBER_RES`
- client name: `S2C_ROOM_MEMBER_RES`
- client handler: `Process_RoomView (InterfaceLayer_Lobby.cpp)`
- payload: (none / not extracted)

### 6047 — S2C_GAMESTART_PAUSE_RES
- server name: `S2C_GAMESTART_PAUSE_RES`
- client name: `S2C_GAMESTART_PAUSE_REQ`
- client handler: `Process_PauseGame (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iTeam;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6049 — S2C_USER_IPADDRESS_REQ
- server name: `S2C_USER_IPADDRESS_REQ`
- client name: `S2C_USER_IPADDRESS_REQ`
- client handler: `Process_UDPAddrCheck (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iNetworkCode;
  SAddrInfo m_addrUDPRelayServer;
  SAddrInfo m_addrUDPRelayServer[];
```

### 6050 — S2C_ROOM_IPADDRESS_RES
- server name: `S2C_ROOM_IPADDRESS_RES`
- client name: `C2S_ROOM_IPADDRESS_RES`
- client handler: `Process_NetworkCheck (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iNum;
  SAddrInfo addr1;
  SAddrInfo addr2;
  SAddrInfo addr3;
  SAddrInfo addr4;
  char szGameID[];
  SAddrInfo addr1[];
  SAddrInfo addr2[];
  SAddrInfo addr3[];
  SAddrInfo addr4[];
```

### 6054 — S2C_CHANGE_ROOM_PASS_RES
- server name: `S2C_CHANGE_ROOM_PASS_RES`
- client name: `S2C_CHANGE_ROOM_PASS_RES`
- client handler: `Process_ChangeRoomPass (InterfaceLayer_Room.cpp)`
- payload:
```c
  char szPassword[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6056 — S2C_CHANGE_POSITION_RES
- server name: `S2C_CHANGE_POSITION_RES`
- client name: `S2C_CHANGE_POSITION_RES`
- client handler: `Process_ChangePosition (InterfaceLayer_Room.cpp)`
- payload:
```c
  short stSlotNum;
  short stPos;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6057 — S2C_CHANGE_POSITION_SLOTNUM_REQ
- server name: `S2C_CHANGE_POSITION_SLOTNUM_REQ`
- client name: `S2C_CHANGE_POSITION_SLOTNUM_REQ`
- client handler: `Process_ChangePosSlotNum (InterfaceLayer_Room.cpp)`
- payload:
```c
  short stUserNum;
  short stNewSlotNum;
  char szGameID[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6059 — S2C_GAME_START_HALFTIME_RES
- server name: `S2C_GAME_START_HALFTIME_RES`
- client name: `S2C_GAME_START_HALFTIME_REQ`
- client handler: `Process_GameStartHalftimeRes (LogicLayer_Game.cpp)`
- payload:
```c
  BYTE byStatus;
```

### 6060 — S2C_GAME_START_HALFTIME_NOW_RES
- server name: `S2C_GAME_START_HALFTIME_NOW_RES`
- client name: `S2C_GAME_START_HALFTIME_NOW_REQ`
- client handler: `ProcessTCPPacket_NextQuarterStart (LogicLayer_Game.cpp)`
- payload:
```c
```

### 6062 — S2C_ENTER_ITEMPAGE_RES
- server name: `S2C_ENTER_ITEMPAGE_RES`
- client name: `S2C_ENTER_ITEMPAGE_RES`
- client handler: `Process_EnterItem (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iCode;
  int iCategory;
```

### 6064 — S2C_EXIT_ITEMPAGE_RES
- server name: `S2C_EXIT_ITEMPAGE_RES`
- client name: `S2C_EXIT_ITEMPAGE_RES`
- client handler: `Process_ExitItem (InterfaceLayer_Item.cpp)`
- payload:
```c
  int iCode;
```

### 6066 — S2C_USERITEM_LIST_RES
- server name: `S2C_USERITEM_LIST_RES`
- client name: `S2C_USERITEM_LIST_RES`
- client handler: `Process_UserItemList (InterfaceLayer_Item.cpp)`
- payload:
```c
  dword m_iItemKind;
  int m_iPage;
  int iItemNum;
  SMyItem MyItem;
```

### 6068 — S2C_SHOPITEM_LIST_RES
- server name: `S2C_SHOPITEM_LIST_RES`
- client name: `S2C_SHOPITEM_LIST_RES`
- client handler: `Process_ShopItemList (InterfaceLayer_Item.cpp)`
- payload:
```c
  int m_iSex;
  dword m_iItemKind;
  int m_iPage;
  int iItemNum;
  int iSlotNo;
  int aiItemCode[5];
  int iSellType;
  int iBuyPrice;
  int iIsNew;
  int iIsInMyItem;
  int iLevel;
  int iPropertyKind;
  BYTE btPCBang;
  int iSellOut;
  int iItemKind;
```

### 6070 — S2C_ITEM_SELECT_RES
- server name: `S2C_ITEM_SELECT_RES`
- client name: `S2C_ITEM_SELECT_RES`
- client handler: `Process_ItemSelect (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iOPCode;
  int iSuccess;
  int iItem;
  int iPointBonus;
  int iOPCodeNext;
```

### 6071 — S2C_AVATAR_FEATURE_RES
- server name: `S2C_AVATAR_FEATURE_RES`
- client name: `S2C_AVATAR_FEATURE_RES`
- payload: (no client handler)

### 6077 — S2C_MONEY_CHANGE_RES
- server name: `S2C_MONEY_CHANGE_RES`
- client name: `S2C_MONEY_CHANGE_RES`
- client handler: `Process_MoneyChange (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iCode;
  int iCoin;
  int iPoint;
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A65CA0` via `None`

### 6080 — S2C_SHOPITEM_SELECT_RES
- server name: `S2C_SHOPITEM_SELECT_RES`
- client name: `S2C_SHOPITEM_SELECT_RES`
- client handler: `Process_ShopItemSelect (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iOpCode;
```

### 6082 — S2C_LOGOUT_RES
- server name: `S2C_LOGOUT_RES`
- client name: `S2C_GOBACK_CHANNEL_PAGE_RES`
- client handler: `Process_EnterLobby (InterfaceLayer_Channel.cpp)`
- payload: (none / not extracted)
- decompiled: dispatcher `0xa60cd0` handler `sub_A72F90` via `None`

### 6083 — S2C_TCP_CONNECT_READY_REQ
- server name: `S2C_TCP_CONNECT_READY_REQ`
- client name: `C2S_CHECK_ALIVE_REQ`
- client handler: `Process_TCPConnectReady (InterfaceLayer_Room.cpp)`
- server handler: `Process_FSCheckAlive (CProcessPacket.cpp)`
- payload:
```c
  int iCode;
  char szGameID[];
  char szIPAddress[];
```

### 6086 — S2C_GAME_BONUS_NOTICE_REQ
- server name: `S2C_GAME_BONUS_NOTICE_REQ`
- client name: `S2C_GAME_BONUS_NOTICE_REQ`
- client handler: `ProcessTCPPacket__HSQueryMsgFromServer (LogicLayer_Game.cpp)`
- payload:
```c
```

### 6087 — S2C_UNIFORM_ENABLE
- server name: `S2C_UNIFORM_ENABLE`
- client name: `S2C_UNIFORM_ENABLE`
- client handler: `Process_UniformEnable (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iEnable;
```

### 6090 — S2C_SELECT_UNIFORM_RES
- name: `S2C_SELECT_UNIFORM_RES`
- payload: (no client handler)

### 6093 — S2C_LOADGAME_REQ
- server name: `S2C_LOADGAME_REQ`
- client name: `S2C_LOADGAME_REQ`
- payload: (no client handler)

### 6095 — S2C_SEND_CHARACTER_CHECK_RES
- name: `S2C_SEND_CHARACTER_CHECK_RES`
- payload: (no client handler)

### 6102 — S2C_ENTER_SKILLPAGE_RES
- server name: `S2C_ENTER_SKILLPAGE_RES`
- client name: `S2C_ENTER_SKILLPAGE_RES`
- client handler: `Process_EnterSkill (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iCode;
```

### 6104 — S2C_EXIT_SKILLPAGE_RES
- server name: `S2C_EXIT_SKILLPAGE_RES`
- client name: `S2C_EXIT_SKILLPAGE_RES`
- client handler: `Process_ExitSkill (InterfaceLayer_Skill.cpp)`
- payload:
```c
  int iCode;
```

### 6106 — S2C_SKILL_LIST_RES
- server name: `S2C_SKILL_LIST_RES`
- client name: `S2C_SKILL_LIST_RES`
- client handler: `Process_SkillList (InterfaceLayer_Skill.cpp)`
- payload:
```c
  int m_iCategory;
  int m_iPage;
  int iSkillNum;
  SSkillShopSlot SkillSlot;
  int iStatNum;
  SSkillStat SkillStat;
  int iLevelNum;
  SSkillLevel SkillLevel;
```

### 6108 — S2C_BUY_SKILL_RES
- server name: `S2C_BUY_SKILL_RES`
- client name: `S2C_BUY_SKILL_RES`
- client handler: `Process_BuySkill (InterfaceLayer_Skill.cpp)`
- payload:
```c
  int iCode;
  int iSkillKind;
  int iSkillIndex;
  int iPointBonus;
  int iPrevSkillIndex;
```

### 6110 — S2C_STAT_CHANGE_REQ
- server name: `S2C_STAT_CHANGE_REQ`
- client name: `S2C_STAT_CHANGE_REQ`
- client handler: `Process_StatInfo (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iSkillParam1;
  int iSkillParam2;
  ? pGameIDInfo;
  ? pGameIDInfo[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6114 — S2C_USER_SKILL_INVENTORY_RES
- server name: `S2C_USER_SKILL_INVENTORY_RES`
- client name: `S2C_USER_SKILL_INVENTORY_RES`
- client handler: `Process_MySkillList (InterfaceLayer_Skill.cpp)`
- payload:
```c
  int iNum;
  SSkillSlot SkillSlot;
```

### 6116 — S2C_USER_SKILL_SLOT_RES
- server name: `S2C_USER_SKILL_SLOT_RES`
- client name: `S2C_USER_SKILL_SLOT_RES`
- client handler: `Process_GameSkillList (InterfaceLayer_Skill.cpp)`
- payload:
```c
  int iMaxSlotNum;
  short stPeriod;
  short stPeriod2;
  int iNum;
  SSkillSlot m_aGameSkillSlot[15];
```

### 6118 — S2C_INSERT_TO_SLOT_RES
- server name: `S2C_INSERT_TO_SLOT_RES`
- client name: `S2C_INSERT_TO_SLOT_RES`
- client handler: `Process_SkillEquipResult (InterfaceLayer_Skill.cpp)`
- payload:
```c
  int iSuccess;
  int iSkillKind;
  int iSkillIndex;
  int iPrevSkillIndex;
```

### 6120 — S2C_INSERT_TO_INVENTORY_RES
- server name: `S2C_INSERT_TO_INVENTORY_RES`
- client name: `S2C_INSERT_TO_INVENTORY_RES`
- payload: (no client handler)

### 6122 — S2C_UNIFORM_LIST_RES
- server name: `S2C_UNIFORM_LIST_RES`
- client name: `S2C_UNIFORM_LIST_RES`
- client handler: `Process_UniformListRes (InterfaceLayer_ManageUniform.cpp)`
- payload:
```c
  int iPage;
  int iItemNum;
  SUniform sUniform;
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A71A60` via `None`

### 6124 — S2C_SET_USE_UNIFORM_RES
- server name: `S2C_SET_USE_UNIFORM_RES`
- client name: `S2C_SET_USE_UNIFORM_RES`
- client handler: `Process_SetUseUniformRes (InterfaceLayer_ManageUniform.cpp)`
- payload:
```c
  int iSuccess;
  int iItemIdx;
```

### 6152 — S2C_ENTER_RANKING_RES
- server name: `S2C_ENTER_RANKING_RES`
- client name: `S2C_ENTER_RANKING_RES`
- client handler: `Process_EnterRanking (InterfaceLayer_Lobby.cpp / InterfaceLayer_ClubList.cpp)`
- payload:
```c
  int iLeague;
  int iYear;               // TWO digits — the client does iYear += 2000
  int iMonth;
```
- note: `CFSGameUser::GetSeasonInfo` returns `m_iSeason / 100` and `% 100`, so a
  server that sends a 4-digit year makes the client show `4026`.  The exe consumer
  is `sub_458B20` (`case 0x1808`) and reads exactly these three ints.
- decompiled: dispatcher `0xa60cd0` handler `sub_458B20`

### 6154 — S2C_TOTAL_RANKING_RES
- server name: `S2C_TOTAL_RANKING_RES`
- client name: `S2C_TOTAL_RANKING_RES`
- client handler: `Process_RankList (InterfaceLayer_Rank.cpp)`
- payload:
```c
  int iGameMode;           // read by the exe, for compatibility only
  int iType;               // -> m_iRankType
  int iLeague;
  int iCategory;           // -> m_iRankCategory
  int iPage;               // -> m_iRankPage (also the scroll offset)
  int iTotalRows;          // page count = ((iTotalRows - 1) / 15) + 1
  int iNumRank;            // row loop bound (< 14 rendered)
  struct { int iGrade; char szGameID[15]; int iValue; } rows[iNumRank];
  // only when iPage == 0:
  struct { int iGrade; char szGameID[15]; int iValue; } myRow;
```
- note: **the 2006 server source is older than this client.** `CRankProcessPacket.cpp:80`
  sends `iGameMode, iType, iCategory, iPage, iListNum` and 27-byte rows
  (`iRank, iGameIDIndex, id, iValue`); the exe (`sub_7D3550`, `case 0x180A`) reads
  the six-int header above and a 23-byte row.  A row with `iGrade == -100` makes the
  client print the localised "no record" string.
- decompiled: dispatcher `0xa60cd0` handler `sub_7D3550`

### 6156 — S2C_CHANGE_RANK_COMMENT_RES
- server name: `S2C_CHANGE_RANK_COMMENT_RES`
- client name: `S2C_CHANGE_RANK_COMMENT_RES`
- payload: (no client handler)

### 6158 — S2C_USER_RANKING_RES
- server name: `S2C_USER_RANKING_RES`
- client name: `S2C_USER_RANKING_RES`
- client handler: `Process_RankerInfo (InterfaceLayer_Rank.cpp)`
- payload:
```c
  int  iCode;              // non-zero -> the client stops after these 4 bytes
  char szGameID[15];
  int  iCharacterType;
  int  iFaceID;
  int  iItemNum;
  int  iItem[iItemNum];
  int  seasonRank[17];     // -1 = no record
  int  totalRank[10];      // -1 = no record
```
- note: only reachable when a 6154 row is clicked (`SendRequest_RankerInfo`), so
  with an empty ranking the client never sends 6157.  `iCharacterType` indexes the
  client's character-type table and must **not** be a game position.
- decompiled: dispatcher `0xa60cd0` handler `sub_7D4820`

### 6160 — S2C_EXIT_RANKING_RES
- server name: `S2C_EXIT_RANKING_RES`
- client name: `S2C_EXIT_RANKING_RES`
- client handler: `Process_ExitRanking (InterfaceLayer_Rank.cpp)`
- payload:
```c
  int iSuccess;            // 0 -> the client pops back to the lobby
```
- decompiled: dispatcher `0xa60cd0` handler `sub_7D46F0`

### 6162 — S2C_CLUB_RANK_LIST_RES
- server name: `S2C_CLUB_RANK_LIST_RES`
- client name: `S2C_CLUB_RANK_LIST_RES`
- client handler: `Process_ClubRankList (InterfaceLayer_Rank.cpp)`
- payload:
```c
  int iType;
  int iCategory;
  int iPage;
  int iNumRank;
  struct { int iClubSN; int iClubMark; char szName[17]; int iGrade; int iValue; }
    rows[iNumRank];                     // 33 bytes each
  int iIsMyClub;                        // 0 = the account is in no club
  // only when iIsMyClub == 1:
  struct { int iClubSN; int iClubMark; char szName[17]; int iGrade; int iValue; } myClub;
```
- note: the name field is **17** bytes (`memcpy(..., 0x11)` in `sub_7DA800`); the
  official composer uses `MAX_CLUB_NAME_LENGTH + 1`, which shifts every following
  int if the two differ.
- decompiled: dispatcher `0xa60cd0` handler `sub_7DA800`

### 6164 — S2C_CLUB_RANK_RES
- server name: `S2C_CLUB_RANK_RES`
- client name: `S2C_CLUB_RANK_RES`
- client handler: `Process_ClubRank (InterfaceLayer_Rank.cpp)`
- payload:
```c
  int  iClubSN;
  char szMasterID[15];
  char szOpenDate[11];     // "2006.5.31\0"
  int  iCharacterType;
  int  iFaceID;
  int  iItemNum;
  int  iItem[iItemNum];
  int  iClubUniformMark;   // -1 = no uniform
  int  iSeasonNum; int seasonRank[iSeasonNum];   // 17 slots
  int  iTotalNum;  int totalRank[iTotalNum];     // 10 slots
```
- note: `Process_FSClubRank` **returns without a packet** when the club is unknown,
  which is the only reachable case in the emulator (no club manager).
- decompiled: dispatcher `0xa60cd0` handler `sub_7DB450`

### 6206 — S2C_SELECT_GAMEMODE_RES
- name: `S2C_SELECT_GAMEMODE_RES`
- client handler: `Process_SelectGameMode (InterfaceLayer_Mode.cpp)`
- payload:
```c
  short swMode;
  short swSuccess;
```

### 6251 — S2C_CHANNEL_TYPE
- server name: `S2C_CHANNEL_TYPE`
- client name: `S2C_CHANNEL_TYPE`
- client handler: `Process_ChannelType (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  short swType;
  short swMode;
```

### 6300 — S2C_FRIEND_LIST
- server name: `S2C_FRIEND_LIST`
- client name: `S2C_FRIEND_LIST_RES`
- client handler: `Process_FriendList (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  BYTE btNumFriend;
  ? sGameFriendInfo;
  ? sGameFriendInfo[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6301 — S2C_PAPER_LIST
- server name: `S2C_PAPER_LIST`
- client name: `S2C_PAPER_LIST_RES`
- client handler: `Process_PaperList (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  BYTE btPaperNum;
  BYTE btIndex;
  BYTE btIsCheck;
  DWORD dwDate;
  char szSendID[];
  char szMsgTitle[];
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A73C50` via `None`

### 6302 — S2C_PRESENT_LIST
- server name: `S2C_PRESENT_LIST`
- client name: `S2C_PRESENT_LIST_RES`
- client handler: `Process_PresentList (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  BYTE btPresentNum;
  BYTE btIndex;
  BYTE btIsCheck;
  DWORD dwDate;
  char szSendID[];
  char szTitle[];
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A73E00` via `None`

### 6306 — S2C_PAPER_INFO_RES
- server name: `S2C_PAPER_INFO_RES`
- client name: `S2C_PAPER_INFO_RES`
- client handler: `Process_PaperInfo (InterfaceLayer_Lobby.cpp)` → `CInterfaceLayer_PopupMailBox::Command(0)`
- payload:
```c
  BYTE btIndex;
  short sTextLen;          // strlen(pText) — NO trailing NUL
  char szText[sTextLen];
```
- note: `CFSGameUser::SendPaperInfo` (`CFSGameUser.cpp:2413`) adds `strlen(paper->pText)`
  and then the raw bytes. Unlike 6308 the length does **not** include a NUL.
- decompiled: dispatcher `0xa60cd0` handler `sub_459720`

### 6308 — S2C_PRESENT_INFO_RES
- server name: `S2C_PRESENT_INFO_RES`
- client name: `S2C_PRESENT_INFO_RES`
- client handler: `Process_PresentInfo (InterfaceLayer_Lobby.cpp)` → `CInterfaceLayer_PopupMailBox::Command(1)`
- payload:
```c
  BYTE btIndex;
  short sTextLen;          // strlen(pText) + 1 — INCLUDES the trailing NUL
  char szText[sTextLen];
  int iItemCode;
  int iLevel;              // ItemShop.iLvCondition
  int iPropertyKind;       // -1 none, 0 exp bonus, 1 one stat, 2 two stats, 3 char slot
  // iPropertyKind == 0 : int 0, int iValue0, int iValue1
  // iPropertyKind == 1 : int 1, int iProperty0, int iValue0
  // iPropertyKind == 2 : int 2, int iProperty0, int iValue0, int iProperty1, int iValue1
  // iPropertyKind == 3 : int 3, int iCharSlotBonus
  // otherwise          : int -1
```
- note: a 6307 for an index the account does not own is **silent**
  (`SendPresentInfo` returns if `m_presentList.Find(index)` is NULL).
- decompiled: dispatcher `0xa60cd0` handler `sub_459A20`

### 6311 — S2C_SEND_PAPER
- server name: `S2C_SEND_PAPER`
- client name: `S2C_SEND_PAPER_RES`
- client handler: `Process_SendPaperRes (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  BYTE errCode;            // 0 ok, 1 no such id, 2 refused, 3 receiver mail off
  char szRecvID[15];
```
- note: the **error code comes first** — the official composer
  (`CProcessPacket::Process_SendPaper`, `CProcessPacket.cpp:1496`) adds `errCode`
  and then `recvID`.  `errCode 3` is the default because `CFSGameUser`'s
  constructor leaves `m_bEnableOpt` at 0 (mail off until a 7103 `iType 2` opt-in).
- decompiled: dispatcher `0xa60cd0` handler `sub_459780`

### 6314 — S2C_RECV_PAPER
- server name: `S2C_RECV_PAPER`
- client name: `S2C_RECV_PAPER_RES`
- client handler: `Process_ReceivePaper (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  BYTE btIndex;
  char szSendID[15];
  char szTitle[21];        // MAX_MSGTITLE_LENGTH + 1
  DWORD dwDate;
```
- note: the id field is **15** bytes here, not the `MAX_USERID_LENGTH + 1 = 16`
  the header implies — the exe (`sub_4597E0`) does `memcpy(id, a2+1, 0x0F)` then
  `memcpy(title, a2+16, 0x15)`.  Whole packet = 1 + 15 + 21 + 4 = **41 bytes**.
  Sent only when the recipient is online (`CFSGameUser::RecvPaper`); offline
  accounts pick the mail up through 6301 at their next login.

### 6315 — S2C_RECV_PRESENT
- server name: `S2C_RECV_PRESENT`
- client name: `S2C_RECV_PRESENT_RES`
- client handler: `Process_ReceivePresent (InterfaceLayer_Lobby.cpp)`
- payload: same shape as 6314 — `BYTE btIndex, char szSendID[15], char szTitle[21], DWORD dwDate`
- note: emitted by `CFSGameUser::RecvPresent`, i.e. only for an online recipient.
  The emulator has no gift-sending path, so it never sends this.

### 6317 — S2C_DEL_PAPER_RES
- server name: `S2C_DEL_PAPER_RES`
- client name: `S2C_DEL_PAPER_RES`
- client handler: `Process_DeletePaper (InterfaceLayer_Lobby.cpp)` → `CInterfaceLayer_PopupMailBox::Command(2)`
- payload:
```c
  BYTE btOpcode;           // 0 paper, 1 present
  BYTE btIndexCnt;
  BYTE btIndex[btIndexCnt];   // only the indices the server actually removed
```
- note: indices the server rejected are omitted — the client removes exactly
  what it receives (`GetMailListPaper()->Remove(btIndex)`).

### 6322 — S2C_MSG_AT_FRIEND
- server name: `S2C_MSG_AT_FRIEND`
- client name: `S2C_MSG_AT_FRIEND_RES`
- payload: (no client handler)
- note: **dead in this build.**  `CCenterSvrProxy::Process_MsgAtFriend`
  (`CenterSvrProxy.cpp:169`) has the `S2C_MSG_AT_FRIEND` composer commented out
  and answers 6321 with `5002 S2C_CHAT` instead — `iType 3` for the whisper echo,
  `iType 5 + iResult -1` for a failure.  Do **not** send 6322.

### 6331 — S2C_ADD_FRIEND_RES
- server name: `S2C_ADD_FRIEND_RES`
- client name: `S2C_ADD_FRIEND_RES`
- client handler: `Process_AddFriend (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  BYTE btOpcode;           // 0 = permission request, 1 = answer
  char szFriendID[15];
  // only when btOpcode == 1:
  BYTE btRes;              // 0 ok, 1 refused, 2 list full, 3/4 not found, 5 error
  BYTE btPosition;
```
- note: 16 bytes for opcode 0, 18 for opcode 1.
- decompiled: dispatcher `0xa60cd0` handler `sub_A66810` via `None`

### 6336 — S2C_DEL_FRIEND_RES
- server name: `S2C_DEL_FRIEND_RES`
- client name: `S2C_DEL_FRIEND_RES`
- client handler: `Process_DelFriend (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  char szDelID[];
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A665F0` via `None`

### 6340 — S2C_USER_STATUS_UPDATE
- server name: `S2C_USER_STATUS_UPDATE`
- client name: `S2C_USER_STATUS_UPDATE_RES`
- client handler: `Process_FriendUpdate (InterfaceLayer_ClubList.cpp)`
- payload:
```c
  BYTE btStatus;
  BYTE btPosition;
  char szFindID[];
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A665A0` via `None`

### 6341 — S2C_ACCEPT_PRESENT_RESULT
- server name: `S2C_ACCEPT_PRESENT_RESULT`
- client name: `S2C_ACCEPT_PRESENT_RESULT`
- client handler: `Process_AcceptPresent (InterfaceLayer_Lobby.cpp)` → `CInterfaceLayer_PopupMailBox::Command(5)`
- payload:
```c
  int  iErrorCode;         // 0 ok, -5 unknown / already claimed
  BYTE btIndex;
```
- note: `CFSGameUser::AcceptPresent` (`:2512`) starts at `-5` and only clears it
  when the gift is unopened and the item is known.  After success the server also
  re-sends 6302 so the client's `bIsCheck` bookkeeping matches.

### 6342 — S2C_CHANGE_FRIEND_USERID
- name: `S2C_CHANGE_FRIEND_USERID`
- payload: (no client handler)

### 6381 — S2C_ANTICPSVR_REQ
- server name: `S2C_ANTICPSVR_REQ`
- client name: `S2C_ANTICPSVR_REQ`
- client handler: `ProcessTCPPacket__HSQueryMsgFromServer (InterfaceLayer_Channel.cpp)`
- payload:
```c
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A67EC0` via `None`

### 6383 — S2C_ANTICPSVR_RES
- server name: `S2C_ANTICPSVR_RES`
- client name: `S2C_ANTICPSVR_RES`
- client handler: `ProcessTCPPacket__HSAckRes (InterfaceLayer_Channel.cpp)`
- payload:
```c
  DWORD dwRet;
```
- decompiled: dispatcher `0xa60cd0` handler `sub_A68290` via `None`

### 6386 — S2C_ANTICPGUID_ACK
- server name: `S2C_ANTICPGUID_ACK`
- client name: `S2C_ANTICPGUID_ACK`
- client handler: `Process__HSGuidAck (InterfaceLayer_Channel.cpp)`
- payload:
```c
```

### 6412 — S2C_ENTER_CLUB_RES
- server name: `S2C_ENTER_CLUB_RES`
- client name: `S2C_ENTER_CLUE_RES` (the TW client's spelling)
- client handler: `Process_EnterClub (InterfaceLayer_Lobby.cpp:3009)`
- payload:
```c
  int iCode;               // 0 = ok (switch page); anything else = stay put
```
- note: `CLobbyProcessPacket.cpp:2067` sends `0` when `pLobby->Exit()` succeeds and
  `-1` otherwise; the consumer only tests `== 0`, so the rest of the value is free.
  The official handler *also* sends `10011 S2C_DUPLICATION_CLUBNAME_RES`, but that id
  does not exist in this client (`PacketDef.h` has no 10011) — see gaps §10.11.
- decompiled: exe `case 0x190A`
- simulator: `clubResultPayload(0)` — a bare `int`.

### 6414 — S2C_EXIT_CLUB_RES
- server name: `S2C_EXIT_CLUB_RES`
- client name: `S2C_EXIT_CLUE_RES`
- client handler: `Process_ClubExit (InterfaceLayer_ClubList.cpp:732)`
- payload:
```c
  int iCode;               // 0 = back to the lobby
```
- note: `CClubProcessPacket.cpp:104` answers on **both** paths (unlike the
  club-page enter, which returns early when there is no lobby).
- simulator: `clubResultPayload(0)`.

### 6420 — S2C_CLUB_MEMBER_LIST
- server name: `S2C_CLUB_MEMBER_LIST`
- client name: `S2C_CLUB_MEMBER_LIST`
- client handler: `Process_ClubMemberList (InterfaceLayer.cpp)`
- payload:
```c
  BYTE btYear;
  BYTE btMonth;
  BYTE btDay;
  BYTE btCount;
  ? ClubMember;
  ? ClubMember[];
```

### 6421 — S2C_CLUB_MEMBER_UPDATE
- server name: `S2C_CLUB_MEMBER_UPDATE`
- client name: `S2C_CLUB_MEMBER_UPDATE`
- client handler: `Process_ClubMemberUpdate (InterfaceLayer.cpp)`
- payload:
```c
  ? ClubMember;
  ? ClubMember[];
```

### 6422 — S2C_CLUB_MYADMINLEV_UPDATE
- server name: `S2C_CLUB_MYADMINLEV_UPDATE`
- client name: `S2C_CLUB_MYADMINLEV_UPDATE`
- client handler: `Process_ClubAdminUpdate (InterfaceLayer.cpp)`
- payload:
```c
```

### 6423 — S2C_CLUB_MEMBER_DEL
- server name: `S2C_CLUB_MEMBER_DEL`
- client name: `S2C_CLUB_MEMBER_DEL`
- client handler: `Process_ClubMemberDelete (InterfaceLayer.cpp)`
- payload:
```c
  char szGameID[];
```

### 6425 — S2C_CLUB_MEMBER_RES
- server name: `S2C_CLUB_MEMBER_RES`
- client name: `S2C_CLUB_MEMBER_RES`
- payload: (no client handler)

### 6427 — S2C_CLUB_ADMIN_MEMBER_RES
- server name: `S2C_CLUB_ADMIN_MEMBER_RES`
- client name: `S2C_CLUB_ADMIN_MEMBER_RES`
- client handler: `Process_ClubMember (InterfaceLayer_MyClub.cpp)`
- payload: (none / not extracted)

### 6429 — S2C_CLUB_MEMBER_ADMIN_UPDATE
- server name: `S2C_CLUB_MEMBER_ADMIN_UPDATE`
- client name: `S2C_CLUB_MEMBER_ADMIN_UPDATE`
- client handler: `Process_ClubMemberAdmin (InterfaceLayer_MyClub.cpp)`
- payload:
```c
  BYTE btCode;
  BYTE btRes;
  char szGameID[];
```

### 6441 — S2C_CLUB_LIST_RES
- server name: `S2C_CLUB_LIST_RES`
- client name: `S2C_CLUB_LIST_RES`
- client handler: `Process_ClubList (InterfaceLayer_ClubList.cpp:352)`
- payload (**exe layout**; the source's 15-byte name is wrong):
```c
  BYTE btCount;
  struct {
    int   iClubID;
    char  szClubName[17];  // exe memcpy(..., 0x11); source MAX_CLUB_NAME_LENGTH+1 = 15
    DWORD dwClubMark;      // AFTER the name, BEFORE the master id
    char  szMasterID[15];  // MAX_LOGINID_LENGTH+1
    BYTE  btNumMembers;
    BYTE  btYear;          // client adds 2000
    BYTE  btMonth;
    BYTE  btDay;
  } rows[btCount];         // 49 bytes each
  BYTE btLen;              // strlen(str), NOT strlen+1
  char szFindWord[btLen];  // echo of the 6440 search word
```
- note: the trailing echo is functional — the consumer `memcpy`s it to
  `m_szFindWord` (`InterfaceLayer_ClubList.cpp:394`) and the search box renders it.
  An empty page is therefore `00 00` (2 bytes), not `00`.
- decompiled: `sub_637510` (`case 0x1929`); source composer `CClubProcessPacket.cpp:210`
- simulator: `clubListPayload([], word)` — always empty, echo preserved.

### 6443 — S2C_CLUB_PR_LIST_RES
- server name: `S2C_CLUB_PR_LIST_RES`
- client name: `S2C_CLUB_PR_LIST_RES`
- client handler: `Process_ClubPRList (InterfaceLayer_ClubList.cpp:396)`
- payload (**exe layout**):
```c
  BYTE btCount;
  struct {
    int   iClubID;
    char  szClubName[17];  // 0x11 in sub_6377A0 as well
    DWORD dwClubMark;
    BYTE  btLen;           // strlen(PR)+1 (NUL included)
    char  szPR[btLen];
  } rows[btCount];
  BYTE btLen;              // strlen(findWord)+1 — 01 00 for "no search"
  char szFindWord[btLen];
```
- note: the tail is written by `CFSGameUser::SendClubPRList` (`CFSGameUser.cpp:2885`);
  the exe row loop never reads it, but removing it would desynchronise a client that
  later starts parsing the tail. Duplicating the official bytes is the safe choice.
- decompiled: `sub_6377A0` (`case 0x192B`)
- simulator: `clubPrListPayload([], word)`.

### 6446 — S2C_CLUB_SINFO_RES
- server name: `S2C_CLUB_SINFO_RES`
- client name: `S2C_CLUB_SINFO_RES`
- client handler: `Process_ClubInfo (InterfaceLayer_ClubList.cpp)`
- payload:
```c
  BYTE btCode;
  SClubSelectInfo m_ClubSelectInfo;
  BYTE btNumMembers;
  BYTE btYear;
  BYTE btMonth;
  BYTE btDay;
  BYTE btJoinType;
  BYTE btLen;
  BYTE btLevelAvg;
  int iPoint;
  int iPointRank;
  int iWin;
  int iLose;
  int iWinRank;
  SClubSelectInfo m_ClubSelectInfo[];
  char szMasterID[];
  char szURL[];
  char szIntro[];
```

### 6448 — S2C_CLUB_SINFO_MODIFY_RES
- server name: `S2C_CLUB_SINFO_MODIFY_RES`
- client name: `S2C_CLUB_SINFO_MODIFY_RES`
- client handler: `Process_ClubInfoUpdate (InterfaceLayer_MyClub.cpp)`
- payload:
```c
  BYTE btRes;
  BYTE btCode;
  BYTE len;
  char szURL[];
  char szIntro[];
```

### 6451 — S2C_CLUB_CREATE_RES
- server name: `S2C_CLUB_CREATE_RES`
- client name: `S2C_CLUB_CREATE_RES`
- client handler: `Process_ClubCreate (InterfaceLayer_ClubList.cpp:587)`
- payload:
```c
  char szClubName[15];   // MAX_CLUB_NAME_LENGTH+1 — 15 *here* (not 17)
  BYTE btResult;         // 0 ok, 1 duplicate, 2 forbidden word, 3 not enough points,
                         // 4 already in a club
```
- note: the name is echoed on **every** branch because each client `case` prints it;
  the width is 15 here (source writes `MAX_CLUB_NAME_LENGTH+1`, consumer reads
  `MAX_LOGINID_LENGTH+1` — both 15), unlike 6441/6443.
- simulator: result **2** when `CheckID` rejects the name (`CProcessPacket.cpp:1335`),
  otherwise **3**, because `GetUserSkillPoint()` is 0 and `CLUB_CREATE_PRICE` is 10000.

### 6453 — S2C_CLUB_DESTROY_RES
- server name: `S2C_CLUB_DESTROY_RES`
- client name: `S2C_CLUB_DESTROY_RES`
- client handler: `Process_ClubDestroy (InterfaceLayer_ClubList.cpp:708)`
- payload: **(empty)** — the composer has no `Add` call (`ClubSvrProxy.cpp:344`)
- note: unreachable in the emulator: 6452 needs a club the account owns
  (`CClubProcessPacket.cpp:494`), so the reply is never composed.
- simulator: silent (6452 has no reply).

### 6455 — S2C_CLUB_JOIN_RES
- server name: `S2C_CLUB_JOIN_RES`
- client name: `S2C_CLUB_JOIN_RES`
- client handler: `Process_ClubJoin (InterfaceLayer_ClubList.cpp:637)`
- payload:
```c
  BYTE btRes;            // 0 joined, 1 request queued, 2 cannot join, 3 wrong group
  char szClubName[15];   // MAX_USERID_LENGTH+1 in the composer (ClubSvrProxy.cpp:399)
```
- note: unreachable in the emulator — 6454 forwards to ClubServer, which drops the
  request when `FindClub` fails (`ClubThread.cpp:460`).
- simulator: silent.

### 6457 — S2C_CLUB_BREAK_RES
- server name: `S2C_CLUB_BREAK_RES`
- client name: `S2C_CLUB_BREAK_RES`
- client handler: `Process_ClubQuit (InterfaceLayer_ClubList.cpp:670)`
- payload:
```c
  BYTE btRes;            // 0 left, 1 master cannot leave, 2 "destroy the club?"
```
- note: 6456 returns before composing when `GetClubSN() <= 0`
  (`CClubProcessPacket.cpp:537`), so the emulator stays silent.
- simulator: silent.

### 6461 — S2C_CLUB_NOTICE_RES
- server name: `S2C_CLUB_NOTICE_RES`
- client name: `S2C_CLUB_NOTICE_RES`
- client handler: `Process_ClubNotice (InterfaceLayer_MyClub.cpp:319)`
- payload:
```c
  BYTE btLen;            // strlen(notice)+1; 0 when the club has no notice
  char szNotice[btLen];
```
- note: `CFSGameUser::SendClubNotice` (`CFSGameUser.cpp:2903`) returns when
  `FindClub(GetClubSN())` fails, so there is no "empty notice" packet to send
  either — the emulator stays silent (§10.11).
- simulator: silent.

### 6463 — S2C_CLUB_ADD_NOTICE_RES
- server name: `S2C_CLUB_ADD_NOTICE_RES`
- client name: `S2C_CLUB_ADD_NOTICE_RES`
- payload: (no client handler)

### 6471 — S2C_CLUB_LINENOTICE_RES
- server name: `S2C_CLUB_LINENOTICE_RES`
- client name: `S2C_CLUB_LINENOTICE_RES`
- client handler: `Process_ClubBoard (InterfaceLayer_MyClub.cpp:336)`
- payload:
```c
  BYTE btCount;
  struct { WORD wIndex; char szGameID[15]; BYTE btLen; char szArticle[btLen]; } rows[];
```
- note: same early return as 6461 (`CFSGameUser.cpp:2959`) → silent.
- simulator: silent.

### 6473 — S2C_CLUB_ADD_LINENOTICE_RES
- server name: `S2C_CLUB_ADD_LINENOTICE_RES`
- client name: `S2C_CLUB_ADD_LINENOTICE_RES`
- payload: (no client handler)

### 6481 — S2C_CLUB_UNIFORM_LIST_RES
- server name: `S2C_CLUB_UNIFORM_LIST_RES`
- client name: `S2C_CLUB_UNIFORM_LIST_RES`
- client handler: `Process_ClubUniform (InterfaceLayer_MyClub.cpp)`
- payload: uniform rows; never composed in the emulator (6480 requires
  `GetClubSN() > 0`, `CClubProcessPacket.cpp:695`).
- simulator: silent.

### 6483 — S2C_CLUB_UNIFORM_USING_RES
- server name: `S2C_CLUB_UNIFORM_USING_RES`
- client name: `S2C_CLUB_UNIFORM_USING_RES`
- payload: (no client handler)

### 6485 — S2C_CLUB_UNIFORM_USE_TRY_RES
- server name: `S2C_CLUB_UNIFORM_USE_TRY_RES`
- client name: `S2C_CLUB_UNIFORM_USE_TRY_RES`
- client handler: `Process_UniformFeature (InterfaceLayer_MyClub.cpp)`
- payload: feature list; unreachable (6484 needs a club, `:716`).
- simulator: silent.

### 6491 — S2C_CLUB_ADD_MARK_RES
- server name: `S2C_CLUB_ADD_MARK_RES`
- client name: `S2C_CLUB_ADD_MARK_RES`
- client handler: `Process_ClubMarkUpload (InterfaceLayer_MyClub.cpp)`
- payload: `BYTE` upload result; unreachable (6490 needs a club, `:657`).
- simulator: silent.

### 6493 — S2C_CLUB_MARK_UPDATE
- server name: `S2C_CLUB_MARK_UPDATE`
- client name: `S2C_CLUB_MARK_UPDATE`
- client handler: `Process_ClubMarkUpdate (InterfaceLayer_MyClub.cpp)`
- payload: `int iClubID, DWORD dwClubMark`; unreachable (6492 needs a club, `:681`).
- simulator: silent.

### 6494 — S2C_CHANGE_CLUB_NEMBER_USERID
- name: `S2C_CHANGE_CLUB_NEMBER_USERID`
- payload: (no client handler)

### 7001 — S2C_QUARTER_START
- server name: `S2C_QUARTER_START`
- client name: `S2C_QUARTER_START`
- payload: (no client handler)

### 7005 — S2C_PLAY_SCENE_START
- server name: `S2C_PLAY_SCENE_START`
- client name: `S2C_PLAY_SCENE_START`
- payload: (no client handler)

### 7007 — S2C_TURN_START_EVENT_REQ
- server name: `S2C_TURN_START_EVENT_REQ`
- client name: `S2C_TURN_START_EVENT_REQ`
- payload: (no client handler)

### 7009 — S2C_TURN_END_EVENT_REQ
- server name: `S2C_TURN_END_EVENT_REQ`
- client name: `S2C_TURN_END_EVENT_REQ`
- payload: (no client handler)

### 7011 — S2C_QUARTER_END
- server name: `S2C_QUARTER_END`
- client name: `S2C_QUARTER_END`
- payload: (no client handler)

### 7013 — S2C_GAME_END
- server name: `S2C_GAME_END`
- client name: `S2C_END_GAME`
- client handler: `ProcessTCPPacket_GameEnd (LogicLayer_Game.cpp)`
- payload:
```c
  BYTE byGroup;
  int iTeam;
```

### 7017 — S2C_TURN_START
- server name: `S2C_TURN_START`
- client name: `S2C_TURN_START`
- payload: (no client handler)

### 7021 — S2C_TIME_START
- name: `S2C_TIME_START`
- payload: (no client handler)

### 7023 — S2C_TIME_END
- name: `S2C_TIME_END`
- payload: (no client handler)

### 7025 — S2C_DISPLAY_COUNTER
- server name: `S2C_DISPLAY_COUNTER`
- client name: `S2C_DISPLAY_COUNTER`
- client handler: `Process_DisplayCounter (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iType;
  int iCounter;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 7037 — S2C_PLAY_READY_REQ
- server name: `S2C_PLAY_READY_REQ`
- client name: `S2C_SET_PLAY_READY`
- payload: (no client handler)

### 7039 — S2C_TURN_END
- server name: `S2C_TURN_END`
- client name: `S2C_TURN_END`
- payload: (no client handler)

### 7041 — S2C_QUARTER_END_EVENT_REQ
- server name: `S2C_QUARTER_END_EVENT_REQ`
- client name: `S2C_QUARTER_END_EVENT_REQ`
- payload: (no client handler)

### 7043 — S2C_THUMBNAIL_RECORD
- server name: `S2C_THUMBNAIL_RECORD`
- client name: `S2C_THUMBNAIL_RECORD`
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
- server name: `S2C_DRAW_GAME`
- client name: `S2C_DRAW_GAME`
- payload: (no client handler)

### 7052 — S2C_GAME_RESULT_RES
- server name: `S2C_GAME_RESULT_RES`
- client name: `S2C_GAME_RESULT_RES`
- client handler: `ProcessTCPPacket_GameResult (LogicLayer_Game.cpp)`
- payload: (none / not extracted)

### 7054 — S2C_GAME_POG_RES
- name: `S2C_GAME_POG_RES`
- payload: (no client handler)

### 7063 — S2C_GAME_TERMINATED_REQ
- server name: `S2C_GAME_TERMINATED_REQ`
- client name: `S2C_GAME_TERMINATED_REQ`
- client handler: `ProcessTCPPacket_DisconnectUser (LogicLayer_Game.cpp)`
- payload:
```c
  int iErrorCode;
  char szGameID[];
```

### 7066 — S2C_PEER_DISCONNECTED_RES
- name: `S2C_PEER_DISCONNECTED_RES`
- payload: (no client handler)

### 7070 — S2C_OBSERVER_LOG_RES
- server name: `S2C_OBSERVER_LOG_RES`
- client name: `S2C_OBSERVER_LOG_RES`
- client handler: `ProcessTCPPacket_ObserverRes (LogicLayer_Game.cpp)`
- payload: (none / not extracted)

### 7102 — S2C_EXIT_TRAINING_RES
- server name: `S2C_EXIT_TRAINING_RES`
- client name: `S2C_EXIT_TRAINING_RES`
- client handler: `ProcessTCPPacket_ExitTrainRoomRes (LogicLayer_Game.cpp)`
- payload:
```c
  int nSucess;
```

### 7104 — S2C_SET_OPTION_RES
- name: `S2C_SET_OPTION_RES`
- payload: (no client handler)

### 7108 — S2C_QUICK_ROOM_INFO_RES
- server name: `S2C_QUICK_ROOM_INFO_RES`
- client name: `S2C_QUICK_ROOM_INFO_RES`
- client handler: `Process_QuickRoomJoin (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iType;
  int iSuccess;
  SRoomInfo RoomInfo;
  SLobbyTeamInfo TeamInfo;
  SLobbyTeamInfo TeamInfo[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 7110 — S2C_SET_OPTION_LIST
- server name: `S2C_SET_OPTION_LIST`
- client name: `S2C_SET_OPTION_LIST`
- client handler: `Process_Notice (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iCode;
  int iType;
  int iPC;
```

### 7201 — S2C_POSITION_SELECT_REQ
- server name: `S2C_POSITION_SELECT_REQ`
- client name: `S2C_POSITION_SELECT_REQ`
- client handler: `Process_PositionSelect (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iOPCode;
  int iPositionCode1;
  int iPositionCode2;
  int iResult;
  int iPosition;
```

### 7203 — S2C_LEAGUE_UP_REQ
- name: `S2C_LEAGUE_UP_REQ`
- payload: (no client handler)

### 7301 — S2C_TEAM_INFO_IN_ROOM
- server name: `S2C_TEAM_INFO_IN_ROOM`
- client name: `S2C_TEAM_INFO_IN_ROOM`
- client handler: `Process_TeamInfoInRoom (InterfaceLayer_Room.cpp)`
- payload:
```c
  STeam m_TeamHome;
  STeam m_TeamAway;
  STeam m_TeamHome[];
  STeam m_TeamAway[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 7304 — S2C_LOADING_PROGRESS_RES
- server name: `S2C_LOADING_PROGRESS_RES`
- client name: `S2C_LOADING_PROGRESS_RES`
- client handler: `Process_LoadingProgress (InterfaceLayer_Room.cpp)`
- payload: (none / not extracted)
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 7308 — S2C_CHANGE_TEAM_MEMBER_NUM_RES
- server name: `S2C_CHANGE_TEAM_MEMBER_NUM_RES`
- client name: `S2C_CHANGE_TEAM_MEMBER_NUM_RES`
- client handler: `Process_ChangeTeamMemberNumRes (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iNumber;
```

### 8002 — S2C_WAIT_TEAM_LIST_RES
- server name: `S2C_WAIT_TEAM_LIST_RES`
- client name: `S2C_WAIT_TEAM_LIST_RES`
- client handler: `Process_TeamList (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iOPCode;
  int iType;
  int iMode;
  int m_iTeamPage;
  SLobbyTeamInfo TeamInfo;
  int iTeamID;
  SLobbyTeamInfo TeamInfo[];
```

### 8004 — S2C_READY_TEAM_LIST_RES
- server name: `S2C_READY_TEAM_LIST_RES`
- client name: `S2C_READY_TEAM_LIST_RES`
- client handler: `Process_TeamList (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iOPCode;
  BYTE m_byTeamListGroupIndex;
  int iMode;
  int m_iTeamWholePage;
  STeam Team;
  int iTeamID;
  STeam Team[];
```

### 8006 — S2C_ENTER_WAIT_TEAM_RES
- server name: `S2C_ENTER_WAIT_TEAM_RES`
- client name: `S2C_ENTER_WAIT_TEAM_RES`
- client handler: `Process_TeamJoinResult (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iMode;
  int iResult;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 8008 — S2C_EXIT_WAIT_TEAM_RES
- server name: `S2C_EXIT_WAIT_TEAM_RES`
- client name: `S2C_EXIT_WAIT_TEAM_RES`
- client handler: `Process_RoomExit (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iCode;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 8010 — S2C_ENTER_READY_TEAM_RES
- server name: `S2C_ENTER_READY_TEAM_RES`
- client name: `S2C_ENTER_READY_TEAM_RES`
- client handler: `Process_EnterTeamGame (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iCode;
  BYTE byGroup;
  int iTeam;
  int iResult;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 8012 — S2C_CANCEL_TEAM_MATCH_RES
- server name: `S2C_CANCEL_TEAM_MATCH_RES`
- client name: `S2C_CANCEL_TEAM_MATCH_RES`
- client handler: `Process_CancelTeamGame (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iSuccess;
  char szTeamName[];
```

### 8014 — S2C_REG_TEAM_RES
- server name: `S2C_REG_TEAM_RES`
- client name: `S2C_REG_TEAM_RES`
- client handler: `Process_TeamRegister (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iCode;
  int iResult;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 8016 — S2C_CANCEL_REG_TEAM_RES
- name: `S2C_CANCEL_REG_TEAM_RES`
- payload: (no client handler)

### 8017 — S2C_GOTO_TEAM_MODE_REQ
- server name: `S2C_GOTO_TEAM_MODE_REQ`
- client name: `S2C_GOTO_TEAM_MODE_REQ`
- client handler: `Process_TeamReady (InterfaceLayer_Room.cpp)`
- payload:
```c
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 8020 — S2C_CREATE_TEAM_RES
- server name: `S2C_CREATE_TEAM_RES`
- client name: `S2C_CREATE_TEAM_RES`
- client handler: `Process_TeamCreateResult (InterfaceLayer_Lobby.cpp)`
- payload:
```c
  int iResult;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 8022 — S2C_TEAM_POWER_RES
- name: `S2C_TEAM_POWER_RES`
- payload: (no client handler)

### 8024 — S2C_TEAM_INFO_IN_TEAM_RES
- server name: `S2C_TEAM_INFO_IN_TEAM_RES`
- client name: `S2C_TEAMINFO_IN_TEAM_RES`
- client handler: `Process_TeamInfo (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iTeamID;
  int iClubNo;
  short stUserCnt;
  short stPosition[5];
  short stLv[5];
  short stState;
  short stMaxMember;
  char szTeamName[];
  char szPassword[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 8028 — S2C_REQUEST_TEAM_MATCH_RES
- server name: `S2C_REQUEST_TEAM_MATCH_RES`
- client name: `S2C_REQUEST_TEAM_MATCH_RES`
- client handler: `Process_TeamMatchRes (InterfaceLayer_Room.cpp)`
- payload:
```c
  int iOPCode;
  BYTE byGroup;
  int iTeamID;
  int iLevelAvg;
  int iSuccess;
  char szBuffer[];
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 8037 — S2C_CREATE_AVATAR_RES
- name: `S2C_CREATE_AVATAR_RES`
- client handler: `Process_CreateCharRes (InterfaceLayer_CreateChar.cpp)`
- payload:
```c
  int iCode;
  int m_iPosition;
  int m_iCharacterType;
  int m_iFace;
  int m_iHeightMin;
  int m_iHeightMax;
  int m_iHeight;
  int m_iWeight;
  SCharStat m_aCharStat[12];
  int m_iItemHair;
  int m_iItemUpper;
  int m_iItemLower;
  int iItemNum;
  int iItem;
  int iResult;
  short m_stSlotType;
  short m_stCharTypeNum;
  short m_stSelectFaceNum;
```

### 8039 — S2C_FS_AVATAR_DELETE_RES
- name: `S2C_FS_AVATAR_DELETE_RES`
- client handler: `Process_CharacterDelete (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int iError;
  char szID[];
```

### 8041 — S2C_CHECK_EMPTYSLOT_RES
- name: `S2C_CHECK_EMPTYSLOT_RES`
- client handler: `Process_IsEmptySlot (InterfaceLayer_Channel.cpp)`
- payload:
```c
  int m_iIsEmptyCharSlot;
  short stSlotType;
  short stSelectCharTypeNum;
  short stSelectFaceNum;
```

### 10011 — S2C_DUPLICATION_CLUBNAME_RES
- name: `S2C_DUPLICATION_CLUBNAME_RES`
- payload: (no client handler)

### 10013 — S2C_CHECK_DUPLICATION_CLUBNAME_RES
- name: `S2C_CHECK_DUPLICATION_CLUBNAME_RES`
- payload: (no client handler)

### 10015 — S2C_SET_DUPLICATION_CLUBNAME_RES
- name: `S2C_SET_DUPLICATION_CLUBNAME_RES`
- payload: (no client handler)
