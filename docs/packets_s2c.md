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
- client handler: `Process_UserList (InterfaceLayer_Lobby.cpp)`; exe
  `CInterfaceLayer_UserList::sub_8886F0`
- payload: an OP stream (`CFSLobby::SendUserList`, `CFSLobby.cpp:106`):
```c
  // OP0_CLEAN
  int iOp;                 // 0
  int iType;
  // OP1_CREATE, one per user — **2013 record, 49 B**
  int iOp;                 // 1
  char szGameID[15];
  int iPosition;  int iLevel;  int iLeague;
  BYTE bSex;
  int iClubNum;   int iEmblem;  int iCharacterType;
  BYTE bUnk;
  int iFace;      int iUnk;
  // OP2_UPDATE : iOp, id[15], iPosition, iLevel, BYTE bSex, iFace, iUnk  (33 B)
  // OP3_REMOVE : iOp, id[15]                                            (19 B)
  // OP4_END
  int iOp;                 // 4
```
- note: the 2006 `CFSGameUser::GetUserInfoLobby` (`CFSGameUser.cpp:1281`) writes
  only `id[15], iGamePosition, iLv, BYTE bSex, int emblem` (28 B).  The TW 2013
  exe's consumer reads the wider record above, so the narrow one leaves `Src`
  mid-record and desyncs every following entry.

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
- payload (**one shape, two meanings — `iErrorCode` decides**):
```c
  int iErrorCode;          // 0 = play, -1 = the load failed, go back to the room
  char szIPAddress[16];    // game host address (TCP mode)
  unsigned short usPort;   // game host port
  int iNetworkOption;      // 0 = TCP, 1 = UDP
```
- note: **this is the only 6025.**  It is *not* 6053 (that is
  `C2S_CHANGE_ROOM_PASS_REQ`).  `CFSGameRoom::ProcessGameStartFail`
  (`CFSGameRoom.cpp:2208`) broadcasts the same struct with `iErrorCode = -1`,
  so a failed load and a successful start are distinguished by that int alone —
  never by a different packet id.
- note: the failure broadcast is gated on `GetFSRoomStatus() == load`
  (`CRoomProcessPacket.cpp:1596`); a 6052 sent in the wait room is ignored.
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
- client handler: `Process_UniformEnable (InterfaceLayer_Room.cpp)` → `0x80d250:sub_823BA0`
  （只把 `*a2 != 0` 存進 `this + 1640` 後刷新 UI）
- payload:
```c
  int iEnable;   // 1 = 該隊有可用的俱樂部球衣；exe 只讀 1 byte 的非零性
```
- server send: `CFSGameUser::SendUniformInfo(0)`（`iMode 0`，建立/進入房間時
  無條件送，`CLobbyProcessPacket.cpp:492-495` 等 5 處）與 `SendUniformInfo(2)`
  （球衣到期，`CFSGameUser.cpp:3482/3513`）。**不是** 6089 的回包。

### 6090 — S2C_SELECT_UNIFORM_RES
- name: `S2C_SELECT_UNIFORM_RES`
- payload:
```c
  int iType;
```
- client reader: `0x80d250` → `sub_823C00`（`*(this + 1641) = *a2 != 0` 後
  `sub_82BA60` 刷新球衣 UI）
- server send: `CFSGameUser::SendUniformInfo(1, iType)`（`CFSGameUser.cpp:3370`），
  只在 `iType 1` 需 `m_iClubUniformCode > 0`、`iType 0` 需 `m_bUseClubUniform`
  時送出；**不是** 6089 的固定回包，6087 也不是。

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
  int iMode;               // -> sub_7E69B0 (rank mode selector, unmodelled)
  int iLeague;             // -> v69[51]; label selection
  int iCategory;           // -> v69[52]
  int iPage;               // -> v69[53]; iPage == 0 also appends `myRow`
  int iTotalRows;          // -> v69[47]; page count = ((iTotalRows - 1) / 15) + 1
  int iNumRank;            // -> v98; the row loop runs while j < iNumRank
  struct { int iGrade; char szGameID[15]; int iValue; } rows[iNumRank];   // 23 B each
  // only when iPage == 0:
  struct { int iGrade; char szGameID[15]; int iValue; } myRow;
```
- note: **the header is 6 ints = 24 B, not 7.**  Verified by disassembling the
  shipped exe: `sub_7D3550` does one `push $0x4` feeding `sub_7E69B0` and then
  exactly five more (`0x7D35C8 … 0x7D3667`) — a seventh int would be consumed as
  the first row's `iGrade` and shift the whole list.
- note: **the 2006 server source is older than this client.** `CRankProcessPacket.cpp:80`
  sends `iGameMode, iType, iCategory, iPage, iListNum` and 27-byte rows
  (`iRank, iGameIDIndex, id, iValue`); the exe reads the six-int header above and
  a 23-byte row.  A row with `iGrade == -100` makes the client print the localised
  "no record" string; `iGrade == -1` means "not on the board".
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
  char szGameID[15];       // read BEFORE the type ints (the 2006 source puts one first)
  int  iCharacterType;     // sub_57B400 / sub_904100 -> customize\item\i* base
  int  iFace;              // -> customize\item\c%d.xml
  int  iPosition;          // sub_7DC090 -> vartexture_position
  int  iTitleIcon;         // sprite_title_icon, `s%d.png`
  int  iFameIcon;          // vartexture_fame_small
  int  iItemNum;           // loop bound; each item is one plain int
  int  szItem[iItemNum];
  int  seasonRank[17];     // -1 = no record
  int  totalRank[10];      // -1 = no record; no 21-byte alias follows any slot
```
- note: **six ints sit between the id and the item array, not four.** `sub_7D4820`
  reads `$4`(iCode) → `$0xF`(id) → six `$4` (`0x7D48A7 … 0x7D493A`) → one `$4` per
  item.  Stopping after `iItemNum` (an easy mis-read: `push $0x4` looks the same
  either way) feeds the item count into `sprite_title_icon`.
- note: **three sources, three layouts — the exe wins.** The 2006 composer
  (`CRankProcessPacket.cpp:255`) writes `iCode, iGameIDIndex, id[15], …` and
  appends `szAlias[21]` after every total slot whose value is `1`; the client
  source drops have neither `iGameIDIndex` nor the three texture ints.  Copying
  any of them shifts every field after the id.
- note: only reachable when a 6154 row is clicked (`SendRequest_RankerInfo`), so
  with an empty ranking the client never sends 6157.
- decompiled: dispatcher `0xa60cd0` handler `sub_7D4820` (`0x7D4857`–`0x7D4947`)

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
- client handler: `Process_ClubRankList (InterfaceLayer_Rank.cpp:1463)`; the exe's
  real consumer is `sub_7DA800` (`case 0x1812`)
- payload (**exe layout**):
```c
  int iType;              // a2[0] -> v20[47]
  int iCategory;          // a2[1] -> v20[53]
  int iNumRank;           // a2[2] — the row count, NOT iPage
  struct {
    int  iClubSN;
    int  iClubMark;       // <= 9 selects sprite_clubmark_N
    char szClubName[17];  // 0x11 in the exe; source MAX_CLUB_NAME_LENGTH+1 = 15
    int  iGrade;          // printed via T_INFO_DATA_018
    int  iValue;          // >0 up, 0 same, <0 down, 1000000 = new
    int  iUnknown;        // v20[36*row+111]; only used as a member lookup key
  } rows[iNumRank];       // 37 bytes each, at most 15 rendered
```
- note: there is **no `iPage` and no trailing `iIsMyClub`**. The consumer derives
  the page count from `(iType-1)/15+1` (`:472685`) and decides "this row is my club"
  by `strcmp(row.szClubName, own club name)` (`:472592`). The 2006 composer
  (`CProcessPacket.cpp:1044`) writes `iType, iCategory, iPage, iListNum`, a 31-byte
  row (15-byte name) and a trailing `iIsMyClub`; sending that makes the client read
  `iPage` as the row count (0 → draws nothing) and eat the tail as row 0's `iClubSN`.
- simulator: `clubRankListPayload(type, category, [])` → 12 bytes.
- decompiled: `sub_7DA800` (row loop at `:472551`, row parse at `:472556`)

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
- client handler: `Process_FriendList (InterfaceLayer_Lobby.cpp:5532)` — **2006
  source only**; the shipped 2013 exe parses it somewhere else (base handler)
- payload (**exe layout, authoritative**):
```c
  int iNumFriend;          // a DWORD, not a BYTE
  struct {
    char szFriendID[15];   // MAX_LOGINID_LENGTH+1
    BYTE btRelation;       // 1 guild member / 2 pending request / 4 friend / 5 blocked
    BYTE btStatus;         // USER_ST_* (only the relation==1 branch reads it)
    BYTE btPosition;       // avatar slot (0 = the popup framer skips the row)
    BYTE btUnk18;          // ? — carried verbatim
    BYTE btUnk19;          // ?
    int  iUnknown20;       // ?
    int  iUnknown24;       // ?
  } friends[iNumFriend];   // 28 bytes each
```
- note (**layout conflict — exe wins**): the 2006 server composer
  (`CFSGameUser::SendFriendList`, `CFSGameUser.cpp:2713`) writes `BYTE friendCnt`
  followed by 17-byte rows (`char id[15], BYTE status, BYTE position`), and every
  client source drop under `/tmp/fssb/program/client` (Current, Current_FreeSytle,
  Migration, Tournament, V1.1e_2) reads exactly that.  The retail
  `FreeStyleU_DEVM.exe` does **not**: `sub_5FC870`, reached from the base-class
  handler `sub_5ECE70` for opcode `0x189C` (i.e. *every* layer runs it, not just
  Lobby), copies the count with `push $0x4` (`$5FC8ED`) and each row as
  `$0xF` name + five `$1` fields + two `$4` dwords (`$5FC95A … $5FCA17`),
  i.e. **28 bytes**.  Cross-checked at the instruction level with
  `objdump -D -b binary -m i386`; the IDA listing's `v18 = *a2` hides the width,
  which is how the 17-byte reading survived until now.  `sub_5B71C0`
  (`CInfoSys::AddFriend`) stores the record at `node+8 = name`, `node+23..26 =
  byte 15..18`, `node+27 = byte 19`, `node+32 = dword@20`, `node+48 = dword@24`,
  and the popup framer `sub_6B4000` copies `row[16..19]` and both dwords verbatim
  while **skipping any row whose byte 16 is 0**.
- **`btRelation` (byte 15) is not the online state.**  `CInterfaceLayer_UserListClub`
  (`:271318-271343`, same logic at `:509127`) branches on it before anything
  else: `5` -> blocked list, `2` -> pending-request list, `1` -> guild-member
  list, otherwise -> friend list; and **only the `1` branch** then looks at
  byte 16, where `3 / 1 / 2 / 99` mean "light the row up".  `4` is the ordinary
  friend, `5` is what `sub_71C020` removes with `T_MSG_FRIEND_005`.
  The 2006 server source (`FSCenterCommon.h` `SFRIEND_INFO`) has this byte as
  `status` and the whole tail one byte shorter, which is how the offset drifted.
- **`btStatus` (byte 16)** is `USER_ST_*`; an offline friend must still be in the
  list, otherwise the client keeps showing the previous state.
- **unknown**: bytes 18-19 / 20-23 / 24-27.  `sub_6B4000` (the friend popup
  framer) only uses id[15], byte 15, byte 16 and `btPosition`, so the emulator
  sends zeros there — and it **does not** hide rows with `btPosition == 0`
  (`if (v4 != 0)` tests byte **16**, not the position).
- `btStatus` values are `USER_ST_OFFLINE=0, WAIT_RES=1, SHOULD_RES=2` (filtered
  out by the server before sending), `ON_LINE=3, PLAYING=4, SHOP=5,
  DIFFCHANNEL=99` (`FSCenterCommon.h:197`); the client's `< whisper >` notice
  triggers on `3` and `99` (`InterfaceLayer_Lobby.cpp:5330`).
- emulator: `friendListPayload` (`server_ts/src/social.ts`) writes the 28-byte
  row with the trailing 11 bytes zeroed; empty list = 4 bytes (`int 0`).

### 6301 — S2C_PAPER_LIST
- server name: `S2C_PAPER_LIST`
- client name: `S2C_PAPER_LIST_RES`
- client handler: `Process_PaperList (InterfaceLayer_Lobby.cpp:5389)`;
  exe `sub_71D350` (reached from `a2 == 6301` in `CInterfaceLayer_Lobby::sub_6F4690`)
- payload:
```c
  BYTE btPaperNum;
  struct {
    BYTE  btIndex;
    BYTE  btIsCheck;
    char  szSendID[15];    // MAX_LOGINID_LENGTH+1
    char  szMsgTitle[21];  // MAX_MSGTITLE_LENGTH+1 = 20+1
    DWORD dwDate;
  } papers[btPaperNum];    // 42 bytes each
```
- note: **no list-type prefix** — the `BYTE` count comes first, and the exe's
  `sub_71D350` agrees (`v16 = *a2` then the row loop).  The 2006 composer
  (`CFSGameUser::SendPaperList`, `CFSGameUser.cpp:2372`) is identical.
- decompiled: `sub_71D350`

### 6302 — S2C_PRESENT_LIST
- server name: `S2C_PRESENT_LIST`
- client name: `S2C_PRESENT_LIST_RES`
- client handler: `Process_PresentList (InterfaceLayer_Lobby.cpp:5411)`; the exe's
  real consumer is `sub_71E030` (`case 0x189E`)
- payload (**exe layout — one `int` in front of the count**):
```c
  int  iType;              // 0 = clear the list, 1 = fill from the rows below
  BYTE btPresentNum;       // only present when iType == 1
  struct {
    BYTE  btIndex;
    BYTE  btIsCheck;
    char  szSendID[15];
    char  szTitle[21];
    DWORD dwDate;
  } presents[btPresentNum];// 42 bytes each
```
- note: `sub_71E030` reads `v16 = *a2` **before** the count; the `v16 == 0` branch
  calls `sub_5C43B0`, which `operator delete`s every held entry.  The 2006 composer
  (`CFSGameUser::SendPresentList`, `CFSGameUser.cpp:2434`) starts with the `BYTE`
  count, so a server that copies it makes the client read the count byte as the low
  byte of `iType`, take neither branch, and show an **empty gift mailbox**.
- simulator: `presentListPayload(rows)` → `int 1` + count + rows;
  `PRESENT_LIST_CLEAR` → `int 0` (4 bytes).
- decompiled: `sub_71E030`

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
- client handler: `Process_AddFriend (InterfaceLayer_Lobby.cpp)`; exe `sub_A66810`
  (dispatched from the shared switch at `:768158`, `case 6331`)
- payload:
```c
  BYTE btOpcode;           // 0 = permission request, 1 = answer
  char szFriendID[15];
  // only when btOpcode == 1:
  BYTE btRes;              // FR_RES_* code, NOT 0/1
  BYTE btPosition;
  BYTE btUnk18;            // stored, never rendered
  int  iUnk19;             // stored, never rendered
  int  iUnk23;             // stored, never rendered
```
- note (**`btRes` is a `FR_RES_*` code**): `FSCenterCommon.h:244` declares
  `FR_RES_NONE=0, FR_RES_REJECT=1, FR_RES_OK=2, FR_RES_MYLISTFULL=3,
  FR_RES_TARGETLISTFULL=4, FR_RES_NONE_ID=5`, and the exe switches on those
  numbers (`sub_A66810`: 0/1 → error popups, 2 → nothing to do, 3/4 →
  "list full" popup via `T_MSG_FRIEND_002`, 5 → `T_MSG_FRIEND_024`, 6 →
  `T_MSG_FRIEND_035`).  A *successful* accept is **2**, on both the answering
  side (`CenterThread.cpp:455`) and the requester (`:456-470`); sending `0`
  there means "no list changed".
- note (**C2S `res` is a different enum**): `C2S_ADD_FRIEND_REQ` carries
  `BYTE res` where `0 = cancel, 1 = accept` (`Process_AddFriend`, `:1581`
  comment; client `Com_AddFriend_a`).  Do not reuse the C2S value as the S2C
  answer.
- note (opcode 0 has no tail): 16 bytes; **opcode 1 is 27 bytes**, not 18.  The
  exe reads `$1`(opcode) `$0xf`(id) then, in the opcode-1 branch, `$1`(res)
  `$1`(position) `$1` `$4` `$4` — see `0xA66A1A / 0xA66A38 / 0xA66A53 /
  0xA66A71 / 0xA66A8C`.  An 18-byte body leaves the client reading nine bytes
  past the packet.
- decompiled: `sub_A66810`; the same handler is entered for opcode 0 and 1 and
  reads the tail only in the opcode-1 branch.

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
- payload (**exe layout, authoritative**):
```c
  struct {                 // 28 bytes, identical to a 6300 row
    char szFriendID[15];
    BYTE btRelation;       // 1 guild / 2 pending / 4 friend / 5 blocked (byte 15)
    BYTE btStatus;         // USER_ST_*                                   (byte 16)
    BYTE btPosition;       // avatar slot                                 (byte 17)
    BYTE btUnk18;          // ?                                           (byte 18)
    BYTE btUnk19;          // ?                                           (byte 19)
    int  iUnknown20;
    int  iUnknown24;
  } friend;
```
- note (**layout conflict — exe wins**): the official composer
  (`CCenterSvrProxy::Process_UserStatusUpdate`, `CenterSvrProxy.cpp:355`) writes
  `char friendID[15], BYTE status, BYTE position` (17 B), and the 2006 client
  `Process_FriendUpdate` reads the same three fields.  The retail exe's
  `sub_63D2C0` (dispatched from `CInterfaceLayer_ClubList::sub_635580`,
  `case 0x18C4`) is position-for-position identical to the 6300 row reader:
  `push $0xF` (`$63D2FB`), five `push $0x1` (`$63D319 … $63D358`) and two
  `push $0x4` (`$63D33A`… ), verified with
  `objdump -D -b binary -m i386`, i.e. **28 bytes**.  Note the status byte is
  the *second* one here (offset 16), not offset 15.
- note (dispatch on byte 15): `sub_63D2C0` then picks the list by `btRelation`
  — `4` -> `sub_5B7610` (friend list), `5` / anything else -> `sub_5B7530`
  (removes the id from the *pending* list first, then `sub_5B71C0` adds/updates
  the row).  So a 6340 always lands in the friend list unless the relation says
  otherwise; the emulator sends `4`.
- emulator: `friendUpdatePayload` (`server_ts/src/social.ts`); pushed to both
  sides after a successful 6330 accept, mirroring
  `CUser::SetAfterSendAcceptFriend` (`CenterSvr/User.cpp:108`).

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
- payload (**`szGameID` comes first**, 31 B):
```c
  char szGameID[MAX_USERID_LENGTH + 1];   // 15 B
  int  nLv;
  int  nPosition;
  int  nCategory;                         // 0 兩分, 1 三分, 2 助攻, 3 籃板, 4 火鍋, 5 抄截
  int  nValue;
```
- server send site: `CFSGameRoom::SendThumbnailRecord` (`CFSGameRoom.cpp:3008`) —
  `BroadCast` to the whole room, called **only** from `CheckThumbnailRecord`
  (`:5947`) and only when `m_iThumbnailTurn % 3 == 0`.
- note: the `char szGameID[]` at the end in the old table was the compiler's
  view of the declaration order; the composer writes the id first and the exe
  reads it first (`nLv, nPosition, nCategory, nValue` follow).  Thresholds are
  `THUMBNAIL_MIN_POINT 6` / `MIN_POINT3 9` / `MIN_ASIST|REBOUND|BLOCK|STEAL 3`
  (`FSGameCommon.h:38-43`).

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
- client handler: `Process_PositionSelect (InterfaceLayer_Lobby.cpp)`; exe
  `sub_AAFA00` (`case 0x1C21` in the lobby layer, `:786672`)
- payload (**exe layout — three ints, not five**):
```c
  int iOpCode;             // 0 = POSITION_TYPE_SEND (offer a choice)
                           // 1 = POSITION_RESULT    (answer to a 7202)
  int iParam1;             // op 0: first choice code; op 1: iResult (0 ok / -1)
  int iParam2;             // op 0: second choice code; op 1: iPosition
```
- note: **`sub_AAFA00` reads exactly three ints** — `push $0x4` at
  `0xAAFA3B`, `0xAAFAB8` and the branch-local read at `0xAAFAA3`/`0xAAFB6A`.
  There is no fourth/fifth field; an earlier five-int note came from
  `CFSGameUser::CheckPositionSelect`'s **composer** call chain, not from the wire.
  Op 0 carries two candidate positions (`position*2+1`, `position*2+2`, or the
  `(position-1)/2*2+1` pair above position 2); op 1 carries
  `POSITION_RESULT`=1, `iResult`, `iPosition` (`CLobbyProcessPacket.cpp:970`).
  The popup then branches on `iParam1 == 3 && iParam2 == 4` → slot 1 and
  `iParam1 == 5 && iParam2 == 6` → slot 2 (`0xAAFB2B` / `0xAAFB43`).
- note: 7202 carries one `int iPosition`, and the exe's own sender
  (`sub_6A3B20`, `button_pos_p` / `button_pos_s`) already sends the **final**
  code 3/4/5/6 — the server must not re-derive it from `GetGamePosition()`.
- simulator: `onSelectPosition` — `{1, ok ? 0 : -1, iPos}`.

### 7203 — S2C_LEAGUE_UP_REQ
- name: `S2C_LEAGUE_UP_REQ`
- payload: (no client handler)
- note: **dead id, in this direction only.**  The official 2006 server has no
  `CPacketComposer(S2C_LEAGUE_UP_REQ)` anywhere (`host_layer.md` §A.2 lists it
  under "header has it, server never sends it"), and the TW exe has no
  `case 0x1C23` in any dispatch table.  Its mirror `7204 C2S_LEAGUE_UP_RES` has
  no `Process_*` handler either, so the pair is a two-sided no-op: the emulator
  ignores both and must not reply to 7204 with 7203.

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
- client handler: `Process_TeamList (InterfaceLayer_Lobby.cpp)`; exe `sub_A8B1B0`
  (`case 0x1F42` in the lobby layer, `:786680`)
- payload (**OP stream — one of three frames per packet**):
```c
  // OP0_CLEAN — five ints, 20 B
  int iOp;                 // 0
  int iGameMode;           // 0 whole list, 1 half court, 2 full court
  int iType;               // 2 whole team list, 3 wait list
  int iMode;               // 0 whole team list, 1 tournament (wait) list
  int iPage;               // iSentPage the server actually filled
  // OP1_CREATE — int iOp, then TEAM_INFO_SIZE bytes
  int iOp;                 // 1
  BYTE TeamInfo[TEAM_INFO_SIZE];   // CFSGameTeam::GetTeamInfoInLobby blob
  // OP4_END — one int, 4 B
  int iOp;                 // 4
```
- note: **`OP0_CLEAN` is five ints, not one.**  `iGameMode` was added 2006-08-29
  (`CFSGameTeamManager.cpp:335`); the older `SendWaitTeamList` just above it in
  the same file writes `iOp` alone, which is the trap — a client of this build
  reads all five, so a 4-byte clean frame shifts `iType`/`iMode`/`iPage` and the
  page check fails.
- note: the client keeps its previous page on screen until it sees
  `OP0_CLEAN … OP4_END`, so an empty list is **two** packets (20 B + 4 B), never
  zero.
- note: `OP1_CREATE`'s row size is `TEAM_INFO_SIZE`; no team exists in the
  emulator, so it is never serialised (see `gaps.md` §10.15).
- decompiled: `sub_A8B1B0` — five `push $0x4` reads at `0xA8B223 … 0xA8B263`
  before the `iType` switch (`jmp *0xa8bab4(,%eax,4)`)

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

### 8101 — S2C_GET_DUPLICATION_GAMEID_RES
- name: `S2C_GET_DUPLICATION_GAMEID_RES`
- client handler: `sub_6AE790 (FreeStyleU_DEVM.exe.c:343291)`
- payload: see 8100.  **The "not found" form is a single `BYTE 0`**, not a
  zeroed 29-byte struct — `Process_FSGetDuplicationGameID` only adds the rest
  inside its success branch.
- note: the exe dispatches this id directly (`else if (a2 == 8101)`, `:342991`),
  so it is *not* one of the "LoginServer sends, client never reads" ids.

### 8103 — S2C_CHECK_DUPLICATION_GAMEID_RES
- name: `S2C_CHECK_DUPLICATION_GAMEID_RES`
- client handler: `sub_6AED50 (FreeStyleU_DEVM.exe.c:343397)`
- payload:
```c
  int iResult;
```
- note: reader `case 0x1FA7u` (`:342981`).  1 = available, 0 = `T_MSG_CHAR_012`,
  -1 = `T_MSG_CHAR_013`.

### 8105 — S2C_SET_DUPLICATION_GAMEID_RES
- name: `S2C_SET_DUPLICATION_GAMEID_RES`
- client handler: `sub_6AF160 (FreeStyleU_DEVM.exe.c:343493)`
- payload:
```c
  int iResult;
```
- note: reader `case 0x1FA9u` (`:342984`).  On 1 the client repeats the 8101
  query; `T_MSG_CHAR_020` is the failure text.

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
- server composer: `Process_FSGetDuplicationClubName (CClubProcessPacket.cpp:851)`
- payload (**variable length — 1 B or 17 B**):
```c
  BYTE btResult;           // 0 = not renameable, 1 = renameable
  // only when btResult == 1:
  BYTE btCamp;
  char szClubName[15];     // MAX_USERID_LENGTH + 1
```
- note: the "no" answer is a **single byte**, not an int.  The catalogued
  `1 + camp + name[15]` form only appears when the player is the club master and
  the club name already ends in `_p` or `_J` (`:873-880`) — those suffixes mark
  the clubs the retail service allowed players to rename, so a normal club never
  gets the 17-byte form.
- simulator: 1-byte "no" (`clubDuplicateNamePayload(0, empty)`).

### 10013 — S2C_CHECK_DUPLICATION_CLUBNAME_RES
- name: `S2C_CHECK_DUPLICATION_CLUBNAME_RES`
- server composer: `Process_FSCheckDuplicationClubName (CClubProcessPacket.cpp:890)`
- payload:
```c
  int iResult;             // 1 = free, 0 = taken, -1 = CheckID rejected / ODBC error
```
- note: **the sign is inverted from intuition.**  `spfsCheckDuplicationClubName`
  returns `-10` when the name is available and `0` when it is taken; the handler
  rewrites those to `1` and `0` (`:907-909`).  So `1` means *proceed*.
- note: the C2S side carries the **whole 15-byte field**, NUL-padded, with no
  length prefix (`Read(…, MAX_USERID_LENGTH+1)`), unlike the 6440/6442 search
  words which are `BYTE len` + bytes.
- simulator: `1` for a name `CheckID` accepts, `-1` otherwise.

### 10015 — S2C_SET_DUPLICATION_CLUBNAME_RES
- name: `S2C_SET_DUPLICATION_CLUBNAME_RES`
- server composer: `Process_FSSetDuplicationClubName (CClubProcessPacket.cpp:918)`
- payload:
```c
  int iResult;             // 1 = committed, 0 = refused
```
- note: **a third encoding for the same "result"** — `0` here is a refusal, while
  `0` on 10013 means "name taken".  On success the official server also asks the
  club server to broadcast the change (`SendRequestClubNameChange`), which an
  emulator without clubs cannot do.
- simulator: always `0` (nothing to rename).
