# C->S 封包（Client → Server）

### 1003 — C2S_REQ_USERCERT
- name: `C2S_REQ_USERCERT`
- server handler: `Process_FSLogin (CLoginProcessPacket.cpp)`
- request payload:
```c
  char szUserID[ MAX_USERID_LENGTH + 1 ];
  char szGameID[ MAX_USERID_LENGTH + 1 ];
  char szUKey[ MAX_USERKEY_LENGTH + 1 ];
  char szGameKey[MAX_GAMEKEY_LENGTH+1];
  char szLocalIPAddress[MAX_IPADDRESS_LENGTH+1];
  int iPCStation;
  BYTE bGroup;
  BYTE pbyGuidAckMsg[SIZEOF_GUIDACKMSG];
```
- decompiled: dispatcher `0xa4be60` handler `sub_A4ECB0` via `None`

### 1013 — C2S_REQ_USERLOGIN
- name: `C2S_REQ_USERLOGIN`
- request payload: (no server handler)
- decompiled: dispatcher `0xa4be60` handler `sub_A56980` via `None`

### 1023 — C2S_REQ_USERCERT2
- name: `C2S_REQ_USERCERT2`
- server handler: `Process_FSLogin2 (CFSLoginThread.cpp)`
- request payload:
```c
  char szUserID[ MAX_USERID_LENGTH + 1 ];
  char szGameID[ MAX_USERID_LENGTH + 1 ];
  char szUKey[ MAX_USERKEY_LENGTH + 1 ];
  char szGameKey[MAX_GAMEKEY_LENGTH+1];
  int iPCStation;
  char szLoginTime[MAX_LOGINTIME_LENGTH+1];
  short sGameMode;
```
- response(s):
  - ids: 5202 (S2C_NOTICE)
  - fields:
```c
    int iCode;
    int iType;
```
- decompiled: dispatcher `0xa4be60` handler `sub_A534A0` via `None`

### 3001 — C2S_REQ_ROOMLIST
- name: `C2S_REQ_ROOMLIST`
- server handler: `Process_FSLRequestRoomList (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iRoomType;
  int iReadMode;
  int iPage;
  int iDir;
  int iFindStartID;
```

### 3003 — C2S_REQ_L_USERLIST
- name: `C2S_REQ_L_USERLIST`
- server handler: `Process_FSLRequestUserList (CLobbyProcessPacket.cpp)`
- request payload: (none / not extracted)

### 3005 — C2S_REQ_CREATE_ROOM
- name: `C2S_REQ_CREATE_ROOM`
- server handler: `Process_FSLCreateRoom (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iRoomType;
  SRoomInfo RoomInfo;
  int iRoomLv;
```
- response(s):
  - ids: 3006 (S2C_CREATE_ROOM_RESULT)
  - fields:
```c
    int iRoomID;
    int ErrorCode;
```

### 3007 — C2S_REQ_JOIN_ROOM
- name: `C2S_REQ_JOIN_ROOM`
- server handler: `Process_FSLJoinRoom (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iRoomType;
  int iMode;
  UINT uRoomID;
```
- response(s):
  - ids: 5202 (S2C_NOTICE), 3008 (S2C_JOIN_ROOM_RESULT)
  - fields:
```c
    int iMode;
    int iErrorCode;
```

### 4001 — C2S_REQ_EXIT_ROOM
- name: `C2S_REQ_EXIT_ROOM`
- server handler: `Process_FSRExitRoom (CRoomProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 4002 (S2C_EXIT_ROOM_RESULT)
  - fields:
```c
    int iResult;
```

### 4003 — C2S_INVITE_USER
- name: `C2S_INVITE_USER`
- server handler: `Process_FSRInviteUser (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iMode;
  char szInviteUserID[MAX_USERID_LENGTH+1];
```
- response(s):
  - ids: 3012 (S2C_INVITE_USER)
  - fields:
```c
    int iMode;
    UINT uRoomID;
    int iResult;
    char szInviteUserID[MAX_USERID_LENGTH+1];
```

### 4005 — C2S_MAKE_USER_EXIT
- name: `C2S_MAKE_USER_EXIT`
- server handler: `Process_FSRForceOutUser (CRoomProcessPacket.cpp)`
- request payload:
```c
  char szBannedUserID[MAX_USERID_LENGTH+1];
```
- response(s):
  - ids: 4006 (S2C_MAKE_USER_EXIT)
  - fields:
```c
    char szBannedUserID[MAX_USERID_LENGTH+1];
```

### 5001 — C2S_CHAT
- name: `C2S_CHAT`
- server handler: `Process_FSLChat (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iType;
  char szToGameID[MAX_USERID_LENGTH+1];
  int iChatSize;
  char szText[MAX_CHATBUFF_LENGTH+1];
```
- response(s):
  - ids: 5002 (S2C_CHAT)
  - fields:
```c
    int iType;
    int iChatSize;
    char szText[MAX_CHATBUFF_LENGTH+1];
```

### 6004 — C2S_CHANGE_LOBBY_REQ
- name: `C2S_CHANGE_LOBBY_REQ`
- server handler: `Process_FSLChangeLobby (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iLobbyID;
```

### 6006 — C2S_FS_USERRECORD_LIST_REQ
- server name: `C2S_FS_USERRECORD_LIST_REQ`
- client name: `C2S_FS_USERRECORD_LIST_REQ`
- request payload: (no server handler)

### 6008 — C2S_FS_GAMESVR_LIST_REQ
- name: `C2S_FS_GAMESVR_LIST_REQ`
- server handler: `Process_FSRequestGameSvrList (CFSLoginThread.cpp)`
- request payload:
```c
  int iLeague;
```
- response(s):
  - ids: 6007 (S2C_FS_GAMESVR_LIST_RES)
  - fields:
```c
    int iGameSvrNum;
```

### 6010 — C2S_FS_GAMESVR_SELECT_REQ
- name: `C2S_FS_GAMESVR_SELECT_REQ`
- server handler: `Process_FSChooseGameSvr (CFSLoginThread.cpp)`
- request payload:
```c
  int iProcessID;
```
- response(s):
  - ids: 6009 (S2C_FS_GAMESVR_SELECT_RES)
  - fields:
```c
    SAvatarInfo AvatarInfo;
```

### 6012 — C2S_FS_AVATAR_SELECT_REQ
- server name: `C2S_FS_AVATAR_SELECT_REQ`
- client name: `C2S_FS_AVATAR_SELECT_REQ`
- server handler: `Process_FSChooseAvatarInfo (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iDir;
```
- response(s):
  - ids: 6011 (S2C_FS_AVATAR_SELECT_RES)
  - fields:
```c
    int iResult;
    int iIsEmptySlot;
    int iSlotType;
    int iCurSlotNum;
    int iTotalSlotNum;
    SAvatarInfo AvatarInfo;
    int iCash;
    int iItemChannelNum;
```

### 6016 — C2S_FS_AVATAR_INFO_REQ
- server name: `C2S_FS_AVATAR_INFO_REQ`
- client name: `C2S_FS_AVATAR_INFO_REQ`
- request payload: (no server handler)

### 6018 — C2S_TEAM_MEMBER_REQ
- server name: `C2S_TEAM_MEMBER_REQ`
- client name: `C2S_TEAM_MEMBER_REQ`
- server handler: `Process_FSRRequestTeamMemberList (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6020 — C2S_TEAM_CHANGE_REQ
- server name: `C2S_TEAM_CHANGE_REQ`
- client name: `C2S_TEAM_CHANGE_REQ`
- server handler: `Process_FSRRequestTeamChange (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iDestTeamIdx;
```

### 6022 — C2S_READY_REQ
- server name: `C2S_READY_REQ`
- client name: `C2S_READY_REQ`
- server handler: `Process_FSRRequestReady (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6024 — C2S_PLAY_READY_OK_REQ
- server name: `C2S_PLAY_READY_OK_REQ`
- client name: `C2S_GAME_READY_OK_REQ`
- server handler: `Process_FSGPlayReadyOk (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6026 — C2S_READYHOST_RES
- server name: `C2S_READYHOST_RES`
- client name: `C2S_READY_HOST_RES`
- server handler: `Process_FSLStartTraining (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iSuccess;
  char szIPAddress[MAX_IPADDRESS_LENGTH + 1];
  unsigned short usPort;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6028 — C2S_SCORE_ADD_REQ
- server name: `C2S_SCORE_ADD_REQ`
- client name: `C2S_SCORE_ADD_REQ`
- server handler: `Process_FSGRequestScoreChange (CRoomProcessPacket.cpp)`
- request payload:
```c
  DWORD dwUserID;
  DWORD dwDeltaScore;
  int iShootSuccessTime;
```

### 6031 — C2S_INITIALGAME_RES
- server name: `C2S_INITIALGAME_RES`
- client name: `C2S_INITIALGAME_RES`
- server handler: `Process_FSGInitialGame (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iSuccess;
```

### 6032 — C2S_CHANGE_GAME_MODE_REQ
- server name: `C2S_CHANGE_GAME_MODE_REQ`
- client name: `C2S_CHANGE_GAME_MODE_REQ`
- server handler: `Process_FSRChangeGameMode (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iOp;
  SFSGameModeInfo GameModeInfo;
  int iParamIdx;
  int iParamValue;
```

### 6034 — C2S_ROOM_INFO_IN_ROOM_REQ
- server name: `C2S_ROOM_INFO_IN_ROOM_REQ`
- client name: `C2S_ROOM_INFO_IN_ROOM_REQ`
- server handler: `Process_FSRRequestRoomInfoInRoom (CRoomProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 4010 (S2C_ROOM_INFO_IN_ROOM)
  - fields:
```c
    BYTE Buffer[ROOM_INFO_SIZE];
```

### 6038 — C2S_USER_INFO_REQ
- server name: `C2S_USER_INFO_REQ`
- client name: `C2S_USER_INFO_REQ`
- server handler: `Process_FSLRequestUserInfo (CProcessPacket.cpp)`
- request payload:
```c
  short sType;
  char szGameID[MAX_USERID_LENGTH+1];
  BYTE bGroup;
  short sRankType;
```
- response(s):
  - ids: 6039 (S2C_USER_INFO_RES)
  - fields:
```c
    short sType;
    SAvatarInfo AvatarInfo;
    short sIsFriend;
    char szClubName[20+1];
    int iMinExp;
    int iMaxExp;
    short sRankType;
    SAvatarInfo UserAvatarInfo;
    BYTE bGroup;
```

### 6040 — C2S_CHANGE_COURT_REQ
- server name: `C2S_CHANGE_COURT_REQ`
- client name: `C2S_CHANGE_COURT_REQ`
- server handler: `Process_FSRChangeGameCourt (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iDir;
```

### 6042 — C2S_UDP_RESPONSE_RES
- server name: `C2S_UDP_RESPONSE_RES`
- client name: `C2S_UDP_RESPONSE_RES`
- server handler: `Process_FSRUDPCheckResponse (CRoomProcessPacket.cpp:548)`
- request payload:
```c
  int iType;
  int iResTime;
  float fFrmCnt;                        // `_RakNet_` builds only
  char szGameID[MAX_USERID_LENGTH + 1]; // 17 B
```
- **no response.**  The handler only adds `iResTime` into the per-user
  `ProcessUDPCheckCount` and writes a log line; nothing is sent back on any
  branch.  The client's own `Process_UDPCheckResponse` never waits for an ack,
  so silence is the correct behaviour — the emulator keeps it as an explicit
  `case …: break;` instead of relying on the default fall-through.
- note: this is **not** 6052.  6042 is a network-quality sample; 6052 is the
  "load failed" report that *does* produce a packet (6025, see below).

### 6044 — C2S_ROOM_MEMBER_REQ
- server name: `C2S_ROOM_MEMBER_REQ`
- client name: `C2S_ROOM_MEMBER_REQ`
- server handler: `Process_FSLRoomMemberList (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iMode;
  int iRoomID;
```

### 6046 — C2S_GAMESTART_PAUSE_REQ
- server name: `C2S_GAMESTART_PAUSE_REQ`
- client name: `C2S_GAMESTART_PAUSE_REQ`
- server handler: `Process_FSRRequestGameStartPause (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6048 — C2S_USER_IPADDRESS_RES
- server name: `C2S_USER_IPADDRESS_RES`
- client name: `C2S_USER_IPADDRESS_RES`
- server handler: `Process_FSRUserIPAddress (CRoomProcessPacket.cpp)`
- request payload:
```c
  char szIPFromAddressHost[MAX_IPADDRESS_LENGTH+1];
  USHORT iIPFromPortHost;
  char szIPFromAddressClient[MAX_IPADDRESS_LENGTH+1];
  USHORT iIPFromPortClient;
  char szIPLocalAddressHost[MAX_IPADDRESS_LENGTH+1];
  USHORT iIPLocalPortHost;
  char szIPLocalAddressClient[MAX_IPADDRESS_LENGTH+1];
  USHORT iIPLocalPortClient;
```

### 6052 — C2S_GAME_START_FAIL_REQ
- server name: `C2S_GAME_START_FAIL_REQ`
- client name: `C2S_GAMESTART_FAIL`
- server handler: `Process_FSGGameStartFail (CRoomProcessPacket.cpp:1579)`
- request payload: **none** — the handler never calls `Read`; the whole body is
  discarded, so an empty frame is valid and a non-empty one is harmless.
- **response: 6025 `S2C_GAMESTART_RES` with `int iErrorCode = -1`**, broadcast to
  *every* member of the room (`CFSGameRoom::ProcessGameStartFail`,
  `CFSGameRoom.cpp:2208`).  Side effects on each member:
  `SetUserState(NEXUS_WAITROOM)`, `SetFSRoomStatus(FS_ROOMSTATUS_WAIT)`, and
  `SetTeamUserState(U_WAIT)` for both teams — i.e. the room rolls back from the
  load screen to the wait room.
- gate: the request is only honoured while the room is in `load`
  (`R_LOAD` / `R_NETWORK_CHECK_START` / `R_NETWORK_CHECK_END`).  Sent from the
  wait room it is dropped silently — the emulator mirrors that gate and does not
  answer.
- note: the client side has **no** opcode-6053 branch (exe `case 0x17A5` is a
  zero-hit: `FreeStyleU_DEVM.exe.c` has no consumer for either 6052 or the
  broadcast).  The id is still worth answering because the room state machine
  has to unwind even if the local client never parses the reply.

### 6053 — C2S_CHANGE_ROOM_PASS_REQ
- server name: `C2S_CHANGE_ROOM_PASS_REQ`
- client name: `C2S_CHANGE_ROOM_PASS_REQ`
- server handler: `Process_FSRChanageRoomPassword (CRoomProcessPacket.cpp)`
- request payload:
```c
  char szPassWord[MAX_TEAM_PASS_LENGTH+1];
```
- response(s):
  - ids: 6054 (S2C_CHANGE_ROOM_PASS_RES)
  - fields:
```c
    char szPassWord[MAX_TEAM_PASS_LENGTH+1];
```

### 6055 — C2S_CHANGE_POSITION_REQ
- server name: `C2S_CHANGE_POSITION_REQ`
- client name: `C2S_CHANGE_POSITION_REQ`
- server handler: `Process_FSTChangeUserPosition (CTeamProcessPacket.cpp)`
- request payload:
```c
  short sSlotNumber;
  short sNewPosition;
```
- response(s):
  - ids: 6056 (S2C_CHANGE_POSITION_RES)
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6058 — C2S_GAME_START_HALFTIME_REQ
- server name: `C2S_GAME_START_HALFTIME_REQ`
- client name: `C2S_GAME_START_HALFTIME_REQ`
- server handler: `Process_FSRGameStartHalfTime (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6061 — C2S_ENTER_ITEMPAGE_REQ
- server name: `C2S_ENTER_ITEMPAGE_REQ`
- client name: `C2S_ENTER_ITEMPAGE_REQ`
- server handler: `Process_FSIEnterItemPage (CLobbyProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 6062 (S2C_ENTER_ITEMPAGE_RES)
  - fields:
```c
    int iSuccess;
    int iSpecialItemTab;
```

### 6063 — C2S_EXIT_ITEMPAGE_REQ
- server name: `C2S_EXIT_ITEMPAGE_REQ`
- client name: `C2S_EXIT_ITEMPAGE_REQ`
- server handler: `Process_FSIExitItemPage (CItemshopProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 6064 (S2C_EXIT_ITEMPAGE_RES)
  - fields:
```c
    int iSuccess;
```

### 6065 — C2S_USERITEM_LIST_REQ
- server name: `C2S_USERITEM_LIST_REQ`
- client name: `C2S_USERITEM_LIST_REQ`
- server handler: `Process_FSIUserItemList (CItemshopProcessPacket.cpp)`
- request payload:
```c
  int iCategory;
  int iPage;
```
- response(s):
  - ids: 6066 (S2C_USERITEM_LIST_RES)
  - fields:
```c
    int iCategory;
    int iPage;
    int iItemNum;
    SUserItemInfo aItemList[MAX_USERITEMLIST_PER_PAGE];
    int iSellPrice;
    int iStatus;
    int iDay;
    int iHour;
    int iMin;
    int iPropertyKind;
```

### 6067 — C2S_SHOPITEM_LIST_REQ
- server name: `C2S_SHOPITEM_LIST_REQ`
- client name: `C2S_SHOPITEM_LIST_REQ`
- server handler: `Process_FSIShopItemList (CItemshopProcessPacket.cpp)`
- request payload:
```c
  int iKind;
  int iCategory;
  int iPage;
```
- response(s):
  - ids: 6068 (S2C_SHOPITEM_LIST_RES)
  - fields:
```c
    int iKind;
    int iCategory;
    int iPage;
    int iItemNum;
    int iSlotNum;
    SShopItemInfo aItemList[MAX_SHOPITEMLIST_PER_PAGE];
    int iStatus;
    int iInMyItem;
    int iPropertyKind;
```

### 6069 — C2S_ITEM_SELECT_REQ
- server name: `C2S_ITEM_SELECT_REQ`
- client name: `C2S_ITEM_SELECT_REQ`
- server handler: `Process_FSIItemSelect (CItemshopProcessPacket.cpp)`
- request payload:
```c
  int iItemNum;
  int iOp;
  int iItemIndex;
  int iSelectParam0;
  int iSelectParam1;
  int iSelectParam2;
  int iSelectParam3;
  int iLvCondition;
  char recvID[MAX_USERID_LENGTH+1];
  char title[MAX_PRESENT_TITLE_LENGTH+1];
  short textLen;
  char text[MAX_PRESENT_TEXT_LENGTH+1];
  BYTE szSSN2[MAX_SSN2_LENGTH + 1];
```
- response(s):
  - ids: 6070 (S2C_ITEM_SELECT_RES)
  - fields:
```c
    int iOp2;
    int iSuccess;
    int iaRemoveItem[MAX_ITEMCHANNEL_NUM];
    int iOp;
    int iItemIndex;
    int iEventPoint;
    int iEndOp;
    char recvID[MAX_USERID_LENGTH+1];
```

### 6073 — C2S_RESET_FEATURE_REQ
- server name: `C2S_RESET_FEATURE_REQ`
- client name: `C2S_RESET_FEATURE_REQ`
- server handler: `Process_FSIResetFeature (CItemshopProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6075 — C2S_AVATAR_SELECT_INITEM_REQ
- name: `C2S_AVATAR_SELECT_INITEM_REQ`
- request payload: (no server handler)

### 6078 — C2S_CASH_INFO_REQ
- server name: `C2S_CASH_INFO_REQ`
- client name: `C2S_CASH_INFO_REQ`
- server handler: `Process_FSCashInfo (CProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6079 — C2S_SHOPITEM_SELECT_REQ
- server name: `C2S_SHOPITEM_SELECT_REQ`
- client name: `C2S_SHOPITEM_SELECT_REQ`
- server handler: `Process_FSIShopItemSelect (CItemshopProcessPacket.cpp)`
- request payload:
```c
  int iOp;
  int iItemCode;
```
- response(s):
  - ids: 6080 (S2C_SHOPITEM_SELECT_RES)
  - fields:
```c
    int iOp;
    int iItemCode;
    SShopItemInfo ItemInfo;
    int iTypeNum;
    int iTypeNum0;
    int iSendPropertyKind;
    short sSendLvCount;
```

### 6081 — C2S_LOGOUT_REQ
- server name: `C2S_LOGOUT_REQ`
- client name: `C2S_GOBACK_CHANNEL_PAGE_REQ`
- server handler: `Process_FSLDeleteUserLocation (CLobbyProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 6082 (S2C_LOGOUT_RES)
  - fields:
```c
    int iSuccess;
```

### 6084 — C2S_TCP_CONNECT_READY_RES
- server name: `C2S_TCP_CONNECT_READY_RES`
- client name: `C2S_TCP_CONNECT_READY_RES`
- server handler: `Process_FSRRequestTCPReady (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iType;
```
- decompiled: dispatcher `0xa60cd0` handler `None` via `LABEL_133`

### 6085 — C2S_GAME_START_OK_REQ
- server name: `C2S_GAME_START_OK_REQ`
- client name: `C2S_GAME_START_OK_REQ`
- server handler: `Process_FSGPlayStartOK (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iShootSeed;
```

### 6089 — C2S_SELECT_UNIFORM_REQ
- server name: `C2S_SELECT_UNIFORM_REQ`
- client name: `C2S_SELECT_UNIFORM_REQ`
- server handler: `Process_FSClubSelectUniform (CProcessPacket.cpp:1627)`
- request payload:
```c
  int iType;
```
- response(s): 只有 6090 `S2C_SELECT_UNIFORM_RES (int iType)`，且僅在球衣旗標
  真的翻轉時送出（`CFSGameUser::SendUniformInfo(1, iType)`，`CFSGameUser.cpp:3370`）。
  6087 `S2C_UNIFORM_ENABLE` 由 mode 0（進房）／mode 2（到期）送出，**不是** 6089 的回包。
  模擬器沒有俱樂部球衣 → 靜默。

### 6091 — C2S_SELECT_CHAT_TAB_REQ
- server name: `C2S_SELECT_CHAT_TAB_REQ`
- client name: `C2S_SELECT_CHAT_TAB_REQ`
- server handler: `Process_FSLChatMode (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iMode;
```

### 6094 — C2S_SEND_CHARACTER_CHECK_REQ
- name: `C2S_SEND_CHARACTER_CHECK_REQ`
- server handler: `Process_CheckOldCharacter (CItemshopProcessPacket.cpp)`
- request payload:
```c
  char szGameID[MAX_USERID_LENGTH+1];
```
- response(s):
  - ids: 6095 (S2C_SEND_CHARACTER_CHECK_RES)
  - fields:
```c
    int iSuccess;
    BYTE bSvr;
    int iGameIDIndex;
    char szGameIDOld[MAX_USERID_LENGTH+1];
```

### 6101 — C2S_ENTER_SKILLPAGE_REQ
- server name: `C2S_ENTER_SKILLPAGE_REQ`
- client name: `C2S_ENTER_SKILLPAGE_REQ`
- server handler: `Process_FSSEnterSkillPage (CLobbyProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 6102 (S2C_ENTER_SKILLPAGE_RES)
  - fields:
```c
    int iSuccess;
```

### 6103 — C2S_EXIT_SKILLPAGE_REQ
- server name: `C2S_EXIT_SKILLPAGE_REQ`
- client name: `C2S_EXIT_SKILLPAGE_REQ`
- server handler: `Process_FSSExitSkillPage (CSkillShopProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 6104 (S2C_EXIT_SKILLPAGE_RES)
  - fields:
```c
    int iSuccess;
```

### 6105 — C2S_SKILL_LIST_REQ
- server name: `C2S_SKILL_LIST_REQ`
- client name: `C2S_SKILL_LIST_REQ`
- server handler: `Process_FSSSkillList (CSkillShopProcessPacket.cpp)`
- request payload:
```c
  int iCategory;
  int iPage;
```
- response(s):
  - ids: 6106 (S2C_SKILL_LIST_RES)
  - fields:
```c
    int iCategory;
    int iPage;
    int iTrainingNum;
    int iSkillNum;
    int iFreeStyleNum;
```

### 6107 — C2S_BUY_SKILL_REQ
- server name: `C2S_BUY_SKILL_REQ`
- client name: `C2S_BUY_SKILL_REQ`
- server handler: `Process_FSSBuySkill (CSkillShopProcessPacket.cpp)`
- request payload:
```c
  int iCategory;
  int iTrainingNo;
  int iSellType;
  int iSkillNo;
  int iFreestyleNo;
```
- response(s):
  - ids: 6108 (S2C_BUY_SKILL_RES)
  - fields:
```c
    int iSuccess;
    int iCategory;
    int iTrainingNo;
    int iSkillNo;
    int iConditionSkillNo;
    int iPointBonus;
    int iFreestyleNo;
    int iConditionFreestyleNo;
```

### 6112 — C2S_AVATAR_SELECT_INSKILL_REQ
- name: `C2S_AVATAR_SELECT_INSKILL_REQ`
- request payload: (no server handler)

### 6113 — C2S_USER_SKILL_INVENTORY_REQ
- server name: `C2S_USER_SKILL_INVENTORY_REQ`
- client name: `C2S_USER_SKILL_INVENTORY_REQ`
- server handler: `Process_FSSSkillInventoryList (CSkillShopProcessPacket.cpp)`
- request payload:
```c
  int iType;
```

### 6115 — C2S_USER_SKILL_SLOT_REQ
- server name: `C2S_USER_SKILL_SLOT_REQ`
- client name: `C2S_USER_SKILL_SLOT_REQ`
- server handler: `Process_FSSSkillSlotList (CSkillShopProcessPacket.cpp)`
- request payload:
```c
  int iType;
```

### 6117 — C2S_INSERT_TO_SLOT_REQ
- server name: `C2S_INSERT_TO_SLOT_REQ`
- client name: `C2S_INSERT_TO_SLOT_REQ`
- server handler: `Process_FSSInsertToSlot (CSkillShopProcessPacket.cpp)`
- request payload:
```c
  int iType;
  int iSkillNo;
```
- response(s):
  - ids: 6118 (S2C_INSERT_TO_SLOT_RES)
  - fields:
```c
    int iSuccessCode;
    int iType;
    int iSkillNo;
    int iConditionSkillNo;
```

### 6119 — C2S_INSERT_TO_INVENTORY_REQ
- server name: `C2S_INSERT_TO_INVENTORY_REQ`
- client name: `C2S_INSERT_TO_INVENTORY_REQ`
- server handler: `Process_FSSInsertToInventory (CSkillShopProcessPacket.cpp)`
- request payload:
```c
  int iKind;
  int iOp;
  int iSkillNo;
```
- response(s):
  - ids: 6120 (S2C_INSERT_TO_INVENTORY_RES)
  - fields:
```c
    int iSuccessCode;
    int iKind;
    int iOp;
    int iSkillNo;
```

### 6121 — C2S_UNIFORM_LIST_REQ
- server name: `C2S_UNIFORM_LIST_REQ`
- client name: `C2S_UNIFORM_LIST_REQ`
- server handler: `Process_UniformList (CItemshopProcessPacket.cpp)`
- request payload:
```c
  int iPage;
```
- response(s):
  - ids: 6122 (S2C_UNIFORM_LIST_RES)
  - fields:
```c
    int iPage;
    int iItemNum;
    SUserItemInfo aItemList[MAX_UNIFORMLIST_PER_PAGE];
    int iStatus;
    int iSellPrice;
```

### 6123 — C2S_SET_USE_UNIFORM_REQ
- server name: `C2S_SET_USE_UNIFORM_REQ`
- client name: `C2S_SET_USE_UNIFORM_REQ`
- server handler: `Process_SetUniform (CItemshopProcessPacket.cpp)`
- request payload:
```c
  int iOp;
  int iItemIdx;
```
- response(s):
  - ids: 6124 (S2C_SET_USE_UNIFORM_RES)
  - fields:
```c
    int iOp;
    int iSuccess;
    int iItemIdx;
```

### 6151 — C2S_ENTER_RANKING_REQ
- server name: `C2S_ENTER_RANKING_REQ`
- client name: `C2S_ENTER_RANKING_REQ`
- server handler: `Process_FSREnterRakingPage (CLobbyProcessPacket.cpp)` /
  `Process_FSCEnterRakingPage (CClubProcessPacket.cpp)`
- request payload:
```c
  int iCode;               // always 0 (`InterfaceLayer_ClubList.cpp:1161`)
```
- response(s):
  - ids: 6152 (S2C_ENTER_RANKING_RES)
  - fields:
```c
    int iLeague;           // GetChannelType()
    int iYear;             // TWO digits (client does iYear += 2000)
    int iMonth;
```

### 6153 — C2S_TOTAL_RANKING_REQ
- server name: `C2S_TOTAL_RANKING_REQ`
- client name: `C2S_TOTAL_RANKING_REQ`
- server handler: `Process_FSRTotalRankingList (CRankProcessPacket.cpp)`
- request payload:
```c
  int iGameMode;
  int iType;
  int iCategory;
  int iPage;
```
- guards: `iPage >= 0` and `0 <= iGameMode <= 1`; the official handler then needs
  `CRankManager::GetRankPageIdx` and **returns silently** when the page does not exist.
- response(s):
  - ids: 6154 (S2C_TOTAL_RANKING_RES)
  - fields (**exe layout**, differs from the 2006 source — see `packets_s2c.md`):
```c
    int iGameMode;
    int iType;
    int iLeague;
    int iCategory;
    int iPage;
    int iTotalRows;
    int iNumRank;
    rows[iNumRank]: { int iGrade; char id[15]; int iValue; }
    // iPage == 0 only:
    { int iGrade; char id[15]; int iValue; }        // "my row", -100 = no record
```

### 6155 — C2S_CHANGE_RANK_COMMENT_REQ
- server name: `C2S_CHANGE_RANK_COMMENT_REQ`
- client name: `C2S_CHANGE_RANK_COMMENT_REQ`
- request payload: (no server handler)

### 6157 — C2S_USER_RANKING_REQ
- server name: `C2S_USER_RANKING_REQ`
- client name: `C2S_USER_RANKING_REQ`
- server handler: `Process_FSRUserRaking (CRankProcessPacket.cpp)`
- request payload:
```c
  int iGameMode;
  int iGameIDIndex;
  char szGameID[MAX_USERID_LENGTH+1];
```
- note: the client only sends this when a 6154 row is selected
  (`SendRequest_RankerInfo`), so an empty ranking never reaches here.
- response(s):
  - ids: 6158 (S2C_USER_RANKING_RES)
  - fields (**client layout**: no `iGameIDIndex`, no `szAlias`):
```c
    int  iCode;            // != 0 -> nothing follows
    char szGameID[15];
    int  iCharacterType;
    int  iFaceID;
    int  iItemNum;
    int  iItem[iItemNum];
    int  seasonRank[17];  int totalRank[10];     // -1 = no record
```

### 6159 — C2S_EXIT_RANKING_REQ
- server name: `C2S_EXIT_RANKING_REQ`
- client name: `C2S_EXIT_RANKING_REQ`
- server handler: `Process_FSRExitRankingPage (CProcessPacket.cpp:1286)`
- request payload:
```c
  int iCode;               // always 0 (`SendRequest_ExitRanking`)
```
- response(s):
  - ids: 6160 (S2C_EXIT_RANKING_RES)
  - fields:
```c
    int iSuccess;
```

### 6161 — C2S_CLUB_RANK_LIST_REQ
- server name: `C2S_CLUB_RANK_LIST_REQ`
- client name: `C2S_CLUB_RANK_LIST_REQ`
- server handler: `Process_FSClubRankList (CClubProcessPacket.cpp)`
- request payload:
```c
  int iType;
  int iCategory;
  int iPage;
```
- response(s):
  - ids: 6162 (S2C_CLUB_RANK_LIST_RES)
  - fields:
```c
    int iType; int iCategory; int iPage; int iNumRank;
    rows[iNumRank]: { int iClubSN; int iClubMark; char name[17];
                      int iGrade; int iValue; }
    int iIsMyClub;                                    // 0 = no club
```

### 6163 — C2S_CLUB_RANK_REQ
- server name: `C2S_CLUB_RANK_REQ`
- client name: `C2S_CLUB_RANK_REQ`
- server handler: `Process_FSClubRank (CClubProcessPacket.cpp)`
- request payload:
```c
  char szClubName[MAX_USERID_LENGTH+1];
```
- note: **no reply at all** when the club is unknown (`FindClub` fails ->
  `return`), which is the only path the emulator can take.
- response(s):
  - ids: 6164 (S2C_CLUB_RANK_RES)
  - fields:
```c
    int  iClubSN;
    char szMasterID[15];
    char szOpenDate[11];
    int  iCharacterType; int iFaceID; int iItemNum; int iItem[iItemNum];
    int  iClubUniformMark;                            // -1 = none
    int  iSeasonNum; int seasonRank[iSeasonNum];
    int  iTotalNum;  int totalRank[iTotalNum];
```

### 6201 — C2S_CHARACTER_SLOT_INFO_REQ
- name: `C2S_CHARACTER_SLOT_INFO_REQ`
- server handler: `Process_FSCharacterSlotInfo (CFSLoginThread.cpp)`
- request payload:
```c
  int iType;
```
- response(s):
  - ids: 6080 (S2C_SHOPITEM_SELECT_RES)
  - fields:
```c
    int iOp;
    SCharacterSlotInfo SlotInfo;
    int iCondition;
    int iNum;
    int iPropertyValue;
    int iPropertyKind;
```

### 6205 — C2S_SELECT_GAMEMODE_REQ
- name: `C2S_SELECT_GAMEMODE_REQ`
- server handler: `Process_FSSelectGameMode (CFSLoginThread.cpp)`
- request payload:
```c
  short sMode;
```
- response(s):
  - ids: 6206 (S2C_SELECT_GAMEMODE_RES)
  - fields:
```c
    short sMode;
    short sSuccess;
```

### 6305 — C2S_PAPER_INFO_REQ
- server name: `C2S_PAPER_INFO_REQ`
- client name: `C2S_PAPER_INFO_REQ`
- server handler: `Process_PaperInfoReq (CProcessPacket.cpp)`
- request payload:
```c
  BYTE index;
```

### 6307 — C2S_PRESENT_INFO_REQ
- server name: `C2S_PRESENT_INFO_REQ`
- client name: `C2S_PRESENT_INFO_REQ`
- server handler: `Process_PresentInfoReq (CProcessPacket.cpp)`
- request payload:
```c
  BYTE index;
```

### 6309 — C2S_ACCEPT_PRESENT
- server name: `C2S_ACCEPT_PRESENT`
- client name: `C2S_ACCEPT_PRESENT_REQ`
- server handler: `Process_AcceptPresent (CProcessPacket.cpp)`
- request payload:
```c
  BYTE index;
```
- response(s):
  - ids: 6341 (S2C_ACCEPT_PRESENT_RESULT) — and a refreshed 6302 on success
  - fields:
```c
    int  iErrorCode;    // 0 ok, -5 unknown index / already claimed
    BYTE btIndex;
```

### 6310 — C2S_SEND_PAPER
- server name: `C2S_SEND_PAPER`
- client name: `C2S_SEND_PAPER_REQ`
- server handler: `Process_SendPaper (CProcessPacket.cpp)`
- request payload:
```c
  char recvID[MAX_USERID_LENGTH+1];
  char title[MAX_PAPER_TITLE_LENGTH+1];
  short textLen;
  char text[256];
```
- guards: `textLen` must be 1..256; `recvID` and `title` must be non-empty
  (`FSStrTrim`'d); a mail to your own id is dropped without an answer.
- response(s):
  - ids: 6311 (S2C_SEND_PAPER), plus 6314 (S2C_RECV_PAPER) to an online recipient
  - fields:
```c
    BYTE errCode;        // NOTE: the code comes FIRST, then the id
    char recvID[MAX_USERID_LENGTH+1];
```

### 6316 — C2S_DEL_PAPER_REQ
- server name: `C2S_DEL_PAPER_REQ`
- client name: `C2S_DEL_PAPER_REQ`
- server handler: `Process_DelPaperOrPresent (CProcessPacket.cpp)`
- request payload:
```c
  BYTE Opcode;
  BYTE indexCnt;
  BYTE index;
```
- response(s):
  - ids: 6317 (S2C_DEL_PAPER_RES)
  - fields:
```c
    BYTE Opcode;
    BYTE indexCnt;
    BYTE index;
```

### 6320 — C2S_MSG_TO_ALLFRIEND
- server name: `C2S_MSG_TO_ALLFRIEND`
- client name: `C2S_MSG_TO_ALLFRIEND_REQ`
- server handler: `Process_MsgToAllFriend (CProcessPacket.cpp:1544)`
- request payload:
```c
  short msgLen;    // 0 < msgLen <= 128, otherwise dropped
  char msg[128];   // fixed 128 B buffer, *not* msgLen bytes on the wire
```
- **no direct response.**  The handler reads the pair, then forwards
  `{ userID, msgLen, msg }` to the CentreServer (`SendMsgToAllFriend`), which
  re-broadcasts 5002 `S2C_CHAT` to every online friend from *its* socket.  The
  game server never answers the sender on this connection, so a single-server
  emulator (no CentreServer, no friend graph) correctly stays silent.
- wire note: the payload is always `2 + 128` bytes — `msg` is a fixed array, so
  the frame is 130 B regardless of `msgLen`.  Reading `msgLen` bytes would
  desynchronise the parser.

### 6321 — C2S_MSG_TO_FRIEND
- server name: `C2S_MSG_TO_FRIEND`
- client name: `C2S_MSG_TO_FRIEND_REQ`
- server handler: `Process_MsgToFriend (CProcessPacket.cpp)`
- note: the client **sends** 6321 (whisper), but its reply comes back as
  **5002 `S2C_CHAT { int iType(3), char sendID[15], int len, text }`**, not as
  6321/6322 — `CCenterSvrProxy::Process_MsgAtFriend` (:156) leaves the
  `S2C_MSG_AT_FRIEND` composer commented out (:169-174).  The exe has no
  `case 0x18B1` reader (`FreeStyleU_DEVM.exe.c:427234`, `:533868` are members of
  the "unhandled -> return" fall-through groups), which is consistent with the
  reply never being 6321.
- request payload:
```c
  char recvID[MAX_USERID_LENGTH+1];
  short msgLen;            // 1..128 (`msgLen <= 0 || 128 < msgLen` -> drop)
  char msg[msgLen];
```
- response(s):
  - ids: **5002 (S2C_CHAT)**, *not* 6322
  - fields:
```c
    // success (to the recipient)
    int iType;             // 3 = whisper
    char szSendID[15];
    int iLen;
    char szText[iLen];     // NUL terminated by the composer chain
    // failure (back to the sender)
    int iType;             // 5
    int iResult;           // -1
    char szRecvID[15];     // no text
```
- note: `CenterSvrProxy.cpp:169` has the 6322 composer commented out; the live
  path is 5002.  See also 6320 `C2S_MSG_TO_ALLFRIEND` (`short msgLen, char msg[128]`)
  which goes through the same `S2C_CHAT` route.

### 6330 — C2S_ADD_FRIEND_REQ
- server name: `C2S_ADD_FRIEND_REQ`
- client name: `C2S_ADD_FRIEND_REQ`
- server handler: `Process_AddFriend (CProcessPacket.cpp)` → `CCenterSvrProxy::SendAddFriend`
- request payload:
```c
  BYTE OpCode;             // 0 = ask the other player, 1 = answer
  char friendID[MAX_USERID_LENGTH+1];
  BYTE res;                // 0 = cancel, 1 = ok (only meaningful for OpCode 1)
```
- guards: `friendID` equal to your own id, or empty, is dropped silently.
- response(s):
  - ids: 6331 (S2C_ADD_FRIEND_RES)
  - fields:
```c
    BYTE OpCode;
    char friendID[MAX_USERID_LENGTH+1];
    // only when OpCode == 1:
    BYTE res;
    BYTE btPosition;
```

### 6335 — C2S_DEL_FRIEND_REQ
- server name: `C2S_DEL_FRIEND_REQ`
- client name: `C2S_DEL_FRIEND_REQ`
- server handler: `Process_DelFriend (CProcessPacket.cpp)` → `CCenterSvrProxy::SendDelFriend`
- request payload:
```c
  char friendID[MAX_USERID_LENGTH+1];   // empty -> dropped
```
- response(s):
  - ids: 6336 (S2C_DEL_FRIEND_RES)
  - fields:
```c
    char friendID[MAX_USERID_LENGTH+1];
```

### 6382 — C2S_ANTICPSVR_ACK
- server name: `C2S_ANTICPSVR_ACK`
- client name: `C2S_ANTICPSVR_ACK`
- server handler: `Process_AntiCPSvrAck (CProcessPacket.cpp)`
- request payload:
```c
  BYTE byAckMsg[ANTICPSVRACKLEN];
```
- response(s):
  - ids: 6383 (S2C_ANTICPSVR_RES)
  - fields:
```c
    DWORD dwRet;
```

### 6385 — C2S_ANTICPGUID_REQ
- server name: `C2S_ANTICPGUID_REQ`
- client name: `C2S_ANTICPGUID_REQ`
- server handler: `Process_AntiCpGuidReq (CLoginProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 6386 (S2C_ANTICPGUID_ACK)

### 6411 — C2S_ENTER_CLUB_REQ
- server name: `C2S_ENTER_CLUB_REQ`
- client name: `C2S_ENTER_CLUE_REQ`
- server handler: `Process_FSEnterClubReq (CLobbyProcessPacket.cpp:2067)`
- request payload:
```c
  int iCode;               // the client always sends 0 (InterfaceLayer_Lobby.cpp:4156)
```
- response(s):
  - ids: 6412 (S2C_ENTER_CLUB_RES); the source also emits 10011, which this client
    does not know (§10.11)
  - fields:
```c
    int iSuccess;          // 0 = lobby parked, club page opened
```
- simulator: replies `iSuccess = 0`.

### 6413 — C2S_EXIT_CLUB_REQ
- server name: `C2S_EXIT_CLUB_REQ`
- client name: `C2S_EXIT_CLUE_REQ`
- server handler: `Process_FSExitClubReq (CClubProcessPacket.cpp:104)`
- request payload: (empty — `InterfaceLayer_ClubList.cpp:1244` sends a bare header)
- response(s):
  - ids: 6414 (S2C_EXIT_CLUB_RES)
  - fields:
```c
    int iSuccess;
```
- simulator: replies `iSuccess = 0`.

### 6424 — C2S_CLUB_MEMBER_REQ
- server name: `C2S_CLUB_MEMBER_REQ`
- client name: `C2S_CLUB_MEMBER_REQ`
- server handler: `Process_FSClubMemberReq (CClubProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6426 — C2S_CLUB_ADMIN_MEMBER_REQ
- server name: `C2S_CLUB_ADMIN_MEMBER_REQ`
- client name: `C2S_CLUB_ADMIN_MEMBER_REQ`
- server handler: `Process_FSClubAdminMemberReq (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE page;
```

### 6428 — C2S_CLUB_MEMBER_ADMIN_UPDATE
- server name: `C2S_CLUB_MEMBER_ADMIN_UPDATE`
- client name: `C2S_CLUB_MEMBER_ADMIN_UPDATE`
- server handler: `Process_FSClubMemberAdminUpdate (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE OPCode;
  char targetID[MAX_USERID_LENGTH+1];
  BYTE uniformNum;
```

### 6440 — C2S_CLUB_LIST_REQ
- server name: `C2S_CLUB_LIST_REQ`
- client name: `C2S_CLUB_LIST_REQ`
- server handler: `Process_FSClubListReq (CClubProcessPacket.cpp:174)`
- request payload:
```c
  BYTE page;               // paging direction, 0 = first page
  BYTE strlen;             // >64 is clamped to 63, <=1 means "no search"
  char str[strlen];
```
- response(s):
  - ids: 6441 (S2C_CLUB_LIST_RES)
  - fields: see packets_s2c.md — 49-byte rows + the search echo
- simulator: empty page + echo of `str`.

### 6442 — C2S_CLUB_PR_LIST_REQ
- server name: `C2S_CLUB_PR_LIST_REQ`
- client name: `C2S_CLUB_PR_LIST_REQ`
- server handler: `Process_FSClubPRListReq (CClubProcessPacket.cpp:245)`
- request payload:
```c
  BYTE page;
  BYTE strlen;             // same clamping rules as 6440
  char str[strlen];
```
- response(s):
  - ids: 6443 (S2C_CLUB_PR_LIST_RES)
- simulator: empty page + `strlen+1` echo.

### 6444 — C2S_CLUB_ADD_PR
- server name: `C2S_CLUB_ADD_PR`
- client name: `C2S_CLUB_ADD_PR`
- server handler: `Process_FSClubAddPR (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE slen;
  char szPRText[MAX_CLUB_PRNOTICE_LENGTH+1];
```

### 6445 — C2S_CLUB_SINFO_REQ
- server name: `C2S_CLUB_SINFO_REQ`
- client name: `C2S_CLUB_SINFO_REQ`
- server handler: `Process_FSClubSInfoReq (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE OpCode;
  int clubSerial;
```
- response(s):
  - ids: 6446 (S2C_CLUB_SINFO_RES)

### 6447 — C2S_CLUB_SINFO_MODIFY_REQ
- server name: `C2S_CLUB_SINFO_MODIFY_REQ`
- client name: `C2S_CLUB_SINFO_MODIFY_REQ`
- server handler: `Process_FSClubSInfoModifyReq (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE OpCode;
  BYTE type;
  BYTE urlLen;
  char szURL[MAX_CLUB_URL_LENGTH+1];
  BYTE introLen;
  char szIntro[MAX_CLUB_INTRO_LENGTH+1];
```

### 6450 — C2S_CLUB_CREATE_REQ
- server name: `C2S_CLUB_CREATE_REQ`
- client name: `C2S_CLUB_CREATE_REQ`
- server handler: `Process_FSClubCreateReq (CClubProcessPacket.cpp:416)`
- request payload:
```c
  char szClubName[15];     // MAX_CLUB_NAME_LENGTH+1, NUL padded, FSStrTrim'd
  BYTE type;               // JTY_DONOT / JTY_WAIT / JTY_QUICK
  BYTE urlLen;
  char szURL[urlLen];
  BYTE introLen;
  char szIntro[introLen];
```
- response(s):
  - ids: 6451 (S2C_CLUB_CREATE_RES)
  - fields:
```c
    char szClubName[15];
    BYTE btResult;         // 0 ok, 1 dup, 2 forbidden, 3 points, 4 already in club
```
- note: the official order is `CheckID` → already-in-club → `GetUserSkillPoint() <
  CLUB_CREATE_PRICE` (`:438`, `:447`, `:457`), i.e. a bad name is reported as 2 even
  when the account also lacks the 10000 points.
- simulator: `2` for a name `CheckID` rejects, otherwise `3` (points are always 0).

### 6452 — C2S_CLUB_DESTROY_REQ
- server name: `C2S_CLUB_DESTROY_REQ`
- client name: `C2S_CLUB_DESTROY_REQ`
- server handler: `Process_FSClubDestroyReq (CClubProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6454 — C2S_CLUB_JOIN_REQ
- server name: `C2S_CLUB_JOIN_REQ`
- client name: `C2S_CLUB_JOIN_REQ`
- server handler: `Process_FSClubJoinReq (CClubProcessPacket.cpp)`
- request payload:
```c
  int CSN;
```

### 6456 — C2S_CLUB_BREAK_REQ
- server name: `C2S_CLUB_BREAK_REQ`
- client name: `C2S_CLUB_BREAK_REQ`
- server handler: `Process_FSClubBreakReq (CClubProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 6457 (S2C_CLUB_BREAK_RES)

### 6460 — C2S_CLUB_NOTICE_REQ
- server name: `C2S_CLUB_NOTICE_REQ`
- client name: `C2S_CLUB_NOTICE_REQ`
- server handler: `Process_FSClubNoticeReq (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE page;
```

### 6462 — C2S_CLUB_ADD_NOTICE_REQ
- server name: `C2S_CLUB_ADD_NOTICE_REQ`
- client name: `C2S_CLUB_ADMIN_NOTICE_REQ`
- server handler: `Process_FSClubAddNoticeReq (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE OPCode;
  BYTE strLen;
  char szText[MAX_CLUB_NOTICE_LENGTH+1];
```

### 6470 — C2S_CLUB_LINENOTICE_REQ
- server name: `C2S_CLUB_LINENOTICE_REQ`
- client name: `C2S_CLUB_LINENOTICE_REQ`
- server handler: `Process_FSClubLineNotice (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE page;
```

### 6472 — C2S_CLUB_ADD_LINENOTICE_REQ
- server name: `C2S_CLUB_ADD_LINENOTICE_REQ`
- client name: `C2S_CLUB_ADMIN_LINENOTICE_REQ`
- server handler: `Process_FSClubAddLineNoticeReq (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE OPCode;
  BYTE strLen;
  char szText[MAX_CLUB_NOTICE_LENGTH+1];
  WORD index;
```

### 6480 — C2S_CLUB_UNIFORM_LIST_REQ
- server name: `C2S_CLUB_UNIFORM_LIST_REQ`
- client name: `C2S_CLUB_UNIFORM_LIST_REQ`
- server handler: `Process_FSClubUniformListReq (CClubProcessPacket.cpp)`
- request payload: (none / not extracted)

### 6482 — C2S_CLUB_UNIFORM_USING_REQ
- server name: `C2S_CLUB_UNIFORM_USING_REQ`
- client name: `C2S_CLUB_UNIFORM_USING_REQ`
- server handler: `Process_FSClubUniformUsingReq (CClubProcessPacket.cpp:700)`
- request payload:
```c
  int itemIndex;
```
- response(s): 6483 (S2C_CLUB_UNIFORM_USING_RES)
- note: returns at once when `GetClubSN() == 0` (`:703`) → no reply.
- simulator: silent.

### 6484 — C2S_CLUB_UNIFORM_USE_TRY_REQ
- server name: `C2S_CLUB_UNIFORM_USE_TRY_REQ`
- client name: `C2S_CLUB_UNIFORM_USE_TRY_REQ`
- server handler: `Process_FSClubUniformUseTryReq (CClubProcessPacket.cpp)`
- request payload:
```c
  int itemcode;
```
- response(s):
  - ids: 6485 (S2C_CLUB_UNIFORM_USE_TRY_RES)

### 6490 — C2S_CLUB_ADD_MARK_REQ
- server name: `C2S_CLUB_ADD_MARK_REQ`
- client name: `C2S_CLUB_ADD_MARK_REQ`
- server handler: `Process_FSClubAddMarkReq (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE OPCode;
```

### 6492 — C2S_CLUB_ADD_MARK_COMPLEAT
- server name: `C2S_CLUB_ADD_MARK_COMPLEAT`
- client name: `C2S_CLUB_ADD_MARK_COMPLETE`
- server handler: `Process_FSClubAddMarkCompleat (CClubProcessPacket.cpp)`
- request payload:
```c
  BYTE OPCode;
```

### 7003 — C2S_EXTRA_QUARTER_START
- server name: `C2S_EXTRA_QUARTER_START`
- client name: `C2S_START_GAMEDARW`
- server handler: `Process_FSGChangeGameStatus (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 7004 — C2S_PLAY_SCENE_REQ
- server name: `C2S_PLAY_SCENE_REQ`
- client name: `C2S_PLAY_SCENE_REQ`
- request payload: (no server handler)
- response: **none — commented out on both sides.**  `CRoomProcessPacket.cpp:116`
  has the whole `case` commented out (`// case C2S_PLAY_SCENE_REQ:`), and the
  shipped exe has no `case 0x1B5C` in any dispatch table.  The scene/movie
  handshake these six ids formed was replaced by 6030's load snapshot.
- simulator: silent.

### 7006 — C2S_PLAY_SCENE_END
- server name: `C2S_PLAY_SCENE_END`
- client name: `C2S_PLAY_SCENE_END`
- request payload: (no server handler)
- response: **none** — same commented-out block as 7004 (`:117`), no exe case.

### 7008 — C2S_TURN_START_EVENT
- server name: `C2S_TURN_START_EVENT`
- client name: `C2S_TURN_START_EVENT`
- request payload: (no server handler)
- response: **none** — commented out at `:118`; the paired S→C id 7007
  (`S2C_TURN_START_EVENT_REQ`) is also an empty case in the exe.

### 7010 — C2S_TURN_END_EVENT
- server name: `C2S_TURN_END_EVENT`
- client name: `C2S_TURN_END_EVENT`
- request payload: (no server handler)
- response: **none** — commented out at `:119`; its S→C mirror 7009 has no
  client handler either.

### 7012 — C2S_QUARTER_END_ACK
- server name: `C2S_QUARTER_END_ACK`
- client name: `C2S_QUARTER_END_ACK`
- server handler: `Process_FSGQuarterEndAck (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iQuarterNo;
```

### 7014 — C2S_SHOOT
- server name: `C2S_SHOOT`
- client name: `C2S_SHOOT`
- server handler: `Process_FSGShoot (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iShootType;
  float fShootProb;
  int iShootSeed;
  int iShootTrialTime;
```

### 7016 — C2S_COUNTER_START
- server name: `C2S_COUNTER_START`
- client name: `C2S_COUNTER_START`
- server handler: `Process_FSGCounterStart (CRoomProcessPacket.cpp:1196)` — commented out
- request payload: (none / not read)
- response: **none.**  The `case` at `:122` is commented out, so the body never
  runs.  The live path for the counter popup is 7025 `S2C_DISPLAY_COUNTER`
  pushed by the room, not a reply to this request.
- simulator: silent.

### 7020 — C2S_TIME_REQ
- name: `C2S_TIME_REQ`
- server handler: `Process_FSGTimeRequest (CRoomProcessPacket.cpp:1242)` — commented out
- request payload:
```c
  int iTeamIdx;
  BOOL bOffense;           // 4 bytes, C BOOL
```
- response: **none.**  `:123` has the `case` commented out; the handler still
  parses the two ints but its whole body is inside `/* … */`, so nothing is
  computed and nothing is sent.  The shot clock reaches the client through
  7021/7023 (`S2C_TIME_START`/`S2C_TIME_END`) instead.
- simulator: silent.

### 7028 — C2S_REBOUND
- server name: `C2S_REBOUND`
- client name: `C2S_REBOUND`
- server handler: `Process_FSGRebound (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 7030 — C2S_ASIST
- server name: `C2S_ASIST`
- client name: `C2S_ASSIST`
- server handler: `Process_FSGAsist (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iUserID;
```

### 7032 — C2S_STEAL
- server name: `C2S_STEAL`
- client name: `C2S_STEAL`
- server handler: `Process_FSGSteal (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 7034 — C2S_BLOCK
- server name: `C2S_BLOCK`
- client name: `C2S_BLOCK`
- server handler: `Process_FSGBlock (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 7036 — C2S_PICKUP_BALL
- server name: `C2S_PICKUP_BALL`
- client name: `C2S_PICKUP_BALL`
- request payload: (no server handler)

### 7051 — C2S_GAME_RESULT_REQ
- server name: `C2S_GAME_RESULT_REQ`
- client name: `C2S_GAME_RESULT_REQ`
- server handler: `Process_FSGSendGameResult (CRoomProcessPacket.cpp)`
- request payload:
```c
  short sMode;
```

### 7053 — C2S_GAME_POG_REQ
- name: `C2S_GAME_POG_REQ`
- request payload: (no server handler)

### 7061 — C2S_GAMEEXIT_REQ
- name: `C2S_GAMEEXIT_REQ`
- server handler: `Process_FSGGameExit (CRoomProcessPacket.cpp:1457)` — **empty body**
- request payload: (none)
- response: **none.**  The shipped source's handler is literally
  `{ }`; the only consumer of the equivalent state is
  `Process_FSGDisconnectedGame` (7065), which broadcasts 7063.  So 7061 is a
  deliberate no-op on both sides — the exe has no `case 0x1B95` either.
- note: do **not** answer it with 7063.  7063 (`int -1, char szUserID[15]`) is
  the *peer-disconnect* broadcast, i.e. 7065's reply.
- simulator: silent (explicit `case 7061: break`).


### 7064 — C2S_GAME_TERMINATED_RES
- server name: `C2S_GAME_TERMINATED_RES`
- client name: `C2S_GAME_TERMINATED_RES`
- server handler: `Process_FSGTerminateGame (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 7065 — C2S_PEER_DISCONNECTED_REQ
- server name: `C2S_PEER_DISCONNECTED_REQ`
- client name: `C2S_DISCONNECTED_REQ`
- server handler: `Process_FSGDisconnectedGame (CRoomProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 7063 (S2C_GAME_TERMINATED_REQ)
  - fields:
```c
    int iErrorCode;
```

### 7067 — C2S_GAME_TIME_RES
- server name: `C2S_GAME_TIME_RES`
- client name: `C2S_GAME_TIME_RES`
- server handler: `Process_FSGSetGameTime (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iPlayTime;
```

### 7069 — C2S_CHECK_GAME_PLAY_REQ
- server name: `C2S_CHECK_GAME_PLAY_REQ`
- client name: `C2S_CHECK_GAME_PLAY_REQ`
- server handler: `Process_FSRCheckGamePlayInput (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 7101 — C2S_EXIT_TRAINING_REQ
- server name: `C2S_EXIT_TRAINING_REQ`
- client name: `C2S_EXIT_TRAINING_REQ`
- server handler: `Process_FSLExitTraining (CLobbyProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 6251 (S2C_CHANNEL_TYPE), 7102 (S2C_EXIT_TRAINING_RES)
  - fields:
```c
    short ChannelType;
    short GameMode;
    int iSuccess;
```

### 7103 — C2S_SET_OPTION_REQ
- server name: `C2S_SET_OPTION_REQ`
- client name: `C2S_SET_OPTION_REQ`
- server handler: `Process_FSSetOption (CProcessPacket.cpp)`
- request payload:
```c
  int iType;
  int iOp;
```
- response(s):
  - ids: 7104 (S2C_SET_OPTION_RES)
  - fields:
```c
    int iType;
    int iOp;
    int iResult;
```

### 7105 — C2S_EXIT_USERLIST
- server name: `C2S_EXIT_USERLIST`
- client name: `C2S_EXIT_USERLIST`
- server handler: `Process_FSLExitUserList (CLobbyProcessPacket.cpp:338)`
- request payload:
```c
  int iCode;               // always 0; never read by the server
```
- response: **none.**  The whole official handler is
  `pUser->SetInUserListPage(FALSE)` — it clears a server-side flag and returns.
  The exe agrees: `sub_C6E600(7105, …)` has exactly one caller in the binary
  (`:271893`, `CInterfaceLayer_UserList::SendResult_Exit`) and **there is no
  `case 7105`/`0x1BC1` in any S→C dispatch table**, so any reply would be
  dropped.  The client closes the panel locally.
- note: 7105 lives in the *lobby* layer but has no paired `S2C_` id — do not
  invent one (`7106` does not exist in `PacketDef.h`).
- simulator: silently ignored (falls through `default`).


### 7107 — C2S_QUICK_ROOM_INFO_REQ
- server name: `C2S_QUICK_ROOM_INFO_REQ`
- client name: `C2S_QUICK_ROOM_INFO_REQ`
- server handler: `Process_FSLRequestRoomORTeamInfo (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iType;
  int iRoomID;
```
- response(s):
  - ids: 7108 (S2C_QUICK_ROOM_INFO_RES)
  - fields:
```c
    int iType;
    int iSuccess;
    BYTE Buffer[TEAM_INFO_SIZE];
```

### 7202 — C2S_POSITION_SELECT_RES
- server name: `C2S_POSITION_SELECT_RES`
- client name: `C2S_POSITION_SELECT_RES`
- server handler: `Process_FSLSelectPosition (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iPosition;
```
- response(s):
  - ids: 7201 (S2C_POSITION_SELECT_REQ)
  - fields:
```c
    ? POSITION_RESULT;
    int iResult;
    int iPosition;
```

### 7204 — C2S_LEAGUE_UP_RES
- name: `C2S_LEAGUE_UP_RES`
- request payload: (no server handler)

### 7302 — C2S_TEAM_INFO_IN_ROOM
- server name: `C2S_TEAM_INFO_IN_ROOM`
- client name: `C2S_TEAM_INFO_IN_ROOM_REQ`
- server handler: `Process_FSTRSendTeamInfo (CRoomProcessPacket.cpp)`
- request payload: (none / not extracted)

### 7303 — C2S_LOADING_PROGRESS_SND
- server name: `C2S_LOADING_PROGRESS_SND`
- client name: `C2S_LOADING_PROGRESS_SND`
- server handler: `Process_FSRSendLoadingProgress (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iLoadProgress;
```
- response(s):
  - ids: 7304 (S2C_LOADING_PROGRESS_RES)
  - fields:
```c
    int iLoadProgress;
```

### 7305 — C2S_PING_CHECK_REQ
- name: `C2S_PING_CHECK_REQ`
- server handler: `Process_FSRUserPingInfo (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iMode;
  DWORD iTick;
  int iFrameTime;
```
- response(s):
  - ids: 7306 (C2S_PING_CHECK_RES)
  - fields:
```c
    int iMode;
    DWORD iTick;
    int iFrameTime;
```

### 7306 — C2S_PING_CHECK_RES
- name: `C2S_PING_CHECK_RES`
- request payload: (no server handler)

### 7307 — C2S_CHANGE_TEAM_MEMBER_NUM_REQ
- server name: `C2S_CHANGE_TEAM_MEMBER_NUM_REQ`
- client name: `C2S_CHANGE_TEAM_MEMBER_NUM_REQ`
- server handler: `Process_FSTChangeTeamMemberNum (CTeamProcessPacket.cpp)`
- request payload:
```c
  int iMemberNum;
  char szGameID[MAX_USERID_LENGTH+1];
```

### 8001 — C2S_WAIT_TEAM_LIST_REQ
- server name: `C2S_WAIT_TEAM_LIST_REQ`
- client name: `C2S_WAIT_TEAM_LIST_REQ`
- server handler: `Process_FSLTeamList (CLobbyProcessPacket.cpp:1100)`
- request payload (**always four ints**):
```c
  int iType;               // 0 whole / 1 half / 2 full / 3 wait-all / 4 wait-tournament
  int iDir;                // -1 prev, 0 same, 1 next
  int iFindStartID;        // only meaningful for the wait lists
  int iPage;               // requested page
```
- note: the exe composer is `sub_714170` (`:387023`): its button ids 5/6/7/8 map
  to `Src` 0/1/2/3 and it then writes `Src, dir, findStartID, page`
  (`sub_C6E600(8001, …)` at `:387181`).  The **server** reads the first two ints
  as `iGameMode`/`iReadMode` (`:1107`) and then re-reads two more in every
  branch, so the count matches; but the value that selects the list is `iType`,
  not `iGameMode`.
- server also re-maps `iType` 4/5 to 3 with `iMode` 0/1
  (`CFSGameTeamManager.cpp:355-370`) — "wait, whole" vs "wait, tournament".
- response: 8002, an OP stream (`OP0_CLEAN` + N×`OP1_CREATE` + `OP4_END`)
- simulator: empty page, `iType` echoed, `iMode = 1` when `iType >= 3`

### 8003 — C2S_READY_TEAM_LIST_REQ
- server name: `C2S_READY_TEAM_LIST_REQ`
- client name: `C2S_READY_TEAM_LIST_REQ`
- server handler: `Process_FSTReadyTeamList (CTeamProcessPacket.cpp)`
- request payload:
```c
  int iReadMode;
  BYTE bSvrGroup;
  int iPage;
  int iDir;
  int iFindStartID;
```

### 8005 — C2S_ENTER_WAIT_TEAM_REQ
- server name: `C2S_ENTER_WAIT_TEAM_REQ`
- client name: `C2S_ENTER_WAIT_TEAM_REQ`
- server handler: `Process_FSLEnterTeam (CLobbyProcessPacket.cpp)`
- request payload:
```c
  int iMode;
  int iTeamNum;
  int isObserver;
  int iGameMode;
```
- response(s):
  - ids: 5202 (S2C_NOTICE), 8006 (S2C_ENTER_WAIT_TEAM_RES), 6090 (S2C_SELECT_UNIFORM_RES)
  - fields:
```c
    int iMode;
    int iErrorCode;
    int iType;
```

### 8007 — C2S_EXIT_WAIT_TEAM_REQ
- server name: `C2S_EXIT_WAIT_TEAM_REQ`
- client name: `C2S_EXIT_WAIT_TEAM_REQ`
- server handler: `Process_FSTExitWaitTeam (CRoomProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 8008 (S2C_EXIT_WAIT_TEAM_RES), 8014 (S2C_REG_TEAM_RES)
  - fields:
```c
    int iErrorCode;
    int iMode;
```

### 8009 — C2S_ENTER_READY_TEAM_REQ
- server name: `C2S_ENTER_READY_TEAM_REQ`
- client name: `C2S_ENTER_READY_TEAM_REQ`
- request payload: (no server handler)

### 8011 — C2S_CANCEL_TEAM_MATCH_REQ
- server name: `C2S_CANCEL_TEAM_MATCH_REQ`
- client name: `C2S_CANCEL_TEAM_MATCH_REQ`
- server handler: `Process_FSTRCancelTeamMatch (CRoomProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 8014 (S2C_REG_TEAM_RES)
  - fields:
```c
    int iMode;
    int iErrorCode;
```

### 8013 — C2S_REG_TEAM_REQ
- server name: `C2S_REG_TEAM_REQ`
- client name: `C2S_REG_TEAM_REQ`
- server handler: `Process_FSTRegisterTeam (CRoomProcessPacket.cpp)`
- request payload:
```c
  int iMode;
```
- response(s):
  - ids: 8014 (S2C_REG_TEAM_RES)
  - fields:
```c
    int iMode;
    int iSuccess;
```

### 8015 — C2S_CANCEL_REG_TEAM_REQ
- name: `C2S_CANCEL_REG_TEAM_REQ`
- request payload: (no server handler)

### 8018 — C2S_GOTO_TEAM_MODE_RES
- name: `C2S_GOTO_TEAM_MODE_RES`
- request payload: (no server handler)

### 8019 — C2S_CREATE_TEAM_REQ
- server name: `C2S_CREATE_TEAM_REQ`
- client name: `C2S_CREATE_TEAM_REQ`
- server handler: `Process_FSLCreateTeam (CLobbyProcessPacket.cpp)`
- request payload:
```c
  STeamInfo TeamInfo;
  short sGameMode;         // 2 bytes, not an int
```
- response(s):
  - ids: 8020 (S2C_CREATE_TEAM_RES)
  - fields:
```c
    int iErrorCode;        // 0 = created; the packet carries nothing else
```
- note: `STeamInfo` + `short` means the C2S body is *not* a round 4-byte size —
  do not parse it with `struct.pack('<i' * n)`.
- simulator: refused with `-1` (teams are not modelled, see `gaps.md` §10.15).

### 8021 — C2S_TEAM_POWER_REQ
- name: `C2S_TEAM_POWER_REQ`
- server handler: `Process_FSTeamPowerReq (CTeamProcessPacket.cpp)`
- request payload:
```c
  int iMode;
  int iTeamIdx;
```
- response(s):
  - ids: 8022 (S2C_TEAM_POWER_RES)
  - fields:
```c
    int iMode;
    int iWinContinue;
    int iExpAdd;
    int iPowerDiff0;
    int iExpMulti0;
```

### 8023 — C2S_TEAM_INFO_IN_TEAM_REQ
- server name: `C2S_TEAM_INFO_IN_TEAM_REQ`
- client name: `C2S_TEAMINFO_IN_TEAM_REQ`
- server handler: `Process_FSTRequsetTeamInfo (CTeamProcessPacket.cpp)`
- request payload:
```c
```
- response(s):
  - ids: 8024 (S2C_TEAM_INFO_IN_TEAM_RES)
  - fields:
```c
    BYTE Buffer[TEAM_INFO_SIZE];
```

### 8025 — C2S_CHANGE_TEAM_INFO_REQ
- server name: `C2S_CHANGE_TEAM_INFO_REQ`
- client name: `C2S_CHANGE_TEAM_INFO_REQ`
- server handler: `Process_FSTChanageTeamMode (CTeamProcessPacket.cpp)`
- request payload: (none / not extracted)

### 8027 — C2S_REQUEST_TEAM_MATCH_REQ
- server name: `C2S_REQUEST_TEAM_MATCH_REQ`
- client name: `C2S_REQUEST_TEAM_MATCH_REQ`
- server handler: `Process_FSTRequestTeamMatch (CTeamProcessPacket.cpp)`
- request payload:
```c
  int iMode;
  BYTE bSvrGroup;
  int iTeamIdx;
  int iResult;
```
- response(s):
  - ids: 5202 (S2C_NOTICE), 8028 (S2C_REQUEST_TEAM_MATCH_RES), 8010 (S2C_ENTER_READY_TEAM_RES)
  - fields:
```c
    int iMode;
    ? CFSGameServer;
    int iSuccess;
    int iErrorCode;
```

### 8029 — C2S_CLUB_TEAM_LIST_REQ
- server name: `C2S_CLUB_TEAM_LIST_REQ`
- client name: `C2S_CLUB_TEAM_LIST_REQ`
- server handler: `Process_FSLClubTeamList (CLobbyProcessPacket.cpp)`
- request payload: (none / not extracted)

### 8100 — C2S_GET_DUPLICATION_GAMEID_REQ
- name: `C2S_GET_DUPLICATION_GAMEID_REQ`
- server handler: `Process_FSGetDuplicationGameID (CFSLoginThread.cpp)`
- request payload: **empty** (`sub_C6E600(8100, 0, buf)` — 0 bytes)
- response(s):
  - ids: 8101 (S2C_GET_DUPLICATION_GAMEID_RES)
  - fields:
```c
    BYTE btResult;                    // 1 = found, 0 = none
    BYTE bCamp;                       // only when found
    int  iGameIDIndex;
    char szGameID[MAX_USERID_LENGTH + 1];
    int  iLevel;
    int  iPosition;
```

### 8102 — C2S_CHECK_DUPLICATION_GAMEID_REQ
- name: `C2S_CHECK_DUPLICATION_GAMEID_REQ`
- server handler: `Process_FSCheckDuplicationGameID (CFSLoginThread.cpp)`
- request payload:
```c
  int  iGameIDIndex;
  char szGameID[MAX_USERID_LENGTH + 1];   // 15 B, not 14
```
- response(s):
  - ids: 8103 (S2C_CHECK_DUPLICATION_GAMEID_RES)
  - fields:
```c
    int iResult;      // 1 = free, 0 = taken, -1 = CheckGameID rejected
```

### 8104 — C2S_SET_DUPLICATION_GAMEID_REQ
- name: `C2S_SET_DUPLICATION_GAMEID_REQ`
- server handler: `Process_FSSetDuplicationGameID (CFSLoginThread.cpp)`
- request payload: same 19 B as 8102 (`int iGameIDIndex` + `szGameID[15]`)
- response(s):
  - ids: 8105 (S2C_SET_DUPLICATION_GAMEID_RES)
  - fields:
```c
    int iResult;      // 1 = renamed, 0 = refused, -1 = invalid name
```
- note: on success the official server also tells CentreServer and ClubServer
  and mails every friend; the emulator only renames the local character.

### 8036 — C2S_CREATE_AVATAR_REQ
- name: `C2S_CREATE_AVATAR_REQ`
- request payload: (no server handler)

### 8038 — C2S_FS_AVATAR_DELETE_REQ
- name: `C2S_FS_AVATAR_DELETE_REQ`
- server handler: `Process_FSDeleteAvatar (CFSLoginThread.cpp)`
- request payload:
```c
  char szGameID[ MAX_USERID_LENGTH + 1 ];
  char szSSN2[ MAX_SSN2_LENGTH + 1 ];
```
- response(s):
  - ids: 8039 (S2C_FS_AVATAR_DELETE_RES)
  - fields:
```c
    int iErrorCode;
    char szGameID[ MAX_USERID_LENGTH + 1 ];
    char clubname[MAX_USERID_LENGTH+1];
```

### 8040 — C2S_CHECK_EMPTYSLOT_REQ
- name: `C2S_CHECK_EMPTYSLOT_REQ`
- request payload: (no server handler)

### 10010 — C2S_DUPLICATION_CLUBNAME_REQ
- name: `C2S_DUPLICATION_CLUBNAME_REQ`
- server handler: `Process_FSGetDuplicationClubName (CClubProcessPacket.cpp:851)`
- request payload: (none — the server takes the club from the user object)
- response(s):
  - ids: 10011 (S2C_DUPLICATION_CLUBNAME_RES)
  - note: **variable length**, `BYTE btResult` alone when the answer is "no"
    (see `packets_s2c.md`).
- simulator: 1-byte "no".

### 10012 — C2S_CHECK_DUPLICATION_CLUBNAME_REQ
- name: `C2S_CHECK_DUPLICATION_CLUBNAME_REQ`
- server handler: `Process_FSCheckDuplicationClubName (CClubProcessPacket.cpp:890)`
- request payload:
```c
  char szClubName_After[15];   // whole field, NUL-padded, no length prefix
```
- response(s):
  - ids: 10013 (S2C_CHECK_DUPLICATION_CLUBNAME_RES)
  - fields:
```c
    int iResult;               // 1 = free, 0 = taken, -1 = CheckID/ODBC failure
```
- note: **`1` means the name can be used** — the ODBC call's `-10`/`0` are
  swapped by the handler.  Sending an int-shaped `iResult` from a boolean
  "isDuplicate" produces the exact opposite of what the client expects.
- simulator: `1` / `-1` via `CheckID`.

### 10014 — C2S_SET_DUPLICATION_CLUBNAME_REQ
- name: `C2S_SET_DUPLICATION_CLUBNAME_REQ`
- server handler: `Process_FSSetDuplicationClubName (CClubProcessPacket.cpp:918)`
- request payload:
```c
  char szClubName_After[15];   // whole field, NUL-padded
```
- response(s):
  - ids: 10015 (S2C_SET_DUPLICATION_CLUBNAME_RES)
  - fields:
```c
    int iResult;               // 1 = committed, 0 = refused
```
- note: on success the official server also sends `SendRequestClubNameChange` to
  the club server so every member sees the new name; an emulator without clubs
  stays at `0`.
- simulator: `0`.
