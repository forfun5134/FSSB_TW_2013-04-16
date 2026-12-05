# 主機層與社群層逐欄對照（Host / Social）

本文件把 `1000–1035`、`1101–1201`、`6300–6494`、`6500–6706` 等**非主流程**
封包逐欄與官方 JCE source 交叉核查。主索引在
[packet_reference.md](packet_reference.md)，語意說明在
[packet_semantics.md](packet_semantics.md)。

- `官方 handler`：官方 client（或 server）端的解析函式。
- `payload`：該函式 `Read`/`Add` 的欄位序列（廻圈以 `[]` 表示）。
- `exe 分派`：`FreeStyleU_DEVM.exe` 對該 ID 的處理位址（`LABEL_133` = 丟棄）。

> **慣例**：表格為**官方 source**的欄位；凡官方與 TW exe 不同版時，
> 以 exe 的 compose/decomposer 為準（見 [packet_semantics.md](packet_semantics.md) §0）。

## 附錄 A. 官方 server 實際送出的封包

官方 source 中 `CPacketComposer X(...)` 實送 **142** 個 ID（含 S2C 與 C2H/H2C 類）。P2P 的 `C2H/H2C` 由 host 送出，不在遊戲伺服器 TCP 路徑。

官方 header 定義為 `S2C_*` 但官方 server **沒有送出點**的 ID（共 30 個 — 多為保留/停用，TW 版可能另有出路）：

- 1014 `S2C_USERLOGIN_RESULT`
- 1024 `S2C_USERCERT_RESULT2`
- 4014 `S2C_INVITE_RESULT`
- 6005 `S2C_FS_USERRECORD_LIST`
- 6015 `S2C_FS_AVATAR_INFO_RES`
- 6029 `S2C_SCORE_ADD_RES`
- 6033 `S2C_CHANGE_GAME_MODE_RES`
- 6071 `S2C_AVATAR_FEATURE_RES`
- 6425 `S2C_CLUB_MEMBER_RES`
- 6463 `S2C_CLUB_ADD_NOTICE_RES`
- 6473 `S2C_CLUB_ADD_LINENOTICE_RES`
- 6483 `S2C_CLUB_UNIFORM_USING_RES`
- 6494 `S2C_CHANGE_CLUB_NEMBER_USERID`
- 7001 `S2C_QUARTER_START`
- 7005 `S2C_PLAY_SCENE_START`
- 7009 `S2C_TURN_END_EVENT_REQ`
- 7011 `S2C_QUARTER_END`
- 7017 `S2C_TURN_START`
- 7021 `S2C_TIME_START`
- 7023 `S2C_TIME_END`
- 7037 `S2C_PLAY_READY_REQ`
- 7037 `S2C_SET_PLAY_READY`
- 7039 `S2C_TURN_END`
- 7045 `S2C_DRAW_GAME`
- 7054 `S2C_GAME_POG_RES`
- 7066 `S2C_PEER_DISCONNECTED_RES`
- 7203 `S2C_LEAGUE_UP_REQ`
- 8016 `S2C_CANCEL_REG_TEAM_RES`
- 8037 `S2C_CREATE_AVATAR_RES`
- 8041 `S2C_CHECK_EMPTYSLOT_RES`

## 1. 角色動作（1000–1035，C2H/H2C）

Host 權威的角色動作。官方 client handler 的 `Read` 序列即 payload。注意 1003/1004/1013/1014/1023/1024 與認證 ID 共用（方向不同）。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 1000 | C2H_CHARACTER_INFO | `Process_CharInfo` (LogicLayer_Host.cpp) | dwUserID, nWithBall, svStartPos | `0xa4be60:sub_A4E430` |
| 1001 | C2H_CHARACTER_MOVE | `ProcessPacket_CharacterMove` (LogicLayer_Game.cpp) | dwUserID, nDir, fRotate, vecPos, dwBallHaveID | `0xa4be60:sub_A4E620` |
| 1002 | C2H_CHARACTER_STOP |  |  |  |
| 1003 | C2H_CHARACTER_PASSOUT, C2S_REQ_USERCERT | `ProcessPacket_PassOut` (LogicLayer_Game.cpp) | dwUserID, dwDestUserID, nSuccess, vecPos, fRotateTime, fPassTime, fBallFlyTime, vecBallVelocity, nPassType | `0xa4be60:sub_A4ECB0` |
| 1004 | C2H_CHARACTER_PASSIN, S2C_USERCERT_RESULT | `ProcessPacket_PassIn` (LogicLayer_Game.cpp) | dwUserID, vecPos | `0xa4be60:sub_A4F3E0`; `0xa60cd0:goto:LABEL_133` |
| 1005 | C2H_CHARACTER_PUTBALL | `Process_PutBall` (LogicLayer_Host.cpp) | dwUserID, dwDestUserID, fPassTime |  |
| 1006 | C2H_CHARACTER_GETBALL | `Process_GetBall` (LogicLayer_Host.cpp) | dwUserID |  |
| 1007 | C2H_CHARACTER_SHOOT | `ProcessPacket_Shoot` (LogicLayer_Game.cpp) | dwUserID, vecPosition, fRotateTime, fAniTime, nIsGoal, nSectorNum, nCurveType, nGoalPoint, nNicePass | `0xa4be60:sub_A4F950` |
| 1008 | C2H_CHARACTER_BLOCK | `ProcessPacket_Block` (LogicLayer_Game.cpp) | dwUserID, dwDestUserID, nSucess, vecPosition, vecBallPos, vecBallVelocity, nAfterAction | `0xa4be60:sub_A50180` |
| 1009 | C2H_CHARACTER_STEALIN | `ProcessPacket_StealIn` (LogicLayer_Game.cpp) | dwUserID, dwDestUserID, nSucess, vecPos | `0xa4be60:sub_A50C40` |
| 1010 | C2H_CHARACTER_STEALOUT | `Process_StealOut` (LogicLayer_Host.cpp) | dwUserID |  |
| 1011 | C2H_CHARACTER_REBOUND | `ProcessPacket_Rebound` (LogicLayer_Game.cpp) | dwUserID, nSucess, vecPos, vecBallPos | `0xa4be60:sub_A512D0` |
| 1012 | C2H_CHARACTER_DRIVEIN | `ProcessPacket_DriveIn` (LogicLayer_Game.cpp) | dwUserID, dwDestUserID, vecPos, nHandIndex | `0xa4be60:sub_A52810` |
| 1013 | C2H_CHARACTER_CATCH, C2S_REQ_USERLOGIN | `ProcessPacket_Catch` (LogicLayer_Game.cpp) | dwUserID, nSucess, vecPos | `0xa4be60:sub_A56980` |
| 1014 | C2H_CHARACTER_SHOOTOUT, S2C_USERLOGIN_RESULT | `Process_UserLoginResult` (InterfaceLayer_Channel.cpp) | iErrorCode, iBeginner |  |
| 1015 | C2H_CHARACTER_HANDCHANGE | `ProcessPacket_HandChange` (LogicLayer_Game.cpp) | dwUserID, vecPos | `0xa4be60:sub_A57590` |
| 1016 | C2H_CHARACTER_TIPIN | `ProcessPacket_TipIn` (LogicLayer_Game.cpp) | dwUserID, nSucess, vecPos, fAniTime, nIsGoal, nSectorNum, nCurveType | `0xa4be60:sub_A55C20` |
| 1017 | C2H_CHARACTER_TIPOUT | `ProcessPacket_TipOut` (LogicLayer_Game.cpp) | dwUserID, nSucess, vecPos, vecBallVelocity, vecBallPos, dwDestUserID | `0xa4be60:sub_A56210` |
| 1018 | C2H_CHARACTER_ALLYOOP | `ProcessPacket_Allyoop` (LogicLayer_Game.cpp) | dwUserID, vecPos, fAniTime, nIsGoal, nSectorNum, nCurveType | `0xa4be60:sub_A51AC0` |
| 1019 | C2H_CHARACTER_CROSSOVER | `ProcessPacket_CrossOver` (LogicLayer_Game.cpp) | dwUserID, vecPos, dwDestUserID, nHandIndex | `0xa4be60:sub_A52CC0` |
| 1020 | C2H_CHARACTER_CHECK | `ProcessPacket_Check` (LogicLayer_Game.cpp) | dwUserID, vecPos, fRotate, nDriveInIndex | `0xa4be60:sub_A52FA0` |
| 1021 | C2H_CHARACTER_COLLISION | `ProcessPacket_Collsion` (LogicLayer_Game.cpp) | dwUserID, dwDestUserID, vecPos, vecDestPos | `0xa4be60:sub_A556D0` |
| 1022 | C2H_CHARACTER_SCREEN | `ProcessPacket_Screen` (LogicLayer_Game.cpp) | dwUserID, dwDestUserID, vecPos, fRotate | `0xa4be60:sub_A53220` |
| 1023 | C2H_CHARACTER_FACEUP, C2S_REQ_USERCERT2 | `ProcessPacket_FaceUp` (LogicLayer_Game.cpp) | dwUserID, vecPos, fRotate | `0xa4be60:sub_A534A0` |
| 1024 | C2H_CHARACTER_BOXOUT, S2C_USERCERT_RESULT2 | `ProcessPacket_BoxOut` (LogicLayer_Game.cpp) | dwUserID, vecPos, fRotate | `0xa4be60:sub_A536E0`; `0xa60cd0:sub_A71AC0` |
| 1025 | C2H_CHARACTER_BACKDOWN | `ProcessPacket_BackDown` (LogicLayer_Game.cpp) | dwUserID, dwDestUserID, vecPos | `0xa4be60:sub_A53B60` |
| 1026 | C2H_CHARACTER_PASSREQ | `ProcessPacket_PassReq` (LogicLayer_Game.cpp) | dwUserID, vecPos, fRotate | `0xa4be60:sub_A54090` |
| 1027 | C2H_CHARACTER_PIVOT | `ProcessPacket_Pivot` (LogicLayer_Game.cpp) | dwUserID, vecPos, fAniRatio | `0xa4be60:sub_A542D0` |
| 1028 | C2H_CHARACTER_DOWN | `ProcessPacket_Down` (LogicLayer_Game.cpp) | dwUserID, vecPos | `0xa4be60:sub_A4E9A0` |
| 1029 | C2H_CHARACTER_BLOCK2 | `ProcessPacket_Block2` (LogicLayer_Game.cpp) | dwUserID, vecPos |  |
| 1030 | C2H_CHARACTER_BLOCKRESULT | `ProcessPacket_BlockResult` (LogicLayer_Game.cpp) | dwUserID, nSuccess, vecBallPos, vecBallVelocity |  |
| 1031 | C2H_CHARACTER_GOALINAFTER | `ProcessPacket_GoalInAfter` (LogicLayer_Game.cpp) | dwUserID, vecPos, nAfterNum, nAfterNumAdd | `0xa4be60:sub_A54CB0` |
| 1032 | C2H_CHARACTER_BALLCLEAR | `ProcessPacket_BallClear` (LogicLayer_Game.cpp) | dwUserID, nTrue | `0xa4be60:sub_A54FB0`; `0xa60cd0:sub_A71E80` |
| 1033 | C2H_CHARACTER_POSINFO | `ProcessPacket_PosInfo` (LogicLayer_Game.cpp) | dwUserID, vecPos, fRotate | `0xa4be60:sub_A55090` |
| 1034 | C2H_CHARACTER_SETSTATE | `ProcessPacket_SetCharacterState` (LogicLayer_Game.cpp) | dwUserID, vecPos, fRotate, dwDestUserID | `0xa4be60:sub_A55450` |
| 1035 | C2H_BROADCAST_SOUND | `ProcessPacket_BroadcastSound` (LogicLayer_Game.cpp) | dwUserID, nSoundIndex | `0xa4be60:sub_A55250` |

## 2. 球場狀態／使用者（1101–1201，C2H/H2C）

6017 之前由 host 廣播的使用者/球狀態。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 1100 | C2H_CHARACTER_CHARSTATE |  |  |  |
| 1101 | C2H_USER_LOGIN | `ProcessPacket_UserLogin` (LogicLayer_Game.cpp) | dwUserID, dwTeamID, nSize, Buffer, nIsHost, nCharID, nCharType, fScale, nItemCnt, nItemNameSize, Buffer2, nWithBall, vecStartPos | `0xa4be60:sub_A4DA90` |
| 1102 | C2H_USER_LOGOUT | `ProcessPacket_UserLogout` (LogicLayer_Game.cpp) | dwUserID | `0xa4be60:sub_A4E2A0` |
| 1103 | C2H_USER_REQUEST | `ProcessPacket_UserRequest` (LogicLayer_Game.cpp) | nCount, dwUserID, dwTeamID, nSize, Buffer, nIsHost, nCharID, nCharType, fScale, nItemCnt, nItemNameSize, Buffer2, nWithBall, vecStartPos | `0xa4be60:sub_A4DEE0` |
| 1104 | C2H_WITHBALL_REQUEST |  |  |  |
| 1105 | C2H_NETWORK_CHECK |  |  |  |
| 1106 | H2C_NETWORK_CHECK_RES |  |  |  |
| 1200 | C2H_BALL_BLOCK | `Process_BallBlock` (LogicLayer_Host.cpp) | dwUserID, dwDestUserID, vecStartPosition, vecStartVelocity | `0xa4be60:sub_A572F0` |
| 1201 | C2H_BALL_STEAL |  |  |  |

## 3. AI（6500–6501，H2C）

AI 角色的事件通知。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 6500 | H2C_AI_CHARACTER | `ProcessPacket_AI_Character` (LogicLayer_Game.cpp) | dwUserID, nEventNum, vecPos, fRotate, vecDestPos |  |
| 6501 | H2C_AI_STATEFIX | `ProcessPacket_AI_StateFix` (LogicLayer_Game.cpp) | dwUserID, nEventNum, vecPos |  |

## 4. 場景／違例（6600–6706，C2H/H2C）

PlayGround（PG）場景流程：開始、得分、違例、角色資訊。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 6600 | H2C_PG_PLAYSCENE_FULL | `ProcessPGPacket_PlayScene_Full` (LogicLayer_Game.cpp) | nSceneNum, nQuarterTime, nAttackTeam, nWinInfo |  |
| 6601 | H2C_PG_PLAYSCENE | `ProcessPGPacket_PlayScene` (LogicLayer_Game.cpp) | nSceneNum, nQuarterTime, nCharCnt, dwCharID, nBallHave, nPosIndex1, nPosIndex2, nWinInfo |  |
| 6602 | H2C_PG_STARTGAME | `ProcessPGPacket_StartGame` (LogicLayer_Game.cpp) | nQuarterTime, nShootConfirmValue, nDecideValue, nShootTryCnt |  |
| 6603 | H2C_PG_SCORE | `ProcessPGPakcet_Score` (LogicLayer_Game.cpp) | nTeamID1, nScore1, nTeamID2, nScore2 |  |
| 6604 | H2C_PG_QUARTERTIME | `ProcessPGPakcet_QuarterTime` (LogicLayer_Game.cpp) | nQuarterTime, dwBallHaveID |  |
| 6605 | H2C_PG_COUNTER | `ProcessPGPakcet_Counter` (LogicLayer_Game.cpp) | nTime |  |
| 6606 | H2C_PG_VIOLATION | `ProcessPGPakcet_Viloation` (LogicLayer_Game.cpp) |  |  |
| 6607 | H2C_PG_QUARTEREND | `ProcessPGPakcet_QuarterEnd` (LogicLayer_Game.cpp) | nQuarterNum |  |
| 6608 | H2C_PG_GAMEEND | `ProcessPGPakcet_GameEnd` (LogicLayer_Game.cpp) |  |  |
| 6609 | H2C_PG_GAMEDRAW | `ProcessPGPakcet_GameDraw` (LogicLayer_Game.cpp) |  |  |
| 6610 | H2C_PG_SCENECNT | `ProcessPGPakcet_SceneCnt` (LogicLayer_Game.cpp) | nTime |  |
| 6611 | C2H_PG_BACKCOURTVIOLATION, H2C_PG_NEXTQUARTERREADY | `ProcessPGPacket_BackCourtViolation` (LogicLayer_Host.cpp) |  |  |
| 6612 | C2H_PG_8SECVIOLATION_CANCEL | `ProcessPGPacket_8SecViolation_Cancel` (LogicLayer_Game.cpp) | nTime, nState | `0xa4be60:sub_A48700` |
| 6613 | C2H_PG_5SECVIOLATION_CANCEL | `ProcessPGPacket_5SecViolation_Cancel` (LogicLayer_Host.cpp) |  | `0xa4be60:sub_A487A0` |
| 6614 | H2C_PG_VIOLATION_8SEC | `ProcessPGPakcet_Viloation_8Sec` (LogicLayer_Game.cpp) | nTime, nState |  |
| 6615 | H2C_PG_VIOLATION_5SEC | `ProcessPGPakcet_Viloation_5Sec` (LogicLayer_Game.cpp) | nTime, nState |  |
| 6616 | H2C_PG_8SECTIME | `ProcessPGPacket_8SecTime` (LogicLayer_Game.cpp) | nTime, nState |  |
| 6617 | H2C_PG_5SECTIME | `ProcessPGPacket_5SecTime` (LogicLayer_Game.cpp) | nTime, nState |  |
| 6618 | H2C_PG_BACKCOURT_VIOLATION | `ProcessPGPacket_Violation_BackCourt` (LogicLayer_Game.cpp) |  |  |
| 6619 | H2C_PG_PLAYWAITING_FULL | `ProcessPGPacket_Playwaiting_Full` (LogicLayer_Game.cpp) | dwCharID | `0xa4be60:sub_A485D0` |
| 6620 | C2H_PG_8SECVIOLATION_START | `ProcessPGPacket_8SecViolation_Start` (LogicLayer_Game.cpp) | nTime, nState | `0xa4be60:sub_A57FF0` |
| 6701 | C2H_PG_SCENEEND |  |  |  |
| 6702 | C2H_PG_GOALIN | `ProcessPGPacket_GoalIn` (LogicLayer_Host.cpp) | dwCharID, nGoalPoint, nShootConfirmValue | `0xa4be60:sub_A481F0` |
| 6703 | C2H_PG_GOALREQ | `ProcessPGPacket_GoalReq` (LogicLayer_Host.cpp) | dwCharID, nGoalPoint | `0xa4be60:sub_A47FA0` |
| 6704 | C2H_PG_GAMEREADY | `ProcessPGPacket_GameReady` (LogicLayer_Host.cpp) | dwCharID | `0xa4be60:sub_A480B0` |
| 6705 | C2H_PG_CONNECTION_CERT | `ProcessPGPacket_ConnectCert` (LogicLayer_Host.cpp) | dwCharID | `0xa4be60:sub_A48180` |
| 6706 | H2C_PG_CHARINFO | `ProcessPGPacket_GetCharInfo_Full` (LogicLayer_Game.cpp) | nCharCnt, dwCharID, nStartCharacter, pCharacter |  |

## 5. 社群（6300–6342，好友/信件/禮物）

服务器權威的社群通知。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 6300 | S2C_FRIEND_LIST, S2C_FRIEND_LIST_RES | `Process_FriendList` (InterfaceLayer_Lobby.cpp) | btNumFriend, sGameFriendInfo, sGameFriendInfo[] | `0xa60cd0:goto:LABEL_133` |
| 6301 | S2C_PAPER_LIST, S2C_PAPER_LIST_RES | `Process_PaperList` (InterfaceLayer_Lobby.cpp) | btPaperNum, btIndex, btIsCheck, dwDate, szSendID[], szMsgTitle[] | `0xa60cd0:sub_A73C50` |
| 6302 | S2C_PRESENT_LIST, S2C_PRESENT_LIST_RES | `Process_PresentList` (InterfaceLayer_Lobby.cpp) | btPresentNum, btIndex, btIsCheck, dwDate, szSendID[], szTitle[] | `0xa60cd0:sub_A73E00` |
| 6305 | C2S_PAPER_INFO_REQ | `Process_PaperInfoReq` (CProcessPacket.cpp) [server] | index |  |
| 6306 | S2C_PAPER_INFO_RES | `Process_PaperInfo` (InterfaceLayer_ClubList.cpp) |  |  |
| 6307 | C2S_PRESENT_INFO_REQ | `Process_PresentInfoReq` (CProcessPacket.cpp) [server] | index |  |
| 6308 | S2C_PRESENT_INFO_RES | `Process_PresentInfo` (InterfaceLayer_ClubList.cpp) |  |  |
| 6309 | C2S_ACCEPT_PRESENT, C2S_ACCEPT_PRESENT_REQ | `Process_AcceptPresent` (CProcessPacket.cpp) [server] | index |  |
| 6310 | C2S_SEND_PAPER, C2S_SEND_PAPER_REQ | `Process_SendPaper` (CProcessPacket.cpp) [server] | recvID, title, textLen, text |  |
| 6311 | S2C_SEND_PAPER, S2C_SEND_PAPER_RES | `Process_SendPaperRes` (InterfaceLayer_ClubList.cpp) |  | `0xa60cd0:sub_A65C40` |
| 6314 | S2C_RECV_PAPER, S2C_RECV_PAPER_RES | `Process_ReceivePaper` (InterfaceLayer_ClubList.cpp) | btIndex, dwDate, szSenderID[], szTitle[] |  |
| 6315 | S2C_RECV_PRESENT, S2C_RECV_PRESENT_RES | `Process_ReceivePresent` (InterfaceLayer_ClubList.cpp) | btIndex, dwDate, szSenderID[], szTitle[] |  |
| 6316 | C2S_DEL_PAPER_REQ | `Process_DelPaperOrPresent` (CProcessPacket.cpp) [server] | Opcode, indexCnt, index |  |
| 6317 | S2C_DEL_PAPER_RES | `Process_DeletePaper` (InterfaceLayer_ClubList.cpp) |  |  |
| 6320 | C2S_MSG_TO_ALLFRIEND, C2S_MSG_TO_ALLFRIEND_REQ | `Process_MsgToAllFriend` (CProcessPacket.cpp) [server] | msgLen, msg |  |
| 6321 | C2S_MSG_TO_FRIEND, C2S_MSG_TO_FRIEND_REQ | `Process_MsgToFriend` (CProcessPacket.cpp) [server] | recvID, msgLen, msg |  |
| 6322 | S2C_MSG_AT_FRIEND, S2C_MSG_AT_FRIEND_RES |  |  |  |
| 6330 | C2S_ADD_FRIEND_REQ | `Process_AddFriend` (CProcessPacket.cpp) [server] | OpCode, friendID, res |  |
| 6331 | S2C_ADD_FRIEND_RES | `Process_AddFriend` (InterfaceLayer_ClubList.cpp) | btOpcode, m_szAddFriendID[] | `0xa60cd0:sub_A66810` |
| 6335 | C2S_DEL_FRIEND_REQ | `Process_DelFriend` (CProcessPacket.cpp) [server] | friendID |  |
| 6336 | S2C_DEL_FRIEND_RES | `Process_DelFriend` (InterfaceLayer_Lobby.cpp) | szDelID[] | `0xa60cd0:sub_A665F0` |
| 6340 | S2C_USER_STATUS_UPDATE, S2C_USER_STATUS_UPDATE_RES | `Process_FriendUpdate` (InterfaceLayer_ClubList.cpp) | btStatus, btPosition, szFindID[] | `0xa60cd0:sub_A665A0` |
| 6341 | S2C_ACCEPT_PRESENT_RESULT | `Process_AcceptPresent` (InterfaceLayer_ClubList.cpp) |  |  |
| 6342 | S2C_CHANGE_FRIEND_USERID |  |  |  |

## 6. 俱樂部（6411–6494）

俱樂部會員/公告/球衣/隊標。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 6411 | C2S_ENTER_CLUB_REQ, C2S_ENTER_CLUE_REQ | `Process_FSEnterClubReq` (CLobbyProcessPacket.cpp) [server] |  |  |
| 6412 | S2C_ENTER_CLUB_RES, S2C_ENTER_CLUE_RES | `Process_EnterClub` (InterfaceLayer_Lobby.cpp) | iCode |  |
| 6413 | C2S_EXIT_CLUB_REQ, C2S_EXIT_CLUE_REQ | `Process_FSExitClubReq` (CClubProcessPacket.cpp) [server] |  |  |
| 6414 | S2C_EXIT_CLUB_RES, S2C_EXIT_CLUE_RES | `Process_ClubExit` (InterfaceLayer_ClubList.cpp) | iCode |  |
| 6420 | S2C_CLUB_MEMBER_LIST | `Process_ClubMemberList` (InterfaceLayer.cpp) | pClubInfo, btYear, btMonth, btDay, btCount, ClubMember, pClubInfo[], ClubMember[] |  |
| 6421 | S2C_CLUB_MEMBER_UPDATE | `Process_ClubMemberUpdate` (InterfaceLayer.cpp) | ClubMember, ClubMember[] |  |
| 6422 | S2C_CLUB_MYADMINLEV_UPDATE | `Process_ClubAdminUpdate` (InterfaceLayer.cpp) | pClubInfo |  |
| 6423 | S2C_CLUB_MEMBER_DEL | `Process_ClubMemberDelete` (InterfaceLayer.cpp) | szGameID[] |  |
| 6424 | C2S_CLUB_MEMBER_REQ | `Process_FSClubMemberReq` (CClubProcessPacket.cpp) [server] |  |  |
| 6425 | S2C_CLUB_MEMBER_RES |  |  |  |
| 6426 | C2S_CLUB_ADMIN_MEMBER_REQ | `Process_FSClubAdminMemberReq` (CClubProcessPacket.cpp) [server] | page |  |
| 6427 | S2C_CLUB_ADMIN_MEMBER_RES | `Process_ClubMember` (InterfaceLayer_MyClub.cpp) |  |  |
| 6428 | C2S_CLUB_MEMBER_ADMIN_UPDATE | `Process_FSClubMemberAdminUpdate` (CClubProcessPacket.cpp) [server] | OPCode, targetID, uniformNum |  |
| 6429 | S2C_CLUB_MEMBER_ADMIN_UPDATE | `Process_ClubMemberAdmin` (InterfaceLayer_MyClub.cpp) | btCode, btRes, szGameID[] |  |
| 6440 | C2S_CLUB_LIST_REQ | `Process_FSClubListReq` (CClubProcessPacket.cpp) [server] | page, strlen, pPageInfo |  |
| 6441 | S2C_CLUB_LIST_RES | `Process_ClubList` (InterfaceLayer_ClubList.cpp) | btCount, ClubInfo, btNumMembers, btYear, btMonth, btDay, btLen, ClubInfo[], m_szFindWord[] |  |
| 6442 | C2S_CLUB_PR_LIST_REQ | `Process_FSClubPRListReq` (CClubProcessPacket.cpp) [server] | page, strlen, FindStr |  |
| 6443 | S2C_CLUB_PR_LIST_RES | `Process_ClubPRList` (InterfaceLayer_ClubList.cpp) | btCount, ClubPRInfo, btLen, ClubPRInfo[], szClubPR[], m_szFindWord[] |  |
| 6444 | C2S_CLUB_ADD_PR | `Process_FSClubAddPR` (CClubProcessPacket.cpp) [server] | slen, szPRText |  |
| 6445 | C2S_CLUB_SINFO_REQ | `Process_FSClubSInfoReq` (CClubProcessPacket.cpp) [server] | OpCode, clubSerial |  |
| 6446 | S2C_CLUB_SINFO_RES | `Process_ClubInfo` (InterfaceLayer_ClubList.cpp) | btCode, m_ClubSelectInfo, btNumMembers, btYear, btMonth, btDay, btJoinType, btLen, btLevelAvg, iPoint, iPointRank, iWin, iLose, iWinRank, m_ClubSelectInfo[], szMasterID[], szURL[], szIntro[] |  |
| 6447 | C2S_CLUB_SINFO_MODIFY_REQ | `Process_FSClubSInfoModifyReq` (CClubProcessPacket.cpp) [server] | OpCode, type, urlLen, szURL, introLen, szIntro |  |
| 6448 | S2C_CLUB_SINFO_MODIFY_RES | `Process_ClubInfoUpdate` (InterfaceLayer_MyClub.cpp) | btRes, btCode, pClubInfo, len, szURL[], szIntro[] |  |
| 6450 | C2S_CLUB_CREATE_REQ | `Process_FSClubCreateReq` (CClubProcessPacket.cpp) [server] | szClubName, type, urlLen, szURL, introLen, szIntro |  |
| 6451 | S2C_CLUB_CREATE_RES | `Process_ClubCreate` (InterfaceLayer_ClubList.cpp) | btResult, szClubName[] |  |
| 6452 | C2S_CLUB_DESTROY_REQ | `Process_FSClubDestroyReq` (CClubProcessPacket.cpp) [server] |  |  |
| 6453 | S2C_CLUB_DESTROY_RES | `Process_ClubDestroy` (InterfaceLayer_ClubList.cpp) |  |  |
| 6454 | C2S_CLUB_JOIN_REQ | `Process_FSClubJoinReq` (CClubProcessPacket.cpp) [server] | CSN |  |
| 6455 | S2C_CLUB_JOIN_RES | `Process_ClubJoin` (InterfaceLayer_ClubList.cpp) | btRes, szClubName[] |  |
| 6456 | C2S_CLUB_BREAK_REQ | `Process_FSClubBreakReq` (CClubProcessPacket.cpp) [server] |  |  |
| 6457 | S2C_CLUB_BREAK_RES | `Process_ClubQuit` (InterfaceLayer_ClubList.cpp) | btRes |  |
| 6460 | C2S_CLUB_NOTICE_REQ | `Process_FSClubNoticeReq` (CClubProcessPacket.cpp) [server] | page |  |
| 6461 | S2C_CLUB_NOTICE_RES | `Process_ClubNotice` (InterfaceLayer_MyClub.cpp) | btLen, szNotice[] |  |
| 6462 | C2S_CLUB_ADD_NOTICE_REQ, C2S_CLUB_ADMIN_NOTICE_REQ | `Process_FSClubAddNoticeReq` (CClubProcessPacket.cpp) [server] | OPCode, strLen, szText |  |
| 6463 | S2C_CLUB_ADD_NOTICE_RES |  |  |  |
| 6470 | C2S_CLUB_LINENOTICE_REQ | `Process_FSClubLineNotice` (CClubProcessPacket.cpp) [server] | page |  |
| 6471 | S2C_CLUB_LINENOTICE_RES | `Process_ClubBoard` (InterfaceLayer_MyClub.cpp) | btCount, Article, btLen, Article[], szArticle[] |  |
| 6472 | C2S_CLUB_ADD_LINENOTICE_REQ, C2S_CLUB_ADMIN_LINENOTICE_REQ | `Process_FSClubAddLineNoticeReq` (CClubProcessPacket.cpp) [server] | OPCode, strLen, szText, index |  |
| 6473 | S2C_CLUB_ADD_LINENOTICE_RES |  |  |  |
| 6480 | C2S_CLUB_UNIFORM_LIST_REQ | `Process_FSClubUniformListReq` (CClubProcessPacket.cpp) [server] |  |  |
| 6481 | S2C_CLUB_UNIFORM_LIST_RES | `Process_ClubUniform` (InterfaceLayer_MyClub.cpp) |  |  |
| 6482 | C2S_CLUB_UNIFORM_USING_REQ | `Process_FSClubUniformUsingReq` (CClubProcessPacket.cpp) [server] | itemIndex |  |
| 6483 | S2C_CLUB_UNIFORM_USING_RES |  |  |  |
| 6484 | C2S_CLUB_UNIFORM_USE_TRY_REQ | `Process_FSClubUniformUseTryReq` (CClubProcessPacket.cpp) [server] | itemcode |  |
| 6485 | S2C_CLUB_UNIFORM_USE_TRY_RES | `Process_UniformFeature` (InterfaceLayer_MyClub.cpp) |  |  |
| 6490 | C2S_CLUB_ADD_MARK_REQ | `Process_FSClubAddMarkReq` (CClubProcessPacket.cpp) [server] | OPCode |  |
| 6491 | S2C_CLUB_ADD_MARK_RES | `Process_ClubMarkUpload` (InterfaceLayer_MyClub.cpp) | btCode, dwClubMark |  |
| 6492 | C2S_CLUB_ADD_MARK_COMPLEAT, C2S_CLUB_ADD_MARK_COMPLETE | `Process_FSClubAddMarkCompleat` (CClubProcessPacket.cpp) [server] | OPCode |  |
| 6493 | S2C_CLUB_MARK_UPDATE | `Process_ClubMarkUpdate` (InterfaceLayer_MyClub.cpp) | btCode, dwClubMark |  |
| 6494 | S2C_CHANGE_CLUB_NEMBER_USERID |  |  |  |

## 7. 遊戲層（7001–7110）

詳細語意在 [game_layer.md](game_layer.md)；此表列官方 handler 與 exe 分派。7001/7005/7007/7009/7011/7017/7021/7023/7025/7037/7039/7043/7045/7054/7066/7068 官方查無 send site（dead ID）。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 7001 | S2C_QUARTER_START |  |  |  |
| 7003 | C2S_EXTRA_QUARTER_START, C2S_START_GAMEDARW | `Process_FSGChangeGameStatus` (CRoomProcessPacket.cpp) [server] |  |  |
| 7004 | C2S_PLAY_SCENE_REQ | `Process_FSGPlaySceneRequest` (CRoomProcessPacket.cpp) [server] | iSceneType, iSceneIdx |  |
| 7005 | S2C_PLAY_SCENE_START |  |  |  |
| 7006 | C2S_PLAY_SCENE_END | `Process_FSGPlaySceneEnd` (CRoomProcessPacket.cpp) [server] |  |  |
| 7007 | S2C_TURN_START_EVENT_REQ |  |  |  |
| 7008 | C2S_TURN_START_EVENT | `Process_FSGTurnStartEvent` (CRoomProcessPacket.cpp) [server] |  |  |
| 7009 | S2C_TURN_END_EVENT_REQ |  |  |  |
| 7010 | C2S_TURN_END_EVENT | `Process_FSGTurnEndEvent` (CRoomProcessPacket.cpp) [server] | iType |  |
| 7011 | S2C_QUARTER_END |  |  |  |
| 7012 | C2S_QUARTER_END_ACK | `Process_FSGQuarterEndAck` (CRoomProcessPacket.cpp) [server] | iQuarterNo |  |
| 7013 | S2C_END_GAME, S2C_GAME_END | `ProcessTCPPacket_GameEnd` (LogicLayer_Game.cpp) | byGroup, iTeam |  |
| 7014 | C2S_SHOOT | `Process_FSGShoot` (CRoomProcessPacket.cpp) [server] | iShootType, fShootProb, iShootSeed, iShootTrialTime |  |
| 7016 | C2S_COUNTER_START | `Process_FSGCounterStart` (CRoomProcessPacket.cpp) [server] |  |  |
| 7017 | S2C_TURN_START |  |  |  |
| 7020 | C2S_TIME_REQ | `Process_FSGTimeRequest` (CRoomProcessPacket.cpp) [server] | iTeamIdx, bOffense |  |
| 7021 | S2C_TIME_START |  |  |  |
| 7023 | S2C_TIME_END |  |  |  |
| 7025 | S2C_DISPLAY_COUNTER | `Process_DisplayCounter` (InterfaceLayer_Room.cpp) | iType, iCounter | `0xa60cd0:goto:LABEL_133` |
| 7028 | C2S_REBOUND | `Process_FSGRebound` (CRoomProcessPacket.cpp) [server] |  |  |
| 7030 | C2S_ASIST, C2S_ASSIST | `Process_FSGAsist` (CRoomProcessPacket.cpp) [server] | iUserID |  |
| 7032 | C2S_STEAL | `Process_FSGSteal` (CRoomProcessPacket.cpp) [server] |  |  |
| 7034 | C2S_BLOCK | `Process_FSGBlock` (CRoomProcessPacket.cpp) [server] |  |  |
| 7036 | C2S_PICKUP_BALL | `Process_FSGPickupBall` (CRoomProcessPacket.cpp) [server] |  |  |
| 7037 | S2C_PLAY_READY_REQ, S2C_SET_PLAY_READY |  |  |  |
| 7039 | S2C_TURN_END |  |  |  |
| 7041 | S2C_QUARTER_END_EVENT_REQ |  |  |  |
| 7043 | S2C_THUMBNAIL_RECORD | `ProcessTCPPacket_ThumNailRecord` (LogicLayer_Game.cpp) | nLv, nPosition, nCategory, nValue, szGameID[] |  |
| 7045 | S2C_DRAW_GAME |  |  |  |
| 7051 | C2S_GAME_RESULT_REQ | `Process_FSGSendGameResult` (CRoomProcessPacket.cpp) [server] | sMode |  |
| 7052 | S2C_GAME_RESULT_RES | `ProcessTCPPacket_GameResult` (LogicLayer_Game.cpp) |  |  |
| 7053 | C2S_GAME_POG_REQ |  |  |  |
| 7054 | S2C_GAME_POG_RES |  |  |  |
| 7061 | C2S_GAMEEXIT_REQ | `Process_FSGGameExit` (CRoomProcessPacket.cpp) [server] |  |  |
| 7063 | S2C_GAME_TERMINATED_REQ | `ProcessTCPPacket_DisconnectUser` (LogicLayer_Game.cpp) | iErrorCode, szGameID[] |  |
| 7064 | C2S_GAME_TERMINATED_RES | `Process_FSGTerminateGame` (CRoomProcessPacket.cpp) [server] |  |  |
| 7065 | C2S_DISCONNECTED_REQ, C2S_PEER_DISCONNECTED_REQ | `Process_FSGDisconnectedGame` (CRoomProcessPacket.cpp) [server] |  |  |
| 7066 | S2C_PEER_DISCONNECTED_RES |  |  |  |
| 7067 | C2S_GAME_TIME_RES | `Process_FSGSetGameTime` (CRoomProcessPacket.cpp) [server] | iPlayTime |  |
| 7068 | S2C_GAME_TIME_RES |  |  |  |
| 7069 | C2S_CHECK_GAME_PLAY_REQ | `Process_FSRCheckGamePlayInput` (CRoomProcessPacket.cpp) [server] |  |  |
| 7070 | S2C_OBSERVER_LOG_RES | `ProcessTCPPacket_ObserverRes` (LogicLayer_Game.cpp) |  |  |
| 7101 | C2S_EXIT_TRAINING_REQ | `Process_FSLExitTraining` (CLobbyProcessPacket.cpp) [server] |  |  |
| 7102 | S2C_EXIT_TRAINING_RES | `ProcessTCPPacket_ExitTrainRoomRes` (LogicLayer_Game.cpp) | nSucess |  |
| 7103 | C2S_SET_OPTION_REQ | `Process_FSSetOption` (CProcessPacket.cpp) [server] | iType, iOp |  |
| 7104 | S2C_SET_OPTION_RES |  |  |  |
| 7105 | C2S_EXIT_USERLIST | `Process_FSLExitUserList` (CLobbyProcessPacket.cpp) [server] |  |  |
| 7107 | C2S_QUICK_ROOM_INFO_REQ | `Process_FSLRequestRoomORTeamInfo` (CLobbyProcessPacket.cpp) [server] | iType, iRoomID |  |
| 7108 | S2C_QUICK_ROOM_INFO_RES | `Process_QuickRoomJoin` (InterfaceLayer_Lobby.cpp) | iType, iSuccess, RoomInfo, TeamInfo, TeamInfo[] | `0xa60cd0:goto:LABEL_133` |
| 7110 | S2C_SET_OPTION_LIST | `Process_Notice` (InterfaceLayer_Channel.cpp) | iCode, iType, iPC |  |

## 8. 頻道／大廳／房間／道具／技能（6001–6205）

逐欄詳情在 [login_flow.md](login_flow.md)、[lobby_room.md](lobby_room.md)、[room_layer.md](room_layer.md)；此表為官方 handler 與 exe 分派的快速索引。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 6003 | S2C_CHANGE_LOBBY_RES |  |  |  |
| 6004 | C2S_CHANGE_LOBBY_REQ | `Process_FSLChangeLobby` (CLobbyProcessPacket.cpp) [server] | iLobbyID |  |
| 6005 | S2C_FS_USERRECORD_LIST |  |  |  |
| 6006 | C2S_FS_USERRECORD_LIST_REQ |  |  |  |
| 6007 | S2C_FS_GAMESVR_LIST_RES | `Process_GameServerList` (InterfaceLayer_Channel.cpp) | iNumGameServer, ServerInfo, ServerInfo[] | `0xa60cd0:sub_A6C920` |
| 6008 | C2S_FS_GAMESVR_LIST_REQ |  |  |  |
| 6009 | S2C_FS_GAMESVR_SELECT_RES | `Process_GameServerSelect` (InterfaceLayer_Channel.cpp) | sPort, szGameID[], szIPAddress[] | `0xa60cd0:sub_A72440` |
| 6010 | C2S_FS_GAMESVR_SELECT_REQ |  |  |  |
| 6011 | S2C_FS_AVATAR_SELECT_RES | `Process_CharacterList` (InterfaceLayer_Channel.cpp) | iCode, m_iIsChar, m_iSlotType, m_iCurSlotNum, m_iTotalSlotNum, pGameIDInfo, iItemNum, iItem, pGameIDInfo[] |  |
| 6012 | C2S_FS_AVATAR_SELECT_REQ | `Process_FSIAvatarSelectInItem` (CItemshopProcessPacket.cpp) [server] | iDir |  |
| 6013 | S2C_FS_LOGINSVR_ERROR | `Process_LoginServerError` (InterfaceLayer_Channel.cpp) | iCode |  |
| 6015 | S2C_FS_AVATAR_INFO_RES |  |  |  |
| 6016 | C2S_FS_AVATAR_INFO_REQ |  |  |  |
| 6017 | S2C_TEAM_MEMBER_RES | `Process_RoomUserList` (InterfaceLayer_Room.cpp) | iCode, iTeamID, pGameIDInfo, iItemNum, iItem, btObserver, iChief, GameIDInfo[], szGameID[] | `0xa60cd0:goto:LABEL_133` |
| 6018 | C2S_TEAM_MEMBER_REQ | `Process_FSRRequestTeamMemberList` (CRoomProcessPacket.cpp) [server] |  |  |
| 6020 | C2S_TEAM_CHANGE_REQ | `Process_FSRRequestTeamChange` (CRoomProcessPacket.cpp) [server] | iDestTeamIdx |  |
| 6022 | C2S_READY_REQ | `Process_FSRRequestReady` (CRoomProcessPacket.cpp) [server] |  |  |
| 6023 | S2C_READY_RES | `Process_ReadyResult` (InterfaceLayer_Room.cpp) | iErrorCode |  |
| 6024 | C2S_GAME_READY_OK_REQ, C2S_PLAY_READY_OK_REQ | `Process_FSGPlayReadyOk` (CRoomProcessPacket.cpp) [server] |  |  |
| 6025 | S2C_GAMESTART_RES, S2C_STARTGAME_REQ | `Process_StartGame` (InterfaceLayer_Room.cpp) | iErrorCode, usPort, iNetworkOption, szIPAddress[] | `0xa60cd0:goto:LABEL_133` |
| 6026 | C2S_READYHOST_RES, C2S_READY_HOST_RES | `Process_FSLStartTraining` (CLobbyProcessPacket.cpp) [server] | iSuccess, szIPAddress, usPort | `0xa60cd0:goto:LABEL_133` |
| 6027 | S2C_READYHOST_REQ, S2C_READY_HOST_REQ | `Process_HostReadyReq` (InterfaceLayer_Room.cpp) | cReadChar, szUserID, szIPAddress, usPort |  |
| 6028 | C2S_SCORE_ADD_REQ | `Process_FSGRequestScoreChange` (CRoomProcessPacket.cpp) [server] | dwUserID, dwDeltaScore, iShootSuccessTime |  |
| 6029 | S2C_SCORE_ADD_RES |  |  |  |
| 6030 | S2C_INITIALGAME_REQ | `Process_LoadGame` (InterfaceLayer_Lobby.cpp) | usPort, iNumUser, pGameIDInfo, iWeight, szIPAddress[], szGameID[], szAlias[] | `0xa60cd0:goto:LABEL_133` |
| 6031 | C2S_INITIALGAME_RES | `Process_FSGInitialGame` (CRoomProcessPacket.cpp) [server] | iSuccess |  |
| 6032 | C2S_CHANGE_GAME_MODE_REQ | `Process_FSRChangeGameMode` (CRoomProcessPacket.cpp) [server] | iOp, GameModeInfo, iParamIdx, iParamValue |  |
| 6033 | S2C_CHANGE_GAME_MODE_RES | `Process_GameModeChange` (InterfaceLayer_Room.cpp) | iCode, iGameMode, iParamNum, pGameModeInfo, iFullCourt | `0xa60cd0:goto:LABEL_133` |
| 6034 | C2S_ROOM_INFO_IN_ROOM_REQ | `Process_FSRRequestRoomInfoInRoom` (CRoomProcessPacket.cpp) [server] |  |  |
| 6036 | S2C_ATTENTION_PLAYER | `Process_HotPlayer` (InterfaceLayer_Room.cpp) | iCode, iType, iCategory, iRank, szGameID[] |  |
| 6037 | S2C_CONNECT_HOST_REQ | `Process_ConnectToHost` (InterfaceLayer_Room.cpp) |  |  |
| 6038 | C2S_USER_INFO_REQ | `Process_FSLRequestUserInfo` (CProcessPacket.cpp) [server] | sType, szGameID, bGroup, sRankType |  |
| 6039 | S2C_USER_INFO_RES | `Process_UserInfo` (InterfaceLayer_ClubList.cpp) | btOk | `0xa60cd0:sub_A6C560` |
| 6040 | C2S_CHANGE_COURT_REQ | `Process_FSRChangeGameCourt` (CRoomProcessPacket.cpp) [server] | iDir |  |
| 6041 | S2C_CHANGE_COURT_RES | `Process_CourtChange` (InterfaceLayer_Room.cpp) | iCourtIndex | `0xa60cd0:goto:LABEL_133` |
| 6042 | C2S_UDP_RESPONSE_RES | `Process_FSRUDPCheckResponse` (CRoomProcessPacket.cpp) [server] | iType, iResTime, fFrmCnt, szGameID |  |
| 6043 | S2C_UDP_RESPONSE_REQ |  |  |  |
| 6044 | C2S_ROOM_MEMBER_REQ | `Process_FSLRoomMemberList` (CLobbyProcessPacket.cpp) [server] | iMode, iRoomID |  |
| 6045 | S2C_ROOM_MEMBER_RES | `Process_RoomView` (InterfaceLayer_Lobby.cpp) |  |  |
| 6046 | C2S_GAMESTART_PAUSE_REQ | `Process_FSRRequestGameStartPause` (CRoomProcessPacket.cpp) [server] |  |  |
| 6047 | S2C_GAMESTART_PAUSE_REQ, S2C_GAMESTART_PAUSE_RES | `Process_PauseGame` (InterfaceLayer_Room.cpp) | iTeam | `0xa60cd0:goto:LABEL_133` |
| 6048 | C2S_USER_IPADDRESS_RES | `Process_FSRUserIPAddress` (CRoomProcessPacket.cpp) [server] | szIPFromAddressHost, iIPFromPortHost, szIPFromAddressClient, iIPFromPortClient, szIPLocalAddressHost, iIPLocalPortHost, szIPLocalAddressClient, iIPLocalPortClient |  |
| 6049 | S2C_USER_IPADDRESS_REQ | `Process_UDPAddrCheck` (InterfaceLayer_Room.cpp) | iNetworkCode, m_addrUDPRelayServer, m_addrUDPRelayServer[] |  |
| 6050 | C2S_ROOM_IPADDRESS_RES, S2C_ROOM_IPADDRESS_RES | `Process_NetworkCheck` (InterfaceLayer_Room.cpp) | iNum, addr1, addr2, addr3, addr4, szGameID[], addr1[], addr2[], addr3[], addr4[] |  |
| 6052 | C2S_GAMESTART_FAIL, C2S_GAME_START_FAIL_REQ | `Process_FSGGameStartFail` (CRoomProcessPacket.cpp) [server] |  |  |
| 6053 | C2S_CHANGE_ROOM_PASS_REQ | `Process_FSRChanageRoomPassword` (CRoomProcessPacket.cpp) [server] | szPassWord |  |
| 6054 | S2C_CHANGE_ROOM_PASS_RES | `Process_ChangeRoomPass` (InterfaceLayer_Room.cpp) | szPassword[] | `0xa60cd0:goto:LABEL_133` |
| 6055 | C2S_CHANGE_POSITION_REQ | `Process_FSTChangeUserPosition` (CTeamProcessPacket.cpp) [server] | sSlotNumber, sNewPosition | `0xa60cd0:goto:LABEL_133` |
| 6056 | S2C_CHANGE_POSITION_RES | `Process_ChangePosition` (InterfaceLayer_Room.cpp) | stSlotNum, stPos | `0xa60cd0:goto:LABEL_133` |
| 6057 | S2C_CHANGE_POSITION_SLOTNUM_REQ | `Process_ChangePosSlotNum` (InterfaceLayer_Room.cpp) | stUserNum, stNewSlotNum, szGameID[] | `0xa60cd0:goto:LABEL_133` |
| 6058 | C2S_GAME_START_HALFTIME_REQ | `Process_FSRGameStartHalfTime` (CRoomProcessPacket.cpp) [server] |  |  |
| 6059 | S2C_GAME_START_HALFTIME_REQ, S2C_GAME_START_HALFTIME_RES | `Process_GameStartHalftimeRes` (LogicLayer_Game.cpp) | byStatus |  |
| 6060 | S2C_GAME_START_HALFTIME_NOW_REQ, S2C_GAME_START_HALFTIME_NOW_RES | `ProcessTCPPacket_NextQuarterStart` (LogicLayer_Game.cpp) | bOnOff |  |
| 6061 | C2S_ENTER_ITEMPAGE_REQ | `Process_FSIEnterItemPage` (CLobbyProcessPacket.cpp) [server] |  |  |
| 6062 | S2C_ENTER_ITEMPAGE_RES | `Process_EnterItem` (InterfaceLayer_Lobby.cpp) | iCode, iCategory |  |
| 6063 | C2S_EXIT_ITEMPAGE_REQ | `Process_FSIExitItemPage` (CItemshopProcessPacket.cpp) [server] |  |  |
| 6064 | S2C_EXIT_ITEMPAGE_RES | `Process_ExitItem` (InterfaceLayer_Item.cpp) | iCode |  |
| 6065 | C2S_USERITEM_LIST_REQ | `Process_FSIUserItemList` (CItemshopProcessPacket.cpp) [server] | iCategory, iPage |  |
| 6066 | S2C_USERITEM_LIST_RES | `Process_UserItemList` (InterfaceLayer_Item.cpp) | m_iItemKind, m_iPage, iItemNum, MyItem |  |
| 6067 | C2S_SHOPITEM_LIST_REQ | `Process_FSIShopItemList` (CItemshopProcessPacket.cpp) [server] | iKind, iCategory, iPage |  |
| 6068 | S2C_SHOPITEM_LIST_RES | `Process_ShopItemList` (InterfaceLayer_Item.cpp) | m_iSex, m_iItemKind, m_iPage, iItemNum, iSlotNo, aiItemCode, iSellType, iBuyPrice, iIsNew, iIsInMyItem, iLevel, iPropertyKind, btPCBang, iSellOut, iItemKind |  |
| 6069 | C2S_ITEM_SELECT_REQ | `Process_FSIItemSelect` (CItemshopProcessPacket.cpp) [server] | iItemNum, iOp, iItemIndex, iSelectParam0, iSelectParam1, iSelectParam2, iSelectParam3, iLvCondition, recvID, title, textLen, text, szSSN2 |  |
| 6070 | S2C_ITEM_SELECT_RES | `Process_ItemSelect` (InterfaceLayer_Channel.cpp) | iOPCode, iSuccess, iItem, iPointBonus, iOPCodeNext |  |
| 6071 | S2C_AVATAR_FEATURE_RES |  |  |  |
| 6073 | C2S_RESET_FEATURE_REQ | `Process_FSIResetFeature` (CItemshopProcessPacket.cpp) [server] |  |  |
| 6075 | C2S_AVATAR_SELECT_INITEM_REQ | `Process_FSIAvatarSelectInItem` (CItemshopProcessPacket.cpp) [server] | iDir |  |
| 6077 | S2C_MONEY_CHANGE_RES | `Process_MoneyChange` (InterfaceLayer_Channel.cpp) | iCode, iCoin, iPoint | `0xa60cd0:sub_A65CA0` |
| 6078 | C2S_CASH_INFO_REQ | `Process_FSCashInfo2` (CLoginProcessPacket.cpp) [server] |  |  |
| 6079 | C2S_SHOPITEM_SELECT_REQ | `Process_FSIShopItemSelect` (CItemshopProcessPacket.cpp) [server] | iOp, iItemCode |  |
| 6080 | S2C_SHOPITEM_SELECT_RES | `Process_ShopItemSelect` (InterfaceLayer_Channel.cpp) |  |  |
| 6081 | C2S_GOBACK_CHANNEL_PAGE_REQ, C2S_LOGOUT_REQ | `Process_FSLDeleteUserLocation` (CLobbyProcessPacket.cpp) [server] |  |  |
| 6082 | S2C_GOBACK_CHANNEL_PAGE_RES, S2C_LOGOUT_RES | `Process_EnterLobby` (InterfaceLayer_Channel.cpp) |  | `0xa60cd0:sub_A72F90` |
| 6083 | C2S_CHECK_ALIVE_REQ, S2C_TCP_CONNECT_READY_REQ | `Process_TCPConnectReady` (InterfaceLayer_Room.cpp) | iCode, szGameID[], szIPAddress[] |  |
| 6084 | C2S_TCP_CONNECT_READY_RES | `Process_FSRRequestTCPReady` (CRoomProcessPacket.cpp) [server] | iType | `0xa60cd0:goto:LABEL_133` |
| 6085 | C2S_GAME_START_OK_REQ | `Process_FSGPlayStartOK` (CRoomProcessPacket.cpp) [server] | iShootSeed |  |
| 6086 | S2C_GAME_BONUS_NOTICE_REQ | `ProcessTCPPacket__HSQueryMsgFromServer` (LogicLayer_Game.cpp) | byAckMsg[] |  |
| 6087 | S2C_UNIFORM_ENABLE | `Process_UniformEnable` (InterfaceLayer_Room.cpp) | iEnable |  |
| 6089 | C2S_SELECT_UNIFORM_REQ | `Process_FSClubSelectUniform` (CRoomProcessPacket.cpp) [server] |  |  |
| 6090 | S2C_SELECT_UNIFORM_RES, S2S_SELECT_UNIFORM_RES | `Process_SelectUniform` (InterfaceLayer_Room.cpp) | iUniformType |  |
| 6091 | C2S_SELECT_CHAT_TAB_REQ | `Process_FSLChatMode` (CLobbyProcessPacket.cpp) [server] | iMode |  |
| 6093 | S2C_LOADGAME_REQ |  |  |  |
| 6094 | C2S_SEND_CHARACTER_CHECK_REQ | `Process_CheckOldCharacter` (CItemshopProcessPacket.cpp) [server] | szGameID |  |
| 6095 | S2C_SEND_CHARACTER_CHECK_RES |  |  |  |
| 6101 | C2S_ENTER_SKILLPAGE_REQ | `Process_FSSEnterSkillPage` (CLobbyProcessPacket.cpp) [server] |  |  |
| 6102 | S2C_ENTER_SKILLPAGE_RES | `Process_EnterSkill` (InterfaceLayer_Lobby.cpp) | iCode |  |
| 6103 | C2S_EXIT_SKILLPAGE_REQ | `Process_FSSExitSkillPage` (CSkillShopProcessPacket.cpp) [server] |  |  |
| 6104 | S2C_EXIT_SKILLPAGE_RES | `Process_ExitSkill` (InterfaceLayer_Skill.cpp) | iCode |  |
| 6105 | C2S_SKILL_LIST_REQ | `Process_FSSSkillList` (CSkillShopProcessPacket.cpp) [server] | iCategory, iPage |  |
| 6106 | S2C_SKILL_LIST_RES | `Process_SkillList` (InterfaceLayer_Skill.cpp) | m_iCategory, m_iPage, iSkillNum, SkillSlot, iStatNum, SkillStat, iLevelNum, SkillLevel |  |
| 6107 | C2S_BUY_SKILL_REQ | `Process_FSSBuySkill` (CSkillShopProcessPacket.cpp) [server] | iCategory, iTrainingNo, iSellType, iSkillNo, iFreestyleNo |  |
| 6108 | S2C_BUY_SKILL_RES | `Process_BuySkill` (InterfaceLayer_Skill.cpp) | iCode, iSkillKind, iSkillIndex, iPointBonus, iPrevSkillIndex |  |
| 6110 | S2C_STAT_CHANGE_REQ | `Process_StatInfo` (InterfaceLayer_Lobby.cpp) | iSkillParam1, iSkillParam2, pGameIDInfo, pGameIDInfo[] | `0xa60cd0:goto:LABEL_133` |
| 6112 | C2S_AVATAR_SELECT_INSKILL_REQ |  |  |  |
| 6113 | C2S_USER_SKILL_INVENTORY_REQ | `Process_FSSSkillInventoryList` (CSkillShopProcessPacket.cpp) [server] | iType |  |
| 6114 | S2C_USER_SKILL_INVENTORY_RES | `Process_MySkillList` (InterfaceLayer_Skill.cpp) |  |  |
| 6115 | C2S_USER_SKILL_SLOT_REQ | `Process_FSSSkillSlotList` (CSkillShopProcessPacket.cpp) [server] | iType |  |
| 6116 | S2C_USER_SKILL_SLOT_RES | `Process_GameSkillList` (InterfaceLayer_Skill.cpp) |  |  |
| 6117 | C2S_INSERT_TO_SLOT_REQ | `Process_FSSInsertToSlot` (CSkillShopProcessPacket.cpp) [server] | iType, iSkillNo |  |
| 6118 | S2C_INSERT_TO_SLOT_RES | `Process_SkillEquipResult` (InterfaceLayer_Skill.cpp) |  |  |
| 6119 | C2S_INSERT_TO_INVENTORY_REQ | `Process_FSSInsertToInventory` (CSkillShopProcessPacket.cpp) [server] | iKind, iOp, iSkillNo |  |
| 6120 | S2C_INSERT_TO_INVENTORY_RES |  |  |  |
| 6121 | C2S_UNIFORM_LIST_REQ | `Process_UniformList` (CItemshopProcessPacket.cpp) [server] | iPage |  |
| 6122 | S2C_UNIFORM_LIST_RES | `Process_UniformListRes` (InterfaceLayer_ManageUniform.cpp) | iPage, iItemNum, sUniform | `0xa60cd0:sub_A71A60` |
| 6123 | C2S_SET_USE_UNIFORM_REQ | `Process_SetUniform` (CItemshopProcessPacket.cpp) [server] | iOp, iItemIdx |  |
| 6124 | S2C_SET_USE_UNIFORM_RES | `Process_SetUseUniformRes` (InterfaceLayer_ManageUniform.cpp) | iSuccess, iItemIdx |  |
| 6151 | C2S_ENTER_RANKING_REQ | `Process_FSCEnterRakingPage` (CClubProcessPacket.cpp) [server] |  |  |
| 6152 | S2C_ENTER_RANKING_RES | `Process_EnterRanking` (InterfaceLayer_ClubList.cpp) | iLeague, iYear, iMonth |  |
| 6153 | C2S_TOTAL_RANKING_REQ | `Process_FSRTotalRankingList` (CRankProcessPacket.cpp) [server] | iGameMode, iType, iCategory, iPage |  |
| 6154 | S2C_TOTAL_RANKING_RES | `Process_RankList` (InterfaceLayer_Rank.cpp) | iRankType, m_iRankCategory, m_iRankPage, iNumRank, iGrade, iValue, szGameID[] |  |
| 6155 | C2S_CHANGE_RANK_COMMENT_REQ | `Process_FSRChangeComment` (CRankProcessPacket.cpp) [server] | iType, iCategory, szGameID, szComment |  |
| 6156 | S2C_CHANGE_RANK_COMMENT_RES |  |  |  |
| 6157 | C2S_USER_RANKING_REQ | `Process_FSRUserRaking` (CRankProcessPacket.cpp) [server] | iGameMode, iGameIDIndex, szGameID |  |
| 6158 | S2C_USER_RANKING_RES | `Process_RankerInfo` (InterfaceLayer_Rank.cpp) | iCode, iCharacterType, iFaceID, iItemNum, iItem, m_aSeasonRecord, m_aTotalRecord, m_RankerID[], szAlias[] |  |
| 6159 | C2S_EXIT_RANKING_REQ | `Process_FSRExitRankingPage` (CClubProcessPacket.cpp) [server] |  |  |
| 6160 | S2C_EXIT_RANKING_RES | `Process_ExitRanking` (InterfaceLayer_Rank.cpp) | iCode |  |
| 6161 | C2S_CLUB_RANK_LIST_REQ | `Process_FSClubRankList` (CClubProcessPacket.cpp) [server] |  |  |
| 6162 | S2C_CLUB_RANK_LIST_RES | `Process_ClubRankList` (InterfaceLayer_Rank.cpp) | iRankType, m_iRankCategory, m_iRankPage, iNumRank, iClubSerialNum, iClubMark, iGrade, iValue, iIsMyClub, szClubName[] |  |
| 6163 | C2S_CLUB_RANK_REQ | `Process_FSClubRank` (CClubProcessPacket.cpp) [server] |  |  |
| 6164 | S2C_CLUB_RANK_RES | `Process_ClubRank` (InterfaceLayer_Rank.cpp) | iClubSerialNum, iCharacterType, iFaceID, iItemNum, iItem, iClubUniformMark, iSeasonNum, m_aSeasonRecord, iTotalNum, m_aTotalRecord, m_RankerID[], m_szOpenClub[] |  |
| 6201 | C2S_CHARACTER_SLOT_INFO_REQ |  |  |  |
| 6205 | C2S_SELECT_GAMEMODE_REQ |  |  |  |

## 9. 大廳／聊天（3001–5202）

3xxx 為大廳、4xxx 為房間控制、5xxx 為聊天/公告。逐欄詳情在 [lobby_room.md](lobby_room.md) 與 [room_layer.md](room_layer.md)。

| ID | 官方名稱 | 官方 handler | payload | exe 分派 |
|---:|---|---|---|---|
| 3001 | C2S_REQ_ROOMLIST | `Process_FSLRequestRoomList` (CLobbyProcessPacket.cpp) [server] | iRoomType, iReadMode, iPage, iDir, iFindStartID |  |
| 3002 | S2C_ROOM_INFO | `Process_RoomList` (InterfaceLayer_Lobby.cpp) | iCode, iRoomType, iMode, m_iRoomPage, RoomInfo, iRoomID |  |
| 3003 | C2S_REQ_L_USERLIST | `Process_FSLRequestUserList` (CLobbyProcessPacket.cpp) [server] |  |  |
| 3004 | S2C_L_USER_INFO | `Process_UserList` (InterfaceLayer_Lobby.cpp) |  |  |
| 3005 | C2S_REQ_CREATE_ROOM | `Process_FSLCreateRoom` (CLobbyProcessPacket.cpp) [server] | iRoomType, RoomInfo, iRoomLv |  |
| 3006 | S2C_CREATE_ROOM_RESULT | `Process_RoomCreateResult` (InterfaceLayer_Lobby.cpp) | iResult |  |
| 3007 | C2S_REQ_JOIN_ROOM | `Process_FSLJoinRoom` (CLobbyProcessPacket.cpp) [server] | iRoomType, iMode, uRoomID |  |
| 3008 | S2C_JOIN_ROOM_RESULT | `Process_RoomJoinResult` (InterfaceLayer_Lobby.cpp) | iMode, iResult |  |
| 3012 | S2C_INVITE_USER | `Process_InviteUser` (InterfaceLayer_Lobby.cpp) | iType, iRoomID, iTeamID, swUserNum, aUserPosition, aUserLevel, szGameID[], szTeamName[] | `0xa60cd0:goto:LABEL_133` |
| 4001 | C2S_REQ_EXIT_ROOM | `Process_FSRExitRoom` (CRoomProcessPacket.cpp) [server] |  |  |
| 4002 | S2C_EXIT_ROOM_RESULT | `Process_RoomExit` (InterfaceLayer_Room.cpp) | iCode |  |
| 4003 | C2S_INVITE_USER | `Process_FSRInviteUser` (CRoomProcessPacket.cpp) [server] |  |  |
| 4005 | C2S_MAKE_USER_EXIT | `Process_FSRForceOutUser` (CRoomProcessPacket.cpp) [server] | szBannedUserID |  |
| 4006 | S2C_MAKE_USER_EXIT | `Process_BanUser` (InterfaceLayer_Room.cpp) | szGameID[] | `0xa60cd0:goto:LABEL_133` |
| 4010 | S2C_ROOM_INFO_IN_ROOM | `Process_RoomInfo` (InterfaceLayer_Room.cpp) | m_RoomInfo, pGameModeInfo, iParamNum, iFullCourt | `0xa60cd0:goto:LABEL_133` |
| 4014 | S2C_INVITE_RESULT | `Process_InviteResult` (InterfaceLayer_Room.cpp) | iMode, iRes, szUserID[] | `0xa60cd0:goto:LABEL_133` |
| 5001 | C2S_CHAT | `Process_FSLChat` (CLobbyProcessPacket.cpp) [server] | iType, szToGameID, iChatSize, szText |  |
| 5002 | S2C_CHAT | `Process_Chat` (InterfaceLayer_ClubList.cpp) | iType, iResult, iLen, szChat, szGameID[] | `0xa60cd0:sub_A68840` |
| 5202 | S2C_NOTICE | `Process_Notice` (InterfaceLayer_Channel.cpp) | iCode, iType, iPC |  |
