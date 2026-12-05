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
