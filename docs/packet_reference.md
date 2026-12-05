# 封包總表（Packet Reference）

本文件是 `FreeStyleU_DEVM.exe`（TW 2013-04-16）↔ 伺服器協議的**主索引**。
所有 ID 都由以下來源交叉確認：

- 官方 server `GameServer/FSGameCommon.h`、client `GameEx/PacketDef.h` 的 `#define`
- 官方 handler：`official_handlers.json`（server/client，只含**生效**的 `case`；被官方註解掉的另存 `official_handlers_dead.json`，在本表標為「(停用)」）
- exe 分派器：`dispatch_map_full.json`（全部 11 個已驗證分派器，含 `v -= base` 偏移還原）
- payload：`structs2.json`（官方 handler 的 `Read`/`Add` 欄位）

方向由官方名稱前綴（`C2S`/`S2C`/`C2H`/`H2C`）與 handler 所在檔案決定。

## 1. 統計

| 項目 | 數量 |
|---|---|
| 所有 ID（聯集） | 707 |
| 有官方名稱 | 431 |
| 有官方 server handler | 144 |
| 有官方 client handler | 196 |
| 僅有「停用」的 handler（官方註解掉 case） | server 14 / client 2 |
| 官方 header 裡被 `//` 註解掉的 `#define`（舊名，未計入聯集） | 7 個 |
| 有 exe 分派 | 431 |
| 有 payload 表 | 261 |

## 2. 完整 ID 表

`payload` 是**解析端**官方 handler 的 `Read` 欄位：
C→S 取 server handler（server 解析請求）、S→C 取 client handler（client 解析回包）。
（迴圈/條件展開；型別由 `structs2.json` 的 `types` 推斷。）
`exe compose` 是 exe 端 `sub_C6E600(<id>, len, buf)` 的呼叫點。

「(停用)」= 官方原始碼裡該 `case` 被 `//` 註解掉，handler 函式本體仍在。
payload 欄的「(handler body 停用)」= `case` 仍生效，但該 handler 的函式本體整段被 `/* */` 包住；伺服器收到後什麼都不做（例如 7061、8029）。
TW exe 有可能仍送出該封包（例如 7010/7020 遊戲層事件），但官方伺服器版本不處理，
因此欄位只作參考、不算進上面的 handler 統計。

| ID | 官方名稱 | 方向 | server handler | client handler | exe 分派 | payload | exe compose |
|---:|---|---|---|---|---|---|---|
| 0 | H2C_HOST_CONNECT | Host->C |  | `ProcessPacket_HostConnect` |  |  |  |
| 1000 | C2H_CHARACTER_INFO | C->Host |  | `Process_CharInfo` | `0xa4be60:sub_A4E430` | dword dwUserID, int nWithBall, SVector svStartPos |  |
| 1001 | C2H_CHARACTER_MOVE | C->Host |  | `ProcessPacket_CharacterMove` | `0xa4be60:sub_A4E620`<br>`0xa25300:sub_A1B370,sub_57B2B0,sub_581290,sub_549600,sub_B35720` | dword dwUserID, int nDir, float fRotate, SVector vecPos, dword dwBallHaveID |  |
| 1002 | C2H_CHARACTER_STOP | C->Host |  |  |  |  |  |
| 1003 | C2H_CHARACTER_PASSOUT, C2S_REQ_USERCERT | C->S | `Process_FSLogin` | `ProcessPacket_PassOut` | `0xa4be60:sub_A4ECB0`<br>`0xa25300:sub_A245B0,sub_A17310,sub_581290,goto:LABEL_198` | char szUserID, char szGameID, char szUKey, char szGameKey, char szLocalIPAddress, int iPCStation, BYTE bGroup, BYTE pbyGuidAckMsg | `005F5330` ((_BYTE *)v9 - v13)<br>`00623490` ((_BYTE *)v9 - v13)<br>`00636F30` ((_BYTE *)v10 - v14) |
| 1004 | C2H_CHARACTER_PASSIN, S2C_USERCERT_RESULT | S->C |  | `Process_UserCertResult` | `0xa4be60:sub_A4F3E0`<br>`0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_707910`<br>`0x642ec0:sub_649250`<br>`0xa28430:sub_A37FD0`<br>`0xa25300:sub_A24A60,sub_581290,goto:LABEL_198`<br>`0x5ece70:sub_5F0CD0` | int iErrorCode, int iBeginner |  |
| 1005 | C2H_CHARACTER_PUTBALL | C->Host |  | `Process_PutBall` (停用) |  |  |  |
| 1006 | C2H_CHARACTER_GETBALL | C->Host |  | `Process_GetBall` (停用) |  |  |  |
| 1007 | C2H_CHARACTER_SHOOT | C->Host |  | `ProcessPacket_Shoot` | `0xa4be60:sub_A4F950`<br>`0xa25300:sub_A1C150,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPosition, float fRotateTime, float fAniTime, int nIsGoal, int nSectorNum, int nCurveType, int nGoalPoint, int nNicePass |  |
| 1008 | C2H_CHARACTER_BLOCK | C->Host |  | `ProcessPacket_Block` | `0xa4be60:sub_A50180`<br>`0xa25300:sub_A1D820,sub_A17310,goto:LABEL_198` | dword dwUserID, dword dwDestUserID, int nSucess, SVector vecPosition, SVector vecBallPos, SVector vecBallVelocity, int nAfterAction |  |
| 1009 | C2H_CHARACTER_STEALIN | C->Host |  | `ProcessPacket_StealIn` | `0xa4be60:sub_A50C40`<br>`0xa25300:sub_A24DB0,sub_A17310,goto:LABEL_198` | dword dwUserID, dword dwDestUserID, int nSucess, SVector vecPos |  |
| 1010 | C2H_CHARACTER_STEALOUT | C->Host |  | `Process_StealOut` |  | dword dwUserID |  |
| 1011 | C2H_CHARACTER_REBOUND | C->Host |  | `ProcessPacket_Rebound` | `0xa4be60:sub_A512D0`<br>`0xa25300:sub_A1E4E0,sub_A17310,goto:LABEL_198` | dword dwUserID, int nSucess, SVector vecPos, SVector vecBallPos |  |
| 1012 | C2H_CHARACTER_DRIVEIN | C->Host |  | `ProcessPacket_DriveIn` | `0xa4be60:sub_A52810`<br>`0xa25300:sub_A20270,sub_581290,goto:LABEL_198` | dword dwUserID, dword dwDestUserID, SVector vecPos, int nHandIndex |  |
| 1013 | C2H_CHARACTER_CATCH, C2S_REQ_USERLOGIN | C->S |  | `ProcessPacket_Catch` | `0xa4be60:sub_A56980`<br>`0xa25300:sub_A1B970,sub_A17310,sub_549600` | dword dwUserID, int nSucess, SVector vecPos |  |
| 1014 | C2H_CHARACTER_SHOOTOUT, S2C_USERLOGIN_RESULT | S->C |  | `Process_UserLoginResult` |  | int iErrorCode, int iBeginner |  |
| 1015 | C2H_CHARACTER_HANDCHANGE | C->Host |  | `ProcessPacket_HandChange` | `0xa4be60:sub_A57590`<br>`0xa25300:sub_A25100,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPos |  |
| 1016 | C2H_CHARACTER_TIPIN | C->Host |  | `ProcessPacket_TipIn` | `0xa4be60:sub_A55C20`<br>`0xa25300:sub_A1F000,sub_549600` | dword dwUserID, int nSucess, SVector vecPos, float fAniTime, int nIsGoal, int nSectorNum, int nCurveType |  |
| 1017 | C2H_CHARACTER_TIPOUT | C->Host |  | `ProcessPacket_TipOut` | `0xa4be60:sub_A56210`<br>`0xa25300:sub_A1EA60,sub_A17310,goto:LABEL_198` | dword dwUserID, int nSucess, SVector vecPos, SVector vecBallVelocity, SVector vecBallPos, dword dwDestUserID |  |
| 1018 | C2H_CHARACTER_ALLYOOP | C->Host |  | `ProcessPacket_Allyoop` | `0xa4be60:sub_A51AC0`<br>`0xa25300:sub_A1FA00,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPos, float fAniTime, int nIsGoal, int nSectorNum, int nCurveType |  |
| 1019 | C2H_CHARACTER_CROSSOVER | C->Host |  | `ProcessPacket_CrossOver` | `0xa4be60:sub_A52CC0`<br>`0xa25300:sub_A1FEE0,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPos, dword dwDestUserID, int nHandIndex |  |
| 1020 | C2H_CHARACTER_CHECK | C->Host |  | `ProcessPacket_Check` | `0xa4be60:sub_A52FA0`<br>`0xa25300:sub_A20610,sub_A17310,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPos, float fRotate, int nDriveInIndex |  |
| 1021 | C2H_CHARACTER_COLLISION | C->Host |  | `ProcessPacket_Collsion` | `0xa4be60:sub_A556D0`<br>`0xa25300:sub_A20AF0,sub_581290,goto:LABEL_198` | dword dwUserID, dword dwDestUserID, SVector vecPos, SVector vecDestPos |  |
| 1022 | C2H_CHARACTER_SCREEN | C->Host |  | `ProcessPacket_Screen` | `0xa4be60:sub_A53220`<br>`0xa25300:sub_A20EE0,sub_581290,goto:LABEL_198` | dword dwUserID, dword dwDestUserID, SVector vecPos, float fRotate |  |
| 1023 | C2H_CHARACTER_FACEUP, C2S_REQ_USERCERT2 | C->S | `Process_FSLogin2` | `ProcessPacket_FaceUp` | `0xa4be60:sub_A534A0`<br>`0xa25300:sub_A21270,sub_581290,goto:LABEL_198` | char szUserID, char szGameID, char szUKey, char szGameKey, int iPCStation, char szLoginTime, short sGameMode | `005F5330` ((_BYTE *)v9 + 21 - v13)<br>`00623490` ((_BYTE *)v9 + 21 - v13)<br>`00636F30` ((_BYTE *)v10 + 2 - v14) |
| 1024 | C2H_CHARACTER_BOXOUT, S2C_USERCERT_RESULT2 | S->C |  | `Process_UserCertResult2` | `0xa4be60:sub_A536E0`<br>`0xa60cd0:sub_A71AC0`<br>`0xa28430:sub_A2A170`<br>`0xa25300:sub_A215E0,sub_581290,goto:LABEL_198`<br>`0x5eb290:sub_5F5E00,sub_5F2F70` | int iErrorCode |  |
| 1025 | C2H_CHARACTER_BACKDOWN | C->Host |  | `ProcessPacket_BackDown` | `0xa4be60:sub_A53B60`<br>`0xa25300:sub_A21CB0,sub_581290,goto:LABEL_198` | dword dwUserID, dword dwDestUserID, SVector vecPos |  |
| 1026 | C2H_CHARACTER_PASSREQ | C->Host |  | `ProcessPacket_PassReq` | `0xa4be60:sub_A54090`<br>`0xa25300:sub_A22300,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPos, float fRotate |  |
| 1027 | C2H_CHARACTER_PIVOT | C->Host |  | `ProcessPacket_Pivot` | `0xa4be60:sub_A542D0`<br>`0xa25300:sub_A22860,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPos, float fAniRatio |  |
| 1028 | C2H_CHARACTER_DOWN | C->Host |  | `ProcessPacket_Down` | `0xa4be60:sub_A4E9A0`<br>`0xa25300:sub_A1B640,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPos |  |
| 1029 | C2H_CHARACTER_BLOCK2 | C->Host |  | `ProcessPacket_Block2` | `0xa25300:sub_A1D3A0,sub_581290,goto:LABEL_198` | dword dwUserID, SVector vecPos |  |
| 1030 | C2H_CHARACTER_BLOCKRESULT | C->Host |  | `ProcessPacket_BlockResult` | `0xa25300:sub_A1C4F0,sub_581290,goto:LABEL_198` | dword dwUserID, int nSuccess, SVector vecBallPos, SVector vecBallVelocity |  |
| 1031 | C2H_CHARACTER_GOALINAFTER | C->Host |  | `ProcessPacket_GoalInAfter` | `0xa4be60:sub_A54CB0`<br>`0xa25300:sub_A23BE0,sub_581290,sub_549600` | dword dwUserID, SVector vecPos, int nAfterNum, int nAfterNumAdd | `005FC500` ((char *)&v9 - (char *)v8)<br>`00620B10` ((char *)&v9 - (char *)v8)<br>`00A71F70` ((char *)&v9 - (char *)v8) |
| 1032 | C2H_CHARACTER_BALLCLEAR | C->Host |  | `ProcessPacket_BallClear` | `0xa4be60:sub_A54FB0`<br>`0xa60cd0:sub_A71E80`<br>`0xa25300:sub_A23EA0,sub_581290,sub_5499F0`<br>`0x5eb290:sub_5F5D50,sub_5FC3C0` | dword dwUserID, int nTrue |  |
| 1033 | C2H_CHARACTER_POSINFO | C->Host |  | `ProcessPacket_PosInfo` | `0xa4be60:sub_A55090`<br>`0xa25300:sub_A240E0,sub_581290,sub_57B2B0,sub_541DC0` | dword dwUserID, SVector vecPos, float fRotate |  |
| 1034 | C2H_CHARACTER_SETSTATE | C->Host |  | `ProcessPacket_SetCharacterState` | `0xa4be60:sub_A55450`<br>`0xa25300:sub_A1C7D0,sub_57B2B0,sub_51FB60` | dword dwUserID, SVector vecPos, float fRotate, dword dwDestUserID |  |
| 1035 | C2H_BROADCAST_SOUND | C->Host |  | `ProcessPacket_BroadcastSound` | `0xa4be60:sub_A55250`<br>`0xa25300:sub_A1AFB0,sub_57B2B0,sub_51FA70` | dword dwUserID, int nSoundIndex |  |
| 1038 | — | ? |  |  | `0xa4be60:sub_A4CB90`<br>`0xa25300:sub_A1D1A0,sub_581290,goto:LABEL_198` |  |  |
| 1039 | — | ? |  |  | `0xa4be60:sub_A4C790`<br>`0xa25300:sub_A22560,sub_581290,goto:LABEL_198` |  |  |
| 1040 | — | ? |  |  | `0xa4be60:sub_A53920`<br>`0xa25300:sub_A21950,sub_581290,goto:LABEL_198` |  |  |
| 1041 | — | ? |  |  | `0xa4be60:sub_A57020`<br>`0xa25300:sub_A1BCA0,sub_549600` |  |  |
| 1042 | — | ? |  |  | `0xa4be60:sub_A54550`<br>`0xa25300:sub_A1DD10,sub_549600` |  |  |
| 1043 | — | ? |  |  | `0xa4be60:sub_A53E50`<br>`0xa25300:sub_A21FA0,sub_581290,goto:LABEL_198` |  |  |
| 1044 | — | ? |  |  | `0xa4be60:sub_A54A30`<br>`0xa25300:sub_A1E0C0,sub_581290` |  |  |
| 1045 | — | ? |  |  | `0xa4be60:sub_A547D0`<br>`0xa25300:sub_A1DE50,sub_581290,sub_549CA0,sub_438F20,sub_439170,sub_57B2B0,sub_582F20,sub_AC5D50,sub_42FF80,sub_560270,sub_55F230,sub_549D30,sub_5DEF40` |  |  |
| 1046 | — | ? |  |  | `0xa4be60:sub_A54900`<br>`0xa25300:sub_A38F80` |  |  |
| 1047 | — | ? |  |  | `0xa4be60:sub_A59970`<br>`0xa25300:sub_A41090` |  |  |
| 1050 | C2H_INPUT_SIGNAL | C->Host |  |  |  |  |  |
| 1060 | C2H_DASHDRIBBLE_INFO | C->Host |  | `ProcessPacket_DashDribble` | `0xa4be60:sub_A55330`<br>`0xa25300:sub_A1D010,sub_581290,sub_57B2B0,sub_47DAC0,sub_554580` | dword dwCharID, int nEventID, int nSuccess, float fRotate |  |
| 1101 | C2H_USER_LOGIN | C->Host |  | `ProcessPacket_UserLogin` | `0xa4be60:sub_A4DA90`<br>`0xa25300:sub_A30320` | dword dwUserID, dword dwTeamID, int nSize, unsigned char Buffer, int nIsHost, int nCharID, int nCharType, float fScale, int nItemCnt, int nItemNameSize, unsigned char Buffer2, int nWithBall, SVector vecStartPos |  |
| 1102 | C2H_USER_LOGOUT | C->Host |  | `ProcessPacket_UserLogout` | `0xa4be60:sub_A4E2A0`<br>`0xa25300:sub_A30B50` | dword dwUserID |  |
| 1103 | C2H_USER_REQUEST | C->Host |  | `ProcessPacket_UserRequest` | `0xa4be60:sub_A4DEE0`<br>`0xa25300:sub_A30BF0` | int nCount, dword dwUserID, dword dwTeamID, int nSize, unsigned char Buffer, int nIsHost, int nCharID, int nCharType, float fScale, int nItemCnt, int nItemNameSize, unsigned char Buffer2, int nWithBall, SVector vecStartPos |  |
| 1104 | C2H_WITHBALL_REQUEST | C->Host |  |  |  |  |  |
| 1105 | C2H_NETWORK_CHECK | C->Host |  |  |  |  |  |
| 1106 | H2C_NETWORK_CHECK_RES | Host->C |  |  |  |  |  |
| 1200 | C2H_BALL_BLOCK | C->Host |  | `Process_BallBlock` | `0xa4be60:sub_A572F0` | dword dwUserID, dword dwDestUserID, SVector vecStartPosition, SVector vecStartVelocity |  |
| 1201 | C2H_BALL_STEAL | C->Host |  |  |  |  |  |
| 1230 | — | ? |  |  | `0xa4be60:sub_A4CEE0` |  |  |
| 1240 | — | ? |  |  | `0xa4be60:sub_A4D080` |  |  |
| 1242 | — | ? |  |  | `0xa4be60:sub_A4D190`<br>`0xa25300:sub_A1F390,sub_57B2B0,sub_50CE50` |  |  |
| 1243 | — | ? |  |  | `0xa4be60:sub_A4D450` |  |  |
| 1244 | — | ? |  |  | `0xa4be60:sub_A4C900` |  |  |
| 1245 | — | ? |  |  | `0xa4be60:sub_A4CA70` |  |  |
| 1300 | — | ? |  |  | `0xa4be60:sub_A4D770`<br>`0xa25300:vtbl+244` |  |  |
| 1301 | — | ? |  |  | `0xa4be60:sub_A487C0` |  |  |
| 1304 | — | ? |  |  | `0xa4be60:sub_A4CFA0` |  |  |
| 1501 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_723EA0`<br>`0x642ec0:sub_657BC0`<br>`0xa28430:sub_A3D920`<br>`0x80d250:sub_841350`<br>`0x5eb290:sub_602840`<br>`0x5ece70:sub_602840`<br>`0x856660:sub_860F00`<br>`0x75c0f0:sub_767620` |  |  |
| 1502 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_602DA0` |  |  |
| 1503 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 2001 | H2C_CHARACTER_MOVE | Host->C |  |  |  |  |  |
| 3001 | C2S_REQ_ROOMLIST | C->S | `Process_FSLRequestRoomList` |  |  | int iRoomType, int iReadMode, int iPage, int iDir, int iFindStartID | `00713560` ((char *)(v9 + 1) - (char *)v11)<br>`00713B10` ((char *)(v9 + 1) - (char *)v12) |
| 3002 | S2C_ROOM_INFO | S->C |  | `Process_RoomList` | `0x6f4690:sub_709E00`<br>`0x642ec0:unknown_libname_220` | int iCode, int iRoomType, int iMode, int m_iRoomPage, SRoomInfo RoomInfo, int iRoomID |  |
| 3003 | C2S_REQ_L_USERLIST | C->S | `Process_FSLRequestUserList` |  |  |  | `0060A9C0` ((char *)&v2 - (char *)&v1)<br>`0060AD60` (0)<br>`006B1BC0` (v14 - (_BYTE *)v13) |
| 3004 | S2C_L_USER_INFO | S->C |  | `Process_UserList` | `0x6f4690:sub_5FFB60`<br>`0x642ec0:sub_644670`<br>`0x80d250:sub_5FFB60` |  |  |
| 3005 | C2S_REQ_CREATE_ROOM | C->S | `Process_FSLCreateRoom` |  |  | int iRoomType, SRoomInfo RoomInfo, int iRoomLv | `00655180` ((char *)&v6 - v5)<br>`007121C0` ((char *)(v7 + 1) - v8)<br>`007125E0` ((char *)&v9 - v8) |
| 3006 | S2C_CREATE_ROOM_RESULT | S->C |  | `Process_RoomCreateResult` | `0x6f4690:sub_707E00` | int iResult |  |
| 3007 | C2S_REQ_JOIN_ROOM | C->S | `Process_FSLJoinRoom` |  |  | int iRoomType, int iMode, UINT uRoomID | `00648920` ((char *)&v6 - (char *)v5)<br>`00648920` ((char *)&v11 - (char *)v10)<br>`0069F880` ((char *)&v12 - (char *)v9) |
| 3008 | S2C_JOIN_ROOM_RESULT | S->C |  | `Process_RoomJoinResult` | `0x6f4690:sub_7083E0`<br>`0xa28430:sub_A2D5E0` | int iMode, int iResult |  |
| 3012 | S2C_INVITE_USER | S->C |  | `Process_InviteUser` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_70CD10`<br>`0x642ec0:sub_64C6E0`<br>`0xa28430:sub_A2A170,vtbl+70` | int iType, int iRoomID, int iTeamID, short swUserNum, short aUserPosition, short aUserLevel, char szGameID[], char szTeamName[] |  |
| 3016 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3017 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3018 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3019 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3020 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3021 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3022 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3023 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3024 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3025 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3026 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3027 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3028 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3029 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3030 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3031 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3032 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3033 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3034 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3035 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3036 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3037 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3038 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3039 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3040 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3506 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_722EF0` |  |  |
| 3513 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 3514 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_70D480`<br>`0xa28430:vtbl+11,sub_5F7F20,sub_5ECE70`<br>`0x80d250:sub_840F60` |  |  |
| 3515 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A3DE30` |  |  |
| 4001 | C2S_REQ_EXIT_ROOM | C->S | `Process_FSRExitRoom` |  |  |  | `005E0FA0` ((char *)&v3 - (char *)v2)<br>`008043B0` ((char *)&v3 - (char *)v2)<br>`008123D0` ((char *)&v4 - (char *)v3) |
| 4002 | S2C_EXIT_ROOM_RESULT | S->C |  | `Process_RoomExit` | `0xa28430:sub_A2E430,vtbl+83`<br>`0x80d250:sub_81AE40` | int iCode |  |
| 4003 | C2S_INVITE_USER | C->S | `Process_FSRInviteUser` |  |  | int iMode, char szInviteUserID | `006B2D10` (&v9 - v8)<br>`00825E40` (v407 - (_BYTE *)v406)<br>`0082DBC0` (&v127 - (char *)v126) |
| 4005 | C2S_MAKE_USER_EXIT | C->S | `Process_FSRForceOutUser` |  |  | char szBannedUserID | `00830090` (&v4 - v3)<br>`00A86800` (&v4 - v3) |
| 4006 | S2C_MAKE_USER_EXIT | S->C |  | `Process_BanUser` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_8306A0` | char szGameID[] |  |
| 4010 | S2C_ROOM_INFO_IN_ROOM | S->C |  | `Process_RoomInfo` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_68E9F0,sub_B0CDE0`<br>`0x80d250:sub_812930` | SRoomInfo m_RoomInfo, ? pGameModeInfo, int iParamNum, int iFullCourt |  |
| 4014 | S2C_INVITE_RESULT | S->C |  | `Process_InviteResult` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_8239F0` | int iMode, int iRes, char szUserID[] |  |
| 4016 | — | ? |  |  | `0xa28430:sub_A2E430` |  |  |
| 4018 | — | ? |  |  | `0xa28430:sub_A2E2F0` |  |  |
| 4130 | — | ? |  |  | `0xa28430:sub_A382A0` |  |  |
| 4132 | — | ? |  |  | `0xa28430:sub_A383B0` |  |  |
| 5001 | C2S_CHAT | C->S | `Process_FSLChat` |  |  | int iType, char szToGameID, int iChatSize, char szText | `005E8D70` ((_BYTE *)v5 + v7 + 1 - (_BYTE *)&v8)<br>`0069C790` ((char *)&v7 - (char *)v6)<br>`006A2F30` ((_BYTE *)v8 + v11 + 1 - (_BYTE *)&v12) |
| 5002 | S2C_CHAT | S->C |  | `Process_Chat` | `0xa60cd0:sub_A68840`<br>`0x642ec0:sub_64B890`<br>`0xa28430:vtbl+66`<br>`0x80d250:sub_819DD0`<br>`0x856660:sub_85FF20`<br>`0x75c0f0:sub_75E640` | int iType, int iResult, int iLen, char szChat, char szGameID[] |  |
| 5014 | — | ? |  |  | `0xa4be60:sub_A58DE0` |  |  |
| 5015 | — | ? |  |  | `0xa4be60:sub_A58E00` |  |  |
| 5032 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A2F0A0`<br>`0x5ece70:sub_5F1FE0` |  |  |
| 5034 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5F6620` |  |  |
| 5042 | — | ? |  |  | `0xa28430:sub_A2ACC0` |  |  |
| 5046 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A2AD80`<br>`0x5ece70:sub_5F0990` |  |  |
| 5051 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5F0610` |  |  |
| 5201 | C2S_NOTICE_REQ | C->S | `Process_FSNoticeReq` |  |  |  | `006245F0` (0) |
| 5202 | S2C_NOTICE | S->C |  | `Process_Notice` | `0x6f4690:sub_70D1A0`<br>`0x642ec0:sub_64C070`<br>`0xa28430:vtbl+71`<br>`0x80d250:sub_813C60`<br>`0x5ece70:sub_5F1330` | int iCode, int iType, int iPC |  |
| 5314 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 5317 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_70D1A0` |  |  |
| 5552 | — | ? |  |  | `0xa60cd0:sub_A68700`<br>`0xa28430:sub_A37EE0`<br>`0x5ece70:sub_5E7E20` |  |  |
| 5562 | — | ? |  |  | `0xa60cd0:sub_A687F0`<br>`0xa28430:sub_A2F1A0`<br>`0x5ece70:sub_5F15E0` |  |  |
| 6003 | S2C_CHANGE_LOBBY_RES | S->C |  |  |  |  |  |
| 6004 | C2S_CHANGE_LOBBY_REQ | C->S | `Process_FSLChangeLobby` |  |  | int iLobbyID |  |
| 6005 | S2C_FS_USERRECORD_LIST | S->C |  |  |  |  |  |
| 6006 | C2S_FS_USERRECORD_LIST_REQ | C->S |  |  |  |  | `007120E0` ((char *)&v2 - (char *)&v1) |
| 6007 | S2C_FS_GAMESVR_LIST_RES | S->C |  | `Process_GameServerList` | `0xa60cd0:sub_A6C920` | int iNumGameServer, SServerInfo ServerInfo, SServerInfo ServerInfo[] |  |
| 6008 | C2S_FS_GAMESVR_LIST_REQ | C->S | `Process_FSRequestGameSvrList` |  |  | int iLeague | `006233C0` ((char *)&v3 - (char *)&v2)<br>`00631400` ((char *)&v3 - (char *)&v2) |
| 6009 | S2C_FS_GAMESVR_SELECT_RES | S->C |  | `Process_GameServerSelect` | `0xa60cd0:sub_A72440` | short sPort, char szGameID[], char szIPAddress[] |  |
| 6010 | C2S_FS_GAMESVR_SELECT_REQ | C->S | `Process_FSChooseGameSvr` |  |  | int iProcessID | `00623930` (v3 - (_BYTE *)v2)<br>`00623A30` (v4 - (_BYTE *)v3)<br>`00631E60` (v4 - (_BYTE *)v3) |
| 6011 | S2C_FS_AVATAR_SELECT_RES | S->C |  | `Process_CharacterList` | `0x6f4690:sub_70D5E0`<br>`0x642ec0:sub_64C070`<br>`0x856660:sub_859070`<br>`0x75c0f0:sub_75D610` | int iCode, int m_iIsChar, int m_iSlotType, int m_iCurSlotNum, int m_iTotalSlotNum, ? pGameIDInfo, int iItemNum, int iItem, ? pGameIDInfo[] |  |
| 6012 | C2S_FS_AVATAR_SELECT_REQ | C->S | `Process_FSChooseAvatarInfo` |  |  | int iDir | `006DB7A0` ((char *)&v3 - (char *)&v2)<br>`00714EF0` ((char *)&v3 - (char *)&v2)<br>`0074C180` ((char *)&v3 - (char *)&v2) |
| 6013 | S2C_FS_LOGINSVR_ERROR | S->C |  | `Process_LoginServerError` |  | int iCode |  |
| 6015 | S2C_FS_AVATAR_INFO_RES | S->C |  |  |  |  |  |
| 6016 | C2S_FS_AVATAR_INFO_REQ | C->S |  |  |  |  | `00711D60` ((char *)&v2 - (char *)&v1) |
| 6017 | S2C_TEAM_MEMBER_RES | S->C |  | `Process_RoomUserList` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_68E9F0,sub_B0BE80`<br>`0xa28430:sub_A2FC10,vtbl+82`<br>`0x80d250:sub_813C60` | int iCode, int iTeamID, ? pGameIDInfo, int iItemNum, int iItem, BYTE btObserver, int iChief, ? GameIDInfo[], char szGameID[] |  |
| 6018 | C2S_TEAM_MEMBER_REQ | C->S | `Process_FSRRequestTeamMemberList` |  |  |  | `00811900` ((char *)&v2 - (char *)&v1)<br>`00AAE060` ((char *)&v2 - (char *)&v1) |
| 6020 | C2S_TEAM_CHANGE_REQ | C->S | `Process_FSRRequestTeamChange` |  |  | int iDestTeamIdx | `008120C0` ((char *)&v3 - (char *)&v2) |
| 6021 | S2C_FS_CLUBMEMBER_CNT | S->C |  |  | `0x80d250:sub_80E3B0` |  |  |
| 6022 | C2S_READY_REQ | C->S | `Process_FSRRequestReady` |  |  |  | `00812240` ((char *)&v8 - (char *)&v7)<br>`008BC4A0` ((char *)&v3 - (char *)&v2)<br>`008CC5E0` ((char *)&v3 - (char *)&v2) |
| 6023 | S2C_READY_RES | S->C |  | `Process_ReadyResult` |  | int iErrorCode |  |
| 6024 | C2S_GAME_READY_OK_REQ, C2S_PLAY_READY_OK_REQ | C->S | `Process_FSGPlayReadyOk` |  |  |  | `00A2AF90` (0) |
| 6025 | S2C_GAMESTART_RES, S2C_STARTGAME_REQ | S->C |  | `Process_StartGame` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_818590` | int iErrorCode, unsigned short usPort, int iNetworkOption, char szIPAddress[] |  |
| 6026 | C2S_READYHOST_RES, C2S_READY_HOST_RES | C->S | `Process_FSLStartTraining` |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_80EEF0` | int iSuccess, char szIPAddress, unsigned short usPort |  |
| 6027 | S2C_READYHOST_REQ, S2C_READY_HOST_REQ | S->C |  | `Process_HostReadyReq` |  | unsigned char cReadChar, char szUserID, char szIPAddress, unsigned short usPort |  |
| 6028 | C2S_SCORE_ADD_REQ | C->S | `Process_FSGRequestScoreChange` |  |  | DWORD dwUserID, DWORD dwDeltaScore, int iShootSuccessTime | `00A489A0` ((char *)&v7 - (char *)v6) |
| 6029 | S2C_SCORE_ADD_RES | S->C |  |  |  |  | `00A2BCC0` ((char *)&v5 - (char *)&v4) |
| 6030 | S2C_INITIALGAME_REQ | S->C |  | `Process_LoadGame` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_68E9F0,sub_B0D6D0,sub_70FC30`<br>`0x642ec0:sub_64CA30`<br>`0xa28430:sub_A2FC10,vtbl+84`<br>`0x80d250:sub_816B00` | unsigned short usPort, int iNumUser, ? pGameIDInfo, int iWeight, char szIPAddress[], char szGameID[], char szAlias[] |  |
| 6031 | C2S_INITIALGAME_RES | C->S | `Process_FSGInitialGame` |  |  | int iSuccess | `006E9BA0` (v73 - (_BYTE *)&v72)<br>`008125D0` ((char *)&v3 - (char *)&v2)<br>`00AAE300` ((char *)&v3 - (char *)&v2) |
| 6032 | C2S_CHANGE_GAME_MODE_REQ | C->S | `Process_FSRChangeGameMode` |  |  | int iOp, SFSGameModeInfo GameModeInfo, int iParamIdx, int iParamValue | `008126A0` ((char *)&v3 - (char *)v2)<br>`008127A0` ((char *)&v5 - (char *)v4)<br>`00A955D0` ((char *)&v5 - (char *)v4) |
| 6033 | S2C_CHANGE_GAME_MODE_RES | S->C |  | `Process_GameModeChange` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_819BF0` | int iCode, int iGameMode, int iParamNum, ? pGameModeInfo, int iFullCourt |  |
| 6034 | C2S_ROOM_INFO_IN_ROOM_REQ | C->S | `Process_FSRRequestRoomInfoInRoom` |  |  |  | `00811E20` ((char *)&v2 - (char *)&v1)<br>`00AACCD0` ((char *)&v2 - (char *)&v1) |
| 6036 | S2C_ATTENTION_PLAYER | S->C |  | `Process_HotPlayer` | `0xa28430:vtbl+108` | int iCode, int iType, int iCategory, int iRank, char szGameID[] |  |
| 6037 | S2C_CONNECT_HOST_REQ | S->C |  | `Process_ConnectToHost` |  |  (handler body 停用) |  |
| 6038 | C2S_USER_INFO_REQ | C->S | `Process_FSLRequestUserInfo` |  |  | short sType, char szGameID, BYTE bGroup, short sRankType | `0045A560` (v6 - (char *)&v7)<br>`00469980` (v6 - (char *)&v7)<br>`00639D30` (v6 - (char *)&v7) |
| 6039 | S2C_USER_INFO_RES | S->C |  | `Process_UserInfo` | `0xa60cd0:sub_A6C560`<br>`0x6f4690:sub_7188B0`<br>`0x642ec0:sub_64C520`<br>`0x80d250:sub_81B900`<br>`0x856660:sub_85F320`<br>`0x75c0f0:sub_766CF0` | BYTE btOk |  |
| 6040 | C2S_CHANGE_COURT_REQ | C->S | `Process_FSRChangeGameCourt` |  |  | int iDir | `0082DAF0` ((char *)&v3 - (char *)&v2) |
| 6041 | S2C_CHANGE_COURT_RES | S->C |  | `Process_CourtChange` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_6F74F0`<br>`0x80d250:sub_81BAC0` | int iCourtIndex |  |
| 6042 | C2S_UDP_RESPONSE_RES | C->S | `Process_FSRUDPCheckResponse` |  |  | int iType, int iResTime, float fFrmCnt, char szGameID |  |
| 6043 | S2C_UDP_RESPONSE_REQ | S->C |  |  |  |  |  |
| 6044 | C2S_ROOM_MEMBER_REQ | C->S | `Process_FSLRoomMemberList` |  |  | int iMode, int iRoomID | `00646280` ((char *)&v4 - (char *)v3)<br>`00713470` ((char *)&v4 - (char *)v3) |
| 6045 | S2C_ROOM_MEMBER_RES | S->C |  | `Process_RoomView` | `0x6f4690:sub_70B630`<br>`0x642ec0:sub_64ACF0` |  |  |
| 6046 | C2S_GAMESTART_PAUSE_REQ | C->S | `Process_FSRRequestGameStartPause` |  |  |  | `00812240` ((char *)&v3 - (char *)&v2)<br>`00AADED0` ((char *)&v3 - (char *)&v2) |
| 6047 | S2C_GAMESTART_PAUSE_REQ, S2C_GAMESTART_PAUSE_RES | S->C |  | `Process_PauseGame` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_819600` | int iTeam |  |
| 6048 | C2S_USER_IPADDRESS_RES | C->S | `Process_FSRUserIPAddress` |  |  | char szIPFromAddressHost, USHORT iIPFromPortHost, char szIPFromAddressClient, USHORT iIPFromPortClient, char szIPLocalAddressHost, USHORT iIPLocalPortHost, char szIPLocalAddressClient, USHORT iIPLocalPortClient |  |
| 6049 | S2C_USER_IPADDRESS_REQ | S->C |  | `Process_UDPAddrCheck` |  | int iNetworkCode, SAddrInfo m_addrUDPRelayServer, SAddrInfo m_addrUDPRelayServer[] |  |
| 6050 | C2S_ROOM_IPADDRESS_RES, S2C_ROOM_IPADDRESS_RES | S->C |  | `Process_NetworkCheck` |  | int iNum, SAddrInfo addr1, SAddrInfo addr2, SAddrInfo addr3, SAddrInfo addr4, char szGameID[], SAddrInfo addr1[], SAddrInfo addr2[], SAddrInfo addr3[], SAddrInfo addr4[] |  |
| 6052 | C2S_GAMESTART_FAIL, C2S_GAME_START_FAIL_REQ | C->S | `Process_FSGGameStartFail` |  |  |  |  |
| 6053 | C2S_CHANGE_ROOM_PASS_REQ | C->S | `Process_FSRChanageRoomPassword` |  |  | char szPassWord | `0081BD40` ((_BYTE *)v175 - v177)<br>`00A95C90` (v254 - v253) |
| 6054 | S2C_CHANGE_ROOM_PASS_RES | S->C |  | `Process_ChangeRoomPass` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_836CC0` | char szPassword[] |  |
| 6055 | C2S_CHANGE_POSITION_REQ | C->S | `Process_FSTChangeUserPosition` |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_80EB90` | short sSlotNumber, short sNewPosition |  |
| 6056 | S2C_CHANGE_POSITION_RES | S->C |  | `Process_ChangePosition` | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5ECBA0` | short stSlotNum, short stPos |  |
| 6057 | S2C_CHANGE_POSITION_SLOTNUM_REQ | S->C |  | `Process_ChangePosSlotNum` | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EC5E0` | short stUserNum, short stNewSlotNum, char szGameID[] |  |
| 6058 | C2S_GAME_START_HALFTIME_REQ | C->S | `Process_FSRGameStartHalfTime` |  |  |  | `007F7BF0` (0) |
| 6059 | S2C_GAME_START_HALFTIME_REQ, S2C_GAME_START_HALFTIME_RES | S->C |  | `Process_GameStartHalftimeRes` | `0xa28430:sub_A2FC10` | BYTE byStatus |  |
| 6060 | S2C_GAME_START_HALFTIME_NOW_REQ, S2C_GAME_START_HALFTIME_NOW_RES | S->C |  | `ProcessTCPPacket_NextQuarterStart` | `0xa28430:sub_A2A0A0,vtbl+75` |  |  |
| 6061 | C2S_ENTER_ITEMPAGE_REQ | C->S | `Process_FSIEnterItemPage` |  |  |  | `00457080` ((char *)&v109 - (char *)&v108)<br>`00457080` ((char *)&v76 - (char *)&v75)<br>`00463520` (v124 - (_BYTE *)&v123) |
| 6062 | S2C_ENTER_ITEMPAGE_RES | S->C |  | `Process_EnterItem` | `0x6f4690:sub_70B860`<br>`0x642ec0:sub_64AF20`<br>`0x856660:sub_8595E0`<br>`0x75c0f0:sub_75F0D0` | int iCode, int iCategory |  |
| 6063 | C2S_EXIT_ITEMPAGE_REQ | C->S | `Process_FSIExitItemPage` |  |  |  | `006DB870` ((char *)&v2 - (char *)&v1)<br>`0074C250` ((char *)&v2 - (char *)&v1)<br>`00AF9340` ((char *)&v2 - (char *)&v1) |
| 6064 | S2C_EXIT_ITEMPAGE_RES | S->C |  | `Process_ExitItem` |  | int iCode |  |
| 6065 | C2S_USERITEM_LIST_REQ | C->S | `Process_FSIUserItemList` |  |  | int iCategory, int iPage | `006BCD20` (v226 - (_BYTE *)v225)<br>`00725140` ((char *)&v7 - v6)<br>`0074C040` ((char *)&v4 - (char *)v3) |
| 6066 | S2C_USERITEM_LIST_RES | S->C |  | `Process_UserItemList` |  | dword m_iItemKind, int m_iPage, int iItemNum, SMyItem MyItem |  |
| 6067 | C2S_SHOPITEM_LIST_REQ | C->S | `Process_FSIShopItemList` |  |  | int iKind, int iCategory, int iPage | `00643C50` ((char *)&v5 - (char *)v4)<br>`006DB690` ((char *)&v5 - (char *)v4)<br>`00711C50` ((char *)&v5 - (char *)v4) |
| 6068 | S2C_SHOPITEM_LIST_RES | S->C |  | `Process_ShopItemList` | `0x6f4690:sub_718D10`<br>`0x642ec0:sub_643D60` | int m_iSex, dword m_iItemKind, int m_iPage, int iItemNum, int iSlotNo, int aiItemCode, int iSellType, int iBuyPrice, int iIsNew, int iIsInMyItem, int iLevel, int iPropertyKind, BYTE btPCBang, int iSellOut, int iItemKind |  |
| 6069 | C2S_ITEM_SELECT_REQ | C->S | `Process_FSIItemSelect` |  |  | int iItemNum, int iOp, int iItemIndex, int iSelectParam0, int iSelectParam1, int iSelectParam2, int iSelectParam3, int iLvCondition, char recvID, char title, short textLen, char text, BYTE szSSN2 | `0045AF10` ((char *)&v3 - (char *)v2)<br>`004658E0` (v14 - (_BYTE *)v13)<br>`004798E0` ((char *)&v9 - (char *)v8) |
| 6070 | S2C_ITEM_SELECT_RES | S->C |  | `Process_ItemSelect` |  | int iOPCode, int iSuccess, int iItem, int iPointBonus, int iOPCodeNext |  |
| 6071 | S2C_AVATAR_FEATURE_RES | S->C |  |  |  |  |  |
| 6073 | C2S_RESET_FEATURE_REQ | C->S | `Process_FSIResetFeature` |  |  |  | `00456890` ((char *)&v22 - (char *)&v21)<br>`00462BE0` ((char *)&v29 - (char *)&v28)<br>`006D0820` ((char *)&v125 - (char *)&v124) |
| 6075 | C2S_AVATAR_SELECT_INITEM_REQ | C->S | `Process_FSIAvatarSelectInItem` (停用) |  |  |  |  |
| 6076 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_817690` |  |  |
| 6077 | S2C_MONEY_CHANGE_RES | S->C |  | `Process_MoneyChange` | `0xa60cd0:sub_A65CA0`<br>`0x6f4690:sub_71A0B0`<br>`0x642ec0:sub_64E670`<br>`0x5ece70:sub_5F5110`<br>`0x856660:sub_858CE0`<br>`0x75c0f0:sub_75D540` | int iCode, int iCoin, int iPoint |  |
| 6078 | C2S_CASH_INFO_REQ | C->S | `Process_FSCashInfo` |  |  |  | `005F5210` ((char *)&v5 - (char *)&v4) |
| 6079 | C2S_SHOPITEM_SELECT_REQ | C->S | `Process_FSIShopItemSelect` |  |  | int iOp, int iItemCode | `006CA430` ((char *)&v107 - (char *)v106)<br>`006DCC60` (v48 - (_BYTE *)v47)<br>`00AF27B0` ((char *)&v71 - (char *)v70) |
| 6080 | S2C_SHOPITEM_SELECT_RES | S->C |  | `Process_ShopItemSelect` |  | int iOpCode |  |
| 6081 | C2S_GOBACK_CHANNEL_PAGE_REQ, C2S_LOGOUT_REQ | C->S | `Process_FSLDeleteUserLocation` |  |  |  | `005E9510` ((char *)&v5 - (char *)&v4) |
| 6082 | S2C_GOBACK_CHANNEL_PAGE_RES, S2C_LOGOUT_RES | S->C |  | `Process_EnterLobby` | `0xa60cd0:sub_A72F90`<br>`0xa28430:sub_A2A0A0`<br>`0x5eb290:sub_5FC7E0,sub_5FC230,sub_5F5E00,sub_5F2D40` |  |  |
| 6083 | C2S_CHECK_ALIVE_REQ, S2C_TCP_CONNECT_READY_REQ | S->C | `Process_FSCheckAlive` | `Process_TCPConnectReady` |  | int iCode, char szGameID[], char szIPAddress[] |  |
| 6084 | C2S_TCP_CONNECT_READY_RES | C->S | `Process_FSRRequestTCPReady` |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_70BE00`<br>`0xa28430:sub_A3D320`<br>`0x80d250:sub_823BA0`<br>`0x5ece70:vtbl[49`<br>`0x856660:sub_859B60`<br>`0x75c0f0:sub_75F650` | int iType |  |
| 6085 | C2S_GAME_START_OK_REQ | C->S | `Process_FSGPlayStartOK` |  |  | int iShootSeed | `00A48800` ((char *)&v3 - (char *)&v2) |
| 6086 | S2C_GAME_BONUS_NOTICE_REQ | S->C |  | `ProcessTCPPacket__HSQueryMsgFromServer` | `0xa28430:sub_445920,sub_58BC10` |  |  |
| 6087 | S2C_UNIFORM_ENABLE | S->C |  | `Process_UniformEnable` | `0x80d250:sub_823BA0` | int iEnable |  |
| 6089 | C2S_SELECT_UNIFORM_REQ | C->S | `Process_FSClubSelectUniform` |  |  | int iType | `0083B7C0` ((char *)&v4 - (char *)&v3) |
| 6090 | S2C_SELECT_UNIFORM_RES, S2S_SELECT_UNIFORM_RES | S->C |  | `Process_SelectUniform` | `0x80d250:sub_823C00` | int iUniformType |  |
| 6091 | C2S_SELECT_CHAT_TAB_REQ | C->S | `Process_FSLChatMode` |  |  | int iMode |  |
| 6093 | S2C_LOADGAME_REQ | S->C |  |  |  |  | `007BF320` (&v5 - v4) |
| 6094 | C2S_SEND_CHARACTER_CHECK_REQ | C->S | `Process_CheckOldCharacter` |  |  | char szGameID |  |
| 6095 | S2C_SEND_CHARACTER_CHECK_RES | S->C |  |  |  |  | `0045F6D0` (0)<br>`006C7E90` (0) |
| 6101 | C2S_ENTER_SKILLPAGE_REQ | C->S | `Process_FSSEnterSkillPage` |  |  |  | `00457080` ((char *)&v114 - (char *)&v113)<br>`00457080` ((char *)&v104 - (char *)&v103)<br>`00463520` ((char *)&v109 - (char *)&v108) |
| 6102 | S2C_ENTER_SKILLPAGE_RES | S->C |  | `Process_EnterSkill` | `0x6f4690:sub_70BE00`<br>`0x642ec0:sub_64B440`<br>`0x856660:sub_859B60`<br>`0x75c0f0:sub_75F650` | int iCode |  |
| 6103 | C2S_EXIT_SKILLPAGE_REQ | C->S | `Process_FSSExitSkillPage` |  |  |  | `00763C20` ((char *)&v2 - (char *)&v1)<br>`0085A560` ((char *)&v3 - (char *)&v2) |
| 6104 | S2C_EXIT_SKILLPAGE_RES | S->C |  | `Process_ExitSkill` | `0x856660:sub_857580`<br>`0x75c0f0:sub_75D410` | int iCode |  |
| 6105 | C2S_SKILL_LIST_REQ | C->S | `Process_FSSSkillList` |  |  | int iCategory, int iPage | `0085A640` ((char *)&v4 - (char *)v3) |
| 6106 | S2C_SKILL_LIST_RES | S->C |  | `Process_SkillList` | `0x856660:sub_8576F0` | int m_iCategory, int m_iPage, int iSkillNum, SSkillShopSlot SkillSlot, int iStatNum, SSkillStat SkillStat, int iLevelNum, SSkillLevel SkillLevel |  |
| 6107 | C2S_BUY_SKILL_REQ | C->S | `Process_FSSBuySkill` |  |  | int iCategory, int iTrainingNo, int iSellType, int iSkillNo, int iFreestyleNo | `0085A730` ((char *)&v5 - (char *)v4) |
| 6108 | S2C_BUY_SKILL_RES | S->C |  | `Process_BuySkill` | `0x856660:sub_858540` | int iCode, int iSkillKind, int iSkillIndex, int iPointBonus, int iPrevSkillIndex |  |
| 6110 | S2C_STAT_CHANGE_REQ | S->C |  | `Process_StatInfo` | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A2A7F0`<br>`0x5ece70:sub_5F4120`<br>`0x856660:sub_859050` | int iSkillParam1, int iSkillParam2, ? pGameIDInfo, ? pGameIDInfo[] |  |
| 6112 | C2S_AVATAR_SELECT_INSKILL_REQ | C->S |  |  |  |  |  |
| 6113 | C2S_USER_SKILL_INVENTORY_REQ | C->S | `Process_FSSSkillInventoryList` |  |  | int iType | `00763D00` ((char *)&v3 - (char *)&v2)<br>`0085A840` (0) |
| 6114 | S2C_USER_SKILL_INVENTORY_RES | S->C |  | `Process_MySkillList` | `0x75c0f0:sub_75F860` | int iNum, SSkillSlot SkillSlot |  |
| 6115 | C2S_USER_SKILL_SLOT_REQ | C->S | `Process_FSSSkillSlotList` |  |  | int iType | `00763DD0` ((char *)&v3 - (char *)&v2)<br>`007AE380` ((char *)&v91 - (char *)&v90)<br>`0085A8F0` (0) |
| 6116 | S2C_USER_SKILL_SLOT_RES | S->C |  | `Process_GameSkillList` | `0x75c0f0:sub_762260` | int iMaxSlotNum, short stPeriod, short stPeriod2, int iNum, SSkillSlot m_aGameSkillSlot |  |
| 6117 | C2S_INSERT_TO_SLOT_REQ | C->S | `Process_FSSInsertToSlot` |  |  | int iType, int iSkillNo | `00766960` ((char *)&v4 - (char *)&v3) |
| 6118 | S2C_INSERT_TO_SLOT_RES | S->C |  | `Process_SkillEquipResult` | `0x75c0f0:sub_763580` | int iSuccess, int iSkillKind, int iSkillIndex, int iPrevSkillIndex |  |
| 6119 | C2S_INSERT_TO_INVENTORY_REQ | C->S | `Process_FSSInsertToInventory` |  |  | int iKind, int iOp, int iSkillNo | `00766A90` ((char *)&v9 - (char *)v8)<br>`00766A90` ((char *)&v3 - (char *)v2) |
| 6120 | S2C_INSERT_TO_INVENTORY_RES | S->C |  |  |  |  |  |
| 6121 | C2S_UNIFORM_LIST_REQ | C->S | `Process_UniformList` |  |  | int iPage | `005E9130` (0)<br>`00A72440` (0) |
| 6122 | S2C_UNIFORM_LIST_RES | S->C |  | `Process_UniformListRes` | `0xa60cd0:sub_A71A60`<br>`0x80d250:sub_80EF80` | int iPage, int iItemNum, SUniform sUniform |  |
| 6123 | C2S_SET_USE_UNIFORM_REQ | C->S | `Process_SetUniform` |  |  | int iOp, int iItemIdx | `00751F10` (&v12 - v11) |
| 6124 | S2C_SET_USE_UNIFORM_RES | S->C |  | `Process_SetUseUniformRes` |  | int iSuccess, int iItemIdx |  |
| 6132 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83BDF0` |  |  |
| 6140 | — | ? |  |  | `0xa60cd0:sub_A65D30` |  |  |
| 6142 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_81ADD0` |  |  |
| 6144 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83C210` |  |  |
| 6146 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83BC90` |  |  |
| 6151 | C2S_ENTER_RANKING_REQ | C->S | `Process_FSCEnterRakingPage` |  |  |  | `00457080` ((char *)&v86 - (char *)&v85)<br>`00463520` ((char *)&v87 - (char *)&v86)<br>`0063AEC0` ((char *)&v49 - (char *)&v48) |
| 6152 | S2C_ENTER_RANKING_RES | S->C |  | `Process_EnterRanking` | `0x6f4690:sub_70B6E0`<br>`0x642ec0:sub_64ADC0`<br>`0x856660:sub_85A080`<br>`0x75c0f0:sub_75FEE0` | int iLeague, int iYear, int iMonth |  |
| 6153 | C2S_TOTAL_RANKING_REQ | C->S | `Process_FSRTotalRankingList` |  |  | int iGameMode, int iType, int iCategory, int iPage | `007DEBA0` ((char *)&v4 - (char *)v3)<br>`007E0390` ((char *)&v4 - (char *)v3)<br>`007E2000` ((char *)&v4 - (char *)v3) |
| 6154 | S2C_TOTAL_RANKING_RES | S->C |  | `Process_RankList` |  | int iRankType, int m_iRankCategory, int m_iRankPage, int iNumRank, int iGrade, int iValue, char szGameID[] |  |
| 6155 | C2S_CHANGE_RANK_COMMENT_REQ | C->S | `Process_FSRChangeComment` (停用) |  |  |  |  |
| 6156 | S2C_CHANGE_RANK_COMMENT_RES | S->C |  |  |  |  |  |
| 6157 | C2S_USER_RANKING_REQ | C->S | `Process_FSRUserRaking` |  |  | int iGameMode, int iGameIDIndex, char szGameID | `007D4F70` (&v3 - (char *)v2)<br>`007DED10` (&v4 - (char *)v3)<br>`007E0500` (&v4 - (char *)v3) |
| 6158 | S2C_USER_RANKING_RES | S->C |  | `Process_RankerInfo` |  | int iCode, int iCharacterType, int iFaceID, int iItemNum, int iItem, int m_aSeasonRecord, int m_aTotalRecord, char m_RankerID[], char szAlias[] |  |
| 6159 | C2S_EXIT_RANKING_REQ | C->S | `Process_FSRExitRankingPage` |  |  |  | `007D4E90` ((char *)&v2 - (char *)&v1) |
| 6160 | S2C_EXIT_RANKING_RES | S->C |  | `Process_ExitRanking` |  | int iCode |  |
| 6161 | C2S_CLUB_RANK_LIST_REQ | C->S | `Process_FSClubRankList` |  |  | int iType, int iCategory, int iPage | `007D9860` ((char *)&v5 - (char *)v4) |
| 6162 | S2C_CLUB_RANK_LIST_RES | S->C |  | `Process_ClubRankList` |  | int iRankType, int m_iRankCategory, int m_iRankPage, int iNumRank, int iClubSerialNum, int iClubMark, int iGrade, int iValue, int iIsMyClub, char szClubName[] |  |
| 6163 | C2S_CLUB_RANK_REQ | C->S | `Process_FSClubRank` |  |  | char szClubName | `007D9950` (v3 - v2) |
| 6164 | S2C_CLUB_RANK_RES | S->C |  | `Process_ClubRank` |  | int iClubSerialNum, int iCharacterType, int iFaceID, int iItemNum, int iItem, int iClubUniformMark, int iSeasonNum, int m_aSeasonRecord, int iTotalNum, int m_aTotalRecord, char m_RankerID[], char m_szOpenClub[] |  |
| 6171 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 6172 | — | ? |  |  | `0x6f4690:sub_71B940`<br>`0x642ec0:sub_64F520`<br>`0xa28430:sub_A3D3C0,vtbl+73`<br>`0x80d250:sub_821FC0`<br>`0x856660:sub_85A380`<br>`0x75c0f0:sub_767030` |  |  |
| 6186 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_81AA60` |  |  |
| 6199 | — | ? |  |  | `0xa28430:sub_A3DFC0`<br>`0x80d250:sub_842490` |  |  |
| 6201 | C2S_CHARACTER_SLOT_INFO_REQ | C->S | `Process_FSCharacterSlotInfo` |  |  | int iType | `00663280` ((char *)&v60 - (char *)v59)<br>`00671560` ((char *)&v15 - (char *)v14)<br>`00672A00` ((char *)&v69 - (char *)v68) |
| 6202 | S2C_CHARACTER_SLOT_INFO_RES | S->C |  |  |  |  |  |
| 6203 | C2S_BUY_CHARACTER_SLOT_REQ | C->S |  |  |  |  |  |
| 6204 | S2C_BUY_CHARACTER_SLOT_RES | S->C |  |  |  |  |  |
| 6205 | C2S_SELECT_GAMEMODE_REQ | C->S | `Process_FSSelectGameMode` |  |  | short sMode | `00623E10` ((char *)&v3 - (char *)&v2)<br>`0079DD80` ((char *)&v6 - (char *)&v5)<br>`0079DD80` (v14 - (_BYTE *)&v13) |
| 6206 | S2C_SELECT_GAMEMODE_RES | S->C |  | `Process_SelectGameMode` |  | short swMode, short swSuccess |  |
| 6220 | — | ? |  |  | `0x6f4690:sub_6F7560`<br>`0x642ec0:sub_64E710`<br>`0xa28430:sub_A3D3C0`<br>`0x5eb290:sub_5ECC80`<br>`0x856660:sub_858FF0` |  |  |
| 6222 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_5FBBC0,vtbl+11`<br>`0x5eb290:sub_5FBBC0` |  |  |
| 6251 | S2C_CHANNEL_TYPE | S->C |  | `Process_ChannelType` |  | short swType, short swMode |  |
| 6300 | S2C_FRIEND_LIST, S2C_FRIEND_LIST_RES | S->C |  | `Process_FriendList` | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5FC870` | BYTE btNumFriend, ? sGameFriendInfo, ? sGameFriendInfo[] |  |
| 6301 | S2C_PAPER_LIST, S2C_PAPER_LIST_RES | S->C |  | `Process_PaperList` | `0xa60cd0:sub_A73C50`<br>`0x642ec0:sub_64FDB0` | BYTE btPaperNum, BYTE btIndex, BYTE btIsCheck, DWORD dwDate, char szSendID[], char szMsgTitle[] |  |
| 6302 | S2C_PRESENT_LIST, S2C_PRESENT_LIST_RES | S->C |  | `Process_PresentList` | `0xa60cd0:sub_A73E00`<br>`0x6f4690:sub_71E030`<br>`0x642ec0:sub_650170` | BYTE btPresentNum, BYTE btIndex, BYTE btIsCheck, DWORD dwDate, char szSendID[], char szTitle[] |  |
| 6305 | C2S_PAPER_INFO_REQ | C->S | `Process_PaperInfoReq` |  |  | BYTE index | `007B0350` (v71 - &v70) |
| 6306 | S2C_PAPER_INFO_RES | S->C |  | `Process_PaperInfo` | `0x6f4690:sub_71D6D0`<br>`0x642ec0:sub_650360`<br>`0x80d250:sub_822FB0`<br>`0x856660:sub_85F4E0`<br>`0x75c0f0:sub_75DC00` |  |  |
| 6307 | C2S_PRESENT_INFO_REQ | C->S | `Process_PresentInfoReq` |  |  | BYTE index | `007AB0D0` (v169 - &v168)<br>`007AE380` (v172 - &v171)<br>`007AE380` (v182 - &v181) |
| 6308 | S2C_PRESENT_INFO_RES | S->C |  | `Process_PresentInfo` | `0x6f4690:sub_71E220`<br>`0x642ec0:sub_650D20`<br>`0x80d250:sub_823930`<br>`0x856660:sub_85FE60`<br>`0x75c0f0:sub_75E580` |  |  |
| 6309 | C2S_ACCEPT_PRESENT, C2S_ACCEPT_PRESENT_REQ | C->S | `Process_AcceptPresent` |  |  | BYTE index | `007AE380` (v106 - &v105) |
| 6310 | C2S_SEND_PAPER, C2S_SEND_PAPER_REQ | C->S | `Process_SendPaper` |  |  | char recvID, char title, short textLen, char text | `0065C2F0` ((_BYTE *)v37 - v42)<br>`00732EC0` ((_BYTE *)v37 - v42)<br>`007B6E10` (&v53[v55 + 1] - v52) |
| 6311 | S2C_SEND_PAPER, S2C_SEND_PAPER_RES | S->C |  | `Process_SendPaperRes` | `0xa60cd0:sub_A65C40`<br>`0x6f4690:sub_71DB70`<br>`0x642ec0:sub_650820`<br>`0x80d250:sub_823470`<br>`0x856660:sub_85F9A0`<br>`0x75c0f0:sub_75E0C0` |  |  |
| 6314 | S2C_RECV_PAPER, S2C_RECV_PAPER_RES | S->C |  | `Process_ReceivePaper` | `0x6f4690:sub_71DBD0`<br>`0x642ec0:sub_650880`<br>`0xa28430:sub_A3E550`<br>`0x80d250:sub_8234D0`<br>`0x856660:sub_85FA00`<br>`0x75c0f0:sub_75E120` | BYTE btIndex, DWORD dwDate, char szSenderID[], char szTitle[] |  |
| 6315 | S2C_RECV_PRESENT, S2C_RECV_PRESENT_RES | S->C |  | `Process_ReceivePresent` | `0xa28430:sub_A3E790`<br>`0x5ece70:sub_5EEA30` | BYTE btIndex, DWORD dwDate, char szSenderID[], char szTitle[] |  |
| 6316 | C2S_DEL_PAPER_REQ | C->S | `Process_DelPaperOrPresent` |  |  | BYTE Opcode, BYTE indexCnt, BYTE index | `007AB0D0` ((_BYTE *)v154 - v156)<br>`007AE380` ((_BYTE *)v146 - &v148)<br>`007AE380` ((_BYTE *)v124 - v126) |
| 6317 | S2C_DEL_PAPER_RES | S->C |  | `Process_DeletePaper` | `0x6f4690:sub_71E280`<br>`0x642ec0:sub_650D80`<br>`0x80d250:sub_823990`<br>`0x856660:sub_85FEC0`<br>`0x75c0f0:sub_75E5E0` |  |  |
| 6320 | C2S_MSG_TO_ALLFRIEND, C2S_MSG_TO_ALLFRIEND_REQ | C->S | `Process_MsgToAllFriend` |  |  | short msgLen, char msg |  |
| 6321 | C2S_MSG_TO_FRIEND, C2S_MSG_TO_FRIEND_REQ | C->S | `Process_MsgToFriend` |  |  | char recvID, short msgLen, char msg |  |
| 6322 | S2C_MSG_AT_FRIEND, S2C_MSG_AT_FRIEND_RES | S->C |  |  |  |  |  |
| 6330 | C2S_ADD_FRIEND_REQ | C->S | `Process_AddFriend` |  |  | BYTE OpCode, char friendID, BYTE res | `0045B170` (v7 - (bool *)&v9)<br>`0063EEA0` (v7 - (bool *)&v9)<br>`00657170` (v7 - (bool *)&v9) |
| 6331 | S2C_ADD_FRIEND_RES | S->C |  | `Process_AddFriend` | `0xa60cd0:sub_A66810`<br>`0x6f4690:sub_71B070`<br>`0x642ec0:sub_64EDE0`<br>`0x80d250:sub_822640`<br>`0x856660:sub_8602D0`<br>`0x75c0f0:sub_75EA00` | BYTE btOpcode, char m_szAddFriendID[] |  |
| 6335 | C2S_DEL_FRIEND_REQ | C->S | `Process_DelFriend` |  |  | char friendID | `00657690` (v6 - v5)<br>`006F34B0` (v6 - v5)<br>`00739D00` (v6 - v5) |
| 6336 | S2C_DEL_FRIEND_RES | S->C |  | `Process_DelFriend` | `0xa60cd0:sub_A665F0`<br>`0x6f4690:sub_71C020`<br>`0x642ec0:sub_64FB80`<br>`0x80d250:sub_822D80` | char szDelID[] |  |
| 6340 | S2C_USER_STATUS_UPDATE, S2C_USER_STATUS_UPDATE_RES | S->C |  | `Process_FriendUpdate` | `0xa60cd0:sub_A665A0`<br>`0x6f4690:sub_71BAF0`<br>`0x642ec0:sub_64F6C0`<br>`0xa28430:vtbl+72`<br>`0x80d250:sub_822160`<br>`0x856660:sub_860470`<br>`0x75c0f0:sub_75EBB0` | BYTE btStatus, BYTE btPosition, char szFindID[] |  |
| 6341 | S2C_ACCEPT_PRESENT_RESULT | S->C |  | `Process_AcceptPresent` | `0x6f4690:sub_71BFC0`<br>`0x642ec0:sub_650DE0`<br>`0x80d250:sub_823B40`<br>`0x856660:sub_860930`<br>`0x75c0f0:sub_75F070` | int iError |  |
| 6342 | S2C_CHANGE_FRIEND_USERID | S->C |  |  |  |  |  |
| 6344 | — | ? |  |  | `0xa60cd0:sub_A672D0`<br>`0x6f4690:sub_71C480`<br>`0x642ec0:sub_6559C0`<br>`0x80d250:sub_839F30` |  |  |
| 6346 | — | ? |  |  | `0xa60cd0:sub_A679D0`<br>`0x6f4690:sub_71CDC0`<br>`0x642ec0:sub_656190`<br>`0x80d250:sub_83A6A0` |  |  |
| 6348 | — | ? |  |  | `0xa60cd0:sub_A670C0`<br>`0x6f4690:sub_71C250`<br>`0x642ec0:sub_655790`<br>`0x80d250:sub_839D00` |  |  |
| 6350 | — | ? |  |  | `0xa60cd0:sub_A677C0`<br>`0x6f4690:sub_71CB90`<br>`0x642ec0:sub_655F60`<br>`0x80d250:sub_83A470` |  |  |
| 6381 | S2C_ANTICPSVR_REQ | S->C |  | `ProcessTCPPacket__HSQueryMsgFromServer` | `0xa60cd0:sub_A67EC0`<br>`0xa28430:sub_A2F3D0`<br>`0x5ece70:sub_5F8090` |  |  |
| 6382 | C2S_ANTICPSVR_ACK | C->S | `Process_AntiCPSvrAck` |  |  | BYTE byAckMsg | `008D04B0` (&v9[v6] - (_BYTE *)&v8)<br>`00A67EC0` (&v26[v23] - (_BYTE *)&v25) |
| 6383 | S2C_ANTICPSVR_RES | S->C |  | `ProcessTCPPacket__HSAckRes` | `0xa60cd0:sub_A68290`<br>`0xa28430:sub_A2F4D0`<br>`0x5ece70:sub_5F8190` | DWORD dwRet |  |
| 6385 | C2S_ANTICPGUID_REQ | C->S | `Process_AntiCpGuidReq` |  |  |  | `00624070` (0)<br>`006AE6E0` (0)<br>`0094E890` (0) |
| 6386 | S2C_ANTICPGUID_ACK | S->C |  | `Process__HSGuidAck` |  |  |  |
| 6390 | — | ? |  |  | `0xa60cd0:sub_A68380`<br>`0xa28430:sub_A2F650` |  |  |
| 6392 | — | ? |  |  | `0xa60cd0:sub_A685E0`<br>`0xa28430:sub_A2F910` |  |  |
| 6411 | C2S_ENTER_CLUB_REQ, C2S_ENTER_CLUE_REQ | C->S | `Process_FSEnterClubReq` |  |  |  | `00457080` ((char *)&v81 - (char *)&v80)<br>`00463520` ((char *)&v82 - (char *)&v81)<br>`006D2230` ((char *)&v73 - (char *)&v72) |
| 6412 | S2C_ENTER_CLUB_RES, S2C_ENTER_CLUE_RES | S->C |  | `Process_EnterClub` | `0x6f4690:sub_70C050`<br>`0x642ec0:sub_64B710`<br>`0x856660:sub_859D80`<br>`0x75c0f0:sub_75FBE0` | int iCode |  |
| 6413 | C2S_EXIT_CLUB_REQ, C2S_EXIT_CLUE_REQ | C->S | `Process_FSExitClubReq` |  |  |  | `00636530` (0)<br>`0063AEC0` (0)<br>`0063B720` (0) |
| 6414 | S2C_EXIT_CLUB_RES, S2C_EXIT_CLUE_RES | S->C |  | `Process_ClubExit` |  | int iCode |  |
| 6420 | S2C_CLUB_MEMBER_LIST | S->C |  | `Process_ClubMemberList` | `0x6f4690:sub_71DE10`<br>`0x642ec0:sub_6445B0`<br>`0x5eb290:vtbl[44` | BYTE btYear, BYTE btMonth, BYTE btDay, BYTE btCount, ? ClubMember, ? ClubMember[] |  |
| 6421 | S2C_CLUB_MEMBER_UPDATE | S->C |  | `Process_ClubMemberUpdate` | `0x6f4690:sub_71DE10`<br>`0x642ec0:sub_6445B0`<br>`0x5eb290:vtbl[45` | ? ClubMember, ? ClubMember[] |  |
| 6422 | S2C_CLUB_MYADMINLEV_UPDATE | S->C |  | `Process_ClubAdminUpdate` | `0x5eb290:vtbl[47` |  |  |
| 6423 | S2C_CLUB_MEMBER_DEL | S->C |  | `Process_ClubMemberDelete` | `0x5eb290:vtbl[46` | char szGameID[] |  |
| 6424 | C2S_CLUB_MEMBER_REQ | C->S | `Process_FSClubMemberReq` |  |  |  (handler body 停用) |  |
| 6425 | S2C_CLUB_MEMBER_RES | S->C |  |  |  |  |  |
| 6426 | C2S_CLUB_ADMIN_MEMBER_REQ | C->S | `Process_FSClubAdminMemberReq` |  |  | BYTE page | `0065E460` (v3 - &v2)<br>`00791BE0` (v3 - &v2) |
| 6427 | S2C_CLUB_ADMIN_MEMBER_RES | S->C |  | `Process_ClubMember` |  |  |  |
| 6428 | C2S_CLUB_MEMBER_ADMIN_UPDATE | C->S | `Process_FSClubMemberAdminUpdate` |  |  | BYTE OPCode, char targetID, BYTE uniformNum | `0065E250` ((char *)&v3 - v2)<br>`0067B7C0` ((char *)&v6 - v5)<br>`00682290` (v20 - &v18) |
| 6429 | S2C_CLUB_MEMBER_ADMIN_UPDATE | S->C |  | `Process_ClubMemberAdmin` |  | BYTE btCode, BYTE btRes, char szGameID[] |  |
| 6440 | C2S_CLUB_LIST_REQ | C->S | `Process_FSClubListReq` |  |  | BYTE page, BYTE strlen | `00639970` (v5 - (_BYTE *)&v7) |
| 6441 | S2C_CLUB_LIST_RES | S->C |  | `Process_ClubList` |  | BYTE btCount, SClubInfo ClubInfo, BYTE btNumMembers, BYTE btYear, BYTE btMonth, BYTE btDay, BYTE btLen, SClubInfo ClubInfo[], char m_szFindWord[] |  |
| 6442 | C2S_CLUB_PR_LIST_REQ | C->S | `Process_FSClubPRListReq` |  |  | BYTE page, BYTE strlen, char FindStr |  |
| 6443 | S2C_CLUB_PR_LIST_RES | S->C |  | `Process_ClubPRList` |  | BYTE btCount, SClubPRInfo ClubPRInfo, BYTE btLen, SClubPRInfo ClubPRInfo[], char szClubPR[], char m_szFindWord[] |  |
| 6444 | C2S_CLUB_ADD_PR | C->S | `Process_FSClubAddPR` |  |  | BYTE slen, char szPRText | `00634CD0` (&v33[v5 + 1] - &v32) |
| 6445 | C2S_CLUB_SINFO_REQ | C->S | `Process_FSClubSInfoReq` |  |  | BYTE OpCode, int clubSerial | `00639B90` (v3 - v2)<br>`0065E340` (v3 - v2)<br>`00733690` (v4 - v3) |
| 6446 | S2C_CLUB_SINFO_RES | S->C |  | `Process_ClubInfo` |  | BYTE btCode, SClubSelectInfo m_ClubSelectInfo, BYTE btNumMembers, BYTE btYear, BYTE btMonth, BYTE btDay, BYTE btJoinType, BYTE btLen, BYTE btLevelAvg, int iPoint, int iPointRank, int iWin, int iLose, int iWinRank, SClubSelectInfo m_ClubSelectInfo[], char szMasterID[], char szURL[], char szIntro[] |  |
| 6447 | C2S_CLUB_SINFO_MODIFY_REQ | C->S | `Process_FSClubSInfoModifyReq` |  |  | BYTE OpCode, BYTE type, BYTE urlLen, char szURL, BYTE introLen, char szIntro |  |
| 6448 | S2C_CLUB_SINFO_MODIFY_RES | S->C |  | `Process_ClubInfoUpdate` |  | BYTE btRes, BYTE btCode, BYTE len, char szURL[], char szIntro[] |  |
| 6450 | C2S_CLUB_CREATE_REQ | C->S | `Process_FSClubCreateReq` |  |  | char szClubName, BYTE type, BYTE urlLen, char szURL, BYTE introLen, char szIntro | `00790960` ((_BYTE *)v99 - v106) |
| 6451 | S2C_CLUB_CREATE_RES | S->C |  | `Process_ClubCreate` |  | BYTE btResult, char szClubName[] |  |
| 6452 | C2S_CLUB_DESTROY_REQ | C->S | `Process_FSClubDestroyReq` |  |  |  | `00634CD0` (0)<br>`007387B0` (0) |
| 6453 | S2C_CLUB_DESTROY_RES | S->C |  | `Process_ClubDestroy` |  |  |  |
| 6454 | C2S_CLUB_JOIN_REQ | C->S | `Process_FSClubJoinReq` |  |  | int CSN |  |
| 6455 | S2C_CLUB_JOIN_RES | S->C |  | `Process_ClubJoin` |  | BYTE btRes, char szClubName[] |  |
| 6456 | C2S_CLUB_BREAK_REQ | C->S | `Process_FSClubBreakReq` |  |  |  | `006368A0` (0)<br>`00639C80` (0)<br>`007338A0` (0) |
| 6457 | S2C_CLUB_BREAK_RES | S->C |  | `Process_ClubQuit` |  | BYTE btRes |  |
| 6460 | C2S_CLUB_NOTICE_REQ | C->S | `Process_FSClubNoticeReq` |  |  | BYTE page | `007337C0` (v3 - &v2) |
| 6461 | S2C_CLUB_NOTICE_RES | S->C |  | `Process_ClubNotice` |  | BYTE btLen, char szNotice[] |  |
| 6462 | C2S_CLUB_ADD_NOTICE_REQ, C2S_CLUB_ADMIN_NOTICE_REQ | C->S | `Process_FSClubAddNoticeReq` |  |  | BYTE OPCode, BYTE strLen, char szText | `00735DE0` (v108 - &v107)<br>`007387B0` (&v67[v4 + 1] - v66) |
| 6463 | S2C_CLUB_ADD_NOTICE_RES | S->C |  |  |  |  |  |
| 6470 | C2S_CLUB_LINENOTICE_REQ | C->S | `Process_FSClubLineNotice` |  |  | BYTE page |  |
| 6471 | S2C_CLUB_LINENOTICE_RES | S->C |  | `Process_ClubBoard` |  | BYTE btCount, SArticle Article, BYTE btLen, SArticle Article[], char szArticle[] |  |
| 6472 | C2S_CLUB_ADD_LINENOTICE_REQ, C2S_CLUB_ADMIN_LINENOTICE_REQ | C->S | `Process_FSClubAddLineNoticeReq` |  |  | BYTE OPCode, BYTE strLen, char szText, WORD index | `00735DE0` (&v99 - v98)<br>`007387B0` (&v58[v5 + 1] - v57) |
| 6473 | S2C_CLUB_ADD_LINENOTICE_RES | S->C |  |  |  |  |  |
| 6480 | C2S_CLUB_UNIFORM_LIST_REQ | C->S | `Process_FSClubUniformListReq` |  |  |  |  |
| 6481 | S2C_CLUB_UNIFORM_LIST_RES | S->C |  | `Process_ClubUniform` |  |  |  |
| 6482 | C2S_CLUB_UNIFORM_USING_REQ | C->S | `Process_FSClubUniformUsingReq` |  |  | int itemIndex |  |
| 6483 | S2C_CLUB_UNIFORM_USING_RES | S->C |  |  |  |  |  |
| 6484 | C2S_CLUB_UNIFORM_USE_TRY_REQ | C->S | `Process_FSClubUniformUseTryReq` |  |  | int itemcode |  |
| 6485 | S2C_CLUB_UNIFORM_USE_TRY_RES | S->C |  | `Process_UniformFeature` |  |  |  |
| 6490 | C2S_CLUB_ADD_MARK_REQ | C->S | `Process_FSClubAddMarkReq` |  |  | BYTE OPCode |  |
| 6491 | S2C_CLUB_ADD_MARK_RES | S->C |  | `Process_ClubMarkUpload` |  | BYTE btCode, DWORD dwClubMark |  |
| 6492 | C2S_CLUB_ADD_MARK_COMPLEAT, C2S_CLUB_ADD_MARK_COMPLETE | C->S | `Process_FSClubAddMarkCompleat` |  |  | BYTE OPCode | `0078EA10` (v20 - &v19)<br>`0078EA10` (v13 - &v12) |
| 6493 | S2C_CLUB_MARK_UPDATE | S->C |  | `Process_ClubMarkUpdate` |  | BYTE btCode, DWORD dwClubMark |  |
| 6494 | S2C_CHANGE_CLUB_NEMBER_USERID | S->C |  |  |  |  |  |
| 6500 | H2C_AI_CHARACTER | Host->C |  | `ProcessPacket_AI_Character` | `0xa25300:sub_A25270,sub_A089D0,sub_549600` | dword dwUserID, int nEventNum, SVector vecPos, float fRotate, SVector vecDestPos |  |
| 6501 | H2C_AI_STATEFIX | Host->C |  | `ProcessPacket_AI_StateFix` | `0xa25300:sub_A25200,sub_549600` | dword dwUserID, int nEventNum, SVector vecPos | `0065E530` (0) |
| 6600 | H2C_PG_PLAYSCENE_FULL | Host->C |  | `ProcessPGPacket_PlayScene_Full` | `0xa25300:vtbl+368` | int nSceneNum, int nQuarterTime, int nAttackTeam, int nWinInfo |  |
| 6601 | H2C_PG_PLAYSCENE | Host->C |  | `ProcessPGPacket_PlayScene` | `0xa25300:vtbl+372` | int nSceneNum, int nQuarterTime, int nCharCnt, dword dwCharID, int nBallHave, int nPosIndex1, int nPosIndex2, int nWinInfo |  |
| 6602 | H2C_PG_STARTGAME | Host->C |  | `ProcessPGPacket_StartGame` | `0xa25300:vtbl+376` | int nQuarterTime, int nShootConfirmValue, int nDecideValue, int nShootTryCnt |  |
| 6603 | H2C_PG_SCORE | Host->C |  | `ProcessPGPakcet_Score` | `0xa25300:vtbl+384` | int nTeamID1, int nScore1, int nTeamID2, int nScore2 |  |
| 6604 | H2C_PG_QUARTERTIME | Host->C |  | `ProcessPGPakcet_QuarterTime` | `0xa25300:vtbl+388` | int nQuarterTime, dword dwBallHaveID |  |
| 6605 | H2C_PG_COUNTER | Host->C |  | `ProcessPGPakcet_Counter` | `0xa25300:vtbl+392` | int nTime |  |
| 6606 | H2C_PG_VIOLATION | Host->C |  | `ProcessPGPakcet_Viloation` | `0xa25300:vtbl+408` |  |  |
| 6607 | H2C_PG_QUARTEREND | Host->C |  | `ProcessPGPakcet_QuarterEnd` | `0xa25300:vtbl+420` | int nQuarterNum |  |
| 6608 | H2C_PG_GAMEEND | Host->C |  | `ProcessPGPakcet_GameEnd` | `0xa25300:sub_A371B0` |  |  |
| 6609 | H2C_PG_GAMEDRAW | Host->C |  | `ProcessPGPakcet_GameDraw` | `0xa25300:sub_A37510` |  |  |
| 6610 | H2C_PG_SCENECNT | Host->C |  | `ProcessPGPakcet_SceneCnt` | `0xa25300:sub_A360C0` | int nTime |  |
| 6611 | C2H_PG_BACKCOURTVIOLATION, H2C_PG_NEXTQUARTERREADY | C->Host |  | `ProcessPGPacket_QuarterReady` | `0xa25300:vtbl+380` | int nQuarterInfo |  |
| 6612 | C2H_PG_8SECVIOLATION_CANCEL | C->Host |  | `ProcessPGPacket_8SecViolation_Cancel` | `0xa4be60:sub_A48700`<br>`0xa25300:vtbl+428` |  |  |
| 6613 | C2H_PG_5SECVIOLATION_CANCEL | C->Host |  | `ProcessPGPacket_5SecViolation_Cancel` | `0xa4be60:sub_A487A0` |  |  |
| 6614 | H2C_PG_VIOLATION_8SEC | Host->C |  | `ProcessPGPakcet_Viloation_8Sec` | `0xa25300:vtbl+416` |  |  |
| 6615 | H2C_PG_VIOLATION_5SEC | Host->C |  | `ProcessPGPakcet_Viloation_5Sec` | `0xa25300:vtbl+412` |  |  |
| 6616 | H2C_PG_8SECTIME | Host->C |  | `ProcessPGPacket_8SecTime` | `0xa25300:vtbl+400` | int nTime, int nState |  |
| 6617 | H2C_PG_5SECTIME | Host->C |  | `ProcessPGPacket_5SecTime` | `0xa25300:vtbl+396` | int nTime, int nState |  |
| 6618 | H2C_PG_BACKCOURT_VIOLATION | Host->C |  | `ProcessPGPacket_Violation_BackCourt` | `0xa25300:sub_A36E80` |  |  |
| 6619 | H2C_PG_PLAYWAITING_FULL | Host->C |  | `ProcessPGPacket_Playwaiting_Full` | `0xa4be60:sub_A485D0`<br>`0xa25300:sub_A31C90` | dword dwCharID |  |
| 6620 | C2H_PG_8SECVIOLATION_START | C->Host |  | `ProcessPGPacket_8SecViolation_Start` | `0xa4be60:sub_A57FF0` |  |  |
| 6621 | — | ? |  |  | `0xa4be60:sub_A58460` |  |  |
| 6622 | — | ? |  |  | `0xa4be60:sub_A58580` |  |  |
| 6625 | — | ? |  |  | `0xa4be60:sub_A48660`<br>`0xa25300:vtbl+424` |  |  |
| 6627 | — | ? |  |  | `0xa4be60:sub_A4CAA0` |  |  |
| 6628 | — | ? |  |  | `0xa4be60:sub_A4CAD0` |  |  |
| 6632 | — | ? |  |  | `0xa4be60:sub_A58360` |  |  |
| 6633 | — | ? |  |  | `0xa4be60:sub_A580D0` |  |  |
| 6660 | — | ? |  |  | `0xa4be60:sub_A4C9B0` |  |  |
| 6702 | C2H_PG_GOALIN | C->Host |  | `ProcessPGPacket_GoalIn` | `0xa4be60:sub_A481F0` | dword dwCharID, int nGoalPoint, int nShootConfirmValue |  |
| 6703 | C2H_PG_GOALREQ | C->Host |  | `ProcessPGPacket_GoalReq` | `0xa4be60:sub_A47FA0` | dword dwCharID, int nGoalPoint | `00865AD0` ((char *)&v3 - (char *)&v2) |
| 6704 | C2H_PG_GAMEREADY | C->Host |  | `ProcessPGPacket_GameReady` | `0xa4be60:sub_A480B0` | dword dwCharID |  |
| 6705 | C2H_PG_CONNECTION_CERT | C->Host |  | `ProcessPGPacket_ConnectCert` | `0xa4be60:sub_A48180` | dword dwCharID | `00868BF0` ((char *)&v16 - v15) |
| 6706 | H2C_PG_CHARINFO | Host->C |  | `ProcessPGPacket_GetCharInfo_Full` | `0xa25300:sub_C6F260` | int nCharCnt, dword dwCharID, int nStartCharacter |  |
| 6753 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5FD970` |  |  |
| 6757 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 6758 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:UI(LABEL_53)`<br>`0x5ece70:sub_5EDC50` |  |  |
| 6760 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:UI(LABEL_53)`<br>`0x5ece70:sub_5EDFA0` |  |  |
| 6762 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5EE1E0` |  |  |
| 6763 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_80E780` |  |  |
| 6803 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_840E80` |  |  |
| 6807 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_840EF0` |  |  |
| 6827 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_600860` |  |  |
| 6828 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_600670` |  |  |
| 7001 | S2C_QUARTER_START | S->C |  |  |  |  |  |
| 7003 | C2S_EXTRA_QUARTER_START, C2S_START_GAMEDARW | C->S | `Process_FSGChangeGameStatus` |  |  |  | `00A488F0` (0) |
| 7004 | C2S_PLAY_SCENE_REQ | C->S | `Process_FSGPlaySceneRequest` (停用) |  |  |  | `00A2B570` ((char *)&v4 - (char *)v3) |
| 7005 | S2C_PLAY_SCENE_START | S->C |  |  |  |  |  |
| 7006 | C2S_PLAY_SCENE_END | C->S | `Process_FSGPlaySceneEnd` (停用) |  |  |  | `00A2B150` ((char *)&v3 - (char *)&v2) |
| 7007 | S2C_TURN_START_EVENT_REQ | S->C |  |  |  |  |  |
| 7008 | C2S_TURN_START_EVENT | C->S | `Process_FSGTurnStartEvent` (停用) |  |  |  | `00A2B250` (0) |
| 7009 | S2C_TURN_END_EVENT_REQ | S->C |  |  |  |  |  |
| 7010 | C2S_TURN_END_EVENT | C->S | `Process_FSGTurnEndEvent` (停用) |  |  |  | `00A2B300` ((char *)&v4 - (char *)v3) |
| 7011 | S2C_QUARTER_END | S->C |  |  |  |  |  |
| 7012 | C2S_QUARTER_END_ACK | C->S | `Process_FSGQuarterEndAck` |  |  | int iQuarterNo | `005EC500` ((char *)&v2 - (char *)&v1)<br>`00A2B3F0` ((char *)&v3 - (char *)&v2)<br>`00A48B00` ((char *)&v3 - (char *)&v2) |
| 7013 | S2C_END_GAME, S2C_GAME_END | S->C |  | `ProcessTCPPacket_GameEnd` | `0xa28430:sub_A2C910` | BYTE byGroup, int iTeam |  |
| 7014 | C2S_SHOOT | C->S | `Process_FSGShoot` |  |  | int iShootType, float fShootProb, int iShootSeed, int iShootTrialTime | `009A77B0` ((char *)&v5 - (char *)&v4)<br>`00A2BED0` ((char *)&v5 - (char *)&v4) |
| 7016 | C2S_COUNTER_START | C->S | `Process_FSGCounterStart` (停用) |  |  |  |  |
| 7017 | S2C_TURN_START | S->C |  |  |  |  |  |
| 7018 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_817470` |  |  |
| 7019 | — | ? |  |  | `0xa28430:sub_A2DBC0` |  |  |
| 7020 | C2S_TIME_REQ | C->S | `Process_FSGTimeRequest` (停用) |  |  |  |  |
| 7021 | S2C_TIME_START | S->C |  |  |  |  |  |
| 7023 | S2C_TIME_END | S->C |  |  |  |  |  |
| 7025 | S2C_DISPLAY_COUNTER | S->C |  | `Process_DisplayCounter` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_817990` | int iType, int iCounter |  |
| 7028 | C2S_REBOUND | C->S | `Process_FSGRebound` |  |  |  | `009A7910` (0)<br>`00A2C180` (0) |
| 7030 | C2S_ASIST, C2S_ASSIST | C->S | `Process_FSGAsist` |  |  | int iUserID | `009A7A10` ((char *)&v4 - (char *)&v3)<br>`00A2C380` ((char *)&v5 - (char *)&v4) |
| 7032 | C2S_STEAL | C->S | `Process_FSGSteal` |  |  |  | `009A7C40` (0)<br>`00A2C6F0` (0) |
| 7034 | C2S_BLOCK | C->S | `Process_FSGBlock` |  |  |  | `009A7B40` (0)<br>`00A2C4B0` ((char *)&v6 - (char *)&v5) |
| 7036 | C2S_PICKUP_BALL | C->S | `Process_FSGPickupBall` (停用) |  |  |  | `00A2C5F0` (0) |
| 7037 | S2C_PLAY_READY_REQ, S2C_SET_PLAY_READY | S->C |  |  |  |  |  |
| 7039 | S2C_TURN_END | S->C |  |  |  |  |  |
| 7041 | S2C_QUARTER_END_EVENT_REQ | S->C |  |  |  |  |  |
| 7043 | S2C_THUMBNAIL_RECORD | S->C |  | `ProcessTCPPacket_ThumNailRecord` | `0xa28430:sub_A2D2A0,vtbl+69` | int nLv, int nPosition, int nCategory, int nValue, char szGameID[] |  |
| 7045 | S2C_DRAW_GAME | S->C |  |  |  |  |  |
| 7051 | C2S_GAME_RESULT_REQ | C->S | `Process_FSGSendGameResult` |  |  | short sMode | `00A2B660` ((char *)&v2 - (char *)&v1)<br>`00A48BD0` ((char *)&v3 - (char *)&v2) |
| 7052 | S2C_GAME_RESULT_RES | S->C |  | `ProcessTCPPacket_GameResult` | `0xa28430:sub_A2D2A0,vtbl+68` |  |  |
| 7053 | C2S_GAME_POG_REQ | C->S |  |  |  |  |  |
| 7054 | S2C_GAME_POG_RES | S->C |  |  |  |  |  |
| 7061 | C2S_GAMEEXIT_REQ | C->S | `Process_FSGGameExit` |  |  |  (handler body 停用) |  |
| 7063 | S2C_GAME_TERMINATED_REQ | S->C |  | `ProcessTCPPacket_DisconnectUser` | `0xa28430:sub_A2D2A0` | int iErrorCode, char szGameID[] |  |
| 7064 | C2S_GAME_TERMINATED_RES | C->S | `Process_FSGTerminateGame` |  |  |  | `00A31370` ((char *)&v2 - (char *)&v1) |
| 7065 | C2S_DISCONNECTED_REQ, C2S_PEER_DISCONNECTED_REQ | C->S | `Process_FSGDisconnectedGame` |  |  |  | `00A31450` ((char *)&v8 - (char *)v7) |
| 7066 | S2C_PEER_DISCONNECTED_RES | S->C |  |  |  |  |  |
| 7067 | C2S_GAME_TIME_RES | C->S | `Process_FSGSetGameTime` |  |  | int iPlayTime | `00A48CA0` ((char *)&v3 - (char *)&v2) |
| 7069 | C2S_CHECK_GAME_PLAY_REQ | C->S | `Process_FSRCheckGamePlayInput` |  |  |  | `00A2BDE0` (0)<br>`00A6BE80` (0) |
| 7070 | S2C_OBSERVER_LOG_RES | S->C |  | `ProcessTCPPacket_ObserverRes` |  |  | `00A2C000` ((char *)&v9 - (char *)v8) |
| 7071 | — | ? |  |  | `0xa28430:sub_A2A940` |  |  |
| 7073 | — | ? |  |  | `0xa28430:sub_A29DC0` |  |  |
| 7075 | — | ? |  |  | `0xa28430:sub_A29FD0` |  |  |
| 7092 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_81EAC0` |  |  |
| 7094 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_81E9D0` |  |  |
| 7095 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 7097 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83F3A0` |  |  |
| 7101 | C2S_EXIT_TRAINING_REQ | C->S | `Process_FSLExitTraining` |  | `0x6f4690:sub_725D10`<br>`0x80d250:sub_843900` |  | `0069FDA0` (0)<br>`00942570` (0)<br>`00A2B740` (0) |
| 7102 | S2C_EXIT_TRAINING_RES | S->C |  | `ProcessTCPPacket_ExitTrainRoomRes` | `0xa28430:sub_A2BBA0` | int nSucess |  |
| 7103 | C2S_SET_OPTION_REQ | C->S | `Process_FSSetOption` |  |  | int iType, int iOp | `00656CC0` (v21 - (_BYTE *)v20)<br>`00656CC0` ((char *)&v15 - (char *)v14)<br>`00656CC0` (v10 - (_BYTE *)v9) |
| 7104 | S2C_SET_OPTION_RES | S->C |  |  |  |  |  |
| 7105 | C2S_EXIT_USERLIST | C->S | `Process_FSLExitUserList` |  |  |  | `0060AA90` ((char *)&v2 - (char *)&v1)<br>`0088DF10` ((char *)&v2 - (char *)&v1)<br>`00901610` ((char *)&v2 - (char *)&v1) |
| 7107 | C2S_QUICK_ROOM_INFO_REQ | C->S | `Process_FSLRequestRoomORTeamInfo` |  |  | int iType, int iRoomID | `00647E30` ((char *)&v5 - (char *)v4)<br>`00654B60` ((char *)&v4 - (char *)v3)<br>`00715470` ((char *)&v4 - (char *)v3) |
| 7108 | S2C_QUICK_ROOM_INFO_RES | S->C |  | `Process_QuickRoomJoin` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_71A320`<br>`0x642ec0:sub_64E770` | int iType, int iSuccess, SRoomInfo RoomInfo, SLobbyTeamInfo TeamInfo, SLobbyTeamInfo TeamInfo[] |  |
| 7110 | S2C_SET_OPTION_LIST | S->C |  | `Process_Notice` |  | int iCode, int iType, int iPC |  |
| 7112 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_779C80`<br>`0x642ec0:sub_779C80`<br>`0xa28430:sub_A2E1F0`<br>`0x80d250:sub_779C80`<br>`0x856660:sub_779C80`<br>`0x75c0f0:sub_779C80` |  |  |
| 7201 | S2C_POSITION_SELECT_REQ | S->C |  | `Process_PositionSelect` | `0x6f4690:sub_7112E0`<br>`0x642ec0:sub_64E200` | int iOPCode, int iPositionCode1, int iPositionCode2, int iResult, int iPosition |  |
| 7202 | C2S_POSITION_SELECT_RES | C->S | `Process_FSLSelectPosition` |  |  | int iPosition | `007D0730` (v18 - (_BYTE *)&v17) |
| 7203 | S2C_LEAGUE_UP_REQ | S->C |  |  |  |  |  |
| 7204 | C2S_LEAGUE_UP_RES | C->S |  |  |  |  |  |
| 7301 | S2C_TEAM_INFO_IN_ROOM | S->C |  | `Process_TeamInfoInRoom` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_68E9F0,sub_B0D220`<br>`0x80d250:sub_835420` | STeam m_TeamHome, STeam m_TeamAway, STeam m_TeamHome[], STeam m_TeamAway[] |  |
| 7302 | C2S_TEAM_INFO_IN_ROOM, C2S_TEAM_INFO_IN_ROOM_REQ | C->S | `Process_FSTRSendTeamInfo` |  |  |  | `00811FE0` ((char *)&v2 - (char *)&v1)<br>`00AACBF0` ((char *)&v2 - (char *)&v1) |
| 7303 | C2S_LOADING_PROGRESS_SND | C->S | `Process_FSRSendLoadingProgress` |  |  | int iLoadProgress | `006EB7A0` (v35 - (_BYTE *)&v34) |
| 7304 | S2C_LOADING_PROGRESS_RES | S->C |  | `Process_LoadingProgress` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_835F40` |  |  |
| 7305 | C2S_PING_CHECK_REQ | C->S | `Process_FSRUserPingInfo` |  |  | int iMode, DWORD iTick, int iFrameTime |  |
| 7306 | C2S_PING_CHECK_RES | C->S |  |  |  |  |  |
| 7307 | C2S_CHANGE_TEAM_MEMBER_NUM_REQ | C->S | `Process_FSTChangeTeamMemberNum` |  |  | int iMemberNum, char szGameID |  |
| 7308 | S2C_CHANGE_TEAM_MEMBER_NUM_RES | S->C |  | `Process_ChangeTeamMemberNumRes` |  | int iNumber |  |
| 7420 | — | ? |  |  | `0xa60cd0:sub_A6C3C0`<br>`0x6f4690:sub_70CB90`<br>`0x642ec0:sub_6566C0`<br>`0x80d250:sub_81AC50`<br>`0x856660:sub_85A200`<br>`0x75c0f0:sub_766EB0` |  |  |
| 7422 | — | ? |  |  | `0xa60cd0:sub_A6C490`<br>`0x6f4690:sub_70CC50`<br>`0x642ec0:sub_656780`<br>`0x80d250:sub_81AD10`<br>`0x856660:sub_85A2C0`<br>`0x75c0f0:sub_766F70` |  |  |
| 8001 | C2S_WAIT_TEAM_LIST_REQ | C->S | `Process_FSLTeamList` |  |  | int iGameMode, int iReadMode, int iPage, int iDir, int iFindStartID | `00714170` ((_BYTE *)v10 - (_BYTE *)&v13)<br>`00A99430` ((char *)(v6 + 1) - (char *)&v7) |
| 8002 | S2C_WAIT_TEAM_LIST_RES | S->C |  | `Process_TeamList` | `0x6f4690:sub_719430`<br>`0x642ec0:sub_649F70` | int iOPCode, int iType, int iMode, int m_iTeamPage, SLobbyTeamInfo TeamInfo, int iTeamID, SLobbyTeamInfo TeamInfo[] |  |
| 8003 | C2S_READY_TEAM_LIST_REQ | C->S | `Process_FSTReadyTeamList` |  |  | int iReadMode, BYTE bSvrGroup, int iPage, int iDir, int iFindStartID | `00830360` ((char *)(v6 + 1) - (char *)&v7) |
| 8004 | S2C_READY_TEAM_LIST_RES | S->C |  | `Process_TeamList` | `0x80d250:sub_834150` | int iOPCode, BYTE m_byTeamListGroupIndex, int iMode, int m_iTeamWholePage, STeam Team, int iTeamID, STeam Team[] |  |
| 8005 | C2S_ENTER_WAIT_TEAM_REQ | C->S | `Process_FSLEnterTeam` |  |  | int iMode, int iTeamNum, int isObserver, int iGameMode | `00645C50` ((char *)&v5 - (char *)v4)<br>`00645C50` ((char *)&v10 - (char *)v9)<br>`0069F880` ((char *)&v4 - (char *)v3) |
| 8006 | S2C_ENTER_WAIT_TEAM_RES | S->C |  | `Process_TeamJoinResult` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_708AE0`<br>`0x642ec0:sub_64A7E0`<br>`0xa28430:sub_A2D860` | int iMode, int iResult |  |
| 8007 | C2S_EXIT_WAIT_TEAM_REQ | C->S | `Process_FSTExitWaitTeam` |  |  |  | `005E10A0` ((char *)&v2 - (char *)&v1)<br>`008043B0` ((char *)&v2[1] - (char *)v2)<br>`008124F0` ((char *)&v2 - (char *)&v1) |
| 8008 | S2C_EXIT_WAIT_TEAM_RES | S->C |  | `Process_RoomExit` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_81AE40` | int iCode |  |
| 8009 | C2S_ENTER_READY_TEAM_REQ | C->S | `Process_FSTEnterTeamRoom` (停用) |  |  |  | `00823C60` ((char *)&v143 - (char *)&v142) |
| 8010 | S2C_ENTER_READY_TEAM_RES | S->C |  | `Process_EnterTeamGame` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_8350E0` | int iCode, BYTE byGroup, int iTeam, int iResult |  |
| 8011 | C2S_CANCEL_TEAM_MATCH_REQ | C->S | `Process_FSTRCancelTeamMatch` |  |  |  | `00823C60` ((char *)&v129 - (char *)&v128)<br>`0082DBC0` ((char *)&v99 - (char *)&v98)<br>`00A80D40` (v158 - (_BYTE *)&v157) |
| 8012 | S2C_CANCEL_TEAM_MATCH_RES | S->C |  | `Process_CancelTeamGame` | `0x80d250:sub_836890` | int iSuccess, char szTeamName[] |  |
| 8013 | C2S_REG_TEAM_REQ | C->S | `Process_FSTRegisterTeam` |  |  | int iMode | `008119E0` ((char *)&v3 - (char *)&v2) |
| 8014 | S2C_REG_TEAM_RES | S->C |  | `Process_TeamRegister` | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A3DF30`<br>`0x80d250:sub_834A90` | int iCode, int iResult |  |
| 8015 | C2S_CANCEL_REG_TEAM_REQ | C->S | `Process_FSTRExitTeamRoom` (停用) |  |  |  |  |
| 8016 | S2C_CANCEL_REG_TEAM_RES | S->C |  |  |  |  |  |
| 8017 | S2C_GOTO_TEAM_MODE_REQ | S->C |  | `Process_TeamReady` | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A3DEF0`<br>`0x80d250:sub_835400` |  |  |
| 8018 | C2S_GOTO_TEAM_MODE_RES | C->S |  |  |  |  |  |
| 8019 | C2S_CREATE_TEAM_REQ | C->S | `Process_FSLCreateTeam` |  |  | STeamInfo TeamInfo, short sGameMode | `00645A70` ((char *)(v11 + 1) - v12)<br>`00712400` ((char *)(v11 + 1) - v12)<br>`00AACE60` ((char *)(v11 + 1) - v12) |
| 8020 | S2C_CREATE_TEAM_RES | S->C |  | `Process_TeamCreateResult` | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_708170`<br>`0x642ec0:sub_649C20` | int iResult |  |
| 8021 | C2S_TEAM_POWER_REQ | C->S | `Process_FSTeamPowerReq` |  |  | int iMode, int iTeamIdx |  |
| 8022 | S2C_TEAM_POWER_RES | S->C |  |  |  |  |  |
| 8023 | C2S_TEAMINFO_IN_TEAM_REQ, C2S_TEAM_INFO_IN_TEAM_REQ | C->S | `Process_FSTRequsetTeamInfo` |  |  |  | `00811F00` ((char *)&v2 - (char *)&v1)<br>`00AAE140` ((char *)&v2 - (char *)&v1) |
| 8024 | S2C_TEAMINFO_IN_TEAM_RES, S2C_TEAM_INFO_IN_TEAM_RES | S->C |  | `Process_TeamInfo` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_8132F0` | int iTeamID, int iClubNo, short stUserCnt, short stPosition, short stLv, short stState, short stMaxMember, char szTeamName[], char szPassword[] |  |
| 8025 | C2S_CHANGE_TEAM_INFO_REQ | C->S | `Process_FSTChanageTeamMode` |  |  |  (handler body 停用) |  |
| 8027 | C2S_REQUEST_TEAM_MATCH_REQ | C->S | `Process_FSTRequestTeamMatch` |  |  | int iMode, BYTE bSvrGroup, int iTeamIdx, int iResult | `00781AF0` ((char *)&v6 - (char *)v5)<br>`00781EA0` ((char *)&v7 - (char *)v6)<br>`0081BD40` (v190 - (_BYTE *)v189) |
| 8028 | S2C_REQUEST_TEAM_MATCH_RES | S->C |  | `Process_TeamMatchRes` | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_81ECC0` | int iOPCode, BYTE byGroup, int iTeamID, int iLevelAvg, int iSuccess, char szBuffer[] |  |
| 8029 | C2S_CLUB_TEAM_LIST_REQ | C->S | `Process_FSLClubTeamList` |  |  |  (handler body 停用) | `00647F20` ((char *)&v6 - (char *)v5)<br>`007146F0` ((char *)&v7 - (char *)v6) |
| 8036 | C2S_CREATE_AVATAR_REQ | C->S | `Process_FSCreateAvatar` |  |  | int iOPCode, int iGamePosition, int iCharType, int iFace, int iHeight, int iHair, int iUpWear, int iLowerWear, char szGameID | `00664590` ((char *)&v8 - (char *)v7)<br>`00664730` (v10 - v9)<br>`00664CC0` ((char *)&v8 - (char *)&v7) |
| 8037 | S2C_CREATE_AVATAR_RES | S->C |  | `Process_CreateCharRes` |  | int iCode, int m_iPosition, int m_iCharacterType, int m_iFace, int m_iHeightMin, int m_iHeightMax, int m_iHeight, int m_iWeight, SCharStat m_aCharStat, int m_iItemHair, int m_iItemUpper, int m_iItemLower, int iItemNum, int iItem, int iResult, short m_stSlotType, short m_stCharTypeNum, short m_stSelectFaceNum |  |
| 8038 | C2S_FS_AVATAR_DELETE_REQ | C->S | `Process_FSDeleteAvatar` |  |  | char szGameID, char szSSN2 | `00623B20` (&v3 - v2) |
| 8039 | S2C_FS_AVATAR_DELETE_RES | S->C |  | `Process_CharacterDelete` |  | int iError, char szID[] |  |
| 8040 | C2S_CHECK_EMPTYSLOT_REQ | C->S | `Process_FSCheckEmptySlot` |  |  |  | `00623BF0` (0) |
| 8041 | S2C_CHECK_EMPTYSLOT_RES | S->C |  | `Process_IsEmptySlot` |  | int m_iIsEmptyCharSlot, short stSlotType, short stSelectCharTypeNum, short stSelectFaceNum |  |
| 8058 | — | ? |  |  | `0xa28430:sub_A2AE10` |  |  |
| 8064 | — | ? |  |  | `0xa28430:sub_A2C910` |  |  |
| 8066 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_709670`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8072 | — | ? |  |  | `0xa60cd0:sub_A74120`<br>`0x80d250:sub_83CFA0` |  |  |
| 8100 | C2S_GET_DUPLICATION_GAMEID_REQ | C->S | `Process_FSGetDuplicationGameID` |  |  |  | `006AD420` (0)<br>`006AD7E0` (0)<br>`007C4670` (0) |
| 8101 | S2C_GET_DUPLICATION_GAMEID_RES | S->C |  |  |  |  |  |
| 8102 | C2S_CHECK_DUPLICATION_GAMEID_REQ | C->S | `Process_FSCheckDuplicationGameID` |  |  | int iGameIDIndex, char szGameID_After | `007C2B00` (v60 - (_BYTE *)v59) |
| 8103 | S2C_CHECK_DUPLICATION_GAMEID_RES | S->C |  |  |  |  |  |
| 8104 | C2S_SET_DUPLICATION_GAMEID_REQ | C->S | `Process_FSSetDuplicationGameID` |  |  | int iGameIDIndex, char szGameID_After | `007C4670` (v36 - (_BYTE *)v35) |
| 8105 | S2C_SET_DUPLICATION_GAMEID_RES | S->C |  |  |  |  |  |
| 8107 | — | ? |  |  | `0xa28430:sub_A2C910` |  |  |
| 8202 | — | ? |  |  | `0xa28430:sub_A2C910,vtbl+76` |  |  |
| 8204 | — | ? |  |  | `0xa28430:sub_A2C910,vtbl+78` |  |  |
| 8206 | — | ? |  |  | `0xa28430:sub_A2C910,vtbl+79` |  |  |
| 8252 | — | ? |  |  | `0xa28430:sub_A2C910,vtbl+77` |  |  |
| 8264 | — | ? |  |  | `0xa28430:sub_A2C910,vtbl+80` |  |  |
| 8280 | — | ? |  |  | `0x6f4690:sub_6F67F0`<br>`0x642ec0:sub_6439D0`<br>`0xa28430:sub_A2C910`<br>`0x80d250:sub_80EC60`<br>`0x5ece70:sub_5EE800` |  |  |
| 8304 | — | ? |  |  | `0xa60cd0:sub_A73FE0`<br>`0x5ece70:sub_5EEFA0` |  |  |
| 8306 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A2A6F0`<br>`0x5ece70:sub_5EF0F0` |  |  |
| 8309 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5FE0C0` |  |  |
| 8362 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8363 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8365 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8367 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8370 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8372 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8373 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EC1C0` |  |  |
| 8375 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8377 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EBF80` |  |  |
| 8378 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EBB50` |  |  |
| 8381 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5FA120` |  |  |
| 8385 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8387 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EBD10` |  |  |
| 8388 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8390 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8392 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8394 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8395 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8397 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8398 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8399 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8400 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8401 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8403 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5F9920` |  |  |
| 8404 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5F9BC0` |  |  |
| 8405 | — | ? |  |  | `0xa28430:sub_A2C910` |  |  |
| 8407 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8410 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8413 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EBAF0` |  |  |
| 8414 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8417 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8418 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8419 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_601EC0` |  |  |
| 8421 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8422 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8424 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8426 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 8430 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_601230` |  |  |
| 8431 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_601100,vtbl+109`<br>`0x5eb290:sub_601100` |  |  |
| 8432 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A3DA70`<br>`0x5eb290:vtbl[60` |  |  |
| 8433 | — | ? |  |  | `0xa28430:sub_A29B20` |  |  |
| 8450 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:vtbl+109,vtbl+59`<br>`0x5eb290:vtbl[59` |  |  |
| 8496 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_80F5C0` |  |  |
| 8501 | — | ? |  |  | `0xa28430:sub_A380E0` |  |  |
| 8551 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5EE900` |  |  |
| 8610 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_834F10` |  |  |
| 8613 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 8614 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 8615 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 8701 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_80F340` |  |  |
| 8703 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_80F370` |  |  |
| 8711 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_80F040` |  |  |
| 8713 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5F0850` |  |  |
| 8715 | — | ? |  |  | `0xa28430:vtbl+85` |  |  |
| 8725 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5EE440` |  |  |
| 8727 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5EE6F0` |  |  |
| 8760 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5EC920` |  |  |
| 8803 | — | ? |  |  | `0xa28430:vtbl+81` |  |  |
| 8805 | — | ? |  |  | `0xa28430:UI(LABEL_53)`<br>`0x5ece70:vtbl[36` |  |  |
| 9001 | C2U_PUB_ADDR_REQ, H2U_PUB_ADDR_REQ | Host->UDP |  |  |  |  |  |
| 9002 | U2C_PUB_ADDR_RES, U2H_PUB_ADDR_RES | UDP->Host |  |  |  |  |  |
| 9010 | H2C_CLIENT_OPEN_REQ | Host->C |  |  |  |  |  |
| 9011 | C2H_CLIENT_OPEN_RES | C->Host |  |  |  |  |  |
| 9012 | C2H_HOST_OPEN_REQ | C->Host |  |  |  |  |  |
| 9013 | H2C_HOST_OPEN_RES | Host->C |  |  |  |  |  |
| 9101 | — | ? |  |  | `0xa60cd0:sub_A65B80` |  |  |
| 9111 | — | ? |  |  | `0xa60cd0:sub_A6A040` |  |  |
| 9120 | — | ? |  |  | `0xa60cd0:sub_A69E60` |  |  |
| 9132 | — | ? |  |  | `0xa60cd0:sub_A6C9E0` |  |  |
| 9135 | — | ? |  |  | `0xa60cd0:sub_A6D4D0` |  |  |
| 9136 | — | ? |  |  | `0xa60cd0:sub_A6D750` |  |  |
| 9141 | — | ? |  |  | `0xa60cd0:sub_A6E4D0` |  |  |
| 9142 | — | ? |  |  | `0xa60cd0:sub_A71950` |  |  |
| 9143 | — | ? |  |  | `0xa60cd0:sub_A71550` |  |  |
| 9147 | — | ? |  |  | `0xa60cd0:sub_A6E770` |  |  |
| 9157 | — | ? |  |  | `0xa60cd0:sub_A68BA0` |  |  |
| 9158 | — | ? |  |  | `0xa60cd0:sub_A68E50`<br>`0xa28430:vtbl+67` |  |  |
| 9161 | — | ? |  |  | `0xa60cd0:sub_A713A0` |  |  |
| 9171 | — | ? |  |  | `0xa60cd0:sub_A695A0` |  |  |
| 9177 | — | ? |  |  | `0xa60cd0:sub_A697B0` |  |  |
| 9181 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5FC330` |  |  |
| 9185 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5eb290:sub_5FBF60` |  |  |
| 9191 | — | ? |  |  | `0xa60cd0:sub_A72240` |  |  |
| 9195 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 9199 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 9201 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 9211 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 9230 | — | ? |  |  | `0xa60cd0:sub_A64E90` |  |  |
| 9233 | — | ? |  |  | `0xa60cd0:sub_A64710` |  |  |
| 9235 | — | ? |  |  | `0xa60cd0:sub_A65900` |  |  |
| 9237 | — | ? |  |  | `0xa60cd0:sub_A65600` |  |  |
| 9239 | — | ? |  |  | `0xa60cd0:sub_A65220` |  |  |
| 9240 | — | ? |  |  | `0xa60cd0:sub_A65470` |  |  |
| 9242 | — | ? |  |  | `0xa60cd0:sub_A64670` |  |  |
| 9250 | — | ? |  |  | `0xa60cd0:sub_A652C0` |  |  |
| 9254 | — | ? |  |  | `0xa60cd0:sub_A64480` |  |  |
| 9256 | — | ? |  |  | `0xa60cd0:sub_A65B60` |  |  |
| 9259 | — | ? |  |  | `0xa60cd0:sub_A642D0` |  |  |
| 9261 | — | ? |  |  | `0xa60cd0:sub_A62C20` |  |  |
| 9263 | — | ? |  |  | `0xa60cd0:sub_A62DB0` |  |  |
| 9265 | — | ? |  |  | `0xa60cd0:sub_A62D50` |  |  |
| 9267 | — | ? |  |  | `0xa60cd0:sub_A6DB20` |  |  |
| 9269 | — | ? |  |  | `0xa60cd0:sub_A62B70` |  |  |
| 9271 | — | ? |  |  | `0xa60cd0:sub_A63450` |  |  |
| 9273 | — | ? |  |  | `0xa60cd0:sub_A63410` |  |  |
| 9301 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_5FCCF0`<br>`0x642ec0:sub_5FCCF0`<br>`0x80d250:sub_5FCCF0`<br>`0x856660:sub_5FCCF0`<br>`0x75c0f0:sub_5FCCF0` |  |  |
| 9303 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x6f4690:sub_5FD2F0`<br>`0x642ec0:sub_5FD2F0`<br>`0xa28430:UI(LABEL_53),sub_A3DC90`<br>`0x80d250:sub_5FD2F0`<br>`0x856660:sub_5FD2F0`<br>`0x75c0f0:sub_5FD2F0` |  |  |
| 9310 | — | ? |  |  | `0xa60cd0:sub_A63EB0` |  |  |
| 9311 | — | ? |  |  | `0xa60cd0:sub_A64160` |  |  |
| 9312 | — | ? |  |  | `0xa60cd0:sub_A63D90` |  |  |
| 9313 | — | ? |  |  | `0xa60cd0:sub_A64010` |  |  |
| 9314 | — | ? |  |  | `0xa60cd0:sub_A63F70` |  |  |
| 9316 | — | ? |  |  | `0xa60cd0:sub_A63880` |  |  |
| 9317 | — | ? |  |  | `0xa60cd0:sub_A63930` |  |  |
| 9318 | — | ? |  |  | `0xa60cd0:sub_A635B0` |  |  |
| 9322 | — | ? |  |  | `0xa60cd0:sub_A6D930` |  |  |
| 9326 | — | ? |  |  | `0xa60cd0:sub_A6DC20` |  |  |
| 9327 | — | ? |  |  | `0xa60cd0:sub_A6D6C0` |  |  |
| 9330 | — | ? |  |  | `0xa60cd0:sub_A62EB0` |  |  |
| 9332 | — | ? |  |  | `0xa60cd0:sub_A63340` |  |  |
| 9334 | — | ? |  |  | `0xa60cd0:sub_A62F60` |  |  |
| 9338 | — | ? |  |  | `0xa60cd0:sub_A6DD90` |  |  |
| 9346 | — | ? |  |  | `0xa60cd0:sub_A639D0` |  |  |
| 9348 | — | ? |  |  | `0xa60cd0:sub_A63C70` |  |  |
| 9350 | — | ? |  |  | `0xa60cd0:sub_A62A40` |  |  |
| 9351 | — | ? |  |  | `0xa60cd0:sub_A62AC0` |  |  |
| 9352 | — | ? |  |  | `0xa60cd0:sub_A625E0` |  |  |
| 9363 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 9365 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 9366 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x5ece70:sub_5FBEB0` |  |  |
| 9450 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:UI(LABEL_53)`<br>`0x5ece70:sub_602930` |  |  |
| 9500 | — | ? |  |  | `0xa28430:sub_A40E70` |  |  |
| 9502 | — | ? |  |  | `0xa28430:sub_A40CC0` |  |  |
| 9989 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 9990 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 9991 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 10001 | G2R_USER_SEASONRANK_REQ | Game->Rank |  |  |  |  |  |
| 10002 | R2G_USER_SEASONRANK_RES | Rank->Game | `Process_UserAllRankRequest` (停用) |  |  |  |  |
| 10003 | G2R_USER_TOTALRANK_REQ | Game->Rank |  |  |  |  |  |
| 10004 | R2G_USER_TOTALRANK_RES | Rank->Game | `Process_UserAllRankRequest` (停用) |  |  |  |  |
| 10005 | G2R_USER_RANK_REQ | Game->Rank |  |  |  |  |  |
| 10006 | R2G_USER_RANK_RES | Rank->Game | `Process_UserAllRankRequest` (停用) |  |  |  |  |
| 10010 | C2S_DUPLICATION_CLUBNAME_REQ | C->S | `Process_FSGetDuplicationClubName` |  |  |  | `006AD7E0` (0)<br>`007C4670` (v12 - v11) |
| 10011 | S2C_DUPLICATION_CLUBNAME_RES | S->C |  |  |  |  |  |
| 10012 | C2S_CHECK_DUPLICATION_CLUBNAME_REQ | C->S | `Process_FSCheckDuplicationClubName` |  |  | char szClubName_After | `007C2B00` (v38 - v37) |
| 10013 | S2C_CHECK_DUPLICATION_CLUBNAME_RES | S->C |  |  |  |  |  |
| 10014 | C2S_SET_DUPLICATION_CLUBNAME_REQ | C->S | `Process_FSSetDuplicationClubName` |  |  | char szClubName_After | `007C4670` (v30 - v29) |
| 10015 | S2C_SET_DUPLICATION_CLUBNAME_RES | S->C |  |  |  |  |  |
| 10022 | — | ? |  |  | `0x6f4690:sub_721150`<br>`0x642ec0:sub_6578E0`<br>`0xa28430:sub_A2EEA0`<br>`0x80d250:sub_83BEF0`<br>`0x5eb290:sub_5EB9C0,goto:LABEL_89` |  |  |
| 10023 | — | ? |  |  | `0xa28430:sub_A2EFA0`<br>`0x5ece70:sub_5F1830` |  |  |
| 12002 | — | ? |  |  | `0xa60cd0:goto:LABEL_133` |  |  |
| 15008 | — | ? |  |  | `0xa60cd0:sub_A6F3E0` |  |  |
| 15010 | — | ? |  |  | `0xa60cd0:sub_A70070,goto:LABEL_96`<br>`0xa28430:UI(LABEL_53)`<br>`0x5ece70:sub_5F4970` |  |  |
| 15012 | — | ? |  |  | `0xa60cd0:sub_A6FAA0` |  |  |
| 15014 | — | ? |  |  | `0xa60cd0:sub_A6EDE0` |  |  |
| 15016 | — | ? |  |  | `0xa60cd0:sub_A6EBF0` |  |  |
| 15021 | — | ? |  |  | `0xa60cd0:sub_A701B0` |  |  |
| 15402 | — | ? |  |  | `0xa60cd0:sub_A723B0` |  |  |
| 20005 | — | ? |  |  | `0xa4be60:sub_A4CDC0`<br>`0xa25300:sub_A27E80` |  |  |
| 32100 | S2C_REQUIRE_UDP_PACKET | S->C |  |  | `0xa60cd0:goto:LABEL_133`<br>`0xa28430:sub_A29BD0`<br>`0x80d250:sub_83D060` |  |  |
| 32101 | C2S_UDP_DATA | C->S |  |  |  |  | `00722AF0` ((char *)&v5 - (char *)v4)<br>`0083D060` (v29 - (_BYTE *)v28)<br>`00A29BD0` ((char *)&v5 - (char *)v4) |
| 32102 | S2C_ADD_UDP_PEER | S->C |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83D320` |  |  |
| 32103 | C2S_ADD_UDP_PEER_FAIL | C->S |  |  |  |  | `0083D320` (v17 - (_BYTE *)&v15)<br>`00AA5970` (v17 - (_BYTE *)&v15)<br>`00AEF220` (v27 - (_BYTE *)&v19) |
| 32104 | S2C_REMOVE_PEER | S->C |  |  |  |  |  |
| 32105 | C2S_P2P_READY | C->S |  |  |  |  |  |
| 32106 | S2C_P2P_All_READY | S->C |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83D520` |  |  |
| 32107 | C2S_START_P2P | C->S |  |  |  |  | `0083D520` (v17 - (_BYTE *)&v16)<br>`00AA5B70` (v17 - (_BYTE *)&v16)<br>`00AEF630` ((_BYTE *)v10 - (_BYTE *)v14) |
| 32108 | S2C_END_P2P | S->C |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83DB10` |  |  |
| 32109 | — | ? |  |  |  |  | `0083DB10` ((char *)&v6 - (char *)&v5)<br>`00AA5F20` ((char *)&v6 - (char *)&v5)<br>`00AEFA40` ((_BYTE *)v6 - (_BYTE *)v10) |
| 32110 | S2C_REMOVEALL_PEER | S->C |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83DC70` |  |  |
| 32111 | — | ? |  |  |  |  |  |
| 32112 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83E120` |  |  |
| 32113 | — | ? |  |  |  |  | `0083E120` ((char *)&v28 - (char *)v27)<br>`00AA61B0` ((char *)&v26 - (char *)v25)<br>`00AEFD10` ((char *)&v6 - (char *)v5) |
| 32114 | — | ? |  |  | `0xa60cd0:goto:LABEL_133`<br>`0x80d250:sub_83E6C0` |  |  |
| 32115 | — | ? |  |  |  |  | `0083E6C0` ((char *)&v16 - (char *)v15)<br>`00AA6690` ((char *)&v16 - (char *)v15)<br>`00AEFE90` ((char *)&v5 - (char *)v4) |
| 32117 | — | ? |  |  |  |  | `00A2B040` ((char *)&v5 - (char *)v4) |

## 3. 缺口

以下 ID 有 exe 分派但**無官方名稱**（官方版未定義，屬 TW 版特有或內部 ID）：

- 1038 — `0xa4be60:sub_A4CB90, 0xa25300:sub_A1D1A0,sub_581290,goto:LABEL_198`
- 1039 — `0xa4be60:sub_A4C790, 0xa25300:sub_A22560,sub_581290,goto:LABEL_198`
- 1040 — `0xa4be60:sub_A53920, 0xa25300:sub_A21950,sub_581290,goto:LABEL_198`
- 1041 — `0xa4be60:sub_A57020, 0xa25300:sub_A1BCA0,sub_549600`
- 1042 — `0xa4be60:sub_A54550, 0xa25300:sub_A1DD10,sub_549600`
- 1043 — `0xa4be60:sub_A53E50, 0xa25300:sub_A21FA0,sub_581290,goto:LABEL_198`
- 1044 — `0xa4be60:sub_A54A30, 0xa25300:sub_A1E0C0,sub_581290`
- 1045 — `0xa4be60:sub_A547D0, 0xa25300:sub_A1DE50,sub_581290,sub_549CA0,sub_438F20,sub_439170,sub_57B2B0,sub_582F20,sub_AC5D50,sub_42FF80,sub_560270,sub_55F230,sub_549D30,sub_5DEF40`
- 1046 — `0xa4be60:sub_A54900, 0xa25300:sub_A38F80`
- 1047 — `0xa4be60:sub_A59970, 0xa25300:sub_A41090`
- 1230 — `0xa4be60:sub_A4CEE0`
- 1240 — `0xa4be60:sub_A4D080`
- 1242 — `0xa4be60:sub_A4D190, 0xa25300:sub_A1F390,sub_57B2B0,sub_50CE50`
- 1243 — `0xa4be60:sub_A4D450`
- 1244 — `0xa4be60:sub_A4C900`
- 1245 — `0xa4be60:sub_A4CA70`
- 1300 — `0xa4be60:sub_A4D770, 0xa25300:vtbl+244`
- 1301 — `0xa4be60:sub_A487C0`
- 1304 — `0xa4be60:sub_A4CFA0`
- 1501 — `0xa60cd0:goto:LABEL_133, 0x6f4690:sub_723EA0, 0x642ec0:sub_657BC0, 0xa28430:sub_A3D920, 0x80d250:sub_841350, 0x5eb290:sub_602840, 0x5ece70:sub_602840, 0x856660:sub_860F00, 0x75c0f0:sub_767620`
- 1502 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_602DA0`
- 1503 — `0xa60cd0:goto:LABEL_133`
- 3016 — `0xa60cd0:goto:LABEL_133`
- 3017 — `0xa60cd0:goto:LABEL_133`
- 3018 — `0xa60cd0:goto:LABEL_133`
- 3019 — `0xa60cd0:goto:LABEL_133`
- 3020 — `0xa60cd0:goto:LABEL_133`
- 3021 — `0xa60cd0:goto:LABEL_133`
- 3022 — `0xa60cd0:goto:LABEL_133`
- 3023 — `0xa60cd0:goto:LABEL_133`
- 3024 — `0xa60cd0:goto:LABEL_133`
- 3025 — `0xa60cd0:goto:LABEL_133`
- 3026 — `0xa60cd0:goto:LABEL_133`
- 3027 — `0xa60cd0:goto:LABEL_133`
- 3028 — `0xa60cd0:goto:LABEL_133`
- 3029 — `0xa60cd0:goto:LABEL_133`
- 3030 — `0xa60cd0:goto:LABEL_133`
- 3031 — `0xa60cd0:goto:LABEL_133`
- 3032 — `0xa60cd0:goto:LABEL_133`
- 3033 — `0xa60cd0:goto:LABEL_133`
- 3034 — `0xa60cd0:goto:LABEL_133`
- 3035 — `0xa60cd0:goto:LABEL_133`
- 3036 — `0xa60cd0:goto:LABEL_133`
- 3037 — `0xa60cd0:goto:LABEL_133`
- 3038 — `0xa60cd0:goto:LABEL_133`
- 3039 — `0xa60cd0:goto:LABEL_133`
- 3040 — `0xa60cd0:goto:LABEL_133`
- 3506 — `0xa60cd0:goto:LABEL_133, 0x6f4690:sub_722EF0`
- 3513 — `0xa60cd0:goto:LABEL_133`
- 3514 — `0xa60cd0:goto:LABEL_133, 0x6f4690:sub_70D480, 0xa28430:vtbl+11,sub_5F7F20,sub_5ECE70, 0x80d250:sub_840F60`
- 3515 — `0xa60cd0:goto:LABEL_133, 0xa28430:sub_A3DE30`
- 4016 — `0xa28430:sub_A2E430`
- 4018 — `0xa28430:sub_A2E2F0`
- 4130 — `0xa28430:sub_A382A0`
- 4132 — `0xa28430:sub_A383B0`
- 5014 — `0xa4be60:sub_A58DE0`
- 5015 — `0xa4be60:sub_A58E00`
- 5032 — `0xa60cd0:goto:LABEL_133, 0xa28430:sub_A2F0A0, 0x5ece70:sub_5F1FE0`
- 5034 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5F6620`
- 5042 — `0xa28430:sub_A2ACC0`
- 5046 — `0xa60cd0:goto:LABEL_133, 0xa28430:sub_A2AD80, 0x5ece70:sub_5F0990`
- 5051 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5F0610`
- 5314 — `0xa60cd0:goto:LABEL_133`
- 5317 — `0xa60cd0:goto:LABEL_133, 0x6f4690:sub_70D1A0`
- 5552 — `0xa60cd0:sub_A68700, 0xa28430:sub_A37EE0, 0x5ece70:sub_5E7E20`
- 5562 — `0xa60cd0:sub_A687F0, 0xa28430:sub_A2F1A0, 0x5ece70:sub_5F15E0`
- 6076 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_817690`
- 6132 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_83BDF0`
- 6140 — `0xa60cd0:sub_A65D30`
- 6142 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_81ADD0`
- 6144 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_83C210`
- 6146 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_83BC90`
- 6171 — `0xa60cd0:goto:LABEL_133`
- 6172 — `0x6f4690:sub_71B940, 0x642ec0:sub_64F520, 0xa28430:sub_A3D3C0,vtbl+73, 0x80d250:sub_821FC0, 0x856660:sub_85A380, 0x75c0f0:sub_767030`
- 6186 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_81AA60`
- 6199 — `0xa28430:sub_A3DFC0, 0x80d250:sub_842490`
- 6220 — `0x6f4690:sub_6F7560, 0x642ec0:sub_64E710, 0xa28430:sub_A3D3C0, 0x5eb290:sub_5ECC80, 0x856660:sub_858FF0`
- 6222 — `0xa60cd0:goto:LABEL_133, 0xa28430:sub_5FBBC0,vtbl+11, 0x5eb290:sub_5FBBC0`
- 6344 — `0xa60cd0:sub_A672D0, 0x6f4690:sub_71C480, 0x642ec0:sub_6559C0, 0x80d250:sub_839F30`
- 6346 — `0xa60cd0:sub_A679D0, 0x6f4690:sub_71CDC0, 0x642ec0:sub_656190, 0x80d250:sub_83A6A0`
- 6348 — `0xa60cd0:sub_A670C0, 0x6f4690:sub_71C250, 0x642ec0:sub_655790, 0x80d250:sub_839D00`
- 6350 — `0xa60cd0:sub_A677C0, 0x6f4690:sub_71CB90, 0x642ec0:sub_655F60, 0x80d250:sub_83A470`
- 6390 — `0xa60cd0:sub_A68380, 0xa28430:sub_A2F650`
- 6392 — `0xa60cd0:sub_A685E0, 0xa28430:sub_A2F910`
- 6621 — `0xa4be60:sub_A58460`
- 6622 — `0xa4be60:sub_A58580`
- 6625 — `0xa4be60:sub_A48660, 0xa25300:vtbl+424`
- 6627 — `0xa4be60:sub_A4CAA0`
- 6628 — `0xa4be60:sub_A4CAD0`
- 6632 — `0xa4be60:sub_A58360`
- 6633 — `0xa4be60:sub_A580D0`
- 6660 — `0xa4be60:sub_A4C9B0`
- 6753 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5FD970`
- 6757 — `0xa60cd0:goto:LABEL_133`
- 6758 — `0xa60cd0:goto:LABEL_133, 0xa28430:UI(LABEL_53), 0x5ece70:sub_5EDC50`
- 6760 — `0xa60cd0:goto:LABEL_133, 0xa28430:UI(LABEL_53), 0x5ece70:sub_5EDFA0`
- 6762 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5EE1E0`
- 6763 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_80E780`
- 6803 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_840E80`
- 6807 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_840EF0`
- 6827 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_600860`
- 6828 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_600670`
- 7018 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_817470`
- 7019 — `0xa28430:sub_A2DBC0`
- 7071 — `0xa28430:sub_A2A940`
- 7073 — `0xa28430:sub_A29DC0`
- 7075 — `0xa28430:sub_A29FD0`
- 7092 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_81EAC0`
- 7094 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_81E9D0`
- 7095 — `0xa60cd0:goto:LABEL_133`
- 7097 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_83F3A0`
- 7112 — `0xa60cd0:goto:LABEL_133, 0x6f4690:sub_779C80, 0x642ec0:sub_779C80, 0xa28430:sub_A2E1F0, 0x80d250:sub_779C80, 0x856660:sub_779C80, 0x75c0f0:sub_779C80`
- 7420 — `0xa60cd0:sub_A6C3C0, 0x6f4690:sub_70CB90, 0x642ec0:sub_6566C0, 0x80d250:sub_81AC50, 0x856660:sub_85A200, 0x75c0f0:sub_766EB0`
- 7422 — `0xa60cd0:sub_A6C490, 0x6f4690:sub_70CC50, 0x642ec0:sub_656780, 0x80d250:sub_81AD10, 0x856660:sub_85A2C0, 0x75c0f0:sub_766F70`
- 8058 — `0xa28430:sub_A2AE10`
- 8064 — `0xa28430:sub_A2C910`
- 8066 — `0xa60cd0:goto:LABEL_133, 0x6f4690:sub_709670, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8072 — `0xa60cd0:sub_A74120, 0x80d250:sub_83CFA0`
- 8107 — `0xa28430:sub_A2C910`
- 8202 — `0xa28430:sub_A2C910,vtbl+76`
- 8204 — `0xa28430:sub_A2C910,vtbl+78`
- 8206 — `0xa28430:sub_A2C910,vtbl+79`
- 8252 — `0xa28430:sub_A2C910,vtbl+77`
- 8264 — `0xa28430:sub_A2C910,vtbl+80`
- 8280 — `0x6f4690:sub_6F67F0, 0x642ec0:sub_6439D0, 0xa28430:sub_A2C910, 0x80d250:sub_80EC60, 0x5ece70:sub_5EE800`
- 8304 — `0xa60cd0:sub_A73FE0, 0x5ece70:sub_5EEFA0`
- 8306 — `0xa60cd0:goto:LABEL_133, 0xa28430:sub_A2A6F0, 0x5ece70:sub_5EF0F0`
- 8309 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5FE0C0`
- 8362 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8363 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8365 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8367 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8370 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8372 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8373 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EC1C0`
- 8375 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8377 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EBF80`
- 8378 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EBB50`
- 8381 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5FA120`
- 8385 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8387 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EBD10`
- 8388 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8390 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8392 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8394 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8395 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8397 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8398 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8399 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8400 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8401 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8403 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5F9920`
- 8404 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5F9BC0`
- 8405 — `0xa28430:sub_A2C910`
- 8407 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8410 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8413 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EBAF0`
- 8414 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8417 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8418 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8419 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_601EC0`
- 8421 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8422 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8424 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8426 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 8430 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_601230`
- 8431 — `0xa60cd0:goto:LABEL_133, 0xa28430:sub_601100,vtbl+109, 0x5eb290:sub_601100`
- 8432 — `0xa60cd0:goto:LABEL_133, 0xa28430:sub_A3DA70, 0x5eb290:vtbl[60`
- 8433 — `0xa28430:sub_A29B20`
- 8450 — `0xa60cd0:goto:LABEL_133, 0xa28430:vtbl+109,vtbl+59, 0x5eb290:vtbl[59`
- 8496 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_80F5C0`
- 8501 — `0xa28430:sub_A380E0`
- 8551 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5EE900`
- 8610 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_834F10`
- 8613 — `0xa60cd0:goto:LABEL_133`
- 8614 — `0xa60cd0:goto:LABEL_133`
- 8615 — `0xa60cd0:goto:LABEL_133`
- 8701 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_80F340`
- 8703 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_80F370`
- 8711 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_80F040`
- 8713 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5F0850`
- 8715 — `0xa28430:vtbl+85`
- 8725 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5EE440`
- 8727 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5EE6F0`
- 8760 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5EC920`
- 8803 — `0xa28430:vtbl+81`
- 8805 — `0xa28430:UI(LABEL_53), 0x5ece70:vtbl[36`
- 9101 — `0xa60cd0:sub_A65B80`
- 9111 — `0xa60cd0:sub_A6A040`
- 9120 — `0xa60cd0:sub_A69E60`
- 9132 — `0xa60cd0:sub_A6C9E0`
- 9135 — `0xa60cd0:sub_A6D4D0`
- 9136 — `0xa60cd0:sub_A6D750`
- 9141 — `0xa60cd0:sub_A6E4D0`
- 9142 — `0xa60cd0:sub_A71950`
- 9143 — `0xa60cd0:sub_A71550`
- 9147 — `0xa60cd0:sub_A6E770`
- 9157 — `0xa60cd0:sub_A68BA0`
- 9158 — `0xa60cd0:sub_A68E50, 0xa28430:vtbl+67`
- 9161 — `0xa60cd0:sub_A713A0`
- 9171 — `0xa60cd0:sub_A695A0`
- 9177 — `0xa60cd0:sub_A697B0`
- 9181 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5FC330`
- 9185 — `0xa60cd0:goto:LABEL_133, 0x5eb290:sub_5FBF60`
- 9191 — `0xa60cd0:sub_A72240`
- 9195 — `0xa60cd0:goto:LABEL_133`
- 9199 — `0xa60cd0:goto:LABEL_133`
- 9201 — `0xa60cd0:goto:LABEL_133`
- 9211 — `0xa60cd0:goto:LABEL_133`
- 9230 — `0xa60cd0:sub_A64E90`
- 9233 — `0xa60cd0:sub_A64710`
- 9235 — `0xa60cd0:sub_A65900`
- 9237 — `0xa60cd0:sub_A65600`
- 9239 — `0xa60cd0:sub_A65220`
- 9240 — `0xa60cd0:sub_A65470`
- 9242 — `0xa60cd0:sub_A64670`
- 9250 — `0xa60cd0:sub_A652C0`
- 9254 — `0xa60cd0:sub_A64480`
- 9256 — `0xa60cd0:sub_A65B60`
- 9259 — `0xa60cd0:sub_A642D0`
- 9261 — `0xa60cd0:sub_A62C20`
- 9263 — `0xa60cd0:sub_A62DB0`
- 9265 — `0xa60cd0:sub_A62D50`
- 9267 — `0xa60cd0:sub_A6DB20`
- 9269 — `0xa60cd0:sub_A62B70`
- 9271 — `0xa60cd0:sub_A63450`
- 9273 — `0xa60cd0:sub_A63410`
- 9301 — `0xa60cd0:goto:LABEL_133, 0x6f4690:sub_5FCCF0, 0x642ec0:sub_5FCCF0, 0x80d250:sub_5FCCF0, 0x856660:sub_5FCCF0, 0x75c0f0:sub_5FCCF0`
- 9303 — `0xa60cd0:goto:LABEL_133, 0x6f4690:sub_5FD2F0, 0x642ec0:sub_5FD2F0, 0xa28430:UI(LABEL_53),sub_A3DC90, 0x80d250:sub_5FD2F0, 0x856660:sub_5FD2F0, 0x75c0f0:sub_5FD2F0`
- 9310 — `0xa60cd0:sub_A63EB0`
- 9311 — `0xa60cd0:sub_A64160`
- 9312 — `0xa60cd0:sub_A63D90`
- 9313 — `0xa60cd0:sub_A64010`
- 9314 — `0xa60cd0:sub_A63F70`
- 9316 — `0xa60cd0:sub_A63880`
- 9317 — `0xa60cd0:sub_A63930`
- 9318 — `0xa60cd0:sub_A635B0`
- 9322 — `0xa60cd0:sub_A6D930`
- 9326 — `0xa60cd0:sub_A6DC20`
- 9327 — `0xa60cd0:sub_A6D6C0`
- 9330 — `0xa60cd0:sub_A62EB0`
- 9332 — `0xa60cd0:sub_A63340`
- 9334 — `0xa60cd0:sub_A62F60`
- 9338 — `0xa60cd0:sub_A6DD90`
- 9346 — `0xa60cd0:sub_A639D0`
- 9348 — `0xa60cd0:sub_A63C70`
- 9350 — `0xa60cd0:sub_A62A40`
- 9351 — `0xa60cd0:sub_A62AC0`
- 9352 — `0xa60cd0:sub_A625E0`
- 9363 — `0xa60cd0:goto:LABEL_133`
- 9365 — `0xa60cd0:goto:LABEL_133`
- 9366 — `0xa60cd0:goto:LABEL_133, 0x5ece70:sub_5FBEB0`
- 9450 — `0xa60cd0:goto:LABEL_133, 0xa28430:UI(LABEL_53), 0x5ece70:sub_602930`
- 9500 — `0xa28430:sub_A40E70`
- 9502 — `0xa28430:sub_A40CC0`
- 9989 — `0xa60cd0:goto:LABEL_133`
- 9990 — `0xa60cd0:goto:LABEL_133`
- 9991 — `0xa60cd0:goto:LABEL_133`
- 10022 — `0x6f4690:sub_721150, 0x642ec0:sub_6578E0, 0xa28430:sub_A2EEA0, 0x80d250:sub_83BEF0, 0x5eb290:sub_5EB9C0,goto:LABEL_89`
- 10023 — `0xa28430:sub_A2EFA0, 0x5ece70:sub_5F1830`
- 12002 — `0xa60cd0:goto:LABEL_133`
- 15008 — `0xa60cd0:sub_A6F3E0`
- 15010 — `0xa60cd0:sub_A70070,goto:LABEL_96, 0xa28430:UI(LABEL_53), 0x5ece70:sub_5F4970`
- 15012 — `0xa60cd0:sub_A6FAA0`
- 15014 — `0xa60cd0:sub_A6EDE0`
- 15016 — `0xa60cd0:sub_A6EBF0`
- 15021 — `0xa60cd0:sub_A701B0`
- 15402 — `0xa60cd0:sub_A723B0`
- 20005 — `0xa4be60:sub_A4CDC0, 0xa25300:sub_A27E80`
- 32112 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_83E120`
- 32114 — `0xa60cd0:goto:LABEL_133, 0x80d250:sub_83E6C0`
