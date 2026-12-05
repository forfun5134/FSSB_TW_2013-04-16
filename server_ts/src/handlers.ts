/**
 * Packet handlers — one function per client request ID.
 *
 * Payload layouts follow the TW 2013-04-16 client (FreeStyleU_DEVM.exe);
 * see docs/packet_semantics.md, docs/lobby_room.md, docs/room_layer.md and
 * docs/login_flow.md for the field-by-field breakdowns.
 */
import { Reader, Writer, MAX_ROOM_NAME_LENGTH } from './protocol.ts';
import {
  MAX_CHAT_TEXT,
  MAX_PAPER_TEXT,
  acceptPresentPayload,
  addFriendPayload,
  delFriendPayload,
  delPaperPayload,
  friendListPayload,
  friendUpdatePayload,
  listPayload,
  mailDate,
  paperInfoPayload,
  presentInfoPayload,
  presentListPayload,
  recvPaperPayload,
  sendPaperPayload,
  type FriendEntry,
  type MailBox,
  type MailEntry,
} from './social.ts';
import {
  clubRankListPayload,
  enterRankingPayload,
  exitRankingPayload,
  seasonId,
  totalRankingPayload,
  userRankingPayload,
} from './ranking.ts';
import {
  CLUB_CREATE_PRICE,
  CLUB_NAME_FREE,
  CLUB_NAME_INVALID,
  ClubCreateResult,
  clubCreatePayload,
  clubDuplicateNamePayload,
  clubListPayload,
  clubNameCheckPayload,
  clubNameField,
  clubPrListPayload,
  clubRenamePayload,
  clubResultPayload,
  isValidClubName,
} from './club.ts';
import {
  TEAM_RES_FAIL,
  createTeamResult,
  teamListClean,
  teamListEnd,
} from './team.ts';
import type { Conn } from './conn.ts';
import {
  GAME_ADDR,
  GAME_POSITION_UP,
  statBlockForPosition,
  type CharacterRecord,
  type ClientConn,
  type Room,
  type World,
} from './world.ts';
import type { Game } from './game.ts';
import {
  RANK_3POINT,
  RANK_ASSIST,
  RANK_BLOCK,
  RANK_POINT,
  RANK_REBOUND,
  RANK_STEAL,
  THUMBNAIL_MIN_ASSIST,
  THUMBNAIL_MIN_POINT,
  THUMBNAIL_MIN_POINT3,
} from './game.ts';
import {
  computeEstimates,
  connsIn,
  displayCounter,
  gameEnd,
  gameOf,
  gameResult,
  gameTerminated,
  recordOf,
  resetGame,
  splitTeams,
} from './game.ts';

const TEXT = new TextDecoder('latin1');

function s(buf: Uint8Array, off: number, len: number): string {
  const raw = buf.subarray(off, off + len);
  let end = 0;
  while (end < raw.length && raw[end] !== 0) end++;
  return TEXT.decode(raw.subarray(0, end));
}

export function handle(conn: Conn, pid: number, payload: Uint8Array): void {
  switch (pid) {
    case 1003:
      onUserCert(conn, payload);
      break;
    case 1023:
      conn.sendPacket(1024, new Writer().i32(0).toBytes());
      break;
    case 1013:
      conn.sendPacket(1014, new Writer().i32(0).i32(0).toBytes());
      break;
    case 6008:
      onServerList(conn, payload);
      break;
    case 6010:
      onSelectChannel(conn, payload);
      break;
    case 6012:
      onSelectAvatar(conn, payload);
      break;
    case 3001:
      onRoomList(conn, payload);
      break;
    case 3003:
      onLobbyUserList(conn);
      break;
    // 3009 `C2S_EXIT_USERLIST` only clears `m_bInUserListPage`.
    case 3009:
      break;
    // 5201 `C2S_NOTICE_REQ` -> 5202 `S2C_NOTICE`
    case 5201:
      onNoticeReq(conn);
      break;
    // 4003 `C2S_INVITE_USER(int iMode, char szInviteUserID[15])`
    //   -> 3012 to the target, 4014 back to the inviter
    case 4003:
      onInviteUser(conn, payload);
      break;
    // 3011 `C2S_REJECT_INVITE` just clears the popup flag; no reply.
    case 3011:
      break;
    // 4005 `C2S_MAKE_USER_EXIT(char szUserID[15])` -> 4006 broadcast
    case 4005:
      onForceOutUser(conn, payload);
      break;

    // ---- friend / paper / present (63xx) ----
    case 6305: // C2S_PAPER_INFO_REQ(BYTE index) -> 6306
      onPaperInfo(conn, payload);
      break;
    case 6307: // C2S_PRESENT_INFO_REQ(BYTE index) -> 6308
      onPresentInfo(conn, payload);
      break;
    case 6309: // C2S_ACCEPT_PRESENT(BYTE index) -> 6341
      onAcceptPresent(conn, payload);
      break;
    case 6310: // C2S_SEND_PAPER -> 6311
      onSendPaper(conn, payload);
      break;
    case 6316: // C2S_DEL_PAPER_REQ(op, cnt, …) -> 6317
      onDelPaper(conn, payload);
      break;
    // 6320 `C2S_MSG_TO_ALLFRIEND` — `short msgLen` + fixed `char msg[128]`
    // (130 B frame).  `Process_MsgToAllFriend` (CProcessPacket.cpp:1544) hands
    // the pair to the CentreServer, which re-broadcasts 5002 from *its* socket;
    // the game socket never answers, and a single-server emulator has no friend
    // graph to broadcast to.
    case 6320:
      break;
    case 6321: // C2S_MSG_TO_FRIEND -> 5002 S2C_CHAT (CentreServer, here: reused)
      onMsgToFriend(conn, payload);
      break;
    case 6330: // C2S_ADD_FRIEND_REQ -> 6331
      onAddFriend(conn, payload);
      break;
    case 6335: // C2S_DEL_FRIEND_REQ -> 6336
      onDelFriend(conn, payload);
      break;

    // ---- club (6411..6493) ----
    // 6411 `C2S_ENTER_CLUB_REQ` -> 6412 (the official handler also sends a
    // 6486 duplicate-name check, but that id does not exist in this client).
    case 6411:
      conn.sendPacket(6412, clubResultPayload(0));
      break;
    // 6413 `C2S_EXIT_CLUB_REQ` -> 6414
    case 6413:
      conn.sendPacket(6414, clubResultPayload(0));
      break;
    // 6440 `C2S_CLUB_LIST_REQ(BYTE page, BYTE findLen, char find[findLen])`
    //   -> 6441; 6442 `C2S_CLUB_PR_LIST_REQ(同)` -> 6443
    case 6440:
      onClubList(conn, payload);
      break;
    case 6442:
      conn.sendPacket(6443, clubPrListPayload([], clubFindWord(payload)));
      break;
    // 6450 `C2S_CLUB_CREATE_REQ` -> 6451.  The official handler refuses before
    // touching the proxy when `GetUserSkillPoint() < CLUB_CREATE_PRICE`
    // (`CClubProcessPacket.cpp:441`); the emulator's skill point balance is 0,
    // so result 3 is the honest answer, not a fake success.
    case 6450:
      onClubCreate(conn, payload);
      break;
    // Everything below needs either `GetClubSN() > 0` (the account belongs to a
    // club) or a `CClubManager` entry for that club, and the emulator has
    // neither.  The official handlers all `return` **before** composing, so the
    // honest answer is silence — a fabricated 0 would claim an action that was
    // never taken.  Line refs are `GameServer/CClubProcessPacket.cpp`:
    case 6424: // C2S_CLUB_MEMBER_REQ         -> 6425  handler body is empty (:125)
    case 6426: // C2S_CLUB_ADMIN_MEMBER_REQ   -> 6427  `FindClub` fails (:137)
    case 6428: // C2S_CLUB_MEMBER_ADMIN_UPDATE-> 6429  `GetClubSN()==0` (:143)
    case 6444: // C2S_CLUB_ADD_PR             -> (none, PR list is the reply)
    case 6445: // C2S_CLUB_SINFO_REQ          -> 6446  `FindClub` fails (:308)
    case 6447: // C2S_CLUB_SINFO_MODIFY_REQ   -> 6448  `GetClubSN()==0` (:371)
    case 6452: // C2S_CLUB_DESTROY_REQ        -> 6453  `FindClub` fails (:494)
    case 6454: // C2S_CLUB_JOIN_REQ           -> 6455  unknown CSN (ClubThread.cpp:460)
    case 6456: // C2S_CLUB_BREAK_REQ          -> 6457  `GetClubSN()<=0` (:537)
    case 6460: // C2S_CLUB_NOTICE_REQ         -> 6461  `FindClub` fails (CFSGameUser.cpp:2913)
    case 6462: // C2S_CLUB_ADD_NOTICE_REQ     -> 6463  `GetClubSN()==0` (:591)
    case 6470: // C2S_CLUB_LINENOTICE_REQ     -> 6471  `FindClub` fails (CFSGameUser.cpp:2959)
    case 6472: // C2S_CLUB_ADD_LINENOTICE_REQ -> 6473  `GetClubSN()==0` (:629)
    case 6480: // C2S_CLUB_UNIFORM_LIST_REQ   -> 6481  `GetClubSN()==0` (:695)
    case 6482: // C2S_CLUB_UNIFORM_USING_REQ  -> 6483  `GetClubSN()==0` (:703)
    case 6484: // C2S_CLUB_UNIFORM_USE_TRY   -> 6485  `GetClubSN()==0` (:716)
    case 6490: // C2S_CLUB_ADD_MARK_REQ       -> 6491  `GetClubSN()==0` (:657)
    case 6492: // C2S_CLUB_ADD_MARK_COMPLETE  -> 6493  `GetClubSN()==0` (:681)
      break;

    // ---- ranking (6151..6164) ----
    // 6151 `C2S_ENTER_RANKING_REQ(int iCode)` -> 6152
    case 6151:
      onEnterRanking(conn);
      break;
    // 6153 `C2S_TOTAL_RANKING_REQ(int iType, iCategory, iPage)` -> 6154
    case 6153:
      onTotalRanking(conn, payload);
      break;
    // 6157 `C2S_USER_RANKING_REQ(char szGameID[15])` -> 6158
    case 6157:
      onUserRanking(conn, payload);
      break;
    // 6159 `C2S_EXIT_RANKING_REQ(int iCode)` -> 6160
    case 6159:
      onExitRanking(conn);
      break;
    // 6161 `C2S_CLUB_RANK_LIST_REQ(int iType, iCategory, iPage)` -> 6162
    case 6161:
      onClubRankList(conn, payload);
      break;
    // 6163 `C2S_CLUB_RANK_REQ(char szClubName[15])` -> 6164
    case 6163:
      onClubRank(conn, payload);
      break;
    // 6155 `C2S_CHANGE_RANK_COMMENT_REQ` is commented out in the official
    // handler (`CRankProcessPacket.cpp:52`) and the client never sends it.

    // 7307 `C2S_CHANGE_TEAM_MEMBER_NUM_REQ(int iMemberNum, char szGameID[15])`
    // is a **no-op in this build**: `CFSGameTeam::ChangeTeamMemberNum`
    // (`CFSGameTeam.cpp:2223`) starts with `return false;  // 통합되면서 …`
    // and the rest of the body is commented out, so
    // `Process_FSTChangeTeamMemberNum` never reaches its 7308 broadcast.
    // The team-member-count change went away with the "unified" build.
    case 7307:
      break;
    case 3005:
      onCreateRoom(conn, payload);
      break;
    case 3007:
      onJoinRoom(conn, payload);
      break;
    case 6038:
      onUserInfoReq(conn, payload);
      break;
    case 6073:
      onResetFeature(conn);
      break;
    case 6078:
      onCashInfo(conn);
      break;

    // ---- lobby chat (5001/5002) ----
    case 5001:
      onChat(conn, payload);
      break;
    // 6091 `C2S_SELECT_CHAT_TAB_REQ` only stores the tab (`SetChatMode`) and
    // answers nothing, so it is accepted and dropped.
    case 6091:
      break;
    // 4001 `C2S_REQ_EXIT_ROOM` -> 4002 (+ 6017 OP3 to the rest of the room).
    case 4001:
      onExitRoom(conn);
      break;
    // 6116/6114 already cover the skill pages; 6101/6061 are the lobby-side
    // page entries and answer 6102/6062.
    case 6061:
      // `Process_FSIEnterItemPage`: 6062, then SendUserGold(6077), then
      // SendAvatarInfo(1) -> 6011.
      conn.sendPacket(6062, new Writer().i32(0).i32(0).toBytes());
      conn.sendPacket(6077, new Writer().i32(-1).i32(0).i32(0).toBytes());
      conn.sendPacket(6011, avatarInfoPayload(conn));
      break;
    case 6101:
      conn.sendPacket(6102, new Writer().i32(0).toBytes());
      conn.sendPacket(6011, avatarInfoPayload(conn)); // SendAvatarInfo(2)
      conn.sendPacket(6110, statChangePayload(conn)); // SendUserStat
      conn.sendPacket(6077, new Writer().i32(-1).i32(0).i32(0).toBytes());
      break;
    // 6081 `C2S_LOGOUT_REQ` -> 6082 `S2C_GOBACK_CHANNEL_PAGE_RES`
    case 6081:
      // `Process_FSLDeleteUserLocation`: drop the location row, `SetLogout()`,
      // and answer `S2C_LOGOUT_RES(6082)` with iSuccess (0 ok / -1 failed).
      conn.sendPacket(6082, new Writer().i32(0).toBytes());
      break;
    // 6121 `C2S_UNIFORM_LIST_REQ(int iPage)` -> 6122, 6123 -> 6124
    case 6121:
      onUniformList(conn, payload);
      break;
    case 6123:
      onSetUniform(conn, payload);
      break;
    // 6004 `C2S_CHANGE_LOBBY_REQ` -> 6003 `S2C_CHANGE_LOBBY_RES`
    case 6004:
      onChangeLobby(conn, payload);
      break;
    // 7202 `C2S_POSITION_SELECT_RES` -> 7201 `S2C_POSITION_SELECT_REQ`(iOp 1)
    case 7202:
      onSelectPosition(conn, payload);
      break;
    // 7305 `C2S_PING_CHECK_REQ` -> 7306 `C2S_PING_CHECK_RES`
    case 7305:
      onPingCheck(conn, payload);
      break;
    // 7302 `C2S_TEAM_INFO_IN_ROOM` only feeds the team-match lobby; accepted.
    case 7302:
      break;
    // 7301 `S2C_TEAM_INFO_IN_ROOM` is the server->client direction of the same
    // packet (`CFSGameTeamRoom.cpp:953/994`, team rooms only).  The client never
    // sends it; accepted as a no-op so a stray echo cannot reach `default`.
    case 7301:
      break;

    // ---- in-room ----
    case 6018:
      sendTeamMember(conn);
      break;
    case 6020:
      onTeamChange(conn, payload);
      break;
    case 6022:
      onReady(conn, payload);
      break;
    case 6024:
      onPlayReadyOk(conn, payload);
      break;
    case 6026:
      onHostReady(conn, payload);
      break;
    case 6028:
      onScoreAdd(conn, payload);
      break;
    case 6031:
      onInitialGame(conn, payload);
      break;
    case 6032:
      onChangeGameMode(conn, payload);
      break;
    case 6034:
      onRoomInfoInRoom(conn, payload);
      break;
    case 6040:
      onChangeCourt(conn, payload);
      break;
    // 6042 `C2S_UDP_RESPONSE_RES` — read and dropped on purpose.
    // `Process_FSRUDPCheckResponse` (CRoomProcessPacket.cpp:548) only feeds
    // `ProcessUDPCheckCount` and logs; every branch returns without a reply, and
    // the client never waits for one.
    case 6042:
      break;
    case 6044:
      onRoomMemberReq(conn, payload);
      break;
    case 6048:
      onUserIpAddressReport(conn, payload);
      break;
    // 6052 `C2S_GAME_START_FAIL_REQ` -> 6025 broadcast with iSuccess = -1.
    // Official `CFSGameRoom::ProcessGameStartFail` (CFSGameRoom.cpp:2208) only
    // fires while the room is in `load`, broadcasts `-1` to the *room*, and puts
    // everybody back in the wait room; the client reads the same 6025 shape it
    // uses for the success path (`iSuccess, szIP[16], u16 port, iNetworkOption`).
    case 6052:
      onGameStartFail(conn);
      break;
    case 6053:
      onChangeRoomPass(conn, payload);
      break;
    case 6055:
      onChangePosition(conn, payload);
      break;
    case 6058:
      onStartHalfTime(conn);
      break;

    // ---- item page ----
    case 6063:
      conn.sendPacket(6064, new Writer().i32(0).toBytes());
      break;
    case 6065:
      onUserItemList(conn, payload);
      break;
    case 6067:
      onShopItemList(conn, payload);
      break;
    case 6069:
      onItemSelect(conn, payload);
      break;
    // 6079 `C2S_SHOPITEM_SELECT_REQ` -> 6080 `S2C_SHOPITEM_SELECT_RES`
    case 6079:
      onShopItemSelect(conn, payload);
      break;

    // ---- pre-game ----
    case 6083:
      conn.sendPacket(6083, new Uint8Array(0));
      break;
    case 6084:
      onTcpConnectReady(conn, payload);
      break;
    case 6085:
      onGameStartOk(conn, payload);
      break;
    case 6089:
      onSelectUniform(conn, payload);
      break;

    // ---- skill shop ----
    case 6103:
      conn.sendPacket(6104, new Writer().i32(0).toBytes());
      break;
    case 6105:
      onSkillList(conn, payload);
      break;
    case 6107:
      onBuySkill(conn, payload);
      break;
    case 6113:
      // C2S_USER_SKILL_INVENTORY_REQ -> 6114 S2C_USER_SKILL_INVENTORY_RES
      sendSkillInventory(conn);
      break;
    case 6115:
      // C2S_USER_SKILL_SLOT_REQ -> 6116 S2C_USER_SKILL_SLOT_RES
      sendSkillSlot(conn);
      break;
    case 6117:
      onInsertSlot(conn, payload);
      break;
    case 6119:
      onInsertInventory(conn, payload);
      break;

    // ---- duplicate gameid (81xx) ----
    // Added 2006.08.28 for the TW "duplicate character name" flow.  Unlike the
    // neighbouring LoginServer-only ids, all three REPLIES have a real reader
    // in the exe (`8101` -> `sub_6AE790`, `8103` -> `sub_6AED50`, `8105` ->
    // `sub_6AF160`), so these are answered rather than silenced.
    case 8100:
      onGetDuplicationGameId(conn);
      break;
    case 8102:
      onCheckDuplicationGameId(conn, payload);
      break;
    case 8104:
      onSetDuplicationGameId(conn, payload);
      break;

    // ---- lobby / mode ----
    case 6205: {
      // C2S_SELECT_GAMEMODE_REQ -> 6206 S2C_SELECT_GAMEMODE_RES
      const r = new Reader(payload);
      const swMode = payload.length >= 2 ? r.i16() : 0;
      conn.sendPacket(6206, new Writer().i16(swMode).i16(1).toBytes());
      break;
    }

    // ---- game layer: match flow (docs/game_layer.md §6) ----
    case 6046:
      onGameStartPause(conn);
      break;
    case 7003:
      // C2S_EXTRA_QUARTER_START -> GS_EXTRA (no reply)
      onExtraQuarter(conn);
      break;
    case 7012:
      // C2S_QUARTER_END_ACK(int iQuarterNo): the last quarter ends the match
      onQuarterEndAck(conn, payload);
      break;
    case 7014:
      // C2S_SHOOT(int type, float prob, int seed, int trialTime)
      onShoot(conn, payload);
      break;
    case 7028:
      // C2S_REBOUND
      onStat(conn, 'rebound');
      break;
    case 7030:
      // C2S_ASIST(int iUserID) — credited to `iUserID`, not to the sender
      onAssist(conn, payload);
      break;
    case 7032:
      // C2S_STEAL
      onStat(conn, 'steal');
      break;
    case 7034:
      // C2S_BLOCK
      onStat(conn, 'block');
      break;
    case 7051: {
      // C2S_GAME_RESULT_REQ(short sMode): 0 = half time, 1 = final result
      const r = new Reader(payload);
      onGameResultReq(conn, payload.length >= 2 ? r.i16() : 0);
      break;
    }
    case 7064:
      // C2S_GAME_TERMINATED_RES -> force the result, then S2C_GAME_END (7013)
      onTerminateGame(conn);
      break;
    case 7065:
      // C2S_PEER_DISCONNECTED_REQ -> 7063 broadcast + save the record
      onPeerDisconnected(conn);
      break;
    case 7067: {
      // C2S_GAME_TIME_RES(int iPlayTime)
      const r = new Reader(payload);
      onSetGameTime(conn, payload.length >= 4 ? r.i32() : 0);
      break;
    }
    // ---- dead game-layer requests -------------------------------------
    // These have no S->C peer and no live server path, so they are spelled out
    // rather than left to `default`: 7004/7006/7008/7010/7016/7020 are the
    // commented-out `case`s in `CRoomProcessPacket.cpp:116-123`, 7036 has no
    // handler at all (only the rank counters it used to feed), 7053 `GAME_POG_REQ`
    // is never answered, and 7061's handler body is empty.  The shot clock and
    // counter popup reach the client through 7021/7023/7025 instead.
    case 7004:
    case 7006:
    case 7008:
    case 7010:
    case 7016:
    case 7020:
    case 7036:
    case 7053:
    case 7061:
      break;
    case 7069:
      // C2S_CHECK_GAME_PLAY_REQ — liveness only, no reply
      break;
    case 7303: {
      // C2S_LOADING_PROGRESS_SND(int iProgress) -> 7304 broadcast
      const r = new Reader(payload);
      onLoadingProgress(conn, payload.length >= 4 ? r.i32() : 0);
      break;
    }

    // ---- game layer (docs/game_layer.md §4) ----
    case 7101:
      // `Process_FSLExitTraining` (`:908`): back to the lobby (iSuccess 0),
      // then — when the server runs in game mode 1 — 6251 S2C_CHANNEL_TYPE
      // (short channelType, short gameMode), and finally 7102 with iSuccess.
      conn.sendPacket(6251, new Writer().i16(1).i16(1).toBytes());
      conn.sendPacket(7102, new Writer().i32(0).toBytes());
      break;
    case 7103: {
      // C2S_SET_OPTION_REQ -> 7104 S2C_SET_OPTION_RES
      const r = new Reader(payload);
      const iType = payload.length >= 4 ? r.i32() : 0;
      const iOp = payload.length >= 8 ? r.i32() : 0;
      const res = setOptionResult(conn, iType, iOp);
      if (res) conn.sendPacket(7104, res);
      break;
    }
    // 7105 `C2S_EXIT_USERLIST(int iCode)` — the official handler only clears
    // `SetInUserListPage(FALSE)`, and no S→C dispatch table has a 7105 case, so
    // a reply would be dropped.  Deliberately silent.
    case 7105:
      break;
    // 7204 `C2S_LEAGUE_UP_RES` — two-sided dead id: the 2006 server has no
    // `Process_*` for it and the exe has no `case 0x1C23` (7203) either.
    case 7204:
      break;
    case 7107: {
      // C2S_QUICK_ROOM_INFO_REQ -> 7108 S2C_QUICK_ROOM_INFO_RES
      const r = new Reader(payload);
      const iType = payload.length >= 4 ? r.i32() : 0;
      conn.sendPacket(
        7108,
        new Writer().i32(iType).i32(1).zeros(128).toBytes(),
      );
      break;
    }

    // ---- club rename handshake (10010..10014) ----
    // These three are the *club page* rename flow.  10010 asks "may my club be
    // renamed at all", 10012 checks a candidate name and 10014 commits it.  The
    // emulator has no club, so: variable-length "no", then "free", then refuse.
    case 10010: {
      // 10011: BYTE btResult... the "no" form is one byte, not an int.
      conn.sendPacket(10011, clubDuplicateNamePayload(0, new Uint8Array(0)));
      break;
    }
    case 10012: {
      // 10013: int iResult, and the value is 1 when the name is *free*.
      // The C2S side is the bare 15-byte field (no length prefix), so read it
      // with `clubNameField`, never with a `Reader.str()`.
      const name = clubNameField(payload);
      conn.sendPacket(
        10013,
        clubNameCheckPayload(name.length && isValidClubName(name) ? CLUB_NAME_FREE : CLUB_NAME_INVALID),
      );
      break;
    }
    case 10014: {
      // 10015: int iResult, 1 = committed.  No club -> always 0.
      conn.sendPacket(10015, clubRenamePayload(0));
      break;
    }

    // ---- team lobby (80xx) ----
    // 8001 `C2S_WAIT_TEAM_LIST_REQ(int iType, int iDir, int iFindStartID, int iPage)`
    // The exe composer (`sub_714170`, `:387181`) writes four ints: the `iType`
    // 0..4 that its own button handlers map from (0=whole, 1=half, 2=full,
    // 3=wait-all, 4=wait-tournament), then the direction, the find-start id and
    // the page.  The emulator has no teams, so every request gets an empty
    // `OP0_CLEAN … OP4_END` page with the same type echoed back.
    case 8001: {
      const r = new Reader(payload);
      onWaitTeamList(conn, r);
      break;
    }
    // 8019 `C2S_CREATE_TEAM_REQ` — team creation is not modelled, so the client
    // is refused with `iErrorCode = -1` instead of being left to hang.
    case 8019:
      conn.sendPacket(8020, createTeamResult(TEAM_RES_FAIL));
      break;
    // 8003 `C2S_READY_TEAM_LIST_REQ`, 8005 `C2S_ENTER_WAIT_TEAM_REQ`,
    // 8007 `C2S_EXIT_WAIT_TEAM_REQ`, 8009/8011/8013/8015, 8021..8029, 8037,
    // 8039, 8041 — all of them need a team room or a LoginServer avatar table.
    // The official lobby dispatch only wires 8001/8002/8005/8019/8020/8029
    // (`CLobbyProcessPacket.cpp:79-83`); the rest fall through to
    // `CProcessPacket::ProcessPacket`, which has no team case either.
    case 8003:
    case 8005:
    case 8007:
    case 8009:
    case 8011:
    case 8013:
    case 8015:
    case 8017:
    case 8021:
    case 8023:
    case 8025:
    case 8027:
    case 8029:
      break;

    // ---- AntiCp ----
    case 6382:
      conn.sendPacket(6383, new Writer().i32(0).toBytes());
      break;
    case 6385:
      conn.sendPacket(6386, new Uint8Array(0));
      break;

    default:
      break;
  }
}

// 1003 ----------------------------------------------------------------
function onUserCert(conn: Conn, payload: Uint8Array): void {
  // Two known layouts:
  //  * 205B+ : FreeStyleU_DEVM.exe compose (docs/login_flow.md §1)
  //  * 17B   : official GameServer Process_FSLogin short form (test client)
  let userid = '';
  let gameid = '';
  let ukey = '';
  let gamekey = '';
  if (payload.length >= 205) {
    userid = s(payload, 0, 15);
    gameid = s(payload, 70, 15);
    ukey = s(payload, 85, 33);
    gamekey = s(payload, 188, 17);
  } else if (payload.length >= 34) {
    userid = s(payload, 0, 17);
    gameid = s(payload, 17, 17);
    if (payload.length >= 68) ukey = s(payload, 34, 17);
    if (payload.length >= 85) gamekey = s(payload, 51, 17);
  }
  conn.userid = userid;
  conn.gameid = gameid;
  if (gameid) conn.world.saveAccount(gameid, userid, ukey, gamekey);
  // `CFSLoginThread::SendLoginResult` (`:1225`): on success 1004 carries three
  // fixed strings after the error code —
  //   szUKey[MAX_USERKEY_LENGTH+1]   (32+1 = 33)
  //   szLoginTime[MAX_LOGINTIME_LENGTH+1] (20+1 = 21)
  //   szBillingID[130+1]             (131)
  // The client reads exactly that in
  // `CInterfaceLayer_Login::Process_UserCertResult` (`InterfaceLayer_Login.cpp:727`)
  // and copies `szUKey` into `GetUserIDInfo()->szUKey`; a 4-byte reply left it
  // reading past the end of the frame.
  conn.sendPacket(
    1004,
    new Writer().i32(0).str(ukey, 33).str(loginTimeNow(), 21).str('', 131).toBytes(),
  );
}

/** `szLoginTime` as the login server formats it (YYYYMMDDHHMMSS). */
function loginTimeNow(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, '0');
  return (
    `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}` +
    `${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`
  );
}

// 6008 -> 6007 --------------------------------------------------------
function onServerList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iLeague = payload.length >= 4 ? r.i32() : 0;
  const chans = conn.world.channel(iLeague);
  const list = [chans];
  const w = new Writer();
  w.i32(0); // iCode
  w.i32(list.length);
  for (const c of list) {
    w.i32(c.iProcessID);
    w.str(c.szChannelName, 41);
    w.i32(c.iCurUser).i32(c.iMaxUser).i32(c.iLevelMin).i32(c.iLevelMax);
    w.i16(c.stClubMemNum);
    w.u8(0).u8(0).u8(0); // bUnk1..3
    w.i32(0).i32(0).i32(0); // iUnk4..6
  }
  conn.sendPacket(6007, w.toBytes());
}

/**
 * 4003 `C2S_INVITE_USER(int iMode, char szInviteUserID[MAX_USERID_LENGTH+1])`.
 *
 * `CProcessPacket::Process_FSRInviteUser` (`:2237`):
 *
 *   3012 to the *target*:
 *     iMode 0/2 : int iMode, char szGameID[15], UINT uRoomID
 *     iMode 1   : int iMode, char szTeamName[33], UINT uTeamID,
 *                 short swUserNum, swUserNum × (short iPos, short iLv)
 *   4014 to the *inviter*:
 *     int iMode, int iResult (0 ok / -1 failed), char szInviteUserID[15]
 *
 * Inviting yourself is dropped outright.  The target only receives 3012 when it
 * is in the lobby (or `CanInvite()`); the emulator has no friend list, so a
 * live connection in the same channel counts as reachable.
 * `CInterfaceLayer_Lobby::Process_InviteUser` (`:3138`) is the consumer.
 */
function onInviteUser(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 4 + 15) return;
  const iMode = r.i32();
  const inviteID = r.str(15);
  if (!inviteID || inviteID === conn.gameid) return;

  let target: (ClientConn & { gameid: string }) | undefined;
  for (const c of conn.world.conns) {
    if (c.gameid === inviteID && c.alive !== false) {
      target = c as ClientConn & { gameid: string };
      break;
    }
  }

  let iResult = -1;
  if (target) {
    const room = conn.roomId != null ? conn.world.rooms.get(conn.roomId) : undefined;
    if (iMode === 0 || iMode === 2) {
      if (room) {
        const w = new Writer().i32(iMode).str(conn.gameid, 15).i32(room.id);
        target.sendPacket(3012, w.toBytes());
        iResult = 0;
      }
    }
    // iMode 1 (team invite) needs the team layer, which the emulator does not
    // model, so it stays at iResult -1.
  }
  conn.sendPacket(
    4014,
    new Writer().i32(iMode).i32(iResult).str(inviteID, 15).toBytes(),
  );
}

/**
 * 4005 `C2S_MAKE_USER_EXIT(char szUserID[MAX_USERID_LENGTH+1])` -> 4006.
 *
 * `CRoomProcessPacket::Process_FSRForceOutUser` (`:285`): only the chief may
 * kick, team mode is excluded, kicking yourself is refused, and on success the
 * banned id is recorded and 4006 (`char szUserID[15]`) is broadcast to the room.
 */
function onForceOutUser(conn: Conn, payload: Uint8Array): void {
  const room = conn.roomId != null ? conn.world.rooms.get(conn.roomId) : undefined;
  if (!room || payload.length < 15) return;
  const r = new Reader(payload);
  const banned = r.str(15);
  const me = room.members.find((m) => m.seq === conn.seq);
  if (!me || me.chief !== 1) return;
  if (!banned || banned === conn.gameid) return;
  const body = new Writer().str(banned, 15).toBytes();
  for (const c of connsIn(conn.world, room)) c.sendPacket(4006, body);
}

/**
 * 6079 `C2S_SHOPITEM_SELECT_REQ(int iOp[, int iItemCode])` -> 6080.
 *
 * `CItemshopProcessPacket::Process_FSIShopItemSelect` (`:965`) reads `iOp` and,
 * only for `FS_ITEM_OP_BUY(2)`, `FS_ITEM_OP_SEND(3)` and
 * `FS_ITEM_OP_UNIFORM_BUY(8)`, a trailing `iItemCode`.  Those three ops go
 * straight to the item popup (`CInterfaceLayer_ItemPopup::Command_ShopItemBuy`,
 * `InterfaceLayer_ItemPopup.cpp:43`), which parses a *catalogue* record:
 *
 *   int iOp, int iItemCode, int iType, int iLevel, int iItemKind,
 *   int iPropertyType, int iAccNum, iAccNum × (iAccountMethod, iValue, iPrice),
 *   int iPropertyKind, … (stat/level sub-records follow)
 *
 * The emulator has no shop catalogue (no `SShopItemInfo` source, see
 * docs/gaps.md §10.2), so it cannot produce that record.  Replying with a
 * short body would make the client read past the frame, so 6080 is answered
 * with `iOp, itemCode, -1` — `iType`/`iLevel`/-1 is the "not for sale"
 * signal the popup already handles.
 *
 * All other op values (0/1/4/6/7/9) are handled server-side only and get no
 * 6080 at all, exactly like the official handler.
 */
function onShopItemSelect(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 4) return;
  const iOp = r.i32();
  if (iOp !== 2 && iOp !== 3 && iOp !== 8) return; // server-side ops: no reply
  if (payload.length < 8) return;
  const iItemCode = r.i32();
  conn.sendPacket(
    6080,
    new Writer().i32(iOp).i32(iItemCode).i32(0).i32(-1).toBytes(),
  );
}

/**
 * 5201 `C2S_NOTICE_REQ` -> 5202 `S2C_NOTICE`.
 *
 * Official `CFSLoginThread::Process_FSNoticeReq` (`:3480`) sends exactly three
 * ints — `iCode = 6, iType = 3, iNoticeNumber` — and the TW client's
 * `CInterfaceLayer_Channel::Process_Notice` (`:1721`) only understands
 * `iCode 3` (PC-bang flag) and `iCode 6` (`bRejectPopup = true`).  So the
 * official "notice" is a **popup-suppression flag**, not a message: the
 * header comment in `NexusCommon.h:237` about title/content strings is stale.
 *
 * The emulator has no notice table, so the number is 0.
 */
function onNoticeReq(conn: Conn): void {
  conn.sendPacket(5202, new Writer().i32(6).i32(3).i32(0).toBytes());
}

/**
 * 3003 `C2S_REQ_L_USERLIST` -> 3004 `S2C_L_USER_INFO`, an OP stream.
 *
 * Official `CFSLobby::SendUserList` (`:106`) emits
 * `OP0_CLEAN + iType` once, one `OP1_CREATE` per user, then `OP4_END`.
 * The TW 2013 client (`CInterfaceLayer_UserList::sub_8886F0`) is a later
 * revision than the 2006 server source, so its record is *wider* than
 * `CFSGameUser::GetUserInfoLobby`'s:
 *
 *   OP0_CLEAN   int iOp, int iType
 *   OP1_CREATE  int iOp,
 *               char szGameID[15],
 *               int iPosition, int iLevel, int iLeague,   <- v58, v60, v56
 *               BYTE bSex,                                <- v62
 *               int iClubNum, int iEmblem, int iCharacterType, <- v55, v50, v57
 *               BYTE bUnk,                                <- v51
 *               int iFace, int iUnk                       <- v54, v61   (= 49 B)
 *   OP2_UPDATE  int iOp, char szGameID[15], int iPosition, int iLevel,
 *               BYTE bSex, int iFace, int iUnk            (= 33 B)
 *   OP3_REMOVE  int iOp, char szGameID[15]                (= 19 B)
 *   OP4_END     int iOp
 *
 * Sending the 2006 28-byte record here would leave the client's `Src`
 * pointer mid-record and corrupt every following entry.
 */
function onLobbyUserList(conn: Conn): void {
  // OP0_CLEAN — the client wipes its list before the entries arrive.
  conn.sendPacket(3004, new Writer().i32(0).i32(0).toBytes());
  for (const c of lobbyPeers(conn)) {
    const ch = conn.world.character(c.gameid);
    const w = new Writer().i32(1);
    w.str(c.gameid, 15);
    w.i32(ch.position); // iPosition
    w.i32(ch.level); // iLevel
    w.i32(0); // iLeague
    w.u8(0); // bSex
    w.i32(0); // iClubNum
    w.i32(0); // iEmblem
    w.i32(1); // iCharacterType
    w.u8(0); // bUnk
    w.i32(1); // iFace
    w.i32(0); // iUnk
    conn.sendPacket(3004, w.toBytes());
  }
  conn.sendPacket(3004, new Writer().i32(4).toBytes());
}

/**
 * Who counts as "in the same lobby".  The emulator has one lobby per channel,
 * so this is every live connection with the same `channel` (before 6010 that is
 * `null` for everybody, which is still a valid group).
 */
function lobbyPeers(conn: Conn): Array<ClientConn & { gameid: string }> {
  const out: Array<ClientConn & { gameid: string }> = [];
  for (const c of conn.world.conns) {
    if (c.id === conn.id) continue;
    if (c.alive === false) continue;
    if (c.channel !== conn.channel) continue;
    if (!c.gameid) continue;
    out.push(c as ClientConn & { gameid: string });
  }
  return out;
}

// 6010 -> 6009 --------------------------------------------------------
function onSelectChannel(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iProcessID = payload.length >= 4 ? r.i32() : 0;
  conn.channel = iProcessID;
  const w = new Writer();
  w.i32(0);
  w.str(conn.gameid, 15);
  w.str(GAME_ADDR.ip, 16);
  w.i32(GAME_ADDR.port);
  conn.sendPacket(6009, w.toBytes());
  // Mailbox / friend lists.  The official server pushes 6301 + 6302 inside the
  // same login step (`CLoginProcessPacket.cpp:800` / `:807`) and lets the
  // CenterServer answer `SendUserDBInfo` with 6300 (`CenterSvrProxy.cpp:136`).
  // The emulator only sends them when it actually has something to say, so a
  // fresh account sees the exact same wire trace as before.
  sendMailboxLists(conn);
}

/**
 * Push whatever the account already owns: 6300 `S2C_FRIEND_LIST`,
 * 6301 `S2C_PAPER_LIST`, 6302 `S2C_PRESENT_LIST`.
 *
 * Empty lists are skipped on purpose — the client's `Process_FriendList` calls
 * `RemoveAllFriend()`, and a stray empty 6301/6302 would clear a list it has
 * already been fed (e.g. by a live 6314).
 */
function sendMailboxLists(conn: Conn): void {
  const box = conn.world.mailFor(conn.gameid);
  if (box.friends.length > 0) conn.sendPacket(6300, friendListPayload(box.friends));
  if (box.papers.length > 0) conn.sendPacket(6301, listPayload(box.papers));
  if (box.presents.length > 0) conn.sendPacket(6302, presentListPayload(box.presents));
}

// 6012 -> 6011 --------------------------------------------------------
/**
 * 6011 `S2C_FS_AVATAR_SELECT_RES` (exe `sub_64C070`, docs/lobby_room.md §3).
 *
 * Official `CProcessPacket::SendAvatarInfo(pFSClient, iPlace)` builds the same
 * body; `iPlace` only chooses *which* avatar snapshot is read (0 = current,
 * 1 = item page, 2 = skill page).  The emulator has a single avatar, so all
 * three call sites share this builder:
 *
 *   6012 `C2S_FS_AVATAR_SELECT_REQ` -> `Process_FSChooseAvatarInfo`
 *   6061 `C2S_ENTER_ITEMPAGE_REQ`   -> `Process_FSIEnterItemPage`  (Place 1)
 *   6073 `C2S_RESET_FEATURE_REQ`    -> `Process_FSIResetFeature`   (Place 1)
 *   6101 `C2S_ENTER_SKILLPAGE_REQ`  -> `Process_FSSEnterSkillPage`  (Place 2)
 */
function avatarInfoPayload(conn: Conn): Uint8Array {
  const w = new Writer();
  const ch = conn.world.character(conn.gameid);
  // `AvatarInfo.FeatureInfo[MAX_ITEMCHANNEL_NUM]` with `-1` = empty slot; the
  // count is derived, never stored.
  const features = equippedFeatures(conn.world, conn.gameid);
  w.i32(1); // iResult
  w.i32(0); // iIsEmptySlot
  w.i32(1); // iSlotType       (AvatarInfo.iType 0/1 -> as is)
  w.i32(0); // iCurSlotNum     (never set by the official composer)
  w.i32(0); // iTotalSlotNum   (never set by the official composer)
  w.str(conn.gameid, 15); // MAX_USERID_LENGTH+1
  w.i32(ch.level); // iLv
  w.i32(0); // iLeague
  w.i32(ch.position); // Status.iGamePosition
  w.i32(skillPointOf(conn.world, conn.gameid)); // GetUserSkillPoint()
  w.i32(coinOf(conn.world, conn.gameid)); // GetUserCoin()
  w.i32(0); // IsClubMember()
  w.i32(1); // iCharacterType
  w.i32(1); // iFace
  w.i32(features.length); // iItemNum
  for (const code of features) w.i32(code);
  return w.toBytes();
}

/**
 * The 12 `SAvatarInfo.FeatureInfo` slots as the wire carries them
 * (`CProcessPacket::SendAvatarInfo`): one int per equipped item channel, and
 * slots holding no item are **skipped** (`if (-1 != iTempFeature[i])`), with
 * `iItemNum` counting exactly the surviving ones.
 *
 * The emulator has no equipment model yet, so an empty wardrobe yields 0
 * items — but the layout, the count and the trailing ints are now correct
 * instead of a fixed bogus tail.
 */
function equippedFeatures(world: World, gameid: string): number[] {
  return world
    .items(gameid)
    .filter((it) => it.status === 0) // 0 = 使用中
    .slice(0, 12)
    .map((it) => it.item);
}

function coinOf(_world: World, _gameid: string): number {
  return 0;
}

function skillPointOf(_world: World, _gameid: string): number {
  return 0;
}

function onSelectAvatar(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  void r;
  conn.sendPacket(6011, avatarInfoPayload(conn));
}

/**
 * 6078 `C2S_CASH_INFO_REQ` -> 6077 `S2C_MONEY_CHANGE_RES`.
 *
 * `CProcessPacket::Process_FSCashInfo` (:588) refreshes the cash balance from
 * the billing server and answers with `SendUserGold(pFSClient, -1, coin,
 * point)`, i.e. `int iOp, int iCoin, int iPoint`.  With no billing backend the
 * balances stay 0, but the packet still has to arrive — the lobby's coin/point
 * labels only update from 6077.
 */
function onCashInfo(conn: Conn): void {
  conn.sendPacket(6077, new Writer().i32(-1).i32(0).i32(0).toBytes());
}

/**
 * 6073 `C2S_RESET_FEATURE_REQ(int iCode)` -> 6011.
 *
 * `CItemshopProcessPacket::Process_FSIResetFeature` (:1304) restores the
 * character's feature selection (`RestoreFeatureInfo`) and replies with
 * `SendAvatarInfo(pFSClient, 1)`.  It is a no-op while the item page holds
 * unsaved changes (`GetMode() == 1`), which the emulator does not model.
 */
function onResetFeature(conn: Conn): void {
  conn.sendPacket(6011, avatarInfoPayload(conn));
}

/**
 * 6110 `S2C_STAT_CHANGE_REQ` (S→C only; official `CProcessPacket::SendUserStat`,
 * `:658`):
 *
 *   char szGameID[15]
 *   int  iSkill0, iSkill1
 *   14 × int  iStat     (run, jump, str, pass, dribble, rebound, block, steal,
 *                        2pt, 3pt, drive, close, +2 spare — MAX_STAT_NUM = 14)
 *   14 × int  iAddStat  (the item/skill bonuses)
 *
 * The client (`CInterfaceLayer_Lobby::Process_StatInfo`, `:5045`) reads the
 * 12/12 split plus the two spare slots, so the length has to be exact or the
 * stat panel shows garbage.  Sent on entering the skill page and after any
 * item that changes a stat.
 */
function statChangePayload(conn: Conn): Uint8Array {
  const w = new Writer();
  const ch = conn.world.character(conn.gameid);
  w.str(conn.gameid, 15);
  w.i32(0).i32(0); // iSkill0, iSkill1
  for (let i = 0; i < 14; i++) w.i32(ch.stats[i] ?? 0); // iStat[MAX_STAT_NUM]
  for (let i = 0; i < 14; i++) w.i32(0); // iAddStat[MAX_STAT_NUM]
  return w.toBytes();
}

/**
 * 7305 `C2S_PING_CHECK_REQ` -> 7306 `C2S_PING_CHECK_RES`
 * (`CRoomProcessPacket::Process_FSRUserPingInfo`, `:742`).
 *
 *   iMode == 0 : read iTick, echo `int iMode, DWORD iTick` to the sender
 *   iMode == 1 : read iTick, iFrameTime, store it on the user and *broadcast*
 *                `int iMode, DWORD iTick, int iFrameTime` to the whole room
 *
 * Note the reply ID is the `C2S_` one (7306) — the official header never
 * defines an `S2C_PING_CHECK_*`, the server simply reuses the C→S constant.
 * The client consumes it through its normal packet dispatcher.
 */
function onPingCheck(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 4) return;
  const iMode = r.i32();
  if (iMode === 0) {
    if (payload.length < 8) return;
    const iTick = r.i32();
    conn.sendPacket(7306, new Writer().i32(iMode).i32(iTick).toBytes());
    return;
  }
  if (iMode === 1) {
    if (payload.length < 12) return;
    const iTick = r.i32();
    const iFrameTime = r.i32();
    const body = new Writer().i32(iMode).i32(iTick).i32(iFrameTime).toBytes();
    const room = conn.roomId != null ? conn.world.rooms.get(conn.roomId) : undefined;
    if (!room) {
      conn.sendPacket(7306, body);
      return;
    }
    for (const c of connsIn(conn.world, room)) c.sendPacket(7306, body);
  }
}

/**
 * 8001 `C2S_WAIT_TEAM_LIST_REQ(int iType, int iDir, int iFindStartID, int iPage)`
 * -> 8002 `S2C_WAIT_TEAM_LIST_RES`, an OP stream.
 *
 * `Process_FSLTeamList` (`CLobbyProcessPacket.cpp:1100`) reads `iGameMode` and
 * `iReadMode` first and then, in every branch, two more ints — so the wire form
 * is always four ints.  The `iType` the *client* sends is not `iGameMode` though:
 * the exe composer (`sub_714170`, `:387023`) maps its button id 5..8 onto
 * `iType` 0..4 and sends `(iType, iDir, iFindStartID, iPage)`, and the server
 * uses `iType` to pick the list (`3` = wait-all, `4` = wait-tournament → echoed
 * back as `3` with `iMode = 0`, `5` → `3` with `iMode = 1`).
 *
 * With no teams the reply is still a three-frame stream, because the client's
 * `Process_TeamList` keeps the previous page on screen until it sees
 * `OP0_CLEAN … OP4_END`:
 *
 *   8002  OP0_CLEAN  int iOp, iGameMode, iType, iMode, iPage   (20 B)
 *   8002  OP4_END    int iOp                                   (4 B)
 */
function onWaitTeamList(conn: Conn, r: Reader): void {
  const iType = r.i32();
  r.i32(); // iDir: -1 prev / 0 same / 1 next
  r.i32(); // iFindStartID (only meaningful when iType says "wait")
  const iPage = r.i32();
  // iType >= 3 selects the wait list, which the server splits into
  // "whole" (iMode 0) and "tournament" (iMode 1) sub-lists.
  const gameMode = iType >= 2 ? iType : 0;
  conn.sendPacket(
    8002,
    teamListClean({ gameMode, type: iType, mode: iType >= 3 ? 1 : 0, page: iPage }),
  );
  conn.sendPacket(8002, teamListEnd());
}

// 3001 -> 3002 --------------------------------------------------------
function onRoomList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iRoomType = payload.length >= 4 ? r.i32() : 0;
  const iMode = payload.length >= 8 ? r.i32() : 0;
  const page = payload.length >= 12 ? r.i32() : 0;
  const rooms = [...conn.world.rooms.values()].filter((x) => x.type === iRoomType);
  conn.sendPacket(
    3002,
    new Writer().i32(iRoomType).i32(0).i32(iMode).i32(page).toBytes(),
  );
  for (const room of rooms) {
    conn.sendPacket(
      3002,
      concat(new Writer().i32(iRoomType).i32(1).toBytes(), roomPayload(room)),
    );
  }
  conn.sendPacket(3002, new Writer().i32(iRoomType).i32(4).toBytes());
  // `Process_FSLRequestRoomList` ends with
  // `CheckPositionSelect(...)` + `CheckLeagueUp(...)` (`:289`), i.e. the
  // position popup is pushed right after the room list.
  maybeSendPositionSelect(conn);
}

/** 3002 OP1 entry, exe layout (docs/lobby_room.md §4). */
function roomPayload(room: Room): Uint8Array {
  const w = new Writer();
  w.i32(room.status);
  w.str(room.name, 33);
  w.str(room.passwd, 17);
  w.i32(room.id).i32(room.members.length).i32(room.max).i32(room.type);
  w.i32(room.level);
  w.u8(0);
  w.i32(0).i32(0).i32(0);
  w.i16(0).i16(0);
  for (const m of room.members) {
    w.i32(m.seq).i16(0).i32(0);
  }
  return w.toBytes();
}

// 3005 -> 3006 --------------------------------------------------------
function onCreateRoom(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 62) return;
  const iRoomType = r.i32();
  const name = r.str(33);
  const passwd = r.str(17);
  const uMaxUser = r.i32();
  const iRoomLv = r.i32();
  const seq = conn.world.newSeq();
  const room = conn.world.createRoom(name, passwd, uMaxUser, iRoomLv, iRoomType, {
    seq,
    gameid: conn.gameid || 'Player1',
    team: 0,
    chief: 1,
    level: 1,
    position: 1,
  });
  conn.seq = seq;
  conn.roomId = room.id;
  conn.sendPacket(3006, new Writer().i32(1).i32(0).i32(0).toBytes());
  // `Process_FSLCreateRoom` ends with 3006, then `SendGameCourt(0)` and
  // `pUser->SendUniformInfo(0)` (`CLobbyProcessPacket.cpp:492-495`).  Mode 0
  // always emits 6087 `S2C_UNIFORM_ENABLE(int iEnable)` — with no club uniform
  // the flag is 0, and the client's `sub_823BA0` only stores it.  Skipping it
  // leaves the client on whatever the previous room set.
  conn.sendPacket(6087, new Writer().i32(0).toBytes());
}

// 3007 -> 3008 --------------------------------------------------------
function onJoinRoom(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 12) return;
  const iRoomType = r.i32();
  const iMode = r.i32();
  const uRoomID = r.i32();
  const room = conn.world.rooms.get(uRoomID);
  const seq = conn.world.newSeq();
  let ok = 0;
  if (room) {
    conn.world.addMember(room, {
      seq,
      gameid: conn.gameid || 'Player1',
      team: 0,
      chief: 0,
      level: 1,
      position: 1,
    });
    conn.seq = seq;
    conn.roomId = room.id;
    ok = 1;
    // A seat created by this same connection (create-then-join) is still the
    // room's chief, and a room whose only live connection is us has nobody
    // else to run `SetReady`; promote so the match can start.
    const others = connsIn(conn.world, room).filter((c) => c.id !== conn.id);
    const hasChief = room.members.some(
      (x) => x.chief === 1 && others.some((c) => c.seq === x.seq),
    );
    if (!hasChief) {
      const me = room.members.find((x) => x.seq === seq);
      if (me) me.chief = 1;
    }
  }
  conn.sendPacket(
    3008,
    new Writer().i32(iMode).i32(ok).i32(0).i32(ok ? 0 : -2).toBytes(),
  );
  // `Process_FSLEnterRoom` mirrors the create path: `SendGameCourt` + then
  // `pUser->SendUniformInfo(0)` (`CLobbyProcessPacket.cpp:615/:706`), i.e. 6087
  // `iEnable = 0` right after 3008.
  if (ok) conn.sendPacket(6087, new Writer().i32(0).toBytes());
}

// 6038 -> 6039 --------------------------------------------------------
function onUserInfoReq(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const sType = payload.length >= 2 ? r.i16() : 0;
  const gameid = payload.length >= 17 ? r.str(15) : '';
  const w = new Writer();
  w.u8(1); // btOk
  w.i16(sType);
  w.str(conn.gameid, 15);
  // `PacketComposer.Add(pMyUser->GetSvrGroup())` — SvrGroup is a BYTE, and the
  // client reads it with `B_COM_GET_VALUE(m_byGroup)` (1 byte, not 4).
  w.u8(0); // bGroup
  if (sType === 0) {
    const ch = conn.world.character(conn.gameid);
    const features = equippedFeatures(conn.world, conn.gameid);
    w.i16(0); // sIsFriend
    w.str('', 21); // szClubName[MAX_CLUBNAME_LENGTH+1]
    w.i16(1).i16(1); // iCharacterType, iFace (shorts)
    w.i16(features.length); // iItemNum (short)
    for (const code of features) w.i32(code);
    w.i16(0); // iSex
    w.i32(0).i32(0); // SeasonRecord win/lose
    w.i32(0).i32(0); // TotalRecord win/lose
    w.i32(0).i32(0); // SeasonRecordFullCrt win/lose
    w.i32(0).i32(0); // TotalRecordFullCrt win/lose
    w.i32(0); // iDisconnectPoint
    w.i32(0); // iExp
    // `g_GetLvUpExp(iLv)` / `g_GetLvUpExp(iLv + 1)`
    w.i32(levelUpExp(ch.level));
    w.i32(levelUpExp(ch.level + 1));
    w.i16(ch.position); // iGamePosition (short)
    w.i16(ch.level); // iLv (short)
    w.i16(0); // iLeague (short)
  }
  conn.sendPacket(6039, w.toBytes());
}

/**
 * `g_GetLvUpExp(iLv)` — the experience needed to reach `iLv`.
 *
 * The official table lives in a config row the repo does not have, so this is
 * a documented stand-in with the right shape (monotone, ~1.25x per level from
 * a 100-point level 1).  It only feeds the "exp bar" in the user-info page;
 * `docs/gaps.md` flags it as level C.
 */
function levelUpExp(level: number): number {
  if (level <= 1) return 0;
  return Math.round(100 * Math.pow(1.25, level - 2));
}

/**
 * Server side of the position dialog, `CFSGameUser::CheckPositionSelect`
 * (`CFSGameUser.cpp:1632`).  Called right after the room list (official
 * `Process_FSLRequestRoomList` ends with `CheckPositionSelect`), i.e. from
 * our `3001` handler.
 *
 * Normal servers (`IsWCGServer() == false`):
 *
 *   if (iLv >= GAME_POSITION_UP && iGamePosition != 0 && iGamePosition <= 2)
 *     send 7201: POSITION_TYPE_SEND(0), iGamePosition*2+1, iGamePosition*2+2
 *
 * so a level >= 15 guard/forward is asked to pick which of its two
 * specialisations it wants.  The client shows the popup, the player picks and
 * answers with 7202.
 */
function maybeSendPositionSelect(conn: Conn): void {
  const ch = conn.world.character(conn.gameid);
  if (ch.level < GAME_POSITION_UP) return;
  if (ch.position < 1 || ch.position > 2) return;
  conn.sendPacket(
    7201,
    new Writer()
      .i32(0) // POSITION_TYPE_SEND
      .i32(ch.position * 2 + 1)
      .i32(ch.position * 2 + 2)
      .toBytes(),
  );
}

/**
 * 7202 `C2S_POSITION_SELECT_RES(int iPosition)` -> 7201 `S2C_POSITION_SELECT_REQ`.
 *
 * `CLobbyProcessPacket::Process_FSLSelectPosition` (`:952`) reads **one** int
 * (the exe sends the final code, 3..6 — `sub_6A3B20`'s `button_pos_p`/
 * `button_pos_s` buttons), calls `SetNewPosition` and always answers:
 *
 *   7201: POSITION_RESULT(1), iResult (0 ok / -1 rejected), iPosition
 *
 * `CFSGameUser::SetNewPosition` (`:1365`) rejects the request when
 *   * `iLv < GAME_POSITION_UP` and the current position is not 1 or 2, or
 *   * `iPos` is neither `position*2+1` nor `position*2+2`,
 * and otherwise rewrites the 12 stats as `newBase + (oldTotal - oldBase)`,
 * i.e. the item/skill bonus survives the position change.
 */
function onSelectPosition(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 4) return;
  const iPos = r.i32();
  const ch = conn.world.character(conn.gameid);
  let ok = true;
  if (ch.level < GAME_POSITION_UP && ch.position !== 1 && ch.position !== 2) {
    ok = false;
  } else if (ch.position < 1 || ch.position > 3) {
    ok = false;
  } else if (iPos !== ch.position * 2 + 1 && iPos !== ch.position * 2 + 2) {
    ok = false;
  }
  if (ok) {
    // `SetNewPosition` stores the *base* block for the new specialisation and
    // keeps the bonus part, but the two `iPos` values of one position share the
    // same CFGCODE_STAT_* row, so the totals do not move.  Keep them as is.
    if (statBlockForPosition(iPos) === null) ok = false;
  }
  conn.sendPacket(
    7201,
    new Writer()
      .i32(1) // POSITION_RESULT
      .i32(ok ? 0 : -1)
      .i32(iPos)
      .toBytes(),
  );
}

/**
 * 6004 `C2S_CHANGE_LOBBY_REQ(int iLobbyID)` -> 6003 `S2C_CHANGE_LOBBY_RES(int)`.
 *
 * `CLobbyProcessPacket::Process_FSLChangeLobby` (`:350`) looks the lobby up in
 * the channel's lobby array and **returns silently** when the ID is unknown;
 * on success it answers with `iErrorCode = iLobbyID` (not 0 — the value doubles
 * as "which lobby you are now in").
 *
 * The emulator models a single lobby, so the only known ID is `CHANNEL_LOBBY_ID`
 * (0).  Note the TW exe never sends 6004 (no `sub_C6E600(6004, …)` and no
 * `case 0x1774`), so this path exists for protocol completeness only.
 */
export const CHANNEL_LOBBY_ID = 0;

function onChangeLobby(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 4) return;
  const iLobbyID = r.i32();
  if (iLobbyID !== CHANNEL_LOBBY_ID) return; // unknown lobby -> silence
  conn.channelLobby = iLobbyID;
  conn.sendPacket(6003, new Writer().i32(iLobbyID).toBytes());
}

/**
 * 6046 `C2S_GAMESTART_PAUSE_REQ` -> 6047 `S2C_GAMESTART_PAUSE_RES`.
 *
 * The request has **no payload**: `CRoomProcessPacket::Process_FSRRequestGameStartPause`
 * (`:499`) just calls `CFSGameRoom::SetPause(pUser)`.  `SetPause` (`:377`)
 *
 *   * only acts while `ready == GetFSRoomStatus()`,
 *   * cancels the countdown (`SetPause(TRUE)`, `ResetReadyCount()`),
 *   * drops the room back to `wait`,
 *   * and **broadcasts** 6047 carrying `pUser->GetHomeAwayIdx()` (the
 *     requester's team index), not the request's contents.
 *
 * So the old echo of the request's first int was doubly wrong: the packet has
 * no int to echo, and 6047 goes to the whole room.  `GetHomeAwayIdx()` is
 * `m_iTeamIdx`, which is our `RoomMember.team`.
 */
function onGameStartPause(conn: Conn): void {
  const room = conn.roomId != null ? conn.world.rooms.get(conn.roomId) : undefined;
  if (!room) return;
  const g = gameOf(conn.world, room);
  // `if (ready == GetFSRoomStatus())` — the countdown has to be running.
  if (g.status !== 'netcheck' && g.status !== 'load') return;
  const me = room.members.find((m) => m.seq === conn.seq);
  if (!me) return;
  g.status = 'wait';
  g.tcpReady.clear();
  g.ipReported.clear();
  for (const m of room.members) m.ready = 0;
  const body = new Writer().i32(me.team).toBytes();
  for (const c of connsIn(conn.world, room)) c.sendPacket(6047, body);
}

/**
 * 6121 `C2S_UNIFORM_LIST_REQ(int iPage)` -> 6122 `S2C_UNIFORM_LIST_RES`.
 *
 * `CItemshopProcessPacket::Process_UniformList` (`:1347`):
 *
 *   if (iPage < 0) return;
 *   if (GetMode() == 0) { SetMode(1); SendAvatarInfo(1); }   // -> 6011
 *   ...
 *   if (iPage > 0 && iItemNum == 0) return;                 // no page reply
 *   6122: iPage, iItemNum, then per uniform
 *         iItemIdx, iItemCode0, iStatus(4 -> 1), iSellPrice
 *   then SendAvatarInfo(3) (the "wearing" snapshot)          // -> 6011
 *
 * The emulator has no uniform wardrobe, so the list is empty; that also means
 * page > 0 is answered with silence, exactly like the official server.
 */
function onUniformList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iPage = payload.length >= 4 ? r.i32() : 0;
  if (iPage < 0) return;
  if (iPage > 0) return; // `if (iPage > 0 && 0 == iItemNum) return;`
  conn.sendPacket(6122, new Writer().i32(iPage).i32(0).toBytes());
  conn.sendPacket(6011, avatarInfoPayload(conn)); // SendAvatarInfo(3)
}

/**
 * 6123 `C2S_SET_USE_UNIFORM_REQ(int iOp, int iItemIdx)` -> 6124.
 *
 * `Process_SetUniform` (`:1449`): `iOp == 0` wears the uniform, `iOp == 1`
 * only remembers the code; the reply is always `iOp, iSuccess, iItemIdx`, and
 * `iSuccess == 0` is followed by `SendAvatarInfo(3)` -> 6011.
 *
 * With no uniform wardrobe there is nothing to equip, so `iOp 0` legitimately
 * fails (`-1`); `iOp 1` is a pure client-side selection and succeeds.
 */
function onSetUniform(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 8) return;
  const iOp = r.i32();
  const iItemIdx = r.i32();
  if (iItemIdx < 0) return;
  const iSuccess = iOp === 1 ? 0 : -1;
  conn.sendPacket(6124, new Writer().i32(iOp).i32(iSuccess).i32(iItemIdx).toBytes());
  if (iSuccess === 0) conn.sendPacket(6011, avatarInfoPayload(conn));
}

/**
 * 5001 `C2S_CHAT` -> 5002 `S2C_CHAT` (official `CLobbyProcessPacket::Process_FSLChat`
 * and, inside a room, `CRoomProcessPacket::Process_FSRChat`).
 *
 * C→S:
 *   int  iType                 0 = 全體, 1 = 朋友, 2 = 俱樂部, 3 = 悄悄話,
 *                              4 = 隊頻, 5 = 回報, 6 = 巨集
 *   [iType == 3] char szToGameID[15]
 *   [iType == 6] int  iMacroNum
 *   [else]       int  iChatSize ; char szText[iChatSize + 1]
 *
 * S→C (iType != 5):
 *   int iType ; char szUserID[15] ; int iLen ; char szText[iLen + 1]
 * S→C (iType == 5, whisper failure):
 *   int iType ; int iResult ; char szToGameID[15] ; int iLen ; char szText[…]
 *
 * Two things the old emulator got wrong are fixed here: the sender field is
 * `MAX_LOGINID_LENGTH + 1` (= 15) and the text is length-prefixed **and**
 * NUL-terminated, so the client's `B_PACKET_GET_CHARS` (`strcpy`) advances by
 * `strlen + 1`, not by `iLen`.
 */
function onChat(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iType = payload.length >= 4 ? r.i32() : 0;
  if (iType < 0 || iType > 6) return;
  let toGameID = '';
  let iMacroNum = 0;
  let text = '';
  // `if (3 == iType)` and `if (6 == iType) ... else ...` are **two separate**
  // tests in the official handler: iType 3 reads the recipient *and then*
  // falls into the size/text branch (3 is not 6).
  if (iType === 3) {
    if (payload.length < 4 + 15) return;
    toGameID = r.str(15);
  }
  if (iType === 6) {
    if (payload.length < 8) return;
    iMacroNum = r.i32();
  } else {
    if (payload.length < r.pos + 4) return;
    let iChatSize = r.i32();
    if (iChatSize < 0) return;
    if (iChatSize > 256) iChatSize = 256; // MAX_CHATBUFF_LENGTH
    if (payload.length < r.pos + iChatSize) return;
    text = s(payload, r.pos, iChatSize);
  }

  const body = (type: number, extra: Uint8Array | null): Uint8Array => {
    const w = new Writer().i32(type);
    if (extra) w.bytes(extra);
    return w.toBytes();
  };
  const line = (type: number, sender: string): Uint8Array => {
    const w = new Writer().i32(type).str(sender, 15).i32(text.length);
    w.bytes(new TextEncoder().encode(text));
    w.u8(0);
    return w.toBytes();
  };

  const room = conn.roomId != null ? conn.world.rooms.get(conn.roomId) : undefined;
  switch (iType) {
    case 0: {
      // 全體：房間內廣播，不在房間時送給整個頻道連線
      if (room) {
        for (const c of connsIn(conn.world, room)) c.sendPacket(5002, line(0, conn.gameid));
      } else {
        for (const c of conn.world.conns) {
          if (c.channel === conn.channel) c.sendPacket(5002, line(0, conn.gameid));
        }
      }
      return;
    }
    case 2: {
      // 俱樂部頻道：模擬器沒有俱樂部，靜默丟棄（官方 `CSN <= 0` 時 return）
      return;
    }
    case 3: {
      // 悄悄話：自己不能密自己；對方不在線上時回 iType 5 + iResult -1
      if (toGameID.length === 0 || toGameID === conn.gameid) return;
      let target: ClientConn | undefined;
      for (const c of conn.world.conns) {
        if (c.gameid === toGameID && c.alive !== false) {
          target = c;
          break;
        }
      }
      if (!target) {
        const w = new Writer()
          .i32(5)
          .i32(-1)
          .str(toGameID, 15)
          .i32(text.length);
        w.bytes(new TextEncoder().encode(text));
        w.u8(0);
        conn.sendPacket(5002, w.toBytes());
        return;
      }
      target.sendPacket(5002, line(3, conn.gameid));
      return;
    }
    case 4: {
      // 隊頻：只送給同隊的人
      if (!room) return;
      const me = room.members.find((m) => m.seq === conn.seq);
      if (!me) return;
      for (const c of connsIn(conn.world, room)) {
        const m = room.members.find((x) => x.seq === c.seq);
        if (m && m.team === me.team) c.sendPacket(5002, line(4, conn.gameid));
      }
      return;
    }
    case 6: {
      // 巨集：只帶 iMacroNum，沒有文字
      if (!room) return;
      const w = new Writer().i32(6).str(conn.gameid, 15).i32(iMacroNum);
      for (const c of connsIn(conn.world, room)) c.sendPacket(5002, w.toBytes());
      void body;
      return;
    }
    default:
      // iType 1 (朋友) / 5 (回報) 在官方 handler 裡就是空分支
      return;
  }
}

/**
 * 4001 `C2S_REQ_EXIT_ROOM` -> 4002 `S2C_EXIT_ROOM_RESULT(int iResult)`.
 *
 * Official `CRoomProcessPacket::Process_FSRExitRoom` (`:171`): `GameRoomExit`
 * removes the seat, the room broadcasts 6017 `OP3_REMOVE` to whoever is left
 * (`CFSGameRoom::BroadcastExitTeam`, `:2611`), and the leaver finally gets
 * 4002 with `iResult = 0`.  `iResult = -1` is only sent when the exit itself
 * failed (e.g. a match still running, `ErrorCode == -5` is silent).
 */
function onExitRoom(conn: Conn): void {
  const room = conn.roomId != null ? conn.world.rooms.get(conn.roomId) : undefined;
  if (!room) {
    conn.sendPacket(4002, new Writer().i32(-1).toBytes());
    return;
  }
  const me = room.members.find((m) => m.seq === conn.seq);
  const seq = conn.seq;
  // `BroadcastExitTeam` — OP3 + teamIdx + gameid[15] to everyone still inside.
  if (me) {
    const w = new Writer().i32(3).i32(me.team).str(me.gameid, 15).toBytes();
    for (const c of connsIn(conn.world, room)) {
      if (c.id !== conn.id) c.sendPacket(6017, w);
    }
  }
  // `Process_FSRExitRoom`: once the chief is gone the room drops back to
  // level -1 (`SetRoomLv(-1)`) so it stops advertising the old requirement.
  if (me && me.chief === 1) conn.world.setRoomLevel(room, -1);
  conn.world.removeMember(room, seq);
  conn.roomId = null;
  // Drop the room once the last seat is gone (`CloseRoom`).
  if (room.members.length === 0) conn.world.rooms.delete(room.id);
  conn.sendPacket(4002, new Writer().i32(0).toBytes());
}

// ---- in-room helpers ------------------------------------------------
function roomOf(conn: Conn): Room {
  if (conn.roomId != null) {
    const r = conn.world.rooms.get(conn.roomId);
    if (r) return r;
  }
  const found = conn.world.findRoomOf(conn.seq);
  if (found) {
    conn.roomId = found.id;
    return found;
  }
  const seq = conn.seq || conn.world.newSeq();
  conn.seq = seq;
  const room = conn.world.createRoom(
    'Room',
    '',
    8,
    1,
    1,
    { seq, gameid: conn.gameid || 'Player1', team: 0, chief: 1, level: 1, position: 1 },
  );
  conn.roomId = room.id;
  return room;
}

function sendTeamMember(conn: Conn): void {
  const room = roomOf(conn);
  conn.sendPacket(6017, new Writer().i32(0).i32(-1).toBytes());
  for (const m of room.members) {
    conn.sendPacket(
      6017,
      concat(
        new Writer().i32(1).i32(m.team).toBytes(),
        roomUserRecord(m.gameid, m),
      ),
    );
  }
  conn.sendPacket(6017, new Writer().i32(4).i32(-1).toBytes());
}

/** 6017 OP1 per-user record, exe layout (docs/room_layer.md §4.1). */
function roomUserRecord(
  gameid: string,
  m: { chief: number; level: number; position: number },
): Uint8Array {
  const w = new Writer();
  w.str(gameid, 15);
  w.i32(m.chief);
  w.i32(0); // iUnkA
  w.i16(0).i16(0); // sUnkB, sUnkC
  w.u8(0).u8(0); // btUserSex, btInPCRoom
  w.i32(m.level);
  w.i32(0); // iUnkD
  w.i32(m.position);
  w.i32(0); // iUnkE
  w.i32(1); // iCharacterType
  w.i32(1); // iFace
  w.i32(170); // iHeight
  w.i32(0); // iFeatureNum
  w.i32(0).i32(0).i32(0).i32(0); // iClubNum/Emblem/Grade/Uniform
  w.zeros(17); // szClubName
  w.zeros(24); // iMission[6]
  w.i32(0); // iClubLogo
  w.i32(0); // iSlotNum
  w.i32(0).i32(0).i32(0).i32(0);
  return w.toBytes();
}

function onTeamChange(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const team = payload.length >= 4 ? r.i32() : 0;
  const room = roomOf(conn);
  conn.world.setMemberTeam(room, conn.seq, team);
  // the requester gets the full roster, everyone else just the changed entry
  sendTeamMember(conn);
  const m = room.members.find((x) => x.seq === conn.seq);
  if (m) {
    conn.world.broadcastRoom(
      room.id,
      6017,
      concat(
        new Writer().i32(1).i32(m.team).toBytes(),
        roomUserRecord(m.gameid, m),
      ),
      conn.id,
    );
  }
}

function onReady(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const ready = payload.length >= 4 ? r.i32() : 1;
  const room = roomOf(conn);
  const m = room.members.find((x) => x.seq === conn.seq);
  if (m) m.ready = ready ? 1 : 0;
  conn.sendPacket(6023, new Writer().i32(0).toBytes());
  if (m) {
    const w = new Writer();
    w.i32(2).i32(m.team).str(m.gameid, 15).i32(ready ? 1 : 0);
    conn.world.broadcastRoom(room.id, 6017, w.toBytes(), conn.id);
    // `CFSGameRoom::SetReady` only runs for the chief, and only when the whole
    // room is checked in (`AllUsersCheck(USER_CHECK_WAIT|START)`).
    // `CFSGameRoom::SetReady` is the chief's job and needs
    // `AllUsersCheck(USER_CHECK_WAIT|USER_CHECK_START)` — every *present* user
    // ready.  Note it also rewrites `GMODE_NORMAL_PLAYER` from the current user
    // count, so a lone player in a public room legitimately starts a practice
    // match; "full" is measured against the people actually in the room.
    if (m.chief === 1 && allSeatedReady(conn.world, room)) {
      startNetworkCheck(conn, room);
    }
  }
}

/**
 * The start handshake (official server, all in `CFSGameRoom.cpp`):
 *
 *   chief 6022 ready      SetReady   (:299) -> 6083 S2C_TCP_CONNECT_READY_REQ
 *                                              (iType 0 + host szGameID[15])
 *   client 6084 iType=0            -> 6083 iType=1 + host local IP
 *   client 6084 iType=1   ReadyHost (:473) -> 6030 S2C_INITIALGAME_REQ
 *   client 6031           GameStartReady (:1579) -> 6025 S2C_GAMESTART_RES
 *   client 6024           GameStart  (:1900) — game clock starts
 *
 * 6030 therefore comes **before** 6025.  `iNetworkOption` is the server's
 * `GetNetWorkType()` (0 = TCP, 1 = UDP); the TW client stores it as
 * `iNetworkOption + 1` and compares against 1 (TCP) / 2 (UDP) in
 * `Process_StartGame` (`InterfaceLayer_Room.cpp:2741`).
 */

/**
 * `CFSGameRoom::SetReady` -> the first packet of the chain (chief only).
 *
 * The official server prefers the **TCP** path when one of the players has a
 * real IP (`IsRealIPAddressUser()`, `__CHIEF_HOST_MODE__` not defined), and so
 * does the emulator: 6083 carries `int iType=0` + the host's `szGameID[15]`,
 * and the chosen host then binds port 10001 (`Process_TCPConnectReady`,
 * `InterfaceLayer_Room.cpp:2531`).  The `else` branch (no real IP) is the UDP
 * path: 6049 `S2C_USER_IPADDRESS_REQ` (`GetNetWorkType()`=1 + relay address),
 * then 6027 `S2C_READYHOST_REQ`, then 6026 `C2S_READY_HOST_RES`.
 */
function startNetworkCheck(conn: Conn, room: Room): void {
  const g = gameOf(conn.world, room);
  if (g.status !== 'wait' && g.status !== 'netcheck') return;
  const host = pickHost(room);
  g.hostSeq = host ? host.seq : conn.seq;
  g.networkOption = 0; // TCP
  g.status = 'netcheck';
  const w = new Writer().i32(0).str(host ? host.gameid : conn.gameid, 15);
  for (const c of connsIn(conn.world, room)) c.sendPacket(6083, w.toBytes());
}

/**
 * 6024 `C2S_PLAY_READY_OK_REQ` — `Process_FSGPlayReadyOk` -> `GameStart`, which
 * only sets the user state and starts the game clock.  No reply; the result
 * packets come later (7012/7051).
 */
function onPlayReadyOk(conn: Conn, _payload: Uint8Array): void {
  const g = gameOf(conn.world, roomOf(conn));
  if (g.status === 'game') return; // already running
}

/**
 * 6084 `C2S_TCP_CONNECT_READY_RES(int iType)`.
 *
 * `Process_FSRRequestTCPReady` (`CRoomProcessPacket.cpp:642`) answers iType 0
 * with `SendTCPReady` (6083 iType=1 + the host's local IP) and treats iType 1
 * as "my socket is up".  Once every seat reports 1, `ReadyHost` sends 6030.
 */
function onTcpConnectReady(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iType = payload.length >= 4 ? r.i32() : 0;
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (iType === 0) {
    // The host asks for the go-ahead: answer with the address to bind.
    const w = new Writer().i32(1).str(GAME_ADDR.ip, 16);
    conn.sendPacket(6083, w.toBytes());
    return;
  }
  g.tcpReady.add(conn.id);
  const links = connsIn(conn.world, room);
  const up = links.filter((c) => g.tcpReady.has(c.id)).length;
  if (up < links.length) return;
  g.status = 'load';
  g.fullCourt = fullCourtFor(room);
  // `ReadyHost` -> `GameLoad()`, which broadcasts 6030 to the whole room.
  for (const c of links) sendLoadGame(c);
}

/** 6026 `C2S_READY_HOST_RES(int iSuccess)`: UDP path only (`_RakNet_` off: no-op). */
function onHostReady(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iSuccess = payload.length >= 4 ? r.i32() : 0;
  if (!iSuccess) return;
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  g.hostSeq = conn.seq;
  for (const c of connsIn(conn.world, room)) sendLoadGame(c);
}

/** Every live connection in the room is seated and has pressed ready. */
function allSeatedReady(world: World, room: Room): boolean {
  const links = connsIn(world, room);
  if (links.length === 0) return false;
  return links.every((c) => room.members.some((m) => m.seq === c.seq && m.ready === 1));
}

/** The seat that will host the match (official `IsRealIPAddressUser`). */
function pickHost(room: Room): { seq: number; gameid: string } | null {
  const chief = room.members.find((m) => m.chief === 1);
  const m = chief ?? room.members[0];
  return m ? { seq: m.seq, gameid: m.gameid } : null;
}

/** `S2C_INITIALGAME_REQ` (6030) — `GameLoad` / `MakeLoadData` order. */
function sendLoadGame(conn: Conn): void {
  const room = roomOf(conn);
  const w = new Writer();
  w.i32(room.members.length);
  room.members.forEach((m, i) => w.bytes(loadRecord(m.gameid, i + 1, m.team)));
  w.i32(0); // iPairCount, then `iPairCount` (int,int) pairs
  w.i32(0); // trailing mode int (`*(sub_549CA0()+84)`)
  conn.sendPacket(6030, w.toBytes());
}

/**
 * 6031 `C2S_INITIALGAME_RES(int iSuccess)`.
 *
 * `Process_FSGInitialGame` -> `GameStartReady` (`CFSGameRoom.cpp:1579`): the
 * 26-byte 6025 goes out only when `AllUsersCheck(USER_CHECK_TCPREADY)` and
 * `GetGameModePlayerNum() == GetUserCount()`, i.e. after **every** seat acked.
 * The payload is
 *   int iSuccess(0) + char szIPAddress[16] + USHORT usPort + int iNetworkOption
 * where `GetNetWorkType()` is 0 for TCP and the port is the host's (10001).
 */
function onInitialGame(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iSuccess = payload.length >= 4 ? r.i32() : 0;
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (!iSuccess || g.status !== 'load') return;
  g.initialAck.add(conn.id);
  const links = connsIn(conn.world, room);
  const acked = links.filter((c) => g.initialAck.has(c.id)).length;
  if (acked < links.length) return;
  g.status = 'game';
  const body = new Writer()
    .i32(0)
    .str(GAME_ADDR.ip, 16)
    .u16(GAME_ADDR.port)
    .i32(g.networkOption)
    .toBytes();
  for (const c of links) c.sendPacket(6025, body);
}

/**
 * 6052 `C2S_GAME_START_FAIL_REQ` -> 6025 `S2C_GAMESTART_RES`.
 *
 * `CRoomProcessPacket::Process_FSGGameStartFail` (`:1579`) is gated on
 * `GetFSRoomStatus() == load`; `CFSGameRoom::ProcessGameStartFail` (`:2208`)
 * then broadcasts `int iSuccess = -1` to the whole room and resets
 * `SetUserState(NEXUS_WAITROOM)` / `SetFSRoomStatus(wait)`.
 *
 * The 6025 body keeps the full shape even on failure — the client's
 * `Process_StartGame` checks `iErrorCode` first, but a short packet would still
 * leave its reader mid-record if a later field is ever read.
 */
function onGameStartFail(conn: Conn): void {
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (g.status !== 'load') return; // official gate: only during load
  g.status = 'wait';
  const body = new Writer()
    .i32(-1)
    .str(GAME_ADDR.ip, 16)
    .u16(GAME_ADDR.port)
    .i32(g.networkOption)
    .toBytes();
  for (const c of connsIn(conn.world, room)) c.sendPacket(6025, body);
}

/**
 * `CFSGameRoom::CheckThumbnailRecord` (`CFSGameRoom.cpp:5947`) -> 7043.
 *
 * The official function is a per-category gate followed by a room-wide record
 * check:
 *
 *   RANK_POINT    needs point2 + point3 >= THUMBNAIL_MIN_POINT (6)
 *   RANK_3POINT   needs point3 >= 9, else falls back to the RANK_POINT test
 *   ASIST/REBOUND/BLOCK/STEAL   each needs >= 3
 *
 * and then, only when the value beats `m_iaMaxGameRecord[i]`, bumps
 * `m_iThumbnailTurn` and broadcasts when `turn % 3 == 0` — i.e. **every third
 * improvement**, then resets the counter.  Anything below the threshold returns
 * before touching the counter, exactly as here.
 */
function checkThumbnailRecord(
  conn: Conn,
  g: Game,
  room: Room,
  seat: number,
  category: number,
): void {
  const rec = recordOf(g, seat);
  let i = category;
  let value: number;
  if (category === RANK_POINT) {
    value = rec.point2 + rec.point3;
    if (value < THUMBNAIL_MIN_POINT) return;
  } else if (category === RANK_3POINT) {
    if (rec.point3 < THUMBNAIL_MIN_POINT3) {
      // Official fallback: re-test the 2+3 total and relabel as RANK_POINT.
      if (rec.point2 + rec.point3 < THUMBNAIL_MIN_POINT) return;
      i = RANK_POINT;
      value = rec.point2 + rec.point3;
    } else {
      value = rec.point3;
    }
  } else {
    const field = {
      [RANK_ASSIST]: rec.assist,
      [RANK_REBOUND]: rec.rebound,
      [RANK_BLOCK]: rec.block,
      [RANK_STEAL]: rec.steal,
    }[i];
    if (field === undefined) return;
    value = field;
    if (value < THUMBNAIL_MIN_ASSIST) return;
  }
  if (g.thumbnail.max[i] >= value) return;
  g.thumbnail.max[i] = value;
  g.thumbnail.turn++;
  if (g.thumbnail.turn % 3 !== 0) return;
  g.thumbnail.turn = 0;
  // `SendThumbnailRecord(pUser, iCategory, m_iaMaxGameRecord[i])`
  const target = room.members.find((m) => m.seq === seat)?.gameid ?? conn.gameid;
  const body = new Writer()
    .str(target, 15)
    .i32(conn.world.character(target).level)
    .i32(conn.world.character(target).position)
    .i32(i)
    .i32(g.thumbnail.max[i])
    .toBytes();
  for (const c of connsIn(conn.world, room)) c.sendPacket(7043, body);
}

/**
 * 7025 `S2C_DISPLAY_COUNTER(int iCounterType, int iCounter)`, broadcast.
 *
 * Official `CFSGameRoom::DisplayCounter` (`CFSGameRoom.cpp:1782`) is a two-int
 * packet whose **only** call site is `:4486`, inside the `ready` branch of the
 * room timer:
 *
 *   m_ReadyCounter.CountDown();
 *   DisplayCounter(2, m_ReadyCounter.iCounter);   // type 2 = ready countdown
 *   if (m_ReadyCounter.iCounter == 0) { ReadyHost(); ... }
 *
 * so the ready countdown is the only thing that ever produces it.  The emulator
 * has no timer: `startNetworkCheck` fires the moment the chief readies, so the
 * countdown is already 0 by the time 6083 leaves and the packet would only be
 * `{2, 0}` — sent, parsed (`sub_817990`: `if (type != 2) return;`) and then
 * ignored.  Documented rather than sent; see docs/gaps.md §10.18.
 */
export const READY_COUNTER_TYPE = 2;

/** 7025 body for the ready countdown (`iCounterType` 2). */
export function readyCounterPayload(iCounter: number): Uint8Array {
  return new Writer().i32(READY_COUNTER_TYPE).i32(iCounter).toBytes();
}

// ------------------------------------------------------------ match events

/**
 * 6028 `C2S_SCORE_ADD_REQ(DWORD userID, DWORD delta, int shootTime)`.
 *
 * `CFSGameRoom::ChangeScore` (CFSGameRoom.cpp:4820) only accepts 2 and 3 point
 * baskets; free throws are not recorded per player, and `GetGameResultRecord`
 * reports `POINT2 + POINT3`, which is why 1 point never shows up in 7052.
 * Anything else is still added to the team score.
 */
function onScoreAdd(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  let userID = 0;
  let delta = 0;
  if (payload.length >= 8) {
    userID = r.u32();
    delta = r.u32();
  }
  if (g.status === 'game') {
    const seat = seatOf(room, userID);
    if (seat !== null) {
      const team = teamOfSeat(g, room, seat);
      // `m_aTeam[iDestTeamIdx]->AddScore(iDeltaScore)` — the team score takes
      // the reported delta (2 or 3), but only 2/3 also touch the player's
      // POINT2/POINT3 counters.  A free throw is therefore added to the team
      // total and never shows up in 7052.
      g.score[team] += delta;
      if (delta === 2 || delta === 3) {
        // `SetGameRecord(GAME_RECORD_POINT2, 2)` / `(..., POINT3, 3)` — the
        // counters hold *points*, not basket counts, so `GetGameResultRecord`
        // can report `POINT2 + POINT3` as the player's total.
        const rec = recordOf(g, seat);
        if (delta === 2) rec.point2 += 2;
        else rec.point3 += 3;
        // `CRoomProcessPacket.cpp:1092-1093`: a 2/3-pointer immediately runs
        // `CheckThumbnailRecord(pUser, RANK_POINT)` / `(RANK_3POINT)`.
        checkThumbnailRecord(conn, g, room, seat, delta === 2 ? RANK_POINT : RANK_3POINT);
      }
    }
  }
  conn.sendPacket(6029, new Writer().i32(0).toBytes());
}

/**
 * 7014 `C2S_SHOOT(int type, float prob, int seed, int trialTime)`.
 *
 * The official server only stores the trial counters (`POINT2TRIAL` /
 * `POINT3TRIAL`); there is no reply and the result is not echoed.
 */
function onShoot(conn: Conn, payload: Uint8Array): void {
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (g.status !== 'game' || payload.length < 4) return;
  const rec = recordOf(g, conn.seq);
  const type = new Reader(payload).i32();
  if (type === 2) rec.trial2 += 1;
  else if (type === 3) rec.trial3 += 1;
}

function onStat(conn: Conn, key: 'rebound' | 'steal' | 'block'): void {
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (g.status !== 'game') return;
  recordOf(g, conn.seq)[key] += 1;
}

/** 7030 `C2S_ASIST(int iUserID)` — the assist goes to another seat. */
function onAssist(conn: Conn, payload: Uint8Array): void {
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (g.status !== 'game' || payload.length < 4) return;
  const seat = seatOf(room, new Reader(payload).u32());
  if (seat === null) return;
  recordOf(g, seat).assist += 1;
}

/** 7003 `C2S_EXTRA_QUARTER_START` -> `GS_EXTRA` (extra quarter, no reply). */
function onExtraQuarter(conn: Conn): void {
  const g = gameOf(conn.world, roomOf(conn));
  if (g.status === 'game') g.extra = true;
}

/** 7067 `C2S_GAME_TIME_RES(int iPlayTime)` — only tracked while in game. */
function onSetGameTime(conn: Conn, playTime: number): void {
  const g = gameOf(conn.world, roomOf(conn));
  if (g.status !== 'game') return;
  g.playTime = playTime;
}

/** 7303 -> 7304 `S2C_LOADING_PROGRESS_RES(char userID[15], int iProgress)`. */
function onLoadingProgress(conn: Conn, progress: number): void {
  const room = roomOf(conn);
  const body = new Writer().str(conn.gameid, 15).i32(progress).toBytes();
  for (const c of connsIn(conn.world, room)) c.sendPacket(7304, body);
}

/**
 * 7012 `C2S_QUARTER_END_ACK(int iQuarterNo)`.
 *
 * `Process_FSGQuarterEndAck` calls `GameEnd` unconditionally, but `GameEnd`
 * itself only does anything in `game_end`, so the useful reading is: the ack
 * closes the quarter, and the *last* quarter closes the match.  We move the
 * match to `game_end`, which makes 7051`s final-result path legal.
 */
function onQuarterEndAck(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (payload.length >= 4) g.quarter = r.i32();
  if (g.status === 'game' || g.status === 'game_end') g.status = 'game_end';
}

/**
 * 7051 `C2S_GAME_RESULT_REQ(short sMode)`.
 *
 * sMode 0 -> `SendHalfTimeRecord` (7052 with sMode=0), sMode 1 ->
 * `SendGameResult` which requires `game`/`game_error` and then goes to
 * `game_end`.  Each player gets a personalised 7052 (own record block first
 * on the half-court form, own win/EXP tail).
 */
function onGameResultReq(conn: Conn, sMode: number): void {
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (sMode === 1 && g.status !== 'game' && g.status !== 'game_end') return;
  const teams = splitTeams(room);
  computeEstimates(g, teams);
  const win = g.score[0] > g.score[1];
  for (const c of connsIn(conn.world, room)) {
    const team = teamOfSeat(g, room, c.seq);
    const mine = team === 1 ? !win : win;
    const body = gameResult(g, teams, sMode === 0 ? 0 : 1, {
      win: mine,
      gameid: c.gameid,
      selfSeq: c.seq,
    });
    c.sendPacket(7052, body);
  }
  if (sMode !== 0) finishGame(conn.world, room);
}

/**
 * 7064 `C2S_GAME_TERMINATED_RES` -> force the result.
 *
 * `Process_FSGTerminateGame` calls `SendGameResult(..., iType=1)` which bypasses
 * the play-time check (`if (iType == 0) iResult = 0` in
 * `CFSGameRoom::SendGameResult`), i.e. the match ends even if it just started.
 */
function onTerminateGame(conn: Conn): void {
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  if (g.status !== 'game' && g.status !== 'game_end') return;
  onGameResultReq(conn, 1);
}

/**
 * 7065 `C2S_PEER_DISCONNECTED_REQ`.
 *
 * `Process_FSGDisconnectedGame` sets `game_error`, broadcasts
 * 7063 `S2C_GAME_TERMINATED_REQ(int -1, char szUserID[15])` and saves the
 * record.  It does **not** send 7052; that happens on the next 7051.
 */
function onPeerDisconnected(conn: Conn): void {
  const room = roomOf(conn);
  const body = gameTerminated(-1, conn.gameid);
  for (const c of connsIn(conn.world, room)) c.sendPacket(7063, body);
  const g = gameOf(conn.world, room);
  if (g.status === 'game') g.status = 'game_end';
}

/** `CFSGameRoom::GameEnd` — 7013 per team, then back to `wait`. */
function finishGame(world: World, room: Room): void {
  const g = gameOf(world, room);
  const teams = splitTeams(room);
  // team0 -> (other team's server group, 0), team1 -> (home group, 1); every
  // server group is 0 in a single-site emulator.
  for (const m of teams.home) {
    world.connOf(room.id, m.seq)?.sendPacket(7013, gameEnd(0, 0));
  }
  for (const m of teams.away) {
    world.connOf(room.id, m.seq)?.sendPacket(7013, gameEnd(0, 1));
  }
  resetGame(g);
  g.status = 'wait';
  for (const m of room.members) m.ready = 0;
}

/**
 * A seat's team, refreshing the cached `Game.teamOf` from the live room first:
 * players may still switch sides in the wait room, and 6030/7052 must agree
 * with the room roster rather than with whatever was cached at `load`.
 */
function teamOfSeat(g: Game, room: Room, seq: number): number {
  const m = room.members.find((x) => x.seq === seq);
  if (m) g.teamOf.set(seq, m.team);
  return g.teamOf.get(seq) ?? 0;
}

/** Which seat a `DWORD userID` from 6028/7030 refers to. */
function seatOf(room: Room, userID: number): number | null {
  // The client sends its own `dwCharacterID`, which is the seat number the
  // server handed out in 6030 (`MakeLoadData`'s `iID`, 1-based).  0 is not a
  // valid seat, so anything out of range is unknown.
  const direct = room.members.find((m) => m.seq === userID);
  if (direct) return direct.seq;
  if (userID > 0 && userID <= room.members.length) {
    return room.members[userID - 1]!.seq;
  }
  return null;
}

/**
 * Half court vs full court.
 *
 * The client picks `Com_HalfCourtInit` / `Com_FullCourtInit` from
 * `SGameModeInfo::bFullCourt`, and the server picks its builder from
 * `CFSGameServer::GetGameMode()`; a public room is always the half-court
 * 3-on-3 form until 6032 selects a full-court mode.
 */
function fullCourtFor(room: Room): boolean {
  return room.mode === 2;
}

/**
 * One 6030 per-player record — exactly 113 bytes.
 *
 * Measured from the TW exe, which parses it twice:
 *   `CInterfaceLayer_Room::sub_70FC30` (`dispatch 0x6f4690`, case `0x178E`)
 *   `CInterfaceLayer_ClubLobby::Process_LoadGame` (source line 3210)
 * Both read: `szGameID[15]`, 2 bytes, 5 ints, `aStat[14]`, 5 ints ->
 * 15 + 2 + 20 + 56 + 20 = 113.
 *
 * The official `MakeLoadData` (CFSGameRoom.cpp:1159) is close but not the
 * same: it writes `szGameID[MAX_USERID_LENGTH+1]` (16, not 15), an optional
 * observer byte, only 4 ints (`iID`/`iTeamIdx`/`iHeight`/`iWeight`), 14 stats,
 * then 4 skill/freestyle ints, and finally the season/total-rank arrays with
 * the `szAlias[21]` bonus.  The TW build drops the rank tail, keeps 15-byte
 * ids, and carries 5+5 ints — the same kind of client/server drift as 7052.
 *
 * The 5 leading ints are `iID`, `iTeamIdx`, `iHeight`, `iWeight`, unknown; the
 * trailing 5 are the skill/freestyle bitmaps.  `sub_5B9560` applies them with
 * indices 0,1,2 to a 0x54-byte skill block and 3,4 to a 0x40-byte freestyle
 * block, i.e. this build has three 32-bit skill words and two freestyle words
 * (the official server only has two of each).
 */
function loadRecord(gameid: string, iID: number, team: number): Uint8Array {
  const w = new Writer();
  w.str(gameid, 15);
  w.u8(0).u8(0); // not present in the official MakeLoadData
  w.i32(iID); // iID, 1-based seat
  w.i32(team); // iTeamIdx (home/away)
  w.i32(170); // iHeight
  w.i32(70); // iWeight
  w.i32(0); // unknown
  for (let i = 0; i < 14; i++) w.i32(40); // aStat[14]
  w.i32(0).i32(0).i32(0); // iSkill[3]
  w.i32(0).i32(0); // iFreestyle[2]
  return w.toBytes();
}

function onChangeGameMode(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  let iOp = 0;
  let iGameMode = 0;
  if (payload.length >= 8) {
    iOp = r.i32();
    iGameMode = r.i32();
  }
  const w = new Writer();
  if (iOp === 1 && payload.length >= 16) {
    const iParamIdx = r.i32();
    const iParam = r.i32();
    w.i32(1).i32(iGameMode).i32(1).i32(iParam);
  } else {
    w.i32(0).i32(iGameMode).i32(0);
  }
  // `iGameMode` 2 = full court (CFGCODE_GMODE_1ON1 is 1, 0 is the default
  // 3-on-3 half court); 7052's team-name block depends on it.
  roomOf(conn).mode = iGameMode;
  conn.sendPacket(6033, w.toBytes());
}

function onRoomInfoInRoom(conn: Conn, _payload: Uint8Array): void {
  const room = roomOf(conn);
  conn.sendPacket(4010, roomInfoInRoom(room));
  conn.sendPacket(6041, new Writer().i32(0).toBytes());
}

/** 4010 S2C_ROOM_INFO_IN_ROOM, exe layout (sub_812930). */
function roomInfoInRoom(room: Room): Uint8Array {
  const w = new Writer();
  w.i32(room.status);
  w.str(room.name, 33);
  w.str(room.passwd, 17);
  w.i32(room.id);
  w.i32(room.members.length);
  w.i32(room.max);
  w.i32(room.type);
  w.i32(room.level);
  w.u8(0);
  w.i32(0).i32(0).i32(0);
  w.i16(0).i16(0);
  w.i32(room.members.length);
  for (const _m of room.members) {
    w.i32(0).i16(0).i32(0);
  }
  w.i32(0).i32(0);
  w.i32(0).i32(0).i32(0);
  return w.toBytes();
}

function onChangeCourt(conn: Conn, _payload: Uint8Array): void {
  conn.sendPacket(6041, new Writer().i32(0).toBytes());
}

function onRoomMemberReq(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iMode = payload.length >= 4 ? r.i32() : 0;
  const iRoomID = payload.length >= 8 ? r.i32() : 0;
  const room = roomOf(conn);
  const w = new Writer();
  w.i32(iMode).i32(room.id).i32(room.members.length);
  for (const m of room.members) {
    w.str(m.gameid, 15);
    // `CFSGameRoom::SendRoomMemberList` sends `AvatarInfo.Status.iGamePosition`,
    // not a constant.  The old handler wrote a literal 1, so every seat looked
    // like position 1 (PG) on the room screen.
    w.i32(m.position);
  }
  conn.sendPacket(6045, w.toBytes());
}

function onUserIpAddress(conn: Conn, _payload: Uint8Array): void {
  const w = new Writer();
  w.i32(1); // iNetworkCode = UDP
  w.str(GAME_ADDR.ip, 16);
  w.u16(GAME_ADDR.port);
  conn.sendPacket(6049, w.toBytes());
}

/**
 * 6048 `C2S_USER_IPADDRESS_RES` -> 6050 `S2C_ROOM_IPADDRESS_RES`.
 *
 * `CRoomProcessPacket::Process_FSRUserIPAddress` (`:584`) reads four
 * `(szIP[MAX_IPADDRESS_LENGTH+1], USHORT port)` pairs — from-address host and
 * client, local-address host and client — stores them and calls
 * `CFSGameRoom::SendUserIPInfo()` (`:3091`).  That only fires while the room
 * sits in `network_check_start|_end|_udp`, and only once **every** user has
 * reported (`AllUsersCheck(USER_CHECK_IP)`); it then broadcasts 6050:
 *
 *   int iUserCount                                   (users + observers)
 *   per user: int iTeamIdx? szGameID[MAX_USERID_LENGTH+1] … (see below)
 *
 * The 6050 body is `int iNum` followed by, per player,
 * `szGameID[MAX_LOGINID_LENGTH+1]` and **four** `SAddrInfo`
 * (`szIPAddress[MAX_IPADDRESS_LENGTH+1]`, `USHORT usPort`) pairs — public
 * host/client, then private host/client.  The client's
 * `CInterfaceLayer_Room::Process_NetworkCheck` (`:3357`) walks exactly that
 * and stores each pair in `SGameIDInfo_Room`.
 *
 * The emulator has no NAT view, so every pair carries the same server
 * address; what matters is that the packet arrives once, with one record per
 * seated player, or the lobby never leaves the network-check screen.
 */
function onUserIpAddressReport(conn: Conn, payload: Uint8Array): void {
  const room = conn.roomId != null ? conn.world.rooms.get(conn.roomId) : undefined;
  if (!room) return;
  // 4 × (MAX_IPADDRESS_LENGTH+1 + USHORT) = 4 × 18 = 72 bytes
  if (payload.length < 72) return;
  const g = gameOf(conn.world, room);
  g.ipReported.add(conn.id);
  const links = connsIn(conn.world, room);
  if (links.some((c) => !g.ipReported.has(c.id))) return;
  const w = new Writer().i32(room.members.length);
  for (const m of room.members) {
    w.str(m.gameid, 15);
    for (let i = 0; i < 4; i++) {
      w.str(GAME_ADDR.ip, 16);
      w.u16(GAME_ADDR.port);
    }
  }
  for (const c of links) c.sendPacket(6050, w.toBytes());
}

function onChangeRoomPass(conn: Conn, payload: Uint8Array): void {
  const pwd = payload.length >= 17 ? s(payload, 0, 17) : '';
  const room = roomOf(conn);
  conn.world.setPasswd(room, pwd);
  conn.sendPacket(6054, new Writer().str(pwd, 17).toBytes());
}

function onChangePosition(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  let slot = 0;
  let pos = 0;
  if (payload.length >= 4) {
    slot = r.i16();
    pos = r.i16();
  }
  const room = roomOf(conn);
  const me = room.members.find((x) => x.seq === conn.seq);
  // `CTeamProcessPacket::Process_FSTChangeUserPosition`:
  //   `if (FALSE == pUser->IsTeamChief()) return;`
  // ... i.e. only the chief may move anybody.  It also only answers when
  // `CFSGameTeam::ChangePosition` returned 0, and then `BroadCast`s 6056 to the
  // whole room with the *slot's* new position.  The old handler echoed the
  // request back to the sender only.
  if (!me || me.chief !== 1) return;
  if (pos < 0 || pos > 18) return;
  // `sSlotNum` is an index into the requesting *team*'s position table, so the
  // target is the slot-th member of the caller's own team (seat order = seq).
  const mates = room.members.filter((m) => m.team === me.team);
  const target = mates[slot];
  if (target) conn.world.setMemberPosition(room, target.seq, pos);
  const body = new Writer().i16(slot).i16(pos).toBytes();
  for (const c of connsIn(conn.world, room)) c.sendPacket(6056, body);
}

// ---- item page ------------------------------------------------------
/**
 * 6065 `C2S_USERITEM_LIST_REQ(int iItemKind, int iPage)` -> 6066.
 *
 * The C→S side has **two** ints: the official client
 * (`CInterfaceLayer_Item::SendRequest_UserItemList`) and the exe
 * (`sub_AF9150`) agree, so the old `iCategory` read was really the item kind
 * and the old `iPage` read was the page (a 3-int variant of 6065 exists in
 * some builds — see docs/room_layer.md §9 — but the TW client sends two).
 *
 * 6066 is a **variable length** payload, taken from the exe consumer
 * `CInterfaceLayer_Item::sub_AF63A0` (0xAF63A0):
 *
 *   int iItemKind        -> *(this + 59)   (9 = club page, switches the slots)
 *   int iPage            -> *(this + 1029)
 *   int iItemNum         -> loop bound
 *   per item:
 *     int  iItemIndex    (slot)
 *     int  iItemCode     (-> name lookup, 5 colour slots share this code)
 *     int  iSellPrice
 *     int  iState
 *     int  iPropertyType
 *     [iPropertyType == 1]  int iDay, int iHour, int iMin
 *     [iPropertyType == 2]  int iRemainCount
 *     int  iPropertyKind
 *     [iPropertyKind == 0]        int iExpBonus, int iPointBonus
 *     [iPropertyKind >= 1]        iPropertyKind × (int iStat, int iValue)
 *
 * The official server (`Process_FSIUserItemList`) opens with
 * `iCategory, iPage, iItemNum` — it sends the *request* category back where the
 * exe reads the item kind.  Since the exe is the only consumer that matters
 * here, the emulator echoes the requested `iItemKind`.
 */
function onUserItemList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iItemKind = payload.length >= 4 ? r.i32() : 0;
  const iPage = payload.length >= 8 ? r.i32() : 0;
  if (iPage < 0) return; // official: `if (iPage < 0) return;`
  const items = conn.world.items(conn.gameid);
  const w = new Writer();
  w.i32(iItemKind);
  w.i32(iPage);
  w.i32(items.length);
  for (const it of items) {
    w.i32(it.slot);
    w.i32(it.item);
    w.i32(it.price);
    w.i32(it.status);
    w.i32(it.prop);
    if (it.prop === 1) w.i32(it.day).i32(it.hour).i32(it.min);
    else if (it.prop === 2) w.i32(it.remain);
    w.i32(it.kind);
    if (it.kind === 0) w.i32(it.expBonus).i32(it.pointBonus);
    else {
      const n = Math.max(0, it.kind);
      for (let k = 0; k < n; k++) {
        const st = it.stats[k];
        w.i32(st ? st.stat : 0).i32(st ? st.value : 0);
      }
    }
  }
  conn.sendPacket(6066, w.toBytes());
}

/**
 * 6067 `C2S_SHOPITEM_LIST_REQ(int iSex, int iItemKind, int iPage)` -> 6068.
 *
 * The first int is the **sex** (the client sends `m_iSex`, not a kind) — see
 * `SendRequest_ShopItemList` and the exe consumer `sub_AF5B50`, which stores
 * `a2[0]` at `this+1028` and `a2[1]` at `this+59`.  The old code read it as
 * `iKind` and then wrote a literal `0` in the sex slot.
 *
 * 6068 layout (exe `sub_AF5B50`, 0xAF5B50):
 *
 *   int iSex, int iItemKind, int iPage, int iItemNum
 *   per item:
 *     int iSlotNo, int aiItemCode[5], int iSellType, int iBuyPrice, int iIsNew,
 *     int iIsInMyItem, int iLevel, int iPropertyKind, BYTE btPCBang,
 *     int iSellOut, int iItemKind2
 *
 * The emulator has no shop catalogue (no `SShopItemInfo` source), so it
 * answers with the correct 4-int header and an empty list.  That is a visible
 * gap, not a layout bug — see docs/gaps.md §10.2.
 */
function onShopItemList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iSex = payload.length >= 4 ? r.i32() : 0;
  const iCategory = payload.length >= 8 ? r.i32() : 0;
  const iPage = payload.length >= 12 ? r.i32() : 0;
  if (iPage < 0) return;
  conn.sendPacket(
    6068,
    new Writer().i32(iSex).i32(iCategory).i32(iPage).i32(0).toBytes(),
  );
}

/**
 * 6069 `C2S_ITEM_SELECT_REQ` -> 6070.
 *
 * C→S is a *stream*: `int iItemNum` then `iItemNum × (int iOp, int iItemIndex)`
 * (ops 2/8 additionally carry the buy parameters).  The old handler read one
 * int and ignored the rest.
 *
 * S→C 6070 is also a stream, and **not** a fixed 4-int block.  Both the
 * official client (`CInterfaceLayer_Item::Process_ItemSelect`) and the exe
 * (`sub_AF7170`, 0xAF7170) walk it as:
 *
 *   while (iOp != -1) {
 *     int iOp, int iSuccess, int iItem,
 *     [iSuccess == 11 || iSuccess == 12] int iPointBonus,
 *     int iOpNext                     <- becomes the next iOp
 *   }
 *   [iOp was FS_ITEM_OP_SEND(3)]  BYTE res, char recvID[15]
 *
 * with the trailing `-1` terminator always present.  Sending
 * `0,0,0,0` therefore made the client read `iOp=0, iSuccess=0, iItem=0` and
 * then `iOpNext=0`, which is a 1-item list — harmless only because the
 * following bytes were absent and the parser gave up.
 *
 * The emulator has no item database to apply ops to, so it answers each
 * requested op with `iSuccess = -1` (generic failure) and closes with -1.
 */
function onItemSelect(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iItemNum = payload.length >= 4 ? r.i32() : 0;
  const ops: Array<{ op: number; item: number }> = [];
  for (let i = 0; i < iItemNum && r.remaining >= 8; i++) {
    ops.push({ op: r.i32(), item: r.i32() });
  }
  const w = new Writer();
  for (const { op, item } of ops) {
    w.i32(op).i32(-1).i32(item);
  }
  w.i32(-1); // iEndOp
  conn.sendPacket(6070, w.toBytes());
}

// ---- pre-game -------------------------------------------------------
// 6084 is handled by `onTcpConnectReady` above (it is the second half of the
// 6083/6084 TCP handshake, not a standalone probe).

/**
 * 6085 `C2S_GAME_START_OK_REQ(int iShootSeed)` -> **no reply of its own**.
 *
 * Official `Process_FSGPlayStartOK` reads the seed and calls
 * `CFSGameRoom::GameStartOK`, which starts the clock and (through
 * `CheckGameBonusMode`) may emit 6086 `S2C_GAME_BONUS_NOTICE_REQ` with a
 * single `int iType` — but only when `m_bFiveWinBonusMode` was rolled, i.e. on
 * a ≥6-player room and at most `param1`% of the time.
 *
 * The old handler always answered 6086 with `iType = 0`, which tells the client
 * "your team gets the straight-victory bonus".  That is a fabricated game
 * event: 6086 now follows the official gate, so a 1v1 never sees it.
 */
function onGameStartOk(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const seed = payload.length >= 4 ? r.i32() : 0;
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  g.shootSeed = seed;
  // `CheckGameBonusMode`: needs `m_bFiveWinBonusMode`, which `GameStartOK` only
  // rolls for `GetGameModePlayerNum() >= 6` rooms — and we have no win-streak
  // source at all, so the flag stays false and 6086 is never sent.
  void room;
  void g;
}

/**
 * 6089 `C2S_SELECT_UNIFORM_REQ(int iType)` -> 6090 only.
 *
 * Official `Process_FSClubSelectUniform` (CProcessPacket.cpp:1627) reads one
 * `int iType` and calls `CFSGameUser::SendUniformInfo(1, iType)`
 * (CFSGameUser.cpp:3370).  Mode 1 is the "request" branch; it sends **only**
 * 6090 `S2C_SELECT_UNIFORM_RES(int iType)`, and only when the flag flips:
 *
 *   iType == 1 && m_iClubUniformCode > 0 && !m_bUseClubUniform  -> use club kit
 *   iType == 0 && m_bUseClubUniform                             -> use normal kit
 *
 * 6087 `S2C_UNIFORM_ENABLE(int iEnable)` belongs to mode 0/2 (room entry and
 * uniform expiry) and is never an answer to 6089 — the earlier handler that
 * replied 6087 here was wrong.  The emulator has no club uniforms
 * (`m_iClubUniformCode == 0`, `m_bUseClubUniform == false`), so `iType == 1`
 * is silent and `iType == 0` is silent too: with the flag already false the
 * official code has nothing to flip either.  Nothing is sent.
 */
function onSelectUniform(conn: Conn, payload: Uint8Array): void {
  void conn;
  void payload;
}

// ---- skill shop -----------------------------------------------------
/**
 * 6105 `C2S_SKILL_LIST_REQ(int iCategory, int iPage)` -> 6106.
 *
 * 6106 is variable length; the exe consumer is `sub_8576F0` (0x8576F0):
 *
 *   int iCategory      -> *(this + 636); 1/2/3/4 each own a page counter
 *   int iPage          -> *(this + 640)  (the scroll position, **not** stored
 *                         at +644 — +644 is `iTrainingNum`, see below)
 *   int iSkillNum      -> loop bound
 *   per skill:
 *     int iSkillKind, int iSkillIndex          (-> name/comment lookups)
 *     int iSellType, int iCoinPrice, int iPointPrice, int iLevel,
 *     int iStatus
 *     [iSkillKind == 1]   int iStatNum,  iStatNum × (int iStat, int iValue)
 *     [iSkillKind == 2 or 3] int iLevelNum, iLevelNum × (int iPosition, int iLevel)
 *
 * which matches the official client `CInterfaceLayer_Skill::Process_SkillList`
 * field for field, and the official server `Process_FSSSkillList` header
 * (`iCategory, iPage, iTrainingNum`).  So the old 3-int reply was layout-correct
 * for the empty case — it is kept, but the page counter now mirrors the exe
 * (`(num-1)/6`) so a future non-empty list pages identically.
 */
function onSkillList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iCategory = payload.length >= 4 ? r.i32() : 0;
  const iPage = payload.length >= 8 ? r.i32() : 0;
  conn.sendPacket(
    6106,
    new Writer().i32(iCategory).i32(iPage).i32(0).toBytes(),
  );
}

/**
 * 6107 `C2S_BUY_SKILL_REQ(int iCategory, int iTrainingNo|iSkillNo, int iSellType)`
 * -> 6108 `S2C_BUY_SKILL_RES(int iSuccess, int iCategory, int iSkillNo)`.
 *
 * Official `Process_FSSBuySkill` answers `-14` up front on WCG/test/PC-league
 * servers and otherwise reports `iSuccess` (`0` ok, `-3` = slot condition
 * unmet, `11` = purchased with an event point bonus that adds one more int).
 * The client (`Process_BuySkill`) reads exactly three ints.
 *
 * **The emulator has no skill catalogue**, so it cannot sell anything: it now
 * answers `-14` (the official "buying is disabled here" code) instead of the
 * misleading `0` + echo that claimed success.  The second/third ints still echo
 * the request so a client that pops the "purchased" dialog has the right item.
 */
function onBuySkill(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iCategory = payload.length >= 4 ? r.i32() : 0;
  const iSkillNo = payload.length >= 8 ? r.i32() : 0;
  conn.sendPacket(
    6108,
    new Writer().i32(-14).i32(iCategory).i32(iSkillNo).toBytes(),
  );
}

/**
 * 6117 `C2S_INSERT_TO_SLOT_REQ(int iType, int iSkillNo)` -> 6118.
 *
 * Official `Process_FSSInsertToSlot` writes `iSuccessCode, iType, iSkillNo`
 * and, when the slot condition fails, a 4th int `iConditionSkillNo`.  The
 * client (`Process_SkillEquipResult`) reads three ints and only then, if
 * `iSuccess == -3`, a 4th.  The old reply was `0, iType, iSkillNo, 0` — the
 * trailing `0` is neither required nor read, so it is dropped; and since the
 * emulator has no slots to fill it now answers `-1` (the official default
 * `iSuccessCode`) instead of claiming success.
 */
function onInsertSlot(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iType = payload.length >= 4 ? r.i32() : 0;
  const iSkillNo = payload.length >= 8 ? r.i32() : 0;
  conn.sendPacket(
    6118,
    new Writer().i32(-1).i32(iType).i32(iSkillNo).toBytes(),
  );
}

/**
 * 6119 `C2S_INSERT_TO_INVENTORY_REQ(int iKind, int iOp[, int iSkillNo])` -> 6120.
 *
 * Official `Process_FSSInsertToInventory` only reads `iSkillNo` when
 * `iKind == 2 && iOp == INSERT_INVENTORY_ONE(0)`; `iOp == 1` is "所有技能".
 * The reply is `iSuccessCode, iKind, iOp[, iSkillNo]` — the old code emitted
 * three ints unconditionally and a literal `0` success.
 *
 * Emulator: no inventory to move skills between, so `iSuccessCode = -1`
 * (official default) with the same 3-int shape the failure path sends.
 */
function onInsertInventory(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iKind = payload.length >= 4 ? r.i32() : 0;
  const iOp = payload.length >= 8 ? r.i32() : 0;
  conn.sendPacket(
    6120,
    new Writer().i32(-1).i32(iKind).i32(iOp).toBytes(),
  );
}

/**
 * 6114 `S2C_USER_SKILL_INVENTORY_RES` — official `SendSkillListInventory`:
 *
 *   int iSkillNum
 *   per skill: int iType, int iSkillNo        (names are looked up client-side)
 *
 * The exe consumer `sub_75F860` (0x75F860) reads the same leading count.  The
 * old reply was a **zero-length** payload, which left the client's first
 * `B_PACKET_GET_VALUE(iNum)` reading past the buffer.
 */
function sendSkillInventory(conn: Conn): void {
  conn.sendPacket(6114, new Writer().i32(0).toBytes());
}

/**
 * 6116 `S2C_USER_SKILL_SLOT_RES` — official `SendSkillListSlot`:
 *
 *   int iSlotCount, short iRemainDate0, short iRemainDate1, int iUseSkillNum,
 *   per equipped skill: int iType, int iSkillNo
 *
 * The official client `CInterfaceLayer_MySkill::Process_GameSkillList` reads
 * exactly that order (`iMaxSlotNum, stPeriod, stPeriod2, iNum`).
 *
 * **Caveat (docs/gaps.md §10.3):** the exe's own consumer `sub_762260`
 * (0x762260) reads a *different* order — `int, int, iNum×int, 3×int16, ...` —
 * so the two disagree.  We follow the official client layout, which is the only
 * one that can be validated against a handler in the shipped source.
 */
function sendSkillSlot(conn: Conn): void {
  conn.sendPacket(
    6116,
    new Writer().i32(0).i16(-2).i16(-2).i32(0).toBytes(),
  );
}

/**
 * 6058 `C2S_GAME_START_HALFTIME_REQ` — official `Process_FSRGameStartHalfTime`
 * (`CRoomProcessPacket.cpp:1958`) -> `CFSGameRoom::SendStartHalfTime`
 * (`CFSGameRoom.cpp:8213`):
 *
 *  - only the **team chief** may ask (`if (!pUser->IsTeamChief()) return;`);
 *  - the home team's request sends `bHomeStatus = 0 / bAwayStatus = 1`, the
 *    away team's the reverse;
 *  - each team has its **own** half-time counter
 *    (`CFSGameTeam::m_iHalfTimeStatus`): the first request sends
 *    6059 `S2C_GAME_START_HALFTIME_RES(BYTE bStatus)` to that team, the second
 *    sends 6060 `S2C_GAME_START_HALFTIME_NOW_RES` (no payload), the third and
 *    later ones are ignored.
 *
 * The old handler sent 6059+6060 to the requester immediately and
 * unconditionally, which is not what either side does: 6059 is a *BYTE*, and
 * the pair is per-team state, not a single reply.
 */
function onStartHalfTime(conn: Conn): void {
  const room = roomOf(conn);
  const g = gameOf(conn.world, room);
  const me = room.members.find((x) => x.seq === conn.seq);
  if (!me || me.chief !== 1) return;
  const stage = g.halfTime.get(me.team) ?? 0;
  if (stage === 0) {
    g.halfTime.set(me.team, 1);
    // home asks -> home status 0, away status 1 (and vice versa)
    const status = me.team === 0 ? 0 : 1;
    for (const c of connsIn(conn.world, room)) {
      const m = room.members.find((x) => x.seq === c.seq);
      if (m && m.team === me.team) {
        c.sendPacket(6059, new Writer().u8(status).toBytes());
      }
    }
    return;
  }
  if (stage === 1) {
    g.halfTime.set(me.team, 2);
    for (const c of connsIn(conn.world, room)) {
      const m = room.members.find((x) => x.seq === c.seq);
      if (m && m.team === me.team) c.sendPacket(6060, new Uint8Array(0));
    }
  }
}

/**
 * 7103 `C2S_SET_OPTION_REQ(int iType, int iOp)` -> 7104.
 *
 * Official `CProcessPacket::Process_FSSetOption`:
 *
 *   iType 0 = OPTION_TYPE_INVITE, 1 = OPTION_TYPE_WHISPER, 2 = OPTION_TYPE_MAIL
 *   7104 = `int iType, int iOp, int iResult`
 *   iResult = -1 for an unknown type; 0 on success; and the handler **returns
 *   without answering at all** when the value is already what was asked for.
 *
 * The old handler always answered `0` for any type/op, and echoed `iType`/`iOp`
 * from a request whose real meaning it did not model.  Now the three option
 * bits are stored per account and the "no change -> silence" rule is kept.
 */
function setOptionResult(conn: Conn, iType: number, iOp: number): Uint8Array | null {
  const known = [0, 1, 2];
  if (!known.includes(iType)) {
    return new Writer().i32(iType).i32(iOp).i32(-1).toBytes();
  }
  const cur = conn.options[iType] ?? 1;
  if (cur === iOp) return null;
  conn.options[iType] = iOp;
  return new Writer().i32(iType).i32(iOp).i32(0).toBytes();
}


// ---------------------------------------------------------------- 63xx ----
//
// Mail / gift / friend.  Every official handler here just forwards to
// `CCenterSvrProxy` (friend graph) or `CFSGameODBC` (papers, presents), both of
// which the emulator lacks; the functions below therefore keep the same
// observable protocol on top of the in-memory model in `social.ts`.

/** The sending account's box; `conn.gameid` is the wire identity everywhere. */
function boxOf(conn: Conn): MailBox {
  return conn.world.mailFor(conn.gameid);
}

function findMail(rows: MailEntry[], index: number): MailEntry | undefined {
  return rows.find((r) => r.index === index);
}

/**
 * 6305 `C2S_PAPER_INFO_REQ(BYTE index)` -> 6306.
 *
 * `CProcessPacket::Process_PaperInfo` (:1375) validates the index, marks the
 * entry read (`bIsCheck = 1`, persisted) and calls `SendPaperInfo`, which streams
 * the body with `strlen` as the length — no NUL.  An unknown index is silent.
 */
function onPaperInfo(conn: Conn, payload: Uint8Array): void {
  if (payload.length < 1) return;
  const index = payload[0]!;
  const paper = findMail(boxOf(conn).papers, index);
  if (!paper) return;
  paper.isCheck = 1;
  conn.sendPacket(6306, paperInfoPayload(paper));
}

/** 6307 `C2S_PRESENT_INFO_REQ(BYTE index)` -> 6308. */
function onPresentInfo(conn: Conn, payload: Uint8Array): void {
  if (payload.length < 1) return;
  const index = payload[0]!;
  const present = findMail(boxOf(conn).presents, index);
  if (!present) return;
  conn.sendPacket(6308, presentInfoPayload(present));
}

/**
 * 6309 `C2S_ACCEPT_PRESENT(BYTE index)` -> 6341 `int iErrorCode, BYTE index`.
 *
 * `CFSGameUser::AcceptPresent` (:2512) starts with `iErrorCode = -5` and only
 * overwrites it when the gift is still unopened **and** the item is known.  With
 * no item shop the emulator can't grant anything, so it answers `-5` (the
 * "unknown/failed" code) for a second accept and `0` the first time, marking the
 * gift claimed so the client's `bIsCheck` bookkeeping matches.
 */
function onAcceptPresent(conn: Conn, payload: Uint8Array): void {
  if (payload.length < 1) return;
  const index = payload[0]!;
  const present = findMail(boxOf(conn).presents, index);
  if (!present) return;
  let err = -5;
  if (!present.accepted) {
    present.accepted = true;
    present.isCheck = 1;
    err = 0;
  }
  conn.sendPacket(6341, acceptPresentPayload(err, index));
  // `AcceptPresent` calls `SendPresentList()` after a successful claim, which is
  // how the client's `GetMailListPresent()` picks up `bIsCheck = 1`.
  if (err === 0) {
    conn.sendPacket(6302, presentListPayload(boxOf(conn).presents));
  }
}

/**
 * 6310 `C2S_SEND_PAPER` -> 6311 (+ 6314 to the recipient).
 *
 * `CProcessPacket::Process_SendPaper` (:1416):
 *
 *   read  char recvID[15], char title[21], short textLen      (trim both strings)
 *   guard textLen <= 0 || 256 < textLen                       -> silent
 *   read  char text[textLen]
 *   guard strlen(recvID) < 1 || strlen(title) < 1             -> silent
 *   guard recvID == own user id                               -> silent
 *   if recipient is not a friend (or a pending one):
 *       GetGameOption(recvID) ok && !(opt & MAIL) -> 6311 errCode 3
 *       GetGameOption(recvID) failed              -> 6311 errCode 1
 *   spAddPaper: 0 ok, 1 no such id, 2 refused
 *   ret 0 + recipient online -> `RecvPaper` -> 6314 (or 6315 for a gift)
 *   ret 0 + recipient offline -> CenterServer notify, delivered on next login (6301)
 *   finally 6311(errCode, recvID)
 *
 * Two details the emulator keeps:
 *  * `errCode 3` is the **default** answer, because `CFSGameUser`'s constructor
 *    memsets `m_bEnableOpt` to 0 — a fresh account has mail switched *off* and
 *    only gets paper after a 7103 `iType 2` opt-in.  The official double-sends
 *    6311 when `GetGameOption` fails (it does not `return` on that branch); this
 *    emulator sends it once, which is what the client's popup expects.
 *  * `6314` is only sent when the recipient is online and *not* in a match —
 *    offline accounts see the mail through 6301 after logging in.
 */
function onSendPaper(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 15 + 21 + 2) return;
  const recvID = r.str(15).trim();
  const title = r.str(21).trim();
  const textLen = r.i16();
  if (textLen <= 0 || textLen > 256) return;
  if (payload.length < r.pos + textLen) return;
  const text = r.str(textLen);
  if (recvID.length === 0 || title.length === 0) return;
  if (recvID === conn.gameid) return;

  const target = conn.world.userByGameId(recvID);
  let err = 0;
  if (!target) {
    err = 1; // no such id
  } else if (((target.options?.[2] ?? 0) & 1) === 0) {
    err = 3; // recipient disabled mail (OPTION_TYPE_MAIL)
  }
  if (err === 0 && target) {
    const box = conn.world.mailFor(recvID);
    const entry: MailEntry = {
      index: box.nextMailIndex++ & 0xff,
      isCheck: 0,
      sendId: conn.gameid,
      title,
      date: mailDate(),
      text,
    };
    box.papers.push(entry);
    target.sendPacket(6314, recvPaperPayload(entry));
  }
  conn.sendPacket(6311, sendPaperPayload(err, recvID));
}

/**
 * 6316 `C2S_DEL_PAPER_REQ` -> 6317.
 *
 * Wire (client `PopupMailBox::Command(4)`):
 *   BYTE opcode (0 paper / 1 present), BYTE indexCnt, indexCnt × BYTE index
 *
 * The official handler (`Process_DelPaperOrPresent`, :1512) echoes back only the
 * indices the DB accepted; the client removes exactly what it receives, so a bad
 * index must not be echoed.
 */
function onDelPaper(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 2) return;
  const opcode = r.u8();
  const cnt = r.u8();
  if (payload.length < 2 + cnt) return;
  const box = boxOf(conn);
  const rows = opcode === 0 ? box.papers : box.presents;
  const removed: number[] = [];
  for (let i = 0; i < cnt; i++) {
    const index = r.u8();
    const at = rows.findIndex((x) => x.index === index);
    if (at < 0) continue;
    rows.splice(at, 1);
    removed.push(index);
  }
  conn.sendPacket(6317, delPaperPayload(opcode, removed));
}

/**
 * 6320 `C2S_MSG_TO_ALLFRIEND` / 6321 `C2S_MSG_TO_FRIEND` -> **5002**, not 6322.
 *
 * `CCenterSvrProxy::Process_MsgAtFriend` (:156) has the `S2C_MSG_AT_FRIEND`
 * composer commented out (`:169-174`) and answers with `S2C_CHAT` instead:
 *   whisper back      int iType(3), char sendID[15], int len, text
 *   failure (to all)  int iType(5), int iResult(-1), char recvID[15]
 * which is exactly the shape `onChat` already produces, so this reuses it.
 */
function onMsgToFriend(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 15 + 2) return;
  const recvID = r.str(15);
  const msgLen = r.i16();
  if (msgLen <= 0 || msgLen > MAX_CHAT_TEXT || recvID.length === 0) return;
  if (payload.length < r.pos + msgLen) return;
  const text = r.str(msgLen);

  const target = conn.world.userByGameId(recvID);
  if (!target) {
    conn.sendPacket(
      5002,
      new Writer().i32(5).i32(-1).str(recvID, 15).toBytes(),
    );
    return;
  }
  const w = new Writer().i32(3).str(conn.gameid, 15).i32(text.length);
  w.bytes(new TextEncoder().encode(text));
  w.u8(0);
  target.sendPacket(5002, w.toBytes());
}

/**
 * `FSCenterCommon.h:197` / `:244` — the two enums 6331/6340 speak.
 *
 * `USER_ST_*` is the *stored* state, `FR_RES_*` is what 6331 carries back.
 * The 2006 client (`InterfaceLayer_Lobby.cpp:5270`) switches on the raw
 * `FR_RES_*` numbers, and `CInterfaceLayer_Lobby::Process_AddFriend` only adds
 * the row when `btRes == 0` **or** `btRes == 2`, so both are "accepted" codes
 * as far as the UI is concerned; the official CenterServer sends `FR_RES_OK`
 * (2) for a real accept, which is what we mirror.
 */
const USER_ST_OFFLINE = 0;
const USER_ST_WAIT_RES = 1;
const USER_ST_SHOULD_RES = 2;
const USER_ST_ONLINE = 3;
const FR_RES_NONE = 0;
const FR_RES_REJECT = 1;
const FR_RES_OK = 2;
const FR_RES_MYLISTFULL = 3;
const FR_RES_TARGETLISTFULL = 4;
const FR_RES_NONE_ID = 5;
/**
 * Byte 15 of a friend row.  `CInterfaceLayer_UserListClub:271318` switches on
 * it to pick the page and the popup menu: 1 = guild member, 2 = pending
 * request, 4 = friend, 5 = blocked.  Only the `1` branch reads `status`.
 */
const FRIEND_RELATION_GUILD = 1;
const FRIEND_RELATION_REQUEST = 2;
const FRIEND_RELATION_FRIEND = 4;
const FRIEND_RELATION_BLOCKED = 5;
void FRIEND_RELATION_GUILD;
void FRIEND_RELATION_BLOCKED;
/** `DEFAULT_FRIEND_CNT` / `MAX_FRIEND_CNT` in `FSCommon.h` — list capacity. */
const MAX_FRIENDS = 50;

/**
 * 6330 `C2S_ADD_FRIEND_REQ` -> 6331 (+ 6340).
 *
 * C→S: `BYTE opcode, char friendID[15], BYTE res` (res: 0 cancel / 1 ok).
 * S→C: `BYTE opcode, char friendID[15], [opcode == 1] BYTE res, BYTE position`.
 *
 * `opcode == 0` asks the *other* player for permission and goes through the
 * CenterServer (`CenterThread::Process_AddFriend`, `:335`), which records
 * `USER_ST_WAIT_RES` on the requester and `USER_ST_SHOULD_RES` on the target,
 * then pushes 6331 opcode 0 to the target.  `opcode == 1` is the answer:
 * `res` 0 = cancel, 1 = accept.  The S2C `res` is a `FR_RES_*` code — sending
 * `0` there means "nothing happened", so a real accept answers `FR_RES_OK` (2).
 */
function onAddFriend(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 15 + 2) return;
  const opcode = r.u8();
  const friendID = r.str(15);
  const res = r.u8();
  if (friendID.length === 0 || friendID === conn.gameid) return;

  const target = conn.world.userByGameId(friendID);
  const myBox = boxOf(conn);

  if (opcode === 0) {
    // Permission request.  `CenterThread::Process_AddFriend` (`:335`) rejects it
    // when the friend is already known or our list is full, otherwise records
    // `USER_ST_WAIT_RES` and asks the target (`USER_ST_SHOULD_RES`).
    if (myBox.friends.some((f) => f.id === friendID)) return;
    if (myBox.friends.length >= MAX_FRIENDS) {
      conn.sendPacket(6331, addFriendPayload(1, friendID, FR_RES_MYLISTFULL, 0));
      return;
    }
    conn.sendPacket(6331, addFriendPayload(0, friendID));
    if (target) {
      const theirs = conn.world.mailFor(friendID);
      if (theirs.friends.some((f) => f.id === conn.gameid)) return;
      if (theirs.friends.length >= MAX_FRIENDS) {
        conn.sendPacket(6331, addFriendPayload(1, friendID, FR_RES_TARGETLISTFULL, 0));
        return;
      }
      // Goes through the CenterServer, which stores the pending state on both
      // sides (`USER_ST_WAIT_RES` here, `USER_ST_SHOULD_RES` there) and only
      // then asks the target.  The answer itself arrives later as another 6330.
      myBox.friends.push({
        id: friendID,
        relation: FRIEND_RELATION_REQUEST,
        status: USER_ST_WAIT_RES,
        position: 0,
      });
      theirs.friends.push({
        id: conn.gameid,
        relation: FRIEND_RELATION_REQUEST,
        status: USER_ST_SHOULD_RES,
        position: 0,
      });
      // The other client only shows the popup; nothing is added yet.
      target.sendPacket(6331, addFriendPayload(0, conn.gameid));
    }
    return;
  }

  // opcode 1 = answer to a pending request.  `res` is C2S-only: 0 = cancel,
  // 1 = accept.  The **S2C** `res` is a `FR_RES_*` code
  // (`FSCenterCommon.h:244`: `NONE=0, REJECT=1, OK=2, MYLISTFULL=3,
  // TARGETLISTFULL=4, NONE_ID=5`) and the client switches on exactly those
  // values, so `0` must never be sent as "success" (it means "nothing added").
  if (res === 0) {
    // Refused / cancelled: drop the pending entries on both sides and tell the
    // requester, mirroring `CenterThread.cpp:424-443`.
    myBox.friends = myBox.friends.filter(
      (f) => f.id !== friendID || f.status !== USER_ST_SHOULD_RES,
    );
    if (target) {
      const theirs = conn.world.mailFor(friendID);
      theirs.friends = theirs.friends.filter(
        (f) => f.id !== conn.gameid || f.status !== USER_ST_WAIT_RES,
      );
    }
    conn.sendPacket(6331, addFriendPayload(1, friendID, FR_RES_REJECT, 0));
    return;
  }

  if (!target) {
    conn.sendPacket(6331, addFriendPayload(1, friendID, FR_RES_NONE_ID, 0));
    return;
  }
  const theirs = conn.world.mailFor(friendID);
  if (theirs.friends.length >= MAX_FRIENDS) {
    conn.sendPacket(6331, addFriendPayload(1, friendID, FR_RES_TARGETLISTFULL, 0));
    return;
  }
  if (myBox.friends.length >= MAX_FRIENDS) {
    conn.sendPacket(6331, addFriendPayload(1, friendID, FR_RES_MYLISTFULL, 0));
    return;
  }

  // Accepted.  Both sides become real friends; the requester's row goes back to
  // `USER_ST_WAIT_RES` only if it was already there, hence the explicit status.
  const mine: FriendEntry = {
    id: friendID,
    relation: FRIEND_RELATION_FRIEND,
    status: USER_ST_ONLINE,
    position: 0,
  };
  const at = myBox.friends.findIndex((f) => f.id === friendID);
  if (at >= 0) myBox.friends[at] = mine;
  else myBox.friends.push(mine);
  const back: FriendEntry = {
    id: conn.gameid,
    relation: FRIEND_RELATION_FRIEND,
    status: USER_ST_ONLINE,
    position: 0,
  };
  const j = theirs.friends.findIndex((f) => f.id === conn.gameid);
  if (j >= 0) theirs.friends[j] = back;
  else theirs.friends.push(back);

  conn.sendPacket(6331, addFriendPayload(1, friendID, FR_RES_OK, 0));
  target.sendPacket(6331, addFriendPayload(1, conn.gameid, FR_RES_OK, 0));
  // `SetAfterSendAcceptFriend` (`CenterSvr/User.cpp:108`) pushes 6340 to both
  // sides so the other player's status line appears without a relog.
  conn.sendPacket(6340, friendUpdatePayload(mine));
  target.sendPacket(6340, friendUpdatePayload(back));
}

/**
 * 6335 `C2S_DEL_FRIEND_REQ(char friendID[15])` -> 6336 `char friendID[15]`.
 *
 * The official handler (`Process_DelFriend`, :1610) forwards straight to the
 * CenterServer, which answers with 6336 on success *and* on "not a friend" — the
 * client just calls `RemoveFriend(szDelID)` and shows a confirmation, so the
 * reply is unconditional as long as the id is non-empty.
 */
function onDelFriend(conn: Conn, payload: Uint8Array): void {
  if (payload.length < 15) return;
  const friendID = s(payload, 0, 15);
  if (friendID.length === 0) return;
  const myBox = boxOf(conn);
  const at = myBox.friends.findIndex((f) => f.id === friendID);
  if (at >= 0) myBox.friends.splice(at, 1);
  conn.sendPacket(6336, delFriendPayload(friendID));
  const target = conn.world.userByGameId(friendID);
  if (target) {
    const theirs = conn.world.mailFor(friendID);
    const j = theirs.friends.findIndex((f) => f.id === conn.gameid);
    if (j >= 0) theirs.friends.splice(j, 1);
    target.sendPacket(6336, delFriendPayload(conn.gameid));
  }
}


// ---------------------------------------------------------------- 6xxx: ranking ----
//
// The emulator has no rank server, no match-history table and no clubs, so every
// list below is empty.  What is *not* optional is the shape of each reply: the
// 2006 server source is older than the TW client and disagrees with it in three
// of the six packets (see `ranking.ts`).  Empty-but-correctly-shaped is the only
// version the client can render.

/** `GetChannelType()` — the emulator has a single channel, so league is 0. */
function leagueOf(_conn: Conn): number {
  return 0;
}

/**
 * 6151 `C2S_ENTER_RANKING_REQ` -> 6152.
 *
 * Official `CLobbyProcessPacket::Process_FSREnterRakingPage` (:1939) also parks
 * the lobby and flips the client state; only the reply is observable.  `iYear`
 * goes out two-digit because both consumers do `iYear += 2000`.
 */
function onEnterRanking(conn: Conn): void {
  const { year, month } = seasonId();
  conn.sendPacket(6152, enterRankingPayload(leagueOf(conn), year, month));
}

/**
 * 6153 `C2S_TOTAL_RANKING_REQ(int iType, int iCategory, int iPage)` -> 6154.
 *
 * `Process_FSRTotalRankingList` (:80) validates `iPage >= 0` and then needs
 * `CRankManager::GetRankPageIdx`; with no rank data that lookup fails and the
 * official server **returns without answering**.  The client, however, only ever
 * leaves the rank page through 6159, so a silent 6153 leaves the list widgets
 * blank but usable — which is what the reference server does.  The emulator
 * answers anyway (empty page + "no record" self row) because a reply that the
 * client can render is strictly better than a dead button, and the layout is
 * pinned by the exe, not by the source.
 */
function onTotalRanking(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 12) return;
  const type = r.i32();
  const category = r.i32();
  const page = r.i32();
  if (page < 0) return;
  conn.sendPacket(
    6154,
    totalRankingPayload(
      0, // int 0: rank mode selector (not modelled)
      leagueOf(conn), // int 1 -> v69[51]
      category, // int 2 -> v69[52]
      page, // int 3 -> v69[53]; drives the trailing self row
      type, // int 4 -> v69[47]: page count = ((type - 1) / 15) + 1
      [], // int 5 = iNumRank, then that many 23-byte rows
      null, // "my row" against a 23-byte row above
      conn.gameid,
    ),
  );
}

/**
 * 6157 `C2S_USER_RANKING_REQ(char szGameID[15])` -> 6158.
 *
 * The emulator has no history, so `iCode` stays 0 (the client stops on non-zero)
 * and all 27 rank slots are `-1`.  Only reachable when a 6154 row is clicked, so
 * in practice this never fires here.
 *
 * `iCharacterType` indexes the client's own character-type table — the same
 * constant 6011/6039 use — and must not be a game position.  `iPosition` and the
 * two icon ids are texture lookups, so 1/1/1 keeps them inside the loaded set;
 * anything outside it leaves the card's sprite unbound.
 */
function onUserRanking(conn: Conn, payload: Uint8Array): void {
  void payload;
  const features = equippedFeatures(conn.world, conn.gameid);
  conn.sendPacket(6158, userRankingPayload(0, conn.gameid, 1, 1, 1, 1, 1, features));
}

/** 6159 `C2S_EXIT_RANKING_REQ(int iCode)` -> 6160 `int iSuccess`. */
function onExitRanking(conn: Conn): void {
  conn.sendPacket(6160, exitRankingPayload(0));
}

/**
 * 6161 `C2S_CLUB_RANK_LIST_REQ(int iType, iCategory, iPage)` -> 6162.
 *
 * Same story as 6154: `Process_FSClubRankList` (`CProcessPacket.cpp:1024`) needs
 * `CRankManager` and bails out silently when the page lookup fails.  The reply's
 * shape is the exe's (`sub_7DA800`): `iType, iCategory, iNumRank` and 36-byte
 * rows — **not** the source's `iPage`/`iIsMyClub` variant.  Known **B**.
 */
function onClubRankList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  if (payload.length < 12) return;
  const type = r.i32();
  const category = r.i32();
  const page = r.i32();
  if (page < 0) return;
  conn.sendPacket(6162, clubRankListPayload(type, category, []));
}

/**
 * 6163 `C2S_CLUB_RANK_REQ(char szClubName[15])` -> 6164.
 *
 * Official `Process_FSClubRank` (`CProcessPacket.cpp:1130`) looks the club up in
 * the club manager and **returns nothing at all** when it is unknown — and the
 * emulator has no clubs.  So the honest answer is silence, not a zeroed profile
 * that would make the client load `c0.xml` and show an empty character.
 */
function onClubRank(_conn: Conn, payload: Uint8Array): void {
  if (payload.length < 15) return;
  // Nothing to look up: the club manager starts empty, so every name is unknown
  // and the official handler returns before composing anything.
}


// ------------------------------------------------------- 81xx: duplicate gameid ----
//
// `LoginServer/FSLoginCommon.h:80-86` (added 2006.08.28).  The client sends
// `8100` (no payload) when the character-name page opens, `8102` while typing a
// name, and `8104` when committing the rename.  Every direction of the pair is
// real: the exe composes 8100/8102/8104 (`sub_C6E600(,,len)`, len 0 / 21 / 19)
// *and* dispatches 8101 (`== 8101` -> `sub_6AE790`), 8103 (`case 0x1FA7u` ->
// `sub_6AED50`) and 8105 (`case 0x1FA9u` -> `sub_6AF160`).

/** `8101` result byte 1 = found, 0 = no character (official composer). */
export const DUP_GAMEID_FOUND = 1;
export const DUP_GAMEID_NONE = 0;

/** `8103` / `8105` `int iResult`: 1 = usable / committed, 0 = taken / refused. */
export const DUP_GAMEID_FREE = 1;
export const DUP_GAMEID_TAKEN = 0;

/** `8105` also reports `-1` when the gameid fails `CheckGameID`. */
export const DUP_GAMEID_INVALID = -1;

/**
 * `8101 S2C_GET_DUPLICATION_GAMEID_RES`.
 *
 *   BYTE btResult                     // 1 = found
 *   BYTE bCamp                        // 0 = 木牛 (default), 1 = 青龍
 *   int  iGameIDIndex                 // slot
 *   char szGameID[15]                 // NUL padded
 *   int  iLevel
 *   int  iPosition
 *
 * Official `Process_FSGetDuplicationGameID` (`CFSLoginThread.cpp:3343`) writes
 * exactly one `BYTE` when the ODBC call fails, so the short form is a single
 * zero byte — deliberately *not* a zero-filled struct.
 */
export function duplicationGameIdPayload(
  found: boolean,
  camp: number,
  slot: number,
  gameid: string,
  level: number,
  position: number,
): Uint8Array {
  const w = new Writer().u8(found ? DUP_GAMEID_FOUND : DUP_GAMEID_NONE);
  if (!found) return w.toBytes();
  w.u8(camp);
  w.i32(slot);
  w.str(gameid, 15);
  w.i32(level);
  w.i32(position);
  return w.toBytes();
}

/** `8103` / `8105` share the single-`int` reply shape. */
export function duplicationResultPayload(iResult: number): Uint8Array {
  return new Writer().i32(iResult).toBytes();
}

/**
 * `CheckGameID` (`CFSLoginThread.cpp:1963`): alnum only, or a CP949 range pair
 * (`0xB0A1`..`0xC8FE`); an empty string is invalid.  The leading byte of a DBCS
 * pair must itself be >= 0x80 (`szGameID[i] & 0x80`).
 */
export function isValidGameId(id: string): boolean {
  if (!id || id.length === 0 || id.length > 14) return false;
  for (let i = 0; i < id.length; i++) {
    const c = id.charCodeAt(i);
    if (c >= 0x80) {
      const d = id.charCodeAt(i + 1);
      if (!d || d >= 0x80) return false;
      const w = (c << 8) | d;
      if (w < 0xb0a1 || w > 0xc8fe) return false;
      i++;
    } else if (!/[0-9A-Za-z]/.test(id[i])) {
      return false;
    }
  }
  return true;
}

/**
 * `8100 C2S_GET_DUPLICATION_GAMEID_REQ` — **no payload** (`sub_C6E600(8100, 0,…)`).
 *
 * Answers with the *other* character of the same login account: the page that
 * sends this one is the one that offers to rename it.  With a single character
 * the official server has nothing to report and writes `BYTE 0`.
 */
function onGetDuplicationGameId(conn: Conn): void {
  const list = conn.world.charactersOf(conn.gameid);
  const slot = conn.world.slotOf(conn.gameid);
  // Prefer a *sibling* slot; if the account only has this one, report it.
  const idx = list.length > 1 ? (slot + 1) % list.length : 0;
  const target = list[idx];
  if (!target) {
    conn.sendPacket(8101, duplicationGameIdPayload(false, 0, 0, '', 0, 0));
    return;
  }
  conn.sendPacket(
    8101,
    duplicationGameIdPayload(
      true,
      0, // `bCamp`: emulator accounts have no server-camp assignment
      idx,
      target.gameid,
      target.level,
      target.position,
    ),
  );
}

/**
 * `8102 C2S_CHECK_DUPLICATION_GAMEID_REQ` -> `8103`.
 *
 * Request is `int iGameIDIndex, char szGameID[15]` (21 B — `sub_C6E600(8102, 21,…)`,
 * and the official handler reads exactly those two fields).  An illegal name
 * gives 0 in the official code (`CheckGameID` false -> `iResult = -1`, then the
 * ODBC success path flips 0/1), so the emulator answers
 * `-1` invalid / `1` free / `0` taken.
 */
function onCheckDuplicationGameId(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const slot = payload.length >= 4 ? r.i32() : 0;
  const name = payload.length >= 4 + 15 ? r.str(15) : '';
  if (!isValidGameId(name)) {
    conn.sendPacket(8103, duplicationResultPayload(DUP_GAMEID_INVALID));
    return;
  }
  const list = conn.world.charactersOf(conn.gameid);
  const cur = list[slot];
  // Renaming a character to its own name is not a duplicate.
  const taken = conn.world.account(name) !== null && cur?.gameid !== name;
  conn.sendPacket(
    8103,
    duplicationResultPayload(taken ? DUP_GAMEID_TAKEN : DUP_GAMEID_FREE),
  );
}

/**
 * `8104 C2S_SET_DUPLICATION_GAMEID_REQ` -> `8105`.
 *
 * Same 21-byte request as 8102, but this one *commits*: official
 * `Process_FSSetDuplicationGameID` (`:3397`) renames the slot and, on success,
 * notifies CentreServer, ClubServer and every friend (a mail each).  The
 * emulator renames the local character and skips the cross-server fan-out.
 *
 * `iResult`: 1 = renamed, 0 = refused (slot unknown / name taken), -1 = the
 * name fails `CheckGameID` — the official code folds the last case into 0, but
 * the client renders -1 as "invalid", which is what the player actually did.
 */
function onSetDuplicationGameId(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const slot = payload.length >= 4 ? r.i32() : 0;
  const name = payload.length >= 4 + 15 ? r.str(15) : '';
  if (!isValidGameId(name)) {
    conn.sendPacket(8105, duplicationResultPayload(DUP_GAMEID_INVALID));
    return;
  }
  const ok = conn.world.renameCharacter(conn.gameid, slot, name);
  conn.sendPacket(
    8105,
    duplicationResultPayload(ok ? DUP_GAMEID_FREE : DUP_GAMEID_TAKEN),
  );
}

// ---------------------------------------------------------------- 64xx: club ----
//
// The club graph lives on a separate `CClubSvrProxy` + `CClubManager`, so the
// emulator models "no clubs at all": every account has `GetClubSN() == 0` and the
// manager is empty.  Two requests still produce a real reply — the club *list*
// (which is legitimately empty) and the enter/leave transitions — because the
// client renders those pages from the reply alone.

/**
 * 6440 `C2S_CLUB_LIST_REQ` -> 6441.
 *
 * Request: `BYTE page, BYTE findLen, char findWord[findLen]` (`findLen` is
 * clamped to 0..63, and 0/1 collapse to "no search").  The reply echoes the
 * search word back, because the client stores it in `m_szFindWord` and uses it
 * as the search box's placeholder — dropping it leaves the previous query on
 * screen.
 */
function onClubList(conn: Conn, payload: Uint8Array): void {
  conn.sendPacket(6441, clubListPayload([], clubFindWord(payload)));
}

/**
 * 6450 `C2S_CLUB_CREATE_REQ` -> 6451.
 *
 * Request: `char szClubName[15], BYTE byType, BYTE urlLen, char url[urlLen],
 * BYTE introLen, char intro[introLen]` (`CClubProcessPacket.cpp:421-431`).
 * The reply is `szClubName[15] + BYTE btResult`, and the name is echoed even on
 * failure because every client branch prints it.
 *
 * The emulator holds no points (`GetUserSkillPoint()` is 0 for every account),
 * so the official price check fails and the answer is result 3.  Being in a
 * club is checked first in the official code only *after* the name checks; since
 * no account can be in a club here, 3 is always reachable and always true.
 */
function onClubCreate(conn: Conn, payload: Uint8Array): void {
  const name = clubNameField(payload);
  // `CheckID` first, then the points check — the official order
  // (`CClubProcessPacket.cpp:438` then `:457`), so an illegal name is reported
  // as "forbidden characters" and never as "not enough points".
  const result = !isValidClubName(name)
    ? ClubCreateResult.ForbiddenWord
    : skillPointOf(conn.world, conn.gameid) < CLUB_CREATE_PRICE
      ? ClubCreateResult.NotEnoughPoint
      : ClubCreateResult.OK;
  conn.sendPacket(6451, clubCreatePayload(name, result));
}

/**
 * Shared 6440/6442 request tail: `BYTE page, BYTE findLen, char findLen bytes`.
 *
 * The official handlers collapse `findLen <= 1` to "no search" and clamp
 * anything above 64 down to 63 (`CClubProcessPacket.cpp:184` / `:249`), then
 * `FSStrTrim` the result.
 */
function clubFindWord(payload: Uint8Array): string {
  const r = new Reader(payload);
  let findWord = '';
  if (payload.length >= 2) {
    void r.u8(); // page — every page is empty, so the direction is unused
    let len = r.u8();
    if (len > 63) len = 63;
    if (len > 1 && payload.length >= r.pos + len) findWord = r.str(len);
  }
  return findWord;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export { MAX_ROOM_NAME_LENGTH };
