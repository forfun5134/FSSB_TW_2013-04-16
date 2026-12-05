/**
 * Packet handlers — one function per client request ID.
 *
 * Payload layouts follow the TW 2013-04-16 client (FreeStyleU_DEVM.exe);
 * see docs/packet_semantics.md, docs/lobby_room.md, docs/room_layer.md and
 * docs/login_flow.md for the field-by-field breakdowns.
 */
import { Reader, Writer, MAX_ROOM_NAME_LENGTH } from './protocol.ts';
import type { Conn } from './conn.ts';
import { GAME_IP, GAME_PORT, type Room } from './world.ts';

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
    case 3005:
      onCreateRoom(conn, payload);
      break;
    case 3007:
      onJoinRoom(conn, payload);
      break;
    case 6038:
      onUserInfoReq(conn, payload);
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
    case 6028:
      conn.sendPacket(6029, new Writer().i32(0).toBytes());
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
    case 6044:
      onRoomMemberReq(conn, payload);
      break;
    case 6046:
      conn.sendPacket(6047, new Writer().i32(0).toBytes());
      break;
    case 6048:
      onUserIpAddress(conn, payload);
      break;
    case 6053:
      onChangeRoomPass(conn, payload);
      break;
    case 6055:
      onChangePosition(conn, payload);
      break;
    case 6058:
      conn.sendPacket(6059, new Writer().u8(0).toBytes());
      conn.sendPacket(6060, new Uint8Array(0));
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

    // ---- pre-game ----
    case 6083:
      conn.sendPacket(6083, new Uint8Array(0));
      break;
    case 6084:
      onTcpReady(conn, payload);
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
      conn.sendPacket(6114, new Uint8Array(0));
      break;
    case 6115:
      conn.sendPacket(6116, new Uint8Array(0));
      break;
    case 6117:
      onInsertSlot(conn, payload);
      break;
    case 6119:
      onInsertInventory(conn, payload);
      break;

    // ---- lobby / mode ----
    case 6205: {
      // C2S_SELECT_GAMEMODE_REQ -> 6206 S2C_SELECT_GAMEMODE_RES
      const r = new Reader(payload);
      const swMode = payload.length >= 2 ? r.i16() : 0;
      conn.sendPacket(6206, new Writer().i16(swMode).i16(1).toBytes());
      break;
    }

    // ---- game layer (docs/game_layer.md §4) ----
    case 7101:
      // C2S_EXIT_TRAINING_REQ -> 7102 S2C_EXIT_TRAINING_RES
      conn.sendPacket(7102, new Writer().i32(1).toBytes());
      break;
    case 7103: {
      // C2S_SET_OPTION_REQ -> 7104 S2C_SET_OPTION_RES
      const r = new Reader(payload);
      const iType = payload.length >= 4 ? r.i32() : 0;
      const iOp = payload.length >= 8 ? r.i32() : 0;
      conn.sendPacket(
        7104,
        new Writer().i32(iType).i32(iOp).i32(0).toBytes(),
      );
      break;
    }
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
  conn.sendPacket(1004, new Writer().i32(0).toBytes());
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

// 6010 -> 6009 --------------------------------------------------------
function onSelectChannel(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iProcessID = payload.length >= 4 ? r.i32() : 0;
  conn.channel = iProcessID;
  const w = new Writer();
  w.i32(0);
  w.str(conn.gameid, 15);
  w.str(GAME_IP, 16);
  w.i32(GAME_PORT);
  conn.sendPacket(6009, w.toBytes());
}

// 6012 -> 6011 --------------------------------------------------------
function onSelectAvatar(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iDir = payload.length >= 4 ? r.i32() : 1;
  const w = new Writer();
  w.i32(1); // iCode
  w.i32(1); // iIsChar
  w.i32(0); // iSlotType
  w.i32(1); // iCurSlotNum
  w.i32(1); // iTotalSlotNum
  w.str(conn.gameid, 15);
  w.i32(1).i32(0).i32(1).i32(0); // Lv, League, Position, Point
  w.i32(0); // Coin
  w.i32(0); // iUnkA
  w.i32(1); // iCharacterType
  w.i32(1); // iFace
  w.i32(0); // iUnkB
  w.i16(0).i16(0); // sUnkC, sUnkD
  w.i32(0); // iItemNum
  w.i32(0).i32(0); // iUnkE, iUnkF
  conn.sendPacket(6011, w.toBytes());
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
  }
  conn.sendPacket(
    3008,
    new Writer().i32(iMode).i32(ok).i32(0).i32(ok ? 0 : -2).toBytes(),
  );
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
  w.i32(0); // iGroup
  w.i16(0); // sIsFriend
  w.zeros(21); // szClubName
  w.i16(1).i16(1); // iCharacterType, iFace
  w.i16(0); // iItemNum
  w.i16(0); // iSex
  w.i32(0).i32(0); // SeasonRecord
  w.i32(0).i32(0); // TotalRecord
  w.i32(0).i32(0); // SeasonRecordFullCrt
  w.i32(0).i32(0); // TotalRecordFullCrt
  w.i32(0); // iDisconnectPoint
  w.i32(0); // iExp
  conn.sendPacket(6039, w.toBytes());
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
  }
}

function onPlayReadyOk(conn: Conn, _payload: Uint8Array): void {
  const w = new Writer();
  w.i32(0); // iErrorCode
  w.str(GAME_IP, 16);
  w.u16(GAME_PORT);
  w.i32(1); // iNetworkOption = TCP
  conn.sendPacket(6025, w.toBytes());
}

function onInitialGame(conn: Conn, payload: Uint8Array): void {
  const room = roomOf(conn);
  const w = new Writer();
  w.i32(room.members.length);
  for (const m of room.members) {
    w.bytes(loadRecord(m.gameid));
  }
  w.i32(0); // iPairCount
  w.i32(0); // iUnk
  conn.sendPacket(6030, w.toBytes());
}

/** 6030 per-player load record, exe layout (docs/room_layer.md §4.2). */
function loadRecord(gameid: string): Uint8Array {
  const w = new Writer();
  w.str(gameid, 15);
  w.u8(0).u8(0);
  w.zeros(20); // 5 ints
  w.zeros(56); // 14 ints
  w.zeros(20); // 5 ints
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
    w.i32(1);
  }
  conn.sendPacket(6045, w.toBytes());
}

function onUserIpAddress(conn: Conn, _payload: Uint8Array): void {
  const w = new Writer();
  w.i32(1); // iNetworkCode = UDP
  w.str(GAME_IP, 16);
  w.u16(GAME_PORT);
  conn.sendPacket(6049, w.toBytes());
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
  conn.world.setMemberPosition(room, conn.seq, pos);
  conn.sendPacket(6056, new Writer().i16(slot).i16(pos).toBytes());
}

// ---- item page ------------------------------------------------------
function onUserItemList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iCategory = payload.length >= 4 ? r.i32() : 0;
  const iPage = payload.length >= 8 ? r.i32() : 0;
  const items = conn.world.items(conn.gameid);
  const w = new Writer();
  w.i32(0); // iItemKind
  w.i32(iPage);
  w.i32(items.length);
  for (const it of items) {
    w.i32(it.item);
    w.i32(it.status);
    w.i32(it.day).i32(it.hour).i32(it.min);
    w.i32(it.price);
    w.i32(it.prop);
  }
  conn.sendPacket(6066, w.toBytes());
}

function onShopItemList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iKind = payload.length >= 4 ? r.i32() : 0;
  const iCategory = payload.length >= 8 ? r.i32() : 0;
  const iPage = payload.length >= 12 ? r.i32() : 0;
  conn.sendPacket(
    6068,
    new Writer().i32(0).i32(iKind).i32(iPage).i32(0).toBytes(),
  );
}

function onItemSelect(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iItemNum = payload.length >= 4 ? r.i32() : 0;
  conn.sendPacket(6070, new Writer().i32(0).i32(0).i32(0).i32(0).toBytes());
}

// ---- pre-game -------------------------------------------------------
function onTcpReady(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iType = payload.length >= 4 ? r.i32() : 0;
  const w = new Writer();
  w.i32(1); // iType
  w.str(GAME_IP, 16);
  conn.sendPacket(6083, w.toBytes());
}

function onGameStartOk(conn: Conn, payload: Uint8Array): void {
  conn.sendPacket(6086, new Writer().i32(0).toBytes());
}

function onSelectUniform(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iType = payload.length >= 4 ? r.i32() : 0;
  conn.sendPacket(6087, new Writer().i32(1).toBytes());
  conn.sendPacket(6090, new Writer().i32(iType).toBytes());
}

// ---- skill shop -----------------------------------------------------
function onSkillList(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iCategory = payload.length >= 4 ? r.i32() : 0;
  const iPage = payload.length >= 8 ? r.i32() : 0;
  conn.sendPacket(
    6106,
    new Writer().i32(iCategory).i32(iPage).i32(0).toBytes(),
  );
}

function onBuySkill(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iCategory = payload.length >= 4 ? r.i32() : 0;
  const iTrainingNo = payload.length >= 8 ? r.i32() : 0;
  conn.sendPacket(
    6108,
    new Writer().i32(0).i32(iCategory).i32(iTrainingNo).toBytes(),
  );
}

function onInsertSlot(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iType = payload.length >= 4 ? r.i32() : 0;
  const iSkillNo = payload.length >= 8 ? r.i32() : 0;
  conn.sendPacket(
    6118,
    new Writer().i32(0).i32(iType).i32(iSkillNo).i32(0).toBytes(),
  );
}

function onInsertInventory(conn: Conn, payload: Uint8Array): void {
  const r = new Reader(payload);
  const iKind = payload.length >= 4 ? r.i32() : 0;
  const iOp = payload.length >= 8 ? r.i32() : 0;
  conn.sendPacket(
    6120,
    new Writer().i32(0).i32(iKind).i32(iOp).toBytes(),
  );
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export { MAX_ROOM_NAME_LENGTH };
