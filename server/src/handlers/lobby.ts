/**
 * M3 lobby/channel/room/stage handlers (docs/08 §5, docs/09 §4/§5).
 * All conn-A handlers are global: the client may run lobby ops on the login
 * connection or on a stage-reconnected one (docs/03 §2).
 */

import { logger } from "../logger";
import type { Connection } from "../net/connection";
import { sessions } from "../state/online";
import { world, type WorldRoom } from "../state/world";
import {
  build3002Reset,
  build3002Room,
  build4006,
  build5002,
  build6007,
  build6009Code0,
  build6009Status,
  build15402Status,
  build6011Type1,
  build6017Type1,
  build6017Type3,
  build6017Type4,
  build6025,
  build8010,
  buildStatus,
  parse3001,
  parse4003,
  parse4005,
  parse5001,
  parse5031,
  parse6006,
  parse8005,
  parse8019,
  parseStageHandshake,
} from "../proto/lobby";
import { build1004StageEntry, newToken } from "../proto/connA";
import { build6013Gate } from "../proto/char";
import { channelById } from "../state/channels";
import { verifyPassword, findAccountByLogin, findCharactersByAccount, type Db } from "../db/sqlite";
import { registerConnAHandler } from "./registry";
import { startMatch, abortMatch, sendMatchConfig } from "./match";

const log = logger("lobby");

export interface LobbyOptions {
  db: Db;
  /** Reconnect address for S2C 6009 code0 (host → profile+596, listen port → +852). */
  config: import("../config").Config;
}

function requireUser(conn: Connection): number | null {
  if (conn.accountId === undefined) {
    log.debug(`${conn.remote} op without session — ignored`);
    return null;
  }
  return conn.accountId;
}

/** Broadcast the current record of a room to its channel (per-user listSel). */
function broadcastRoomRecord(room: WorldRoom): void {
  world.broadcastRoomRecord(room);
}

/** M8e: S2C 6017 burst on room enter — t4 clears stale local members first,
 * then one t1 ADD per current occupant (incl. self; docs/09 §4). */
function send6017Burst(conn: Connection, room: WorldRoom): void {
  conn.send(6017, build6017Type4());
  for (const p of room.players.values()) {
    conn.send(6017, build6017Type1(p.slot, p.name, 0));
  }
}

/** M8e: announce a new occupant (t1) to everyone already in the room. */
function broadcast6017Member(room: WorldRoom, exceptId: number, p: { slot: number; name: string }): void {
  const t1 = build6017Type1(p.slot, p.name, 0);
  for (const id of room.players.keys()) {
    if (id === exceptId) continue;
    world.users.get(id)?.conn?.send(6017, t1);
  }
}

/** Full room list burst: reset + one record per room (sub_709E00 model). */
function sendRoomList(conn: Connection, listSel: number, subtype: number): void {
  conn.send(3002, build3002Reset(listSel, subtype));
  const u = world.users.get(conn.accountId!);
  for (const room of world.rooms.values()) {
    if (u && u.channel !== 0 && room.channel !== u.channel) continue;
    conn.send(3002, build3002Room(listSel, world.toRecord(room)));
  }
}

/** S2C 6007 = CHANNEL LIST (RE 2026-12-16 — sub_6321D0 fills the
 *  ChannelList popup; fields = id/name/level-band/occupancy, not users). */
function sendChannelList(conn: Connection, tab: number): void {
  conn.send(6007, build6007(tab, world.channelList(tab)));
}

export function registerLobbyHandlers(opts: LobbyOptions): void {
  const { db, config } = opts;

  // ---- stage handshake (Process_EnterChannel → 1023, or 1003 on flagged
  // 6082 reconnects; one per connect — 09 §2 M8e) ----
  const onStageHandshake = (conn: Connection, op: number, body: Uint8Array): void => {
    let hs;
    try {
      hs = parseStageHandshake(op, body);
    } catch (err) {
      log.warn(`${conn.remote} bad ${op}: ${String(err)}`);
      conn.send(1004, new Uint8Array([0xfb, 0xff, 0xff, 0xff])); // -5? use generic: -11
      conn.close();
      return;
    }
    const id = hs.loginId.trim();
    // 1) token match (preferred), 2) id+password verify
    let accountId: number | undefined;
    const sess = hs.token ? sessions.findByToken(hs.token) : undefined;
    if (sess && sess.loginId === id) {
      accountId = sess.accountId;
    } else {
      const acct = findAccountByLogin(db, id);
      if (acct && verifyPassword(acct, hs.password)) accountId = acct.id;
    }
    if (accountId === undefined) {
      log.warn(`${conn.remote} stage ${op} rejected for '${id}' (bad token/password)`);
      conn.send(1004, new Uint8Array([0xf5, 0xff, 0xff, 0xff])); // -11 T_MSG_NET_005
      conn.close();
      return;
    }
    conn.accountId = accountId;
    // Character context is server-authoritative (docs/09 §3.2): bind the
    // db character name (profile+4057 = what the client will echo in
    // C2S 8038); fall back to the handshake blob, then the login id for
    // world-list display until the character exists.
    const chars = findCharactersByAccount(db, accountId);
    const main = chars[0];
    conn.charName = main?.name ?? (hs.charName || id);
    if (main) conn.charId = main.id;
    world.bind(accountId, conn.charName, conn);
    // entry-accepted: stage-variant 1004 (20 B config frame — VSLobby/
    // Channel/Lobby readers; NO token: C2S 1003 already carried it.
    // The old full-body reply made byte5713=1 → profile mode2 for every
    // normal account — fixed 2026-12-17, see build1004StageEntry docs.)
    const sess2 = sessions.findByAccount(accountId);
    const token = sess2?.token ?? newToken();
    if (!sess2) sessions.create(accountId, id, token, conn);
    conn.send(1004, build1004StageEntry());
    // No character on the account → create gate (T_MSG_CHAR_002).  Push
    // timing after the stage 1004 is inferred [I] — live-verify docs/10.
    if (!main) {
      conn.send(6013, build6013Gate());
      log.info(`${conn.remote} stage ${op} ok account=${accountId} (no char) → 6013 create gate [I]`);
    } else {
      log.info(`${conn.remote} stage ${op} ok account=${accountId} char='${conn.charName}' (db char ${main.id})`);
    }
  };
  registerConnAHandler(1003, onStageHandshake);
  registerConnAHandler(1023, onStageHandshake);

  // ---- channel ----
  registerConnAHandler(6006, (conn, _op, body) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const req = parse6006(body);
    // u2 = channel id (fallback: first channel); clamp into configured set
    let ch = req.u2;
    if (!world.channels.has(ch)) ch = world.channels.keys().next().value ?? 1;
    world.joinChannel(accountId, ch);
    const u = world.users.get(accountId)!;
    u.listV16 = req.u1; // 6007 tab echoed on future broadcasts
    conn.listTab = req.u1;
    log.debug(`${conn.remote} 6006 enter channel ${ch} (u1=${req.u1} type=${req.type})`);
    sendChannelList(conn, req.u1);
    // channel-list sync: others already in ch get a full 6007 refresh with
    // updated pops (sub_6321D0 clears+refills; docs/08 §9)
    world.broadcastChannelList(ch, accountId);
  });

  // ---- channel-list tab refresh (C2S 6008 [u32 tab] ← button_channel_refresh
  // sub_631400; tab remap 2↔3 happens client-side) → S2C 6009 code0, then
  // the client follows with C2S 6121 (sub_5E9130) which we answer with the
  // 6007 list for that tab (RE chain 2026-12-16, docs/09 §4) ----
  registerConnAHandler(6008, (conn, _op, body) => {
    if (requireUser(conn) === null) return;
    const tab = body.length >= 4 ? body[0]! | (body[1]! << 8) | (body[2]! << 16) | (body[3]! << 24) : 0;
    conn.listTab = tab >>> 0;
    conn.send(6009, build6009Code0(config.gameHost, conn.listenPort ?? config.loginPort));
    log.debug(`${conn.remote} 6008 channel-list tab=${tab >>> 0} → 6009 code0 (reconnect ${config.gameHost}:${conn.listenPort ?? config.loginPort})`);
  });

  // C2S 6121 [empty] — list request fired by the client after every 6009
  // code0 (sub_5E9130); no client-side reader exists → server-only consume.
  registerConnAHandler(6121, (conn) => {
    if (requireUser(conn) === null) return;
    const tab = conn.listTab ?? 0;
    sendChannelList(conn, tab);
    log.debug(`${conn.remote} 6121 list request → 6007 tab=${tab}`);
  });

  // ---- C2S 15401 [41B = profile+1416 prefix] ← button_channel_list_select_N
  // (sub_6316D0) → S2C 15402 [u32 status] (sub_6317E0): status 0 = enter
  // accepted (client skips local checks → fires 6010 confirm with the
  // channel id).  The request body does NOT name the channel — level/full
  // validation therefore happens at 6010 where the id arrives [I]. ----
  registerConnAHandler(15401, (conn, _op, body) => {
    if (requireUser(conn) === null) return;
    conn.send(15402, build15402Status(0));
    log.info(`${conn.remote} 15401 enter-channel (${body.length} B profile prefix) → 15402 status0 [I]`);
  });

  // ---- channel enter confirm (C2S 6010 [u32 channelId][17B pass]) — fired
  // by sub_6320D0 right after 15402 status0 (pass = gated-channel input,
  // empty here) → validate against CHANNEL_DEFS (level band via db char,
  // capacity via live pop). Accept = join + 6009 code0 (+ broadcast).
  // Reject = NO join + **6009 [−23]** → client shows T_MSG_MATCH_018
  // 「等級不符合，無法進入該頻道。」 (RE 2026-12-17: sub_61FB00's popup
  // table maps −23 to that message — the same text its own local gate
  // shows on 15402 status≠0; the old code0-on-reject was silent [bug]).
  registerConnAHandler(6010, (conn, _op, body) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const chId = body.length >= 4 ? body[0]! | (body[1]! << 8) | (body[2]! << 16) | (body[3]! << 24) : 0;
    const def = channelById(chId >>> 0);
    let reject: string | null = null;
    if (!def) reject = `unknown channel ${chId >>> 0}`;
    else if (!def.open) reject = `channel ${def.id} closed`;
    else if (world.channelPop(def.id) >= def.capacity) reject = `channel ${def.id} full`;
    else {
      // level band: db character level (schema default 1 = genuine start)
      let level = 1;
      if (conn.charId !== undefined) {
        const row = db.query("SELECT level FROM characters WHERE id = ?").get(conn.charId) as
          | { level: number }
          | null;
        if (row) level = row.level;
      } else {
        reject = "no character";
      }
      if (!reject && (level < def.minLevel || level > def.maxLevel)) {
        reject = `level ${level} outside ${def.minLevel}..${def.maxLevel}`;
      }
      if (!reject) world.joinChannel(accountId, def.id);
    }
    if (reject) {
      conn.send(6009, build6009Status(-23));
      log.info(`${conn.remote} 6010 enter ch=${chId >>> 0} REJECTED (${reject}) → 6009 [-23] MATCH_018 popup`);
    } else {
      conn.send(6009, build6009Code0(config.gameHost, conn.listenPort ?? config.loginPort));
      log.info(`${conn.remote} 6010 enter channel ${chId >>> 0} ok → joined + 6009 code0`);
      world.broadcastChannelList(chId >>> 0, accountId);
    }
  });

  // ---- char-feature query (C2S 6012 [u32 id] ← Item/Shop UIs) → S2C 6011
  // type1 n=0 (docs/09 §4; receivers = exactly the 6012 senders' layers) ----
  registerConnAHandler(6012, (conn) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const u = world.users.get(accountId)!;
    // REAL level/points/money → 6011 @35/@51/@55 (sub_70D5E0 → profile
    // +4236/+3912/+3916); charless → zeros (client is behind the 6013 gate)
    let level = 0;
    let points = 0;
    let money = 0;
    if (conn.charId !== undefined) {
      const row = db
        .query("SELECT level, points, game_money FROM characters WHERE id = ?")
        .get(conn.charId) as { level: number; points: number; game_money: number } | null;
      if (row) {
        level = row.level;
        points = row.points;
        money = row.game_money;
      }
    }
    conn.send(6011, build6011Type1(u.name, level, points, money));
    log.debug(`${conn.remote} 6012 feature query → 6011 type1 (name=${u.name} Lv=${level} pts=${points})`);
  });

  // enter-channel confirmation / status
  registerConnAHandler(4001, (conn, _op, body) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    conn.send(4002, buildStatus(0));
    sendChannelList(conn, conn.listTab ?? 0);
  });

  // ---- room list ----
  for (const op of [3001, 3004]) {
    registerConnAHandler(op, (conn, _op, body) => {
      const accountId = requireUser(conn);
      if (accountId === null) return;
      const req = op === 3001 ? parse3001(body) : { listSel: 0, state: 0 };
      const u = world.users.get(accountId)!;
      u.listSel = req.listSel;
      // subtype: state 0..3 (docs/09 §4 case0 mapping); clamp
      const subtype = Math.min(req.state, 3);
      log.debug(`${conn.remote} ${op} list request sel=${req.listSel} state=${req.state}`);
      sendRoomList(conn, req.listSel, subtype);
    });
  }

  // ---- create room (8019 main path; 3005 legacy path) ----
  const afterCreate = (conn: Connection, name: string, channel: number, stageIds: number[], flag: number): void => {
    const accountId = conn.accountId!;
    const room = world.createRoom(accountId, name || `Room ${world.rooms.size + 1}`, channel, stageIds, flag);
    if (!room) {
      log.info(`${conn.remote} create room rejected (already in a room?)`);
      return;
    }
    log.info(`${conn.remote} room #${room.id} '${room.name}' created (stages=${stageIds.join(",")})`);
    // creator enters own room: cue + record broadcast
    conn.send(8010, build8010(room.id, room.name));
    sendMatchConfig(conn, room); // M7b: 8725/8727 (room UI reads profile+5308)
    broadcastRoomRecord(room);
    send6017Burst(conn, room); // M8e: room occupancy (creator is the only member)
  };

  registerConnAHandler(8019, (conn, _op, body) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const req = parse8019(body);
    const u = world.users.get(accountId)!;
    afterCreate(conn, req.name, u.channel || 1, req.stageIds, req.flag);
  });

  registerConnAHandler(3005, (conn, _op, body) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    // [u32 1][u32 channel][33B name][17B][u32×4]  (sub_7125E0)
    const name = new TextDecoder("latin1").decode(body.subarray(8, 41)).replace(/\0+$/, "");
    const ch = body.length >= 8 ? body[4]! | (body[5]! << 8) | (body[6]! << 16) | (body[7]! << 24) : 1;
    afterCreate(conn, name, ch >>> 0 || 1, [], 0);
  });

  // ---- join room: 8005 by id / quick-join, 4003/4005 by player name ----
  const doJoin = (conn: Connection, roomId: number): void => {
    const accountId = conn.accountId!;
    const res = world.joinRoom(accountId, roomId);
    if (!res) {
      log.info(`${conn.remote} join room #${roomId} rejected`);
      return;
    }
    const { room, user } = res;
    log.info(`${conn.remote} '${user.name}' joined room #${room.id} '${room.name}' slot=${room.players.get(accountId)!.slot}`);
    // join cue: 4006 (client verifies own char name) + 8010 (enter room UI)
    conn.send(4006, build4006(room.name, user.name));
    conn.send(8010, build8010(room.id, room.name));
    sendMatchConfig(conn, room); // M7b: 8725/8727
    broadcastRoomRecord(room);
    // M8e: room occupancy — joiner gets t4+t1 burst, peers get the joiner's t1
    send6017Burst(conn, room);
    broadcast6017Member(room, accountId, room.players.get(accountId)!);
  };

  /** C2S 8005 mode1 = quick-join (sub_712AE0 a2==-1, quickjoin/quickstart
   * buttons): first waiting room with space in the user's channel, else create. */
  const doQuickJoin = (conn: Connection): void => {
    const accountId = conn.accountId!;
    const u = world.users.get(accountId)!;
    if (u.roomId !== 0) return;
    for (const room of world.rooms.values()) {
      if (room.state !== "waiting" || room.players.size >= 8) continue;
      if (u.channel !== 0 && room.channel !== u.channel) continue;
      log.debug(`${conn.remote} quick-join → room #${room.id}`);
      doJoin(conn, room.id);
      return;
    }
    log.debug(`${conn.remote} quick-join: no open room — creating`);
    afterCreate(conn, `Quick ${u.name}`, u.channel || 1, [], 0);
  };

  const joinByName = (conn: Connection, name: string): void => {
    if (!name) return;
    for (const u of world.users.values()) {
      if (u.name === name && u.roomId !== 0) {
        doJoin(conn, u.roomId);
        return;
      }
    }
    log.info(`${conn.remote} join-by-name '${name}': target not in a room`);
  };

  registerConnAHandler(8005, (conn, _op, body) => {
    if (requireUser(conn) === null) return;
    const req = parse8005(body);
    if (req === null) {
      log.debug(`${conn.remote} 8005 unparsed: ${body.length}B`);
      return;
    }
    if (req.mode === 1) {
      doQuickJoin(conn);
      return;
    }
    doJoin(conn, req.roomId);
  });

  registerConnAHandler(4003, (conn, _op, body) => {
    if (requireUser(conn) === null) return;
    const req = parse4003(body);
    joinByName(conn, req.name);
  });

  registerConnAHandler(4005, (conn, _op, body) => {
    if (requireUser(conn) === null) return;
    joinByName(conn, parse4005(body));
  });

  // C2S 8007 [u32 0] — LEAVE room (M6 RE: sub_8124F0/sub_5E10A0/sub_AAE220 —
  // fired by the room-back button only when in-room state; the a2==-1 8005
  // variant is quick-join, NOT leave).
  registerConnAHandler(8007, (conn) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const u = world.users.get(accountId)!;
    if (u.roomId === 0) return;
    const leftId = u.roomId;
    const room = world.leaveRoom(accountId);
    if (!room) return;
    log.info(`${conn.remote} left room #${leftId} (players now ${room.players.size})`);
    // leave-ack: Room layer maps S2C 8008 status0 → exit transitions (sub_81AE40)
    conn.send(8008, buildStatus(0));
    if (world.rooms.has(room.id)) {
      broadcastRoomRecord(room);
    } else {
      // room dissolved — there is no delete record; refresh the channel list
      for (const x of world.channelUsers(room.channel)) {
        if (x.conn && x.conn !== conn) sendRoomList(x.conn, x.listSel, 0);
      }
    }
    sendRoomList(conn, u.listSel, 0); // leaver's own fresh list
  });

  // ---- room list refresh query (sub_648920: [src][f][id(-1=all)][a3][a4]) ----
  registerConnAHandler(3007, (conn, _op, body) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const f = body.length >= 8 ? body[4]! | (body[5]! << 8) | (body[6]! << 16) | (body[7]! << 24) : 1;
    const id = body.length >= 12 ? (body[8]! | (body[9]! << 8) | (body[10]! << 16) | (body[11]! << 24)) | 0 : -1;
    const u = world.users.get(accountId)!;
    if (f === 0 && id >= 0) {
      const room = world.rooms.get(id);
      if (room) conn.send(3002, build3002Room(u.listSel, world.toRecord(room)));
    } else {
      sendRoomList(conn, u.listSel, 0);
    }
    log.debug(`${conn.remote} 3007 refresh f=${f} id=${id}`);
  });
  // (leave-room resolved in M6: C2S 8007 [u32 0])

  // ---- ready ----
  registerConnAHandler(15301, (conn) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const room = world.setReady(accountId, true);
    if (room) {
      log.debug(`${conn.remote} ready (room #${room.id})`);
      broadcastRoomRecord(room);
    }
  });

  // ---- match start / cancel (M4 continues the sequence) ----
  registerConnAHandler(6022, (conn) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const u = world.users.get(accountId)!;
    const room = u.roomId !== 0 ? world.rooms.get(u.roomId) : undefined;
    if (!room || room.ownerId !== accountId) {
      conn.send(6025, build6025(-1));
      return;
    }
    conn.send(6025, build6025(0));
    room.state = "starting"; // must precede the broadcast so status=1
    broadcastRoomRecord(room);
    startMatch(room); // M4: 8014/8024/8066/8070 per player
    log.info(`${conn.remote} room #${room.id} start accepted`);
  });

  registerConnAHandler(6046, (conn) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const u = world.users.get(accountId)!;
    const room = u.roomId !== 0 ? world.rooms.get(u.roomId) : undefined;
    if (room && room.ownerId === accountId) {
      abortMatch(room);
      room.state = "waiting";
      broadcastRoomRecord(room);
      log.info(`${conn.remote} room #${room.id} start cancelled`);
    }
  });

  // ---- chat ----
  registerConnAHandler(5001, (conn, _op, body) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const req = parse5001(body);
    const u = world.users.get(accountId)!;
    const inRoom = u.roomId !== 0 ? world.rooms.get(u.roomId) : undefined;
    const type = inRoom ? 3 : 0; // 3 = room chat, 0 = general
    const pkt = build5002(type, u.name, req.text);
    if (inRoom) {
      world.sendToRoom(inRoom, 5002, pkt);
    } else if (u.channel !== 0) {
      world.sendToChannel(u.channel, 5002, pkt);
    } else {
      conn.send(5002, pkt); // echo so the sender sees it
    }
    log.debug(`${conn.remote} chat type=${req.chatType} → ${JSON.stringify(req.text.slice(0, 60))}`);
  });

  // ---- whisper (5031) → 5002 to the target only ----
  registerConnAHandler(5031, (conn, _op, body) => {
    const accountId = requireUser(conn);
    if (accountId === null) return;
    const req = parse5031(body);
    const u = world.users.get(accountId)!;
    const target = [...world.users.values()].find((x) => x.name === req.name);
    const pkt = build5002(1, u.name, req.text); // type 1: general scroll
    if (target?.conn) target.conn.send(5002, pkt);
    conn.send(5002, pkt); // echo
    log.debug(`${conn.remote} whisper → '${req.name}'`);
  });
}
