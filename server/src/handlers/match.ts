/**
 * M4 match start (conn-A) + connection-B session & relay (docs/04, docs/05).
 *
 * Start sequence per player (order chosen from RE; live PacketLog may adjust):
 *   8014 [0] → 8024 record → 8066 (type0: conn-B ip/port + per-player sys ids)
 *   → 8070 [0] (observer go)
 * Connection B: pkt10/11/12 → C2S 9002 [sys20][sys24] → S2C 9006;
 * C2S 9004 inner → checksum verify → dedupe → fan-out S2C 9005 to the other
 * players (client re-relays everything it receives — dedupe breaks the loop).
 * Match ends when every conn-B of the room closed → match_history row +
 * room back to waiting (3002 broadcast).
 */

import { logger } from "../logger";
import type { Connection } from "../net/connection";
import type { Config } from "../config";
import type { Db } from "../db/sqlite";
import {
  getConnBHandler,
  registerConnAHandler,
  registerConnBHandler,
} from "./registry";
import { world, type MatchState, type WorldRoom } from "../state/world";
import {
  build8014,
  build8024,
  build8064,
  build8066,
  build8070,
  build8725,
  build8727score,
  build8727time,
  build9005,
  newSysIds,
  parse9002,
  parse9004,
  parseInner,
} from "../proto/match";

const log = logger("match");

let cfg: Pick<
  Config,
  "gameHost" | "connBPort" | "matchSeconds" | "scoreTarget" | "scorePeriods" | "scoreCapSeconds"
> = { gameHost: "127.0.0.1", connBPort: 10002, matchSeconds: 300, scoreTarget: 21, scorePeriods: 2, scoreCapSeconds: 600 };
let dbRef: Db | null = null;

/** M7b: current S2C 8725/8727 payload pair for a room (time vs score system). */
export function matchConfigFrames(room: WorldRoom): { op8725: Uint8Array; op8727: Uint8Array } {
  const system = room.system ?? 0;
  return {
    op8725: build8725(system),
    op8727:
      system === 1
        ? build8727score(room.periods ?? cfg.scorePeriods, cfg.scoreTarget)
        : build8727time(cfg.matchSeconds),
  };
}

/** Push the match config to one connection (room enter / match start). */
export function sendMatchConfig(conn: Connection, room: WorldRoom): void {
  const f = matchConfigFrames(room);
  conn.send(8725, f.op8725);
  conn.send(8727, f.op8727);
}

/** Broadcast the match config to every player of a room (owner changed it). */
function broadcastMatchConfig(room: WorldRoom): void {
  const f = matchConfigFrames(room);
  world.sendToRoom(room, 8725, f.op8725);
  world.sendToRoom(room, 8727, f.op8727);
}

function fnv1a(bytes: Uint8Array): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i]!;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/** Drive match start for a room (called by the 6022 accept path). */
export function startMatch(room: WorldRoom): void {
  room.state = "starting";
  const match: MatchState = {
    startedAt: Date.now(),
    conns: new Map(),
    seen: new Map(),
    counts: new Map(),
  };
  room.match = match;

  // M7b: re-push 8725/8727 (game init fn00A452F0 reads profile+5308/5316)
  // and arm the server match timer → S2C 8064 on time-up.
  const system = room.system ?? 0;
  const seconds = system === 0 ? cfg.matchSeconds : cfg.scoreCapSeconds;
  if (seconds > 0) {
    match.timer = setTimeout(() => finishMatch(room, `timer ${seconds}s`), seconds * 1000);
    match.timer.unref?.();
  }

  for (const p of room.players.values()) {
    const ids = newSysIds();
    p.sys20 = ids.sys20;
    p.sys24 = ids.sys24;
    const user = world.users.get(p.accountId);
    const conn = user?.conn;
    if (!conn || conn.closed) continue;
    sendMatchConfig(conn, room);
    // 8014 data[1] MUST be 0: both conn-A handlers (Room sub_8429B0,
    // VSLobby sub_AB4410) gate the accept path on code==0 && data[1]==0 —
    // that path flips room state (this+1228: 4 → 1, sub_805F10) which the
    // rest of the match-start UI depends on. Any nonzero data[1] makes the
    // packet a no-op (M8d RE; stage id has no consumer here).
    conn.send(8014, build8014(0, 0, 0, 0, 0));
    conn.send(8024, build8024(room.stageIds, room.id, room.name));
    conn.send(8066, build8066(0, ids.sys20, ids.sys24, cfg.gameHost, cfg.connBPort, 0));
    conn.send(8070, build8070(0));
    log.info(
      `${conn.remote} match start room#${room.id} → conn-B ${cfg.gameHost}:${cfg.connBPort} ` +
        `sys20=${ids.sys20} sys24=${ids.sys24} (timer ${seconds}s)`,
    );
  }
}

function finishMatch(room: WorldRoom, reason: string): void {
  const match = room.match;
  if (!match) return;
  if (match.timer) clearTimeout(match.timer);
  const teams = [...room.players.values()].map((p) => p.name);
  const histogram = [...match.counts.entries()].map(([op, n]) => `${op}:${n}`).join(",");
  try {
    dbRef?.run(
      "INSERT INTO match_history (room, stage, teams, score, started_at, ended_at) VALUES (?,?,?,?,?,?)",
      [
        room.name,
        room.stageIds[0] ?? 0,
        JSON.stringify(teams),
        null,
        new Date(match.startedAt).toISOString(),
        new Date().toISOString(),
      ],
    );
  } catch (err) {
    log.warn(`match_history insert failed: ${String(err)}`);
  }
  log.info(
    `match room#${room.id} ended (${reason}); inner opcodes [${histogram}] — ` +
      `score chain: 6702 goal → 6603 score sync → 6708 snapshot (docs/05 §3.5)`,
  );
  // S2C 8064 game-end → result screen (M6; body unused by client)
  world.sendToRoom(room, 8064, build8064());
  room.match = undefined;
  room.state = "waiting";
  for (const p of room.players.values()) {
    p.sys20 = undefined;
    p.sys24 = undefined;
  }
  world.broadcastRoomRecord(room);
}

/** Owner cancelled start before/after conn-B came up (C2S 6046). */
export function abortMatch(room: WorldRoom): void {
  if (room.match) finishMatch(room, "cancelled");
}

/** Connection-B teardown (wired from index.ts onClose). */
export function handleConnBClose(conn: Connection): void {
  for (const room of world.rooms.values()) {
    const match = room.match;
    if (!match) continue;
    for (const [accountId, c] of match.conns) {
      if (c === conn) {
        match.conns.delete(accountId);
        log.info(`${conn.remote} conn-B left (account ${accountId}), ${match.conns.size} remaining`);
        if (match.conns.size === 0) finishMatch(room, "all conn-B closed");
        return;
      }
    }
  }
}

export function registerMatchHandlers(opts: { db: Db; config: Config }): void {
  dbRef = opts.db;
  cfg = {
    gameHost: opts.config.gameHost,
    connBPort: opts.config.connBPort,
    matchSeconds: opts.config.matchSeconds,
    scoreTarget: opts.config.scoreTarget,
    scorePeriods: opts.config.scorePeriods,
    scoreCapSeconds: opts.config.scoreCapSeconds,
  };

  // ---- M7b room match-config (docs/09 §4) ----
  // C2S 8724 [u8] — owner toggles time(0)/score(1) system (client gate:
  // profile+6864 == 1, sub_5EE370). Server rebroadcasts 8725 + 8727.
  registerConnAHandler(8724, (conn, _op, body) => {
    const accountId = conn.accountId;
    const u = accountId !== undefined ? world.users.get(accountId) : undefined;
    const room = u && u.roomId !== 0 ? world.rooms.get(u.roomId) : undefined;
    if (!room) {
      log.debug(`${conn.remote} 8724 outside a room — ignored`);
      return;
    }
    if (room.ownerId !== accountId) {
      log.info(`${conn.remote} 8724 from non-owner — ignored`);
      return;
    }
    const want = body.length > 0 ? body[0]! & 1 : (room.system ?? 0) ^ 1;
    room.system = want;
    broadcastMatchConfig(room);
    log.info(`${conn.remote} room#${room.id} system → ${want === 0 ? "time" : "score"}`);
  });

  // C2S 8726 [u8] — owner adjusts score-system periods (client clamps 1..3
  // normal court / 4..6 half-court before sending, sub_5EE4D0 → sub_5EE620).
  registerConnAHandler(8726, (conn, _op, body) => {
    const accountId = conn.accountId;
    const u = accountId !== undefined ? world.users.get(accountId) : undefined;
    const room = u && u.roomId !== 0 ? world.rooms.get(u.roomId) : undefined;
    if (!room) {
      log.debug(`${conn.remote} 8726 outside a room — ignored`);
      return;
    }
    if (room.ownerId !== accountId) {
      log.info(`${conn.remote} 8726 from non-owner — ignored`);
      return;
    }
    if ((room.system ?? 0) !== 1) {
      log.info(`${conn.remote} 8726 with time system — ignored`);
      return;
    }
    const v = body.length > 0 ? body[0]! : 1;
    room.periods = Math.min(6, Math.max(1, v));
    // periods changed but system did not → only 8727 is re-sent
    world.sendToRoom(room, 8727, matchConfigFrames(room).op8727);
    log.info(`${conn.remote} room#${room.id} periods → ${room.periods}`);
  });

  // ---- conn-A odds & ends ----
  registerConnAHandler(8063, (conn) => {
    log.debug(`${conn.remote} 8063 conn-B staged confirm`);
  });
  registerConnAHandler(20001, (conn) => {
    log.debug(`${conn.remote} 20001 log-send request (client may follow with 20002)`);
  });

  // ---- connection B ----
  registerConnBHandler(9000, (conn) => {
    // variant A announce (no ids): best-effort bind to the only active match
    const room = world.onlyActiveMatch();
    if (!room?.match) {
      log.warn(`${conn.remote} 9000 with no unique active match — ignored`);
      return;
    }
    const free = [...room.players.values()].find((p) => !matchConn(room, p.accountId));
    if (!free) {
      log.warn(`${conn.remote} 9000 but match room#${room.id} has no free slot`);
      return;
    }
    bindConnB(conn, room, free.accountId);
    conn.send(9006, new Uint8Array(0));
  });

  registerConnBHandler(9002, (conn, _op, body) => {
    let ids;
    try {
      ids = parse9002(body);
    } catch (err) {
      log.warn(`${conn.remote} bad 9002: ${String(err)}`);
      conn.close();
      return;
    }
    const found = world.findRoomBySys(ids.sys20, ids.sys24);
    if (!found) {
      log.warn(`${conn.remote} 9002 unknown session sys20=${ids.sys20} sys24=${ids.sys24}`);
      conn.close();
      return;
    }
    bindConnB(conn, found.room, found.player.accountId);
    conn.send(9006, new Uint8Array(0)); // enable relay
    log.info(
      `${conn.remote} conn-B bound account=${found.player.accountId} room#${found.room.id} (relay on)`,
    );
  });

  registerConnBHandler(9004, (conn, _op, body) => {
    if (conn.accountId === undefined) {
      log.warn(`${conn.remote} 9004 before bind — dropped`);
      return;
    }
    const room = roomOfConn(conn);
    const match = room?.match;
    if (!room || !match) {
      log.debug(`${conn.remote} 9004 outside a match — dropped`);
      return;
    }
    let req;
    let inner;
    try {
      req = parse9004(body);
      inner = parseInner(req.inner);
    } catch (err) {
      log.warn(`${conn.remote} bad 9004: ${String(err)}`);
      return;
    }
    // dedupe: the client re-relays every 9005 it receives (sub_A25300 case1)
    const hash = fnv1a(req.inner);
    const now = Date.now();
    const exp = match.seen.get(hash);
    if (exp !== undefined && exp > now) return;
    match.seen.set(hash, now + 3000);
    if (match.seen.size > 512) {
      for (const [k, v] of match.seen) if (v <= now) match.seen.delete(k);
    }
    match.counts.set(inner.op, (match.counts.get(inner.op) ?? 0) + 1);

    const out = build9005(req.flag, Date.now() >>> 0, req.inner);
    let relayed = 0;
    for (const [accountId, peer] of match.conns) {
      if (accountId === conn.accountId || peer.closed) continue;
      peer.send(9005, out);
      relayed++;
    }
    log.debug(
      `${conn.remote} relay inner op=${inner.op} len=${inner.body.length} → ${relayed} peer(s)`,
    );
  });

  registerConnBHandler(9009, (conn) => {
    log.debug(`${conn.remote} 9009 keepalive/end marker`);
  });
}

function matchConn(room: WorldRoom, accountId: number): Connection | undefined {
  return room.match?.conns.get(accountId);
}

function roomOfConn(conn: Connection): WorldRoom | null {
  for (const room of world.rooms.values()) {
    if (room.match?.conns.get(conn.accountId!) === conn) return room;
  }
  return null;
}

function bindConnB(conn: Connection, room: WorldRoom, accountId: number): void {
  conn.accountId = accountId;
  room.match?.conns.set(accountId, conn);
}
