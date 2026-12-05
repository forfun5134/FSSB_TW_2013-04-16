/**
 * World state for the FSSB TW server: channels, rooms and persistence.
 *
 * Persistence uses SQLite (bun:sqlite) so a restarted server keeps accounts
 * and rooms.  Everything is in-process otherwise, mirroring the behaviour of
 * the Python prototype in server/emulator.py.
 */
import { Database } from 'bun:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Game } from './game.ts';
import { newMailBox, type MailBox } from './social.ts';

/**
 * The address the client is told to use for the game (P2P) socket.
 *
 * The TW client hard-codes *its own* ports (10001 for the TCP host, 10011 for
 * RakNet) in `InterfaceLayer_Room.cpp`, so the only part of the address
 * handshake a server can influence is the pair below.  Three packets carry it:
 *
 *   6009 `S2C_FS_GAMESVR_SELECT_RES`  int iCode + szGameID[15] + szIP[16] + int iPort
 *   6025 `S2C_GAMESTART_RES`          int iErrorCode + szIP[16] + u16 usPort + int iNetworkOption
 *   6049 `S2C_USER_IPADDRESS_REQ`     int iNetworkCode + szIP[16] + u16 usPort (+BYTE bNAT)
 *
 * Note the mixed widths: 6009 sends the port as an `int` (the exe reads
 * `*(int *)(a2 + 35)` in `sub_61FB00`), 6025/6049 as a `u16`.  Both were
 * verified against the exe, not against the official header — see
 * docs/gaps.md §10.1.
 *
 * Override with `--game-ip` / `--game-port` on the command line, or with
 * `FSSB_GAME_IP` / `FSSB_GAME_PORT` in the environment.
 */
export const GAME_ADDR = {
  ip: process.env.FSSB_GAME_IP ?? '127.0.0.1',
  port: Number(process.env.FSSB_GAME_PORT ?? 10002),
};

export function setGameAddr(ip?: string, port?: number): void {
  if (ip) GAME_ADDR.ip = ip;
  if (port !== undefined && Number.isFinite(port)) GAME_ADDR.port = port;
}

export interface Channel {
  iProcessID: number;
  szChannelName: string;
  iCurUser: number;
  iMaxUser: number;
  iLevelMin: number;
  iLevelMax: number;
  stClubMemNum: number;
}

export const CHANNELS: Channel[] = [
  {
    iProcessID: 1,
    szChannelName: 'FreeStyle TW 1',
    iCurUser: 1,
    iMaxUser: 800,
    iLevelMin: 1,
    iLevelMax: 60,
    stClubMemNum: 0,
  },
];

export interface RoomMember {
  seq: number;
  gameid: string;
  team: number;
  chief: number;
  level: number;
  position: number;
  ready?: number;
}

/**
 * One item as `6066 S2C_USERITEM_LIST_RES` carries it.
 *
 * `prop` is the wire's `iPropertyType`: 1 = 期限 (then `day/hour/min` follow),
 * 2 = 次數 (then one `iRemainCount` follows), anything else = no extra ints.
 * `kind` is `iPropertyKind`: 0 -> two bonus ints, >= 1 -> `kind` × (stat,value).
 */
export interface ItemRecord {
  slot: number;
  item: number;
  /** wire `iState`: 0 = 使用中, 1 = 未使用 (the official server maps 1->0 / 2->1). */
  status: number;
  day: number;
  hour: number;
  min: number;
  /** wire `iSellPrice`. */
  price: number;
  /** wire `iRemainCount`, only when `prop === 2`. */
  remain: number;
  /** wire `iPropertyType`. */
  prop: number;
  kind: number;
  expBonus: number;
  pointBonus: number;
  stats: Array<{ stat: number; value: number }>;
}

/**
 * Per-character progression, i.e. the subset of the official `SAvatarInfo`
 * the emulator models: level, the 14 stats and the chosen position.
 *
 * Stats are stored as *total* values exactly like `Status.iStatXxx`; the
 * position table only ever writes the base part, so a position change
 * preserves the item/skill bonus (`CFSGameUser::SetNewPosition`).
 */
export interface CharacterRecord {
  gameid: string;
  level: number;
  /** `Status.iGamePosition`: 0 = unset, 1 = guard, 2 = forward, 3 = center. */
  position: number;
  /** Wire order (`iStatRun` … `iStatClose`), 12 entries. */
  stats: number[];
}

/**
 * `SAvatarStatus` field order, which is also the 6110 wire order:
 * run, jump, str, pass, dribble, rebound, block, steal, 2pt, 3pt, drive, close.
 */
export const STAT_ORDER = [
  'run',
  'jump',
  'str',
  'pass',
  'dribble',
  'rebound',
  'block',
  'steal',
  '2point',
  '3point',
  'drive',
  'close',
] as const;

/** `GAME_POSITION_UP` (`CommonLib/FSCommon.h:155`) — the level that unlocks it. */
export const GAME_POSITION_UP = 15;

/**
 * Base stat table from the `CFGCODE_STAT_*` rows (`CommonLib/FSCommon.h:54`);
 * `CFSGameUser::SetNewPosition` reads `GetCfgListGroup(cfg, …)` and applies
 * `iParam[0]` when `iParam[1]` is 2 (= base) or 4 (= base + bonus).
 */
const STAT_BASE: Record<'center' | 'forward' | 'guard', number[]> = {
  // CFGCODE_STAT_CENTER
  center: [15, 15, 40, 35, 30, 45, 40, 35, 35, 20, 30, 45],
  // CFGCODE_STAT_FOWARD
  forward: [25, 30, 30, 30, 40, 35, 30, 35, 45, 40, 35, 30],
  // CFGCODE_STAT_GUARD
  guard: [40, 35, 20, 40, 45, 25, 25, 45, 30, 45, 40, 25],
};

/**
 * `iPos` -> stat block.  The two `iPos` values of a position are its
 * "specialisation" pair (`SetNewPosition`: `iPos == pos*2+1` or `pos*2+2`),
 * which the official server maps onto one shared `CFGCODE_STAT_*` row:
 *
 *   3 / 4 -> POWER_FOWARD / SMALL_FOWARD  (4 / 5)  => forward
 *   5 / 6 -> POINT_GUARD  / SHOOT_GUARD   (6 / 7)  => guard
 *
 * and position 3 (center) has no selectable pair — it is reached at a higher
 * level and keeps its own block.  Returns `null` for an unknown/illegal `iPos`.
 */
export function statBlockForPosition(iPos: number): number[] | null {
  switch (iPos) {
    case 3:
    case 4:
      return STAT_BASE.forward;
    case 5:
    case 6:
      return STAT_BASE.guard;
    default:
      return null;
  }
}

export interface Room {
  id: number;
  name: string;
  passwd: string;
  max: number;
  level: number;
  type: number;
  status: number; // 1 = wait, 2 = playing
  members: RoomMember[];
  /** Game mode (6033).  0/1 = half court, 2 = full court (docs/game_layer.md). */
  mode?: number;
}

/** Minimal connection surface the world needs (avoids a circular import). */
/**
 * What `World` needs to know about a connection.  The concrete `Connection`
 * class satisfies it structurally; the optional members are what the lobby
 * chat / whisper path (5001 -> 5002) needs on top of the room bookkeeping.
 */
export interface ClientConn {
  id: number;
  roomId: number | null;
  seq: number;
  gameid?: string;
  channel?: number | null;
  channelLobby?: number | null;
  alive?: boolean;
  /** 7103 `C2S_SET_OPTION_REQ` bits (0 invite / 1 whisper / 2 mail). */
  options?: Record<number, number>;
  sendPacket(pid: number, payload: Uint8Array): void;
}

export class World {
  private db: Database;
  rooms = new Map<number, Room>();
  /** Per-room match state (docs/game_layer.md); created on demand. */
  games = new Map<number, Game>();
  conns = new Set<ClientConn>();
  /**
   * Per-account mail / gift / friend state, keyed by `gameid` (63xx).
   *
   * The official `CFSGameUser` holds `m_paperList` / `m_presentList` /
   * `m_FriendList` and persists the first two through `CFSGameODBC`; the friend
   * graph lives on the (absent) CenterServer.  See `social.ts`.
   */
  mail = new Map<string, MailBox>();
  private nextRoom = 1000;
  private nextSeq = 1;

  constructor(dbPath = 'data/fssb.db') {
    mkdirSync(dirname(dbPath), { recursive: true });
    this.db = new Database(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS accounts (
        gameid TEXT PRIMARY KEY,
        userid  TEXT NOT NULL,
        ukey    TEXT NOT NULL,
        gamekey TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE TABLE IF NOT EXISTS rooms (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        passwd TEXT NOT NULL DEFAULT '',
        max INTEGER NOT NULL DEFAULT 8,
        level INTEGER NOT NULL DEFAULT 1,
        type INTEGER NOT NULL DEFAULT 1,
        status INTEGER NOT NULL DEFAULT 1
      );
      CREATE TABLE IF NOT EXISTS room_members (
        room_id INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        gameid TEXT NOT NULL,
        team INTEGER NOT NULL DEFAULT 0,
        chief INTEGER NOT NULL DEFAULT 0,
        level INTEGER NOT NULL DEFAULT 1,
        position INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (room_id, seq)
      );
      -- Per-character progression (CFSGameUser::SetNewPosition /
      -- GetCurUsedAvatar).  stats is the 12-entry SAvatarStatus block in wire
      -- order, stored as JSON so a new stat does not need a migration.
      CREATE TABLE IF NOT EXISTS characters (
        gameid   TEXT PRIMARY KEY,
        level    INTEGER NOT NULL DEFAULT 1,
        position INTEGER NOT NULL DEFAULT 0,
        stats    TEXT NOT NULL DEFAULT '[]'
      );
      CREATE TABLE IF NOT EXISTS items (
        gameid TEXT NOT NULL,
        slot INTEGER NOT NULL,
        item INTEGER NOT NULL,
        status INTEGER NOT NULL DEFAULT 0,
        day INTEGER NOT NULL DEFAULT 0,
        hour INTEGER NOT NULL DEFAULT 0,
        min INTEGER NOT NULL DEFAULT 0,
        price INTEGER NOT NULL DEFAULT 0,
        prop INTEGER NOT NULL DEFAULT 0,
        remain INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (gameid, slot)
      );
      /*
       * 6066 S2C_USERITEM_LIST_RES item fields the items table cannot express
       * (docs/gaps.md §10.1).  The exe reads, per item:
       *
       *   int32 iItemIndex            -> items.slot
       *   int32 iItemCode             -> items.item
       *   int32 iSellPrice            -> items.price
       *   int32 iState                -> items.status
       *   int32 iPropertyType         -> items.prop
       *   [iPropertyType == 1]  iDay, iHour, iMin      -> columns below
       *   [iPropertyType == 2]  iRemainCount           -> items.remain
       *   int32 iPropertyKind         -> item_extra.kind
       *   [kind == 0]         iExpBonus, iPointBonus
       *   [kind >= 1]         kind * (iStat, iValue)
       */
      CREATE TABLE IF NOT EXISTS item_extra (
        gameid TEXT NOT NULL,
        slot INTEGER NOT NULL,
        kind INTEGER NOT NULL DEFAULT 0,
        exp_bonus INTEGER NOT NULL DEFAULT 0,
        point_bonus INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (gameid, slot)
      );
      CREATE TABLE IF NOT EXISTS item_stats (
        gameid TEXT NOT NULL,
        slot INTEGER NOT NULL,
        idx INTEGER NOT NULL,
        stat INTEGER NOT NULL,
        value INTEGER NOT NULL,
        PRIMARY KEY (gameid, slot, idx)
      );
      CREATE TABLE IF NOT EXISTS skills (
        gameid TEXT NOT NULL,
        slot INTEGER NOT NULL,
        skill INTEGER NOT NULL,
        PRIMARY KEY (gameid, slot)
      );
    `);
    this.loadRooms();
  }

  /** Drop all volatile state (used by `server.ts --reset`). */
  reset(): void {
    this.db.exec(
      'DELETE FROM room_members; DELETE FROM rooms; DELETE FROM items; ' +
        'DELETE FROM item_extra; DELETE FROM item_stats; ' +
        'DELETE FROM skills; DELETE FROM accounts; DELETE FROM characters;',
    );
    this.rooms.clear();
    this.nextRoom = 1000;
    this.nextSeq = 1;
  }

  // ---- accounts ------------------------------------------------------
  saveAccount(gameid: string, userid: string, ukey: string, gamekey: string): void {
    this.db
      .query(
        `INSERT INTO accounts (gameid, userid, ukey, gamekey)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(gameid) DO UPDATE SET userid=excluded.userid,
           ukey=excluded.ukey, gamekey=excluded.gamekey`,
      )
      .run(gameid, userid, ukey, gamekey);
  }

  account(gameid: string): {
    gameid: string;
    userid: string;
    ukey: string;
    gamekey: string;
  } | null {
    const row = this.db
      .query('SELECT gameid, userid, ukey, gamekey FROM accounts WHERE gameid = ?')
      .get(gameid) as
      | { gameid: string; userid: string; ukey: string; gamekey: string }
      | undefined;
    return row ?? null;
  }

  /**
   * `CFSGameUser::GetCurUsedAvatar` for the emulator: the character a gameid
   * logs in with.  Created on first use at level 1 with a clean stat block.
   */
  character(gameid: string): CharacterRecord {
    const row = this.db
      .query('SELECT gameid, level, position, stats FROM characters WHERE gameid = ?')
      .get(gameid) as
      | { gameid: string; level: number; position: number; stats: string }
      | undefined;
    if (!row) {
      const rec: CharacterRecord = {
        gameid,
        level: 1,
        position: 0,
        stats: new Array(12).fill(0),
      };
      this.saveCharacter(rec);
      return rec;
    }
    const stats = JSON.parse(row.stats) as number[];
    while (stats.length < 12) stats.push(0);
    return { gameid: row.gameid, level: row.level, position: row.position, stats };
  }

  /**
   * All characters of one login account — the emulator's `CFSLoginUser` avatar
   * list.  `accounts` maps `gameid -> userid`, so every gameid sharing this
   * `userid` is the same player's character slot.
   *
   * The official server keys on `iUserIDIndex` (LoginServer) / `iGameIDIndex`
   * (8101), which the TW client shows as a character list on the channel page.
   * Here the slot index is simply the position in this (gameid-sorted) list.
   */
  charactersOf(gameid: string): CharacterRecord[] {
    const acc = this.account(gameid);
    if (!acc) return [this.character(gameid)];
    const ids = this.db
      .query('SELECT gameid FROM accounts WHERE userid = ? ORDER BY gameid')
      .all(acc.userid) as Array<{ gameid: string }>;
    if (ids.length === 0) return [this.character(gameid)];
    return ids.map((r) => this.character(r.gameid));
  }

  /** `0`-based slot of `gameid` inside `charactersOf`. */
  slotOf(gameid: string): number {
    const all = this.charactersOf(gameid);
    const i = all.findIndex((c) => c.gameid === gameid);
    return i < 0 ? 0 : i;
  }

  /**
   * `8104 C2S_SET_DUPLICATION_GAMEID_REQ(iGameIDIndex, szGameID[15])` — the
   * official `Process_FSSetDuplicationGameID` renames the *existing* character
   * at that slot (`fsspSetDuplicationGameID(iUserIDIndex, iGameIDIndex, …)`)
   * rather than creating one.  Returns `false` when the slot is unknown or the
   * name is taken, i.e. when `iResult` has to be 0.
   */
  renameCharacter(ownerId: string, slot: number, newId: string): boolean {
    const list = this.charactersOf(ownerId);
    const cur = list[slot];
    if (!cur) return false;
    if (cur.gameid === newId) return true;
    if (this.account(newId)) return false; // duplicate -> refusal
    this.db
      .query('UPDATE accounts SET gameid = ? WHERE gameid = ?')
      .run(newId, cur.gameid);
    // `characters` is keyed by gameid: move the row, replacing any stale one.
    this.db
      .query('INSERT OR REPLACE INTO characters (gameid, level, position, stats) ' +
        'SELECT ?, level, position, stats FROM characters WHERE gameid = ?')
      .run(newId, cur.gameid);
    this.db.query('DELETE FROM characters WHERE gameid = ?').run(cur.gameid);
    cur.gameid = newId;
    return true;
  }

  saveCharacter(rec: CharacterRecord): void {
    this.db
      .query(
        `INSERT INTO characters (gameid, level, position, stats)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(gameid) DO UPDATE SET level=excluded.level,
           position=excluded.position, stats=excluded.stats`,
      )
      .run(rec.gameid, rec.level, rec.position, JSON.stringify(rec.stats));
  }

  // ---- rooms ---------------------------------------------------------
  private loadRooms(): void {
    const rows = this.db
      .query('SELECT * FROM rooms ORDER BY id')
      .all() as Array<{
      id: number;
      name: string;
      passwd: string;
      max: number;
      level: number;
      type: number;
      status: number;
    }>;
    for (const r of rows) {
      const members = (
        this.db
          .query('SELECT * FROM room_members WHERE room_id = ? ORDER BY seq')
          .all(r.id) as Array<{
          seq: number;
          gameid: string;
          team: number;
          chief: number;
          level: number;
          position: number;
        }>
      ).map((m) => ({ ...m }));
      this.rooms.set(r.id, { ...r, members });
      if (r.id >= this.nextRoom) this.nextRoom = r.id + 1;
    }
  }

  createRoom(
    name: string,
    passwd: string,
    max: number,
    level: number,
    type: number,
    host: RoomMember,
  ): Room {
    const id = this.nextRoom++;
    const room: Room = {
      id,
      name,
      passwd,
      max: max || 8,
      level,
      type,
      status: 1,
      members: [],
      mode: 0,
    };
    this.rooms.set(id, room);
    this.db
      .query(
        `INSERT INTO rooms (id, name, passwd, max, level, type, status)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(id, name, passwd, room.max, level, type, room.status);
    this.addMember(room, host);
    return room;
  }

  addMember(room: Room, m: RoomMember): void {
    room.members.push(m);
    this.db
      .query(
        `INSERT INTO room_members (room_id, seq, gameid, team, chief, level, position)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(room.id, m.seq, m.gameid, m.team, m.chief, m.level, m.position);
  }

  removeMember(room: Room, seq: number): void {
    room.members = room.members.filter((m) => m.seq !== seq);
    this.db
      .query('DELETE FROM room_members WHERE room_id = ? AND seq = ?')
      .run(room.id, seq);
  }

  /** `CFSGameRoom::SetRoomLv` — used when the chief leaves (`-1`). */
  setRoomLevel(room: Room, level: number): void {
    room.level = level;
    this.db.query('UPDATE rooms SET level = ? WHERE id = ?').run(level, room.id);
  }

  setPasswd(room: Room, passwd: string): void {
    room.passwd = passwd;
    this.db.query('UPDATE rooms SET passwd = ? WHERE id = ?').run(passwd, room.id);
  }

  setMemberTeam(room: Room, seq: number, team: number): void {
    const m = room.members.find((x) => x.seq === seq);
    if (m) {
      m.team = team;
      this.db
        .query('UPDATE room_members SET team = ? WHERE room_id = ? AND seq = ?')
        .run(team, room.id, seq);
    }
  }

  setMemberPosition(room: Room, seq: number, position: number): void {
    const m = room.members.find((x) => x.seq === seq);
    if (m) {
      m.position = position;
      this.db
        .query('UPDATE room_members SET position = ? WHERE room_id = ? AND seq = ?')
        .run(position, room.id, seq);
    }
  }

  // ---- items / skills ------------------------------------------------
  /**
   * One 6066 item record, flattened from `items` + `item_extra` + `item_stats`.
   *
   * Field names follow the exe consumer (`sub_AF63A0`), not the official
   * `SUserItemInfo` (the two differ: the wire has `iSellPrice` where the
   * struct has `iType`, and the property block is variable length).
   */
  items(gameid: string): ItemRecord[] {
    const rows = this.db
      .query('SELECT * FROM items WHERE gameid = ? ORDER BY slot')
      .all(gameid) as Array<{
      slot: number;
      item: number;
      status: number;
      day: number;
      hour: number;
      min: number;
      price: number;
      prop: number;
      remain: number;
    }>;
    const extra = new Map(
      (
        this.db
          .query('SELECT * FROM item_extra WHERE gameid = ?')
          .all(gameid) as Array<{
          slot: number;
          kind: number;
          exp_bonus: number;
          point_bonus: number;
        }>
      ).map((e) => [e.slot, e]),
    );
    const stats = new Map<number, Array<{ stat: number; value: number }>>();
    for (const s of this.db
      .query('SELECT * FROM item_stats WHERE gameid = ? ORDER BY slot, idx')
      .all(gameid) as Array<{
      slot: number;
      stat: number;
      value: number;
    }>) {
      const list = stats.get(s.slot) ?? [];
      list.push({ stat: s.stat, value: s.value });
      stats.set(s.slot, list);
    }
    return rows.map((r) => ({
      ...r,
      kind: extra.get(r.slot)?.kind ?? 0,
      expBonus: extra.get(r.slot)?.exp_bonus ?? 0,
      pointBonus: extra.get(r.slot)?.point_bonus ?? 0,
      stats: stats.get(r.slot) ?? [],
    }));
  }

  /** Insert/replace one item (tests and tooling; no game code calls this). */
  putItem(gameid: string, it: ItemRecord): void {
    this.db
      .query(
        `INSERT INTO items
           (gameid, slot, item, status, day, hour, min, price, prop, remain)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(gameid, slot) DO UPDATE SET item=excluded.item,
           status=excluded.status, day=excluded.day, hour=excluded.hour,
           min=excluded.min, price=excluded.price, prop=excluded.prop,
           remain=excluded.remain`,
      )
      .run(
        gameid,
        it.slot,
        it.item,
        it.status,
        it.day,
        it.hour,
        it.min,
        it.price,
        it.prop,
        it.remain,
      );
    this.db
      .query(
        `INSERT INTO item_extra (gameid, slot, kind, exp_bonus, point_bonus)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(gameid, slot) DO UPDATE SET kind=excluded.kind,
           exp_bonus=excluded.exp_bonus, point_bonus=excluded.point_bonus`,
      )
      .run(gameid, it.slot, it.kind, it.expBonus, it.pointBonus);
    this.db
      .query('DELETE FROM item_stats WHERE gameid = ? AND slot = ?')
      .run(gameid, it.slot);
    it.stats.forEach((s, i) => {
      this.db
        .query(
          'INSERT INTO item_stats (gameid, slot, idx, stat, value) VALUES (?, ?, ?, ?, ?)',
        )
        .run(gameid, it.slot, i, s.stat, s.value);
    });
  }

  skills(gameid: string): Array<{ slot: number; skill: number }> {
    return this.db
      .query('SELECT * FROM skills WHERE gameid = ? ORDER BY slot')
      .all(gameid) as Array<{ slot: number; skill: number }>;
  }

  // ---- helpers -------------------------------------------------------
  newSeq(): number {
    return this.nextSeq++;
  }

  join(conn: ClientConn): void {
    this.conns.add(conn);
  }

  leave(conn: ClientConn): void {
    this.conns.delete(conn);
  }

  /**
   * Mail / gift / friend box for `gameid`, created on first use.
   *
   * Accounts are the natural key: the client reconnects with the same
   * `szGameID` and expects its 6301/6302/6300 lists to survive a re-login, which
   * the official server gets from `spGetPaperAll` / `spGetPresentAll` /
   * `SendUserDBInfo`.
   */
  mailFor(gameid: string): MailBox {
    let box = this.mail.get(gameid);
    if (!box) {
      box = newMailBox();
      this.mail.set(gameid, box);
    }
    return box;
  }

  /** The live connection playing `gameid`, if any (mirrors `GetUser(GameID)`). */
  userByGameId(gameid: string): ClientConn | undefined {
    for (const c of this.conns) {
      if (c.gameid === gameid && c.alive !== false) return c;
    }
    return undefined;
  }

  /** The connection behind a room seat, if it is still attached. */
  connOf(roomId: number, seq: number): ClientConn | undefined {
    for (const c of this.conns) {
      if (c.roomId === roomId && c.seq === seq) return c;
    }
    return undefined;
  }

  /** Send a packet to every connection currently in a room (optionally skipping one). */
  broadcastRoom(
    roomId: number,
    pid: number,
    payload: Uint8Array,
    except?: number,
  ): void {
    for (const c of this.conns) {
      if (c.roomId === roomId && c.id !== except) c.sendPacket(pid, payload);
    }
  }

  channel(id: number): Channel {
    return CHANNELS.find((c) => c.iProcessID === id) ?? CHANNELS[0]!;
  }

  /** The room a seq belongs to (used when a connection has no room yet). */
  findRoomOf(seq: number): Room | undefined {
    for (const r of this.rooms.values()) {
      if (r.members.some((m) => m.seq === seq)) return r;
    }
    return undefined;
  }
}
