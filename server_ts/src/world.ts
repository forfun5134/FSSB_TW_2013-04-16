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

export const GAME_PORT = 10002;
export const GAME_IP = '127.0.0.1';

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
export interface ClientConn {
  id: number;
  roomId: number | null;
  seq: number;
  sendPacket(pid: number, payload: Uint8Array): void;
}

export class World {
  private db: Database;
  rooms = new Map<number, Room>();
  /** Per-room match state (docs/game_layer.md); created on demand. */
  games = new Map<number, Game>();
  conns = new Set<ClientConn>();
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
        PRIMARY KEY (gameid, slot)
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
      'DELETE FROM room_members; DELETE FROM rooms; DELETE FROM items; DELETE FROM skills; DELETE FROM accounts;',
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
  items(gameid: string): Array<{
    slot: number;
    item: number;
    status: number;
    day: number;
    hour: number;
    min: number;
    price: number;
    prop: number;
  }> {
    return this.db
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
    }>;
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
