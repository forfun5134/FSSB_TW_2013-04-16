/**
 * In-memory world: channels, users, rooms (docs/08 §5).
 * Users are keyed by accountId; a connection binds via accountId on Connection.
 */

import type { Connection } from "../net/connection";
import { build3002Room, build6007, build6017Type3, type ChannelRecord, type RoomRecord } from "../proto/lobby";
import { CHANNEL_DEFS, channelsForTab } from "./channels";

export interface WorldUser {
  accountId: number;
  name: string; // char name (profile+4057 — falls back to login id)
  channel: number; // 0 = none
  roomId: number; // 0 = none
  conn: Connection | null;
  listSel: number; // last 3001/3004 list selector (for 3002 broadcasts)
  /** Last C2S 6006 u1 (6007 v16 = channel tab) — echoed on broadcasts. */
  listV16: number;
}

export interface RoomPlayer {
  accountId: number;
  slot: number;
  ready: boolean;
  name: string;
  /** Per-player conn-B session ids delivered in S2C 8066 (M4). */
  sys20?: number;
  sys24?: number;
}

/** Runtime state of an in-progress match on connection B (M4). */
export interface MatchState {
  startedAt: number;
  /** accountId → conn-B connection (bound via C2S 9002). */
  conns: Map<number, Connection>;
  /** Relay dedupe: FNV-1a of inner bytes → expiry (breaks client re-relay loops). */
  seen: Map<number, number>;
  /** inner opcode histogram (for score RE + logging). */
  counts: Map<number, number>;
  /** M7b: server match timer → S2C 8064 on time-up (unref'd, cleared in finishMatch). */
  timer?: ReturnType<typeof setTimeout>;
}

export interface WorldRoom {
  id: number;
  name: string;
  ownerId: number;
  channel: number;
  stageIds: number[];
  flag: number; // u8@50 from 8019
  state: "waiting" | "starting";
  players: Map<number, RoomPlayer>;
  match?: MatchState;
  /** M7b match config (S2C 8725/8727): 0 = time system, 1 = score system. */
  system?: number;
  /** Score-system periods (S2C 8727 u8; owner-adjustable via C2S 8726). */
  periods?: number;
}

export class World {
  readonly channels = new Map<number, Set<number>>(); // channelId → accountIds
  readonly users = new Map<number, WorldUser>();
  readonly rooms = new Map<number, WorldRoom>();
  private nextRoomId = 1;

  constructor(channelIds: number[] = CHANNEL_DEFS.map((c) => c.id)) {
    for (const id of channelIds) this.channels.set(id, new Set());
  }

  /** Live occupancy of a channel (REAL online count → 6007 pop field). */
  channelPop(channelId: number): number {
    return this.channels.get(channelId)?.size ?? 0;
  }

  /** 6007 payload for a tab: defs + live pops (docs/09 §4, docs/11 §3). */
  channelList(tab: number): ChannelRecord[] {
    return channelsForTab(tab).map((c) => ({
      id: c.id,
      name: c.name,
      pop: this.channelPop(c.id),
      capacity: c.capacity,
      minLevel: c.minLevel,
      maxLevel: c.maxLevel,
      open: c.open,
    }));
  }

  /** Upsert the online user bound to a connection (login or stage). */
  bind(accountId: number, name: string, conn: Connection): WorldUser {
    let u = this.users.get(accountId);
    if (!u) {
      u = { accountId, name, channel: 0, roomId: 0, conn, listSel: 0, listV16: 0 };
      this.users.set(accountId, u);
    } else {
      u.name = name || u.name;
      u.conn = conn;
    }
    return u;
  }

  /** Connection closed: drop membership if this conn owned the user. */
  unbind(conn: Connection): void {
    for (const u of this.users.values()) {
      if (u.conn === conn) {
        this.leaveRoom(u.accountId);
        this.leaveChannel(u.accountId);
        u.conn = null;
      }
    }
  }

  joinChannel(accountId: number, channelId: number): WorldUser | undefined {
    const u = this.users.get(accountId);
    if (!u) return undefined;
    if (!this.channels.has(channelId)) return undefined;
    this.leaveChannel(accountId);
    // user joins the first channel if requested one is invalid
    this.channels.get(channelId)!.add(accountId);
    u.channel = channelId;
    return u;
  }

  leaveChannel(accountId: number): void {
    const u = this.users.get(accountId);
    if (!u || u.channel === 0) return;
    const ch = u.channel;
    this.channels.get(ch)?.delete(accountId);
    u.channel = 0;
    // channel-list sync (docs/08 §9): remaining members get a full 6007
    // refresh (sub_6321D0 clears + refills — replacement semantics, safe).
    this.broadcastChannelList(ch, accountId);
  }

  /**
   * Full 6007 (channel list with live pops) to every connected member of
   * `channelId` except `exceptId`.  Tab = the affected channel's tab from
   * CHANNEL_DEFS (the client renders only when it matches its open tab —
   * sub_633330); members are asked to re-request via 6008/6121 if needed.
   */
  broadcastChannelList(channelId: number, exceptId: number): void {
    const members = this.channelUsers(channelId).filter((x) => x.conn && x.accountId !== exceptId);
    if (members.length === 0) return;
    const tab = CHANNEL_DEFS.find((c) => c.id === channelId)?.tab ?? 0;
    const payload = build6007(tab, this.channelList(tab));
    for (const m of members) m.conn!.send(6007, payload);
  }

  channelUsers(channelId: number): WorldUser[] {
    const set = this.channels.get(channelId);
    if (!set) return [];
    const out: WorldUser[] = [];
    for (const id of set) {
      const u = this.users.get(id);
      if (u) out.push(u);
    }
    return out;
  }

  createRoom(
    ownerId: number,
    name: string,
    channel: number,
    stageIds: number[],
    flag: number,
  ): WorldRoom | null {
    const owner = this.users.get(ownerId);
    if (!owner || owner.roomId !== 0) return null;
    const room: WorldRoom = {
      id: this.nextRoomId++,
      name,
      ownerId,
      channel,
      stageIds,
      flag,
      state: "waiting",
      players: new Map(),
    };
    this.rooms.set(room.id, room);
    this.addPlayer(room, owner, 0);
    return room;
  }

  private addPlayer(room: WorldRoom, u: WorldUser, slot: number): void {
    room.players.set(u.accountId, { accountId: u.accountId, slot, ready: false, name: u.name });
    u.roomId = room.id;
  }

  joinRoom(accountId: number, roomId: number): { room: WorldRoom; user: WorldUser } | null {
    const u = this.users.get(accountId);
    const room = this.rooms.get(roomId);
    if (!u || !room || u.roomId !== 0) return null;
    if (room.state !== "waiting") return null;
    if (room.players.size >= 8) return null;
    // pick a free slot
    const used = new Set([...room.players.values()].map((p) => p.slot));
    let slot = 0;
    while (used.has(slot)) slot++;
    this.addPlayer(room, u, slot);
    return { room, user: u };
  }

  leaveRoom(accountId: number): WorldRoom | null {
    const u = this.users.get(accountId);
    if (!u || u.roomId === 0) return null;
    const room = this.rooms.get(u.roomId);
    u.roomId = 0;
    if (!room) return null;
    const gone = room.players.get(accountId);
    room.players.delete(accountId);
    if (room.players.size === 0) {
      this.rooms.delete(room.id);
    } else {
      // M8e: remaining occupants get S2C 6017 t3 DELETE for the leaver
      // (docs/09 §4; covers both C2S 8007 and disconnect via unbind).
      if (gone) {
        const t3 = build6017Type3(gone.slot, gone.name);
        for (const id of room.players.keys()) this.users.get(id)?.conn?.send(6017, t3);
      }
      if (room.ownerId === accountId) {
        room.ownerId = room.players.keys().next().value!;
      }
    }
    return room;
  }

  setReady(accountId: number, ready: boolean): WorldRoom | null {
    const u = this.users.get(accountId);
    if (!u || u.roomId === 0) return null;
    const room = this.rooms.get(u.roomId);
    const p = room?.players.get(accountId);
    if (!room || !p) return null;
    p.ready = ready;
    return room;
  }

  /** The record shape expected by build3002Room. */
  toRecord(room: WorldRoom): RoomRecord {
    return {
      id: room.id,
      name: room.name,
      maxPlayers: 8,
      status: room.state === "starting" ? 1 : 0,
      players: [...room.players.values()].map((p) => ({ accountId: p.accountId, slot: p.slot })),
    };
  }

  /** Push the current record of a room to its channel (per-user listSel). */
  broadcastRoomRecord(room: WorldRoom): void {
    const rec = this.toRecord(room);
    for (const u of this.channelUsers(room.channel)) {
      u.conn?.send(3002, build3002Room(u.listSel, rec));
    }
  }

  /** Locate a starting room by its per-player 8066 session ids (conn-B bind). */
  findRoomBySys(sys20: number, sys24: number): { room: WorldRoom; player: RoomPlayer } | null {
    for (const room of this.rooms.values()) {
      if (!room.match) continue;
      for (const p of room.players.values()) {
        if (p.sys20 === sys20 && p.sys24 === sys24) return { room, player: p };
      }
    }
    return null;
  }

  /** The single active match, if exactly one (best-effort bind for C2S 9000). */
  onlyActiveMatch(): WorldRoom | null {
    let found: WorldRoom | null = null;
    for (const room of this.rooms.values()) {
      if (!room.match) continue;
      if (found) return null;
      found = room;
    }
    return found;
  }

  /** Broadcast an S2C body to every connection of a channel. */
  sendToChannel(channelId: number, op: number, body: Uint8Array): void {
    for (const u of this.channelUsers(channelId)) u.conn?.send(op, body);
  }

  sendToRoom(room: WorldRoom, op: number, body: Uint8Array, exceptId?: number): void {
    for (const p of room.players.values()) {
      if (p.accountId === exceptId) continue;
      this.users.get(p.accountId)?.conn?.send(op, body);
    }
  }
}

export const world = new World();
