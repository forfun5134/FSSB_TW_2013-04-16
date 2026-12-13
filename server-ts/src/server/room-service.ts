import { performance } from "node:perf_hooks";
import { readCstr, readI32, writeCstr } from "../protocol/binary.ts";
import { DEFAULT_SERVER_CONFIG, stripPythonWhitespace, type ServerConfig } from "../server-config.ts";
import {
  build4002,
  build5002,
  build6017MarkDirty,
  build6017Remove,
  build6017RoomAddUser,
  build6017RoomUpdateUser,
  build6017Sweep,
  build6021,
  build6033,
  build6041,
  build6174,
  build6176,
  build8002Begin,
  build8002End,
  build8002Remove,
  build8002Upsert,
  build8006,
  build8024,
  parse5001,
  type RoomSummary,
} from "../protocol/packets.ts";
import type { AccountRecord, StoredCharacter } from "../storage/store.ts";
import type { GameRoom, RoomConnection, RoomMember } from "./types.ts";

const ROOM_LIST_PAGE_SIZE = 10;
const ROOM_TITLE_BYTES = 33;
const MAX_ROOM_NO = 0x7fffffff;
const PYTHON_WHITESPACE_RUN =
  /[\u0009-\u000D\u001C-\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]+/u;
const PYTHON_5001_ADMIN_COMMANDS = new Set([
  "/passwd", "/setgm", "/ban", "/unban", "/announce",
]);

/** Python intercepts these exact 5001 first tokens before broadcast and rate limiting. */
export function isUnimplementedPythonAdminChatCommand(text: string): boolean {
  const firstToken = text.split(PYTHON_WHITESPACE_RUN).find((token) => token.length > 0);
  return firstToken !== undefined && PYTHON_5001_ADMIN_COMMANDS.has(firstToken);
}

function readNormalizedRoomTitle(payload: Buffer): string {
  const decoded = readCstr(payload.subarray(0, ROOM_TITLE_BYTES));
  const bounded = writeCstr(decoded, ROOM_TITLE_BYTES);
  return stripPythonWhitespace(readCstr(bounded));
}

type RoomSettingsConfig = Pick<
  ServerConfig,
  "defaultRoomSize" | "defaultRoomMapId" | "roomMaps" | "chatMinIntervalMs"
>;

export interface RoomServiceHost {
  lobbyPeers(channelId: number): RoomConnection[];
  broadcastLobby(account: AccountRecord, packet: Buffer, exclude?: RoomConnection): void;
  sendLobbyUsers(connection: RoomConnection, sync?: boolean, announce?: boolean): void;
}

/** Owns the limited, in-memory waiting-room slice; it does not implement game sessions. */
export class RoomService {
  private readonly rooms = new Map<number, GameRoom>();
  private nextRoomNo = 1;

  constructor(
    private readonly host: RoomServiceHost,
    private readonly config: RoomSettingsConfig = DEFAULT_SERVER_CONFIG,
  ) {}

  get activeRooms(): number {
    return this.rooms.size;
  }

  /** Dispatch only packets owned by the current room/lobby room-list slice. */
  handlePacket(connection: RoomConnection, pid: number, payload: Buffer): boolean {
    if (pid === 8001 && connection.stage === "lobby") {
      this.handleRoomList(connection, payload);
      return true;
    }
    if (pid === 8029 && connection.stage === "lobby") {
      this.handleRoomList(connection, defaultRoomListRequest());
      return true;
    }
    if (pid === 5001 && connection.stage === "room") {
      this.handleRoomChat(connection, payload);
      return true;
    }
    if (pid === 8005) {
      this.handleRoomRequest(connection, payload);
      return true;
    }
    if (pid === 6018 && connection.stage === "room") {
      this.handleRoomInit(connection, payload);
      return true;
    }
    if (pid === 8023 && connection.stage === "room") {
      this.handleRoomInfo(connection, payload);
      return true;
    }
    if (pid === 6020 && connection.stage === "room") {
      this.handleRoomTeam(connection, payload);
      return true;
    }
    if (pid === 15301 && connection.stage === "room") {
      this.handleRoomReady(connection, payload);
      return true;
    }
    if (pid === 6031 && connection.stage === "room") {
      if (payload.length !== 4) {
        console.warn(`ignoring malformed 6031 length=${payload.length} (expected 4B)`);
        return true;
      }
      this.handleRoomSettingsRefresh(connection);
      return true;
    }
    if (pid === 6032 && connection.stage === "room") {
      this.handleRoomModeChange(connection, payload);
      return true;
    }
    if (pid === 6040 && connection.stage === "room") {
      this.handleRoomMapChange(connection, payload);
      return true;
    }
    if ((pid === 6173 || pid === 6175) && connection.stage === "room") {
      this.handleRoomTitleChange(connection, pid, payload);
      return true;
    }
    if ((pid === 8007 || pid === 4001) && connection.stage === "room") {
      const expectedLength = pid === 8007 ? 4 : 8;
      if (payload.length === expectedLength) this.leaveRoom(connection, true);
      else console.warn(`ignoring malformed room leave PID ${pid} (${payload.length}B)`);
      return true;
    }
    return false;
  }

  connectionClosed(connection: RoomConnection): void {
    if (connection.room !== null) this.leaveRoom(connection, false);
  }

  private currentCharacter(account: AccountRecord): StoredCharacter | null {
    return account.characters.find((character) => character.slot === Math.max(0, account.selectedChar))
      ?? account.characters[0]
      ?? null;
  }

  private allocateRoomNo(): number {
    if (this.rooms.size >= MAX_ROOM_NO) throw new Error("all signed-i32 room IDs are occupied");
    let candidate = this.nextRoomNo;
    if (!Number.isInteger(candidate) || candidate < 1 || candidate > MAX_ROOM_NO) candidate = 1;
    const first = candidate;

    while (this.rooms.has(candidate)) {
      candidate = candidate === MAX_ROOM_NO ? 1 : candidate + 1;
      if (candidate === first) throw new Error("all signed-i32 room IDs are occupied");
    }
    this.nextRoomNo = candidate === MAX_ROOM_NO ? 1 : candidate + 1;
    return candidate;
  }

  private roomSummary(room: GameRoom): RoomSummary {
    return {
      roomNo: room.roomNo,
      mode: (room.gameType & 0xff) | ((room.subMode & 0xff) << 8),
      title: room.title,
      password: room.password,
      maxPlayers: room.maxPlayers,
      mapId: room.mapId,
      playing: room.playing,
    };
  }

  private roomsInChannel(channelId: number): GameRoom[] {
    return [...this.rooms.values()]
      .filter((room) => room.channelId === channelId)
      .sort((left, right) => left.roomNo - right.roomNo);
  }

  private freeRoomSlot(room: GameRoom, team: 0 | 1): number | null {
    const used = new Set([...room.members.values()].map((member) => member.slot));
    const start = team === 0 ? 0 : 5;
    for (let slot = start; slot < start + room.maxPlayers / 2; slot += 1) {
      if (!used.has(slot)) return slot;
    }
    return null;
  }

  private pickRoomTeam(room: GameRoom): 0 | 1 | null {
    const counts: [number, number] = [0, 0];
    for (const member of room.members.values()) counts[member.team] += 1;
    const order: Array<0 | 1> = counts[0] <= counts[1] ? [0, 1] : [1, 0];
    for (const team of order) {
      if (this.freeRoomSlot(room, team) !== null) return team;
    }
    return null;
  }

  private createRoom(connection: RoomConnection): GameRoom | null {
    const account = connection.account;
    if (account === null) return null;
    const character = this.currentCharacter(account);
    if (character === null) return null;

    const room: GameRoom = {
      roomNo: this.allocateRoomNo(),
      channelId: connection.channelId,
      title: `${character.name}'s Room`,
      password: "",
      maxPlayers: this.config.defaultRoomSize,
      mapId: this.config.defaultRoomMapId,
      gameType: 0,
      subMode: 0,
      playing: false,
      members: new Map(),
    };
    room.members.set(account.accountKey, {
      connection,
      character,
      team: 0,
      slot: 0,
      chief: true,
      ready: false,
    });
    this.rooms.set(room.roomNo, room);
    connection.room = room;
    connection.stage = "room";
    this.host.broadcastLobby(account, build6017Remove(character.name), connection);
    this.broadcastRoomUpsert(room, 1);
    return room;
  }

  private joinRoom(
    connection: RoomConnection,
    roomNo: number,
  ): { room: GameRoom | null; result: number } {
    const account = connection.account;
    if (account === null || this.currentCharacter(account) === null) return { room: null, result: -31 };

    const room = this.rooms.get(roomNo);
    if (room === undefined || room.channelId !== connection.channelId || room.playing) {
      return { room: null, result: -1 };
    }
    const team = this.pickRoomTeam(room);
    if (team === null) return { room: null, result: -1 };
    const slot = this.freeRoomSlot(room, team);
    const character = this.currentCharacter(account);
    if (slot === null || character === null) return { room: null, result: -1 };

    room.members.set(account.accountKey, {
      connection,
      character,
      team,
      slot,
      chief: false,
      ready: false,
    });
    connection.room = room;
    connection.stage = "room";
    this.host.broadcastLobby(account, build6017Remove(character.name), connection);
    this.broadcastRoomUpsert(room, 2);
    return { room, result: 0 };
  }

  private broadcastRoomPacket(
    room: GameRoom,
    pid: number,
    payload: Buffer,
    exclude?: RoomConnection,
  ): void {
    for (const member of room.members.values()) {
      if (member.connection !== exclude && member.connection.stage === "room") {
        member.connection.send(pid, payload);
      }
    }
  }

  private broadcastRoomUpsert(room: GameRoom, subcmd: 1 | 2): void {
    const payload = build8002Upsert(this.roomSummary(room), subcmd);
    for (const peer of this.host.lobbyPeers(room.channelId)) {
      peer.send(8002, payload);
      peer.send(8002, build8002End());
    }
  }

  private broadcastRoomRemove(room: GameRoom): void {
    for (const peer of this.host.lobbyPeers(room.channelId)) {
      peer.send(8002, build8002Remove(room.roomNo));
      peer.send(8002, build8002End());
    }
  }

  private sendRoomSettings(connection: RoomConnection, room: GameRoom): void {
    const summary = this.roomSummary(room);
    connection.send(8024, build8024(summary));
    connection.send(6041, build6041(room.mapId));
    connection.send(6033, build6033(room.maxPlayers, room.subMode));
  }

  private sendRoomRoster(connection: RoomConnection, room: GameRoom): void {
    connection.send(6017, build6017MarkDirty());
    for (const member of room.members.values()) {
      connection.send(
        6017,
        build6017RoomAddUser(member.team, member.character, member.chief, member.ready, member.slot),
      );
    }
    connection.send(6017, build6017Sweep());
  }

  private sendRoomSystem(connection: RoomConnection, text: string): void {
    connection.send(5002, build5002(9, "System", text));
  }

  private roomChiefOnly(connection: RoomConnection, action: string): GameRoom | null {
    const room = connection.room;
    const account = connection.account;
    const member = room !== null && account !== null ? room.members.get(account.accountKey) : undefined;
    if (room === null || member === undefined) return null;
    if (!member.chief) {
      this.sendRoomSystem(connection, `Only the room master can ${action}.`);
      return null;
    }
    if (room.playing) {
      this.sendRoomSystem(connection, "Cannot change settings while the game is in progress.");
      return null;
    }
    return room;
  }

  private handleRoomChat(connection: RoomConnection, payload: Buffer): void {
    const account = connection.account;
    const room = connection.room;
    if (account === null || room === null) return;
    const member = room.members.get(account.accountKey);
    if (member === undefined || member.connection !== connection) return;

    let parsed;
    try {
      parsed = parse5001(payload);
    } catch {
      return;
    }
    // Only the ordinary common text layout is supported. Tournament's 5001 type 4/12
    // layout counts the final NUL in @4 and must not be reinterpreted as Room team chat.
    if (parsed.layout !== "text" || !stripPythonWhitespace(parsed.text)) return;
    if (parsed.chatType !== 0 && parsed.chatType !== 4 && parsed.chatType !== 9) return;
    // Do not execute the Python admin suite, or leak e.g. `/passwd` arguments as Room chat.
    if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;

    const minimum = this.config.chatMinIntervalMs;
    if (minimum > 0) {
      const now = performance.now();
      if (now - connection.lastChatAt < minimum) return;
      connection.lastChatAt = now;
    }

    const chatType = parsed.chatType === 4 ? 4 : 9;
    const packet = build5002(chatType, member.character.name, parsed.text);
    for (const recipient of room.members.values()) {
      if (chatType === 4 && recipient.team !== member.team) continue;
      recipient.connection.send(5002, packet);
    }
  }

  private handleRoomSettingsRefresh(connection: RoomConnection): void {
    if (connection.room !== null) this.sendRoomSettings(connection, connection.room);
  }

  private resizeRoom(room: GameRoom, maxPlayers: GameRoom["maxPlayers"]): boolean {
    const perTeam = maxPlayers / 2;
    for (const team of [0, 1] as const) {
      const teamMembers = [...room.members.values()].filter((member) => member.team === team);
      if (teamMembers.length > perTeam) return false;
    }

    room.maxPlayers = maxPlayers;
    for (const team of [0, 1] as const) {
      const base = team === 0 ? 0 : 5;
      const teamMembers = [...room.members.values()].filter((member) => member.team === team);
      teamMembers.forEach((member, index) => { member.slot = base + index; });
    }
    return true;
  }

  private handleRoomModeChange(connection: RoomConnection, payload: Buffer): void {
    const room = this.roomChiefOnly(connection, "change the room mode");
    if (room === null) return;
    if (payload.length !== 8 && payload.length !== 16) {
      console.warn(`ignoring malformed 6032 length=${payload.length} (expected 8B or 16B)`);
      return;
    }

    const kind = readI32(payload, 0);
    if ((payload.length === 8 && kind !== 0) || (payload.length === 16 && kind !== 1)) {
      console.warn(`ignoring malformed 6032 variant=${kind} length=${payload.length}`);
      return;
    }

    let newSize: GameRoom["maxPlayers"] | null = null;
    let newGameType: number | null = null;
    let newSubMode: number | null = null;
    if (kind === 1) {
      const rawGameType = readI32(payload, 4);
      const rawSubMode = readI32(payload, 8);
      const candidate = readI32(payload, 12);
      if (candidate === 2 || candidate === 4 || candidate === 6) {
        newSize = candidate;
        newGameType = rawGameType === 16 ? 0 : Math.max(0, Math.min(7, rawGameType));
        newSubMode = Math.max(0, Math.min(15, rawSubMode));
      }
    } else {
      const candidate = readI32(payload, 4);
      if (candidate === 2 || candidate === 4 || candidate === 6) newSize = candidate;
    }

    if (newSize !== null) {
      if (!this.resizeRoom(room, newSize)) {
        this.sendRoomSystem(
          connection,
          `Cannot switch to ${newSize / 2}v${newSize / 2}: too many players on a team.`,
        );
        return;
      }
      for (const member of room.members.values()) {
        member.ready = false;
        this.broadcastRoomPacket(
          room,
          6017,
          build6017RoomUpdateUser(
            member.character.name,
            member.team,
            member.chief,
            member.ready,
            member.slot,
          ),
        );
      }
    }

    if (newGameType !== null && newSubMode !== null) {
      room.gameType = newGameType;
      room.subMode = newSubMode;
    }
    this.broadcastRoomPacket(room, 6033, build6033(room.maxPlayers, room.subMode));
    this.broadcastRoomPacket(room, 8024, build8024(this.roomSummary(room)));
    this.broadcastRoomUpsert(room, 2);
  }

  private handleRoomMapChange(connection: RoomConnection, payload: Buffer): void {
    const room = this.roomChiefOnly(connection, "change the map");
    if (room === null) return;
    if (payload.length !== 4) {
      console.warn(`ignoring malformed 6040 length=${payload.length} (expected 4B)`);
      return;
    }

    const direction = readI32(payload, 0);
    if (direction !== -1 && direction !== 0 && direction !== 1) {
      console.warn(`ignoring malformed 6040 direction=${direction} (expected -1, 0, or 1)`);
      return;
    }
    if (direction === 0) return;

    const maps = this.config.roomMaps;
    const currentIndex = maps.indexOf(room.mapId);
    const baseIndex = currentIndex >= 0 ? currentIndex : direction > 0 ? -1 : 0;
    const step = direction > 0 ? 1 : -1;
    room.mapId = maps[(baseIndex + step + maps.length) % maps.length]!;
    this.broadcastRoomPacket(room, 6041, build6041(room.mapId));
    this.broadcastRoomUpsert(room, 2);
  }

  private handleRoomTitleChange(
    connection: RoomConnection,
    pid: 6173 | 6175,
    payload: Buffer,
  ): void {
    const room = this.roomChiefOnly(connection, pid === 6173 ? "change the room title" : "change the team name");
    if (room === null) return;
    if (payload.length !== ROOM_TITLE_BYTES) {
      console.warn(`ignoring malformed ${pid} length=${payload.length} (expected ${ROOM_TITLE_BYTES}B)`);
      return;
    }

    const title = readNormalizedRoomTitle(payload);
    if (!title) return;
    if (pid === 6173) {
      if (title === room.title) return;
      room.title = title;
      this.broadcastRoomPacket(room, 6176, build6176(title));
      this.broadcastRoomUpsert(room, 2);
      console.info(`room ${room.roomNo} 6173 -> 6176 (title_chars=${title.length})`);
      return;
    }

    this.broadcastRoomPacket(room, 6174, build6174(title));
    console.info(`room ${room.roomNo} 6175 -> 6174 (team_title_chars=${title.length})`);
  }

  private handleRoomList(connection: RoomConnection, payload: Buffer): void {
    if (![4, 8, 12].includes(payload.length)) {
      console.warn(`ignoring malformed room-list request (${payload.length}B)`);
      return;
    }
    const mode = readI32(payload, 0);
    const argument = payload.length >= 8 ? readI32(payload, 4) : 0;
    const direction = payload.length >= 12 ? readI32(payload, 8) : 1;
    const rooms = this.roomsInChannel(connection.channelId);

    let page: GameRoom[];
    if (mode === 0) {
      const offset = Math.max(0, argument) * ROOM_LIST_PAGE_SIZE;
      page = rooms.slice(offset, offset + ROOM_LIST_PAGE_SIZE);
    } else if (direction < 0) {
      const position = rooms.findIndex((room) => room.roomNo === argument + 1);
      page = position >= 0
        ? rooms.slice(Math.max(0, position - ROOM_LIST_PAGE_SIZE), position)
        : rooms.filter((room) => room.roomNo <= argument).slice(-ROOM_LIST_PAGE_SIZE);
    } else {
      const position = rooms.findIndex((room) => room.roomNo === argument - 1);
      page = position >= 0
        ? rooms.slice(position + 1, position + 1 + ROOM_LIST_PAGE_SIZE)
        : rooms.filter((room) => room.roomNo >= argument).slice(0, ROOM_LIST_PAGE_SIZE);
    }

    connection.send(8002, build8002Begin(0, 1, 0));
    for (const room of page) connection.send(8002, build8002Upsert(this.roomSummary(room), 1));
    connection.send(8002, build8002End());
    this.host.sendLobbyUsers(connection, true);
  }

  private handleRoomRequest(connection: RoomConnection, payload: Buffer): void {
    const requestType = payload.length >= 4 && readI32(payload, 0) === 0 ? 0 : 1;
    if (connection.stage !== "lobby" || connection.room !== null || connection.account === null) {
      connection.send(8006, build8006(requestType, -31));
      return;
    }
    if (requestType === 0) {
      if (payload.length !== 8) {
        connection.send(8006, build8006(0, -31));
        return;
      }
      const roomNo = readI32(payload, 4);
      const joined = this.joinRoom(connection, roomNo);
      connection.send(8006, build8006(0, joined.result, joined.room === null ? 0 : roomNo));
      return;
    }
    if (payload.length !== 4 || readI32(payload, 0) !== 1) {
      connection.send(8006, build8006(1, -31));
      return;
    }
    const room = this.createRoom(connection);
    connection.send(8006, build8006(1, room === null ? -31 : 0, room?.roomNo ?? 0));
  }

  private handleRoomInit(connection: RoomConnection, payload: Buffer): void {
    if (payload.length !== 4 || connection.room === null || connection.account === null) return;
    const room = connection.room;
    const member = room.members.get(connection.account.accountKey);
    if (member === undefined) return;
    if (!room.playing) member.ready = false;

    this.sendRoomSettings(connection, room);
    this.sendRoomRoster(connection, room);
    const add = build6017RoomAddUser(member.team, member.character, member.chief, member.ready, member.slot);
    this.broadcastRoomPacket(room, 6017, add, connection);
  }

  private handleRoomInfo(connection: RoomConnection, payload: Buffer): void {
    if (payload.length !== 4 || connection.room === null) return;
    this.sendRoomSettings(connection, connection.room);
  }

  private handleRoomTeam(connection: RoomConnection, payload: Buffer): void {
    const room = connection.room;
    const account = connection.account;
    const member = room !== null && account !== null ? room.members.get(account.accountKey) : undefined;
    if (room === null || member === undefined || payload.length !== 4) {
      if (payload.length === 4) connection.send(6021, build6021(-1));
      return;
    }

    const team: 0 | 1 = readI32(payload, 0) === 0 ? 0 : 1;
    const slot = this.freeRoomSlot(room, team);
    if (slot === null) {
      connection.send(6021, build6021(-1));
      return;
    }
    member.team = team;
    member.slot = slot;
    member.ready = false;
    connection.send(6021, build6021(0));
    this.broadcastRoomPacket(
      room,
      6017,
      build6017RoomUpdateUser(member.character.name, member.team, member.chief, member.ready, member.slot),
    );
  }

  private handleRoomReady(connection: RoomConnection, payload: Buffer): void {
    const room = connection.room;
    const account = connection.account;
    if (payload.length !== 0 || room === null || account === null) return;
    const member = room.members.get(account.accountKey);
    if (member === undefined || member.chief) return;

    member.ready = !member.ready;
    this.broadcastRoomPacket(
      room,
      6017,
      build6017RoomUpdateUser(member.character.name, member.team, member.chief, member.ready, member.slot),
    );
  }

  private leaveRoom(connection: RoomConnection, notifySelf: boolean): void {
    const room = connection.room;
    const account = connection.account;
    if (room === null || account === null) {
      connection.room = null;
      if (notifySelf) this.returnToLobby(connection);
      return;
    }

    const member = room.members.get(account.accountKey);
    connection.room = null;
    if (member === undefined) {
      if (notifySelf) this.returnToLobby(connection);
      return;
    }

    room.members.delete(account.accountKey);
    this.broadcastRoomPacket(room, 6017, build6017Remove(member.character.name));
    if (room.members.size === 0) {
      this.rooms.delete(room.roomNo);
      this.broadcastRoomRemove(room);
    } else {
      if (member.chief) this.transferChief(room);
      this.broadcastRoomUpsert(room, 2);
    }
    if (notifySelf) this.returnToLobby(connection);
  }

  private transferChief(room: GameRoom): void {
    const nextChief = room.members.values().next().value as RoomMember | undefined;
    if (nextChief === undefined) return;
    nextChief.chief = true;
    nextChief.ready = false;
    this.broadcastRoomPacket(
      room,
      6017,
      build6017RoomUpdateUser(nextChief.character.name, nextChief.team, true, false, nextChief.slot),
    );
  }

  private returnToLobby(connection: RoomConnection): void {
    connection.stage = "lobby";
    connection.send(4002, build4002(0));
    this.host.sendLobbyUsers(connection, false, true);
  }
}

function defaultRoomListRequest(): Buffer {
  const payload = Buffer.alloc(12);
  payload.writeInt32LE(0, 0);
  payload.writeInt32LE(0, 4);
  payload.writeInt32LE(1, 8);
  return payload;
}
