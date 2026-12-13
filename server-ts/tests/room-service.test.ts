import { describe, expect, test } from "bun:test";
import { performance } from "node:perf_hooks";
import { readCstr, writeCstr } from "../src/protocol/binary.ts";
import type { AccountRecord } from "../src/storage/store.ts";
import { RoomService, type RoomServiceHost } from "../src/server/room-service.ts";
import type {
  ConnectionStage,
  GameRoom,
  RoomConnection,
} from "../src/server/types.ts";

interface CapturedPacket {
  pid: number;
  payload: Buffer;
}

class TestRoomConnection implements RoomConnection {
  stage: ConnectionStage = "lobby";
  room: GameRoom | null = null;
  lastChatAt = Number.NEGATIVE_INFINITY;
  readonly packets: CapturedPacket[] = [];
  closed = false;

  constructor(readonly account: AccountRecord, readonly channelId: number) {}

  send(pid: number, payload: Uint8Array = Buffer.alloc(0)): void {
    this.packets.push({ pid, payload: Buffer.from(payload) });
  }

  closeAfterFlush(): void {
    this.closed = true;
  }

  take(pid: number): CapturedPacket {
    const index = this.packets.findIndex((packet) => packet.pid === pid);
    if (index < 0) throw new Error(`no captured PID ${pid}`);
    return this.packets.splice(index, 1)[0]!;
  }
}

function account(name: string, uid: number): AccountRecord {
  const character = {
    charId: uid,
    slot: 0,
    name: `${name}Char`,
    level: 1,
    charType: 1,
    face: 0,
    height: 180,
    position: 0,
    items: [2_111_221],
    bp: 5000,
    sp: 0,
  };
  return {
    account: name,
    accountKey: name.toLowerCase(),
    uid,
    ticket: "ticket",
    isGm: false,
    banned: false,
    banReason: "",
    trophies: 0,
    selectedChar: 0,
    characters: [character],
  };
}

function i32(value: number): Buffer {
  const payload = Buffer.alloc(4);
  payload.writeInt32LE(value, 0);
  return payload;
}

function modeRequest(gameType: number, subMode: number, maxPlayers: number): Buffer {
  const payload = Buffer.alloc(16);
  payload.writeInt32LE(1, 0);
  payload.writeInt32LE(gameType, 4);
  payload.writeInt32LE(subMode, 8);
  payload.writeInt32LE(maxPlayers, 12);
  return payload;
}

function chatRequest(chatType: number, text: string, terminatorCounted = false): Buffer {
  const encoded = Buffer.from(text, "ascii");
  const payload = Buffer.alloc(8 + encoded.length + 1);
  payload.writeInt32LE(chatType, 0);
  payload.writeUInt32LE(encoded.length + Number(terminatorCounted), 4);
  encoded.copy(payload, 8);
  return payload;
}

function roomHarness(
  connections: TestRoomConnection[],
  roomMaps: readonly number[] = [1, 2, 3],
  chatMinIntervalMs = 0,
): RoomService {
  const lobbySyncs: Array<{ connection: RoomConnection; sync: boolean; announce: boolean }> = [];
  const host: RoomServiceHost = {
    lobbyPeers: (channelId) => connections.filter((connection) =>
      connection.stage === "lobby" && connection.channelId === channelId,
    ),
    broadcastLobby: (accountRecord, packet, exclude) => {
      const source = connections.find((connection) => connection.account.accountKey === accountRecord.accountKey);
      if (source === undefined) return;
      for (const peer of connections) {
        if (peer.stage === "lobby" && peer.channelId === source.channelId && peer !== exclude) {
          peer.send(6017, packet);
        }
      }
    },
    sendLobbyUsers: (connection, sync = false, announce = false) => {
      lobbySyncs.push({ connection, sync, announce });
    },
  };
  return new RoomService(host, { defaultRoomSize: 6, defaultRoomMapId: 1, roomMaps, chatMinIntervalMs });
}

describe("room-service module", () => {
  test("owns channel-scoped room creation, listing, membership, and disconnect cleanup", () => {
    const host = new TestRoomConnection(account("host", 1), 1);
    const guest = new TestRoomConnection(account("guest", 2), 1);
    const outsider = new TestRoomConnection(account("outsider", 3), 2);
    const connections = [host, guest, outsider];
    const lobbySyncs: Array<{ connection: RoomConnection; sync: boolean; announce: boolean }> = [];
    const roomHost: RoomServiceHost = {
      lobbyPeers: (channelId) => connections.filter((connection) =>
        connection.stage === "lobby" && connection.channelId === channelId,
      ),
      broadcastLobby: (accountRecord, packet, exclude) => {
        const source = connections.find((connection) => connection.account.accountKey === accountRecord.accountKey);
        if (source === undefined) return;
        for (const peer of connections) {
          if (peer.stage === "lobby" && peer.channelId === source.channelId && peer !== exclude) {
            peer.send(6017, packet);
          }
        }
      },
      sendLobbyUsers: (connection, sync = false, announce = false) => {
        lobbySyncs.push({ connection, sync, announce });
      },
    };
    const service = new RoomService(roomHost);

    expect(service.handlePacket(host, 8005, i32(1))).toBe(true);
    const createReply = host.take(8006).payload;
    expect(createReply.readInt32LE(0)).toBe(1);
    expect(createReply.readInt32LE(4)).toBe(0);
    const roomNo = createReply.readInt32LE(8);
    expect(roomNo).toBeGreaterThan(0);
    expect(service.activeRooms).toBe(1);
    expect(host.stage).toBe("room");
    expect(host.room?.members.size).toBe(1);

    const createdSummary = guest.take(8002).payload;
    expect(createdSummary.readInt32LE(0)).toBe(1);
    expect(createdSummary.readInt32LE(4)).toBe(roomNo);
    expect(guest.take(8002).payload.readInt32LE(0)).toBe(4);
    guest.take(6017); // the host's lobby presence was removed

    expect(service.handlePacket(guest, 8001, i32(0))).toBe(true);
    expect(guest.take(8002).payload.readInt32LE(0)).toBe(0);
    expect(guest.take(8002).payload.readInt32LE(4)).toBe(roomNo);
    expect(guest.take(8002).payload.readInt32LE(0)).toBe(4);
    expect(lobbySyncs.at(-1)?.connection).toBe(guest);
    expect(lobbySyncs.at(-1)?.sync).toBe(true);
    expect(lobbySyncs.at(-1)?.announce).toBe(false);

    const joinRequest = Buffer.alloc(8);
    joinRequest.writeInt32LE(0, 0);
    joinRequest.writeInt32LE(roomNo, 4);
    expect(service.handlePacket(outsider, 8005, joinRequest)).toBe(true);
    expect(outsider.take(8006).payload.readInt32LE(4)).toBe(-1);
    expect(outsider.room).toBeNull();

    expect(service.handlePacket(guest, 8005, joinRequest)).toBe(true);
    expect(guest.take(8006).payload.readInt32LE(4)).toBe(0);
    expect(guest.room).toBe(host.room);
    expect(guest.stage).toBe("room");

    expect(service.handlePacket(guest, 6018, i32(0))).toBe(true);
    expect(guest.take(8024).payload.readInt32LE(0)).toBe(roomNo);
    expect(guest.take(6041).payload.readInt32LE(0)).toBe(1);
    expect(guest.take(6033).payload.readInt32LE(12)).toBe(6);
    guest.take(6017); // begin roster
    guest.take(6017); // host member
    guest.take(6017); // guest member
    expect(guest.take(6017).payload.readInt32LE(0)).toBe(4);

    expect(service.handlePacket(guest, 6020, i32(0))).toBe(true);
    expect(guest.room?.members.get("guest")?.team).toBe(0);
    expect(guest.take(6021).payload.readInt32LE(0)).toBe(0);
    expect(guest.take(6017).payload.readInt32LE(0)).toBe(2);
    host.take(6017);

    expect(service.handlePacket(guest, 15301, Buffer.alloc(0))).toBe(true);
    expect(guest.room?.members.get("guest")?.ready).toBe(true);
    guest.take(6017);
    host.take(6017);

    service.connectionClosed(host);
    expect(host.room).toBeNull();
    expect(guest.room?.members.get("guest")?.chief).toBe(true);
    expect(guest.room?.members.get("guest")?.ready).toBe(false);
    guest.take(6017); // host left
    expect(guest.take(6017).payload.readInt32LE(0)).toBe(2); // chief transfer

    expect(service.handlePacket(guest, 8007, i32(0))).toBe(true);
    expect(service.activeRooms).toBe(0);
    expect(guest.room).toBeNull();
    expect(guest.stage).toBe("lobby");
    expect(guest.take(4002).payload.readInt32LE(0)).toBe(0);
    expect(lobbySyncs.at(-1)?.connection).toBe(guest);
    expect(lobbySyncs.at(-1)?.sync).toBe(false);
    expect(lobbySyncs.at(-1)?.announce).toBe(true);
    expect(service.handlePacket(guest, 90_001, Buffer.alloc(0))).toBe(false);
  });

  test("keeps room-size, mode, and map controls aligned with the Python reference", () => {
    const host = new TestRoomConnection(account("host", 11), 1);
    const guest = new TestRoomConnection(account("guest", 12), 1);
    const lobby = new TestRoomConnection(account("lobby", 13), 1);
    const service = roomHarness([host, guest, lobby], [2, 5, 7]);

    expect(service.handlePacket(host, 8005, i32(1))).toBe(true);
    const roomNo = host.take(8006).payload.readInt32LE(8);
    for (const connection of [guest, lobby]) {
      connection.take(8002);
      connection.take(8002);
      connection.take(6017);
    }

    const join = Buffer.alloc(8);
    join.writeInt32LE(0, 0);
    join.writeInt32LE(roomNo, 4);
    expect(service.handlePacket(guest, 8005, join)).toBe(true);
    expect(guest.take(8006).payload.readInt32LE(4)).toBe(0);
    lobby.take(8002);
    lobby.take(8002);
    lobby.take(6017);

    expect(service.handlePacket(guest, 15301, Buffer.alloc(0))).toBe(true);
    expect(guest.take(6017).payload.readInt32LE(0)).toBe(2);
    expect(host.take(6017).payload.readInt32LE(0)).toBe(2);

    expect(service.handlePacket(host, 6032, modeRequest(3, 2, 4))).toBe(true);
    expect(host.room).toMatchObject({ maxPlayers: 4, gameType: 3, subMode: 2 });
    expect(guest.room?.members.get("guest")?.ready).toBe(false);
    for (const connection of [host, guest]) {
      const firstUpdate = connection.take(6017).payload;
      const secondUpdate = connection.take(6017).payload;
      expect(firstUpdate.readInt32LE(27)).toBe(0);
      expect(secondUpdate.readInt32LE(27)).toBe(0);
      const mode = connection.take(6033).payload;
      expect(mode.readInt32LE(12)).toBe(4);
      expect(mode.readInt32LE(20)).toBe(2);
      expect(connection.take(8024).payload.readInt32LE(86)).toBe(4);
    }
    const modeListing = lobby.take(8002).payload;
    expect(modeListing.readInt32LE(8)).toBe(515); // gameType 3 | (subMode 2 << 8)
    expect(lobby.take(8002).payload.readInt32LE(0)).toBe(4);

    expect(service.handlePacket(host, 6040, i32(1))).toBe(true);
    expect(host.room?.mapId).toBe(2); // off-cycle IDs step right to the first configured map
    for (const connection of [host, guest]) {
      expect(connection.take(6041).payload.readInt32LE(0)).toBe(2);
    }
    const firstMapListing = lobby.take(8002).payload;
    expect(firstMapListing.readInt16LE(66)).toBe(2);
    lobby.take(8002);

    expect(service.handlePacket(host, 6040, i32(-1))).toBe(true);
    expect(host.room?.mapId).toBe(7); // first configured map wraps left to the last
    for (const connection of [host, guest]) connection.take(6041);
    lobby.take(8002);
    lobby.take(8002);

    expect(service.handlePacket(guest, 15301, Buffer.alloc(0))).toBe(true);
    guest.take(6017);
    host.take(6017);
    const guestMember = host.room!.members.get("guest")!;
    guestMember.slot = 6; // a departed teammate can leave a valid slot gap in a larger room

    const legacyModeRequest = Buffer.alloc(8);
    legacyModeRequest.writeInt32LE(0, 0);
    legacyModeRequest.writeInt32LE(2, 4);
    expect(service.handlePacket(host, 6032, legacyModeRequest)).toBe(true);
    expect(host.room).toMatchObject({ maxPlayers: 2, gameType: 3, subMode: 2 });
    expect(guestMember.slot).toBe(5);
    expect(guestMember.ready).toBe(false);
    for (const connection of [host, guest]) {
      expect(connection.take(6017).payload.readInt32LE(27)).toBe(0);
      expect(connection.take(6017).payload.readInt32LE(27)).toBe(0);
      const mode = connection.take(6033).payload;
      expect(mode.readInt32LE(12)).toBe(2);
      expect(mode.readInt32LE(20)).toBe(2);
      expect(connection.take(8024).payload.readInt32LE(86)).toBe(2);
    }
    expect(lobby.take(8002).payload.readInt32LE(8)).toBe(515);
    lobby.take(8002);

    expect(service.handlePacket(host, 6032, modeRequest(16, -4, 2))).toBe(true);
    expect(host.room).toMatchObject({ maxPlayers: 2, gameType: 0, subMode: 0 });
    for (const connection of [host, guest]) {
      connection.take(6017);
      connection.take(6017);
      expect(connection.take(6033).payload.readInt32LE(20)).toBe(0);
      connection.take(8024);
    }
    expect(lobby.take(8002).payload.readInt32LE(8)).toBe(0);
    lobby.take(8002);

    expect(service.handlePacket(host, 6032, modeRequest(9, 10, 3))).toBe(true);
    expect(host.room).toMatchObject({ maxPlayers: 2, gameType: 0, subMode: 0 });
    for (const connection of [host, guest]) {
      expect(connection.take(6033).payload.readInt32LE(12)).toBe(2);
      expect(connection.take(8024).payload.readInt32LE(86)).toBe(2);
    }
    expect(lobby.take(8002).payload.readInt32LE(8)).toBe(0);
    lobby.take(8002);

    expect(service.handlePacket(host, 6031, i32(1))).toBe(true);
    host.take(8024);
    expect(host.take(6041).payload.readInt32LE(0)).toBe(7);
    host.take(6033);
    expect(guest.packets).toHaveLength(0);
    for (const malformed6031 of [Buffer.alloc(0), Buffer.alloc(3), Buffer.alloc(8)]) {
      expect(service.handlePacket(host, 6031, malformed6031)).toBe(true);
      expect(host.packets).toHaveLength(0);
      expect(guest.packets).toHaveLength(0);
    }

    expect(service.handlePacket(host, 6032, i32(1))).toBe(true);
    expect(host.packets).toHaveLength(0);
    expect(guest.packets).toHaveLength(0);

    expect(service.handlePacket(host, 6040, i32(0))).toBe(true);
    expect(host.room?.mapId).toBe(7);
    expect(host.packets).toHaveLength(0);
    expect(guest.packets).toHaveLength(0);
    expect(lobby.packets).toHaveLength(0);
  });

  test("routes source-backed room and team title changes with bounded CP950 fields", () => {
    const host = new TestRoomConnection(account("host", 31), 1);
    const guest = new TestRoomConnection(account("guest", 32), 1);
    const lobby = new TestRoomConnection(account("lobby", 33), 1);
    const service = roomHarness([host, guest, lobby]);

    expect(service.handlePacket(host, 8005, i32(1))).toBe(true);
    const roomNo = host.take(8006).payload.readInt32LE(8);
    for (const connection of [guest, lobby]) {
      connection.take(8002);
      connection.take(8002);
      connection.take(6017);
    }

    const join = Buffer.alloc(8);
    join.writeInt32LE(0, 0);
    join.writeInt32LE(roomNo, 4);
    expect(service.handlePacket(guest, 8005, join)).toBe(true);
    expect(guest.take(8006).payload.readInt32LE(4)).toBe(0);
    lobby.take(8002);
    lobby.take(8002);
    lobby.take(6017);
    const room = host.room!;
    expect(room.members.size).toBe(2);

    const title = "New Room\u30fe";
    expect(service.handlePacket(host, 6173, writeCstr(`  ${title}  `, 33))).toBe(true);
    expect(room.title).toBe(title);
    for (const connection of [host, guest]) {
      const update = connection.take(6176).payload;
      expect(update).toHaveLength(33);
      expect(readCstr(update)).toBe(title);
    }
    const listing = lobby.take(8002).payload;
    expect(listing.readInt32LE(0)).toBe(2);
    expect(listing.readInt32LE(4)).toBe(roomNo);
    expect(readCstr(listing.subarray(12, 45))).toBe(title);
    expect(lobby.take(8002).payload.readInt32LE(0)).toBe(4);

    const teamTitle = "Local Club";
    expect(service.handlePacket(host, 6175, writeCstr(teamTitle, 33))).toBe(true);
    for (const connection of [host, guest]) {
      const update = connection.take(6174).payload;
      expect(update).toHaveLength(41);
      expect(update.readInt32LE(0)).toBe(-1);
      expect(update.readInt32LE(4)).toBe(0);
      expect(readCstr(update.subarray(8, 41))).toBe(teamTitle);
    }
    expect(room.title).toBe(title); // The team-name packet does not rename the room-list entry.
    expect(lobby.packets).toHaveLength(0);

    for (const malformed of [Buffer.alloc(32, 0x41), Buffer.alloc(34, 0x41)]) {
      expect(service.handlePacket(host, 6173, malformed)).toBe(true);
      expect(service.handlePacket(host, 6175, malformed)).toBe(true);
      expect(host.packets).toHaveLength(0);
      expect(guest.packets).toHaveLength(0);
      expect(lobby.packets).toHaveLength(0);
      expect(room.title).toBe(title);
    }
    expect(service.handlePacket(host, 6173, writeCstr("   ", 33))).toBe(true);
    expect(host.packets).toHaveLength(0);
    expect(guest.packets).toHaveLength(0);

    expect(service.handlePacket(guest, 6173, writeCstr("Unauthorized", 33))).toBe(true);
    expect(guest.take(5002).payload.readInt32LE(0)).toBe(9);
    expect(room.title).toBe(title);
    expect(host.packets).toHaveLength(0);
    expect(lobby.packets).toHaveLength(0);

    room.playing = true;
    expect(service.handlePacket(host, 6175, writeCstr("While Playing", 33))).toBe(true);
    expect(host.take(5002).payload.readInt32LE(0)).toBe(9);
    expect(guest.packets).toHaveLength(0);
    expect(lobby.packets).toHaveLength(0);
    room.playing = false;
  });

  test("rejects room resizing that would strand a team and enforces chief-only controls", () => {
    const host = new TestRoomConnection(account("host", 21), 1);
    const guest = new TestRoomConnection(account("guest", 22), 1);
    const third = new TestRoomConnection(account("third", 23), 1);
    const service = roomHarness([host, guest, third]);

    service.handlePacket(host, 8005, i32(1));
    const roomNo = host.take(8006).payload.readInt32LE(8);
    for (const connection of [guest, third]) {
      connection.take(8002);
      connection.take(8002);
      connection.take(6017);
    }
    const join = Buffer.alloc(8);
    join.writeInt32LE(0, 0);
    join.writeInt32LE(roomNo, 4);
    service.handlePacket(guest, 8005, join);
    guest.take(8006);
    third.take(8002);
    third.take(8002);
    third.take(6017);
    service.handlePacket(third, 8005, join);
    third.take(8006);

    expect(host.room?.members.get("third")?.team).toBe(0);
    const invalidSizeRequest = Buffer.alloc(8);
    invalidSizeRequest.writeInt32LE(0, 0);
    invalidSizeRequest.writeInt32LE(2, 4);
    // The two team-A members cannot fit in one slot; the request is rejected without mutation.
    expect(service.handlePacket(host, 6032, invalidSizeRequest)).toBe(true);
    expect(host.room?.maxPlayers).toBe(6);
    expect(host.take(5002).payload.readInt32LE(0)).toBe(9);
    expect(host.packets).toHaveLength(0);
    expect(guest.packets).toHaveLength(0);
    expect(third.packets).toHaveLength(0);

    expect(service.handlePacket(guest, 6040, i32(1))).toBe(true);
    expect(guest.room?.mapId).toBe(1);
    expect(guest.take(5002).payload.readInt32LE(0)).toBe(9);
    expect(host.packets).toHaveLength(0);
  });

  test("routes ordinary room and team chat without Tournament-layout or cross-team leakage", () => {
    const host = new TestRoomConnection(account("host", 31), 1);
    const away = new TestRoomConnection(account("away", 32), 1);
    const teammate = new TestRoomConnection(account("teammate", 33), 1);
    const opponent = new TestRoomConnection(account("opponent", 34), 1);
    const outsider = new TestRoomConnection(account("outsider", 35), 2);
    const connections = [host, away, teammate, opponent, outsider];
    const service = roomHarness(connections, [1, 2, 3], 0);

    expect(service.handlePacket(host, 8005, i32(1))).toBe(true);
    const roomNo = host.take(8006).payload.readInt32LE(8);
    const join = Buffer.alloc(8);
    join.writeInt32LE(0, 0);
    join.writeInt32LE(roomNo, 4);
    for (const connection of [away, teammate, opponent]) {
      expect(service.handlePacket(connection, 8005, join)).toBe(true);
      expect(connection.take(8006).payload.readInt32LE(4)).toBe(0);
    }
    const room = host.room!;
    expect([
      room.members.get("host")?.team,
      room.members.get("away")?.team,
      room.members.get("teammate")?.team,
      room.members.get("opponent")?.team,
    ]).toEqual([0, 1, 0, 1]);
    for (const connection of connections) connection.packets.length = 0;

    expect(service.handlePacket(host, 5001, chatRequest(9, " \t\r\n"))).toBe(true);
    expect(connections.every((connection) => connection.packets.length === 0)).toBe(true);

    expect(service.handlePacket(host, 5001, chatRequest(0, "room-wide"))).toBe(true);
    for (const connection of [host, away, teammate, opponent]) {
      const chat = connection.take(5002).payload;
      expect(chat.readInt32LE(0)).toBe(9); // Room normal chat is rendered as type 9.
      expect(readCstr(chat.subarray(5, 20))).toBe("hostChar");
      expect(readCstr(chat.subarray(24))).toBe("room-wide");
    }
    expect(outsider.packets).toHaveLength(0);
    for (const connection of connections) connection.packets.length = 0;

    expect(service.handlePacket(host, 5001, chatRequest(4, "team-only"))).toBe(true);
    for (const connection of [host, teammate]) {
      const chat = connection.take(5002).payload;
      expect(chat.readInt32LE(0)).toBe(4);
      expect(readCstr(chat.subarray(5, 20))).toBe("hostChar");
      expect(readCstr(chat.subarray(24))).toBe("team-only");
    }
    for (const connection of [away, opponent, outsider]) expect(connection.packets).toHaveLength(0);

    for (const connection of connections) connection.packets.length = 0;
    // Tournament's distinct type-4 layout includes the terminal NUL in its declared length.
    expect(service.handlePacket(host, 5001, chatRequest(4, "tournament", true))).toBe(true);
    for (const connection of connections) expect(connection.packets).toHaveLength(0);

    const stale = new TestRoomConnection(account("stale", 36), 1);
    stale.stage = "room";
    stale.room = host.room;
    expect(service.handlePacket(stale, 5001, chatRequest(9, "not a member"))).toBe(true);
    for (const connection of connections) expect(connection.packets).toHaveLength(0);
  });

  test("suppresses Python-known 5001 admin tokens without executing or leaking their arguments", () => {
    const host = new TestRoomConnection(account("host", 37), 1);
    const guest = new TestRoomConnection(account("guest", 38), 1);
    const service = roomHarness([host, guest], [1, 2, 3], 350);
    service.handlePacket(host, 8005, i32(1));
    const roomNo = host.take(8006).payload.readInt32LE(8);
    const join = Buffer.alloc(8);
    join.writeInt32LE(0, 0);
    join.writeInt32LE(roomNo, 4);
    service.handlePacket(guest, 8005, join);
    guest.take(8006);
    host.packets.length = 0;
    guest.packets.length = 0;

    for (const [index, command] of [
      "/passwd private-secret",
      "/setgm account 1",
      "/ban account private-reason",
      "/unban account",
      "/announce maintenance",
    ].entries()) {
      service.handlePacket(host, 5001, chatRequest([0, 4, 9, 0, 9][index]!, command));
    }
    expect(host.packets).toHaveLength(0);
    expect(guest.packets).toHaveLength(0);
    expect(host.lastChatAt).toBe(Number.NEGATIVE_INFINITY);

    // Python compares the exact first token: a longer prefix is ordinary chat, not a command.
    service.handlePacket(host, 5001, chatRequest(0, "/passwd2 ordinary-text"));
    for (const connection of [host, guest]) {
      const chat = connection.take(5002).payload;
      expect(chat.readInt32LE(0)).toBe(9);
      expect(readCstr(chat.subarray(24))).toBe("/passwd2 ordinary-text");
    }
    expect(host.lastChatAt).toBeGreaterThan(Number.NEGATIVE_INFINITY);
  });

  test("applies the configurable per-connection chat interval to room broadcasts", () => {
    const host = new TestRoomConnection(account("host", 41), 1);
    const guest = new TestRoomConnection(account("guest", 42), 1);
    const service = roomHarness([host, guest], [1, 2, 3], 350);
    service.handlePacket(host, 8005, i32(1));
    const roomNo = host.take(8006).payload.readInt32LE(8);
    const join = Buffer.alloc(8);
    join.writeInt32LE(0, 0);
    join.writeInt32LE(roomNo, 4);
    service.handlePacket(guest, 8005, join);
    guest.take(8006);
    host.packets.length = 0;
    guest.packets.length = 0;

    host.lastChatAt = performance.now();
    service.handlePacket(host, 5001, chatRequest(9, "too soon"));
    expect(host.packets).toHaveLength(0);
    expect(guest.packets).toHaveLength(0);

    host.lastChatAt = performance.now() - 351;
    service.handlePacket(host, 5001, chatRequest(9, "allowed"));
    expect(host.take(5002).payload.readInt32LE(0)).toBe(9);
    expect(guest.take(5002).payload.readInt32LE(0)).toBe(9);
  });
});
