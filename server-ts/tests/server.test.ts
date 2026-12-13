import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CLIENT_VERSION, encodeCp950, readCstr, writeCstr } from "../src/protocol/binary.ts";
import { FreeStyleServer, type ClientConnection } from "../src/server.ts";
import { DEFAULT_SERVER_CONFIG } from "../src/server-config.ts";
import { TcpTestClient } from "./tcp-test-client.ts";

const servers: FreeStyleServer[] = [];
const clients: TcpTestClient[] = [];
const tempDirs: string[] = [];

afterEach(async () => {
  for (const client of clients.splice(0)) client.close();
  for (const server of servers.splice(0)) await server.stop();
  while (tempDirs.length) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe("TCP login/channel/lobby vertical slice", () => {
  test("requires an explicit opt-in for remote open-mode fresh logins", async () => {
    const denied = new FreeStyleServer({
      host: "127.0.0.1", port: 0, dbPath: ":memory:", authMode: "open", pbkdf2Iterations: 1000,
    });
    servers.push(denied);
    await denied.start();

    for (const [pid, payload, account] of [
      [1003, make1003("open-remote-1003", ""), "open-remote-1003"],
      [15001, make15001("open-remote-15001"), "open-remote-15001"],
    ] as const) {
      const remote = memoryConnection("203.0.113.9");
      await denied.handlePacket(remote.connection, pid, payload);
      expect(remote.sent).toHaveLength(1);
      expect(remote.sent[0]!.pid).toBe(1004);
      expect(remote.sent[0]!.payload.readInt32LE(0)).toBe(-3);
      expect(remote.closed()).toBe(true);
      expect(denied.store.getAccount(account)).toBeNull();
    }

    const firstLocal = memoryConnection("127.0.0.1");
    await denied.handlePacket(firstLocal.connection, 1003, make1003("open-local-reauth", ""));
    expect(firstLocal.sent[0]!.pid).toBe(1004);
    expect(firstLocal.sent[0]!.payload.readInt32LE(0)).toBe(0);
    expect(denied.store.getAccount("open-local-reauth")).not.toBeNull();

    const firstReply = firstLocal.sent[0]!.payload;
    const token = readCstr(firstReply.subarray(4, 25));
    const ticket = readCstr(firstReply.subarray(63, 100));
    const credentialedReauth = memoryConnection("203.0.113.11");
    await denied.handlePacket(credentialedReauth.connection, 1003,
      make1003("open-local-reauth", "", { ticket, token }));
    expect(credentialedReauth.sent[0]!.pid).toBe(1024);
    expect(credentialedReauth.sent[0]!.payload.readInt32LE(0)).toBe(0);
    expect(credentialedReauth.sent.some((packet) => packet.pid === 6017)).toBe(true);

    const allowed = new FreeStyleServer({
      host: "127.0.0.1", port: 0, dbPath: ":memory:", authMode: "open",
      allowRemoteOpenLogin: true, pbkdf2Iterations: 1000,
    });
    servers.push(allowed);
    await allowed.start();
    const firstRemote = memoryConnection("203.0.113.10");
    await allowed.handlePacket(firstRemote.connection, 1003, make1003("open-optin-1003", ""));
    expect(firstRemote.sent).toHaveLength(1);
    expect(firstRemote.sent[0]!.pid).toBe(1004);
    expect(firstRemote.sent[0]!.payload.readInt32LE(0)).toBe(0);
    expect(allowed.store.getAccount("open-optin-1003")).not.toBeNull();

    const webRemote = memoryConnection("203.0.113.10");
    await allowed.handlePacket(webRemote.connection, 15001, make15001("open-optin-15001"));
    expect(webRemote.sent).toHaveLength(1);
    expect(webRemote.sent[0]!.pid).toBe(1004);
    expect(webRemote.sent[0]!.payload.readInt32LE(0)).toBe(0);
    expect(allowed.store.getAccount("open-optin-15001")).not.toBeNull();
  });

  test("backfills persisted empty accounts from the configured starter template before listening", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "fs-ts-starter-recovery-"));
    tempDirs.push(tempDir);
    const dbPath = join(tempDir, "accounts.sqlite");
    const server = new FreeStyleServer({
      host: "127.0.0.1",
      port: 0,
      dbPath,
      authMode: "open",
      defaultCharacterName: "Recovery",
      defaultCharacterType: 4,
      defaultCharacterPosition: 2,
      defaultCharacterHeight: 200,
      initialBp: 700,
      initialSp: 8,
    });
    servers.push(server);
    server.store.open();
    const empty = await server.store.authenticateFresh("persisted-empty", "", {
      mode: "open",
      autoCreateCharacter: false,
      initialBp: 75,
      initialSp: 4,
    });
    expect(empty.ok).toBe(true);
    if (!empty.ok) return;
    expect(empty.account.characters).toHaveLength(0);
    server.store.close();

    await server.start();
    const restored = server.store.getAccount("persisted-empty")!;
    expect(restored.selectedChar).toBe(0);
    expect(restored.characters[0]).toMatchObject({
      name: "Recovery", charType: 4, position: 2, height: 200, bp: 700, sp: 8,
      items: [2_112_881, 2_313_461, 426_001, 2_510_731],
    });
    const currency = server.store.runImmediate((db) => db.query(
      "SELECT selected_char,points,cash FROM accounts WHERE name=?",
    ).get("persisted-empty") as { selected_char: number; points: number; cash: number });
    expect(currency).toEqual({ selected_char: 0, points: 700, cash: 8 });

    const optOut = await server.store.authenticateFresh("persisted-opt-out", "", {
      mode: "open", autoCreateCharacter: false, initialBp: 25, initialSp: 2,
    });
    expect(optOut.ok).toBe(true);
    if (!optOut.ok) return;
    expect(optOut.account.characters).toHaveLength(0);
    await server.stop();

    const disabled = new FreeStyleServer({
      host: "127.0.0.1", port: 0, dbPath, authMode: "open", autoCreateCharacter: false,
    });
    servers.push(disabled);
    await disabled.start();
    expect(disabled.store.getAccount("persisted-opt-out")?.characters).toHaveLength(0);
    expect(disabled.store.getAccount("persisted-empty")?.characters[0]?.charType).toBe(4);
  });

  test("handshakes, registers, rejects a wrong password, serves channels, redirects to lobby, and reauthenticates", async () => {
    const server = new FreeStyleServer({
      host: "127.0.0.1",
      port: 0,
      dbPath: ":memory:",
      authMode: "register",
      pbkdf2Iterations: 1000,
      handshakeTimeoutMs: 2000,
      idleTimeoutMs: 10_000,
      bodyTimeoutMs: 2000,
      chatMinIntervalMs: 0,
      advertiseIp: "127.0.0.1",
    });
    servers.push(server);
    const address = await server.start();

    const loginClient = await TcpTestClient.connectTo("127.0.0.1", address.port);
    clients.push(loginClient);
    await loginClient.handshake();
    loginClient.send(1003, make1003("arena-user", "secret"));
    const login = await loginClient.nextPacket(1004);
    expect(login.payload.readInt32LE(0)).toBe(0);
    expect(login.payload.length).toBe(101);
    const token = readCstr(login.payload.subarray(4, 25));
    const ticket = readCstr(login.payload.subarray(63, 100));
    expect(token).toMatch(/^[0-9A-F]{20}$/);
    expect(ticket).toMatch(/^[0-9A-F]{36}$/);

    const failedClient = await TcpTestClient.connectTo("127.0.0.1", address.port);
    clients.push(failedClient);
    await failedClient.handshake();
    failedClient.send(1003, make1003("arena-user", "wrong"));
    expect((await failedClient.nextPacket(1004)).payload.readInt32LE(0)).toBe(-3);

    loginClient.send(6008, i32(0));
    const channels = await loginClient.nextPacket(6007);
    expect(channels.payload.readUInt32LE(4)).toBe(3);
    expect(channels.payload.length).toBe(8 + 3 * 78);

    const enter = Buffer.alloc(21);
    enter.writeInt32LE(1, 0);
    loginClient.send(6010, enter);
    const redirectReply = await loginClient.nextPacket(6009);
    expect(redirectReply.payload.readInt32LE(0)).toBe(0);
    expect(readCstr(redirectReply.payload.subarray(4, 19))).toBe("TestPlayer");
    expect(readCstr(redirectReply.payload.subarray(19, 35))).toBe("127.0.0.1");
    expect(redirectReply.payload.readUInt32LE(35)).toBe(address.port);

    const lobbyClient = await TcpTestClient.connectTo("127.0.0.1", address.port);
    clients.push(lobbyClient);
    await lobbyClient.handshake();
    lobbyClient.send(1003, make1003("arena-user", "", { ticket, token }));
    expect((await lobbyClient.nextPacket(1024)).payload.readInt32LE(0)).toBe(0);
    const presence = await lobbyClient.nextPacket(6017);
    expect(presence.payload.readInt32LE(0)).toBe(1);
    expect(presence.payload.length).toBe(166);

    // Python intercepts this exact 5001 token; the TS slice suppresses it rather than leaking a password.
    lobbyClient.send(5001, make5001("/passwd private-secret"));
    await expect(lobbyClient.nextPacket(5002, 50)).rejects.toThrow("timed out waiting for packet");
    lobbyClient.send(5001, make5001("/passwd2 remains ordinary chat"));
    const prefixChat = await lobbyClient.nextPacket(5002);
    expect(readCstr(prefixChat.payload.subarray(24))).toBe("/passwd2 remains ordinary chat");

    lobbyClient.send(5001, make5001("hello from TypeScript"));
    const chat = await lobbyClient.nextPacket(5002);
    expect(chat.payload.readInt32LE(0)).toBe(0);
    expect(readCstr(chat.payload.subarray(5, 20))).toBe("TestPlayer");
    expect(chat.payload.readUInt32LE(20)).toBe(encodeCp950("hello from TypeScript").length);
    expect(readCstr(chat.payload.subarray(24))).toBe("hello from TypeScript");

    lobbyClient.send(8001, Buffer.alloc(12));
    expect((await lobbyClient.nextPacket(8002)).payload.readInt32LE(0)).toBe(0);
    lobbyClient.send(6081, Buffer.alloc(0));
    expect((await lobbyClient.nextPacket(6082)).payload.readUInt32LE(0)).toBe(1);

    const reauthClient = await TcpTestClient.connectTo("127.0.0.1", address.port);
    clients.push(reauthClient);
    await reauthClient.handshake();
    reauthClient.send(1023, make1023("arena-user", ticket, token));
    const reauth = await reauthClient.nextPacket(1004);
    expect(reauth.payload.length).toBe(20);
    expect(reauth.payload.readInt32LE(0)).toBe(0);
  });

  test("creates, lists, joins, updates, chats, and closes one basic room within a channel", async () => {
    const server = new FreeStyleServer({
      host: "127.0.0.1", port: 0, dbPath: ":memory:", pbkdf2Iterations: 1000, chatMinIntervalMs: 60_000,
    });
    servers.push(server);
    const address = await server.start();
    const host = await connectLobby(address.port, "room-host");
    const guest = await connectLobby(address.port, "room-guest");
    await guest.nextPacket(6017); // self presence follows the existing host's roster record
    expect((await host.nextPacket(6017)).payload.readInt32LE(0)).toBe(1);

    host.send(8005, i32(1));
    const createReply = await host.nextPacket(8006);
    expect(createReply.payload.length).toBe(13);
    expect(createReply.payload.readInt32LE(0)).toBe(1);
    expect(createReply.payload.readInt32LE(4)).toBe(0);
    const roomNo = createReply.payload.readInt32LE(8);
    expect(roomNo).toBeGreaterThan(0);
    expect(server.activeRooms).toBe(1);

    const liveSummary = await guest.nextPacket(8002);
    expect(liveSummary.payload.length).toBe(101);
    expect(liveSummary.payload.readInt32LE(0)).toBe(1);
    expect(liveSummary.payload.readInt32LE(4)).toBe(roomNo);
    expect(readCstr(liveSummary.payload.subarray(12, 45))).toBe("TestPlayer's Room");
    expect(liveSummary.payload.readInt16LE(66)).toBe(1);
    expect((await guest.nextPacket(8002)).payload.readInt32LE(0)).toBe(4);

    const outsider = await connectLobby(address.port, "room-outsider", 2);
    const wrongChannelJoin = Buffer.alloc(8);
    wrongChannelJoin.writeInt32LE(0, 0);
    wrongChannelJoin.writeInt32LE(roomNo, 4);
    outsider.send(8005, wrongChannelJoin);
    expect((await outsider.nextPacket(8006)).payload.readInt32LE(4)).toBe(-1);
    outsider.send(8001, roomListRequest(0, 0, 1));
    expect((await outsider.nextPacket(8002)).payload.readInt32LE(0)).toBe(0);
    expect((await outsider.nextPacket(8002)).payload.readInt32LE(0)).toBe(4);

    guest.send(8001, roomListRequest(0, 0, 1));
    expect((await guest.nextPacket(8002)).payload.readInt32LE(0)).toBe(0);
    const listed = await guest.nextPacket(8002);
    expect(listed.payload.readInt32LE(0)).toBe(1);
    expect(listed.payload.readInt32LE(4)).toBe(roomNo);
    expect((await guest.nextPacket(8002)).payload.readInt32LE(0)).toBe(4);
    expect((await guest.nextPacket(6017)).payload.readInt32LE(0)).toBe(3); // host's lobby avatar removed
    expect((await guest.nextPacket(6017)).payload.readInt32LE(0)).toBe(0);
    expect((await guest.nextPacket(6017)).payload.readInt32LE(0)).toBe(1);
    expect((await guest.nextPacket(6017)).payload.readInt32LE(0)).toBe(4);

    host.send(6018, i32(0));
    const hostSettings = await host.nextPacket(8024);
    expect(hostSettings.payload.length).toBe(105);
    expect(hostSettings.payload.readInt32LE(0)).toBe(roomNo);
    expect((await host.nextPacket(6041)).payload.readInt32LE(0)).toBe(1);
    expect((await host.nextPacket(6033)).payload.readInt32LE(12)).toBe(6);
    expect((await host.nextPacket(6017)).payload.readInt32LE(0)).toBe(0);
    const hostRoster = await host.nextPacket(6017);
    expect(hostRoster.payload.readInt32LE(0)).toBe(1);
    expect(readCstr(hostRoster.payload.subarray(8, 23))).toBe("TestPlayer");
    expect(hostRoster.payload.readInt32LE(23)).toBe(1);
    expect((await host.nextPacket(6017)).payload.readInt32LE(0)).toBe(4);

    host.send(8023, i32(0));
    expect((await host.nextPacket(8024)).payload.length).toBe(105);
    await host.nextPacket(6041);
    await host.nextPacket(6033);

    const joinRequest = Buffer.alloc(8);
    joinRequest.writeInt32LE(0, 0);
    joinRequest.writeInt32LE(roomNo, 4);
    guest.send(8005, joinRequest);
    const joinReply = await guest.nextPacket(8006);
    expect(joinReply.payload.readInt32LE(0)).toBe(0);
    expect(joinReply.payload.readInt32LE(4)).toBe(0);
    expect(joinReply.payload.readInt32LE(8)).toBe(roomNo);

    guest.send(6018, i32(0));
    expect((await guest.nextPacket(8024)).payload.readInt32LE(0)).toBe(roomNo);
    await guest.nextPacket(6041);
    await guest.nextPacket(6033);
    expect((await guest.nextPacket(6017)).payload.readInt32LE(0)).toBe(0);
    const hostInGuestRoster = await guest.nextPacket(6017);
    const guestInGuestRoster = await guest.nextPacket(6017);
    expect(readCstr(hostInGuestRoster.payload.subarray(8, 23))).toBe("TestPlayer");
    expect(readCstr(guestInGuestRoster.payload.subarray(8, 23))).toBe("TestPlayer2");
    expect(guestInGuestRoster.payload.readInt32LE(4)).toBe(1);
    expect(guestInGuestRoster.payload.readInt32LE(23)).toBe(0);
    expect(guestInGuestRoster.payload.readInt32LE(146)).toBe(5);
    expect((await guest.nextPacket(6017)).payload.readInt32LE(0)).toBe(4);
    const hostSeesGuest = await host.nextPacket(6017);
    expect(hostSeesGuest.payload.readInt32LE(0)).toBe(1);
    expect(readCstr(hostSeesGuest.payload.subarray(8, 23))).toBe("TestPlayer2");

    guest.send(6020, i32(0));
    expect((await guest.nextPacket(6021)).payload.readInt32LE(0)).toBe(0);
    const moved = await host.nextPacket(6017);
    expect(moved.payload.readInt32LE(0)).toBe(2);
    expect(moved.payload.readInt32LE(4)).toBe(0);
    expect(moved.payload.readInt32LE(39)).toBe(1);
    const guestMoved = await guest.nextPacket(6017);
    expect(guestMoved.payload.readInt32LE(0)).toBe(2);
    expect(guestMoved.payload.readInt32LE(39)).toBe(1);

    guest.send(15301);
    expect((await host.nextPacket(6017)).payload.readInt32LE(27)).toBe(1);
    expect((await guest.nextPacket(6017)).payload.readInt32LE(27)).toBe(1);

    host.send(5001, make5001("room chat"));
    for (const client of [host, guest]) {
      const chat = await client.nextPacket(5002);
      expect(chat.payload.readInt32LE(0)).toBe(9);
      expect(readCstr(chat.payload.subarray(5, 20))).toBe("TestPlayer");
      expect(readCstr(chat.payload.subarray(24))).toBe("room chat");
    }

    host.send(8007, i32(0));
    expect((await host.nextPacket(4002)).payload.readInt32LE(0)).toBe(0);
    expect((await guest.nextPacket(6017)).payload.readInt32LE(0)).toBe(3);
    const newChief = await guest.nextPacket(6017);
    expect(newChief.payload.readInt32LE(0)).toBe(2);
    expect(newChief.payload.readInt32LE(23)).toBe(1);
    expect(server.activeRooms).toBe(1);

    // The same per-connection chat timestamp survives the Room -> Lobby stage transition.
    host.send(5001, make5001("lobby burst after room chat"));
    await expect(host.nextPacket(5002, 50)).rejects.toThrow("timed out waiting for packet");

    guest.send(8007, i32(0));
    expect((await guest.nextPacket(4002)).payload.readInt32LE(0)).toBe(0);
    expect((await host.nextPacket(8002)).payload.readInt32LE(0)).toBe(3);
    expect((await host.nextPacket(8002)).payload.readInt32LE(0)).toBe(4);
    expect(server.activeRooms).toBe(0);
  });

  test("counts room members against their configured channel load", async () => {
    const channels = DEFAULT_SERVER_CONFIG.channels.map((channel) => ({
      ...channel, maxLoad: channel.channelId === 1 ? 1 : channel.maxLoad,
    }));
    const server = new FreeStyleServer({
      host: "127.0.0.1", port: 0, dbPath: ":memory:", pbkdf2Iterations: 1000, channels,
    });
    servers.push(server);
    const address = await server.start();
    const host = await connectLobby(address.port, "capacity-room-host");
    host.send(8005, i32(1));
    const createReply = await host.nextPacket(8006);
    expect(createReply.payload.readInt32LE(4)).toBe(0);
    expect(server.activeRooms).toBe(1);
    expect(server.liveChannels()[0]?.curLoad).toBe(1);

    const nextLogin = await TcpTestClient.connectTo("127.0.0.1", address.port);
    clients.push(nextLogin);
    await nextLogin.handshake();
    nextLogin.send(1003, make1003("capacity-next-user", "secret"));
    expect((await nextLogin.nextPacket(1004)).payload.readInt32LE(0)).toBe(0);
    const enter = Buffer.alloc(21);
    enter.writeInt32LE(1, 0);
    nextLogin.send(6010, enter);
    expect((await nextLogin.nextPacket(6009)).payload.readInt32LE(0)).toBe(-1);
    expect(server.activeRooms).toBe(1);
    expect(server.liveChannels()[0]?.curLoad).toBe(1);
  });

  test("drops a disconnected room member and reclaims the room when its last member leaves", async () => {
    const server = new FreeStyleServer({ host: "127.0.0.1", port: 0, dbPath: ":memory:", pbkdf2Iterations: 1000 });
    servers.push(server);
    const address = await server.start();
    const host = await connectLobby(address.port, "disconnect-host");
    const guest = await connectLobby(address.port, "disconnect-guest");
    expect((await host.nextPacket(6017)).payload.readInt32LE(0)).toBe(1);

    host.send(8005, i32(1));
    const created = await host.nextPacket(8006);
    const roomNo = created.payload.readInt32LE(8);
    await guest.nextPacket(8002); // room upsert broadcast
    await guest.nextPacket(8002); // list end
    const join = Buffer.alloc(8);
    join.writeInt32LE(0, 0);
    join.writeInt32LE(roomNo, 4);
    guest.send(8005, join);
    expect((await guest.nextPacket(8006)).payload.readInt32LE(4)).toBe(0);
    expect(server.activeRooms).toBe(1);

    guest.close();
    expect((await host.nextPacket(6017)).payload.readInt32LE(0)).toBe(3);
    expect(server.activeRooms).toBe(1);
    host.send(4001, Buffer.alloc(8));
    expect((await host.nextPacket(4002)).payload.readInt32LE(0)).toBe(0);
    expect(server.activeRooms).toBe(0);
  });

  test("supports one-use Slot C redirect only after an authenticated redirect was armed", async () => {
    const server = new FreeStyleServer({ host: "127.0.0.1", port: 0, dbPath: ":memory:", pbkdf2Iterations: 1000 });
    servers.push(server);
    const address = await server.start();
    const channelClient = await TcpTestClient.connectTo("127.0.0.1", address.port);
    clients.push(channelClient);
    await channelClient.handshake();
    channelClient.send(1003, make1003("slot-c-user", "secret"));
    const login = await channelClient.nextPacket(1004);
    const token = readCstr(login.payload.subarray(4, 25));
    const ticket = readCstr(login.payload.subarray(63, 100));

    channelClient.send(9184, Buffer.concat([i32(0), i32(1)]));
    const redirect = await channelClient.nextPacket(9185);
    expect(redirect.payload.readInt32LE(0)).toBe(0);
    expect(redirect.payload.length).toBe(24);

    const slotC = await TcpTestClient.connectTo("127.0.0.1", address.port);
    clients.push(slotC);
    await slotC.handshake();
    slotC.send(1031, make1031("slot-c-user", ticket));
    expect((await slotC.nextPacket(1024)).payload.readInt32LE(0)).toBe(0);
    expect((await slotC.nextPacket(6017)).payload.readInt32LE(0)).toBe(1);

    const replay = await TcpTestClient.connectTo("127.0.0.1", address.port);
    clients.push(replay);
    await replay.handshake();
    replay.send(1031, make1031("slot-c-user", ticket));
    expect((await replay.nextPacket(1024)).payload.readInt32LE(0)).toBe(-1);
    expect(token).toMatch(/^[0-9A-F]{20}$/);
  });
});

function memoryConnection(peerIp: string): {
  connection: ClientConnection;
  sent: Array<{ pid: number; payload: Buffer }>;
  closed: () => boolean;
} {
  const sent: Array<{ pid: number; payload: Buffer }> = [];
  let isClosed = false;
  const state = {
    peerIp,
    account: null as unknown,
    sessionToken: null as string | null,
    stage: "connected",
    channelId: 1,
    room: null as unknown,
    send(pid: number, payload: Uint8Array = Buffer.alloc(0)): void {
      sent.push({ pid, payload: Buffer.from(payload) });
    },
    closeAfterFlush(): void { isClosed = true; },
    destroy(): void { isClosed = true; },
    bindAccount(account: unknown, sessionToken: string): void {
      this.account = account;
      this.sessionToken = sessionToken;
    },
  };
  return { connection: state as unknown as ClientConnection, sent, closed: () => isClosed };
}

async function connectLobby(port: number, account: string, channelId = 1): Promise<TcpTestClient> {
  const loginClient = await TcpTestClient.connectTo("127.0.0.1", port);
  clients.push(loginClient);
  await loginClient.handshake();
  loginClient.send(1003, make1003(account, "secret"));
  const login = await loginClient.nextPacket(1004);
  if (login.payload.readInt32LE(0) !== 0) throw new Error(`fresh login failed for ${account}`);
  const token = readCstr(login.payload.subarray(4, 25));
  const ticket = readCstr(login.payload.subarray(63, 100));
  loginClient.send(6010, i32(channelId));
  const redirect = await loginClient.nextPacket(6009);
  if (redirect.payload.readInt32LE(0) !== 0) throw new Error(`channel entry failed for ${account}`);

  const lobby = await TcpTestClient.connectTo("127.0.0.1", port);
  clients.push(lobby);
  await lobby.handshake();
  lobby.send(1003, make1003(account, "", { ticket, token }));
  if ((await lobby.nextPacket(1024)).payload.readInt32LE(0) !== 0) {
    throw new Error(`Slot B redirect failed for ${account}`);
  }
  await lobby.nextPacket(6017);
  return lobby;
}

function roomListRequest(mode: number, argument: number, direction: number): Buffer {
  const out = Buffer.alloc(12);
  out.writeInt32LE(mode, 0);
  out.writeInt32LE(argument, 4);
  out.writeInt32LE(direction, 8);
  return out;
}

function make1003(account: string, password: string, credentials: { ticket: string; token: string } = { ticket: "", token: "" }): Buffer {
  const payload = Buffer.alloc(246);
  writeCstr(account, 41).copy(payload, 0);
  writeCstr("TestPlayer", 15).copy(payload, 70);
  writeCstr(password, 33).copy(payload, 85);
  writeCstr(credentials.ticket, 37).copy(payload, 151);
  CLIENT_VERSION.copy(payload, 188);
  writeCstr("127.0.0.1", 16).copy(payload, 205);
  writeCstr(credentials.token, 21).copy(payload, 225);
  return payload;
}

function make15001(account: string): Buffer {
  const payload = Buffer.alloc(197);
  CLIENT_VERSION.copy(payload, 0);
  writeCstr(account, 41).copy(payload, 86);
  return payload;
}

function make1023(account: string, ticket: string, token: string): Buffer {
  const payload = Buffer.alloc(230);
  writeCstr(account, 41).copy(payload, 0);
  writeCstr("TestPlayer", 15).copy(payload, 70);
  writeCstr(ticket, 37).copy(payload, 151);
  CLIENT_VERSION.copy(payload, 188);
  writeCstr(token, 21).copy(payload, 209);
  return payload;
}

function make1031(account: string, ticket: string): Buffer {
  const payload = Buffer.alloc(172);
  writeCstr(account, 41).copy(payload, 4);
  writeCstr("TestPlayer", 15).copy(payload, 70);
  writeCstr(ticket, 37).copy(payload, 118);
  CLIENT_VERSION.copy(payload, 155);
  return payload;
}

function make5001(text: string): Buffer {
  const encoded = encodeCp950(text);
  const header = Buffer.alloc(8);
  header.writeInt32LE(0, 0);
  header.writeUInt32LE(encoded.length, 4);
  return Buffer.concat([header, encoded, Buffer.from([0])]);
}

function i32(value: number): Buffer { const out = Buffer.alloc(4); out.writeInt32LE(value, 0); return out; }
