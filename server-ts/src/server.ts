import { createServer, type AddressInfo, type Server as NetServer, type Socket } from "node:net";
import { performance } from "node:perf_hooks";
import { AuthAttemptLimiter } from "./auth/rate-limiter.ts";
import { unicodeCaseFold } from "./unicode-casefold.ts";
import { readCstr, readI32 } from "./protocol/binary.ts";
import {
  build1004Channel,
  build1004Error,
  build1004Login,
  build1024,
  build15402,
  build20001,
  build5002,
  build6007Channels,
  build6009,
  build6082,
  build6122,
  build6135,
  build8498,
  build6100,
  build9185,
  build6017AddUser,
  build6017MarkDirty,
  build6017Remove,
  build6017Sweep,
  parse1031Request,
  parse15001Request,
  parse5001,
  parseLoginRequest,
  type ChannelInfo,
} from "./protocol/packets.ts";
import { AccountStore, type AccountRecord, type StoredCharacter } from "./storage/store.ts";
import {
  DEFAULT_SERVER_CONFIG,
  stripPythonWhitespace,
  validateServerConfig,
  type ServerConfig,
} from "./server-config.ts";
import { ClientConnection } from "./server/client-connection.ts";
import { isUnimplementedPythonAdminChatCommand, RoomService } from "./server/room-service.ts";
import type { AuthSession, PendingRedirect, RedirectSlot, RoomConnection } from "./server/types.ts";

export { ClientConnection } from "./server/client-connection.ts";
export { DEFAULT_SERVER_CONFIG } from "./server-config.ts";
export type { ServerConfig } from "./server-config.ts";

export interface StartedServerAddress {
  host: string;
  port: number;
}

export class FreeStyleServer {
  readonly config: ServerConfig;
  readonly store: AccountStore;
  private listener: NetServer | null = null;
  private readonly connections = new Set<ClientConnection>();
  private readonly online = new Map<string, ClientConnection>();
  private readonly sessionByToken = new Map<string, AuthSession>();
  private readonly sessionTokenByAccount = new Map<string, string>();
  private readonly redirects: PendingRedirect[] = [];
  private readonly authLimiter: AuthAttemptLimiter;
  private boundPort: number | null = null;
  private readonly roomService: RoomService;

  constructor(config: Partial<ServerConfig> = {}) {
    this.config = validateServerConfig({ ...DEFAULT_SERVER_CONFIG, ...config });
    this.store = new AccountStore(this.config.dbPath, { authKdfConcurrency: this.config.authKdfConcurrency });
    this.authLimiter = new AuthAttemptLimiter(this.config.authAttemptsPerMinute, this.config.authAttemptBurst);
    this.roomService = new RoomService(this, this.config);
  }

  get address(): StartedServerAddress | null {
    if (this.boundPort === null) return null;
    return { host: this.config.host, port: this.boundPort };
  }

  async start(): Promise<StartedServerAddress> {
    if (this.listener !== null) throw new Error("server is already started");
    this.store.open();
    this.store.ensureExistingStarterCharacters({
      autoCreateCharacter: this.config.autoCreateCharacter,
      initialBp: this.config.initialBp,
      initialSp: this.config.initialSp,
      defaultCharacterName: this.config.defaultCharacterName,
      defaultCharacterType: this.config.defaultCharacterType,
      defaultCharacterPosition: this.config.defaultCharacterPosition,
      defaultCharacterHeight: this.config.defaultCharacterHeight,
    });
    const listener = createServer({ allowHalfOpen: false }, (socket) => this.accept(socket));
    this.listener = listener;
    await new Promise<void>((resolveListen, rejectListen) => {
      const onError = (error: Error): void => { listener.off("listening", onListening); rejectListen(error); };
      const onListening = (): void => { listener.off("error", onError); resolveListen(); };
      listener.once("error", onError);
      listener.once("listening", onListening);
      listener.listen(this.config.port, this.config.host);
    });
    const address = listener.address();
    if (address === null || typeof address === "string") throw new Error("TCP listener has no IP address");
    this.boundPort = (address as AddressInfo).port;
    console.info(`FreeStyle TW TS server listening on ${this.config.host}:${this.boundPort} (auth=${this.config.authMode}, schema=v3)`);
    return { host: this.config.host, port: this.boundPort };
  }

  async stop(): Promise<void> {
    const listener = this.listener;
    this.listener = null;
    for (const connection of [...this.connections]) connection.destroy();
    if (listener !== null) {
      await new Promise<void>((resolveClose, rejectClose) => {
        listener.close((error) => error ? rejectClose(error) : resolveClose());
      });
    }
    this.store.close();
    this.boundPort = null;
  }

  get activeConnections(): number { return this.connections.size; }
  get activeRooms(): number { return this.roomService.activeRooms; }

  private accept(socket: Socket): void {
    if (this.connections.size >= this.config.maxTcpConnections) {
      socket.destroy();
      return;
    }
    socket.setNoDelay(true);
    const connection = new ClientConnection(this, socket);
    this.connections.add(connection);
  }

  connectionClosed(connection: ClientConnection): void {
    this.roomService.connectionClosed(connection);
    this.connections.delete(connection);
    const account = connection.account;
    if (account !== null) {
      const key = account.accountKey;
      if (connection.stage === "lobby" && this.online.get(key) === connection) {
        const character = account.characters[0];
        if (character !== undefined) this.broadcastLobby(account, build6017Remove(character.name), connection);
      }
      if (this.online.get(key) === connection) this.online.delete(key);
    }
  }

  bind(connection: ClientConnection, account: AccountRecord, sessionToken: string): void {
    const oldToken = this.sessionTokenByAccount.get(account.accountKey);
    if (oldToken !== undefined && oldToken !== sessionToken) this.sessionByToken.delete(oldToken);
    this.sessionTokenByAccount.set(account.accountKey, sessionToken);
    this.sessionByToken.set(sessionToken, { account, sessionToken });
    const oldConnection = this.online.get(account.accountKey);
    if (oldConnection !== undefined && oldConnection !== connection) oldConnection.destroy();
    this.online.set(account.accountKey, connection);
    connection.bindAccount(account, sessionToken);
  }

  authenticateSession(token: string, ticket: string, accountInput: string): AuthSession | null {
    if (!token) return null;
    const session = this.sessionByToken.get(token);
    if (session === undefined) return null;
    if (accountInput && unicodeCaseFold(accountInput) !== session.account.accountKey) return null;
    const current = this.store.getAccount(session.account.account);
    if (current === null || !ticket || current.ticket !== ticket) return null;
    if (current.banned) return null;
    session.account = current;
    return session;
  }

  liveChannels(): ChannelInfo[] {
    return this.config.channels.map((channel) => {
      const population = this.channelPopulation(channel.channelId);
      return { ...channel, curLoad: Math.min(population, channel.maxLoad) };
    });
  }

  channelPopulation(channelId: number): number {
    // Room members still occupy their channel even though they are no longer Lobby peers.
    // Game/shop stages do not exist in this incremental port yet.
    return [...this.online.values()].filter((connection) => connection.channelId === channelId
      && (connection.stage === "entering_channel" || connection.stage === "lobby"
        || connection.stage === "switching" || connection.stage === "room")).length;
  }

  lobbyPeers(channelId: number): ClientConnection[] {
    return [...this.online.values()].filter((connection) => connection.stage === "lobby" && connection.channelId === channelId);
  }

  broadcastLobby(account: AccountRecord, packet: Buffer, exclude?: RoomConnection): void {
    const channelId = this.online.get(account.accountKey)?.channelId;
    if (channelId === undefined) return;
    for (const peer of this.lobbyPeers(channelId)) {
      if (peer !== exclude) peer.send(6017, packet);
    }
  }

  armRedirect(connection: ClientConnection, slot: RedirectSlot, channelId: number): void {
    const account = connection.account;
    const token = connection.sessionToken;
    if (account === null || token === null) throw new Error("cannot arm redirect without an authenticated session");
    this.pruneRedirects();
    this.redirects.push({
      slot,
      accountKey: account.accountKey,
      account: account.account,
      peerIp: normalizePeerIp(connection.peerIp),
      channelId,
      ticket: account.ticket,
      sessionToken: token,
      expiresAt: Date.now() + 60_000,
    });
    while (this.redirects.length > 4096) this.redirects.shift();
  }

  consumeRedirect(input: {
    slot: RedirectSlot;
    peerIp: string;
    ticket: string;
    sessionToken?: string;
    accountInput?: string;
  }): PendingRedirect | null {
    this.pruneRedirects();
    const peerIp = normalizePeerIp(input.peerIp);
    const accountKey = input.accountInput ? unicodeCaseFold(input.accountInput) : "";
    const index = this.redirects.findIndex((redirect) => redirect.slot === input.slot
      && redirect.peerIp === peerIp
      && redirect.ticket === input.ticket
      && (input.sessionToken === undefined || redirect.sessionToken === input.sessionToken)
      && (!accountKey || redirect.accountKey === accountKey));
    if (index < 0) return null;
    return this.redirects.splice(index, 1)[0] ?? null;
  }

  async handlePacket(connection: ClientConnection, pid: number, payload: Buffer): Promise<void> {
    const account = connection.account;
    if (pid === 20000) { connection.send(20001, build20001()); return; }
    if (pid === 20002) { console.warn(`client error report from ${connection.peerIp} (${payload.length}B)`); return; }

    if (account === null) {
      if (pid === 1003 && connection.stage === "connected") return this.handle1003(connection, payload);
      if (pid === 1023 && connection.stage === "connected") return this.handle1023(connection, payload);
      if (pid === 1031 && connection.stage === "connected") return this.handle1031(connection, payload);
      if (pid === 15001 && connection.stage === "connected") return this.handle15001(connection, payload);
      // Close unauthenticated requests that would otherwise enter channel, lobby, shop, or room paths.
      console.warn(`unauthenticated PID ${pid} denied from ${connection.peerIp} (${payload.length}B)`);
      connection.closeAfterFlush();
      return;
    }

    if (pid === 3407) return; // Client-supplied MD5 metadata is not integrity verification.
    if (pid === 6134 && connection.stage === "channel_select") {
      const maxLevel = Math.max(1, ...account.characters.map((character) => character.level));
      connection.send(6135, build6135(account.characters.length, account.characters.length < 3 ? 1 : 0, maxLevel));
      connection.send(8498, build8498());
      return;
    }
    if (pid === 6099 && connection.stage === "channel_select") {
      const requestedSlot = payload.length >= 4 ? readI32(payload, 0) : -1;
      const slot = Math.max(0, requestedSlot + 1);
      const character = account.characters.find((candidate) => candidate.slot === slot) ?? null;
      connection.send(6100, build6100(requestedSlot, character, account.trophies));
      return;
    }
    if (pid === 6008 && connection.stage === "channel_select") {
      const tab = payload.length >= 4 ? readI32(payload, 0) : 0;
      connection.send(6007, build6007Channels(tab, this.liveChannels()));
      return;
    }
    if (pid === 15401 && connection.stage === "channel_select") { connection.send(15402, build15402(1)); return; }
    if (pid === 6010 && connection.stage === "channel_select") return this.handleEnterChannel(connection, payload);
    if (pid === 8740 && connection.stage === "channel_select") return;
    if (pid === 9184 && connection.stage === "channel_select") return this.handleEnterSlotC(connection, payload);
    if (pid === 6121 && connection.stage === "entering_channel") { connection.send(6122, build6122(1)); return; }
    if (pid === 6081 && connection.stage === "lobby") {
      this.leaveLobbyPresence(connection);
      connection.send(6082, build6082(1));
      connection.stage = "switching";
      connection.closeAfterFlush();
      return;
    }
    if (pid === 6016 && connection.stage === "lobby") { this.sendLobbyUsers(connection); return; }
    if (this.roomService.handlePacket(connection, pid, payload)) return;
    if (pid === 5001 && connection.stage === "lobby") return this.handleLobbyChat(connection, payload);
    console.info(`unhandled authenticated PID ${pid} stage=${connection.stage} (${payload.length}B)`);
  }

  private async handle1003(connection: ClientConnection, payload: Buffer): Promise<void> {
    let request;
    try { request = parseLoginRequest(1003, payload); }
    catch { connection.send(1004, build1004Error(-3)); connection.closeAfterFlush(); return; }
    if (this.config.strictVersion && !request.versionOk) {
      connection.send(1004, build1004Error(-11)); connection.closeAfterFlush(); return;
    }

    const ticket = readCstr(request.ticket37);
    if (request.sessionToken || ticket) {
      const redirect = this.consumeRedirect({
        slot: "B", peerIp: connection.peerIp, ticket, sessionToken: request.sessionToken,
        accountInput: request.accountInput,
      });
      if (redirect !== null) {
        const session = this.sessionByToken.get(redirect.sessionToken);
        const account = this.store.getAccount(redirect.account);
        if (session !== undefined && account !== null) {
          if (account.banned) {
            connection.send(1004, build1004Error(-50, account.banReason || "帳號已停權，請聯繫管理員。"));
            connection.closeAfterFlush();
            return;
          }
          this.bind(connection, account, redirect.sessionToken);
          connection.channelId = redirect.channelId;
          this.enterLobby(connection, account);
          return;
        }
      }
      const fallback = this.authenticateSession(request.sessionToken, ticket, request.accountInput);
      if (fallback !== null) {
        const previousChannel = this.online.get(fallback.account.accountKey)?.channelId ?? 1;
        this.bind(connection, fallback.account, fallback.sessionToken);
        connection.channelId = previousChannel;
        this.enterLobby(connection, fallback.account);
        return;
      }
    }
    return this.doFreshLogin(connection, request.accountInput, request.password, request.versionOk);
  }

  private async handle15001(connection: ClientConnection, payload: Buffer): Promise<void> {
    let request;
    try { request = parse15001Request(payload); }
    catch { connection.send(1004, build1004Error(-3)); connection.closeAfterFlush(); return; }
    if (this.config.strictVersion && !request.versionOk) {
      connection.send(1004, build1004Error(-11)); connection.closeAfterFlush(); return;
    }
    return this.doFreshLogin(connection, request.accountInput, request.password, request.versionOk);
  }

  private async handle1023(connection: ClientConnection, payload: Buffer): Promise<void> {
    let request;
    try { request = parseLoginRequest(1023, payload); }
    catch { connection.send(1004, build1004Error(-1)); connection.closeAfterFlush(); return; }
    if (this.config.strictVersion && !request.versionOk) {
      connection.send(1004, build1004Error(-11)); connection.closeAfterFlush(); return;
    }
    const ticket = readCstr(request.ticket37);
    const knownSession = this.sessionByToken.get(request.sessionToken);
    if (knownSession !== undefined) {
      const latest = this.store.getAccount(knownSession.account.account);
      const nameMatches = !request.accountInput || unicodeCaseFold(request.accountInput) === knownSession.account.accountKey;
      if (latest !== null && latest.ticket === ticket && nameMatches && latest.banned) {
        connection.send(1004, build1004Error(-50, latest.banReason || "帳號已停權，請聯繫管理員。"));
        connection.closeAfterFlush();
        return;
      }
    }
    const session = this.authenticateSession(request.sessionToken, ticket, request.accountInput);
    if (session === null) {
      connection.send(1004, build1004Error(-1)); connection.closeAfterFlush(); return;
    }
    this.bind(connection, session.account, session.sessionToken);
    connection.stage = "channel_select";
    connection.send(1004, build1004Channel());
  }

  private async handle1031(connection: ClientConnection, payload: Buffer): Promise<void> {
    let request;
    try { request = parse1031Request(payload); }
    catch { connection.send(1024, build1024(-1)); connection.closeAfterFlush(); return; }
    if (this.config.strictVersion && !request.versionOk) {
      connection.send(1024, build1024(-11)); connection.closeAfterFlush(); return;
    }
    const redirect = this.consumeRedirect({ slot: "C", peerIp: connection.peerIp, ticket: readCstr(request.ticket), accountInput: request.account });
    if (redirect === null) { connection.send(1024, build1024(-1)); connection.closeAfterFlush(); return; }
    const account = this.store.getAccount(redirect.account);
    if (account === null) { connection.send(1024, build1024(-1)); connection.closeAfterFlush(); return; }
    if (account.banned || account.characters.length === 0) {
      connection.send(1024, build1024(-3)); connection.closeAfterFlush(); return;
    }
    this.bind(connection, account, redirect.sessionToken);
    connection.channelId = redirect.channelId;
    this.enterLobby(connection, account);
  }

  private async doFreshLogin(connection: ClientConnection, name: string, password: string, versionOk: boolean): Promise<void> {
    if (this.config.strictVersion && !versionOk) {
      connection.send(1004, build1004Error(-11)); connection.closeAfterFlush(); return;
    }
    if (this.config.authMode === "open" && !isLoopback(connection.peerIp)
        && !this.config.allowRemoteOpenLogin) {
      console.warn(`remote open-mode fresh login denied from ${connection.peerIp}`);
      connection.send(1004, build1004Error(-3)); connection.closeAfterFlush(); return;
    }
    if (!this.authLimiter.allow(connection.peerIp)) {
      connection.send(1004, build1004Error(-3)); connection.closeAfterFlush(); return;
    }
    const result = await this.store.authenticateFresh(name, password, {
      mode: this.config.authMode,
      iterations: this.config.pbkdf2Iterations,
      autoCreateCharacter: this.config.autoCreateCharacter,
      initialBp: this.config.initialBp,
      initialSp: this.config.initialSp,
      defaultCharacterName: this.config.defaultCharacterName,
      defaultCharacterType: this.config.defaultCharacterType,
      defaultCharacterPosition: this.config.defaultCharacterPosition,
      defaultCharacterHeight: this.config.defaultCharacterHeight,
    });
    if (!result.ok) {
      connection.send(1004, build1004Error(result.code, result.message));
      connection.closeAfterFlush();
      return;
    }
    this.bind(connection, result.account, result.sessionToken);
    connection.stage = "channel_select";
    connection.send(1004, build1004Login(result.sessionToken, result.account, this.liveChannels()));
  }

  private async handleEnterChannel(connection: ClientConnection, payload: Buffer): Promise<void> {
    const priorAccount = connection.account;
    if (priorAccount === null) return;
    const account = this.store.getAccount(priorAccount.account);
    if (account === null || account.banned) { connection.send(6009, build6009(-2)); return; }
    connection.bindAccount(account, connection.sessionToken ?? "");
    const channelId = payload.length >= 4 ? readI32(payload, 0) : 0;
    const channel = this.config.channels.find((item) => item.channelId === channelId);
    const character = account.characters.find((item) => item.slot === Math.max(0, account.selectedChar)) ?? account.characters[0];
    if (character === undefined || account.banned) { connection.send(6009, build6009(-2)); return; }
    if (channel === undefined) { connection.send(6009, build6009(-2)); return; }
    if (channel.isOpen === 0) { connection.send(6009, build6009(-30)); return; }
    const population = this.channelPopulation(channelId);
    if (population >= channel.maxLoad) { connection.send(6009, build6009(-1)); return; }
    if (character.level < channel.minLevel || character.level > channel.maxLevel) { connection.send(6009, build6009(-23)); return; }
    connection.channelId = channelId;
    connection.stage = "entering_channel";
    this.armRedirect(connection, "B", channelId);
    connection.send(6009, build6009(0, this.config.advertiseIp, this.redirectPort, character.name));
  }

  private handleEnterSlotC(connection: ClientConnection, payload: Buffer): void {
    const account = connection.account;
    if (account === null || account.banned || account.characters.length === 0) {
      connection.send(9185, build9185(-1));
      return;
    }
    if (payload.length >= 8) {
      const requestedChannel = payload.readUInt32LE(4);
      if (requestedChannel !== 0 && this.config.channels.some((channel) => channel.channelId === requestedChannel)) {
        connection.channelId = requestedChannel;
      }
    }
    this.armRedirect(connection, "C", connection.channelId || 1);
    connection.send(9185, build9185(0, this.config.advertiseIp, this.redirectPort));
  }

  private enterLobby(connection: ClientConnection, account: AccountRecord): void {
    const character = account.characters.find((candidate) => candidate.slot === Math.max(0, account.selectedChar)) ?? account.characters[0];
    if (character === undefined) {
      connection.send(1024, build1024(-3)); connection.closeAfterFlush(); return;
    }
    connection.stage = "lobby";
    connection.send(1024, build1024(0));
    this.sendLobbyUsers(connection, false, true);
  }

  sendLobbyUsers(connection: RoomConnection, sync = false, announce = false): void {
    const account = connection.account;
    if (account === null) { connection.send(6017, build6017Sweep()); return; }
    const character = account.characters.find((candidate) => candidate.slot === Math.max(0, account.selectedChar)) ?? account.characters[0];
    if (character === undefined) { connection.send(6017, build6017Sweep()); return; }
    const peers = this.lobbyPeers(connection.channelId);
    if (sync) {
      connection.send(6017, build6017MarkDirty());
      for (const peer of peers) {
        const peerAccount = peer.account;
        const peerChar = peerAccount?.characters.find((candidate) => candidate.slot === Math.max(0, peerAccount.selectedChar)) ?? peerAccount?.characters[0];
        if (peerAccount !== null && peerAccount !== undefined && peerChar !== undefined) {
          connection.send(6017, build6017AddUser(peerAccount.uid, peerChar));
        }
      }
      connection.send(6017, build6017Sweep());
      return;
    }
    if (announce) {
      for (const peer of peers) {
        if (peer === connection) continue;
        const peerAccount = peer.account;
        const peerChar = peerAccount?.characters.find((candidate) => candidate.slot === Math.max(0, peerAccount.selectedChar)) ?? peerAccount?.characters[0];
        if (peerAccount !== null && peerAccount !== undefined && peerChar !== undefined) {
          connection.send(6017, build6017AddUser(peerAccount.uid, peerChar));
        }
      }
      const selfPacket = build6017AddUser(account.uid, character);
      for (const peer of peers) peer.send(6017, selfPacket);
      return;
    }
    connection.send(6017, build6017AddUser(account.uid, character));
  }

  private leaveLobbyPresence(connection: ClientConnection): void {
    const account = connection.account;
    if (account === null || this.online.get(account.accountKey) !== connection) return;
    const character = account.characters.find((candidate) => candidate.slot === Math.max(0, account.selectedChar)) ?? account.characters[0];
    if (character !== undefined) this.broadcastLobby(account, build6017Remove(character.name), connection);
  }

  private handleLobbyChat(connection: ClientConnection, payload: Buffer): void {
    const account = connection.account;
    if (account === null) return;
    let parsed;
    try { parsed = parse5001(payload); } catch { return; }
    if (parsed.layout !== "text" || !stripPythonWhitespace(parsed.text) || parsed.chatType === 3) return;
    if (parsed.chatType !== 0 && parsed.chatType !== 12) return;
    // Match Python's exact command-token boundary without executing the admin command suite.
    if (isUnimplementedPythonAdminChatCommand(parsed.text)) return;
    const minimum = this.config.chatMinIntervalMs;
    if (minimum > 0) {
      const now = performance.now();
      if (now - connection.lastChatAt < minimum) return;
      connection.lastChatAt = now;
    }
    const character = account.characters.find((candidate) => candidate.slot === Math.max(0, account.selectedChar)) ?? account.characters[0];
    if (character === undefined) return;
    const message = build5002(0, character.name, parsed.text, account.isGm);
    for (const peer of this.lobbyPeers(connection.channelId)) peer.send(5002, message);
  }

  private redirectPortValue(): number {
    return this.config.redirectPort ?? this.boundPort ?? this.config.port;
  }

  private pruneRedirects(): void {
    const now = Date.now();
    for (let index = this.redirects.length - 1; index >= 0; index -= 1) {
      if (this.redirects[index]!.expiresAt <= now) this.redirects.splice(index, 1);
    }
  }

  private get redirectPort(): number { return this.redirectPortValue(); }
}

function normalizePeerIp(peerIp: string): string {
  return peerIp.startsWith("::ffff:") ? peerIp.slice(7) : peerIp;
}

function isLoopback(peerIp: string): boolean {
  const value = normalizePeerIp(peerIp);
  return value === "127.0.0.1" || value === "::1" || value === "localhost";
}
