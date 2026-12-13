import { randomBytes } from "node:crypto";
import type { Socket } from "node:net";
import type { ServerConfig } from "../server-config.ts";
import { decodePlainHeader, encodePlain, buildHandshake11, TCPPacketCoder, TCP_HEADER_BYTES } from "../protocol/tcp-codec.ts";
import type { AccountRecord } from "../storage/store.ts";
import type { ConnectionStage, GameRoom } from "./types.ts";

export interface ConnectionOwner {
  readonly config: Pick<
    ServerConfig,
    "handshakeTimeoutMs" | "idleTimeoutMs" | "bodyTimeoutMs" | "maxC2SPayload"
  >;
  handlePacket(connection: ClientConnection, pid: number, payload: Buffer): Promise<void>;
  connectionClosed(connection: ClientConnection): void;
}

/** Owns one TCP socket, handshake, frame codec, timers, and packet-consumption loop. */
export class ClientConnection {
  readonly peerIp: string;
  account: AccountRecord | null = null;
  sessionToken: string | null = null;
  stage: ConnectionStage = "handshake";
  channelId = 1;
  room: GameRoom | null = null;
  lastChatAt = Number.NEGATIVE_INFINITY;

  private coder: TCPPacketCoder | null = null;
  private phase: "handshake10" | "handshake12" | "encrypted" = "handshake10";
  private pending = Buffer.alloc(0);
  private processing = false;
  private destroyed = false;
  private closeWhenFlushed = false;
  private handshakeTimer: ReturnType<typeof setTimeout> | null = null;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private bodyTimer: ReturnType<typeof setTimeout> | null = null;
  private handshakeSkey = 0;
  private handshakeCkey = 0;

  constructor(readonly server: ConnectionOwner, readonly socket: Socket) {
    this.peerIp = socket.remoteAddress ?? "?";
    this.handshakeTimer = setTimeout(() => this.destroy(), server.config.handshakeTimeoutMs);
    this.handshakeTimer.unref();
    socket.on("data", (chunk: Buffer) => this.onData(chunk));
    socket.on("error", (error) => {
      console.warn(`TCP socket error from ${this.peerIp}: ${error.message}`);
      this.destroy();
    });
    socket.on("close", () => this.onClosed());
  }

  bindAccount(account: AccountRecord, sessionToken: string): void {
    this.account = account;
    this.sessionToken = sessionToken;
  }

  send(pid: number, payload: Uint8Array = Buffer.alloc(0)): void {
    if (this.destroyed || !this.socket.writable) return;
    if (payload.byteLength > 8192) throw new RangeError(`S->C PID ${pid} payload exceeds client 8192-byte buffer`);
    if (this.coder === null) throw new Error(`cannot send encrypted PID ${pid} before TCP handshake`);
    this.socket.write(this.coder.serverSend(pid, payload));
  }

  closeAfterFlush(): void {
    if (this.destroyed) return;
    this.closeWhenFlushed = true;
    this.socket.end();
  }

  destroy(): void {
    if (this.destroyed) return;
    this.destroyed = true;
    this.clearTimers();
    this.socket.destroy();
    this.server.connectionClosed(this);
  }

  private onData(chunk: Buffer): void {
    if (this.destroyed || this.closeWhenFlushed) return;
    if (this.pending.length + chunk.length > 256 * 1024) {
      this.destroy();
      return;
    }
    this.pending = this.pending.length === 0 ? Buffer.from(chunk) : Buffer.concat([this.pending, chunk]);
    if (!this.processing) {
      this.processing = true;
      void this.consume().finally(() => { this.processing = false; });
    }
  }

  private async consume(): Promise<void> {
    try {
      while (!this.destroyed) {
        if (this.phase !== "encrypted") {
          if (this.pending.length < TCP_HEADER_BYTES) return;
          const header = this.pending.subarray(0, TCP_HEADER_BYTES);
          const { pid, length } = decodePlainHeader(header);
          this.pending = this.pending.subarray(TCP_HEADER_BYTES);
          if (length !== 0) throw new Error(`unexpected plaintext handshake payload length ${length}`);

          if (this.phase === "handshake10" && pid === 10) {
            const random = randomBytes(8);
            this.handshakeSkey = random.readUInt32LE(0);
            this.handshakeCkey = random.readUInt32LE(4);
            this.socket.write(encodePlain(11, buildHandshake11(this.handshakeSkey, this.handshakeCkey)));
            this.phase = "handshake12";
            continue;
          }
          if (this.phase === "handshake12" && pid === 12) {
            this.coder = new TCPPacketCoder(this.handshakeSkey, this.handshakeCkey);
            this.phase = "encrypted";
            this.stage = "connected";
            if (this.handshakeTimer !== null) clearTimeout(this.handshakeTimer);
            this.handshakeTimer = null;
            this.resetIdleTimer();
            continue;
          }
          throw new Error(`expected plaintext handshake ${this.phase === "handshake10" ? 10 : 12}, got ${pid}`);
        }

        if (this.pending.length < TCP_HEADER_BYTES) return;
        if (this.coder === null) throw new Error("encrypted connection has no packet coder");
        const header = this.coder.peekC2SHeader(this.pending.subarray(0, TCP_HEADER_BYTES));
        if (header.length > this.server.config.maxC2SPayload) {
          throw new Error(`C->S payload ${header.length} exceeds local limit`);
        }
        const frameLength = TCP_HEADER_BYTES + header.length;
        if (this.pending.length < frameLength) {
          this.startBodyTimer();
          return;
        }
        if (this.bodyTimer !== null) clearTimeout(this.bodyTimer);
        this.bodyTimer = null;

        const frame = this.pending.subarray(0, frameLength);
        this.pending = this.pending.subarray(frameLength);
        const packet = this.coder.serverRecv(frame);
        this.resetIdleTimer();
        await this.server.handlePacket(this, packet.pid, packet.payload);
        if (this.closeWhenFlushed) return;
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.warn(`closing malformed connection from ${this.peerIp}: ${message}`);
      this.destroy();
    }
  }

  private resetIdleTimer(): void {
    if (this.idleTimer !== null) clearTimeout(this.idleTimer);
    this.idleTimer = setTimeout(() => this.destroy(), this.server.config.idleTimeoutMs);
    this.idleTimer.unref();
  }

  private startBodyTimer(): void {
    if (this.bodyTimer !== null) return;
    this.bodyTimer = setTimeout(() => this.destroy(), this.server.config.bodyTimeoutMs);
    this.bodyTimer.unref();
  }

  private clearTimers(): void {
    if (this.handshakeTimer !== null) clearTimeout(this.handshakeTimer);
    if (this.idleTimer !== null) clearTimeout(this.idleTimer);
    if (this.bodyTimer !== null) clearTimeout(this.bodyTimer);
    this.handshakeTimer = null;
    this.idleTimer = null;
    this.bodyTimer = null;
  }

  private onClosed(): void {
    if (this.destroyed) return;
    this.destroyed = true;
    this.clearTimers();
    this.server.connectionClosed(this);
  }
}
