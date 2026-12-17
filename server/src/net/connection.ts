/**
 * Per-socket connection pipeline — docs/02 §2 (handshake), §6 (heartbeat).
 *
 * States: wait10 (plain) → wait12 (plain) → ready (encrypted).
 * In `ready`, C2S frames are decoded with RxState (client-encode algorithm),
 * S2C frames are built with TxState (client-decode algorithm).
 */

import { Coder, buildPkt11Payload, parsePkt11Payload } from "./coder";
import { FRAME_HEADER_SIZE, MAX_PAYLOAD, buildFrame, peekHeader } from "./framer";

export type PacketHandler = (conn: Connection, op: number, body: Uint8Array) => void;

export interface ConnectionOptions {
  onPacket: PacketHandler;
  /** Called exactly once when the connection closes (any reason). */
  onClose?: (conn: Connection) => void;
  /** Send S2C 20000 heartbeat reply automatically (connection A). Default true. */
  heartbeat?: boolean;
  log?: (level: "debug" | "info" | "warn" | "error", msg: string) => void;
  /** Idle timeout ms (client drops at 120s; server symmetric). Default 120_000. */
  idleMs?: number;
  /** TCP listen port that accepted this connection (S2C 6009 code0
   *  reconnect-port source — profile+852; docs/09 6009). */
  listenPort?: number;
}

type Phase = "wait10" | "wait12" | "ready" | "closed";

function randomU32(): number {
  const b = new Uint8Array(4);
  crypto.getRandomValues(b);
  return (b[0]! | (b[1]! << 8) | (b[2]! << 16) | (b[3]! << 24)) >>> 0;
}

/** Minimal socket surface used by Connection (Bun TCPSocket or a test fake). */
export interface SocketLike {
  write(data: Uint8Array): number | Promise<number>;
  end(): void;
}

export class Connection {
  private phase: Phase = "wait10";
  private coder: Coder | null = null;
  private buf: Uint8Array = new Uint8Array(0);
  private readonly opts: Required<Pick<ConnectionOptions, "heartbeat" | "idleMs">> & ConnectionOptions;
  private lastRecv = Date.now();
  private idleTimer: ReturnType<typeof setInterval> | null = null;
  readonly remote: string;
  closed = false;
  /** Bound account (set by login / stage handshake handlers). */
  accountId?: number;
  /** Bound character (set by C2S 8036 create / 8038 announce / handshake). */
  charId?: number;
  charName?: string;
  /** Last requested channel-list tab (C2S 6008 u32) — echoed in 6007. */
  listTab?: number;
  /** Last NPC id from C2S 15013 — reused by the 15004 quest refresh. */
  questNpcId?: number;
  /** face_id selected via C2S 8043 — consumed by the C2S 6201 special create. */
  pendingSpecialFaceId?: number;
  /** Last C2S 8043 sub-op-0 echo fields (mode@27 → profile+6600, x@31 → this+484). */
  pendingSpecialMode?: number;
  pendingSpecialX?: number;
  /** Listen port that accepted this connection (S2C 6009 code0 port@35). */
  readonly listenPort?: number;

  constructor(
    private readonly socket: SocketLike,
    readonly id: number,
    options: ConnectionOptions,
  ) {
    this.opts = {
      heartbeat: options.heartbeat ?? true,
      idleMs: options.idleMs ?? 120_000,
      ...options,
    };
    this.listenPort = options.listenPort;
    this.remote = "conn#" + id;
    this.idleTimer = setInterval(() => {
      if (Date.now() - this.lastRecv > this.opts.idleMs) {
        this.log("warn", `${this.remote} idle timeout (${this.opts.idleMs}ms)`);
        this.close();
      }
    }, 10_000);
    this.idleTimer.unref?.();
  }

  private log(level: "debug" | "info" | "warn" | "error", msg: string): void {
    (this.opts.log ?? (() => {}))(level, msg);
  }

  /** Wire this from the transport (Bun listen socket "data" callback). */
  handleData(data: Uint8Array): void {
    if (this.closed) return;
    this.lastRecv = Date.now();
    this.buf = concat(this.buf, data);
    try {
      this.pump();
    } catch (err) {
      this.log("error", `${this.remote} protocol failure: ${String(err)}`);
      this.close();
    }
  }

  /** Wire from the transport "close" callback. */
  handleClose(): void {
    this.close();
  }

  /** Wire from the transport "error" callback. */
  handleError(err: unknown): void {
    this.log("error", `${this.remote} socket error: ${String(err)}`);
    this.close();
  }

  private pump(): void {
    for (;;) {
      if (this.buf.length < FRAME_HEADER_SIZE) return;

      if (this.phase === "ready") {
        // Encrypted: length is hidden in the header — peek with current k94.
        const rx = this.coder!.rx;
        const lenX = this.buf[4]! | (this.buf[7]! << 8);
        const len = (lenX ^ rx.k94) & 0xffff;
        if (len > MAX_PAYLOAD) throw new Error(`encrypted len ${len} exceeds max`);
        const total = FRAME_HEADER_SIZE + len;
        if (this.buf.length < total) return;
        const frame = this.buf.slice(0, total);
        this.buf = this.buf.slice(total);
        const { op, len: bodyLen } = this.coder!.decodeFrame(frame);
        if (frame.length !== FRAME_HEADER_SIZE + bodyLen) throw new Error("decoded length mismatch");
        this.dispatch(op, frame.slice(FRAME_HEADER_SIZE));
        continue;
      }

      // Plaintext phases
      const { op, len } = peekHeader(this.buf);
      if (len > MAX_PAYLOAD) throw new Error(`plain len ${len} exceeds max`);
      const total = FRAME_HEADER_SIZE + len;
      if (this.buf.length < total) return;
      const frame = this.buf.slice(0, total);
      this.buf = this.buf.slice(total);

      if (this.phase === "wait10") {
        if (op !== 10 || len !== 0) throw new Error(`expected pkt10 (op=10,len=0), got op=${op},len=${len}`);
        // Choose per-connection keys, reply pkt11 PLAIN immediately.
        const skey = randomU32();
        const ckey = randomU32();
        this.coder = new Coder(skey, ckey);
        const pkt11 = buildFrame(11, buildPkt11Payload(skey, ckey));
        void this.rawWrite(pkt11);
        this.phase = "wait12";
        this.log("debug", `${this.remote} handshake: pkt10 ok → pkt11 sent (K=${(skey ^ ckey) >>> 0})`);
        continue;
      }

      if (this.phase === "wait12") {
        if (op !== 12 || len !== 0) throw new Error(`expected pkt12 (op=12,len=0), got op=${op},len=${len}`);
        this.phase = "ready";
        this.log("info", `${this.remote} handshake complete — encrypted`);
        continue;
      }
      throw new Error(`unexpected packet op=${op} in phase ${this.phase}`);
    }
  }

  private dispatch(op: number, body: Uint8Array): void {
    if (op === 32118) {
      // Auxiliary error frame (docs/02 §5) — tolerate/ignore.
      this.log("debug", `${this.remote} ignoring aux frame 32118 (${body.length}B)`);
      return;
    }
    if (op === 20000 && this.opts.heartbeat) {
      // Reply S2C 20000 with tickstamp at +156 (docs/08 §3).
      const payload = new Uint8Array(160);
      const tick = Date.now() >>> 0;
      payload[156] = tick & 0xff;
      payload[157] = (tick >>> 8) & 0xff;
      payload[158] = (tick >>> 16) & 0xff;
      payload[159] = (tick >>> 24) & 0xff;
      this.send(20000, payload);
      return;
    }
    this.opts.onPacket(this, op, body);
  }

  /** Send a packet (encrypted when handshake done, plain before). */
  send(op: number, payload: Uint8Array = new Uint8Array(0)): void {
    if (this.closed) return;
    if (this.phase === "ready") {
      const wire = this.coder!.encodeFrame(op, payload);
      void this.rawWrite(wire);
    } else {
      void this.rawWrite(buildFrame(op, payload));
    }
  }

  private rawWrite(data: Uint8Array): number | Promise<number> {
    if (this.closed) return 0;
    try {
      return this.socket.write(data);
    } catch (err) {
      this.log("error", `${this.remote} write failed: ${String(err)}`);
      this.close();
      return 0;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.phase = "closed";
    if (this.idleTimer) clearInterval(this.idleTimer);
    try {
      this.socket.end();
    } catch {
      /* already ended */
    }
    try {
      this.opts.onClose?.(this);
    } catch {
      /* handler errors must not break teardown */
    }
  }

  get isReady(): boolean {
    return this.phase === "ready";
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b.slice();
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export { parsePkt11Payload };
