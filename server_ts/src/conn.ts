/**
 * Per-connection state: handshake, crypto and the packet dispatch loop.
 */
import { Coder, handshakePayload, parseHandshake } from './coder.ts';
import { packetInfo } from './ids.ts';
import { parsePlainHeader, plainHeader } from './protocol.ts';
import type { World } from './world.ts';
import { handle } from './handlers.ts';

export interface Conn {
  readonly id: number;
  readonly addr: string;
  world: World;
  coder: Coder;
  encrypted: boolean;
  userid: string;
  gameid: string;
  channel: number | null;
  /**
   * 6004 `C2S_CHANGE_LOBBY_REQ` selection.  A channel owns
   * `CHANNEL_LOBBY_NUM` lobbies; the emulator has one (`CHANNEL_LOBBY_ID`), so
   * this stays null until a client explicitly asks for lobby 0.
   */
  channelLobby: number | null;
  roomId: number | null;
  seq: number;
  /**
   * 7103 `C2S_SET_OPTION_REQ` bits, indexed by `iType`
   * (0 = invite, 1 = whisper, 2 = mail), 1 = enabled.  Mirrors
   * `CFSGameUser::m_bEnableOpt[OPTION_TYPE_*]`, which the constructor clears
   * with `memset(m_bEnableOpt, 0, sizeof(MAX_OPTION_LIST))` — i.e. **all off**
   * — and which `LoadGameOption` restores from `MAX_OPTION_LIST` bits.
   */
  options: Record<number, number>;
  alive: boolean;
  sendPacket(pid: number, payload: Uint8Array): void;
  /** Handle a plaintext frame (handshake phase). */
  handlePlain(pid: number, payload: Uint8Array): void;
}

export type Sock = {
  write(data: Uint8Array | string): void;
  end(): void;
  on(ev: 'data', cb: (d: Uint8Array) => void): void;
  on(ev: 'close' | 'error', cb: () => void): void;
  remoteAddress?: string;
};

export interface ConnOptions {
  id: number;
  sock: Sock;
  world: World;
  log?: (msg: string) => void;
}

const TEXT = new TextDecoder('latin1');

export class Connection implements Conn {
  readonly id: number;
  readonly addr: string;
  world: World;
  coder = new Coder();
  encrypted = false;
  userid = '';
  gameid = '';
  channel: number | null = null;
  channelLobby: number | null = null;
  roomId: number | null = null;
  seq = 0;
  options: Record<number, number> = { 0: 0, 1: 0, 2: 0 };
  alive = true;

  private sock: Sock;
  private buf: Uint8Array = new Uint8Array(0);
  private log: (msg: string) => void;

  constructor(opts: ConnOptions) {
    this.id = opts.id;
    this.addr = opts.sock.remoteAddress ?? '?';
    this.sock = opts.sock;
    this.world = opts.world;
    this.log = opts.log ?? ((m: string) => console.log(m));
  }

  start(): void {
    this.world.join(this);
    this.sock.on('data', (d) => this.onData(d));
    this.sock.on('close', () => this.shutdown());
    this.sock.on('error', () => this.shutdown());
  }

  private shutdown(): void {
    if (!this.alive) return;
    this.alive = false;
    this.world.leave(this);
    try {
      this.sock.end();
    } catch {
      /* ignore */
    }
  }

  private onData(d: Uint8Array): void {
    const merged = new Uint8Array(this.buf.length + d.length);
    merged.set(this.buf, 0);
    merged.set(d, this.buf.length);
    this.buf = merged;
    for (;;) {
      if (this.buf.length < 8) return;
      if (!this.encrypted) {
        const { pid, len } = parsePlainHeader(this.buf.subarray(0, 8));
        if (this.buf.length < 8 + len) return;
        const payload = this.buf.subarray(8, 8 + len);
        this.buf = this.buf.subarray(8 + len);
        try {
          this.handlePlain(pid, payload);
        } catch (e) {
          this.log(`[${this.addr}] error: ${(e as Error).message}`);
          this.shutdown();
          return;
        }
        continue;
      }
      // encrypted: length = (H[7] | H[4]<<8) ^ c2_key
      const c2 = this.coder.c2Key;
      const len = ((this.buf[7]! | (this.buf[4]! << 8)) ^ c2) & 0xffff;
      if (this.buf.length < 8 + len) return;
      const frame = this.buf.subarray(0, 8 + len);
      this.buf = this.buf.subarray(8 + len);
      try {
        const { pid, body } = this.coder.decodeCs(frame);
        this.dispatch(pid, body);
      } catch (e) {
        this.log(`[${this.addr}] error: ${(e as Error).message}`);
        this.shutdown();
        return;
      }
    }
  }

  private dispatch(pid: number, payload: Uint8Array): void {
    const info = packetInfo(pid);
    this.log(
      `[${this.addr}] <- ${pid} ${info?.name ?? ''} len=${payload.length}`,
    );
    handle(this, pid, payload);
  }

  sendPacket(pid: number, payload: Uint8Array): void {
    const frame = this.encrypted
      ? this.coder.encodeSc(pid, payload)
      : concat(plainHeader(pid, payload.length), payload);
    try {
      this.sock.write(frame);
    } catch {
      this.shutdown();
    }
  }

  handlePlain(pid: number, payload: Uint8Array): void {
    const info = packetInfo(pid);
    this.log(
      `[${this.addr}] <- ${pid} ${info?.name ?? ''} len=${payload.length} (plain)`,
    );
    if (pid === 10) {
      // 11: key exchange
      const skey = randomU32();
      const ckey = randomU32();
      this.coder.init(skey, ckey);
      this.log(`[${this.addr}] -> 11 KEY_EXCHANGE skey=${hex(skey)} ckey=${hex(ckey)}`);
      this.sendPacket(11, handshakePayload(skey, ckey));
      return;
    }
    if (pid === 12) {
      this.encrypted = true;
      this.log(`[${this.addr}] encryption enabled`);
      return;
    }
    this.log(`[${this.addr}] unexpected plaintext packet ${pid}`);
  }
}

function randomU32(): number {
  return Math.floor(Math.random() * 0x100000000) >>> 0;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function hex(v: number): string {
  return '0x' + (v >>> 0).toString(16).padStart(8, '0');
}

export { TEXT };
