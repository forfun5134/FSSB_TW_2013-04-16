/** Shared TCP test helpers: client byte queue, frame readers, handshake driver. */

import { ClientCodec } from "./clientCodec";
import { parsePkt11Payload } from "../../src/net/coder";

/** Async byte queue fed by the client socket's data callback. */
export class ByteQueue {
  private chunks: Uint8Array[] = [];
  private waiter: ((c: Uint8Array | null) => void) | null = null;
  closed = false;

  push(c: Uint8Array): void {
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w(c);
    } else {
      this.chunks.push(c);
    }
  }

  close(): void {
    this.closed = true;
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w(null);
    }
  }

  async read(): Promise<Uint8Array | null> {
    if (this.chunks.length > 0) return this.chunks.shift()!;
    if (this.closed) return null;
    return new Promise((res) => {
      this.waiter = res;
    });
  }
}

export class SocketReader {
  private buf: Uint8Array = new Uint8Array(0);

  constructor(private q: ByteQueue) {
    // pump: drain queue into buffer
    void (async () => {
      for (;;) {
        const chunk = await this.q.read();
        if (chunk === null) break;
        const merged = new Uint8Array(this.buf.length + chunk.length);
        merged.set(this.buf, 0);
        merged.set(chunk, this.buf.length);
        this.buf = merged;
      }
    })();
  }

  private async waitFor(pred: () => boolean, what: string, timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!pred()) {
      if (this.q.closed) throw new Error(`${what}: socket closed`);
      if (Date.now() > deadline) throw new Error(`${what}: timeout`);
      await Bun.sleep(3);
    }
  }

  /** Plaintext frame (handshake phase). */
  async readPlain(timeoutMs = 5000): Promise<{ op: number; payload: Uint8Array }> {
    await this.waitFor(
      () => this.buf.length >= 8 && this.buf.length >= 8 + (this.buf[6]! | (this.buf[7]! << 8)),
      "readPlain",
      timeoutMs,
    );
    const len = this.buf[6]! | (this.buf[7]! << 8);
    const op = this.buf[4]! | (this.buf[5]! << 8);
    const payload = this.buf.slice(8, 8 + len);
    this.buf = this.buf.slice(8 + len);
    return { op, payload };
  }

  /** Encrypted frame via client decode (docs/02 §4.2). Handles coalesced frames. */
  async readEncrypted(codec: ClientCodec, timeoutMs = 5000): Promise<{ op: number; payload: Uint8Array }> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (this.buf.length >= 8) {
        const len = codec.peekLen(this.buf);
        if (this.buf.length >= 8 + len) {
          const { op, payload } = codec.decodeS2C(this.buf.slice(0, 8 + len));
          this.buf = this.buf.slice(8 + len);
          return { op, payload };
        }
      }
      if (this.q.closed) throw new Error("readEncrypted: socket closed");
      if (Date.now() > deadline) throw new Error("readEncrypted: timeout");
      await Bun.sleep(3);
    }
  }
}

export interface TestClient {
  q: ByteQueue;
  reader: SocketReader;
  codec: ClientCodec;
  write(b: Uint8Array): number;
  end(): void;
}

/** Connect + run the docs/02 §2 handshake; returns a ready encrypted client. */
export async function connectAndHandshake(port: number): Promise<TestClient> {
  const q = new ByteQueue();
  const socket = await Bun.connect({
    hostname: "127.0.0.1",
    port,
    socket: {
      data(_s: unknown, data: Uint8Array) {
        q.push(data);
      },
      close() {
        q.close();
      },
      error() {
        q.close();
      },
    },
  });
  const reader = new SocketReader(q);
  const write = (b: Uint8Array) => socket.write(b);

  const pkt10 = new Uint8Array(8);
  pkt10[4] = 10;
  write(pkt10);
  const r11 = await reader.readPlain();
  if (r11.op !== 11 || r11.payload.length < 16) {
    throw new Error(`bad pkt11: op=${r11.op} len=${r11.payload.length}`);
  }
  const { skey, ckey } = parsePkt11Payload(r11.payload);
  const codec = new ClientCodec(skey, ckey);
  const pkt12 = new Uint8Array(8);
  pkt12[4] = 12;
  write(pkt12);

  return {
    q,
    reader,
    codec,
    write,
    end: () => socket.end(),
  };
}

/** Build a plaintext conn-A frame (client → server, pre-encode). */
export function plainFrame(op: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
  const out = new Uint8Array(8 + payload.length);
  out[4] = op & 0xff;
  out[5] = (op >>> 8) & 0xff;
  out[6] = payload.length & 0xff;
  out[7] = (payload.length >>> 8) & 0xff;
  out.set(payload, 8);
  return out;
}
