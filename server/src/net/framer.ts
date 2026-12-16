/**
 * Frame layer — docs/02-transport.md §1.
 *
 * Wire frame: [u32 0][u16 op LE][u16 len LE][len bytes payload].
 * The framer only assembles/splits; protection (encode/decode) is applied
 * by net/coder.ts around the whole frame.
 */

export const FRAME_HEADER_SIZE = 8;
/** Max payload for inner-carrying channels (docs/02 §1). */
export const MAX_PAYLOAD = 0x4000;

export interface Frame {
  op: number;
  payload: Uint8Array;
}

/** Build a plaintext frame (pre-coder). */
export function buildFrame(op: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
  if (payload.length > MAX_PAYLOAD) {
    throw new Error(`payload ${payload.length} exceeds max ${MAX_PAYLOAD}`);
  }
  const out = new Uint8Array(FRAME_HEADER_SIZE + payload.length);
  out[4] = op & 0xff;
  out[5] = (op >>> 8) & 0xff;
  out[6] = payload.length & 0xff;
  out[7] = (payload.length >>> 8) & 0xff;
  out.set(payload, FRAME_HEADER_SIZE);
  return out;
}

/**
 * Streaming frame extractor. Feed raw socket chunks; take complete frames.
 * Works on plaintext frames (handshake phase) AND on frames whose header is
 * already decoded — callers decode the8-byte header first in the encrypted
 * phase, so this reader is used in two modes:
 *  - plain: header readable directly;
 *  - cipher: caller pre-decodes using RxState on a raw copy (see connection.ts).
 */
export class FrameReader {
  private buf = new Uint8Array(0);

  push(chunk: Uint8Array): void {
    if (chunk.length === 0) return;
    const merged = new Uint8Array(this.buf.length + chunk.length);
    merged.set(this.buf, 0);
    merged.set(chunk, this.buf.length);
    this.buf = merged;
  }

  /** Extract the next complete plaintext frame, or null if more data needed. */
  next(): Frame | null {
    if (this.buf.length < FRAME_HEADER_SIZE) return null;
    const len = this.buf[6]! | (this.buf[7]! << 8);
    if (len > MAX_PAYLOAD) {
      throw new Error(`frame payload ${len} exceeds max ${MAX_PAYLOAD}`);
    }
    const total = FRAME_HEADER_SIZE + len;
    if (this.buf.length < total) return null;
    const frame = this.buf.subarray(0, total);
    const payload = frame.slice(FRAME_HEADER_SIZE);
    const op = frame[4]! | (frame[5]! << 8);
    this.buf = this.buf.slice(total);
    return { op, payload };
  }

  get pending(): number {
    return this.buf.length;
  }

  reset(): void {
    this.buf = new Uint8Array(0);
  }
}

/** Read the plaintext (or raw) header fields of a full frame buffer. */
export function peekHeader(frame: Uint8Array): { op: number; len: number } {
  if (frame.length < FRAME_HEADER_SIZE) throw new Error("frame too short");
  return {
    op: frame[4]! | (frame[5]! << 8),
    len: frame[6]! | (frame[7]! << 8),
  };
}
