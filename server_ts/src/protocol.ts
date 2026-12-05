/**
 * Wire helpers and protocol constants for the FSSB TW 2013-04-16 server.
 *
 * Frame layout (encrypted mode is applied on top of this):
 *   +0..3  tag
 *   +4..5  id   (u16)
 *   +6..7  len  (u16)
 *   +8..   payload
 */

export const M32 = 0xffffffff;

export const MAX_ROOM_NAME_LENGTH = 32;
export const MAX_ROOM_PASS_LENGTH = 16;
export const MAX_ROOM_USERNUM = 8;
export const MAX_GAMEMODE_PARAM_NUM = 5;
export const MAX_USERID_LENGTH = 14;
export const MAX_IPADDRESS_LENGTH = 15;
export const MAX_CHANNELNAME_LENGTH = 40;
export const MAX_STAT_NUM = 14;
export const TEAM_INFO_SIZE = 128;
export const MAX_TEAM_NAME_LENGTH = 32;
export const MAX_TEAM_NUM = 2;
export const MAX_USERKEY_LENGTH = 32;
export const MAX_GAMEKEY_LENGTH = 16;
export const SIZEOF_GUIDACKMSG = 20;

/** Build an 8-byte plaintext header. */
export function plainHeader(pid: number, len: number): Uint8Array {
  const H = new Uint8Array(8);
  const dv = new DataView(H.buffer);
  dv.setUint16(4, pid & 0xffff, true);
  dv.setUint16(6, len & 0xffff, true);
  return H;
}

/** Parse a plaintext header (handshake phase). */
export function parsePlainHeader(H: Uint8Array): {
  pid: number;
  len: number;
} {
  const dv = new DataView(H.buffer, H.byteOffset, H.byteLength);
  return { pid: dv.getUint16(4, true), len: dv.getUint16(6, true) };
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export class Writer {
  private buf: number[] = [];

  i8(v: number): this {
    this.buf.push(v & 0xff);
    return this;
  }
  u8(v: number): this {
    this.buf.push(v & 0xff);
    return this;
  }
  i16(v: number): this {
    this.buf.push(v & 0xff, (v >> 8) & 0xff);
    return this;
  }
  u16(v: number): this {
    this.buf.push(v & 0xff, (v >> 8) & 0xff);
    return this;
  }
  i32(v: number): this {
    this.buf.push(
      v & 0xff,
      (v >> 8) & 0xff,
      (v >> 16) & 0xff,
      (v >>> 24) & 0xff,
    );
    return this;
  }
  /** Little-endian IEEE-754 single. */
  f32(v: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setFloat32(0, v, true);
    for (const x of b) this.buf.push(x);
    return this;
  }
  bytes(b: Uint8Array): this {
    for (const x of b) this.buf.push(x);
    return this;
  }
  str(s: string, size: number): this {
    const e = new TextEncoder().encode(s);
    for (let i = 0; i < size; i++) this.buf.push(i < e.length ? e[i]! : 0);
    return this;
  }
  zeros(n: number): this {
    for (let i = 0; i < n; i++) this.buf.push(0);
    return this;
  }
  toBytes(): Uint8Array {
    return new Uint8Array(this.buf);
  }
}

export class Reader {
  private dv: DataView;
  pos = 0;
  constructor(private buf: Uint8Array) {
    this.dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  i8(): number {
    return this.dv.getInt8(this.pos++);
  }
  u8(): number {
    return this.dv.getUint8(this.pos++);
  }
  i16(): number {
    const v = this.dv.getInt16(this.pos, true);
    this.pos += 2;
    return v;
  }
  u16(): number {
    const v = this.dv.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }
  i32(): number {
    const v = this.dv.getInt32(this.pos, true);
    this.pos += 4;
    return v;
  }
  u32(): number {
    const v = this.dv.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }
  f32(): number {
    const v = this.dv.getFloat32(this.pos, true);
    this.pos += 4;
    return v;
  }
  bytes(n: number): Uint8Array {
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  str(size: number): string {
    const raw = this.bytes(size);
    let end = raw.length;
    for (let i = 0; i < raw.length; i++) {
      if (raw[i] === 0) {
        end = i;
        break;
      }
    }
    return new TextDecoder().decode(raw.subarray(0, end));
  }
  get remaining(): number {
    return this.buf.length - this.pos;
  }
}

export function hex(b: Uint8Array, max = 32): string {
  const n = Math.min(b.length, max);
  let s = '';
  for (let i = 0; i < n; i++) s += b[i]!.toString(16).padStart(2, '0');
  return b.length > max ? s + '…' : s;
}
