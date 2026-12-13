const MASK32 = 0xffff_ffff;
export const SKEY_XOR = 0x453d53f9;
export const CKEY_XOR = 0x177dd912;
export const TCP_HEADER_BYTES = 8;

interface DirectionState {
  x: number;
  k8: number;
  k16: number;
  k8b: number;
  k32: number;
  s8: number;
  s16: number;
  s8b: number;
  s32: number;
  seq: number;
}

export interface FrameHeader {
  pid: number;
  length: number;
  tag: number;
}

function makeDirections(skeyInput: number, ckeyInput: number): { c2s: DirectionState; s2c: DirectionState } {
  const skey = skeyInput >>> 0;
  const ckey = ckeyInput >>> 0;
  const x = (skey ^ ckey) >>> 0;
  const a = (x ^ 0xaaaaaaaa) >>> 0;
  const b = (x ^ 0x55555555) >>> 0;
  return {
    c2s: {
      x,
      k8: (a >>> 5) & 0xff,
      k16: (a >>> 9) & 0xffff,
      k8b: (a >>> 17) & 0xff,
      k32: ((a << 11) | (ckey >>> 21)) >>> 0,
      s8: 5,
      s16: 1,
      s8b: 9,
      s32: 1023,
      seq: ((x & 0xfff) ^ 0xccc) >>> 0,
    },
    s2c: {
      x,
      k8: (b >>> 3) & 0xff,
      k16: (b >>> 7) & 0xffff,
      k8b: (b >>> 2) & 0xff,
      k32: ((b << 27) | (skey >>> 5)) >>> 0,
      s8: 31,
      s16: 12,
      s8b: 3,
      s32: 11,
      seq: x & 0xfff,
    },
  };
}

function advance(state: DirectionState): void {
  state.k8 = (state.k8 + state.s8) & 0xff;
  state.s8 = (state.s8 + 1) & 0xff;
  state.k16 = (state.k16 + state.s16) & 0xffff;
  state.s16 = (state.s16 + 1) & 0xffff;
  state.k8b = (state.k8b + state.s8b) & 0xff;
  state.s8b = (state.s8b + 1) & 0xff;
  state.k32 = (state.k32 + state.s32) >>> 0;
  state.s32 = (state.s32 + 1) >>> 0;
}

function xorPayload(state: DirectionState, input: Uint8Array): Buffer {
  const out = Buffer.from(input);
  const n4 = out.length & ~3;
  for (let i = 0; i < n4; i += 4) {
    out[i] ^= state.k32 & 0xff;
    out[i + 1] ^= (state.k32 >>> 8) & 0xff;
    out[i + 2] ^= (state.k32 >>> 16) & 0xff;
    out[i + 3] ^= (state.k32 >>> 24) & 0xff;
  }
  switch (out.length - n4) {
    case 1:
      out[n4] ^= state.k8;
      break;
    case 2:
      out[n4] ^= state.k16 & 0xff;
      out[n4 + 1] ^= (state.k16 >>> 8) & 0xff;
      break;
    case 3:
      out[n4] ^= state.k16 & 0xff;
      out[n4 + 1] ^= (state.k16 >>> 8) & 0xff;
      out[n4 + 2] ^= state.k8b;
      break;
  }
  return out;
}

function nextTag(state: DirectionState): number {
  state.seq = (state.seq + 1) >>> 0;
  return (state.seq ^ state.x) >>> 0;
}

export function encodePlain(pid: number, payload: Uint8Array = Buffer.alloc(0)): Buffer {
  if (payload.byteLength > 0xffff) throw new RangeError("plain payload exceeds u16 length");
  const header = Buffer.alloc(TCP_HEADER_BYTES);
  header.writeUInt32LE(0, 0);
  header.writeUInt16LE(pid & 0xffff, 4);
  header.writeUInt16LE(payload.byteLength, 6);
  return Buffer.concat([header, Buffer.from(payload)]);
}

export function decodePlainHeader(headerInput: Uint8Array): { pid: number; length: number } {
  if (headerInput.byteLength < TCP_HEADER_BYTES) throw new RangeError("short plaintext header");
  const header = Buffer.from(headerInput.buffer, headerInput.byteOffset, headerInput.byteLength);
  if (header.readUInt32LE(0) !== 0) throw new Error("invalid plaintext header prefix");
  return { pid: header.readUInt16LE(4), length: header.readUInt16LE(6) };
}

export function buildHandshake11(serverRand: number, clientRand: number): Buffer {
  const payload = Buffer.alloc(16);
  payload.writeUInt32LE((serverRand ^ SKEY_XOR) >>> 0, 3);
  payload.writeUInt32LE((clientRand ^ CKEY_XOR) >>> 0, 7);
  return payload;
}

export function parseHandshake11(payload: Uint8Array): { skey: number; ckey: number } {
  if (payload.byteLength < 16) throw new RangeError("handshake 11 requires at least 16 payload bytes");
  const bytes = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
  return {
    skey: (bytes.readUInt32LE(3) ^ SKEY_XOR) >>> 0,
    ckey: (bytes.readUInt32LE(7) ^ CKEY_XOR) >>> 0,
  };
}

/** Exact, stateful port of the audited FreeStyle TW 2013-04-16 TCP packet codec. */
export class TCPPacketCoder {
  private readonly c2s: DirectionState;
  private readonly s2c: DirectionState;

  constructor(skey: number, ckey: number) {
    const directions = makeDirections(skey, ckey);
    this.c2s = directions.c2s;
    this.s2c = directions.s2c;
  }

  /** Peek an encrypted C->S header without consuming sequence/key state. */
  peekC2SHeader(headerInput: Uint8Array): FrameHeader {
    if (headerInput.byteLength < TCP_HEADER_BYTES) throw new RangeError("short C->S header");
    const w = Buffer.from(headerInput.buffer, headerInput.byteOffset, headerInput.byteLength);
    const tag = (w[0]! | (w[3]! << 8) | (w[2]! << 16) | (w[5]! << 24)) >>> 0;
    const pid = ((w[1]! | (w[6]! << 8)) ^ this.c2s.k16) & 0xffff;
    const length = ((w[7]! | (w[4]! << 8)) ^ this.c2s.k16) & 0xffff;
    return { pid, length, tag };
  }

  /** Peek an encrypted S->C header without consuming sequence/key state. */
  peekS2CHeader(headerInput: Uint8Array): FrameHeader {
    if (headerInput.byteLength < TCP_HEADER_BYTES) throw new RangeError("short S->C header");
    const w = Buffer.from(headerInput.buffer, headerInput.byteOffset, headerInput.byteLength);
    const tag = (w[3]! | (w[7]! << 8) | (w[1]! << 16) | (w[5]! << 24)) >>> 0;
    const pid = ((w[6]! | (w[0]! << 8)) ^ this.s2c.k16) & 0xffff;
    const length = ((w[2]! | (w[4]! << 8)) ^ this.s2c.k16) & 0xffff;
    return { pid, length, tag };
  }

  clientSend(pid: number, payload: Uint8Array = Buffer.alloc(0)): Buffer {
    return this.encode(this.c2s, pid, payload, false);
  }

  serverSend(pid: number, payload: Uint8Array = Buffer.alloc(0)): Buffer {
    return this.encode(this.s2c, pid, payload, true);
  }

  serverRecv(packet: Uint8Array): { pid: number; payload: Buffer } {
    return this.decode(this.c2s, packet, false);
  }

  clientRecv(packet: Uint8Array): { pid: number; payload: Buffer } {
    return this.decode(this.s2c, packet, true);
  }

  private encode(state: DirectionState, pid: number, payloadInput: Uint8Array, serverDirection: boolean): Buffer {
    if (payloadInput.byteLength > 0xffff) throw new RangeError("encrypted payload exceeds u16 length");
    const payload = Buffer.from(payloadInput);
    const tag = nextTag(state);
    const idEncoded = ((pid & 0xffff) ^ state.k16) & 0xffff;
    const lengthEncoded = (payload.length ^ state.k16) & 0xffff;
    const header = Buffer.alloc(TCP_HEADER_BYTES);
    if (serverDirection) {
      header[0] = idEncoded >>> 8;
      header[1] = tag >>> 16;
      header[2] = lengthEncoded & 0xff;
      header[3] = tag & 0xff;
      header[4] = lengthEncoded >>> 8;
      header[5] = tag >>> 24;
      header[6] = idEncoded & 0xff;
      header[7] = tag >>> 8;
    } else {
      header[0] = tag & 0xff;
      header[1] = idEncoded & 0xff;
      header[2] = tag >>> 16;
      header[3] = tag >>> 8;
      header[4] = lengthEncoded >>> 8;
      header[5] = tag >>> 24;
      header[6] = idEncoded >>> 8;
      header[7] = lengthEncoded & 0xff;
    }
    const body = xorPayload(state, payload);
    advance(state);
    return Buffer.concat([header, body]);
  }

  private decode(state: DirectionState, packetInput: Uint8Array, serverDirection: boolean): { pid: number; payload: Buffer } {
    if (packetInput.byteLength < TCP_HEADER_BYTES) throw new RangeError("short encrypted packet");
    const packet = Buffer.from(packetInput.buffer, packetInput.byteOffset, packetInput.byteLength);
    const header = serverDirection ? this.peekS2CHeader(packet.subarray(0, 8)) : this.peekC2SHeader(packet.subarray(0, 8));
    if (packet.length - TCP_HEADER_BYTES !== header.length) {
      throw new Error(`encrypted frame length mismatch: header=${header.length}, actual=${packet.length - TCP_HEADER_BYTES}`);
    }
    const tag = nextTag(state);
    if (tag !== header.tag) throw new Error(`encrypted check tag mismatch: expected=${tag.toString(16)}, got=${header.tag.toString(16)}`);
    const payload = xorPayload(state, packet.subarray(TCP_HEADER_BYTES));
    advance(state);
    return { pid: header.pid, payload };
  }
}
