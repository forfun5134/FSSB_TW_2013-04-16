/**
 * FreeStyle TW packet coder — TypeScript port of server/coder.py.
 *
 * Reverse-engineered from FreeStyleU_DEVM.exe:
 *   GenKey        (sub_C73420)
 *   GenClientKey  (sub_C73480)
 *   client send   (sub_C78BA0)  -- c*_key series
 *   client recv   (sub_C78740)  -- s*_key series
 *
 * The server is the mirror: decode C->S with the c*_key series and encode
 * S->C with the s*_key series.
 */

export const M32 = 0xffffffff;

/** handshake constants (sub_5C8D60) */
export const HS_SKEY_MASK = 0x453ab2f9; // 1161474809
export const HS_CKEY_MASK = 0x177eea12; // 394193426

const u32 = (v: number) => v >>> 0;

export class Coder {
  /** exe hard-coded constant (differs from official Encryption.h) */
  readonly s1 = 1942215;
  private readonly s3n = 25;
  private readonly s4n = 7;
  private readonly cShift1 = 5;
  private readonly cShift2 = 9;
  private readonly cShift3 = 17;
  private readonly cShift4 = 11;
  private readonly cShift5 = 21;
  private readonly sShift1 = 3;
  private readonly sShift2 = 7;
  private readonly sShift3 = 2;
  private readonly sShift4 = 27;
  private readonly sShift5 = 5;

  sKey = 0;
  cKey = 0;
  csKey = 0;
  key = 0;

  c1Key = 0;
  c2Key = 0;
  c3Key = 0;
  c4Key = 0;
  c1Inc = 5;
  c2Inc = 1;
  c3Inc = 9;
  c4Inc = 1023;

  s1Key = 0;
  s2Key = 0;
  s3Key = 0;
  s4Key = 0;
  s1Inc = 31;
  s2Inc = 12;
  s3Inc = 3;
  s4Inc = 11;

  sTag = 0;
  cTag = 0;

  init(skey: number, ckey: number): void {
    this.genKey(skey);
    this.genClientKey(ckey);
  }

  genKey(skey: number): void {
    this.sKey = u32(skey);
    const k = u32(this.s1 ^ this.sKey);
    this.key = u32((k >>> this.s4n) | (k << this.s3n));
  }

  genClientKey(ckey: number): void {
    this.cKey = u32(ckey);
    this.csKey = u32(this.cKey ^ this.sKey);
    const cTag = u32(this.csKey ^ 0xaaaaaaaa);
    const sTagRaw = u32(this.csKey ^ 0x55555555);

    this.c1Key = (cTag >>> this.cShift1) & 0xff;
    this.c2Key = (cTag >>> this.cShift2) & 0xffff;
    this.c3Key = (cTag >>> this.cShift3) & 0xff;
    this.c4Key = u32((cTag << this.cShift4) | (this.cKey >>> this.cShift5));

    this.s1Key = (sTagRaw >>> this.sShift1) & 0xff;
    this.s2Key = (sTagRaw >>> this.sShift2) & 0xffff;
    this.s3Key = (sTagRaw >>> this.sShift3) & 0xff;
    this.s4Key = u32((sTagRaw << this.sShift4) | (this.sKey >>> this.sShift5));

    const sTag = this.csKey & 0xfff;
    this.sTag = sTag;
    this.cTag = u32(sTag ^ 0x0ccc);
  }

  // ------------------------------------------------------------------
  // client -> server  (sub_C78BA0)
  // ------------------------------------------------------------------
  encodeCs(pid: number, payload: Uint8Array): Uint8Array {
    this.cTag = u32(this.cTag + 1);
    const tag = u32(this.csKey ^ this.cTag);
    const pidX = u32(pid ^ this.c2Key) & 0xffff;
    const lenX = u32(payload.length ^ this.c2Key) & 0xffff;

    const tb = new Uint8Array(4);
    new DataView(tb.buffer).setUint32(0, tag, true);

    const H = new Uint8Array(8);
    H[0] = tb[0]!;
    H[1] = pidX & 0xff;
    H[2] = tb[2]!;
    H[3] = tb[1]!;
    H[4] = (lenX >>> 8) & 0xff;
    H[5] = tb[3]!;
    H[6] = (pidX >>> 8) & 0xff;
    H[7] = lenX & 0xff;

    const body = xor(payload, this.c4Key, this.c2Key, this.c3Key, this.c1Key);
    this.bump(false);
    return concat(H, body);
  }

  decodeCs(buf: Uint8Array): { pid: number; body: Uint8Array } {
    const H = buf.subarray(0, 8);
    const tag =
      (H[0]! | (H[3]! << 8) | (H[2]! << 16) | (H[5]! << 24)) >>> 0;
    this.cTag = u32(this.cTag + 1);
    if (this.cTag !== u32(tag ^ this.csKey)) {
      throw new Error('CheckTag failed (C->S)');
    }
    const pid = (u32(H[1]! | (H[6]! << 8)) ^ this.c2Key) & 0xffff;
    const length = (u32(H[7]! | (H[4]! << 8)) ^ this.c2Key) & 0xffff;
    const body = xor(
      buf.subarray(8, 8 + length),
      this.c4Key,
      this.c2Key,
      this.c3Key,
      this.c1Key,
    );
    this.bump(false);
    return { pid, body };
  }

  // ------------------------------------------------------------------
  // server -> client  (inverse of sub_C78740)
  // ------------------------------------------------------------------
  encodeSc(pid: number, payload: Uint8Array): Uint8Array {
    this.sTag = u32(this.sTag + 1);
    const tag = u32(this.csKey ^ this.sTag);
    const tb = new Uint8Array(4);
    new DataView(tb.buffer).setUint32(0, tag, true);

    const H = new Uint8Array(8);
    H[3] = tb[0]!;
    H[7] = tb[1]!;
    H[1] = tb[2]!;
    H[5] = tb[3]!;
    H[6] = (pid & 0xff) ^ (this.s2Key & 0xff);
    H[0] = ((pid >>> 8) & 0xff) ^ ((this.s2Key >>> 8) & 0xff);
    H[2] = (payload.length & 0xff) ^ (this.s2Key & 0xff);
    H[4] = ((payload.length >>> 8) & 0xff) ^ ((this.s2Key >>> 8) & 0xff);

    const body = xor(payload, this.s4Key, this.s2Key, this.s3Key, this.s1Key);
    this.bump(true);
    return concat(H, body);
  }

  decodeSc(buf: Uint8Array): { pid: number; body: Uint8Array } {
    const H = buf.subarray(0, 8);
    const length = (u32(H[2]! | (H[4]! << 8)) ^ this.s2Key) & 0xffff;
    const tag =
      (H[3]! | (H[7]! << 8) | (H[1]! << 16) | (H[5]! << 24)) >>> 0;
    this.sTag = u32(this.sTag + 1);
    if (this.sTag !== u32(tag ^ this.csKey)) {
      throw new Error('CheckTag failed (S->C)');
    }
    const pid = (u32(H[6]! | (H[0]! << 8)) ^ this.s2Key) & 0xffff;
    const body = xor(
      buf.subarray(8, 8 + length),
      this.s4Key,
      this.s2Key,
      this.s3Key,
      this.s1Key,
    );
    this.bump(true);
    return { pid, body };
  }

  private bump(serverDirection: boolean): void {
    if (serverDirection) {
      this.s1Key = u32(this.s1Key + this.s1Inc) & 0xff;
      this.s1Inc = u32(this.s1Inc + 1) & 0xff;
      this.s2Key = u32(this.s2Key + this.s2Inc) & 0xffff;
      this.s2Inc = u32(this.s2Inc + 1) & 0xffff;
      this.s3Key = u32(this.s3Key + this.s3Inc) & 0xff;
      this.s3Inc = u32(this.s3Inc + 1) & 0xff;
      this.s4Key = u32(this.s4Key + this.s4Inc);
      this.s4Inc = u32(this.s4Inc + 1);
    } else {
      this.c1Key = u32(this.c1Key + this.c1Inc) & 0xff;
      this.c1Inc = u32(this.c1Inc + 1) & 0xff;
      this.c2Key = u32(this.c2Key + this.c2Inc) & 0xffff;
      this.c2Inc = u32(this.c2Inc + 1) & 0xffff;
      this.c3Key = u32(this.c3Key + this.c3Inc) & 0xff;
      this.c3Inc = u32(this.c3Inc + 1) & 0xff;
      this.c4Key = u32(this.c4Key + this.c4Inc);
      this.c4Inc = u32(this.c4Inc + 1);
    }
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function xor(
  data: Uint8Array,
  k4: number,
  k2: number,
  k3: number,
  k1: number,
): Uint8Array {
  const b = new Uint8Array(data);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let n = b.length;
  let i = 0;
  while (n >= 8) {
    for (const off of [0, 4]) {
      dv.setUint32(i + off, u32(dv.getUint32(i + off, true) ^ k4), true);
    }
    i += 8;
    n -= 8;
  }
  if (n >= 4) {
    dv.setUint32(i, u32(dv.getUint32(i, true) ^ k4), true);
    i += 4;
    n -= 4;
  }
  if (n === 3) {
    dv.setUint16(i, u32(dv.getUint16(i, true) ^ k2) & 0xffff, true);
    b[i + 2] = (b[i + 2]! ^ (k3 & 0xff)) & 0xff;
  } else if (n === 2) {
    dv.setUint16(i, u32(dv.getUint16(i, true) ^ k2) & 0xffff, true);
  } else if (n === 1) {
    b[i] = (b[i]! ^ (k1 & 0xff)) & 0xff;
  }
  return b;
}

/** Build the payload of packet 11 (key exchange). */
export function handshakePayload(
  skey: number,
  ckey: number,
  length = 16,
): Uint8Array {
  const p = new Uint8Array(length);
  const dv = new DataView(p.buffer);
  dv.setUint32(3, u32(u32(skey) ^ HS_SKEY_MASK), true);
  dv.setUint32(7, u32(u32(ckey) ^ HS_CKEY_MASK), true);
  return p;
}

/** Client side: recover (skey, ckey) from packet 11. */
export function parseHandshake(payload: Uint8Array): {
  skey: number;
  ckey: number;
} {
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const skey = u32(dv.getUint32(3, true) ^ HS_SKEY_MASK);
  const ckey = u32(dv.getUint32(7, true) ^ HS_CKEY_MASK);
  return { skey, ckey };
}
