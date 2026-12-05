/**
 * Coder parity tests against the Python prototype (server/coder.py).
 *
 * The vectors in vectors.json were produced by the Python implementation, so
 * a mismatch means the TypeScript port drifted from the reverse-engineered
 * wire format.
 */
import { describe, expect, test } from 'bun:test';
import {
  Coder,
  handshakePayload,
  parseHandshake,
  HS_SKEY_MASK,
  HS_CKEY_MASK,
} from '../src/coder.ts';

const vectors = (
  JSON.parse(await Bun.file(new URL('./vectors.json', import.meta.url)).text()) as {
    skey: number;
    ckey: number;
    hs: string;
    cs: string;
    sc: string;
    cs2: string;
    sc2: string;
  }
);

function fromHex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

describe('coder', () => {
  test('handshake payload matches Python', () => {
    const p = handshakePayload(vectors.skey, vectors.ckey);
    expect(Buffer.from(p).toString('hex')).toBe(vectors.hs);
  });

  test('parseHandshake recovers keys', () => {
    const { skey, ckey } = parseHandshake(fromHex(vectors.hs));
    expect(skey).toBe(vectors.skey);
    expect(ckey).toBe(vectors.ckey);
  });

  test('handshake masks', () => {
    expect(HS_SKEY_MASK).toBe(0x453ab2f9);
    expect(HS_CKEY_MASK).toBe(0x177eea12);
  });

  test('encode_cs matches Python', () => {
    const c = new Coder();
    c.init(vectors.skey, vectors.ckey);
    const got = c.encodeCs(1003, new Uint8Array(80).map((_, i) => i));
    expect(Buffer.from(got).toString('hex')).toBe(vectors.cs);
  });

  test('encode_sc matches Python', () => {
    const c = new Coder();
    c.init(vectors.skey, vectors.ckey);
    const got = c.encodeSc(6007, new Uint8Array(80).map((_, i) => i));
    expect(Buffer.from(got).toString('hex')).toBe(vectors.sc);
  });

  test('encode_cs second key set matches Python', () => {
    const c = new Coder();
    c.init(0xdeadbeef, 0x01020304);
    const got = c.encodeCs(7014, new Uint8Array(100).map((_, i) => i));
    expect(Buffer.from(got).toString('hex')).toBe(vectors.cs2);
  });

  test('encode_sc second key set matches Python', () => {
    const c = new Coder();
    c.init(0xdeadbeef, 0x01020304);
    const got = c.encodeSc(3002, new Uint8Array(53).map((_, i) => i));
    expect(Buffer.from(got).toString('hex')).toBe(vectors.sc2);
  });

  test('decode_cs round-trips encode_cs', () => {
    const c = new Coder();
    c.init(0x11223344, 0x55667788);
    const payload = new TextEncoder().encode('hello fssb');
    const frame = c.encodeCs(1003, payload);
    const d = new Coder();
    d.init(0x11223344, 0x55667788);
    const { pid, body } = d.decodeCs(frame);
    expect(pid).toBe(1003);
    expect(Buffer.from(body).toString('utf8')).toBe('hello fssb');
  });

  test('decode_sc round-trips encode_sc', () => {
    const c = new Coder();
    c.init(0x11223344, 0x55667788);
    const payload = new TextEncoder().encode('server says hi');
    const frame = c.encodeSc(6007, payload);
    const d = new Coder();
    d.init(0x11223344, 0x55667788);
    const { pid, body } = d.decodeSc(frame);
    expect(pid).toBe(6007);
    expect(Buffer.from(body).toString('utf8')).toBe('server says hi');
  });

  test('every payload length 0..64 round-trips (both directions)', () => {
    for (let n = 0; n <= 64; n++) {
      const payload = new Uint8Array(n).map((_, i) => (i * 7) & 0xff);
      const cs = new Coder();
      cs.init(0x01020304, 0x05060708);
      const sc = new Coder();
      sc.init(0x01020304, 0x05060708);
      const dcs = new Coder();
      dcs.init(0x01020304, 0x05060708);
      const dsc = new Coder();
      dsc.init(0x01020304, 0x05060708);

      const f1 = cs.encodeCs(7001, payload);
      const r1 = dcs.decodeCs(f1);
      expect(r1.pid).toBe(7001);
      expect(Buffer.from(r1.body).toString('hex')).toBe(
        Buffer.from(payload).toString('hex'),
      );

      const f2 = sc.encodeSc(7002, payload);
      const r2 = dsc.decodeSc(f2);
      expect(r2.pid).toBe(7002);
      expect(Buffer.from(r2.body).toString('hex')).toBe(
        Buffer.from(payload).toString('hex'),
      );
    }
  });
});
