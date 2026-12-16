import { describe, expect, test } from "bun:test";
import { Coder, RxState, TxState, parsePkt11Payload, buildPkt11Payload } from "../src/net/coder";
import { ClientCodec } from "./helpers/clientCodec";
import { KAT } from "./fixtures/kat";

function hex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

function toHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

describe("coder init state (docs/02 §3)", () => {
  test("RxState matches known-answer init", () => {
    const rx = new RxState(KAT.skey, KAT.ckey);
    const i = KAT.init;
    expect(rx.K).toBe(i.K);
    expect(rx.counter).toBe(i.enc_counter);
    expect(rx.k92).toBe(i.k92);
    expect(rx.k94).toBe(i.k94);
    expect(rx.k100).toBe(i.k100);
    expect(rx.k104).toBe(i.k104);
    expect(rx.s248).toBe(i.s248);
    expect(rx.s250).toBe(i.s250);
    expect(rx.s252).toBe(i.s252);
    expect(rx.s264).toBe(i.s264);
  });

  test("TxState matches known-answer init", () => {
    const tx = new TxState(KAT.skey, KAT.ckey);
    const i = KAT.init;
    expect(tx.K).toBe(i.K);
    expect(tx.counter).toBe(i.dec_counter);
    expect(tx.k116).toBe(i.k116);
    expect(tx.k118).toBe(i.k118);
    expect(tx.k120).toBe(i.k120);
    expect(tx.k132).toBe(i.k132);
    expect(tx.s268).toBe(i.s268);
    expect(tx.s270).toBe(i.s270);
    expect(tx.s276).toBe(i.s276);
    expect(tx.s280).toBe(i.s280);
  });
});

describe("known-answer vectors (independent Python reference, tools/gen_kat.py)", () => {
  test("RxState decodes client-encode wires exactly", () => {
    const rx = new RxState(KAT.skey, KAT.ckey);
    for (const f of KAT.client_encode) {
      const frame = hex(f.wire);
      const { op, len } = rx.decodeFrame(frame);
      expect(op).toBe(f.op);
      expect(len).toBe(f.payload.length / 2);
      expect(toHex(frame.subarray(8))).toBe(f.payload);
    }
  });

  test("TxState produces server-encode wires byte-for-byte", () => {
    const tx = new TxState(KAT.skey, KAT.ckey);
    for (const f of KAT.server_encode) {
      const wire = tx.encodeFrame(f.op, hex(f.payload));
      expect(toHex(wire)).toBe(f.wire);
    }
  });

  test("test ClientCodec matches both KAT directions", () => {
    const client = new ClientCodec(KAT.skey, KAT.ckey);
    for (const f of KAT.client_encode) {
      expect(toHex(client.encodeC2S(f.op, hex(f.payload)))).toBe(f.wire);
    }
    const client2 = new ClientCodec(KAT.skey, KAT.ckey);
    for (const f of KAT.server_encode) {
      const { op, payload } = client2.decodeS2C(hex(f.wire));
      expect(op).toBe(f.op);
      expect(toHex(payload)).toBe(f.payload);
    }
  });

  test("wrong key fails the tag check", () => {
    const rx = new RxState(KAT.skey, (KAT.ckey ^ 1) >>> 0);
    const frame = hex(KAT.client_encode[0].wire);
    expect(() => rx.decodeFrame(frame)).toThrow(/tag mismatch/);
  });
});

describe("pkt11 key exchange (docs/02 §2)", () => {
  test("round-trips skey/ckey", () => {
    const skey = 0xdeadbeef;
    const ckey = 0x0badc0de;
    const payload = buildPkt11Payload(skey, ckey);
    expect(payload.length).toBe(16);
    const back = parsePkt11Payload(payload);
    expect(back.skey).toBe(skey);
    expect(back.ckey).toBe(ckey);
  });
});

describe("full-duplex round-trip (client ↔ server)", () => {
  test("client C2S → server decode and server encode → client S2C", () => {
    const skey = 0x11223344;
    const ckey = 0xaabbccdd;
    const client = new ClientCodec(skey, ckey);
    const server = new Coder(skey, ckey);

    const c2s: Array<[number, Uint8Array]> = [
      [15001, new Uint8Array(197).map((_, i) => i & 0xff)],
      [20000, new Uint8Array(0)],
      [3407, new Uint8Array([9, 0, 0, 0])],
      [5001, new Uint8Array(1023).fill(0x5a)],
    ];
    for (const [op, body] of c2s) {
      const wire = client.encodeC2S(op, body);
      const frame = wire.slice(); // server mutates in place
      const got = server.decodeFrame(frame);
      expect(got.op).toBe(op);
      expect(toHex(frame.subarray(8))).toBe(toHex(body));
    }

    const s2c: Array<[number, Uint8Array]> = [
      [1501, new Uint8Array(8).fill(1)],
      [3408, new Uint8Array(84).fill(2)],
      [20000, new Uint8Array(160)],
      [3002, new Uint8Array(4096).fill(3)],
    ];
    for (const [op, body] of s2c) {
      const wire = server.encodeFrame(op, body);
      const { op: gotOp, payload } = client.decodeS2C(wire);
      expect(gotOp).toBe(op);
      expect(toHex(payload)).toBe(toHex(body));
    }
  });
});
