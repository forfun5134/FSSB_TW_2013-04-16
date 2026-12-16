import { describe, expect, test } from "bun:test";
import { FrameReader, buildFrame, peekHeader, MAX_PAYLOAD } from "../src/net/framer";

describe("framer (docs/02 §1)", () => {
  test("buildFrame layout: [0..3]=0, op LE@4, len LE@6, payload@8", () => {
    const f = buildFrame(15001, new Uint8Array([1, 2, 3]));
    expect(f.length).toBe(11);
    expect(f[0] | f[1] | f[2] | f[3]).toBe(0);
    expect(peekHeader(f)).toEqual({ op: 15001, len: 3 });
    expect(Array.from(f.subarray(8))).toEqual([1, 2, 3]);
  });

  test("round-trip through FrameReader", () => {
    const r = new FrameReader();
    const a = buildFrame(10);
    const b = buildFrame(20000, new Uint8Array(4).fill(9));
    r.push(a);
    r.push(b);
    const f1 = r.next()!;
    const f2 = r.next()!;
    expect(f1.op).toBe(10);
    expect(f1.payload.length).toBe(0);
    expect(f2.op).toBe(20000);
    expect(Array.from(f2.payload)).toEqual([9, 9, 9, 9]);
    expect(r.next()).toBeNull();
  });

  test("partial chunks are buffered until complete", () => {
    const r = new FrameReader();
    const wire = buildFrame(3407, new Uint8Array([7, 0, 0, 0]));
    r.push(wire.subarray(0, 5));
    expect(r.next()).toBeNull();
    r.push(wire.subarray(5, 10));
    expect(r.next()).toBeNull();
    r.push(wire.subarray(10));
    const f = r.next()!;
    expect(f.op).toBe(3407);
    expect(Array.from(f.payload)).toEqual([7, 0, 0, 0]);
  });

  test("oversize payload rejected", () => {
    expect(() => buildFrame(1, new Uint8Array(MAX_PAYLOAD + 1))).toThrow(/exceeds/);
    const r = new FrameReader();
    const evil = new Uint8Array(8);
    evil[6] = 0xff;
    evil[7] = 0xff; // len = 65535 > max
    r.push(evil);
    expect(() => r.next()).toThrow(/exceeds/);
  });
});
