/** M7a shop family: 6061 → 6062 + 6066, 6101 → 6102 (docs/08 §7, docs/09 §3.1). */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { buildInventoryEmpty, buildShopOpenAck } from "../src/proto/shop";
import { STAGE_MAGIC } from "../src/proto/lobby";
import { connectAndHandshake, type TestClient } from "./helpers/net";

function u32(b: Uint8Array, off: number): number {
  return (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0;
}

function fixed(s: string, len: number): Uint8Array {
  const out = new Uint8Array(len);
  out.set(new TextEncoder().encode(s.slice(0, len)));
  return out;
}

function make15001(id: string, pw: string): Uint8Array {
  const body = new Uint8Array(197);
  body.set(fixed(STAGE_MAGIC + "\0", 17), 0);
  body.set(fixed(id, 41), 86);
  body.set(fixed(pw, 33), 127);
  return body;
}

function testPort(): number {
  return 45000 + Math.floor(Math.random() * 3000);
}

describe("shop builders (docs/09 §3.1)", () => {
  test("open-ack: 4 B status 0 (6062 / 6102)", () => {
    const b = buildShopOpenAck();
    expect(b.length).toBe(4);
    expect(u32(b, 0)).toBe(0);
  });

  test("inventory-empty: 16 B header, all zero (6066)", () => {
    const b = buildInventoryEmpty();
    expect(b.length).toBe(16);
    expect(u32(b, 0)).toBe(0); // mode
    expect(u32(b, 4)).toBe(0); // totalCount
    expect(u32(b, 8)).toBe(0); // scrollPos
    expect(u32(b, 12)).toBe(0); // n records
  });
});

describe("shop C2S → safe replies (integration)", () => {
  test("6061 → 6062+6066, 6101 → 6102, 6073 stays unanswered", async () => {
    const port = testPort();
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: String(port + 1),
      CONNB_PORT: String(port + 2),
      DB_PATH: join(mkdtempSync(join(tmpdir(), "fssb-m7-")), "m7.db"),
      LOG_LEVEL: "error",
    });
    const server = startServer(cfg);
    let c: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      // login
      c.write(c.codec.encodeC2S(15001, make15001("m7_user", "pw")));
      const r1 = await c.reader.readEncrypted(c.codec);
      expect(r1.op).toBe(1501);
      const r2 = await c.reader.readEncrypted(c.codec);
      expect(r2.op).toBe(1004);

      // 6061 (kind=1, ItemShop button_myitem) → open-ack + empty inventory
      c.write(c.codec.encodeC2S(6061, new Uint8Array([1, 0, 0, 0])));
      const s1 = await c.reader.readEncrypted(c.codec);
      expect(s1.op).toBe(6062);
      expect(s1.payload.length).toBe(4);
      expect(u32(s1.payload, 0)).toBe(0);
      const s2 = await c.reader.readEncrypted(c.codec);
      expect(s2.op).toBe(6066);
      expect(s2.payload.length).toBe(16);
      expect(u32(s2.payload, 12)).toBe(0);

      // 6101 (empty, button_skill) → skill panel ack
      c.write(c.codec.encodeC2S(6101, new Uint8Array(0)));
      const s3 = await c.reader.readEncrypted(c.codec);
      expect(s3.op).toBe(6102);
      expect(s3.payload.length).toBe(4);
      expect(u32(s3.payload, 0)).toBe(0);

      // 6063 (back-nav) → 6064 status0 (RE 2026-12-16)
      c.write(c.codec.encodeC2S(6063, new Uint8Array(0)));
      const s4 = await c.reader.readEncrypted(c.codec);
      expect(s4.op).toBe(6064);
      expect(s4.payload.length).toBe(4);
      expect(u32(s4.payload, 0)).toBe(0);

      // 6067 (info query [flag][12][0]) → 6068 type5 inert ack
      c.write(c.codec.encodeC2S(6067, new Uint8Array([0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0])));
      const s5 = await c.reader.readEncrypted(c.codec);
      expect(s5.op).toBe(6068);
      expect(s5.payload.length).toBe(4);
      expect(u32(s5.payload, 0)).toBe(5);

      // 6069 (item-op 20 B) → 6070 [u32 -1] event-stream terminator
      const undress = new Uint8Array(20);
      undress[4] = 1; // mode field per sub_45AF10 layout
      c.write(c.codec.encodeC2S(6069, undress));
      const s6 = await c.reader.readEncrypted(c.codec);
      expect(s6.op).toBe(6070);
      expect(s6.payload.length).toBe(4);
      expect(u32(s6.payload, 0)).toBe(0xffffffff);

      // 6073 (local sync) stays on the ignore fallback: the next frame
      // after it must be the 6006 → 6007 roundtrip, not a 6073 reply.
      c.write(c.codec.encodeC2S(6073, new Uint8Array(0)));
      c.write(c.codec.encodeC2S(6006, new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0, 0])));
      const s7 = await c.reader.readEncrypted(c.codec);
      expect(s7.op).toBe(6007);
    } finally {
      c?.end();
      server.close();
    }
  });
});
