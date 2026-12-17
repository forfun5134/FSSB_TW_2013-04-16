/** M7b: match config push (S2C 8725/8727), owner toggle (8724/8726),
 *  server match timer → S2C 8064 (docs/08 §7, docs/09 §4). */

import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { connectAndHandshake, type TestClient } from "./helpers/net";
import { build8725, build8727score, build8727time } from "../src/proto/match";
import { STAGE_MAGIC } from "../src/proto/lobby";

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

async function login(c: TestClient, id: string): Promise<void> {
  c.write(c.codec.encodeC2S(15001, make15001(id, "pw")));
  const r1 = await c.reader.readEncrypted(c.codec);
  expect(r1.op).toBe(1501);
  const r2 = await c.reader.readEncrypted(c.codec);
  expect(r2.op).toBe(1004);
}

async function expectOp(c: TestClient, op: number): Promise<Uint8Array> {
  const r = await c.reader.readEncrypted(c.codec);
  expect(r.op).toBe(op);
  return r.payload;
}

function boot(port: number, env: Record<string, string> = {}) {
  return startServer(
    loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: "",
      CONNB_PORT: String(port + 1),
      GAME_HOST: "127.0.0.1",
      DB_PATH: `/tmp/fssb-m7b-${port}.db`,
      ...env,
    }),
  );
}

describe("M7b builders (docs/09 §4)", () => {
  test("8725: 1 B system", () => {
    expect(build8725(0)).toEqual(new Uint8Array([0]));
    expect(build8725(1)).toEqual(new Uint8Array([1]));
  });

  test("8727 time: [u8 0][u32 seconds] unaligned @1 (5 B)", () => {
    const b = build8727time(300);
    expect(b.length).toBe(5);
    expect(b[0]).toBe(0);
    expect(u32(b, 1)).toBe(300);
  });

  test("8727 score: [u8 periods][u32 target] unaligned @1 (5 B)", () => {
    const b = build8727score(3, 21);
    expect(b.length).toBe(5);
    expect(b[0]).toBe(3);
    expect(u32(b, 1)).toBe(21);
  });
});

describe("M7b match config + timer (integration)", () => {
  test("room enter pushes 8725/8727; owner toggles via 8724/8726", async () => {
    const port = testPort();
    const server = boot(port, { MATCH_SECONDS: "240" });
    try {
      const c = await connectAndHandshake(port);
      await login(c, "m7b_cfg");

      c.write(c.codec.encodeC2S(6006, new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0, 0])));
      await expectOp(c, 6007);

      const create = new Uint8Array(54);
      create.set(fixed("M7bRoom", 33), 0);
      c.write(c.codec.encodeC2S(8019, create));
      await expectOp(c, 8010);

      // config push: system 0 (time) + duration = MATCH_SECONDS
      const sys = await expectOp(c, 8725);
      expect(sys.length).toBe(1);
      expect(sys[0]).toBe(0);
      const cfg = await expectOp(c, 8727);
      expect(cfg.length).toBe(5);
      expect(cfg[0]).toBe(0);
      expect(u32(cfg, 1)).toBe(240);
      await expectOp(c, 3002);
      await expectOp(c, 6017); // M8e: occupancy t4 clear
      await expectOp(c, 6017); // M8e: occupancy t1 self

      // owner toggles to score system → broadcast 8725 [1] + 8727 score
      c.write(c.codec.encodeC2S(8724, new Uint8Array([1])));
      const sys2 = await expectOp(c, 8725);
      expect(sys2[0]).toBe(1);
      const cfg2 = await expectOp(c, 8727);
      expect(cfg2[0]).toBe(2); // default SCORE_PERIODS
      expect(u32(cfg2, 1)).toBe(21); // default SCORE_TARGET

      // owner adjusts periods → 8727 score rebroadcast (system unchanged)
      c.write(c.codec.encodeC2S(8726, new Uint8Array([3])));
      const cfg3 = await expectOp(c, 8727);
      expect(cfg3[0]).toBe(3);
      expect(u32(cfg3, 1)).toBe(21);
      // no stray 8725 (system did not change): next frame is nothing — verify
      // by sending a room-list query whose reply proves the queue drained.
      c.write(c.codec.encodeC2S(3001, new Uint8Array(8)));
      await expectOp(c, 3002);
      c.end();
    } finally {
      server.close();
    }
  }, 30000);

  test("match timer fires → S2C 8064 + room back to waiting", async () => {
    const port = testPort();
    const server = boot(port, { MATCH_SECONDS: "1" });
    try {
      const c = await connectAndHandshake(port);
      await login(c, "m7b_timer");

      c.write(c.codec.encodeC2S(6006, new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0, 0])));
      await expectOp(c, 6007);

      const create = new Uint8Array(54);
      create.set(fixed("M7bTimer", 33), 0);
      c.write(c.codec.encodeC2S(8019, create));
      await expectOp(c, 8010);
      await expectOp(c, 8725);
      await expectOp(c, 8727);
      await expectOp(c, 3002);
      await expectOp(c, 6017); // M8e: occupancy t4 clear
      await expectOp(c, 6017); // M8e: occupancy t1 self

      // owner starts the match
      c.write(c.codec.encodeC2S(6022, new Uint8Array(4)));
      const st = await expectOp(c, 6025);
      expect(u32(st, 0)).toBe(0);
      await expectOp(c, 3002); // status=1 broadcast
      // start sequence (with M7b config re-push in front)
      const s8725 = await expectOp(c, 8725);
      expect(s8725.length).toBe(1);
      const s8727 = await expectOp(c, 8727);
      expect(u32(s8727, 1)).toBe(1); // MATCH_SECONDS=1
      await expectOp(c, 8014);
      await expectOp(c, 8024);
      await expectOp(c, 8066);
      await expectOp(c, 8070);

      // timer (1 s) → 8064 game end + record with status back to 0
      const end = await expectOp(c, 8064);
      expect(end.length).toBe(0);
      const rec = await expectOp(c, 3002);
      expect(u32(rec, 8 + 66)).toBe(0); // status field back to waiting
      c.end();
    } finally {
      server.close();
    }
  }, 30000);
});
