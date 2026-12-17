/** M6: leave-room (8007), quick-join (8005 mode1), game-end 8064 (docs/09 §4/§6). */

import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { connectAndHandshake, type TestClient } from "./helpers/net";
import { parse8005 } from "../src/proto/lobby";
import { build8064 } from "../src/proto/match";
import { STAGE_MAGIC } from "../src/proto/lobby";

function u32(b: Uint8Array, off: number): number {
  return (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0;
}

function cstr(b: Uint8Array, off: number, len: number): string {
  const s = b.subarray(off, off + len);
  const end = s.indexOf(0);
  return new TextDecoder("latin1").decode(end === -1 ? s : s.subarray(0, end));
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

async function login(c: TestClient, id: string, pw: string): Promise<void> {
  c.write(c.codec.encodeC2S(15001, make15001(id, pw)));
  const r1 = await c.reader.readEncrypted(c.codec);
  expect(r1.op).toBe(1501);
  expect(u32(r1.payload, 4)).toBe(0);
  const r2 = await c.reader.readEncrypted(c.codec);
  expect(r2.op).toBe(1004);
}

async function expectOp(c: TestClient, op: number): Promise<Uint8Array> {
  const r = await c.reader.readEncrypted(c.codec);
  expect(r.op).toBe(op);
  return r.payload;
}

function testPort(): number {
  return 48000 + Math.floor(Math.random() * 3000);
}

async function boot(port: number) {
  const cfg = loadConfig({
    SERVER_HOST: "127.0.0.1",
    LOGIN_PORT: String(port),
    STAGE_PORTS: "",
    CONNB_PORT: String(port + 1),
    GAME_HOST: "127.0.0.1",
    DB_PATH: `/tmp/fssb-m6-${port}.db`,
    IDLE_MS: "60000",
  });
  return startServer(cfg);
}

async function enterChannel(c: TestClient): Promise<void> {
  c.write(c.codec.encodeC2S(6006, new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0, 0])));
  await expectOp(c, 6007);
}

async function createRoom(c: TestClient, name: string): Promise<number> {
  const create = new Uint8Array(54);
  create.set(fixed(name, 33), 0);
  c.write(c.codec.encodeC2S(8019, create));
  const cue = await expectOp(c, 8010);
  await expectOp(c, 8725); // M7b match config push
  await expectOp(c, 8727);
  await expectOp(c, 3002); // self record
  await expectOp(c, 6017); // M8e: occupancy t4 clear
  await expectOp(c, 6017); // M8e: occupancy t1 self
  return u32(cue, 0);
}

describe("parse8005 (M6 corrected: mode1 = quick-join, not leave)", () => {
  test("mode0 join by id", () => {
    const b = new Uint8Array(8);
    b.set([7, 0, 0, 0], 4);
    expect(parse8005(b)).toEqual({ mode: 0, roomId: 7 });
  });

  test("mode1 plain [u32 1] → quick-join", () => {
    expect(parse8005(new Uint8Array([1, 0, 0, 0]))).toEqual({ mode: 1, roomId: 0 });
  });

  test("mode1 packed 14 B (dword_11B6A84) → quick-join", () => {
    const b = new Uint8Array(14);
    b[0] = 1;
    b[4] = 2; // ch
    expect(parse8005(b)).toEqual({ mode: 1, roomId: 0 });
  });

  test("too-short garbage → null", () => {
    expect(parse8005(new Uint8Array([1]))).toBeNull();
    expect(parse8005(new Uint8Array(0))).toBeNull();
  });
});

describe("M6 room lifecycle", () => {
  test("8007 leave-room: state, broadcasts, room dissolve", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      const c1 = await connectAndHandshake(port);
      const c2 = await connectAndHandshake(port);
      await login(c1, "m6alice", "pw-a");
      await login(c2, "m6bob", "pw-b");
      await enterChannel(c1);
      await enterChannel(c2);
      await expectOp(c1, 6007); // channel sync: c2's entry broadcast to c1

      const roomId = await createRoom(c1, "M6Room");
      await expectOp(c2, 3002); // bob sees the room

      // bob joins
      const join = new Uint8Array(8);
      join.set([roomId & 0xff, (roomId >>> 8) & 0xff, (roomId >>> 16) & 0xff, (roomId >>> 24) & 0xff], 4);
      c2.write(c2.codec.encodeC2S(8005, join));
      await expectOp(c2, 4006);
      await expectOp(c2, 8010);
      await expectOp(c2, 8725); // M7b config push
      await expectOp(c2, 8727);
      await expectOp(c2, 3002); // self broadcast
      await expectOp(c2, 6017); // M8e: t4 clear
      await expectOp(c2, 6017); // M8e: t1 alice
      await expectOp(c2, 6017); // M8e: t1 bob
      await expectOp(c1, 3002); // alice record update
      await expectOp(c1, 6017); // M8e: t1 bob (peer announce)

      // ---- alice leaves (8007) → 8008 ack + record shows 1 player ----
      c1.write(c1.codec.encodeC2S(8007, new Uint8Array(4)));
      const ack = await expectOp(c1, 8008);
      expect(u32(ack, 0)).toBe(0);
      const rec1 = await expectOp(c1, 3002); // broadcast (alice still in channel)
      expect(u32(rec1, 4)).toBe(1); // case1 record
      expect(u32(rec1, 66)).toBe(1); // n = 1 player (bob)
      const list1 = await expectOp(c1, 3002); // her fresh list: reset
      expect(u32(list1, 4)).toBe(0); // case0 reset
      const listRec = await expectOp(c1, 3002); // …and the room record (bob only)
      expect(u32(listRec, 66)).toBe(1);
      await expectOp(c2, 6017); // M8e: t3 alice (leave) on bob
      const recBob = await expectOp(c2, 3002); // bob sees updated record
      expect(u32(recBob, 4)).toBe(1);
      expect(u32(recBob, 66)).toBe(1); // n = 1 (bob himself)

      // ---- bob leaves → room dissolves: channel list refresh without it ----
      c2.write(c2.codec.encodeC2S(8007, new Uint8Array(4)));
      const ack2 = await expectOp(c2, 8008);
      expect(u32(ack2, 0)).toBe(0);
      // alice (channel member) gets a full list refresh: reset, then no room record
      const aliceReset = await expectOp(c1, 3002);
      expect(u32(aliceReset, 4)).toBe(0);
      // bob: fresh list = reset only (no rooms left)
      const bobReset = await expectOp(c2, 3002);
      expect(u32(bobReset, 4)).toBe(0);
      await expect(b1timeout(c1)).rejects.toThrow(/timeout/); // no record follows
      await expect(b1timeout(c2)).rejects.toThrow(/timeout/);

      c1.end();
      c2.end();
      server.close();
    } finally {
      try {
        server.close();
      } catch {
        /* already closed */
      }
    }
  }, 20000);

  test("8005 mode1 quick-join lands in an open room", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      const c1 = await connectAndHandshake(port);
      const c2 = await connectAndHandshake(port);
      await login(c1, "m6q1", "pw-a");
      await login(c2, "m6q2", "pw-b");
      await enterChannel(c1);
      await enterChannel(c2);
      await expectOp(c1, 6007); // channel sync: c2's entry broadcast to c1

      const roomId = await createRoom(c1, "M6Quick");
      await expectOp(c2, 3002);

      c2.write(c2.codec.encodeC2S(8005, new Uint8Array([1, 0, 0, 0])));
      await expectOp(c2, 4006);
      const cue = await expectOp(c2, 8010);
      expect(u32(cue, 0)).toBe(roomId); // joined alice's room
      await expectOp(c2, 8725); // M7b config push
      await expectOp(c2, 8727);
      await expectOp(c2, 3002);
      await expectOp(c1, 3002);

      c1.end();
      c2.end();
      server.close();
    } finally {
      try {
        server.close();
      } catch {
        /* already closed */
      }
    }
  }, 20000);
});

/** Wait for a read that must fail (no further packets). */
function b1timeout(c: TestClient): Promise<unknown> {
  return c.reader.readEncrypted(c.codec, 250);
}

describe("M6 codecs (unit)", () => {
  test("build8064 is an empty game-end body", () => {
    expect(build8064().length).toBe(0);
  });
});
