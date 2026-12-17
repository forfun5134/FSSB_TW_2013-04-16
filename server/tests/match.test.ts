/** M4: match-start sequence, connection-B bind + inner relay, match end (docs/04/05). */

import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { connectAndHandshake, type TestClient } from "./helpers/net";
import { openDb } from "../src/db/sqlite";
import {
  build8014,
  build8024,
  build8066,
  build8070,
  build9005,
  buildInner,
  newSysIds,
  parse9002,
  parse9004,
  parseInner,
} from "../src/proto/match";
import { STAGE_MAGIC } from "../src/proto/lobby";

function u32(b: Uint8Array, off: number): number {
  return (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0;
}

function u16(b: Uint8Array, off: number): number {
  return b[off]! | (b[off + 1]! << 8);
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
  return 51000 + Math.floor(Math.random() * 3000);
}

async function boot(port: number) {
  const cfg = loadConfig({
    SERVER_HOST: "127.0.0.1",
    LOGIN_PORT: String(port),
    STAGE_PORTS: "",
    CONNB_PORT: String(port + 1),
    GAME_HOST: "127.0.0.1",
    DB_PATH: `/tmp/fssb-match-${port}.db`,
    IDLE_MS: "60000",
  });
  return startServer(cfg);
}

/** Minimal M3 flow: both players logged in, channel 1, bob in alice's room. */
async function setUpRoom(c1: TestClient, c2: TestClient): Promise<number> {
  await login(c1, "m4alice", "pw-a");
  await login(c2, "m4bob", "pw-b");
  c1.write(c1.codec.encodeC2S(6006, new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0, 0])));
  await expectOp(c1, 6007);
  c2.write(c2.codec.encodeC2S(6006, new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0, 0])));
  await expectOp(c2, 6007);
  await expectOp(c1, 6007); // channel sync: c2's entry broadcast to c1

  const create = new Uint8Array(54);
  create.set(fixed("M4Room", 33), 0);
  c1.write(c1.codec.encodeC2S(8019, create));
  const cue = await expectOp(c1, 8010);
  const roomId = u32(cue, 0);
  await expectOp(c1, 8725); // M7b match config push (system)
  await expectOp(c1, 8727); // M7b match config push (time payload)
  await expectOp(c1, 3002); // self record
  await expectOp(c1, 6017); // M8e: occupancy t4 clear
  await expectOp(c1, 6017); // M8e: occupancy t1 self
  await expectOp(c2, 3002); // bob sees the new room (list refresh from his 6006? no —)
  return roomId;
}

describe("M4 match + connection B", () => {
  test("start sequence → conn-B bind → inner relay with dedupe → match recorded", async () => {
    const port = testPort();
    const dbPath = `/tmp/fssb-match-${port}.db`;
    const server = await boot(port);
    let roomId = 0;
    try {
      const c1 = await connectAndHandshake(port);
      const c2 = await connectAndHandshake(port);
      roomId = await setUpRoom(c1, c2);

      // bob joins
      const join = new Uint8Array(8);
      join[4] = roomId & 0xff;
      join[5] = (roomId >>> 8) & 0xff;
      c2.write(c2.codec.encodeC2S(8005, join));
      await expectOp(c2, 4006);
      await expectOp(c2, 8010);
      await expectOp(c2, 8725); // M7b config push on room enter
      await expectOp(c2, 8727);
      await expectOp(c2, 3002); // self broadcast
      await expectOp(c2, 6017); // M8e: t4 clear
      await expectOp(c2, 6017); // M8e: t1 alice
      await expectOp(c2, 6017); // M8e: t1 bob
      await expectOp(c1, 3002); // alice record update
      await expectOp(c1, 6017); // M8e: t1 bob (peer announce)

      // ---- owner starts ----
      c1.write(c1.codec.encodeC2S(6022, new Uint8Array(4)));
      const st = await expectOp(c1, 6025);
      expect(u32(st, 0)).toBe(0);
      await expectOp(c1, 3002); // status=1 broadcast (self)
      await expectOp(c2, 3002); // status=1 broadcast (bob)

      const readStart = async (c: TestClient) => {
        const p8725 = await expectOp(c, 8725); // M7b re-push before start
        expect(p8725.length).toBe(1);
        const p8727 = await expectOp(c, 8727);
        expect(p8727.length).toBe(5);
        expect(p8727[0]).toBe(0); // time system → duration u32@1
        expect(u32(p8727, 1)).toBe(300); // default MATCH_SECONDS
        const p8014 = await expectOp(c, 8014);
        expect(p8014.length).toBe(20);
        expect(u32(p8014, 0)).toBe(0); // accept
        expect(u32(p8014, 4)).toBe(0); // data[1] gate: nonzero ⇒ client no-op (sub_8429B0)
        const p8024 = await expectOp(c, 8024);
        expect(p8024.length).toBe(82);
        expect(u32(p8024, 4)).toBe(roomId);
        const p8066 = await expectOp(c, 8066);
        expect(p8066.length).toBe(34);
        expect(u32(p8066, 0)).toBe(0); // type 0 = arm conn-B
        const p8070 = await expectOp(c, 8070);
        expect(p8070.length).toBe(4);
        expect(u32(p8070, 0)).toBe(0);
        return {
          sys20: u32(p8066, 4),
          sys24: u32(p8066, 8),
          ip: cstr(p8066, 12, 16),
          port: u16(p8066, 28),
        };
      };

      const a = await readStart(c1);
      const b = await readStart(c2);
      expect(a.ip).toBe("127.0.0.1");
      expect(a.port).toBe(port + 1);
      expect(a.sys20).not.toBe(b.sys20); // per-player ids

      // ---- connection B ----
      const b1 = await connectAndHandshake(port + 1);
      const b2 = await connectAndHandshake(port + 1);
      const ids1 = new Uint8Array(8);
      ids1.set([a.sys20 & 0xff, (a.sys20 >>> 8) & 0xff, (a.sys20 >>> 16) & 0xff, (a.sys20 >>> 24) & 0xff], 0);
      ids1.set([a.sys24 & 0xff, (a.sys24 >>> 8) & 0xff, (a.sys24 >>> 16) & 0xff, (a.sys24 >>> 24) & 0xff], 4);
      b1.write(b1.codec.encodeC2S(9002, ids1));
      const ack1 = await expectOp(b1, 9006);
      expect(ack1.length).toBe(0);

      const ids2 = new Uint8Array(8);
      ids2.set([b.sys20 & 0xff, (b.sys20 >>> 8) & 0xff, (b.sys20 >>> 16) & 0xff, (b.sys20 >>> 24) & 0xff], 0);
      ids2.set([b.sys24 & 0xff, (b.sys24 >>> 8) & 0xff, (b.sys24 >>> 16) & 0xff, (b.sys24 >>> 24) & 0xff], 4);
      b2.write(b2.codec.encodeC2S(9002, ids2));
      await expectOp(b2, 9006);

      // ---- inner relay A → B ----
      const inner = buildInner(6600, new TextEncoder().encode("hello-game"));
      const frame = new Uint8Array(5 + inner.length);
      frame[0] = 1; // flag
      frame.set([0x78, 0x56, 0x34, 0x12], 1); // client tick
      frame.set(inner, 5);
      b1.write(b1.codec.encodeC2S(9004, frame));

      const got = await expectOp(b2, 9005);
      expect(got.length).toBe(frame.length);
      expect(got[0]).toBe(1); // flag
      expect(u32(got, 1)).toBeGreaterThan(0); // servertick
      const parsed = parseInner(got.subarray(5));
      expect(parsed.op).toBe(6600);
      expect(new TextDecoder().decode(parsed.body)).toBe("hello-game");

      // B re-relays the same inner (client does this) → dedupe drops it, A gets nothing
      b2.write(b2.codec.encodeC2S(9004, frame));
      await expect(b1.reader.readEncrypted(b1.codec, 300)).rejects.toThrow(/timeout/);

      // a fresh packet from B does reach A
      const inner2 = buildInner(6601, new Uint8Array([1, 2, 3]));
      const frame2 = new Uint8Array(5 + inner2.length);
      frame2[0] = 1;
      frame2.set(inner2, 5);
      b2.write(b2.codec.encodeC2S(9004, frame2));
      const gotA = await expectOp(b1, 9005);
      expect(parseInner(gotA.subarray(5)).op).toBe(6601);

      // ---- match end: both conn-B close → 8064 game-end + record + waiting ----
      b1.end();
      b2.end();
      await Bun.sleep(200);
      const ge = await expectOp(c1, 8064); // M6: game-end → result screen
      expect(ge.length).toBe(0);
      const back = await expectOp(c1, 3002); // status=0 broadcast
      expect(u32(back, 8 + 66)).toBe(0);

      c1.end();
      c2.end();
      server.close();

      const db = openDb(dbPath);
      const row = db.query("SELECT count(*) AS n FROM match_history").get() as { n: number };
      expect(row.n).toBeGreaterThanOrEqual(1);
      const last = db.query("SELECT room, teams FROM match_history ORDER BY id DESC LIMIT 1").get() as {
        room: string;
        teams: string;
      };
      expect(last.room).toBe("M4Room");
      expect(last.teams).toContain("m4alice");
      db.close();
    } finally {
      try {
        server.close();
      } catch {
        /* already closed */
      }
    }
  }, 30000);

  test("conn-B 9002 with unknown ids is rejected", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      const b = await connectAndHandshake(port + 1);
      const ids = new Uint8Array([9, 9, 9, 9, 9, 9, 9, 9]);
      b.write(b.codec.encodeC2S(9002, ids));
      // server closes the connection without 9006
      await expect(b.reader.readEncrypted(b.codec, 1000)).rejects.toThrow();
    } finally {
      server.close();
    }
  }, 15000);
});

describe("M4 codecs (unit)", () => {
  test("inner build/parse + checksum", () => {
    const p = buildInner(1000, new Uint8Array([7, 7]));
    expect(p.length).toBe(7);
    const back = parseInner(p);
    expect(back.op).toBe(1000);
    expect([...back.body]).toEqual([7, 7]);
    const bad = p.slice();
    bad[0] = (bad[0]! + 1) & 0xff;
    expect(() => parseInner(bad)).toThrow(/checksum/);
  });

  test("8066/8024/8014/8070 layouts", () => {
    const s = build8066(0, 111, 222, "10.0.0.5", 10002, 7);
    expect(s.length).toBe(34);
    expect(u32(s, 4)).toBe(111);
    expect(u32(s, 8)).toBe(222);
    expect(cstr(s, 12, 16)).toBe("10.0.0.5");
    expect(u16(s, 28)).toBe(10002);
    expect(u32(s, 30)).toBe(7);

    const r = build8024([2, 3], 5, "Room5");
    expect(r.length).toBe(82);
    expect(u32(r, 0)).toBe(2);
    expect(u32(r, 4)).toBe(5);
    expect(cstr(r, 8, 33)).toBe("Room5");
    expect(u16(r, 62)).toBe(2);
    expect(u16(r, 64)).toBe(12); // pair (2, 12)
    expect(u16(r, 66)).toBe(3);
    expect(u16(r, 68)).toBe(13); // pair (3, 13)

    expect(build8014(-1).length).toBe(20);
    expect(u32(build8014(-1), 0)).toBe(0xffffffff);
    expect(build8070(0).length).toBe(4);
  });

  test("9004/9005/9002 round-trip", () => {
    const inner = buildInner(6602, new Uint8Array([1]));
    const body = new Uint8Array(5 + inner.length);
    body[0] = 1;
    body.set([5, 0, 0, 0], 1);
    body.set(inner, 5);
    const req = parse9004(body);
    expect(req.flag).toBe(1);
    expect(req.tick).toBe(5);

    const out = build9005(1, 999, req.inner);
    expect(u32(out, 1)).toBe(999);
    expect(parseInner(out.subarray(5)).op).toBe(6602);

    const ids = newSysIds();
    const pkt = new Uint8Array(8);
    pkt.set([ids.sys20 & 0xff, (ids.sys20 >>> 8) & 0xff, (ids.sys20 >>> 16) & 0xff, (ids.sys20 >>> 24) & 0xff], 0);
    pkt.set([ids.sys24 & 0xff, (ids.sys24 >>> 8) & 0xff, (ids.sys24 >>> 16) & 0xff, (ids.sys24 >>> 24) & 0xff], 4);
    const back = parse9002(pkt);
    expect(back.sys20).toBe(ids.sys20);
    expect(back.sys24).toBe(ids.sys24);
  });
});
