/** M8a: score-chain inner opcodes relay end-to-end (docs/05 §3.5).
 *  6702 goal event → world applies score → 6603 score sync (layer slot384);
 *  6708 = state snapshot with scores as the first two u32s.
 *  Server is relay-only for these — asserted here incl. the 3 s dedupe. */

import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { connectAndHandshake, type TestClient } from "./helpers/net";
import {
  buildInner,
  parseInner,
} from "../src/proto/match";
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
  return 42000 + Math.floor(Math.random() * 3000);
}

async function login(c: TestClient, id: string): Promise<void> {
  c.write(c.codec.encodeC2S(15001, make15001(id, "pw")));
  expect((await c.reader.readEncrypted(c.codec)).op).toBe(1501);
  expect((await c.reader.readEncrypted(c.codec)).op).toBe(1004);
}

async function expectOp(c: TestClient, op: number): Promise<Uint8Array> {
  const r = await c.reader.readEncrypted(c.codec);
  expect(r.op).toBe(op);
  return r.payload;
}

function frameFor(inner: Uint8Array): Uint8Array {
  const frame = new Uint8Array(5 + inner.length);
  frame[0] = 1; // flag
  frame.set(inner, 5);
  return frame;
}

describe("M8a score-chain inner relay", () => {
  test("6702/6603/6708 relay A→B; identical bytes deduped within 3 s", async () => {
    const port = testPort();
    const server = await startServer(
      loadConfig({
        SERVER_HOST: "127.0.0.1",
        LOGIN_PORT: String(port),
        STAGE_PORTS: "",
        CONNB_PORT: String(port + 1),
        GAME_HOST: "127.0.0.1",
        DB_PATH: `/tmp/fssb-m8-${port}.db`,
      }),
    );
    try {
      const c1 = await connectAndHandshake(port);
      const c2 = await connectAndHandshake(port);
      await login(c1, "m8host");
      await login(c2, "m8peer");

      for (const c of [c1, c2]) {
        c.write(c.codec.encodeC2S(6006, new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0, 0])));
        await expectOp(c, 6007);
      }
      await expectOp(c1, 6007); // channel sync: c2's entry broadcast to c1

      // create room (M7b: 8010 → 8725 → 8727 → 3002)
      const create = new Uint8Array(54);
      create.set(fixed("M8Score", 33), 0);
      c1.write(c1.codec.encodeC2S(8019, create));
      const cue = await expectOp(c1, 8010);
      const roomId = u32(cue, 0);
      await expectOp(c1, 8725);
      await expectOp(c1, 8727);
      await expectOp(c1, 3002);
      await expectOp(c1, 6017); // M8e: occupancy t4 clear
      await expectOp(c1, 6017); // M8e: occupancy t1 self
      await expectOp(c2, 3002);

      // peer joins
      const join = new Uint8Array(8);
      join.set([roomId & 0xff, (roomId >>> 8) & 0xff, (roomId >>> 16) & 0xff, (roomId >>> 24) & 0xff], 4);
      c2.write(c2.codec.encodeC2S(8005, join));
      await expectOp(c2, 4006);
      await expectOp(c2, 8010);
      await expectOp(c2, 8725);
      await expectOp(c2, 8727);
      await expectOp(c2, 3002);
      await expectOp(c2, 6017); // M8e: t4 clear
      await expectOp(c2, 6017); // M8e: t1 alice
      await expectOp(c2, 6017); // M8e: t1 bob
      await expectOp(c1, 3002);
      await expectOp(c1, 6017); // M8e: t1 bob (peer announce)

      // start
      c1.write(c1.codec.encodeC2S(6022, new Uint8Array(4)));
      expect(u32(await expectOp(c1, 6025), 0)).toBe(0);
      await expectOp(c1, 3002);
      await expectOp(c2, 3002);

      const readStart = async (c: TestClient) => {
        await expectOp(c, 8725);
        await expectOp(c, 8727);
        await expectOp(c, 8014);
        await expectOp(c, 8024);
        const p8066 = await expectOp(c, 8066);
        await expectOp(c, 8070);
        return { sys20: u32(p8066, 4), sys24: u32(p8066, 8) };
      };
      const a = await readStart(c1);
      const b = await readStart(c2);

      // bind connection B
      const b1 = await connectAndHandshake(port + 1);
      const b2 = await connectAndHandshake(port + 1);
      const ids = (s: { sys20: number; sys24: number }) => {
        const out = new Uint8Array(8);
        out.set([s.sys20 & 0xff, (s.sys20 >>> 8) & 0xff, (s.sys20 >>> 16) & 0xff, (s.sys20 >>> 24) & 0xff], 0);
        out.set([s.sys24 & 0xff, (s.sys24 >>> 8) & 0xff, (s.sys24 >>> 16) & 0xff, (s.sys24 >>> 24) & 0xff], 4);
        return out;
      };
      b1.write(b1.codec.encodeC2S(9002, ids(a)));
      await expectOp(b1, 9006);
      b2.write(b2.codec.encodeC2S(9002, ids(b)));
      await expectOp(b2, 9006);

      // 6603 score sync: [u8 id][u8 pts][u8 0][u8 home][u8 1][u8 away][u8][u8]
      const s6603 = buildInner(6603, new Uint8Array([5, 2, 0, 12, 1, 10, 3, 0]));
      b1.write(b1.codec.encodeC2S(9004, frameFor(s6603)));
      const got1 = await expectOp(b2, 9005);
      const p1 = parseInner(got1.subarray(5));
      expect(p1.op).toBe(6603);
      expect(p1.body.length).toBe(8);
      expect(p1.body[3]).toBe(12); // home score travels in the body
      expect(p1.body[5]).toBe(10); // away score

      // 6702 goal event: [u8 id][u8 points][u8][u8][u32 roundId]
      const g6702 = buildInner(6702, new Uint8Array([5, 3, 0, 0, 1, 0, 0, 0]));
      b1.write(b1.codec.encodeC2S(9004, frameFor(g6702)));
      const got2 = await expectOp(b2, 9005);
      expect(parseInner(got2.subarray(5)).op).toBe(6702);

      // 6708 state snapshot: scores are the first two u32s of the body
      const body6708 = new Uint8Array(16);
      body6708.set([13, 0, 0, 0], 0); // home = 13
      body6708.set([11, 0, 0, 0], 4); // away = 11
      const s6708 = buildInner(6708, body6708);
      b1.write(b1.codec.encodeC2S(9004, frameFor(s6708)));
      const got3 = await expectOp(b2, 9005);
      const p3 = parseInner(got3.subarray(5));
      expect(p3.op).toBe(6708);
      expect(u32(p3.body, 0)).toBe(13);
      expect(u32(p3.body, 4)).toBe(11);

      // identical bytes within 3 s are deduped (loop-break): re-sending 6603
      // must NOT reach B — the next frame B sees is a fresh packet.
      b1.write(b1.codec.encodeC2S(9004, frameFor(s6603)));
      const fresh = buildInner(6604, new Uint8Array([9]));
      b1.write(b1.codec.encodeC2S(9004, frameFor(fresh)));
      const got4 = await expectOp(b2, 9005);
      expect(parseInner(got4.subarray(5)).op).toBe(6604); // duplicate dropped

      b1.end();
      b2.end();
      await Bun.sleep(200);
      await expectOp(c1, 8064); // conn-B drain → game end
      c1.end();
      c2.end();
    } finally {
      try {
        server.close();
      } catch {
        /* already closed */
      }
    }
  }, 30000);
});
