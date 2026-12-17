/**
 * Character-creation flow (RE 2026-12-16 — docs/09 §3.2, docs/11):
 *   C2S 8036 cmd2 → S2C 8037 status0 (real state) / status2 (-1/-3/-4)
 *   C2S 8038      → bound char + 6011 with the REAL db name [I]
 *   stage handshake → 6013 gate only when the account has no character [I]
 * plus pak-derived seeds (curse.pak banned words, mission.pak quest defs).
 */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { migrate, openDb } from "../src/db/sqlite";
import { build8037Error, build8037State, build6013Gate, parse8036, parse8038 } from "../src/proto/char";
import { encodeBig5Fixed } from "../src/proto/big5";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { connectAndHandshake, type TestClient } from "./helpers/net";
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
  // Big5 byte-exact, mirroring the TW client (and src/proto/lobby fixed()).
  return encodeBig5Fixed(s, len);
}

function make15001(id: string, pw: string): Uint8Array {
  const body = new Uint8Array(197);
  body.set(fixed(STAGE_MAGIC + "\0", 17), 0);
  body.set(fixed(id, 41), 86);
  body.set(fixed(pw, 33), 127);
  return body;
}

/** C2S 1003 (246 B): P(205) + 16B IP + u32 + 21B token. */
function make1003(id: string, charName: string, pw: string, token: string): Uint8Array {
  const b = new Uint8Array(246);
  b.set(fixed(id, 41), 0);
  b.set(fixed(charName, 15), 70);
  b.set(fixed(pw, 33), 85);
  b.set(fixed(STAGE_MAGIC + "\0", 17), 188);
  b.set(fixed("127.0.0.1", 16), 205);
  b.set(fixed(token, 21), 225);
  return b;
}

/** Build the 73 B C2S 8036 body (layout RE sub_664730). */
function make8036(name: string, opts?: { typeId?: number; rawType?: number; app?: number[]; slot?: number }): Uint8Array {
  const b = new Uint8Array(73);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 2, true); // cmd = create
  dv.setUint32(4, opts?.slot ?? 0, true);
  b.set(fixed(name, 15), 8);
  const app = opts?.app ?? [11, 22, 33, 44, 55, 66, 77, 88, 99];
  for (let i = 0; i < 9; i++) dv.setUint32(23 + i * 4, app[i]!, true);
  dv.setUint32(59, 0, true); // mode flag
  dv.setUint32(63, opts?.rawType ?? 0x3ba9e9, true); // raw selector
  dv.setUint32(67, opts?.typeId ?? 302, true); // type id
  dv.setUint16(71, 0, true); // pos
  return b;
}

async function expectOp(c: TestClient, op: number): Promise<Uint8Array> {
  const r = await c.reader.readEncrypted(c.codec);
  expect(r.op).toBe(op);
  return r.payload;
}

function testPort(): number {
  return 45000 + Math.floor(Math.random() * 3000);
}

describe("char builders/parsers (docs/09 §3.2)", () => {
  test("parse8036 round-trips the 73 B layout", () => {
    const req = parse8036(make8036("Hero01", { typeId: 308, app: [1, 2, 3, 4, 5, 6, 7, 8, 9] }));
    expect(req.cmd).toBe(2);
    expect(req.name).toBe("Hero01");
    expect(req.p[11]).toBe(308); // type id @67
    expect(req.p[0]).toBe(1); // first appearance @23
    expect(req.p[8]).toBe(9); // ninth appearance @55
    expect(req.pos).toBe(0);
  });

  test("8037 status0: 128 B (status + 124 B body), charactertype/skincolor/height/weight + pairs", () => {
    const b = build8037State({ id: 42, appearance: [11, 22, 33] });
    expect(b.length).toBe(128);
    expect(u32(b, 0)).toBe(0); // status discriminator (reader sub_665170 @0)
    expect(u32(b, 4)).toBe(42); // char id
    expect(u32(b, 8)).toBe(22); // charactertype = p[1] (RE: text_charactertype)
    expect(u32(b, 12)).toBe(33); // skincolor = p[2] (RE: text_skincolor)
    expect(u32(b, 16)).toBe(170); // height min cm (CreateChar_1 preset)
    expect(u32(b, 20)).toBe(190); // height max cm (else-template preset)
    expect(u32(b, 24)).toBe(180); // height cm — p[3] absent → config default
    expect(u32(b, 28)).toBe(70); // weight kg — config default [V]
    expect(u32(b, 32)).toBe(11); // customize pair 0 = real appearance param
    expect(u32(b, 36)).toBe(0); // empty stack
    expect(u32(b, 40)).toBe(22);
    expect(u32(b, 48)).toBe(33);
    expect(u32(b, 56)).toBe(0); // pair 4 empty (only 3 params given)
  });

  test("8037 status2 error + 6013 gate layouts", () => {
    const e = build8037Error(-1);
    expect(e.length).toBe(8);
    expect(u32(e, 0)).toBe(2);
    expect(u32(e, 4)).toBe(0xffffffff); // -1 duplicate name
    const g = build6013Gate();
    expect(g.length).toBe(4);
    expect(u32(g, 0)).toBe(1);
  });

  test("parse8038 reads the 15 B announced name", () => {
    expect(parse8038(fixed("Hero01", 15))).toBe("Hero01");
  });
});

describe("pak-derived seeds (curse.pak + mission.pak)", () => {
  test("migrate seeds banned_words + quest display defs", () => {
    const dir = mkdtempSync(join(tmpdir(), "fssb-charseed-"));
    try {
      const db = openDb(join(dir, "t.db"));
      migrate(db);
      const banned = db.query("SELECT COUNT(*) AS n FROM banned_words").get() as { n: number };
      // curse.txt = 661 non-empty lines → 609 unique words (word = PK)
      expect(banned.n).toBe(609);
      const titles = db.query("SELECT COUNT(*) AS n FROM quest_titles").get() as { n: number };
      expect(titles.n).toBeGreaterThanOrEqual(60);
      const modes = db.query("SELECT COUNT(*) AS n FROM quest_targetmodes").get() as { n: number };
      expect(modes.n).toBe(8); // 比賽/封阻/廣場/教學/訓練/大廳/道具商城/技能商城
      const ttypes = db.query("SELECT COUNT(*) AS n FROM quest_targettypes").get() as { n: number };
      expect(ttypes.n).toBeGreaterThanOrEqual(30);
      const sample = db
        .query("SELECT title FROM quest_titles WHERE qkey = 1")
        .get() as { title: string } | null;
      expect(sample?.title).toBe("新手教學");
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("char creation over the wire (integration)", () => {
  test("8036 create → real 8037; dup/curse/symbol → -1/-3/-4; 8038 → 6011 real name; gate only when charless", async () => {
    const port = testPort();
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: String(port + 1),
      CONNB_PORT: String(port + 2),
      DB_PATH: join(mkdtempSync(join(tmpdir(), "fssb-char-")), "c.db"),
      LOG_LEVEL: "error",
    });
    const server = startServer(cfg);
    let c: TestClient | null = null;
    let c2: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      // login → account bound (accountId set at 15001)
      c.write(c.codec.encodeC2S(15001, make15001("char_user", "pw")));
      expect((await expectOp(c, 1501)).length).toBeGreaterThan(0);
      const hs = await expectOp(c, 1004);
      const token = cstr(hs, 4, 21);

      // create → 8037 status0 with REAL db id/type/appearance
      c.write(c.codec.encodeC2S(8036, make8036("Hero01", { typeId: 308, app: [7, 7, 7, 0, 0, 0, 0, 0, 0] })));
      const ack = await expectOp(c, 8037);
      expect(ack.length).toBe(128);
      expect(u32(ack, 0)).toBe(0); // status0 (reader discriminator)
      expect(u32(ack, 4)).toBeGreaterThan(0); // db char id (real)
      expect(u32(ack, 8)).toBe(7); // charactertype = p[1] (RE: text_charactertype)
      expect(u32(ack, 12)).toBe(7); // skincolor = p[2] (RE: text_skincolor)
      expect(u32(ack, 16)).toBe(170); // height min (CreateChar_1 preset)
      expect(u32(ack, 20)).toBe(190); // height max (else-template preset)
      expect(u32(ack, 24)).toBe(180); // height cm — p[3]=0 → config default [I]
      expect(u32(ack, 28)).toBe(70); // weight kg — config default [V]
      expect(u32(ack, 32)).toBe(7); // appearance param echoed into slot 0

      // duplicate → status2 code -1 (T_MSG_CHAR_012)
      c.write(c.codec.encodeC2S(8036, make8036("Hero01")));
      const dup = await expectOp(c, 8037);
      expect(dup.length).toBe(8);
      expect(u32(dup, 0)).toBe(2);
      expect(u32(dup, 4)).toBe(0xffffffff); // -1

      // banned word (curse.txt) → -3 (T_MSG_CHAR_044)
      const curseWord = "說鱔"; // first banned_words row (curse.txt)
      c.write(c.codec.encodeC2S(8036, make8036(`X${curseWord}X`)));
      const bad = await expectOp(c, 8037);
      expect(u32(bad, 0)).toBe(2);
      expect(u32(bad, 4)).toBe(0xfffffffd); // -3

      // illegal symbol → -4 (T_MSG_CHAR_045)
      c.write(c.codec.encodeC2S(8036, make8036("ab!cd")));
      const sym = await expectOp(c, 8037);
      expect(u32(sym, 0)).toBe(2);
      expect(u32(sym, 4)).toBe(0xfffffffc); // -4

      // announce → 6011 with the REAL char name
      c.write(c.codec.encodeC2S(8038, fixed("Hero01", 15)));
      const feat = await expectOp(c, 6011);
      expect(feat.length).toBe(87);
      expect(cstr(feat, 20, 15)).toBe("Hero01");

      // stage handshake on a fresh connection: char exists → NO 6013 gate;
      // the next frame is the 6008 reply carrying the real name (a stray
      // 6013 would surface here first and fail the expect).
      c2 = await connectAndHandshake(port);
      c2.write(c2.codec.encodeC2S(1003, make1003("char_user", "Hero01", "pw", token)));
      const hs2 = await expectOp(c2, 1004);
      expect(u32(hs2, 0)).toBe(0);
      c2.write(c2.codec.encodeC2S(6008, new Uint8Array(4)));
      const list = await expectOp(c2, 6009);
      expect(list.length).toBe(39);
      // RE sub_61FB00: @19 = reconnect host → profile+596 (NOT a display
      // name — the char name ships in 6011, asserted above)
      expect(cstr(list, 19, 16)).toBe("127.0.0.1");
    } finally {
      c?.end();
      c2?.end();
      server.close();
    }
  }, 30000);

  test("charless account gets the 6013 create gate at stage handshake [I]", async () => {
    const port = testPort();
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: String(port + 1),
      CONNB_PORT: String(port + 2),
      DB_PATH: join(mkdtempSync(join(tmpdir(), "fssb-char2-")), "c.db"),
      LOG_LEVEL: "error",
    });
    const server = startServer(cfg);
    let c: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      c.write(c.codec.encodeC2S(15001, make15001("fresh_user", "pw")));
      await expectOp(c, 1501);
      const hs = await expectOp(c, 1004);
      const token = cstr(hs, 4, 21);

      c.write(c.codec.encodeC2S(1003, make1003("fresh_user", "", "pw", token)));
      const hs2 = await expectOp(c, 1004);
      expect(u32(hs2, 0)).toBe(0);
      // no character on this account → create gate right after 1004
      const gate = await expectOp(c, 6013);
      expect(gate.length).toBe(4);
      expect(u32(gate, 0)).toBe(1);
    } finally {
      c?.end();
      server.close();
    }
  }, 30000);
});
