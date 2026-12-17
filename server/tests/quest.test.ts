/** M5 quest family + display defs + catalog (docs/08 §7, docs/09 §3). */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { migrate, openDb } from "../src/db/sqlite";
import { KNOWN_C2S, KNOWN_INNER } from "../src/proto/catalog";
import {
  build15008State,
  build15010Accepted,
  build15012Rewards,
  buildQuestNpcList,
  buildQuestNpcListEmpty,
  buildQuestUpdateEmpty,
} from "../src/proto/quest";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { connectAndHandshake, type TestClient } from "./helpers/net";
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

function testPort(): number {
  return 45000 + Math.floor(Math.random() * 3000);
}

describe("quest builders (docs/09 §3)", () => {
  test("15010 accept: 10 B [0][keyA][keyB] (keyB unaligned @6)", () => {
    const b = build15010Accepted(0x1234, 0xdeadbeef);
    expect(b.length).toBe(10);
    expect(u32(b, 0)).toBe(0); // type 0
    expect(u16(b, 4)).toBe(0x1234);
    expect(u32(b, 6)).toBe(0xdeadbeef); // unaligned u32 @6
  });

  test("15012 rewards: 14 B + 14 B/row; status≠0 inert", () => {
    const empty = build15012Rewards(7, 1000, []);
    expect(empty.length).toBe(14);
    expect(u32(empty, 0)).toBe(0);
    expect(u16(empty, 4)).toBe(7);
    expect(u32(empty, 6)).toBe(1000);
    expect(u16(empty, 12)).toBe(0);
    const one = build15012Rewards(1, 2, [{ rtype: 1, x: 0, y: 0, amount: 500 }]);
    expect(one.length).toBe(28);
    expect(u16(one, 12)).toBe(1);
    expect(u16(one, 14)).toBe(1); // rtype 1 → profile+3912
    expect(u32(one, 24)).toBe(500);
    const err = build15012Rewards(1, 2, [], 1);
    expect(u32(err, 0)).toBe(1); // early-error path
  });

  test("npc-list-empty: 2 B u16 count 0 (RE 2026-12-17: header is u16)", () => {
    const b = buildQuestNpcListEmpty();
    expect(b.length).toBe(2);
    expect(u16(b, 0)).toBe(0);
  });

  test("npc-list full layout: u16 header + record (u16,u32,u16) + m/k 14B rows", () => {
    const b = buildQuestNpcList([
      { a: 7, qkey: 1, b: 2, objectives: [[1, 10, 20, 30]], rewards: [[4, 1, 2, 3]] },
    ]);
    // 2 + (2+4+2) + 2 + 14 + 2 + 14 = 42
    expect(b.length).toBe(42);
    expect(u16(b, 0)).toBe(1); // n
    expect(u16(b, 2)).toBe(7); // a
    expect(u32(b, 4)).toBe(1); // qkey
    expect(u16(b, 8)).toBe(2); // b
    expect(u16(b, 10)).toBe(1); // m
    expect(u16(b, 12)).toBe(1); // objective row u16
    expect(u32(b, 14)).toBe(10);
    expect(u32(b, 18)).toBe(20);
    expect(u32(b, 22)).toBe(30);
    expect(u16(b, 26)).toBe(1); // k
    expect(u16(b, 28)).toBe(4); // reward row u16
    expect(u32(b, 30)).toBe(1);
    expect(u32(b, 34)).toBe(2);
    expect(u32(b, 38)).toBe(3);
  });

  test("update-empty: 6 B questId 0 (lookup miss ⇒ no-op)", () => {
    const b = buildQuestUpdateEmpty();
    expect(b.length).toBe(6);
    expect(u32(b, 0)).toBe(0);
    expect(u16(b, 4)).toBe(0);
  });

  test("15008 state: 16 B empty; rows 14 B each (RE 2026-12-17: M5 12·n1 was wrong)", () => {
    const b = build15008State(0x1234, 0xdeadbeef);
    expect(b.length).toBe(16);
    expect(u32(b, 0)).toBe(0); // status 0
    expect(u16(b, 4)).toBe(0x1234); // keyA
    expect(u32(b, 6)).toBe(0xdeadbeef); // keyB (unaligned @6)
    expect(u16(b, 10)).toBe(0); // v44
    expect(u16(b, 12)).toBe(0); // n1 objectives
    expect(u16(b, 14)).toBe(0); // n2 rewards

    const rows = build15008State(
      1,
      1,
      [{ target: 3, value: 2, f1: 0.5, f2: 1 }],
      [{ rtype: 1, x: 0, y: 0, amount: 500 }],
    );
    // 16 + 14 obj + 14 rew
    expect(rows.length).toBe(44);
    expect(u16(rows, 12)).toBe(1); // n1
    expect(u16(rows, 14)).toBe(3); // objective target
    expect(u32(rows, 16)).toBe(2); // value
    const f1 = new DataView(rows.buffer, rows.byteOffset).getFloat32(20, true);
    expect(f1).toBeCloseTo(0.5);
    expect(u16(rows, 28)).toBe(1); // n2
    expect(u16(rows, 30)).toBe(1); // rtype
    expect(u32(rows, 40)).toBe(500); // amount
  });
});

describe("catalog (tools/gen_catalog_ts.py)", () => {
  test("known C2S covers the quest family and core ops", () => {
    for (const op of [15007, 15011, 15013, 15017, 15001, 6006, 6022, 8019, 8005]) {
      expect(KNOWN_C2S.has(op)).toBe(true);
    }
    expect(KNOWN_C2S.size).toBeGreaterThanOrEqual(400);
  });

  test("known inner covers match relays (6500 family)", () => {
    expect(KNOWN_INNER.has(6500)).toBe(true);
    expect(KNOWN_INNER.size).toBeGreaterThanOrEqual(100);
  });
});

describe("display defs seed (docs/07 §6, tools/seed_defs.py)", () => {
  test("migrate seeds item_defs and skill_defs", () => {
    const dir = mkdtempSync(join(tmpdir(), "fssb-seed-"));
    const dbPath = join(dir, "test.db");
    try {
      const db = openDb(dbPath);
      migrate(db);
      const items = db
        .query("SELECT COUNT(*) AS n FROM item_defs")
        .get() as { n: number };
      const skills = db
        .query("SELECT COUNT(*) AS n FROM skill_defs")
        .get() as { n: number };
      expect(items.n).toBeGreaterThan(6000);
      // skillshop.txt = 141 rows / 81 unique SkillNo (same skill repeated per
      // Kind) — INSERT OR IGNORE on the PK keeps one row per SkillNo.
      expect(skills.n).toBeGreaterThanOrEqual(81);
      expect(skills.n).toBeLessThanOrEqual(141);

      const item = db
        .query("SELECT name FROM item_defs WHERE item_code = 100001")
        .get() as { name: string } | null;
      expect(item?.name).toBe("黑人爆炸頭"); // Big5 → UTF-8 round-trip
      const skill = db
        .query("SELECT name FROM skill_defs WHERE skill_no = 1")
        .get() as { name: string } | null;
      expect(skill?.name).toBe("後仰跳投");

      // idempotent: second migrate adds nothing
      migrate(db);
      const items2 = db
        .query("SELECT COUNT(*) AS n FROM item_defs")
        .get() as { n: number };
      expect(items2.n).toBe(items.n);
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

/** C2S 8036 create body (73 B, layout RE sub_664730 — same as lobby.test). */
function make8036(name: string): Uint8Array {
  const b = new Uint8Array(73);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 2, true); // cmd = create
  b.set(fixed(name, 15), 8);
  const app = [11, 22, 33, 44, 55, 66, 77, 88, 99];
  for (let i = 0; i < 9; i++) dv.setUint32(23 + i * 4, app[i]!, true);
  dv.setUint32(59, 0, true);
  dv.setUint32(63, 0x3ba9e9, true);
  dv.setUint32(67, 302, true);
  dv.setUint16(71, 0, true);
  return b;
}

/** C2S 15007/15011 body: [u16 keyA][u32 keyB][u32 flag] (10 B). */
function questKeyBody(keyA: number, keyB: number): Uint8Array {
  const b = new Uint8Array(10);
  b[0] = keyA & 0xff;
  b[1] = (keyA >>> 8) & 0xff;
  b[2] = keyB & 0xff;
  b[3] = (keyB >>> 8) & 0xff;
  b[4] = (keyB >>> 16) & 0xff;
  b[5] = (keyB >>> 24) & 0xff;
  return b;
}

/** C2S 15009 body: [u16 keyA][u32 keyB] (6 B). */
function questQueryBody(keyA: number, keyB: number): Uint8Array {
  return questKeyBody(keyA, keyB).slice(0, 6);
}

describe("quest state lifecycle (integration, migration 003)", () => {
  test("list → query → accept → complete → rewards + money persist; 6011 carries them", async () => {
    const port = testPort();
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: String(port + 1),
      CONNB_PORT: String(port + 2),
      DB_PATH: join(mkdtempSync(join(tmpdir(), "fssb-q-")), "q.db"),
      LOG_LEVEL: "error",
    });
    const server = startServer(cfg);
    let c: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      // login → account bound
      c.write(c.codec.encodeC2S(15001, make15001("q_user", "pw")));
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1501);
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1004);

      // create a character → conn.charId bound (accept/complete need it)
      c.write(c.codec.encodeC2S(8036, make8036("Quester")));
      expect(u32((await c.reader.readEncrypted(c.codec)).payload, 4)).toBeGreaterThan(0); // char id @4 (status0 @0)

      // 15013 [u32 npc=0] → 15014 with the 8 DERIVED starter quests
      c.write(c.codec.encodeC2S(15013, new Uint8Array(4)));
      const list = await c.reader.readEncrypted(c.codec);
      expect(list.op).toBe(15014);
      expect(u16(list.payload, 0)).toBe(8);
      expect(u16(list.payload, 2)).toBe(1); // a = keyA
      expect(u32(list.payload, 4)).toBe(1); // qkey 1 = 新手教學 (title client-side)
      expect(u16(list.payload, 8)).toBe(4); // b_field = mode 場所:新手教學 [I]
      expect(u16(list.payload, 10)).toBe(1); // m = 1 objective
      expect(u16(list.payload, 12)).toBe(1); // QTargetType 1
      expect(u32(list.payload, 14)).toBe(1); // value 1
      expect(u16(list.payload, 26)).toBe(1); // k = 1 reward
      expect(u16(list.payload, 28)).toBe(1); // rtype 1 → +3912
      expect(u32(list.payload, 38)).toBe(1000); // 新手教學 reward

      // 15009 query (1,1) → 15008 with real rows (16 + 14 + 14 = 44 B)
      c.write(c.codec.encodeC2S(15009, questQueryBody(1, 1)));
      const st = await c.reader.readEncrypted(c.codec);
      expect(st.op).toBe(15008);
      expect(st.payload.length).toBe(44);
      expect(u32(st.payload, 0)).toBe(0);
      expect(u16(st.payload, 4)).toBe(1);
      expect(u32(st.payload, 6)).toBe(1);
      expect(u16(st.payload, 12)).toBe(1); // n1
      expect(u16(st.payload, 28)).toBe(1); // n2
      expect(u32(st.payload, 40)).toBe(1000); // reward amount

      // 15009 unknown key → 15008 status1 (inert)
      c.write(c.codec.encodeC2S(15009, questQueryBody(9, 999)));
      const miss = await c.reader.readEncrypted(c.codec);
      expect(miss.op).toBe(15008);
      expect(u32(miss.payload, 0)).toBe(1);

      // 15007 accept (1,1) → 15010 [0][1][1] (10 B)
      c.write(c.codec.encodeC2S(15007, questKeyBody(1, 1)));
      const acc = await c.reader.readEncrypted(c.codec);
      expect(acc.op).toBe(15010);
      expect(acc.payload.length).toBe(10);
      expect(u32(acc.payload, 0)).toBe(0);
      expect(u16(acc.payload, 4)).toBe(1);
      expect(u32(acc.payload, 6)).toBe(1);

      // 15011 complete (1,1) → 15012 status0 + reward row (14 + 14)
      c.write(c.codec.encodeC2S(15011, questKeyBody(1, 1)));
      const done = await c.reader.readEncrypted(c.codec);
      expect(done.op).toBe(15012);
      expect(done.payload.length).toBe(28);
      expect(u32(done.payload, 0)).toBe(0);
      expect(u16(done.payload, 12)).toBe(1); // n
      expect(u16(done.payload, 14)).toBe(1); // rtype 1
      expect(u32(done.payload, 24)).toBe(1000); // amount

      // 15011 again → status1 (already completed)
      c.write(c.codec.encodeC2S(15011, questKeyBody(1, 1)));
      const again = await c.reader.readEncrypted(c.codec);
      expect(again.op).toBe(15012);
      expect(u32(again.payload, 0)).toBe(1);

      // 15011 never-accepted key → status1 (def exists, no state)
      c.write(c.codec.encodeC2S(15011, questKeyBody(1, 3)));
      const never = await c.reader.readEncrypted(c.codec);
      expect(never.op).toBe(15012);
      expect(u32(never.payload, 0)).toBe(1);

      // list again → qkey1 taken → 7 offers
      c.write(c.codec.encodeC2S(15013, new Uint8Array(4)));
      const list2 = await c.reader.readEncrypted(c.codec);
      expect(list2.op).toBe(15014);
      expect(u16(list2.payload, 0)).toBe(7);
      expect(u32(list2.payload, 4)).toBe(2); // next offer = qkey2 封阻

      // 15004 refresh (remembers npc 0) → same shrunken list
      c.write(c.codec.encodeC2S(15004, new Uint8Array(0)));
      const refresh = await c.reader.readEncrypted(c.codec);
      expect(refresh.op).toBe(15014);
      expect(u16(refresh.payload, 0)).toBe(7);

      // 6012 → 6011 carries REAL level (1) + points (15000 + 1000)
      c.write(c.codec.encodeC2S(6012, new Uint8Array([1, 0, 0, 0])));
      const feat = await c.reader.readEncrypted(c.codec);
      expect(feat.op).toBe(6011);
      expect(feat.payload.length).toBe(87);
      expect(u32(feat.payload, 35)).toBe(1); // Lv → profile+4236
      expect(u32(feat.payload, 51)).toBe(16000); // points → +3912
      expect(u32(feat.payload, 55)).toBe(0); // game money → +3916

      // 15017 → 15016 (6 B, questId 0 — unchanged no-op)
      c.write(c.codec.encodeC2S(15017, new Uint8Array(6)));
      const up = await c.reader.readEncrypted(c.codec);
      expect(up.op).toBe(15016);
      expect(up.payload.length).toBe(6);
      expect(u32(up.payload, 0)).toBe(0);
    } finally {
      c?.end();
      server.close();
    }
  }, 15000);
});
