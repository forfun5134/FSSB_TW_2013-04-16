/** M5 quest family + display defs + catalog (docs/08 §7, docs/09 §3). */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { migrate, openDb } from "../src/db/sqlite";
import { KNOWN_C2S, KNOWN_INNER } from "../src/proto/catalog";
import {
  build15008State,
  buildQuestNpcList,
  buildQuestNpcListEmpty,
  buildQuestRewardEmpty,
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
  test("reward-empty: 14 B, status 0, n=0", () => {
    const b = buildQuestRewardEmpty();
    expect(b.length).toBe(14);
    expect(u32(b, 0)).toBe(0); // status success
    expect(u16(b, 12)).toBe(0); // zero rewards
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

  test("15008 state: 16 B, key echoed, both tables empty (RE 2026-12-16)", () => {
    const b = build15008State(0x1234, 0xdeadbeef);
    expect(b.length).toBe(16);
    expect(u32(b, 0)).toBe(0); // status 0
    expect(u16(b, 4)).toBe(0x1234); // keyA
    expect(u32(b, 6)).toBe(0xdeadbeef); // keyB
    expect(u16(b, 10)).toBe(0); // v44
    expect(u16(b, 12)).toBe(0); // n1 objectives
    expect(u16(b, 14)).toBe(0); // n2 rewards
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

describe("quest C2S → safe replies (integration)", () => {
  test("15007/15013/15017 answered with documented empty layouts", async () => {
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
      // login
      c.write(c.codec.encodeC2S(15001, make15001("q_user", "pw")));
      const r1 = await c.reader.readEncrypted(c.codec);
      expect(r1.op).toBe(1501);
      const r2 = await c.reader.readEncrypted(c.codec);
      expect(r2.op).toBe(1004);
      void cstr(r2.payload, 4, 21);

      // 15007 → 15010 (14 B, status 0, n 0)
      c.write(c.codec.encodeC2S(15007, new Uint8Array(10)));
      const q1 = await c.reader.readEncrypted(c.codec);
      expect(q1.op).toBe(15010);
      expect(q1.payload.length).toBe(14);
      expect(u32(q1.payload, 0)).toBe(0);
      expect(u16(q1.payload, 12)).toBe(0);

      // 15013 → 15014 (4 B, count 0)
      c.write(c.codec.encodeC2S(15013, new Uint8Array(4)));
      const q2 = await c.reader.readEncrypted(c.codec);
      expect(q2.op).toBe(15014);
      expect(q2.payload.length).toBe(2); // u16 header (RE 2026-12-17)
      expect(u16(q2.payload, 0)).toBe(0);

      // 15017 → 15016 (6 B, questId 0)
      c.write(c.codec.encodeC2S(15017, new Uint8Array(6)));
      const q3 = await c.reader.readEncrypted(c.codec);
      expect(q3.op).toBe(15016);
      expect(q3.payload.length).toBe(6);
      expect(u32(q3.payload, 0)).toBe(0);

      // 15011 → 15012 (same reward-empty layout)
      c.write(c.codec.encodeC2S(15011, new Uint8Array(10)));
      const q4 = await c.reader.readEncrypted(c.codec);
      expect(q4.op).toBe(15012);
      expect(q4.payload.length).toBe(14);

      // 15009 → 15008 state (16 B, key echoed — RE 2026-12-16)
      const ask = new Uint8Array([7, 0, 0xe8, 0x03, 0, 0]); // keyA=7, keyB=1000
      c.write(c.codec.encodeC2S(15009, ask));
      const q5 = await c.reader.readEncrypted(c.codec);
      expect(q5.op).toBe(15008);
      expect(q5.payload.length).toBe(16);
      expect(u32(q5.payload, 0)).toBe(0); // status 0
      expect(u16(q5.payload, 4)).toBe(7); // keyA echoed
      expect(u32(q5.payload, 6)).toBe(1000); // keyB echoed
      expect(u16(q5.payload, 12)).toBe(0); // n1 = 0
      expect(u16(q5.payload, 14)).toBe(0); // n2 = 0

      // 15004 (empty refresh) → 15014 list-empty (pairing inferred)
      c.write(c.codec.encodeC2S(15004, new Uint8Array(0)));
      const q6 = await c.reader.readEncrypted(c.codec);
      expect(q6.op).toBe(15014);
      expect(q6.payload.length).toBe(2); // u16 header (RE 2026-12-17)
      expect(u16(q6.payload, 0)).toBe(0);
    } finally {
      c?.end();
      server.close();
    }
  });
});
