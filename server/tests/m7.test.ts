/** M7a shop family: 6061 → 6062 + 6066, 6101 → 6102 (docs/08 §7, docs/09 §3.1). */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import {
  build6066Inventory,
  build6114Equipped,
  build6116Pool,
  build6118Status,
  build6887ActionInv,
  build6893ActionResult,
  build6898ResetAck,
  buildActionSlotSlots,
  buildInventoryEmpty,
  buildShopOpenAck,
} from "../src/proto/shop";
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

/** C2S 8036 create body (73 B — layout RE sub_664730). */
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

  test("6066 REAL records: 16 + 39/row, kind echo, rec0=id, code@4, type=-1", () => {
    const b = build6066Inventory(1, [
      { id: 501, code: 100401 },
      { id: 502, code: 310001 },
    ]);
    expect(b.length).toBe(16 + 78);
    expect(u32(b, 0)).toBe(1); // mode = 6061 kind [I]
    expect(u32(b, 4)).toBe(2); // totalCount
    expect(u32(b, 12)).toBe(2); // n
    // record 0 @16
    expect(u32(b, 16)).toBe(501); // rec0 = instance id (RE: lock cmd28)
    expect(u32(b, 20)).toBe(100401); // item code
    expect(u32(b, 24)).toBe(0); // @52 write-only [V]
    expect(u32(b, 28) & 0xffff).toBe(0); // @56 = item-lock flag, unlocked [V]
    expect(u32(b, 30)).toBe(0); // category @60
    expect(u32(b, 34)).toBe(0); // tag 0
    expect(u32(b, 38)).toBe(0xffffffff); // type @84 = -1 (info hidden)
    expect(u32(b, 42)).toBe(0); // @88 write-only [V]
    expect(u32(b, 50)).toBe(0); // k = 0
    expect(b[54]).toBe(0); // state u8
    // record 1 @55
    expect(u32(b, 55)).toBe(502); // rec0
    expect(u32(b, 59)).toBe(310001);
  });

  test("6114/6116/6118 skill builders", () => {
    const eq = build6114Equipped([{ kind: 2, no: 0 }]);
    expect(eq.length).toBe(20); // 4 + 16
    expect(u32(eq, 0)).toBe(1);
    expect(u32(eq, 4)).toBe(2); // kind
    expect(u32(eq, 8)).toBe(0); // skill_no
    expect(u32(eq, 16)).toBe(0); // k = 0

    const pool = build6116Pool(2, [{ kind: 2, no: 1 }]);
    expect(pool.length).toBe(46); // 30 header + 16
    expect(u32(pool, 0)).toBe(2); // totalOwned
    expect(u32(pool, 4)).toBe(3); // nCounts = three category counts
    expect(u32(pool, 8)).toBe(1); // cat0 count = m (sum covers m)
    expect(pool[20]).toBe(0xff); // 3×i16 hours = −1 = blank (RE @419964)
    expect(pool[24]).toBe(0xff);
    expect(u32(pool, 26)).toBe(1); // m
    expect(u32(pool, 30)).toBe(2); // kind
    expect(u32(pool, 34)).toBe(1); // skill_no

    const res = build6118Status(2, 1);
    expect(res.length).toBe(12);
    expect(u32(res, 0)).toBe(0); // status silent success
    expect(u32(res, 4)).toBe(2);
    expect(u32(res, 8)).toBe(1);
  });

  test("ActionSlot builders (6887/6889/6893/6898)", () => {
    // 6887 inventory: [u16 n][n×[u32 code][u8 panel][u32 sec]] = 2 + 9n
    const inv = build6887ActionInv([
      { code: 10010001, panel: 1, sec: 3600 },
      { code: 10010002, panel: 0, sec: 0 },
    ]);
    expect(inv.length).toBe(2 + 18);
    expect(inv[0]).toBe(2); // u16 n (little-endian)
    expect(u32(inv, 2)).toBe(10010001);
    expect(inv[6]).toBe(1); // panel → Key list
    expect(u32(inv, 7)).toBe(3600);
    expect(u32(inv, 11)).toBe(10010002);
    expect(inv[15]).toBe(0); // panel → Ceremony list
    expect(u32(inv, 16)).toBe(0);

    // 6889/6891 slots: [u16 n][n×[u32 code][u32 sec]] = 2 + 8n
    const slots = buildActionSlotSlots([{ code: 0xffffffff, sec: 0 }]);
    expect(slots.length).toBe(10);
    expect(slots[0]).toBe(1);
    expect(u32(slots, 2)).toBe(0xffffffff); // −1 = empty slot
    expect(u32(slots, 6)).toBe(0);

    // 6893 = 9 B [i16 status][u8][u8][u32][u8] (tail unused → zeros)
    const act = build6893ActionResult(0);
    expect(act.length).toBe(9);
    expect(act[0] | (act[1]! << 8)).toBe(0);
    expect(act[2]).toBe(0);
    expect(u32(act, 4)).toBe(0);

    // 6898 = 2 B [i16 status]
    const rst = build6898ResetAck(0);
    expect(rst.length).toBe(2);
    expect(rst[0] | (rst[1]! << 8)).toBe(0);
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

  test("inventory/skill fill: create char → 6066 has 4 items, 6113/6115 lists, 6117 ack", async () => {
    const port = testPort();
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: String(port + 1),
      CONNB_PORT: String(port + 2),
      DB_PATH: join(mkdtempSync(join(tmpdir(), "fssb-m7b-")), "m7b.db"),
      LOG_LEVEL: "error",
    });
    const server = startServer(cfg);
    let c: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      c.write(c.codec.encodeC2S(15001, make15001("m7b_user", "pw")));
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1501);
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1004);

      // bind a character (starter loadout granted at create)
      c.write(c.codec.encodeC2S(8036, make8036("Stocker")));
      expect(u32((await c.reader.readEncrypted(c.codec)).payload, 4)).toBeGreaterThan(0); // char id @4 (status0 @0)

      // 6061 → 6062 + 6066 with the 4 DERIVED starter items
      c.write(c.codec.encodeC2S(6061, new Uint8Array([0, 0, 0, 0])));
      const a1 = await c.reader.readEncrypted(c.codec);
      expect(a1.op).toBe(6062);
      const inv = await c.reader.readEncrypted(c.codec);
      expect(inv.op).toBe(6066);
      expect(inv.payload.length).toBe(16 + 4 * 39);
      expect(u32(inv.payload, 0)).toBe(0); // mode = kind
      expect(u32(inv.payload, 4)).toBe(4); // totalCount
      expect(u32(inv.payload, 12)).toBe(4); // n
      expect(u32(inv.payload, 20)).toBe(100401); // first item code
      expect(u32(inv.payload, 16 + 39 * 3 + 4)).toBe(510301); // last item code

      // 6113 → 6116 pool (owned=2, pool = skill 1 unequipped)
      c.write(c.codec.encodeC2S(6113, new Uint8Array([0, 0, 0, 0])));
      const pool = await c.reader.readEncrypted(c.codec);
      expect(pool.op).toBe(6116);
      expect(pool.payload.length).toBe(30 + 16);
      expect(u32(pool.payload, 0)).toBe(2); // totalOwned
      expect(u32(pool.payload, 4)).toBe(3); // nCounts
      expect(u32(pool.payload, 26)).toBe(1); // m
      expect(u32(pool.payload, 30)).toBe(2); // kind
      expect(u32(pool.payload, 34)).toBe(1); // skill_no 1

      // 6115 → 6114 equipped (skill 0)
      c.write(c.codec.encodeC2S(6115, new Uint8Array([0, 0, 0, 0])));
      const eq = await c.reader.readEncrypted(c.codec);
      expect(eq.op).toBe(6114);
      expect(eq.payload.length).toBe(20);
      expect(u32(eq.payload, 0)).toBe(1);
      expect(u32(eq.payload, 4)).toBe(2); // kind
      expect(u32(eq.payload, 8)).toBe(0); // skill_no 0

      // 6117 action → 6118 silent success
      c.write(c.codec.encodeC2S(6117, new Uint8Array([2, 0, 0, 0, 1, 0, 0, 0])));
      const act = await c.reader.readEncrypted(c.codec);
      expect(act.op).toBe(6118);
      expect(act.payload.length).toBe(12);
      expect(u32(act.payload, 0)).toBe(0);
      expect(u32(act.payload, 4)).toBe(2);
      expect(u32(act.payload, 8)).toBe(1);
    } finally {
      c?.end();
      server.close();
    }
  }, 15000);

  test("ActionSlot tab trio: 6886/6888/6890 → empty lists, 6892/6897 → status0", async () => {
    const port = testPort();
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: String(port + 1),
      CONNB_PORT: String(port + 2),
      DB_PATH: join(mkdtempSync(join(tmpdir(), "fssb-m7-action-")), "m7a.db"),
      LOG_LEVEL: "error",
    });
    const server = startServer(cfg);
    let c: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      c.write(c.codec.encodeC2S(15001, make15001("m7action", "pw")));
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1501);
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1004);

      // tab2 (持有動作) click fires the trio — all three answer n=0
      // (no ownership/slot source — honest empty, RE 2026-12-18)
      c.write(c.codec.encodeC2S(6886, new Uint8Array(0)));
      const inv = await c.reader.readEncrypted(c.codec);
      expect(inv.op).toBe(6887);
      expect(inv.payload.length).toBe(2);
      expect(inv.payload[0]).toBe(0); // u16 n = 0

      c.write(c.codec.encodeC2S(6888, new Uint8Array(0)));
      const key = await c.reader.readEncrypted(c.codec);
      expect(key.op).toBe(6889);
      expect(key.payload.length).toBe(2);
      expect(key.payload[0]).toBe(0);

      c.write(c.codec.encodeC2S(6890, new Uint8Array(0)));
      const cer = await c.reader.readEncrypted(c.codec);
      expect(cer.op).toBe(6891);
      expect(cer.payload.length).toBe(2);
      expect(cer.payload[0]).toBe(0);

      // 6892 assign/remove → 6893 status0 (9 B; client re-fires the trio)
      c.write(c.codec.encodeC2S(6892, new Uint8Array([1, 1, 1, 0, 1, 0, 1, 0, 1])));
      const res = await c.reader.readEncrypted(c.codec);
      expect(res.op).toBe(6893);
      expect(res.payload.length).toBe(9);
      expect(res.payload[0] | (res.payload[1]! << 8)).toBe(0); // status0

      // 6897 reset → 6898 status0 (2 B)
      c.write(c.codec.encodeC2S(6897, new Uint8Array(0)));
      const rst = await c.reader.readEncrypted(c.codec);
      expect(rst.op).toBe(6898);
      expect(rst.payload.length).toBe(2);
      expect(rst.payload[0] | (rst.payload[1]! << 8)).toBe(0);
    } finally {
      c?.end();
      server.close();
    }
  }, 15000);
});
