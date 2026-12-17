/** Special-character band (docs/11 §9 gap7, RE 2026-12-17):
 *  8716→8717, 8053→8052, 8043→8044, 6201→8037 (Lv16+ rule + special create). */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { build8044State, build8052Chars, build8054State, build8717Teams } from "../src/proto/special";
import { STAGE_MAGIC } from "../src/proto/lobby";
import { connectAndHandshake, type TestClient } from "./helpers/net";

function u32(b: Uint8Array, off: number): number {
  return (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0;
}

function i32(b: Uint8Array, off: number): number {
  return b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24);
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

function testPort(): number {
  return 45000 + Math.floor(Math.random() * 3000);
}

describe("special builders (docs/09 §3.3)", () => {
  test("8717: 6 B header + 39 B team records", () => {
    const b = build8717Teams([
      { teamId: 1, teamName: "Thunders" },
      { teamId: 2, teamName: "Knights" },
    ]);
    expect(b.length).toBe(6 + 78);
    expect(u32(b, 2)).toBe(2); // count @2 (dword)
    expect(u32(b, 6)).toBe(1); // rec0 teamId
    expect(b[10]! | (b[11]! << 8)).toBe(1); // u16@4 = team key → auto-8051
    expect(String.fromCharCode(b[12]!, b[13]!, b[14]!)).toBe("Thu");
    expect(u32(b, 6 + 39)).toBe(2); // rec1 teamId
    expect(b[10 + 39]! | (b[11 + 39]! << 8)).toBe(2); // rec1 key
  });

  test("8052: 12 B header + 54 B records, face_id in token@4 and E@35", () => {
    const b = build8052Chars([
      { faceId: 9, charId: "ALICE", charName: "艾莉絲" },
      { faceId: 10, charId: "HOWL", charName: "豪爾" },
    ]);
    expect(b.length).toBe(12 + 108); // 54 B packed stride (sub_668E70 Src)
    expect(u32(b, 8)).toBe(2); // count @8
    expect(u32(b, 12 + 4)).toBe(9); // 23 B token carries face_id (echoed by 8043)
    expect(u32(b, 12 + 35)).toBe(9); // E = sp_text map key
    expect(b[12 + 53]).toBe(0); // state = selectable
    expect(u32(b, 12 + 54)).toBe(0); // rec1 A starts at 54 (no drift)
    expect(u32(b, 12 + 54 + 4)).toBe(10); // rec1 token face_id
    expect(u32(b, 12 + 54 + 35)).toBe(10); // rec1 E
  });

  test("8044: 104 B status0 frame", () => {
    const b = build8044State();
    expect(b.length).toBe(104);
    expect(u32(b, 0)).toBe(0); // status → store path in sub_66A070
  });

  test("8054: 56 B bar-page frame with mode/x echo", () => {
    const b = build8054State(1, 0xffffffff);
    expect(b.length).toBe(56); // 4+4+12×4 (max=100 is client-side)
    expect(u32(b, 0)).toBe(1); // status → profile+6600 (echoed mode)
    expect(u32(b, 4)).toBe(0xffffffff); // x → this+484 (echoed)
    expect(u32(b, 8)).toBe(0); // ability[0] → byte220 [V] no source
    expect(u32(b, 52)).toBe(0); // ability[11] → byte308
  });
});

describe("special C2S → replies (integration)", () => {
  test("8716/8053/8043 lists + 6201 Lv16 rule + special create", async () => {
    const port = testPort();
    const dir = mkdtempSync(join(tmpdir(), "fssb-sp-"));
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: String(port + 1),
      CONNB_PORT: String(port + 2),
      DB_PATH: join(dir, "sp.db"),
      LOG_LEVEL: "error",
    });
    const server = startServer(cfg);
    let c: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      c.write(c.codec.encodeC2S(15001, make15001("sp_user", "pw")));
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1501);
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1004);

      // bind a character (needed for the account-level Lv16 query to see rows)
      c.write(c.codec.encodeC2S(8036, make8036("Sperner")));
      expect(u32((await c.reader.readEncrypted(c.codec)).payload, 4)).toBeGreaterThan(0); // char id @4 (status0 @0)

      // 8716 (group 15) → 8717 full team list (teamstring.bml, seeded)
      c.write(c.codec.encodeC2S(8716, new Uint8Array([15, 0])));
      const teams = await c.reader.readEncrypted(c.codec);
      expect(teams.op).toBe(8717);
      expect(teams.payload.length).toBe(6 + 39 * 39); // 39 teams seeded
      expect(u32(teams.payload, 2)).toBe(39);

      // 8053 → 8052 char slots (special_chars seeded: face 9 = ALICE first)
      c.write(c.codec.encodeC2S(8053, new Uint8Array(0)));
      const chars = await c.reader.readEncrypted(c.codec);
      expect(chars.op).toBe(8052);
      expect(u32(chars.payload, 8)).toBe(104); // characterstring.bml rows
      expect(u32(chars.payload, 12 + 35)).toBe(9); // first E = face 9

      // 8043 select face 9 → 8044 state + 8054 bar push + pending remembered
      const sel = new Uint8Array(35);
      new DataView(sel.buffer).setUint32(0, 0, true); // sub-op 0
      new DataView(sel.buffer).setUint32(4, 9, true); // our 23 B token
      // @27 mode / @31 x = 0 in this synthetic select → echoed into 8054
      c.write(c.codec.encodeC2S(8043, sel));
      const state = await c.reader.readEncrypted(c.codec);
      expect(state.op).toBe(8044);
      expect(state.payload.length).toBe(104);
      const bars = await c.reader.readEncrypted(c.codec);
      expect(bars.op).toBe(8054);
      expect(bars.payload.length).toBe(56);
      expect(u32(bars.payload, 0)).toBe(0); // mode echo (@27)
      expect(u32(bars.payload, 4)).toBe(0); // x echo (@31)
      expect(u32(bars.payload, 8)).toBe(0); // ability[0] [V]

      // 8051 team page now refreshes 8054 (mode tracked from the select)
      c.write(c.codec.encodeC2S(8051, new Uint8Array([3, 0, 15, 0])));
      const refresh = await c.reader.readEncrypted(c.codec);
      expect(refresh.op).toBe(8054);
      expect(refresh.payload.length).toBe(56);
      expect(u32(refresh.payload, 0)).toBe(0); // same echoed mode

      // 6201 → Lv16+ rule: only a level-1 char exists → status2 code −6
      c.write(c.codec.encodeC2S(6201, new Uint8Array([2, 0, 0, 0, 0xe9, 0xa9, 0x3b, 0])));
      const gate = await c.reader.readEncrypted(c.codec);
      expect(gate.op).toBe(8037);
      expect(gate.payload.length).toBe(8);
      expect(u32(gate.payload, 0)).toBe(2); // status2
      expect(i32(gate.payload, 4)).toBe(-6); // T_MSG_CHAR_046

      // satisfy the rule, retry → special char created with the fixed name
      server.db.query("UPDATE characters SET level = 16 WHERE name = 'Sperner'").run();
      c.write(c.codec.encodeC2S(6201, new Uint8Array([2, 0, 0, 0, 0xe9, 0xa9, 0x3b, 0])));
      const created = await c.reader.readEncrypted(c.codec);
      expect(created.op).toBe(8037);
      expect(created.payload.length).toBe(128);
      expect(u32(created.payload, 0)).toBe(0); // status0 discriminator
      expect(u32(created.payload, 4)).toBeGreaterThan(0); // new char id
      const special = server.db
        .query("SELECT name, slot, level FROM characters WHERE id = ?")
        .get(u32(created.payload, 4)) as { name: string; slot: number; level: number };
      expect(special.name).toBe("艾莉絲"); // special_text.txt CharName (fixed, Big5)
      expect(special.level).toBe(1);
      expect(special.slot).toBe(1); // next free slot after Sperner(0)
    } finally {
      c?.end();
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 15000);

  test("6201 with Lv16 char but no 8043 selection → status2 code 1 (silent)", async () => {
    const port = testPort();
    const dir = mkdtempSync(join(tmpdir(), "fssb-sp2-"));
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: String(port + 1),
      CONNB_PORT: String(port + 2),
      DB_PATH: join(dir, "sp2.db"),
      LOG_LEVEL: "error",
    });
    const server = startServer(cfg);
    let c: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      c.write(c.codec.encodeC2S(15001, make15001("sp2_user", "pw")));
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1501);
      expect((await c.reader.readEncrypted(c.codec)).op).toBe(1004);
      c.write(c.codec.encodeC2S(8036, make8036("Veteran")));
      expect(u32((await c.reader.readEncrypted(c.codec)).payload, 4)).toBeGreaterThan(0); // char id @4 (status0 @0)
      server.db.query("UPDATE characters SET level = 20 WHERE name = 'Veteran'").run();

      // no 8043 on this connection → benign code 1, no popup [V]
      c.write(c.codec.encodeC2S(6201, new Uint8Array([2, 0, 0, 0, 0xe9, 0xa9, 0x3b, 0])));
      const r = await c.reader.readEncrypted(c.codec);
      expect(r.op).toBe(8037);
      expect(r.payload.length).toBe(8);
      expect(u32(r.payload, 0)).toBe(2);
      expect(i32(r.payload, 4)).toBe(1);
    } finally {
      c?.end();
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 15000);
});
