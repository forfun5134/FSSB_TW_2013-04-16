/** M3 lobby/channel/room/stage integration (docs/08 §5, docs/09 §4/§5). */

import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { connectAndHandshake, type TestClient } from "./helpers/net";
import {
  build3002Reset,
  build3002Room,
  build6007,
  build6017Type1,
  build6017Type3,
  build6017Type4,
  build8010,
  STAGE_MAGIC,
} from "../src/proto/lobby";
import { encodeBig5Fixed } from "../src/proto/big5";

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

/** Big5 expected-string for cstr comparisons (cstr = latin1 decode). */
function b5(s: string): string {
  return new TextDecoder("latin1").decode(encodeBig5Fixed(s, 41)).replace(/\0+$/, "");
}

/** C2S 8036 create body (73 B, layout RE sub_664730 — same as char.test). */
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

/** C2S 6010 enter-confirm body: [u32 channelId][17 B pass]. */
function joinBody(ch: number): Uint8Array {
  const b = new Uint8Array(21);
  new DataView(b.buffer).setUint32(0, ch, true);
  return b;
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
  // u32@221 = 0
  b.set(fixed(token, 21), 225);
  return b;
}

async function login(c: TestClient, id: string, pw: string): Promise<string> {
  c.write(c.codec.encodeC2S(15001, make15001(id, pw)));
  const r1 = await c.reader.readEncrypted(c.codec);
  expect(r1.op).toBe(1501);
  expect(u32(r1.payload, 4)).toBe(0);
  const r2 = await c.reader.readEncrypted(c.codec);
  expect(r2.op).toBe(1004);
  return cstr(r2.payload, 4, 21);
}

async function expectOp(c: TestClient, op: number): Promise<Uint8Array> {
  const r = await c.reader.readEncrypted(c.codec);
  expect(r.op).toBe(op);
  return r.payload;
}

function testPort(): number {
  return 41000 + Math.floor(Math.random() * 3000);
}

async function boot(port: number) {
  const cfg = loadConfig({
    SERVER_HOST: "127.0.0.1",
    LOGIN_PORT: String(port),
    STAGE_PORTS: "",
    CONNB_PORT: String(port + 1),
    DB_PATH: `/tmp/fssb-lobby-${port}.db`,
    IDLE_MS: "60000",
  });
  return startServer(cfg);
}

describe("M3 lobby/room/stage over TCP", () => {
  test("channel list, room create/join/ready/start, stage handshake", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      // ---- alice: login, enter channel, create room ----
      const c1 = await connectAndHandshake(port);
      const token1 = await login(c1, "m3alice", "pw-alice");

      c1.write(c1.codec.encodeC2S(6006, new Uint8Array([0, 0, 0, 0, 1, 0, 0, 0, 0])));
      const list1 = await expectOp(c1, 6007);
      expect(u32(list1, 0)).toBe(0); // tab echo
      expect(u32(list1, 4)).toBe(6); // CHANNEL list (RE 2026-12-16), tab0
      // Big5 on the wire (cstr is latin1) — round-trip via encodeBig5Fixed
      expect(cstr(list1, 12, 41)).toBe(
        new TextDecoder("latin1").decode(encodeBig5Fixed("新手頻道", 41)).replace(/\0+$/, ""),
      );
      expect(u32(list1, 8 + 45)).toBe(1); // ch1 pop = alice (live occupancy)
      expect(u32(list1, 8 + 53)).toBe(1); // min level band
      expect(u32(list1, 8 + 57)).toBe(14); // 新手頻道 cap (T_MSG_CHAR_025)

      // room list request → reset only (no rooms yet)
      c1.write(c1.codec.encodeC2S(3001, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0])));
      const reset = await expectOp(c1, 3002);
      expect(reset.length).toBe(12);
      expect(u32(reset, 4)).toBe(0); // case0

      // create room "TestRoom" (8019): name33 + blob17 + u8 + u16n=0 + u8
      const create = new Uint8Array(54);
      create.set(fixed("TestRoom", 33), 0);
      create[50] = 0;
      create[51] = 0;
      create[52] = 0; // n = 0
      create[53] = 0;
      c1.write(c1.codec.encodeC2S(8019, create));
      const cue1 = await expectOp(c1, 8010);
      const roomId = u32(cue1, 0);
      expect(roomId).toBeGreaterThan(0);
      expect(cstr(cue1, 4, 33)).toBe("TestRoom");
      await expectOp(c1, 8725); // M7b match config push
      await expectOp(c1, 8727);
      // self-broadcast: room record to the channel
      const rec1 = await expectOp(c1, 3002);
      expect(u32(rec1, 4)).toBe(1); // case1
      expect(rec1.length).toBe(8 + 91 + 10 * 1); // alice alone
      expect(u32(rec1, 8 + 54)).toBe(roomId);
      expect(cstr(rec1, 8 + 4, 33)).toBe("TestRoom");
      expect(u32(rec1, 8 + 58)).toBe(1); // subcount

      // M8e: room occupancy burst — t4 clear + t1 self (6017)
      expect(u32(await expectOp(c1, 6017), 0)).toBe(4);
      const self1 = await expectOp(c1, 6017);
      expect(u32(self1, 0)).toBe(1);
      expect(cstr(self1, 8, 15)).toBe("m3alice");

      // ---- bob: login, enter channel, sees alice + room, joins ----
      const c2 = await connectAndHandshake(port);
      await login(c2, "m3bob", "pw-bob");
      c2.write(c2.codec.encodeC2S(6006, new Uint8Array([0, 0, 0, 0, 1, 0, 0, 0, 0])));
      const list2 = await expectOp(c2, 6007);
      expect(u32(list2, 4)).toBe(6); // full channel list again
      expect(u32(list2, 8 + 45)).toBe(2); // ch1 pop = alice + bob
      const sync1 = await expectOp(c1, 6007); // channel sync: bob's entry → alice
      expect(u32(sync1, 4)).toBe(6);
      expect(u32(sync1, 8 + 45)).toBe(2); // alice sees updated occupancy

      c2.write(c2.codec.encodeC2S(3001, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0])));
      await expectOp(c2, 3002); // reset
      const rec2 = await expectOp(c2, 3002);
      expect(u32(rec2, 8 + 54)).toBe(roomId);
      expect(u32(rec2, 8 + 58)).toBe(1);

      // join by id
      const join = new Uint8Array(8);
      join[4] = roomId & 0xff;
      join[5] = (roomId >>> 8) & 0xff;
      c2.write(c2.codec.encodeC2S(8005, join));
      const cue2 = await expectOp(c2, 4006);
      expect(cue2.length).toBe(30);
      expect(cstr(cue2, 15, 15)).toBe("m3bob"); // own char name check
      const enter2 = await expectOp(c2, 8010);
      expect(u32(enter2, 0)).toBe(roomId);
      await expectOp(c2, 8725); // M7b match config push
      await expectOp(c2, 8727);
      // both sides receive the updated record (2 players)
      await expectOp(c2, 3002); // self broadcast (join)
      // M8e: joiner burst — t4 + t1(alice) + t1(bob)
      expect(u32(await expectOp(c2, 6017), 0)).toBe(4);
      const pA = await expectOp(c2, 6017);
      expect(u32(pA, 0)).toBe(1);
      expect(cstr(pA, 8, 15)).toBe("m3alice");
      const pB = await expectOp(c2, 6017);
      expect(u32(pB, 0)).toBe(1);
      expect(cstr(pB, 8, 15)).toBe("m3bob");
      const recA = await expectOp(c1, 3002);
      expect(u32(recA, 8 + 58)).toBe(2);
      // M8e: alice learns bob's t1
      const t1bob = await expectOp(c1, 6017);
      expect(u32(t1bob, 0)).toBe(1);
      expect(cstr(t1bob, 8, 15)).toBe("m3bob");

      // ---- ready + start ----
      c2.write(c2.codec.encodeC2S(15301, new Uint8Array(0)));
      const recB = await expectOp(c1, 3002); // broadcast on ready
      expect(u32(recB, 8 + 58)).toBe(2);
      await expectOp(c2, 3002); // bob's copy of the ready broadcast

      c1.write(c1.codec.encodeC2S(6022, new Uint8Array(4))); // owner start
      const start = await expectOp(c1, 6025);
      expect(u32(start, 0)).toBe(0); // accept
      const recC = await expectOp(c2, 3002); // status → starting
      expect(u32(recC, 8 + 66)).toBe(1); // status field

      c1.end();
      c2.end();

      // ---- stage handshake on a fresh connection (1003) ----
      const c3 = await connectAndHandshake(port);
      c3.write(c3.codec.encodeC2S(1003, make1003("m3alice", "AliceChar", "pw-alice", "deadbeef")));
      const hs = await expectOp(c3, 1004);
      expect(hs.length).toBe(20); // stage-entry config frame (VSLobby/Channel readers)
      expect(u32(hs, 0)).toBe(0); // entry accepted
      expect(u32(hs, 16)).toBe(0); // mode0 — normal account (byte5713=0)
      c3.end();
    } finally {
      server.close();
    }
  }, 30000);

  test("stage handshake rejects bad credentials with 1004 status -11", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      const c = await connectAndHandshake(port);
      c.write(c.codec.encodeC2S(1003, make1003("ghost", "X", "wrong-pw", "nope")));
      const hs = await expectOp(c, 1004);
      expect(u32(hs, 0)).toBe(0xfffffff5); // -11
      c.end();
    } finally {
      server.close();
    }
  }, 15000);
});

describe("M3 builders (unit)", () => {
  test("build6007 sizes + channel record fields (RE 2026-12-16)", () => {
    const b = build6007(7, [
      { id: 1, name: "a", pop: 3, capacity: 100, minLevel: 1, maxLevel: 14, open: 1 },
      { id: 2, name: "b", pop: 0, capacity: 50, minLevel: 15, maxLevel: 19, open: 0 },
    ]);
    expect(b.length).toBe(8 + 78 * 2);
    expect(u32(b, 0)).toBe(7); // tab (rendered only when it matches sub_633330)
    expect(u32(b, 4)).toBe(2);
    expect(u32(b, 8)).toBe(1); // record0 id
    expect(cstr(b, 12, 41)).toBe("a"); // name @ record+4
    expect(u32(b, 8 + 45)).toBe(3); // pop (live occupancy)
    expect(u32(b, 8 + 49)).toBe(100); // capacity
    expect(u32(b, 8 + 53)).toBe(1); // min level
    expect(u32(b, 8 + 57)).toBe(14); // max level
    expect(b[8 + 63]).toBe(1); // open flag (byte @63)
    const r2 = 8 + 78;
    expect(cstr(b, r2 + 4, 41)).toBe("b");
    expect(u32(b, r2 + 45)).toBe(0);
    expect(u32(b, r2 + 49)).toBe(50);
    expect(u32(b, r2 + 53)).toBe(15);
    expect(u32(b, r2 + 57)).toBe(19);
    expect(b[r2 + 63]).toBe(0); // closed → client shows closed texture
  });

  test("build3002Room record offsets", () => {
    const b = build3002Room(1, {
      id: 42,
      name: "R",
      players: [
        { accountId: 10, slot: 0 },
        { accountId: 11, slot: 1 },
      ],
    });
    expect(b.length).toBe(8 + 91 + 20);
    expect(u32(b, 0)).toBe(1);
    expect(u32(b, 4)).toBe(1);
    expect(cstr(b, 12, 33)).toBe("R");
    expect(u32(b, 62)).toBe(42);
    expect(u32(b, 66)).toBe(2);
    expect(u32(b, 8 + 91)).toBe(10); // first subentry
    expect(u32(b, 8 + 91 + 10)).toBe(11);
  });

  test("build3002Reset / build8010 sizes", () => {
    expect(build3002Reset(1, 2).length).toBe(12);
    const cue = build8010(9, "Nine");
    expect(cue.length).toBe(68);
    expect(u32(cue, 0)).toBe(9);
    expect(cstr(cue, 4, 33)).toBe("Nine");
  });

  // M8e: 6017 room user list (docs/09 §4 — sub_813C60/sub_B0BE80/sub_982800)
  test("build6017 t1/t3/t4 exact layout", () => {
    const t1 = build6017Type1(3, "Alice", 1);
    expect(t1.length).toBe(150); // full record, n=0 (69 + 16+17+24+24)
    expect(u32(t1, 0)).toBe(1); // type ADD
    expect(u32(t1, 4)).toBe(3); // slot → member+16
    expect(cstr(t1, 8, 15)).toBe("Alice");
    expect(u32(t1, 23)).toBe(1); // iChief → member+736 (sub_834880)
    expect(u32(t1, 65)).toBe(0); // equipment id count
    // trailing fields all zero (17 B sub blob @102, tail u32s)
    for (const off of [27, 31, 37, 61, 69, 98, 102, 119, 143, 146]) {
      expect(u32(t1, off)).toBe(0);
    }

    const t3 = build6017Type3(3, "Alice");
    expect(t3.length).toBe(23);
    expect(u32(t3, 0)).toBe(3); // type DELETE
    expect(u32(t3, 4)).toBe(3);
    expect(cstr(t3, 8, 15)).toBe("Alice");

    const t4 = build6017Type4();
    expect(t4.length).toBe(8);
    expect(u32(t4, 0)).toBe(4); // type CLEAR-ALL
  });

  // RE round 2026-12-16: channel-list 6008 / entrance 6010 / feature 6012
  test("6008/6010/6012 queries get 6009 code0 / 6011 type1 replies", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      const c = await connectAndHandshake(port);
      await login(c, "m3query", "pw-query");

      // 6008 channel-list tab refresh → 6009 code0 (39 B)
      c.write(c.codec.encodeC2S(6008, new Uint8Array([2, 0, 0, 0])));
      const r1 = await expectOp(c, 6009);
      expect(r1.length).toBe(39);
      expect(u32(r1, 0)).toBe(0); // code0 = store + refresh (no record)
      // RE sub_61FB00: head@19 = reconnect host → profile+596, port@35 → +852
      expect(cstr(r1, 19, 16)).toBe("127.0.0.1"); // config.gameHost
      expect(u32(r1, 35)).toBe(port); // conn.listenPort (this listener)

      // 6010 entrance [u32 entryId][17B pass]. RE 2026-12-17: the reject
      // signal = 6009 [−23] → client popup table (sub_61FB00) shows
      // T_MSG_MATCH_018 「等級不符合，無法進入該頻道。」; accept = 6009 code0.
      // Unknown channel 7 → reject.
      const ent = new Uint8Array(21);
      ent[0] = 7; // entryId — no such channel
      c.write(c.codec.encodeC2S(6010, ent));
      const r2 = await expectOp(c, 6009);
      expect(r2.length).toBe(4);
      expect(u32(r2, 0)).toBe(0xffffffe9); // −23 as u32

      // accept path: create a character (binds conn.charId) → 6010 ch=1
      // (新手頻道 Lv1..14, fresh char = Lv1) → 6009 code0 (39 B)
      c.write(c.codec.encodeC2S(8036, make8036("LobbyHero")));
      const cr = await expectOp(c, 8037);
      expect(u32(cr, 0)).toBe(0); // status0 = created
      const ok = new Uint8Array(21);
      new DataView(ok.buffer).setUint32(0, 1, true); // ch 1
      c.write(c.codec.encodeC2S(6010, ok));
      const r2b = await expectOp(c, 6009);
      expect(r2b.length).toBe(39);
      expect(u32(r2b, 0)).toBe(0);
      expect(cstr(r2b, 19, 16)).toBe("127.0.0.1");
      expect(u32(r2b, 35)).toBe(port);

      // level reject: ch=2 = 初級頻道 Lv15..19, char is Lv1 → −23
      const lvl = new Uint8Array(21);
      new DataView(lvl.buffer).setUint32(0, 2, true);
      c.write(c.codec.encodeC2S(6010, lvl));
      const r2c = await expectOp(c, 6009);
      expect(r2c.length).toBe(4);
      expect(u32(r2c, 0)).toBe(0xffffffe9); // −23

      // 6012 feature query [u32 id] → 6011 type1 n=0 (87 B, name = the
      // bound char name — LobbyHero was created above; charless fallback
      // would be the login id)
      c.write(c.codec.encodeC2S(6012, new Uint8Array([5, 0, 0, 0])));
      const r3 = await expectOp(c, 6011);
      expect(r3.length).toBe(87);
      expect(u32(r3, 0)).toBe(1); // type == 1 gate
      expect(cstr(r3, 20, 15)).toBe("LobbyHero"); // name → profile+4057
      expect(u32(r3, 75)).toBe(0); // n = 0
      c.end();
    } finally {
      server.close();
    }
  }, 15000);

  test("channel RE chain: 6008→6009→6121→6007 (tab echo), 15401→15402, 6010 level gate", async () => {
    const port = testPort();
    const server = await boot(port);
    let c: TestClient | null = null;
    try {
      c = await connectAndHandshake(port);
      await login(c, "chre", "pw-chre");
      // real char → 6010 has a db level to validate (schema default 1)
      c.write(c.codec.encodeC2S(8036, make8036("Hero01")));
      const cr = await expectOp(c, 8037);
      expect(u32(cr, 0)).toBe(0); // status0 discriminator
      expect(u32(cr, 4)).toBeGreaterThan(0); // db char id
      c.write(c.codec.encodeC2S(8038, fixed("Hero01", 15)));
      await expectOp(c, 6011);

      // 6008 tab0 → 6009 code0; 6121 → 6007 with tab echo + 6 channels
      c.write(c.codec.encodeC2S(6008, new Uint8Array(4)));
      expect(u32(await expectOp(c, 6009), 0)).toBe(0); // code0
      c.write(c.codec.encodeC2S(6121, new Uint8Array(0)));
      const l0 = await expectOp(c, 6007);
      expect(u32(l0, 0)).toBe(0); // tab echoed (sub_633330 render gate)
      expect(u32(l0, 4)).toBe(6);
      expect(cstr(l0, 12, 41)).toBe(b5("新手頻道"));
      expect(u32(l0, 8 + 53)).toBe(1); // min level
      expect(u32(l0, 8 + 57)).toBe(14); // max level (T_MSG_CHAR_025 cap)
      expect(u32(l0, 8 + 45)).toBe(0); // ch1 pop (nobody joined yet)

      // tab 2 has no configured channels → honest empty list
      c.write(c.codec.encodeC2S(6008, new Uint8Array([2, 0, 0, 0])));
      expect(u32(await expectOp(c, 6009), 0)).toBe(0);
      c.write(c.codec.encodeC2S(6121, new Uint8Array(0)));
      const l2 = await expectOp(c, 6007);
      expect(u32(l2, 0)).toBe(2);
      expect(u32(l2, 4)).toBe(0);

      // restore tab 0 (6121 answers conn.listTab — later pop checks need it)
      c.write(c.codec.encodeC2S(6008, new Uint8Array(4)));
      await expectOp(c, 6009);
      c.write(c.codec.encodeC2S(6121, new Uint8Array(0)));
      await expectOp(c, 6007);

      // 15401 (41 B profile+1416 prefix) → 15402 status0 (accept)
      c.write(c.codec.encodeC2S(15401, new Uint8Array(41)));
      expect(u32(await expectOp(c, 15402), 0)).toBe(0);

      // 6010 gate: level 1 → ch2 band 15..19 → REJECTED (pop stays 0)
      c.write(c.codec.encodeC2S(6010, joinBody(2)));
      await expectOp(c, 6009); // code0 either way [I: reject signal]
      c.write(c.codec.encodeC2S(6121, new Uint8Array(0)));
      expect(u32(await expectOp(c, 6007), 8 + 78 + 45)).toBe(0); // ch2 pop

      // level 1 → ch1 band 1..14 → joined (pop 1)
      c.write(c.codec.encodeC2S(6010, joinBody(1)));
      await expectOp(c, 6009);
      c.write(c.codec.encodeC2S(6121, new Uint8Array(0)));
      expect(u32(await expectOp(c, 6007), 8 + 45)).toBe(1); // ch1 pop

      // db level 16 → ch2 (15..19) now passes; ch1 (1..14) now rejects
      server.db.query("UPDATE characters SET level = 16 WHERE name = 'Hero01'").run();
      c.write(c.codec.encodeC2S(6010, joinBody(2)));
      await expectOp(c, 6009);
      c.write(c.codec.encodeC2S(6121, new Uint8Array(0)));
      const after = await expectOp(c, 6007);
      expect(u32(after, 8 + 78 + 45)).toBe(1); // ch2 pop (left ch1 → 0)
      expect(u32(after, 8 + 45)).toBe(0); // ch1 pop
    } finally {
      server.close();
    }
  }, 15000);
});
