/**
 * Live-instance smoke: the full client journey against a RUNNING fssb server.
 *
 *   bun server/tools/smoke.ts        [LOGIN_PORT=10001] [CONNB_PORT=10002]
 *
 * Unlike tests/*.test.ts (which boot an ephemeral server + temp DB), this hits
 * the deployed process — its config, its server/data/fssb.db, its real ports —
 * exactly what a live client will touch. Sequences mirror the proven flows in
 * tests/m8.test.ts + tests/match.test.ts (+ room chat 5001/5002).
 *
 * Exit 0 = every checkpoint passed; nonzero + [NN] step tag = first failure.
 */

import { connectAndHandshake, type TestClient } from "../tests/helpers/net";
import { STAGE_MAGIC } from "../src/proto/lobby";
import { buildInner, parseInner } from "../src/proto/match";

const LOGIN = Number(process.env.LOGIN_PORT ?? 10001);
const CONNB_FALLBACK = Number(process.env.CONNB_PORT ?? 10002);
const RUN = Date.now() % 100000000;

let step = 0;
const say = (s: string) => console.log(`[${String(++step).padStart(2, "0")}] ${s}`);
const fail = (s: string): never => {
  throw new Error(`step ${step}: ${s}`);
};

async function expectOp(c: TestClient, op: number, ms = 5000): Promise<Uint8Array> {
  const r = await c.reader.readEncrypted(c.codec, ms);
  if (r.op !== op) fail(`expected S2C ${op}, got ${r.op} (len ${r.payload.length})`);
  return r.payload;
}

function u32(b: Uint8Array, o: number): number {
  return (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
}
function u16(b: Uint8Array, o: number): number {
  return b[o]! | (b[o + 1]! << 8);
}
function cstr(b: Uint8Array, o: number, len: number): string {
  let s = "";
  for (let i = 0; i < len && b[o + i]; i++) s += String.fromCharCode(b[o + i]!);
  return s;
}
function fixed(s: string, len: number): Uint8Array {
  const out = new Uint8Array(len);
  out.set(new TextEncoder().encode(s.slice(0, len)), 0);
  return out;
}
function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}
function make15001(id: string, pw: string): Uint8Array {
  const body = new Uint8Array(197);
  body.set(fixed(STAGE_MAGIC + "\0", 17), 0);
  body.set(fixed(id, 41), 86);
  body.set(fixed(pw, 33), 127);
  return body;
}

async function login(c: TestClient, id: string): Promise<void> {
  c.write(c.codec.encodeC2S(15001, make15001(id, "pw")));
  await expectOp(c, 1501);
  await expectOp(c, 1004);
}

function innerFrame(op: number, body: Uint8Array): Uint8Array {
  const frame = new Uint8Array(5 + 5 + body.length);
  frame[0] = 1; // flag
  frame.set([0x78, 0x56, 0x34, 0x12], 1); // client tick
  frame.set(buildInner(op, body), 5);
  return frame;
}

async function main(): Promise<void> {
  say(`smoke run #${RUN} → login :${LOGIN}`);

  // ---- 1. two clients: handshake + login (auto-create account) ----
  const c1 = await connectAndHandshake(LOGIN);
  say("c1 handshake");
  const c2 = await connectAndHandshake(LOGIN);
  say("c2 handshake");
  await login(c1, `smoke${RUN}a`);
  await login(c2, `smoke${RUN}b`);
  say("c1/c2 login (1501 → 1004)");

  // ---- 2. channel entry + 6007 channel lists + entry broadcast ----
  const ch = new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0, 0]); // channel 1, tab 1
  c1.write(c1.codec.encodeC2S(6006, ch));
  await expectOp(c1, 6007);
  c2.write(c2.codec.encodeC2S(6006, ch));
  await expectOp(c2, 6007);
  await expectOp(c1, 6007); // c2's entry broadcast (full-list replacement)
  say("channel 6006/6007 + entry broadcast to c1");

  // ---- 3. room create → 6017 occupancy burst (t4 + t1) ----
  const create = new Uint8Array(54);
  create.set(fixed("SmokeRoom", 33), 0);
  c1.write(c1.codec.encodeC2S(8019, create));
  const cue = await expectOp(c1, 8010);
  const roomId = u32(cue, 0);
  await expectOp(c1, 8725);
  await expectOp(c1, 8727);
  await expectOp(c1, 3002);
  await expectOp(c1, 6017); // t4 clear
  await expectOp(c1, 6017); // t1 self
  await expectOp(c2, 3002); // room list refresh
  say(`room created id=${roomId}`);

  // ---- 4. peer joins → 6017 t1 to both sides ----
  const join = new Uint8Array(8);
  join.set(le32(roomId), 4);
  c2.write(c2.codec.encodeC2S(8005, join));
  await expectOp(c2, 4006);
  await expectOp(c2, 8010);
  await expectOp(c2, 8725);
  await expectOp(c2, 8727);
  await expectOp(c2, 3002);
  await expectOp(c2, 6017); // t4
  await expectOp(c2, 6017); // t1 alice
  await expectOp(c2, 6017); // t1 bob
  await expectOp(c1, 3002);
  await expectOp(c1, 6017); // t1 bob announce
  say("peer joined, occupancy synced");

  // ---- 5. room chat 5001 → 5002 broadcast to both ----
  const text = new TextEncoder().encode("hello smoke");
  const chat = new Uint8Array(8 + text.length);
  chat.set(le32(3), 0); // chatType (server re-derives room context)
  chat.set(le32(text.length), 4);
  chat.set(text, 8);
  c1.write(c1.codec.encodeC2S(5001, chat));
  const got1 = await expectOp(c1, 5002);
  const got2 = await expectOp(c2, 5002);
  const dec = new TextDecoder("latin1");
  if (!dec.decode(got1).includes("hello smoke")) fail("c1 5002 missing chat text");
  if (!dec.decode(got2).includes("hello smoke")) fail("c2 5002 missing chat text");
  say(`room chat 5001 → 5002 ×2 (lens ${got1.length}/${got2.length})`);

  // ---- 6. owner start → 6025(0) → startgame chain ----
  c1.write(c1.codec.encodeC2S(6022, new Uint8Array(4)));
  if (u32(await expectOp(c1, 6025), 0) !== 0) fail("6025 code != 0");
  await expectOp(c1, 3002);
  await expectOp(c2, 3002);
  say("6022 → 6025 code 0 + status broadcasts");

  const readStart = async (c: TestClient) => {
    await expectOp(c, 8725);
    await expectOp(c, 8727);
    const p8014 = await expectOp(c, 8014);
    if (u32(p8014, 0) !== 0) fail("8014 accept != 0");
    if (u32(p8014, 4) !== 0) fail("8014 data[1] != 0 (client no-op gate)");
    const p8024 = await expectOp(c, 8024);
    if (u32(p8024, 4) !== roomId) fail("8024 roomId mismatch");
    const p8066 = await expectOp(c, 8066);
    if (u32(p8066, 0) !== 0) fail("8066 type != 0 (arm conn-B)");
    const p8070 = await expectOp(c, 8070);
    if (u32(p8070, 0) !== 0) fail("8070 code != 0");
    return { sys20: u32(p8066, 4), sys24: u32(p8066, 8), ip: cstr(p8066, 12, 16), port: u16(p8066, 28) };
  };
  const a = await readStart(c1);
  const b = await readStart(c2);
  if (a.sys20 === b.sys20) fail("8066 sys20 not per-player");
  say(`startgame chain OK — conn-B dest ${a.ip}:${a.port}`);

  // ---- 7. connection B bind (9002 [sys20][sys24] → 9006) ----
  const conPort = a.port || CONNB_FALLBACK;
  const b1 = await connectAndHandshake(conPort);
  const b2 = await connectAndHandshake(conPort);
  const ids = (s: { sys20: number; sys24: number }) => new Uint8Array(le32(s.sys20).concat(le32(s.sys24)));
  b1.write(b1.codec.encodeC2S(9002, ids(a)));
  await expectOp(b1, 9006);
  b2.write(b2.codec.encodeC2S(9002, ids(b)));
  await expectOp(b2, 9006);
  say(`conn-B bound :${conPort} (9006 ×2)`);

  // ---- 8. inner relay A → B, hash dedupe, B → A ----
  const f1 = innerFrame(6600, new TextEncoder().encode("hello-game"));
  b1.write(b1.codec.encodeC2S(9004, f1));
  const got = await expectOp(b2, 9005);
  if (got.length !== f1.length || got[0] !== 1 || u32(got, 1) === 0)
    fail(`9005 envelope wrong (len ${got.length} flag ${got[0]})`);
  const p1 = parseInner(got.subarray(5));
  if (p1.op !== 6600 || new TextDecoder().decode(p1.body) !== "hello-game")
    fail(`9005 inner ${p1.op} body mismatch`);
  say("9004 → 9005 relay A→B (flag + servertick)");

  b2.write(b2.codec.encodeC2S(9004, f1)); // identical → dedupe
  let dupDropped = false;
  try {
    await b1.reader.readEncrypted(b1.codec, 300);
  } catch {
    dupDropped = true;
  }
  if (!dupDropped) fail("duplicate 9004 was re-fanned (dedupe broken)");
  say("identical re-relay dropped within 3 s (hash dedupe)");

  const f2 = innerFrame(6601, new Uint8Array([1, 2, 3]));
  b2.write(b2.codec.encodeC2S(9004, f2));
  const gotA = await expectOp(b1, 9005);
  if (parseInner(gotA.subarray(5)).op !== 6601) fail("reverse relay op != 6601");
  say("9004 → 9005 relay B→A");

  // ---- 9. match end: both conn-B close → 8064 + status back ----
  b1.end();
  b2.end();
  await Bun.sleep(300);
  const ge1 = await expectOp(c1, 8064);
  if (ge1.length !== 0) fail("8064 body != empty");
  await expectOp(c2, 8064);
  const back = await expectOp(c1, 3002);
  if (u32(back, 8 + 66) !== 0) fail("3002 status != 0 after game end");
  say("both conn-B closed → 8064 ×2 + status=0 broadcast");

  c1.end();
  c2.end();
  console.log("\nSMOKE PASS — full journey OK against the running instance.");
}

main().catch((e) => {
  console.error(`\nSMOKE FAIL @ ${e instanceof Error ? e.message : e}`);
  process.exit(1);
});
