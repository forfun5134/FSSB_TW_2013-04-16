/**
 * End-to-end integration test: runs the same login/channel/lobby/room flow as
 * server/test_client.py against the TypeScript server (in-memory SQLite).
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { createConnection } from 'node:net';
import { Coder, handshakePayload, parseHandshake } from '../src/coder.ts';
import { listen, type Listener } from '../src/listen.ts';
import { World } from '../src/world.ts';
import { plainHeader } from '../src/protocol.ts';

let listener: Listener | null = null;
let port = 0;

/** Fresh in-memory world + listener (each test is isolated). */
async function start(): Promise<World> {
  const world = new World(':memory:');
  listener = listen(0, '127.0.0.1', world, () => {});
  await new Promise<void>((r) => listener!.server.once('listening', () => r()));
  const addr = listener!.server.address();
  if (addr && typeof addr === 'object') port = addr.port;
  return world;
}

async function stop(): Promise<void> {
  if (listener) await listener.close();
  listener = null;
}

interface Client {
  send(pid: number, payload: Uint8Array): void;
  /** Read the next S->C packet. */
  recv(): Promise<{ pid: number; body: Uint8Array }>;
  /** Non-blocking: the next packet if one is already buffered, else null. */
  recvNow(): { pid: number; body: Uint8Array } | null;
  close(): void;
}

function connect(): Promise<Client> {
  return new Promise((resolve, reject) => {
    const sock = createConnection({ host: '127.0.0.1', port }, () => {
      sock.write(plainHeader(10, 0));
    });
    const coder = new Coder();
    let stage: 'hello' | 'ready' = 'hello';
    let encrypted = false;
    let buf = new Uint8Array(0);
    let closed = false;
    const waiters: Array<(v: { pid: number; body: Uint8Array }) => void> = [];
    const pending: Array<{ pid: number; body: Uint8Array }> = [];
    let client!: Client;

    const wake = (pid: number, body: Uint8Array) => {
      const w = waiters.shift();
      if (w) w({ pid, body });
      else pending.push({ pid, body });
    };

    const pump = () => {
      for (;;) {
        if (buf.length < 8) return;
        const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
        if (!encrypted) {
          const pid = dv.getUint16(4, true);
          const len = dv.getUint16(6, true);
          if (buf.length < 8 + len) return;
          const body = buf.subarray(8, 8 + len);
          buf = buf.subarray(8 + len);
          if (stage === 'hello' && pid === 11) {
            const { skey, ckey } = parseHandshake(body);
            coder.init(skey, ckey);
            sock.write(plainHeader(12, 0));
            stage = 'ready';
            encrypted = true;
            resolve(client);
            continue;
          }
          wake(pid, body);
          continue;
        }
        const len = ((buf[2]! | (buf[4]! << 8)) ^ coder.s2Key) & 0xffff;
        if (buf.length < 8 + len) return;
        const frame = buf.subarray(0, 8 + len);
        buf = buf.subarray(8 + len);
        try {
          const { pid, body } = coder.decodeSc(frame);
          wake(pid, body);
        } catch {
          return;
        }
      }
    };

    sock.on('data', (d: Buffer) => {
      const merged = new Uint8Array(buf.length + d.length);
      merged.set(buf, 0);
      merged.set(d, buf.length);
      buf = merged;
      pump();
    });
    sock.on('error', reject);
    sock.on('close', () => {
      closed = true;
    });

    client = {
      send(pid, payload) {
        sock.write(
          encrypted
            ? coder.encodeCs(pid, payload)
            : new Uint8Array([...plainHeader(pid, payload.length), ...payload]),
        );
      },
      recvNow() {
        return pending.length ? pending.shift()! : null;
      },
      recv() {
        if (pending.length) return Promise.resolve(pending.shift()!);
        return new Promise((res, rej) => {
          if (closed) return rej(new Error('closed'));
          waiters.push(res);
        });
      },
      close() {
        sock.end();
      },
    };
  });
}

/**
 * Resolve with `true` when nothing arrived during `ms`.
 *
 * It must NOT use `recv()`: racing a `recv()` against a timer leaves a dangling
 * waiter in the queue, which then swallows the *next* real packet (that is how
 * `6034 -> 4010` started seeing `6041`).  `recvNow` only looks at packets that
 * are already buffered.
 */
async function quiet(c: Client, ms = 120): Promise<boolean> {
  await new Promise((res) => setTimeout(res, ms));
  const had = c.recvNow();
  if (had) throw new Error(`expected silence, got ${had.pid}`);
  return !had;
}

/** little-endian `u32` as a 4-byte array (packet payloads are hand-built here). */
function u32(v: number): Uint8Array {
  return new Uint8Array(new Uint32Array([v]).buffer);
}

function expectPacket(
  c: Client,
  pid: number,
  label: string,
): Promise<Uint8Array> {
  return c.recv().then((r) => {
    expect(r.pid, `${label}: got ${r.pid}`).toBe(pid);
    return r.body;
  });
}

/**
 * Same as `expectPacket`, but drops the in-room roster chatter (6017) that the
 * room layer broadcasts on every ready/team change.
 */
async function expectGamePacket(
  c: Client,
  pid: number,
  label: string,
): Promise<Uint8Array> {
  for (;;) {
    const r = await c.recv();
    if (r.pid === 6017) continue;
    expect(r.pid, `${label}: got ${r.pid}`).toBe(pid);
    return r.body;
  }
}

describe('server integration', () => {
  afterEach(async () => {
    await stop();
  });

  test('full login/channel/lobby/room flow', async () => {
    const world = await start();
    const c = await connect();
    const enc = new TextEncoder();

    // 1003 C2S_REQ_USERCERT (official short layout)
    const cert = new Uint8Array([
      ...enc.encode('tester'.padEnd(17, '\0')),
      ...enc.encode('TESTER'.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0,
      0,
    ]);
    c.send(1003, cert);
    let body = await expectPacket(c, 1004, '1003 -> 1004');
    // `CFSLoginThread::SendLoginResult`: iErrorCode + szUKey[33] +
    // szLoginTime[21] + szBillingID[131].  The client's
    // `Process_UserCertResult` reads all three; a 4-byte reply underruns.
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(0);
      expect(body.length).toBe(4 + 33 + 21 + 131);
      const stamp = new TextDecoder().decode(body.subarray(4 + 33, 4 + 33 + 14));
      expect(/^\d{14}$/.test(stamp)).toBe(true);
    }

    // 6008 -> 6007
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    body = await expectPacket(c, 6007, '6008 -> 6007');
    expect(body.length).toBe(86);

    // 6010 -> 6009
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    body = await expectPacket(c, 6009, '6010 -> 6009');
    expect(body.length).toBe(39);

    // 6038 -> 6039 (user info).  The group byte is 1 byte, not 4, and the
    // level/exp block is a *short* tail after iExp.
    c.send(6038, new Uint8Array([0, 0, ...enc.encode('TESTER'.padEnd(15, '\0'))]));
    body = await expectPacket(c, 6039, '6038 -> 6039');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getUint8(0)).toBe(1); // btOk
      expect(dv.getInt16(1, true)).toBe(0); // sType
      // szGameID[15] at 3..17, then the 1-byte bGroup at 18
      expect(dv.getUint8(18)).toBe(0); // bGroup (BYTE)
      expect(dv.getInt16(19, true)).toBe(0); // sIsFriend
      // szClubName[21] at 21..41
      expect(dv.getInt16(42, true)).toBe(1); // iCharacterType
      expect(dv.getInt16(44, true)).toBe(1); // iFace
      expect(dv.getInt16(46, true)).toBe(0); // iItemNum
      expect(dv.getInt16(48, true)).toBe(0); // iSex
      // tail: iExp, iExpMin, iExpMax (3 ints) then 3 shorts
      const tailStart = body.length - 12 - 6;
      expect(dv.getInt32(tailStart, true)).toBe(0); // iExp
      expect(dv.getInt32(tailStart + 4, true)).toBe(0); // iExpMin  (Lv 1)
      expect(dv.getInt32(tailStart + 8, true)).toBe(100); // iExpMax (Lv 2)
      expect(dv.getInt16(tailStart + 12, true)).toBe(0); // iGamePosition
      expect(dv.getInt16(tailStart + 14, true)).toBe(1); // iLv
      expect(dv.getInt16(tailStart + 16, true)).toBe(0); // iLeague
      expect(tailStart + 18).toBe(body.length); // nothing left over
    }

    // 6012 -> 6011
    c.send(6012, new Uint8Array([1, 0, 0, 0]));
    body = await expectPacket(c, 6011, '6012 -> 6011');
    // 15 ints (iResult, iIsEmptySlot, iSlotType, iCurSlotNum, iTotalSlotNum,
    // szGameID+3 ints, Lv..iItemNum) + szGameID[15] + iItemNum feature ints.
    // An empty wardrobe therefore still produces a 71-byte packet that ends
    // exactly where the client's `B_PACKET_GET_ARRAY` loop stops.
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(71);
      expect(dv.getInt32(0, true)).toBe(1); // iResult
      // szGameID sits at 5*4 = 20, MAX_USERID_LENGTH+1 = 15 bytes
      expect(
        new TextDecoder().decode(body.subarray(20, 35)).replace(/\0.*/, ''),
      ).toBe('TESTER');
      expect(dv.getInt32(35, true)).toBe(1); // iLv
      expect(dv.getInt32(43, true)).toBe(0); // iGamePosition
      expect(dv.getInt32(55, true)).toBe(0); // iClubNum
      expect(dv.getInt32(67, true)).toBe(0); // iItemNum
    }

    // 3001 -> 3002 (OP0/OP4)
    c.send(3001, new Uint8Array(16));
    const ops: number[] = [];
    for (;;) {
      body = await expectPacket(c, 3002, '3001 -> 3002');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      ops.push(dv.getInt32(4, true));
      if (dv.getInt32(4, true) === 4) break;
    }
    expect(ops).toEqual([0, 4]);

    // 3005 -> 3006
    const create = new Uint8Array([
      0, 0, 0, 0,
      ...enc.encode('Test Room'.padEnd(33, '\0')),
      ...new Uint8Array(17),
      2, 0, 0, 0,
      1, 0, 0, 0,
    ]);
    c.send(3005, create);
    body = await expectPacket(c, 3006, '3005 -> 3006');
    expect(new DataView(body.buffer).getInt32(0, true)).toBe(1);
    // `SendUniformInfo(0)` right after the create-room result -> 6087 iEnable 0.
    body = await expectPacket(c, 6087, '3005 -> 6087');
    expect(new DataView(body.buffer).getInt32(0, true)).toBe(0);

    // 3007 -> 3008
    c.send(
      3007,
      new Uint8Array([
        0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      ]),
    );
    body = await expectPacket(c, 3008, '3007 -> 3008');
    expect(new DataView(body.buffer).getInt32(4, true)).toBe(1);
    // `SendUniformInfo(0)` after the join result -> 6087 iEnable 0.
    body = await expectPacket(c, 6087, '3007 -> 6087');
    expect(new DataView(body.buffer).getInt32(0, true)).toBe(0);

    // 6018 -> 6017 (OP0/OP1/OP1/OP4)
    c.send(6018, new Uint8Array(0));
    const opSeq: number[] = [];
    for (;;) {
      body = await expectPacket(c, 6017, '6018 -> 6017');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      const code = dv.getInt32(0, true);
      opSeq.push(code);
      if (code === 4) break;
    }
    expect(opSeq).toEqual([0, 1, 1, 4]);

    // match start: 6022 (chief) -> 6083 -> 6084 -> 6030 -> 6031 -> 6025
    c.send(6022, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6023, '6022 -> 6023');
    body = await expectPacket(c, 6083, '6083 -> 6083');
    expect(body.length).toBe(19);
    c.send(6084, new Uint8Array([1, 0, 0, 0]));

    // 6030 (`S2C_INITIALGAME_REQ`, official `GameLoad`/`MakeLoadData`)
    //   int memberCount + memberCount * 113 + int pairCount + int mode
    body = await expectPacket(c, 6030, '6084 -> 6030');
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    expect(dv.getInt32(0, true)).toBe(2);
    expect(body.length).toBe(4 + 2 * 113 + 8);
    // first record: gameid[15] + 2 unknown bytes, then iID/iTeamIdx
    expect(new TextDecoder().decode(body.subarray(4, 15)).replace(/\0+$/, '')).toBe(
      'TESTER',
    );
    expect(dv.getInt32(4 + 17, true)).toBe(1);
    expect(dv.getInt32(4 + 17 + 4, true)).toBe(0);
    // second record starts one record later and is seat 2
    expect(dv.getInt32(4 + 113 + 17, true)).toBe(2);

    // 6031 with every seat acked -> GameStartReady -> 6025 (26 B)
    c.send(6031, new Uint8Array([1, 0, 0, 0]));
    body = await expectPacket(c, 6025, '6031 -> 6025');
    expect(body.length).toBe(26);

    // 7043 thumbnail record: `CheckThumbnailRecord` only broadcasts on every
    // *third* improvement, and only after the category threshold is met.
    // Six 3-pointers take the player to point3 = 18 and the room to RANK_3POINT.
    c.send(6024, new Uint8Array(0));
    for (let i = 1; i <= 3; i++) {
      c.send(6028, new Uint8Array([...u32(1), ...u32(3), ...u32(0)]));
      await expectPacket(c, 6029, `6028 -> 6029 (#${i})`);
    }
    await quiet(c); // turns 1 and 2 stay silent (turn % 3 != 0)

    // 6034 -> 4010 + 6041
    c.send(6034, new Uint8Array(0));
    body = await expectPacket(c, 4010, '6034 -> 4010');
    expect(body.length).toBe(135);
    body = await expectPacket(c, 6041, '6034 -> 6041');
    expect(body.length).toBe(4);

    // item page / skill shop / pre-game / anti-cheat
    c.send(6063, new Uint8Array(0));
    body = await expectPacket(c, 6064, '6063 -> 6064');
    expect(body.length).toBe(4);

    // 6065 is (iItemKind, iPage) — the old 12-byte request had a stray 3rd int
    c.send(6065, new Uint8Array([0, 0, 0, 0, 1, 0, 0, 0]));
    body = await expectPacket(c, 6066, '6065 -> 6066');
    {
      // empty page: iItemKind, iPage, iItemNum = 3 ints
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(12);
      expect(dv.getInt32(0, true)).toBe(0); // iItemKind
      expect(dv.getInt32(4, true)).toBe(1); // iPage
      expect(dv.getInt32(8, true)).toBe(0); // iItemNum
    }

    // 6066 with a 期限 item (iPropertyType=1) and a stat item (iPropertyKind=2)
    {
      world.putItem('TESTER', {
        slot: 0,
        item: 120000,
        status: 0,
        day: -1,
        hour: 0,
        min: 0,
        price: 400,
        prop: 1,
        kind: 0,
        expBonus: 10,
        pointBonus: 20,
        remain: 0,
        stats: [],
      });
      world.putItem('TESTER', {
        slot: 1,
        item: 130000,
        status: 0,
        day: 0,
        hour: 0,
        min: 0,
        price: 0,
        prop: 0,
        kind: 2,
        expBonus: 0,
        pointBonus: 0,
        remain: 0,
        stats: [
          { stat: 3, value: 5 },
          { stat: 4, value: 7 },
        ],
      });
    }
    c.send(6065, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]));
    body = await expectPacket(c, 6066, '6065 -> 6066 (2 items)');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(8, true)).toBe(2); // iItemNum
      // item 0: slot, code, sellPrice, state, prop=1, day/hour/min, kind=0,
      //         expBonus, pointBonus  -> 11 ints
      let off = 12;
      const read = (n: number) => {
        const v = Array.from({ length: n }, (_, i) => dv.getInt32(off + i * 4, true));
        off += n * 4;
        return v;
      };
      expect(read(5)).toEqual([0, 120000, 400, 0, 1]);
      expect(read(3)).toEqual([-1, 0, 0]); // iDay, iHour, iMin
      expect(read(3)).toEqual([0, 10, 20]); // kind, expBonus, pointBonus
      // item 1: prop=0 -> no day/hour/min, kind=2 -> 2×(stat,value)
      expect(read(5)).toEqual([1, 130000, 0, 0, 0]);
      expect(read(3)).toEqual([2, 3, 5]);
      expect(read(2)).toEqual([4, 7]);
      expect(off).toBe(body.length);
    }

    c.send(6105, new Uint8Array([0, 0, 0, 0, 1, 0, 0, 0]));
    body = await expectPacket(c, 6106, '6105 -> 6106');
    expect(body.length).toBe(12);

    // 6108: iSuccess, iCategory, iSkillNo — the emulator has no skill shop, so
    // it answers the official "buying disabled" code -14 rather than 0.
    c.send(6107, new Uint8Array([0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]));
    body = await expectPacket(c, 6108, '6107 -> 6108');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(12);
      expect(dv.getInt32(0, true)).toBe(-14);
      expect(dv.getInt32(4, true)).toBe(0); // iCategory
      expect(dv.getInt32(8, true)).toBe(1); // iSkillNo
    }

    // 6085 -> 6086 only on a real 5-win bonus; a 2-player room never gets one
    // (official `CheckGameBonusMode`), so the next packet must be something else.
    c.send(6085, new Uint8Array([7, 0, 0, 0]));
    c.send(6205, new Uint8Array([1, 0]));
    body = await expectPacket(c, 6206, '6085 -> (no 6086) -> 6206');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt16(0, true)).toBe(1);
      expect(dv.getInt16(2, true)).toBe(1);
    }

    // 6113/6115 must answer with a readable header, not an empty payload
    c.send(6113, new Uint8Array(0));
    body = await expectPacket(c, 6114, '6113 -> 6114');
    expect(body.length).toBe(4);
    c.send(6115, new Uint8Array(0));
    body = await expectPacket(c, 6116, '6115 -> 6116');
    expect(body.length).toBe(12); // i32 + i16 + i16 + i32

    // 6058 half time: only the chief, and it is per-team state, not a reply
    // pair.  `me.team` is 0 here, so the first request sends 6059 with
    // `bStatus = 0` and the second one sends an empty 6060.
    c.send(6058, new Uint8Array(0));
    body = await expectPacket(c, 6059, '6058 -> 6059');
    expect(body.length).toBe(1);
    expect(body[0]).toBe(0);
    c.send(6058, new Uint8Array(0));
    body = await expectPacket(c, 6060, '6058 -> 6060');
    expect(body.length).toBe(0);

    // 6089 uniform: mode 1 answers *only* 6090, and only when the club-uniform
    // flag flips.  The emulator has no club uniforms, so both `iType = 0` and
    // `iType = 1` are silent -- 6087 belongs to mode 0 (room entry).
    for (const iType of [0, 1]) {
      c.send(6089, u32(iType));
      await quiet(c, 250);
    }

    // 6069 -> 6070: op stream in, op stream out ending with -1.
    c.send(
      6069,
      new Uint8Array([2, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0]),
    );
    body = await expectPacket(c, 6070, '6069 -> 6070');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(28); // 2×(op, success, item) + ending -1
      expect(dv.getInt32(0, true)).toBe(0); // iOp
      expect(dv.getInt32(4, true)).toBe(-1); // iSuccess
      expect(dv.getInt32(8, true)).toBe(5); // iItem
      expect(dv.getInt32(12, true)).toBe(2); // iOp of the 2nd op (iOpNext)
      expect(dv.getInt32(16, true)).toBe(-1); // iSuccess of 2nd op
      expect(dv.getInt32(20, true)).toBe(7); // iItem of 2nd op
      expect(dv.getInt32(24, true)).toBe(-1); // iEndOp
    }

    c.send(6382, new Uint8Array(40));
    body = await expectPacket(c, 6383, '6382 -> 6383');
    expect(body.length).toBe(4);

    // lobby mode select
    c.send(6205, new Uint8Array([1, 0]));
    body = await expectPacket(c, 6206, '6205 -> 6206');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt16(0, true)).toBe(1);
      expect(dv.getInt16(2, true)).toBe(1);
    }

    // game layer control (docs/game_layer.md §4)
    // 7103: all three options start at 0 (`CFSGameUser` ctor memsets
    // `m_bEnableOpt`), so asking for 0 is a no-op and `Process_FSSetOption`
    // returns **without any packet**.
    c.send(7103, new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]));
    c.send(7103, new Uint8Array([1, 0, 0, 0, 1, 0, 0, 0]));
    body = await expectPacket(c, 7104, '7103 -> 7104');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(1); // iType (whisper)
      expect(dv.getInt32(4, true)).toBe(1); // iOp
      expect(dv.getInt32(8, true)).toBe(0); // iResult = 0
    }
    // unknown iType -> iResult = -1
    c.send(7103, new Uint8Array([9, 0, 0, 0, 1, 0, 0, 0]));
    body = await expectPacket(c, 7104, '7103 -> 7104 (-1)');
    expect(
      new DataView(body.buffer, body.byteOffset).getInt32(8, true),
    ).toBe(-1);

    c.send(7107, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]));
    body = await expectPacket(c, 7108, '7107 -> 7108');
    expect(body.length).toBe(4 + 4 + 128);

    // 7105 `C2S_EXIT_USERLIST` and 7204 `C2S_LEAGUE_UP_RES` have no S->C peer
    // (no `case 7105`/`case 0x1C23` in the exe, no official composer), so both
    // must stay silent.  Prove it with the 6078 sentinel: if either replied,
    // the next packet would not be 6077.
    c.send(7105, new Uint8Array([0, 0, 0, 0]));
    c.send(7204, new Uint8Array([0, 0, 0, 0]));
    c.send(6078, new Uint8Array(0));
    body = await expectPacket(c, 6077, '7105 / 7204 stay silent');
    expect(body.length).toBe(12);

    // The eight dead game-layer requests (`CRoomProcessPacket.cpp:116-123` plus
    // 7036/7053/7061) must not answer either — 7063 in particular belongs to
    // 7065, not to 7061.
    for (const pid of [7004, 7006, 7008, 7010, 7016, 7020, 7036, 7053, 7061]) {
      c.send(pid, new Uint8Array(16));
    }
    c.send(6078, new Uint8Array(0));
    body = await expectPacket(c, 6077, 'dead game requests stay silent');
    expect(body.length).toBe(12);

    // `Process_FSLExitTraining`: 6251 (short channelType, short gameMode)
    // first, then 7102 with iSuccess = 0 (the old code sent 1 and no 6251).
    c.send(7101, new Uint8Array(0));
    body = await expectPacket(c, 6251, '7101 -> 6251');
    expect(body.length).toBe(4);
    body = await expectPacket(c, 7102, '7101 -> 7102');
    expect(body.length).toBe(4);
    expect(new DataView(body.buffer).getInt32(0, true)).toBe(0);

    c.close();
  }, 15000);

  test('room broadcast: team change / ready reach the other player', async () => {
    await start();
    const a = await connect();
    const b = await connect();
    const enc = new TextEncoder();

    const cert = (gid: string) =>
      new Uint8Array([
        ...enc.encode('tester'.padEnd(17, '\0')),
        ...enc.encode(gid.padEnd(17, '\0')),
        ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
        ...enc.encode('A187FC0631150D53'),
        ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
        0, 0, 0, 0,
        0,
      ]);

    a.send(1003, cert('TESTER'));
    await expectPacket(a, 1004, 'a:1004');
    b.send(1003, cert('TESTER2'));
    await expectPacket(b, 1004, 'b:1004');

    // A creates room 1000
    a.send(3005, new Uint8Array([
      0, 0, 0, 0,
      ...enc.encode('Room'.padEnd(33, '\0')),
      ...new Uint8Array(17),
      8, 0, 0, 0,
      1, 0, 0, 0,
    ]));
    await expectPacket(a, 3006, 'a:3006');
    await expectPacket(a, 6087, 'a:6087');

    // B joins room 1000
    b.send(3007, new Uint8Array([
      0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]));
    await expectPacket(b, 3008, 'b:3008');
    await expectPacket(b, 6087, 'b:6087');

    // drain the roster A already knows about
    a.send(6018, new Uint8Array(0));
    for (;;) {
      const r = await a.recv();
      if (r.pid !== 6017) throw new Error(`a expected 6017, got ${r.pid}`);
      if (new DataView(r.body.buffer).getInt32(0, true) === 4) break;
    }

    // A changes team -> B must receive a 6017 OP1 for A
    a.send(6020, new Uint8Array([1, 0, 0, 0]));
    // A gets its own full roster; skip it until the OP4 terminator
    for (;;) {
      const r = await a.recv();
      if (r.pid !== 6017) throw new Error(`a expected 6017, got ${r.pid}`);
      if (new DataView(r.body.buffer).getInt32(0, true) === 4) break;
    }
    const bGot = await b.recv();
    expect(bGot.pid).toBe(6017);
    expect(new DataView(bGot.body.buffer).getInt32(0, true)).toBe(1);

    // B readies up -> A must receive a 6017 OP2 for B
    b.send(6022, new Uint8Array([1, 0, 0, 0]));
    const bAck = await b.recv();
    expect(bAck.pid).toBe(6023);
    const aGot = await a.recv();
    expect(aGot.pid).toBe(6017);
    expect(new DataView(aGot.body.buffer).getInt32(0, true)).toBe(2);

    // ---- 6044 -> 6045: the per-member `iGamePosition` is the stored one -----
    // `CFSGameRoom::SendRoomMemberList` sends `AvatarInfo.Status.iGamePosition`,
    // not a constant (the old handler sent a literal 1).
    a.send(6044, new Uint8Array([0, 0, 0, 0, 232, 3, 0, 0]));
    let body = await expectPacket(a, 6045, 'a:6045');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(0); // iMode
      expect(dv.getInt32(4, true)).toBe(1000); // iRoomID
      const n = dv.getInt32(8, true);
      expect(body.length).toBe(12 + n * 19);
      // first seat's position (default 1)
      expect(dv.getInt32(12 + 15, true)).toBe(1);
    }

    // ---- 6055 -> 6056: chief only, broadcast to the room -------------------
    // A is the chief, B is not.  A asks slot 0 -> pos 3; both must see the same
    // `short sSlotNum, short sPos`.
    a.send(6055, new Uint8Array([0, 0, 3, 0]));
    body = await expectPacket(a, 6056, 'a:6056');
    expect(body.length).toBe(4);
    expect(new DataView(body.buffer, body.byteOffset).getInt16(0, true)).toBe(0);
    expect(new DataView(body.buffer, body.byteOffset).getInt16(2, true)).toBe(3);
    body = await expectPacket(b, 6056, 'b:6056 (broadcast)');
    expect(new DataView(body.buffer, body.byteOffset).getInt16(2, true)).toBe(3);

    // the stored position changed, so a fresh 6045 shows 3 too
    a.send(6044, new Uint8Array([0, 0, 0, 0, 232, 3, 0, 0]));
    body = await expectPacket(a, 6045, 'a:6045 (after 6055)');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      const n = dv.getInt32(8, true);
      const positions: number[] = [];
      for (let i = 0; i < n; i++) {
        positions.push(dv.getInt32(12 + i * 19 + 15, true));
      }
      expect(positions).toContain(3);
    }

    // B is not the chief -> `IsTeamChief()` gate, so its 6055 is dropped.
    // Ordering probe: the next thing B sees must be the chief's own move
    // (pos 5), not a leaked answer to B's rejected request (pos 4).
    b.send(6055, new Uint8Array([0, 0, 4, 0]));
    a.send(6055, new Uint8Array([0, 0, 5, 0]));
    body = await expectPacket(b, 6056, 'b:6056 (chief move only)');
    expect(new DataView(body.buffer, body.byteOffset).getInt16(2, true)).toBe(5);
    await expectPacket(a, 6056, 'a:6056 (chief move)');

    a.close();
    b.close();
  }, 15000);

  /**
   * Game layer end-to-end: 6024 -> 6025, 6031 -> 6030, 6028, 7051 (half time
   * then final), 7052/7013 per team.  Mirrors docs/game_layer.md §6 and the
   * official `SetReady`/`GameStartReady`/`ChangeScore`/`SendGameResult` chain.
   */
  test('match flow: 6025 -> 6030 -> 6028 -> 7052 -> 7013', async () => {
    const world = await start();
    const a = await connect();
    const b = await connect();
    const enc = new TextEncoder();

    const cert = (gid: string) =>
      new Uint8Array([
        ...enc.encode('tester'.padEnd(17, '\0')),
        ...enc.encode(gid.padEnd(17, '\0')),
        ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
        ...enc.encode('A187FC0631150D53'),
        ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
        0, 0, 0, 0,
        0,
      ]);

    const join = async (c: typeof a, gid: string, team: number, room: boolean) => {
      c.send(1003, cert(gid));
      await expectGamePacket(c, 1004, `${gid}:1004`);
      c.send(6008, new Uint8Array(4));
      await expectGamePacket(c, 6007, `${gid}:6007`);
      c.send(6010, new Uint8Array([1, 0, 0, 0]));
      await expectGamePacket(c, 6009, `${gid}:6009`);
      c.send(6012, new Uint8Array([1, 0, 0, 0]));
      await expectGamePacket(c, 6011, `${gid}:6011`);
      if (room) {
        c.send(3005, new Uint8Array([
          0, 0, 0, 0,
          ...enc.encode('Match'.padEnd(33, '\0')),
          ...new Uint8Array(17),
          8, 0, 0, 0,
          1, 0, 0, 0,
        ]));
        await expectGamePacket(c, 3006, `${gid}:3006`);
        await expectGamePacket(c, 6087, `${gid}:6087`);
      } else {
        c.send(3007, new Uint8Array([
          0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]));
        await expectGamePacket(c, 3008, `${gid}:3008`);
        await expectGamePacket(c, 6087, `${gid}:6087`);
      }
      // drain the roster snapshot
      c.send(6018, new Uint8Array(0));
      for (;;) {
        const r = await c.recv();
        if (r.pid !== 6017) throw new Error(`${gid} expected 6017, got ${r.pid}`);
        if (new DataView(r.body.buffer).getInt32(0, true) === 4) break;
      }
      if (team) {
        c.send(6020, new Uint8Array([team, 0, 0, 0]));
        for (;;) {
          const r = await c.recv();
          if (r.pid !== 6017) throw new Error(`${gid} expected 6017, got ${r.pid}`);
          if (new DataView(r.body.buffer).getInt32(0, true) === 4) break;
        }
      }
    };

    await join(a, 'PLAYER_A', 0, true);
    await join(b, 'PLAYER_B', 1, false);

    // B (not the chief) readies first: 6023 ack + a 6017 OP2 for the chief
    b.send(6022, new Uint8Array([1, 0, 0, 0]));
    await expectGamePacket(b, 6023, 'b:6023');
    await expectPacket(a, 6017, 'a:6017 (b ready)');
    // the chief readies last — `SetReady` only runs when the room is complete
    a.send(6022, new Uint8Array([1, 0, 0, 0]));
    await expectGamePacket(a, 6023, 'a:6023');
    await expectPacket(b, 6017, 'b:6017 (a ready)');

    // The chief's 6022 already triggered `SetReady` -> 6083 iType 0 + host gid
    let body = await expectGamePacket(a, 6083, 'a:6083');
    expect(body.length).toBe(19);
    expect(new DataView(body.buffer, body.byteOffset).getInt32(0, true)).toBe(0);
    expect(
      new TextDecoder()
        .decode(body.subarray(4, 18))
        .replace(/\0+$/, ''),
    ).toBe('PLAYER_A');
    await expectGamePacket(b, 6083, 'b:6083');

    // 6084 iType 0 asks the server to confirm the host address (6083 iType 1)
    a.send(6084, new Uint8Array([0, 0, 0, 0]));
    body = await expectGamePacket(a, 6083, 'a:6083 (iType 1)');
    expect(new DataView(body.buffer, body.byteOffset).getInt32(0, true)).toBe(1);

    // 6084 iType 1 = "my socket is up".  A is first, so no 6030 yet.
    a.send(6084, new Uint8Array([1, 0, 0, 0]));
    b.send(6084, new Uint8Array([1, 0, 0, 0]));

    // both sockets up -> ReadyHost -> 6030 to everyone
    body = await expectGamePacket(b, 6030, 'b:6030');
    expect(body.length).toBe(4 + 2 * 113 + 8);
    await expectGamePacket(a, 6030, 'a:6030');

    // 6031 ack from both -> GameStartReady -> 6025
    //   int iSuccess(0) + char ip[16] + u16 port + int iNetworkOption
    a.send(6031, new Uint8Array([1, 0, 0, 0]));
    b.send(6031, new Uint8Array([1, 0, 0, 0]));
    body = await expectGamePacket(a, 6025, 'a:6025');
    expect(body.length).toBe(26);
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(0); // iSuccess
      expect(dv.getUint16(20, true)).toBe(10002); // usPort
      expect(dv.getInt32(22, true)).toBe(0); // GetNetWorkType(): 0 = TCP
    }
    await expectGamePacket(b, 6025, 'b:6025');

    // 6024 closes the handshake: `GameStart` starts the clock, no reply
    a.send(6024, new Uint8Array(0));

    const roomId = 1000;
    const game = world.games.get(roomId)!;
    expect(game.status).toBe('game');
    expect(game.fullCourt).toBe(false);

    // 6028 `C2S_SCORE_ADD_REQ(userID, delta, shootTime)`.  The seat numbers
    // come from 6030's iID, i.e. 1 and 2, and team 1 is B.
    const scoreAdd = (c: typeof a, seat: number, delta: number) => {
      const w = new Uint8Array(8);
      const dv = new DataView(w.buffer);
      dv.setUint32(0, seat, true);
      dv.setUint32(4, delta, true);
      c.send(6028, w);
    };
    scoreAdd(a, 1, 3); // A: three pointer
    await expectGamePacket(a, 6029, 'a:6029');
    scoreAdd(b, 2, 2); // B: two pointer
    await expectGamePacket(b, 6029, 'b:6029');
    scoreAdd(a, 1, 1); // free throw: team score only
    await expectGamePacket(a, 6029, 'a:6029 (ft)');

    expect(game.score[0]).toBe(4);
    expect(game.score[1]).toBe(2);

    // 7014 records the attempt counters, no reply
    a.send(7014, new Uint8Array([3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    // 7030 assist is credited to the *named* seat, 7032/7034 to the sender
    b.send(7030, new Uint8Array([1, 0, 0, 0]));
    a.send(7028, new Uint8Array(0));
    a.send(7032, new Uint8Array(0));
    a.send(7034, new Uint8Array(0));
    // 7303 -> 7304 broadcast (userID[15] + int progress)
    a.send(7303, new Uint8Array([42, 0, 0, 0]));
    body = await expectGamePacket(a, 7304, '7304');
    expect(body.length).toBe(19);
    await expectGamePacket(b, 7304, 'b:7304');

    // 7051 sMode 0 = half time: both teams' full roster, no result tail
    a.send(7051, new Uint8Array([0, 0]));
    body = await expectGamePacket(a, 7052, 'a:7052 half');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt16(0, true)).toBe(0); // sMode 0
      expect(dv.getInt16(2, true)).toBe(4); // home
      expect(dv.getInt16(4, true)).toBe(2); // away
      // no team-name block in half court: 2 shorts + 2 * (2 + 1*27)
      expect(body.length).toBe(6 + 2 + 27 + 2 + 27);
    }
    await expectGamePacket(b, 7052, 'b:7052 half');
    expect(game.status).toBe('game'); // half time does not end the match

    // 7051 sMode 1 = final result: own record only, then the EXP tail
    a.send(7051, new Uint8Array([1, 0]));
    const finalA = await expectGamePacket(a, 7052, 'a:7052 final');
    const finalB = await expectGamePacket(b, 7052, 'b:7052 final');
    {
      const dv = new DataView(finalA.buffer, finalA.byteOffset, finalA.byteLength);
      expect(dv.getInt16(0, true)).toBe(1); // sMode 1
      expect(dv.getInt16(6, true)).toBe(1); // one own record in the home slot
      // record: gameid[15] then point/rebound/assist/steal/block/est (short each)
      const rec = 8 + 15;
      expect(dv.getInt16(rec, true)).toBe(3); // A scored 3 (the FT is not a record)
      expect(dv.getInt16(rec + 2, true)).toBe(1); // 1 rebound
      expect(dv.getInt16(rec + 4, true)).toBe(1); // 1 assist (from B's 7030)
      expect(dv.getInt16(rec + 6, true)).toBe(1); // 1 steal
      expect(dv.getInt16(rec + 8, true)).toBe(1); // 1 block
      // own record (2 + 27) then an empty away slot (2), then the tail
      // win(2) skillPoint(4) 5*short(10) expInc(4) 5*short(10) exp*3(12)
      // lvup(1) POG(15) = 58
      expect(finalA.length).toBe(6 + 2 + 27 + 2 + 58);
      expect(dv.getInt16(6 + 2 + 27 + 2, true)).toBe(1); // won
    }
    {
      const dv = new DataView(finalB.buffer, finalB.byteOffset, finalB.byteLength);
      expect(dv.getInt16(8 + 15, true)).toBe(2); // B's own record, home slot
      expect(dv.getInt16(6 + 2 + 27 + 2, true)).toBe(0); // lost
    }

    // the match is over -> 7013 per team, `(group, iTeam)`
    body = await expectGamePacket(a, 7013, 'a:7013');
    expect([...body]).toEqual([0, 0, 0, 0, 0]);
    body = await expectGamePacket(b, 7013, 'b:7013');
    // `BYTE byGroup + int iTeam` (little endian), iTeam 1 = away
    expect([...body]).toEqual([0, 1, 0, 0, 0]);
    expect(game.status).toBe('wait');

    a.close();
    b.close();
  }, 15000);

  /** 7065 `C2S_PEER_DISCONNECTED_REQ` -> 7063 `S2C_GAME_TERMINATED_REQ` broadcast. */
  test('peer disconnect mid-match broadcasts 7063 and ends the match', async () => {
    const world = await start();
    const a = await connect();
    const b = await connect();
    const enc = new TextEncoder();
    const cert = (gid: string) =>
      new Uint8Array([
        ...enc.encode('tester'.padEnd(17, '\0')),
        ...enc.encode(gid.padEnd(17, '\0')),
        ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
        ...enc.encode('A187FC0631150D53'),
        ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
        0, 0, 0, 0,
        0,
      ]);
    a.send(1003, cert('PEER_A'));
    await expectGamePacket(a, 1004, 'a:1004');
    b.send(1003, cert('PEER_B'));
    await expectGamePacket(b, 1004, 'b:1004');
    a.send(3005, new Uint8Array([
      0, 0, 0, 0,
      ...enc.encode('R'.padEnd(33, '\0')),
      ...new Uint8Array(17),
      8, 0, 0, 0,
      1, 0, 0, 0,
    ]));
    await expectGamePacket(a, 3006, 'a:3006');
    await expectGamePacket(a, 6087, 'a:6087');
    b.send(3007, new Uint8Array([
      0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]));
    await expectGamePacket(b, 3008, 'b:3008');
    await expectGamePacket(b, 6087, 'b:6087');
    b.send(6022, new Uint8Array([1, 0, 0, 0]));
    await expectGamePacket(b, 6023, 'b:6023');
    a.send(6022, new Uint8Array([1, 0, 0, 0]));
    await expectGamePacket(a, 6023, 'a:6023');
    // start the match: 6083 -> 6084 -> 6030 -> 6031 -> 6025 -> 6024
    await expectGamePacket(a, 6083, 'a:6083');
    await expectGamePacket(b, 6083, 'b:6083');
    a.send(6084, new Uint8Array([1, 0, 0, 0]));
    b.send(6084, new Uint8Array([1, 0, 0, 0]));
    await expectGamePacket(a, 6030, 'a:6030');
    await expectGamePacket(b, 6030, 'b:6030');
    a.send(6031, new Uint8Array([1, 0, 0, 0]));
    b.send(6031, new Uint8Array([1, 0, 0, 0]));
    await expectGamePacket(a, 6025, 'a:6025');
    await expectGamePacket(b, 6025, 'b:6025');
    a.send(6024, new Uint8Array(0));
    const game = world.games.get(1000)!;
    expect(game.status).toBe('game');

    a.send(7065, new Uint8Array(0));
    const t1 = await expectGamePacket(a, 7063, 'a:7063');
    const t2 = await expectGamePacket(b, 7063, 'b:7063');
    for (const t of [t1, t2]) {
      const dv = new DataView(t.buffer, t.byteOffset, t.byteLength);
      expect(dv.getInt32(0, true)).toBe(-1); // iErrorCode
      expect(t.length).toBe(19);
    }
    expect(game.status).toBe('game_end');

    a.close();
    b.close();
  }, 15000);

  /**
   * 5001 -> 5002 chat, 5001 whisper (iType 3) success/failure and 4001 -> 4002
   * room exit.  Mirrors `CLobbyProcessPacket::Process_FSLChat` (:1815) and
   * `CRoomProcessPacket::Process_FSRExitRoom` (:171).
   */
  test('chat 5001/5002 and room exit 4001/4002', async () => {
    await start();
    const a = await connect();
    const b = await connect();
    const enc = new TextEncoder();
    const dec = new TextDecoder('latin1');

    const cert = (gid: string) =>
      new Uint8Array([
        ...enc.encode('tester'.padEnd(17, '\0')),
        ...enc.encode(gid.padEnd(17, '\0')),
        ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
        ...enc.encode('A187FC0631150D53'),
        ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
        0, 0, 0, 0,
        0,
      ]);

    for (const [c, gid] of [[a, 'CHATTER_A'], [b, 'CHATTER_B']] as const) {
      c.send(1003, cert(gid));
      await expectPacket(c, 1004, `${gid}:1004`);
    }
    // A creates the room, B joins it
    a.send(3005, new Uint8Array([
      0, 0, 0, 0,
      ...enc.encode('Chat'.padEnd(33, '\0')),
      ...new Uint8Array(17),
      8, 0, 0, 0,
      1, 0, 0, 0,
    ]));
    await expectPacket(a, 3006, 'a:3006');
    await expectPacket(a, 6087, 'a:6087');
    b.send(3007, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    await expectPacket(b, 3008, 'b:3008');
    await expectPacket(b, 6087, 'b:6087');

    // ---- 5001 iType 0 -> 5002 to the whole room (sender included) ----------
    const text = enc.encode('hello room');
    // iType(4) + iChatSize(4) + szText[iChatSize] + NUL
    a.send(5001, new Uint8Array([
      0, 0, 0, 0,
      text.length, 0, 0, 0,
      ...text, 0,
    ]));
    for (const [c, who] of [[a, 'a'], [b, 'b']] as const) {
      const body = await expectPacket(c, 5002, `${who}:5002 (all)`);
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(0); // iType
      // szUserID is MAX_LOGINID_LENGTH+1 = 15, not 17
      expect(dec.decode(body.subarray(4, 4 + 15)).replace(/\0.*/, '')).toBe('CHATTER_A');
      expect(dv.getInt32(4 + 15, true)).toBe(text.length); // iLen
      // iLen + a NUL terminator (`B_PACKET_GET_CHARS` strcpy)
      expect(dec.decode(body.subarray(4 + 19, body.length - 1))).toBe('hello room');
      expect(body[body.length - 1]).toBe(0);
    }

    // ---- 5001 iType 3 (whisper) to an online user -------------------------
    b.send(1003, cert('CHATTER_B'));
    await expectPacket(b, 1004, 'b:1004 again');
    const wtext = enc.encode('psst');
    a.send(5001, new Uint8Array([
      3, 0, 0, 0,
      ...enc.encode('CHATTER_B'.padEnd(15, '\0')),
      4, 0, 0, 0,
      ...wtext, 0,
    ]));
    {
      const body = await expectPacket(b, 5002, 'b:5002 (whisper)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(3);
      expect(dec.decode(body.subarray(4, 19)).replace(/\0.*/, '')).toBe('CHATTER_A');
      expect(dec.decode(body.subarray(23, body.length - 1))).toBe('psst');
    }

    // ---- whisper to an offline user -> iType 5 + iResult -1 ---------------
    a.send(5001, new Uint8Array([
      3, 0, 0, 0,
      ...enc.encode('NOBODY'.padEnd(15, '\0')),
      2, 0, 0, 0,
      104, 105, 0,
    ]));
    {
      const body = await expectPacket(a, 5002, 'a:5002 (whisper fail)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(5); // iType
      expect(dv.getInt32(4, true)).toBe(-1); // iResult
      expect(dec.decode(body.subarray(8, 23)).replace(/\0.*/, '')).toBe('NOBODY');
      expect(dv.getInt32(23, true)).toBe(2); // iLen
      expect(dec.decode(body.subarray(27, body.length - 1))).toBe('hi');
    }

    // ---- 4001 -> 4002 (self) + 6017 OP3 to the rest of the room -----------
    b.send(4001, new Uint8Array(0));
    {
      const body = await expectPacket(b, 4002, 'b:4002');
      expect(body.length).toBe(4);
      expect(new DataView(body.buffer, body.byteOffset).getInt32(0, true)).toBe(0);
    }
    {
      const body = await expectPacket(a, 6017, 'a:6017 (b exited)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(3); // OP3_REMOVE
      expect(dv.getInt32(4, true)).toBe(0); // iTeamIdx
      expect(dec.decode(body.subarray(8, 23)).replace(/\0.*/, '')).toBe('CHATTER_B');
    }
    // a second exit from B (no room any more) is answered with -1
    b.send(4001, new Uint8Array(0));
    {
      const body = await expectPacket(b, 4002, 'b:4002 (no room)');
      expect(new DataView(body.buffer, body.byteOffset).getInt32(0, true)).toBe(-1);
    }

    // ---- 6061 -> 6062 / 6101 -> 6102 (lobby page entries) -----------------
    // `Process_FSIEnterItemPage` sends 6062, then SendUserGold(6077) and
    // SendAvatarInfo(6011) — all three, in that order.
    a.send(6061, new Uint8Array(0));
    {
      const body = await expectPacket(a, 6062, 'a:6062');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(8);
      expect(dv.getInt32(0, true)).toBe(0); // iSuccess
      expect(dv.getInt32(4, true)).toBe(0); // iCategory (PPL tab bits)
    }
    await expectPacket(a, 6077, 'a:6077 (enter item page)');
    await expectPacket(a, 6011, 'a:6011 (enter item page)');

    // `Process_FSSEnterSkillPage` sends 6102, then 6011, 6110 and 6077.
    a.send(6101, new Uint8Array(0));
    {
      const body = await expectPacket(a, 6102, 'a:6102');
      expect(body.length).toBe(4);
      expect(new DataView(body.buffer, body.byteOffset).getInt32(0, true)).toBe(0);
    }
    await expectPacket(a, 6011, 'a:6011 (enter skill page)');
    {
      const body = await expectPacket(a, 6110, 'a:6110 (stat)');
      // 15 (gid) + 2 + 14 + 14 ints
      expect(body.length).toBe(15 + 4 * 30);
    }
    await expectPacket(a, 6077, 'a:6077 (enter skill page)');

    // ---- 6073 -> 6011 / 6078 -> 6077 --------------------------------------
    a.send(6073, new Uint8Array([0, 0, 0, 0]));
    let body = await expectPacket(a, 6011, 'a:6011 (6073)');
    const plain6012 = body.length;
    // 14 ints + szGameID[15] + iItemNum feature ints (0 for an empty wardrobe)
    expect(plain6012).toBe(4 * 14 + 15);
    a.send(6012, new Uint8Array([1, 0, 0, 0]));
    body = await expectPacket(a, 6011, 'a:6011 (6012)');
    expect(body.length).toBe(plain6012); // same builder, same length

    a.send(6078, new Uint8Array(0));
    body = await expectPacket(a, 6077, 'a:6077');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(12);
      expect(dv.getInt32(0, true)).toBe(-1); // iOp
      expect(dv.getInt32(4, true)).toBe(0); // iCoin
      expect(dv.getInt32(8, true)).toBe(0); // iPoint
    }

    // ---- 3003 -> 3004 (lobby user list OP stream) ------------------------
    // OP0 clean, one OP1 per *other* user in the channel (49-byte record),
    // then OP4.  The record is the 2013 client's, not the 2006 server's
    // 28-byte GetUserInfoLobby shape.
    a.send(3003, new Uint8Array(0));
    {
      const clean = await expectPacket(a, 3004, 'a:3004 OP0');
      expect(new DataView(clean.buffer, clean.byteOffset).getInt32(0, true)).toBe(0);
      expect(clean.length).toBe(8); // iOp + iType
      const create = await expectPacket(a, 3004, 'a:3004 OP1');
      const dv = new DataView(create.buffer, create.byteOffset, create.byteLength);
      expect(dv.getInt32(0, true)).toBe(1);
      expect(create.length).toBe(4 + 49);
      expect(dec.decode(create.subarray(4, 19)).replace(/\0.*/, '')).toBe('CHATTER_B');
      const end = await expectPacket(a, 3004, 'a:3004 OP4');
      expect(new DataView(end.buffer, end.byteOffset).getInt32(0, true)).toBe(4);
    }

    // ---- 5201 -> 5202 (notice / popup-suppression flag) -------------------
    a.send(5201, new Uint8Array(0));
    {
      const body = await expectPacket(a, 5202, 'a:5202');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(12);
      expect(dv.getInt32(0, true)).toBe(6); // iCode -> bRejectPopup = true
      expect(dv.getInt32(4, true)).toBe(3); // iType
      expect(dv.getInt32(8, true)).toBe(0); // iNoticeNumber
    }

    // ---- 4003 -> 4014 (invite) and 4005 -> 4006 (kick) -------------------
    // A is the chief of the room B just left, so A re-invites B: B gets 3012,
    // A gets 4014 with iResult 0.
    a.send(4003, new Uint8Array([0, 0, 0, 0, ...enc.encode('CHATTER_B'.padEnd(15, '\0'))]));
    {
      const body = await expectPacket(b, 3012, 'b:3012 (invited)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(4 + 15 + 4);
      expect(dv.getInt32(0, true)).toBe(0); // iMode
      expect(dec.decode(body.subarray(4, 19)).replace(/\0.*/, '')).toBe('CHATTER_A');
    }
    {
      const body = await expectPacket(a, 4014, 'a:4014 (invite result)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(0); // iMode
      expect(dv.getInt32(4, true)).toBe(0); // iResult
      expect(dec.decode(body.subarray(8, 23)).replace(/\0.*/, '')).toBe('CHATTER_B');
    }
    // inviting yourself is dropped (no 4014 at all)
    a.send(4003, new Uint8Array([0, 0, 0, 0, ...enc.encode('CHATTER_A'.padEnd(15, '\0'))]));
    // 4005 as a non-chief (B is no longer in the room) stays silent too
    b.send(4005, new Uint8Array(enc.encode('CHATTER_A'.padEnd(15, '\0'))));
    a.send(6078, new Uint8Array(0));
    {
      const p = await a.recv();
      expect(p.pid).toBe(6077); // A sees nothing from its own self-invite
    }

    // ---- 6121 -> 6122 (+6011) / 6123 -> 6124 ------------------------------
    a.send(6121, new Uint8Array([0, 0, 0, 0]));
    {
      const body = await expectPacket(a, 6122, 'a:6122');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(8);
      expect(dv.getInt32(0, true)).toBe(0); // iPage
      expect(dv.getInt32(4, true)).toBe(0); // iItemNum
    }
    await expectPacket(a, 6011, 'a:6011 (uniform list)');
    // page > 0 with an empty wardrobe is silent
    a.send(6121, new Uint8Array([1, 0, 0, 0]));

    a.send(6123, new Uint8Array([1, 0, 0, 0, 5, 0, 0, 0])); // iOp 1 = select
    {
      const body = await expectPacket(a, 6124, 'a:6124 (op 1)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(12);
      expect(dv.getInt32(0, true)).toBe(1); // iOp
      expect(dv.getInt32(4, true)).toBe(0); // iSuccess
      expect(dv.getInt32(8, true)).toBe(5); // iItemIdx
    }
    await expectPacket(a, 6011, 'a:6011 (uniform select)');
    // iOp 0 = actually wear it: nothing in the wardrobe, so -1 and no 6011
    a.send(6123, new Uint8Array([0, 0, 0, 0, 5, 0, 0, 0]));
    {
      const body = await expectPacket(a, 6124, 'a:6124 (op 0)');
      expect(new DataView(body.buffer, body.byteOffset).getInt32(4, true)).toBe(-1);
    }

    // ---- 6048 -> 6050 (network check): one record per *seated* player -----
    // `Process_NetworkCheck` reads iNum, then per player szGameID[15] and four
    // (IP[16], port) pairs = 15 + 4*18 = 87 bytes each.
    a.send(6048, new Uint8Array(72));
    {
      const body = await expectPacket(a, 6050, 'a:6050');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      // after B left via 4001 only A is still seated
      expect(dv.getInt32(0, true)).toBe(1);
      expect(body.length).toBe(4 + 87);
      expect(
        dec.decode(body.subarray(4, 19)).replace(/\0.*/, ''),
      ).toBe('CHATTER_A');
    }

    // ---- 6081 -> 6082 (logout) -------------------------------------------
    a.send(6081, new Uint8Array(0));
    {
      const body = await expectPacket(a, 6082, 'a:6082');
      expect(body.length).toBe(4);
      expect(new DataView(body.buffer, body.byteOffset).getInt32(0, true)).toBe(0);
    }

    // ---- 6091 is accepted and answers nothing ----------------------------
    a.send(6091, new Uint8Array([1, 0, 0, 0]));
    a.send(6078, new Uint8Array(0));
    const after6091 = await a.recv();
    expect(after6091.pid).toBe(6077); // no 6092 in between

    // ---- 7305 -> 7306 ping check -----------------------------------------
    a.send(7305, new Uint8Array([0, 0, 0, 0, 42, 0, 0, 0]));
    body = await expectPacket(a, 7306, 'a:7306 (mode 0)');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(8);
      expect(dv.getInt32(0, true)).toBe(0); // iMode
      expect(dv.getInt32(4, true)).toBe(42); // iTick echoed
    }

    a.close();
    b.close();
  }, 15000);

  /**
   * Position select (7201/7202) and lobby change (6003/6004).
   *
   * `CFSGameUser::CheckPositionSelect` only pushes 7201 for
   * `iLv >= GAME_POSITION_UP(15)` with `1 <= iGamePosition <= 2`, and
   * `Process_FSLSelectPosition` answers 7201 (iOp 1, iResult, iPos).
   */
  test('position select 7201/7202 and lobby change 6003/6004', async () => {
    const world = await start();
    const a = await connect();
    const enc = new TextEncoder();
    const cert = (gid: string) =>
      new Uint8Array([
        ...enc.encode('tester'.padEnd(17, '\0')),
        ...enc.encode(gid.padEnd(17, '\0')),
        ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
        ...enc.encode('A187FC0631150D53'),
        ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
        0, 0, 0, 0,
        0,
      ]);
    a.send(1003, cert('LEVELER'));
    await expectPacket(a, 1004, 'a:1004');

    // A level-1 character is not asked to pick a position.
    a.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(a, 6009, 'a:6009');
    a.send(3001, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    for (;;) {
      const p = await a.recv();
      expect(p.pid).toBe(3002); // list chunks only, no 7201
      const dv = new DataView(p.body.buffer, p.body.byteOffset, p.body.byteLength);
      if (dv.getInt32(4, true) === 4) break; // OP4 end of list
    }

    // Promote to 20 with position 2 (forward) and ask again: now 7201 arrives.
    const rec = world.character('LEVELER');
    rec.level = 20;
    rec.position = 2;
    world.saveCharacter(rec);
    a.send(3001, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    for (;;) {
      const p = await a.recv();
      if (p.pid !== 3002) {
        // the popup is the last packet of the burst
        expect(p.pid).toBe(7201);
        const dv = new DataView(p.body.buffer, p.body.byteOffset, p.body.byteLength);
        expect(p.body.length).toBe(12);
        expect(dv.getInt32(0, true)).toBe(0); // POSITION_TYPE_SEND
        expect(dv.getInt32(4, true)).toBe(5); // position*2+1
        expect(dv.getInt32(8, true)).toBe(6); // position*2+2
        break;
      }
    }

    // 7202 with the matching specialisation -> 7201 iOp 1, iResult 0, iPos 6
    a.send(7202, new Uint8Array([6, 0, 0, 0]));
    {
      const body = await expectPacket(a, 7201, 'a:7201 (result)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(body.length).toBe(12);
      expect(dv.getInt32(0, true)).toBe(1); // POSITION_RESULT
      expect(dv.getInt32(4, true)).toBe(0); // iResult
      expect(dv.getInt32(8, true)).toBe(6); // iPos echoed
    }
    // a code outside {position*2+1, position*2+2} is rejected with -1
    a.send(7202, new Uint8Array([3, 0, 0, 0]));
    {
      const body = await expectPacket(a, 7201, 'a:7201 (rejected)');
      expect(new DataView(body.buffer, body.byteOffset).getInt32(4, true)).toBe(-1);
    }

    // 6011 now reports the promoted level/position
    a.send(6012, new Uint8Array([1, 0, 0, 0]));
    {
      const body = await expectPacket(a, 6011, 'a:6011 (level)');
      // iCode(0) | iIsChar(4) | iSlotType(8) | iCurSlotNum(12) |
      // iTotalSlotNum(16) | szGameID[15](20..34) | Lv(35) …
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(35, true)).toBe(20); // Lv
      expect(dv.getInt32(43, true)).toBe(2); // iGamePosition
    }

    // 7307 is a dead request in this build (`CFSGameTeam::ChangeTeamMemberNum`
    // returns false immediately), so it must not produce a 7308.  The 6077
    // sentinel is the proof.
    a.send(
      7307,
      new Uint8Array([4, 0, 0, 0, ...new TextEncoder().encode('X'.padEnd(15, '\0'))]),
    );
    a.send(6078, new Uint8Array(0));
    expect((await a.recv()).pid).toBe(6077);

    // ---- 6004 -> 6003: known lobby echoes the id, unknown one is silent ----
    a.send(6004, new Uint8Array([0, 0, 0, 0]));
    {
      const body = await expectPacket(a, 6003, 'a:6003');
      expect(body.length).toBe(4);
      expect(new DataView(body.buffer, body.byteOffset).getInt32(0, true)).toBe(0);
    }
    a.send(6004, new Uint8Array([7, 0, 0, 0])); // no such lobby -> silence
    a.send(6078, new Uint8Array(0));
    {
      const p = await a.recv();
      expect(p.pid).toBe(6077); // no 6003 in between
    }

    a.close();
  }, 15000);
});

/**
 * 63xx — mail (6301/6305/6306/6310/6311/6314/6316/6317), gifts
 * (6302/6307/6308/6309/6341) and friends (6300/6321/6330/6335/6336).
 *
 * Every layout here was cross-checked three ways: the official composer
 * (`CFSGameUser::SendPaperInfo/SendPresentInfo/SendPaperList`, `CProcessPacket::
 * Process_DelPaperOrPresent/Process_SendPaper/Process_MsgToFriend`) → the
 * client consumer (`PopupMailBox::Command(n)`, `InterfaceLayer_Lobby::
 * Process_*`) → the emulator writer (`social.ts`).  Two places where those
 * disagree with the header are pinned below: 6306 is *not* NUL terminated while
 * 6308 is, and 6322 is never sent at all (the official code answers with 5002).
 */
describe('mail / gift / friend (63xx)', () => {
  /** 1003 → 1004 with the official short cert layout. */
  /**
   * Drain the lobby-entry burst up to the `6078 -> 6077` sentinel, collecting
   * the mail/friend list pushes (6300/6301/6302) that follow 6009.
   */
  async function drainLists(
    c: Client,
  ): Promise<Array<{ pid: number; body: Uint8Array }>> {
    const lists: Array<{ pid: number; body: Uint8Array }> = [];
    for (;;) {
      const r = await c.recv();
      if (r.pid === 6300 || r.pid === 6301 || r.pid === 6302) {
        lists.push(r);
        continue;
      }
      expect(r.pid, `drain: got ${r.pid}`).toBe(6077);
      return lists;
    }
  }

  async function login(
    c: Client,
    gameid: string,
    mail = true,
  ): Promise<Array<{ pid: number; body: Uint8Array }>> {
    const enc = new TextEncoder();
    const cert = new Uint8Array([
      ...enc.encode(gameid.toLowerCase().padEnd(17, '\0')),
      ...enc.encode(gameid.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0,
      0,
    ]);
    c.send(1003, cert);
    await expectPacket(c, 1004, `${gameid}: 1003 -> 1004`);
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(c, 6007, `${gameid}: 6008 -> 6007`);
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6009, `${gameid}: 6010 -> 6009`);
    // …and then pushes whatever lists the account owns (6301/6302 from
    // `CLoginProcessPacket:800`, 6300 from the CenterServer).  Because those are
    // conditional, drain with a `6078 -> 6077` sentinel instead of guessing.
    c.send(6078, new Uint8Array(0));
    const lists = await drainLists(c);
    // Mail is *off* for a fresh account (`m_bEnableOpt` starts zeroed) and
    // `Process_SendPaper` answers errCode 3 until the recipient opts in.
    if (mail) {
      c.send(7103, new Uint8Array([2, 0, 0, 0, 1, 0, 0, 0]));
      await expectPacket(c, 7104, `${gameid}: 7103 -> 7104`);
    }
    return lists;
  }

  test('paper: 6310 -> 6314 + 6311, 6305 -> 6306, 6316 -> 6317', async () => {
    await start();
    const enc = new TextEncoder();
    const a = await connect();
    const b = await connect();
    const z = await connect(); // a third account that keeps mail switched off
    await login(a, 'SENDER');
    await login(b, 'RECVER');
    await login(z, 'NOMAIL', false);

    // 6310 C2S_SEND_PAPER: char recvID[15], char title[21], short textLen, text
    const body1 = 'hello there';
    a.send(
      6310,
      new Uint8Array([
        ...enc.encode('RECVER'.padEnd(15, '\0')),
        ...enc.encode('first mail'.padEnd(21, '\0')),
        body1.length & 0xff,
        body1.length >> 8,
        ...enc.encode(body1),
      ]),
    );

    // The recipient learns about it through 6314 (recv paper) — `RecvPaper`
    // only pushes it when the user is online, which is why offline accounts
    // see the mail through a 6301 after logging in instead.
    {
      const body = await expectPacket(b, 6314, 'b:6314');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getUint8(0)).toBe(0); // index
      const from = new TextDecoder().decode(body.subarray(1, 1 + 15));
      expect(from.replace(/\0+$/, '')).toBe('SENDER');
      const title = new TextDecoder().decode(body.subarray(16, 16 + 21));
      expect(title.replace(/\0+$/, '')).toBe('first mail');
      // 1 + 15 + 21 + 4 — note the 15-byte id, which is what sub_4597E0 copies.
      expect(body.length).toBe(41);
      expect(dv.getInt32(37, true)).toBeGreaterThan(0); // date
    }
    // The sender only gets the result code + the echoed id (16 bytes).
    {
      const body = await expectPacket(a, 6311, 'a:6311');
      expect(body.length).toBe(16);
      expect(body[0]).toBe(0); // errCode 0 = ok
      expect(new TextDecoder().decode(body.subarray(1, 16)).replace(/\0+$/, '')).toBe('RECVER');
    }

    // 6305(0) -> 6306.  `strlen` length, **no** trailing NUL (unlike 6308).
    b.send(6305, new Uint8Array([0]));
    {
      const body = await expectPacket(b, 6306, 'b:6306');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getUint8(0)).toBe(0);
      expect(dv.getInt16(1, true)).toBe(body1.length);
      expect(body.length).toBe(3 + body1.length);
      expect(new TextDecoder().decode(body.subarray(3))).toBe(body1);
    }

    // Unknown index is silent; the sentinel below proves it.
    b.send(6305, new Uint8Array([9]));

    // Offline / unknown recipient -> errCode 1 (spGetPaperAll has no such id).
    a.send(
      6310,
      new Uint8Array([
        ...enc.encode('NOBODY'.padEnd(15, '\0')),
        ...enc.encode('x'.padEnd(21, '\0')),
        1, 0,
        ...enc.encode('x'),
      ]),
    );
    {
      const body = await expectPacket(a, 6311, 'a:6311 (unknown user)');
      expect(body[0]).toBe(1);
    }
    // Mail switched off -> errCode 3, and nothing is delivered.
    a.send(
      6310,
      new Uint8Array([
        ...enc.encode('NOMAIL'.padEnd(15, '\0')),
        ...enc.encode('title'.padEnd(21, '\0')),
        3, 0,
        ...enc.encode('hey'),
      ]),
    );
    {
      const body = await expectPacket(a, 6311, 'a:6311 (mail off)');
      expect(body[0]).toBe(3);
    }
    // Writing to yourself is rejected before any list is touched.
    a.send(
      6310,
      new Uint8Array([
        ...enc.encode('SENDER'.padEnd(15, '\0')),
        ...enc.encode('me'.padEnd(21, '\0')),
        1, 0,
        ...enc.encode('x'),
      ]),
    );

    // 6316 C2S_DEL_PAPER_REQ: BYTE opcode, BYTE cnt, cnt × BYTE index.
    // Index 9 does not exist and must not be echoed back.
    b.send(6316, new Uint8Array([0, 2, 0, 9]));
    {
      const body = await expectPacket(b, 6317, 'b:6317');
      expect(Array.from(body)).toEqual([0, 1, 0]);
    }
    // A second 6305 on the deleted mail is silent — confirmed by the sentinel.
    b.send(6305, new Uint8Array([0]));
    b.send(6078, new Uint8Array(0));
    expect((await b.recv()).pid).toBe(6077);

    a.close();
    b.close();
    z.close();
  }, 20000);

  test('gift: 6308 layout and 6309 -> 6341', async () => {
    const world = await start();
    // No C2S path creates a gift in the official server either (they come from
    // the shop / GM tool), so seed the box directly and let 6302 carry it.
    world.mailFor('GIFTER').presents.push({
      index: 0,
      isCheck: 0,
      sendId: 'SYSTEM',
      title: 'gift',
      date: 1,
      text: 'thanks!',
      itemCode: 9101,
      level: 3,
      propertyKind: -1,
    });
    const c = await connect();
    // The seeded present is already in the box, so the login step pushes the
    // 6302 list before anything else (official `CLoginProcessPacket:807`).
    const lists = await login(c, 'GIFTER');
    expect(lists.map((p) => p.pid)).toEqual([6302]);
    // 6302 is `int iType, BYTE cnt, rows` — the exe's consumer
    // (`sub_71E030`) takes `iType` *first*; without it the client reads our
    // count as part of the type and never fills the gift mailbox.
    {
      const list = lists[0]!.body;
      const dv = new DataView(list.buffer, list.byteOffset, list.byteLength);
      expect(dv.getInt32(0, true)).toBe(1); // iType = 1 (fill)
      expect(list[4]).toBe(1); // cnt
      expect(list[5]).toBe(0); // index
      expect(list[6]).toBe(0); // isCheck
      expect(list.length).toBe(4 + 1 + 42); // 47 bytes for one row
      expect(
        new TextDecoder().decode(list.subarray(4 + 1 + 2, 4 + 1 + 2 + 15)).replace(/\0+$/, ''),
      ).toBe('SYSTEM');
      expect(
        new TextDecoder().decode(list.subarray(4 + 1 + 17, 4 + 1 + 17 + 21)).replace(/\0+$/, ''),
      ).toBe('gift');
    }

    // 6307(0) -> 6308.  textLen counts the NUL, then item code / level /
    // property kind (-1 = none, which is the only tail the emulator emits).
    c.send(6307, new Uint8Array([0]));
    {
      const body = await expectPacket(c, 6308, '6307 -> 6308');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getUint8(0)).toBe(0); // index
      const textLen = dv.getInt16(1, true);
      expect(textLen).toBe('thanks!'.length + 1); // includes the NUL
      expect(new TextDecoder().decode(body.subarray(3, 3 + textLen - 1))).toBe('thanks!');
      expect(body[3 + textLen - 1]).toBe(0); // the NUL itself
      expect(dv.getInt32(3 + textLen, true)).toBe(9101); // iItemCode
      expect(dv.getInt32(3 + textLen + 4, true)).toBe(3); // iLevel
      expect(dv.getInt32(3 + textLen + 8, true)).toBe(-1); // iPropertyKind
      expect(dv.getInt32(3 + textLen + 12, true)).toBe(-1); // "no bonus"
      expect(body.length).toBe(3 + textLen + 16);
    }

    // 6309(0) -> 6341: first accept 0, second accept -5 (already claimed).
    c.send(6309, new Uint8Array([0]));
    {
      const body = await expectPacket(c, 6341, '6309 -> 6341');
      expect(body.length).toBe(5);
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(0);
      expect(dv.getUint8(4)).toBe(0);
    }
    // `AcceptPresent` then re-sends the list with bIsCheck = 1 (6302).
    {
      const body = await expectPacket(c, 6302, '6309 -> 6302');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(1); // iType = 1 (fill)
      expect(body[4]).toBe(1); // one present
      expect(body[5]).toBe(0); // index
      expect(body[6]).toBe(1); // isCheck
    }
    c.send(6309, new Uint8Array([0]));
    {
      const body = await expectPacket(c, 6341, '6309 -> 6341 (again)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(-5);
    }

    c.close();
  }, 20000);

  /**
   * 6300 row layout — **28 bytes**, `int` count, pinned with `objdump` on the
   * shipped exe (`sub_5FC870`, reached from the base handler `sub_5ECE70` for
   * opcode `0x189C`):
   *
   *   $5FC8ED  push $0x4   -> the count is a dword, not the `BYTE` the 2006
   *                          `CFSGameUser::SendFriendList` writes
   *   $5FC95A  push $0xF   -> name[15]
   *   $5FC975 .. $5FC9EB   -> five 1-byte fields
   *   $5FC9FC / $5FCA17    -> two dwords      (15 + 5 + 4 + 4 = 28)
   *
   * The 2006 client source (`Process_FriendList`, `InterfaceLayer_Lobby.cpp`)
   * reads `BYTE cnt` + 17-byte rows, which is simply not what ships.
   */
  test('6300 friend list: int count + 28-byte rows (exe layout)', async () => {
    await start();
    const enc = new TextEncoder();
    const a = await connect();
    const b = await connect();
    await login(a, 'ALICE');
    await login(b, 'BOB');

    a.send(6330, new Uint8Array([0, ...enc.encode('BOB'.padEnd(15, '\0')), 0]));
    await expectPacket(a, 6331, 'a:6331 (request)');
    await expectPacket(b, 6331, 'b:6331 (incoming)');
    b.send(6330, new Uint8Array([1, ...enc.encode('ALICE'.padEnd(15, '\0')), 1]));
    await expectPacket(b, 6331, 'b:6331');
    await expectPacket(b, 6340, 'b:6340');
    await expectPacket(a, 6331, 'a:6331');
    await expectPacket(a, 6340, 'a:6340');

    // Re-login a: the account kept the friend, so 6009 replays 6300.
    a.close();
    const a2 = await connect();
    a2.send(1003, new Uint8Array([
      ...enc.encode('alice'.padEnd(17, '\0')),
      ...enc.encode('ALICE'.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0, 0,
    ]));
    await expectPacket(a2, 1004, 'a2:1004');
    a2.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(a2, 6007, 'a2:6007');
    a2.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(a2, 6009, 'a2:6009');

    const body = await expectPacket(a2, 6300, 'a2:6300');
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    expect(dv.getInt32(0, true)).toBe(1); // int count, not u8
    expect(body.length).toBe(4 + 28);
    expect(new TextDecoder().decode(body.subarray(4, 19)).replace(/\0+$/, '')).toBe('BOB');
    expect(body[19]).toBe(4); // relation: 4 = ordinary friend
    expect(body[20]).toBe(3); // status: USER_ST_ONLINE (offset 16)
    expect(body[21]).toBe(0); // position (offset 17)
    // The 10 trailing bytes are carried verbatim; the emulator leaves them 0.
    expect(Array.from(body.subarray(22, 32))).toEqual(new Array(10).fill(0));

    a2.close();
    b.close();
  }, 20000);

  test('friends: 6330 / 6335 round trip and 6321 whisper answers with 5002', async () => {
    await start();
    const enc = new TextEncoder();
    const a = await connect();
    const b = await connect();
    await login(a, 'ALICE');
    await login(b, 'BOB');

    // 6330 opcode 0 = ask permission: echoed to the requester, and offered to
    // the target (whose dialog then answers with opcode 1).
    a.send(6330, new Uint8Array([0, ...enc.encode('BOB'.padEnd(15, '\0')), 0]));
    {
      const body = await expectPacket(a, 6331, 'a:6331 (request)');
      expect(Array.from(body.subarray(0, 1))).toEqual([0]);
      expect(body.length).toBe(16); // opcode + id only
    }
    {
      const body = await expectPacket(b, 6331, 'b:6331 (incoming)');
      expect(Array.from(body.subarray(0, 1))).toEqual([0]);
      expect(new TextDecoder().decode(body.subarray(1, 16)).replace(/\0+$/, '')).toBe('ALICE');
    }

    // opcode 1 + res 1 = accept.  The S2C `res` is a `FR_RES_*` code
    // (`FSCenterCommon.h:244`), so a real accept answers `FR_RES_OK` = 2, never
    // 0 (`FR_RES_NONE` means "nothing happened").
    b.send(6330, new Uint8Array([1, ...enc.encode('ALICE'.padEnd(15, '\0')), 1]));
    {
      // opcode 1 is 27 B, not 18: after res and position `sub_A66810` reads one
      // more BYTE (`0xA66A53`) and two ints (`0xA66A71`/`0xA66A8C`).
      const body = await expectPacket(b, 6331, 'b:6331 (accepted)');
      expect(body.length).toBe(27);
      expect(body[0]).toBe(1);
      expect(body[16]).toBe(2); // FR_RES_OK
      expect(body[17]).toBe(0); // position
      expect(Array.from(body.subarray(18))).toEqual([0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    {
      const body = await expectPacket(b, 6340, 'b:6340 (peer online)');
      // exe layout: 28-byte friend record, not the 17-byte 2006 one.
      expect(body.length).toBe(28);
      expect(new TextDecoder().decode(body.subarray(0, 15)).replace(/\0+$/, '')).toBe('ALICE');
      expect(body[15]).toBe(4); // relation: 4 = ordinary friend
      expect(body[16]).toBe(3); // USER_ST_ONLINE
    }
    {
      const body = await expectPacket(a, 6331, 'a:6331 (peer accepted)');
      expect(body.length).toBe(27);
      expect(body[16]).toBe(2);
      expect(new TextDecoder().decode(body.subarray(1, 16)).replace(/\0+$/, '')).toBe('BOB');
    }
    {
      const body = await expectPacket(a, 6340, 'a:6340 (peer online)');
      expect(body.length).toBe(28);
      expect(new TextDecoder().decode(body.subarray(0, 15)).replace(/\0+$/, '')).toBe('BOB');
      expect(body[15]).toBe(4); // relation
      expect(body[16]).toBe(3); // USER_ST_ONLINE
    }

    // Adding yourself is rejected outright (official `strcmp` guard): silence.
    a.send(6330, new Uint8Array([1, ...enc.encode('ALICE'.padEnd(15, '\0')), 1]));
    // 6321 C2S_MSG_TO_FRIEND -> **5002**, iType 3, not 6322.
    const msg = 'yo';
    a.send(
      6321,
      new Uint8Array([
        ...enc.encode('BOB'.padEnd(15, '\0')),
        msg.length & 0xff,
        msg.length >> 8,
        ...enc.encode(msg),
      ]),
    );
    {
      const body = await expectPacket(b, 5002, 'b:5002');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(3); // iType 3 = whisper
      expect(new TextDecoder().decode(body.subarray(4, 19)).replace(/\0+$/, '')).toBe('ALICE');
      expect(dv.getInt32(19, true)).toBe(msg.length);
      expect(new TextDecoder().decode(body.subarray(23, 23 + msg.length))).toBe(msg);
    }
    // Offline target -> iType 5 + iResult -1 + the id (23 bytes, no text).
    a.send(
      6321,
      new Uint8Array([
        ...enc.encode('NOBODY'.padEnd(15, '\0')),
        1, 0,
        ...enc.encode('x'),
      ]),
    );
    {
      const body = await expectPacket(a, 5002, 'a:5002 (fail)');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(5);
      expect(dv.getInt32(4, true)).toBe(-1);
      expect(body.length).toBe(23);
    }

    // 6335 -> 6336 on both sides.
    a.send(6335, new Uint8Array([...enc.encode('BOB'.padEnd(15, '\0'))]));
    {
      const body = await expectPacket(a, 6336, 'a:6336');
      expect(body.length).toBe(15);
      expect(new TextDecoder().decode(body).replace(/\0+$/, '')).toBe('BOB');
    }
    {
      const body = await expectPacket(b, 6336, 'b:6336');
      expect(new TextDecoder().decode(body).replace(/\0+$/, '')).toBe('ALICE');
    }

    // Both accounts kept their lists, so a re-login replays 6300.
    a.close();
    const a2 = await connect();
    a2.send(1003, new Uint8Array([
      ...enc.encode('alice'.padEnd(17, '\0')),
      ...enc.encode('ALICE'.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0, 0,
    ]));
    await expectPacket(a2, 1004, 'a2:1004');
    a2.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(a2, 6007, 'a2:6007');
    a2.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(a2, 6009, 'a2:6009');
    // No friends left -> no 6300 at all; the 6038 reply proves the silence.
    a2.send(6038, new Uint8Array([0, 0, ...enc.encode('ALICE'.padEnd(15, '\0'))]));
    expect((await a2.recv()).pid).toBe(6039);

    a2.close();
    b.close();
  }, 20000);
});

/**
 * Ranking (6151–6164).
 *
 * The emulator has no rank server, so every list is empty — but the *shape* is
 * pinned to the TW exe, not to the 2006 server source: `6154` carries a 6-int
 * header (`mode, iLeague, iCategory, iPage, iTotalRows, iNumRank`) and, on page
 * 0, a trailing "my row"; `6162` uses a 17-byte club name field.  See
 * `src/ranking.ts` for the column derivation.
 */
describe('ranking (6151..6164)', () => {
  async function login(c: Client, gameid: string): Promise<void> {
    const enc = new TextEncoder();
    c.send(1003, new Uint8Array([
      ...enc.encode(gameid.toLowerCase().padEnd(17, '\0')),
      ...enc.encode(gameid.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0, 0,
    ]));
    await expectPacket(c, 1004, `${gameid}: 1003 -> 1004`);
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(c, 6007, `${gameid}: 6008 -> 6007`);
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6009, `${gameid}: 6010 -> 6009`);
  }

  test('6151 -> 6152 carries a two-digit year', async () => {
    await start();
    const c = await connect();
    await login(c, 'RANKER');

    c.send(6151, new Uint8Array([0, 0, 0, 0]));
    const body = await expectPacket(c, 6152, '6151 -> 6152');
    expect(body.length).toBe(12);
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    expect(dv.getInt32(0, true)).toBe(0); // iLeague
    const year = dv.getInt32(4, true);
    const month = dv.getInt32(8, true);
    // Both client consumers do `iYear += 2000`; sending 2026 would show 4026.
    expect(year).toBeGreaterThanOrEqual(0);
    expect(year).toBeLessThan(100);
    expect(month).toBeGreaterThanOrEqual(1);
    expect(month).toBeLessThanOrEqual(12);

    c.close();
  }, 15000);

  test('6153 -> 6154 uses the exe 6-int header and a "no record" self row', async () => {
    await start();
    const c = await connect();
    await login(c, 'RANKER');

    // iType 2, iCategory 3, iPage 0
    c.send(6153, new Uint8Array([2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]));
    const body = await expectPacket(c, 6154, '6153 -> 6154');
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    // Six ints (24 B) — `objdump` on `sub_7D3550`: one `push $0x4` feeding
    // `sub_7E69B0`, then exactly five more.
    expect(dv.getInt32(0, true)).toBe(0); // int 0: rank mode (-> sub_7E69B0)
    expect(dv.getInt32(4, true)).toBe(0); // int 1: iLeague (-> v69[51])
    expect(dv.getInt32(8, true)).toBe(3); // int 2: iCategory (-> v69[52])
    expect(dv.getInt32(12, true)).toBe(0); // int 3: iPage (-> v69[53])
    expect(dv.getInt32(16, true)).toBe(2); // int 4: iType (-> v69[47], page count)
    expect(dv.getInt32(20, true)).toBe(0); // int 5: iNumRank (-> v98, row bound)
    // page 0 always appends the self row: grade -100 = the localised "no record"
    expect(body.length).toBe(24 + 23);
    expect(dv.getInt32(24, true)).toBe(-100);
    const selfId = new TextDecoder().decode(body.subarray(28, 28 + 15));
    expect(selfId.replace(/\0+$/, '')).toBe('RANKER');
    expect(dv.getInt32(43, true)).toBe(0); // iValue

    // page > 0 has no self row at all
    c.send(6153, new Uint8Array([2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0]));
    const p1 = await expectPacket(c, 6154, '6153 -> 6154 (page 1)');
    expect(p1.length).toBe(24);

    // negative page is rejected silently -> sentinel
    c.send(6153, new Uint8Array([2, 0, 0, 0, 3, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]));
    c.send(6078, new Uint8Array(0));
    expect((await c.recv()).pid).toBe(6077);

    c.close();
  }, 15000);

  test('6159 -> 6160, 6161 -> 6162 and 6163 is silent', async () => {
    await start();
    const c = await connect();
    await login(c, 'RANKER');

    c.send(6159, new Uint8Array([0, 0, 0, 0]));
    {
      const body = await expectPacket(c, 6160, '6159 -> 6160');
      expect(body.length).toBe(4);
      expect(new DataView(body.buffer, body.byteOffset).getInt32(0, true)).toBe(0);
    }

    c.send(6161, new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    {
      const body = await expectPacket(c, 6162, '6161 -> 6162');
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      // exe `sub_7DA800`: iType, iCategory, iNumRank — there is no iPage and no
      // trailing iIsMyClub on the wire (the consumer strcmp's the club name).
      expect(dv.getInt32(0, true)).toBe(1); // iType
      expect(dv.getInt32(4, true)).toBe(0); // iCategory
      expect(dv.getInt32(8, true)).toBe(0); // iNumRank
      expect(body.length).toBe(12);
    }

    // Row layout: 36 bytes (iClubSN, iClubMark, name[17], iGrade, iValue,
    // iUnknown) — a 33-byte row would misalign every following row.
    {
      const { clubRankListPayload } = await import('../src/ranking.ts');
      const payload = clubRankListPayload(1, 2, [
        { clubSN: 9, mark: 0x0a0b0c0d, name: 'CLUBX', grade: 3, value: -2 },
      ]);
      const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      expect(payload.length).toBe(12 + 37); // 4+4+17+4+4+4 = 37 B per row
      expect(dv.getInt32(0, true)).toBe(1);
      expect(dv.getInt32(4, true)).toBe(2);
      expect(dv.getInt32(8, true)).toBe(1); // iNumRank
      expect(dv.getInt32(12, true)).toBe(9); // iClubSN
      expect(dv.getInt32(16, true)).toBe(0x0a0b0c0d); // iClubMark
      expect(
        new TextDecoder().decode(payload.subarray(20, 37)).replace(/\0+$/, ''),
      ).toBe('CLUBX');
      expect(dv.getInt32(37, true)).toBe(3); // iGrade
      expect(dv.getInt32(41, true)).toBe(-2); // iValue
      expect(dv.getInt32(45, true)).toBe(0); // iUnknown
    }

    // 6163 for an unknown club -> the official handler returns without a reply.
    c.send(6163, new Uint8Array([...new TextEncoder().encode('NOCLUB'.padEnd(15, '\0'))]));
    c.send(6078, new Uint8Array(0));
    expect((await c.recv()).pid).toBe(6077);

    c.close();
  }, 15000);

  test('6157 -> 6158: id first, then index/face/type/items and 27 rank slots', async () => {
    await start();
    const c = await connect();
    await login(c, 'RANKER');

    c.send(6157, new Uint8Array([...new TextEncoder().encode('RANKER'.padEnd(15, '\0'))]));
    const body = await expectPacket(c, 6158, '6157 -> 6158');
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    // exe `sub_7D4820`: id[15] right after iCode, then six ints before the item
    // array — charType, face, position, titleIcon, fameIcon, iItemNum.
    expect(dv.getInt32(0, true)).toBe(0); // iCode
    expect(
      new TextDecoder().decode(body.subarray(4, 19)).replace(/\0+$/, ''),
    ).toBe('RANKER');
    expect(dv.getInt32(19, true)).toBe(1); // iCharacterType
    expect(dv.getInt32(23, true)).toBe(1); // iFace → customize\\item\\c1.xml
    expect(dv.getInt32(27, true)).toBe(1); // iPosition → vartexture_position
    expect(dv.getInt32(31, true)).toBe(1); // iTitleIcon → s%d.png
    expect(dv.getInt32(35, true)).toBe(1); // iFameIcon → vartexture_fame_small
    const itemNum = dv.getInt32(39, true);
    expect(itemNum).toBe(0); // empty wardrobe
    // 17 season ranks + 10 total ranks, all -1; no per-slot 21-byte alias
    const tail = 43;
    expect(body.length).toBe(tail + (17 + 10) * 4);
    for (let i = 0; i < 17 + 10; i++) {
      expect(dv.getInt32(tail + i * 4, true)).toBe(-1);
    }

    c.close();
  }, 15000);
});

// ---------------------------------------------------------------------------
// Club (64xx).  The emulator has no club database, so the assertions are about
// the *layout* the exe consumes and about the emulator staying silent where the
// official server also stays silent.
// ---------------------------------------------------------------------------
describe('club (6411..6493)', () => {
  async function login(c: Client, gameid: string): Promise<void> {
    const enc = new TextEncoder();
    c.send(1003, new Uint8Array([
      ...enc.encode(gameid.toLowerCase().padEnd(17, '\0')),
      ...enc.encode(gameid.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0, 0,
    ]));
    await expectPacket(c, 1004, `${gameid}: 1003 -> 1004`);
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(c, 6007, `${gameid}: 6008 -> 6007`);
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6009, `${gameid}: 6010 -> 6009`);
  }

  test('6411 / 6413 answer with a bare int iCode = 0', async () => {
    await start();
    const c = await connect();
    await login(c, 'CLUBBER');

    c.send(6411, new Uint8Array([0, 0, 0, 0]));
    let body = await expectPacket(c, 6412, '6411 -> 6412');
    expect(body.length).toBe(4);
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(0);

    c.send(6413, new Uint8Array(0));
    body = await expectPacket(c, 6414, '6413 -> 6414');
    expect(body.length).toBe(4);
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(0);

    c.close();
  }, 15000);

  test('6440 -> 6441 is an empty page plus the search echo', async () => {
    await start();
    const c = await connect();
    await login(c, 'CLUBBER');

    // page 0, no search
    c.send(6440, new Uint8Array([0, 0]));
    let body = await expectPacket(c, 6441, '6440 -> 6441 (no search)');
    // BYTE btCount = 0, BYTE btLen = 0
    expect(Array.from(body)).toEqual([0, 0]);

    // page 0, search "AB" — the echo must come back or the client keeps showing
    // whatever was in the search box before.
    c.send(6440, new Uint8Array([0, 2, 0x41, 0x42]));
    body = await expectPacket(c, 6441, '6440 -> 6441 (echo)');
    expect(Array.from(body)).toEqual([0, 2, 0x41, 0x42]);

    // A 1-byte search string is erased by the official handler (`strlen <= 1`).
    c.send(6440, new Uint8Array([0, 1, 0x41]));
    body = await expectPacket(c, 6441, '6440 -> 6441 (1-byte search)');
    expect(Array.from(body)).toEqual([0, 0]);

    c.close();
  }, 15000);

  test('6441 row layout matches the exe: name[17], mark, master[15], y/m/d', async () => {
    // Byte-level check against a hand-built row, so a future field-width change
    // fails here instead of in the client.  The builder is the same code the
    // handler uses with an empty list.
    const { clubListPayload } = await import('../src/club.ts');
    const payload = clubListPayload(
      [{ id: 7, name: 'ABC', mark: 0x11223344, masterId: 'BOSS', members: 5, year: 2026, month: 12, day: 5 }],
      '',
    );
    expect(payload.length).toBe(1 + 4 + 17 + 4 + 15 + 1 + 3 + 1);
    const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    expect(payload[0]).toBe(1); // btCount
    expect(dv.getInt32(1, true)).toBe(7);
    expect(new TextDecoder().decode(payload.subarray(5, 22)).replace(/\0+$/, '')).toBe('ABC');
    // `dwClubMark` sits at 5+17 = 22, i.e. *before* the master id.
    expect(dv.getInt32(22, true)).toBe(0x11223344);
    expect(new TextDecoder().decode(payload.subarray(26, 41)).replace(/\0+$/, '')).toBe('BOSS');
    expect(payload[41]).toBe(5); // btNumMembers
    expect(payload[42]).toBe(26); // btYear, client adds 2000
    expect(payload[43]).toBe(12); // btMonth
    expect(payload[44]).toBe(5); // btDay
    expect(payload[45]).toBe(0); // btLen of the search echo
  }, 15000);

  test('6442 -> 6443 is an empty list plus the strlen+1 search echo', async () => {
    await start();
    const c = await connect();
    await login(c, 'CLUBBER');

    c.send(6442, new Uint8Array([0, 0]));
    let body = await expectPacket(c, 6443, '6442 -> 6443 (no search)');
    // btCount = 0, then `len = strlen("")+1 = 1` and that one NUL byte.
    expect(Array.from(body)).toEqual([0, 1, 0]);

    c.send(6442, new Uint8Array([0, 2, 0x41, 0x42]));
    body = await expectPacket(c, 6443, '6442 -> 6443 (echo)');
    expect(Array.from(body)).toEqual([0, 3, 0x41, 0x42, 0]);

    c.close();
  }, 15000);

  test('6450 -> 6451 refuses with CheckID for a bad name, points otherwise', async () => {
    await start();
    const c = await connect();
    await login(c, 'CLUBBER');

    // "MY CLUB" has a space -> CheckID fails -> result 2 (forbidden characters),
    // and the name still comes back in the popup.
    const bad = new TextEncoder().encode('MY CLUB');
    c.send(6450, new Uint8Array([...bad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    let body = await expectPacket(c, 6451, '6450 -> 6451 (bad name)');
    expect(body.length).toBe(16); // name[15] + BYTE result
    expect(new TextDecoder().decode(body.subarray(0, 15)).replace(/\0+$/, '')).toBe('MY CLUB');
    expect(body[15]).toBe(2);

    // A legal name fails the points check instead: skill point 0 < 10000.
    const good = new TextEncoder().encode('SUPERCLUB');
    c.send(6450, new Uint8Array([...good, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    body = await expectPacket(c, 6451, '6450 -> 6451 (no points)');
    expect(body.length).toBe(16);
    expect(new TextDecoder().decode(body.subarray(0, 15)).replace(/\0+$/, '')).toBe('SUPERCLUB');
    expect(body[15]).toBe(3);

    c.close();
  }, 15000);

  test('club handlers that need a club stay silent, like the official server', async () => {
    await start();
    const c = await connect();
    await login(c, 'CLUBBER');

    // 6411 first, so the club page is "open" the way the client opens it.
    c.send(6411, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(c, 6412, '6411 -> 6412');

    for (const pid of [6424, 6426, 6428, 6444, 6445, 6447, 6452, 6454, 6456, 6460, 6462, 6470, 6472, 6480, 6482, 6484, 6490, 6492]) {
      c.send(pid, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]));
    }
    // 6440 is the sentinel: it must be the very next S->C packet, i.e. none of
    // the 18 requests above composed anything.
    c.send(6440, new Uint8Array([0, 0]));
    const body = await expectPacket(c, 6441, 'after silent club requests');
    expect(Array.from(body)).toEqual([0, 0]);

    c.close();
  }, 15000);
});

/**
 * Team lobby (80xx).
 *
 * The emulator has no teams, so every list is empty — but 8002 is an **OP
 * stream** and the client keeps the old page until `OP0_CLEAN … OP4_END`
 * arrives, so "empty" still means two packets.  The five-int `OP0_CLEAN` is the
 * 2006-08-29 revision (`CFSGameTeamManager.cpp:335`); the older
 * `SendWaitTeamList` above it writes `iOp` alone and would desync this client.
 */
describe('team lobby (80xx)', () => {
  async function login(c: Client, gameid: string): Promise<void> {
    const enc = new TextEncoder();
    c.send(1003, new Uint8Array([
      ...enc.encode(gameid.toLowerCase().padEnd(17, '\0')),
      ...enc.encode(gameid.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0, 0,
    ]));
    await expectPacket(c, 1004, `${gameid}: 1003 -> 1004`);
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(c, 6007, `${gameid}: 6008 -> 6007`);
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6009, `${gameid}: 6010 -> 6009`);
  }

  test('8001 -> 8002 is an empty OP stream: 5-int clean, then end', async () => {
    await start();
    const c = await connect();
    await login(c, 'TEAMER');

    // iType 0 (whole list), iDir 1, iFindStartID 0, iPage 0
    c.send(8001, new Uint8Array([
      0, 0, 0, 0,
      1, 0, 0, 0,
      0, 0, 0, 0,
      0, 0, 0, 0,
    ]));
    // OP0_CLEAN — five ints, not one: the exe reads iOp, iGameMode, iType,
    // iMode and iPage before it decides whether the page is valid.
    const clean = await expectPacket(c, 8002, '8001 -> 8002 (OP0_CLEAN)');
    expect(clean.length).toBe(20);
    {
      const dv = new DataView(clean.buffer, clean.byteOffset, clean.byteLength);
      expect(dv.getInt32(0, true)).toBe(0); // OP0_CLEAN
      expect(dv.getInt32(4, true)).toBe(0); // iGameMode
      expect(dv.getInt32(8, true)).toBe(0); // iType echoed
      expect(dv.getInt32(12, true)).toBe(0); // iMode: whole list
      expect(dv.getInt32(16, true)).toBe(0); // iPage
    }
    // OP4_END — a bare int, so the client leaves its `clean` state.
    const end = await expectPacket(c, 8002, '8001 -> 8002 (OP4_END)');
    expect(end.length).toBe(4);
    expect(new DataView(end.buffer, end.byteOffset, end.byteLength).getInt32(0, true)).toBe(4);

    // A wait-list request (iType 3) flips iMode to 1 and keeps the page.
    c.send(8001, new Uint8Array([
      3, 0, 0, 0,
      1, 0, 0, 0,
      0, 0, 0, 0,
      2, 0, 0, 0,
    ]));
    const wait = await expectPacket(c, 8002, '8001 -> 8002 (wait list)');
    const dv = new DataView(wait.buffer, wait.byteOffset, wait.byteLength);
    expect(dv.getInt32(8, true)).toBe(3); // iType
    expect(dv.getInt32(12, true)).toBe(1); // iMode: tournament list
    expect(dv.getInt32(16, true)).toBe(2); // iPage echoed
    await expectPacket(c, 8002, '8001 -> 8002 (OP4_END)');

    c.close();
  }, 15000);

  test('8019 is refused with iErrorCode -1, team ids stay silent', async () => {
    await start();
    const c = await connect();
    await login(c, 'TEAMER');

    c.send(8019, new Uint8Array(64)); // STeamInfo + short sGameMode
    const body = await expectPacket(c, 8020, '8019 -> 8020');
    expect(body.length).toBe(4);
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(-1);

    // 8003/8005/8007/8021/8023/8025/8027/8029 need a team room; a reply here
    // would be the emulator inventing state it does not have.
    for (const pid of [8003, 8005, 8007, 8021, 8023, 8025, 8027, 8029]) {
      c.send(pid, new Uint8Array(32));
    }
    c.send(6078, new Uint8Array(0));
    const sentinel = await expectPacket(c, 6077, 'team ids stay silent');
    expect(sentinel.length).toBe(12);

    c.close();
  }, 15000);
});

/**
 * Club rename handshake (10010..10014).
 *
 * Three ids that look alike but do **not** share a result encoding:
 *   10011 is a 1-byte "no" (or 1 + camp + name[15] for the yes form),
 *   10013 uses `int` where **1 means free** (the ODBC call returns -10 for
 *   free and 0 for taken, and the handler swaps them),
 *   10015 uses `int` where 1 means committed.
 */
describe('club rename (10010..10014)', () => {
  async function login(c: Client, gameid: string): Promise<void> {
    const enc = new TextEncoder();
    c.send(1003, new Uint8Array([
      ...enc.encode(gameid.toLowerCase().padEnd(17, '\0')),
      ...enc.encode(gameid.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0, 0,
    ]));
    await expectPacket(c, 1004, `${gameid}: 1003 -> 1004`);
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(c, 6007, `${gameid}: 6008 -> 6007`);
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6009, `${gameid}: 6010 -> 6009`);
  }

  test('10011 is a variable-length refusal, not an int', async () => {
    await start();
    const c = await connect();
    await login(c, 'RENAMER');

    c.send(10010, new Uint8Array(0));
    const body = await expectPacket(c, 10011, '10010 -> 10011');
    // The "no" form is exactly one byte.  The 17-byte "yes" form would make the
    // client read a camp byte and a name that the emulator does not have.
    expect(body.length).toBe(1);
    expect(body[0]).toBe(0);

    c.close();
  }, 15000);

  test('10013 / 10015: 1 means free / committed, -1 means bad name', async () => {
    await start();
    const c = await connect();
    await login(c, 'RENAMER');
    const enc = new TextEncoder();

    const field = (s: string) => {
      const b = new Uint8Array(15);
      b.set(enc.encode(s).subarray(0, 15));
      return b;
    };

    // A plain ASCII name passes CheckID, so the answer is "free" = 1.
    c.send(10012, field('NEWCLUB'));
    let body = await expectPacket(c, 10013, '10012 -> 10013 (free)');
    expect(body.length).toBe(4);
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(1);

    // A space fails `CheckID` -> -1, not 0.
    c.send(10012, field('BAD NAME'));
    body = await expectPacket(c, 10013, '10012 -> 10013 (invalid)');
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(-1);

    // 10014 commits the rename; with no club it can only fail (0, not -1).
    c.send(10014, field('NEWCLUB'));
    body = await expectPacket(c, 10015, '10014 -> 10015');
    expect(body.length).toBe(4);
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(0);

    c.close();
  }, 15000);
});

/**
 * 6052 `C2S_GAME_START_FAIL_REQ`.
 *
 * A client whose load screen fails reports it here; the official room only
 * honours it while `GetFSRoomStatus() == load` (`CRoomProcessPacket.cpp:1579`)
 * and then broadcasts `6025` with `iSuccess = -1` (`CFSGameRoom.cpp:2208`)
 * before dropping everybody back to the wait room.
 */
describe('game start failure (6052)', () => {
  async function login(c: Client, gameid: string): Promise<void> {
    const enc = new TextEncoder();
    c.send(1003, new Uint8Array([
      ...enc.encode(gameid.toLowerCase().padEnd(17, '\0')),
      ...enc.encode(gameid.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0, 0,
    ]));
    await expectPacket(c, 1004, `${gameid}: 1003 -> 1004`);
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(c, 6007, `${gameid}: 6008 -> 6007`);
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6009, `${gameid}: 6010 -> 6009`);
  }

  test('6052 in load -> 6025 with iErrorCode = -1', async () => {
    await start();
    const c = await connect();
    await login(c, 'FAILER');

    // Walk into a room and reach the load screen: 6022 -> 6083 -> 6084 -> 6030.
    c.send(6022, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6023, '6022 -> 6023');
    await expectPacket(c, 6083, '6083 ready-req');
    c.send(6084, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6030, '6084 -> 6030 (room is now in load)');

    // The load failed.  Official room rolls back and broadcasts 6025(-1).
    c.send(6052, new Uint8Array(0));
    const body = await expectPacket(c, 6025, '6052 -> 6025');
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(-1);
    expect(body.length).toBe(26);

    c.close();
  }, 15000);
});

/**
 * 81xx duplicate-gameid flow (LoginServer, added 2006.08.28).
 *
 * 8100 -> 8101 (`BYTE found, BYTE camp, int slot, char id[15], int lv, int pos`)
 * 8102 -> 8103 (`int iResult`, 1 = free)
 * 8104 -> 8105 (`int iResult`, 1 = renamed)
 *
 * The three replies are read by the exe (`sub_6AE790` / `sub_6AED50` /
 * `sub_6AF160`), so this is a real handshake, not a silent C2S.
 */
describe('duplicate gameid (81xx)', () => {
  async function login(c: Client, gameid: string): Promise<void> {
    const enc = new TextEncoder();
    c.send(1003, new Uint8Array([
      ...enc.encode(gameid.toLowerCase().padEnd(17, '\0')),
      ...enc.encode(gameid.padEnd(17, '\0')),
      ...enc.encode('0123456789abcdef'.padEnd(17, '\0')),
      ...enc.encode('A187FC0631150D53'),
      ...enc.encode('127.0.0.1'.padEnd(17, '\0')),
      0, 0, 0, 0, 0,
    ]));
    await expectPacket(c, 1004, `${gameid}: 1003 -> 1004`);
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    await expectPacket(c, 6007, `${gameid}: 6008 -> 6007`);
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    await expectPacket(c, 6009, `${gameid}: 6010 -> 6009`);
  }

  test('8100 -> 8101, 8102 -> 8103, 8104 -> 8105', async () => {
    await start();
    const c = await connect();
    await login(c, 'RENAMER');

    // 8100 has no payload at all (`sub_C6E600(8100, 0, …)`).
    c.send(8100, new Uint8Array(0));
    let body = await expectPacket(c, 8101, '8100 -> 8101');
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    expect(dv.getUint8(0)).toBe(1); // btResult = found
    expect(dv.getUint8(1)).toBe(0); // bCamp
    expect(dv.getInt32(2, true)).toBe(0); // iGameIDIndex
    expect(new TextDecoder().decode(body.subarray(6, 21)).replace(/\0+$/, '')).toBe(
      'RENAMER',
    );
    expect(dv.getInt32(21, true)).toBe(1); // iLevel
    expect(dv.getInt32(25, true)).toBe(0); // iPosition
    expect(body.length).toBe(29);

    // 8102 request is `int slot + char id[15]` = 21 B.
    const req = (slot: number, id: string): Uint8Array => {
      const b = new Uint8Array(19);
      new DataView(b.buffer).setInt32(0, slot, true);
      b.set(new TextEncoder().encode(id.padEnd(15, '\0').slice(0, 15)), 4);
      return b;
    };

    c.send(8102, req(0, 'NEWNAME'));
    body = await expectPacket(c, 8103, '8102 -> 8103 (free)');
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(1);

    // Illegal characters fail `CheckGameID` -> -1.
    c.send(8102, req(0, 'bad name'));
    body = await expectPacket(c, 8103, '8102 -> 8103 (invalid)');
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(-1);

    // Commit the rename.
    c.send(8104, req(0, 'NEWNAME'));
    body = await expectPacket(c, 8105, '8104 -> 8105');
    expect(new DataView(body.buffer, body.byteOffset, body.byteLength).getInt32(0, true)).toBe(1);

    c.close();
  }, 15000);
});
