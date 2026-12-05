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
    await start();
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
    expect(new DataView(body.buffer).getInt32(0, true)).toBe(0);

    // 6008 -> 6007
    c.send(6008, new Uint8Array([0, 0, 0, 0]));
    body = await expectPacket(c, 6007, '6008 -> 6007');
    expect(body.length).toBe(86);

    // 6010 -> 6009
    c.send(6010, new Uint8Array([1, 0, 0, 0]));
    body = await expectPacket(c, 6009, '6010 -> 6009');
    expect(body.length).toBe(39);

    // 6012 -> 6011
    c.send(6012, new Uint8Array([1, 0, 0, 0]));
    body = await expectPacket(c, 6011, '6012 -> 6011');
    expect(body.length).toBe(87);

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

    // 3007 -> 3008
    c.send(
      3007,
      new Uint8Array([
        0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      ]),
    );
    body = await expectPacket(c, 3008, '3007 -> 3008');
    expect(new DataView(body.buffer).getInt32(4, true)).toBe(1);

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

    c.send(6065, new Uint8Array([0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]));
    body = await expectPacket(c, 6066, '6065 -> 6066');
    expect(body.length).toBe(12);

    c.send(6105, new Uint8Array([0, 0, 0, 0, 1, 0, 0, 0]));
    body = await expectPacket(c, 6106, '6105 -> 6106');
    expect(body.length).toBe(12);

    c.send(6107, new Uint8Array(12));
    body = await expectPacket(c, 6108, '6107 -> 6108');
    expect(body.length).toBe(12);

    c.send(6085, new Uint8Array([7, 0, 0, 0]));
    body = await expectPacket(c, 6086, '6085 -> 6086');
    expect(body.length).toBe(4);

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
    c.send(7103, new Uint8Array([1, 0, 0, 0, 2, 0, 0, 0]));
    body = await expectPacket(c, 7104, '7103 -> 7104');
    {
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      expect(dv.getInt32(0, true)).toBe(1);
      expect(dv.getInt32(4, true)).toBe(2);
      expect(dv.getInt32(8, true)).toBe(0);
    }

    c.send(7107, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]));
    body = await expectPacket(c, 7108, '7107 -> 7108');
    expect(body.length).toBe(4 + 4 + 128);

    c.send(7101, new Uint8Array(0));
    body = await expectPacket(c, 7102, '7101 -> 7102');
    expect(body.length).toBe(4);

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

    // B joins room 1000
    b.send(3007, new Uint8Array([
      0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]));
    await expectPacket(b, 3008, 'b:3008');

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
      } else {
        c.send(3007, new Uint8Array([
          0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]));
        await expectGamePacket(c, 3008, `${gid}:3008`);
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
    b.send(3007, new Uint8Array([
      0, 0, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]));
    await expectGamePacket(b, 3008, 'b:3008');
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
});
