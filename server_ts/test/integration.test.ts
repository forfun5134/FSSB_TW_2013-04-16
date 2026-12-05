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
      8, 0, 0, 0,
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

    // 6024 -> 6025
    c.send(6024, new Uint8Array(0));
    body = await expectPacket(c, 6025, '6024 -> 6025');
    expect(body.length).toBe(26);

    // 6031 -> 6030
    c.send(6031, new Uint8Array([1, 0, 0, 0]));
    body = await expectPacket(c, 6030, '6031 -> 6030');
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    expect(dv.getInt32(0, true)).toBe(2);
    expect(body.length).toBe(4 + 2 * 113 + 8);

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
});
