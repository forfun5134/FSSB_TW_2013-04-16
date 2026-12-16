/**
 * Integration: TCP handshake + heartbeat over a real socket (docs/02 §2/§6).
 * Uses the shared helpers from tests/helpers/net.ts.
 */

import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";
import { ByteQueue, connectAndHandshake } from "./helpers/net";

function testPort(): number {
  return 21000 + Math.floor(Math.random() * 4000);
}

describe("handshake over TCP (pkt10 → pkt11 → pkt12 → encrypted)", () => {
  test("full flow + encrypted heartbeat reply", async () => {
    const port = testPort();
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: "",
      CONNB_PORT: String(port + 1),
      DB_PATH: `/tmp/fssb-hs-test-${port}.db`,
      IDLE_MS: "60000",
    });

    const server = startServer(cfg);
    try {
      const c = await connectAndHandshake(port);

      // encrypted C2S heartbeat → encrypted S2C 20000 (160B, tick@156)
      c.write(c.codec.encodeC2S(20000, new Uint8Array(0)));
      const hb = await c.reader.readEncrypted(c.codec);
      expect(hb.op).toBe(20000);
      expect(hb.payload.length).toBe(160);

      // file-verify request now has a handler (M2): 3407 → empty 3408
      c.write(c.codec.encodeC2S(3407, new Uint8Array([0, 0, 0, 0])));
      const fv = await c.reader.readEncrypted(c.codec);
      expect(fv.op).toBe(3408);
      expect(fv.payload.length).toBe(8);

      // another heartbeat proves the connection survived
      c.write(c.codec.encodeC2S(20000, new Uint8Array(0)));
      const hb2 = await c.reader.readEncrypted(c.codec);
      expect(hb2.op).toBe(20000);

      c.end();
    } finally {
      server.close();
    }
  }, 15000);

  test("wrong first packet closes the connection (docs/02 §2 failure policy)", async () => {
    const port = testPort();
    const cfg = loadConfig({
      SERVER_HOST: "127.0.0.1",
      LOGIN_PORT: String(port),
      STAGE_PORTS: "",
      CONNB_PORT: String(port + 1),
      DB_PATH: `/tmp/fssb-hs-test2-${port}.db`,
    });
    const server = startServer(cfg);
    try {
      const q = new ByteQueue();
      const socket = await Bun.connect({
        hostname: "127.0.0.1",
        port,
        socket: {
          data() {},
          close() {
            q.close();
          },
          error() {
            q.close();
          },
        },
      });
      const bad = new Uint8Array(8);
      bad[4] = 99;
      socket.write(bad);
      const got = await Promise.race([q.read(), Bun.sleep(3000).then(() => "timeout" as const)]);
      expect(got).toBeNull();
      socket.end();
    } finally {
      server.close();
    }
  }, 10000);
});
