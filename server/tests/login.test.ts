/** M2 login: 15001/1501/1004/3407/3408 (docs/03 §5, docs/09 §1). */

import { describe, expect, test } from "bun:test";
import {
  build1004,
  build1004StageEntry,
  build1501,
  build3408Empty,
  newToken,
  parse15001,
  MAGIC_15001,
} from "../src/proto/connA";
import { connectAndHandshake, plainFrame } from "./helpers/net";
import { loadConfig } from "../src/config";
import { startServer } from "../src/index";

function make15001(id: string, pw: string): Uint8Array {
  const body = new Uint8Array(197);
  const magic = new TextEncoder().encode(MAGIC_15001 + "\0");
  body.set(magic, 0);
  // u32@53 = 0, str@57 empty, u32@78/82 = 0
  body.set(new TextEncoder().encode(id.slice(0, 40)), 86);
  body.set(new TextEncoder().encode(pw.slice(0, 32)), 127);
  return body;
}

function u32(b: Uint8Array, off: number): number {
  return (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0;
}

describe("connA builders/parsers (docs/03 §5)", () => {
  test("parse15001 reads id/password/fields", () => {
    const body = make15001("playerOne", "hunter2");
    const req = parse15001(body);
    expect(req.loginId).toBe("playerOne");
    expect(req.password).toBe("hunter2");
    expect(req.arg1).toBe(0);
    expect(req.extra).toBe("");
  });

  test("parse15001 rejects bad magic", () => {
    const body = make15001("x", "y");
    body[0] = 0x42;
    expect(() => parse15001(body)).toThrow(/bad magic/);
  });

  test("build1501 layout [u32 0][u32 status]", () => {
    const ok = build1501(0);
    expect(ok.length).toBe(8);
    expect(u32(ok, 0)).toBe(0);
    expect(u32(ok, 4)).toBe(0);
    const fail = build1501(1);
    expect(u32(fail, 4)).toBe(1);
  });

  test("build1004 layout: login variant 77+8N, token@4, court pairs@35", () => {
    const token = newToken();
    expect(token.length).toBe(20);
    const body = build1004({ token });
    expect(body.length).toBe(77 + 80); // 10 court-weight pairs (RE 2026-12-17)
    expect(u32(body, 0)).toBe(0); // status
    expect(new TextDecoder().decode(body.subarray(4, 24))).toBe(token);
    expect(body[24]).toBe(0); // NUL pad
    expect(u32(body, 35)).toBe(10); // count = court grounds
    expect(u32(body, 25)).toBe(1); // v78 default
    // pair k: [u32 key=k][u32 weight=10] at 39+8k; blob37 + flag follow
    expect(u32(body, 39)).toBe(0);
    expect(u32(body, 43)).toBe(10);
    expect(u32(body, 39 + 8 * 9)).toBe(9);
    expect(u32(body, 39 + 8 * 9 + 4)).toBe(10);
    expect(u32(body, 119)).toBe(0); // blob37 starts after pairs (zeros)
    expect(body[156]).toBe(0); // flag tail
  });

  test("build1004StageEntry: 20 B config frame [0][1][1][0][0]", () => {
    const body = build1004StageEntry();
    expect(body.length).toBe(20);
    expect(u32(body, 0)).toBe(0); // status → entry-ack ok
    expect(u32(body, 4)).toBe(1); // @4 Lobby byte5712 branch [V]
    expect(u32(body, 8)).toBe(1); // @8 VSLobby/Channel byte5712 [V]
    expect(u32(body, 12)).toBe(0); // @12 dword4736 = normal entry [I]
    expect(u32(body, 16)).toBe(0); // @16 byte5713=0 → profile mode0 [I]
  });

  test("build3408Empty is [0][0]", () => {
    const b = build3408Empty();
    expect(b.length).toBe(8);
    expect(u32(b, 0)).toBe(0);
    expect(u32(b, 4)).toBe(0);
  });
});

function testPort(): number {
  return 31000 + Math.floor(Math.random() * 3000);
}

async function boot(port: number) {
  const cfg = loadConfig({
    SERVER_HOST: "127.0.0.1",
    LOGIN_PORT: String(port),
    STAGE_PORTS: "",
    CONNB_PORT: String(port + 1),
    DB_PATH: `/tmp/fssb-login-${port}.db`,
  });
  return startServer(cfg);
}

describe("login flow over TCP", () => {
  test("good credentials → 1501(status 0) + 1004(token); 3407 → 3408 empty", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      const c = await connectAndHandshake(port);

      c.write(c.codec.encodeC2S(15001, make15001("alice", "pw-alice")));

      const r1 = await c.reader.readEncrypted(c.codec);
      expect(r1.op).toBe(1501);
      expect(r1.payload.length).toBe(8);
      expect(u32(r1.payload, 4)).toBe(0);

      const r2 = await c.reader.readEncrypted(c.codec);
      expect(r2.op).toBe(1004);
      expect(r2.payload.length).toBe(77 + 80); // login body + 10 court pairs
      expect(u32(r2.payload, 0)).toBe(0);
      const token = new TextDecoder().decode(r2.payload.subarray(4, 24)).replace(/\0+$/, "");
      expect(token.length).toBe(20);
      expect(u32(r2.payload, 35)).toBe(10); // court-ground weight count

      // file-verify: any cursor → empty 3408
      c.write(c.codec.encodeC2S(3407, new Uint8Array([0, 0, 0, 0])));
      const r3 = await c.reader.readEncrypted(c.codec);
      expect(r3.op).toBe(3408);
      expect(r3.payload.length).toBe(8);
      expect(u32(r3.payload, 4)).toBe(0);

      c.end();
    } finally {
      server.close();
    }
  }, 15000);

  test("wrong password → 1501(status ≠ 0)", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      // first login creates the account
      const c1 = await connectAndHandshake(port);
      c1.write(c1.codec.encodeC2S(15001, make15001("bob", "right-pw")));
      const r1 = await c1.reader.readEncrypted(c1.codec);
      expect(u32(r1.payload, 4)).toBe(0);
      c1.end();

      // second login with a wrong password must fail
      const c2 = await connectAndHandshake(port);
      c2.write(c2.codec.encodeC2S(15001, make15001("bob", "wrong-pw")));
      const r2 = await c2.reader.readEncrypted(c2.codec);
      expect(r2.op).toBe(1501);
      expect(u32(r2.payload, 4)).not.toBe(0);
      c2.end();
    } finally {
      server.close();
    }
  }, 15000);

  test("two sessions get distinct tokens", async () => {
    const port = testPort();
    const server = await boot(port);
    try {
      const c1 = await connectAndHandshake(port);
      c1.write(c1.codec.encodeC2S(15001, make15001("carol", "pw")));
      await c1.reader.readEncrypted(c1.codec); // 1501
      const t1 = await c1.reader.readEncrypted(c1.codec); // 1004
      c1.end();

      const c2 = await connectAndHandshake(port);
      c2.write(c2.codec.encodeC2S(15001, make15001("dave", "pw")));
      await c2.reader.readEncrypted(c2.codec);
      const t2 = await c2.reader.readEncrypted(c2.codec);
      c2.end();

      expect(t1.op).toBe(1004);
      expect(t2.op).toBe(1004);
      expect(new TextDecoder().decode(t1.payload.subarray(4, 24))).not.toBe(
        new TextDecoder().decode(t2.payload.subarray(4, 24)),
      );
    } finally {
      server.close();
    }
  }, 15000);
});

// keep the import used (plainFrame referenced in docstring only)
void plainFrame;
