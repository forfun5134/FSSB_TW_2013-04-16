import { describe, expect, test } from "bun:test";
import { buildHandshake11, decodePlainHeader, encodePlain, parseHandshake11, TCPPacketCoder } from "../src/protocol/tcp-codec.ts";
import { decodeCp950, encodeCp950, passwordBytes, readCstr, truncateCp950Bytes, writeCstr } from "../src/protocol/binary.ts";
import { CP950_DECODE_OVERRIDES, CP950_ENCODE_OVERRIDES } from "../src/protocol/cp950-overrides.ts";
import { unicodeCaseFold } from "../src/unicode-casefold.ts";
import { build8002Begin, build8002Upsert, build8006, build8024, build6033, build6041 } from "../src/protocol/packets.ts";

describe("FreeStyle TCP wire codec port", () => {
  test("matches deterministic Python reference vectors", () => {
    const handshake = buildHandshake11(0xdeadbeef, 0x81234567);
    expect(handshake.toString("hex")).toBe("00000016ed909b759c5e960000000000");
    expect(parseHandshake11(handshake)).toEqual({ skey: 0xdeadbeef, ckey: 0x81234567 });

    const client = new TCPPacketCoder(0xdeadbeef, 0x81234567);
    expect(client.clientSend(1003, Buffer.from("abc")).toString("hex"))
      .toBe("cdc38efc925f912b49f0f1");
    expect(new TCPPacketCoder(0xdeadbeef, 0x81234567).clientSend(20000).toString("hex"))
      .toBe("cd088efc925fdc28");
    const server = new TCPPacketCoder(0xdeadbeef, 0x81234567);
    expect(server.serverSend(1004, Buffer.from("ACK")).toString("hex"))
      .toBe("b48e5e01b75fb1f01cf4fc");
  });

  test("matches Python room-list and Room snapshot builder vectors", () => {
    const summary = { roomNo: 7, mode: 0, title: "TestPlayer's Room", password: "", maxPlayers: 6, mapId: 1, playing: false };
    expect(build8002Begin().toString("hex"))
      .toBe("0000000000000000000000000100000000000000");
    expect(build8002Upsert(summary).toString("hex"))
      .toBe("01000000070000000000000054657374506c61796572277320526f6f6d000000000000000000000000000000000000000000000000000000000000000000000000000100000001000000010000000100000001000000000000000100000000000000000000");
    expect(build8006(1, 0, 7).toString("hex")).toBe("01000000000000000700000000");
    expect(build8024(summary).toString("hex"))
      .toBe("070000000000000054657374506c61796572277320526f6f6d0000000000000000000000000000000000000000000000000000000000000000000000000001000000010000000100000001000000010000000000000006000000000000000000000000000000000000");
    expect(build6033(6).toString("hex")).toBe("010000000000000000000000060000000000000000000000");
    expect(build6041(1).toString("hex")).toBe("01000000");
  });

  test("round-trips both directions across packet lengths and rolling key updates", () => {
    const client = new TCPPacketCoder(0xdeadbeef, 0x81234567);
    const server = new TCPPacketCoder(0xdeadbeef, 0x81234567);
    for (const length of [...Array.from({ length: 20 }, (_, i) => i), 255, 2049]) {
      const data = Buffer.from(Array.from({ length }, (_, i) => (i * 37 + length) & 0xff));
      const up = client.clientSend(1003 + length, data);
      expect(server.serverRecv(up)).toEqual({ pid: 1003 + length, payload: data });
      const down = server.serverSend(1004 + length, Buffer.from(data).reverse());
      expect(client.clientRecv(down)).toEqual({ pid: 1004 + length, payload: Buffer.from(data).reverse() });
    }
  });

  test("rejects malformed lengths and replayed/tampered sequence tags", () => {
    const sender = new TCPPacketCoder(0xdeadbeef, 0x81234567);
    const receiver = new TCPPacketCoder(0xdeadbeef, 0x81234567);
    const first = sender.clientSend(20000);
    const second = sender.clientSend(20000);
    expect(receiver.serverRecv(first)).toEqual({ pid: 20000, payload: Buffer.alloc(0) });
    expect(receiver.serverRecv(second)).toEqual({ pid: 20000, payload: Buffer.alloc(0) });
    expect(() => receiver.serverRecv(first)).toThrow(/mismatch/);

    const fresh = new TCPPacketCoder(0xdeadbeef, 0x81234567);
    const frame = sender.clientSend(700, Buffer.from([1, 2, 3]));
    expect(() => fresh.serverRecv(frame.subarray(0, frame.length - 1))).toThrow(/length mismatch/);
  });

  test("handles plaintext handshake headers and CP950 fixed-width fields", () => {
    const plain = encodePlain(10);
    expect(decodePlainHeader(plain)).toEqual({ pid: 10, length: 0 });
    expect(writeCstr("測試", 5).toString("hex")).toBe("b4fab8d500");
    expect(readCstr(writeCstr("測試", 5))).toBe("測試");
    expect(truncateCp950Bytes(Buffer.from([0xb4, 0xfa]), 1)).toEqual(Buffer.alloc(0));
    expect(passwordBytes("密碼").length).toBe(4);
    expect(() => passwordBytes("🙂")).toThrow(/CP950/);
    expect(() => passwordBytes(`abc\0def`)).toThrow(/NUL/);
  });

  test("matches Python CP950's C6/C7 mappings and encoder choices", () => {
    expect(CP950_DECODE_OVERRIDES.size).toBe(249);
    expect(CP950_ENCODE_OVERRIDES.size).toBe(260);
    expect(decodeCp950(Buffer.from([0xc6, 0xa1]))).toBe("\u30fe");
    expect(decodeCp950(Buffer.from([0xc7, 0xb3]))).toBe("\u0401");
    expect(encodeCp950("\u30fe")).toEqual(Buffer.from([0xc6, 0xa1]));
    expect(encodeCp950("\u0401")).toEqual(Buffer.from([0xc7, 0xb3]));

    // Python accepts these encode-only aliases and prefers these bytes for the two duplicate glyphs.
    expect(passwordBytes("\u00a2")).toEqual(Buffer.from([0xa2, 0x46]));
    expect(decodeCp950(Buffer.from([0xa2, 0x46]))).toBe("\uffe0");
    expect(encodeCp950("\u5341")).toEqual(Buffer.from([0xa4, 0x51]));
  });
});

describe("Unicode identity keys", () => {
  test("matches Python-style full casefold expansions", () => {
    expect(unicodeCaseFold("Straße")).toBe("strasse");
    expect(unicodeCaseFold("ΟΣ" )).toBe("οσ");
    expect(unicodeCaseFold("ﬃ")).toBe("ffi");
    expect(unicodeCaseFold("ıİ")).toBe("ıi\u0307");
  });
});
