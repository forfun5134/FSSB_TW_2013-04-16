import { EventEmitter } from "node:events";
import type { Socket } from "node:net";
import { describe, expect, test } from "bun:test";
import {
  decodePlainHeader,
  encodePlain,
  parseHandshake11,
  TCPPacketCoder,
} from "../src/protocol/tcp-codec.ts";
import {
  ClientConnection,
  type ConnectionOwner,
} from "../src/server/client-connection.ts";

class MemorySocket extends EventEmitter {
  writable = true;
  remoteAddress = "127.0.0.1";
  readonly writes: Buffer[] = [];
  private destroyed = false;

  write(chunk: Uint8Array): boolean {
    if (!this.writable) return false;
    this.writes.push(Buffer.from(chunk));
    return true;
  }

  end(): this {
    this.writable = false;
    return this;
  }

  destroy(): this {
    this.writable = false;
    if (!this.destroyed) {
      this.destroyed = true;
      this.emit("close");
    }
    return this;
  }

  receive(chunk: Uint8Array): void {
    this.emit("data", Buffer.from(chunk));
  }
}

describe("client-connection module", () => {
  test("owns pipelined plaintext handshake, encrypted packet framing, and close lifecycle", async () => {
    const received: Array<{ pid: number; payload: Buffer }> = [];
    const closed: ClientConnection[] = [];
    const owner: ConnectionOwner = {
      config: {
        handshakeTimeoutMs: 2_000,
        idleTimeoutMs: 10_000,
        bodyTimeoutMs: 2_000,
        maxC2SPayload: 1024,
      },
      async handlePacket(_connection, pid, payload) {
        received.push({ pid, payload: Buffer.from(payload) });
      },
      connectionClosed(connection) {
        closed.push(connection);
      },
    };
    const socket = new MemorySocket();
    const connection = new ClientConnection(owner, socket as unknown as Socket);

    try {
      // The second plaintext frame is already buffered when packet 10 is consumed.
      socket.receive(Buffer.concat([encodePlain(10), encodePlain(12)]));
      expect(connection.stage).toBe("connected");
      expect(socket.writes).toHaveLength(1);
      expect(decodePlainHeader(socket.writes[0]!)).toEqual({ pid: 11, length: 16 });
      await new Promise<void>((resolve) => setImmediate(resolve));

      const keys = parseHandshake11(socket.writes[0]!.subarray(8));
      const clientCodec = new TCPPacketCoder(keys.skey, keys.ckey);
      const request = Buffer.from("independent connection test");
      socket.receive(clientCodec.clientSend(9001, request));
      expect(received).toEqual([{ pid: 9001, payload: request }]);

      const response = Buffer.from("encrypted response");
      connection.send(9002, response);
      expect(clientCodec.clientRecv(socket.writes[1]!)).toEqual({ pid: 9002, payload: response });
    } finally {
      connection.destroy();
    }

    expect(closed).toEqual([connection]);
  });
});
