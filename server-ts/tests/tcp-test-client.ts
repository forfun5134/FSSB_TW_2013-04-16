import { connect, type Socket } from "node:net";
import { decodePlainHeader, encodePlain, parseHandshake11, TCPPacketCoder, TCP_HEADER_BYTES } from "../src/protocol/tcp-codec.ts";

export interface TestPacket {
  pid: number;
  payload: Buffer;
}

interface Waiter<T> {
  match: (value: T) => boolean;
  resolve: (value: T) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class TcpTestClient {
  readonly socket: Socket;
  private pending = Buffer.alloc(0);
  private coder: TCPPacketCoder | null = null;
  private readonly plainPackets: TestPacket[] = [];
  private readonly packets: TestPacket[] = [];
  private readonly plainWaiters: Array<Waiter<TestPacket>> = [];
  private readonly packetWaiters: Array<Waiter<TestPacket>> = [];
  private closed = false;

  private constructor(socket: Socket) {
    this.socket = socket;
    socket.on("data", (chunk) => this.onData(Buffer.from(chunk)));
    socket.on("error", (error) => this.rejectWaiters(error));
    socket.on("close", () => {
      this.closed = true;
      this.rejectWaiters(new Error("test TCP socket closed"));
    });
  }

  static async connectTo(host: string, port: number): Promise<TcpTestClient> {
    const socket = connect({ host, port });
    await new Promise<void>((resolve, reject) => {
      socket.once("connect", resolve);
      socket.once("error", reject);
    });
    return new TcpTestClient(socket);
  }

  async handshake(): Promise<void> {
    const reply = this.nextPlain(11);
    this.socket.write(encodePlain(10));
    const packet = await reply;
    const { skey, ckey } = parseHandshake11(packet.payload);
    this.coder = new TCPPacketCoder(skey, ckey);
    this.socket.write(encodePlain(12));
  }

  send(pid: number, payload: Uint8Array = Buffer.alloc(0)): void {
    if (this.coder === null) throw new Error("test client handshake has not completed");
    this.socket.write(this.coder.clientSend(pid, payload));
  }

  nextPacket(pid: number, timeoutMs = 5000): Promise<TestPacket> {
    return this.waitFor(this.packets, this.packetWaiters, (packet) => packet.pid === pid, timeoutMs);
  }

  nextPlain(pid: number, timeoutMs = 5000): Promise<TestPacket> {
    return this.waitFor(this.plainPackets, this.plainWaiters, (packet) => packet.pid === pid, timeoutMs);
  }

  close(): void {
    if (!this.closed) this.socket.destroy();
  }

  private onData(chunk: Buffer): void {
    this.pending = this.pending.length === 0 ? Buffer.from(chunk) : Buffer.concat([this.pending, chunk]);
    try {
      while (true) {
        if (this.coder === null) {
          if (this.pending.length < TCP_HEADER_BYTES) return;
          const header = decodePlainHeader(this.pending.subarray(0, TCP_HEADER_BYTES));
          if (this.pending.length < TCP_HEADER_BYTES + header.length) return;
          const payload = Buffer.from(this.pending.subarray(TCP_HEADER_BYTES, TCP_HEADER_BYTES + header.length));
          this.pending = this.pending.subarray(TCP_HEADER_BYTES + header.length);
          this.deliver({ pid: header.pid, payload }, this.plainPackets, this.plainWaiters);
          continue;
        }
        if (this.pending.length < TCP_HEADER_BYTES) return;
        const header = this.coder.peekS2CHeader(this.pending.subarray(0, TCP_HEADER_BYTES));
        const size = TCP_HEADER_BYTES + header.length;
        if (this.pending.length < size) return;
        const frame = this.pending.subarray(0, size);
        this.pending = this.pending.subarray(size);
        const packet = this.coder.clientRecv(frame);
        this.deliver(packet, this.packets, this.packetWaiters);
      }
    } catch (error) {
      this.rejectWaiters(error instanceof Error ? error : new Error(String(error)));
      this.socket.destroy();
    }
  }

  private waitFor(
    queue: TestPacket[],
    waiters: Array<Waiter<TestPacket>>,
    match: (packet: TestPacket) => boolean,
    timeoutMs: number,
  ): Promise<TestPacket> {
    const index = queue.findIndex(match);
    if (index >= 0) return Promise.resolve(queue.splice(index, 1)[0]!);
    if (this.closed) return Promise.reject(new Error("test TCP socket is closed"));
    return new Promise((resolve, reject) => {
      const waiter: Waiter<TestPacket> = {
        match,
        resolve,
        reject,
        timer: setTimeout(() => {
          const at = waiters.indexOf(waiter);
          if (at >= 0) waiters.splice(at, 1);
          reject(new Error(`timed out waiting for packet`));
        }, timeoutMs),
      };
      waiters.push(waiter);
    });
  }

  private deliver(packet: TestPacket, queue: TestPacket[], waiters: Array<Waiter<TestPacket>>): void {
    const index = waiters.findIndex((waiter) => waiter.match(packet));
    if (index < 0) { queue.push(packet); return; }
    const waiter = waiters.splice(index, 1)[0]!;
    clearTimeout(waiter.timer);
    waiter.resolve(packet);
  }

  private rejectWaiters(error: Error): void {
    for (const waiter of [...this.plainWaiters, ...this.packetWaiters]) {
      clearTimeout(waiter.timer);
      waiter.reject(error);
    }
    this.plainWaiters.length = 0;
    this.packetWaiters.length = 0;
  }
}
