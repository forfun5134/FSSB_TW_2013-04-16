/**
 * TCP listener factory — shared by src/server.ts and the integration tests.
 */
import { createServer, type Server } from 'node:net';
import { Connection, type Sock } from './conn.ts';
import type { World } from './world.ts';

export interface Listener {
  server: Server;
  close(): Promise<void>;
}

export function listen(
  port: number,
  bind: string,
  world: World,
  log: (msg: string) => void = (m) => console.log(m),
): Listener {
  let nextId = 1;
  const server = createServer((sock) => {
    const conn = new Connection({
      id: nextId++,
      sock: sock as unknown as Sock,
      world,
      log,
    });
    log(`[${conn.addr}] connected (#${conn.id})`);
    conn.start();
  });
  server.listen(port, bind);
  return {
    server,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}
