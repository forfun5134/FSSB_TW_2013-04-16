/**
 * FreeStyle TW (2013-04-16) server emulator — TypeScript + Bun + SQLite.
 *
 * Usage:
 *   bun run server_ts/src/server.ts [--port 10001] [--bind 0.0.0.0]
 *                                   [--db data/fssb.db] [--reset]
 *                                   [--game-ip 127.0.0.1] [--game-port 10002]
 *
 * Wire protocol: see docs/protocol_overview.md and docs/packet_semantics.md.
 */
import { listen } from './listen.ts';
import { GAME_ADDR, setGameAddr, World } from './world.ts';

interface Args {
  port: number;
  bind: string;
  db: string;
  reset: boolean;
  /** `--game-ip` / `--game-port`: the address sent in 6009 / 6025 / 6049. */
  gameIp?: string;
  gamePort?: number;
}

function parseArgs(argv: string[]): Args {
  const out: Args = {
    port: 10001,
    bind: '0.0.0.0',
    db: 'data/fssb.db',
    reset: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--port') out.port = Number(argv[++i]);
    else if (a === '--bind') out.bind = argv[++i]!;
    else if (a === '--db') out.db = argv[++i]!;
    else if (a === '--reset') out.reset = true;
    else if (a === '--game-ip') out.gameIp = argv[++i];
    else if (a === '--game-port') out.gamePort = Number(argv[++i]);
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
setGameAddr(args.gameIp, args.gamePort);
const world = new World(args.db);
if (args.reset) world.reset();
const listener = listen(args.port, args.bind, world);
const server = listener.server;

console.log(
  `FreeStyle TW server (TS) listening on ${args.bind}:${args.port} db=${args.db}`,
);
console.log(
  `game (P2P) address advertised to clients: ${GAME_ADDR.ip}:${GAME_ADDR.port}`,
);

function shutdown(): void {
  console.log('shutting down');
  server.close();
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
