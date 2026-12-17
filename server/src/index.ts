/**
 * Boot — docs/08 §2/§7 (M0): config, DB migrate, logger, bind listeners.
 * Transport pipeline (M1) is live: handshake + heartbeat on every listener.
 */

import { loadConfig, type Config } from "./config";
import { logger, setLogLevel } from "./logger";
import { Connection } from "./net/connection";
import { migrate, openDb, type Db } from "./db/sqlite";
import { getConnAHandler, getConnBHandler } from "./handlers/registry";
import { registerLoginHandlers } from "./handlers/login";
import { registerLobbyHandlers } from "./handlers/lobby";
import { registerMatchHandlers, handleConnBClose } from "./handlers/match";
import { registerQuestHandlers } from "./handlers/quest";
import { registerShopHandlers } from "./handlers/shop";
import { registerCharHandlers } from "./handlers/char";
import { registerSpecialHandlers } from "./handlers/special";
import { KNOWN_C2S } from "./proto/catalog";
import { world } from "./state/world";

const log = logger("server");

export interface RunningServer {
  config: Config;
  db: Db;
  ports: number[];
  close(): void;
}

export function startServer(config: Config = loadConfig()): RunningServer {
  const db = openDb(config.dbPath);
  migrate(db);
  registerLoginHandlers({ db, autoCreate: process.env.AUTO_CREATE !== "0" });
  registerLobbyHandlers({ db, config });
  registerMatchHandlers({ db, config });
  registerQuestHandlers({ db });
  registerShopHandlers({ db });
  registerCharHandlers({ db });
  registerSpecialHandlers({ db });

  const servers: import("bun").TCPSocketListener<unknown>[] = [];
  let nextId = 1;

  const listen = (port: number, label: string, kind: "A" | "B") => {
    const heartbeat = kind === "A";
    const server = Bun.listen({
      hostname: config.host,
      port,
      socket: {
        data(socket, data) {
          // One Connection per socket, created lazily on first byte.
          let conn = conns.get(socket);
          if (!conn) {
            conn = new Connection(socket, nextId++, {
              heartbeat,
              idleMs: config.idleMs,
              listenPort: port,
              log: (lvl, msg) => log[lvl](`[${label}] ${msg}`),
              onPacket: (c, op, body) => {
                const h = kind === "A" ? getConnAHandler(op) : getConnBHandler(op);
                if (h) {
                  h(c, op, body);
                } else if (kind === "A") {
                  // M5: safe-ignore with catalog-aware log (docs/08 §7) — every
                  // conn-A C2S is either answered by a handler or lands here.
                  if (KNOWN_C2S.has(op)) {
                    log.info(`[login-A] known C2S ${op} not yet handled — safely ignored (${body.length}B)`);
                  } else {
                    log.warn(`[login-A] unknown C2S ${op} — safely ignored (${body.length}B)`);
                  }
                } else {
                  log.debug(`[conn-B] unhandled op=${op} len=${body.length}`);
                }
              },
              onClose: (c) => (kind === "A" ? world.unbind(c) : handleConnBClose(c)),
            });
            conns.set(socket, conn);
            log.info(`[${label}] accepted ${conn.remote} from ${socket.remoteAddress ?? "?"}`);
          }
          conn.handleData(data);
        },
        close(socket) {
          const conn = conns.get(socket);
          conn?.handleClose();
          conns.delete(socket);
        },
        error(socket, err) {
          const conn = conns.get(socket);
          conn?.handleError(err);
          conns.delete(socket);
        },
      },
    });
    servers.push(server);
    log.info(`[${label}] listening on ${config.host}:${port}`);
    return server;
  };

  const conns = new WeakMap<object, Connection>();

  listen(config.loginPort, "login-A", "A");
  for (const p of config.stagePorts) listen(p, `stage-A:${p}`, "A");
  listen(config.connBPort, "conn-B", "B");

  return {
    config,
    db,
    ports: [config.loginPort, ...config.stagePorts, config.connBPort],
    close() {
      for (const s of servers) s.stop(true);
      db.close();
      log.info("server stopped");
    },
  };
}

// Entry point when run directly (not imported by tests).
const isMain = import.meta.main ?? process.argv[1]?.endsWith("index.ts");
if (isMain) {
  if (process.env.LOG_LEVEL === "debug") setLogLevel("debug");
  const cfg = loadConfig();
  const running = startServer(cfg);
  log.info(
    `fssb-server up — login ${cfg.loginPort}, stages [${cfg.stagePorts.join(",")}], conn-B ${cfg.connBPort}, db ${cfg.dbPath}`,
  );
  const shutdown = () => {
    running.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
