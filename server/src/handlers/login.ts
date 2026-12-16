/**
 * M2 login flow (docs/03 §5, docs/09 §1, docs/08 §4):
 *
 *   C2S 15001 → S2C 1501 [0][status] → on success S2C 1004 (session token)
 *   C2S 3407  → S2C 3408 [0][0]      (no files to verify — client proceeds)
 *   C2S 20002 → intake of client error.log (logged, discarded)
 *
 * Sequence note: 1501-then-1004 is the assumed order (docs/09 §6 open item —
 * confirm against a live PacketLog; flip via LOGIN_SEQ if needed).
 */

import { logger } from "../logger";
import { build1004, build1501, build3408Empty, newToken, parse15001 } from "../proto/connA";
import { createAccount, findAccountByLogin, verifyPassword, type Db } from "../db/sqlite";
import { sessions } from "../state/online";
import { world } from "../state/world";
import { registerConnAHandler } from "./registry";

const log = logger("login");

export interface LoginOptions {
  db: Db;
  /** Dev convenience: create unknown accounts on first login (default true). */
  autoCreate?: boolean;
}

export function registerLoginHandlers(opts: LoginOptions): void {
  const { db } = opts;
  const autoCreate = opts.autoCreate ?? true;

  registerConnAHandler(15001, (conn, _op, body) => {
    let req;
    try {
      req = parse15001(body);
    } catch (err) {
      log.warn(`${conn.remote} bad 15001: ${String(err)}`);
      conn.send(1501, build1501(1));
      conn.close();
      return;
    }
    const id = req.loginId.trim();
    if (id.length === 0) {
      log.info(`${conn.remote} empty login id`);
      conn.send(1501, build1501(1));
      conn.close();
      return;
    }

    let account = findAccountByLogin(db, id);
    if (!account && autoCreate) {
      account = createAccount(db, id, req.password);
      log.info(`${conn.remote} auto-created account '${id}'`);
    }
    if (!account) {
      log.info(`${conn.remote} unknown account '${id}'`);
      conn.send(1501, build1501(1));
      conn.close();
      return;
    }
    if (!verifyPassword(account, req.password)) {
      log.info(`${conn.remote} bad password for '${id}' (id=${account.id})`);
      conn.send(1501, build1501(1));
      conn.close();
      return;
    }

    // success: auth result then session bootstrap (token → profile+5602)
    conn.send(1501, build1501(0));
    const token = newToken();
    sessions.create(account.id, id, token, conn);
    conn.send(1004, build1004({ token }));
    conn.accountId = account.id;
    conn.charName = id; // refined by stage handshake (profile+4057)
    world.bind(account.id, id, conn);
    log.info(`${conn.remote} login ok '${id}' (account ${account.id}), token issued`);
  });

  registerConnAHandler(3407, (conn, _op, body) => {
    const cursor = body.length >= 4 ? body[0]! | (body[1]! << 8) | (body[2]! << 16) | (body[3]! << 24) : 0;
    log.debug(`${conn.remote} 3407 file-verify cursor=${cursor >>> 0} → empty 3408`);
    conn.send(3408, build3408Empty());
  });

  registerConnAHandler(20002, (conn, _op, body) => {
    log.warn(`${conn.remote} client error.log upload (${body.length} B) — discarded`);
  });
}
