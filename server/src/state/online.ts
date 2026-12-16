/** Online session registry — account ↔ token ↔ connection (docs/08 §4). */

import type { Connection } from "../net/connection";

export interface Session {
  accountId: number;
  loginId: string;
  token: string; // 20 hex chars, echoed in C2S 1003/1023 (docs/09 §2)
  conn: Connection | null;
  createdAt: number;
  /** Set when the stage connection (1003/1023) has been validated. */
  stageConn: Connection | null;
}

export class SessionStore {
  private byToken = new Map<string, Session>();
  private byAccount = new Map<number, Session>();

  create(accountId: number, loginId: string, token: string, conn: Connection | null): Session {
    // replace any previous session for the same account (relogin)
    const old = this.byAccount.get(accountId);
    if (old) this.byToken.delete(old.token);
    const s: Session = { accountId, loginId, token, conn, createdAt: Date.now(), stageConn: null };
    this.byToken.set(token, s);
    this.byAccount.set(accountId, s);
    return s;
  }

  findByToken(token: string): Session | undefined {
    return this.byToken.get(token);
  }

  findByAccount(accountId: number): Session | undefined {
    return this.byAccount.get(accountId);
  }

  dropByConn(conn: Connection): void {
    for (const [token, s] of this.byToken) {
      if (s.conn === conn) {
        s.conn = null;
        // keep the session so a stage reconnect within a grace period works
        void token;
      }
      if (s.stageConn === conn) s.stageConn = null;
    }
  }

  get size(): number {
    return this.byToken.size;
  }
}

export const sessions = new SessionStore();
