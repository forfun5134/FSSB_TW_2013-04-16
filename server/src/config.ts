/** Runtime configuration — env overrides with game.cfg-style defaults. */

import { fileURLToPath } from "node:url";

export interface Config {
  host: string;
  /** Login (connection A) listener port — game.cfg [GAME] PORT=10001. */
  loginPort: number;
  /** Virtual stage endpoints (docs/08 §4): one listener per port. */
  stagePorts: number[];
  /** Connection-B (gameplay) listener port. */
  connBPort: number;
  /** Public IP/hostname delivered in S2C 8066 (client connects conn-B here). */
  gameHost: string;
  /** SQLite file path. */
  dbPath: string;
  /** Idle drop ms (client rule 120s). */
  idleMs: number;
  /** M7b: time-system match duration in seconds (S2C 8727 → profile+5316 → HUD clock). */
  matchSeconds: number;
  /** M7b: score-system target score (S2C 8727 u32 → profile+5324). */
  scoreTarget: number;
  /** M7b: score-system periods (S2C 8727 u8 → profile+5320). */
  scorePeriods: number;
  /** M7b: safety cap for score-system matches (no score detection yet). */
  scoreCapSeconds: number;
}

export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const stagePorts = (env.STAGE_PORTS ?? "10010,10011,10012")
    .split(",")
    .map((s) => parseInt(s.trim(), 10))
    .filter((n) => Number.isFinite(n) && n > 0);
  return {
    host: env.SERVER_HOST ?? "0.0.0.0",
    loginPort: parseInt(env.LOGIN_PORT ?? "10001", 10),
    stagePorts,
    connBPort: parseInt(env.CONNB_PORT ?? "10002", 10),
    gameHost: env.GAME_HOST ?? "127.0.0.1",
    dbPath: env.DB_PATH ?? fileURLToPath(new URL("../data/fssb.db", import.meta.url)),
    idleMs: parseInt(env.IDLE_MS ?? "120000", 10),
    matchSeconds: parseInt(env.MATCH_SECONDS ?? "300", 10),
    scoreTarget: parseInt(env.SCORE_TARGET ?? "21", 10),
    scorePeriods: parseInt(env.SCORE_PERIODS ?? "2", 10),
    scoreCapSeconds: parseInt(env.SCORE_CAP_SECONDS ?? "600", 10),
  };
}
