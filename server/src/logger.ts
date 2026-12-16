/** Minimal leveled logger (M0 acceptance: logger exists). */

export type LogLevel = "debug" | "info" | "warn" | "error";

const ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

let minLevel: LogLevel = (process.env.LOG_LEVEL as LogLevel) || "info";

export function setLogLevel(level: LogLevel): void {
  minLevel = level;
}

function emit(level: LogLevel, scope: string, msg: string): void {
  if (ORDER[level] < ORDER[minLevel]) return;
  const ts = new Date().toISOString();
  const line = `${ts} ${level.toUpperCase().padEnd(5)} [${scope}] ${msg}`;
  if (level === "error") console.error(line);
  else console.log(line);
}

export function logger(scope: string) {
  return {
    debug: (msg: string) => emit("debug", scope, msg),
    info: (msg: string) => emit("info", scope, msg),
    warn: (msg: string) => emit("warn", scope, msg),
    error: (msg: string) => emit("error", scope, msg),
  };
}
