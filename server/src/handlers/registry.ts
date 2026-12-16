/** Connection-A opcode → handler registry (docs/08 §4). */

import type { Connection } from "../net/connection";

export type Handler = (conn: Connection, op: number, body: Uint8Array) => void;

const table = new Map<number, Handler>();

export function registerConnAHandler(op: number, fn: Handler): void {
  table.set(op, fn);
}

export function getConnAHandler(op: number): Handler | undefined {
  return table.get(op);
}

/** Connection-B opcode table (9000–9009, docs/04). */
const tableB = new Map<number, Handler>();

export function registerConnBHandler(op: number, fn: Handler): void {
  tableB.set(op, fn);
}

export function getConnBHandler(op: number): Handler | undefined {
  return tableB.get(op);
}
