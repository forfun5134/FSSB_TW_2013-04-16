import { CASEFOLD_MAP, CASEFOLD_UNICODE_VERSION } from "./unicode-casefold-map.ts";

/**
 * Unicode default case folding, matching Python str.casefold() for the bundled Unicode data.
 * Identity keys are stored explicitly because SQLite NOCASE only folds ASCII.
 */
export const UNICODE_CASEFOLD_VERSION = CASEFOLD_UNICODE_VERSION;

export function unicodeCaseFold(value: string): string {
  let result = "";
  for (const char of value) {
    result += CASEFOLD_MAP[char.codePointAt(0)!.toString(16)] ?? char;
  }
  return result;
}
