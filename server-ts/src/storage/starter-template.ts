/** Local first-character policy mirrored from the current Python reference; not an official template. */
export const DEFAULT_CHAR_TYPE = 1;
/** Local Python-reference position IDs: 0=center, 1=forward, 2=guard. */
export const DEFAULT_CHAR_POSITION = 0;
export const DEFAULT_CHAR_HEIGHT_CM = 180;
export const MIN_CHAR_HEIGHT_CM = 160;
export const MAX_CHAR_HEIGHT_CM = 200;

const STARTER_ITEMS_MALE = Object.freeze([2_111_221, 2_313_381, 2_411_061, 2_510_731]);
const STARTER_ITEMS_FEMALE = Object.freeze([2_112_881, 2_313_461, 426_001, 2_510_731]);

/**
 * Return the checkout's asset-filtered Python `default_items(char_type)` vector.
 * Types 1–3 share the male set; types 4–5 share the female set.
 */
export function defaultStarterItems(charType: number): readonly number[] {
  if (!Number.isSafeInteger(charType) || charType < 1 || charType > 5) {
    throw new Error("defaultCharacterType must be an integer in 1..5");
  }
  return charType <= 3 ? STARTER_ITEMS_MALE : STARTER_ITEMS_FEMALE;
}

export function validateStarterTemplate(
  charType: unknown,
  position: unknown,
  heightCm: unknown,
): { charType: number; position: number; heightCm: number } {
  if (!Number.isSafeInteger(charType) || (charType as number) < 1 || (charType as number) > 5) {
    throw new Error("defaultCharacterType must be an integer in 1..5");
  }
  if (!Number.isSafeInteger(position) || (position as number) < 0 || (position as number) > 2) {
    throw new Error("defaultCharacterPosition must be an integer in 0..2");
  }
  if (!Number.isSafeInteger(heightCm) || (heightCm as number) < MIN_CHAR_HEIGHT_CM
      || (heightCm as number) > MAX_CHAR_HEIGHT_CM) {
    throw new Error(`defaultCharacterHeight must be an integer in ${MIN_CHAR_HEIGHT_CM}..${MAX_CHAR_HEIGHT_CM}`);
  }
  return { charType: charType as number, position: position as number, heightCm: heightCm as number };
}
