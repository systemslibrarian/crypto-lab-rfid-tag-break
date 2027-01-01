/**
 * 96-bit words, as SASI uses them (Chien 2007, §3: "The length of each of ID/IDS/K1/K2 is 96 bits").
 *
 * Encoding (batch requirement 4): every word is an unsigned integer in [0, 2^96), held as a BigInt,
 * printed and parsed as exactly 24 lowercase hexadecimal digits, big-endian (most significant bit
 * first, bit 95 = the MSB, bit 0 = the LSB). "+" is addition mod 2^96, "−" subtraction mod 2^96.
 */
export const BITS = 96;
export const MOD = 1n << 96n;
export const MASK = MOD - 1n;
export const MSB = 1n << 95n;

export type Word = bigint;

export const WORD_MESSAGE = 'A SASI message is exactly 96 bits: 24 hexadecimal digits.';

/** Fail closed: anything but 24 hex digits (no prefix, no spaces) is not a 96-bit word. */
export function parseWord(text: string): Word {
  if (typeof text !== 'string' || !/^[0-9a-fA-F]{24}$/.test(text)) throw new TypeError(WORD_MESSAGE);
  return BigInt(`0x${text}`);
}

/** Refuse a value outside [0, 2^96) where a word crosses a module boundary. */
export function checkWord(x: Word): Word {
  if (typeof x !== 'bigint' || x < 0n || x > MASK) throw new TypeError(WORD_MESSAGE);
  return x;
}

export const hex = (x: Word): string => x.toString(16).padStart(24, '0');
export const add = (a: Word, b: Word): Word => (a + b) & MASK;
export const sub = (a: Word, b: Word): Word => (a - b + MOD) & MASK;
export const xor = (a: Word, b: Word): Word => a ^ b;
export const or = (a: Word, b: Word): Word => a | b;

/** Hamming weight w(y): the number of 1 bits. */
export function weight(y: Word): number {
  let n = 0;
  for (let v = y; v; v >>= 1n) n += Number(v & 1n);
  return n;
}

/** Left-rotate x by r bits, r taken mod 96. A rotation by 0 or by 96 is the identity (edge case, handled explicitly). */
export function rotl(x: Word, r: number): Word {
  const s = ((r % BITS) + BITS) % BITS;
  if (s === 0) return x;
  return ((x << BigInt(s)) | (x >> BigInt(BITS - s))) & MASK;
}

/**
 * Rot(x, y) as Sun, Ting and Wang define it after confirming with Chien: for each bit of y that
 * is 1, rotate x left by one place — a left rotation by w(y) bits.
 * // [extension] point: the "modular rotation" reading, Rot(x, y) = x <<< (y mod 96), analysed by
 * // Hernandez-Castro et al., would replace weight(y) with Number(y % 96n). Not built here.
 */
export const rot = (x: Word, y: Word): Word => rotl(x, weight(y));

/** The bit of x at position i (0 = LSB). */
export const bit = (x: Word, i: number): number => Number((x >> BigInt(i)) & 1n);

/** 12 bytes, big-endian, to a word. */
export function fromBytes(b: Uint8Array): Word {
  if (b.length !== 12) throw new TypeError(WORD_MESSAGE);
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}
