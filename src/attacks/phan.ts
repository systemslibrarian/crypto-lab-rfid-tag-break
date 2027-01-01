/**
 * Phan's traceability attack on SASI (IEEE TDSC 6(4), 2009, §4): a passive eavesdropper guesses the
 * least significant bit of a tag's static ID as LSB(C) ⊕ LSB(D).
 *
 * Why: at bit 0, addition is XOR (no carry comes in), so
 *   LSB(C) = K1 ⊕ K̄2 ⊕ K̄1 ⊕ K2   and   LSB(D) = K̄2 ⊕ ID ⊕ ((K1 ⊕ K2) ∨ K̄1)   (all at bit 0),
 * and x ∨ y = x ⊕ y ⊕ (x ∧ y). Everything cancels except
 *   LSB(C) ⊕ LSB(D) = LSB(ID) ⊕ (LSB(K1 ⊕ K2) ∧ LSB(K̄1)),
 * an exact identity (checked in the tests). The last term is 1 only when both bits are 1, so the
 * guess is right 3 times in 4 over random keys — Phan's advantage of 1/4 in the Juels–Weis game.
 */
import type { RandomBytes } from '../rng';
import { runSession, type Entry } from '../proto/sasi';
import { nonceSource, newWorld } from '../proto/world';
import { bit, fromBytes, type Word } from '../proto/word';

/** The eavesdropper's guess for LSB(ID) from one overheard session. */
export const phanGuess = (c: Word, d: Word): number => (bit(c, 0) ^ bit(d, 0));

/** The exact right-hand side of the identity, computed from the secrets (for the page's "why"). */
export const phanNoise = (e: Entry, k1b: Word): number => bit(e.k1 ^ e.k2, 0) & bit(k1b, 0);

export interface TraceSession {
  readonly c: Word;
  readonly d: Word;
  readonly guess: number;
}

export interface TraceGame {
  /** The hidden choice: which of the two tags the challenger let the attacker hear. */
  readonly b: number;
  readonly ids: readonly [Word, Word];
  readonly sessions: TraceSession[];
  /** Majority of the per-session guesses (sessions is odd, so no ties). */
  readonly guess: number;
  readonly won: boolean;
}

/** 12 random bytes as a word whose least significant bit is forced to `lsb`. */
const idWithLsb = (b: Uint8Array, lsb: number): Word => (fromBytes(b) & ~1n) | BigInt(lsb);

/**
 * One Juels–Weis-style game as Phan plays it: two fresh tags whose static IDs end in 0 and in 1;
 * the challenger picks b and lets the attacker overhear `sessions` honest sessions of tag b; the
 * attacker outputs the majority of LSB(C) ⊕ LSB(D).
 */
export function traceGame(bytes: RandomBytes, sessions = 1): TraceGame {
  if (!Number.isInteger(sessions) || sessions < 1 || sessions % 2 === 0) throw new RangeError('Use an odd number of sessions, so the majority is defined.');
  const r = bytes(12 * 8 + 1);
  if (!(r instanceof Uint8Array) || r.length !== 97) throw new Error('Random source returned an invalid byte string.');
  const word = (i: number): Word => fromBytes(r.subarray(12 * i, 12 * i + 12));
  const ids: [Word, Word] = [idWithLsb(r.subarray(0, 12), 0), idWithLsb(r.subarray(12, 24), 1)];
  const b = r[96] & 1;
  const first: Entry = b === 0 ? { ids: word(2), k1: word(3), k2: word(4) } : { ids: word(5), k1: word(6), k2: word(7) };
  const { tag, db } = newWorld(ids[b], first);
  const nonces = nonceSource(bytes);
  const heard: TraceSession[] = [];
  for (let i = 0; i < sessions; i++) {
    const s = runSession(tag, db, { nonces });
    if (s.outcome !== 'authenticated' || !s.abc || s.d === null) throw new Error('An honest session failed.');
    heard.push({ c: s.abc.c, d: s.d, guess: phanGuess(s.abc.c, s.d) });
  }
  const ones = heard.filter((x) => x.guess === 1).length;
  const guess = ones * 2 > sessions ? 1 : 0;
  return { b, ids, sessions: heard, guess, won: guess === b };
}

/** Probability that the majority of m independent guesses, each right with probability 3/4, is right. */
export function majorityModel(m: number): number {
  let p = 0;
  const choose = (n: number, k: number): number => { let c = 1; for (let i = 1; i <= k; i++) c = (c * (n - k + i)) / i; return c; };
  for (let k = Math.floor(m / 2) + 1; k <= m; k++) p += choose(m, k) * 0.75 ** k * 0.25 ** (m - k);
  return p;
}
