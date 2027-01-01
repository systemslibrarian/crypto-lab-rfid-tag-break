/**
 * Sun, Ting and Wang's second desynchronization attack (§4). From one overheard A‖B‖C, flip bit k of
 * A (which flips bit k of n1) and the most significant bit of C. For the one k that the rotation by
 * w(K2) carries to bit 95, K̄2 changes in its MSB only, so Ĉ changes in its MSB only — the carry out
 * of bit 95 is discarded — and the tag accepts. At most 96 tries.
 */
import { sendToOldEntry, type ImpersonationRecord, type Overheard } from '../channel/adversary';
import type { TagRadio } from '../proto/sasi';
import { BITS, MSB } from '../proto/word';

export interface FlipTry {
  readonly k: number;
  readonly record: ImpersonationRecord;
}

export interface FlipResult {
  readonly tries: FlipTry[];
  /** The bit of A whose flip the tag accepted, or null if none within the budget. */
  readonly acceptedK: number | null;
  readonly forged: Overheard | null;
}

/** The forged message for bit k: A with bit k flipped, B unchanged, C with bit 95 flipped. */
export const forgeFor = (heard: Overheard, k: number): Overheard => ({ a: heard.a ^ (1n << BigInt(k)), b: heard.b, c: heard.c ^ MSB });

/** Try k = 0, 1, …, 95 in order until the tag accepts, or the budget of tries runs out. */
export function flipAttack(radio: TagRadio, heard: Overheard, budget = BITS): FlipResult {
  const tries: FlipTry[] = [];
  for (let k = 0; k < Math.min(budget, BITS); k++) {
    const msg = forgeFor(heard, k);
    const record = sendToOldEntry(radio, msg);
    tries.push({ k, record });
    if (record.reply.accepted) return { tries, acceptedK: k, forged: msg };
  }
  return { tries, acceptedK: null, forged: null };
}
