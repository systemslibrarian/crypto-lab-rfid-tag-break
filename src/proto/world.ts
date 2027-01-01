/**
 * The lab's fixed starting state and the nonce source.
 *
 * Known-answer initial values (docs/brief.md, acceptance check A): each word is the first 12 bytes
 * (96 bits, big-endian) of SHA-256 over the ASCII label, e.g. ID = SHA-256("sasi ID")[0..12].
 */
import type { RandomBytes } from '../rng';
import { Database, Tag, type DbMode, type Entry } from './sasi';
import { sha256Bytes } from './sha';
import { fromBytes, type Word } from './word';

const enc = new TextEncoder();
export const labelWord = (label: string): Word => fromBytes(sha256Bytes(enc.encode(label)).subarray(0, 12));

export const KAT = {
  id: labelWord('sasi ID'),
  entry: { ids: labelWord('sasi IDS'), k1: labelWord('sasi K1'), k2: labelWord('sasi K2') } as Entry,
  n1: labelWord('sasi n1'),
  n2: labelWord('sasi n2'),
} as const;

export interface World {
  readonly tag: Tag;
  readonly db: Database;
}

/** A tag and its reader's database, provisioned with the same ID and first entry. */
export const newWorld = (id: Word, first: Entry, mode: DbMode = 'one'): World => ({
  tag: new Tag(id, first),
  db: new Database(id, first, mode),
});

/** Two fresh 96-bit reader nonces per call: 24 bytes, n1 then n2, each big-endian. */
export const nonceSource = (bytes: RandomBytes) => (): { n1: Word; n2: Word } => {
  const b = bytes(24);
  if (!(b instanceof Uint8Array) || b.length !== 24) throw new Error('Random source returned an invalid byte string.');
  return { n1: fromBytes(b.subarray(0, 12)), n2: fromBytes(b.subarray(12, 24)) };
};

/** A queue of fixed nonce pairs, then the fallback source (for the KAT-first sessions). */
export const scriptedNonces = (first: { n1: Word; n2: Word }[], then: () => { n1: Word; n2: Word }) => {
  const queue = [...first];
  return () => queue.shift() ?? then();
};

/** A random world: ID, IDS, K1, K2 from 48 random bytes. */
export function randomWorld(bytes: RandomBytes, mode: DbMode = 'one'): { world: World; id: Word; first: Entry } {
  const b = bytes(48);
  if (!(b instanceof Uint8Array) || b.length !== 48) throw new Error('Random source returned an invalid byte string.');
  const id = fromBytes(b.subarray(0, 12));
  const first = { ids: fromBytes(b.subarray(12, 24)), k1: fromBytes(b.subarray(24, 36)), k2: fromBytes(b.subarray(36, 48)) };
  return { world: newWorld(id, first, mode), id, first };
}
