/**
 * SASI — H.-Y. Chien, "SASI: A New Ultralightweight RFID Authentication Protocol Providing Strong
 * Authentication and Strong Integrity", IEEE TDSC 4(4), 2007, pp. 337–340, Fig. 1.
 * Rot(x, y) as Sun, Ting and Wang state it (left rotation by the Hamming weight of y): ./word.ts.
 *
 * Every value is a 96-bit word (./word.ts); ⊕ is XOR, ∨ is OR, + is addition mod 2^96.
 *
 * The tag, the reader's back-end database and the adversary are separate objects (invariant 2).
 * The adversary receives only the tag's radio interface (TagRadio) and the air between reader and
 * tag; it never reads tag or database state (invariant 3).
 */
import { add, checkWord, MASK, or, rot, sub, type Word } from './word';

/** One (IDS, K1, K2) entry: a pseudonym and two keys. */
export interface Entry {
  readonly ids: Word;
  readonly k1: Word;
  readonly k2: Word;
}

export const sameEntry = (x: Entry | null, y: Entry | null): boolean =>
  !!x && !!y && x.ids === y.ids && x.k1 === y.k1 && x.k2 === y.k2;

/** K̄1 = Rot(K1 ⊕ n2, K1); K̄2 = Rot(K2 ⊕ n1, K2)  (Fig. 1). */
export function nextKeys(e: Entry, n1: Word, n2: Word): { k1b: Word; k2b: Word } {
  return { k1b: rot(e.k1 ^ n2, e.k1), k2b: rot(e.k2 ^ n1, e.k2) };
}

/** C = (K1 ⊕ K̄2) + (K̄1 ⊕ K2)  (Fig. 1). */
export const cOf = (e: Entry, k1b: Word, k2b: Word): Word => add(e.k1 ^ k2b, k1b ^ e.k2);

/**
 * D = (K̄2 + ID) ⊕ ((K1 ⊕ K2) ∨ K̄1)  (Fig. 1). The OR term uses the OLD K2, not K̄2: Fig. 1 of
 * Chien, Phan's eq. (10) and Hernandez-Castro et al. all print it so (docs/decisions.md, item 3).
 */
export const dOf = (id: Word, e: Entry, k1b: Word, k2b: Word): Word => add(k2b, id) ^ or(e.k1 ^ e.k2, k1b);

/** IDS_next = (IDS + ID) ⊕ (n2 ⊕ K̄1); K1_next = K̄1; K2_next = K̄2  (Fig. 1). */
export const nextEntryOf = (id: Word, e: Entry, n2: Word, k1b: Word, k2b: Word): Entry => ({
  ids: add(e.ids, id) ^ (n2 ^ k1b),
  k1: k1b,
  k2: k2b,
});

/** The reader's side of step 3: A = IDS ⊕ K1 ⊕ n1; B = (IDS ∨ K2) + n2; C as above. */
export function readerMessage(e: Entry, n1: Word, n2: Word): { a: Word; b: Word; c: Word; k1b: Word; k2b: Word } {
  checkWord(n1);
  checkWord(n2);
  const { k1b, k2b } = nextKeys(e, n1, n2);
  return { a: e.ids ^ e.k1 ^ n1, b: add(or(e.ids, e.k2), n2), c: cOf(e, k1b, k2b), k1b, k2b };
}

/** The tag's extraction: n1 = A ⊕ IDS ⊕ K1; n2 = B − (IDS ∨ K2). */
export const extractNonces = (e: Entry, a: Word, b: Word): { n1: Word; n2: Word } => ({
  n1: (a ^ e.ids ^ e.k1) & MASK,
  n2: sub(b, or(e.ids, e.k2)),
});

export type TagReply =
  | { readonly accepted: true; readonly d: Word; readonly cHat: Word }
  | { readonly accepted: false; readonly cHat: Word | null; readonly reason: 'c-mismatch' | 'no-hello' };

/** What a reader, or anyone posing as one, can do to a tag over the air. Nothing else. */
export interface TagRadio {
  /** Step 2: the tag answers "hello" with its potential next IDS. */
  hello(): Word;
  /** The reader probes again: the tag answers with its old IDS (null if it has none yet). */
  helloAgain(): Word | null;
  /** Step 3 → 4: A‖B‖C in; D out if Ĉ = C, otherwise the session ends with no update. */
  receive(a: Word, b: Word, c: Word): TagReply;
}

export interface TagState {
  readonly old: Entry | null;
  readonly next: Entry;
}

/** The tag: static ID in ROM, two rewritable (IDS, K1, K2) entries — "old" and "next" (Chien §3). */
export class Tag implements TagRadio {
  #id: Word;
  #old: Entry | null = null;
  #next: Entry;
  #offered: Entry | null = null;

  constructor(id: Word, first: Entry) {
    this.#id = checkWord(id);
    this.#next = { ids: checkWord(first.ids), k1: checkWord(first.k1), k2: checkWord(first.k2) };
  }

  hello(): Word {
    this.#offered = this.#next;
    return this.#next.ids;
  }

  helloAgain(): Word | null {
    this.#offered = this.#old;
    return this.#old ? this.#old.ids : null;
  }

  receive(a: Word, b: Word, c: Word): TagReply {
    checkWord(a);
    checkWord(b);
    checkWord(c);
    const e = this.#offered;
    this.#offered = null;
    if (!e) return { accepted: false, cHat: null, reason: 'no-hello' };
    const { n1, n2 } = extractNonces(e, a, b);
    const { k1b, k2b } = nextKeys(e, n1, n2);
    const cHat = cOf(e, k1b, k2b);
    // Ĉ ≠ C: the tag ends the session and updates nothing (edge case; shown on the page).
    if (cHat !== c) return { accepted: false, cHat, reason: 'c-mismatch' };
    const d = dOf(this.#id, e, k1b, k2b);
    // Update: old ← the matched entry; next ← the new values (Fig. 1).
    this.#old = e;
    this.#next = nextEntryOf(this.#id, e, n2, k1b, k2b);
    return { accepted: true, d, cHat };
  }

  /** For the page and the tests only. The adversary's functions are typed to take a TagRadio. */
  state(): TagState {
    return { old: this.#old, next: this.#next };
  }
}

export type DbMode = 'one' | 'two';

/**
 * The reader's back-end database. 'one': it keeps one entry and discards the old values after a
 * successful run (Sun–Ting–Wang §2, confirmed with Chien). 'two': it keeps the last matched entry as
 * well, the fix Sun–Ting–Wang discuss in §5.
 * // [extension] point: the database-with-two-entries mode is built here as Exhibit 05's setting.
 */
export class Database {
  readonly mode: DbMode;
  readonly id: Word;
  #current: Entry;
  #previous: Entry | null = null;

  constructor(id: Word, first: Entry, mode: DbMode = 'one') {
    this.mode = mode;
    this.id = checkWord(id);
    this.#current = first;
  }

  /** Look up an IDS. Returns the matching entry, or null ("unknown tag"). */
  find(ids: Word): Entry | null {
    if (this.#current.ids === ids) return this.#current;
    if (this.mode === 'two' && this.#previous && this.#previous.ids === ids) return this.#previous;
    return null;
  }

  /** After D verifies: store the new values; in 'two' mode keep the matched entry too. */
  update(matched: Entry, next: Entry): void {
    this.#previous = this.mode === 'two' ? matched : null;
    this.#current = next;
  }

  entries(): { current: Entry; previous: Entry | null } {
    return { current: this.#current, previous: this.#previous };
  }
}

/** One message on the air, as the page's air log shows it. */
export interface AirMessage {
  readonly from: 'reader' | 'tag' | 'attacker';
  readonly to: 'reader' | 'tag' | 'attacker';
  readonly label: string;
  readonly words: readonly { name: string; value: Word }[];
  readonly note?: string;
}

export type Outcome = 'authenticated' | 'unknown-tag' | 'tag-rejected' | 'd-blocked' | 'reader-rejected-d';

export interface SessionResult {
  readonly outcome: Outcome;
  readonly air: AirMessage[];
  /** Which tag entry the reader matched: the tag's next IDS, or (after a second probe) its old one. */
  readonly matched: 'next' | 'old' | null;
  /** The A‖B‖C the reader sent, for an attacker who records it. */
  readonly abc: { a: Word; b: Word; c: Word } | null;
  readonly d: Word | null;
  readonly n1: Word | null;
  readonly n2: Word | null;
}

export interface SessionOptions {
  /** Two fresh reader nonces. The page draws them with crypto.getRandomValues. */
  readonly nonces: () => { n1: Word; n2: Word };
  /** The attacker on the channel: drop the tag's reply D so the reader never sees it. */
  readonly blockD?: boolean;
}

/** A complete reader session against a tag, with the reader's database. */
export function runSession(tag: TagRadio, db: Database, opts: SessionOptions): SessionResult {
  const air: AirMessage[] = [];
  const done = (outcome: Outcome, rest: Partial<SessionResult> = {}): SessionResult => ({
    outcome, air, matched: null, abc: null, d: null, n1: null, n2: null, ...rest,
  });
  air.push({ from: 'reader', to: 'tag', label: 'hello', words: [] });
  const idsNext = tag.hello();
  air.push({ from: 'tag', to: 'reader', label: 'IDS', words: [{ name: 'IDS', value: idsNext }], note: 'the tag’s potential next IDS' });
  let matched: 'next' | 'old' = 'next';
  let entry = db.find(idsNext);
  if (!entry) {
    // Not found: the reader probes again and the tag answers with its old IDS (Chien §3).
    air.push({ from: 'reader', to: 'tag', label: 'hello', words: [], note: 'IDS not found: the reader asks again' });
    const idsOld = tag.helloAgain();
    air.push({ from: 'tag', to: 'reader', label: 'IDS', words: idsOld === null ? [] : [{ name: 'IDS', value: idsOld }], note: 'the tag’s old IDS' });
    entry = idsOld === null ? null : db.find(idsOld);
    matched = 'old';
    if (!entry) return done('unknown-tag');
  }
  const { n1, n2 } = opts.nonces();
  const m = readerMessage(entry, n1, n2);
  air.push({ from: 'reader', to: 'tag', label: 'A‖B‖C', words: [{ name: 'A', value: m.a }, { name: 'B', value: m.b }, { name: 'C', value: m.c }] });
  const reply = tag.receive(m.a, m.b, m.c);
  const abc = { a: m.a, b: m.b, c: m.c };
  if (!reply.accepted) {
    air.push({ from: 'tag', to: 'reader', label: '—', words: [], note: 'Ĉ ≠ C: the tag stops and sends nothing' });
    return done('tag-rejected', { matched, abc, n1, n2 });
  }
  air.push({ from: 'tag', to: 'reader', label: 'D', words: [{ name: 'D', value: reply.d }], note: opts.blockD ? 'blocked by the attacker: the reader never receives it' : undefined });
  if (opts.blockD) return done('d-blocked', { matched, abc, d: reply.d, n1, n2 });
  // Step 7: the reader computes D itself and updates only if it matches.
  if (reply.d !== dOf(db.id, entry, m.k1b, m.k2b)) return done('reader-rejected-d', { matched, abc, d: reply.d, n1, n2 });
  db.update(entry, nextEntryOf(db.id, entry, n2, m.k1b, m.k2b));
  return done('authenticated', { matched, abc, d: reply.d, n1, n2 });
}

export interface FieldMatch {
  readonly ids: boolean;
  readonly k1: boolean;
  readonly k2: boolean;
}

export interface SyncReport {
  /** The tag's next entry against the database's current entry, field by field. */
  readonly next: FieldMatch;
  /**
   * Would a genuine reader authenticate this tag? Following the protocol: the entry the reader finds
   * for the tag's next IDS must equal the tag's next entry in all three fields; only when the next
   * IDS is not found does the old entry get its turn.
   */
  readonly synced: boolean;
  /** Is the IDS the tag offers first found in the database? */
  readonly nextIdsFound: boolean;
}

const fields = (x: Entry | null, y: Entry | null): FieldMatch => ({
  ids: !!x && !!y && x.ids === y.ids,
  k1: !!x && !!y && x.k1 === y.k1,
  k2: !!x && !!y && x.k2 === y.k2,
});

/** The page's desynchronization detector: all three fields, not just the pseudonym. */
export function syncReport(t: TagState, db: Database): SyncReport {
  const { current } = db.entries();
  const forNext = db.find(t.next.ids);
  const forOld = t.old ? db.find(t.old.ids) : null;
  const synced = forNext ? sameEntry(forNext, t.next) : sameEntry(forOld, t.old);
  return { next: fields(t.next, current), synced, nextIdsFound: forNext !== null };
}
