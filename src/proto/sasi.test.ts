/**
 * Deterministic correctness and source known-answer tests for SASI (Chien 2007, Fig. 1) with
 * Sun–Ting–Wang's Rot. Expected values come from docs/brief.md's acceptance check A (the brief
 * author's Python) and, for D, from a separately written Python reference built from Fig. 1
 * (docs/decisions.md item 3) — never from this implementation.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { Database, Tag, cOf, dOf, extractNonces, nextEntryOf, nextKeys, readerMessage, runSession, syncReport, type Entry } from './sasi';
import { KAT, labelWord, newWorld, nonceSource, scriptedNonces } from './world';
import { MASK, MSB, WORD_MESSAGE, add, checkWord, hex, parseWord, rot, rotl, sub, weight } from './word';
import { seededBytes } from '../testing/seeded';

const w = (s: string): bigint => BigInt(`0x${s}`);
/** An independent word derivation: node:crypto's SHA-256, first 12 bytes. */
const nodeLabel = (s: string): bigint => BigInt(`0x${createHash('sha256').update(s, 'ascii').digest('hex').slice(0, 24)}`);

describe('96-bit words', () => {
  it('the brief’s initial values are the first 12 bytes of SHA-256(label) (node:crypto agrees)', () => {
    expect(hex(KAT.id)).toBe('fd8d59abb75816497a9f0c3d');
    expect(hex(KAT.entry.ids)).toBe('ec183bc6631804ed9776b5a0');
    expect(hex(KAT.entry.k1)).toBe('cff678dfd6b6718959b364d8');
    expect(hex(KAT.entry.k2)).toBe('05ff8660808cad608d115a04');
    expect(hex(KAT.n1)).toBe('0b65dee68924aa0a56571461');
    expect(hex(KAT.n2)).toBe('ba6cac831d740a1e3d9c4839');
    for (const l of ['sasi ID', 'sasi IDS', 'sasi K1', 'sasi K2', 'sasi n1', 'sasi n2']) expect(labelWord(l)).toBe(nodeLabel(l));
    expect(weight(KAT.entry.k1)).toBe(56);
    expect(weight(KAT.entry.k2)).toBe(37);
  });

  it('Rot(x, y) rotates left by w(y); a rotation by 0 or by 96 is the identity; + and − wrap at 2^96', () => {
    expect(rot(1n, 0n)).toBe(1n);
    expect(rot(0xabcn, MASK)).toBe(0xabcn); // w = 96
    expect(rotl(0xabcn, 96)).toBe(0xabcn);
    expect(rot(1n, 0b1011n)).toBe(8n); // w = 3
    expect(rot(MSB, 1n)).toBe(1n); // the MSB wraps round to bit 0
    expect(rot(1n, MSB | 1n)).toBe(4n);
    expect(add(MASK, 1n)).toBe(0n);
    expect(sub(0n, 1n)).toBe(MASK);
    // Hand check: x = 0x8000…0001 rotated by 4 is 0x18.
    expect(rotl(MSB | 1n, 4)).toBe(0x18n);
  });

  it('FAIL-CLOSED: a message that is not 96 bits is rejected', () => {
    for (const bad of ['', 'abc', '0'.repeat(23), '0'.repeat(25), `0x${'0'.repeat(22)}`, ' '.repeat(24), 'g'.repeat(24)]) expect(() => parseWord(bad)).toThrow(WORD_MESSAGE);
    expect(parseWord('ffffffffffffffffffffffff')).toBe(MASK);
    expect(() => checkWord(MASK + 1n)).toThrow(WORD_MESSAGE);
    expect(() => checkWord(-1n)).toThrow(WORD_MESSAGE);
    const tag = new Tag(KAT.id, KAT.entry);
    tag.hello();
    expect(() => tag.receive(MASK + 1n, 0n, 0n)).toThrow(WORD_MESSAGE);
  });
});

describe('SASI, Chien Fig. 1 — known answers', () => {
  it('A. the honest-run KAT: A, B, C, D and the updated entry; tag side and reader side agree', () => {
    const m = readerMessage(KAT.entry, KAT.n1, KAT.n2);
    expect(hex(m.a)).toBe('288b9dff3c8adf6e9892c519');
    expect(hex(m.b)).toBe('a86c6c6a0110b80bdd1447dd');
    expect(hex(m.c)).toBe('8d923ed12078f4dd5cd30c98');
    const tag = new Tag(KAT.id, KAT.entry);
    tag.hello();
    const r = tag.receive(m.a, m.b, m.c);
    expect(r.accepted).toBe(true);
    if (!r.accepted) return;
    // Fig. 1: D = (K̄2 + ID) ⊕ ((K1 ⊕ K2) ∨ K̄1). The brief’s value cd78… used K̄2 in the OR term.
    expect(hex(r.d)).toBe('ede3b8b8d75e3c169101e201');
    expect(hex(dOf(KAT.id, KAT.entry, m.k1b, m.k2b))).toBe('ede3b8b8d75e3c169101e201');
    const s = tag.state();
    expect(s.old).toEqual(KAT.entry);
    expect(hex(s.next.ids)).toBe('c4ad16dde6718bfd73424b9f');
    expect(hex(s.next.k1)).toBe('97642f2ce1759ad45ccbc27b');
    expect(hex(s.next.k2)).toBe('3500ed5b68c9cca1d34b10c1');
    // The reader’s database, updated after verifying D, holds the same entry.
    const { tag: t2, db } = newWorld(KAT.id, KAT.entry);
    const run = runSession(t2, db, { nonces: () => ({ n1: KAT.n1, n2: KAT.n2 }) });
    expect(run.outcome).toBe('authenticated');
    expect(db.entries().current).toEqual(s.next);
    expect(db.entries().previous).toBeNull();
    expect(run.air.map((x) => x.label)).toEqual(['hello', 'IDS', 'A‖B‖C', 'D']);
  });

  it('the tag recovers the reader’s nonces exactly and recomputes C as the reader did', () => {
    const m = readerMessage(KAT.entry, KAT.n1, KAT.n2);
    expect(extractNonces(KAT.entry, m.a, m.b)).toEqual({ n1: KAT.n1, n2: KAT.n2 });
    const { k1b, k2b } = nextKeys(KAT.entry, KAT.n1, KAT.n2);
    expect(cOf(KAT.entry, k1b, k2b)).toBe(m.c);
    expect(nextEntryOf(KAT.id, KAT.entry, KAT.n2, k1b, k2b).ids).toBe(w('c4ad16dde6718bfd73424b9f'));
  });

  it('B. 1,000 seeded honest sessions keep the tag’s next entry equal to the database entry', () => {
    const { tag, db } = newWorld(KAT.id, KAT.entry);
    const nonces = nonceSource(seededBytes(7));
    for (let i = 0; i < 1000; i++) {
      const r = runSession(tag, db, { nonces });
      expect(r.outcome).toBe('authenticated');
      expect(r.matched).toBe('next');
    }
    expect(tag.state().next).toEqual(db.entries().current);
    expect(syncReport(tag.state(), db).synced).toBe(true);
  });

  it('FAIL-CLOSED: Ĉ ≠ C ends the session with no update; a receive with no hello is refused', () => {
    const tag = new Tag(KAT.id, KAT.entry);
    const m = readerMessage(KAT.entry, KAT.n1, KAT.n2);
    expect(tag.receive(m.a, m.b, m.c)).toMatchObject({ accepted: false, reason: 'no-hello' });
    tag.hello();
    const r = tag.receive(m.a, m.b, m.c ^ 1n);
    expect(r).toMatchObject({ accepted: false, reason: 'c-mismatch' });
    expect(tag.state()).toEqual({ old: null, next: KAT.entry });
    // The hello is spent: the same message needs a fresh hello.
    expect(tag.receive(m.a, m.b, m.c)).toMatchObject({ accepted: false, reason: 'no-hello' });
  });

  it('FAIL-CLOSED: when neither IDS is found, the reader reports "unknown tag" and nothing updates', () => {
    const stranger: Entry = { ids: 1n, k1: 2n, k2: 3n };
    const tag = new Tag(KAT.id, KAT.entry);
    const db = new Database(KAT.id, stranger);
    const r = runSession(tag, db, { nonces: () => ({ n1: KAT.n1, n2: KAT.n2 }) });
    expect(r.outcome).toBe('unknown-tag');
    expect(r.air.map((x) => x.label)).toEqual(['hello', 'IDS', 'hello', 'IDS']);
    expect(tag.state()).toEqual({ old: null, next: KAT.entry });
    expect(db.entries().current).toEqual(stranger);
  });

  it('FAIL-CLOSED: a tag reply D that does not verify leaves the reader’s database unchanged', () => {
    const tag = new Tag(KAT.id ^ 1n, KAT.entry); // a tag whose ID differs from the database’s
    const db = new Database(KAT.id, KAT.entry);
    const r = runSession(tag, db, { nonces: () => ({ n1: KAT.n1, n2: KAT.n2 }) });
    expect(r.outcome).toBe('reader-rejected-d');
    expect(db.entries().current).toEqual(KAT.entry);
  });

  it('the reader falls back to the tag’s old IDS only when the next IDS is not found', () => {
    const { tag, db } = newWorld(KAT.id, KAT.entry);
    const nonces = scriptedNonces([{ n1: KAT.n1, n2: KAT.n2 }], nonceSource(seededBytes(3)));
    const blocked = runSession(tag, db, { nonces, blockD: true });
    expect(blocked.outcome).toBe('d-blocked');
    expect(db.entries().current).toEqual(KAT.entry); // the reader never saw D
    const again = runSession(tag, db, { nonces });
    expect(again.outcome).toBe('authenticated');
    expect(again.matched).toBe('old');
    expect(again.air.map((x) => x.label)).toEqual(['hello', 'IDS', 'hello', 'IDS', 'A‖B‖C', 'D']);
  });
});
