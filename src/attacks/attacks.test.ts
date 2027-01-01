/**
 * The published attacks, run for real. Expected outcomes: Sun–Ting–Wang §3–§5 and docs/brief.md
 * acceptance checks C–E (k = 58 = (95 − w(K2)) mod 96 for the KAT keys, computed by the brief author
 * and again by a separate Python reference); Phan §4's identity, re-derived bit by bit here.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { attackOne } from './stw1';
import { attackTwo } from './scenarios';
import { flipAttack, forgeFor } from './stw2';
import { majorityModel, phanGuess, phanNoise, traceGame } from './phan';
import { sendToOldEntry } from '../channel/adversary';
import { readerMessage, runSession, type Entry } from '../proto/sasi';
import { KAT, newWorld, nonceSource, scriptedNonces } from '../proto/world';
import { bit, hex, MSB, weight } from '../proto/word';
import { seededBytes } from '../testing/seeded';

const katFirst = (seed: number) => scriptedNonces([{ n1: KAT.n1, n2: KAT.n2 }], nonceSource(seededBytes(seed)));

describe('Sun–Ting–Wang attack 1: block D, one honest run, replay', () => {
  it('C. one-entry database: the replay is accepted and neither IDS the tag offers is found afterwards', () => {
    const { tag, db } = newWorld(KAT.id, KAT.entry, 'one');
    const r = attackOne(tag, db, nonceSource(seededBytes(11)), 3);
    expect(r.steps.map((s) => s.session?.outcome ?? 'replay')).toEqual(['authenticated', 'authenticated', 'd-blocked', 'authenticated', 'replay', 'unknown-tag', 'unknown-tag', 'unknown-tag']);
    expect(r.steps[3].session?.matched).toBe('old'); // the honest run used the tag's old IDS
    expect(r.replayAccepted).toBe(true);
    expect(r.later).toEqual(['unknown-tag', 'unknown-tag', 'unknown-tag']);
    expect(r.desynchronized).toBe(true);
    const last = r.steps.at(-1)!;
    expect(db.find(last.tag.next.ids)).toBeNull();
    expect(db.find(last.tag.old!.ids)).toBeNull();
    expect(last.sync.synced).toBe(false);
    // The replay reset the tag's next entry to the one it computed in the blocked session.
    expect(r.steps[4].tag.next).toEqual(r.steps[2].tag.next);
  });

  it('E. two-entry database: the same attack fails — the reader finds the old IDS and resynchronizes', () => {
    const { tag, db } = newWorld(KAT.id, KAT.entry, 'two');
    const r = attackOne(tag, db, nonceSource(seededBytes(11)), 3);
    expect(r.replayAccepted).toBe(true);
    expect(r.later).toEqual(['authenticated', 'authenticated', 'authenticated']);
    expect(r.desynchronized).toBe(false);
    expect(r.steps.at(-1)!.sync.synced).toBe(true);
  });
});

describe('Sun–Ting–Wang attack 2: flip one bit of A and the MSB of C', () => {
  it('D. exactly one k is accepted, k = 58 = (95 − w(K2)) mod 96; only K2’s MSB differs; every later session ends "tag rejected"', () => {
    const { tag, db } = newWorld(KAT.id, KAT.entry, 'one');
    const r = attackTwo(tag, db, katFirst(5), 3);
    expect(r.heard).toEqual({ a: 0x288b9dff3c8adf6e9892c519n, b: 0xa86c6c6a0110b80bdd1447ddn, c: 0x8d923ed12078f4dd5cd30c98n });
    expect(r.before.sync.synced).toBe(true);
    expect(r.flip.acceptedK).toBe(58);
    expect((95 - weight(KAT.entry.k2) + 96) % 96).toBe(58);
    expect(r.flip.tries).toHaveLength(59); // 0 … 58
    expect(r.flip.tries.slice(0, 58).every((t) => !t.record.reply.accepted)).toBe(true);
    // Every try addressed the tag's old entry: the one the overheard session used.
    expect(r.flip.tries.every((t) => t.record.offeredOld === KAT.entry.ids)).toBe(true);
    const honestNext = r.before.tag.next;
    expect(r.after.tag.next.ids).toBe(honestNext.ids);
    expect(r.after.tag.next.k1).toBe(honestNext.k1);
    expect(r.after.tag.next.k2 ^ honestNext.k2).toBe(MSB);
    expect(hex(r.after.tag.next.k2)).toBe('b500ed5b68c9cca1d34b10c1');
    // The tag's reply to the forgery differs from the honest D in the MSB only (Sun–Ting–Wang §4).
    const last = r.flip.tries.at(-1)!.record.reply;
    expect(last.accepted && hex(last.d)).toBe('6de3b8b8d75e3c169101e201');
    expect(r.after.sync.nextIdsFound).toBe(true);
    expect(r.after.sync.next).toEqual({ ids: true, k1: true, k2: false });
    expect(r.after.sync.synced).toBe(false);
    expect(r.later.map((s) => s.outcome)).toEqual(['tag-rejected', 'tag-rejected', 'tag-rejected']);
    expect(r.lockedOut).toBe(true);
  });

  it('E. two-entry database: attack 2 still locks the tag out', () => {
    const { tag, db } = newWorld(KAT.id, KAT.entry, 'two');
    const r = attackTwo(tag, db, katFirst(5), 3);
    expect(r.flip.acceptedK).toBe(58);
    expect(r.later.map((s) => s.outcome)).toEqual(['tag-rejected', 'tag-rejected', 'tag-rejected']);
    expect(r.after.sync.synced).toBe(false);
  });

  it('on 200 random tags the accepted k is always (95 − w(K2)) mod 96 of the entry attacked, within 96 tries', () => {
    const bytes = seededBytes(21);
    for (let i = 0; i < 200; i++) {
      const b = bytes(48);
      const word = (j: number): bigint => BigInt(`0x${Array.from(b.subarray(j, j + 12), (x) => x.toString(16).padStart(2, '0')).join('')}`);
      const first: Entry = { ids: word(12), k1: word(24), k2: word(36) };
      const { tag, db } = newWorld(word(0), first);
      const r = attackTwo(tag, db, nonceSource(bytes), 1);
      expect(r.flip.acceptedK).toBe((95 - weight(first.k2) + 96) % 96);
      expect(r.flip.tries.length).toBeLessThanOrEqual(96);
      expect(r.lockedOut).toBe(true);
    }
  });

  it('flipping a bit of A while leaving C alone is never accepted; a plain replay is accepted but changes nothing', () => {
    const { tag, db } = newWorld(KAT.id, KAT.entry);
    runSession(tag, db, { nonces: () => ({ n1: KAT.n1, n2: KAT.n2 }) });
    const heard = readerMessage(KAT.entry, KAT.n1, KAT.n2);
    for (let k = 0; k < 96; k++) expect(sendToOldEntry(tag, { a: heard.a ^ (1n << BigInt(k)), b: heard.b, c: heard.c }).reply.accepted).toBe(false);
    const before = tag.state();
    expect(sendToOldEntry(tag, { a: heard.a, b: heard.b, c: heard.c }).reply.accepted).toBe(true);
    expect(tag.state()).toEqual(before);
    expect(runSession(tag, db, { nonces: nonceSource(seededBytes(2)) }).outcome).toBe('authenticated');
  });

  it('a budget below the needed k finds nothing and leaves the tag synchronized', () => {
    const { tag, db } = newWorld(KAT.id, KAT.entry);
    const r = attackTwo(tag, db, katFirst(5), 1, 58);
    expect(r.flip.acceptedK).toBeNull();
    expect(r.flip.tries).toHaveLength(58);
    expect(r.later[0].outcome).toBe('authenticated');
    expect(forgeFor(r.heard, 3)).toEqual({ a: r.heard.a ^ 8n, b: r.heard.b, c: r.heard.c ^ MSB });
  });

  it('invariant 3: the adversary modules never import the tag or the database', () => {
    for (const f of ['src/channel/adversary.ts', 'src/attacks/stw2.ts']) {
      const src = readFileSync(f, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
      expect(src).not.toMatch(/\bTag\b(?!Radio|Reply)|\bDatabase\b|\.state\(\)|entries\(\)/);
    }
    // The attack function is typed against the radio interface alone: a bare object works.
    const { tag } = newWorld(KAT.id, KAT.entry);
    const radio = { hello: () => tag.hello(), helloAgain: () => tag.helloAgain(), receive: tag.receive.bind(tag) };
    expect(flipAttack(radio, { a: 0n, b: 0n, c: 0n }, 2).tries).toHaveLength(2);
  });
});

describe('Phan: tracing SASI tags through LSB(C) ⊕ LSB(D)', () => {
  it('the KAT session by hand: LSB(C) = 0, LSB(D) = 1, LSB(ID) = 1, and the AND term is 0', () => {
    const c = 0x8d923ed12078f4dd5cd30c98n;
    const d = 0xede3b8b8d75e3c169101e201n;
    expect(bit(c, 0)).toBe(0);
    expect(bit(d, 0)).toBe(1);
    expect(bit(KAT.id, 0)).toBe(1);
    expect(phanGuess(c, d)).toBe(1);
    const m = readerMessage(KAT.entry, KAT.n1, KAT.n2);
    expect(phanNoise(KAT.entry, m.k1b)).toBe(0);
  });

  it('the identity LSB(C) ⊕ LSB(D) = LSB(ID) ⊕ (LSB(K1 ⊕ K2) ∧ LSB(K̄1)) holds in 2,000 seeded sessions', () => {
    const bytes = seededBytes(31);
    let noisy = 0;
    const { tag, db } = newWorld(KAT.id, KAT.entry);
    const nonces = nonceSource(bytes);
    for (let i = 0; i < 2000; i++) {
      const e = tag.state().next;
      const r = runSession(tag, db, { nonces });
      expect(r.outcome).toBe('authenticated');
      // Re-derived here from the words, bit 0 only, without the library's helpers.
      const k1b = db.entries().current.k1; // = K̄1 of this session
      const and = Number(((e.k1 ^ e.k2) & k1b) & 1n);
      expect(Number((r.abc!.c ^ r.d!) & 1n)).toBe(Number(KAT.id & 1n) ^ and);
      expect(phanGuess(r.abc!.c, r.d!)).toBe(Number((r.abc!.c ^ r.d!) & 1n));
      noisy += and;
    }
    // Statistical demonstration (not a gate on the 3/4): the AND term is sometimes 1 and usually 0.
    expect(noisy).toBeGreaterThan(0);
    expect(noisy).toBeLessThan(2000);
  });

  it('traceGame: the tags’ IDs end in 0 and 1, the guess is the majority, and an even session count is refused', () => {
    const g = traceGame(seededBytes(41), 5);
    expect(Number(g.ids[0] & 1n)).toBe(0);
    expect(Number(g.ids[1] & 1n)).toBe(1);
    expect(g.sessions).toHaveLength(5);
    for (const x of g.sessions) expect(x.guess).toBe(Number((x.c ^ x.d) & 1n));
    const ones = g.sessions.filter((s) => s.guess === 1).length;
    expect(g.guess).toBe(ones >= 3 ? 1 : 0);
    expect(g.won).toBe(g.guess === g.b);
    expect(() => traceGame(seededBytes(1), 2)).toThrow('odd number');
    expect(() => traceGame(() => new Uint8Array(3), 1)).toThrow('invalid byte string');
  });

  it('the majority model: 3/4 for one session, 27/32 for three, 459/512 for five (binomial sums by hand)', () => {
    expect(majorityModel(1)).toBeCloseTo(0.75, 12);
    expect(majorityModel(3)).toBeCloseTo(27 / 32, 12);
    expect(majorityModel(5)).toBeCloseTo(459 / 512, 12);
  });
});
