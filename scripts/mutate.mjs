#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'Rot(x, y) by y mod 96 instead of the Hamming weight of y (the "modular rotation" reading)',
    file: 'src/proto/word.ts',
    anchor: 'export const rot = (x: Word, y: Word): Word => rotl(x, weight(y));',
    replace: 'export const rot = (x: Word, y: Word): Word => rotl(x, Number(y % 96n));',
    owner: UNIT('A. the honest-run KAT'),
  },
  {
    id: 'M02', what: 'the tag updates its entries before verifying C',
    file: 'src/proto/sasi.ts',
    anchor: "    if (cHat !== c) return { accepted: false, cHat, reason: 'c-mismatch' };",
    replace: "    if (cHat !== c) { this.#old = e; this.#next = nextEntryOf(this.#id, e, n2, k1b, k2b); return { accepted: false, cHat, reason: 'c-mismatch' }; }",
    owner: UNIT('FAIL-CLOSED: Ĉ ≠ C ends the session with no update'),
  },
  {
    id: 'M03', what: 'the reader updates even when D does not verify',
    file: 'src/proto/sasi.ts',
    anchor: "  if (reply.d !== dOf(db.id, entry, m.k1b, m.k2b)) return done('reader-rejected-d', { matched, abc, d: reply.d, n1, n2 });",
    replace: "  if (reply.d !== dOf(db.id, entry, m.k1b, m.k2b)) { db.update(entry, nextEntryOf(db.id, entry, n2, m.k1b, m.k2b)); return done('reader-rejected-d', { matched, abc, d: reply.d, n1, n2 }); }",
    owner: UNIT('FAIL-CLOSED: a tag reply D that does not verify'),
  },
  {
    id: 'M04', what: 'the reader updates without seeing D at all (attack 1 then fails; shown on the page)',
    file: 'src/proto/sasi.ts',
    anchor: "  if (opts.blockD) return done('d-blocked', { matched, abc, d: reply.d, n1, n2 });",
    replace: "  if (opts.blockD) { db.update(entry, nextEntryOf(db.id, entry, n2, m.k1b, m.k2b)); return done('d-blocked', { matched, abc, d: reply.d, n1, n2 }); }",
    owner: CLAIM('attack 1: the replay is accepted and neither IDS is found afterwards'),
  },
  {
    id: 'M05', what: '+ implemented as XOR',
    file: 'src/proto/word.ts',
    anchor: 'export const add = (a: Word, b: Word): Word => (a + b) & MASK;',
    replace: 'export const add = (a: Word, b: Word): Word => (a ^ b) & MASK;',
    owner: UNIT('A. the honest-run KAT'),
  },
  {
    id: 'M06', what: 'the desynchronization detector compares only the IDS (attack 2 then looks harmless; shown on the page)',
    file: 'src/proto/sasi.ts',
    anchor: '  const synced = forNext ? sameEntry(forNext, t.next) : sameEntry(forOld, t.old);',
    replace: '  const synced = forNext ? forNext.ids === t.next.ids : sameEntry(forOld, t.old);',
    owner: CLAIM('the negative claim: after attack 2 every check passes and the tag is locked out'),
  },
  {
    id: 'M07', what: 'D’s OR term uses K̄2 instead of K2 (the brief’s transcription; shown on the page)',
    file: 'src/proto/sasi.ts',
    anchor: 'export const dOf = (id: Word, e: Entry, k1b: Word, k2b: Word): Word => add(k2b, id) ^ or(e.k1 ^ e.k2, k1b);',
    replace: 'export const dOf = (id: Word, e: Entry, k1b: Word, k2b: Word): Word => add(k2b, id) ^ or(e.k1 ^ k2b, k1b);',
    owner: CLAIM('honest session: the known-answer A, B, C and D re-derived outside the page'),
  },
  {
    id: 'M08', what: 'the tag extracts n2 as (IDS ∨ K2) − B instead of B − (IDS ∨ K2)',
    file: 'src/proto/sasi.ts',
    anchor: '  n2: sub(b, or(e.ids, e.k2)),',
    replace: '  n2: sub(or(e.ids, e.k2), b),',
    owner: UNIT('the tag recovers the reader’s nonces exactly'),
  },
  {
    id: 'M09', what: 'the one-entry database quietly keeps the old entry (attack 1 then fails; shown on the page)',
    file: 'src/proto/sasi.ts',
    anchor: "    if (this.mode === 'two' && this.#previous && this.#previous.ids === ids) return this.#previous;",
    replace: '    if (this.#previous && this.#previous.ids === ids) return this.#previous;',
    prelude: { anchor: "    this.#previous = this.mode === 'two' ? matched : null;", replace: '    this.#previous = matched;' },
    owner: CLAIM('attack 1: the replay is accepted and neither IDS is found afterwards'),
  },
  {
    id: 'M10', what: 'the two-entry database never keeps its previous entry (shown on the page)',
    file: 'src/proto/sasi.ts',
    anchor: "    this.#previous = this.mode === 'two' ? matched : null;",
    replace: "    this.#previous = this.mode === 'one' ? matched : null;",
    owner: CLAIM('two database entries: attack 1 recovers, attack 2 still locks the tag out'),
  },
  {
    id: 'M11', what: 'the attacker flips bit 94 of C instead of the top bit (shown on the page)',
    file: 'src/attacks/stw2.ts',
    anchor: 'export const forgeFor = (heard: Overheard, k: number): Overheard => ({ a: heard.a ^ (1n << BigInt(k)), b: heard.b, c: heard.c ^ MSB });',
    replace: 'export const forgeFor = (heard: Overheard, k: number): Overheard => ({ a: heard.a ^ (1n << BigInt(k)), b: heard.b, c: heard.c ^ (MSB >> 1n) });',
    owner: CLAIM('the negative claim: after attack 2 every check passes and the tag is locked out'),
  },
  {
    id: 'M12', what: 'the impersonating reader never asks for the old IDS (the replay then misses; shown on the page)',
    file: 'src/channel/adversary.ts',
    anchor: '  const offeredOld = radio.helloAgain();',
    replace: '  const offeredOld: Word | null = null;',
    owner: CLAIM('attack 1: the replay is accepted and neither IDS is found afterwards'),
  },
  {
    id: 'M13', what: 'Phan’s guess reads bit 1 of C (shown on the page)',
    file: 'src/attacks/phan.ts',
    anchor: 'export const phanGuess = (c: Word, d: Word): number => (bit(c, 0) ^ bit(d, 0));',
    replace: 'export const phanGuess = (c: Word, d: Word): number => (bit(c, 1) ^ bit(d, 0));',
    owner: UNIT('the identity LSB(C) ⊕ LSB(D) = LSB(ID)'),
  },
  {
    id: 'M14', what: 'YA-TRAP accepts a timestamp equal to the stored one (shown on the page)',
    file: 'src/proto/dunces.ts',
    anchor: '    if (delta <= 0 || tr > this.tmax) {',
    replace: '    if (delta < 0 || tr > this.tmax) {',
    owner: CLAIM('the Dunces: every accepted reply recomputed with node:crypto HMAC'),
  },
  {
    id: 'M15', what: 'HMAC’s inner pad byte is wrong (shown on the page)',
    file: 'src/proto/dunces.ts',
    anchor: '    inner[i] = pad[i] ^ 0x36;',
    replace: '    inner[i] = pad[i] ^ 0x35;',
    owner: CLAIM('the Dunces: every accepted reply recomputed with node:crypto HMAC'),
  },
  {
    id: 'M16', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/attack2Panel.ts',
    anchor: "        allGreen && locked ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What SASI’s checks do NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: after attack 2 every check passes and the tag is locked out'),
  },
  {
    id: 'M17', what: 'a check inside the fixture not enforced: the tag’s own C check (§4.1d bite, assertion 2)',
    file: 'src/ui/attack2Panel.ts',
    anchor: "        { key: 'c-check', ok: accepted.length > 0 && accepted.every((x) => x.cHatOk), enforced: true,",
    replace: "        { key: 'c-check', ok: accepted.length > 0 && accepted.every((x) => x.cHatOk), enforced: false,",
    owner: CLAIM('the negative claim: after attack 2 every check passes and the tag is locked out'),
  },
  {
    id: 'M18', what: 'every 96-bit word is printed off by one in its last bit (display)',
    file: 'src/ui/fmt.ts',
    anchor: "export const w24 = (x: Word): string => hex(x).replace(/(.{4})(?=.)/g, '$1 ');",
    replace: "export const w24 = (x: Word): string => hex(x ^ 1n).replace(/(.{4})(?=.)/g, '$1 ');",
    owner: CLAIM('honest session: the known-answer A, B, C and D re-derived outside the page'),
  },
  {
    id: 'M19', what: 'a receive with no hello is answered from the next entry',
    file: 'src/proto/sasi.ts',
    anchor: '    const e = this.#offered;',
    replace: '    const e = this.#offered ?? this.#next;',
    owner: UNIT('FAIL-CLOSED: Ĉ ≠ C ends the session with no update'),
  },
  {
    id: 'M20', what: 'the tracing interval uses z = 1.64 (shown on the page)',
    file: 'src/rng.ts',
    anchor: 'export function wilson(k: number, n: number, z = 1.96): { lo: number; hi: number } {',
    replace: 'export function wilson(k: number, n: number, z = 1.64): { lo: number; hi: number } {',
    owner: CLAIM('tracing: LSB(C) XOR LSB(D) recomputed outside the page'),
  },
  {
    id: 'M21', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
  {
    id: 'M22', what: 'review R1: the YA-TRAP verdict goes back to “no shared state”',
    file: 'src/ui/duncesPanel.ts',
    anchor: "verdict('alarm', `TIMESTAMP STATE PUSHED OUT OF STEP — no key or pseudonym evolved, yet",
    replace: "verdict('alarm', `NO SHARED STATE TO BREAK — no key or pseudonym evolved, yet",
    owner: CLAIM('review R1: YA-TRAP keeps timestamp state'),
  },
  {
    id: 'M23', what: 'review R2: the simulated-protocol scope note dropped from exhibit 01',
    file: 'src/ui/opsPanel.ts',
    anchor: "    h('p', { class: 'callout callout-caveat', id: 'op-scope' },",
    replace: "    h('p', { class: 'callout callout-caveat', id: 'op-scope-gone', hidden: '' },",
    owner: CLAIM('review R2 and R3: a simulated research protocol, not library tags'),
  },
  {
    id: 'M24', what: 'review R3: the interval note counts the games requested, not the games run',
    file: 'src/ui/tracePanel.ts',
    anchor: "over these ${n} games, and it assumes",
    replace: "over these ${n + 1} games, and it assumes",
    owner: CLAIM('review R2 and R3: a simulated research protocol, not library tags'),
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
