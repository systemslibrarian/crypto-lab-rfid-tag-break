import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file carries its own SASI — written from
 * Chien's Fig. 1 and Sun–Ting–Wang's Rot, sharing no code with src/ — and re-runs the tag's and the
 * reader's computations on the page's printed words; node:crypto recomputes every SHA-256 and HMAC.
 */
const M = (1n << 96n) - 1n;
const W = (s: string): bigint => BigInt(`0x${s}`);
const H = (x: bigint): string => x.toString(16).padStart(24, '0');
const popcount = (x: bigint): number => x.toString(2).split('').filter((c) => c === '1').length;
const rot = (x: bigint, y: bigint): bigint => {
  const r = BigInt(popcount(y) % 96);
  return r === 0n ? x : ((x << r) | (x >> (96n - r))) & M;
};
type E = { ids: bigint; k1: bigint; k2: bigint };
/** The tag's side: extract n1, n2; recompute C; if it matches, D and the next entry. */
function tagProcess(id: bigint, e: E, a: bigint, b: bigint, c: bigint): { ok: boolean; d?: bigint; next?: E } {
  const n1 = a ^ e.ids ^ e.k1;
  const n2 = (b - (e.ids | e.k2) + (1n << 96n)) & M;
  const k1b = rot(e.k1 ^ n2, e.k1);
  const k2b = rot(e.k2 ^ n1, e.k2);
  if ((((e.k1 ^ k2b) + (k1b ^ e.k2)) & M) !== c) return { ok: false };
  return { ok: true, d: ((k2b + id) & M) ^ ((e.k1 ^ e.k2) | k1b), next: { ids: ((e.ids + id) & M) ^ n2 ^ k1b, k1: k1b, k2: k2b } };
}
const entry = (o: { ids: string; k1: string; k2: string }): E => ({ ids: W(o.ids), k1: W(o.k1), k2: W(o.k2) });
const label = (s: string): string => createHash('sha256').update(s, 'ascii').digest('hex').slice(0, 24);

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

test.describe('displayed claims', () => {
  test('cheap tags: Rot by Hamming weight recomputed; one flipped bit moves to one place; bad input is refused and retires the table', async ({ page }) => {
    await boot(page, 'dark');
    type D = { x: string; y: string; weightY: number; xor: string; or: string; add: string; rot: string; flipped: number; rotFlipped: string; changedBits: number[] };
    const d = await raw<D>(page, 'op-raw');
    expect(d.x).toBe(H(W(label('sasi K2')) ^ W(label('sasi n1'))));
    expect(d.y).toBe(label('sasi K2'));
    expect(d.weightY).toBe(popcount(W(d.y)));
    expect(d.rot).toBe(H(rot(W(d.x), W(d.y))));
    expect(d.add).toBe(H((W(d.x) + W(d.y)) & M));
    expect(d.xor).toBe(H(W(d.x) ^ W(d.y)));
    expect(d.rotFlipped).toBe(H(rot(W(d.x) ^ (1n << BigInt(d.flipped)), W(d.y))));
    expect(d.changedBits).toEqual([(d.flipped + d.weightY) % 96]);
    expect(d.changedBits).toEqual([95]); // bit 58 of the KAT K2, moved w(K2) = 37 places
    await page.locator('#op-flip').selectOption('3');
    await expect(page.locator('#op-out [data-field="moved"]')).toHaveText(String((3 + d.weightY) % 96));
    await page.locator('#op-x').fill('12345');
    await page.locator('#op-run').click();
    await expect(page.locator('#op-out .verdict[data-verdict="refused"]')).toContainText('96 bits');
    await expect(page.locator('#op-table')).toHaveCount(0);
  });

  test('honest session: the known-answer A, B, C and D re-derived outside the page; a replaced C is refused with no update', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /SASI, run honestly/);
    type S = { id: string; outcome: string; n1: string; n2: string; sent: { a: string; b: string; c: string }; d: string; before: { next: { ids: string; k1: string; k2: string } }; after: { old: { ids: string; k1: string; k2: string }; next: { ids: string; k1: string; k2: string } }; database: { current: { ids: string; k1: string; k2: string } } };
    const s = await raw<S>(page, 'hs-raw');
    // The brief's initial values: first 12 bytes of SHA-256 over each label.
    expect(s.id).toBe(label('sasi ID'));
    expect(s.before.next).toEqual({ ids: label('sasi IDS'), k1: label('sasi K1'), k2: label('sasi K2') });
    expect([s.n1, s.n2]).toEqual([label('sasi n1'), label('sasi n2')]);
    // The reader's message, from Fig. 1, by this file's own arithmetic.
    const e = entry(s.before.next);
    const n1 = W(s.n1), n2 = W(s.n2);
    const a = e.ids ^ e.k1 ^ n1;
    const b = ((e.ids | e.k2) + n2) & M;
    const c = ((e.k1 ^ rot(e.k2 ^ n1, e.k2)) + (rot(e.k1 ^ n2, e.k1) ^ e.k2)) & M;
    expect(s.sent).toEqual({ a: H(a), b: H(b), c: H(c) });
    expect(s.sent).toEqual({ a: '288b9dff3c8adf6e9892c519', b: 'a86c6c6a0110b80bdd1447dd', c: '8d923ed12078f4dd5cd30c98' });
    const t = tagProcess(W(s.id), e, a, b, c);
    expect(t.ok).toBe(true);
    expect(s.d).toBe(H(t.d!));
    expect(s.d).toBe('ede3b8b8d75e3c169101e201');
    expect(entry(s.after.next)).toEqual(t.next);
    expect(s.after.next).toEqual({ ids: 'c4ad16dde6718bfd73424b9f', k1: '97642f2ce1759ad45ccbc27b', k2: '3500ed5b68c9cca1d34b10c1' });
    expect(s.database.current).toEqual(s.after.next);
    await expect(page.locator('#hs-out .verdict[data-verdict="authenticated"]')).toBeVisible();
    await expect(page.locator('#hs-air tbody tr')).toHaveCount(4);
    await expect(page.locator('#hs-air code[data-word="D"]')).toHaveText(s.d.replace(/(.{4})(?=.)/g, '$1 '));
    await expect(page.locator('#hs-sync')).toHaveAttribute('data-synced', 'true');
    // FAIL-CLOSED: a word that is not 96 bits is refused before anything is sent.
    await page.locator('#hs-c').fill('abc');
    await page.locator('#hs-run').click();
    await expect(page.locator('#hs-out .verdict[data-verdict="refused-input"]')).toContainText('96 bits');
    // A well-formed but wrong C: the tag sends nothing and changes nothing.
    await page.locator('#hs-c').fill('0'.repeat(24));
    await page.locator('#hs-run').click();
    await expect(page.locator('#hs-out .verdict[data-verdict="tag-rejected"]')).toBeVisible();
    const r = await raw<S>(page, 'hs-raw');
    expect(r.outcome).toBe('tag-rejected');
    expect(r.after).toEqual(r.before);
    // And the next honest session still authenticates.
    await page.locator('#hs-c').fill('');
    await page.locator('#hs-run').click();
    await expect(page.locator('#hs-out .verdict[data-verdict="authenticated"]')).toBeVisible();
  });

  test('attack 1: the replay is accepted and neither IDS is found afterwards', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Attack 1: replay/);
    await expect(page.locator('#a1-out .verdict[data-verdict="desynchronized"]')).toBeVisible();
    type Step = { outcome: string | null; matched: string | null; abc: { a: string; b: string; c: string } | null; replay: { sent: { a: string; b: string; c: string }; accepted: boolean } | null; tag: { old: { ids: string; k1: string; k2: string } | null; next: { ids: string; k1: string; k2: string } }; db: { current: { ids: string; k1: string; k2: string } }; synced: boolean };
    const d = await raw<{ recorded: { a: string; b: string; c: string }; steps: Step[] }>(page, 'a1-raw');
    expect(d.steps.map((s) => s.outcome ?? 'replay')).toEqual(['authenticated', 'authenticated', 'd-blocked', 'authenticated', 'replay', 'unknown-tag', 'unknown-tag']);
    expect(d.steps[2].abc).toEqual(d.recorded);
    expect(d.steps[3].matched).toBe('old');
    // Re-run the replay on the tag's old entry with this file's SASI: accepted, and it recreates step 3's next entry.
    const before = d.steps[3].tag;
    const id = W(label('sasi ID'));
    const t = tagProcess(id, entry(before.old!), W(d.recorded.a), W(d.recorded.b), W(d.recorded.c));
    expect(t.ok).toBe(true);
    expect(d.steps[4].replay?.accepted).toBe(true);
    expect(entry(d.steps[4].tag.next)).toEqual(t.next);
    expect(d.steps[4].tag.next).toEqual(d.steps[2].tag.next);
    for (const s of d.steps.slice(4)) {
      expect(s.db.current.ids).not.toBe(s.tag.next.ids);
      expect(s.db.current.ids).not.toBe(s.tag.old!.ids);
      expect(s.synced).toBe(false);
    }
    await expect(page.locator('#a1-steps > li')).toHaveCount(7);
    await expect(page.locator('#a1-steps > li').last()).toHaveAttribute('data-outcome', 'unknown-tag');
  });

  test('two database entries: attack 1 recovers, attack 2 still locks the tag out', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Two database entries/);
    await expect(page.locator('#te-out .verdict[data-verdict="two-entries-stop-one"]')).toBeVisible();
    const cell = (attack: number, mode: string) => page.locator(`#te-grid td[data-attack="${attack}"][data-mode="${mode}"]`);
    await expect(cell(1, 'one')).toHaveAttribute('data-locked', 'true');
    await expect(cell(1, 'two')).toHaveAttribute('data-locked', 'false');
    await expect(cell(2, 'one')).toHaveAttribute('data-locked', 'true');
    await expect(cell(2, 'two')).toHaveAttribute('data-locked', 'true');
    const cells = await raw<{ attack: number; mode: string; later: string[]; lockedOut: boolean }[]>(page, 'te-raw');
    for (const c of cells) expect(c.lockedOut).toBe(c.attack === 1 ? c.later.every((o) => o !== 'authenticated') : c.later.every((o) => o === 'tag-rejected'));
    expect(cells.find((c) => c.attack === 1 && c.mode === 'two')!.later.every((o) => o === 'authenticated')).toBe(true);
  });

  test('tracing: LSB(C) XOR LSB(D) recomputed outside the page, and the experiment’s interval recomputed', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Tracing a tag/);
    // The KAT session: C and D from Fig. 1 by this file's SASI.
    const e = { ids: W(label('sasi IDS')), k1: W(label('sasi K1')), k2: W(label('sasi K2')) };
    const n1 = W(label('sasi n1')), n2 = W(label('sasi n2')), id = W(label('sasi ID'));
    const a = e.ids ^ e.k1 ^ n1, b = ((e.ids | e.k2) + n2) & M;
    const c = ((e.k1 ^ rot(e.k2 ^ n1, e.k2)) + (rot(e.k1 ^ n2, e.k1) ^ e.k2)) & M;
    const t = tagProcess(id, e, a, b, c);
    const lsb = (x: bigint): string => String(Number(x & 1n));
    await expect(page.locator('#tr-bits [data-lsb="c"]')).toHaveText(lsb(c));
    await expect(page.locator('#tr-bits [data-lsb="d"]')).toHaveText(lsb(t.d!));
    await expect(page.locator('#tr-bits [data-lsb="guess"]')).toHaveText(lsb(c ^ t.d!));
    await expect(page.locator('#tr-bits [data-lsb="id"]')).toHaveText(lsb(id));
    await page.locator('#tr-games').selectOption('200');
    await page.locator('#tr-run').click();
    await expect(page.locator('#tr-raw pre')).toBeAttached({ timeout: 60_000 });
    const d = await raw<{ games: number; wins: number; wilson95: { lo: number; hi: number }; sessionsPerGame: number; independenceModel: number }>(page, 'tr-raw');
    expect(d.games).toBe(200);
    await expect(page.locator('#tr-out [data-field="wins"]')).toHaveText(String(d.wins));
    const z = 1.96, p = d.wins / d.games, den = 1 + (z * z) / d.games;
    const centre = (p + (z * z) / (2 * d.games)) / den;
    const half = (z * Math.sqrt((p * (1 - p)) / d.games + (z * z) / (4 * d.games * d.games))) / den;
    expect(d.wilson95.lo).toBeCloseTo(Math.max(0, centre - half), 10);
    expect(d.wilson95.hi).toBeCloseTo(Math.min(1, centre + half), 10);
    expect(d.independenceModel).toBe(0.75);
  });

  test('the Dunces: every accepted reply recomputed with node:crypto HMAC; the future timestamp silences the tag', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /A contrast: the Dunces/);
    await expect(page.locator('#du-out .verdict[data-verdict="contrast"]')).toBeVisible();
    type R = { tr: number; storedBefore: number; storedAfter: number; reply: { hid: string; rt: string; hauth: string; branch: string }; verdict: string };
    const d = await raw<{ tmax: number; target: number; keys: string[]; rrs: string[]; runs: R[] }>(page, 'du-raw');
    const key = Buffer.from(d.keys[d.target], 'hex');
    const tb = (t: number): Buffer => { const x = Buffer.alloc(8); x.writeBigUInt64BE(BigInt(t)); return x; };
    d.runs.forEach((r, i) => {
      const hauth = createHmac('sha256', key).update(Buffer.concat([Buffer.from(r.reply.rt, 'hex'), Buffer.from(d.rrs[i], 'hex')])).digest('hex').slice(0, 24);
      expect(r.reply.hauth).toBe(hauth);
      const real = createHmac('sha256', key).update(tb(r.tr)).digest('hex').slice(0, 24);
      expect(r.reply.hid === real).toBe(r.reply.branch === 'accepted');
      expect(r.reply.branch === 'accepted').toBe(r.tr > r.storedBefore && r.tr <= d.tmax);
    });
    expect(d.runs[2].storedAfter).toBe(d.tmax);
    expect(d.runs.map((r) => r.verdict)).toEqual(['TAG-VALID', 'TAG-ID-ERROR', 'TAG-ID-ERROR', 'TAG-ID-ERROR']);
  });

  test('review R1: YA-TRAP keeps timestamp state — no evolving key, but Tt is pushed out of step; the old “no shared state” wording is gone', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /A contrast: the Dunces/);
    type R = { tr: number; storedBefore: number; storedAfter: number; reply: { branch: string }; verdict: string };
    const d = await raw<{ tmax: number; runs: R[] }>(page, 'du-raw');
    // The tag's timestamp is state: it changes across reads, and read 3 pushes it to Tmax.
    expect(new Set(d.runs.map((r) => r.storedAfter)).size).toBeGreaterThan(1);
    expect(d.runs[2].storedAfter).toBe(d.tmax);
    // After that, an honest timestamp below the stored one is refused and the fast lookup fails.
    expect(d.runs[3].tr).toBeLessThan(d.runs[3].storedBefore);
    expect(d.runs[3].reply.branch).toBe('random');
    expect(d.runs[3].verdict).toBe('TAG-ID-ERROR');
    const v = page.locator('#du-out .verdict[data-verdict="contrast"]');
    await expect(v).toContainText('TIMESTAMP STATE PUSHED OUT OF STEP');
    await expect(v).toContainText(`pushed the tag’s Tt to Tmax = ${d.tmax}`);
    await expect(page.locator('#panel-dunces .panel-intro')).toContainText('But the tag does keep state: the last timestamp it accepted.');
    const row = (name: string) => page.locator('#du-props tr', { has: page.locator('th', { hasText: name }) }).locator('td').nth(1);
    await expect(row('State that changes')).toContainText('last accepted timestamp Tt');
    await expect(row('How a lost or forged message hurts')).toContainText('puts the tag’s Tt ahead of the server’s clock');
    const body = (await page.locator('body').textContent()) ?? '';
    expect(body).not.toMatch(/no shared state|nothing shared goes out of step|nothing for an attacker to knock out of step/i);
    for (const f of ['README.md', 'claims.md']) expect(readFileSync(f, 'utf8')).not.toMatch(/no shared state/i);
    expect(readFileSync('README.md', 'utf8')).toContain('It still keeps state: the tag stores the last timestamp it accepted');
  });

  test('review R2 and R3: a simulated research protocol, not library tags; gate counts as historical estimates; the interval’s assumptions stated', async ({ page }) => {
    await boot(page, 'dark');
    await expect(page.locator('#panel-ops .panel-intro')).toContainText('Those are the cited papers’ estimates for tags of their time, not a hardware limit.');
    const scope = page.locator('#op-scope');
    await expect(scope).toBeVisible();
    await expect(scope).toContainText('this lab knows of no deployment of it');
    await expect(scope).toContainText('Nothing here reads, tests or describes a real library tag');
    await expect(scope).toContainText('every state change on this page is computed, not measured from a radio');
    await expect(page.locator('#op-link-db')).toHaveAttribute('href', 'https://systemslibrarian.github.io/crypto-lab-distance-bounding/');
    await expect(page.locator('#op-link-lb')).toHaveAttribute('href', 'https://systemslibrarian.github.io/crypto-lab-lightweight-bench/');
    await expect(page.locator('.cl-hero-why-text')).toContainText('When the research protocols proposed for them failed');
    // Tag and database states are labelled in words, and the match column says so in words too.
    await openTab(page, /SASI, run honestly/);
    const heads = await page.locator('.state-table').first().locator('thead th').allTextContents();
    expect(heads).toEqual(expect.arrayContaining(['Tag: old', 'Tag: next']));
    for (const cell of await page.locator('.state-table [data-match]').all()) expect(((await cell.textContent()) ?? '').trim()).toMatch(/^(✓ same|✕ different)$/);
    // R3: the interval's scope, with the number of games the experiment actually ran.
    await openTab(page, /Tracing a tag/);
    await page.locator('#tr-games').selectOption('200');
    await page.locator('#tr-run').click();
    const note = page.locator('#tr-scope');
    await expect(note).toBeVisible({ timeout: 60_000 });
    await expect(note).toContainText('over these 200 games');
    await expect(note).toContainText('independent trials under this simulator’s sampling');
    await expect(note).toContainText('It is not a proof about all sessions or all tags');
  });

  test('the negative claim: after attack 2 every check passes and the tag is locked out', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Attack 2: flip two bits/);
    // One step first: k = 0 is rejected and the counter says so.
    await page.locator('#a2-step').click();
    await expect(page.locator('#a2-grid [data-k="0"]')).toHaveAttribute('data-state', 'rejected');
    await page.locator('#a2-run').click();
    const out = page.locator('#a2-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-tag-locked-out"]')).toBeVisible();
    type D = { id: string; start: { ids: string; k1: string; k2: string }; heard: { a: string; b: string; c: string }; acceptedK: number; tries: { k: number; accepted: boolean; sent: { a: string; b: string; c: string }; d: string | null }[]; honestNext: { ids: string; k1: string; k2: string }; tagAfter: { next: { ids: string; k1: string; k2: string } }; database: { current: { ids: string; k1: string; k2: string } }; later: string[] };
    const d = await raw<D>(page, 'a2-raw');
    const e = entry(d.start);
    // k from the paper's rule, computed here: (95 − w(K2)) mod 96.
    const k = (95 - popcount(e.k2) + 96) % 96;
    expect(k).toBe(58);
    expect(d.acceptedK).toBe(k);
    await expect(page.locator('#a2-count [data-field="accepted-k"]')).toHaveText('58');
    await expect(page.locator('#a2-grid [data-state="accepted"]')).toHaveCount(1);
    await expect(page.locator('#a2-grid [data-k="58"]')).toHaveAttribute('data-state', 'accepted');
    // Every try re-run on the old entry with this file's SASI: only k = 58 passes the tag's check.
    for (const tr of d.tries) {
      expect(tr.sent).toEqual({ a: H(W(d.heard.a) ^ (1n << BigInt(tr.k))), b: d.heard.b, c: H(W(d.heard.c) ^ (1n << 95n)) });
      const t = tagProcess(W(d.id), e, W(tr.sent.a), W(tr.sent.b), W(tr.sent.c));
      expect(t.ok, `k=${tr.k}`).toBe(tr.accepted);
      if (t.ok) {
        expect(tr.d).toBe(H(t.d!));
        expect(entry(d.tagAfter.next)).toEqual(t.next);
      }
    }
    expect(W(d.tagAfter.next.k2) ^ W(d.honestNext.k2)).toBe(1n << 95n);
    expect(d.tagAfter.next.ids).toBe(d.database.current.ids);
    expect(d.tagAfter.next.k1).toBe(d.database.current.k1);
    expect(d.tagAfter.next.k2).not.toBe(d.database.current.k2);
    expect(d.later).toEqual(['tag-rejected', 'tag-rejected', 'tag-rejected']);
    await expect(page.locator('#a2-sync')).toHaveAttribute('data-synced', 'false');
    await expect(page.locator('#a2-state [data-match="k2"]')).toHaveAttribute('data-ok', 'false');
    await expect(page.locator('#a2-out [data-field="k2-diff"]')).toHaveText('95');
    // 2. Every check the page makes in this state is enforced and green.
    const keys = await out.locator('#a2-checks [data-check]').evaluateAll((n) => n.map((x) => `${(x as HTMLElement).dataset.check}:${(x as HTMLElement).dataset.ok}`));
    expect(keys).toEqual(['c-check:true', 'ids-found:true', 'ids-match:true', 'k1-match:true', 'no-secret:true']);
    await expect(out.locator('#a2-checks [data-enforced="false"]')).toHaveCount(0);
    // 3. The limitation is stated, visibly, in that state.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('No key was recovered and no message was forged by guessing a secret.');
    await expect(claim).toContainText('availability was the property that broke');
    await expect(out.locator('.verdict')).toHaveText(/NOTHING DECRYPTED — AND THE TAG LOCKED OUT/);
  });
});
