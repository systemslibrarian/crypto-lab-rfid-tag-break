import { DEFAULT_BYTES } from '../rng';
import { sendToOldEntry, type Overheard } from '../channel/adversary';
import { forgeFor } from '../attacks/stw2';
import { runSession, syncReport, type SessionResult, type TagState } from '../proto/sasi';
import { KAT, newWorld, nonceSource, scriptedNonces, type World } from '../proto/world';
import { bit, BITS, weight } from '../proto/word';
import { checkList, type CheckRow } from './checks';
import { h, panelIntro, rawData, threatModel, verdict } from './dom';
import { airLog, outcomeText, plain, stateTable, syncBadge, w24 } from './fmt';

export const NEGATIVE_CLAIM =
  'No key was recovered and no message was forged by guessing a secret. Replaying one old message, or flipping two bits, was enough to make a genuine tag fail from then on — availability was the property that broke.';

interface TryRow { k: number; accepted: boolean; cHatOk: boolean; sent: Overheard; d: bigint | null }

/** Exhibit 04: Sun–Ting–Wang's second attack, one try at a time, ending in the §4.1d fixture. */
export function renderAttack2Panel(root: HTMLElement): void {
  let world: World;
  let heard: Overheard;
  let eavesdropped: SessionResult;
  let honestNext: TagState['next'];
  let tries: TryRow[] = [];
  let acceptedK: number | null = null;
  let later: SessionResult[] = [];
  const random = nonceSource(DEFAULT_BYTES);

  const step = h('button', { type: 'button', class: 'btn btn-ghost', id: 'a2-step' }, 'Try the next k');
  const runAll = h('button', { type: 'button', class: 'btn btn-primary', id: 'a2-run' }, 'Run until the tag accepts');
  const reset = h('button', { type: 'button', class: 'btn btn-ghost', id: 'a2-reset' }, 'Start again');
  const counter = h('p', { class: 'tries', id: 'a2-count', role: 'status', 'aria-live': 'polite' });
  const grid = h('ol', { class: 'k-grid', id: 'a2-grid', role: 'list', 'aria-label': 'The 96 bits of A the attacker may flip' });
  const out = h('div', { id: 'a2-out', 'aria-live': 'polite' });

  function start(): void {
    world = newWorld(KAT.id, KAT.entry, 'one');
    // The overheard session runs on the known-answer entry with the known-answer nonces (brief check D).
    eavesdropped = runSession(world.tag, world.db, { nonces: scriptedNonces([{ n1: KAT.n1, n2: KAT.n2 }], random) });
    heard = eavesdropped.abc!;
    honestNext = world.tag.state().next;
    tries = [];
    acceptedK = null;
    later = [];
    render();
  }

  function tryNext(): void {
    if (acceptedK !== null || tries.length >= BITS) return;
    const k = tries.length;
    const sent = forgeFor(heard, k);
    const r = sendToOldEntry(world.tag, sent);
    tries.push({ k, accepted: r.reply.accepted, cHatOk: r.reply.cHat === sent.c, sent, d: r.reply.accepted ? r.reply.d : null });
    if (r.reply.accepted) {
      acceptedK = k;
      // The genuine reader comes back, three times.
      later = [0, 1, 2].map(() => runSession(world.tag, world.db, { nonces: random }));
    }
  }

  function render(): void {
    const t = world.tag.state();
    const sync = syncReport(t, world.db);
    counter.replaceChildren(`Tries: `, h('strong', { 'data-field': 'tries' }, String(tries.length)), ` of at most ${BITS}. `, acceptedK === null ? (tries.length ? `Bits 0–${tries.length - 1} rejected.` : 'No tries yet.') : h('span', {}, 'Accepted at k = ', h('strong', { 'data-field': 'accepted-k' }, String(acceptedK)), '.'));
    grid.replaceChildren(
      ...Array.from({ length: BITS }, (_, k) => {
        const tr = tries[k];
        const state = !tr ? 'untried' : tr.accepted ? 'accepted' : 'rejected';
        return h('li', { class: `k-cell k-${state}`, 'data-k': String(k), 'data-state': state, title: `k = ${k}: ${state}` }, h('span', { 'aria-hidden': 'true' }, state === 'accepted' ? '✓' : state === 'rejected' ? '✕' : '·'), h('span', { class: 'sr-only' }, `k ${k} ${state}`));
      }),
    );
    step.toggleAttribute('disabled', acceptedK !== null);
    runAll.toggleAttribute('disabled', acceptedK !== null);
    const parts: (HTMLElement | string)[] = [
      h('h3', {}, 'The overheard session'),
      airLog('a2-air', eavesdropped.air, 'The honest session the attacker overheard'),
    ];
    let verdictKey: string | null = null;
    const last = tries.at(-1);
    if (last) {
      parts.push(
        h('h3', {}, `The latest try, k = ${last.k}`),
        h('p', {}, 'Forged A (bit ', String(last.k), ' flipped): ', h('code', {}, w24(last.sent.a)), '; B unchanged; forged C (bit 95 flipped): ', h('code', {}, w24(last.sent.c)), '. ', h('strong', {}, last.accepted ? 'The tag accepted it and replied D.' : 'Ĉ ≠ C: the tag stayed silent and changed nothing.')),
      );
    }
    if (acceptedK !== null) {
      const diff = t.next.k2 ^ honestNext.k2;
      const diffBits = Array.from({ length: BITS }, (_, j) => j).filter((j) => bit(diff, j) === 1);
      const accepted = tries.filter((x) => x.accepted);
      const rows: CheckRow[] = [
        { key: 'c-check', ok: accepted.length > 0 && accepted.every((x) => x.cHatOk), enforced: true, text: 'Every message the tag accepted passed the tag’s own check: its Ĉ equalled the C it received.' },
        { key: 'ids-found', ok: sync.nextIdsFound, enforced: true, text: 'The IDS the tag offers first is found in the reader’s database.' },
        { key: 'ids-match', ok: sync.next.ids, enforced: true, text: 'Tag and database agree on the next IDS.' },
        { key: 'k1-match', ok: sync.next.k1, enforced: true, text: 'Tag and database agree on the next K1.' },
        { key: 'no-secret', ok: tries.every((x) => { const f = forgeFor(heard, x.k); return f.a === x.sent.a && f.b === x.sent.b && f.c === x.sent.c; }), enforced: true, text: 'Every message the attacker sent was the overheard A‖B‖C with two bits flipped — no key, no ID, no guess at a secret.' },
      ];
      const allGreen = rows.every((r) => r.enforced && r.ok);
      const locked = later.length > 0 && later.every((s) => s.outcome === 'tag-rejected');
      parts.push(
        h('h3', {}, 'After the forgery'),
        stateTable('a2-state', t, world.db.entries(), 'one', sync),
        h('p', {}, 'The tag’s next K2 differs from the value an honest run gives in bit ', h('strong', { 'data-field': 'k2-diff' }, diffBits.join(', ')), ` only: bit ${acceptedK} of n1, rotated left by w(K2) = ${weight(KAT.entry.k2)}, lands on bit ${(acceptedK + weight(KAT.entry.k2)) % 96}.`),
        syncBadge(sync, 'a2-sync'),
        h('h3', {}, 'The checks the page can make'),
        checkList('a2-checks', rows, 'The checks in the state after attack 2'),
        h('h3', {}, 'The genuine reader comes back'),
        h('ol', { class: 'plain-list', id: 'a2-later', role: 'list' }, ...later.map((s, i) => h('li', { 'data-outcome': s.outcome }, `Session ${i + 1}: ${outcomeText[s.outcome]}.`))),
        allGreen && locked
          ? verdict('alarm', 'NOTHING DECRYPTED — AND THE TAG LOCKED OUT')
          : verdict('fail', 'A CHECK FAILED, OR THE READER STILL GETS IN.'),
        allGreen && locked ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What SASI’s checks do NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',
        rawData('a2-raw', 'The overheard session, every try and the states as data', plain({ id: KAT.id, start: KAT.entry, heard, acceptedK, weightK2: weight(KAT.entry.k2), tries: tries.map((x) => ({ k: x.k, accepted: x.accepted, sent: x.sent, d: x.d })), honestNext, tagAfter: t, database: world.db.entries(), later: later.map((s) => s.outcome) })),
      );
      verdictKey = allGreen && locked ? 'all-checks-passed-tag-locked-out' : 'failed';
    }
    out.replaceChildren(...parts);
    if (verdictKey) out.querySelector('.verdict')?.setAttribute('data-verdict', verdictKey);
  }

  step.addEventListener('click', () => { tryNext(); render(); });
  runAll.addEventListener('click', () => { while (acceptedK === null && tries.length < BITS) tryNext(); render(); });
  reset.addEventListener('click', start);
  root.replaceChildren(
    panelIntro(
      'Attack 2: flip two bits',
      'The second attack needs no blocked reply, only one honest session overheard. Posing as a reader, the attacker asks for the tag’s old IDS — the entry that session used — and sends the overheard A‖B‖C back with two bits changed: bit k of A, which flips bit k of n1, and the top bit of C.',
      'K̄2 is Rot(K2 ⊕ n1, K2): the flipped bit of n1 is rotated w(K2) places. For exactly one k it lands on bit 95, the top bit. Then the first half of C changes in its top bit only, and so does C, because a carry out of bit 95 is thrown away. The tag’s check passes, and it stores a K2 the reader will never have. At most 96 tries.',
    ),
    h('div', { class: 'action-row' }, step, runAll, reset),
    counter,
    grid,
    out,
    threatModel({
      attacker: 'Overhears one honest session; then poses as a reader and sends modified copies of its A‖B‖C.',
      access: 'The air; the tag’s radio interface. Never the tag’s memory or the database.',
      trusted: 'The reader, its database and every check SASI specifies.',
      success: 'The tag accepts a forged message, and the genuine reader is rejected from then on.',
      notShown: 'Key recovery. D’Arco and De Santis show the same flip reveals the rotation amount and, with more work, the ID and keys; this lab stops at the lockout.',
    }),
  );
  start();
}
