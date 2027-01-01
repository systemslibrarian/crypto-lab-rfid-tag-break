import { DEFAULT_BYTES } from '../rng';
import { cOf, dOf, extractNonces, nextKeys, readerMessage, runSession, syncReport, type AirMessage, type TagRadio, type TagReply } from '../proto/sasi';
import { KAT, newWorld, nonceSource, type World } from '../proto/world';
import { parseWord, WORD_MESSAGE, type Word } from '../proto/word';
import { control, h, note, panelIntro, rawData, threatModel, verdict } from './dom';
import { airLog, outcomeText, plain, stateTable, syncBadge, w24 } from './fmt';

/** A radio that lets the page replace C on its way to the tag (the "tamper" edge case). */
const tampered = (radio: TagRadio, c: Word | null): TagRadio => ({
  hello: () => radio.hello(),
  helloAgain: () => radio.helloAgain(),
  receive: (a, b, cc): TagReply => radio.receive(a, b, c ?? cc),
});

/** Exhibit 02: honest SASI sessions, every message, both sides computed and compared. */
export function renderHonestPanel(root: HTMLElement): void {
  let world: World = newWorld(KAT.id, KAT.entry);
  let count = 0;
  const random = nonceSource(DEFAULT_BYTES);
  const cIn = h('input', { id: 'hs-c', class: 'mono-input', type: 'text', value: '', size: 26, autocomplete: 'off', spellcheck: 'false', placeholder: 'leave empty to send the reader’s C' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'hs-run' }, 'Run a session');
  const reset = h('button', { type: 'button', class: 'btn btn-ghost', id: 'hs-reset' }, 'Start again from the known-answer tag');
  const out = h('div', { id: 'hs-out', 'aria-live': 'polite' });

  function session(): void {
    const text = cIn.value.trim();
    let c: Word | null = null;
    if (text) {
      try {
        c = parseWord(text);
        cIn.removeAttribute('aria-invalid');
      } catch {
        cIn.setAttribute('aria-invalid', 'true');
        out.replaceChildren(verdict('fail', `REFUSED — ${WORD_MESSAGE} Nothing was sent.`));
        out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
        return;
      }
    } else cIn.removeAttribute('aria-invalid');
    const before = world.tag.state();
    const kat = count === 0;
    const nonces = kat ? () => ({ n1: KAT.n1, n2: KAT.n2 }) : random;
    const s = runSession(tampered(world.tag, c), world.db, { nonces });
    count++;
    const after = world.tag.state();
    const sync = syncReport(after, world.db);
    const entry = s.matched === 'old' ? before.old! : before.next;
    const m = s.n1 !== null && s.n2 !== null ? readerMessage(entry, s.n1, s.n2) : null;
    // The tag's side, recomputed from what reached it (possibly a replaced C).
    const sent = s.abc ? { ...s.abc, c: c ?? s.abc.c } : null;
    const tagN = sent ? extractNonces(entry, sent.a, sent.b) : null;
    const tagK = tagN ? nextKeys(entry, tagN.n1, tagN.n2) : null;
    const cHat = tagK ? cOf(entry, tagK.k1b, tagK.k2b) : null;
    const both: [string, Word | null, Word | null][] = m && tagN && tagK
      ? [
          ['n1', s.n1, tagN.n1],
          ['n2', s.n2, tagN.n2],
          ['K̄1 = Rot(K1 ⊕ n2, K1)', m.k1b, tagK.k1b],
          ['K̄2 = Rot(K2 ⊕ n1, K2)', m.k2b, tagK.k2b],
          ['C on the air, and Ĉ', sent!.c, cHat],
          ['D (tag) and D (reader)', s.d, s.d === null ? null : dOf(world.db.id, entry, m.k1b, m.k2b)],
        ]
      : [];
    const air: AirMessage[] = s.air.map((x) => (c !== null && x.label === 'A‖B‖C' ? { ...x, words: x.words.map((w) => (w.name === 'C' ? { ...w, value: c } : w)), note: 'C replaced on the air' } : x));
    const good = s.outcome === 'authenticated';
    out.replaceChildren(
      h('p', { class: 'session-head' }, `Session ${count}${kat ? ', with the known-answer nonces n1 and n2' : ', with fresh nonces from crypto.getRandomValues'}: `, h('strong', { 'data-field': 'outcome' }, outcomeText[s.outcome]), '.'),
      airLog('hs-air', air, 'The messages of this session'),
      both.length
        ? h(
            'div',
            { class: 'table-wrap', role: 'region', 'aria-label': 'Reader and tag computations side by side', tabindex: '0' },
            h(
              'table',
              { class: 'compare-table', id: 'hs-both' },
              h('caption', { class: 'sr-caption' }, 'What the reader computed beside what the tag computed from the messages it received'),
              h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Value'), h('th', { scope: 'col' }, 'Reader'), h('th', { scope: 'col' }, 'Tag'), h('th', { scope: 'col' }, 'Same?'))),
              h(
                'tbody',
                {},
                ...both.map(([name, r, t]) => {
                  const same = r !== null && r === t;
                  return h('tr', { 'data-value': name.split(' ')[0] }, h('th', { scope: 'row' }, name), h('td', {}, r === null ? '—' : h('code', {}, w24(r))), h('td', {}, t === null ? '— (no reply)' : h('code', {}, w24(t))), h('td', { class: same ? 'm-yes' : 'm-no' }, h('span', { 'aria-hidden': 'true' }, same ? '✓ ' : '✕ '), same ? 'same' : 'different'));
                }),
              ),
            ),
          )
        : '',
      good
        ? verdict('pass', 'AUTHENTICATED BOTH WAYS — the tag checked C, the reader checked D, and both moved to the same next entry.')
        : s.outcome === 'tag-rejected'
          ? verdict('pass', 'REJECTED, SAFELY — Ĉ ≠ C, so the tag sent nothing and changed nothing. The check did its job.')
          : verdict('fail', `NOT AUTHENTICATED — ${outcomeText[s.outcome]}.`),
      h('h3', {}, 'Tag and database after the session'),
      stateTable('hs-state', after, world.db.entries(), 'one', sync),
      syncBadge(sync, 'hs-sync'),
      rawData('hs-raw', 'This session and both states as data', plain({ session: count, katNonces: kat, id: KAT.id, outcome: s.outcome, matched: s.matched, n1: s.n1, n2: s.n2, sent, d: s.d, before, after, database: world.db.entries() })),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', good ? 'authenticated' : s.outcome);
  }
  run.addEventListener('click', session);
  reset.addEventListener('click', () => {
    world = newWorld(KAT.id, KAT.entry);
    count = 0;
    cIn.value = '';
    session();
  });
  root.replaceChildren(
    panelIntro(
      'SASI, run honestly',
      'Chien’s SASI (2007) lets a reader and a tag prove to each other that they share two keys, K1 and K2, without sending them. The tag never says its real ID. It answers with a pseudonym, IDS, that changes after every successful session, so that an eavesdropper should not be able to follow it.',
      'The reader sends A‖B‖C: A and B hide two fresh random numbers n1 and n2 under the keys, and C is a check on everything. The tag extracts n1 and n2, recomputes C, and answers with D only if they match. Both then move to new keys. To survive a lost message, the tag keeps two entries — its old one and its next one — and the reader may ask again for the old IDS.',
    ),
    h(
      'fieldset',
      { class: 'controls' },
      h('legend', {}, 'One session'),
      control('hs-c', 'Replace C on the air (optional, 24 hex digits)', cIn, 'Type a different C to watch the tag refuse it.'),
      h('div', { class: 'action-row' }, run, reset),
    ),
    note('info', 'The first session from the known-answer tag uses the nonces in docs/brief.md, so its A, B, C and D can be checked by hand; later sessions draw new nonces. All values are 96 bits, shown as 24 hex digits.'),
    out,
    threatModel({
      attacker: 'Nobody: this is the protocol working.',
      access: 'Not applicable.',
      trusted: 'The reader’s database and its secure link to the reader (Chien §3).',
      success: 'Both sides authenticate and stay in step.',
      notShown: 'An attacker on the air: exhibits 03–06.',
    }),
  );
  session();
}
