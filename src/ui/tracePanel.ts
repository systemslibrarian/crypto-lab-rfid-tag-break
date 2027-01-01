import { DEFAULT_BYTES, wilson } from '../rng';
import { majorityModel, phanGuess, phanNoise, traceGame } from '../attacks/phan';
import { readerMessage, runSession } from '../proto/sasi';
import { KAT, newWorld } from '../proto/world';
import { bit } from '../proto/word';
import { control, h, note, panelIntro, pct, rawData, select, selectWrap, threatModel, toneChip } from './dom';
import { w24 } from './fmt';

const BUDGET_MS = 20_000;

/** Exhibit 06: Phan's passive traceability attack — LSB(C) ⊕ LSB(D) leaks LSB(ID). */
export function renderTracePanel(root: HTMLElement): void {
  const one = h('div', { id: 'tr-one', 'aria-live': 'polite' });
  const games = select('tr-games', [['200', '200 games'], ['1000', '1,000 games'], ['5000', '5,000 games']], '1000');
  const sessions = select('tr-m', [['1', '1 overheard session'], ['3', '3 overheard sessions'], ['5', '5 overheard sessions'], ['9', '9 overheard sessions']], '1');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'tr-run' }, 'Play the games');
  const out = h('div', { id: 'tr-out', 'aria-live': 'polite' });
  let generation = 0;

  function renderOne(): void {
    const { tag, db } = newWorld(KAT.id, KAT.entry);
    const e = tag.state().next;
    const s = runSession(tag, db, { nonces: () => ({ n1: KAT.n1, n2: KAT.n2 }) });
    const m = readerMessage(e, KAT.n1, KAT.n2);
    const c = s.abc!.c;
    const d = s.d!;
    const guess = phanGuess(c, d);
    const noise = phanNoise(e, m.k1b);
    one.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Bit 0 of the known-answer session', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'tr-bits' },
          h('caption', { class: 'sr-caption' }, 'The least significant bits of C, D and the tag’s ID in the known-answer session'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Value'), h('th', { scope: 'col' }, '96 bits'), h('th', { scope: 'col' }, 'Bit 0'))),
          h('tbody', {},
            h('tr', {}, h('th', { scope: 'row' }, 'C (overheard)'), h('td', {}, h('code', {}, w24(c))), h('td', { 'data-lsb': 'c' }, String(bit(c, 0)))),
            h('tr', {}, h('th', { scope: 'row' }, 'D (overheard)'), h('td', {}, h('code', {}, w24(d))), h('td', { 'data-lsb': 'd' }, String(bit(d, 0)))),
            h('tr', { class: 'row-mine' }, h('th', { scope: 'row' }, 'The guess: bit 0 of C ⊕ D'), h('td', {}, '—'), h('td', { 'data-lsb': 'guess' }, String(guess))),
            h('tr', {}, h('th', { scope: 'row' }, 'The tag’s static ID (secret)'), h('td', {}, h('code', {}, w24(KAT.id))), h('td', { 'data-lsb': 'id' }, String(bit(KAT.id, 0)))),
            h('tr', {}, h('th', { scope: 'row' }, 'Bit 0 of (K1 ⊕ K2) AND bit 0 of K̄1 (secret)'), h('td', {}, '—'), h('td', { 'data-lsb': 'noise' }, String(noise))),
          ),
        ),
      ),
      h('p', {}, 'Bit 0 of C ⊕ D = bit 0 of ID ⊕ (that AND term): ', h('strong', { 'data-field': 'identity' }, `${guess} = ${bit(KAT.id, 0)} ⊕ ${noise}`), '. The AND term is 1 only when both its bits are 1 — one time in four over random keys.'),
    );
  }

  async function experiment(): Promise<void> {
    const mine = ++generation;
    const n = Number(games.value);
    const m = Number(sessions.value);
    run.setAttribute('disabled', '');
    out.setAttribute('aria-busy', 'true');
    let wins = 0;
    let done = 0;
    const t0 = performance.now();
    while (done < n) {
      for (let i = 0; i < 50 && done < n; i++, done++) if (traceGame(DEFAULT_BYTES, m).won) wins++;
      await new Promise((r) => setTimeout(r, 0));
      if (mine !== generation) return;
      if (performance.now() - t0 > BUDGET_MS) break;
    }
    run.removeAttribute('disabled');
    out.removeAttribute('aria-busy');
    if (done < n) {
      out.replaceChildren(toneChip('ok', `NOT FINISHED WITHIN THE BUDGET — ${done} of ${n} games in ${BUDGET_MS / 1000} s. No rate is reported.`, 'over-budget'));
      return;
    }
    const ci = wilson(wins, n);
    const model = majorityModel(m);
    out.replaceChildren(
      h('p', {}, 'Games played: ', h('strong', { 'data-field': 'games' }, String(n)), `, each with ${m} overheard session${m === 1 ? '' : 's'}. Right guesses: `, h('strong', { 'data-field': 'wins' }, String(wins)), ` (${pct(wins / n)}; 95% Wilson interval ${pct(ci.lo)} to ${pct(ci.hi)}).`),
      h('p', {}, `A coin toss wins 50%. If each overheard session were an independent 3-in-4 guess, the majority of ${m} would be right ${pct(model)} of the time.`),
      h('p', { class: 'callout callout-info', id: 'tr-scope' }, h('strong', {}, 'What the interval is. '), `It is an estimate of this experiment’s success rate over these ${n} games, and it assumes the games are independent trials under this simulator’s sampling: fresh random tags, keys and nonces each game, from crypto.getRandomValues. It is not a proof about all sessions or all tags, and the 3-in-4 line above is a model, not a measurement.`),
      ci.lo > 0.5
        ? toneChip('alarm', 'TRACED — observed in this experiment: the eavesdropper tells the two tags apart far better than a coin toss, from messages alone.', 'traced')
        : toneChip('ok', 'No advantage over a coin toss was found within this budget.', 'not-traced'),
      rawData('tr-raw', 'The experiment as data', { games: n, sessionsPerGame: m, wins, wilson95: ci, independenceModel: model, elapsedMs: Math.round(performance.now() - t0) }),
    );
  }

  run.addEventListener('click', () => void experiment());
  root.replaceChildren(
    panelIntro(
      'Tracing a tag that hides its name',
      'SASI changes its pseudonym after every session so that an eavesdropper cannot follow a tag: Chien lists tag anonymity and resistance to tracking among its properties. For a library book or a passport card, being followed is the privacy harm that matters.',
      'Phan (2009) showed a passive eavesdropper can follow a SASI tag anyway, without touching a message. At bit 0, addition is XOR, and x ∨ y differs from x ⊕ y only when both bits are 1. So in bit 0 of C ⊕ D every key cancels except for one AND term, and what is left is bit 0 of the tag’s fixed ID — three times in four.',
    ),
    h('h3', {}, 'One session, bit by bit'),
    one,
    h('h3', {}, 'The tracing game'),
    note('info', 'Phan plays the untraceability game of Juels and Weis: two fresh tags, one whose ID ends in 0 and one whose ID ends in 1; the challenger picks one at random and lets the attacker overhear its honest sessions; the attacker must say which tag it was. Each game below uses new random tags, keys and nonces.'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The experiment'), control('tr-games', 'Games', selectWrap(games)), control('tr-m', 'Sessions overheard per game', selectWrap(sessions), 'The attacker takes the majority of its per-session guesses.'), h('div', { class: 'action-row' }, run)),
    out,
    threatModel({
      attacker: 'A passive eavesdropper: it only listens.',
      access: 'C and D of honest sessions between a genuine reader and one of two tags.',
      trusted: 'Everything: the reader, the database, every check.',
      success: 'It names the tag it heard more often than a coin toss would.',
      notShown: 'The whole ID. Bit 0 is enough to tell two tags apart; D’Arco and De Santis go further, to the full identity, with an active attack.',
    }),
  );
  renderOne();
}
