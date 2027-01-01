import { DEFAULT_BYTES } from '../rng';
import { attackOne } from '../attacks/stw1';
import { attackTwo } from '../attacks/scenarios';
import type { DbMode, Outcome } from '../proto/sasi';
import { KAT, newWorld, nonceSource, scriptedNonces } from '../proto/world';
import { h, note, panelIntro, rawData, threatModel, verdict } from './dom';

interface Cell { attack: 1 | 2; mode: DbMode; later: Outcome[]; lockedOut: boolean }

/** Exhibit 05: the same two attacks against a database that keeps one entry and one that keeps two. */
export function renderTwoEntryPanel(root: HTMLElement): void {
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'te-run' }, 'Run both attacks against both databases');
  const out = h('div', { id: 'te-out', 'aria-live': 'polite' });
  function render(): void {
    const random = nonceSource(DEFAULT_BYTES);
    const cells: Cell[] = [];
    for (const mode of ['one', 'two'] as DbMode[]) {
      const w1 = newWorld(KAT.id, KAT.entry, mode);
      const a1 = attackOne(w1.tag, w1.db, random, 2);
      cells.push({ attack: 1, mode, later: a1.later, lockedOut: a1.later.every((o) => o !== 'authenticated') });
      const w2 = newWorld(KAT.id, KAT.entry, mode);
      const a2 = attackTwo(w2.tag, w2.db, scriptedNonces([{ n1: KAT.n1, n2: KAT.n2 }], random), 2);
      cells.push({ attack: 2, mode, later: a2.later.map((s) => s.outcome), lockedOut: a2.lockedOut });
    }
    const at = (attack: 1 | 2, mode: DbMode): Cell => cells.find((c) => c.attack === attack && c.mode === mode)!;
    const td = (c: Cell): HTMLElement =>
      h('td', { class: c.lockedOut ? 'm-no' : 'm-yes', 'data-attack': String(c.attack), 'data-mode': c.mode, 'data-locked': String(c.lockedOut) },
        h('span', { 'aria-hidden': 'true' }, c.lockedOut ? '✕ ' : '✓ '),
        c.lockedOut ? 'LOCKED OUT' : 'RECOVERS',
        h('span', { class: 'cell-sub' }, ` — later sessions: ${c.later.join(', ')}`));
    const expected = !at(1, 'two').lockedOut && at(2, 'two').lockedOut && at(1, 'one').lockedOut && at(2, 'one').lockedOut;
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Each attack against each database', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'te-grid' },
          h('caption', { class: 'sr-caption' }, 'Whether the genuine tag is locked out, for each attack and each database, from real runs'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Attack'), h('th', { scope: 'col' }, 'Database keeps one entry'), h('th', { scope: 'col' }, 'Database keeps two entries'))),
          h('tbody', {},
            h('tr', {}, h('th', { scope: 'row' }, '1: block D, replay'), td(at(1, 'one')), td(at(1, 'two'))),
            h('tr', {}, h('th', { scope: 'row' }, '2: flip two bits'), td(at(2, 'one')), td(at(2, 'two'))),
          ),
        ),
      ),
      expected
        ? verdict('alarm', 'TWO ENTRIES STOP ATTACK 1, NOT ATTACK 2 — after the bit flip the tag’s next IDS is the reader’s own, so the reader never falls back to the old entry, and the K2 mismatch rejects it every time.')
        : verdict('fail', 'UNEXPECTED — the runs disagree with Sun–Ting–Wang §5.'),
      rawData('te-raw', 'All four runs as data', cells),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', expected ? 'two-entries-stop-one' : 'unexpected');
  }
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'Two database entries',
      'Attack 1 works because the database forgets: once an honest session moves it on, the tag’s old IDS is unknown to it. Sun, Ting and Wang point out the obvious repair — let the database keep two copies, as the tag does — and that it is not enough.',
      'Here both attacks run against both kinds of database, from the same known-answer tag. In attack 2 the tag’s next IDS is exactly the one the database holds; the reader finds it, never asks for the old one, and fails the check because the tag’s K2 differs in one bit.',
    ),
    h('div', { class: 'action-row' }, run),
    note('info', 'The reader follows SASI’s rule: it asks for the old IDS only when the next IDS is not found. A reader that also retried the old entry after a failed check would be a different protocol, not built here.'),
    out,
    threatModel({
      attacker: 'As in exhibits 03 and 04.',
      access: 'The air; the tag’s radio interface.',
      trusted: 'The reader and a database that keeps its previous entry as well as its current one.',
      success: 'The genuine tag is refused in every later session.',
      notShown: 'A repaired protocol. The later SASI variants are different protocols with attacks of their own, and are not built here.',
    }),
  );
  render();
}
