import { DEFAULT_BYTES } from '../rng';
import { duncesScenario } from '../proto/dunces';
import { h, note, panelIntro, rawData, threatModel, verdict } from './dom';

const PROPERTIES: [string, string, string][] = [
  ['What the tag computes', 'XOR, OR, addition mod 2^96 and rotation on 96-bit words', 'A keyed hash (HMAC) and a random number'],
  ['Messages per read', 'Four: hello, IDS, A‖B‖C, D (six if the reader asks again)', 'Two: Tr and Rr in; Hid, Rt and Hauth out'],
  ['Does the tag check the reader?', 'Yes, through C', 'No. Tsudik calls reader authentication a waste of the tag’s resources'],
  ['State that changes', 'IDS, K1 and K2, in tag and database together', 'Only the tag’s last accepted timestamp Tt; the key never changes, and the server keeps no per-tag value that changes'],
  ['How a lost or forged message hurts', 'Tag and database can fall out of step for good (exhibits 03–05)', 'No evolving key can fall out of step, but a forged future timestamp puts the tag’s Tt ahead of the server’s clock: the fast lookup fails until honest time catches up, or for good at Tmax, and only the O(n) fall-back on Hauth still finds the tag'],
  ['Availability attack the designer names', 'None: Chien argues SASI resists desynchronization', 'Yes: a rogue reader sending a far-future timestamp (§2.3); YA-TRAP* adds limited defences'],
  ['Tracking', 'Broken passively (exhibit 06)', 'A tag answers each timestamp once; repeated or stale timestamps get random replies'],
];

/** Exhibit 07: YA-TRAP from "A Family of Dunces", as a contrast. */
export function renderDuncesPanel(root: HTMLElement): void {
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'du-run' }, 'Run four reads');
  const out = h('div', { id: 'du-out', 'aria-live': 'polite' });
  function render(): void {
    const { runs, tmax, keys, rrs } = duncesScenario(DEFAULT_BYTES, 8, 3);
    const expected = runs.map((r) => r.verdict).join() === 'TAG-VALID,TAG-ID-ERROR,TAG-ID-ERROR,TAG-ID-ERROR' && runs[3].fallback?.tag === 3;
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Four YA-TRAP reads', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'du-table' },
          h('caption', { class: 'sr-caption' }, 'Four reads of one YA-TRAP tag among eight: the timestamp sent, the tag’s stored timestamp, its reply and the server’s verdict'),
          h('thead', {}, h('tr', {}, ...['Read', 'Tr sent', 'Tag’s Tt before → after', 'Hid (first 12 bytes)', 'What the tag did', 'Server'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {},
            ...runs.map((r, i) =>
              h('tr', { 'data-read': String(i + 1), 'data-branch': r.reply.branch, 'data-verdict-cell': r.verdict },
                h('th', { scope: 'row' }, r.label),
                h('td', { class: 'num' }, String(r.tr)),
                h('td', { class: 'num' }, `${r.storedBefore} → ${r.storedAfter}`),
                h('td', {}, h('code', {}, r.reply.hid)),
                h('td', {}, r.reply.branch === 'accepted' ? 'took the timestamp; Hid = HMAC_K(Tt)' : 'refused it; Hid is random'),
                h('td', {}, i === 2 ? 'not asked (rogue reader)' : r.verdict, r.fallback ? h('span', { class: 'cell-sub' }, ` — fall-back on Hauth: tag ${r.fallback.tag ?? 'none'} after ${r.fallback.macs} HMACs`) : ''),
              ),
            ),
          ),
        ),
      ),
      expected
        ? verdict('alarm', `TIMESTAMP STATE PUSHED OUT OF STEP — no key or pseudonym evolved, yet the rogue reader pushed the tag’s Tt to Tmax = ${tmax}, so the server’s timestamp table no longer finds it: the denial of service Tsudik names. Hauth still identifies it, at the cost of one HMAC per tag, and Tsudik notes that this slower path can be told apart by timing.`)
        : verdict('fail', 'UNEXPECTED — the reads disagree with Fig. 2.'),
      rawData('du-raw', 'The four reads, the eight keys and each Rr as data', { tmax, target: 3, keys, rrs, runs }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', expected ? 'contrast' : 'unexpected');
  }
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'A contrast: the Dunces',
      'Tsudik’s “Family of Dunces” (PET 2007) goes the other way. Its tags are assumed able to run a keyed hash — the one thing ultralightweight tags gave up — and in return the protocols are deliberately trivial. YA-TRAP is the middle one: the reader sends a timestamp; a tag that has never seen a later one stores it and answers with a keyed hash of it.',
      'No secret is ever updated, so there are no evolving keys or pseudonyms, as in SASI, for an attacker to knock out of step. But the tag does keep state: the last timestamp it accepted. A rogue reader can send a timestamp far in the future, and the tag then refuses every honest one up to it — for good, if it was Tmax. Tsudik names this denial of service himself and calls such a tag de-synchronized.',
    ),
    h('div', { class: 'action-row' }, run),
    note('caveat', 'Teaching choices, not Tsudik’s: HMAC is HMAC-SHA-256 truncated to 12 bytes so replies match SASI’s 96-bit words; timestamps are 8-byte big-endian integers; eight tags share the server; the tag’s random numbers come from crypto.getRandomValues.'),
    out,
    h('h3', {}, 'Side by side'),
    h(
      'div',
      { class: 'table-wrap', role: 'region', 'aria-label': 'SASI and YA-TRAP compared', tabindex: '0' },
      h(
        'table',
        { class: 'compare-table', id: 'du-props' },
        h('caption', { class: 'sr-caption' }, 'SASI and YA-TRAP compared, property by property, as their papers and this lab’s exhibits show'),
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Property'), h('th', { scope: 'col' }, 'SASI (Chien)'), h('th', { scope: 'col' }, 'YA-TRAP (Tsudik)'))),
        h('tbody', {}, ...PROPERTIES.map(([p, s, y]) => h('tr', {}, h('th', { scope: 'row' }, p), h('td', {}, s), h('td', {}, y)))),
      ),
    ),
    threatModel({
      attacker: 'A rogue reader that sends timestamps of its choosing.',
      access: 'The tag’s radio interface.',
      trusted: 'The server, its keys and its link to genuine readers; HMAC-SHA-256.',
      success: 'The tag stops being recognised by the fast table lookup.',
      notShown: 'Timing attacks, which Tsudik discusses, and YA-TRAP* and YA-TRIP, the family’s other members.',
    }),
  );
  render();
}
