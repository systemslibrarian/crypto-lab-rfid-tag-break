import { KAT } from '../proto/world';
import { add, bit, hex, MASK, or, parseWord, rot, weight, WORD_MESSAGE, type Word } from '../proto/word';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, toneChip, verdict } from './dom';
import { w24 } from './fmt';

/** Exhibit 01: the four operations an ultralightweight tag has, on real 96-bit words. */
export function renderOpsPanel(root: HTMLElement): void {
  const xIn = h('input', { id: 'op-x', class: 'mono-input', type: 'text', value: hex(KAT.entry.k2 ^ KAT.n1), size: 26, autocomplete: 'off', spellcheck: 'false', maxlength: 24 }) as HTMLInputElement;
  const yIn = h('input', { id: 'op-y', class: 'mono-input', type: 'text', value: hex(KAT.entry.k2), size: 26, autocomplete: 'off', spellcheck: 'false', maxlength: 24 }) as HTMLInputElement;
  const flip = select('op-flip', Array.from({ length: 96 }, (_, i) => [String(i), `bit ${i}`] as [string, string]), '58');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'op-run' }, 'Compute');
  const out = h('div', { id: 'op-out', 'aria-live': 'polite' });

  function render(): void {
    let x: Word;
    let y: Word;
    try {
      x = parseWord(xIn.value.trim());
      xIn.removeAttribute('aria-invalid');
    } catch {
      xIn.setAttribute('aria-invalid', 'true');
      out.replaceChildren(verdict('fail', `REFUSED — x: ${WORD_MESSAGE}`));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused');
      return;
    }
    try {
      y = parseWord(yIn.value.trim());
      yIn.removeAttribute('aria-invalid');
    } catch {
      yIn.setAttribute('aria-invalid', 'true');
      out.replaceChildren(verdict('fail', `REFUSED — y: ${WORD_MESSAGE}`));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused');
      return;
    }
    const i = Number(flip.value);
    const xf = x ^ (1n << BigInt(i));
    const r0 = rot(x, y);
    const r1 = rot(xf, y);
    const diff = r0 ^ r1;
    const moved = Array.from({ length: 96 }, (_, j) => j).filter((j) => bit(diff, j) === 1);
    const wy = weight(y);
    const rows: [string, string, Word][] = [
      ['x ⊕ y', 'XOR: 1 where the bits differ', x ^ y],
      ['x ∨ y', 'OR: 1 where either bit is 1', or(x, y)],
      ['x + y', 'addition mod 2^96: carries run leftward, the top carry is lost', add(x, y)],
      ['Rot(x, y)', `x rotated left by w(y) = ${wy} places`, r0],
    ];
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'The four operations on x and y', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'op-table' },
          h('caption', { class: 'sr-caption' }, 'The four tag operations applied to x and y'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Operation'), h('th', { scope: 'col' }, 'What it does'), h('th', { scope: 'col' }, 'Result (96 bits, hex)'))),
          h('tbody', {}, ...rows.map(([op, what, v]) => h('tr', { 'data-op': op }, h('th', { scope: 'row' }, op), h('td', {}, what), h('td', {}, h('code', {}, w24(v)))))),
        ),
      ),
      h('h3', {}, 'Flip one bit of x before rotating'),
      h('p', {}, `Rot(x, y) with bit ${i} of x flipped: `, h('code', { 'data-field': 'rot-flipped' }, w24(r1)), '. The two rotations differ in bit ', h('strong', { 'data-field': 'moved' }, moved.join(', ')), ` — bit ${i} moved ${wy} places to bit ${(i + wy) % 96}.`),
      moved.length === 1
        ? toneChip('alarm', 'ONE BIT IN, ONE BIT OUT — rotation moves a flipped bit; it does not spread it.', 'one-bit')
        : toneChip('ok', `${moved.length} bits changed.`, 'spread'),
      note('info', 'A designer wants a change in one input bit to change about half of the output. XOR, OR and rotation never do that for a single bit, and addition only spreads it leftward through carries. Exhibit 04 turns exactly this — bit k of n1 landing on bit 95 of K̄2 — into an attack.'),
      rawData('op-raw', 'The operands and results as data', { x: hex(x), y: hex(y), weightY: wy, xor: hex(x ^ y), or: hex(or(x, y)), add: hex(add(x, y)), rot: hex(r0), flipped: i, rotFlipped: hex(r1), changedBits: moved, mask: hex(MASK) }),
    );
  }
  run.addEventListener('click', render);
  flip.addEventListener('change', render);
  root.replaceChildren(
    panelIntro(
      'Cheap tags',
      'An RFID tag is a chip with an antenna, often sold for cents and powered by the reader’s own radio field. Molnar and Wagner, writing about library tags in 2004, cite estimates of 500 to 5,000 logic gates in a whole tag. Chien, proposing SASI in 2007, allows 250 to 3,000 gates for security on a low-cost tag: too few, he argued, for a block cipher or a hash function. Those are the cited papers’ estimates for tags of their time, not a hardware limit.',
      '“Ultralightweight” protocols were the answer: the tag does nothing but XOR (⊕), OR (∨), addition mod 2^96 (+) and rotation, on 96-bit words. SASI’s rotation turns left by the number of 1 bits in y — its Hamming weight w(y) — the reading Sun, Ting and Wang confirmed with Chien. Try the operations on real words below.',
    ),
    h(
      'fieldset',
      { class: 'controls' },
      h('legend', {}, 'Two 96-bit words'),
      control('op-x', 'x (24 hex digits)', xIn, 'Starts as K2 ⊕ n1 from the known-answer session: what SASI rotates to make K̄2.'),
      control('op-y', 'y (24 hex digits)', yIn, 'Starts as the known-answer K2. Rot(x, y) rotates by w(y), the number of 1 bits in y.'),
      control('op-flip', 'Then flip this bit of x', selectWrap(flip)),
      h('div', { class: 'action-row' }, run),
    ),
    out,
    h('p', { class: 'callout callout-caveat', id: 'op-scope' },
      h('strong', {}, 'A simulated research protocol, not your library’s tags. '),
      'SASI is a research protocol, and this lab knows of no deployment of it. Tag, reader, database and radio are objects in your browser: “on the air” means a message passed between them, and every state change on this page is computed, not measured from a radio. Nothing here reads, tests or describes a real library tag; whether a deployed tag authenticates, and how, depends on the product and the deployment. For the physical side see ',
      h('a', { href: 'https://systemslibrarian.github.io/crypto-lab-distance-bounding/', id: 'op-link-db' }, 'Distance Bounding'),
      '; for lightweight ciphers measured side by side see ',
      h('a', { href: 'https://systemslibrarian.github.io/crypto-lab-lightweight-bench/', id: 'op-link-lb' }, 'Lightweight Bench'),
      '.'),
    threatModel({
      attacker: 'Nobody yet: this exhibit only shows the operations a tag can afford.',
      access: 'Not applicable.',
      trusted: 'The definitions: Chien’s Fig. 1 and Sun–Ting–Wang’s Rot.',
      success: 'Not applicable.',
      notShown: 'Chips, power and the radio: the physical layer and read range are out of scope, and distance bounding has its own lab.',
    }),
  );
  render();
}
