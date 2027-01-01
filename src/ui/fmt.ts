import type { AirMessage, Database, Entry, SyncReport, TagState } from '../proto/sasi';
import { hex, type Word } from '../proto/word';
import { h } from './dom';

/** A 96-bit word as 24 hex digits in six groups of four, so a reader can find the byte that changed. */
export const w24 = (x: Word): string => hex(x).replace(/(.{4})(?=.)/g, '$1 ');

const party = (p: AirMessage['from'] | AirMessage['to']): string => (p === 'reader' ? 'Reader' : p === 'tag' ? 'Tag' : 'Attacker');

/** The air log: every message between reader and tag, in order, with every 96-bit word on it. */
export function airLog(id: string, air: readonly AirMessage[], caption: string): HTMLElement {
  return h(
    'div',
    { class: 'table-wrap', role: 'region', 'aria-label': caption, tabindex: '0' },
    h(
      'table',
      { class: 'air-table', id },
      h('caption', { class: 'sr-caption' }, caption),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, '#'), h('th', { scope: 'col' }, 'On the air'), h('th', { scope: 'col' }, 'Message'), h('th', { scope: 'col' }, '96-bit values'))),
      h(
        'tbody',
        {},
        ...air.map((m, i) =>
          h(
            'tr',
            { 'data-label': m.label },
            h('td', { class: 'num' }, String(i + 1)),
            h('td', {}, `${party(m.from)} → ${party(m.to)}`),
            h('th', { scope: 'row' }, m.label, m.note ? h('span', { class: 'air-note' }, ` — ${m.note}`) : null),
            h('td', {}, ...m.words.map((x) => h('div', { class: 'air-word' }, h('span', { class: 'air-name' }, `${x.name} `), h('code', { 'data-word': x.name }, w24(x.value))))),
          ),
        ),
      ),
    ),
  );
}

const cell = (e: Entry | null, f: keyof Entry): HTMLElement => h('td', {}, e ? h('code', {}, w24(e[f])) : h('span', { class: 'muted' }, '(none yet)'));

/** Tag and database side by side, field by field, with the match shown as icon + word. */
export function stateTable(id: string, t: TagState, db: ReturnType<Database['entries']>, mode: 'one' | 'two', sync: SyncReport, label = 'Tag and database entries'): HTMLElement {
  const rows: (keyof Entry)[] = ['ids', 'k1', 'k2'];
  const names: Record<keyof Entry, string> = { ids: 'IDS', k1: 'K1', k2: 'K2' };
  const match = (f: keyof Entry): HTMLElement => {
    const ok = sync.next[f];
    return h('td', { class: ok ? 'm-yes' : 'm-no', 'data-match': f, 'data-ok': String(ok) }, h('span', { 'aria-hidden': 'true' }, ok ? '✓ ' : '✕ '), ok ? 'same' : 'different');
  };
  return h(
    'div',
    { class: 'table-wrap', role: 'region', 'aria-label': label, tabindex: '0' },
    h(
      'table',
      { class: 'state-table', id },
      h('caption', { class: 'sr-caption' }, 'The tag’s old and next entries beside the reader’s database, and whether the tag’s next entry matches the database'),
      h(
        'thead',
        {},
        h(
          'tr',
          {},
          h('th', { scope: 'col' }, 'Field'),
          h('th', { scope: 'col' }, 'Tag: old'),
          h('th', { scope: 'col' }, 'Tag: next'),
          h('th', { scope: 'col' }, mode === 'two' ? 'Database: current' : 'Database'),
          mode === 'two' ? h('th', { scope: 'col' }, 'Database: previous') : null,
          h('th', { scope: 'col' }, 'Tag next vs database'),
        ),
      ),
      h('tbody', {}, ...rows.map((f) => h('tr', { 'data-field': f }, h('th', { scope: 'row' }, names[f]), cell(t.old, f), cell(t.next, f), cell(db.current, f), mode === 'two' ? cell(db.previous, f) : null, match(f)))),
    ),
  );
}

/** Would a genuine reader authenticate this tag? Icon + words + tone. */
export function syncBadge(sync: SyncReport, id?: string): HTMLElement {
  return h(
    'p',
    { class: `sync ${sync.synced ? 'sync-yes' : 'sync-no'}`, id, 'data-synced': String(sync.synced) },
    h('span', { 'aria-hidden': 'true' }, sync.synced ? '✓ ' : '✕ '),
    sync.synced ? 'IN STEP — a genuine reader would authenticate this tag.' : 'OUT OF STEP — a genuine reader can no longer authenticate this tag.',
  );
}

export const outcomeText: Record<string, string> = {
  authenticated: 'authenticated: tag and reader both updated',
  'unknown-tag': 'unknown tag: neither IDS the tag offered is in the database',
  'tag-rejected': 'tag rejected the reader: Ĉ ≠ C, no reply',
  'd-blocked': 'D blocked: the tag updated, the reader did not',
  'reader-rejected-d': 'reader rejected D: nothing updated',
};

/** JSON-safe copy: words as 24-digit hex strings, for the raw-data disclosures. */
export function plain(v: unknown): unknown {
  if (typeof v === 'bigint') return hex(v);
  if (Array.isArray(v)) return v.map(plain);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)]));
  return v;
}
