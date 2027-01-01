import { DEFAULT_BYTES } from '../rng';
import { attackOne, type Step } from '../attacks/stw1';
import { KAT, newWorld, nonceSource } from '../proto/world';
import { h, note, panelIntro, rawData, threatModel, verdict } from './dom';
import { airLog, outcomeText, plain, stateTable, syncBadge } from './fmt';

function stepCard(s: Step, i: number): HTMLElement {
  const label = s.session ? outcomeText[s.session.outcome] : s.impersonation?.reply.accepted ? 'the tag accepted the replay and reset its next entry' : 'the tag refused the replay';
  const air = s.session
    ? s.session.air
    : s.impersonation
      ? [
          { from: 'attacker' as const, to: 'tag' as const, label: 'hello', words: [] },
          { from: 'tag' as const, to: 'attacker' as const, label: 'IDS', words: [{ name: 'IDS', value: s.impersonation.offeredNext }], note: 'next IDS: the attacker claims it is unknown' },
          { from: 'attacker' as const, to: 'tag' as const, label: 'hello', words: [] },
          { from: 'tag' as const, to: 'attacker' as const, label: 'IDS', words: s.impersonation.offeredOld === null ? [] : [{ name: 'IDS', value: s.impersonation.offeredOld }], note: 'old IDS' },
          { from: 'attacker' as const, to: 'tag' as const, label: 'A‖B‖C', words: [{ name: 'A', value: s.impersonation.sent.a }, { name: 'B', value: s.impersonation.sent.b }, { name: 'C', value: s.impersonation.sent.c }], note: 'the recording, replayed' },
        ]
      : [];
  return h(
    'li',
    { class: 'step-card', 'data-step': String(i + 1), 'data-outcome': s.session?.outcome ?? (s.impersonation?.reply.accepted ? 'replay-accepted' : 'replay-refused') },
    h('h3', {}, `${i + 1}. ${s.title}`),
    h('p', {}, h('strong', {}, label), s.session?.matched === 'old' ? ' (the reader matched the tag’s old IDS)' : ''),
    h('details', { class: 'disclosure' }, h('summary', {}, 'Messages on the air'), airLog(`a1-air-${i + 1}`, air, `The messages of step ${i + 1}`)),
    stateTable(`a1-state-${i + 1}`, s.tag, s.db, 'one', s.sync, `Tag and database entries after step ${i + 1}`),
    syncBadge(s.sync),
  );
}

/** Exhibit 03: Sun–Ting–Wang's first attack, all seven steps, on the real protocol. */
export function renderAttack1Panel(root: HTMLElement): void {
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'a1-run' }, 'Run the attack');
  const out = h('div', { id: 'a1-out', 'aria-live': 'polite' });
  function render(): void {
    const { tag, db } = newWorld(KAT.id, KAT.entry, 'one');
    const r = attackOne(tag, db, nonceSource(DEFAULT_BYTES), 2);
    const broke = r.replayAccepted && r.desynchronized;
    out.replaceChildren(
      h('ol', { class: 'step-list', id: 'a1-steps', role: 'list' }, ...r.steps.map(stepCard)),
      broke
        ? verdict('alarm', 'THE GENUINE TAG IS NEVER FOUND AGAIN — both IDS values it offers are unknown to the reader. No key was read; one recorded message was replayed.')
        : verdict('pass', 'THE TAG WAS FOUND AGAIN — the attack did not desynchronize it.'),
      rawData('a1-raw', 'Every step as data', plain({ recorded: r.recorded, replayAccepted: r.replayAccepted, later: r.later, steps: r.steps.map((s) => ({ title: s.title, outcome: s.session?.outcome ?? null, matched: s.session?.matched ?? null, abc: s.session?.abc ?? null, d: s.session?.d ?? null, replay: s.impersonation ? { sent: s.impersonation.sent, accepted: s.impersonation.reply.accepted } : null, tag: s.tag, db: s.db, synced: s.sync.synced })) })),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', broke ? 'desynchronized' : 'in-step');
  }
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'Attack 1: block one reply, replay one message',
      'Chien expected an attacker to block the tag’s reply D, and designed for it: the tag has updated, the reader has not, so the reader simply asks for the tag’s old IDS next time. Sun, Ting and Wang (2008) noticed that this safety net can be turned around.',
      'The attacker records A‖B‖C and blocks D. The next honest session runs on the tag’s old IDS, and the database — which keeps only one entry — moves on. Later, posing as a reader, the attacker asks for the old IDS again and replays the recording. The tag accepts it, because a genuine reader once sent it for that entry, and overwrites its next entry with one the database discarded.',
    ),
    h('div', { class: 'action-row' }, run),
    note('caveat', 'Each run draws fresh nonces with crypto.getRandomValues; the tag starts from the known-answer entry. The steps are Sun–Ting–Wang §3, in order.'),
    out,
    threatModel({
      attacker: 'Drops D once, records one A‖B‖C, and later poses as a reader.',
      access: 'The air between a reader and the tag; the tag’s radio interface.',
      trusted: 'The reader, its database (one entry, per Sun–Ting–Wang §2) and the protocol’s own checks.',
      success: 'Neither IDS the tag offers is found: the genuine tag is refused from then on.',
      notShown: 'A database that keeps two entries, which stops this attack: exhibit 05.',
    }),
  );
  render();
}
