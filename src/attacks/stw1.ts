/**
 * Sun, Ting and Wang's first desynchronization attack (§3): record A‖B‖C, block D, let one honest
 * session run on the tag's old IDS, then replay the recording to the tag's old entry.
 */
import { sendToOldEntry, type ImpersonationRecord, type Overheard } from '../channel/adversary';
import { runSession, syncReport, type Database, type SessionResult, type Tag, type TagState, type SyncReport } from '../proto/sasi';
import type { Word } from '../proto/word';

export interface Step {
  readonly title: string;
  readonly session: SessionResult | null;
  readonly impersonation: ImpersonationRecord | null;
  readonly tag: TagState;
  readonly db: ReturnType<Database['entries']>;
  readonly sync: SyncReport;
}

export interface AttackOneResult {
  readonly steps: Step[];
  readonly recorded: Overheard;
  readonly replayAccepted: boolean;
  /** Outcomes of the genuine sessions after the replay. */
  readonly later: SessionResult['outcome'][];
  readonly desynchronized: boolean;
}

export function attackOne(tag: Tag, db: Database, nonces: () => { n1: Word; n2: Word }, laterSessions = 2): AttackOneResult {
  const steps: Step[] = [];
  const snap = (title: string, session: SessionResult | null, impersonation: ImpersonationRecord | null): void => {
    const t = tag.state();
    steps.push({ title, session, impersonation, tag: t, db: db.entries(), sync: syncReport(t, db) });
  };
  snap('Honest session', runSession(tag, db, { nonces }), null);
  snap('Honest session', runSession(tag, db, { nonces }), null);
  const blocked = runSession(tag, db, { nonces, blockD: true });
  if (!blocked.abc) throw new Error('The recorded session sent no A‖B‖C.');
  const recorded: Overheard = blocked.abc;
  snap('The attacker records A‖B‖C and blocks D', blocked, null);
  snap('An honest session, on the tag’s old IDS', runSession(tag, db, { nonces }), null);
  const replay = sendToOldEntry(tag, recorded);
  snap('The attacker replays the recording to the tag’s old entry', null, replay);
  const later: SessionResult['outcome'][] = [];
  for (let i = 0; i < laterSessions; i++) {
    const s = runSession(tag, db, { nonces });
    later.push(s.outcome);
    snap('The genuine reader tries again', s, null);
  }
  return {
    steps,
    recorded,
    replayAccepted: replay.reply.accepted,
    later,
    desynchronized: later.every((o) => o !== 'authenticated'),
  };
}
