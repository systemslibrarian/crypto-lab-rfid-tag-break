/**
 * The exhibits' scenarios: a tag and its reader's database, an honest session the attacker
 * overhears, the attack, then the genuine reader trying again. The attack functions receive only
 * the tag's radio interface and overheard words; the scenario takes the snapshots the page shows.
 */
import { flipAttack, type FlipResult } from './stw2';
import type { Overheard } from '../channel/adversary';
import { runSession, syncReport, type Database, type SessionResult, type Tag, type TagState, type SyncReport } from '../proto/sasi';
import type { Word } from '../proto/word';

export interface AttackTwoResult {
  readonly eavesdropped: SessionResult;
  readonly heard: Overheard;
  /** Tag and database right after the overheard session (synchronized). */
  readonly before: { tag: TagState; db: ReturnType<Database['entries']>; sync: SyncReport };
  readonly flip: FlipResult;
  /** Tag and database after the tag accepted the forgery. */
  readonly after: { tag: TagState; db: ReturnType<Database['entries']>; sync: SyncReport };
  /** The genuine reader's sessions after the attack. */
  readonly later: SessionResult[];
  readonly lockedOut: boolean;
}

export function attackTwo(tag: Tag, db: Database, nonces: () => { n1: Word; n2: Word }, laterSessions = 3, budget = 96): AttackTwoResult {
  const eavesdropped = runSession(tag, db, { nonces });
  if (eavesdropped.outcome !== 'authenticated' || !eavesdropped.abc) throw new Error('The overheard session did not complete.');
  const heard = eavesdropped.abc;
  const t0 = tag.state();
  const before = { tag: t0, db: db.entries(), sync: syncReport(t0, db) };
  const flip = flipAttack(tag, heard, budget);
  const t1 = tag.state();
  const after = { tag: t1, db: db.entries(), sync: syncReport(t1, db) };
  const later: SessionResult[] = [];
  for (let i = 0; i < laterSessions; i++) later.push(runSession(tag, db, { nonces }));
  return { eavesdropped, heard, before, flip, after, later, lockedOut: later.every((s) => s.outcome === 'tag-rejected') };
}
