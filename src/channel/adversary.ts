/**
 * The attacker of Sun, Ting and Wang: it can record, drop, replay or modify what travels between a
 * reader and a tag, and it can pose as a reader. It is handed only a TagRadio (the tag's air
 * interface) and words it overheard. It has no way to read the tag's or the database's state
 * (invariant 3): nothing in this file imports Tag or Database.
 */
import type { TagRadio, TagReply } from '../proto/sasi';
import { checkWord, type Word } from '../proto/word';

export interface Overheard {
  readonly a: Word;
  readonly b: Word;
  readonly c: Word;
}

export interface ImpersonationRecord {
  readonly offeredNext: Word;
  readonly offeredOld: Word | null;
  readonly sent: Overheard;
  readonly reply: TagReply;
}

/**
 * Pose as a reader that "cannot find" the tag's next IDS, so the tag answers with its old IDS, then
 * send A‖B‖C for that old entry (Sun–Ting–Wang §3 and §4).
 */
export function sendToOldEntry(radio: TagRadio, msg: Overheard): ImpersonationRecord {
  checkWord(msg.a);
  checkWord(msg.b);
  checkWord(msg.c);
  const offeredNext = radio.hello();
  const offeredOld = radio.helloAgain();
  const reply = radio.receive(msg.a, msg.b, msg.c);
  return { offeredNext, offeredOld, sent: { ...msg }, reply };
}
