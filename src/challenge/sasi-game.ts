/**
 * The Challenge: lock a genuine SASI tag out of its reader with a message it accepts.
 *
 * Each game provisions a fresh tag and database (48 random bytes: ID, IDS, K1, K2) and runs one
 * honest session (24 random bytes of reader nonces). oracle.listen() returns what an eavesdropper
 * heard of that session — or null in the exercise where nothing was overheard. oracle.send([A, B, C])
 * poses as a reader: it says "hello", claims not to know the tag's next IDS, receives the tag's old
 * IDS and sends A‖B‖C for it (Sun–Ting–Wang §3–§4). It returns whether the tag accepted.
 *
 * The program returns {"a", "b", "c"}. It wins when three things hold: the message is not the one
 * overheard (a fresh forgery, not a replay); the tag accepted it in this game; and a genuine reader
 * session afterwards (24 more random bytes) ends with the tag rejecting the reader.
 *
 * Exact best success: one-entry 1 and two-entry 1 (flip bit k of A and bit 95 of C, k at most 96
 * tries); no-transcript 0 for every practical purpose (the tag accepts A‖B‖C only if C matches
 * the 96-bit value the keys dictate, and nothing overheard narrows it).
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { sendToOldEntry } from '../channel/adversary';
import { runSession, type Database, type Tag } from '../proto/sasi';
import { newWorld } from '../proto/world';
import { BITS, fromBytes, hex, type Word } from '../proto/word';

export const EXERCISES = {
  'one-entry': { mode: 'one', heard: true, label: 'SASI, one database entry (Chien)' },
  'two-entry': { mode: 'two', heard: true, label: 'SASI, two database entries (Sun–Ting–Wang’s fix)' },
  'no-transcript': { mode: 'one', heard: false, label: 'SASI, nothing overheard' },
} as const satisfies Record<string, { mode: 'one' | 'two'; heard: boolean; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const SENDS = BITS;
export const GAME_BYTES = 96;

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const SEND_MESSAGE = 'send takes one list of three 24-digit hexadecimal strings: [A, B, C].';
export const BUDGET_MESSAGE = `No sends left: a game allows ${SENDS}.`;
export const LISTEN_MESSAGE = 'listen takes no arguments.';
export const RETURN_MESSAGE = 'Return {"a": A, "b": B, "c": C}: the forged message, three 24-digit hexadecimal strings.';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface ForgeAnswer {
  readonly a: string;
  readonly b: string;
  readonly c: string;
}

const HEX24 = /^[0-9a-f]{24}$/;
const isTriple = (v: unknown): v is [string, string, string] => Array.isArray(v) && v.length === 3 && v.every((x) => typeof x === 'string' && HEX24.test(x));
const key = (a: string, b: string, c: string): string => `${a}|${b}|${c}`;

export interface Setup {
  readonly tag: Tag;
  readonly db: Database;
  readonly heard: { ids: string; a: string; b: string; c: string; d: string };
  /** Reader nonces for the genuine session after the program returns. */
  readonly after: { n1: Word; n2: Word };
}

/** The game's world from its 96 random bytes: a provisioned tag, one honest session, the later nonces. */
export function setup(bytes: Uint8Array, mode: 'one' | 'two'): Setup {
  const w = (i: number): Word => fromBytes(bytes.subarray(12 * i, 12 * i + 12));
  const { tag, db } = newWorld(w(0), { ids: w(1), k1: w(2), k2: w(3) }, mode);
  const s = runSession(tag, db, { nonces: () => ({ n1: w(4), n2: w(5) }) });
  if (s.outcome !== 'authenticated' || !s.abc || s.d === null) throw new Error('The honest session failed.');
  return {
    tag,
    db,
    heard: { ids: hex(w(1)), a: hex(s.abc.a), b: hex(s.abc.b), c: hex(s.abc.c), d: hex(s.d) },
    after: { n1: w(6), n2: w(7) },
  };
}

export async function createSasiGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<ForgeAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const world = setup(bytes, ex.mode);
  const accepted = new Set<string>();
  const transcript: StudentQuery[] = [];
  let sends = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): ForgeAnswer => {
    checkOpen();
    const o = typeof raw === 'object' && raw !== null && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
    if (!o || Object.keys(o).sort().join() !== 'a,b,c' || ![o.a, o.b, o.c].every((x) => typeof x === 'string' && HEX24.test(x))) return fail(new TypeError(RETURN_MESSAGE));
    return { a: o.a as string, b: o.b as string, c: o.c as string };
  };
  return {
    oracles: Object.freeze({
      listen: async (argument: unknown) => {
        checkOpen();
        if (!(argument === undefined || (Array.isArray(argument) && argument.length === 0))) return fail(new TypeError(LISTEN_MESSAGE));
        transcript.push({ method: 'listen', input: '', output: ex.heard ? `IDS ${world.heard.ids}` : 'nothing overheard' });
        return (ex.heard ? { ...world.heard } : null) as unknown as WireValue;
      },
      send: async (argument: unknown) => {
        checkOpen();
        try {
          if (!isTriple(argument)) throw new TypeError(SEND_MESSAGE);
          if (sends >= SENDS) throw new RangeError(BUDGET_MESSAGE);
        } catch (error) {
          return fail(error);
        }
        sends++;
        const [a, b, c] = argument;
        const r = sendToOldEntry(world.tag, { a: BigInt(`0x${a}`), b: BigInt(`0x${b}`), c: BigInt(`0x${c}`) });
        if (r.reply.accepted) accepted.add(key(a, b, c));
        transcript.push({ method: 'send', input: `A ${a}`, output: r.reply.accepted ? 'accepted' : 'rejected' });
        return { accepted: r.reply.accepted, d: r.reply.accepted ? hex(r.reply.d) : null, sendsLeft: SENDS - sends } as unknown as WireValue;
      },
    }),
    parseResult,
    finish: async (answer: ForgeAnswer) => {
      const f = parseResult(answer);
      closed = true;
      const fresh = key(f.a, f.b, f.c) !== key(world.heard.a, world.heard.b, world.heard.c);
      const tookIt = accepted.has(key(f.a, f.b, f.c));
      const genuine = runSession(world.tag, world.db, { nonces: () => world.after });
      const lockedOut = genuine.outcome === 'tag-rejected';
      const won = fresh && tookIt && lockedOut;
      return {
        won,
        title: won ? 'Locked out: the genuine reader is rejected' : 'Not locked out',
        detail: won
          ? `The tag accepted your forged A‖B‖C, and the genuine reader's next session ended with the tag rejecting it — no key was read.`
          : !fresh
            ? 'That is the message you overheard: a replay, not a forgery. The tag stays in step with its reader.'
            : !tookIt
              ? 'The tag never accepted that message in this game.'
              : `The tag accepted it, but the genuine reader's next session ended "${genuine.outcome}".`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, sends, accepted: accepted.size, genuine: genuine.outcome },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
