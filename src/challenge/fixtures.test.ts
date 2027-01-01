/**
 * Shared browser/Python fixtures: games the page played — the 96 random bytes, what listen()
 * returned, the worked program's answer and outcome, the control's outcome — and the KAT session.
 * The Python kit's separately written SASI replays the same bytes and must reproduce every message
 * and every outcome.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, GAME_BYTES, createSasiGame, type ExerciseId } from './sasi-game';
import { control, worked } from './strategies';
import { readerMessage, dOf } from '../proto/sasi';
import { KAT } from '../proto/world';
import { hex } from '../proto/word';

const FILE = resolve('python/fixtures/cases.json');
const toHex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createSasiGame(id, { randomBytes: () => bytes });
  let heard: unknown = null;
  let sends = 0;
  const oracle = {
    listen: async () => (heard = await game.oracles.listen(undefined as never)),
    send: async (m: string[]) => { sends++; return game.oracles.send(m as never); },
  };
  const answer = await strategy(oracle);
  return { heard, sends, answer, won: (await game.finish(answer)).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: real games, what listen returned, the answers and outcomes, and the KAT session', async () => {
    const m = readerMessage(KAT.entry, KAT.n1, KAT.n2);
    const kat = {
      id: hex(KAT.id), ids: hex(KAT.entry.ids), k1: hex(KAT.entry.k1), k2: hex(KAT.entry.k2), n1: hex(KAT.n1), n2: hex(KAT.n2),
      a: hex(m.a), b: hex(m.b), c: hex(m.c), d: hex(dOf(KAT.id, KAT.entry, m.k1b, m.k2b)),
    };
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          const bytes = Uint8Array.from({ length: GAME_BYTES }, (_, i) => (s * 101 + i * 29 + id.length * 7 + ((i * i) >> 2)) & 255);
          cases.push({ exercise: id, bytes: toHex(bytes), worked: await record(id, worked, bytes), control: await record(id, control, bytes) });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ kat, cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { kat: typeof kat; cases: { exercise: ExerciseId; bytes: string; worked: { heard: unknown; won: boolean; sends: number }; control: { won: boolean } }[] };
    expect(data.kat).toEqual(kat);
    expect(data.kat.d).toBe('ede3b8b8d75e3c169101e201');
    expect(data.cases).toHaveLength(6);
    for (const c of data.cases) {
      const replay = await record(c.exercise, worked, Uint8Array.from(Buffer.from(c.bytes, 'hex')));
      expect(replay.heard, c.exercise).toEqual(c.worked.heard);
      expect(replay.won).toBe(c.worked.won);
      expect(c.control.won).toBe(false);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([true, true, true, true, false, false]);
    expect(data.cases.map((c) => c.worked.sends).every((n) => n <= 96)).toBe(true);
  });
});
