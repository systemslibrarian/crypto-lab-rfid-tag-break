import { describe, expect, it } from 'vitest';
import { BUDGET_MESSAGE, CLOSED_MESSAGE, EXERCISES, GAME_BYTES, LISTEN_MESSAGE, RETURN_MESSAGE, SEND_MESSAGE, SENDS, createSasiGame, setup, type ExerciseId } from './sasi-game';
import { control, starter, worked } from './strategies';
import { readerMessage } from '../proto/sasi';
import { KAT } from '../proto/world';
import { hex, weight } from '../proto/word';

const fixed = (seed: number) => ({ randomBytes: (n: number) => Uint8Array.from({ length: n }, (_, i) => (seed * 37 + i * 11 + ((i * i) >> 3)) & 255) });
async function play(id: ExerciseId, strategy: typeof worked, seed: number): Promise<boolean> {
  const game = await createSasiGame(id, fixed(seed));
  return (await game.finish(await strategy(game.oracles as never))).won;
}
/** 96 bytes whose first 72 reproduce the brief's KAT world and honest session. */
const katBytes = (): Uint8Array => {
  const out = new Uint8Array(GAME_BYTES);
  [KAT.id, KAT.entry.ids, KAT.entry.k1, KAT.entry.k2, KAT.n1, KAT.n2].forEach((w, i) => out.set(Buffer.from(hex(w), 'hex'), 12 * i));
  out.fill(7, 72);
  return out;
};

describe('The RFID Tag Break Challenge', () => {
  it('the worked program wins exactly as predicted: one-entry 1, two-entry 1, no-transcript 0', async () => {
    const expected: Record<ExerciseId, boolean> = { 'one-entry': true, 'two-entry': true, 'no-transcript': false };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const seed of [1, 2, 3]) expect(await play(id, worked, seed), `${id} ${seed}`).toBe(expected[id]);
  });

  it('the control (replay the overheard message) and the starter (flip A only) never win', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      expect(await play(id, control, 4), id).toBe(false);
      expect(await play(id, starter, 4), id).toBe(false);
    }
  });

  it('the KAT world: listen returns the brief’s A, B, C; the accepted send is the 59th, k = 58; the reader is then rejected', async () => {
    const game = await createSasiGame('one-entry', { randomBytes: () => katBytes() });
    const heard = (await game.oracles.listen(undefined as never)) as Record<string, string>;
    const m = readerMessage(KAT.entry, KAT.n1, KAT.n2);
    expect(heard).toEqual({ ids: hex(KAT.entry.ids), a: hex(m.a), b: hex(m.b), c: hex(m.c), d: 'ede3b8b8d75e3c169101e201' });
    let sends = 0;
    const counted = { listen: async () => heard, send: async (msg: string[]) => { sends++; return game.oracles.send(msg as never); } };
    const answer = await worked(counted);
    expect(sends).toBe(59);
    expect((95 - weight(KAT.entry.k2)) % 96).toBe(58);
    expect(BigInt(`0x${answer.a}`) ^ m.a).toBe(1n << 58n);
    const result = await game.finish(answer);
    expect(result.won).toBe(true);
    expect(result.record).toMatchObject({ construction: 'one-entry', sends: 59, accepted: 1, genuine: 'tag-rejected' });
  });

  it('the win needs all three: a fresh message, accepted by the tag in this game, and the reader locked out', async () => {
    // Accepted but not fresh (the control): not a win.
    const g1 = await createSasiGame('one-entry', fixed(5));
    const r1 = await g1.finish(await control(g1.oracles as never));
    expect(r1.won).toBe(false);
    expect(r1.detail).toContain('replay');
    // A correct forgery that was never sent: not accepted in this game, so not a win.
    const g2 = await createSasiGame('one-entry', fixed(5));
    const heard = (await g2.oracles.listen([] as never)) as Record<string, string>;
    const sim = await createSasiGame('one-entry', fixed(5));
    const forged = await worked(sim.oracles as never);
    const r2 = await g2.finish(forged);
    expect(r2.won).toBe(false);
    expect(r2.detail).toContain('never accepted');
    expect(heard.a).not.toBe(forged.a);
    // Forged, sent and accepted, then undone by replaying the overheard message: the reader is not locked out.
    const g3 = await createSasiGame('one-entry', fixed(5));
    const f3 = await worked(g3.oracles as never);
    const h3 = (await g3.oracles.listen([] as never)) as Record<string, string>;
    await g3.oracles.send([h3.a, h3.b, h3.c] as never);
    const r3 = await g3.finish(f3);
    expect(r3.won).toBe(false);
    expect(r3.record).toMatchObject({ genuine: 'authenticated' });
  });

  it('the setup: an honest session happened, so the tag’s old entry is the overheard one; in no-transcript listen returns null', async () => {
    const s = setup(fixed(6).randomBytes(GAME_BYTES), 'one');
    expect(s.tag.state().old?.ids.toString(16).padStart(24, '0')).toBe(s.heard.ids);
    expect(s.tag.state().next).toEqual(s.db.entries().current);
    const g = await createSasiGame('no-transcript', fixed(6));
    expect(await g.oracles.listen(undefined as never)).toBeNull();
    const two = setup(fixed(6).randomBytes(GAME_BYTES), 'two');
    expect(two.db.mode).toBe('two');
  });

  it('FAIL-CLOSED: bad sends, too many sends, arguments to listen, a malformed answer, sticky failure, a closed game', async () => {
    for (const bad of [0, 'x', [], ['0'.repeat(24)], ['0'.repeat(24), '0'.repeat(24), '0'.repeat(23)], ['0'.repeat(24), '0'.repeat(24), 'G'.repeat(24)], ['A'.repeat(24), '0'.repeat(24), '0'.repeat(24)], { a: 1 }]) {
      const g = await createSasiGame('one-entry', fixed(1));
      await expect(g.oracles.send(bad as never)).rejects.toThrow(SEND_MESSAGE);
      await expect(g.oracles.listen(undefined as never)).rejects.toThrow(SEND_MESSAGE);
    }
    const g = await createSasiGame('one-entry', fixed(1));
    const zero = ['0'.repeat(24), '0'.repeat(24), '0'.repeat(24)];
    for (let i = 0; i < SENDS; i++) await g.oracles.send(zero as never);
    await expect(g.oracles.send(zero as never)).rejects.toThrow(BUDGET_MESSAGE);
    const l = await createSasiGame('one-entry', fixed(1));
    await expect(l.oracles.listen([1] as never)).rejects.toThrow(LISTEN_MESSAGE);
    for (const bad of [{ a: '0'.repeat(24), b: '0'.repeat(24) }, { a: '0'.repeat(24), b: '0'.repeat(24), c: 5 }, { a: 'x', b: '0'.repeat(24), c: '0'.repeat(24) }, { a: '0'.repeat(24), b: '0'.repeat(24), c: '0'.repeat(24), d: '0'.repeat(24) }, null, 'abc', [1, 2, 3]]) {
      const b = await createSasiGame('one-entry', fixed(1));
      await expect(b.finish(bad as never)).rejects.toThrow(RETURN_MESSAGE);
    }
    const done = await createSasiGame('one-entry', fixed(1));
    await done.finish({ a: '0'.repeat(24), b: '0'.repeat(24), c: '0'.repeat(24) });
    await expect(done.oracles.send(zero as never)).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws exactly 96 random bytes per game and refuses a bad random source', async () => {
    let calls = 0;
    await createSasiGame('one-entry', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return fixed(2).randomBytes(n); } });
    expect(calls).toBe(1);
    expect(GAME_BYTES).toBe(96);
    await expect(createSasiGame('one-entry', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
  });
});
