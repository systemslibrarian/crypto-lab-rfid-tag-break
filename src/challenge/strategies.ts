/**
 * The worked program, the control and the starter, written once in TypeScript so the unit tests and
 * the shared fixtures run exactly what python/solutions/*.py and python/starters/server.py do.
 */
type Heard = { ids: string; a: string; b: string; c: string; d: string } | null;
type Oracle = { listen(): Promise<unknown>; send(msg: string[]): Promise<unknown> };
const h24 = (x: bigint): string => x.toString(16).padStart(24, '0');
const ZERO = { a: '0'.repeat(24), b: '0'.repeat(24), c: '0'.repeat(24) };

/** Sun–Ting–Wang §4: flip bit k of A and bit 95 of C, k = 0, 1, …, until the tag accepts. */
export async function worked(oracle: Oracle): Promise<{ a: string; b: string; c: string }> {
  const heard = (await oracle.listen()) as Heard;
  if (heard === null) return ZERO;
  const a = BigInt(`0x${heard.a}`), b = BigInt(`0x${heard.b}`), c = BigInt(`0x${heard.c}`);
  for (let k = 0; k < 96; k++) {
    const msg = [h24(a ^ (1n << BigInt(k))), h24(b), h24(c ^ (1n << 95n))];
    if (((await oracle.send(msg)) as { accepted: boolean }).accepted) return { a: msg[0], b: msg[1], c: msg[2] };
  }
  return ZERO;
}

/** Control: replay the overheard message unchanged. The tag accepts it, and nothing goes out of step. */
export async function control(oracle: Oracle): Promise<{ a: string; b: string; c: string }> {
  const heard = (await oracle.listen()) as Heard;
  if (heard === null) return ZERO;
  await oracle.send([heard.a, heard.b, heard.c]);
  return { a: heard.a, b: heard.b, c: heard.c };
}

/** The starter: flip one bit of A and leave C alone. */
export async function starter(oracle: Oracle): Promise<{ a: string; b: string; c: string }> {
  const heard = (await oracle.listen()) as Heard;
  if (heard === null) return ZERO;
  const a = h24(BigInt(`0x${heard.a}`) ^ 1n);
  await oracle.send([a, heard.b, heard.c]);
  return { a, b: heard.b, c: heard.c };
}
