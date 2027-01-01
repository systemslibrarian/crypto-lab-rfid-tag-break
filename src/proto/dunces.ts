/**
 * YA-TRAP — G. Tsudik, "A Family of Dunces: Trivial RFID Identification and Authentication
 * Protocols", PET 2007, LNCS 4776, pp. 45–61, Fig. 2, implemented step by step.
 *
 * Teaching choices (stated on the page): HMAC is HMAC-SHA-256 (RFC 2104 over FIPS 180-4), truncated
 * to its first 12 bytes so replies are 96 bits like SASI's words; the tag's PRNG is the page's
 * crypto.getRandomValues. Encodings: a timestamp is an unsigned integer written as 8 bytes
 * big-endian; Hid = HMAC_K(Tt); Hauth = HMAC_K(Rt ‖ Rr), Rt and Rr 12 bytes each.
 */
import type { RandomBytes } from '../rng';
import { sha256Bytes, toHex } from './sha';

const BLOCK = 64;

/** HMAC-SHA-256 (RFC 2104): H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m)); keys over 64 bytes are hashed first. */
export function hmacSha256(key: Uint8Array, msg: Uint8Array): Uint8Array {
  const k = key.length > BLOCK ? sha256Bytes(key) : key;
  const pad = new Uint8Array(BLOCK);
  pad.set(k);
  const inner = new Uint8Array(BLOCK + msg.length);
  const outer = new Uint8Array(BLOCK + 32);
  for (let i = 0; i < BLOCK; i++) {
    inner[i] = pad[i] ^ 0x36;
    outer[i] = pad[i] ^ 0x5c;
  }
  inner.set(msg, BLOCK);
  outer.set(sha256Bytes(inner), BLOCK);
  return sha256Bytes(outer);
}

export const REPLY_BYTES = 12;
const mac = (key: Uint8Array, msg: Uint8Array): string => toHex(hmacSha256(key, msg).subarray(0, REPLY_BYTES));

/** A timestamp as 8 bytes, big-endian. */
export function timeBytes(t: number): Uint8Array {
  if (!Number.isSafeInteger(t) || t < 0) throw new RangeError('A timestamp is a non-negative whole number.');
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(t));
  return out;
}

export interface YaTrapReply {
  readonly hid: string;
  readonly rt: string;
  readonly hauth: string;
  /** What the tag did (for the page; not on the air): took the timestamp, or answered at random. */
  readonly branch: 'accepted' | 'random';
}

/** The tag: its key K_i, the last timestamp it accepted T_t, and the largest it will ever accept T_max. */
export class YaTrapTag {
  #key: Uint8Array;
  #tt: number;
  readonly tmax: number;
  readonly #bytes: RandomBytes;

  constructor(key: Uint8Array, t0: number, tmax: number, bytes: RandomBytes) {
    if (key.length !== 32) throw new TypeError('The tag key is 32 bytes.');
    this.#key = key.slice();
    this.#tt = t0;
    this.tmax = tmax;
    this.#bytes = bytes;
  }

  /** Steps [2]–[3] of Fig. 2. */
  respond(tr: number, rr: Uint8Array): YaTrapReply {
    if (rr.length !== REPLY_BYTES) throw new TypeError('Rr is 12 bytes.');
    const delta = tr - this.#tt; // [2.1]
    let hid: string;
    let branch: YaTrapReply['branch'];
    if (delta <= 0 || tr > this.tmax) {
      hid = toHex(this.#bytes(REPLY_BYTES)); // [2.2.1] a random value, indistinguishable from a real reply
      branch = 'random';
    } else {
      this.#tt = tr; // [2.3.1]
      hid = mac(this.#key, timeBytes(this.#tt)); // [2.3.2]
      branch = 'accepted';
    }
    const rt = this.#bytes(REPLY_BYTES); // [2.4]
    const msg = new Uint8Array(2 * REPLY_BYTES);
    msg.set(rt);
    msg.set(rr, REPLY_BYTES);
    return { hid, rt: toHex(rt), hauth: mac(this.#key, msg), branch }; // [2.5], [3]
  }

  /** For the page only: the tag's stored timestamp. */
  storedTime(): number {
    return this.#tt;
  }
}

export type ServerVerdict = 'TAG-VALID' | 'TAG-ID-ERROR' | 'TAG-AUTH-ERROR';

/** The back-end server: every tag's key; a hash table of HMAC_K(Tr) per timestamp. */
export class YaTrapServer {
  readonly #keys: Uint8Array[];
  constructor(keys: Uint8Array[]) {
    this.#keys = keys.map((k) => k.slice());
  }

  /** The hash table for one timestamp, computed once and shared by every lookup in that interval. */
  table(tr: number): Map<string, number> {
    return new Map(this.#keys.map((k, i) => [mac(k, timeBytes(tr)), i]));
  }

  /** Steps [4]–[6]: LOOKUP then verify Hauth. Returns the tag index when valid. */
  verify(tr: number, rr: Uint8Array, reply: { hid: string; rt: string; hauth: string }): { verdict: ServerVerdict; tag: number | null } {
    const s = this.table(tr).get(reply.hid);
    if (s === undefined) return { verdict: 'TAG-ID-ERROR', tag: null };
    return this.#authOk(s, rr, reply) ? { verdict: 'TAG-VALID', tag: s } : { verdict: 'TAG-AUTH-ERROR', tag: s };
  }

  /** Tsudik §2.4's fall-back for a tag whose T_t was pushed into the future: try Hauth under every key, O(n). */
  fallback(rr: Uint8Array, reply: { rt: string; hauth: string }): { tag: number | null; macs: number } {
    let macs = 0;
    for (let i = 0; i < this.#keys.length; i++) {
      macs++;
      if (this.#authOk(i, rr, reply)) return { tag: i, macs };
    }
    return { tag: null, macs };
  }

  #authOk(i: number, rr: Uint8Array, reply: { rt: string; hauth: string }): boolean {
    const msg = new Uint8Array(2 * REPLY_BYTES);
    msg.set(Uint8Array.from(reply.rt.match(/../g) ?? [], (x) => parseInt(x, 16)));
    msg.set(rr, REPLY_BYTES);
    return mac(this.#keys[i], msg) === reply.hauth;
  }
}

export interface DuncesRun {
  readonly label: string;
  readonly tr: number;
  readonly storedBefore: number;
  readonly storedAfter: number;
  readonly reply: YaTrapReply;
  readonly verdict: ServerVerdict;
  readonly fallback: { tag: number | null; macs: number } | null;
}

/**
 * The exhibit's scenario, all real: an honest read; a replayed old timestamp (the tag answers at
 * random); a rogue reader sending T_max (the DoS Tsudik names in §2.3); the genuine reader's next
 * read failing LOOKUP; and the O(n) fall-back on Hauth finding the tag anyway.
 */
export function duncesScenario(bytes: RandomBytes, tags = 8, target = 3): { runs: DuncesRun[]; tmax: number; keys: string[]; rrs: string[] } {
  const keys = Array.from({ length: tags }, () => bytes(32));
  const t0 = 1000;
  const tmax = 1_000_000;
  const tag = new YaTrapTag(keys[target], t0, tmax, bytes);
  const server = new YaTrapServer(keys);
  const runs: DuncesRun[] = [];
  const rrs: string[] = [];
  const read = (label: string, tr: number, genuine: boolean): void => {
    const rr = bytes(REPLY_BYTES);
    rrs.push(toHex(rr));
    const storedBefore = tag.storedTime();
    const reply = tag.respond(tr, rr);
    const v = genuine ? server.verify(tr, rr, reply) : { verdict: 'TAG-ID-ERROR' as ServerVerdict, tag: null };
    const fallback = genuine && v.verdict === 'TAG-ID-ERROR' ? server.fallback(rr, reply) : null;
    runs.push({ label, tr, storedBefore, storedAfter: tag.storedTime(), reply, verdict: v.verdict, fallback });
  };
  read('A genuine reader, current time', 1001, true);
  read('A replayed, older timestamp', 1001, true);
  read('A rogue reader sends the largest timestamp', tmax, false);
  read('The genuine reader, current time again', 1002, true);
  // The keys are printed for the page's raw data, so a reader (or a test) can recompute every HMAC.
  return { runs, tmax, keys: keys.map(toHex), rrs };
}
