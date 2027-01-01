/**
 * YA-TRAP (Tsudik, Fig. 2) and the HMAC-SHA-256 under it. SHA-256 and HMAC are checked against
 * RFC 4231's published multi-block vectors and against node:crypto; YA-TRAP against Fig. 2's rules.
 */
import { createHash, createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { YaTrapServer, YaTrapTag, duncesScenario, hmacSha256, timeBytes } from './dunces';
import { sha256Bytes, toHex } from './sha';
import { seededBytes } from '../testing/seeded';

const ascii = (s: string): Uint8Array => new TextEncoder().encode(s);

describe('SHA-256 and HMAC-SHA-256 (the hash under YA-TRAP and the labels)', () => {
  it('SHA-256 of multi-block messages matches FIPS 180-4’s two-block vector and node:crypto', () => {
    expect(toHex(sha256Bytes(ascii('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')))).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    for (const n of [0, 55, 56, 63, 64, 65, 119, 120, 200]) {
      const m = Uint8Array.from({ length: n }, (_, i) => (i * 7 + 3) & 255);
      expect(toHex(sha256Bytes(m))).toBe(createHash('sha256').update(m).digest('hex'));
    }
  });

  it('HMAC-SHA-256: RFC 4231 test cases 6 and 7 (131-byte key, hashed first; case 7 has a 152-byte message)', () => {
    const key = new Uint8Array(131).fill(0xaa);
    expect(toHex(hmacSha256(key, ascii('Test Using Larger Than Block-Size Key - Hash Key First')))).toBe('60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54');
    expect(toHex(hmacSha256(key, ascii('This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.')))).toBe('9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2');
    for (const [k, m] of [[32, 8], [64, 100], [65, 24]]) {
      const kk = Uint8Array.from({ length: k }, (_, i) => i);
      const mm = Uint8Array.from({ length: m }, (_, i) => 255 - i);
      expect(toHex(hmacSha256(kk, mm))).toBe(createHmac('sha256', kk).update(mm).digest('hex'));
    }
  });
});

describe('YA-TRAP, Tsudik Fig. 2', () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const rr = new Uint8Array(12).fill(9);

  it('a fresh timestamp: the tag stores it and replies Hid = HMAC_K(Tt) and Hauth = HMAC_K(Rt ‖ Rr), truncated to 12 bytes', () => {
    const tag = new YaTrapTag(key, 100, 1000, seededBytes(1));
    const r = tag.respond(101, rr);
    expect(r.branch).toBe('accepted');
    expect(tag.storedTime()).toBe(101);
    expect(r.hid).toBe(createHmac('sha256', key).update(timeBytes(101)).digest('hex').slice(0, 24));
    const rt = Buffer.from(r.rt, 'hex');
    expect(r.hauth).toBe(createHmac('sha256', key).update(Buffer.concat([rt, Buffer.from(rr)])).digest('hex').slice(0, 24));
    expect(Array.from(timeBytes(258))).toEqual([0, 0, 0, 0, 0, 0, 1, 2]);
  });

  it('FAIL-CLOSED: a timestamp not after Tt, or above Tmax, gets a random Hid and leaves Tt alone', () => {
    const tag = new YaTrapTag(key, 100, 1000, seededBytes(2));
    for (const tr of [100, 99, 0, 1001]) {
      const r = tag.respond(tr, rr);
      expect(r.branch).toBe('random');
      expect(tag.storedTime()).toBe(100);
      expect(r.hid).not.toBe(createHmac('sha256', key).update(timeBytes(tr)).digest('hex').slice(0, 24));
    }
    expect(() => new YaTrapTag(new Uint8Array(3), 0, 1, seededBytes(1))).toThrow('32 bytes');
    expect(() => tag.respond(101, new Uint8Array(3))).toThrow('12 bytes');
  });

  it('the scenario: valid; an old timestamp unrecognized; Tmax pushes Tt to the end; LOOKUP then fails and the O(n) Hauth fall-back finds the tag', () => {
    const { runs, tmax } = duncesScenario(seededBytes(3), 8, 3);
    expect(runs.map((r) => r.reply.branch)).toEqual(['accepted', 'random', 'accepted', 'random']);
    expect(runs.map((r) => r.verdict)).toEqual(['TAG-VALID', 'TAG-ID-ERROR', 'TAG-ID-ERROR', 'TAG-ID-ERROR']);
    expect(runs[2].storedAfter).toBe(tmax);
    expect(runs[3].storedAfter).toBe(tmax);
    expect(runs[3].fallback).toEqual({ tag: 3, macs: 4 });
    expect(runs[1].fallback?.tag).toBe(3); // Hauth still authenticates a tag that answered at random
  });

  it('the server’s table: one HMAC per tag per timestamp, and a wrong Hauth is TAG-AUTH-ERROR', () => {
    const bytes = seededBytes(4);
    const keys = [bytes(32), bytes(32), key];
    const server = new YaTrapServer(keys);
    expect(server.table(500).size).toBe(3);
    const tag = new YaTrapTag(key, 1, 10_000, bytes);
    const r = tag.respond(500, rr);
    expect(server.verify(500, rr, r)).toEqual({ verdict: 'TAG-VALID', tag: 2 });
    expect(server.verify(500, rr, { ...r, hauth: '0'.repeat(24) })).toEqual({ verdict: 'TAG-AUTH-ERROR', tag: 2 });
    expect(server.verify(501, rr, r).verdict).toBe('TAG-ID-ERROR');
  });
});
