# RFID Tag Break

**SASI · Sun–Ting–Wang desynchronization · old/next state**

Browser-based RFID authentication attacks — Chien’s SASI ultralightweight protocol run honestly beside the two Sun–Ting–Wang desynchronization attacks, with every 96-bit message on the air shown, the tag’s old and next key entries and the database entry compared after each run, and a genuine tag locked out without any key being recovered

## What It Is

An RFID tag too cheap for a block cipher still has to prove who it is. "Ultralightweight" protocols answered with nothing but XOR, OR, addition mod 2^96 and rotation. **SASI** (H.-Y. Chien, IEEE TDSC 2007) is the best known of them: a reader and a tag prove to each other that they share two 96-bit keys, the tag hides behind a pseudonym (IDS) that changes every session, and to survive a lost message the tag keeps two entries — its old one and its next one.

This lab runs SASI exactly as Chien's Fig. 1 specifies, on real 96-bit words (BigInt), with Rot(x, y) as a left rotation by the Hamming weight of y — the reading Sun, Ting and Wang confirmed with the author. Tag, reader database and attacker are separate objects; the attacker only ever gets the tag's radio interface and what it overheard. Then it breaks SASI the way the literature did:

- **Sun, Ting and Wang's two desynchronization attacks** (IEEE TDSC 2011): replay one recorded message, or flip two bits of one overheard message, and a genuine tag is refused by its reader for good. No key is recovered.
- **Phan's traceability attack** (IEEE TDSC 2009): a passive eavesdropper reads the last bit of the tag's fixed ID from LSB(C) ⊕ LSB(D), three times in four — SASI's anonymity claim broken by listening alone.
- **Tsudik's YA-TRAP** (PET 2007), the "Dunces" contrast: a hash-based protocol whose key never changes, so it has no SASI-style evolving keys or pseudonyms to knock out of step. It still keeps state: the tag stores the last timestamp it accepted, and a rogue reader can push that far into the future. Tsudik calls such a tag "de-synchronized"; it is YA-TRAP's own availability limit, the denial of service its designer names.

What is real: every protocol computation, both sides of every check, every attack, HMAC-SHA-256 for YA-TRAP. What is simulated: the radio, the chips and the reader's database. **Not production software — a teaching demo of broken research protocols.**

## Exhibits

1. **Cheap tags** — the four operations on real 96-bit words, and why a rotation moves a flipped bit without spreading it.
2. **SASI, run honestly** — every message on the air, the reader's and the tag's computations side by side, the tag's old/next entries beside the database; replace C to watch the tag refuse it.
3. **Attack 1: replay** — block D, let one honest session run on the old IDS, replay: neither IDS the tag offers is found again.
4. **Attack 2: flip two bits** — one try at a time: flip bit k of A and the top bit of C; the tag accepts at k = (95 − w(K2)) mod 96 and then rejects the genuine reader. The §4.1d negative-claim fixture.
5. **Two database entries** — both attacks against both databases: two entries stop attack 1, not attack 2.
6. **Tracing a tag** — Phan's attack bit by bit, then the Juels–Weis game played hundreds of times with a Wilson interval.
7. **A contrast: the Dunces** — YA-TRAP's four reads, the future-timestamp denial of service, the O(n) fall-back, and a SASI/YA-TRAP property table.
8. **Challenge** — `def forge(oracle) -> dict:` in Python: make a genuine tag accept a forged message and lock its reader out.

## When to Use It

- To see why an authentication protocol can fail without any key being broken: availability and synchronization are security properties too.
- To see how a "safety net" (the tag's old entry) becomes the attack surface.
- To see why bitwise operations without a nonlinear mixing step leak: one input bit moves to one output bit.
- **Do NOT** use SASI, or any protocol on this page, to authenticate anything. Every one is broken here on purpose.
- **Do NOT** read this as a lesson about all RFID: the physical layer, skimming range and distance bounding are out of scope (see the Distance Bounding lab).
- **Do NOT** read this as a test of real library tags or any deployed RFID system: SASI is a simulated research protocol with no known deployment, and whether a deployed tag authenticates, and how, depends on the product and the deployment. The gate counts quoted (500 to 5,000 per tag, 250 to 3,000 for security) are the cited papers' estimates for tags of their time, not a hardware limit. Lightweight ciphers measured side by side are in the Lightweight Bench lab.
- **Do NOT** read the tracing interval as a proof: it estimates this experiment's rate, assuming the games are independent trials under the simulator's sampling.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-rfid-tag-break/

Run honest sessions, lock a tag out in two ways, trace a tag that hides its name, and write your own attack in Python — all in the browser, no install.

## What Can Go Wrong

Ultralightweight protocols were proposed for tags with very tight gate and power budgets, using only XOR, OR and rotations. Their weakness is often not a cracked key but lost synchronisation: block one message and the tag and reader stop agreeing on the secret. In SASI, a single flipped bit of n1 moves to exactly one bit of K̄2, and a carry out of bit 95 is discarded — so a forgery passes the tag's own check.

## Real-World Usage

- Chien (2007) proposed SASI for low-cost tags with 250 to 3,000 gates available for security; Molnar and Wagner (2004) describe item-level library RFID deployments whose tags used static identifiers.
- Sun, Ting and Wang (ePrint 2008, IEEE TDSC 2011), Phan (IEEE TDSC 2009) and D'Arco and De Santis (IEEE TDSC 2011) broke SASI's desynchronization resistance, untraceability and secrecy in turn. This lab knows of no deployment of SASI and claims none.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-rfid-tag-break/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 45 tests in 7 files** — the brief's initial words against node:crypto's SHA-256; Rot by Hamming weight, rotations by 0 and 96, + and − wrapping; every word that is not 96 bits refused; the honest-run KAT (A, B, C, D, next entry) on both sides; the tag's recovery of n1 and n2; 1,000 seeded honest sessions in step; Ĉ ≠ C, a missing hello, an unknown tag and a bad D each failing closed; attack 1 with one and two database entries; attack 2 at k = 58 with only bit 95 of K2 changed, with two entries, and on 200 random tags at k = (95 − w(K2)) mod 96; a flip without C never accepted, a replay accepted but harmless; invariant 3; Phan's identity over 2,000 sessions and the majority model; SHA-256 and HMAC-SHA-256 against FIPS 180-4, RFC 4231 cases 6 and 7 and node:crypto; YA-TRAP step by step; the Challenge game, its fixtures and every fail-closed path; the Further reading data; the cryptographic RNG default.
- **Native Python kit: 15 tests** — a second SASI reproducing the KAT and attack 2 at k = 58 by hand, six of the page's games replayed from the same bytes to the same messages and outcomes, the worked program, control and starter, an oracle that offers `listen` and `send` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command. Passes on Python 3.13 and 3.14.
- **Claims suite (Playwright): 24 tests** — nine displayed-claim tests that re-derive the page from the evidence each exhibit publishes with a SASI written inside the test (the KAT session, every step of attack 1, every try of attack 2, the two-entry grid, Phan's bits and the Wilson interval, YA-TRAP's HMACs with node:crypto, the §4.1d fixture, and the 2027-01-01 review's YA-TRAP timestamp state, scope note and interval note), the Further reading placement test, and fourteen Challenge tests (exact success 1, 1, 0 over 10 games each, fail-closed calls and answers, lifecycle, timeout, runtime failure, share links, redirects and lazy assets, and the Challenge's own accessibility states).
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 37 of 37 killed** — 24 in `scripts/mutate.mjs` (`mutations/observed.json`: modular Rot, updating before the C check, updating without D, + as XOR, an IDS-only desync detector, the brief's D formula, a wrong n2, one-entry and two-entry database faults, the wrong bit of C, no second probe, Phan's guess on the wrong bit, YA-TRAP's equal timestamp and HMAC pad, a shifted display, a receive with no hello, a wrong interval, both §4.1d bites, the accessibility-gate bite, and three from the 2027-01-01 review: the YA-TRAP verdict reverted to “no shared state”, the scope note dropped, the interval note's game count off by one) and 13 in `mutations/check-student-challenge.mjs` (`docs/evidence/student-challenge-mutations.json`).
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.

### Known-answer values

From docs/brief.md (initial words = first 12 bytes of SHA-256 of "sasi ID", "sasi IDS", "sasi K1", "sasi K2", "sasi n1", "sasi n2"):

| Value | 96 bits |
|---|---|
| A | `288b9dff3c8adf6e9892c519` |
| B | `a86c6c6a0110b80bdd1447dd` |
| C | `8d923ed12078f4dd5cd30c98` |
| D | `ede3b8b8d75e3c169101e201` (corrected from the brief: Fig. 1's OR term uses K2, not K̄2) |
| IDS_next / K1_next / K2_next | `c4ad16dde6718bfd73424b9f` / `97642f2ce1759ad45ccbc27b` / `3500ed5b68c9cca1d34b10c1` |
| Attack 2 on that entry | accepted at k = 58 = (95 − 37) mod 96; tag's next K2 `b500ed5b68c9cca1d34b10c1` (bit 95 only) |

Encodings: every word is an unsigned 96-bit integer, printed and parsed as exactly 24 lowercase hex digits, big-endian; bit 95 is the most significant. Anything else is refused as "not 96 bits". YA-TRAP: timestamps as 8-byte big-endian integers, Hid = HMAC-SHA-256_K(Tt) and Hauth = HMAC-SHA-256_K(Rt ‖ Rr), each truncated to 12 bytes.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> No key was recovered and no message was forged by guessing a secret. Replaying one old message, or flipping two bits, was enough to make a genuine tag fail from then on — availability was the property that broke.

Evidence fixture (exhibit 04, after attack 2): every message the tag accepted passed its own check Ĉ = C ✓, the IDS the tag offers first is found in the database ✓, tag and database agree on the next IDS ✓ and K1 ✓, every message sent was the overheard one with two bits flipped ✓ — and every later session ends "tag rejected": **NOTHING DECRYPTED — AND THE TAG LOCKED OUT**.

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md), copied verbatim. Corrections (the formula and KAT for D; Tsudik's venue) and every build decision are in [docs/decisions.md](docs/decisions.md); the outside review of 2027-01-01 and what changed are in [docs/review-2027-01-01.md](docs/review-2027-01-01.md); source checks in [docs/accuracy-findings.md](docs/accuracy-findings.md) and [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread except student Python, which runs in a worker. A SASI session is a handful of 96-bit BigInt operations; attack 2 needs at most 96 tries. The tracing experiment plays up to 5,000 games in chunks with a 20-second budget; a run that does not finish is reported as not finished, never as a result.

## Non-goals

The physical layer, skimming and read range, and distance bounding; SASI with the "modular rotation" reading of Rot; SASI+ and the later ultralightweight variants, which are different protocols; D'Arco and De Santis's identity and full-disclosure attacks (cited, not built).

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Tags without a cipher.** David Molnar and David Wagner, “Privacy and Security in Library RFID: Issues, Practices, and Architectures,” Proceedings of the 11th ACM Conference on Computer and Communications Security (CCS 2004), pp. 210–219. [doi:10.1145/1030083.1030112](https://doi.org/10.1145/1030083.1030112). Cheap tags: Why tags are so constrained: the estimates of a few thousand gates in a whole tag, the expectation that little beyond XOR and comparisons fits, and why item-level library tagging makes tracking a patron a real harm. Tracing a tag: What tracking means for a library: a static identifier lets anyone with a reader follow a book and the person carrying it, or recognise a book on a list.
- **The protocol.** Hung-Yu Chien, “SASI: A New Ultralightweight RFID Authentication Protocol Providing Strong Authentication and Strong Integrity,” IEEE Transactions on Dependable and Secure Computing 4(4), 2007, pp. 337–340. [doi:10.1109/TDSC.2007.70226](https://doi.org/10.1109/TDSC.2007.70226). Cheap tags: Chien’s gate budget for security on a low-cost tag and his four classes of RFID protocol, ending in the ultralightweight class that uses only bitwise operations and addition. SASI, run honestly: Fig. 1 is the protocol run here: the A, B, C and D equations, the tag’s two entries, the reader probing a second time for the old IDS, and the update of IDS, K1 and K2 after both checks pass. Challenge: The protocol the game runs, with every check it specifies, so that being accepted by the tag is a real event and not a simulated one.
- **The two desynchronization attacks.** Hung-Min Sun, Wei-Chih Ting and King-Hang Wang, “On the Security of Chien’s Ultralightweight RFID Authentication Protocol,” IEEE Transactions on Dependable and Secure Computing 8(2), 2011, pp. 315–317. An earlier version is IACR ePrint 2008/083. [doi:10.1109/TDSC.2009.26](https://doi.org/10.1109/TDSC.2009.26). Attack 1: replay: Section 3: record A‖B‖C, block D, let one honest session run on the old IDS, then replay to the tag’s old entry. Section 2 states the two facts the attack needs: the rotation by Hamming weight, and a database that discards old values. Attack 2: flip two bits: Section 4: flip bit k of A and the most significant bit of C; for one k the tag accepts, within 96 tries, and then rejects the genuine reader because its next K2 differs. Two database entries: Section 5: keeping two copies in the database stops the first attack, because the old IDS can still be found, but not the second, because the tag’s next IDS matches while its K2 does not. Challenge: The attack the worked program runs: one overheard session, then at most 96 sends that each flip one bit of A and the top bit of C, until the tag accepts and the reader is locked out.
- **From lockout to full disclosure.** P. D’Arco and A. De Santis, “On Ultralightweight RFID Authentication Protocols,” IEEE Transactions on Dependable and Secure Computing 8(4), 2011, pp. 548–563. [doi:10.1109/TDSC.2010.75](https://doi.org/10.1109/TDSC.2010.75). Attack 2: flip two bits: The same weakness pushed further: an accepted flip reveals the rotation amount, adding 2^95 to C covers both signs at once, and the replies to many such flips disclose the identity and then every secret of the tag.
- **Tracing an anonymous tag.** R. C.-W. Phan, “Cryptanalysis of a New Ultralightweight RFID Authentication Protocol—SASI,” IEEE Transactions on Dependable and Secure Computing 6(4), 2009, pp. 316–320. [doi:10.1109/TDSC.2008.33](https://doi.org/10.1109/TDSC.2008.33). Tracing a tag: Section 4: in the Juels–Weis untraceability game a passive eavesdropper guesses the last bit of the static ID as the XOR of the last bits of C and D, and is right with probability three in four.
- **The contrast.** Gene Tsudik, “A Family of Dunces: Trivial RFID Identification and Authentication Protocols,” Privacy Enhancing Technologies (PET 2007), LNCS 4776, Springer, 2007, pp. 45–61. [doi:10.1007/978-3-540-75551-7_4](https://doi.org/10.1007/978-3-540-75551-7_4). A contrast: the Dunces: Fig. 2 is YA-TRAP as run here: a reader timestamp, a keyed hash of it if it is newer than the one stored, a random reply if not, and a second keyed hash over two nonces. Section 2.3 names the future-timestamp denial of service, and section 2.4 the slower fall-back that still identifies the tag.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Noisy Parity](https://systemslibrarian.github.io/crypto-lab-noisy-parity/)
- [Distance Bounding](https://systemslibrarian.github.io/crypto-lab-distance-bounding/)
- [Lightweight Bench](https://systemslibrarian.github.io/crypto-lab-lightweight-bench/)
- [Passport Key](https://systemslibrarian.github.io/crypto-lab-passport-key/)
- [Patron Shield](https://systemslibrarian.github.io/crypto-lab-patron-shield/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You are the attacker on the radio; your Python `forge(oracle)` may call `oracle.listen()` for one overheard honest session and, at most 96 times, `oracle.send([A, B, C])` to the tag's old entry. It returns `{"a", "b", "c"}`. You win when that message is not the one overheard, the tag accepted it, and the genuine reader's next session ends with the tag rejecting it.

- **SASI, one database entry:** flip bit k of A and the top bit of C — success 1.
- **SASI, two database entries:** the same — success 1.
- **SASI, nothing overheard:** success 0.

Download `rfid-tag-break-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests; its SASI is a second, separately written implementation. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
