# Build brief — crypto-lab-rfid-tag-break

Written 23 November 2026; revised the same day after an external review (corrections are built into the text). Paste this whole file to the coding agent, or save it as `brief.md` in the new
repo. It is self-contained apart from `_MASTER-TEMPLATE.md`, which must be in the repo root (or
readable at `audits/_MASTER-TEMPLATE.md` in the crypto-lab catalog repo).

> **STATUS: READY — build after the PRE-FLIGHT checks and the items marked "confirm".**

**Where this lab came from.** The owner's Master Catalog (Google Sheet "00 - Master Catalog - All
Crypto Papers") was matched against all 264 Crypto Lab labs on 23 November 2026. 85 papers in the
owner's library matched no existing lab well and were grouped automatically under
"Proposed: RFID Tag Break" (see the catalog's **Proposed New Labs** tab and the packet file
"CL packets - Proposed new labs"). That grouping is loose. Build from the canonical sources below,
not from the whole group.

**Using the owner's papers.** The sources below are in the Master Catalog with Paper IDs, DOIs and
Google Drive links; your session has Drive access — read them there to fill gaps and to confirm
every fact this brief tells you to confirm. Some copies are paywalled or institution-licensed:
use what you learn from them, cite them by title and DOI, quote at most a sentence where exact
wording matters, and never copy text, figures, tables or the PDFs themselves into the repo or the
README. Figures and tables from the papers may be recreated from the underlying concepts and the
lab's own computed data, in the lab's own design. Do not trace or replicate a paper's figure
layout, labels, or styling. Sources marked "not in the library" must be obtained from the
publisher; if you cannot reach one, say so in your report and do not reconstruct its content from
memory.

---

## KICKOFF (read this first)

Build a new Crypto Lab browser demo (Vite + TypeScript, static site, no backend) in the
repository **`crypto-lab-rfid-tag-break`**.

Read `_MASTER-TEMPLATE.md` in full and treat it as the BINDING spec for build, teaching, look,
accessibility, README and deploy. If `audits/kickoff.md` has been given to you, it governs how you
work inside this repo. This brief supplies only the demo-specific facts and the acceptance checks.
Where the template and this brief disagree on build/teach/look/a11y, the template wins. Where this
brief states cryptographic facts, check them against the cited primary source and by computation;
if you find one wrong, do not silently deviate: write "Brief said X; that is wrong because Y
(source or computation)" in your report and build the correct thing.

Build to every standard in the template, in its order: §1 Build, §3 Look, §2 Teach,
§4 Accessibility (including §4.1a setup rules, §4.1b claims suite, §4.1c mutation discipline run
from a script, §4.1d negative claim, §4.1e zero-test guard), §5 README, §6 Deploy with §6.1 and §6.2.

Hard rules (from the template; repeated because they are the ones that get broken): real
computation only, never a canned or simulated verdict; honest scoping in the page and the README;
do NOT weaken a gate to get a green run; if something cannot pass honestly, leave it failing and
say so. Do not touch the shared catalog files. Copy the top bar from an existing lab. Copy the
accessibility gate and `claims.spec.ts` shape from `crypto-lab-schnorr-forge` and rewrite every
lab-specific passage. Tests are written from the expected outcomes in this brief and the cited
sources, never from your own implementation's output; a mutation must break the mechanism behind a
verdict, not the flag that displays it.

When done, report: one-line summary with the test count; the mutation ledger (each mutation,
killed or not); every "confirm" item below with what the source actually says; confirmation that
grouping / auto-merge / PR gate / workflow_dispatch are all present; and the card metadata listed
at the end of this brief.

---

## BATCH-WIDE REQUIREMENTS (apply to every lab in this batch)

1. **Claim-to-evidence table** in the README and in a `claims.md`: claim | execution mode (computed / simulated model / text only) | evidence (test name) | source (section/page) | interpretation limit.
2. **Split the tests:** deterministic correctness; source KATs; property tests; statistical demonstrations. Only the first three gate CI. Statistical results are displayed with N and a 95% confidence interval and never used as flaky pass/fail cut-offs.
3. **Randomness:** the UI uses `crypto.getRandomValues`; tests inject a deterministic seeded RNG through an interface. Test seeding must never leak into the shipped default (a test asserts the default RNG is the cryptographic one).
4. **Exact encodings:** state the byte encoding of every hash/HMAC input, transcript, group element, integer and domain-separation label, in the code comments and the README.
5. **Independent oracle:** every "brief author's computation" is reproduced by a concrete independent route — a published vector, a second algorithm, an algebraic invariant, or a separately written reference in the test — and is never the only oracle.
6. **Boundaries:** subgroup/on-curve checks, canonical encodings, strict parsing and domain-separated transcript hashes wherever group elements, signatures or ciphertexts cross a module boundary.
7. **Threat-model line on every attack exhibit:** attacker inputs, oracle access, trusted components, success event, and what the exhibit does not establish.
8. **Units:** report trials, queries, samples and operations as separate, named quantities.
9. **No stochastic ordering assertions** ("A must be lower than B") unless a theorem guarantees them; use fixed fixtures or estimates with uncertainty.
10. **Wording:** never "secure" from a browser trial. Use "passed this check", "observed in this experiment", or "no distinguisher found within this budget". A timeout is "not completed within the budget".
11. **Figures:** may be recreated from the papers' concepts and the lab's own computed data, in the lab's own design; never trace a paper's layout, labels or styling.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-rfid-tag-break
- Short name (H1):   RFID Tag Break
- Subtitle:          SASI · Sun–Ting–Wang desynchronization · old/next state
- One-liner:         Browser-based RFID authentication attacks — Chien's SASI ultralightweight protocol run honestly beside the two Sun–Ting–Wang desynchronization attacks, with every 96-bit message on the air shown, the tag's old and next key entries and the database entry compared after each run, and a genuine tag locked out without any key being recovered
- Concept to teach:  Ultralightweight protocols were proposed for tags with very tight gate and power budgets, using only XOR, OR and rotations. Their weakness is often not a cracked key but lost synchronisation: block one message and the tag and reader stop agreeing on the secret.
- Primitives/spec:   H.-Y. Chien, "SASI: A New Ultralightweight RFID Authentication Protocol Providing Strong Authentication and Strong Integrity", IEEE TDSC 2007 (in the intake folder; Fig. 1 is the protocol). H.-M. Sun, W.-C. Ting, K.-H. Wang, "On the Security of Chien's Ultralightweight RFID Authentication Protocol" (library EP2008-0083) — the two desynchronization attacks and the Rot definition. G. Tsudik, "A Family of Dunces" (EP2006-0015). Context only: SASI+ and its attack (EP2016-0905) are a different protocol variant; do not mix them.
- Accent (--accent): #8bf764   (assigned centrally for this batch of 25 to differ from every accent recorded in the crypto-lab corpus on 23 November 2026; confirm against the live catalog and neighbouring cards)
- Favicon emoji:     🏷️
- In scope:          see SCOPE below
- Non-goals:         see SCOPE below

GitHub "About" line: use the one-liner above.

---

## PRE-FLIGHT (verify, do not assume)

1. Confirm the repository name is free under `systemslibrarian` and no catalog card is titled
   "RFID Tag Break".
2. In the catalog repo, search `CATALOG.md`, `corpus/labs.jsonl` and the lab READMEs for
   `RFID`, `ultralightweight`, `SASI`, `desynchronization`, `HB+`. If an existing lab already teaches this lab's core
   mechanism, STOP and report which lab and which panel — do not build a duplicate.
3. Labs the brief author expects to be neighbours (link the ones that exist under Related Demos,
   and do not re-teach what they already teach):
   - Noisy Parity (`crypto-lab-noisy-parity`)
   - Distance Bounding (`crypto-lab-distance-bounding`)
   - Passport Key (`crypto-lab-passport-key`)
   - Patron Shield (`crypto-lab-patron-shield`)
4. Playwright port: ask the catalog tool (`node tools/port-sync.js` in the catalog repo). If you
   cannot reach the catalog repo, stop and ask the owner for a port. Never 4173.

---

## SOURCES AND WHAT EACH IS FOR

In the owner's Master Catalog (rows marked "intake (new)" were supplied on 23 November 2026 and sit in the Drive folder "04 - Upload New Papers Here" until catalogued):

| Paper ID | Title | Year | Venue | DOI | Copy |
|---|---|---|---|---|---|
| EP2006-0015 | A Family of Dunces: Trivial RFID Identification and Authentication Protocols | 2006 | Privacy Enhancing Technologies | 10.1007/978-3-540-75551-7_4 | [Drive](https://drive.google.com/file/d/1jIc-qbkWb7gyEu-JLbAGVPfu35eWzzKB/view?usp=drivesdk) |
| EP2016-0905 | Generalized Desynchronization Attack on UMAP: Application to  RCIA, KMAP,  SLAP and SASI$^+$ protocols | 2016 | — | — | [Drive](https://drive.google.com/file/d/1Et_lAyZn3yNkn8Li8fDPv3g0tmo_pV-I/view?usp=drivesdk) |
| EP2005-0237 | An Active Attack Against HB+ - A Provably Secure Lightweight Authentication Protocol | 2005 | Electronics Letters | 10.1049/el:20052622 | [Drive](https://drive.google.com/file/d/1uJQEOn_zf28HuyFDF5GTiPoaCt68Wql2/view?usp=drivesdk) |
| CL10390 | Privacy and security in library RFID | 2004 | Proceedings of the 11th ACM conference on Computer and communications security | 10.1145/1030083.1030112 | [Drive](https://drive.google.com/file/d/1HknqMmIWSvbIbn3gQCGlGGNJ5c7_g3wv/view) |
| intake (new) | SASI: A New Ultralightweight RFID Authentication Protocol (Chien) | 2007 | IEEE TDSC 4(4), 337–340 | 10.1109/TDSC.2007.70226 | [Drive](https://drive.google.com/file/d/1-OD6dQi5id2I_Hz9Dj9AhX1jUs28FkYd/view?usp=drivesdk) |
| EP2008-0083 | On the Security of Chien's Ultralightweight RFID Authentication Protocol (Sun, Ting, Wang) | 2008 | IACR ePrint 2008/083 | — | [Drive](https://drive.google.com/file/d/1xPp4JWpy5Sh3N4NdsI8jx-lI2KjA2uNp/view?usp=drivesdk) |

Not in the library (obtain from the publisher; cite by title, authors, venue, year):
- none named

---

## FACTS (write tests from these, not from your code)

1. **SASI (Chien, Fig. 1; transcribed by the brief author).** All values 96 bits; ⊕ XOR, ∨ OR, + addition mod 2^96. Tag stores static ID and two entries (IDS, K1, K2): "old" and "next". Messages: (1) R→T hello; (2) T→R IDS (next first; old if the reader asks again); (3) R→T A‖B‖C; (4) T→R D. With the matched entry and reader nonces n1, n2:
   - A = IDS ⊕ K1 ⊕ n1; B = (IDS ∨ K2) + n2
   - K̄1 = Rot(K1 ⊕ n2, K1); K̄2 = Rot(K2 ⊕ n1, K2)
   - C = (K1 ⊕ K̄2) + (K̄1 ⊕ K2)
   - Tag: n1 = A ⊕ IDS ⊕ K1; n2 = B − (IDS ∨ K2); recompute K̄1, K̄2, Ĉ; continue only if Ĉ = C.
   - D = (K̄2 + ID) ⊕ ((K1 ⊕ K̄2) ∨ K̄1)
   - Tag update: old ← matched (IDS, K1, K2); next ← ((IDS + ID) ⊕ (n2 ⊕ K̄1), K̄1, K̄2). Reader, after verifying D: IDS ← (IDS + ID) ⊕ (n2 ⊕ K̄1), K1 ← K̄1, K2 ← K̄2.
2. **Rot(x, y) = left-rotate x by w(y) bits, w = Hamming weight.** Chien leaves it loosely defined; Sun–Ting–Wang state this definition, confirmed with Chien. A later "modular rotation" reading (rotate by y mod 96) exists in the literature; the lab uses the Hamming-weight definition and names the other.
3. **Database keeps one entry** (old values discarded after a successful run), per Sun–Ting–Wang §2.
4. **Attack 1 (Sun–Ting–Wang §3):** record (A, B, C) of a session and block D (tag updates, database does not); let an honest session run on the tag's old IDS (database moves on); later, posing as a reader, ask the tag for its old IDS and replay the recorded A‖B‖C — the tag accepts and resets next to a value the database never had. Neither entry matches afterwards.
5. **Attack 2 (Sun–Ting–Wang §4):** from an eavesdropped (A, B, C), flip bit k of A (flips bit k of n1) and the most significant bit of C. For exactly one k — the one that w(K2) rotates to the MSB — Ĉ also differs only in its MSB, so the tag accepts; at most 96 tries. The tag's next K2 then differs from the database's, and the tag rejects the genuine reader from then on. Sun–Ting–Wang note that keeping two database entries stops attack 1 but not attack 2.
6. **Dunces (Tsudik):** implement exactly as specified; truncated SHA-256 as the hash is a stated teaching choice.

---

## SCOPE

In scope, as exhibits in this order:

1. **Cheap tags.** Plain intro: why designers used only XOR, OR, + and rotations (historical constraints, sourced).
2. **SASI honest runs:** every message, the tag's old/next entries and the database entry, with match/mismatch shown.
3. **Attack 1:** block D, let one honest run happen, replay — the genuine tag is never found again.
4. **Attack 2:** flip one bit of A and the MSB of C; the tries counter stops at the accepted k; the tag then rejects the genuine reader.
5. **Two database entries:** stops attack 1, not attack 2 — both shown.
6. **Dunces protocol** with a properties table, as a contrast.

Non-goals (say so on the page and in the README): physical layer, skimming range, distance bounding (link).

---

## SECURITY / CORRECTNESS INVARIANTS

1. SASI implemented exactly from Fig. 1 with the Rot definition in FACTS 2; equation comments cite the figure.
2. Tag, reader and database states are separate objects; equality reported after each run.
3. The attacker can only drop, replay or modify messages on the channel and pose as a reader; it never reads tag or database state.

If an invariant conflicts with a feature, the invariant wins.

---

## ARCHITECTURE

`proto/sasi.ts` (96-bit BigInt words), `proto/dunces.ts`, `channel/adversary.ts`, `attacks/stw1.ts`, `attacks/stw2.ts`, `src/ui/`. Pure modules with no DOM under `src/`, UI under `src/ui/`, long runs in a cancellable
worker with a time budget ("not finished within the budget" is never reported as a result).

---

## UI AND VISUAL SEMANTICS

Follow §3. Air-log table; tag/reader state side by side with match/mismatch icon + text. State is never carried by colour alone (icon + text + colour); layout stacks
below 640px; plain-language "what is this / why it matters" intro before any number or hex.

---

## EDGE CASES (each fails closed and teaches via its message)

- Message not 96 bits: rejected.
- Ĉ ≠ C: tag ends the session with no update (shown).
- IDS not found after asking for old: reader reports "unknown tag".
- Rot by a weight of 0 or 96: identity rotation, handled explicitly.

---

## EXTENSION SEAMS (shape now, do not build)

Modular-rotation SASI variant; database-with-two-entries mode. Mark each with `// [extension] point` and name it on the page as "not built here".

---

## ACCEPTANCE CHECKS — expected outcomes, derived independently of any implementation

Values marked "brief author's computation" were computed in Python from the definitions stated
here; reproduce them with your own code. Any value labelled "confirm" must be checked against the
named source before it becomes a test.

Brief author's computation (Python, from FACTS 1–2). Words are 96-bit big-endian; each initial value is the first 12 bytes of SHA-256 of the ASCII label.
- ID = SHA("sasi ID") = `fd8d59abb75816497a9f0c3d`; IDS = SHA("sasi IDS") = `ec183bc6631804ed9776b5a0`; K1 = SHA("sasi K1") = `cff678dfd6b6718959b364d8` (w = 56); K2 = SHA("sasi K2") = `05ff8660808cad608d115a04` (w = 37); n1 = SHA("sasi n1") = `0b65dee68924aa0a56571461`; n2 = SHA("sasi n2") = `ba6cac831d740a1e3d9c4839`.
**A. Honest run KAT:** A = `288b9dff3c8adf6e9892c519`; B = `a86c6c6a0110b80bdd1447dd`; C = `8d923ed12078f4dd5cd30c98`; D = `cd78f8abdf5e5d179311ea85`; IDS_next = `c4ad16dde6718bfd73424b9f`; K1_next = `97642f2ce1759ad45ccbc27b`; K2_next = `3500ed5b68c9cca1d34b10c1`. Tag-side and reader-side computations agree.
**B. Honest sessions:** 1,000 seeded sessions keep tag next entry = database entry.
**C. Attack 1:** honest, honest, then a session with D blocked (recorded), then an honest session on the old IDS, then the replay to the old IDS: the replay is accepted, and afterwards both IDS values the tag offers are "not found" in every later session (brief author's simulation of FACTS 3–4).
**D. Attack 2:** using check A's (A, B, C) on the initial entry, exactly one k is accepted: k = 58 = (95 − w(K2)) mod 96. After it, the tag's next IDS equals the database's, but its next K2 differs from the honest value in bit 95 (the MSB) only, and every later session ends "tag rejected" (brief author's computation).
**E. Two database entries:** attack 1 fails, attack 2 still succeeds (assert both).
**F. Mutations:** (1) Rot by y mod 96 instead of w(y) (A–D KATs change); (2) tag updates state before verifying C; (3) reader updates without verifying D (attack 1 then fails — must be caught by C); (4) + implemented as XOR; (5) desync detector compares only IDS (attack 2 then looks harmless — killed by D).
**G. Fail-closed named tests:** each EDGE CASE; invariant 3.

---

## NEGATIVE CLAIM (§4.1d)

Claim, scoped to the construction on the page: **"No key was recovered and no message was forged by guessing a secret. Replaying one old message, or flipping two bits, was enough to make a genuine tag fail from then on — availability was the property that broke."**

Evidence fixture: Exhibit 4 after attack 2: every message the tag accepted passed its own check (green), the tag's IDS is still found in the database, and every later session ends "tag rejected": `NOTHING DECRYPTED — AND THE TAG LOCKED OUT`.

The three §4.1d assertions go in `e2e/claims.spec.ts`. Bite tests: delete the negative-claim text
and assertion 3 must fail; break a check inside the fixture and assertion 2 must fail.

---

## README NOTES

Follow §5. "What It Is" names the exact primitives, the security model, what is real vs modelled,
and "not production software — a teaching demo". "When to Use It" includes at least one "do NOT".
"What Can Go Wrong" is the concept line. "Real-World Usage": only what a cited primary source
states, with dates. "Build & Verify": test count, the KATs above, the mutation ledger summary, and
the a11y gate. Credit papers by title, authors and DOI, linking publisher pages, never PDF copies.
Cite Chien (Fig. 1) and Sun–Ting–Wang; say the Rot definition used and that SASI+ is a different protocol.

---

## CARD METADATA TO REPORT BACK (for the catalog session; do not edit the catalog yourself)

Title: RFID Tag Break. Subtitle as above. Suggested category: ATTACKS. Suggested level:
intermediate. Chips: only what the source actually implements. Accent #8bf764. After the
lab is live, the catalog session should rerun the Master Catalog lab match so the "Proposed:
RFID Tag Break" papers move to this lab.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
