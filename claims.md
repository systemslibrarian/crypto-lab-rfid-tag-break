# Claims and their evidence — RFID Tag Break

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| The initial words are the first 12 bytes of SHA-256 over the brief's labels; Rot rotates by the Hamming weight; a rotation by 0 or 96 is the identity; words that are not 96 bits are refused | computed | unit `the brief’s initial values…`, `Rot(x, y) rotates left by w(y)…`, `FAIL-CLOSED: a message that is not 96 bits is rejected`; claims `cheap tags: Rot by Hamming weight recomputed…` | Sun–Ting–Wang §2 | The modular-rotation reading is not built |
| The honest-run KAT: A, B, C, D and the next entry; tag and reader agree | computed | unit `A. the honest-run KAT…`; claims `honest session: the known-answer A, B, C and D re-derived outside the page…`; Python `test_the_kat_session_by_this_kits_own_sasi` | Chien Fig. 1; brief check A (D corrected) | One protocol, one starting entry |
| 1,000 honest sessions stay in step | computed | unit `B. 1,000 seeded honest sessions…` | Chien Fig. 1 | Seeded test nonces |
| Ĉ ≠ C ends the session with no update; a receive without hello, an unknown tag and a D that does not verify all fail closed | computed | unit `FAIL-CLOSED: Ĉ ≠ C…`, `FAIL-CLOSED: when neither IDS is found…`, `FAIL-CLOSED: a tag reply D that does not verify…`; claims `honest session…` (replaced C) | Chien §3 | — |
| Attack 1: the replay is accepted and neither IDS is found afterwards (one entry); with two entries the tag recovers | computed | unit `C. one-entry database…`, `E. two-entry database: the same attack fails…`; claims `attack 1: the replay is accepted and neither IDS is found afterwards` | Sun–Ting–Wang §3, §5 | SASI's reader rule: ask for the old IDS only when the next is not found |
| Attack 2: exactly one k accepted, k = (95 − w(K2)) mod 96 (58 for the KAT), K2 next differs in bit 95 only, every later session "tag rejected"; also with two entries; on 200 random tags | computed | unit `D. exactly one k is accepted…`, `E. two-entry database: attack 2 still locks the tag out`, `on 200 random tags…`; claims `the negative claim…`, `two database entries…` | Sun–Ting–Wang §4, §5 | — |
| The adversary never reads tag or database state | computed (source check + typing) | unit `invariant 3: the adversary modules never import the tag or the database` | Brief invariant 3 | A source-level check |
| Phan: LSB(C) ⊕ LSB(D) = LSB(ID) ⊕ (LSB(K1 ⊕ K2) ∧ LSB(K̄1)) exactly; the game's guess is right about 3 in 4 | computed; the rate is a statistical demonstration | unit `the identity … holds in 2,000 seeded sessions`, `the majority model…`; claims `tracing: LSB(C) XOR LSB(D) recomputed outside the page…` | Phan §4 | The rate is shown with N and a Wilson interval and never gates CI; the majority model assumes independent sessions |
| YA-TRAP: accepted replies are HMAC_K(Tt); stale or equal timestamps get random replies; Tmax silences the tag; Hauth's fall-back still finds it | computed | unit `YA-TRAP, Tsudik Fig. 2` suite, RFC 4231 cases 6 and 7; claims `the Dunces: every accepted reply recomputed with node:crypto HMAC…` | Tsudik Fig. 2, §2.3, §2.4 | HMAC-SHA-256 truncated to 12 bytes is a teaching choice |
| YA-TRAP keeps timestamp state: no key or pseudonym evolves, but the tag's Tt changes on every accepted read and a forged future timestamp (Tmax) puts it out of step with the server's clock, so the fast lookup fails; Tsudik calls such a tag de-synchronized | computed | claims `review R1: YA-TRAP keeps timestamp state…` (Tt changes across reads; read 4 refused after Tmax) and `the Dunces: …` | Tsudik §2.1, §2.3, §2.4 | The availability limit is YA-TRAP's own, not SASI's kind |
| SASI here is a simulated research protocol with no known deployment; nothing here tests a real library tag; the gate counts are the cited papers' historical estimates; state changes are computed, not radio measurements | text only | claims `review R2 and R3: …` | Chien §1; Molnar–Wagner §2 | — |
| The tracing interval estimates this experiment's rate over the games run, assuming independent games under the simulator's sampling; not a proof about all sessions | computed (the game count) + text | claims `review R2 and R3: …`; claims `tracing: …` (the Wilson interval re-derived) | Phan §4 | A statistical demonstration |
| Challenge: the worked program wins 1, 1, 0; the control and the starter never win; the kit's separate SASI reproduces the page's games | computed | unit `the worked program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_wins_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted — 1, 1, 0…` | Sun–Ting–Wang §4 | 96 sends per game |
| Negative claim | computed | claims `the negative claim: after attack 2 every check passes and the tag is locked out` | Sun–Ting–Wang §4 | See below |

## Negative claim

> No key was recovered and no message was forged by guessing a secret. Replaying one old message, or flipping two bits, was enough to make a genuine tag fail from then on — availability was the property that broke.

Fixture: exhibit 04 after attack 2. Every message the tag accepted passed its own check Ĉ = C ✓; the IDS the tag offers first is found in the database ✓; tag and database agree on the next IDS ✓ and on K1 ✓; every message the attacker sent was the overheard A‖B‖C with two bits flipped ✓ — **NOTHING DECRYPTED — AND THE TAG LOCKED OUT**. The claims suite re-runs every try with its own SASI and confirms only k = 58 passes, that the tag's next K2 differs from the honest one in bit 95 alone, and that the genuine reader is rejected three times.

SASI raises no failure code for this: each check it specifies passed. The absence of a code is the exhibit.

## Mutations

`scripts/mutate.mjs`: 24 of 24 killed (M22–M24 from the 2027-01-01 review) (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 13 of 13 killed (`docs/evidence/student-challenge-mutations.json`).
