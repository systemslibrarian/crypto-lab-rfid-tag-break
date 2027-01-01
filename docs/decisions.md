# Decisions made while building

Recorded instead of stopping to ask (build date 2027-01-01).

1. **Pre-flight.** The hub's `CATALOG.md` and `corpus/labs.jsonl` were searched for RFID,
   ultralightweight, SASI, desynchronization, HB+, MIFARE and Crypto1. No lab teaches SASI or any
   ultralightweight protocol, and there is no Crypto1/MIFARE lab. The neighbours the brief names all
   exist and answer 200 live, and are linked under Related demos rather than re-taught: Noisy Parity
   (HB/HB+ over LPN), Distance Bounding (Hancke–Kuhn), Passport Key (BAC), Patron Shield (library
   PIR). Lightweight Bench (SIMON, SPECK, PRINCE and others, with the ISO RFID air-interface suites)
   is linked as well, for the cipher side that this lab does not cover.
2. **Port 4783**, assigned by the commissioning session. Pinning it in the catalog's
   `tools/playwright-ports.json` is the catalog session's step.
3. **Brief correction — the formula for D.** The brief (FACTS 1) gives
   D = (K̄2 + ID) ⊕ ((K1 ⊕ **K̄2**) ∨ K̄1) and the KAT value `cd78f8abdf5e5d179311ea85`. That is
   wrong: Chien's Fig. 1 (read as an image from the owner's copy, CL19008, at 400 dpi) prints
   D = (K̄2 + ID) ⊕ ((K1 ⊕ **K2**) ∨ K̄1). Phan's eq. (10) and Hernandez-Castro et al.'s
   transcription print the same, and Sun–Ting–Wang's remark that the forged session's reply "differs
   from D in the MSB, too" holds only for Fig. 1's formula. With the correct formula the KAT gives
   D = `ede3b8b8d75e3c169101e201` (an independent Python reference, written from Fig. 1 before the
   TypeScript, reproduces both values from the two formulas). Every other brief value — A, B, C,
   IDS_next, K1_next, K2_next, k = 58 — is confirmed unchanged. The lab implements Fig. 1; mutation M07
   (the brief's formula) is killed by the claims suite.
4. **Brief correction — Tsudik's venue and year.** The brief's table lists "A Family of Dunces" as
   Privacy Enhancing Technologies 2006. The paper's own header reads PET 2007, LNCS 4776,
   pp. 45–61 (the Master Catalog ID EP2006-0015 is the 2006 ePrint version). Cited as PET 2007.
5. **Accent #8bf764 kept.** Computed CIE76 distances against the 181 accents in the hub corpus plus
   the 15 labs built today: nearest are #51d147 (ΔE 14.8) and #7be170 (ΔE 16.4), both built today.
   90% of existing accents have a nearer neighbour than 14.8, and the best any colour of this
   lightness can reach is about 27, so this is not a collision. Dark ink #0a2a07 (11.6:1), accent text
   #b6fa9e (15.5:1 on the page). Light audit palette: accent #2b7a1a (3.45:1 against the bar #0b1512,
   white on it 5.38:1), accent text #1f5e12.
6. **The roadmap's extra: a published break of an anonymous RFID scheme.** Exhibit 06 reproduces
   Phan's traceability attack on SASI (IEEE TDSC 6(4), 2009; library CL19539) — a break of the
   "tag anonymity / resistance to tracking" property Chien claims. It fits the story because it is
   the same protocol: exhibits 03–05 break SASI's desynchronization claim actively, exhibit 06 breaks
   its anonymity claim passively. It is real computation: the Juels–Weis game Phan plays, with two
   fresh tags whose IDs end in 0 and 1, honest SASI sessions, and the guess LSB(C) ⊕ LSB(D). The exact
   identity behind it, LSB(C) ⊕ LSB(D) = LSB(ID) ⊕ (LSB(K1 ⊕ K2) ∧ LSB(K̄1)), is a deterministic unit
   test over 2,000 sessions; the 3-in-4 success rate is shown only as a statistical demonstration with
   N and a Wilson interval, never as a CI cut-off. D'Arco and De Santis's identity and full
   disclosure attacks (CL27321) were read and are cited for exhibit 04, but not built: they need a
   preprocessing stage and many sessions, and the lockout already makes the lesson.
7. **Exhibit order.** The brief's six exhibits in its order, with tracing inserted as 06 before the
   Dunces contrast (07), then the Challenge (08).
8. **Dunces = YA-TRAP.** Tsudik's family has three members; YA-TRAP (Fig. 2) is built because it
   authenticates the tag and has the denial of service its designer names (§2.3) and the fall-back
   (§2.4). HMAC is HMAC-SHA-256 (the brief allowed truncated SHA-256 as a teaching choice; HMAC is
   what Fig. 2 specifies), truncated to 12 bytes; timestamps are 8-byte big-endian integers. The eight
   keys are printed in the raw data so the claims suite can recompute every HMAC with node:crypto.
9. **The two-entry database** is modelled exactly as Sun–Ting–Wang §5 describes it, with SASI's rule
   that the reader asks for the old IDS only when the next IDS is not found. With two database entries, a reader
   that also retried the old entry after a failed check would get past attack 2 in this model, but
   that is a different protocol; the page says so.
10. **The desynchronization detector** follows the protocol: a tag is "in step" when the database
    entry found for its next IDS equals its next entry in all three fields, or, when the next IDS is
    not found, the same for its old entry. Comparing only the IDS (brief mutation 5) is M06.
11. **Challenge design.** Forge, Tier A (the win is an integrity bypass the production checker could
    silently accept). Three exercises — one-entry (exact best 1), two-entry (1), no-transcript (0) —
    with words on the wire as 24-digit lowercase hex strings, because 96-bit values are not safe
    integers. The win needs three independent conditions (fresh, accepted in this game, reader locked
    out), each with its own mutation. The control (replay the overheard message) is accepted by the
    tag and still loses, which is the point. The Python kit's SASI is a second, separately written
    implementation; `python/fixtures/cases.json` is replayed through it.
12. **The KAT session on the page.** Exhibit 02's first session after a reset, exhibit 04's overheard
    session and exhibit 06's bit table use the brief's known-answer nonces so that their values can be
    checked by hand; every other session draws fresh nonces from `crypto.getRandomValues`.
13. **Further reading** is the six sources the lab teaches from, all in the owner's Master Catalog and
    read from the Drive copies: Molnar–Wagner (CL10390), Chien (CL19008), Sun–Ting–Wang (EP2008-0083;
    the journal version is cited, with the ePrint noted), D'Arco–De Santis (CL27321), Phan (CL19539) and
    Tsudik (EP2006-0015). Hernandez-Castro et al.'s attack on the modular-rotation reading (CL34503) was
    read to confirm Fig. 1's D and the rotation history, but its copy carries no venue or DOI, so it is
    named in docs only. Juels and Weis's untraceability paper is not in the library and was not read;
    the game is described as Phan states it. No IACR site was contacted.
14. **Extension seams** (`// [extension] point`): the modular-rotation Rot in `src/proto/word.ts`
    (not built here, named on the page) and the two-entry database mode in `src/proto/sasi.ts` (built,
    as exhibit 05's setting).
