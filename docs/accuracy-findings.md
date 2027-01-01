# Accuracy findings

Checked 2027-01-01 against the sources in `src/reading.json`, read from the owner's Drive copies.

| # | Claim checked | Source and section | Finding | Disposition |
|---|---|---|---|---|
| 1 | D = (K̄2 + ID) ⊕ ((K1 ⊕ K̄2) ∨ K̄1) (brief FACTS 1) | Chien Fig. 1 (image, 400 dpi); Phan eq. (10) | Fig. 1 has K2, not K̄2, in the OR term | Built from Fig. 1; brief KAT D corrected to `ede3b8b8d75e3c169101e201` (docs/decisions.md item 3) |
| 2 | A, B, C, K̄1, K̄2, IDS_next (brief FACTS 1) | Chien Fig. 1 | Match | No change |
| 3 | Rot(x, y) = left rotation by w(y) | Sun–Ting–Wang §2; Chien §3 says only "rotate x with y bits" | Match; Chien's own wording is the ambiguous one | The page states the reading and names the other |
| 4 | Database keeps one entry | Sun–Ting–Wang §2 ("the old values … are discarded", citing Chien) | Match | No change |
| 5 | Attack 1 steps | Sun–Ting–Wang §3 | Match; the paper's indices for the replayed message (A0 vs A1) are inconsistent, the steps are not | Steps followed; no indices shown |
| 6 | Attack 2: one k, ≤ 96 tries, K2 next differs in the MSB | Sun–Ting–Wang §4 | The paper says the k-th bit of K2 flips; computation shows bit 95 of K̄2 (bit k rotated by w(K2)), as the brief says | Page says bit 95; unit test pins it |
| 7 | Two entries stop attack 1, not attack 2 | Sun–Ting–Wang §5 | Match, under SASI's reader rule | Stated on the page |
| 8 | Gate counts | Chien §1 (5K–10K gates, 250–3K for security); Molnar–Wagner §2 (500–5,000 gates, citing Weis et al.) | Match | Both given with their authors |
| 9 | Phan's advantage 1/4 | Phan §4 | Match; the exact identity has an AND term, derived here | Shown as a statistical demonstration with a Wilson interval |
| 10 | YA-TRAP steps, DoS, fall-back | Tsudik Fig. 2, §2.3, §2.4 | Match | No change |
| 11 | Tsudik venue "PET 2006" (brief table) | Paper header | PET 2007, LNCS 4776 | Cited as PET 2007 |
| 12 | "A hash-based protocol with no shared state to knock out of step" (README, exhibit 07) | Tsudik §2.1 (the tag "keeps state of the last time-stamp it saw"), §2.3 (a future timestamp incapacitates the tag "either fully … or temporarily"), §2.4 (a "de-synchronized" tag and its O(n) fall-back) | Wrong as worded: YA-TRAP has no evolving shared key, but it has timestamp state that a rogue reader can push out of step (found by the 2027-01-01 review, R1) | Reworded on the page, the property table, the verdict and the README |

