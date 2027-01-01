# Secure Aggregation

**Pairwise masks · dropout recovery · double masking · thresholds**

Browser-based secure aggregation — pairwise masks, Shamir dropout recovery and double masking side by side, with real ECDH P-256 key agreement, a server that calls a slow user dropped or splits the survivors to unmask one input, and two honest rounds that pass every check and still give away one user's data

## What It Is

Federated learning trains a shared model on data that never leaves people's phones: each phone sends only an update. But an update can still say a lot about what was typed or spoken. Secure aggregation, as designed by Bonawitz et al. (2017), lets the server learn the sum of many users' updates and nothing else about any one of them — even when some users drop out halfway.

Every two users agree on a mask by Diffie–Hellman key agreement; one adds it, the other subtracts it, so the masks vanish from the sum (the idea of Chaum's dining cryptographers). Each user Shamir-shares its masking key, so the survivors can rebuild the masks of users who drop. A second, self mask — double masking — stops a server that calls a slow user dropped from reading its message.

This lab runs that protocol in the page. Key agreement is real ECDH P-256 on WebCrypto, every secret is really Shamir-shared over GF(2^521 − 1) and reconstructed, and masks come from a SHA-256 counter-mode generator in Z_{2^32}. What is simulated: the phones, the network and the server. **Not production software — a teaching demo.**

## Exhibits

1. **Masks that cancel** — five phones' emoji counts; every pair derives one seed from both sides; five messages that each look random sum to the exact totals. Edit the counts.
2. **A user drops out** — pick who drops after masking; the naive sum is garbage; the survivors' shares rebuild the dropped keys and the exact total; below the threshold the round is refused.
3. **A message that arrives late** — the server says a user dropped, collects its key, then receives its message: with pairwise masks only, the input is read; with double masking, every survivor refuses the second share.
4. **Splitting the survivors** — the server tells some users the target dropped and the rest that it survived; choose the threshold and the colluders, and run the attack in every combination.
5. **The sum is what leaks** — the negative claim: two honest rounds, every check passes, and their difference is one user's counts.
6. **Challenge** — `def forge(oracle) -> dict:` in Python: play the server and learn user 0's input.

## When to Use It

- To see why pairwise masks cancel, and why they need key agreement.
- To see how secret sharing lets a protocol survive dropouts — and what that recovery costs.
- To see what double masking and the threshold each protect against.
- **Do NOT** read secure aggregation as protecting what the sums reveal: exhibit 05.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-secure-aggregation/

## What Can Go Wrong

With pairwise masks only, a server that falsely reports a dropout reads the "dropped" user's late message. With a threshold low enough for two groups of honest users plus colluders to each reach it, a server that tells different users different stories rebuilds both of a user's secrets. And whatever the protocol, a server that chooses its cohorts can learn a single user's input from two sums.

## Real-World Usage

- Bonawitz et al.'s protocol was designed for federated learning on mobile devices; later work (Bell et al., 2020) cut its cost from linear to logarithmic in the number of users.
- Deployed federated learning pairs secure aggregation with differential-privacy noise, as in Kairouz, Liu and Steinke (2021), precisely because the sum itself can leak.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-secure-aggregation/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 23 tests in 5 files** — SHA-256 against node:crypto; the PRG block by block and the opposite masks of a pair; Shamir reconstruction at every threshold from 2 to 7; ECDH P-256 agreeing on both sides, with node:crypto, and from a key rebuilt out of its shares; masks that cancel; dropouts recovered and refused below the threshold; the late message with single and double masking; the split attack at every threshold and number of colluders; the negative claim; the Challenge game, its fail-closed paths and its shared fixtures; the reading list.
- **Native Python kit: 14 tests** — the same game, the PRG against the page's vectors, eight of the page's real rounds replayed through the kit's programs, the worked program and control, an oracle that offers `run` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command. Passes on Python 3.14.
- **Claims suite (Playwright): 20 tests** — five displayed-claim tests that re-derive the page from the evidence each exhibit publishes (every mask re-expanded with a PRG written in the test and every masked input re-added mod 2^32, every public key checked on P-256, the dropout totals, the late user's rebuilt key checked against its advertised public key and its masks recomputed with node:crypto ECDH, the split grid against the share-counting rule, and the negative-claim fixture), the reading section, and the Challenge's identity, exact runs, fail-closed paths, lifecycle, sharing and accessibility states.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 27 of 27 killed** — 15 in `scripts/mutate.mjs` (masks that do not cancel, a stuck PRG counter, a skipped pair, wrong Lagrange signs, a round below the threshold, both kinds of share revealed, no self mask, dropped masks removed with the wrong sign, a truncated ECDH secret, colluders giving one kind, a second round that includes the target, a wrong total shown, both §4.1d bites and an accessibility bite) and 12 in `mutations/check-student-challenge.mjs` (inverted scorer, an extra round, the self mask off, the cohort never fixed, late messages withheld, self masks shown for dropouts, too many and duplicate dropouts, sticky failure, any answer, an answer before a round, the random source). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> Secure aggregation hides each input inside the sum; it does not hide what the sum itself reveals. A server that aggregates two cohorts differing by one user learns that user's input from the difference, and every check of the protocol passes.

Evidence fixture (exhibit 05): round 1 aggregates all eight phones and round 2 every phone but Ada's, each with double masking and threshold 5; in both, every self mask is rebuilt from at least 5 shares, no user reveals a masking-key share, and the server learns exactly the cohort's totals — **EVERY CHECK PASSED — AND THE SERVER HAS ADA'S EXACT COUNTS**.

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md). The DOI checks are in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread. A round of eight users is 8 key generations, 28 key agreements and 112 Shamir shares — a few tens of milliseconds. The split-attack grid runs 15 rounds and takes a second or two.

## Non-goals

The consistency round and signatures of the actively secure protocol, authenticated encryption of the shares, quantization of real-valued model updates, differential-privacy noise, sparse communication graphs, and real networks.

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

The final tab uses the shared Challenge component and self-hosted Pyodide. You are the server; your Python `forge(oracle)` calls `oracle.run(dropped)` once per round the exercise allows and returns `{"x0": int}`. You win when it is user 0's input.

- **Pairwise masks only, one round:** claim user 0 dropped and unmask its late message — success 1.
- **Double masking, one round:** the self mask stays hidden — success 0.
- **Double masking, two rounds:** the difference of two sums — success 1.
- **Double masking, two rounds over one cohort:** success 0.

Download `secure-aggregation-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
