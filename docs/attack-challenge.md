# Challenge: lock a SASI tag out of its reader

The Challenge tab and the Python kit run the same game. A fresh SASI tag and
its reader have just run one honest session. You are the attacker on the
radio, as in Sun, Ting and Wang's paper: you may overhear that session and
then pose as a reader. Make the tag accept a message it should not, so that
the genuine reader is rejected from then on — without learning any key.

## Game contract

- **One game.** The page draws 96 random bytes with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call:
  eight 12-byte big-endian words — the tag's static ID, its first IDS, K1 and
  K2, the nonces n1 and n2 of the honest session, and the nonces of the
  genuine reader's session after your program returns.
- **Exercises.** `one-entry` (the database keeps one entry, as in Chien's
  SASI), `two-entry` (the database also keeps the previous entry, Sun–Ting–
  Wang §5) and `no-transcript` (nothing was overheard).
- **Listening.** `oracle.listen()` takes no arguments and returns
  `{"ids", "a", "b", "c", "d"}` — what an eavesdropper heard of the honest
  session, each a 24-digit lowercase hex string (96 bits) — or `None` in
  `no-transcript`.
- **Sending.** `oracle.send([A, B, C])`, at most 96 times. The oracle says
  "hello", claims not to know the tag's next IDS, receives its old IDS and
  sends A‖B‖C for that entry. It returns `{"accepted", "d", "sendsLeft"}`.
  A rejected message changes nothing in the tag.
- **Answer.** `{"a", "b", "c"}`: your forged message. You win when all three
  hold: it is not the message you overheard; the tag accepted it in this
  game; and the genuine reader's next session ends with the tag rejecting the
  reader.
- **Fail-closed.** A bad list, a 97th send, arguments to `listen`, a
  malformed answer, an exception or a time-out (4 seconds per game) stops the
  batch, and the batch gives no success rate.

Both the page and the kit run SASI for real. The kit's `labkit/game.py` is a
second implementation written separately; `python/fixtures/cases.json` holds
the known-answer session and six games the page played, and the kit must
reproduce every overheard message and every outcome from the same bytes.

## Predictions derived before implementation

- `one-entry`: after the honest session the tag's old entry is the one the
  overheard A‖B‖C was made for. Flip bit k of A (so bit k of n1) and bit 95 of
  C. Bit k of K2 ⊕ n1 is rotated left by w(K2), so for k = (95 − w(K2)) mod 96
  it becomes bit 95 of K̄2, and C changes in its top bit only (the carry out of
  bit 95 is discarded). The tag accepts; its next K2 differs from the reader's
  in bit 95. The reader finds the tag's next IDS and fails its check.
  Success 1, within 96 sends.
- `two-entry`: the same. The tag's next IDS matches the database's current
  entry, so the reader never falls back to the old one. Success 1.
- `no-transcript`: no genuine message to modify; the tag accepts only the C
  its keys dictate. Success 0 (about 96 in 2^96 by guessing).
- **Worked program** (flip bit k of A and bit 95 of C for k = 0, 1, …) reaches
  1, 1, 0. **Control** (replay the overheard message) reaches 0 everywhere: the
  tag accepts it but recomputes the reader's own next entry, and a replay is
  not a fresh message. **Starter** (flip one bit of A, leave C) never wins.

For the brief's known-answer tag (K2 with Hamming weight 37) the accepted k
is 58, found on the 59th send. The unit suite plays all three programs
through the real game; the Python suite runs them through the
separate-process runner.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- A win here is the lab's negative claim: every check SASI makes passed, no
  key was read, and the genuine tag still lost its reader.
- These results concern SASI with Rot(x, y) as a rotation by the Hamming
  weight of y. The "modular rotation" reading and the later SASI variants are
  different protocols and are not built here.

## Further reading

- **Tags without a cipher.** Molnar and Wagner, “Privacy and Security in Library RFID,” ACM CCS 2004. [doi:10.1145/1030083.1030112](https://doi.org/10.1145/1030083.1030112)
- **From lockout to full disclosure.** D’Arco and De Santis, “On Ultralightweight RFID Authentication Protocols,” IEEE TDSC 2011. [doi:10.1109/TDSC.2010.75](https://doi.org/10.1109/TDSC.2010.75)
- **Tracing an anonymous tag.** Phan, “Cryptanalysis of a New Ultralightweight RFID Authentication Protocol—SASI,” IEEE TDSC 2009. [doi:10.1109/TDSC.2008.33](https://doi.org/10.1109/TDSC.2008.33)
- **The contrast.** Tsudik, “A Family of Dunces: Trivial RFID Identification and Authentication Protocols,” PET 2007. [doi:10.1007/978-3-540-75551-7_4](https://doi.org/10.1007/978-3-540-75551-7_4)
- **The two desynchronization attacks.** Sun, Ting and Wang, “On the Security of Chien’s Ultralightweight RFID Authentication Protocol,” IEEE TDSC 2011. [doi:10.1109/TDSC.2009.26](https://doi.org/10.1109/TDSC.2009.26)
- **The protocol.** Chien, “SASI: A New Ultralightweight RFID Authentication Protocol Providing Strong Authentication and Strong Integrity,” IEEE TDSC 2007. [doi:10.1109/TDSC.2007.70226](https://doi.org/10.1109/TDSC.2007.70226)
