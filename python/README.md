# RFID Tag Break — Python kit

Get a genuine SASI tag to accept a forged message and lock its reader out, in plain Python.

```bash
python run_game.py starters/server.py --exercise one-entry
python run_game.py solutions/worked.py --exercise two-entry --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def forge(oracle) -> dict:`. It may call `oracle.listen()`
(no arguments) for what an eavesdropper heard of one honest session —
`{"ids", "a", "b", "c", "d"}`, each a 24-digit lowercase hex string, or `None` —
and, at most 96 times, `oracle.send([A, B, C])`, which poses as a reader: it asks
the tag for its old IDS and sends A‖B‖C for it. It returns
`{"accepted", "d", "sendsLeft"}`. Your program returns `{"a", "b", "c"}`. You win
when that message is not the one you heard, the tag accepted it, and the genuine
reader's next session ends with the tag rejecting it.

As on the page, your program runs in a separate Python process. It receives an
oracle with the methods `listen` and `send` and nothing else. A bad list, a 97th
send, a malformed answer, an exception or more than 4 seconds ends the whole run.

## Exercises

- `one-entry`: the reader's database keeps one entry, as in Chien's SASI.
- `two-entry`: the database keeps the previous entry as well (Sun, Ting and Wang's §5 fix).
- `no-transcript`: nothing was overheard.

## Files

- `labkit/game.py` — the game, with its own SASI: a second implementation of
  Chien's Fig. 1 with Rot(x, y) = x rotated left by the Hamming weight of y.
- `fixtures/cases.json` — the known-answer session and six games the page
  played; the tests replay the same random bytes here and must see the same
  overheard messages and the same outcomes.
- `starters/server.py` — flips one bit of A and leaves C alone: never a win.
- `solutions/worked.py` — Sun, Ting and Wang's attack 2: success 1, 1, 0.
- `solutions/control.py` — replays the overheard message: never a win.
