"""Native mirror of the RFID Tag Break Challenge: lock a SASI tag out of its reader.

For this classroom game only. This is a second, separately written
implementation of SASI (H.-Y. Chien, IEEE TDSC 2007, Fig. 1) with the rotation
Sun, Ting and Wang confirmed with the author: Rot(x, y) rotates x left by the
Hamming weight of y. Words are 96-bit integers, written as 24 lowercase hex
digits. python/fixtures/cases.json holds games the page played; the tests
replay them here and must get the same messages and the same outcomes.
"""

import secrets

BITS = 96
MASK = (1 << BITS) - 1
TOP = 1 << (BITS - 1)
SENDS = 96
GAME_BYTES = 96

EXERCISES = {
    "one-entry": {"mode": "one", "heard": True},
    "two-entry": {"mode": "two", "heard": True},
    "no-transcript": {"mode": "one", "heard": False},
}

# The same refusal texts as the page (src/challenge/sasi-game.ts).
SEND_MESSAGE = "send takes one list of three 24-digit hexadecimal strings: [A, B, C]."
BUDGET_MESSAGE = f"No sends left: a game allows {SENDS}."
LISTEN_MESSAGE = "listen takes no arguments."
RETURN_MESSAGE = 'Return {"a": A, "b": B, "c": C}: the forged message, three 24-digit hexadecimal strings.'
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def rot(x, y):
    """Rot(x, y): rotate x left once for every 1 bit of y."""
    r = bin(y).count("1") % BITS
    return ((x << r) | (x >> (BITS - r))) & MASK if r else x


def reader_message(entry, n1, n2):
    """(A, B, C, K1bar, K2bar) for an entry (IDS, K1, K2) and nonces n1, n2."""
    ids, k1, k2 = entry
    k1b, k2b = rot(k1 ^ n2, k1), rot(k2 ^ n1, k2)
    return ids ^ k1 ^ n1, ((ids | k2) + n2) & MASK, ((k1 ^ k2b) + (k1b ^ k2)) & MASK, k1b, k2b


def d_value(tag_id, entry, k1b, k2b):
    """D = (K2bar + ID) xor ((K1 xor K2) or K1bar)."""
    _, k1, k2 = entry
    return ((k2b + tag_id) & MASK) ^ ((k1 ^ k2) | k1b)


def next_entry(tag_id, entry, n2, k1b, k2b):
    ids = entry[0]
    return (((ids + tag_id) & MASK) ^ n2 ^ k1b, k1b, k2b)


class Tag:
    def __init__(self, tag_id, entry):
        self.id, self.old, self.next, self.offered = tag_id, None, entry, None

    def hello(self):
        self.offered = self.next
        return self.next[0]

    def hello_again(self):
        self.offered = self.old
        return None if self.old is None else self.old[0]

    def receive(self, a, b, c):
        entry, self.offered = self.offered, None
        if entry is None:
            return None
        ids, k1, k2 = entry
        n1, n2 = a ^ ids ^ k1, (b - (ids | k2)) & MASK
        k1b, k2b = rot(k1 ^ n2, k1), rot(k2 ^ n1, k2)
        if ((k1 ^ k2b) + (k1b ^ k2)) & MASK != c:
            return None
        d = d_value(self.id, entry, k1b, k2b)
        self.old, self.next = entry, next_entry(self.id, entry, n2, k1b, k2b)
        return d


class Database:
    def __init__(self, tag_id, entry, mode="one"):
        self.id, self.mode, self.current, self.previous = tag_id, mode, entry, None

    def find(self, ids):
        for entry in (self.current, self.previous if self.mode == "two" else None):
            if entry is not None and entry[0] == ids:
                return entry
        return None


def session(tag, db, n1, n2):
    """One genuine reader session. Returns (outcome, (A, B, C), D)."""
    entry = db.find(tag.hello())
    if entry is None:
        old = tag.hello_again()
        entry = None if old is None else db.find(old)
        if entry is None:
            return "unknown-tag", None, None
    a, b, c, k1b, k2b = reader_message(entry, n1, n2)
    d = tag.receive(a, b, c)
    if d is None:
        return "tag-rejected", (a, b, c), None
    if d != d_value(db.id, entry, k1b, k2b):
        return "reader-rejected-d", (a, b, c), d
    db.previous = entry if db.mode == "two" else None
    db.current = next_entry(db.id, entry, n2, k1b, k2b)
    return "authenticated", (a, b, c), d


def send_to_old(tag, a, b, c):
    """Pose as a reader that cannot find the next IDS, then send A||B||C to the old entry."""
    tag.hello()
    tag.hello_again()
    return tag.receive(a, b, c)


def words(data):
    return [int.from_bytes(data[12 * i:12 * i + 12], "big") for i in range(len(data) // 12)]


def setup(data, mode):
    """The game's world from its 96 bytes: a tag, its database, one honest session, later nonces."""
    w = words(data)
    tag, db = Tag(w[0], (w[1], w[2], w[3])), Database(w[0], (w[1], w[2], w[3]), mode)
    outcome, (a, b, c), d = session(tag, db, w[4], w[5])
    if outcome != "authenticated":
        raise GameError("The honest session failed.")
    heard = {"ids": f"{w[1]:024x}", "a": f"{a:024x}", "b": f"{b:024x}", "c": f"{c:024x}", "d": f"{d:024x}"}
    return tag, db, heard, (w[6], w[7])


def _hex24(value):
    return type(value) is str and len(value) == 24 and all(ch in "0123456789abcdef" for ch in value)


class SasiGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the methods listen and send and nothing else, as the page does.
    """

    def __init__(self, exercise="one-entry", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        ex = EXERCISES[exercise]
        self._tag, self._db, self._heard, self._after = setup(bytes(data), ex["mode"])
        self._accepted = set()
        self._sends = 0
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def listen(self, argument=None):
        """listen() -> dict or None: what an eavesdropper heard of the honest session."""
        self._check_open()
        if not (argument is None or argument == []):
            self._fail(GameError(LISTEN_MESSAGE))
        return dict(self._heard) if EXERCISES[self._exercise]["heard"] else None

    def send(self, message=None):
        """send([A, B, C]) -> dict: pose as a reader and send A||B||C to the tag's old entry."""
        self._check_open()
        if not (type(message) is list and len(message) == 3 and all(_hex24(x) for x in message)):
            self._fail(GameError(SEND_MESSAGE))
        if self._sends >= SENDS:
            self._fail(GameError(BUDGET_MESSAGE))
        self._sends += 1
        d = send_to_old(self._tag, *(int(x, 16) for x in message))
        if d is not None:
            self._accepted.add(tuple(message))
        return {"accepted": d is not None, "d": None if d is None else f"{d:024x}", "sendsLeft": SENDS - self._sends}

    def finish(self, answer):
        """Score once: True when a fresh, accepted forgery has locked the genuine reader out."""
        self._check_open()
        ok = type(answer) is dict and sorted(answer) == ["a", "b", "c"] and all(_hex24(answer[k]) for k in "abc")
        if not ok:
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        triple = (answer["a"], answer["b"], answer["c"])
        fresh = triple != (self._heard["a"], self._heard["b"], self._heard["c"])
        outcome, _, _ = session(self._tag, self._db, *self._after)
        return fresh and triple in self._accepted and outcome == "tag-rejected"
