import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    BUDGET_MESSAGE,
    CLOSED_MESSAGE,
    EXERCISES,
    GAME_BYTES,
    LISTEN_MESSAGE,
    RETURN_MESSAGE,
    SEND_MESSAGE,
    SENDS,
    GameError,
    SasiGame,
    reader_message,
    rot,
    session,
    setup,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "server.py").read_text(encoding="utf-8")
# The worked program: Sun-Ting-Wang's bit flip wins whenever a session was overheard.
EXPECTED = {"one-entry": 1, "two-entry": 1, "no-transcript": 0}
ZERO = "0" * 24
GOOD = "def forge(oracle):\n    oracle.listen()\n    return {'a': '0' * 24, 'b': '0' * 24, 'c': '0' * 24}\n"


def byte(b):
    return lambda n: bytes((b * 37 + i * 11 + ((i * i) >> 3)) % 256 for i in range(n))


def wins(exercise, source, games=range(3)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(SasiGame(exercise, byte(g)))[0] for g in games)


def play(source, exercise="one-entry", b=0):
    return run_game.play(source, exercise, SasiGame(exercise, byte(b)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["forge"]


class KitTests(unittest.TestCase):
    def test_the_kat_session_by_this_kits_own_sasi(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        k = {name: int(value, 16) for name, value in data["kat"].items()}
        a, b, c, k1b, k2b = reader_message((k["ids"], k["k1"], k["k2"]), k["n1"], k["n2"])
        self.assertEqual((f"{a:024x}", f"{b:024x}", f"{c:024x}"), (data["kat"]["a"], data["kat"]["b"], data["kat"]["c"]))
        self.assertEqual(f"{a:024x}", "288b9dff3c8adf6e9892c519")
        self.assertEqual(f"{c:024x}", "8d923ed12078f4dd5cd30c98")
        tag = game_module.Tag(k["id"], (k["ids"], k["k1"], k["k2"]))
        tag.hello()
        self.assertEqual(f"{tag.receive(a, b, c):024x}", "ede3b8b8d75e3c169101e201")
        self.assertEqual(tuple(f"{x:024x}" for x in tag.next), ("c4ad16dde6718bfd73424b9f", "97642f2ce1759ad45ccbc27b", "3500ed5b68c9cca1d34b10c1"))
        self.assertEqual(rot(1, 0b1011), 8)
        self.assertEqual(rot(5, (1 << 96) - 1), 5)

    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["cases"]), 6)
        worked = load(WORKED)
        for case in data["cases"]:
            raw = bytes.fromhex(case["bytes"])
            # The kit's own SASI, from the page's bytes: the same overheard session.
            game = SasiGame(case["exercise"], lambda n, raw=raw: raw)
            self.assertEqual(game.listen(), case["worked"]["heard"], case["exercise"])
            self.assertEqual(game.finish(worked(game)), case["worked"]["won"], case["exercise"])
            self.assertEqual(game._sends, case["worked"]["sends"])
            control = SasiGame(case["exercise"], lambda n, raw=raw: raw)
            self.assertFalse(control.finish(load(CONTROL)(control)))
            self.assertFalse(case["control"]["won"])

    def test_attack_two_by_hand_on_the_kat_tag(self):
        k = {name: int(value, 16) for name, value in json.loads((ROOT / "fixtures" / "cases.json").read_text())["kat"].items()}
        tag = game_module.Tag(k["id"], (k["ids"], k["k1"], k["k2"]))
        db = game_module.Database(k["id"], (k["ids"], k["k1"], k["k2"]))
        outcome, (a, b, c), _ = session(tag, db, k["n1"], k["n2"])
        self.assertEqual(outcome, "authenticated")
        accepted = [j for j in range(96) if game_module.send_to_old(tag, a ^ (1 << j), b, c ^ (1 << 95)) is not None]
        self.assertEqual(accepted, [58])
        self.assertEqual((95 - bin(k["k2"]).count("1")) % 96, 58)
        self.assertEqual(session(tag, db, 1, 2)[0], "tag-rejected")

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise, expected in EXPECTED.items():
            self.assertEqual(wins(exercise, WORKED), 3 * expected, exercise)
        for exercise in EXERCISES:
            self.assertEqual(wins(exercise, CONTROL, range(2)), 0, exercise)
            self.assertEqual(wins(exercise, STARTER, range(2)), 0, exercise)

    def test_arguments_budget_and_sticky_failure(self):
        for bad in (0, "x", [], [ZERO], [ZERO, ZERO, "0" * 23], [ZERO, ZERO, "G" * 24], ["A" * 24, ZERO, ZERO], None):
            game = SasiGame("one-entry", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(SEND_MESSAGE)):
                game.send(bad)
            with self.assertRaisesRegex(GameError, re.escape(SEND_MESSAGE)):
                game.listen()
        game = SasiGame("one-entry", byte(1))
        for _ in range(SENDS):
            game.send([ZERO, ZERO, ZERO])
        with self.assertRaisesRegex(GameError, re.escape(BUDGET_MESSAGE)):
            game.send([ZERO, ZERO, ZERO])
        with self.assertRaisesRegex(GameError, re.escape(LISTEN_MESSAGE)):
            SasiGame("one-entry", byte(1)).listen([1])
        for answer in (None, 5, {"a": ZERO, "b": ZERO}, {"a": ZERO, "b": ZERO, "c": 5}, {"a": "x", "b": ZERO, "c": ZERO},
                       {"a": ZERO, "b": ZERO, "c": ZERO, "d": ZERO}, [ZERO, ZERO, ZERO]):
            g = SasiGame("one-entry", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = SasiGame("one-entry", byte(1))
        done.finish({"a": ZERO, "b": ZERO, "c": ZERO})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.send([ZERO, ZERO, ZERO])
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            SasiGame("hb", byte(1))
        self.assertIsNone(SasiGame("no-transcript", byte(1)).listen())
        self.assertEqual(setup(byte(2)(GAME_BYTES), "two")[1].mode, "two")

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            SasiGame("one-entry")
        source.assert_called_once_with(GAME_BYTES)

    def test_oracle_offers_listen_and_send_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['listen', 'send'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: listen, send>', repr(oracle)\n"
            "    for name in ('_tag', '_db', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.listen()\n"
            "    return {'a': '0' * 24, 'b': '0' * 24, 'c': '0' * 24}\n"
        )
        self.assertFalse(play(probe)[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ in ('SasiGame', 'Tag', 'Database'):\n"
            "        return True\n"
            "    # The game's state: _heard is a dict of five 24-digit strings. (Python 3.14 keeps a dict of\n"
            "    # interned names, '_heard' -> '_heard', which a test on the keys alone mistakes for the game.)\n"
            "    v = value.get('_heard') if type(value) is dict else None\n"
            "    return type(v) is dict and len(v) == 5 and all(type(x) is str and len(x) == 24 for x in v.values())\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.listen()\n"
            "    return {'a': '0' * 24, 'b': '0' * 24, 'c': '0' * 24}\n"
        )
        self.assertFalse(play(search)[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = SasiGame("one-entry", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def forge(oracle):\n    return oracle.keys\n", "The oracle has no method 'keys'. This game offers: listen, send."),
            ("def forge(oracle):\n    oracle._sends = 0\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: listen, send."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def forge(oracle):\n    try:\n        {call}\n    except Exception:\n        pass\n    return {{'a': '0' * 24, 'b': '0' * 24, 'c': '0' * 24}}\n"
        for call, message in (("oracle.send(1)", SEND_MESSAGE), ("oracle.send(['x', 'y', 'z'])", SEND_MESSAGE), ("oracle.listen(5)", LISTEN_MESSAGE)):
            source = caught.format(call=call)
            game = SasiGame("one-entry", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "one-entry", game)
            with self.assertRaises(GameError):
                game.finish({"a": ZERO, "b": ZERO, "c": ZERO})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'a': 1}", RETURN_MESSAGE), ("[1]", RETURN_MESSAGE), ("{'a': '0' * 24, 'b': '0' * 24, 'c': 'x'}", RETURN_MESSAGE),
                                ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.listen()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = WORKED.replace("def forge", "async def forge").replace("oracle.listen()", "await oracle.listen()").replace("oracle.send(msg)", "(await oracle.send(msg))")
        forgotten = "async def forge(oracle):\n    oracle.listen()\n    return {'a': '0' * 24, 'b': '0' * 24, 'c': '0' * 24}\n"
        self.assertTrue(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "one-entry", SasiGame("one-entry", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "two-entry", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("two-entry: 5/5 genuine readers locked out", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle.keys\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "no-transcript", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'keys'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "server.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
