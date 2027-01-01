import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createSasiGame, EXERCISES, type ExerciseId, type ForgeAnswer } from './challenge/sasi-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `def forge(oracle) -> dict:
    # Sun, Ting and Wang's second attack. Flipping bit k of A flips bit k of n1.
    # For the one k that the rotation by w(K2) carries to bit 95, the new K2
    # changes only in its top bit, so C changes only in its top bit (the carry
    # out of bit 95 is thrown away). Flip that bit of C as well and the tag
    # accepts, computing a K2 the reader will never have.
    heard = oracle.listen()
    if heard is None:
        # Nothing overheard: there is no genuine message to modify.
        return {"a": "0" * 24, "b": "0" * 24, "c": "0" * 24}
    a, b, c = int(heard["a"], 16), int(heard["b"], 16), int(heard["c"], 16)
    for k in range(96):
        msg = [f"{a ^ (1 << k):024x}", f"{b:024x}", f"{c ^ (1 << 95):024x}"]
        if oracle.send(msg)["accepted"]:
            return {"a": msg[0], "b": msg[1], "c": msg[2]}
    return {"a": "0" * 24, "b": "0" * 24, "c": "0" * 24}
`;

export const PYTHON_CONTROL = `def forge(oracle) -> dict:
    # Control: replay the overheard message unchanged. The tag accepts it,
    # but it recomputes the very entry the reader already holds.
    heard = oracle.listen()
    if heard is None:
        return {"a": "0" * 24, "b": "0" * 24, "c": "0" * 24}
    oracle.send([heard["a"], heard["b"], heard["c"]])
    return {"a": heard["a"], "b": heard["b"], "c": heard["c"]}
`;

export const PYTHON_STARTER = `def forge(oracle) -> dict:
    # What an eavesdropper heard of one honest session, or None if nothing:
    # {"ids", "a", "b", "c", "d"}, each a 24-digit hex string (96 bits).
    heard = oracle.listen()
    if heard is None:
        return {"a": "0" * 24, "b": "0" * 24, "c": "0" * 24}
    # oracle.send([A, B, C]) poses as a reader: it asks for the tag's old IDS
    # (the one the overheard session used) and sends A, B, C. It returns
    # {"accepted": True or False, "d": the tag's reply or None, "sendsLeft": n}.
    # TODO: get the tag to accept a message that is not the one you heard,
    # and that leaves it out of step with its reader. This flips one bit of A.
    a = f"{int(heard['a'], 16) ^ 1:024x}"
    oracle.send([a, heard["b"], heard["c"]])
    return {"a": a, "b": heard["b"], "c": heard["c"]}
`;

const JS_WORKED = `async function forge(oracle) {
  const heard = await oracle.listen();
  const zero = '0'.repeat(24);
  if (heard === null) return { a: zero, b: zero, c: zero };
  const h = (x) => x.toString(16).padStart(24, '0');
  const a = BigInt('0x' + heard.a), b = BigInt('0x' + heard.b), c = BigInt('0x' + heard.c);
  for (let k = 0n; k < 96n; k++) {
    const msg = [h(a ^ (1n << k)), h(b), h(c ^ (1n << 95n))];
    if ((await oracle.send(msg)).accepted) return { a: msg[0], b: msg[1], c: msg[2] };
  }
  return { a: zero, b: zero, c: zero };
}`;
const JS_CONTROL = `async function forge(oracle) {
  const heard = await oracle.listen();
  const zero = '0'.repeat(24);
  if (heard === null) return { a: zero, b: zero, c: zero };
  await oracle.send([heard.a, heard.b, heard.c]);
  return { a: heard.a, b: heard.b, c: heard.c };
}`;
const starter = `async function forge(oracle) {
  const heard = await oracle.listen();
  const zero = '0'.repeat(24);
  if (heard === null) return { a: zero, b: zero, c: zero };
  const a = (BigInt('0x' + heard.a) ^ 1n).toString(16).padStart(24, '0');
  await oracle.send([a, heard.b, heard.c]);
  return { a, b: heard.b, c: heard.c };
}`;

const apiHint = 'async function forge(oracle) returns { a, b, c }, three 24-digit hex strings. await oracle.listen() returns the overheard session or null; await oracle.send([A, B, C]) sends to the tag’s old entry.';
const pythonApiHint = 'def forge(oracle) -> dict: return {"a": str, "b": str, "c": str}, the forged A‖B‖C as 24-digit lowercase hex strings. oracle.listen() takes no arguments and returns {"ids", "a", "b", "c", "d"} or None. oracle.send([A, B, C]) takes one list of three such strings, at most 96 times, and returns {"accepted", "d", "sendsLeft"}.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"a": ..., "b": ..., "c": ...}</code>: the forged message, each part a 24-digit lowercase hex string.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>heard = oracle.listen()</code>, <code>reply = oracle.send([a, b, c])</code>. A program that starts with <code>async def</code> must <code>await</code> both.'],
  ['Return shapes', 'Words are 96 bits. Turn hex into a number with <code>int(heard["a"], 16)</code>, flip bit k with <code>x ^ (1 &lt;&lt; k)</code>, and write it back with <code>f"{x:024x}"</code>.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in 96-bit words written as hex strings, not bytes. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'rfid-tag-break';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'rfid-tag-break';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  'one-entry': { best: '100%', why: 'One database entry, as Chien’s design keeps it. Flipping bit k of A and bit 95 of C is accepted for exactly one k, at most 96 sends; the tag then holds a K2 differing from the reader’s in its top bit, and the reader finds the tag’s IDS but fails its check.', control: 'Success 0%: a replay is accepted but is not a forgery, and it recomputes the entry the reader already has.' },
  'two-entry': { best: '100%', why: 'Two database entries stop Sun–Ting–Wang’s first attack, not this one: the tag’s next IDS is the reader’s, so the reader never falls back to the old entry, and the K2 mismatch rejects it every time.', control: 'Success 0%.' },
  'no-transcript': { best: '0%', why: 'With no overheard session there is no genuine A‖B‖C to modify. The tag accepts A‖B‖C only when C is the 96-bit value its keys dictate; guessing it is hopeless within 96 sends.', control: 'Success 0%.' },
};

function exercise(id: ExerciseId): StudentExercise<ForgeAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `A fresh SASI tag and its reader just ran one honest session${ex.heard ? ', and you overheard it' : ', which you did not hear'}. The reader’s database keeps ${ex.mode === 'one' ? 'one entry' : 'two entries'}. Make the tag accept a message it should not, so that the genuine reader is rejected from then on.`,
    inputHint: 'oracle.listen() returns the overheard IDS, A, B, C and D as hex strings, or None. oracle.send([A, B, C]) says whether the tag accepted.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which the tag accepted your fresh message and then rejected the genuine reader ÷ games. Each game draws a new tag, new keys and new nonces. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'Each game is real SASI: a tag with a static ID and two (IDS, K1, K2) entries, a reader’s database, and one honest session with fresh 96-bit nonces. Your sends reach the tag as a reader’s would; you never see a key.',
      budget: `At most 96 calls of oracle.send in each game; oracle.listen as often as you like.`,
      predict: 'Before you run: in which exercises can you lock the genuine reader out, and how many sends will it take?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Flip bit k of A and the top bit of C',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: replay the overheard message',
        prediction: e.control,
        explanation: 'The control shows that being accepted is not enough: a replay recomputes the reader’s own next entry, so nothing goes out of step.',
      },
    },
    createGame: () => createSasiGame(id),
  };
}

export const sasiExercises: readonly StudentExercise<ForgeAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountSasiChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: sasiExercises,
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Write a Python program that gets a genuine SASI tag to accept a forged message and locks its reader out for good — without ever learning a key.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'SASI was built to survive exactly this: every message carries a check, and the tag keeps an old entry in case a session is cut short. You play the attacker on the radio. You may overhear one honest session and then pose as a reader, as Sun, Ting and Wang did.',
    rules: 'Your program may call oracle.listen() and, at most 96 times, oracle.send([A, B, C]) with three 24-digit lowercase hex strings. It must return {"a", "b", "c"}. You win when that message is not the one you heard, the tag accepted it, and the genuine reader is rejected afterwards. A bad list, a 97th send, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with a new tag and new keys. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, every message you sent and whether the tag accepted it.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each exercise whether the reader can be locked out, and how many sends the worked program needs.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Explain why the flip of bit 95 of C always works once the right k is found, and why no other bit of C would do.',
        'Exhibit 05 shows why a second database entry stops one attack and not the other. Say what a repair would need.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what broke: a key, or the agreement between tag and reader.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-rfid-tag-break/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'rfid-tag-break-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'rfid-tag-break-experiment.json',
    onMount: adaptQuickReference,
  });
}
