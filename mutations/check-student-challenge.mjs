/**
 * Student Challenge: every mutation below breaks the CHALLENGER or the
 * CHECKER (never the display), and each must be caught by a named owning
 * assertion in an executed test. Syntax, import and unrelated runtime failures
 * do not count. Adapted from crypto-lab-nonce-collision's runner of the same
 * name; the restored source must pass the same tests it passed before.
 *
 * Writes test-results/student-challenge-mutations.json as evidence.
 */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'rfid-tag-break-challenge-mutations-'));
const CHALLENGE = "src/challenge/sasi-game.ts";
const TESTS = ["src/challenge/sasi-game.test.ts", "src/challenge/fixtures.test.ts"];
const digest = (text) => createHash('sha256').update(text).digest('hex');
// The game ships in the lazily loaded Challenge chunk, so the production build is
// fingerprinted over every script asset, not the index entry alone.
const productionBundle = () => {
  const files = readdirSync(join(temporary, 'dist/assets')).filter((name) => name.endsWith('.js')).sort();
  if (!files.some((name) => /^student-challenge-[^.]+\.js$/.test(name))) throw new Error(`Expected a student-challenge-<hash>.js chunk, found ${files.join(', ') || 'none'}.`);
  const h = createHash('sha256');
  for (const file of files) h.update(file).update(readFileSync(join(temporary, 'dist/assets', file)));
  return { file: files.join(' '), sha256: h.digest('hex') };
};
const originals = Object.fromEntries([CHALLENGE].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

/** Each mutation names the test title that must fail with an assertion. */
const owners = {
  "inverted scorer": "the worked program wins exactly as predicted: one-entry 1, two-entry 1, no-transcript 0",
  "a replay counts as fresh": "the win needs all three: a fresh message, accepted by the tag in this game, and the reader locked out",
  "an unaccepted message counts": "the win needs all three: a fresh message, accepted by the tag in this game, and the reader locked out",
  "no lockout needed": "the win needs all three: a fresh message, accepted by the tag in this game, and the reader locked out",
  "97 sends allowed": "FAIL-CLOSED: bad sends, too many sends, arguments to listen, a malformed answer, sticky failure, a closed game",
  "a short list accepted": "FAIL-CLOSED: bad sends, too many sends, arguments to listen, a malformed answer, sticky failure, a closed game",
  "uppercase hex accepted": "FAIL-CLOSED: bad sends, too many sends, arguments to listen, a malformed answer, sticky failure, a closed game",
  "arguments to listen accepted": "FAIL-CLOSED: bad sends, too many sends, arguments to listen, a malformed answer, sticky failure, a closed game",
  "the transcript leaks in no-transcript": "the worked program wins exactly as predicted: one-entry 1, two-entry 1, no-transcript 0",
  "forgotten sticky failure": "FAIL-CLOSED: bad sends, too many sends, arguments to listen, a malformed answer, sticky failure, a closed game",
  "any answer shape accepted": "FAIL-CLOSED: bad sends, too many sends, arguments to listen, a malformed answer, sticky failure, a closed game",
  "secrets not from crypto randomness": "draws exactly 96 random bytes per game and refuses a bad random source",
  "the overheard session is not the one the tag ran": "the KAT world: listen returns the brief’s A, B, C; the accepted send is the 59th, k = 58; the reader is then rejected",
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ["inverted scorer", [[CHALLENGE, "const won = fresh && tookIt && lockedOut;", "const won = !(fresh && tookIt && lockedOut);"]]],
  ["a replay counts as fresh", [[CHALLENGE, "const fresh = key(f.a, f.b, f.c) !== key(world.heard.a, world.heard.b, world.heard.c);", "const fresh = key(f.a, f.b, f.c) !== key(world.heard.a, world.heard.b, world.heard.c) || accepted.size > 0;"]]],
  ["an unaccepted message counts", [[CHALLENGE, "const tookIt = accepted.has(key(f.a, f.b, f.c));", "const tookIt = accepted.has(key(f.a, f.b, f.c)) || fresh;"]]],
  ["no lockout needed", [[CHALLENGE, "const lockedOut = genuine.outcome === 'tag-rejected';", "const lockedOut = genuine.outcome !== 'unknown-tag';"]]],
  ["97 sends allowed", [[CHALLENGE, "if (sends >= SENDS) throw new RangeError(BUDGET_MESSAGE);", "if (sends >= SENDS + 1) throw new RangeError(BUDGET_MESSAGE);"]]],
  ["a short list accepted", [[CHALLENGE, "Array.isArray(v) && v.length === 3 &&", "Array.isArray(v) && v.length >= 1 &&"]]],
  ["uppercase hex accepted", [[CHALLENGE, "const HEX24 = /^[0-9a-f]{24}$/;", "const HEX24 = /^[0-9a-fA-F]{24}$/;"]]],
  ["arguments to listen accepted", [[CHALLENGE, "if (!(argument === undefined || (Array.isArray(argument) && argument.length === 0)))", "if (!(argument === undefined || Array.isArray(argument)))"]]],
  ["the transcript leaks in no-transcript", [[CHALLENGE, "return (ex.heard ? { ...world.heard } : null) as unknown as WireValue;", "return ({ ...world.heard }) as unknown as WireValue;"]]],
  ["forgotten sticky failure", [[CHALLENGE, "    if (failure) throw failure;\n    if (closed)", "    if (closed)"]]],
  ["any answer shape accepted", [[CHALLENGE, "Object.keys(o).sort().join() !== 'a,b,c'", "Object.keys(o).length < 3"]]],
  ["secrets not from crypto randomness", [[CHALLENGE, "const bytes = platform.randomBytes(GAME_BYTES);", "const bytes = platform.randomBytes(GAME_BYTES + 1).slice(0, GAME_BYTES);"]]],
  ["the overheard session is not the one the tag ran", [[CHALLENGE, "heard: { ids: hex(w(1)), a: hex(s.abc.a),", "heard: { ids: hex(w(1)), a: hex(s.abc.a ^ 1n),"]]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineBundle: null,
  validationCommand: 'npm run build',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restoredBundle: null,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };
const SKIP = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, { recursive: true, filter: (src) => !SKIP.has(src.slice(root.length + 1).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  evidence.baselineBundle = productionBundle();
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = productionBundle();
    if (mutatedBundle.sha256 === evidence.baselineBundle.sha256) throw new Error(`SURVIVED BUILD HASH: ${name}`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((t) => t.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((t) => t !== owner).map((t) => t.name),
      typecheckPassed: true,
      buildPassed: true,
      productionBundle: mutatedBundle,
      productionBundleChanged: true,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  requireBuild('Restoration');
  evidence.restoredBundle = productionBundle();
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && evidence.restoredBundle.sha256 === evidence.baselineBundle.sha256
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  const serializedEvidence = JSON.stringify(evidence, null, 2) + '\n';
  mkdirSync(join(root, 'test-results'), { recursive: true });
  mkdirSync(join(root, 'docs/evidence'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), serializedEvidence);
  writeFileSync(join(root, 'docs/evidence/student-challenge-mutations.json'), serializedEvidence);
  rmSync(temporary, { recursive: true, force: true });
}
