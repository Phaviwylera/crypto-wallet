import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { normalizeZ } from '@noble/curves/abstract/curve.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { scalarScannerSectionMarkup } from '../src/scalar-scanner/section.js';
import {
  MAX_TIME_BUDGET_SECONDS,
  SECP256K1_ORDER,
  TOY_CURVES,
  birthdayProbabilityDisplay,
  buildPostProcessingReport,
  buildSyntheticCollisionSample,
  estimateCollisionDistribution,
  evaluateBudgetStatus,
  executeCollisionFinalStep,
  formatCountCompact,
  formatDuration,
  formatLongEta,
  formatPostProcessingText,
  formatPrivateKeyHex,
  initSecpPoint,
  modInverse,
  parseEthereumAddress,
  parseScalarInput,
  parseSecp256k1PublicKey,
  runToyRhoSync,
  solveLinearCongruence,
  stepSecpRho,
  toyMul,
  validateRhoOptions,
  validateTargetPair,
} from '../src/scalar-scanner/rho-core.js';

test('Scalar scanner has its own page entry, CSP and Vercel rewrites', async () => {
  const vite = await readFile(new URL('../vite.config.js', import.meta.url), 'utf8');
  assert.match(vite, /scalarScanner: new URL\('\.\/scalar-scanner\.html'/);
  assert.match(vite, /main: new URL\('\.\/index\.html'/);
  assert.match(vite, /auditor: new URL\('\.\/auditor\.html'/);
  assert.match(vite, /quantum: new URL\('\.\/quantum\.html'/);

  const vercel = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
  assert.deepEqual(vercel.rewrites[0], { source: '/auditor', destination: '/auditor.html' });
  assert.deepEqual(vercel.rewrites.find((r) => r.source === '/scalar-scanner'), { source: '/scalar-scanner', destination: '/scalar-scanner.html' });
  assert.deepEqual(vercel.rewrites.find((r) => r.source === '/scalar-scanner.html'), { source: '/scalar-scanner.html', destination: '/scalar-scanner.html' });
  assert.deepEqual(vercel.rewrites.at(-1), { source: '/(.*)', destination: '/index.html' });

  const html = await readFile(new URL('../scalar-scanner.html', import.meta.url), 'utf8');
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /id="scalar-scanner-app"/);
  assert.match(html, /src\/scalar-scanner\/main\.js/);
});

test('main lab renames Scanner to Native scanner and adds Scalar scanner tab and section', async () => {
  const main = await readFile(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.doesNotMatch(main, /<a href="#native-puzzle">Scanner<\/a>/);
  assert.match(main, /<a href="#native-puzzle">Native scanner<\/a>/);
  assert.match(main, /<a href="\/scalar-scanner\.html">Scalar scanner/);
  assert.match(main, /href="#scalar-scanner">Scalar scanner<\/a>/);
  assert.match(main, /scalarScannerSectionMarkup\(\)/);

  const section = scalarScannerSectionMarkup();
  assert.match(section, /id="scalar-scanner"/);
  assert.match(section, /href="\/scalar-scanner\.html"/);
  assert.match(section, /Pollard’s Rho/);

  const quantum = await readFile(new URL('../src/quantum/main.js', import.meta.url), 'utf8');
  assert.match(quantum, /href="\/scalar-scanner\.html">Scalar scanner<\/a>/);
  const auditor = await readFile(new URL('../src/security/main.js', import.meta.url), 'utf8');
  assert.match(auditor, /href="\/scalar-scanner\.html"/);
});

test('no third-party target address or fake hardcoded return 10000000 exists in Scalar scanner code', async () => {
  const files = ['../scalar-scanner.html', '../src/scalar-scanner/main.js', '../src/scalar-scanner/rho-core.js', '../src/scalar-scanner/rho-worker.js', '../src/scalar-scanner/section.js'];
  for (const rel of files) {
    const content = await readFile(new URL(rel, import.meta.url), 'utf8');
    assert.doesNotMatch(content, /ae38b2153413f1f8438340963f298e39e3b25e04/i, rel);
    assert.doesNotMatch(content, /04009c23b8a9e90ed79060eb6833dd90/i, rel);
  }
});

test('validates Ethereum addresses and uncompressed/compressed secp256k1 public keys', () => {
  // Generator G (scalar d = 1) is the standard public secp256k1 base point.
  const baseUncompressed = `0x${bytesToHex(secp256k1.Point.BASE.toBytes(false))}`;
  const baseCompressed = `0x${bytesToHex(secp256k1.Point.BASE.toBytes(true))}`;
  const expectedAddr = '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf';

  const parsedU = parseSecp256k1PublicKey(baseUncompressed);
  assert.equal(parsedU.valid, true);
  assert.equal(parsedU.format, 'uncompressed');
  assert.equal(parsedU.derivedAddress, expectedAddr);

  const parsedC = parseSecp256k1PublicKey(baseCompressed);
  assert.equal(parsedC.valid, true);
  assert.equal(parsedC.format, 'compressed');
  assert.equal(parsedC.derivedAddress, expectedAddr);

  assert.equal(parseEthereumAddress(expectedAddr).checksumStatus, 'valid');
  assert.equal(parseEthereumAddress(expectedAddr.toLowerCase()).checksumStatus, 'unchecked');
  assert.equal(parseEthereumAddress('0x7e5F4552091A69125d5DfCb7b8C2659029395Bdf').checksumStatus, 'mismatch');

  const ok = validateTargetPair(expectedAddr, baseUncompressed);
  assert.equal(ok.valid, true);
  assert.equal(ok.addressMatched, true);

  const emptyAddr = validateTargetPair('', baseCompressed);
  assert.equal(emptyAddr.valid, true);
  assert.equal(emptyAddr.effectiveAddress, expectedAddr);

  const mismatch = validateTargetPair('0x0000000000000000000000000000000000000001', baseUncompressed);
  assert.equal(mismatch.valid, false);
  assert.equal(mismatch.addressMatched, false);

  const badPoint = parseSecp256k1PublicKey(`0x04${'00'.repeat(64)}`);
  assert.equal(badPoint.valid, false);
});

test('validates rho options including optional maxSeconds and rejects out-of-range values', () => {
  const valid = validateRhoOptions({ maxIterations: '2,000,000', startA: '1', startB: '0' });
  assert.equal(valid.maxIterations, 2_000_000);
  assert.equal(valid.maxSeconds, null);
  assert.equal(valid.startA, 1n);
  assert.equal(valid.startB, 0n);

  assert.equal(validateRhoOptions({ maxIterations: '5000', maxSeconds: '' }).maxSeconds, null);
  assert.equal(validateRhoOptions({ maxIterations: '5000', maxSeconds: '0' }).maxSeconds, null);
  assert.equal(validateRhoOptions({ maxIterations: '5000', maxSeconds: '300' }).maxSeconds, 300);
  assert.equal(validateRhoOptions({ maxIterations: '5000', maxSeconds: String(MAX_TIME_BUDGET_SECONDS) }).maxSeconds, MAX_TIME_BUDGET_SECONDS);

  assert.throws(() => validateRhoOptions({ maxIterations: '0' }));
  assert.throws(() => validateRhoOptions({ maxIterations: '999999999' }));
  assert.throws(() => validateRhoOptions({ maxIterations: '100', maxSeconds: '-5' }));
  assert.throws(() => validateRhoOptions({ maxIterations: '100', maxSeconds: '12.5' }));
  assert.throws(() => validateRhoOptions({ maxIterations: '100', maxSeconds: String(MAX_TIME_BUDGET_SECONDS + 1) }));
  assert.throws(() => validateRhoOptions({ maxIterations: '10', startA: '0', startB: '0' }));
  assert.throws(() => validateRhoOptions({ maxIterations: '10', startA: SECP256K1_ORDER.toString(), startB: '1' }));
});

test('estimateCollisionDistribution and evaluateBudgetStatus distinguish hard-stop cap from Rayleigh avg & tails', () => {
  const toyDist = estimateCollisionDistribution(17107n);
  assert.equal(toyDist.isAstronomical, false);
  assert.ok(toyDist.medianP50 < toyDist.expectedMean);
  assert.ok(toyDist.expectedMean < toyDist.tailP90);
  assert.ok(toyDist.tailP90 < toyDist.tailP99);
  assert.ok(Math.abs(toyDist.tailP90 / toyDist.expectedMean - 1.71) < 0.05);
  assert.ok(Math.abs(toyDist.tailP99 / toyDist.expectedMean - 2.42) < 0.05);

  const secpDist = estimateCollisionDistribution(SECP256K1_ORDER);
  assert.equal(secpDist.isAstronomical, true);

  const within = evaluateBudgetStatus({ iteration: 10, maxIterations: 10_000, ratePerSec: 1000, order: 17107n });
  assert.equal(within.advisoryLevel, 'within_budget');
  assert.equal(within.bindingHardStop, 'iteration_cap');

  const tail = evaluateBudgetStatus({ iteration: 400, maxIterations: 10_000, ratePerSec: 1000, order: 17107n });
  assert.equal(tail.advisoryLevel, 'tail');
  assert.equal(tail.inWorstCaseTail, true);
  assert.match(tail.advisoryBadge, /^TAIL · /);

  const secpHard = evaluateBudgetStatus({
    iteration: 1000,
    maxIterations: 2_000_000,
    elapsedMs: 100,
    maxSeconds: 30,
    ratePerSec: 10_000,
    order: SECP256K1_ORDER,
  });
  assert.equal(secpHard.advisoryLevel, 'hard_stop');
  assert.equal(secpHard.advisoryBadge, 'HARD STOP ENFORCED');
  assert.equal(secpHard.bindingHardStop, 'time_budget');
  assert.ok(secpHard.effectiveHardStopMs <= 30_000);
  assert.match(formatLongEta(secpHard.avgCollisionEtaMs), /universe age/);
  assert.match(formatCountCompact(secpDist.expectedMean), /^~4\.26e\+38$/);

  const toyCapped = evaluateBudgetStatus({ iteration: 0, maxIterations: 50, ratePerSec: 100, order: 17107n });
  assert.equal(toyCapped.advisoryLevel, 'hard_stop');
});

test('buildPostProcessingReport and formatPostProcessingText summarize early halt, hard stops, and branch audit', () => {
  const earlyRun = {
    status: 'collision',
    mode: 'toy',
    curveLabel: '15-bit · n = 17,107',
    targetLabel: 'P=(10, 20)',
    order: 17107n,
    startA: '1',
    startB: '0',
    iteration: 120,
    maxIterations: 2_000_000,
    maxSeconds: 60,
    elapsedMs: 14.5,
    ratePerSec: 8275,
    branchCounts: { dbl: 120, addG: 118, addP: 122, inf: 0 },
    scalarDecimal: '12345',
    scalarHex: '0x3039',
    verified: true,
    tortoise: { xHex: '0x01' },
    hare: { xHex: '0x01' },
  };
  const earlyReport = buildPostProcessingReport(earlyRun);
  assert.equal(earlyReport.stopCode, 'EARLY_COLLISION');
  assert.equal(earlyReport.haltedEarly, true);
  assert.equal(earlyReport.iterationsSaved, 2_000_000 - 120);
  assert.equal(earlyReport.branchAudit.status, 'balanced');
  assert.equal(earlyReport.solution.verified, true);
  const text = formatPostProcessingText(earlyReport, earlyRun);
  assert.match(text, /stop_code: EARLY_COLLISION/);
  assert.match(text, /halted_early: true/);
  assert.match(text, /verified_scalar_decimal: 12345/);

  const timeoutReport = buildPostProcessingReport({
    ...earlyRun,
    status: 'timeout',
    mode: 'secp256k1',
    order: SECP256K1_ORDER,
    iteration: 2_000_000,
    scalarDecimal: null,
    verified: false,
  });
  assert.equal(timeoutReport.stopCode, 'HARD_STOP_ITERATIONS');
  assert.equal(timeoutReport.haltedEarly, false);
  assert.equal(timeoutReport.iterationsSaved, 0);
  assert.equal(timeoutReport.solution, null);

  const timeReport = buildPostProcessingReport({
    ...earlyRun,
    status: 'time_limit',
    iteration: 45_000,
    maxSeconds: 5,
    scalarDecimal: null,
    verified: false,
  });
  assert.equal(timeReport.stopCode, 'HARD_STOP_TIME');
  assert.equal(timeReport.haltedEarly, true);
  assert.equal(timeReport.iterationsSaved, 2_000_000 - 45_000);
});

test('modular inverse and linear congruence solve valid collisions and flag degenerate ones', () => {
  const inv = modInverse(7n, 1093n);
  assert.equal((7n * inv) % 1093n, 1n);

  // Pick secret d = 317 mod 1093, two representations of same point:
  // aT + bT*d === aH + bH*d (mod 1093)
  const d = 317n;
  const n = 1093n;
  const bT = 12n;
  const bH = 55n;
  const aH = 100n;
  const aT = (aH + (bH - bT) * d) % n;
  const solved = solveLinearCongruence(aT, bT, aH, bH, n);
  assert.equal(solved.solvable, true);
  assert.equal(solved.scalar, d);

  const degenerate = solveLinearCongruence(10n, 42n, 10n, 42n, n);
  assert.equal(degenerate.solvable, false);
  assert.match(degenerate.reason, /Degenerate collision/);
});

test('executeCollisionFinalStep verifies Stop -> Calculate -> Verify on secp256k1 and toy curves', () => {
  assert.equal(parseScalarInput('1,234_567', 'a'), 1234567n);
  assert.equal(parseScalarInput('0x12d687', 'a'), 1234567n);
  assert.throws(() => parseScalarInput('', 'a'));
  assert.throws(() => parseScalarInput('not-a-number', 'a'));
  assert.throws(() => parseScalarInput('0', 'a', { allowZero: false }));
  assert.throws(() => parseScalarInput(SECP256K1_ORDER.toString(), 'a', { modulus: SECP256K1_ORDER }));

  // Full 256-bit secp256k1 algebraic finish-line round trip via ephemeral sample
  const secpSample = buildSyntheticCollisionSample({ mode: 'secp256k1' });
  const secpOk = executeCollisionFinalStep(secpSample);
  assert.equal(secpOk.status, 'verified');
  assert.equal(secpOk.verified, true);
  assert.equal(secpOk.collisionConfirmed, true);
  assert.equal(secpOk.matchesTargetPoint, true);
  assert.equal(secpOk.matchesTargetAddress, true);
  assert.equal(secpOk.congruence.inverseVerified, true);
  assert.equal(secpOk.congruence.congruenceVerified, true);
  assert.equal(secpOk.steps.stop.passed, true);
  assert.equal(secpOk.steps.calculate.passed, true);
  assert.equal(secpOk.steps.verify.passed, true);
  assert.equal(secpOk.derivedPublicKeyUncompressed, secpSample.publicKeyHex);
  assert.equal(secpOk.derivedAddress, secpSample.expectedAddress);

  // Compute-only mode without target pubkey/address flags pending verification
  const secpComputed = executeCollisionFinalStep({
    mode: 'secp256k1',
    aT: secpSample.aT,
    bT: secpSample.bT,
    aH: secpSample.aH,
    bH: secpSample.bH,
  });
  assert.equal(secpComputed.status, 'computed');
  assert.equal(secpComputed.verified, false);
  assert.equal(secpComputed.scalarDecimal, secpOk.scalarDecimal);
  assert.equal(secpComputed.steps.verify.skipped, true);

  // Wrong target address or non-colliding coefficients fail verification honestly
  const secpBadAddr = executeCollisionFinalStep({
    ...secpSample,
    expectedAddress: '0x0000000000000000000000000000000000000001',
  });
  assert.equal(secpBadAddr.status, 'mismatch');
  assert.equal(secpBadAddr.verified, false);
  assert.equal(secpBadAddr.matchesTargetAddress, false);

  const secpDegen = executeCollisionFinalStep({
    ...secpSample,
    bH: secpSample.bT,
  });
  assert.equal(secpDegen.status, 'degenerate');
  assert.equal(secpDegen.verified, false);
  assert.equal(secpDegen.steps.verify.skipped, true);

  // Toy curve round trip & mismatch
  const toySample = buildSyntheticCollisionSample({ mode: 'toy', curveId: 'toy-15' });
  const toyOk = executeCollisionFinalStep({
    mode: 'toy',
    curveId: toySample.curveId,
    targetPoint: { x: toySample.targetX, y: toySample.targetY },
    aT: toySample.aT,
    bT: toySample.bT,
    aH: toySample.aH,
    bH: toySample.bH,
  });
  assert.equal(toyOk.status, 'verified');
  assert.equal(toyOk.verified, true);
  assert.equal(toyOk.collisionConfirmed, true);
  assert.equal(toyOk.matchesTargetPoint, true);

  const toyMismatch = executeCollisionFinalStep({
    mode: 'toy',
    curveId: toySample.curveId,
    targetPoint: { x: toySample.targetX, y: toySample.targetY },
    aT: String((BigInt(toySample.aT) + 1n) % 17107n),
    bT: toySample.bT,
    aH: toySample.aH,
    bH: toySample.bH,
  });
  assert.equal(toyMismatch.status, 'mismatch');
  assert.equal(toyMismatch.verified, false);
  assert.equal(toyMismatch.collisionConfirmed, false);
});

test('stepSecpRho preserves invariant R = a*G + b*P across all branches including infinity', () => {
  const G = secp256k1.Point.BASE;
  const d = 424242n;
  const P = G.multiply(d);
  let pt = initSecpPoint(3n, 5n, P);
  let a = 3n;
  let b = 5n;
  const seen = new Set();

  for (let i = 0; i < 60; i += 1) {
    const norm = pt.is0() ? pt : normalizeZ(secp256k1.Point, [pt])[0];
    const next = stepSecpRho(norm, a, b, P);
    seen.add(next.branch);
    pt = next.point;
    a = next.a;
    b = next.b;
    const expectedScalar = (a + b * d) % SECP256K1_ORDER;
    const expectedPoint = expectedScalar === 0n ? secp256k1.Point.ZERO : G.multiply(expectedScalar);
    assert.equal(pt.equals(expectedPoint), true, `invariant broke at step ${i + 1} (${next.branch})`);
  }
  assert.ok(seen.has('dbl') && seen.has('addG') && seen.has('addP'), `expected all 3 branches, got ${[...seen]}`);

  // Explicitly test point-at-infinity branch preserving invariant.
  const infStep = stepSecpRho(secp256k1.Point.ZERO, 9n, 4n, P);
  assert.equal(infStep.branch, 'inf');
  assert.equal(infStep.point.equals(G), true);
  assert.equal(infStep.a, 10n);
  assert.equal(infStep.b, 4n);
});

test('all built-in toy curves are valid prime-order y² = x³ + 7 (mod p) curves and Pollard Rho solves discrete logs', () => {
  for (const curve of TOY_CURVES) {
    assert.equal((curve.G.y * curve.G.y - (curve.G.x ** 3n + 7n)) % curve.p, 0n, curve.id);
    assert.equal(toyMul(curve.n, curve.G, curve.p), null, curve.id);
  }

  for (const [curveId, secret] of [['toy-11', 731n], ['toy-15', 12345n], ['toy-16', 44444n]]) {
    let result = null;
    for (let seed = 1n; seed <= 5n; seed += 1n) {
      result = runToyRhoSync({ curveId, secretScalar: secret, maxIterations: 25_000, startA: seed, startB: seed - 1n });
      if (result.status === 'collision') break;
    }
    assert.equal(result.status, 'collision', curveId);
    assert.equal(result.verified, true, curveId);
    assert.equal(result.scalar, secret, curveId);
  }
});

test('rho-worker halts early on toy collision, enforces iteration cap, and enforces wall-clock time_limit', async () => {
  const messages = [];
  let resolveDone;
  globalThis.self = {
    postMessage: (msg) => {
      messages.push(msg);
      if (msg.type !== 'progress' && resolveDone) resolveDone(msg);
    },
  };
  await import('../src/scalar-scanner/rho-worker.js');

  const toyResult = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({ data: { type: 'start', runId: 1, mode: 'toy', curveId: 'toy-11', secretScalar: '519', maxIterations: 2_000_000, startA: '1', startB: '0', chunkSize: 500 } });
  });
  assert.equal(toyResult.type, 'collision');
  assert.equal(toyResult.stopReason, 'EARLY_COLLISION');
  assert.equal(toyResult.verified, true);
  assert.equal(toyResult.scalarDecimal, '519');
  assert.equal(toyResult.haltedEarly, true);
  assert.ok(toyResult.iteration < 500, `expected early halt inside first chunk, got ${toyResult.iteration}`);
  assert.equal(toyResult.iterationsSaved, 2_000_000 - toyResult.iteration);
  assert.equal(toyResult.finalStep?.status, 'verified');
  assert.equal(toyResult.finalStep?.collisionConfirmed, true);
  assert.equal(toyResult.finalStep?.congruence.inverseVerified, true);
  assert.equal(toyResult.finalStep?.congruence.congruenceVerified, true);
  assert.equal(toyResult.finalStep?.matchesTargetPoint, true);
  assert.ok(toyResult.elapsedMs > 0);

  // Small secp256k1 run must hit timeout honestly and NEVER emit a fake scalar like 10000000.
  const pubHex = `0x${bytesToHex(secp256k1.Point.BASE.multiply(42n).toBytes(false))}`;
  const secpResult = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({ data: { type: 'start', runId: 2, mode: 'secp256k1', publicKeyHex: pubHex, maxIterations: 15, startA: '1', startB: '0', chunkSize: 5 } });
  });
  assert.equal(secpResult.type, 'timeout');
  assert.equal(secpResult.stopReason, 'HARD_STOP_ITERATIONS');
  assert.equal(secpResult.haltedEarly, false);
  assert.equal(secpResult.iteration, 15);
  assert.equal(secpResult.iterationsSaved, 0);
  assert.equal(secpResult.scalarDecimal, undefined);
  assert.equal(secpResult.branchCounts.dbl + secpResult.branchCounts.addG + secpResult.branchCounts.addP + secpResult.branchCounts.inf, 45);

  // Wall-clock time budget must enforce HARD_STOP_TIME well before maxIterations.
  const timeResult = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({ data: { type: 'start', runId: 3, mode: 'secp256k1', publicKeyHex: pubHex, maxIterations: 2_000_000, maxSeconds: 0.02, startA: '1', startB: '0', chunkSize: 250 } });
  });
  assert.equal(timeResult.type, 'time_limit');
  assert.equal(timeResult.stopReason, 'HARD_STOP_TIME');
  assert.equal(timeResult.haltedEarly, true);
  assert.ok(timeResult.iteration < 2_000_000);
  assert.equal(timeResult.iterationsSaved, 2_000_000 - timeResult.iteration);
});

test('formatting helpers render elapsed time, hex private key, and birthday probabilities cleanly', () => {
  assert.equal(formatDuration(0), '00:00.0');
  assert.equal(formatDuration(65432), '01:05.4');
  assert.equal(formatDuration(3661900), '1h 01:01.9');
  assert.equal(formatPrivateKeyHex(255n), `0x${'0'.repeat(62)}ff`);
  assert.match(birthdayProbabilityDisplay(6_000_000, SECP256K1_ORDER), /e-\d+%/);
});

test('production Node server serves the Scalar scanner page when built', async () => {
  const dist = new URL('../dist/scalar-scanner.html', import.meta.url);
  if (!existsSync(dist)) return;
  const { createApp } = await import('../server/index.js');
  const app = createApp();
  const response = await app.request('/scalar-scanner.html');
  assert.equal(response.status, 200);
  assert.match(await response.text(), /Seedlab Scalar Scanner/);
});
