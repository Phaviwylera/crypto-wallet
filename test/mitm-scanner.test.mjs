import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { mitmScannerSectionMarkup } from '../src/mitm-scanner/section.js';
import {
  MAX_BOOK_SIZE,
  MAX_TIME_BUDGET_SECONDS,
  buildMitmPostProcessingReport,
  buildSyntheticMitmTarget,
  eip55Checksum,
  evaluateMitmBudget,
  formatMitmPostProcessingText,
  parseSuffixHex,
  runMitmSync,
  validateMitmOptions,
  verifyMitmMatch,
} from '../src/mitm-scanner/mitm-core.js';

function pubAndAddr(scalar) {
  const bytes = secp256k1.Point.BASE.multiply(BigInt(scalar)).toBytes(false);
  return {
    publicKeyHex: `0x${bytesToHex(bytes)}`,
    address: eip55Checksum(keccak_256(bytes.slice(1)).slice(12)),
  };
}

test('MITM scanner has its own page entry, CSP, and Vercel rewrites preserving order', async () => {
  const vite = await readFile(new URL('../vite.config.js', import.meta.url), 'utf8');
  assert.match(vite, /mitmScanner: new URL\('\.\/mitm-scanner\.html'/);
  assert.match(vite, /scalarScanner: new URL\('\.\/scalar-scanner\.html'/);
  assert.match(vite, /main: new URL\('\.\/index\.html'/);

  const vercel = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
  assert.deepEqual(vercel.rewrites[0], { source: '/auditor', destination: '/auditor.html' });
  assert.deepEqual(vercel.rewrites.find((r) => r.source === '/mitm-scanner'), { source: '/mitm-scanner', destination: '/mitm-scanner.html' });
  assert.deepEqual(vercel.rewrites.find((r) => r.source === '/mitm-scanner.html'), { source: '/mitm-scanner.html', destination: '/mitm-scanner.html' });
  assert.deepEqual(vercel.rewrites.at(-1), { source: '/(.*)', destination: '/index.html' });

  const html = await readFile(new URL('../mitm-scanner.html', import.meta.url), 'utf8');
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /id="mitm-scanner-app"/);
  assert.match(html, /src\/mitm-scanner\/main\.js/);
});

test('MITM scanner is linked as a separate tab and section while keeping Native & Scalar scanners separate', async () => {
  const main = await readFile(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.match(main, /<a href="#native-puzzle">Native scanner<\/a>/);
  assert.match(main, /<a href="\/scalar-scanner\.html">Scalar scanner/);
  assert.match(main, /<a href="\/mitm-scanner\.html">MITM scanner/);
  assert.match(main, /href="#mitm-scanner">MITM scanner<\/a>/);
  assert.match(main, /mitmScannerSectionMarkup\(\)/);

  const section = mitmScannerSectionMarkup();
  assert.match(section, /id="mitm-scanner"/);
  assert.match(section, /href="\/mitm-scanner\.html"/);

  const scalar = await readFile(new URL('../src/scalar-scanner/main.js', import.meta.url), 'utf8');
  assert.match(scalar, /href="\/mitm-scanner\.html">MITM scanner<\/a>/);
  const quantum = await readFile(new URL('../src/quantum/main.js', import.meta.url), 'utf8');
  assert.match(quantum, /href="\/mitm-scanner\.html">MITM scanner<\/a>/);
  const auditor = await readFile(new URL('../src/security/main.js', import.meta.url), 'utf8');
  assert.match(auditor, /href="\/mitm-scanner\.html"/);
});

test('no third-party target address or public key is hardcoded in MITM scanner files', async () => {
  const files = [
    '../mitm-scanner.html',
    '../src/mitm-scanner/main.js',
    '../src/mitm-scanner/mitm-core.js',
    '../src/mitm-scanner/mitm-worker.js',
    '../src/mitm-scanner/section.js',
  ];
  for (const rel of files) {
    const content = await readFile(new URL(rel, import.meta.url), 'utf8');
    assert.doesNotMatch(content, /ae38b2153413f1f8438340963f298e39e3b25e04/i, rel);
    assert.doesNotMatch(content, /04009c23b8a9e90ed79060eb6833dd90/i, rel);
  }
});

test('parseSuffixHex and validateMitmOptions validate strategies and reject out-of-range inputs', () => {
  const sfx = parseSuffixHex('0xAAAA');
  assert.equal(sfx.hex, '0xaaaa');
  assert.equal(sfx.bits, 16);
  assert.equal(sfx.value, 0xaaaan);
  assert.equal(sfx.reducedKeyBits, 240);
  assert.throws(() => parseSuffixHex(''));
  assert.throws(() => parseSuffixHex('0xZZZZ'));

  const lowOpts = validateMitmOptions({
    strategy: 'hybrid_low_bits',
    lastBits: 64,
    upperPrefix: '0x1234',
    startOffset: '100',
    bookSize: 256,
    giantSteps: 512,
    maxSeconds: '60',
  });
  assert.equal(lowOpts.effectiveSpaceBits, 64);
  assert.equal(lowOpts.anchorScalar, (0x1234n << 64n) + 100n);
  assert.equal(lowOpts.windowWidth, 256n * 512n);
  assert.equal(lowOpts.totalOpsBudget, 768);
  assert.equal(lowOpts.maxSeconds, 60);

  const sfxOpts = validateMitmOptions({ strategy: 'hybrid_suffix', suffixHex: '0xdeadbeef', bookSize: 128, giantSteps: 64 });
  assert.equal(sfxOpts.effectiveSpaceBits, 224);
  assert.equal(sfxOpts.suffix.bits, 32);

  const seqOpts = validateMitmOptions({ strategy: 'hybrid_seq_addr', giantSteps: 500, lastBits: 32 });
  assert.equal(seqOpts.bookSize, 0);
  assert.equal(seqOpts.estimatedMemoryBytes, 0);

  assert.throws(() => validateMitmOptions({ bookSize: 0 }));
  assert.throws(() => validateMitmOptions({ bookSize: MAX_BOOK_SIZE + 1 }));
  assert.throws(() => validateMitmOptions({ maxSeconds: MAX_TIME_BUDGET_SECONDS + 1 }));
  assert.throws(() => validateMitmOptions({ strategy: 'hybrid_low_bits', lastBits: 8, startOffset: '256' }));
});

test('runMitmSync solves hybrid last-64-bit, known suffix, pure strided MITM, and sequential targets honestly', () => {
  // 1. Hybrid last-64-bit with non-zero upper 192-bit prefix
  const prefix = 0xfeedfacecafebeef123456n;
  const lowSecret = 5000n + 17n * 64n + 41n; // offset 5000, j=17, d1=41
  const fullLowKey = (prefix << 64n) + lowSecret;
  const t1 = pubAndAddr(fullLowKey);
  const r1 = runMitmSync({
    publicKeyHex: t1.publicKeyHex,
    expectedAddress: t1.address,
    strategy: 'hybrid_low_bits',
    lastBits: 64,
    upperPrefix: `0x${prefix.toString(16)}`,
    startOffset: '5000',
    bookSize: 64,
    giantSteps: 40,
  });
  assert.equal(r1.status, 'match');
  assert.equal(r1.d, fullLowKey);
  assert.equal(r1.d1, 41n);
  assert.equal(r1.giantIndex, 17);
  assert.equal(r1.receipt.verified, true);
  assert.equal(r1.receipt.meetConfirmed, true);

  // 2. Hybrid known hex suffix reduction: d = (high << 16) + 0xaaaa
  const highSecret = 10_000n + 9n * 32n + 19n;
  const sfxKey = (highSecret << 16n) + 0xaaaan;
  const t2 = pubAndAddr(sfxKey);
  const r2 = runMitmSync({
    publicKeyHex: t2.publicKeyHex,
    expectedAddress: t2.address,
    strategy: 'hybrid_suffix',
    suffixHex: '0xAAAA',
    startOffset: '10000',
    bookSize: 32,
    giantSteps: 20,
  });
  assert.equal(r2.status, 'match');
  assert.equal(r2.d, sfxKey);
  assert.equal(r2.receipt.verified, true);
  assert.equal(r2.receipt.suffix.matched, true);

  // 3. Pure MITM with large 256-bit anchor
  const anchor = 0x7a000000000000000000000000000000000000000000000000001000n;
  const pureKey = anchor + 12n * 50n + 23n;
  const t3 = pubAndAddr(pureKey);
  const r3 = runMitmSync({
    publicKeyHex: t3.publicKeyHex,
    expectedAddress: t3.address,
    strategy: 'pure_mitm',
    startOffset: `0x${anchor.toString(16)}`,
    bookSize: 50,
    giantSteps: 20,
  });
  assert.equal(r3.status, 'match');
  assert.equal(r3.d, pureKey);

  // 4. Exhausted window returns honestly without fabricating a key
  const outside = pubAndAddr(9_999_999_999n);
  const miss = runMitmSync({
    publicKeyHex: outside.publicKeyHex,
    strategy: 'hybrid_low_bits',
    lastBits: 64,
    startOffset: '0',
    bookSize: 16,
    giantSteps: 16,
  });
  assert.equal(miss.status, 'exhausted');
  assert.equal(miss.d, undefined);
});

test('verifyMitmMatch verifies authentic matches, flags mismatches, and supports synthetic generator', () => {
  const opts = validateMitmOptions({ strategy: 'hybrid_suffix', suffixHex: '0xbeef', bookSize: 128, giantSteps: 128 });
  const sample = buildSyntheticMitmTarget(opts);
  const ok = verifyMitmMatch({
    d1: sample.sampleD1,
    d2: sample.sampleD2,
    base: sample.sampleBase,
    suffixHex: sample.sampleSuffixHex,
    publicKeyHex: sample.publicKeyHex,
    expectedAddress: sample.address,
  });
  assert.equal(ok.status, 'verified');
  assert.equal(ok.verified, true);
  assert.equal(ok.meetConfirmed, true);
  assert.equal(ok.matchesTargetPoint, true);
  assert.equal(ok.matchesTargetAddress, true);
  assert.equal(ok.suffix.matched, true);

  const bad = verifyMitmMatch({
    d1: String(Number(sample.sampleD1) + 1),
    d2: sample.sampleD2,
    base: sample.sampleBase,
    suffixHex: sample.sampleSuffixHex,
    publicKeyHex: sample.publicKeyHex,
    expectedAddress: sample.address,
  });
  assert.equal(bad.status, 'mismatch');
  assert.equal(bad.verified, false);
  assert.equal(bad.meetConfirmed, false);

  const computed = verifyMitmMatch({ d1: '5', d2: '10', base: '0' });
  assert.equal(computed.status, 'computed');
  assert.equal(computed.verified, false);
  assert.equal(computed.scalarDecimal, '15');
});

test('evaluateMitmBudget and buildMitmPostProcessingReport compute hard stops, ops saved, and resume offset', () => {
  const covered = evaluateMitmBudget({
    effectiveSpaceBits: 16,
    windowWidth: 65536n,
    totalOpsBudget: 512,
  });
  assert.equal(covered.fullSpaceFitsWindow, true);
  assert.equal(covered.advisoryLevel, 'within_budget');

  const capped = evaluateMitmBudget({
    opsCompleted: 100,
    totalOpsBudget: 8192,
    elapsedMs: 500,
    maxSeconds: 5,
    ratePerSec: 200,
    effectiveSpaceBits: 64,
    windowWidth: 16_777_216n,
  });
  assert.equal(capped.advisoryLevel, 'hard_stop');
  assert.equal(capped.bindingHardStop, 'time_budget');

  const run = {
    status: 'exhausted',
    strategy: 'hybrid_low_bits',
    targetLabel: '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf',
    phase: 'meet',
    bookBuilt: 100,
    bookSize: 100,
    giantChecked: 50,
    giantSteps: 50,
    stride: '100',
    startOffset: '1000',
    upperPrefix: '0',
    effectiveSpaceBits: 64,
    elapsedMs: 250,
    bookElapsedMs: 120,
    ratePerSec: 600,
  };
  const report = buildMitmPostProcessingReport(run);
  assert.equal(report.stopCode, 'HARD_STOP_WINDOW');
  assert.equal(report.opsSaved, 0);
  assert.equal(report.checkpoint.nextResumeOffset, '6000');
  const text = formatMitmPostProcessingText(report, run);
  assert.match(text, /stop_code: HARD_STOP_WINDOW/);
  assert.match(text, /next_resume_offset: 6000/);
});

test('mitm-worker halts early on match, supports suffix & address-only sequential modes, and enforces hard stops', async () => {
  let resolveDone;
  globalThis.self = {
    postMessage: (msg) => {
      if (msg.type !== 'progress' && resolveDone) resolveDone(msg);
    },
  };
  await import('../src/mitm-scanner/mitm-worker.js');

  // Early halt on Hybrid last-64-bit match well before giantSteps budget
  const secret1 = (0xabn << 64n) + 3n * 64n + 29n;
  const target1 = pubAndAddr(secret1);
  const res1 = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({
      data: {
        type: 'start',
        runId: 1,
        publicKeyHex: target1.publicKeyHex,
        expectedAddress: target1.address,
        chunkSize: 32,
        options: { strategy: 'hybrid_low_bits', lastBits: 64, upperPrefix: '0xab', startOffset: '0', bookSize: 64, giantSteps: 2000 },
      },
    });
  });
  assert.equal(res1.type, 'match');
  assert.equal(res1.stopReason, 'EARLY_MITM_MATCH');
  assert.equal(res1.haltedEarly, true);
  assert.equal(res1.scalarDecimal, secret1.toString());
  assert.equal(res1.verified, true);
  assert.equal(res1.giantChecked, 4);
  assert.equal(res1.opsSaved, 64 + 2000 - (64 + 4));
  assert.equal(res1.receipt.verified, true);

  // Address-only sequential mode (no public key provided!)
  const secret2 = 500n + 14n;
  const target2 = pubAndAddr(secret2);
  const res2 = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({
      data: {
        type: 'start',
        runId: 2,
        publicKeyHex: '',
        expectedAddress: target2.address,
        chunkSize: 10,
        options: { strategy: 'hybrid_seq_addr', lastBits: 64, upperPrefix: '0', startOffset: '500', giantSteps: 100 },
      },
    });
  });
  assert.equal(res2.type, 'match');
  assert.equal(res2.scalarDecimal, secret2.toString());
  assert.equal(res2.haltedEarly, true);

  // Honest exhausted hard stop
  const missTarget = pubAndAddr(0x123456789abcdef012345n);
  const res3 = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({
      data: {
        type: 'start',
        runId: 3,
        publicKeyHex: missTarget.publicKeyHex,
        chunkSize: 16,
        options: { strategy: 'pure_mitm', startOffset: '0', bookSize: 16, giantSteps: 16 },
      },
    });
  });
  assert.equal(res3.type, 'exhausted');
  assert.equal(res3.stopReason, 'HARD_STOP_WINDOW');
  assert.equal(res3.haltedEarly, false);
  assert.equal(res3.opsSaved, 0);
  assert.equal(res3.scalarDecimal, undefined);

  // Wall-clock time_limit hard stop (check using high book size & 1s? pass 0.02 via runMitm? validateMitmOptions requires >=1s, so use maxSeconds=1)
  const res4 = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({
      data: {
        type: 'start',
        runId: 4,
        publicKeyHex: missTarget.publicKeyHex,
        chunkSize: 256,
        options: { strategy: 'pure_mitm', startOffset: '0', bookSize: 500_000, giantSteps: 500_000, maxSeconds: 1 },
      },
    });
  });
  assert.equal(res4.type, 'time_limit');
  assert.equal(res4.stopReason, 'HARD_STOP_TIME');
  assert.equal(res4.haltedEarly, true);
  assert.ok(res4.opsCompleted < 1_000_000);
});

test('production Node server serves the MITM scanner page when built', async () => {
  const dist = new URL('../dist/mitm-scanner.html', import.meta.url);
  if (!existsSync(dist)) return;
  const { createApp } = await import('../server/index.js');
  const app = createApp();
  const response = await app.request('/mitm-scanner.html');
  assert.equal(response.status, 200);
  assert.match(await response.text(), /Seedlab MITM Scanner/);
});
