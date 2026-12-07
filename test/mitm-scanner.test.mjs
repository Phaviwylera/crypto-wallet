import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { mitmScannerSectionMarkup } from '../src/mitm-scanner/section.js';
import {
  CompactPointBook,
  MAX_BOOK_SIZE,
  MAX_GIANT_STEPS,
  MAX_TIME_BUDGET_SECONDS,
  MAX_TOTAL_BOOK_RAM_BYTES,
  buildMitmPostProcessingReport,
  buildSyntheticMitmTarget,
  computeScalarRangeHex,
  eip55Checksum,
  estimateCompactBookBytes,
  evaluateMitmBudget,
  formatMitmPostProcessingText,
  nextWindowOffset,
  parseBatchCandidates,
  parseCheckpoint,
  parseSuffixHex,
  runMitmSync,
  serializeCheckpoint,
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

test('v2 CompactPointBook handles duplicate 64-bit fingerprints losslessly and keeps RAM compact', () => {
  const book = new CompactPointBook(32);
  const dupFp = 0x123456789abcdef1n;
  book.insert(dupFp, 7);
  book.insert(dupFp, 19);
  book.insert(dupFp, 31);
  book.insertInfinity(0);

  const visited = [];
  const hit = book.findMatch(dupFp, (d1) => {
    visited.push(d1);
    return d1 === 19;
  });
  assert.equal(hit, 19);
  assert.deepEqual(visited, [7, 19]);
  assert.equal(book.findMatch(dupFp, () => false), -1);
  assert.equal(book.infIndex, 0);

  // 262,144 entries -> 524,288 slots * 12 bytes = 6 MiB (~24 B/entry, ~4x smaller than JS Map)
  assert.equal(estimateCompactBookBytes(262_144), 524_288 * 12);
  assert.equal(MAX_BOOK_SIZE, 4_194_304);
  assert.equal(MAX_GIANT_STEPS, 50_000_000);

  // Multi-worker RAM guard rejects exceeding 512 MiB
  assert.throws(() => validateMitmOptions({ bookSize: 4_194_304, giantSteps: 1024, workers: 8 }));
  assert.ok(estimateCompactBookBytes(1_048_576) * 4 <= MAX_TOTAL_BOOK_RAM_BYTES);
});

test('v2 hybrid_middle (prefix + suffix locked, middle wildcard) solves real secp256k1 targets', () => {
  const prefix = 0x1a2b3c4d5e6fn;
  const middleBits = 32;
  const suffixHex = '0xbeef'; // 16 bits
  const suffixVal = 0xbeefn;
  const midSecret = 400n + 11n * 64n + 37n;
  const fullKey = (prefix << BigInt(middleBits + 16)) + (midSecret << 16n) + suffixVal;
  const target = pubAndAddr(fullKey);

  const res = runMitmSync({
    publicKeyHex: target.publicKeyHex,
    expectedAddress: target.address,
    strategy: 'hybrid_middle',
    upperPrefix: `0x${prefix.toString(16)}`,
    middleBits,
    suffixHex,
    startOffset: '400',
    bookSize: 64,
    giantSteps: 20,
  });
  assert.equal(res.status, 'match');
  assert.equal(res.d, fullKey);
  assert.equal(res.d1, 37n);
  assert.equal(res.giantIndex, 11);
  assert.equal(res.receipt.verified, true);
  assert.equal(res.receipt.suffix.matched, true);

  const opts = validateMitmOptions({
    strategy: 'hybrid_middle',
    upperPrefix: `0x${prefix.toString(16)}`,
    middleBits,
    suffixHex,
    startOffset: '400',
    bookSize: 64,
    giantSteps: 20,
  });
  const range = computeScalarRangeHex(opts);
  assert.ok(fullKey >= range.minScalar && fullKey <= range.maxScalar);
  assert.equal(range.minHex.length, 66);
  assert.equal(range.maxHex.length, 66);
});

test('v2 batch candidates, bidirectional offsets, and JSON checkpoints round-trip cleanly', () => {
  const suffixes = parseBatchCandidates('0xAAAA, 0xbeef\n0xaaaa; 0x1234', 'suffix');
  assert.deepEqual(suffixes.map((s) => s.hex), ['0xaaaa', '0xbeef', '0x1234']);

  const prefixes = parseBatchCandidates('0x0, 0x1, 0, 0xff', 'prefix', { maxValue: 0xffffn });
  assert.deepEqual(prefixes.map((p) => p.hex), ['0x0', '0x1', '0xff']);

  // Forward offsets
  assert.equal(nextWindowOffset({ centerOffset: 100n, windowSpan: 50n, stepIndex: 0, direction: 'forward', maxSpace: 500n }), 100n);
  assert.equal(nextWindowOffset({ centerOffset: 100n, windowSpan: 50n, stepIndex: 2, direction: 'forward', maxSpace: 500n }), 200n);

  // Bidirectional offsets around center=60, span=50, max=250 -> 60, 10, 110, 160, 210, null (never negative!)
  const bidir = [];
  for (let i = 0; i < 6; i += 1) {
    bidir.push(nextWindowOffset({ centerOffset: 60n, windowSpan: 50n, stepIndex: i, direction: 'bidirectional', maxSpace: 250n }));
  }
  assert.deepEqual(bidir, [60n, 10n, 110n, 160n, 210n, null]);

  // Checkpoint serialization & validation
  const cp = serializeCheckpoint(
    {
      strategy: 'hybrid_suffix',
      targetAddress: '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf',
      targetPubKey: '',
      suffixHex: '0xdead',
      bookSize: 16384,
      giantSteps: 32768,
      stride: '16384',
      startOffset: '0',
      currentOffset: '0',
      nextResumeOffset: '536870912',
      workers: 2,
      direction: 'bidirectional',
      windowsCompleted: 1,
      totalKeysCovered: '536870912',
      totalOpsExecuted: 49152,
      status: 'exhausted',
      effectiveSpaceBits: 240,
    },
    { autoWindows: '10', batchList: '0xdead, 0xbeef' },
  );
  const parsed = parseCheckpoint(JSON.stringify(cp));
  assert.equal(parsed.strategy, 'hybrid_suffix');
  assert.equal(parsed.startOffset, '536870912');
  assert.equal(parsed.direction, 'bidirectional');
  assert.equal(parsed.workers, '2');
  assert.equal(parsed.autoWindows, '10');
  assert.equal(parsed.cumulativeWindows, 1);
  assert.throws(() => parseCheckpoint('{"strategy":"nope"}'));
});

test('v2 mitm-worker supports build_book caching, load_book broadcast, parallel meet_slice, and far-edge proof', async () => {
  let resolveDone;
  const postMessage = (msg) => {
    if (msg.type !== 'progress' && resolveDone) resolveDone(msg);
  };
  if (!globalThis.self || typeof globalThis.self.onmessage !== 'function') {
    globalThis.self = { postMessage };
    await import('../src/mitm-scanner/mitm-worker.js');
  } else {
    globalThis.self.postMessage = postMessage;
  }

  // Clear any prior cached book
  await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({ data: { type: 'clear_book' } });
  });

  // 1. Build Book once with shareBook: true
  const built = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({ data: { type: 'build_book', runId: 101, jobId: 1, bookSize: 128, shareBook: true, chunkSize: 64 } });
  });
  assert.equal(built.type, 'book_ready');
  assert.equal(built.reused, false);
  assert.ok(built.keys instanceof BigUint64Array);
  assert.ok(built.vals instanceof Uint32Array);

  // 2. Calling build_book again with same bookSize reuses cached Book in 0 ops!
  const reused = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({ data: { type: 'build_book', runId: 102, jobId: 2, bookSize: 128, shareBook: false } });
  });
  assert.equal(reused.type, 'book_ready');
  assert.equal(reused.reused, true);

  // 3. Reload cloned arrays via load_book and recover a far-edge secret in slice #2 [64..128)
  const opts = validateMitmOptions({
    strategy: 'hybrid_low_bits',
    lastBits: 64,
    upperPrefix: '0xcafebabe',
    startOffset: '0',
    bookSize: 128,
    giantSteps: 128,
  });
  const farTarget = buildSyntheticMitmTarget(opts, { preferFarEdge: true });
  const expectedD = (0xcafebaben << 64n) + BigInt(farTarget.sampleD1) + BigInt(farTarget.sampleD2);

  await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({ data: { type: 'clear_book' } });
  });
  const loaded = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({
      data: { type: 'load_book', runId: 103, workerIndex: 1, bookSize: 128, keys: built.keys.slice(), vals: built.vals.slice(), infIndex: built.infIndex },
    });
  });
  assert.equal(loaded.type, 'book_loaded');

  // Slice 0 [0..64) should miss cleanly
  const rawOpts = { strategy: 'hybrid_low_bits', lastBits: 64, upperPrefix: '0xcafebabe', startOffset: '0', bookSize: 128, giantSteps: 128 };
  const s0 = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({
      data: { type: 'meet_slice', runId: 103, jobId: 3, workerIndex: 0, publicKeyHex: farTarget.publicKeyHex, expectedAddress: farTarget.address, options: rawOpts, sliceStart: 0, sliceCount: 64, chunkSize: 32 },
    });
  });
  assert.equal(s0.type, 'exhausted');

  // Slice 1 [64..128) MUST recover the exact hidden secret!
  const s1 = await new Promise((resolve) => {
    resolveDone = resolve;
    self.onmessage({
      data: { type: 'meet_slice', runId: 103, jobId: 4, workerIndex: 1, publicKeyHex: farTarget.publicKeyHex, expectedAddress: farTarget.address, options: rawOpts, sliceStart: 64, sliceCount: 64, chunkSize: 32 },
    });
  });
  assert.equal(s1.type, 'match');
  assert.equal(s1.scalarDecimal, expectedD.toString());
  assert.equal(s1.verified, true);
  assert.equal(s1.receipt.verified, true);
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

test('full-space ETA stays honest past 2^63 instead of blanking to Infinity', () => {
  const at = (bits, ratePerSec = 1_000_000) => evaluateMitmBudget({
    effectiveSpaceBits: bits,
    windowWidth: 1n << BigInt(Math.min(bits, 47)),
    totalOpsBudget: 5_000_000,
    ratePerSec,
  });

  // 2^26: a real, reachable MITM cost.
  const small = at(26);
  assert.ok(small.fullSpaceEta);
  assert.equal(typeof small.fullSpaceEta.label, 'string');
  assert.match(small.fullSpaceEta.label, /hours|days/);

  // 2^64: must be a finite figure, not "measuring…" or a bare space label.
  const k64 = at(64);
  assert.ok(k64.fullSpaceEta);
  assert.equal(k64.fullSpaceEta.label.includes('space'), false);
  assert.match(k64.fullSpaceEta.label, /yrs|days|hours/);

  // 2^96: the value a user was actually advised to try. A full MITM needs
  // 2 * 2^48 = 2^49 real EC ops; at 1M ops/s that is ~17.8 years (5.63e14 divided
  // by 3.156e13 ms per year) — it must be represented, not collapsed to Infinity.
  const k96 = at(96);
  assert.ok(k96.fullSpaceEta);
  assert.equal(k96.fullSpaceEta.ops, 2 ** 49);
  assert.equal(k96.fullSpaceEta.label, '~17.8 yrs');
  assert.equal(k96.fullSpaceFitsWindow, false);

  // 2^128 and 2^256 still produce labels rather than null/NaN.
  for (const bits of [128, 200, 256]) {
    const b = at(bits);
    assert.ok(b.fullSpaceEta, `bits ${bits}`);
    assert.doesNotMatch(b.fullSpaceEta.label, /NaN|Infinity|undefined|space/);
  }
  assert.match(at(256).fullSpaceEta.label, /universe age|yrs/);

  // No measured rate means no invented figure.
  assert.equal(at(96, 0).fullSpaceEta, null);
});
