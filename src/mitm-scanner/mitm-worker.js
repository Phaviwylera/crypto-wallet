import { secp256k1 } from '@noble/curves/secp256k1.js';
import { normalizeZ } from '@noble/curves/abstract/curve.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  CompactPointBook,
  SECP256K1_ORDER,
  deriveReducedTarget,
  pointFingerprint64,
  pointKeyFromAffine,
  scalarMulSecp,
  validateMitmOptions,
  verifyMitmMatch,
} from './mitm-core.js';

const Point = secp256k1.Point;
const BASE = Point.BASE;
const PROGRESS_INTERVAL_MS = 80;

let stopRequested = false;
let activeTimer = null;
let cachedBook = null; // Kept hot in worker RAM across auto-advance windows & batch candidates

function clearTimer() {
  if (activeTimer !== null) {
    clearTimeout(activeTimer);
    activeTimer = null;
  }
}

function modN(v) {
  const r = v % SECP256K1_ORDER;
  return r >= 0n ? r : r + SECP256K1_ORDER;
}

function batchNormalize(points) {
  const nonZeroIdx = [];
  const nonZeroPts = [];
  const out = new Array(points.length);
  for (let i = 0; i < points.length; i += 1) {
    if (points[i].is0()) {
      out[i] = points[i];
    } else {
      nonZeroIdx.push(i);
      nonZeroPts.push(points[i]);
    }
  }
  if (nonZeroPts.length) {
    const normed = normalizeZ(Point, nonZeroPts);
    for (let i = 0; i < normed.length; i += 1) {
      out[nonZeroIdx[i]] = normed[i];
    }
  }
  return out;
}

function addressLowerFromAffine(pt) {
  if (pt.is0()) return '';
  const bytes = pt.toBytes(false);
  return `0x${bytesToHex(keccak_256(bytes.slice(1)).slice(12))}`;
}

// Phase 1 only: builds CompactPointBook (R_1 = d_1 * G for 0 <= d_1 < bookSize)
// and retains it inside cachedBook. When `shareBook` is true, clones the typed arrays
// back to the coordinator so peer workers can run Phase 2 Meet in parallel.
function runBuildBook({ runId, jobId = 0, bookSize, maxDurationMs = null, chunkSize = 1024, shareBook = false, onComplete = null }) {
  const startedAt = performance.now();
  if (cachedBook && cachedBook.bookSize === bookSize) {
    const payload = {
      type: 'book_ready',
      runId,
      jobId,
      bookSize,
      bookBuilt: bookSize,
      reused: true,
      elapsedMs: 0.01,
      byteLength: cachedBook.byteLength,
      lastBookHex: 'cached',
    };
    if (shareBook) {
      payload.keys = cachedBook.keys;
      payload.vals = cachedBook.vals;
      payload.infIndex = cachedBook.infIndex;
    }
    if (onComplete) {
      onComplete(cachedBook, 0.01, true);
    } else {
      self.postMessage(payload);
    }
    return;
  }

  cachedBook = null;
  const book = new CompactPointBook(bookSize);
  let bookBuilt = 0;
  let babyCur = Point.ZERO;
  let lastBookHex = '—';
  let lastProgressAt = 0;

  const step = () => {
    activeTimer = null;
    try {
      if (stopRequested) {
        self.postMessage({
          type: 'stopped',
          runId,
          jobId,
          stopReason: 'MANUAL_STOP',
          phase: 'book',
          bookBuilt,
          bookSize,
          giantChecked: 0,
          opsCompleted: bookBuilt,
          haltedEarly: true,
          elapsedMs: Math.max(performance.now() - startedAt, 0.01),
          lastBookHex,
        });
        return;
      }
      if (maxDurationMs !== null && performance.now() - startedAt >= maxDurationMs) {
        self.postMessage({
          type: 'time_limit',
          runId,
          jobId,
          stopReason: 'HARD_STOP_TIME',
          phase: 'book',
          bookBuilt,
          bookSize,
          giantChecked: 0,
          opsCompleted: bookBuilt,
          haltedEarly: true,
          elapsedMs: Math.max(performance.now() - startedAt, 0.01),
          lastBookHex,
        });
        return;
      }

      const count = Math.min(chunkSize, bookSize - bookBuilt);
      const nonZeroPts = [];
      const nonZeroIdx = [];
      for (let i = 0; i < count; i += 1) {
        const d1 = bookBuilt + i;
        if (babyCur.is0()) {
          book.insertInfinity(d1);
        } else {
          nonZeroPts.push(babyCur);
          nonZeroIdx.push(d1);
        }
        babyCur = babyCur.add(BASE);
      }
      if (nonZeroPts.length) {
        const normed = normalizeZ(Point, nonZeroPts);
        for (let i = 0; i < normed.length; i += 1) {
          book.insert(pointFingerprint64(normed[i]), nonZeroIdx[i]);
        }
        lastBookHex = pointKeyFromAffine(normed[normed.length - 1]);
      }
      bookBuilt += count;

      const now = performance.now();
      if (bookBuilt >= bookSize) {
        cachedBook = book;
        const elapsedMs = Math.max(now - startedAt, 0.01);
        if (onComplete) {
          onComplete(book, elapsedMs, false);
        } else {
          const payload = {
            type: 'book_ready',
            runId,
            jobId,
            bookSize,
            bookBuilt,
            reused: false,
            elapsedMs,
            byteLength: book.byteLength,
            lastBookHex,
          };
          if (shareBook) {
            payload.keys = book.keys;
            payload.vals = book.vals;
            payload.infIndex = book.infIndex;
          }
          self.postMessage(payload);
        }
        return;
      }

      if (maxDurationMs !== null && now - startedAt >= maxDurationMs) {
        self.postMessage({
          type: 'time_limit',
          runId,
          jobId,
          stopReason: 'HARD_STOP_TIME',
          phase: 'book',
          bookBuilt,
          bookSize,
          giantChecked: 0,
          opsCompleted: bookBuilt,
          haltedEarly: true,
          elapsedMs: Math.max(now - startedAt, 0.01),
          lastBookHex,
        });
        return;
      }

      if (now - lastProgressAt >= PROGRESS_INTERVAL_MS || lastProgressAt === 0) {
        lastProgressAt = now;
        const elapsedMs = Math.max(now - startedAt, 0.01);
        self.postMessage({
          type: 'progress',
          runId,
          jobId,
          phase: 'book',
          bookBuilt,
          bookSize,
          giantChecked: 0,
          opsCompleted: bookBuilt,
          elapsedMs,
          bookElapsedMs: elapsedMs,
          ratePerSec: (bookBuilt * 1000) / elapsedMs,
          lastD1: bookBuilt > 0 ? String(bookBuilt - 1) : '0',
          lastBookHex,
        });
      }
      activeTimer = setTimeout(step, 0);
    } catch (error) {
      self.postMessage({ type: 'error', runId, jobId, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
  };

  activeTimer = setTimeout(step, 0);
}

// Phase 2 Meet slice: sweeps giant steps j in [sliceStart, sliceStart + sliceCount)
// against the cached CompactPointBook with real secp256k1 point subtractions + normalizeZ.
function runMeetSlice({
  runId,
  jobId = 0,
  workerIndex = 0,
  publicKeyHex,
  expectedAddress = '',
  options,
  sliceStart = 0,
  sliceCount = options.giantSteps,
  maxDurationMs = null,
  chunkSize = 1024,
  singleWorkerMode = false,
  bookElapsedMs = 0,
  bookReused = false,
  overallStartedAt = null,
}) {
  if (!cachedBook || cachedBook.bookSize !== options.bookSize) {
    self.postMessage({ type: 'error', runId, jobId, workerIndex, stopReason: 'WORKER_ERROR', message: 'Worker Book is not loaded for the configured bookSize.' });
    return;
  }

  const book = cachedBook;
  const cleanHex = String(publicKeyHex ?? '').replace(/^0x/i, '').toLowerCase();
  const targetPoint = Point.fromBytes(hexToBytes(cleanHex));
  const { reducedPoint, baseForVerify } = deriveReducedTarget(targetPoint, options);
  const giantStepPt = scalarMulSecp(options.stride);
  const startShift = BigInt(sliceStart) * options.stride;
  let giantCur = startShift === 0n ? reducedPoint : reducedPoint.subtract(scalarMulSecp(startShift));

  let checked = 0;
  let lastMeetHex = '—';
  const sliceStartedAt = performance.now();
  const startedAt = overallStartedAt ?? sliceStartedAt;
  const totalOpsBudget = options.bookSize + options.giantSteps;
  let lastProgressAt = 0;

  const postSnapshot = (type, extra = {}) => {
    const elapsedMs = Math.max(performance.now() - startedAt, 0.01);
    const sliceElapsedMs = Math.max(performance.now() - sliceStartedAt, 0.01);
    const opsCompleted = singleWorkerMode ? (options.bookSize + checked) : checked;
    const opsSaved = Math.max(0, (singleWorkerMode ? totalOpsBudget : sliceCount) - opsCompleted);
    const lastGlobalJ = sliceStart + checked;
    self.postMessage({
      type,
      runId,
      jobId,
      workerIndex,
      strategy: options.strategy,
      phase: 'meet',
      bookBuilt: options.bookSize,
      bookSize: options.bookSize,
      bookReused,
      giantChecked: checked,
      giantSteps: singleWorkerMode ? options.giantSteps : sliceCount,
      sliceStart,
      sliceCount,
      opsCompleted,
      totalOpsBudget,
      opsSaved,
      haltedEarly: type !== 'progress' && type !== 'exhausted' && checked < sliceCount,
      elapsedMs,
      sliceElapsedMs,
      bookElapsedMs,
      ratePerSec: singleWorkerMode
        ? (((bookReused ? 0 : options.bookSize) + checked) * 1000) / elapsedMs
        : (checked * 1000) / sliceElapsedMs,
      lastD1: String(Math.max(0, options.bookSize - 1)),
      lastD2: (BigInt(lastGlobalJ) * options.stride).toString(),
      lastMeetHex,
      ...extra,
    });
  };

  const step = () => {
    activeTimer = null;
    try {
      if (stopRequested) {
        postSnapshot('stopped', { stopReason: 'MANUAL_STOP' });
        return;
      }
      if (maxDurationMs !== null && performance.now() - startedAt >= maxDurationMs) {
        postSnapshot('time_limit', { stopReason: 'HARD_STOP_TIME' });
        return;
      }

      const count = Math.min(chunkSize, sliceCount - checked);
      const nonZeroPts = [];
      const nonZeroOff = [];
      const infOff = [];
      for (let i = 0; i < count; i += 1) {
        if (giantCur.is0()) {
          infOff.push(i);
        } else {
          nonZeroPts.push(giantCur);
          nonZeroOff.push(i);
        }
        giantCur = giantCur.subtract(giantStepPt);
      }

      // Check point-at-infinity hits first
      for (const off of infOff) {
        if (book.infIndex !== -1) {
          const globalJ = sliceStart + checked + off;
          const d1 = BigInt(book.infIndex);
          const d2 = BigInt(globalJ) * options.stride;
          const receipt = verifyMitmMatch({
            d1,
            d2,
            base: baseForVerify,
            suffixHex: options.suffix ? options.suffix.hex : '',
            publicKeyHex: `0x${cleanHex}`,
            expectedAddress,
          });
          if (receipt.verified) {
            checked += off + 1;
            lastMeetHex = 'INF';
            postSnapshot('match', {
              stopReason: 'EARLY_MITM_MATCH',
              d1: d1.toString(),
              d2: d2.toString(),
              giantIndex: globalJ,
              scalarDecimal: receipt.scalarDecimal,
              scalarHex: receipt.scalarHex,
              verified: true,
              receipt,
            });
            return;
          }
        }
      }

      if (nonZeroPts.length) {
        const normed = normalizeZ(Point, nonZeroPts);
        for (let i = 0; i < normed.length; i += 1) {
          const fp = pointFingerprint64(normed[i]);
          const off = nonZeroOff[i];
          const globalJ = sliceStart + checked + off;
          let verifiedReceipt = null;
          // Primary stopping condition: halt immediately on first verified R1 == R_target
          const hitD1 = book.findMatch(fp, (candD1) => {
            const r = verifyMitmMatch({
              d1: BigInt(candD1),
              d2: BigInt(globalJ) * options.stride,
              base: baseForVerify,
              suffixHex: options.suffix ? options.suffix.hex : '',
              publicKeyHex: `0x${cleanHex}`,
              expectedAddress,
            });
            if (r.verified) {
              verifiedReceipt = r;
              return true;
            }
            return false;
          });
          if (hitD1 !== -1 && verifiedReceipt) {
            checked += off + 1;
            lastMeetHex = pointKeyFromAffine(normed[i]);
            postSnapshot('match', {
              stopReason: 'EARLY_MITM_MATCH',
              d1: String(hitD1),
              d2: (BigInt(globalJ) * options.stride).toString(),
              giantIndex: globalJ,
              scalarDecimal: verifiedReceipt.scalarDecimal,
              scalarHex: verifiedReceipt.scalarHex,
              verified: true,
              receipt: verifiedReceipt,
            });
            return;
          }
        }
        lastMeetHex = pointKeyFromAffine(normed[normed.length - 1]);
      }

      checked += count;

      if (stopRequested) {
        postSnapshot('stopped', { stopReason: 'MANUAL_STOP' });
        return;
      }
      if (checked >= sliceCount) {
        postSnapshot('exhausted', { stopReason: 'HARD_STOP_WINDOW' });
        return;
      }
      const now = performance.now();
      if (maxDurationMs !== null && now - startedAt >= maxDurationMs) {
        postSnapshot('time_limit', { stopReason: 'HARD_STOP_TIME' });
        return;
      }
      if (now - lastProgressAt >= PROGRESS_INTERVAL_MS || lastProgressAt === 0) {
        lastProgressAt = now;
        postSnapshot('progress');
      }
      activeTimer = setTimeout(step, 0);
    } catch (error) {
      self.postMessage({ type: 'error', runId, jobId, workerIndex, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
  };

  postSnapshot('progress');
  activeTimer = setTimeout(step, 0);
}

// Sequential O(W) slice supporting both public-key and address-only Keccak-256 scans.
function runSequentialSlice({
  runId,
  jobId = 0,
  workerIndex = 0,
  publicKeyHex = '',
  expectedAddress = '',
  options,
  sliceStart = 0,
  sliceCount = options.giantSteps,
  maxDurationMs = null,
  chunkSize = 512,
}) {
  const targetPoint = publicKeyHex ? Point.fromBytes(hexToBytes(publicKeyHex.replace(/^0x/i, ''))) : null;
  const targetAddrLower = expectedAddress ? expectedAddress.trim().toLowerCase() : '';
  const anchor = modN(options.anchorScalar + BigInt(sliceStart));

  let checked = 0;
  let cur = scalarMulSecp(anchor);
  let lastPointHex = '—';
  const startedAt = performance.now();
  let lastProgressAt = 0;

  const postSnapshot = (type, extra = {}) => {
    const elapsedMs = Math.max(performance.now() - startedAt, 0.01);
    const ratePerSec = (checked * 1000) / elapsedMs;
    const opsSaved = Math.max(0, sliceCount - checked);
    self.postMessage({
      type,
      runId,
      jobId,
      workerIndex,
      strategy: options.strategy,
      phase: type === 'progress' ? 'meet' : 'done',
      bookBuilt: 0,
      bookSize: 0,
      bookReused: false,
      giantChecked: checked,
      giantSteps: sliceCount,
      sliceStart,
      sliceCount,
      opsCompleted: checked,
      totalOpsBudget: sliceCount,
      opsSaved,
      haltedEarly: type !== 'progress' && type !== 'exhausted' && checked < sliceCount,
      elapsedMs,
      bookElapsedMs: 0,
      ratePerSec,
      lastD2: String(sliceStart + checked),
      lastPointHex,
      ...extra,
    });
  };

  const step = () => {
    activeTimer = null;
    try {
      if (stopRequested) {
        postSnapshot('stopped', { stopReason: 'MANUAL_STOP' });
        return;
      }
      if (maxDurationMs !== null && performance.now() - startedAt >= maxDurationMs) {
        postSnapshot('time_limit', { stopReason: 'HARD_STOP_TIME' });
        return;
      }

      const count = Math.min(chunkSize, sliceCount - checked);
      const pts = new Array(count);
      for (let i = 0; i < count; i += 1) {
        pts[i] = cur;
        cur = cur.add(BASE);
      }

      if (targetPoint) {
        for (let i = 0; i < count; i += 1) {
          const localOff = checked + i;
          if (pts[i].equals(targetPoint)) {
            checked = localOff + 1;
            const globalOff = BigInt(sliceStart + localOff);
            const receipt = verifyMitmMatch({
              d1: globalOff,
              d2: 0n,
              base: options.anchorScalar,
              publicKeyHex,
              expectedAddress,
            });
            if (!receipt.verified) {
              postSnapshot('error', { stopReason: 'WORKER_ERROR', message: receipt.reason });
              return;
            }
            postSnapshot('match', {
              stopReason: 'EARLY_MITM_MATCH',
              d1: globalOff.toString(),
              d2: '0',
              scalarDecimal: receipt.scalarDecimal,
              scalarHex: receipt.scalarHex,
              verified: true,
              receipt,
            });
            return;
          }
        }
        checked += count;
        const tail = pts[count - 1];
        if (tail && !tail.is0()) {
          lastPointHex = pointKeyFromAffine(normalizeZ(Point, [tail])[0]);
        }
      } else {
        const normed = batchNormalize(pts);
        for (let i = 0; i < count; i += 1) {
          const localOff = checked + i;
          if (addressLowerFromAffine(normed[i]) === targetAddrLower) {
            checked = localOff + 1;
            const globalOff = BigInt(sliceStart + localOff);
            const d = modN(options.anchorScalar + globalOff);
            const receipt = verifyMitmMatch({
              d1: globalOff,
              d2: 0n,
              base: options.anchorScalar,
              expectedAddress,
            });
            if (!receipt.verified) {
              postSnapshot('error', { stopReason: 'WORKER_ERROR', message: receipt.reason });
              return;
            }
            postSnapshot('match', {
              stopReason: 'EARLY_MITM_MATCH',
              d1: globalOff.toString(),
              d2: '0',
              scalarDecimal: d.toString(),
              scalarHex: receipt.scalarHex,
              verified: true,
              receipt,
            });
            return;
          }
        }
        checked += count;
        const tail = normed[count - 1];
        if (tail) lastPointHex = pointKeyFromAffine(tail);
      }

      if (stopRequested) {
        postSnapshot('stopped', { stopReason: 'MANUAL_STOP' });
        return;
      }
      if (checked >= sliceCount) {
        postSnapshot('exhausted', { stopReason: 'HARD_STOP_WINDOW' });
        return;
      }
      const now = performance.now();
      if (maxDurationMs !== null && now - startedAt >= maxDurationMs) {
        postSnapshot('time_limit', { stopReason: 'HARD_STOP_TIME' });
        return;
      }
      if (now - lastProgressAt >= PROGRESS_INTERVAL_MS) {
        lastProgressAt = now;
        postSnapshot('progress');
      }
      activeTimer = setTimeout(step, 0);
    } catch (error) {
      self.postMessage({ type: 'error', runId, jobId, workerIndex, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
  };

  postSnapshot('progress');
  activeTimer = setTimeout(step, 0);
}

self.onmessage = (event) => {
  const data = event.data ?? {};
  if (data.type === 'stop') {
    stopRequested = true;
    return;
  }
  if (data.type === 'clear_book') {
    cachedBook = null;
    self.postMessage({ type: 'book_cleared' });
    return;
  }
  if (data.type === 'load_book') {
    try {
      cachedBook = new CompactPointBook(data.bookSize, {
        bookSize: data.bookSize,
        keys: data.keys,
        vals: data.vals,
        infIndex: data.infIndex,
      });
      self.postMessage({ type: 'book_loaded', runId: data.runId, workerIndex: data.workerIndex ?? 0, bookSize: data.bookSize });
    } catch (error) {
      self.postMessage({ type: 'error', runId: data.runId, workerIndex: data.workerIndex ?? 0, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
    return;
  }
  if (data.type === 'build_book') {
    clearTimer();
    stopRequested = false;
    runBuildBook({
      runId: data.runId,
      jobId: data.jobId ?? 0,
      bookSize: Number(data.bookSize),
      maxDurationMs: data.maxDurationMs ?? null,
      chunkSize: data.chunkSize ?? 1024,
      shareBook: Boolean(data.shareBook),
    });
    return;
  }
  if (data.type === 'meet_slice') {
    clearTimer();
    stopRequested = false;
    try {
      const options = validateMitmOptions(data.options);
      if (options.strategy === 'hybrid_seq_addr') {
        runSequentialSlice({
          runId: data.runId,
          jobId: data.jobId ?? 0,
          workerIndex: data.workerIndex ?? 0,
          publicKeyHex: data.publicKeyHex || '',
          expectedAddress: data.expectedAddress || '',
          options,
          sliceStart: Number(data.sliceStart ?? 0),
          sliceCount: Number(data.sliceCount ?? options.giantSteps),
          maxDurationMs: data.maxDurationMs ?? null,
          chunkSize: data.chunkSize ?? 512,
        });
      } else {
        runMeetSlice({
          runId: data.runId,
          jobId: data.jobId ?? 0,
          workerIndex: data.workerIndex ?? 0,
          publicKeyHex: data.publicKeyHex,
          expectedAddress: data.expectedAddress || '',
          options,
          sliceStart: Number(data.sliceStart ?? 0),
          sliceCount: Number(data.sliceCount ?? options.giantSteps),
          maxDurationMs: data.maxDurationMs ?? null,
          chunkSize: data.chunkSize ?? 1024,
          singleWorkerMode: false,
          bookElapsedMs: data.bookElapsedMs ?? 0,
          bookReused: Boolean(data.bookReused),
        });
      }
    } catch (error) {
      self.postMessage({ type: 'error', runId: data.runId, workerIndex: data.workerIndex ?? 0, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
    return;
  }
  // Backward-compatible single-worker `start` message (builds or reuses cached Book, then runs full Meet).
  if (data.type === 'start') {
    clearTimer();
    stopRequested = false;
    try {
      const options = validateMitmOptions(data.options ?? data);
      const maxDurationMs = options.maxSeconds ? options.maxSeconds * 1000 : null;
      if (options.strategy === 'hybrid_seq_addr') {
        runSequentialSlice({
          runId: data.runId,
          publicKeyHex: data.publicKeyHex || '',
          expectedAddress: data.expectedAddress || '',
          options,
          sliceStart: 0,
          sliceCount: options.giantSteps,
          maxDurationMs,
          chunkSize: data.chunkSize || 512,
        });
        return;
      }
      const overallStartedAt = performance.now();
      runBuildBook({
        runId: data.runId,
        bookSize: options.bookSize,
        maxDurationMs,
        chunkSize: data.chunkSize || 1024,
        shareBook: false,
        onComplete: (_book, bookElapsedMs, bookReused) => {
          runMeetSlice({
            runId: data.runId,
            publicKeyHex: data.publicKeyHex,
            expectedAddress: data.expectedAddress || '',
            options,
            sliceStart: 0,
            sliceCount: options.giantSteps,
            maxDurationMs,
            chunkSize: data.chunkSize || 1024,
            singleWorkerMode: true,
            bookElapsedMs,
            bookReused,
            overallStartedAt,
          });
        },
      });
    } catch (error) {
      self.postMessage({ type: 'error', runId: data.runId, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
  }
};
