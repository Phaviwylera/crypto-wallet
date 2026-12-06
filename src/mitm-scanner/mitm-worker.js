import { secp256k1 } from '@noble/curves/secp256k1.js';
import { normalizeZ } from '@noble/curves/abstract/curve.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  SECP256K1_ORDER,
  deriveReducedTarget,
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

function runSequential({ runId, publicKeyHex = '', expectedAddress = '', options, chunkSize = 256 }) {
  const targetPoint = publicKeyHex ? Point.fromBytes(hexToBytes(publicKeyHex.replace(/^0x/i, ''))) : null;
  const targetAddrLower = expectedAddress ? expectedAddress.trim().toLowerCase() : '';
  const maxDurationMs = options.maxSeconds ? options.maxSeconds * 1000 : null;
  const totalSteps = options.giantSteps;
  const anchor = options.anchorScalar;

  let checked = 0;
  let cur = scalarMulSecp(anchor);
  let lastPointHex = '—';
  const startedAt = performance.now();
  let lastProgressAt = 0;

  const postSnapshot = (type, extra = {}) => {
    const elapsedMs = Math.max(performance.now() - startedAt, 0.01);
    const ratePerSec = (checked * 1000) / elapsedMs;
    const opsSaved = Math.max(0, totalSteps - checked);
    self.postMessage({
      type,
      runId,
      strategy: options.strategy,
      phase: type === 'progress' ? 'meet' : 'done',
      bookBuilt: 0,
      bookSize: 0,
      giantChecked: checked,
      giantSteps: totalSteps,
      opsCompleted: checked,
      totalOpsBudget: totalSteps,
      opsSaved,
      haltedEarly: type !== 'progress' && type !== 'exhausted' && checked < totalSteps,
      elapsedMs,
      bookElapsedMs: 0,
      ratePerSec,
      lastD2: String(checked),
      lastPointHex,
      ...extra,
    });
  };

  const runChunk = () => {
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

      const count = Math.min(chunkSize, totalSteps - checked);
      const pts = new Array(count);
      for (let i = 0; i < count; i += 1) {
        pts[i] = cur;
        cur = cur.add(BASE);
      }

      if (targetPoint) {
        for (let i = 0; i < count; i += 1) {
          const offset = checked + i;
          if (pts[i].equals(targetPoint)) {
            checked = offset + 1;
            const receipt = verifyMitmMatch({
              d1: BigInt(offset),
              d2: 0n,
              base: anchor,
              publicKeyHex,
              expectedAddress,
            });
            if (!receipt.verified) {
              postSnapshot('error', { stopReason: 'WORKER_ERROR', message: receipt.reason });
              return;
            }
            postSnapshot('match', {
              stopReason: 'EARLY_MITM_MATCH',
              d1: String(offset),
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
          const aff = normalizeZ(Point, [tail])[0];
          lastPointHex = pointKeyFromAffine(aff);
        }
      } else {
        const normed = batchNormalize(pts);
        for (let i = 0; i < count; i += 1) {
          const offset = checked + i;
          if (addressLowerFromAffine(normed[i]) === targetAddrLower) {
            checked = offset + 1;
            const d = modN(anchor + BigInt(offset));
            const receipt = verifyMitmMatch({
              d1: BigInt(offset),
              d2: 0n,
              base: anchor,
              expectedAddress,
            });
            if (!receipt.verified) {
              postSnapshot('error', { stopReason: 'WORKER_ERROR', message: receipt.reason });
              return;
            }
            postSnapshot('match', {
              stopReason: 'EARLY_MITM_MATCH',
              d1: String(offset),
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
      if (checked >= totalSteps) {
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
      activeTimer = setTimeout(runChunk, 0);
    } catch (error) {
      self.postMessage({ type: 'error', runId, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
  };

  postSnapshot('progress');
  activeTimer = setTimeout(runChunk, 0);
}

function runMitm({ runId, publicKeyHex, expectedAddress = '', options, chunkSize = 512 }) {
  const cleanHex = String(publicKeyHex ?? '').replace(/^0x/i, '').toLowerCase();
  const targetPoint = Point.fromBytes(hexToBytes(cleanHex));
  const { reducedPoint } = deriveReducedTarget(targetPoint, options);
  const giantStepPt = scalarMulSecp(options.stride);
  const maxDurationMs = options.maxSeconds ? options.maxSeconds * 1000 : null;
  const totalOpsBudget = options.bookSize + options.giantSteps;

  const book = new Map();
  let phase = 'book'; // 'book' | 'meet'
  let bookBuilt = 0;
  let giantChecked = 0;
  let babyCur = Point.ZERO;
  let giantCur = reducedPoint;
  let lastBookHex = '—';
  let lastMeetHex = '—';
  let bookElapsedMs = 0;
  const startedAt = performance.now();
  let lastProgressAt = 0;

  const postSnapshot = (type, extra = {}) => {
    const elapsedMs = Math.max(performance.now() - startedAt, 0.01);
    const opsCompleted = bookBuilt + giantChecked;
    const ratePerSec = (opsCompleted * 1000) / elapsedMs;
    const opsSaved = Math.max(0, totalOpsBudget - opsCompleted);
    const lastD2 = (BigInt(giantChecked) * options.stride).toString();
    self.postMessage({
      type,
      runId,
      strategy: options.strategy,
      phase,
      bookBuilt,
      bookSize: options.bookSize,
      giantChecked,
      giantSteps: options.giantSteps,
      opsCompleted,
      totalOpsBudget,
      opsSaved,
      haltedEarly: type !== 'progress' && type !== 'exhausted' && opsCompleted < totalOpsBudget,
      elapsedMs,
      bookElapsedMs: phase === 'book' ? elapsedMs : bookElapsedMs,
      ratePerSec,
      lastD1: bookBuilt > 0 ? String(bookBuilt - 1) : '0',
      lastD2,
      lastBookHex,
      lastMeetHex,
      ...extra,
    });
  };

  const runChunk = () => {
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

      if (phase === 'book') {
        const count = Math.min(chunkSize, options.bookSize - bookBuilt);
        const pts = new Array(count);
        for (let i = 0; i < count; i += 1) {
          pts[i] = babyCur;
          babyCur = babyCur.add(BASE);
        }
        const normed = batchNormalize(pts);
        for (let i = 0; i < count; i += 1) {
          const key = pointKeyFromAffine(normed[i]);
          const d1Val = bookBuilt + i;
          if (!book.has(key)) book.set(key, d1Val);
        }
        bookBuilt += count;
        if (count > 0) lastBookHex = pointKeyFromAffine(normed[count - 1]);

        if (bookBuilt >= options.bookSize) {
          bookElapsedMs = Math.max(performance.now() - startedAt, 0.01);
          phase = 'meet';
          lastProgressAt = performance.now();
          postSnapshot('progress');
          activeTimer = setTimeout(runChunk, 0);
          return;
        }
      } else {
        const count = Math.min(chunkSize, options.giantSteps - giantChecked);
        const pts = new Array(count);
        for (let i = 0; i < count; i += 1) {
          pts[i] = giantCur;
          giantCur = giantCur.subtract(giantStepPt);
        }
        const normed = batchNormalize(pts);
        for (let i = 0; i < count; i += 1) {
          const j = giantChecked + i;
          const key = pointKeyFromAffine(normed[i]);
          const hit = book.get(key);
          // Primary stopping condition: halt immediately on R1 == R_target
          // without finishing the rest of the chunk or giant-step budget.
          if (hit !== undefined) {
            giantChecked = j + 1;
            lastMeetHex = key;
            const d1 = BigInt(hit);
            const d2 = BigInt(j) * options.stride;
            const receipt = verifyMitmMatch({
              d1,
              d2,
              base: options.strategy === 'hybrid_suffix' ? options.startOffset : options.anchorScalar,
              suffixHex: options.suffix ? options.suffix.hex : '',
              publicKeyHex: `0x${cleanHex}`,
              expectedAddress,
            });
            if (receipt.verified) {
              postSnapshot('match', {
                stopReason: 'EARLY_MITM_MATCH',
                d1: d1.toString(),
                d2: d2.toString(),
                giantIndex: j,
                scalarDecimal: receipt.scalarDecimal,
                scalarHex: receipt.scalarHex,
                verified: true,
                receipt,
              });
              return;
            }
          }
        }
        giantChecked += count;
        if (count > 0) lastMeetHex = pointKeyFromAffine(normed[count - 1]);

        if (giantChecked >= options.giantSteps) {
          postSnapshot('exhausted', { stopReason: 'HARD_STOP_WINDOW' });
          return;
        }
      }

      if (stopRequested) {
        postSnapshot('stopped', { stopReason: 'MANUAL_STOP' });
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
      activeTimer = setTimeout(runChunk, 0);
    } catch (error) {
      self.postMessage({ type: 'error', runId, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
  };

  postSnapshot('progress');
  activeTimer = setTimeout(runChunk, 0);
}

self.onmessage = (event) => {
  const data = event.data ?? {};
  if (data.type === 'stop') {
    stopRequested = true;
    return;
  }
  if (data.type === 'start') {
    clearTimer();
    stopRequested = false;
    try {
      const options = validateMitmOptions(data.options ?? data);
      if (options.strategy === 'hybrid_seq_addr') {
        runSequential({
          runId: data.runId,
          publicKeyHex: data.publicKeyHex || '',
          expectedAddress: data.expectedAddress || '',
          options,
          chunkSize: data.chunkSize || 256,
        });
      } else {
        runMitm({
          runId: data.runId,
          publicKeyHex: data.publicKeyHex,
          expectedAddress: data.expectedAddress || '',
          options,
          chunkSize: data.chunkSize || 512,
        });
      }
    } catch (error) {
      self.postMessage({ type: 'error', runId: data.runId, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
  }
};
