import { secp256k1 } from '@noble/curves/secp256k1.js';
import { normalizeZ } from '@noble/curves/abstract/curve.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import {
  SECP256K1_ORDER,
  formatPrivateKeyHex,
  getToyCurve,
  initSecpPoint,
  solveLinearCongruence,
  stepSecpRho,
  stepToyRho,
  toyAdd,
  toyEqual,
  toyMul,
} from './rho-core.js';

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

function normalizePair(left, right) {
  const leftZero = left.is0();
  const rightZero = right.is0();
  if (!leftZero && !rightZero) return normalizeZ(Point, [left, right]);
  if (!leftZero) return [normalizeZ(Point, [left])[0], right];
  if (!rightZero) return [left, normalizeZ(Point, [right])[0]];
  return [left, right];
}

function serializeSecpState(point, a, b) {
  if (point.is0()) {
    return {
      isZero: true,
      xHex: '∞ (point at infinity)',
      yHex: '∞',
      aHex: `0x${a.toString(16)}`,
      bHex: `0x${b.toString(16)}`,
    };
  }
  const affine = point.toAffine();
  return {
    isZero: false,
    xHex: `0x${affine.x.toString(16).padStart(64, '0')}`,
    yHex: `0x${affine.y.toString(16).padStart(64, '0')}`,
    aHex: `0x${a.toString(16)}`,
    bHex: `0x${b.toString(16)}`,
  };
}

function serializeToyState(point, a, b) {
  if (point === null) {
    return { isZero: true, xHex: '∞ (point at infinity)', yHex: '∞', aHex: a.toString(), bHex: b.toString() };
  }
  return { isZero: false, xHex: point.x.toString(), yHex: point.y.toString(), aHex: a.toString(), bHex: b.toString() };
}

function runSecp256k1({ runId, publicKeyHex, maxIterations, maxSeconds = null, startA, startB, chunkSize = 250 }) {
  const cleanHex = String(publicKeyHex).replace(/^0x/i, '').toLowerCase();
  const targetPoint = Point.fromBytes(hexToBytes(cleanHex));
  const a0 = BigInt(startA);
  const b0 = BigInt(startB);
  const maxDurationMs = maxSeconds && Number(maxSeconds) > 0 ? Number(maxSeconds) * 1000 : null;
  const initial = initSecpPoint(a0, b0, targetPoint);

  let tortoise = initial;
  let hare = initial;
  let aT = a0;
  let bT = b0;
  let aH = a0;
  let bH = b0;
  let iteration = 0;
  const branchCounts = { dbl: 0, addG: 0, addP: 0, inf: 0 };
  const startedAt = performance.now();
  let lastProgressAt = 0;

  const postSnapshot = (type, extra = {}) => {
    const elapsedMs = Math.max(performance.now() - startedAt, 0.01);
    const ratePerSec = (iteration * 1000) / elapsedMs;
    const iterationsSaved = Math.max(0, maxIterations - iteration);
    self.postMessage({
      type,
      runId,
      mode: 'secp256k1',
      iteration,
      maxIterations,
      maxSeconds: maxDurationMs ? Number(maxSeconds) : null,
      iterationsSaved,
      haltedEarly: type !== 'progress' && type !== 'timeout' && iteration < maxIterations,
      elapsedMs,
      ratePerSec,
      branchCounts: { ...branchCounts },
      tortoise: serializeSecpState(tortoise, aT, bT),
      hare: serializeSecpState(hare, aH, bH),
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
      const chunkEnd = Math.min(iteration + chunkSize, maxIterations);
      while (iteration < chunkEnd) {
        iteration += 1;
        const [tNorm, hNorm1] = normalizePair(tortoise, hare);

        const tStep = stepSecpRho(tNorm, aT, bT, targetPoint);
        tortoise = tStep.point;
        aT = tStep.a;
        bT = tStep.b;
        branchCounts[tStep.branch] += 1;

        const hStep1 = stepSecpRho(hNorm1, aH, bH, targetPoint);
        branchCounts[hStep1.branch] += 1;
        const hNorm2 = hStep1.point.is0() ? hStep1.point : normalizeZ(Point, [hStep1.point])[0];
        const hStep2 = stepSecpRho(hNorm2, hStep1.a, hStep1.b, targetPoint);
        hare = hStep2.point;
        aH = hStep2.a;
        bH = hStep2.b;
        branchCounts[hStep2.branch] += 1;

        // Primary stopping condition: halt immediately on R_i = R_{2i} and compute
        // the modular inverse without consuming the remaining iteration budget.
        if (tortoise.equals(hare)) {
          const solved = solveLinearCongruence(aT, bT, aH, bH, SECP256K1_ORDER);
          if (!solved.solvable) {
            postSnapshot('degenerate', {
              stopReason: 'EARLY_DEGENERATE',
              reason: solved.reason,
              congruence: {
                aT: aT.toString(),
                bT: bT.toString(),
                aH: aH.toString(),
                bH: bH.toString(),
                da: solved.da.toString(),
                db: solved.db.toString(),
                order: SECP256K1_ORDER.toString(),
              },
            });
            return;
          }
          const verified = BASE.multiply(solved.scalar).equals(targetPoint);
          if (!verified) {
            postSnapshot('error', { stopReason: 'WORKER_ERROR', message: 'Collision congruence failed independent d × G = P verification.' });
            return;
          }
          postSnapshot('collision', {
            stopReason: 'EARLY_COLLISION',
            scalarDecimal: solved.scalar.toString(),
            scalarHex: formatPrivateKeyHex(solved.scalar),
            verified: true,
            congruence: {
              aT: aT.toString(),
              bT: bT.toString(),
              aH: aH.toString(),
              bH: bH.toString(),
              da: solved.da.toString(),
              db: solved.db.toString(),
              inverse: solved.inverse.toString(),
              order: SECP256K1_ORDER.toString(),
            },
          });
          return;
        }

        if (maxDurationMs !== null && (iteration & 31) === 0 && performance.now() - startedAt >= maxDurationMs) {
          postSnapshot('time_limit', { stopReason: 'HARD_STOP_TIME' });
          return;
        }
      }

      if (stopRequested) {
        postSnapshot('stopped', { stopReason: 'MANUAL_STOP' });
        return;
      }
      if (iteration >= maxIterations) {
        postSnapshot('timeout', { stopReason: 'HARD_STOP_ITERATIONS' });
        return;
      }
      const now = performance.now();
      if (maxDurationMs !== null && now - startedAt >= maxDurationMs) {
        postSnapshot('time_limit', { stopReason: 'HARD_STOP_TIME' });
        return;
      }
      if (now - lastProgressAt >= PROGRESS_INTERVAL_MS || (iteration === chunkEnd && lastProgressAt === 0)) {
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

function runToyCurve({ runId, curveId, secretScalar, maxIterations, maxSeconds = null, startA, startB, chunkSize = 400 }) {
  const curve = getToyCurve(curveId);
  const secret = BigInt(secretScalar);
  if (secret < 1n || secret >= curve.n) {
    throw new Error(`Synthetic scalar d must be between 1 and ${(curve.n - 1n).toString()}.`);
  }
  const targetPoint = toyMul(secret, curve.G, curve.p);
  const a0 = BigInt(startA);
  const b0 = BigInt(startB);
  const maxDurationMs = maxSeconds && Number(maxSeconds) > 0 ? Number(maxSeconds) * 1000 : null;
  const initial = toyAdd(
    a0 > 0n ? toyMul(a0, curve.G, curve.p) : null,
    b0 > 0n ? toyMul(b0, targetPoint, curve.p) : null,
    curve.p,
  );

  let tortoise = initial;
  let hare = initial;
  let aT = a0;
  let bT = b0;
  let aH = a0;
  let bH = b0;
  let iteration = 0;
  const branchCounts = { dbl: 0, addG: 0, addP: 0, inf: 0 };
  const startedAt = performance.now();
  let lastProgressAt = 0;

  const postSnapshot = (type, extra = {}) => {
    const elapsedMs = Math.max(performance.now() - startedAt, 0.01);
    const ratePerSec = (iteration * 1000) / elapsedMs;
    const iterationsSaved = Math.max(0, maxIterations - iteration);
    self.postMessage({
      type,
      runId,
      mode: 'toy',
      curveId: curve.id,
      targetPoint: targetPoint ? { x: targetPoint.x.toString(), y: targetPoint.y.toString() } : null,
      iteration,
      maxIterations,
      maxSeconds: maxDurationMs ? Number(maxSeconds) : null,
      iterationsSaved,
      haltedEarly: type !== 'progress' && type !== 'timeout' && iteration < maxIterations,
      elapsedMs,
      ratePerSec,
      branchCounts: { ...branchCounts },
      tortoise: serializeToyState(tortoise, aT, bT),
      hare: serializeToyState(hare, aH, bH),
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
      const chunkEnd = Math.min(iteration + chunkSize, maxIterations);
      while (iteration < chunkEnd) {
        iteration += 1;
        const tStep = stepToyRho(tortoise, aT, bT, curve.G, targetPoint, curve.p, curve.n);
        tortoise = tStep.point;
        aT = tStep.a;
        bT = tStep.b;
        branchCounts[tStep.branch] += 1;

        const hStep1 = stepToyRho(hare, aH, bH, curve.G, targetPoint, curve.p, curve.n);
        const hStep2 = stepToyRho(hStep1.point, hStep1.a, hStep1.b, curve.G, targetPoint, curve.p, curve.n);
        hare = hStep2.point;
        aH = hStep2.a;
        bH = hStep2.b;
        branchCounts[hStep1.branch] += 1;
        branchCounts[hStep2.branch] += 1;

        // Primary stopping condition: halt immediately on R_i = R_{2i} and solve
        // the modular inverse without consuming the remaining iteration budget.
        if (toyEqual(tortoise, hare)) {
          const solved = solveLinearCongruence(aT, bT, aH, bH, curve.n);
          if (!solved.solvable) {
            postSnapshot('degenerate', {
              stopReason: 'EARLY_DEGENERATE',
              reason: solved.reason,
              congruence: {
                aT: aT.toString(),
                bT: bT.toString(),
                aH: aH.toString(),
                bH: bH.toString(),
                da: solved.da.toString(),
                db: solved.db.toString(),
                order: curve.n.toString(),
              },
            });
            return;
          }
          const verified = toyEqual(toyMul(solved.scalar, curve.G, curve.p), targetPoint);
          if (!verified) {
            postSnapshot('error', { stopReason: 'WORKER_ERROR', message: 'Collision congruence failed independent d × G = P verification.' });
            return;
          }
          postSnapshot('collision', {
            stopReason: 'EARLY_COLLISION',
            scalarDecimal: solved.scalar.toString(),
            scalarHex: `0x${solved.scalar.toString(16)}`,
            verified: true,
            matchesSecret: solved.scalar === secret,
            congruence: {
              aT: aT.toString(),
              bT: bT.toString(),
              aH: aH.toString(),
              bH: bH.toString(),
              da: solved.da.toString(),
              db: solved.db.toString(),
              inverse: solved.inverse.toString(),
              order: curve.n.toString(),
            },
          });
          return;
        }

        if (maxDurationMs !== null && (iteration & 63) === 0 && performance.now() - startedAt >= maxDurationMs) {
          postSnapshot('time_limit', { stopReason: 'HARD_STOP_TIME' });
          return;
        }
      }

      if (stopRequested) {
        postSnapshot('stopped', { stopReason: 'MANUAL_STOP' });
        return;
      }
      if (iteration >= maxIterations) {
        postSnapshot('timeout', { stopReason: 'HARD_STOP_ITERATIONS' });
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
      if (data.mode === 'toy') runToyCurve(data);
      else runSecp256k1(data);
    } catch (error) {
      self.postMessage({ type: 'error', runId: data.runId, stopReason: 'WORKER_ERROR', message: error?.message ?? String(error) });
    }
  }
};
