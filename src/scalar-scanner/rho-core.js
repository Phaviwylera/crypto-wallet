import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

const Point = secp256k1.Point;
const BASE = Point.BASE;

export const SECP256K1_ORDER = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
export const SECP256K1_FIELD = BigInt('0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f');
export const DEFAULT_MAX_ITERATIONS = 2_000_000;
export const MAX_ALLOWED_ITERATIONS = 50_000_000;
export const ITERATION_PRESETS = [10_000, 100_000, 500_000, 2_000_000];

// Verified prime-order curves of the same Koblitz form y² = x³ + 7 (mod p) as secp256k1.
// All satisfy n prime, n !== p (non-anomalous), and n * G = infinity.
export const TOY_CURVES = [
  { id: 'toy-11', label: '11-bit · n = 1,093', bits: 11, p: 1051n, n: 1093n, G: { x: 3n, y: 666n }, expectedSteps: 41 },
  { id: 'toy-15', label: '15-bit · n = 17,107', bits: 15, p: 16879n, n: 17107n, G: { x: 1n, y: 4770n }, expectedSteps: 164 },
  { id: 'toy-16', label: '16-bit · n = 65,173', bits: 16, p: 65647n, n: 65173n, G: { x: 1n, y: 31426n }, expectedSteps: 320 },
  { id: 'toy-19', label: '19-bit · n = 263,083', bits: 19, p: 262231n, n: 263083n, G: { x: 1n, y: 9662n }, expectedSteps: 643 },
];

export const SNIPPET_FIXES = [
  {
    item: 'Public-key byte parsing',
    original: 'Indexed Python’s built-in bytes type (bytes[2:34]) instead of decoding hex.',
    corrected: 'Strict 0x04 (65-byte uncompressed) and 0x02/0x03 (33-byte compressed) hex validation with on-curve check and Keccak-256 address match.',
  },
  {
    item: 'Mixed ECC libraries',
    original: 'Mixed ecpy Point objects with ecdsa SECP256k1 curve parameters.',
    corrected: 'Unified @noble/curves secp256k1 projective/affine arithmetic (and exact BigInt math for toy curve verification).',
  },
  {
    item: 'Partition function f(R)',
    original: 'Used 2R+G, R+2G, R+G — never added P_target, so coefficient b stayed 0 forever.',
    corrected: 'Classic 3-branch walk mixing P_target: S₀: 2R, S₁: R + G, S₂: R + P_target (plus ∞ → G preserving R = aG + bP).',
  },
  {
    item: 'Coefficient timing & formula',
    original: 'Evaluated tortoise.x % 3 after advancing tortoise and used mismatched formulas.',
    corrected: 'Branches on affine x % 3n before stepping and updates (a, b) mod n inside the exact same step function.',
  },
  {
    item: 'Hare coefficient tracking',
    original: 'Stepped hare twice without updating (a_h, b_h), making the congruence unsolvable.',
    corrected: 'Advances (H, a_h, b_h) through two identical step calls so H = a_h·G + b_h·P holds at every iteration.',
  },
  {
    item: 'Linear congruence & placeholder',
    original: 'Skipped modular inversion and returned a hardcoded placeholder 10000000.',
    corrected: 'Solves d ≡ (a_t − a_h)·(b_h − b_t)⁻¹ (mod n), handles degenerate b_t ≡ b_h collisions explicitly, verifies d·G = P, and never fabricates a key.',
  },
];

export function getToyCurve(id) {
  return TOY_CURVES.find((curve) => curve.id === id) ?? TOY_CURVES[1];
}

export function mod(value, modulus) {
  const result = value % modulus;
  return result >= 0n ? result : result + modulus;
}

export function modInverse(value, modulus) {
  if (modulus <= 1n) throw new Error('Modulus must be greater than 1.');
  let oldR = mod(value, modulus);
  let r = modulus;
  let oldS = 1n;
  let s = 0n;
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) return null;
  return mod(oldS, modulus);
}

export function solveLinearCongruence(aT, bT, aH, bH, order) {
  const da = mod(aT - aH, order);
  const db = mod(bH - bT, order);
  if (db === 0n) {
    return {
      solvable: false,
      reason: 'Degenerate collision: b_h ≡ b_t (mod n), so (b_h − b_t) is not invertible. Change starting seed (a₀, b₀) and retry.',
      da,
      db,
    };
  }
  const inverse = modInverse(db, order);
  if (inverse === null) {
    return {
      solvable: false,
      reason: 'Non-invertible difference gcd(b_h − b_t, n) ≠ 1.',
      da,
      db,
    };
  }
  const scalar = mod(da * inverse, order);
  if (scalar === 0n) {
    return {
      solvable: false,
      reason: 'Congruence yielded scalar 0, which is outside 1 ≤ d ≤ n − 1.',
      da,
      db,
    };
  }
  return { solvable: true, scalar, da, db, inverse };
}

export function eip55Checksum(addressBytes) {
  const lower = bytesToHex(addressBytes);
  const hash = bytesToHex(keccak_256(new TextEncoder().encode(lower)));
  let out = '0x';
  for (let i = 0; i < 40; i += 1) {
    const ch = lower[i];
    out += parseInt(hash[i], 16) >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

export function parseEthereumAddress(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return { valid: false, empty: true, reason: 'Paste an Ethereum address (0x followed by 40 hex characters).' };
  const clean = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
  if (!/^[0-9a-fA-F]{40}$/.test(clean)) {
    return { valid: false, empty: false, reason: 'Ethereum address must be 0x followed by exactly 40 hexadecimal characters.' };
  }
  const bytes = hexToBytes(clean.toLowerCase());
  const checksummed = eip55Checksum(bytes);
  const isAllLower = clean === clean.toLowerCase();
  const isAllUpper = clean === clean.toUpperCase();
  const inputPrefixed = `0x${clean}`;
  const checksumStatus = isAllLower || isAllUpper
    ? 'unchecked'
    : (inputPrefixed === checksummed ? 'valid' : 'mismatch');
  return {
    valid: true,
    empty: false,
    bytes,
    lower: `0x${clean.toLowerCase()}`,
    checksummed,
    checksumStatus,
    input: trimmed,
  };
}

export function parseSecp256k1PublicKey(raw) {
  const trimmed = String(raw ?? '').trim().replace(/\s+/g, '');
  if (!trimmed) {
    return { valid: false, empty: true, reason: 'Paste a secp256k1 public key (0x04… uncompressed or 0x02/0x03… compressed).' };
  }
  const hexBody = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
  if (!/^(?:04[0-9a-fA-F]{128}|0[23][0-9a-fA-F]{64})$/.test(hexBody)) {
    return {
      valid: false,
      empty: false,
      reason: 'Expected 65-byte uncompressed key (0x04 + 128 hex chars) or 33-byte compressed key (0x02/0x03 + 64 hex chars).',
    };
  }
  let point;
  try {
    point = Point.fromBytes(hexToBytes(hexBody.toLowerCase()));
  } catch {
    return { valid: false, empty: false, reason: 'Bytes do not represent a valid point on secp256k1.' };
  }
  if (point.is0()) {
    return { valid: false, empty: false, reason: 'Point at infinity is not a valid public key.' };
  }
  const uncompressed = point.toBytes(false);
  const compressed = point.toBytes(true);
  const affine = point.toAffine();
  const digest = keccak_256(uncompressed.slice(1));
  const addressBytes = digest.slice(12);
  const derivedAddress = eip55Checksum(addressBytes);
  return {
    valid: true,
    empty: false,
    format: hexBody.length === 130 ? 'uncompressed' : 'compressed',
    point,
    x: affine.x,
    y: affine.y,
    xHex: `0x${affine.x.toString(16).padStart(64, '0')}`,
    yHex: `0x${affine.y.toString(16).padStart(64, '0')}`,
    uncompressedHex: `0x${bytesToHex(uncompressed)}`,
    compressedHex: `0x${bytesToHex(compressed)}`,
    keccakDigestHex: `0x${bytesToHex(digest)}`,
    derivedAddress,
    derivedLower: derivedAddress.toLowerCase(),
  };
}

export function validateTargetPair(addressInput, publicKeyInput) {
  const address = parseEthereumAddress(addressInput);
  const publicKey = parseSecp256k1PublicKey(publicKeyInput);
  if (!publicKey.valid) {
    return { valid: false, address, publicKey, reason: publicKey.reason };
  }
  if (address.empty) {
    return {
      valid: true,
      address,
      publicKey,
      addressMatched: null,
      warning: 'Address field is empty; using the EIP-55 address derived from the public key.',
      effectiveAddress: publicKey.derivedAddress,
    };
  }
  if (!address.valid) {
    return { valid: false, address, publicKey, reason: address.reason };
  }
  if (address.lower !== publicKey.derivedLower) {
    return {
      valid: false,
      address,
      publicKey,
      addressMatched: false,
      reason: `Address mismatch: public key derives ${publicKey.derivedAddress}, not ${address.checksummed}.`,
    };
  }
  const warning = address.checksumStatus === 'mismatch'
    ? `Address bytes match, but mixed-case EIP-55 checksum differs (canonical: ${publicKey.derivedAddress}).`
    : '';
  return {
    valid: true,
    address,
    publicKey,
    addressMatched: true,
    warning,
    effectiveAddress: publicKey.derivedAddress,
  };
}

export function validateRhoOptions({ maxIterations, startA = '1', startB = '0', order = SECP256K1_ORDER }) {
  const iterStr = String(maxIterations ?? '').trim().replace(/[,\s_]/g, '');
  if (!/^\d+$/.test(iterStr)) throw new Error('Max iterations must be a whole positive integer.');
  const maxIter = Number(iterStr);
  if (!Number.isSafeInteger(maxIter) || maxIter < 1 || maxIter > MAX_ALLOWED_ITERATIONS) {
    throw new Error(`Max iterations must be between 1 and ${MAX_ALLOWED_ITERATIONS.toLocaleString('en-US')}.`);
  }
  const parseCoeff = (raw, label) => {
    const clean = String(raw ?? '').trim().replace(/[,\s_]/g, '');
    if (!/^\d+$/.test(clean)) throw new Error(`${label} must be a non-negative whole decimal integer.`);
    const value = BigInt(clean);
    if (value < 0n || value >= order) throw new Error(`${label} must be less than the curve order n.`);
    return value;
  };
  const a0 = parseCoeff(startA, 'Seed a₀');
  const b0 = parseCoeff(startB, 'Seed b₀');
  if (a0 === 0n && b0 === 0n) throw new Error('Seed coefficients (a₀, b₀) cannot both be 0.');
  return { maxIterations: maxIter, startA: a0, startB: b0 };
}

export function initSecpPoint(startA, startB, targetPoint) {
  let point = Point.ZERO;
  if (startA > 0n) point = point.add(BASE.multiply(startA));
  if (startB > 0n) point = point.add(targetPoint.multiply(startB));
  return point;
}

// Single Pollard's Rho step on secp256k1. Expects `normPoint` to already be affine-normalized
// (via normalizeZ or toAffine) when non-zero, so `normPoint.x` is the true affine x coordinate.
export function stepSecpRho(normPoint, a, b, targetPoint) {
  if (normPoint.is0()) {
    return { point: BASE, a: (a + 1n) % SECP256K1_ORDER, b, branch: 'inf' };
  }
  const branch = normPoint.x % 3n;
  if (branch === 0n) {
    return {
      point: normPoint.double(),
      a: (a * 2n) % SECP256K1_ORDER,
      b: (b * 2n) % SECP256K1_ORDER,
      branch: 'dbl',
    };
  }
  if (branch === 1n) {
    return {
      point: normPoint.add(BASE),
      a: (a + 1n) % SECP256K1_ORDER,
      b,
      branch: 'addG',
    };
  }
  return {
    point: normPoint.add(targetPoint),
    a,
    b: (b + 1n) % SECP256K1_ORDER,
    branch: 'addP',
  };
}

// Toy curve arithmetic for y² = x³ + 7 (mod p), represented as { x, y } or null (point at infinity).
export function toyAdd(left, right, p) {
  if (left === null) return right;
  if (right === null) return left;
  if (left.x === right.x) {
    if (mod(left.y + right.y, p) === 0n) return null;
    return toyDouble(left, p);
  }
  const inv = modInverse(right.x - left.x, p);
  if (inv === null) return null;
  const lambda = mod((right.y - left.y) * inv, p);
  const x3 = mod(lambda * lambda - left.x - right.x, p);
  const y3 = mod(lambda * (left.x - x3) - left.y, p);
  return { x: x3, y: y3 };
}

export function toyDouble(point, p) {
  if (point === null || point.y === 0n) return null;
  const inv = modInverse(2n * point.y, p);
  if (inv === null) return null;
  const lambda = mod(3n * point.x * point.x * inv, p);
  const x3 = mod(lambda * lambda - 2n * point.x, p);
  const y3 = mod(lambda * (point.x - x3) - point.y, p);
  return { x: x3, y: y3 };
}

export function toyMul(scalar, point, p) {
  let k = scalar;
  let result = null;
  let addend = point;
  while (k > 0n) {
    if (k & 1n) result = toyAdd(result, addend, p);
    addend = toyDouble(addend, p);
    k >>= 1n;
  }
  return result;
}

export function toyEqual(left, right) {
  if (left === null && right === null) return true;
  if (left === null || right === null) return false;
  return left.x === right.x && left.y === right.y;
}

export function stepToyRho(point, a, b, G, P, p, n) {
  if (point === null) {
    return { point: G, a: (a + 1n) % n, b, branch: 'inf' };
  }
  const branch = point.x % 3n;
  if (branch === 0n) {
    return { point: toyDouble(point, p), a: (a * 2n) % n, b: (b * 2n) % n, branch: 'dbl' };
  }
  if (branch === 1n) {
    return { point: toyAdd(point, G, p), a: (a + 1n) % n, b, branch: 'addG' };
  }
  return { point: toyAdd(point, P, p), a, b: (b + 1n) % n, branch: 'addP' };
}

export function runToyRhoSync({ curveId = 'toy-15', secretScalar, maxIterations = 50_000, startA = 1n, startB = 0n }) {
  const curve = getToyCurve(curveId);
  const d = BigInt(secretScalar);
  if (d < 1n || d >= curve.n) throw new Error(`Secret scalar must satisfy 1 ≤ d < ${curve.n}.`);
  const P = toyMul(d, curve.G, curve.p);
  const init = toyAdd(
    startA > 0n ? toyMul(startA, curve.G, curve.p) : null,
    startB > 0n ? toyMul(startB, P, curve.p) : null,
    curve.p,
  );
  let t = init;
  let h = init;
  let aT = startA;
  let bT = startB;
  let aH = startA;
  let bH = startB;
  const branchCounts = { dbl: 0, addG: 0, addP: 0, inf: 0 };

  for (let iteration = 1; iteration <= maxIterations; iteration += 1) {
    const ts = stepToyRho(t, aT, bT, curve.G, P, curve.p, curve.n);
    t = ts.point; aT = ts.a; bT = ts.b;
    branchCounts[ts.branch] += 1;

    const hs1 = stepToyRho(h, aH, bH, curve.G, P, curve.p, curve.n);
    const hs2 = stepToyRho(hs1.point, hs1.a, hs1.b, curve.G, P, curve.p, curve.n);
    h = hs2.point; aH = hs2.a; bH = hs2.b;
    branchCounts[hs1.branch] += 1;
    branchCounts[hs2.branch] += 1;

    if (toyEqual(t, h)) {
      const solved = solveLinearCongruence(aT, bT, aH, bH, curve.n);
      if (!solved.solvable) {
        return { status: 'degenerate', iteration, collisionPoint: t, aT, bT, aH, bH, branchCounts, curve, targetPoint: P, reason: solved.reason };
      }
      const verified = toyEqual(toyMul(solved.scalar, curve.G, curve.p), P);
      return {
        status: verified ? 'collision' : 'error',
        iteration,
        collisionPoint: t,
        aT,
        bT,
        aH,
        bH,
        da: solved.da,
        db: solved.db,
        inverse: solved.inverse,
        scalar: solved.scalar,
        verified,
        branchCounts,
        curve,
        targetPoint: P,
      };
    }
  }
  return { status: 'timeout', iteration: maxIterations, branchCounts, curve, targetPoint: P };
}

export function formatPrivateKeyHex(scalar) {
  return `0x${BigInt(scalar).toString(16).padStart(64, '0')}`;
}

export function formatDuration(ms) {
  const safe = Math.max(0, Number(ms) || 0);
  const totalTenths = Math.floor(safe / 100);
  const tenths = totalTenths % 10;
  const totalSeconds = Math.floor(totalTenths / 10);
  const seconds = totalSeconds % 60;
  const totalMinutes = Math.floor(totalSeconds / 60);
  const minutes = totalMinutes % 60;
  const hours = Math.floor(totalMinutes / 60);
  const pad2 = (value) => String(value).padStart(2, '0');
  if (hours > 0) return `${hours}h ${pad2(minutes)}:${pad2(seconds)}.${tenths}`;
  return `${pad2(minutes)}:${pad2(seconds)}.${tenths}`;
}

export function formatCompactHex(hexString, head = 12, tail = 8) {
  const text = String(hexString ?? '');
  if (text.length <= head + tail + 1) return text;
  return `${text.slice(0, head)}…${text.slice(-tail)}`;
}

// Birthday-bound upper estimate k^2 / (2n) for k unique walk points in group of order n.
export function birthdayProbabilityDisplay(iterations, order) {
  const k = Math.max(0, Number(iterations) || 0);
  if (k === 0) return '0';
  const nNum = Number(order);
  if (!Number.isFinite(nNum) || nNum <= 0) return '≈ 0';
  const prob = (k * k) / (2 * nNum);
  if (prob >= 0.9999) return '> 99.99%';
  if (prob >= 0.0001) return `${(prob * 100).toFixed(2)}%`;
  return `${(prob * 100).toExponential(2)}%`;
}
