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
export const MAX_TIME_BUDGET_SECONDS = 86_400;
export const TIME_BUDGET_PRESETS = [
  { seconds: 0, label: 'Off' },
  { seconds: 30, label: '30s' },
  { seconds: 60, label: '1m' },
  { seconds: 300, label: '5m' },
  { seconds: 900, label: '15m' },
  { seconds: 3600, label: '1h' },
];
const UNIVERSE_AGE_YEARS = 1.38e10;
const MS_PER_YEAR = 365.25 * 24 * 3600 * 1000;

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

export function parseScalarInput(raw, label, { allowZero = true, modulus = null } = {}) {
  const cleaned = String(raw ?? '').trim().replace(/[,\s_]/g, '');
  if (!cleaned) throw new Error(`${label} is required.`);
  let value;
  if (/^0[xX][0-9a-fA-F]+$/.test(cleaned)) {
    value = BigInt(cleaned);
  } else if (/^\d+$/.test(cleaned)) {
    value = BigInt(cleaned);
  } else {
    throw new Error(`${label} must be a non-negative decimal integer or 0x-prefixed hex value.`);
  }
  if (!allowZero && value === 0n) {
    throw new Error(`${label} must be at least 1.`);
  }
  if (modulus !== null && value >= modulus) {
    throw new Error(`${label} must be strictly less than curve order N.`);
  }
  return value;
}

// Executes the 3-step Pollard's Rho finish line upon collision R_i = R_{2i}:
//   1. STOP:      Confirm halt & verify R_t = a_t·G + b_t·P equals R_h = a_h·G + b_h·P when P is supplied.
//   2. CALCULATE: Compute d = (a_t - a_h) * mod_inverse(b_h - b_t, N) mod N with inverse & congruence proofs.
//   3. VERIFY:    Reconstruct Q = d·G (and EIP-55 address on secp256k1) and compare against P_target.
export function executeCollisionFinalStep({
  mode = 'secp256k1',
  aT,
  bT,
  aH,
  bH,
  publicKeyHex = '',
  expectedAddress = '',
  curveId = 'toy-15',
  targetPoint = null,
}) {
  const isToy = mode === 'toy';
  const curve = isToy ? getToyCurve(curveId) : null;
  const order = isToy ? curve.n : SECP256K1_ORDER;

  const at = typeof aT === 'bigint' ? mod(aT, order) : parseScalarInput(aT, 'Tortoise aₜ', { allowZero: true, modulus: order });
  const bt = typeof bT === 'bigint' ? mod(bT, order) : parseScalarInput(bT, 'Tortoise bₜ', { allowZero: true, modulus: order });
  const ah = typeof aH === 'bigint' ? mod(aH, order) : parseScalarInput(aH, 'Hare aₕ', { allowZero: true, modulus: order });
  const bh = typeof bH === 'bigint' ? mod(bH, order) : parseScalarInput(bH, 'Hare bₕ', { allowZero: true, modulus: order });

  let secpTarget = null;
  let parsedPub = null;
  let parsedAddr = null;
  let toyTarget = null;
  let collisionConfirmed = null;

  if (isToy) {
    if (targetPoint && targetPoint.x !== undefined && targetPoint.y !== undefined) {
      const tx = typeof targetPoint.x === 'bigint' ? targetPoint.x : parseScalarInput(targetPoint.x, 'Target P.x', { allowZero: true, modulus: curve.p });
      const ty = typeof targetPoint.y === 'bigint' ? targetPoint.y : parseScalarInput(targetPoint.y, 'Target P.y', { allowZero: true, modulus: curve.p });
      if (mod(ty * ty - (tx ** 3n + 7n), curve.p) !== 0n) {
        throw new Error(`Target point P=(${tx}, ${ty}) is not on ${curve.label} (y² ≡ x³ + 7 mod ${curve.p}).`);
      }
      toyTarget = { x: tx, y: ty };
      const rt = toyAdd(at > 0n ? toyMul(at, curve.G, curve.p) : null, bt > 0n ? toyMul(bt, toyTarget, curve.p) : null, curve.p);
      const rh = toyAdd(ah > 0n ? toyMul(ah, curve.G, curve.p) : null, bh > 0n ? toyMul(bh, toyTarget, curve.p) : null, curve.p);
      collisionConfirmed = toyEqual(rt, rh);
    }
  } else {
    if (String(publicKeyHex ?? '').trim()) {
      parsedPub = parseSecp256k1PublicKey(publicKeyHex);
      if (!parsedPub.valid) throw new Error(parsedPub.reason);
      secpTarget = Point.fromBytes(hexToBytes(parsedPub.uncompressedHex.slice(2)));
      const rt = initSecpPoint(at, bt, secpTarget);
      const rh = initSecpPoint(ah, bh, secpTarget);
      collisionConfirmed = rt.equals(rh);
    }
    if (String(expectedAddress ?? '').trim()) {
      parsedAddr = parseEthereumAddress(expectedAddress);
      if (!parsedAddr.valid) throw new Error(parsedAddr.reason);
    }
  }

  const solved = solveLinearCongruence(at, bt, ah, bh, order);
  const baseCongruence = {
    aT: at.toString(),
    bT: bt.toString(),
    aH: ah.toString(),
    bH: bh.toString(),
    da: solved.da.toString(),
    db: solved.db.toString(),
    order: order.toString(),
  };

  if (!solved.solvable) {
    return {
      status: 'degenerate',
      mode: isToy ? 'toy' : 'secp256k1',
      curveLabel: isToy ? curve.label : 'secp256k1 (256-bit)',
      verified: false,
      collisionConfirmed,
      reason: solved.reason,
      congruence: baseCongruence,
      steps: {
        stop: {
          passed: collisionConfirmed !== false,
          collisionConfirmed,
          detail: collisionConfirmed === true
            ? 'Confirmed R_t = aₜ·G + bₜ·P equals R_h = aₕ·G + bₕ·P; walk halted immediately.'
            : collisionConfirmed === false
              ? 'Warning: supplied (aₜ, bₜ) and (aₕ, bₕ) do not yield equal curve points on P_target.'
              : 'No target point supplied; skipped R_t ?= R_h pre-check.',
        },
        calculate: {
          passed: false,
          reason: solved.reason,
          da: solved.da.toString(),
          db: solved.db.toString(),
          inverse: null,
          inverseVerified: false,
          congruenceVerified: false,
          scalarDecimal: null,
          scalarHex: null,
        },
        verify: {
          passed: false,
          skipped: true,
          detail: 'Skipped because (bₕ − bₜ) has no modular inverse mod N.',
        },
      },
    };
  }

  const d = solved.scalar;
  const inverseVerified = mod(solved.db * solved.inverse, order) === 1n;
  const lhs = mod(at + bt * d, order);
  const rhs = mod(ah + bh * d, order);
  const congruenceVerified = lhs === rhs;
  const congruence = {
    ...baseCongruence,
    inverse: solved.inverse.toString(),
    lhs: lhs.toString(),
    rhs: rhs.toString(),
    inverseVerified,
    congruenceVerified,
  };

  if (isToy) {
    const derivedPt = toyMul(d, curve.G, curve.p);
    const derivedPoint = derivedPt ? { x: derivedPt.x.toString(), y: derivedPt.y.toString() } : null;
    const matchesTargetPoint = toyTarget ? toyEqual(derivedPt, toyTarget) : null;
    const targetOk = matchesTargetPoint !== false;
    const verified = Boolean(inverseVerified && congruenceVerified && matchesTargetPoint === true);
    const status = matchesTargetPoint === false
      ? 'mismatch'
      : verified
        ? 'verified'
        : 'computed';

    return {
      status,
      mode: 'toy',
      curveId: curve.id,
      curveLabel: curve.label,
      verified,
      collisionConfirmed,
      scalarDecimal: d.toString(),
      scalarHex: `0x${d.toString(16)}`,
      derivedPoint,
      targetPoint: toyTarget ? { x: toyTarget.x.toString(), y: toyTarget.y.toString() } : null,
      matchesTargetPoint,
      congruence,
      reason: targetOk
        ? (verified ? 'Verified: d · G equals P_target.' : 'Scalar computed from congruence; supply P_target to verify d · G = P_target.')
        : 'Mismatch: computed d · G does not equal P_target — check that Rᵢ = R₂ᵢ and (a, b) coefficients are valid.',
      steps: {
        stop: {
          passed: collisionConfirmed !== false,
          collisionConfirmed,
          detail: collisionConfirmed === true
            ? 'R_t = aₜ·G + bₜ·P equals R_h = aₕ·G + bₕ·P — scanning stopped immediately.'
            : collisionConfirmed === false
              ? 'Supplied (aₜ, bₜ) and (aₕ, bₕ) do not form a collision for this P_target.'
              : 'Halt acknowledged; provide P=(x, y) to also confirm R_t = R_h.',
        },
        calculate: {
          passed: inverseVerified && congruenceVerified,
          da: solved.da.toString(),
          db: solved.db.toString(),
          inverse: solved.inverse.toString(),
          inverseVerified,
          congruenceVerified,
          scalarDecimal: d.toString(),
          scalarHex: `0x${d.toString(16)}`,
        },
        verify: {
          passed: matchesTargetPoint === true,
          skipped: matchesTargetPoint === null,
          matchesTargetPoint,
          derivedPoint,
          detail: matchesTargetPoint === true
            ? `d · G = (${derivedPoint.x}, ${derivedPoint.y}) matches P_target exactly.`
            : matchesTargetPoint === false
              ? `d · G = (${derivedPoint?.x ?? '∞'}, ${derivedPoint?.y ?? '∞'}) ≠ P_target (${toyTarget.x}, ${toyTarget.y}).`
              : `Derived d · G = (${derivedPoint?.x ?? '∞'}, ${derivedPoint?.y ?? '∞'}). Provide P_target to verify equality.`,
        },
      },
    };
  }

  const derivedPt = BASE.multiply(d);
  const uncompressedBytes = derivedPt.toBytes(false);
  const compressedBytes = derivedPt.toBytes(true);
  const derivedPublicKeyUncompressed = `0x${bytesToHex(uncompressedBytes)}`;
  const derivedPublicKeyCompressed = `0x${bytesToHex(compressedBytes)}`;
  const derivedAddress = eip55Checksum(keccak_256(uncompressedBytes.slice(1)).slice(12));
  const matchesTargetPoint = secpTarget ? derivedPt.equals(secpTarget) : null;
  const matchesTargetAddress = parsedAddr ? derivedAddress.toLowerCase() === parsedAddr.lower : null;
  const hasAnyTarget = matchesTargetPoint !== null || matchesTargetAddress !== null;
  const anyMismatch = matchesTargetPoint === false || matchesTargetAddress === false;
  const verified = Boolean(inverseVerified && congruenceVerified && hasAnyTarget && !anyMismatch);
  const status = anyMismatch ? 'mismatch' : verified ? 'verified' : 'computed';

  return {
    status,
    mode: 'secp256k1',
    curveLabel: 'secp256k1 (256-bit)',
    verified,
    collisionConfirmed,
    scalarDecimal: d.toString(),
    scalarHex: formatPrivateKeyHex(d),
    derivedPublicKeyUncompressed,
    derivedPublicKeyCompressed,
    derivedAddress,
    matchesTargetPoint,
    matchesTargetAddress,
    congruence,
    reason: anyMismatch
      ? 'Mismatch: reconstructed d · G (or its Keccak-256 address) does not match the supplied target.'
      : verified
        ? 'Verified: d · G reproduces the exact secp256k1 public key and Ethereum address.'
        : 'Scalar computed from congruence; paste P_target or an Ethereum address to confirm d · G = P_target.',
    steps: {
      stop: {
        passed: collisionConfirmed !== false,
        collisionConfirmed,
        detail: collisionConfirmed === true
          ? 'Confirmed R_t = aₜ·G + bₜ·P equals R_h = aₕ·G + bₕ·P — scanning halted immediately.'
          : collisionConfirmed === false
            ? 'Supplied (aₜ, bₜ) and (aₕ, bₕ) do not collide on this P_target.'
            : 'Halt acknowledged; supply P_target to also verify R_t = R_h.',
      },
      calculate: {
        passed: inverseVerified && congruenceVerified,
        da: solved.da.toString(),
        db: solved.db.toString(),
        inverse: solved.inverse.toString(),
        inverseVerified,
        congruenceVerified,
        scalarDecimal: d.toString(),
        scalarHex: formatPrivateKeyHex(d),
      },
      verify: {
        passed: verified,
        skipped: !hasAnyTarget,
        matchesTargetPoint,
        matchesTargetAddress,
        derivedPublicKeyUncompressed,
        derivedPublicKeyCompressed,
        derivedAddress,
        detail: anyMismatch
          ? `d · G derives ${derivedAddress}, which does not match target.`
          : verified
            ? `d · G matches P_target and derives EIP-55 ${derivedAddress}.`
            : `Reconstructed d · G → ${derivedAddress}. Supply P_target or address to verify match.`,
      },
    },
  };
}

// Builds a fresh ephemeral algebraic collision sample (a_t·G + b_t·P = a_h·G + b_h·P)
// using caller-provided cryptographic randomness so users can test Stop → Calculate → Verify
// locally without hardcoded keys or third-party targets.
export function buildSyntheticCollisionSample({ mode = 'secp256k1', curveId = 'toy-15', getRandomValues } = {}) {
  const fill = getRandomValues || ((buf) => globalThis.crypto.getRandomValues(buf));
  const randMod = (modulus, min = 1n) => {
    const byteLen = Math.max(4, Math.ceil(modulus.toString(2).length / 8));
    const buf = new Uint8Array(byteLen);
    for (let attempt = 0; attempt < 64; attempt += 1) {
      fill(buf);
      const candidate = BigInt(`0x${bytesToHex(buf)}`) % modulus;
      if (candidate >= min) return candidate;
    }
    return min;
  };

  if (mode === 'toy') {
    const curve = getToyCurve(curveId);
    const d = randMod(curve.n, 2n);
    const bT = randMod(curve.n, 1n);
    let bH = randMod(curve.n, 1n);
    if (bH === bT) bH = mod(bT + 1n, curve.n) || 1n;
    const aH = randMod(curve.n, 1n);
    const aT = mod(aH + (bH - bT) * d, curve.n);
    const pt = toyMul(d, curve.G, curve.p);
    return {
      mode: 'toy',
      curveId: curve.id,
      targetX: pt.x.toString(),
      targetY: pt.y.toString(),
      aT: aT.toString(),
      bT: bT.toString(),
      aH: aH.toString(),
      bH: bH.toString(),
    };
  }

  const d = randMod(SECP256K1_ORDER, 2n);
  const bT = randMod(SECP256K1_ORDER, 1n);
  let bH = randMod(SECP256K1_ORDER, 1n);
  if (bH === bT) bH = mod(bT + 1n, SECP256K1_ORDER) || 1n;
  const aH = randMod(SECP256K1_ORDER, 1n);
  const aT = mod(aH + (bH - bT) * d, SECP256K1_ORDER);
  const pubBytes = BASE.multiply(d).toBytes(false);
  const publicKeyHex = `0x${bytesToHex(pubBytes)}`;
  const expectedAddress = eip55Checksum(keccak_256(pubBytes.slice(1)).slice(12));
  return {
    mode: 'secp256k1',
    publicKeyHex,
    expectedAddress,
    aT: aT.toString(),
    bT: bT.toString(),
    aH: aH.toString(),
    bH: bH.toString(),
  };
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

export function validateRhoOptions({ maxIterations, maxSeconds = '', startA = '1', startB = '0', order = SECP256K1_ORDER }) {
  const iterStr = String(maxIterations ?? '').trim().replace(/[,\s_]/g, '');
  if (!/^\d+$/.test(iterStr)) throw new Error('Max iterations must be a whole positive integer.');
  const maxIter = Number(iterStr);
  if (!Number.isSafeInteger(maxIter) || maxIter < 1 || maxIter > MAX_ALLOWED_ITERATIONS) {
    throw new Error(`Max iterations must be between 1 and ${MAX_ALLOWED_ITERATIONS.toLocaleString('en-US')}.`);
  }
  const secStr = String(maxSeconds ?? '').trim().replace(/[,\s_]/g, '');
  let parsedMaxSeconds = null;
  if (secStr !== '' && secStr !== '0') {
    if (!/^\d+$/.test(secStr)) throw new Error('Time budget must be empty, 0 (off), or a whole number of seconds.');
    const secNum = Number(secStr);
    if (!Number.isSafeInteger(secNum) || secNum < 1 || secNum > MAX_TIME_BUDGET_SECONDS) {
      throw new Error(`Time budget must be between 1 and ${MAX_TIME_BUDGET_SECONDS.toLocaleString('en-US')} seconds (24 hours).`);
    }
    parsedMaxSeconds = secNum;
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
  return { maxIterations: maxIter, maxSeconds: parsedMaxSeconds, startA: a0, startB: b0 };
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

// Rayleigh / birthday collision distribution quantiles for a prime-order group n.
export function estimateCollisionDistribution(order) {
  const nNum = Number(order);
  if (!Number.isFinite(nNum) || nNum <= 0) {
    return { expectedMean: Infinity, medianP50: Infinity, tailP90: Infinity, tailP99: Infinity, isAstronomical: true };
  }
  const sqrtN = Math.sqrt(nNum);
  const expectedMean = Math.sqrt(Math.PI / 2) * sqrtN;
  return {
    expectedMean,
    medianP50: Math.sqrt(2 * Math.LN2) * sqrtN,
    tailP90: Math.sqrt(2 * Math.LN10) * sqrtN,
    tailP99: Math.sqrt(2 * Math.log(100)) * sqrtN,
    isAstronomical: nNum > 1e18,
  };
}

export function formatLongEta(ms) {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return 'measuring…';
  if (!Number.isFinite(ms)) return '≫ universe age';
  const safe = Math.max(0, ms);
  if (safe < 24 * 3600 * 1000) return formatDuration(safe);
  const days = safe / (24 * 3600 * 1000);
  if (days < 365.25) return `${days.toFixed(1)} days`;
  const years = safe / MS_PER_YEAR;
  if (years < 1e6) return `${years.toLocaleString('en-US', { maximumFractionDigits: 1 })} yrs`;
  if (years > UNIVERSE_AGE_YEARS) return `~${years.toExponential(1)} yrs (≫ universe age)`;
  return `~${years.toExponential(1)} yrs`;
}

export function formatCountCompact(value) {
  if (!Number.isFinite(value)) return '∞';
  if (value >= 1e12) return `~${value.toExponential(2)}`;
  return `~${Math.round(value).toLocaleString('en-US')}`;
}

// Compares the deterministic hard-stop budget (iteration cap & optional wall-clock limit)
// against the statistical average collision ETA and right-tail quantiles.
export function evaluateBudgetStatus({
  iteration = 0,
  maxIterations,
  elapsedMs = 0,
  maxSeconds = null,
  ratePerSec = 0,
  order = SECP256K1_ORDER,
}) {
  const dist = estimateCollisionDistribution(order);
  const hasRate = Number.isFinite(ratePerSec) && ratePerSec > 0;
  const remainingIters = Math.max(0, maxIterations - iteration);
  const capEtaMs = hasRate ? (remainingIters / ratePerSec) * 1000 : null;
  const timeBudgetRemainingMs = maxSeconds ? Math.max(0, maxSeconds * 1000 - elapsedMs) : null;

  let effectiveHardStopMs = capEtaMs;
  let bindingHardStop = 'iteration_cap';
  if (timeBudgetRemainingMs !== null) {
    if (capEtaMs === null || timeBudgetRemainingMs < capEtaMs) {
      effectiveHardStopMs = timeBudgetRemainingMs;
      bindingHardStop = 'time_budget';
    }
  }

  const avgCollisionEtaMs = hasRate ? (dist.expectedMean / ratePerSec) * 1000 : null;
  const tailP90EtaMs = hasRate ? (dist.tailP90 / ratePerSec) * 1000 : null;
  const tailP99EtaMs = hasRate ? (dist.tailP99 / ratePerSec) * 1000 : null;
  const meanRatio = dist.expectedMean > 0 ? iteration / dist.expectedMean : 0;
  const inWorstCaseTail = !dist.isAstronomical && iteration > dist.expectedMean;
  const avgExceedsIterCap = dist.expectedMean > maxIterations;
  const avgExceedsTimeBudget = maxSeconds !== null && avgCollisionEtaMs !== null && avgCollisionEtaMs > maxSeconds * 1000;
  const avgExceedsHardCap = dist.isAstronomical || avgExceedsIterCap || avgExceedsTimeBudget;

  let advisoryLevel = 'within_budget';
  let advisoryBadge = 'WITHIN BUDGET';
  let advisoryText = `Average collision (${formatCountCompact(dist.expectedMean)} iters; P90 ${formatCountCompact(dist.tailP90)}, P99 ${formatCountCompact(dist.tailP99)}) fits inside the ${maxIterations.toLocaleString('en-US')} hard-stop cap.`;

  if (inWorstCaseTail) {
    advisoryLevel = 'tail';
    advisoryBadge = `TAIL · ${meanRatio.toFixed(2)}× AVG`;
    advisoryText = `Walk has passed the average collision count (${formatCountCompact(dist.expectedMean)}). Average ETA is misleading in the right tail — hard stop at ${maxIterations.toLocaleString('en-US')} iterations${maxSeconds ? ` / ${maxSeconds}s` : ''} remains enforced.`;
  } else if (avgExceedsHardCap) {
    advisoryLevel = 'hard_stop';
    advisoryBadge = 'HARD STOP ENFORCED';
    advisoryText = dist.isAstronomical
      ? `Average collision requires √(πn/2) ≈ 4.26×10³⁸ steps (≈ 2¹²⁸·³). Treat ${maxIterations.toLocaleString('en-US')} iterations${maxSeconds ? ` (or ${maxSeconds}s)` : ''} as a strict hard stop, then review post-processing.`
      : `Average collision (${formatCountCompact(dist.expectedMean)} iters) exceeds your current budget (${maxIterations.toLocaleString('en-US')} iters${maxSeconds ? ` / ${maxSeconds}s` : ''}). The hard stop will halt on schedule and move to post-processing.`;
  }

  return {
    distribution: dist,
    remainingIters,
    capEtaMs,
    timeBudgetRemainingMs,
    effectiveHardStopMs,
    bindingHardStop,
    avgCollisionEtaMs,
    tailP90EtaMs,
    tailP99EtaMs,
    meanRatio,
    inWorstCaseTail,
    avgExceedsHardCap,
    advisoryLevel,
    advisoryBadge,
    advisoryText,
  };
}

export function buildPostProcessingReport(run) {
  const executed = Math.max(0, Number(run.iteration) || 0);
  const cap = Math.max(1, Number(run.maxIterations) || 1);
  const saved = Math.max(0, cap - executed);
  const budgetUsedPercent = Math.min(100, (executed / cap) * 100);
  const budgetSavedPercent = Math.max(0, (saved / cap) * 100);
  const haltedEarly = run.status === 'collision' || run.status === 'degenerate'
    ? executed < cap
    : (run.status === 'time_limit' || run.status === 'stopped') && executed < cap;

  const stopMetaMap = {
    collision: {
      stopCode: 'EARLY_COLLISION',
      stopTitle: haltedEarly ? 'Early halt — collision detected (Rᵢ = R₂ᵢ)' : 'Collision detected at final iteration (Rᵢ = R₂ᵢ)',
      nextAction: run.mode === 'toy'
        ? 'Scalar solved from the exact linear congruence and independently verified via d × G = P. Try another curve size or seed to observe collision variance.'
        : 'Scalar solved from the congruence and verified via d × G = P. Export or copy carefully; keep real private keys secret.',
    },
    degenerate: {
      stopCode: 'EARLY_DEGENERATE',
      stopTitle: 'Early halt — degenerate collision (bₕ ≡ bₜ mod n)',
      nextAction: 'Randomize the starting walk seed (a₀, b₀) and re-run so the walk takes an independent cycle with invertible (bₕ − bₜ).',
    },
    timeout: {
      stopCode: 'HARD_STOP_ITERATIONS',
      stopTitle: `Hard stop — ${cap.toLocaleString('en-US')} iteration cap reached`,
      nextAction: run.mode === 'secp256k1'
        ? 'Accept this hard stop and export the JSON post-processing log. Extending iterations on 256-bit secp256k1 will not practically reach √(πn/2) ≈ 2¹²⁸·³.'
        : 'The walk hit your iteration cap (possibly a right-tail cycle). Increase the cap or randomize (a₀, b₀) to start a fresh walk.',
    },
    time_limit: {
      stopCode: 'HARD_STOP_TIME',
      stopTitle: `Hard stop — ${run.maxSeconds}s time budget reached`,
      nextAction: run.mode === 'secp256k1'
        ? 'Time budget protected your session. Export the checkpoint & telemetry JSON below rather than running indefinitely.'
        : 'Time cap halted the run cleanly. Raise the time budget or randomize (a₀, b₀) if exploring a larger toy curve.',
    },
    stopped: {
      stopCode: 'MANUAL_STOP',
      stopTitle: 'Stopped manually — moved to post-processing',
      nextAction: 'Partial walk state and branch distribution are captured below. Export the JSON report or adjust budget before starting another run.',
    },
    error: {
      stopCode: 'WORKER_ERROR',
      stopTitle: 'Halted due to worker error',
      nextAction: run.message || 'Check target inputs and reset the workspace.',
    },
  };
  const meta = stopMetaMap[run.status] ?? stopMetaMap.stopped;

  const bc = run.branchCounts ?? { dbl: 0, addG: 0, addP: 0, inf: 0 };
  const totalOps = (bc.dbl || 0) + (bc.addG || 0) + (bc.addP || 0) + (bc.inf || 0);
  const nonInf = (bc.dbl || 0) + (bc.addG || 0) + (bc.addP || 0);
  const pct = (count, denom) => (denom > 0 ? (count / denom) * 100 : 0);
  const dblPct = pct(bc.dbl || 0, nonInf);
  const addGPct = pct(bc.addG || 0, nonInf);
  const addPPct = pct(bc.addP || 0, nonInf);
  const maxSkewPct = nonInf > 0
    ? Math.max(Math.abs(dblPct - 33.333), Math.abs(addGPct - 33.333), Math.abs(addPPct - 33.333))
    : 0;
  const branchStatus = nonInf < 30 ? 'small_sample' : maxSkewPct <= 8 ? 'balanced' : 'skewed';

  const dist = estimateCollisionDistribution(run.order);
  const meanRatio = dist.expectedMean > 0 ? executed / dist.expectedMean : 0;
  const meanRatioDisplay = dist.isAstronomical
    ? `${meanRatio.toExponential(2)}× E[steps]`
    : `${meanRatio.toFixed(2)}× E[steps]`;

  return {
    stopCode: meta.stopCode,
    stopTitle: meta.stopTitle,
    haltedEarly,
    iterationsExecuted: executed,
    iterationCap: cap,
    iterationsSaved: saved,
    budgetUsedPercent: Number(budgetUsedPercent.toFixed(2)),
    budgetSavedPercent: Number(budgetSavedPercent.toFixed(2)),
    totalCurveOps: totalOps || executed * 3,
    elapsedMs: Number((run.elapsedMs || 0).toFixed(2)),
    timeBudgetSeconds: run.maxSeconds ?? null,
    ratePerSec: Number((run.ratePerSec || 0).toFixed(2)),
    birthdayBound: birthdayProbabilityDisplay(executed * 3, run.order),
    expectedMeanSteps: dist.isAstronomical ? '~4.26e38 (≈ 2^128.3)' : String(Math.round(dist.expectedMean)),
    meanRatioDisplay,
    inWorstCaseTail: !dist.isAstronomical && executed > dist.expectedMean,
    branchAudit: {
      counts: { dbl: bc.dbl || 0, addG: bc.addG || 0, addP: bc.addP || 0, inf: bc.inf || 0 },
      dblPct: Number(dblPct.toFixed(2)),
      addGPct: Number(addGPct.toFixed(2)),
      addPPct: Number(addPPct.toFixed(2)),
      maxSkewPct: Number(maxSkewPct.toFixed(2)),
      status: branchStatus,
    },
    checkpoint: {
      startA: run.startA,
      startB: run.startB,
      tortoise: run.tortoise || null,
      hare: run.hare || null,
    },
    solution: run.status === 'collision'
      ? {
          scalarDecimal: run.scalarDecimal,
          scalarHex: run.scalarHex,
          verified: Boolean(run.verified),
          congruence: run.congruence || null,
          finalStep: run.finalStep || null,
        }
      : null,
    nextAction: meta.nextAction,
  };
}

export function formatPostProcessingText(report, run) {
  const lines = [
    'SEEDLAB SCALAR SCANNER · POST-PROCESSING SUMMARY',
    `stop_code: ${report.stopCode}`,
    `stop_title: ${report.stopTitle}`,
    `curve: ${run.curveLabel}`,
    `target: ${run.targetLabel}`,
    `seed_a0_b0: (${report.checkpoint.startA}, ${report.checkpoint.startB})`,
    `iterations: ${report.iterationsExecuted.toLocaleString('en-US')} / ${report.iterationCap.toLocaleString('en-US')} (${report.budgetUsedPercent}% used; ${report.iterationsSaved.toLocaleString('en-US')} saved / ${report.budgetSavedPercent}%)`,
    `halted_early: ${report.haltedEarly}`,
    `curve_operations: ${report.totalCurveOps.toLocaleString('en-US')}`,
    `elapsed: ${formatDuration(report.elapsedMs)} (${report.elapsedMs} ms)`,
    `time_budget_seconds: ${report.timeBudgetSeconds ?? 'off'}`,
    `throughput_iter_per_sec: ${report.ratePerSec}`,
    `expected_avg_steps: ${report.expectedMeanSteps}`,
    `ratio_vs_avg: ${report.meanRatioDisplay}`,
    `birthday_bound_k2_over_2n: ${report.birthdayBound}`,
    `branch_audit: S0(2R)=${report.branchAudit.dblPct}% S1(R+G)=${report.branchAudit.addGPct}% S2(R+P)=${report.branchAudit.addPPct}% inf=${report.branchAudit.counts.inf} [${report.branchAudit.status}]`,
  ];
  if (report.solution) {
    lines.push(`verified_scalar_decimal: ${report.solution.scalarDecimal}`);
    lines.push(`verified_scalar_hex: ${report.solution.scalarHex}`);
    lines.push(`independent_check_dG_eq_P: ${report.solution.verified}`);
  }
  lines.push(`next_action: ${report.nextAction}`);
  return lines.join('\n');
}
