import { secp256k1 } from '@noble/curves/secp256k1.js';
import { normalizeZ } from '@noble/curves/abstract/curve.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  MAX_TIME_BUDGET_SECONDS,
  SECP256K1_ORDER,
  TIME_BUDGET_PRESETS,
  eip55Checksum,
  formatCompactHex,
  formatCountCompact,
  formatDuration,
  formatLongEta,
  formatPrivateKeyHex,
  modInverse,
  parseEthereumAddress,
  parseSecp256k1PublicKey,
  validateTargetPair,
} from '../scalar-scanner/rho-core.js';

export {
  MAX_TIME_BUDGET_SECONDS,
  SECP256K1_ORDER,
  TIME_BUDGET_PRESETS,
  eip55Checksum,
  formatCompactHex,
  formatCountCompact,
  formatDuration,
  formatLongEta,
  formatPrivateKeyHex,
  parseEthereumAddress,
  parseSecp256k1PublicKey,
  validateTargetPair,
};

const Point = secp256k1.Point;
const BASE = Point.BASE;

export const DEFAULT_BOOK_SIZE = 4_096;
export const DEFAULT_GIANT_STEPS = 4_096;
export const MAX_BOOK_SIZE = 500_000;
export const MAX_GIANT_STEPS = 5_000_000;
export const DEFAULT_LAST_BITS = 64;
export const MAX_SUFFIX_BITS = 248;
export const BYTES_PER_BOOK_ENTRY = 96; // Conservative JS Map<string, number> overhead estimate

export const BOOK_PRESETS = [1_024, 4_096, 16_384, 65_536, 262_144];
export const GIANT_PRESETS = [1_024, 4_096, 16_384, 65_536, 262_144];
export const LAST_BITS_PRESETS = [16, 24, 32, 48, 64, 128];

export const MITM_STRATEGIES = [
  {
    id: 'hybrid_low_bits',
    shortLabel: 'Hybrid · Last k bits',
    title: 'Hybrid Attack — Targeted Last-64-Bit Window (d mod 2ᵏ)',
    summary: 'Fix an assumed upper (256 − k)-bit prefix (default 0x0) and sweep a bounded sub-window inside the last k bits (default 64) using O(√W) Meet-in-the-Middle.',
  },
  {
    id: 'hybrid_suffix',
    shortLabel: 'Hybrid · Known suffix',
    title: 'Hybrid Attack — Known Hex Suffix Reduction (d = high·2ˢ + suffix)',
    summary: 'Subtract suffix·G from P_target and multiply by (2ˢ)⁻¹ mod N so the effective key length drops by s bits, then solve high via MITM.',
  },
  {
    id: 'pure_mitm',
    shortLabel: 'Pure MITM · d₁ + d₂',
    title: 'Meet-in-the-Middle Split (d = base + d₁ + j·B)',
    summary: 'Build the Book R₁ = d₁·G (0 ≤ d₁ < B), then sweep R_target = P_target − (base + j·B)·G checking for exact point matches with O(√W) ops.',
  },
  {
    id: 'hybrid_seq_addr',
    shortLabel: 'Sequential range',
    title: 'Direct Sequential Range Scan (supports address-only)',
    summary: 'Walk d = base + i one scalar at a time checking P_target or Keccak-256 address directly when no public key is exposed (O(W) ops, O(1) RAM).',
  },
];

export const COMPLEXITY_MATRIX = [
  {
    scenario: 'Full 256-bit key (no leak)',
    effectiveBits: 256,
    bruteForce: '2²⁵⁵ avg',
    rhoOps: '≈ 2¹²⁸·³ (O(1) RAM)',
    mitmOps: '2¹²⁸ + 2¹²⁸',
    mitmRam: '> 10²⁹ TB',
    feasibility: 'Infeasible (cryptographically secure)',
  },
  {
    scenario: 'Known 64-bit suffix (0x…16 hex)',
    effectiveBits: 192,
    bruteForce: '2¹⁹¹ avg',
    rhoOps: '≈ 2⁹⁶·³ (O(1) RAM)',
    mitmOps: '2⁹⁶ + 2⁹⁶',
    mitmRam: '> 10²⁰ TB',
    feasibility: 'Infeasible — reduces 2²⁵⁶→2¹⁹², still unreachable',
  },
  {
    scenario: '128-bit semi-known (12-word entropy)',
    effectiveBits: 128,
    bruteForce: '2¹²⁷ avg',
    rhoOps: '≈ 2⁶⁴·³ (O(1) RAM)',
    mitmOps: '2⁶⁴ + 2⁶⁴',
    mitmRam: '> 10¹¹ TB',
    feasibility: 'Infeasible in practice',
  },
  {
    scenario: 'Last 64 bits unknown (192-bit prefix fixed)',
    effectiveBits: 64,
    bruteForce: '2⁶³ avg',
    rhoOps: '≈ 2³²·³ (O(1) RAM)',
    mitmOps: '2³² + 2³² (~8.6B ops)',
    mitmRam: '~140 GB (packed) / DP',
    feasibility: 'GPU/cluster feasible; browser tests a sub-window',
  },
  {
    scenario: 'Last 32 bits unknown (224-bit prefix fixed)',
    effectiveBits: 32,
    bruteForce: '2³¹ avg',
    rhoOps: '≈ 2¹⁶·³ (~82K ops)',
    mitmOps: '65,536 + 65,536',
    mitmRam: '~6 MB JS Map',
    feasibility: 'Seconds in browser MITM',
  },
  {
    scenario: 'Default browser window (4,096 × 4,096)',
    effectiveBits: 24,
    bruteForce: '8.4M avg',
    rhoOps: '≈ 5,134',
    mitmOps: '4,096 + 4,096 (8,192 ops)',
    mitmRam: '~0.4 MB JS Map',
    feasibility: 'Sub-second in browser (16.78M keys covered)',
  },
];

function mod(value, modulus) {
  const r = value % modulus;
  return r >= 0n ? r : r + modulus;
}

export function pointKeyFromAffine(point) {
  if (!point || point.is0()) return 'INF';
  const parity = (point.y & 1n) === 0n ? '2' : '3';
  return `${parity}:${point.x.toString(16)}`;
}

export function parseNonNegativeBigInt(raw, label, { defaultZero = false, maxValue = null } = {}) {
  const cleaned = String(raw ?? '').trim().replace(/[,\s_]/g, '');
  if (!cleaned) {
    if (defaultZero) return 0n;
    throw new Error(`${label} is required.`);
  }
  let value;
  if (/^0[xX][0-9a-fA-F]+$/.test(cleaned)) {
    value = BigInt(cleaned);
  } else if (/^\d+$/.test(cleaned)) {
    value = BigInt(cleaned);
  } else {
    throw new Error(`${label} must be a non-negative decimal integer or 0x-prefixed hex value.`);
  }
  if (maxValue !== null && value > maxValue) {
    throw new Error(`${label} exceeds the maximum allowed value.`);
  }
  return value;
}

export function parseSuffixHex(raw) {
  const cleaned = String(raw ?? '').trim().replace(/[\s_]/g, '');
  if (!cleaned) {
    throw new Error('Known hex suffix is required (e.g. 0xAAAA or 0x12345678).');
  }
  const hex = cleaned.replace(/^0[xX]/, '');
  if (!/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('Known suffix must contain only hexadecimal digits (0-9, a-f).');
  }
  const bits = hex.length * 4;
  if (bits < 4 || bits > MAX_SUFFIX_BITS) {
    throw new Error(`Known suffix must be between 1 and ${MAX_SUFFIX_BITS / 4} hex characters (4–${MAX_SUFFIX_BITS} bits).`);
  }
  const value = BigInt(`0x${hex}`);
  return {
    hex: `0x${hex.toLowerCase()}`,
    hexDigits: hex.length,
    bits,
    value,
    reducedKeyBits: 256 - bits,
  };
}

export function estimateBookMemoryBytes(bookSize) {
  return Math.max(0, Number(bookSize) || 0) * BYTES_PER_BOOK_ENTRY;
}

export function formatBytes(bytes) {
  const b = Math.max(0, Number(bytes) || 0);
  if (b < 1024) return `${Math.round(b)} B`;
  if (b < 1024 ** 2) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 ** 3) return `${(b / (1024 ** 2)).toFixed(2)} MB`;
  return `${(b / (1024 ** 3)).toFixed(2)} GB`;
}

export function formatBigIntCompact(value) {
  const v = BigInt(value);
  if (v <= 999_999_999_999n) return Number(v).toLocaleString('en-US');
  const s = v.toString();
  const lead = `${s[0]}.${s.slice(1, 3)}`;
  return `~${lead}e+${s.length - 1}`;
}

export function pow2Display(bits) {
  const b = Math.max(0, Number(bits) || 0);
  if (b <= 52) return `${(2 ** b).toLocaleString('en-US')} (2^${b})`;
  const log10 = b * Math.LOG10E * Math.LN2;
  const exp = Math.floor(log10);
  const mant = 10 ** (log10 - exp);
  return `2^${b} (≈ ${mant.toFixed(2)}×10^${exp})`;
}

export function validateMitmOptions({
  strategy = 'hybrid_low_bits',
  bookSize = DEFAULT_BOOK_SIZE,
  giantSteps = DEFAULT_GIANT_STEPS,
  maxSeconds = '',
  lastBits = DEFAULT_LAST_BITS,
  upperPrefix = '0',
  startOffset = '0',
  suffixHex = '0xaaaa',
  strideOverride = '',
}) {
  const validStrategies = new Set(MITM_STRATEGIES.map((s) => s.id));
  if (!validStrategies.has(strategy)) {
    throw new Error(`Unsupported MITM strategy: ${strategy}.`);
  }

  const parseIntBounded = (raw, label, min, max) => {
    const clean = String(raw ?? '').trim().replace(/[,\s_]/g, '');
    if (!/^\d+$/.test(clean)) throw new Error(`${label} must be a whole positive integer.`);
    const n = Number(clean);
    if (!Number.isSafeInteger(n) || n < min || n > max) {
      throw new Error(`${label} must be between ${min.toLocaleString('en-US')} and ${max.toLocaleString('en-US')}.`);
    }
    return n;
  };

  const secStr = String(maxSeconds ?? '').trim().replace(/[,\s_]/g, '');
  let parsedMaxSeconds = null;
  if (secStr !== '' && secStr !== '0') {
    parsedMaxSeconds = parseIntBounded(secStr, 'Time budget (seconds)', 1, MAX_TIME_BUDGET_SECONDS);
  }

  const offset = parseNonNegativeBigInt(startOffset, 'Start offset', { defaultZero: true, maxValue: SECP256K1_ORDER - 1n });

  if (strategy === 'hybrid_seq_addr') {
    const totalSteps = parseIntBounded(giantSteps, 'Max sequential keys', 1, MAX_GIANT_STEPS);
    const bits = parseIntBounded(lastBits, 'Target low-bit width', 4, 256);
    const maxPrefix = bits === 256 ? 0n : (1n << BigInt(256 - bits)) - 1n;
    const prefix = parseNonNegativeBigInt(upperPrefix, 'Upper prefix', { defaultZero: true, maxValue: maxPrefix });
    const anchor = mod((prefix << BigInt(bits)) + offset, SECP256K1_ORDER);
    return {
      strategy,
      bookSize: 0,
      giantSteps: totalSteps,
      stride: 1n,
      maxSeconds: parsedMaxSeconds,
      lastBits: bits,
      upperPrefix: prefix,
      startOffset: offset,
      anchorScalar: anchor,
      suffix: null,
      windowWidth: BigInt(totalSteps),
      totalOpsBudget: totalSteps,
      estimatedMemoryBytes: 0,
      effectiveSpaceBits: bits,
      isStrideContiguous: true,
    };
  }

  const parsedBook = parseIntBounded(bookSize, 'Book size (d₁ entries)', 1, MAX_BOOK_SIZE);
  const parsedGiant = parseIntBounded(giantSteps, 'Giant steps (d₂ checks)', 1, MAX_GIANT_STEPS);

  let stride = BigInt(parsedBook);
  const strideClean = String(strideOverride ?? '').trim().replace(/[,\s_]/g, '');
  if (strategy === 'pure_mitm' && strideClean !== '') {
    stride = parseNonNegativeBigInt(strideClean, 'd₂ stride', { defaultZero: false, maxValue: SECP256K1_ORDER - 1n });
    if (stride < 1n) throw new Error('d₂ stride must be at least 1.');
  }
  const isStrideContiguous = stride <= BigInt(parsedBook);
  const windowWidth = BigInt(parsedBook) * BigInt(parsedGiant);
  const totalOpsBudget = parsedBook + parsedGiant;
  const estimatedMemoryBytes = estimateBookMemoryBytes(parsedBook);

  if (strategy === 'hybrid_low_bits') {
    const bits = parseIntBounded(lastBits, 'Last-k-bits width', 4, 256);
    const maxPrefix = bits === 256 ? 0n : (1n << BigInt(256 - bits)) - 1n;
    const prefix = parseNonNegativeBigInt(upperPrefix, 'Assumed upper prefix', { defaultZero: true, maxValue: maxPrefix });
    const fullLowSpace = 1n << BigInt(bits);
    if (offset >= fullLowSpace) {
      throw new Error(`Start offset must be strictly less than 2^${bits}.`);
    }
    const baseScalar = mod((prefix << BigInt(bits)) + offset, SECP256K1_ORDER);
    return {
      strategy,
      bookSize: parsedBook,
      giantSteps: parsedGiant,
      stride: BigInt(parsedBook),
      maxSeconds: parsedMaxSeconds,
      lastBits: bits,
      upperPrefix: prefix,
      startOffset: offset,
      anchorScalar: baseScalar,
      suffix: null,
      windowWidth,
      totalOpsBudget,
      estimatedMemoryBytes,
      effectiveSpaceBits: bits,
      isStrideContiguous: true,
    };
  }

  if (strategy === 'hybrid_suffix') {
    const suffix = parseSuffixHex(suffixHex);
    const maxHigh = (1n << BigInt(suffix.reducedKeyBits)) - 1n;
    if (offset > maxHigh) {
      throw new Error(`High-part start offset exceeds 2^${suffix.reducedKeyBits} − 1.`);
    }
    return {
      strategy,
      bookSize: parsedBook,
      giantSteps: parsedGiant,
      stride: BigInt(parsedBook),
      maxSeconds: parsedMaxSeconds,
      lastBits: null,
      upperPrefix: 0n,
      startOffset: offset,
      anchorScalar: offset,
      suffix,
      windowWidth,
      totalOpsBudget,
      estimatedMemoryBytes,
      effectiveSpaceBits: suffix.reducedKeyBits,
      isStrideContiguous: true,
    };
  }

  // pure_mitm
  return {
    strategy: 'pure_mitm',
    bookSize: parsedBook,
    giantSteps: parsedGiant,
    stride,
    maxSeconds: parsedMaxSeconds,
    lastBits: 256,
    upperPrefix: 0n,
    startOffset: offset,
    anchorScalar: offset,
    suffix: null,
    windowWidth,
    totalOpsBudget,
    estimatedMemoryBytes,
    effectiveSpaceBits: 256,
    isStrideContiguous,
  };
}

export function scalarMulSecp(scalar) {
  const s = mod(BigInt(scalar), SECP256K1_ORDER);
  if (s === 0n) return Point.ZERO;
  return BASE.multiply(s);
}

// Reconstructs the shifted MITM target point so that solving:
//   reducedScalar = d1 + j * stride   (with R1 = d1*G == P_reduced - (j*stride)*G)
// directly yields the true secp256k1 private key d.
export function deriveReducedTarget(targetPoint, options) {
  if (options.strategy === 'hybrid_suffix') {
    const { bits, value } = options.suffix;
    const shiftFactor = mod(1n << BigInt(bits), SECP256K1_ORDER);
    const invShift = modInverse(shiftFactor, SECP256K1_ORDER);
    if (invShift === null) throw new Error('Suffix shift is not invertible mod secp256k1 order.');
    const withoutSuffix = value === 0n ? targetPoint : targetPoint.subtract(BASE.multiply(value));
    const highTarget = withoutSuffix.is0() ? Point.ZERO : withoutSuffix.multiply(invShift);
    const shifted = options.startOffset === 0n ? highTarget : highTarget.subtract(scalarMulSecp(options.startOffset));
    return {
      reducedPoint: shifted,
      invShift,
      recombine: (d1, d2) => {
        const high = options.startOffset + BigInt(d1) + BigInt(d2);
        return mod((high << BigInt(bits)) + value, SECP256K1_ORDER);
      },
    };
  }
  const anchor = options.anchorScalar;
  const shifted = anchor === 0n ? targetPoint : targetPoint.subtract(scalarMulSecp(anchor));
  return {
    reducedPoint: shifted,
    invShift: 1n,
    recombine: (d1, d2) => mod(anchor + BigInt(d1) + BigInt(d2), SECP256K1_ORDER),
  };
}

// Synchronous MITM solver used by unit tests and tiny local verification checks.
export function runMitmSync({ publicKeyHex, expectedAddress = '', ...rawOpts }) {
  const pub = parseSecp256k1PublicKey(publicKeyHex);
  if (!pub.valid) throw new Error(pub.reason);
  const options = validateMitmOptions(rawOpts);
  const targetPoint = Point.fromBytes(hexToBytes(pub.uncompressedHex.slice(2)));

  if (options.strategy === 'hybrid_seq_addr') {
    let cur = scalarMulSecp(options.anchorScalar);
    for (let i = 0; i < options.giantSteps; i += 1) {
      if (cur.equals(targetPoint)) {
        const d = mod(options.anchorScalar + BigInt(i), SECP256K1_ORDER);
        const receipt = verifyMitmMatch({
          d1: i,
          d2: 0,
          base: options.anchorScalar,
          publicKeyHex: pub.uncompressedHex,
          expectedAddress,
        });
        return { status: 'match', d, d1: BigInt(i), d2: 0n, giantIndex: i, bookBuilt: 0, giantChecked: i + 1, receipt };
      }
      cur = cur.add(BASE);
    }
    return { status: 'exhausted', bookBuilt: 0, giantChecked: options.giantSteps };
  }

  const { reducedPoint, recombine } = deriveReducedTarget(targetPoint, options);
  const book = new Map();
  let baby = Point.ZERO;
  const batch = [];
  const flushBaby = () => {
    const nonZeroIdx = [];
    const nonZeroPts = [];
    for (let k = 0; k < batch.length; k += 1) {
      if (batch[k].pt.is0()) {
        if (!book.has('INF')) book.set('INF', batch[k].d1);
      } else {
        nonZeroIdx.push(k);
        nonZeroPts.push(batch[k].pt);
      }
    }
    if (nonZeroPts.length) {
      const normed = normalizeZ(Point, nonZeroPts);
      for (let k = 0; k < normed.length; k += 1) {
        const key = pointKeyFromAffine(normed[k]);
        if (!book.has(key)) book.set(key, batch[nonZeroIdx[k]].d1);
      }
    }
    batch.length = 0;
  };

  for (let d1 = 0; d1 < options.bookSize; d1 += 1) {
    batch.push({ d1, pt: baby });
    baby = baby.add(BASE);
    if (batch.length >= 128) flushBaby();
  }
  if (batch.length) flushBaby();

  const giantStepPt = scalarMulSecp(options.stride);
  let cur = reducedPoint;
  for (let j = 0; j < options.giantSteps; j += 1) {
    const norm = cur.is0() ? cur : normalizeZ(Point, [cur])[0];
    const key = pointKeyFromAffine(norm);
    const hit = book.get(key);
    if (hit !== undefined) {
      const d1 = BigInt(hit);
      const d2 = BigInt(j) * options.stride;
      const d = recombine(d1, d2);
      const receipt = verifyMitmMatch({
        d1,
        d2,
        base: options.strategy === 'hybrid_suffix' ? options.startOffset : options.anchorScalar,
        suffixHex: options.suffix ? options.suffix.hex : '',
        publicKeyHex: pub.uncompressedHex,
        expectedAddress,
      });
      if (receipt.verified) {
        return { status: 'match', d, d1, d2, giantIndex: j, bookBuilt: options.bookSize, giantChecked: j + 1, receipt };
      }
    }
    cur = cur.subtract(giantStepPt);
  }
  return { status: 'exhausted', bookBuilt: options.bookSize, giantChecked: options.giantSteps };
}

// 3-step algebraic verification receipt for any MITM / Hybrid match:
//   1. MATCH & STOP: Verify R1 = d1*G equals R_target = P_reduced - d2*G.
//   2. RECOMBINE:    Compute d = (base + d1 + d2) mod N (or ((base + d1 + d2) << s) + suffix).
//   3. VERIFY:       Reconstruct d*G (uncompressed + compressed) and EIP-55 Keccak-256 address.
export function verifyMitmMatch({
  d1,
  d2,
  base = '0',
  suffixHex = '',
  publicKeyHex = '',
  expectedAddress = '',
}) {
  const v1 = typeof d1 === 'bigint' ? mod(d1, SECP256K1_ORDER) : parseNonNegativeBigInt(d1, 'd₁ (Book entry)', { defaultZero: false, maxValue: SECP256K1_ORDER - 1n });
  const v2 = typeof d2 === 'bigint' ? mod(d2, SECP256K1_ORDER) : parseNonNegativeBigInt(d2, 'd₂ (Meet offset)', { defaultZero: false, maxValue: SECP256K1_ORDER - 1n });
  const vBase = typeof base === 'bigint' ? mod(base, SECP256K1_ORDER) : parseNonNegativeBigInt(base, 'Base offset', { defaultZero: true, maxValue: SECP256K1_ORDER - 1n });

  const suffix = String(suffixHex ?? '').trim() ? parseSuffixHex(suffixHex) : null;
  const parsedPub = String(publicKeyHex ?? '').trim() ? parseSecp256k1PublicKey(publicKeyHex) : null;
  if (parsedPub && !parsedPub.valid) throw new Error(parsedPub.reason);
  const parsedAddr = String(expectedAddress ?? '').trim() ? parseEthereumAddress(expectedAddress) : null;
  if (parsedAddr && !parsedAddr.valid) throw new Error(parsedAddr.reason);

  const combinedInner = mod(vBase + v1 + v2, SECP256K1_ORDER);
  const d = suffix
    ? mod((combinedInner << BigInt(suffix.bits)) + suffix.value, SECP256K1_ORDER)
    : combinedInner;

  if (d === 0n) {
    return {
      status: 'invalid',
      verified: false,
      reason: 'Recombined scalar is 0 (point at infinity); valid secp256k1 private keys satisfy 1 ≤ d < N.',
      d1: v1.toString(),
      d2: v2.toString(),
      base: vBase.toString(),
      suffix: suffix ? { hex: suffix.hex, bits: suffix.bits } : null,
      scalarDecimal: '0',
      scalarHex: formatPrivateKeyHex(0n),
      steps: {
        match: { passed: false, meetConfirmed: false, detail: 'Scalar reduced to 0.' },
        recombine: { passed: false, detail: 'Invalid scalar 0 mod N.' },
        verify: { passed: false, skipped: true, detail: 'Skipped for zero scalar.' },
      },
    };
  }

  const r1Pt = scalarMulSecp(v1);
  const r1Aff = r1Pt.is0() ? null : r1Pt.toAffine();
  const r1Key = r1Aff ? `${(r1Aff.y & 1n) === 0n ? '02' : '03'}${r1Aff.x.toString(16).padStart(64, '0')}` : 'INFINITY';

  let meetConfirmed = null;
  let rTargetKey = null;
  let targetPoint = null;

  if (parsedPub) {
    targetPoint = Point.fromBytes(hexToBytes(parsedPub.uncompressedHex.slice(2)));
    let reducedTarget = targetPoint;
    if (suffix) {
      const shiftFactor = mod(1n << BigInt(suffix.bits), SECP256K1_ORDER);
      const invShift = modInverse(shiftFactor, SECP256K1_ORDER);
      const sub = suffix.value === 0n ? targetPoint : targetPoint.subtract(BASE.multiply(suffix.value));
      reducedTarget = sub.is0() ? Point.ZERO : sub.multiply(invShift);
    }
    if (vBase !== 0n) {
      reducedTarget = reducedTarget.subtract(scalarMulSecp(vBase));
    }
    const rTargetPt = v2 === 0n ? reducedTarget : reducedTarget.subtract(scalarMulSecp(v2));
    const rtAff = rTargetPt.is0() ? null : rTargetPt.toAffine();
    rTargetKey = rtAff ? `${(rtAff.y & 1n) === 0n ? '02' : '03'}${rtAff.x.toString(16).padStart(64, '0')}` : 'INFINITY';
    meetConfirmed = r1Pt.equals(rTargetPt);
  }

  const derivedPt = BASE.multiply(d);
  const uncompressedBytes = derivedPt.toBytes(false);
  const compressedBytes = derivedPt.toBytes(true);
  const derivedPublicKeyUncompressed = `0x${bytesToHex(uncompressedBytes)}`;
  const derivedPublicKeyCompressed = `0x${bytesToHex(compressedBytes)}`;
  const derivedAddress = eip55Checksum(keccak_256(uncompressedBytes.slice(1)).slice(12));

  const matchesTargetPoint = targetPoint ? derivedPt.equals(targetPoint) : null;
  const matchesTargetAddress = parsedAddr ? derivedAddress.toLowerCase() === parsedAddr.lower : null;
  const suffixMask = suffix ? (1n << BigInt(suffix.bits)) - 1n : null;
  const suffixMatched = suffix ? (d & suffixMask) === suffix.value : null;

  const hasTarget = matchesTargetPoint !== null || matchesTargetAddress !== null;
  const anyMismatch = matchesTargetPoint === false || matchesTargetAddress === false || meetConfirmed === false;
  const verified = Boolean(hasTarget && !anyMismatch && suffixMatched !== false);
  const status = anyMismatch ? 'mismatch' : verified ? 'verified' : 'computed';

  return {
    status,
    verified,
    d1: v1.toString(),
    d2: v2.toString(),
    d1Hex: `0x${v1.toString(16)}`,
    d2Hex: `0x${v2.toString(16)}`,
    base: vBase.toString(),
    baseHex: `0x${vBase.toString(16)}`,
    suffix: suffix ? { hex: suffix.hex, bits: suffix.bits, matched: suffixMatched } : null,
    r1Key,
    rTargetKey,
    meetConfirmed,
    scalarDecimal: d.toString(),
    scalarHex: formatPrivateKeyHex(d),
    derivedPublicKeyUncompressed,
    derivedPublicKeyCompressed,
    derivedAddress,
    matchesTargetPoint,
    matchesTargetAddress,
    reason: anyMismatch
      ? 'Mismatch: R₁ ≠ R_target or reconstructed d · G does not match the supplied target.'
      : verified
        ? 'Verified: R₁ = R_target and d · G reproduces the exact secp256k1 public key and EIP-55 address.'
        : 'Scalar recombined; supply P_target or an Ethereum address to verify d · G = P_target.',
    steps: {
      match: {
        passed: meetConfirmed !== false,
        meetConfirmed,
        r1Key,
        rTargetKey,
        detail: meetConfirmed === true
          ? 'Confirmed R₁ = d₁·G matches R_target = P_reduced − d₂·G — worker halted immediately.'
          : meetConfirmed === false
            ? 'R₁ = d₁·G does NOT equal P_reduced − d₂·G for the supplied target.'
            : 'No P_target supplied; skipped R₁ ?= R_target point check.',
      },
      recombine: {
        passed: suffixMatched !== false,
        formula: suffix
          ? `d = ((base + d₁ + d₂) << ${suffix.bits}) + ${suffix.hex} (mod N)`
          : 'd = (base + d₁ + d₂) mod N',
        detail: suffix
          ? `Recombined 256-bit scalar with ${suffix.bits}-bit suffix ${suffix.hex} (${suffixMatched ? 'tail bits match' : 'mod N wrap altered tail'}).`
          : `Summed base + d₁ + d₂ (mod N) → ${formatPrivateKeyHex(d)}.`,
      },
      verify: {
        passed: verified,
        skipped: !hasTarget,
        matchesTargetPoint,
        matchesTargetAddress,
        detail: anyMismatch
          ? `Reconstructed d · G derives ${derivedAddress}, which does not match target.`
          : verified
            ? `d · G matches target and derives EIP-55 ${derivedAddress}.`
            : `Reconstructed d · G → ${derivedAddress}. Supply P_target or address to confirm equality.`,
      },
    },
  };
}

// Generates a fresh ephemeral synthetic secp256k1 target that genuinely sits inside the
// currently configured search window (zero hardcoded keys or third-party targets).
export function buildSyntheticMitmTarget(options, { getRandomValues } = {}) {
  const fill = getRandomValues || ((buf) => globalThis.crypto.getRandomValues(buf));
  const randInt = (maxExclusive) => {
    const arr = new Uint32Array(1);
    fill(arr);
    return maxExclusive <= 1 ? 0 : arr[0] % maxExclusive;
  };

  const d1 = options.strategy === 'hybrid_seq_addr' ? randInt(options.giantSteps) : randInt(options.bookSize);
  const giantIndex = options.strategy === 'hybrid_seq_addr' ? 0 : randInt(options.giantSteps);
  const d2 = BigInt(giantIndex) * options.stride;
  let scalar;
  if (options.strategy === 'hybrid_suffix') {
    const high = options.startOffset + BigInt(d1) + d2;
    scalar = mod((high << BigInt(options.suffix.bits)) + options.suffix.value, SECP256K1_ORDER);
  } else {
    scalar = mod(options.anchorScalar + BigInt(d1) + d2, SECP256K1_ORDER);
  }
  if (scalar === 0n) scalar = 1n;

  const pubBytes = BASE.multiply(scalar).toBytes(false);
  const publicKeyHex = `0x${bytesToHex(pubBytes)}`;
  const address = eip55Checksum(keccak_256(pubBytes.slice(1)).slice(12));
  return {
    publicKeyHex,
    address,
    // Hint coordinates only used when user explicitly asks for verifier sample; scanner discards secret.
    sampleD1: String(d1),
    sampleD2: d2.toString(),
    sampleBase: (options.strategy === 'hybrid_suffix' ? options.startOffset : options.anchorScalar).toString(),
    sampleSuffixHex: options.suffix ? options.suffix.hex : '',
  };
}

export function evaluateMitmBudget({
  opsCompleted = 0,
  totalOpsBudget = DEFAULT_BOOK_SIZE + DEFAULT_GIANT_STEPS,
  elapsedMs = 0,
  maxSeconds = null,
  ratePerSec = 0,
  effectiveSpaceBits = 64,
  windowWidth = BigInt(DEFAULT_BOOK_SIZE) * BigInt(DEFAULT_GIANT_STEPS),
  estimatedMemoryBytes = estimateBookMemoryBytes(DEFAULT_BOOK_SIZE),
  strategy = 'hybrid_low_bits',
}) {
  const hasRate = Number.isFinite(ratePerSec) && ratePerSec > 0;
  const remainingOps = Math.max(0, totalOpsBudget - opsCompleted);
  const opsEtaMs = hasRate ? (remainingOps / ratePerSec) * 1000 : null;
  const timeRemainingMs = maxSeconds ? Math.max(0, maxSeconds * 1000 - elapsedMs) : null;

  let effectiveHardStopMs = opsEtaMs;
  let bindingHardStop = 'ops_cap';
  if (timeRemainingMs !== null && (opsEtaMs === null || timeRemainingMs < opsEtaMs)) {
    effectiveHardStopMs = timeRemainingMs;
    bindingHardStop = 'time_budget';
  }

  // Full un-capped space estimate: O(2^(bits/2) * 2) for MITM, O(2^bits) for sequential.
  const fullMitmOpsApprox = strategy === 'hybrid_seq_addr'
    ? (effectiveSpaceBits <= 1020 ? 2 ** effectiveSpaceBits : Infinity)
    : (effectiveSpaceBits / 2 <= 1020 ? 2 * (2 ** (effectiveSpaceBits / 2)) : Infinity);
  const fullSpaceEtaMs = hasRate ? (fullMitmOpsApprox / ratePerSec) * 1000 : null;

  const fullSpaceFitsWindow = effectiveSpaceBits <= 52 && windowWidth >= (1n << BigInt(effectiveSpaceBits));
  const speedupVsBruteForce = totalOpsBudget > 0 ? Number(windowWidth) / totalOpsBudget : 1;

  let advisoryLevel = 'hard_stop';
  let advisoryBadge = 'HARD STOP ENFORCED';
  let advisoryText = `Bounded window covers ${formatBigIntCompact(windowWidth)} keys inside the 2^${effectiveSpaceBits} ${strategy === 'hybrid_suffix' ? 'suffix-reduced ' : ''}space using ${totalOpsBudget.toLocaleString('en-US')} max EC ops (~${formatBytes(estimatedMemoryBytes)} Book RAM). Hard stop halts automatically and moves to post-processing.`;

  if (fullSpaceFitsWindow) {
    advisoryLevel = 'within_budget';
    advisoryBadge = 'FULL SPACE COVERED';
    advisoryText = `Your configured window (${formatBigIntCompact(windowWidth)} keys) covers the entire 2^${effectiveSpaceBits} space! Any valid key in this space is guaranteed to match before the hard stop.`;
  } else if (estimatedMemoryBytes >= 24 * 1024 * 1024) {
    advisoryBadge = 'HIGH BOOK RAM · CAPPED';
  }

  return {
    remainingOps,
    opsEtaMs,
    timeRemainingMs,
    effectiveHardStopMs,
    bindingHardStop,
    fullSpaceEtaMs,
    fullSpaceFitsWindow,
    effectiveSpaceBits,
    windowWidth,
    speedupVsBruteForce: Number.isFinite(speedupVsBruteForce) ? speedupVsBruteForce : 1,
    estimatedMemoryBytes,
    advisoryLevel,
    advisoryBadge,
    advisoryText,
  };
}

export function buildMitmPostProcessingReport(run) {
  const bookBuilt = Math.max(0, Number(run.bookBuilt) || 0);
  const bookSize = Math.max(0, Number(run.bookSize) || 0);
  const giantChecked = Math.max(0, Number(run.giantChecked) || 0);
  const giantSteps = Math.max(1, Number(run.giantSteps) || 1);
  const opsCompleted = bookBuilt + giantChecked;
  const totalOpsBudget = Math.max(1, bookSize + giantSteps);
  const opsSaved = Math.max(0, totalOpsBudget - opsCompleted);
  const budgetUsedPct = Math.min(100, (opsCompleted / totalOpsBudget) * 100);
  const budgetSavedPct = Math.max(0, (opsSaved / totalOpsBudget) * 100);

  const keysCovered = run.strategy === 'hybrid_seq_addr'
    ? BigInt(giantChecked)
    : BigInt(bookBuilt) * BigInt(giantChecked);
  const totalWindow = run.strategy === 'hybrid_seq_addr'
    ? BigInt(giantSteps)
    : BigInt(bookSize) * BigInt(giantSteps);
  const haltedEarly = run.status !== 'exhausted' && opsCompleted < totalOpsBudget;

  const metaMap = {
    match: {
      stopCode: 'EARLY_MITM_MATCH',
      stopTitle: haltedEarly ? 'Early halt — Book/Meet match verified (R₁ = R_target)' : 'Match verified at final giant step (R₁ = R_target)',
      nextAction: 'Recombined scalar d independently passed d · G = P_target and EIP-55 Keccak-256 verification. Export the JSON receipt or inspect it in the Match verifier tab.',
    },
    exhausted: {
      stopCode: 'HARD_STOP_WINDOW',
      stopTitle: `Hard stop — window exhausted (${formatBigIntCompact(totalWindow)} keys checked)`,
      nextAction: run.effectiveSpaceBits > 40
        ? `No match inside this ${formatBigIntCompact(totalWindow)}-key slice of the 2^${run.effectiveSpaceBits} space. Advance the start offset to scan an adjacent window, or reassess keyspace assumptions — full 2^${run.effectiveSpaceBits} recovery exceeds browser compute.`
        : 'Window completed with no match. Advance the start offset or widen the Book/Giant step counts.',
    },
    time_limit: {
      stopCode: 'HARD_STOP_TIME',
      stopTitle: `Hard stop — ${run.maxSeconds}s time budget reached`,
      nextAction: 'Wall-clock budget halted the worker cleanly during ' + (run.phase === 'book' ? 'Phase 1 (Book setup).' : 'Phase 2 (Meet sweep).') + ' Export the checkpoint below to resume from the exact next offset.',
    },
    stopped: {
      stopCode: 'MANUAL_STOP',
      stopTitle: 'Stopped manually — moved to post-processing',
      nextAction: 'Partial Book/Meet progress and next resume offset are preserved below.',
    },
    error: {
      stopCode: 'WORKER_ERROR',
      stopTitle: 'Halted due to worker error',
      nextAction: run.message || 'Check target inputs and reset the workspace.',
    },
  };
  const meta = metaMap[run.status] ?? metaMap.stopped;

  const nextResumeOffset = run.strategy === 'hybrid_seq_addr'
    ? (BigInt(run.startOffset || '0') + BigInt(giantChecked)).toString()
    : (BigInt(run.startOffset || '0') + BigInt(giantChecked) * BigInt(run.stride || String(bookSize || 1))).toString();

  return {
    stopCode: meta.stopCode,
    stopTitle: meta.stopTitle,
    haltedEarly,
    strategy: run.strategy,
    phaseAtStop: run.phase || 'done',
    bookBuilt,
    bookSize,
    giantChecked,
    giantSteps,
    opsCompleted,
    totalOpsBudget,
    opsSaved,
    budgetUsedPercent: Number(budgetUsedPct.toFixed(2)),
    budgetSavedPercent: Number(budgetSavedPct.toFixed(2)),
    keysCovered: keysCovered.toString(),
    keysCoveredDisplay: formatBigIntCompact(keysCovered),
    windowWidth: totalWindow.toString(),
    windowWidthDisplay: formatBigIntCompact(totalWindow),
    effectiveSpaceBits: run.effectiveSpaceBits,
    estimatedBookRam: formatBytes(estimateBookMemoryBytes(bookBuilt)),
    elapsedMs: Number((run.elapsedMs || 0).toFixed(2)),
    bookElapsedMs: Number((run.bookElapsedMs || 0).toFixed(2)),
    timeBudgetSeconds: run.maxSeconds ?? null,
    ratePerSec: Number((run.ratePerSec || 0).toFixed(2)),
    checkpoint: {
      startOffset: String(run.startOffset || '0'),
      upperPrefix: String(run.upperPrefix || '0'),
      suffixHex: run.suffixHex || null,
      stride: String(run.stride || '1'),
      nextResumeOffset,
      lastD2: run.lastD2 || '0',
    },
    solution: run.status === 'match'
      ? {
          d1: run.d1,
          d2: run.d2,
          scalarDecimal: run.scalarDecimal,
          scalarHex: run.scalarHex,
          verified: Boolean(run.verified),
          receipt: run.receipt || null,
        }
      : null,
    nextAction: meta.nextAction,
  };
}

export function formatMitmPostProcessingText(report, run) {
  const lines = [
    'SEEDLAB MITM SCANNER · POST-PROCESSING SUMMARY',
    `stop_code: ${report.stopCode}`,
    `stop_title: ${report.stopTitle}`,
    `strategy: ${report.strategy}`,
    `target: ${run.targetLabel}`,
    `effective_space_bits: 2^${report.effectiveSpaceBits}`,
    `phase_at_stop: ${report.phaseAtStop}`,
    `book_entries: ${report.bookBuilt.toLocaleString('en-US')} / ${report.bookSize.toLocaleString('en-US')} (${report.estimatedBookRam})`,
    `giant_steps: ${report.giantChecked.toLocaleString('en-US')} / ${report.giantSteps.toLocaleString('en-US')}`,
    `ec_ops: ${report.opsCompleted.toLocaleString('en-US')} / ${report.totalOpsBudget.toLocaleString('en-US')} (${report.budgetUsedPercent}% used; ${report.opsSaved.toLocaleString('en-US')} saved / ${report.budgetSavedPercent}%)`,
    `effective_keys_covered: ${report.keysCoveredDisplay} / ${report.windowWidthDisplay}`,
    `elapsed: ${formatDuration(report.elapsedMs)} (${report.elapsedMs} ms)`,
    `throughput_ops_per_sec: ${report.ratePerSec}`,
    `next_resume_offset: ${report.checkpoint.nextResumeOffset}`,
  ];
  if (report.solution) {
    lines.push(`d1_book: ${report.solution.d1}`);
    lines.push(`d2_meet: ${report.solution.d2}`);
    lines.push(`verified_scalar_decimal: ${report.solution.scalarDecimal}`);
    lines.push(`verified_scalar_hex: ${report.solution.scalarHex}`);
    lines.push(`independent_check_dG_eq_P: ${report.solution.verified}`);
  }
  lines.push(`next_action: ${report.nextAction}`);
  return lines.join('\n');
}
