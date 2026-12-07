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

export const DEFAULT_BOOK_SIZE = 16_384;
export const DEFAULT_GIANT_STEPS = 16_384;
export const MAX_BOOK_SIZE = 4_194_304; // 2^22 entries (~96 MB compact typed-array table)
export const MAX_GIANT_STEPS = 50_000_000;
export const MAX_WORKERS = 16;
export const MAX_AUTO_WINDOWS = 1_000;
export const MAX_BATCH_CANDIDATES = 128;
export const MAX_TOTAL_BOOK_RAM_BYTES = 512 * 1024 * 1024; // 512 MiB browser safety guard
export const DEFAULT_LAST_BITS = 64;
export const MAX_SUFFIX_BITS = 248;
export const EMPTY_SLOT = 0xffffffff;
const SLOT_BYTES = 12; // 8-byte BigUint64Array fingerprint + 4-byte Uint32Array d1 index
const MAX_LOAD_FACTOR = 0.6;
const FP_X_MASK = 0x7fffffffffffffffn; // 63 bits of affine x + 1 bit y parity = 64 bits

export const BOOK_PRESETS = [16_384, 65_536, 262_144, 524_288, 1_048_576, 2_097_152];
export const GIANT_PRESETS = [16_384, 65_536, 262_144, 1_048_576, 4_194_304, 16_777_216];
export const LAST_BITS_PRESETS = [16, 24, 32, 48, 64, 128];
export const AUTO_WINDOW_PRESETS = [
  { value: 1, label: '1× (single)' },
  { value: 5, label: '5×' },
  { value: 10, label: '10×' },
  { value: 50, label: '50×' },
  { value: 0, label: 'Auto ∞' },
];
export const WINDOW_PRESETS = [
  { id: '24b', label: '2²⁴ (16.8M)', bookSize: 4_096, giantSteps: 4_096 },
  { id: '28b', label: '2²⁸ (268M)', bookSize: 16_384, giantSteps: 16_384 },
  { id: '32b', label: '2³² (4.29B)', bookSize: 65_536, giantSteps: 65_536 },
  { id: '36b', label: '2³⁶ (68.7B)', bookSize: 262_144, giantSteps: 262_144 },
  { id: '40b', label: '2⁴⁰ (1.10T)', bookSize: 1_048_576, giantSteps: 1_048_576 },
  { id: '44b', label: '2⁴⁴ (17.6T)', bookSize: 2_097_152, giantSteps: 8_388_608 },
];

export const MITM_STRATEGIES = [
  {
    id: 'hybrid_low_bits',
    shortLabel: 'Hybrid · Last k bits',
    title: 'Hybrid Attack — Targeted Last-k-Bit Window (prefix fixed)',
    summary: 'Locks an assumed upper (256 − k)-bit prefix (default 0x0, or a batch list of prefixes) and sweeps a real sub-window inside the lower k bits via O(√W) Meet-in-the-Middle.',
  },
  {
    id: 'hybrid_suffix',
    shortLabel: 'Hybrid · Known suffix',
    title: 'Hybrid Attack — Known Hex Suffix Reduction (d = high·2ˢ + suffix)',
    summary: 'Subtracts suffix·G from P_target and multiplies by (2ˢ)⁻¹ mod N so the effective key length drops by s bits. Supports batch suffix lists against one cached Book.',
  },
  {
    id: 'hybrid_middle',
    shortLabel: 'Hybrid · Middle bits',
    title: 'Hybrid Attack — Prefix + Suffix Locked (Middle Wildcard)',
    summary: 'Locks BOTH known upper prefix bits AND known lower hex suffix bits: d = (prefix << (m+s)) + (mid << s) + suffix. Solves the middle m-bit window via O(√W) MITM.',
  },
  {
    id: 'pure_mitm',
    shortLabel: 'Pure MITM · d₁ + d₂',
    title: 'Meet-in-the-Middle Split (d = base + d₁ + j·B)',
    summary: 'Builds the compact typed-array Book R₁ = d₁·G (0 ≤ d₁ < B), then sweeps R_target = P_target − (base + j·B)·G across multiple CPU workers with O(√W) ops.',
  },
  {
    id: 'hybrid_seq_addr',
    shortLabel: 'Sequential range',
    title: 'Direct Sequential Range Scan (supports address-only)',
    summary: 'Walks d = base + i one scalar at a time checking P_target or Keccak-256 address directly when no public key is exposed (O(W) ops, O(1) RAM, multi-worker).',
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
    mitmRam: '~100 GB (packed) / DP',
    feasibility: 'GPU/cluster feasible; browser sweeps sub-windows',
  },
  {
    scenario: '40-bit window (1M × 1M compact Book)',
    effectiveBits: 40,
    bruteForce: '549.8B avg',
    rhoOps: '≈ 1.3M ops',
    mitmOps: '1.05M + 1.05M (2.1M ops)',
    mitmRam: '24 MB typed array',
    feasibility: '~10–50s in browser (multi-worker)',
  },
  {
    scenario: '36-bit window (262K × 262K)',
    effectiveBits: 36,
    bruteForce: '34.4B avg',
    rhoOps: '≈ 328K ops',
    mitmOps: '262K + 262K (524K ops)',
    mitmRam: '6 MB typed array',
    feasibility: '~3–12s in browser (68.72B keys proven)',
  },
  {
    scenario: '32-bit window (65K × 65K)',
    effectiveBits: 32,
    bruteForce: '2.15B avg',
    rhoOps: '≈ 82K ops',
    mitmOps: '65,536 + 65,536 (131K ops)',
    mitmRam: '1.5 MB typed array',
    feasibility: '~1–3s in browser (4.29B keys proven)',
  },
];

function mod(value, modulus) {
  const r = value % modulus;
  return r >= 0n ? r : r + modulus;
}

export function nextPowerOfTwo(n) {
  let p = 16;
  const target = Math.max(16, Math.ceil(n));
  while (p < target) p *= 2;
  return p;
}

export function compactBookCapacity(bookSize) {
  const s = Math.max(0, Math.floor(Number(bookSize) || 0));
  if (s === 0) return 0;
  return nextPowerOfTwo(Math.ceil(s / MAX_LOAD_FACTOR));
}

export function estimateCompactBookBytes(bookSize) {
  return compactBookCapacity(bookSize) * SLOT_BYTES;
}

// Backward-compatible alias reflecting the compact typed-array open-addressing table.
export function estimateBookMemoryBytes(bookSize) {
  return estimateCompactBookBytes(bookSize);
}

// 64-bit affine point fingerprint: low 63 bits of x + 1-bit y parity.
// Stored losslessly (duplicate fingerprints are kept in consecutive linear-probe slots)
// and every candidate hit is verified with full 256-bit secp256k1 d * G == P_target.
export function pointFingerprint64(affinePoint) {
  return ((affinePoint.x & FP_X_MASK) << 1n) | (affinePoint.y & 1n);
}

export class CompactPointBook {
  constructor(bookSize, backing = null) {
    if (backing) {
      this.bookSize = backing.bookSize;
      this.capacity = backing.keys.length;
      this.mask = this.capacity - 1;
      this.maskBig = BigInt(this.mask);
      this.keys = backing.keys;
      this.vals = backing.vals;
      this.infIndex = backing.infIndex ?? -1;
      this.count = backing.count ?? backing.bookSize;
      return;
    }
    this.bookSize = Math.max(1, Math.floor(bookSize));
    this.capacity = compactBookCapacity(this.bookSize);
    this.mask = this.capacity - 1;
    this.maskBig = BigInt(this.mask);
    this.keys = new BigUint64Array(this.capacity);
    this.vals = new Uint32Array(this.capacity);
    this.vals.fill(EMPTY_SLOT);
    this.infIndex = -1;
    this.count = 0;
  }

  insertInfinity(d1) {
    if (this.infIndex === -1) this.infIndex = d1;
    this.count += 1;
  }

  insert(fingerprint, d1) {
    let slot = Number(fingerprint & this.maskBig);
    const { vals, keys, mask } = this;
    while (vals[slot] !== EMPTY_SLOT) {
      slot = (slot + 1) & mask;
    }
    keys[slot] = fingerprint;
    vals[slot] = d1;
    this.count += 1;
  }

  // Invokes visitor(d1) for every stored entry sharing the 64-bit fingerprint.
  // Stops early and returns the matched d1 if visitor returns true.
  findMatch(fingerprint, visitor) {
    let slot = Number(fingerprint & this.maskBig);
    const { vals, keys, mask } = this;
    while (true) {
      const val = vals[slot];
      if (val === EMPTY_SLOT) return -1;
      if (keys[slot] === fingerprint && visitor(val)) return val;
      slot = (slot + 1) & mask;
    }
  }

  get byteLength() {
    return this.keys.byteLength + this.vals.byteLength;
  }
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

export function parseBatchCandidates(rawText, kind, { maxValue = null, primaryValue = '' } = {}) {
  const raw = String(rawText ?? '').trim();
  const tokens = raw
    ? raw.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean)
    : [];
  const list = tokens.length ? tokens : (String(primaryValue ?? '').trim() ? [String(primaryValue).trim()] : []);
  if (list.length > MAX_BATCH_CANDIDATES) {
    throw new Error(`Batch list supports at most ${MAX_BATCH_CANDIDATES} entries per campaign.`);
  }
  if (kind === 'suffix') {
    const seen = new Set();
    const out = [];
    for (const token of list) {
      const parsed = parseSuffixHex(token);
      if (!seen.has(parsed.hex)) {
        seen.add(parsed.hex);
        out.push(parsed);
      }
    }
    return out;
  }
  // prefix
  const seen = new Set();
  const out = [];
  for (const token of list) {
    const val = parseNonNegativeBigInt(token, `Prefix candidate "${token}"`, { defaultZero: true, maxValue });
    const key = val.toString();
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ value: val, hex: `0x${val.toString(16)}` });
    }
  }
  return out;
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
  const abs = v < 0n ? -v : v;
  const sign = v < 0n ? '-' : '';
  if (abs <= 999_999_999_999n) return `${sign}${Number(abs).toLocaleString('en-US')}`;
  const s = abs.toString();
  const lead = `${s[0]}.${s.slice(1, 3)}`;
  return `${sign}~${lead}e+${s.length - 1}`;
}

export function pow2Display(bits) {
  const b = Math.max(0, Number(bits) || 0);
  if (b <= 52) return `${(2 ** b).toLocaleString('en-US')} (2^${b})`;
  const log10 = b * Math.LOG10E * Math.LN2;
  const exp = Math.floor(log10);
  const mant = 10 ** (log10 - exp);
  return `2^${b} (≈ ${mant.toFixed(2)}×10^${exp})`;
}

// Computes exact inclusive 256-bit hex bounds [minHex, maxHex] tested for a given validated window.
export function computeScalarRangeHex(options, offsetOverride = null) {
  const off = offsetOverride !== null ? BigInt(offsetOverride) : options.startOffset;
  const count = options.strategy === 'hybrid_seq_addr'
    ? BigInt(options.giantSteps)
    : BigInt(options.bookSize) + (BigInt(options.giantSteps) - 1n) * options.stride;
  const lastDelta = count > 0n ? count - 1n : 0n;

  let minD;
  let maxD;
  if (options.strategy === 'hybrid_suffix') {
    const s = BigInt(options.suffix.bits);
    minD = mod((off << s) + options.suffix.value, SECP256K1_ORDER);
    maxD = mod(((off + lastDelta) << s) + options.suffix.value, SECP256K1_ORDER);
  } else if (options.strategy === 'hybrid_middle') {
    const s = BigInt(options.suffix.bits);
    const m = BigInt(options.middleBits);
    const baseHigh = (options.upperPrefix << m) + off;
    minD = mod((baseHigh << s) + options.suffix.value, SECP256K1_ORDER);
    maxD = mod(((baseHigh + lastDelta) << s) + options.suffix.value, SECP256K1_ORDER);
  } else if (options.strategy === 'hybrid_low_bits' || options.strategy === 'hybrid_seq_addr') {
    const base = (options.upperPrefix << BigInt(options.lastBits)) + off;
    minD = mod(base, SECP256K1_ORDER);
    maxD = mod(base + lastDelta, SECP256K1_ORDER);
  } else {
    minD = mod(off, SECP256K1_ORDER);
    maxD = mod(off + lastDelta, SECP256K1_ORDER);
  }
  return {
    minScalar: minD,
    maxScalar: maxD,
    minHex: formatPrivateKeyHex(minD),
    maxHex: formatPrivateKeyHex(maxD),
  };
}

// Generates the next non-overlapping window offset for forward or bidirectional sweeps.
export function nextWindowOffset({ centerOffset, windowSpan, stepIndex, direction = 'forward', maxSpace = SECP256K1_ORDER }) {
  const center = BigInt(centerOffset);
  const span = BigInt(windowSpan);
  const limit = BigInt(maxSpace);
  if (span <= 0n) return null;

  if (direction !== 'bidirectional') {
    const next = center + BigInt(stepIndex) * span;
    return next < limit ? next : null;
  }

  // Alternating: 0 -> center, then -1, +1, -2, +2, ... skipping out-of-bounds sides.
  if (stepIndex === 0) return center < limit ? center : null;
  let emitted = 0;
  let radius = 1n;
  while (emitted < stepIndex) {
    const left = center - radius * span;
    const right = center + radius * span;
    const hasLeft = left >= 0n && left < limit;
    const hasRight = right >= 0n && right < limit;
    if (!hasLeft && !hasRight) return null;
    if (hasLeft) {
      emitted += 1;
      if (emitted === stepIndex) return left;
    }
    if (hasRight) {
      emitted += 1;
      if (emitted === stepIndex) return right;
    }
    radius += 1n;
  }
  return null;
}

export function validateMitmOptions({
  strategy = 'hybrid_low_bits',
  bookSize = DEFAULT_BOOK_SIZE,
  giantSteps = DEFAULT_GIANT_STEPS,
  maxSeconds = '',
  lastBits = DEFAULT_LAST_BITS,
  middleBits = 32,
  upperPrefix = '0',
  startOffset = '0',
  suffixHex = '0xaaaa',
  strideOverride = '',
  workers = 1,
  autoWindows = 1,
  direction = 'forward',
  batchList = '',
}) {
  const validStrategies = new Set(MITM_STRATEGIES.map((s) => s.id));
  if (!validStrategies.has(strategy)) {
    throw new Error(`Unsupported MITM strategy: ${strategy}.`);
  }

  const parseIntBounded = (raw, label, min, max) => {
    const clean = String(raw ?? '').trim().replace(/[,\s_]/g, '');
    if (!/^\d+$/.test(clean)) throw new Error(`${label} must be a whole integer.`);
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

  const workerCount = parseIntBounded(workers, 'Parallel workers', 1, MAX_WORKERS);
  const autoWinClean = String(autoWindows ?? '1').trim().replace(/[,\s_]/g, '');
  const parsedAutoWindows = autoWinClean === '0' ? 0 : parseIntBounded(autoWinClean, 'Auto-advance windows', 1, MAX_AUTO_WINDOWS);
  const dir = direction === 'bidirectional' ? 'bidirectional' : 'forward';
  const offset = parseNonNegativeBigInt(startOffset, 'Start offset', { defaultZero: true, maxValue: SECP256K1_ORDER - 1n });

  if (strategy === 'hybrid_seq_addr') {
    const totalSteps = parseIntBounded(giantSteps, 'Max sequential keys', 1, MAX_GIANT_STEPS);
    const bits = parseIntBounded(lastBits, 'Target low-bit width', 4, 256);
    const maxPrefix = bits === 256 ? 0n : (1n << BigInt(256 - bits)) - 1n;
    const prefix = parseNonNegativeBigInt(upperPrefix, 'Upper prefix', { defaultZero: true, maxValue: maxPrefix });
    const fullLowSpace = 1n << BigInt(bits);
    if (offset >= fullLowSpace) {
      throw new Error(`Start offset must be strictly less than 2^${bits}.`);
    }
    const anchor = mod((prefix << BigInt(bits)) + offset, SECP256K1_ORDER);
    const prefixCandidates = parseBatchCandidates(batchList, 'prefix', { maxValue: maxPrefix, primaryValue: `0x${prefix.toString(16)}` });
    return {
      strategy,
      bookSize: 0,
      giantSteps: totalSteps,
      stride: 1n,
      maxSeconds: parsedMaxSeconds,
      workers: workerCount,
      autoWindows: parsedAutoWindows,
      direction: dir,
      lastBits: bits,
      middleBits: null,
      upperPrefix: prefix,
      startOffset: offset,
      anchorScalar: anchor,
      suffix: null,
      batchCandidates: prefixCandidates,
      windowWidth: BigInt(totalSteps),
      windowSpan: BigInt(totalSteps),
      maxOffsetSpace: fullLowSpace,
      totalOpsBudget: totalSteps,
      estimatedMemoryBytes: 0,
      totalWorkerMemoryBytes: 0,
      effectiveSpaceBits: bits,
      isStrideContiguous: true,
    };
  }

  const parsedBook = parseIntBounded(bookSize, 'Book size (d₁ entries)', 1, MAX_BOOK_SIZE);
  const parsedGiant = parseIntBounded(giantSteps, 'Giant steps (d₂ checks)', 1, MAX_GIANT_STEPS);
  const perWorkerBytes = estimateCompactBookBytes(parsedBook);
  const totalWorkerMemoryBytes = perWorkerBytes * workerCount;
  if (totalWorkerMemoryBytes > MAX_TOTAL_BOOK_RAM_BYTES) {
    throw new Error(
      `Estimated Book RAM (${formatBytes(perWorkerBytes)} × ${workerCount} workers = ${formatBytes(totalWorkerMemoryBytes)}) exceeds the ${formatBytes(MAX_TOTAL_BOOK_RAM_BYTES)} browser safety cap. Lower Book size or worker count.`,
    );
  }

  let stride = BigInt(parsedBook);
  const strideClean = String(strideOverride ?? '').trim().replace(/[,\s_]/g, '');
  if (strategy === 'pure_mitm' && strideClean !== '') {
    stride = parseNonNegativeBigInt(strideClean, 'd₂ stride', { defaultZero: false, maxValue: SECP256K1_ORDER - 1n });
    if (stride < 1n) throw new Error('d₂ stride must be at least 1.');
  }
  const isStrideContiguous = stride <= BigInt(parsedBook);
  const windowWidth = BigInt(parsedBook) * BigInt(parsedGiant);
  const windowSpan = stride * BigInt(parsedGiant);
  const totalOpsBudget = parsedBook + parsedGiant;

  if (strategy === 'hybrid_low_bits') {
    const bits = parseIntBounded(lastBits, 'Last-k-bits width', 4, 256);
    const maxPrefix = bits === 256 ? 0n : (1n << BigInt(256 - bits)) - 1n;
    const prefix = parseNonNegativeBigInt(upperPrefix, 'Assumed upper prefix', { defaultZero: true, maxValue: maxPrefix });
    const fullLowSpace = 1n << BigInt(bits);
    if (offset >= fullLowSpace) {
      throw new Error(`Start offset must be strictly less than 2^${bits}.`);
    }
    const baseScalar = mod((prefix << BigInt(bits)) + offset, SECP256K1_ORDER);
    const prefixCandidates = parseBatchCandidates(batchList, 'prefix', { maxValue: maxPrefix, primaryValue: `0x${prefix.toString(16)}` });
    return {
      strategy,
      bookSize: parsedBook,
      giantSteps: parsedGiant,
      stride: BigInt(parsedBook),
      maxSeconds: parsedMaxSeconds,
      workers: workerCount,
      autoWindows: parsedAutoWindows,
      direction: dir,
      lastBits: bits,
      middleBits: null,
      upperPrefix: prefix,
      startOffset: offset,
      anchorScalar: baseScalar,
      suffix: null,
      batchCandidates: prefixCandidates,
      windowWidth,
      windowSpan,
      maxOffsetSpace: fullLowSpace,
      totalOpsBudget,
      estimatedMemoryBytes: perWorkerBytes,
      totalWorkerMemoryBytes,
      effectiveSpaceBits: bits,
      isStrideContiguous: true,
    };
  }

  if (strategy === 'hybrid_suffix') {
    const suffix = parseSuffixHex(suffixHex);
    const suffixCandidates = parseBatchCandidates(batchList, 'suffix', { primaryValue: suffix.hex });
    const activeSuffix = suffixCandidates[0] || suffix;
    const maxHigh = (1n << BigInt(activeSuffix.reducedKeyBits)) - 1n;
    if (offset > maxHigh) {
      throw new Error(`High-part start offset exceeds 2^${activeSuffix.reducedKeyBits} − 1.`);
    }
    return {
      strategy,
      bookSize: parsedBook,
      giantSteps: parsedGiant,
      stride: BigInt(parsedBook),
      maxSeconds: parsedMaxSeconds,
      workers: workerCount,
      autoWindows: parsedAutoWindows,
      direction: dir,
      lastBits: null,
      middleBits: null,
      upperPrefix: 0n,
      startOffset: offset,
      anchorScalar: offset,
      suffix: activeSuffix,
      batchCandidates: suffixCandidates,
      windowWidth,
      windowSpan,
      maxOffsetSpace: 1n << BigInt(activeSuffix.reducedKeyBits),
      totalOpsBudget,
      estimatedMemoryBytes: perWorkerBytes,
      totalWorkerMemoryBytes,
      effectiveSpaceBits: activeSuffix.reducedKeyBits,
      isStrideContiguous: true,
    };
  }

  if (strategy === 'hybrid_middle') {
    const suffix = parseSuffixHex(suffixHex);
    const maxMid = 256 - suffix.bits;
    if (maxMid < 4) throw new Error('Suffix is too long to leave at least 4 unknown middle bits.');
    const mBits = parseIntBounded(middleBits, 'Middle unknown bits', 4, maxMid);
    const prefixBits = 256 - mBits - suffix.bits;
    const maxPrefix = prefixBits === 0 ? 0n : (1n << BigInt(prefixBits)) - 1n;
    const prefix = parseNonNegativeBigInt(upperPrefix, 'Known upper prefix', { defaultZero: true, maxValue: maxPrefix });
    const midSpace = 1n << BigInt(mBits);
    if (offset >= midSpace) {
      throw new Error(`Middle start offset must be strictly less than 2^${mBits}.`);
    }
    const baseHigh = (prefix << BigInt(mBits)) + offset;
    const prefixCandidates = parseBatchCandidates(batchList, 'prefix', { maxValue: maxPrefix, primaryValue: `0x${prefix.toString(16)}` });
    return {
      strategy,
      bookSize: parsedBook,
      giantSteps: parsedGiant,
      stride: BigInt(parsedBook),
      maxSeconds: parsedMaxSeconds,
      workers: workerCount,
      autoWindows: parsedAutoWindows,
      direction: dir,
      lastBits: null,
      middleBits: mBits,
      upperPrefix: prefix,
      startOffset: offset,
      anchorScalar: baseHigh,
      suffix,
      batchCandidates: prefixCandidates,
      windowWidth,
      windowSpan,
      maxOffsetSpace: midSpace,
      totalOpsBudget,
      estimatedMemoryBytes: perWorkerBytes,
      totalWorkerMemoryBytes,
      effectiveSpaceBits: mBits,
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
    workers: workerCount,
    autoWindows: parsedAutoWindows,
    direction: dir,
    lastBits: 256,
    middleBits: null,
    upperPrefix: 0n,
    startOffset: offset,
    anchorScalar: offset,
    suffix: null,
    batchCandidates: [],
    windowWidth,
    windowSpan,
    maxOffsetSpace: SECP256K1_ORDER,
    totalOpsBudget,
    estimatedMemoryBytes: perWorkerBytes,
    totalWorkerMemoryBytes,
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
// directly yields the true 256-bit secp256k1 private key d.
export function deriveReducedTarget(targetPoint, options) {
  if (options.strategy === 'hybrid_suffix' || options.strategy === 'hybrid_middle') {
    const { bits, value } = options.suffix;
    const shiftFactor = mod(1n << BigInt(bits), SECP256K1_ORDER);
    const invShift = modInverse(shiftFactor, SECP256K1_ORDER);
    if (invShift === null) throw new Error('Suffix shift is not invertible mod secp256k1 order.');
    const withoutSuffix = value === 0n ? targetPoint : targetPoint.subtract(BASE.multiply(value));
    const highTarget = withoutSuffix.is0() ? Point.ZERO : withoutSuffix.multiply(invShift);
    const baseHigh = options.strategy === 'hybrid_middle'
      ? (options.upperPrefix << BigInt(options.middleBits)) + options.startOffset
      : options.startOffset;
    const shifted = baseHigh === 0n ? highTarget : highTarget.subtract(scalarMulSecp(baseHigh));
    return {
      reducedPoint: shifted,
      baseForVerify: baseHigh,
      invShift,
      recombine: (d1, d2) => {
        const high = baseHigh + BigInt(d1) + BigInt(d2);
        return mod((high << BigInt(bits)) + value, SECP256K1_ORDER);
      },
    };
  }
  const anchor = options.anchorScalar;
  const shifted = anchor === 0n ? targetPoint : targetPoint.subtract(scalarMulSecp(anchor));
  return {
    reducedPoint: shifted,
    baseForVerify: anchor,
    invShift: 1n,
    recombine: (d1, d2) => mod(anchor + BigInt(d1) + BigInt(d2), SECP256K1_ORDER),
  };
}

// Synchronous real secp256k1 MITM solver using CompactPointBook + normalizeZ batching.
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

  const { reducedPoint, baseForVerify, recombine } = deriveReducedTarget(targetPoint, options);
  const book = new CompactPointBook(options.bookSize);
  let baby = Point.ZERO;
  const batchPts = [];
  const batchIdx = [];
  const flushBaby = () => {
    if (!batchPts.length) return;
    const normed = normalizeZ(Point, batchPts);
    for (let k = 0; k < normed.length; k += 1) {
      book.insert(pointFingerprint64(normed[k]), batchIdx[k]);
    }
    batchPts.length = 0;
    batchIdx.length = 0;
  };

  for (let d1 = 0; d1 < options.bookSize; d1 += 1) {
    if (baby.is0()) {
      book.insertInfinity(d1);
    } else {
      batchPts.push(baby);
      batchIdx.push(d1);
      if (batchPts.length >= 512) flushBaby();
    }
    baby = baby.add(BASE);
  }
  flushBaby();

  const giantStepPt = scalarMulSecp(options.stride);
  let cur = reducedPoint;
  const gBatchSize = 512;
  for (let jBase = 0; jBase < options.giantSteps; jBase += gBatchSize) {
    const count = Math.min(gBatchSize, options.giantSteps - jBase);
    const nonZeroPts = [];
    const nonZeroOff = [];
    const infOff = [];
    for (let i = 0; i < count; i += 1) {
      if (cur.is0()) infOff.push(i);
      else {
        nonZeroPts.push(cur);
        nonZeroOff.push(i);
      }
      cur = cur.subtract(giantStepPt);
    }
    for (const off of infOff) {
      if (book.infIndex !== -1) {
        const j = jBase + off;
        const d1 = BigInt(book.infIndex);
        const d2 = BigInt(j) * options.stride;
        const receipt = verifyMitmMatch({
          d1,
          d2,
          base: baseForVerify,
          suffixHex: options.suffix ? options.suffix.hex : '',
          publicKeyHex: pub.uncompressedHex,
          expectedAddress,
        });
        if (receipt.verified) {
          return { status: 'match', d: recombine(d1, d2), d1, d2, giantIndex: j, bookBuilt: options.bookSize, giantChecked: j + 1, receipt };
        }
      }
    }
    if (nonZeroPts.length) {
      const normed = normalizeZ(Point, nonZeroPts);
      for (let k = 0; k < normed.length; k += 1) {
        const j = jBase + nonZeroOff[k];
        const fp = pointFingerprint64(normed[k]);
        let matchedReceipt = null;
        const hitD1 = book.findMatch(fp, (candD1) => {
          const d2 = BigInt(j) * options.stride;
          const r = verifyMitmMatch({
            d1: BigInt(candD1),
            d2,
            base: baseForVerify,
            suffixHex: options.suffix ? options.suffix.hex : '',
            publicKeyHex: pub.uncompressedHex,
            expectedAddress,
          });
          if (r.verified) {
            matchedReceipt = r;
            return true;
          }
          return false;
        });
        if (hitD1 !== -1 && matchedReceipt) {
          const d1 = BigInt(hitD1);
          const d2 = BigInt(j) * options.stride;
          return { status: 'match', d: recombine(d1, d2), d1, d2, giantIndex: j, bookBuilt: options.bookSize, giantChecked: j + 1, receipt: matchedReceipt };
        }
      }
    }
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

// Generates a fresh ephemeral synthetic secp256k1 target sitting genuinely inside the
// currently configured search window (zero hardcoded keys or third-party targets).
export function buildSyntheticMitmTarget(options, { getRandomValues, preferFarEdge = false } = {}) {
  const fill = getRandomValues || ((buf) => globalThis.crypto.getRandomValues(buf));
  const randInt = (maxExclusive) => {
    const arr = new Uint32Array(1);
    fill(arr);
    return maxExclusive <= 1 ? 0 : arr[0] % maxExclusive;
  };

  const d1 = options.strategy === 'hybrid_seq_addr'
    ? (preferFarEdge ? Math.max(0, options.giantSteps - 1 - randInt(Math.max(1, Math.floor(options.giantSteps * 0.1)))) : randInt(options.giantSteps))
    : randInt(options.bookSize);
  const giantIndex = options.strategy === 'hybrid_seq_addr'
    ? 0
    : (preferFarEdge
        ? Math.min(options.giantSteps - 1, Math.floor(options.giantSteps * 0.85) + randInt(Math.max(1, Math.floor(options.giantSteps * 0.15))))
        : randInt(options.giantSteps));
  const d2 = BigInt(giantIndex) * options.stride;

  let scalar;
  let sampleBase;
  if (options.strategy === 'hybrid_suffix') {
    const high = options.startOffset + BigInt(d1) + d2;
    scalar = mod((high << BigInt(options.suffix.bits)) + options.suffix.value, SECP256K1_ORDER);
    sampleBase = options.startOffset;
  } else if (options.strategy === 'hybrid_middle') {
    const baseHigh = (options.upperPrefix << BigInt(options.middleBits)) + options.startOffset;
    const high = baseHigh + BigInt(d1) + d2;
    scalar = mod((high << BigInt(options.suffix.bits)) + options.suffix.value, SECP256K1_ORDER);
    sampleBase = baseHigh;
  } else {
    scalar = mod(options.anchorScalar + BigInt(d1) + d2, SECP256K1_ORDER);
    sampleBase = options.anchorScalar;
  }
  if (scalar === 0n) scalar = 1n;

  const pubBytes = BASE.multiply(scalar).toBytes(false);
  const publicKeyHex = `0x${bytesToHex(pubBytes)}`;
  const address = eip55Checksum(keccak_256(pubBytes.slice(1)).slice(12));
  return {
    publicKeyHex,
    address,
    sampleD1: String(d1),
    sampleD2: d2.toString(),
    sampleBase: sampleBase.toString(),
    sampleSuffixHex: options.suffix ? options.suffix.hex : '',
  };
}

// Number of real EC operations a full-space sweep needs, kept as a Number when it
// fits and as Infinity only when it genuinely cannot be represented. The label
// path below supplies the magnitude in that case.
function fullMitmOpsForBits(bits, strategy) {
  const b = Number(bits);
  if (!Number.isFinite(b) || b <= 0) return null;
  const exponent = strategy === 'hybrid_seq_addr' ? b : b / 2;
  if (exponent > 1020) return Infinity;
  return strategy === 'hybrid_seq_addr' ? 2 ** exponent : 2 * 2 ** exponent;
}

// Turns an operation count + measured rate into an honest "how long is this,
// really" string with no silent Infinity. Uses the same year scale as the
// scanner's other ETA labels so the two are comparable.
const YEAR_MS = 365.25 * 24 * 3600 * 1000;
const UNIVERSE_AGE_YEARS = 1.38e10;
const SECONDS_PER_YEAR = 365.25 * 24 * 3600;

function describeFullSpaceCost(ops, ratePerSec) {
  if (!Number.isFinite(Number(ratePerSec)) || Number(ratePerSec) <= 0) return null;
  // Work in log10 space so 2^128 never has to exist as a JS Number.
  const log10Ops = ops === Infinity
    ? null
    : Math.log10(ops);
  const log10Rate = Math.log10(Number(ratePerSec));
  const log10Seconds = log10Ops === null ? null : log10Ops - log10Rate;

  let years = null;
  if (log10Seconds !== null) {
    const log10Years = log10Seconds - Math.log10(SECONDS_PER_YEAR);
    years = log10Years > 15 ? Number.POSITIVE_INFINITY : 10 ** log10Years;
  } else {
    // Recompute from the bit budget without materialising the op count.
    return { ops: null, years: null, label: 'beyond double precision', approximate: true };
  }

  let label;
  if (!Number.isFinite(years)) label = '≫ universe age';
  else if (years > UNIVERSE_AGE_YEARS) label = `~${years.toExponential(1)} yrs (≫ universe age)`;
  else if (years >= 1e6) label = `~${years.toExponential(1)} yrs`;
  else if (years >= 1) label = `~${years.toLocaleString('en-US', { maximumFractionDigits: 1 })} yrs`;
  else if (years * 365.25 >= 1) label = `~${(years * 365.25).toFixed(1)} days`;
  else label = `~${(years * YEAR_MS / 3600000).toFixed(1)} hours`;

  return { ops, years, label, approximate: !Number.isFinite(ops) };
}

export function evaluateMitmBudget({
  opsCompleted = 0,
  totalOpsBudget = DEFAULT_BOOK_SIZE + DEFAULT_GIANT_STEPS,
  elapsedMs = 0,
  maxSeconds = null,
  ratePerSec = 0,
  effectiveSpaceBits = 64,
  windowWidth = BigInt(DEFAULT_BOOK_SIZE) * BigInt(DEFAULT_GIANT_STEPS),
  estimatedMemoryBytes = estimateCompactBookBytes(DEFAULT_BOOK_SIZE),
  totalWorkerMemoryBytes = null,
  workers = 1,
  strategy = 'hybrid_low_bits',
  bookCached = false,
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

  // Full-space cost. Evaluating 2**(k/2) directly overflows to Infinity for any
  // realistic large k (2^96 MITM ≈ 2^48 ops, 2^128 MITM would be 2^64 ops), which
  // used to blank the ETA pill instead of stating the honest figure. The exponent
  // and mantissa are therefore tracked separately in log space and only collapsed
  // when the raw operation count is still representable.
  const fullMitmOpsApprox = fullMitmOpsForBits(effectiveSpaceBits, strategy);
  const fullSpaceEtaMs = hasRate ? (fullMitmOpsApprox / ratePerSec) * 1000 : null;
  const fullSpaceEta = hasRate && fullSpaceEtaMs !== null
    ? describeFullSpaceCost(fullMitmOpsApprox, ratePerSec)
    : null;

  const fullSpaceFitsWindow = effectiveSpaceBits <= 52 && windowWidth >= (1n << BigInt(effectiveSpaceBits));
  const speedupVsBruteForce = totalOpsBudget > 0 ? Number(windowWidth) / totalOpsBudget : 1;
  const totalRam = totalWorkerMemoryBytes ?? (estimatedMemoryBytes * Math.max(1, workers));

  let advisoryLevel = 'hard_stop';
  let advisoryBadge = bookCached ? 'BOOK HOT · CAPPED' : 'HARD STOP ENFORCED';
  let advisoryText = `Real secp256k1 window covers ${formatBigIntCompact(windowWidth)} keys inside the 2^${effectiveSpaceBits} ${strategy === 'hybrid_suffix' ? 'suffix-reduced ' : strategy === 'hybrid_middle' ? 'middle-wildcard ' : ''}space using ${totalOpsBudget.toLocaleString('en-US')} max EC ops (~${formatBytes(totalRam)} across ${workers} worker${workers > 1 ? 's' : ''}).`;

  if (fullSpaceFitsWindow) {
    advisoryLevel = 'within_budget';
    advisoryBadge = 'FULL SPACE COVERED';
    advisoryText = `Your configured window (${formatBigIntCompact(windowWidth)} keys) covers the entire 2^${effectiveSpaceBits} space! Any valid key matching these constraints is guaranteed to hit before the hard stop.`;
  } else if (totalRam >= 128 * 1024 * 1024) {
    advisoryBadge = 'LARGE BOOK RAM · CAPPED';
  }

  return {
    remainingOps,
    opsEtaMs,
    timeRemainingMs,
    effectiveHardStopMs,
    bindingHardStop,
    fullSpaceEtaMs,
    fullSpaceEta,
    fullSpaceFitsWindow,
    effectiveSpaceBits,
    windowWidth,
    speedupVsBruteForce: Number.isFinite(speedupVsBruteForce) ? speedupVsBruteForce : 1,
    estimatedMemoryBytes,
    totalWorkerMemoryBytes: totalRam,
    advisoryLevel,
    advisoryBadge,
    advisoryText,
  };
}

export function serializeCheckpoint(run, formSnapshot = {}) {
  const report = run?.postProcessing || (run ? buildMitmPostProcessingReport(run) : null);
  const checkpoint = {
    schema: 'seedlab-mitm-checkpoint-v2',
    savedAt: new Date().toISOString(),
    strategy: run?.strategy || formSnapshot.strategy || 'hybrid_low_bits',
    addressInput: run?.targetAddress ?? formSnapshot.addressInput ?? '',
    publicKeyInput: run?.targetPubKey ?? formSnapshot.publicKeyInput ?? '',
    lastBits: String(formSnapshot.lastBits ?? DEFAULT_LAST_BITS),
    middleBits: String(formSnapshot.middleBits ?? 32),
    upperPrefix: formSnapshot.upperPrefix ?? (run?.upperPrefix ? `0x${BigInt(run.upperPrefix).toString(16)}` : '0x0'),
    suffixHex: run?.suffixHex || formSnapshot.suffixHex || '0xaaaa',
    batchList: formSnapshot.batchList || '',
    startOffset: report?.checkpoint.nextResumeOffset ?? formSnapshot.startOffset ?? '0',
    bookSize: String(run?.bookSize || formSnapshot.bookSize || DEFAULT_BOOK_SIZE),
    giantSteps: String(run?.giantSteps || formSnapshot.giantSteps || DEFAULT_GIANT_STEPS),
    strideOverride: formSnapshot.strideOverride || '',
    workers: String(run?.workers || formSnapshot.workers || 1),
    autoWindows: String(formSnapshot.autoWindows ?? 1),
    direction: run?.direction || formSnapshot.direction || 'forward',
    maxSeconds: run?.maxSeconds ? String(run.maxSeconds) : (formSnapshot.maxSeconds || ''),
    cumulativeWindows: run?.windowsCompleted ?? 0,
    cumulativeKeysCovered: String(run?.totalKeysCovered || report?.keysCovered || '0'),
    cumulativeOps: run?.totalOpsExecuted ?? report?.opsCompleted ?? 0,
  };
  if (formSnapshot.autoOffset && typeof formSnapshot.autoOffset === 'object') {
    checkpoint.autoOffset = formSnapshot.autoOffset;
  }
  return checkpoint;
}

export function parseCheckpoint(rawJson) {
  const data = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
  if (!data || typeof data !== 'object') {
    throw new Error('Checkpoint must be a JSON object.');
  }
  const validStrats = new Set(MITM_STRATEGIES.map((s) => s.id));
  if (!validStrats.has(data.strategy)) {
    throw new Error(`Checkpoint strategy "${data.strategy}" is not supported.`);
  }
  // Validate the embedded options right away so broken files fail clearly.
  validateMitmOptions({
    strategy: data.strategy,
    bookSize: data.bookSize ?? DEFAULT_BOOK_SIZE,
    giantSteps: data.giantSteps ?? DEFAULT_GIANT_STEPS,
    maxSeconds: data.maxSeconds ?? '',
    lastBits: data.lastBits ?? DEFAULT_LAST_BITS,
    middleBits: data.middleBits ?? 32,
    upperPrefix: data.upperPrefix ?? '0x0',
    startOffset: data.startOffset ?? '0',
    suffixHex: data.suffixHex ?? '0xaaaa',
    strideOverride: data.strideOverride ?? '',
    workers: data.workers ?? 1,
    autoWindows: data.autoWindows ?? 1,
    direction: data.direction ?? 'forward',
    batchList: data.batchList ?? '',
  });
  return {
    strategy: data.strategy,
    addressInput: String(data.addressInput ?? ''),
    publicKeyInput: String(data.publicKeyInput ?? ''),
    lastBits: String(data.lastBits ?? DEFAULT_LAST_BITS),
    middleBits: String(data.middleBits ?? 32),
    upperPrefix: String(data.upperPrefix ?? '0x0'),
    suffixHex: String(data.suffixHex ?? '0xaaaa'),
    batchList: String(data.batchList ?? ''),
    startOffset: String(data.startOffset ?? '0'),
    bookSize: String(data.bookSize ?? DEFAULT_BOOK_SIZE),
    giantSteps: String(data.giantSteps ?? DEFAULT_GIANT_STEPS),
    strideOverride: String(data.strideOverride ?? ''),
    workers: String(data.workers ?? 1),
    autoWindows: String(data.autoWindows ?? 1),
    direction: data.direction === 'bidirectional' ? 'bidirectional' : 'forward',
    maxSeconds: String(data.maxSeconds ?? ''),
    cumulativeWindows: Number(data.cumulativeWindows) || 0,
    cumulativeKeysCovered: String(data.cumulativeKeysCovered ?? '0'),
    autoOffset: data.autoOffset && typeof data.autoOffset === 'object' ? data.autoOffset : null,
    resumeWarning: checkpointResumeWarning(data),
  };
}

// A checkpoint written mid-window stores the window start, but a save made
// after a hard stop stores the true resume cursor. Replaying a cursor with a
// sparse stride (pure_mitm with S > B) would not reproduce the same offset
// sequence, so say so instead of pretending the resume is seamless.
function checkpointResumeWarning(data) {
  const strategy = data.strategy;
  const stride = String(data.strideOverride ?? '').trim();
  if (strategy === 'pure_mitm' && stride !== '') {
    const strideBig = (() => { try { return BigInt(stride.replace(/[,\s_]/g, '')); } catch { return null; } })();
    const book = (() => { try { return BigInt(String(data.bookSize ?? '0')); } catch { return null; } })();
    if (strideBig !== null && book !== null && strideBig > book) {
      return `Sparse stride S = ${strideBig} > Book B = ${book}: resuming from this offset is not contiguous with the saved cursor.`;
    }
  }
  return '';
}

export function buildMitmPostProcessingReport(run) {
  const bookBuilt = Math.max(0, Number(run.bookBuilt) || 0);
  const bookSize = Math.max(0, Number(run.bookSize) || 0);
  const giantChecked = Math.max(0, Number(run.giantChecked) || 0);
  const giantSteps = Math.max(1, Number(run.giantSteps) || 1);
  const bookReused = Boolean(run.bookReused);
  const bookOpsThisRun = bookReused ? 0 : bookBuilt;
  const totalOpsExecuted = Number(run.totalOpsExecuted ?? (bookOpsThisRun + giantChecked));
  const totalOpsBudget = Math.max(1, Number(run.totalOpsBudget ?? (bookSize + giantSteps)));
  const opsCompleted = bookBuilt + giantChecked;
  const opsSaved = Math.max(0, totalOpsBudget - opsCompleted);
  const budgetUsedPct = Math.min(100, (opsCompleted / totalOpsBudget) * 100);
  const budgetSavedPct = Math.max(0, (opsSaved / totalOpsBudget) * 100);

  const windowKeysCovered = run.strategy === 'hybrid_seq_addr'
    ? BigInt(giantChecked)
    : BigInt(bookBuilt) * BigInt(giantChecked);
  const cumulativeKeysCovered = run.totalKeysCovered !== undefined
    ? BigInt(run.totalKeysCovered)
    : windowKeysCovered;
  const totalWindow = run.strategy === 'hybrid_seq_addr'
    ? BigInt(giantSteps)
    : BigInt(bookSize) * BigInt(giantSteps);
  const haltedEarly = run.status !== 'exhausted' && opsCompleted < totalOpsBudget;
  const windowsCompleted = Number(run.windowsCompleted ?? (run.status === 'exhausted' ? 1 : 0));
  const workers = Math.max(1, Number(run.workers) || 1);

  const metaMap = {
    match: {
      stopCode: 'EARLY_MITM_MATCH',
      stopTitle: haltedEarly ? 'Early halt — Book/Meet match verified (R₁ = R_target)' : 'Match verified at final giant step (R₁ = R_target)',
      nextAction: 'Recombined scalar d independently passed real 256-bit secp256k1 d · G = P_target and EIP-55 Keccak-256 verification. Export the JSON receipt or inspect it in the Match verifier tab.',
    },
    exhausted: {
      stopCode: 'HARD_STOP_WINDOW',
      stopTitle: windowsCompleted > 1
        ? `Hard stop — ${windowsCompleted} windows completed (${formatBigIntCompact(cumulativeKeysCovered)} real keys proven)`
        : `Hard stop — window exhausted (${formatBigIntCompact(totalWindow)} real keys proven)`,
      nextAction: run.effectiveSpaceBits > 40
        ? `Mathematically ruled out all ${formatBigIntCompact(cumulativeKeysCovered)} keys in the scanned slice(s) of 2^${run.effectiveSpaceBits}. Click “Advance offset →” (Book stays hot in RAM!) or save a checkpoint JSON to resume later.`
        : 'Scanned window(s) completed with no match. Advance the offset (Book stays cached!) or adjust prefix/suffix criteria.',
    },
    time_limit: {
      stopCode: 'HARD_STOP_TIME',
      stopTitle: `Hard stop — ${run.maxSeconds}s time budget reached`,
      nextAction: `Wall-clock budget halted all ${workers} worker(s) cleanly during ${run.phase === 'book' ? 'Phase 1 (Book setup)' : 'Phase 2 (Meet sweep)'}. Export the checkpoint JSON or click “Advance offset →” to continue with the cached Book.`,
    },
    stopped: {
      stopCode: 'MANUAL_STOP',
      stopTitle: 'Stopped manually — moved to post-processing',
      nextAction: 'Partial campaign progress and exact next resume offset are preserved below (Book remains hot in worker memory until cleared or resized).',
    },
    error: {
      stopCode: 'WORKER_ERROR',
      stopTitle: 'Halted due to worker error',
      nextAction: run.message || 'Check target inputs and reset the workspace.',
    },
  };
  const meta = metaMap[run.status] ?? metaMap.stopped;

  const activeOffset = BigInt(run.currentOffset ?? run.startOffset ?? '0');
  const nextResumeOffset = run.nextResumeOffset !== undefined
    ? String(run.nextResumeOffset)
    : (run.strategy === 'hybrid_seq_addr'
        ? (activeOffset + BigInt(giantChecked)).toString()
        : (activeOffset + BigInt(giantChecked) * BigInt(run.stride || String(bookSize || 1))).toString());

  return {
    stopCode: meta.stopCode,
    stopTitle: meta.stopTitle,
    haltedEarly,
    realArithmetic: '@noble/curves/secp256k1 (Jacobian + normalizeZ batch inversion)',
    strategy: run.strategy,
    workers,
    bookReused,
    direction: run.direction || 'forward',
    windowsCompleted,
    candidatesTested: Number(run.candidatesTested || 1),
    phaseAtStop: run.phase || 'done',
    bookBuilt,
    bookSize,
    giantChecked,
    giantSteps,
    opsCompleted,
    totalOpsExecuted,
    totalOpsBudget,
    opsSaved,
    budgetUsedPercent: Number(budgetUsedPct.toFixed(2)),
    budgetSavedPercent: Number(budgetSavedPct.toFixed(2)),
    keysCovered: cumulativeKeysCovered.toString(),
    keysCoveredDisplay: formatBigIntCompact(cumulativeKeysCovered),
    windowWidth: totalWindow.toString(),
    windowWidthDisplay: formatBigIntCompact(totalWindow),
    effectiveSpaceBits: run.effectiveSpaceBits,
    estimatedBookRam: formatBytes(estimateCompactBookBytes(bookBuilt)),
    totalWorkerRam: formatBytes(estimateCompactBookBytes(bookBuilt) * workers),
    elapsedMs: Number((run.elapsedMs || 0).toFixed(2)),
    bookElapsedMs: Number((run.bookElapsedMs || 0).toFixed(2)),
    timeBudgetSeconds: run.maxSeconds ?? null,
    ratePerSec: Number((run.ratePerSec || 0).toFixed(2)),
    rangeHex: run.rangeHex || null,
    checkpoint: {
      startOffset: String(run.startOffset || '0'),
      currentOffset: activeOffset.toString(),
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
    'SEEDLAB MITM SCANNER · POST-PROCESSING SUMMARY (REAL SECP256K1)',
    `engine: ${report.realArithmetic}`,
    `stop_code: ${report.stopCode}`,
    `stop_title: ${report.stopTitle}`,
    `strategy: ${report.strategy} (${report.direction}, ${report.workers} worker(s))`,
    `target: ${run.targetLabel}`,
    `effective_space_bits: 2^${report.effectiveSpaceBits}`,
    `windows_completed: ${report.windowsCompleted} (candidates tested: ${report.candidatesTested})`,
    `phase_at_stop: ${report.phaseAtStop}`,
    `book_entries: ${report.bookBuilt.toLocaleString('en-US')} / ${report.bookSize.toLocaleString('en-US')} (${report.estimatedBookRam}/worker · ${report.totalWorkerRam} total · reused=${report.bookReused})`,
    `giant_steps_last_window: ${report.giantChecked.toLocaleString('en-US')} / ${report.giantSteps.toLocaleString('en-US')}`,
    `total_ec_ops_executed: ${report.totalOpsExecuted.toLocaleString('en-US')}`,
    `effective_keys_proven: ${report.keysCoveredDisplay}`,
    `elapsed: ${formatDuration(report.elapsedMs)} (${report.elapsedMs} ms)`,
    `throughput_ops_per_sec: ${report.ratePerSec}`,
    `next_resume_offset: ${report.checkpoint.nextResumeOffset}`,
  ];
  if (report.rangeHex) {
    lines.push(`last_window_hex_range: ${report.rangeHex.minHex} .. ${report.rangeHex.maxHex}`);
  }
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
