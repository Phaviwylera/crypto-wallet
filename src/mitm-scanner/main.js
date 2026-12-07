import './style.css';
import {
  AUTO_WINDOW_PRESETS,
  BOOK_PRESETS,
  COMPLEXITY_MATRIX,
  DEFAULT_BOOK_SIZE,
  DEFAULT_GIANT_STEPS,
  DEFAULT_LAST_BITS,
  GIANT_PRESETS,
  LAST_BITS_PRESETS,
  MAX_AUTO_WINDOWS,
  MAX_BATCH_CANDIDATES,
  MAX_BOOK_SIZE,
  MAX_GIANT_STEPS,
  MAX_TIME_BUDGET_SECONDS,
  MAX_TOTAL_BOOK_RAM_BYTES,
  MAX_WORKERS,
  MITM_STRATEGIES,
  TIME_BUDGET_PRESETS,
  WINDOW_PRESETS,
  buildMitmPostProcessingReport,
  buildSyntheticMitmTarget,
  computeScalarRangeHex,
  estimateCompactBookBytes,
  evaluateMitmBudget,
  formatBigIntCompact,
  formatBytes,
  formatCompactHex,
  formatDuration,
  formatLongEta,
  formatMitmPostProcessingText,
  nextWindowOffset,
  parseCheckpoint,
  parseEthereumAddress,
  pow2Display,
  serializeCheckpoint,
  validateMitmOptions,
  validateTargetPair,
  verifyMitmMatch,
} from './mitm-core.js';
import {
  OFFSET_ADVANCE_MODES,
  buildOffsetCampaignSnapshot,
  decideAutoChain,
  deriveSweepCursor,
  normalizeOffsetPlan,
  readOffsetCampaignSnapshot,
  summarizeOffsetPlan,
} from './offset-campaign.js';

const TABS = [
  ['scanner', 'MITM & Hybrid'],
  ['verifier', 'Match verifier'],
  ['complexity', 'Complexity & strategy'],
  ['results', 'Results'],
];

const DETECTED_CORES = Math.max(1, Math.min(MAX_WORKERS, Number(globalThis.navigator?.hardwareConcurrency) || 1));
const DEFAULT_WORKERS = Math.min(4, DETECTED_CORES);

const app = document.querySelector('#mitm-scanner-app');

const state = {
  tab: 'scanner',
  strategy: 'hybrid_low_bits', // 'hybrid_low_bits' | 'hybrid_suffix' | 'hybrid_middle' | 'pure_mitm' | 'hybrid_seq_addr'
  addressInput: '',
  publicKeyInput: '',
  lastBits: String(DEFAULT_LAST_BITS),
  middleBits: '32',
  upperPrefix: '0x0',
  suffixHex: '0xaaaa',
  batchList: '',
  startOffset: '0',
  bookSize: String(DEFAULT_BOOK_SIZE),
  giantSteps: String(DEFAULT_GIANT_STEPS),
  strideOverride: '',
  workers: String(DEFAULT_WORKERS),
  autoWindows: '1',
  direction: 'forward', // 'forward' | 'bidirectional'
  maxSeconds: '',
  advancedOpen: false,
  batchOpen: false,
  formError: '',
  run: null,
  history: [],
  // Auto-offset campaign bookkeeping (see offset-campaign.js).
  chain: {
    chainedRuns: 0,
    collisionsSeen: 0,
    lastResumeOffset: null,
    lastDecision: null,
    stopReason: '',
  },
  integrity: {
    running: false,
    result: null,
    error: '',
  },
  verifier: {
    publicKeyHex: '',
    expectedAddress: '',
    base: '0',
    suffixHex: '',
    d1: '',
    d2: '',
    error: '',
    receipt: null,
  },
};

// Persistent worker pool keeps CompactPointBook hot across auto-advance windows,
// batch candidates, and follow-up runs with the same bookSize (no SharedArrayBuffer required).
const workerPool = []; // Array<{ worker: Worker, index: number, bookSize: number }>
let elapsedTimer = null;
let runCounter = 0;
let jobCounter = 0;
let toastTimer = null;
let activeCampaign = null;
let integrityWorker = null;

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function toast(message, isError = false) {
  let el = document.querySelector('#toast');
  if (!el) {
    el = document.createElement('div');
    el.id = 'toast';
    document.body.append(el);
  }
  el.className = isError ? 'toast error' : 'toast';
  el.setAttribute('role', 'status');
  el.textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.remove(), 3600);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(String(text));
    toast('Copied to clipboard.');
  } catch {
    toast('Clipboard copy blocked by browser.', true);
  }
}

function downloadJson(filename, payload) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatPresetCount(n) {
  if (n >= 1_048_576 && n % 1_048_576 === 0) return `${n / 1_048_576}M`;
  if (n >= 1024 && n % 1024 === 0) return `${n / 1024}K`;
  return n.toLocaleString('en-US');
}

function isRunning() {
  return state.run?.status === 'running';
}

function currentElapsedMs() {
  if (!state.run) return 0;
  if (state.run.status === 'running') {
    return Math.max(0, performance.now() - state.run.startedPerf);
  }
  return state.run.elapsedMs ?? 0;
}

function stopElapsedClock() {
  if (elapsedTimer !== null) {
    clearInterval(elapsedTimer);
    elapsedTimer = null;
  }
}

function poolCacheSummary() {
  const hot = workerPool.filter((entry) => entry.bookSize > 0);
  if (!hot.length) return { hot: false, count: 0, bookSize: 0, totalBytes: 0 };
  const bookSize = hot[0].bookSize;
  const matching = hot.filter((entry) => entry.bookSize === bookSize).length;
  return {
    hot: true,
    count: matching,
    bookSize,
    totalBytes: estimateCompactBookBytes(bookSize) * matching,
  };
}

function ensureWorkerPool(targetCount) {
  while (workerPool.length > targetCount) {
    const removed = workerPool.pop();
    removed.worker.terminate();
  }
  while (workerPool.length < targetCount) {
    const idx = workerPool.length;
    const worker = new Worker(new URL('./mitm-worker.js', import.meta.url), { type: 'module' });
    workerPool.push({ worker, index: idx, bookSize: 0 });
  }
  return workerPool;
}

function clearWorkerPool(terminateAll = false) {
  if (terminateAll) {
    while (workerPool.length) {
      workerPool.pop().worker.terminate();
    }
    return;
  }
  for (const entry of workerPool) {
    entry.bookSize = 0;
    entry.worker.postMessage({ type: 'clear_book' });
  }
}

function formatRate(rate) {
  if (!Number.isFinite(rate) || rate <= 0) return '—';
  if (rate >= 1e6) return `${(rate / 1e6).toFixed(2)} M/s`;
  if (rate >= 1e3) return `${(rate / 1e3).toFixed(1)} K/s`;
  return `${Math.round(rate).toLocaleString('en-US')} /s`;
}

function currentFormSnapshot() {
  return {
    strategy: state.strategy,
    addressInput: state.addressInput,
    publicKeyInput: state.publicKeyInput,
    bookSize: state.bookSize,
    giantSteps: state.giantSteps,
    maxSeconds: state.maxSeconds,
    lastBits: state.lastBits,
    middleBits: state.middleBits,
    upperPrefix: state.upperPrefix,
    startOffset: state.startOffset,
    suffixHex: state.suffixHex,
    strideOverride: state.strideOverride,
    workers: state.workers,
    autoWindows: state.autoWindows,
    direction: state.direction,
    batchList: state.batchList,
  };
}

function safeCurrentOptions() {
  try {
    return {
      ok: true,
      options: validateMitmOptions(currentFormSnapshot()),
    };
  } catch (error) {
    return { ok: false, error: error?.message ?? String(error) };
  }
}

function currentValidation() {
  const addr = state.addressInput.trim();
  const pub = state.publicKeyInput.trim();
  if (state.strategy === 'hybrid_seq_addr' && !pub) {
    if (!addr) {
      return {
        valid: false,
        tone: 'idle',
        title: 'Target required',
        message: 'Paste an Ethereum address (or a secp256k1 public key) to scan a sequential range.',
      };
    }
    const parsed = parseEthereumAddress(addr);
    if (!parsed.valid) {
      return { valid: false, tone: 'err', title: 'Invalid Ethereum address', message: parsed.reason };
    }
    return {
      valid: true,
      tone: parsed.checksumStatus === 'mismatch' ? 'warn' : 'ok',
      title: 'Address-only sequential target ready',
      message: parsed.checksumStatus === 'mismatch'
        ? `Valid address bytes (canonical EIP-55: ${parsed.checksummed}). Note: without P_target, O(√W) MITM cannot be used — running O(W) Keccak-256 checks.`
        : `EIP-55 ${parsed.checksummed}. Running sequential Keccak-256 checks (paste P_target to unlock O(√W) MITM).`,
      addressOnly: true,
      effectiveAddress: parsed.checksummed,
    };
  }

  if (!pub && !addr) {
    return {
      valid: false,
      tone: 'idle',
      title: 'Public key P_target required for MITM',
      message: 'Paste a 33-byte compressed (0x02/0x03…) or 65-byte uncompressed (0x04…) secp256k1 public key — or click “Synthetic in-window target” to test a real match.',
    };
  }
  const checked = validateTargetPair(addr, pub);
  if (!checked.valid) {
    return { valid: false, tone: 'err', title: 'Invalid target pair', message: checked.reason };
  }
  if (checked.warning) {
    return { valid: true, tone: 'warn', title: 'Public key verified (notice)', message: checked.warning, checked };
  }
  return {
    valid: true,
    tone: 'ok',
    title: 'Target verified on secp256k1',
    message: `${checked.publicKey.format === 'compressed' ? '33-byte compressed' : '65-byte uncompressed'} point matches EIP-55 ${checked.effectiveAddress}.`,
    checked,
  };
}

// ---------------------------------------------------------------------------
// Auto-offset campaign helpers (manual → automatic until collision)
// ---------------------------------------------------------------------------

function currentOffsetPlan(options = null) {
  const parsed = options ? { ok: true, options } : safeCurrentOptions();
  if (!parsed.ok) return null;
  const o = parsed.options;
  try {
    return normalizeOffsetPlan({
      autoWindows: o.autoWindows,
      maxSeconds: o.maxSeconds,
      direction: o.direction,
      maxSpace: o.maxOffsetSpace,
      windowSpan: o.windowSpan,
    });
  } catch {
    return null;
  }
}

function cursorForRun(run, options = null) {
  if (!run) return null;
  const parsed = options ? { ok: true, options } : safeCurrentOptions();
  const maxSpace = parsed.ok ? parsed.options.maxOffsetSpace : 0n;
  const windowSpan = parsed.ok ? parsed.options.windowSpan : BigInt(run.stride || 1) * BigInt(run.giantSteps || 1);
  return deriveSweepCursor({
    status: run.status,
    direction: run.direction,
    startOffset: run.startOffset,
    currentOffset: run.currentOffset,
    currentWindowIndex: run.currentWindowIndex,
    giantSteps: run.giantSteps,
    giantChecked: run.giantChecked,
    stride: run.stride,
    bookSize: run.bookSize,
    windowSpan: run.windowSpan ?? windowSpan,
    maxSpace,
  });
}

// Keeps the form's start offset mirrored onto the stopped run's resume cursor.
// Without this, a reload or a manual re-start would quietly begin again at the
// old centre and re-test keys the sweep already proved absent.
function syncStartOffsetToCursor(options = null) {
  const run = state.run;
  if (!run || run.status === 'running') return;
  const cursor = cursorForRun(run, options);
  if (!cursor || cursor.atEdge) return;
  state.startOffset = cursor.resumeOffset;
}

function stoppedRunCursor(options = null) {
  const run = state.run;
  if (!run || run.status === 'running') return null;
  return cursorForRun(run, options);
}

function resetChain(keepStopReason = false) {
  state.chain = {
    chainedRuns: 0,
    collisionsSeen: 0,
    lastResumeOffset: null,
    lastDecision: null,
    stopReason: keepStopReason ? state.chain.stopReason : '',
    pendingRestore: false,
  };
}

// The single place where a hard stop either chains the next disjoint slice or
// records exactly which collision/plan rule ended the sweep.
function maybeAutoAdvanceChain(status) {
  const run = state.run;
  if (!run) return false;
  const plan = currentOffsetPlan();
  if (!plan || !plan.autoAdvance) return false;
  const cursor = cursorForRun(run);
  if (!cursor) return false;
  const decision = decideAutoChain({
    status,
    cursor,
    plan,
    previousResumeOffset: state.chain.lastResumeOffset,
    chainedRuns: state.chain.chainedRuns,
    scannedKeysThisRun: Number(cumulativeKeysForRun(run)),
  });
  state.chain.lastDecision = decision;
  state.chain.collisionsSeen += decision.collisions;
  if (!decision.chain || !decision.nextStartOffset) {
    state.chain.stopReason = decision.reason;
    render();
    toast(decision.reason === 'space_edge'
      ? 'Auto-offset reached the edge of the offset space — sweep complete.'
      : decision.reason === 'collision'
        ? `Auto-offset halted on a collision: ${decision.detail}`
        : `Auto-offset stopped (${decision.reason}).`, decision.reason === 'collision');
    return false;
  }
  state.startOffset = decision.nextStartOffset;
  state.direction = decision.nextDirection;
  state.chain.lastResumeOffset = decision.nextStartOffset;
  state.chain.chainedRuns = decision.chainedRuns;
  state.chain.stopReason = '';
  toast(`Auto-offset slice #${decision.chainedRuns} → ${formatBigIntCompact(BigInt(decision.nextStartOffset))} (Book stays hot)`);
  startCampaign({ autoChained: true });
  return true;
}

function budgetSnapshot(run, effectiveRate = null, elapsedOverride = null) {
  if (run) {
    const opsCompleted = (run.bookBuilt || 0) + (run.giantChecked || 0);
    return evaluateMitmBudget({
      opsCompleted,
      totalOpsBudget: run.totalOpsBudget,
      elapsedMs: elapsedOverride !== null ? elapsedOverride : currentElapsedMs(),
      maxSeconds: run.maxSeconds,
      ratePerSec: effectiveRate !== null ? effectiveRate : (run.ratePerSec || 0),
      effectiveSpaceBits: run.effectiveSpaceBits,
      windowWidth: BigInt(run.windowWidth),
      estimatedMemoryBytes: estimateCompactBookBytes(run.bookSize),
      totalWorkerMemoryBytes: estimateCompactBookBytes(run.bookSize) * (run.workers || 1),
      workers: run.workers || 1,
      strategy: run.strategy,
      bookCached: Boolean(run.bookReused),
    });
  }
  const parsed = safeCurrentOptions();
  if (parsed.ok) {
    const o = parsed.options;
    const cache = poolCacheSummary();
    const willReuse = o.bookSize > 0 && cache.hot && cache.bookSize === o.bookSize && cache.count >= o.workers;
    return evaluateMitmBudget({
      opsCompleted: 0,
      totalOpsBudget: o.totalOpsBudget,
      elapsedMs: 0,
      maxSeconds: o.maxSeconds,
      ratePerSec: 0,
      effectiveSpaceBits: o.effectiveSpaceBits,
      windowWidth: o.windowWidth,
      estimatedMemoryBytes: o.estimatedMemoryBytes,
      totalWorkerMemoryBytes: o.totalWorkerMemoryBytes,
      workers: o.workers,
      strategy: o.strategy,
      bookCached: willReuse,
    });
  }
  return evaluateMitmBudget({});
}

function statusMeta(run) {
  if (!run) {
    return { code: 'IDLE', cls: 'violet', label: 'Idle — configure a real secp256k1 Hybrid or MITM campaign and start.' };
  }
  const wTag = run.autoWindows === 0
    ? `win #${run.currentWindowIndex + 1}`
    : run.autoWindows > 1
      ? `win ${run.currentWindowIndex + 1}/${run.autoWindows}`
      : '';
  const cTag = run.totalCandidates > 1 ? ` · cand ${run.currentCandidateIndex + 1}/${run.totalCandidates}` : '';
  const scopeTag = (wTag || cTag) ? ` (${[wTag, cTag.replace(/^ · /, '')].filter(Boolean).join(' · ')})` : '';

  if (run.status === 'running') {
    if (run.stopping) {
      return { code: 'STOPPING', cls: 'amber', label: `Stopping ${run.workers} worker(s) after current chunk → post-processing…` };
    }
    if (run.strategy === 'hybrid_seq_addr') {
      return { code: 'SCANNING', cls: 'cyan', label: `Sequential scan ×${run.workers}W${scopeTag} · ${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')} scalars…` };
    }
    if (run.phase === 'book') {
      return { code: 'PHASE 1 · BOOK', cls: 'violet', label: `Building compact Book R₁ = d₁·G (${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')})…` };
    }
    if (run.phase === 'broadcast') {
      return { code: 'SYNCING BOOK', cls: 'violet', label: `Distributing typed-array Book to ${run.workers} workers…` };
    }
    return { code: 'PHASE 2 · MEET', cls: 'cyan', label: `Parallel Meet ×${run.workers}W${scopeTag}${run.bookReused ? ' · Book HOT' : ''} · ${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')} giant steps…` };
  }
  if (run.status === 'match') {
    const saved = Math.max(0, run.totalOpsBudget - (run.bookBuilt + run.giantChecked));
    return { code: 'MATCH FOUND', cls: 'lime', label: `Halted immediately — verified R₁ = R_target${scopeTag} (${saved.toLocaleString('en-US')} window ops saved).` };
  }
  if (run.status === 'exhausted') {
    return {
      code: 'HARD STOP',
      cls: 'amber',
      label: run.windowsCompleted > 1
        ? `${run.windowsCompleted} windows completed (${formatBigIntCompact(run.totalKeysCovered)} real keys proven) — Book stays hot.`
        : `Window exhausted (${formatBigIntCompact(run.totalKeysCovered)} real keys proven) — Book stays hot.`,
    };
  }
  if (run.status === 'time_limit') {
    return { code: 'TIME STOP', cls: 'amber', label: `Hard stop — ${run.maxSeconds}s time budget reached (${formatBigIntCompact(run.totalKeysCovered)} keys proven).` };
  }
  if (run.status === 'stopped') {
    return { code: 'STOPPED', cls: 'amber', label: `Stopped manually — ${formatBigIntCompact(run.totalKeysCovered)} keys proven, checkpoint ready.` };
  }
  return { code: 'ERROR', cls: 'red', label: run.message || 'Worker reported an error.' };
}

function progressWidths(run) {
  if (!run || !run.totalOpsBudget) return { bookPct: 0, meetPct: 0, totalPct: 0 };
  if (run.status === 'match') {
    const bookShare = (run.bookSize / run.totalOpsBudget) * 100;
    return { bookPct: bookShare, meetPct: 100 - bookShare, totalPct: 100 };
  }
  const bookPct = (run.bookBuilt / run.totalOpsBudget) * 100;
  const meetPct = (run.giantChecked / run.totalOpsBudget) * 100;
  return { bookPct, meetPct, totalPct: Math.min(100, bookPct + meetPct) };
}

function hardEtaLabel(run, budget) {
  if (!run) {
    const parsed = safeCurrentOptions();
    if (!parsed.ok) return '—';
    const o = parsed.options;
    const winLabel = o.autoWindows === 0 ? '∞ windows' : o.autoWindows > 1 ? `${o.autoWindows}× windows` : `${o.totalOpsBudget.toLocaleString('en-US')} ops`;
    return o.maxSeconds ? `${winLabel} or ${formatDuration(o.maxSeconds * 1000)}` : `${winLabel} cap`;
  }
  if (run.status === 'running') {
    if (run.autoWindows === 0 && run.maxSeconds && budget.timeRemainingMs !== null) {
      return `~${formatLongEta(budget.timeRemainingMs)} (time)`;
    }
    if (budget.effectiveHardStopMs === null) return 'measuring…';
    const tag = budget.bindingHardStop === 'time_budget' ? ' (time)' : ' (cur win)';
    return `~${formatLongEta(budget.effectiveHardStopMs)}${tag}`;
  }
  if (run.status === 'match') return 'halted early';
  if (run.status === 'exhausted') return '00:00.0 (window cap)';
  if (run.status === 'time_limit') return '00:00.0 (time cap)';
  if (run.status === 'stopped') return 'manual stop';
  return '—';
}

function fullSpaceEtaLabel(run, budget) {
  // Prefer the honest, magnitude-safe label (works past 2^63, where a raw
  // millisecond figure can no longer be represented).
  if (budget.fullSpaceEta?.label) return budget.fullSpaceEta.label;
  if (run && budget.fullSpaceEtaMs !== null) return formatLongEta(budget.fullSpaceEtaMs);
  return budget.effectiveSpaceBits > 40
    ? `2^${budget.effectiveSpaceBits} space`
    : pow2Display(budget.effectiveSpaceBits);
}

function cumulativeKeysForRun(run) {
  if (!run) return 0n;
  const completed = BigInt(run.completedWindowsKeys || '0');
  if (run.status === 'exhausted') return BigInt(run.totalKeysCovered || completed.toString());
  const inFlight = run.strategy === 'hybrid_seq_addr'
    ? BigInt(run.giantChecked || 0)
    : BigInt(run.bookBuilt || 0) * BigInt(run.giantChecked || 0);
  return completed + inFlight;
}

function exactRangeNote(o) {
  if (!o) return '';
  if (o.strategy === 'hybrid_low_bits') {
    const hiBits = 256 - o.lastBits;
    return `Upper ${hiBits} bits are LOCKED to 0x${o.upperPrefix.toString(16)} (not arbitrary upper bits — secp256k1 order N is prime).`;
  }
  if (o.strategy === 'hybrid_suffix') {
    return `Every candidate scalar tested ends in ${o.suffix.hex} (last ${o.suffix.bits} bits fixed; upper ${o.suffix.reducedKeyBits} bits swept).`;
  }
  if (o.strategy === 'hybrid_middle') {
    const hiBits = 256 - o.middleBits - o.suffix.bits;
    return `Upper ${hiBits} bits locked to 0x${o.upperPrefix.toString(16)} AND lower ${o.suffix.bits} bits locked to ${o.suffix.hex}; sweeping middle ${o.middleBits} bits.`;
  }
  if (o.strategy === 'hybrid_seq_addr') {
    return `Direct O(W) step-by-step increment inside lower ${o.lastBits} bits with upper prefix 0x${o.upperPrefix.toString(16)}.`;
  }
  return o.isStrideContiguous
    ? 'Contiguous O(√W) Meet-in-the-Middle window starting from base scalar.'
    : `Sparse strided sampling (stride S = ${o.stride.toString()} > Book size B = ${o.bookSize}).`;
}

function offsetCampaignMarkup(o) {
  const busy = isRunning();
  const plan = currentOffsetPlan();
  const chain = state.chain;
  const run = state.run;
  const cursor = stoppedRunCursor(o);
  const summary = plan && o ? summarizeOffsetPlan({ plan, cursor, maxSpace: plan.maxSpace, keysPerWindow: o.windowWidth }) : null;
  const decision = chain.lastDecision;
  const lastOutcome = decision
    ? decision.chain
      ? `slice #${decision.chainedRuns} started at offset ${formatBigIntCompact(BigInt(decision.nextStartOffset || '0'))}`
      : `stopped: ${esc(decision.reason)}`
    : chain.stopReason ? `stopped: ${esc(chain.stopReason)}` : 'waiting for the first hard stop';
  return `<div class="offset-campaign" id="offset-campaign-box">
    <div class="campaign-head">
      <strong>Offset advance · manual → automatic until collision</strong>
      <span class="cache-pill ${chain.chainedRuns ? 'hot' : ''}" id="oc-chain-pill">${chain.chainedRuns ? `${chain.chainedRuns} slice(s) chained` : 'NO CHAIN'}</span>
    </div>
    <div class="oc-modes" role="radiogroup" aria-label="Offset advance mode">
      ${OFFSET_ADVANCE_MODES.map((m) => {
        const value = m.id === 'continuous' ? '0' : m.id === 'manual' ? '1' : String(Math.max(2, Number(state.autoWindows) || 2));
        const checked = state.autoWindows === value;
        return `<label class="oc-mode ${checked ? 'active' : ''}">
          <input type="radio" name="offset-mode" value="${esc(value)}" data-offset-mode="${esc(value)}" ${checked ? 'checked' : ''} ${busy ? 'disabled' : ''}>
          <span><b>${esc(m.label)}</b><small>${esc(m.summary)}</small></span>
        </label>`;
      }).join('')}
    </div>
    <div class="oc-grid">
      <div><span>Plan</span><code id="oc-plan">${esc(plan ? plan.modeLabel : '—')}</code></div>
      <div><span>Resume cursor</span><code id="oc-cursor">${cursor ? esc(formatBigIntCompact(BigInt(cursor.resumeOffset))) : '—'}</code></div>
      <div><span>Windows to edge</span><code id="oc-left">${summary?.windowsToEdge === null || summary?.windowsToEdge === undefined ? '—' : summary.windowsToEdge.toLocaleString('en-US')}</code></div>
      <div><span>Offset space</span><code id="oc-space">${plan ? formatBigIntCompact(BigInt(plan.maxSpace)) : '—'}</code></div>
    </div>
    <p class="oc-note">${chain.stopReason === 'collision' && decision
      ? `<strong class="bad">Collision halt:</strong> ${esc(decision.detail)}`
      : chain.stopReason === 'space_edge'
        ? '<strong class="ok">Edge reached:</strong> the sweep advanced to the last disjoint window in this offset space — nothing left to overlap.'
        : chain.chainedRuns
          ? `<strong class="ok">Auto-chained:</strong> ${esc(lastOutcome)} · Book stays hot · overlap guard armed just before every relaunch.`
          : 'Completed windows advance by exactly one window span; partial windows resume where they stopped. Any overlap, wrap past the offset space, or backwards cursor is refused as a collision rather than silently re-tested.'}</p>
  </div>`;
}

function statusBarMarkup() {
  const run = state.run;
  const meta = statusMeta(run);
  const { bookPct, meetPct, totalPct } = progressWidths(run);
  const budget = budgetSnapshot(run);
  const totalOpsExec = run ? run.totalOpsExecuted : 0;
  const winOpsDone = run ? (run.bookBuilt + run.giantChecked) : 0;
  const opsCap = run ? run.totalOpsBudget : (safeCurrentOptions().ok ? safeCurrentOptions().options.totalOpsBudget : DEFAULT_BOOK_SIZE + DEFAULT_GIANT_STEPS);
  const covered = cumulativeKeysForRun(run);
  const timeNote = budget.timeRemainingMs !== null && run?.status === 'running'
    ? ` · Time left: ${formatDuration(budget.timeRemainingMs)}`
    : run?.maxSeconds
      ? ` · Time cap: ${formatDuration(run.maxSeconds * 1000)}`
      : '';
  const stateAttr = run ? run.status : 'idle';
  const ramDisplay = run
    ? formatBytes(estimateCompactBookBytes(run.bookBuilt) * (run.workers || 1))
    : formatBytes(budget.totalWorkerMemoryBytes);

  return `<section class="status-bar" id="mitm-status-bar" data-state="${stateAttr}" aria-live="polite">
    <div class="status-bar-top">
      <div class="status-bar-left">
        <span class="status-pulse" aria-hidden="true"></span>
        <strong id="sb-label">${esc(meta.label)}</strong>
      </div>
      <div class="status-bar-right">
        <span class="sb-pill">ELAPSED <b id="sb-elapsed">${formatDuration(currentElapsedMs())}</b></span>
        <span class="sb-pill" title="Window hard stop or wall-clock time cap">HARD STOP <b id="sb-eta">${esc(hardEtaLabel(run, budget))}</b></span>
        <span class="sb-pill" title="Full 2^k MITM cost at current multi-worker throughput">FULL 2^${budget.effectiveSpaceBits} <b id="sb-full-eta">${esc(fullSpaceEtaLabel(run, budget))}</b></span>
        <span class="sb-pill">WIN <b id="sb-pct">${totalPct.toFixed(1)}%</b></span>
      </div>
    </div>
    <div class="progress-track" role="progressbar" aria-label="MITM dual-phase window progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${totalPct.toFixed(1)}" id="sb-track">
      <div class="progress-fill-book" id="sb-fill-book" style="width:${bookPct.toFixed(2)}%"></div>
      <div class="progress-fill-meet" id="sb-fill-meet" style="width:${meetPct.toFixed(2)}%"></div>
    </div>
    <div class="status-bar-foot">
      <span id="sb-ops">Window ops: ${winOpsDone.toLocaleString('en-US')} / ${opsCap.toLocaleString('en-US')} · Total EC ops: ${totalOpsExec.toLocaleString('en-US')} · Keys proven: ${esc(formatBigIntCompact(covered))}${timeNote}</span>
      <span id="sb-rate">Rate: ${formatRate(run?.ratePerSec)} · Workers: ${run?.workers ?? (safeCurrentOptions().ok ? safeCurrentOptions().options.workers : DEFAULT_WORKERS)} · Book RAM: ~${ramDisplay}</span>
    </div>
  </section>`;
}

function integrityProofMarkup() {
  const ig = state.integrity;
  return `<div class="integrity-card" id="mm-integrity-card">
    <div>
      <strong>100% REAL SECP256K1 ARITHMETIC — ZERO SIMULATION</strong>
      <div style="margin-top:2px">Every scan runs genuine <code>@noble/curves/secp256k1</code> Jacobian adds/subs + Montgomery <code>normalizeZ</code> batch inversions inside dedicated Web Workers. Want to verify on your own CPU? Hide a fresh random 256-bit secret near the far edge of a <code>2²⁶</code> (67.1M-key) window and watch the worker recover it from <code>P_target</code> alone.</div>
    </div>
    <button class="button ghost" type="button" id="btn-integrity-proof" ${ig.running || isRunning() ? 'disabled' : ''}>${ig.running ? 'Running real proof…' : 'Run real-scan integrity proof ✓'}</button>
    ${ig.error ? `<div class="integrity-result" style="color:#ffbcb6">Proof failed: ${esc(ig.error)}</div>` : ''}
    ${ig.result ? `<div class="integrity-result">
      ✓ <strong>VERIFIED REAL RECOVERY</strong> · Window: <code>67,108,864 keys (2²⁶, 8,192×8,192)</code> · Real EC ops: <code>${ig.result.totalOps.toLocaleString('en-US')}</code> in <code>${ig.result.elapsedMs.toFixed(1)} ms</code> (<code>${Math.round(ig.result.opsPerSec).toLocaleString('en-US')} ops/s</code>) · Effective speed: <code>${formatBigIntCompact(BigInt(Math.round(ig.result.effKeysPerSec)))} keys/s</code><br>
      Target <code>P_target</code> addr: <code>${esc(ig.result.address)}</code> · Recovered <code>d₁=${esc(ig.result.d1)}</code> + <code>d₂=${esc(ig.result.d2)}</code> · Exact match to hidden secret: <code>${ig.result.exactMatch ? 'TRUE' : 'FALSE'}</code> · <code>d = ${esc(ig.result.scalarHex)}</code>
    </div>` : ''}
  </div>`;
}

function monitorsMarkup(run) {
  const budget = budgetSnapshot(run);
  const running = run?.status === 'running';
  const isMatch = run?.status === 'match';
  const isHard = run && (run.status === 'exhausted' || run.status === 'time_limit' || run.status === 'stopped');
  const winOpsDone = run ? (run.bookBuilt + run.giantChecked) : 0;
  const opsCap = run ? run.totalOpsBudget : (safeCurrentOptions().ok ? safeCurrentOptions().options.totalOpsBudget : DEFAULT_BOOK_SIZE + DEFAULT_GIANT_STEPS);
  const opsSaved = Math.max(0, opsCap - winOpsDone);
  const savedPct = opsCap > 0 ? (opsSaved / opsCap) * 100 : 100;

  let stopBadge = 'ARMED';
  let stopBadgeCls = 'emerald';
  let stopDetail = 'Active every giant step across all workers: first verified R₁ = R_target halts peer workers immediately.';
  if (running) {
    stopBadge = run.phase === 'book' ? 'BUILDING BOOK' : run.phase === 'broadcast' ? 'SYNCING' : 'WATCHING ×' + run.workers;
    stopBadgeCls = 'violet';
    stopDetail = run.phase === 'book'
      ? `Phase 1: indexing compact 64-bit fingerprints of d₁·G (${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')})…`
      : `Phase 2: checking ${run.workers} parallel slices for R₁ == P_reduced − d₂·G (lossless full 256-bit verify on hit).`;
  } else if (isMatch) {
    stopBadge = 'MATCH · HALTED';
    stopBadgeCls = 'lime';
    stopDetail = `Verified match halted all workers with ${opsSaved.toLocaleString('en-US')} ops (${savedPct.toFixed(1)}%) left in the window.`;
  } else if (isHard) {
    stopBadge = run.status === 'time_limit' ? 'TIME CAP HIT' : run.status === 'stopped' ? 'MANUAL STOP' : 'WINDOW DONE';
    stopBadgeCls = 'amber';
    stopDetail = `No match across ${formatBigIntCompact(cumulativeKeysForRun(run))} real keys (${run.windowsCompleted} full window(s)). Book stays cached for instant resume.`;
  }

  return `<div class="monitors-grid">
    <div class="monitor-card" id="mm-stopping-monitor">
      <div class="mon-head">
        <span class="mon-title">Stopping condition</span>
        <span class="mon-badge ${stopBadgeCls}" id="sm-badge">${esc(stopBadge)}</span>
      </div>
      <div class="mon-row"><span>Primary exit</span><code>R₁ = R_target → immediate halt</code></div>
      <div class="mon-row"><span>Hash table</span><code>Lossless 64-bit fp + 256-bit d·G verify</code></div>
      <div class="mon-row"><span>Window ops saved</span><b id="sm-saved">${opsSaved.toLocaleString('en-US')} (${savedPct.toFixed(1)}%)</b></div>
      <p class="mon-note" id="sm-detail">${esc(stopDetail)}</p>
    </div>
    <div class="monitor-card" id="mm-budget-monitor">
      <div class="mon-head">
        <span class="mon-title">Budget &amp; RAM tradeoff</span>
        <span class="mon-badge ${budget.advisoryLevel === 'within_budget' ? 'emerald' : 'amber'}" id="bm-badge">${esc(budget.advisoryBadge)}</span>
      </div>
      <div class="eta-compare">
        <div class="eta-cell">
          <span>HARD STOP ETA</span>
          <strong id="bm-hard-eta">${esc(hardEtaLabel(run, budget))}</strong>
          <small>Window / time cap</small>
        </div>
        <div class="eta-cell">
          <span>FULL 2^${budget.effectiveSpaceBits} MITM</span>
          <strong id="bm-full-eta">${esc(fullSpaceEtaLabel(run, budget))}</strong>
          <small>O(√N) at live rate</small>
        </div>
      </div>
      <p class="mon-note" id="bm-advisory">${esc(budget.advisoryText)}</p>
    </div>
  </div>`;
}

function phaseCardsMarkup(run) {
  const isSeq = (run?.strategy ?? state.strategy) === 'hybrid_seq_addr';
  const bookBuilt = run?.bookBuilt ?? 0;
  const bookSize = run?.bookSize ?? (safeCurrentOptions().ok ? safeCurrentOptions().options.bookSize : DEFAULT_BOOK_SIZE);
  const giantChecked = run?.giantChecked ?? 0;
  const giantSteps = run?.giantSteps ?? (safeCurrentOptions().ok ? safeCurrentOptions().options.giantSteps : DEFAULT_GIANT_STEPS);
  const bookPct = bookSize > 0 ? Math.min(100, (bookBuilt / bookSize) * 100) : 0;
  const meetPct = giantSteps > 0 ? Math.min(100, (giantChecked / giantSteps) * 100) : 0;
  const workers = run?.workers ?? (safeCurrentOptions().ok ? safeCurrentOptions().options.workers : DEFAULT_WORKERS);
  const perRam = formatBytes(estimateCompactBookBytes(bookBuilt || bookSize));
  const totalRam = formatBytes(estimateCompactBookBytes(bookBuilt || bookSize) * workers);

  const rangeObj = run?.rangeHex ?? (safeCurrentOptions().ok ? computeScalarRangeHex(safeCurrentOptions().options) : null);

  return `${rangeObj ? `<div class="range-box" id="live-range-box">
    <div class="range-box-head">
      <span>Exact 256-bit scalar interval ${run?.status === 'running' ? 'scanning now' : run ? 'last scanned' : 'configured'}</span>
      <span id="live-range-meta">${run ? `Win #${run.currentWindowIndex + 1} · ${run.direction} · ${run.activeCandidateLabel || 'primary'}` : 'Ready'}</span>
    </div>
    <div class="range-box-line"><span>MIN</span><code id="live-range-min">${esc(rangeObj.minHex)}</code></div>
    <div class="range-box-line"><span>MAX</span><code id="live-range-max">${esc(rangeObj.maxHex)}</code></div>
  </div>` : ''}
  <div class="phase-grid">
    <div class="phase-card ${run?.phase === 'book' || run?.phase === 'broadcast' ? 'active-book' : ''}" id="pc-book">
      <div class="pc-head">
        <span class="pc-tag book">PHASE 1 · COMPACT BOOK</span>
        <span class="pc-stat" id="pc-book-stat">${isSeq ? 'Skipped (O(1) RAM)' : `${bookBuilt.toLocaleString('en-US')} / ${bookSize.toLocaleString('en-US')}${run?.bookReused ? ' · HOT' : ''}`}</span>
      </div>
      <div class="mini-track"><div class="mini-fill book" id="pc-book-fill" style="width:${isSeq ? 0 : bookPct.toFixed(2)}%"></div></div>
      <div class="kv"><span>Formula</span><code>${isSeq ? 'None — sequential scan' : 'R₁ = d₁ · G  (0 ≤ d₁ < B)'}</code></div>
      <div class="kv"><span>Latest entry</span><code id="pc-book-pt">${esc(run?.lastBookHex ? formatCompactHex(run.lastBookHex, 14, 10) : '—')}</code></div>
      <div class="kv"><span>Typed-array RAM</span><code id="pc-book-ram">${isSeq ? '0 B' : `${perRam}/W · ${totalRam} total`}</code></div>
      <div class="kv"><span>Build time</span><code id="pc-book-time">${isSeq ? '—' : run?.bookReused ? '0.00 s (cached reuse!)' : run?.bookElapsedMs ? formatDuration(run.bookElapsedMs) : '—'}</code></div>
    </div>
    <div class="phase-card ${run?.phase === 'meet' && run?.status === 'running' ? 'active-meet' : ''}" id="pc-meet">
      <div class="pc-head">
        <span class="pc-tag meet">${isSeq ? 'SEQUENTIAL SWEEP' : `PHASE 2 · MEET (×${workers}W)`}</span>
        <span class="pc-stat" id="pc-meet-stat">${giantChecked.toLocaleString('en-US')} / ${giantSteps.toLocaleString('en-US')}</span>
      </div>
      <div class="mini-track"><div class="mini-fill meet" id="pc-meet-fill" style="width:${meetPct.toFixed(2)}%"></div></div>
      <div class="kv"><span>Formula</span><code>${isSeq ? 'P_i = (base + i) · G' : 'R_target = P_red − (j · S) · G'}</code></div>
      <div class="kv"><span>Latest point</span><code id="pc-meet-pt">${esc(run?.lastMeetHex ? formatCompactHex(run.lastMeetHex, 14, 10) : '—')}</code></div>
      <div class="kv"><span>Offset d₂</span><code id="pc-meet-d2">${esc(run?.lastD2 ?? '0')}</code></div>
      <div class="kv"><span>Windows done</span><code id="pc-meet-wins">${run ? `${run.windowsCompleted} (${formatBigIntCompact(cumulativeKeysForRun(run))} keys)` : '0'}</code></div>
    </div>
  </div>`;
}

function receiptMarkup(receipt, idPrefix = 'live') {
  if (!receipt) return '';
  const ok = receipt.verified;
  const s1 = receipt.steps?.match;
  const s2 = receipt.steps?.recombine;
  const s3 = receipt.steps?.verify;
  return `<div class="finishline ${ok ? 'verified' : 'warn'}" id="${idPrefix}-finishline">
    <div class="fl-head">
      <span class="fl-badge ${ok ? 'ok' : 'err'}">${ok ? '✓ 3-STEP RECEIPT VERIFIED' : receipt.status.toUpperCase()}</span>
      <span class="fl-sub">${esc(receipt.reason)}</span>
    </div>
    <ol class="fl-steps">
      <li class="fl-step ${s1?.passed ? 'pass' : 'fail'}">
        <div class="fl-step-title"><span>1. MATCH &amp; STOP</span><b>${s1?.meetConfirmed === true ? 'R₁ = R_target ✓' : s1?.meetConfirmed === false ? 'MISMATCH ✗' : 'COMPUTED'}</b></div>
        <div class="fl-step-body">${esc(s1?.detail || '')}</div>
        <div class="fl-kv"><span>R₁ = d₁·G</span><code>${esc(formatCompactHex(receipt.r1Key || '', 18, 12))}</code></div>
        ${receipt.rTargetKey ? `<div class="fl-kv"><span>P_red − d₂·G</span><code>${esc(formatCompactHex(receipt.rTargetKey, 18, 12))}</code></div>` : ''}
      </li>
      <li class="fl-step ${s2?.passed ? 'pass' : 'fail'}">
        <div class="fl-step-title"><span>2. RECOMBINE d</span><b>${esc(s2?.formula || 'd = d₁ + d₂ mod N')}</b></div>
        <div class="fl-step-body">d₁ = <code>${esc(receipt.d1)}</code> · d₂ = <code>${esc(receipt.d2)}</code> · base = <code>${esc(receipt.base)}</code>${receipt.suffix ? ` · suffix = <code>${esc(receipt.suffix.hex)}</code> (${receipt.suffix.bits}b)` : ''}</div>
        <div class="fl-kv"><span>Private key d (hex)</span><code>${esc(receipt.scalarHex)}</code></div>
        <div class="fl-kv"><span>Private key d (dec)</span><code>${esc(receipt.scalarDecimal)}</code></div>
      </li>
      <li class="fl-step ${s3?.passed ? 'pass' : s3?.skipped ? 'skip' : 'fail'}">
        <div class="fl-step-title"><span>3. VERIFY d · G = P_target</span><b>${s3?.passed ? 'CONFIRMED ✓' : s3?.skipped ? 'NO TARGET' : 'MISMATCH ✗'}</b></div>
        <div class="fl-step-body">${esc(s3?.detail || '')}</div>
        ${receipt.derivedAddress ? `<div class="fl-kv"><span>EIP-55 address</span><code>${esc(receipt.derivedAddress)}</code></div>` : ''}
        ${receipt.derivedPublicKeyCompressed ? `<div class="fl-kv"><span>Compressed pubkey</span><code>${esc(formatCompactHex(receipt.derivedPublicKeyCompressed, 20, 12))}</code></div>` : ''}
      </li>
    </ol>
    ${receipt.scalarHex ? `<div class="button-row" style="margin-top:10px">
      <button class="button ghost" type="button" data-copy="${esc(receipt.scalarHex)}">Copy hex scalar</button>
      <button class="button ghost" type="button" data-copy="${esc(receipt.scalarDecimal)}">Copy decimal scalar</button>
      ${idPrefix === 'live' ? `<button class="button ghost" type="button" data-action="open-in-verifier">Inspect in Match verifier →</button>` : ''}
    </div>` : ''}
  </div>`;
}

function postProcessingMarkup(run) {
  if (!run || run.status === 'running') return '';
  const report = run.postProcessing || buildMitmPostProcessingReport(run);
  return `<div class="postproc" id="mitm-postproc">
    <div class="postproc-head">
      <div>
        <span class="pp-code">${esc(report.stopCode)}</span>
        <h4>${esc(report.stopTitle)}</h4>
      </div>
      <span class="pp-meta">${esc(formatDuration(report.elapsedMs))} · ${formatRate(report.ratePerSec)} · ${report.workers}W</span>
    </div>
    <div class="postproc-grid">
      <div><span>Real keys proven</span><b>${esc(report.keysCoveredDisplay)}</b></div>
      <div><span>Total EC ops run</span><b>${report.totalOpsExecuted.toLocaleString('en-US')}</b></div>
      <div><span>Windows / cands</span><b>${report.windowsCompleted} / ${report.candidatesTested}</b></div>
      <div><span>Next resume offset</span><code>${esc(formatBigIntCompact(BigInt(report.checkpoint.nextResumeOffset)))}</code></div>
    </div>
    <p class="pp-note">${esc(report.nextAction)}</p>
    <div class="button-row">
      ${run.status !== 'match' ? `<button class="button primary" type="button" data-action="advance-offset" title="Set start offset to ${esc(report.checkpoint.nextResumeOffset)} (keeps Book hot!)">Advance offset →</button>` : ''}
      <button class="button ghost" type="button" data-action="export-checkpoint">Save checkpoint JSON</button>
      <button class="button ghost" type="button" data-action="export-report-json">Export report JSON</button>
      <button class="button ghost" type="button" data-action="copy-report-text">Copy summary</button>
    </div>
  </div>`;
}

function outcomeMarkup(run) {
  const monitors = monitorsMarkup(run);
  const phases = phaseCardsMarkup(run);
  if (!run) {
    return `${monitors}${phases}
    <div class="formula-note">
      <strong>v2 Real-Scan Acceleration:</strong> The Book <code>R₁ = d₁·G</code> uses a compact open-addressing <code>BigUint64Array</code> + <code>Uint32Array</code> table (~<code>4×</code> less RAM than JS <code>Map</code>) and stays <strong>cached hot</strong> inside your <code>${DETECTED_CORES}</code>-core Web Worker pool across auto-advance windows and batch candidate lists — zero Book rebuild time between consecutive windows.
    </div>`;
  }
  return `${monitors}${phases}${run.status === 'match' ? receiptMarkup(run.receipt, 'live') : ''}${postProcessingMarkup(run)}`;
}

function scannerTabMarkup(validation) {
  const busy = isRunning();
  const parsedOpts = safeCurrentOptions();
  const o = parsedOpts.ok ? parsedOpts.options : null;
  const activeStrat = MITM_STRATEGIES.find((s) => s.id === state.strategy) || MITM_STRATEGIES[0];
  const isSeq = state.strategy === 'hybrid_seq_addr';
  const curBook = Number(String(state.bookSize).replace(/[,\s_]/g, ''));
  const curGiant = Number(String(state.giantSteps).replace(/[,\s_]/g, ''));
  const curBits = Number(String(state.lastBits).replace(/[,\s_]/g, ''));
  const curMidBits = Number(String(state.middleBits).replace(/[,\s_]/g, ''));
  const curSec = state.maxSeconds.trim() === '' ? null : Number(state.maxSeconds.trim());
  const curAuto = Number(String(state.autoWindows).replace(/[,\s_]/g, ''));
  const curWorkers = Number(String(state.workers).replace(/[,\s_]/g, ''));
  const cache = poolCacheSummary();
  const rangePreview = o ? computeScalarRangeHex(o) : null;
  const batchKind = state.strategy === 'hybrid_suffix' ? 'suffix' : 'prefix';
  const showBatch = state.strategy !== 'pure_mitm';
  const batchCount = o?.batchCandidates?.length || 1;
  const workerOptions = [];
  for (let w = 1; w <= Math.min(MAX_WORKERS, Math.max(4, DETECTED_CORES)); w += 1) {
    workerOptions.push(w);
  }
  if (!workerOptions.includes(curWorkers) && curWorkers >= 1 && curWorkers <= MAX_WORKERS) {
    workerOptions.push(curWorkers);
  }

  return `<div class="grid" role="tabpanel" aria-labelledby="tab-scanner">
    <section class="panel">
      <div class="panel-head">
        <div><h3>MITM &amp; Hybrid target configuration</h3><p>Real <code>secp256k1</code> arithmetic · inputs start blank · offline.</p></div>
        <span class="panel-tag">${isSeq ? 'ADDRESS OR PUBKEY' : 'PUBKEY P_TARGET'}</span>
      </div>
      <div class="panel-body">
        <div class="strategy-grid" role="radiogroup" aria-label="Attack strategy">
          ${MITM_STRATEGIES.map((s) => `<label class="strategy-opt ${state.strategy === s.id ? 'active' : ''}">
            <input type="radio" name="mitm-strategy" value="${s.id}" ${state.strategy === s.id ? 'checked' : ''} ${busy ? 'disabled' : ''}>
            <span><b>${esc(s.shortLabel)}</b><small>${s.id === 'hybrid_low_bits' ? 'd = (prefix << k) + low' : s.id === 'hybrid_suffix' ? 'd = (high << s) + suffix' : s.id === 'hybrid_middle' ? 'prefix + [mid] + suffix' : s.id === 'pure_mitm' ? 'd = base + d₁ + j·S' : 'O(W) address-only'}</small></span>
          </label>`).join('')}
        </div>
        <div class="strategy-summary">${esc(activeStrat.summary)}</div>

        <div class="field">
          <div class="field-head">
            <label for="target-address">Ethereum address ${isSeq ? '(required if no pubkey)' : '(optional cross-check)'}</label>
            <div style="display:flex;gap:6px;flex-wrap:wrap">
              <button class="link-btn" type="button" data-action="load-synthetic" ${busy ? 'disabled' : ''}>Synthetic in-window target</button>
              <button class="link-btn" type="button" data-action="import-checkpoint" ${busy ? 'disabled' : ''}>Load checkpoint</button>
              <input type="file" id="checkpoint-file-input" accept="application/json,.json" hidden>
            </div>
          </div>
          <input id="target-address" type="text" spellcheck="false" autocomplete="off" placeholder="0x… (40 hex chars, EIP-55 checked)" value="${esc(state.addressInput)}" ${busy ? 'disabled' : ''}>
        </div>

        <div class="field">
          <label for="target-pubkey">secp256k1 public key P_target ${isSeq ? '(optional — accelerates checks)' : '(required — 0x02/0x03 or 0x04)'}</label>
          <textarea id="target-pubkey" spellcheck="false" autocomplete="off" placeholder="Paste uncompressed (0x04…, 130 hex) or compressed (0x02/0x03…, 66 hex) public key" ${busy ? 'disabled' : ''}>${esc(state.publicKeyInput)}</textarea>
        </div>

        <div class="validation-box ${validation.tone === 'idle' ? '' : validation.tone}" id="target-validation">
          <strong>${esc(validation.title)}</strong>
          <span>${esc(validation.message)}</span>
        </div>

        ${state.strategy === 'hybrid_low_bits' || state.strategy === 'hybrid_seq_addr' ? `<div class="field">
          <label for="last-bits">Lower unknown bit width k (4–256)</label>
          <input id="last-bits" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.lastBits)}" ${busy ? 'disabled' : ''}>
          <div class="preset-row">
            ${LAST_BITS_PRESETS.map((b) => `<button class="preset-pill ${curBits === b ? 'active' : ''}" type="button" data-bits-preset="${b}" ${busy ? 'disabled' : ''}>${b}b</button>`).join('')}
          </div>
        </div>
        <div class="field-row">
          <div class="field">
            <label for="upper-prefix">Fixed upper prefix (256 − k bits)</label>
            <input id="upper-prefix" type="text" spellcheck="false" autocomplete="off" placeholder="0x0" value="${esc(state.upperPrefix)}" ${busy ? 'disabled' : ''}>
          </div>
          <div class="field">
            <label for="start-offset">Start offset inside 2^k</label>
            <input id="start-offset" type="text" spellcheck="false" autocomplete="off" placeholder="0 or 0x…" value="${esc(state.startOffset)}" ${busy ? 'disabled' : ''}>
          </div>
        </div>` : ''}

        ${state.strategy === 'hybrid_suffix' ? `<div class="field-row">
          <div class="field">
            <label for="suffix-hex">Known hex suffix (e.g. 0xAAAA)</label>
            <input id="suffix-hex" type="text" spellcheck="false" autocomplete="off" placeholder="0xaaaa" value="${esc(state.suffixHex)}" ${busy ? 'disabled' : ''}>
          </div>
          <div class="field">
            <label for="start-offset">High-part start offset</label>
            <input id="start-offset" type="text" spellcheck="false" autocomplete="off" placeholder="0 or 0x…" value="${esc(state.startOffset)}" ${busy ? 'disabled' : ''}>
          </div>
        </div>` : ''}

        ${state.strategy === 'hybrid_middle' ? `<div class="field-row-3">
          <div class="field">
            <label for="upper-prefix">Known upper prefix</label>
            <input id="upper-prefix" type="text" spellcheck="false" autocomplete="off" placeholder="0x0" value="${esc(state.upperPrefix)}" ${busy ? 'disabled' : ''}>
          </div>
          <div class="field">
            <label for="middle-bits">Middle bits m</label>
            <input id="middle-bits" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.middleBits)}" ${busy ? 'disabled' : ''}>
          </div>
          <div class="field">
            <label for="suffix-hex">Known suffix hex</label>
            <input id="suffix-hex" type="text" spellcheck="false" autocomplete="off" placeholder="0xaaaa" value="${esc(state.suffixHex)}" ${busy ? 'disabled' : ''}>
          </div>
        </div>
        <div class="preset-row" style="margin:-6px 0 11px">
          ${[16, 24, 32, 40, 48, 64].map((m) => `<button class="preset-pill ${curMidBits === m ? 'active' : ''}" type="button" data-mid-preset="${m}" ${busy ? 'disabled' : ''}>mid ${m}b</button>`).join('')}
        </div>
        <div class="field">
          <label for="start-offset">Middle start offset inside 2^m</label>
          <input id="start-offset" type="text" spellcheck="false" autocomplete="off" placeholder="0 or 0x…" value="${esc(state.startOffset)}" ${busy ? 'disabled' : ''}>
        </div>` : ''}

        ${state.strategy === 'pure_mitm' ? `<div class="field">
          <label for="start-offset">Base scalar anchor (decimal or 0x hex)</label>
          <input id="start-offset" type="text" spellcheck="false" autocomplete="off" placeholder="0 or 0x…" value="${esc(state.startOffset)}" ${busy ? 'disabled' : ''}>
        </div>` : ''}

        ${showBatch ? `<details class="advanced" id="batch-details" ${state.batchOpen || state.batchList.trim() ? 'open' : ''} style="margin-bottom:13px">
          <summary>Batch candidate ${batchKind === 'suffix' ? 'suffixes' : 'prefixes'} (${batchCount} queued · max ${MAX_BATCH_CANDIDATES}, reuses 1 cached Book)</summary>
          <div class="field" style="margin-bottom:0;margin-top:8px">
            <label for="mm-batch-list">Optional comma or newline list of ${batchKind === 'suffix' ? 'hex suffixes (e.g. 0xaaaa, 0xbeef, 0xdead)' : 'upper prefixes (e.g. 0x0, 0x1, 0xdeadbeef)'}</label>
            <textarea id="mm-batch-list" rows="2" spellcheck="false" autocomplete="off" placeholder="${batchKind === 'suffix' ? 'Leave blank to use single suffix above' : 'Leave blank to use single prefix above'}" ${busy ? 'disabled' : ''}>${esc(state.batchList)}</textarea>
          </div>
        </details>` : ''}

        ${!isSeq ? `<div class="field" style="margin-bottom:8px">
          <label>Quick window presets (auto-sets B × M)</label>
          <div class="preset-window-row">
            ${WINDOW_PRESETS.map((wp) => `<button class="preset-win-btn" type="button" data-win-book="${wp.bookSize}" data-win-giant="${wp.giantSteps}" ${busy ? 'disabled' : ''}>${esc(wp.label)}</button>`).join('')}
          </div>
        </div>
        <div class="field">
          <label for="book-size">Book size B — d₁ entries (max: ${MAX_BOOK_SIZE.toLocaleString('en-US')})</label>
          <input id="book-size" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.bookSize)}" ${busy ? 'disabled' : ''}>
          <div class="preset-row">
            ${BOOK_PRESETS.map((p) => `<button class="preset-pill ${curBook === p ? 'active' : ''}" type="button" data-book-preset="${p}" ${busy ? 'disabled' : ''}>${formatPresetCount(p)}</button>`).join('')}
          </div>
        </div>` : ''}

        <div class="field">
          <label for="giant-steps">${isSeq ? `Max sequential keys (max: ${MAX_GIANT_STEPS.toLocaleString('en-US')})` : `Giant steps M — d₂ checks per window (max: ${MAX_GIANT_STEPS.toLocaleString('en-US')})`}</label>
          <input id="giant-steps" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.giantSteps)}" ${busy ? 'disabled' : ''}>
          <div class="preset-row">
            ${GIANT_PRESETS.map((p) => `<button class="preset-pill ${curGiant === p ? 'active' : ''}" type="button" data-giant-preset="${p}" ${busy ? 'disabled' : ''}>${formatPresetCount(p)}</button>`).join('')}
          </div>
        </div>

        <div class="campaign-box">
          <div class="campaign-head">
            <strong>Parallelism &amp; auto-advance campaign</strong>
            <div style="display:flex;align-items:center;gap:6px">
              <span class="cache-pill ${cache.hot ? 'hot' : ''}" id="book-cache-pill">${cache.hot ? `HOT · ${formatPresetCount(cache.bookSize)} × ${cache.count}W (${formatBytes(cache.totalBytes)})` : 'BOOK COLD'}</span>
              ${cache.hot && !busy ? `<button class="link-btn" type="button" data-action="clear-book-cache">Clear</button>` : ''}
            </div>
          </div>
          <div class="field-row">
            <div class="field" style="margin-bottom:8px">
              <label for="worker-count">CPU workers (detected: ${DETECTED_CORES})</label>
              <select id="worker-count" ${busy ? 'disabled' : ''}>
                ${workerOptions.map((w) => `<option value="${w}" ${curWorkers === w ? 'selected' : ''}>${w} worker${w > 1 ? 's' : ''}${w === DETECTED_CORES ? ' (all cores)' : ''}</option>`).join('')}
              </select>
            </div>
            <div class="field" style="margin-bottom:8px">
              <label>Sweep direction</label>
              <div class="dir-toggle">
                <button class="dir-btn ${state.direction === 'forward' ? 'active' : ''}" type="button" data-dir="forward" ${busy ? 'disabled' : ''}>Forward →</button>
                <button class="dir-btn ${state.direction === 'bidirectional' ? 'active' : ''}" type="button" data-dir="bidirectional" ${busy ? 'disabled' : ''}>Bidir ↔</button>
              </div>
            </div>
          </div>
          <div class="field" style="margin-bottom:0">
            <label for="auto-windows">Auto-advance windows (Book built once · 0 = until collision, max ${MAX_AUTO_WINDOWS})</label>
            <input id="auto-windows" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.autoWindows)}" ${busy ? 'disabled' : ''}>
            <div class="preset-row">
              ${AUTO_WINDOW_PRESETS.map((ap) => `<button class="preset-pill ${curAuto === ap.value ? 'active' : ''}" type="button" data-auto-preset="${ap.value}" ${busy ? 'disabled' : ''}>${esc(ap.label)}</button>`).join('')}
            </div>
          </div>
        </div>

        ${offsetCampaignMarkup(o)}

        <div class="window-pill-box" id="window-summary">
          <div><span>Keys / window</span><b id="ws-keys">${o ? esc(formatBigIntCompact(o.windowWidth)) : '—'}</b></div>
          <div><span>Ops / window</span><b id="ws-ops">${o ? o.totalOpsBudget.toLocaleString('en-US') : '—'}</b></div>
          <div><span>Total Book RAM</span><b id="ws-ram">${o ? `${esc(formatBytes(o.totalWorkerMemoryBytes))} (${o.workers}W)` : '—'}</b></div>
        </div>

        ${rangePreview ? `<div class="range-box" id="mm-range-box">
          <div class="range-box-head">
            <span>Exact 256-bit window #1 bounds</span>
            <span>cap ≤ ${formatBytes(MAX_TOTAL_BOOK_RAM_BYTES)}</span>
          </div>
          <div class="range-box-line"><span>FROM</span><code id="cfg-range-min">${esc(rangePreview.minHex)}</code></div>
          <div class="range-box-line"><span>TO</span><code id="cfg-range-max">${esc(rangePreview.maxHex)}</code></div>
          <div class="range-box-note" id="cfg-range-note">${esc(exactRangeNote(o))}</div>
        </div>` : ''}

        <div class="field">
          <label for="max-seconds">Optional wall-clock time budget — seconds (max: ${MAX_TIME_BUDGET_SECONDS.toLocaleString('en-US')}s)</label>
          <input id="max-seconds" type="text" inputmode="numeric" spellcheck="false" placeholder="Off (window cap only)" value="${esc(state.maxSeconds)}" ${busy ? 'disabled' : ''}>
          <div class="preset-row">
            ${TIME_BUDGET_PRESETS.map(({ seconds, label }) => {
              const active = seconds === 0 ? curSec === null : curSec === seconds;
              return `<button class="preset-pill ${active ? 'active' : ''}" type="button" data-time-preset="${seconds === 0 ? '' : seconds}" ${busy ? 'disabled' : ''}>${esc(label)}</button>`;
            }).join('')}
          </div>
        </div>

        ${state.strategy === 'pure_mitm' ? `<details class="advanced" id="advanced-stride" ${state.advancedOpen ? 'open' : ''}>
          <summary>Custom d₂ stride (default = Book size B for contiguous coverage)</summary>
          <div class="field" style="margin-bottom:0">
            <label for="stride-override">Stride S in d = base + d₁ + j · S</label>
            <input id="stride-override" type="text" spellcheck="false" placeholder="Leave blank for S = B" value="${esc(state.strideOverride)}" ${busy ? 'disabled' : ''}>
            <small>Use <code>S = B</code> for zero gaps. Setting <code>S &gt; B</code> samples sparse bands.</small>
          </div>
        </details>` : ''}

        ${state.formError || (!parsedOpts.ok ? parsedOpts.error : '') ? `<div class="notice error" role="alert" style="margin-bottom:12px"><span>!</span><span>${esc(state.formError || parsedOpts.error)}</span></div>` : ''}
        <div class="button-row">
          <button class="button primary" id="start-scan" type="button" ${busy || !validation.valid || !parsedOpts.ok ? 'disabled' : ''}>${busy ? 'Running…' : o && (o.autoWindows !== 1 || batchCount > 1) ? 'Start campaign ↗' : 'Start MITM scan ↗'}</button>
          ${busy ? `<button class="button danger" id="stop-scan" type="button" ${state.run?.stopping ? 'disabled' : ''}>${state.run?.stopping ? 'Stopping…' : 'Stop'}</button>` : ''}
          <button class="button ghost" id="reset-scan" type="button" ${busy ? 'disabled' : ''}>Reset</button>
        </div>
      </div>
    </section>

    <section class="panel" id="mitm-scanner-workspace">
      <div class="panel-head">
        <div><h3>Live Book &amp; Meet telemetry</h3><p>${state.run ? `${esc(state.run.strategyTitle)} · 2^${state.run.effectiveSpaceBits} space · ${state.run.workers} worker(s)` : 'Dual-phase compact typed-array book indexing and multi-worker giant-step sweep.'}</p></div>
        <span class="panel-tag">${isSeq ? 'SEQUENTIAL O(W)' : 'REAL MITM O(√W)'}</span>
      </div>
      <div class="panel-body">
        ${outcomeMarkup(state.run)}
      </div>
    </section>
  </div>`;
}

function verifierTabMarkup() {
  const v = state.verifier;
  return `<div class="grid" role="tabpanel" aria-labelledby="tab-verifier">
    <section class="panel">
      <div class="panel-head">
        <div><h3>MITM match verifier</h3><p>Check <code>R₁ = d₁·G == P_reduced − d₂·G</code> and verify <code>d · G = P_target</code> offline.</p></div>
        <span class="panel-tag">R₁ ?= P − d₂G</span>
      </div>
      <div class="panel-body">
        <div class="preset-row" style="margin-bottom:13px">
          <button class="preset-pill" type="button" data-action="verifier-synthetic">Load ephemeral synthetic match</button>
          <button class="preset-pill" type="button" data-action="verifier-from-run" ${state.run?.receipt ? '' : 'disabled'}>Load from last match</button>
          <button class="preset-pill" type="button" data-action="verifier-clear">Clear</button>
        </div>
        <div class="field">
          <label for="vf-pubkey">Target secp256k1 public key P_target (optional for recombine, required for d·G = P)</label>
          <textarea id="vf-pubkey" spellcheck="false" autocomplete="off" placeholder="0x04… or 0x02/0x03…">${esc(v.publicKeyHex)}</textarea>
        </div>
        <div class="field">
          <label for="vf-addr">Expected Ethereum address (optional)</label>
          <input id="vf-addr" type="text" spellcheck="false" autocomplete="off" placeholder="0x…" value="${esc(v.expectedAddress)}">
        </div>
        <div class="field-row">
          <div class="field">
            <label for="vf-d1">d₁ (Book entry)</label>
            <input id="vf-d1" type="text" spellcheck="false" autocomplete="off" placeholder="decimal or 0x…" value="${esc(v.d1)}">
          </div>
          <div class="field">
            <label for="vf-d2">d₂ (Meet offset = j · stride)</label>
            <input id="vf-d2" type="text" spellcheck="false" autocomplete="off" placeholder="decimal or 0x…" value="${esc(v.d2)}">
          </div>
        </div>
        <div class="field-row">
          <div class="field">
            <label for="vf-base">Base offset (optional)</label>
            <input id="vf-base" type="text" spellcheck="false" autocomplete="off" placeholder="0" value="${esc(v.base)}">
          </div>
          <div class="field">
            <label for="vf-suffix">Known hex suffix (optional)</label>
            <input id="vf-suffix" type="text" spellcheck="false" autocomplete="off" placeholder="e.g. 0xaaaa" value="${esc(v.suffixHex)}">
          </div>
        </div>
        ${v.error ? `<div class="notice error" role="alert" style="margin-bottom:12px"><span>!</span><span>${esc(v.error)}</span></div>` : ''}
        <button class="button primary" type="button" data-action="verifier-execute">Recombine d &amp; verify d · G = P ↗</button>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head">
        <div><h3>Algebraic verification receipt</h3><p>Independent 256-bit <code>secp256k1</code> point multiplication + EIP-55 Keccak-256 check.</p></div>
        <span class="panel-tag">3-STEP PROOF</span>
      </div>
      <div class="panel-body">
        ${v.receipt ? receiptMarkup(v.receipt, 'vf') : `<div class="empty">
          <div class="empty-icon">✓</div>
          <h3>No verification executed yet</h3>
          <p>Paste <code>d₁</code>, <code>d₂</code>, and <code>P_target</code> on the left — or click <strong>Load ephemeral synthetic match</strong> — to verify the full 3-step recombination equation.</p>
        </div>`}
      </div>
    </section>
  </div>`;
}

function complexityTabMarkup() {
  return `<section class="panel" role="tabpanel" aria-labelledby="tab-complexity">
    <div class="panel-head">
      <div><h3>Why 68.7B keys took ~12 seconds (and exact bounds)</h3><p>Baby-Step Giant-Step / MITM checks <code>B × M</code> keys using only <code>B + M</code> real elliptic-curve ops.</p></div>
      <span class="panel-tag">O(√W) REAL MATH</span>
    </div>
    <div class="panel-body">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Key-space scenario</th>
              <th>Unknown bits</th>
              <th>Brute force</th>
              <th>Pollard&rsquo;s Rho</th>
              <th>MITM (Book + Meet)</th>
              <th>MITM RAM</th>
              <th>Feasibility</th>
            </tr>
          </thead>
          <tbody>
            ${COMPLEXITY_MATRIX.map((row) => `<tr>
              <td><strong>${esc(row.scenario)}</strong></td>
              <td><code>${row.effectiveBits}b</code></td>
              <td><code>${esc(row.bruteForce)}</code></td>
              <td><code>${esc(row.rhoOps)}</code></td>
              <td><code>${esc(row.mitmOps)}</code></td>
              <td><code>${esc(row.mitmRam)}</code></td>
              <td>${esc(row.feasibility)}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
      <div class="insight-grid">
        <div class="insight-card">
          <h4>Why <code>2³⁶ = 68.7B</code> keys really finishes in ~12 s</h4>
          <p><code>262,144 × 262,144 = 68,719,476,736</code>. Because every giant step checks <code>P_red − j·B·G</code> against ALL <code>262,144</code> stored baby steps in O(1), only <code>262,144 + 262,144 = 524,288</code> real <code>secp256k1</code> point operations execute. At ~<code>42.7 K ops/s</code>, <code>524,288 ÷ 42,700 = 12.28 s</code>.</p>
        </div>
        <div class="insight-card">
          <h4>Why fixed upper prefix matters</h4>
          <p>Because <code>secp256k1</code> order <code>N</code> is prime, there is no free modular projection onto <code>d mod 2⁶⁴</code> alone. Scanning <code>hybrid_low_bits</code> with <code>upperPrefix = 0x0</code> genuinely proves no key in <code>[0x0…0000, 0x0…0fffffffff]</code> — it does <em>not</em> test arbitrary nonzero upper 192-bit prefixes.</p>
        </div>
        <div class="insight-card">
          <h4>Compact typed-array Book (4× lower RAM)</h4>
          <p>Each Book slot packs an 8-byte <code>BigUint64Array</code> affine fingerprint (<code>63</code> low bits of <code>x</code> + <code>1</code> parity bit of <code>y</code>) plus a 4-byte <code>Uint32Array</code> <code>d₁</code> index (<code>12 B/slot</code>, ~<code>24 B/entry</code> at 50% load). Duplicate fingerprints are retained losslessly and every hit undergoes full 256-bit <code>d·G = P_target</code> verification.</p>
        </div>
        <div class="insight-card">
          <h4>Cached Book + Multi-Worker Meet</h4>
          <p>Phase 1 runs once inside Worker 0; the typed arrays are distributed to peer workers and kept hot across auto-advance windows and batch prefix/suffix lists. Window #2, #3, #4… start straight in Phase 2 with <strong>0 ms</strong> rebuild overhead.</p>
        </div>
      </div>
    </div>
  </section>`;
}

function resultsTabMarkup() {
  return `<section class="panel" role="tabpanel" aria-labelledby="tab-results">
    <div class="panel-head">
      <div><h3>Session scan history</h3><p>Browser-local real scan campaigns recorded during this tab session.</p></div>
      <div class="button-row">
        ${state.history.length ? `<button class="button ghost" type="button" data-action="export-history">Export all JSON</button>
        <button class="button ghost" type="button" data-action="clear-history">Clear history</button>` : ''}
      </div>
    </div>
    <div class="panel-body">
      ${state.history.length ? `<div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Status</th>
              <th>Strategy</th>
              <th>Windows</th>
              <th>Keys proven</th>
              <th>EC ops</th>
              <th>Elapsed</th>
              <th>Rate</th>
              <th>Workers</th>
              <th>Outcome / Resume offset</th>
            </tr>
          </thead>
          <tbody>
            ${state.history.map((h) => `<tr>
              <td><code>#${h.id}</code></td>
              <td><span class="pill ${esc(h.status)}">${esc(h.postProcessing.stopCode)}</span></td>
              <td><code>${esc(h.strategy)}</code></td>
              <td><code>${h.windowsCompleted}</code></td>
              <td><code>${esc(h.postProcessing.keysCoveredDisplay)}</code></td>
              <td><code>${h.postProcessing.totalOpsExecuted.toLocaleString('en-US')}</code></td>
              <td><code>${esc(formatDuration(h.elapsedMs))}</code></td>
              <td><code>${esc(formatRate(h.ratePerSec))}</code></td>
              <td><code>${h.workers}W</code></td>
              <td>${h.status === 'match'
                ? `<code>${esc(formatCompactHex(h.scalarHex, 14, 10))}</code>`
                : `<code>next: ${esc(formatBigIntCompact(BigInt(h.postProcessing.checkpoint.nextResumeOffset)))}</code>`}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>` : `<div class="empty">
        <div class="empty-icon">Σ</div>
        <h3>No completed MITM scans yet</h3>
        <p>Run a scan or multi-window campaign in the <strong>MITM &amp; Hybrid</strong> tab to log post-processing receipts and resume offsets here.</p>
      </div>`}
    </div>
  </section>`;
}

function render() {
  const run = state.run;
  const meta = statusMeta(run);
  const budget = budgetSnapshot(run);
  const validation = currentValidation();
  const stratObj = MITM_STRATEGIES.find((s) => s.id === (run?.strategy ?? state.strategy)) || MITM_STRATEGIES[0];
  const coveredStr = formatBigIntCompact(cumulativeKeysForRun(run));

  app.innerHTML = `<header class="topbar">
    <a class="brand" href="/"><span class="brand-mark">M</span><span>SEEDLAB<small>MITM SCANNER</small></span></a>
    <nav class="nav" aria-label="Main navigation">
      <a href="/">Wallet lab</a>
      <a href="/#native-puzzle">Native scanner</a>
      <a href="/scalar-scanner.html">Scalar scanner</a>
      <a class="active" href="/mitm-scanner.html" aria-current="page">MITM scanner</a>
      <a href="/auditor.html">Security auditor</a>
      <a href="/quantum.html">Quantum lab</a>
    </nav>
    <span class="status"><i class="dot"></i>REAL SECP256K1 · ${DETECTED_CORES} CORES</span>
  </header>
  <main class="content">
    <div class="hero">
      <div>
        <span class="eyebrow">MEET-IN-THE-MIDDLE &amp; HYBRID ECDLP · SECP256K1 · V2</span>
        <h1>MITM scanner</h1>
        <p>Multi-worker browser-local <strong>Meet-in-the-Middle</strong> (<code>R₁ = d₁·G</code> compact typed-array Book vs. <code>P_target − d₂·G</code>) and <strong>Hybrid semi-known key</strong> campaigns — last <code>k</code> bits, known hex suffix, prefix+suffix middle wildcard, batch candidate lists, bidirectional sweeps, cached-Book auto-advance, and resumable JSON checkpoints.</p>
      </div>
      <span class="chip">O(√W) CACHED BOOK · MULTI-WORKER</span>
    </div>
    ${integrityProofMarkup()}
    <div class="notice">
      <span>!</span>
      <span><strong>Educational bounded workspace — honest real cryptography.</strong> Full 256-bit MITM needs <code>2¹²⁸</code> table entries (&gt;10²⁹ TB RAM), and locking a 64-bit suffix still leaves <code>2¹⁹²</code> keys. In <code>hybrid_low_bits</code>, the upper <code>256 − k</code> bits stay fixed to <code>upperPrefix</code> (default <code>0x0</code>). MITM shines when a key is genuinely bounded inside a small window (e.g. <code>2²⁴–2⁴⁴</code> keys). Zero balance checks, zero simulation, zero hardcoded targets.</span>
    </div>
    <div class="metrics">
      <div class="metric"><label>STATE</label><strong class="${meta.cls}" id="m-state">${esc(meta.code)}</strong><small id="m-state-sub">${esc(stratObj.shortLabel)} · 2^${budget.effectiveSpaceBits} space</small></div>
      <div class="metric"><label>ELAPSED TIME</label><strong class="cyan" id="m-elapsed">${formatDuration(currentElapsedMs())}</strong><small id="m-elapsed-sub">${run?.status === 'running' ? `Live clock · ${run.workers}W pool` : run ? 'Last campaign total' : 'Starts on scan'}</small></div>
      <div class="metric"><label>KEYS PROVEN</label><strong class="violet" id="m-keys">${esc(coveredStr)}</strong><small id="m-keys-sub">${run?.windowsCompleted ? `${run.windowsCompleted} full window(s) done` : `of ${esc(formatBigIntCompact(budget.windowWidth))} / win`}</small></div>
      <div class="metric"><label>THROUGHPUT</label><strong class="lime" id="m-rate">${formatRate(run?.ratePerSec)}</strong><small id="m-rate-sub">~${formatBytes(run ? estimateCompactBookBytes(run.bookBuilt) * (run.workers || 1) : budget.totalWorkerMemoryBytes)} Book RAM</small></div>
    </div>
    ${statusBarMarkup()}
    <div class="tabs" role="tablist" aria-label="MITM scanner views">
      ${TABS.map(([id, label]) => `<button class="tab-button ${state.tab === id ? 'active' : ''}" id="tab-${id}" type="button" role="tab" aria-selected="${state.tab === id}" data-mitm-tab="${id}">${label}${id === 'results' && state.history.length ? `<span class="tab-count">${state.history.length}</span>` : ''}</button>`).join('')}
    </div>
    ${state.tab === 'scanner' ? scannerTabMarkup(validation) : state.tab === 'verifier' ? verifierTabMarkup() : state.tab === 'complexity' ? complexityTabMarkup() : resultsTabMarkup()}
    <footer class="footer">
      <span>SEEDLAB MITM SCANNER V2 · REAL @NOBLE/CURVES SECP256K1</span>
      <span>100% browser-local · Independent from Native &amp; Scalar scanners</span>
    </footer>
  </main>`;
}

function setText(id, text) {
  const el = document.querySelector(`#${id}`);
  if (el) el.textContent = text;
}

function setWidth(id, pct) {
  const el = document.querySelector(`#${id}`);
  if (el) el.style.width = `${Math.max(0, Math.min(100, pct)).toFixed(3)}%`;
}

function updateValidationDom() {
  const info = currentValidation();
  const box = document.querySelector('#target-validation');
  if (box) {
    box.className = `validation-box${info.tone === 'idle' ? '' : ` ${info.tone}`}`;
    box.innerHTML = `<strong>${esc(info.title)}</strong><span>${esc(info.message)}</span>`;
  }
  const parsed = safeCurrentOptions();
  const startBtn = document.querySelector('#start-scan');
  if (startBtn) startBtn.disabled = isRunning() || !info.valid || !parsed.ok;
}

function updateIdleBudgetDom() {
  const parsed = safeCurrentOptions();
  const o = parsed.ok ? parsed.options : null;
  setText('ws-keys', o ? formatBigIntCompact(o.windowWidth) : '—');
  setText('ws-ops', o ? o.totalOpsBudget.toLocaleString('en-US') : '—');
  setText('ws-ram', o ? `${formatBytes(o.totalWorkerMemoryBytes)} (${o.workers}W)` : '—');
  if (o) {
    const r = computeScalarRangeHex(o);
    setText('cfg-range-min', r.minHex);
    setText('cfg-range-max', r.maxHex);
    setText('cfg-range-note', exactRangeNote(o));
    if (!state.run) {
      setText('live-range-min', r.minHex);
      setText('live-range-max', r.maxHex);
    }
  }
  const startBtn = document.querySelector('#start-scan');
  if (startBtn) startBtn.disabled = isRunning() || !currentValidation().valid || !parsed.ok;

  if (state.run || !o) return;
  const budget = budgetSnapshot(null);
  const timeNote = o.maxSeconds ? ` · Time cap: ${formatDuration(o.maxSeconds * 1000)}` : '';
  setText('m-keys-sub', `of ${formatBigIntCompact(o.windowWidth)} / win`);
  setText('m-rate-sub', `~${formatBytes(o.totalWorkerMemoryBytes)} Book RAM`);
  setText('sb-eta', hardEtaLabel(null, budget));
  setText('sb-full-eta', fullSpaceEtaLabel(null, budget));
  setText('sb-ops', `Window ops: 0 / ${o.totalOpsBudget.toLocaleString('en-US')} · Total EC ops: 0 · Keys proven: 0${timeNote}`);
  setText('sb-rate', `Rate: — · Workers: ${o.workers} · Book RAM: ~${formatBytes(o.totalWorkerMemoryBytes)}`);
  setText('sm-saved', `${o.totalOpsBudget.toLocaleString('en-US')} (100.0%)`);
  setText('bm-hard-eta', hardEtaLabel(null, budget));
  setText('bm-full-eta', fullSpaceEtaLabel(null, budget));
  setText('bm-advisory', budget.advisoryText);
  const bmBadge = document.querySelector('#bm-badge');
  if (bmBadge) {
    bmBadge.className = `mon-badge ${budget.advisoryLevel === 'within_budget' ? 'emerald' : 'amber'}`;
    bmBadge.textContent = budget.advisoryBadge;
  }
}

function updateLiveScanDom() {
  const run = state.run;
  if (!run) return;
  const elapsed = currentElapsedMs();
  const meta = statusMeta(run);
  const { bookPct, meetPct, totalPct } = progressWidths(run);
  const budget = budgetSnapshot(run, run.ratePerSec, elapsed);
  const winOpsDone = (run.bookBuilt || 0) + (run.giantChecked || 0);
  const opsSaved = Math.max(0, run.totalOpsBudget - winOpsDone);
  const savedPct = run.totalOpsBudget > 0 ? (opsSaved / run.totalOpsBudget) * 100 : 0;
  const covered = cumulativeKeysForRun(run);
  const timeNote = budget.timeRemainingMs !== null && run.status === 'running'
    ? ` · Time left: ${formatDuration(budget.timeRemainingMs)}`
    : run.maxSeconds ? ` · Time cap: ${formatDuration(run.maxSeconds * 1000)}` : '';
  const totalRam = formatBytes(estimateCompactBookBytes(run.bookBuilt) * (run.workers || 1));
  const perRam = formatBytes(estimateCompactBookBytes(run.bookBuilt));

  setText('m-state', meta.code);
  const mState = document.querySelector('#m-state');
  if (mState) mState.className = meta.cls;
  setText('m-elapsed', formatDuration(elapsed));
  setText('m-keys', formatBigIntCompact(covered));
  setText('m-keys-sub', run.windowsCompleted > 0 ? `${run.windowsCompleted} full window(s) done` : `of ${formatBigIntCompact(BigInt(run.windowWidth))} / win`);
  setText('m-rate', formatRate(run.ratePerSec));
  setText('m-rate-sub', `~${totalRam} Book RAM`);

  setText('sb-label', meta.label);
  setText('sb-elapsed', formatDuration(elapsed));
  setText('sb-eta', hardEtaLabel(run, budget));
  setText('sb-full-eta', fullSpaceEtaLabel(run, budget));
  setText('sb-pct', `${totalPct.toFixed(1)}%`);
  setWidth('sb-fill-book', bookPct);
  setWidth('sb-fill-meet', meetPct);
  const track = document.querySelector('#sb-track');
  if (track) track.setAttribute('aria-valuenow', totalPct.toFixed(1));
  setText('sb-ops', `Window ops: ${winOpsDone.toLocaleString('en-US')} / ${run.totalOpsBudget.toLocaleString('en-US')} · Total EC ops: ${run.totalOpsExecuted.toLocaleString('en-US')} · Keys proven: ${formatBigIntCompact(covered)}${timeNote}`);
  setText('sb-rate', `Rate: ${formatRate(run.ratePerSec)} · Workers: ${run.workers} · Book RAM: ~${totalRam}`);

  setText('sm-saved', `${opsSaved.toLocaleString('en-US')} (${savedPct.toFixed(1)}%)`);
  setText('bm-hard-eta', hardEtaLabel(run, budget));
  setText('bm-full-eta', fullSpaceEtaLabel(run, budget));
  if (run.status === 'running') {
    setText('sm-badge', run.phase === 'book' ? 'BUILDING BOOK' : run.phase === 'broadcast' ? 'SYNCING' : `WATCHING ×${run.workers}`);
    setText('sm-detail', run.phase === 'book'
      ? `Phase 1: indexing compact 64-bit fingerprints of d₁·G (${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')})…`
      : `Phase 2: checking ${run.workers} parallel slices for R₁ == P_reduced − d₂·G (lossless 256-bit verify on hit).`);
  }

  if (run.rangeHex) {
    setText('live-range-min', run.rangeHex.minHex);
    setText('live-range-max', run.rangeHex.maxHex);
    setText('live-range-meta', `Win #${run.currentWindowIndex + 1} · ${run.direction} · ${run.activeCandidateLabel || 'primary'}`);
  }

  const isSeq = run.strategy === 'hybrid_seq_addr';
  const bPct = run.bookSize > 0 ? Math.min(100, (run.bookBuilt / run.bookSize) * 100) : 0;
  const gPct = run.giantSteps > 0 ? Math.min(100, (run.giantChecked / run.giantSteps) * 100) : 0;
  setText('pc-book-stat', isSeq ? 'Skipped (O(1) RAM)' : `${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')}${run.bookReused ? ' · HOT' : ''}`);
  setWidth('pc-book-fill', isSeq ? 0 : bPct);
  if (run.lastBookHex) setText('pc-book-pt', formatCompactHex(run.lastBookHex, 14, 10));
  setText('pc-book-ram', isSeq ? '0 B' : `${perRam}/W · ${totalRam} total`);
  if (!isSeq) setText('pc-book-time', run.bookReused ? '0.00 s (cached reuse!)' : run.bookElapsedMs ? formatDuration(run.bookElapsedMs) : '—');

  setText('pc-meet-stat', `${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')}`);
  setWidth('pc-meet-fill', gPct);
  if (run.lastMeetHex) setText('pc-meet-pt', formatCompactHex(run.lastMeetHex, 14, 10));
  setText('pc-meet-d2', run.lastD2 ?? '0');
  setText('pc-meet-wins', `${run.windowsCompleted} (${formatBigIntCompact(covered)} keys)`);
  const pcBook = document.querySelector('#pc-book');
  const pcMeet = document.querySelector('#pc-meet');
  if (pcBook) pcBook.classList.toggle('active-book', run.status === 'running' && (run.phase === 'book' || run.phase === 'broadcast'));
  if (pcMeet) pcMeet.classList.toggle('active-meet', run.status === 'running' && run.phase === 'meet');
}

function finalizeRun(status, extra = {}) {
  const run = state.run;
  if (!run || run.status !== 'running') return;
  stopElapsedClock();
  activeCampaign = null;
  run.status = status;
  run.stopping = false;
  run.elapsedMs = Math.max(performance.now() - run.startedPerf, 0.01);
  Object.assign(run, extra);
  const completedKeys = BigInt(run.completedWindowsKeys || '0');
  if (status === 'exhausted') {
    run.totalKeysCovered = completedKeys.toString();
  } else {
    const partial = run.strategy === 'hybrid_seq_addr'
      ? BigInt(run.giantChecked || 0)
      : BigInt(run.bookBuilt || 0) * BigInt(run.giantChecked || 0);
    run.totalKeysCovered = (completedKeys + partial).toString();
  }
  run.ratePerSec = run.totalOpsExecuted > 0 ? (run.totalOpsExecuted * 1000) / run.elapsedMs : 0;
  run.postProcessing = buildMitmPostProcessingReport(run);
  // Manual → automatic: the form cursor always reflects the true resume point,
  // so even a manual re-start continues instead of re-scanning proven keys.
  if (status !== 'match') syncStartOffsetToCursor();
  state.history.unshift({
    id: run.id,
    status: run.status,
    strategy: run.strategy,
    workers: run.workers,
    windowsCompleted: run.windowsCompleted,
    elapsedMs: run.elapsedMs,
    ratePerSec: run.ratePerSec,
    scalarHex: run.scalarHex || null,
    postProcessing: run.postProcessing,
  });
  if (state.history.length > 50) state.history.pop();
  render();
  if (status === 'match') {
    toast('Real secp256k1 match verified! Workers halted immediately.');
  } else if (status === 'time_limit') {
    toast(`Time budget (${run.maxSeconds}s) reached — checkpoint & cached Book ready.`);
  } else if (status === 'error') {
    toast(run.message || 'Worker reported an error.', true);
  }
  // Keep auto-advancing (untouched by a match/error) until the sweep collides.
  if (status !== 'match' && status !== 'error') {
    maybeAutoAdvanceChain(status);
  }
}

function stopAllPoolWorkers() {
  for (const entry of workerPool) {
    entry.worker.postMessage({ type: 'stop' });
  }
}

function buildCandidatesList(options) {
  if (options.strategy === 'hybrid_suffix') {
    return options.batchCandidates.map((sfx) => ({
      kind: 'suffix',
      suffixHex: sfx.hex,
      label: `suffix ${sfx.hex}`,
      maxSpace: 1n << BigInt(sfx.reducedKeyBits),
    }));
  }
  if (options.strategy === 'hybrid_low_bits' || options.strategy === 'hybrid_middle' || options.strategy === 'hybrid_seq_addr') {
    return options.batchCandidates.map((pref) => ({
      kind: 'prefix',
      upperPrefix: pref.hex,
      label: `prefix ${pref.hex}`,
      maxSpace: options.maxOffsetSpace,
    }));
  }
  return [{ kind: 'anchor', label: `base 0x${options.startOffset.toString(16)}`, maxSpace: options.maxOffsetSpace }];
}

function startCampaign({ autoChained = false } = {}) {
  if (isRunning()) return;
  if (!autoChained) {
    // A restored checkpoint keeps its chain bookkeeping (and its place in a
    // fixed-N plan); a fresh operator start begins a new sweep.
    if (state.chain.pendingRestore) state.chain.pendingRestore = false;
    else resetChain();
  }
  const validation = currentValidation();
  if (!validation.valid) {
    state.formError = validation.message;
    render();
    return;
  }
  const parsed = safeCurrentOptions();
  if (!parsed.ok) {
    state.formError = parsed.error;
    render();
    return;
  }
  state.formError = '';
  const options = parsed.options;
  // With chained slices, exactly one window runs per slice and the offset chain
  // advances between slices, so every stop is an overlap-checked step. Without
  // chaining, the campaign keeps its own in-run window loop (Book built once).
  const campaignPlan = currentOffsetPlan(options);
  if (campaignPlan?.autoAdvance && campaignPlan.chainTimeSlices) options.autoWindows = 1;
  const stratObj = MITM_STRATEGIES.find((s) => s.id === options.strategy) || MITM_STRATEGIES[0];
  const publicKeyHex = validation.checked?.publicKey.uncompressedHex || '';
  const expectedAddress = validation.checked?.effectiveAddress || validation.effectiveAddress || '';
  const targetLabel = expectedAddress || formatCompactHex(publicKeyHex, 14, 10);
  const candidates = buildCandidatesList(options);

  runCounter += 1;
  const runId = runCounter;
  const startedPerf = performance.now();
  const maxDurationMs = options.maxSeconds ? options.maxSeconds * 1000 : null;
  const pool = ensureWorkerPool(options.workers);

  const initialRange = computeScalarRangeHex(options, options.startOffset);
  state.run = {
    id: runId,
    status: 'running',
    stopping: false,
    startedPerf,
    elapsedMs: 0,
    strategy: options.strategy,
    strategyTitle: stratObj.title,
    targetLabel,
    targetAddress: expectedAddress,
    targetPubKey: publicKeyHex,
    workers: options.workers,
    autoWindows: options.autoWindows,
    direction: options.direction,
    totalCandidates: candidates.length,
    currentCandidateIndex: 0,
    candidatesTested: 1,
    activeCandidateLabel: candidates[0].label,
    currentWindowIndex: 0,
    windowsCompleted: 0,
    phase: options.strategy === 'hybrid_seq_addr' ? 'meet' : 'book',
    bookBuilt: 0,
    bookSize: options.bookSize,
    bookReused: false,
    bookElapsedMs: 0,
    giantChecked: 0,
    giantSteps: options.giantSteps,
    totalOpsBudget: options.totalOpsBudget,
    completedOps: 0,
    totalOpsExecuted: 0,
    completedWindowsKeys: '0',
    totalKeysCovered: '0',
    windowWidth: options.windowWidth.toString(),
    windowSpan: options.windowSpan.toString(),
    maxOffsetSpace: options.maxOffsetSpace.toString(),
    effectiveSpaceBits: options.effectiveSpaceBits,
    maxSeconds: options.maxSeconds,
    startOffset: options.startOffset.toString(),
    currentOffset: options.startOffset.toString(),
    nextResumeOffset: options.startOffset.toString(),
    upperPrefix: options.upperPrefix.toString(),
    suffixHex: options.suffix ? options.suffix.hex : '',
    stride: options.stride.toString(),
    rangeHex: initialRange,
    ratePerSec: 0,
    lastBookHex: '',
    lastMeetHex: '',
    lastD2: '0',
    receipt: null,
    postProcessing: null,
  };

  const campaign = {
    runId,
    options,
    candidates,
    publicKeyHex,
    expectedAddress,
    maxDurationMs,
    candidateIdx: 0,
    windowStep: 0,
    halted: false,
    sliceChecked: new Array(options.workers).fill(0),
    sliceDone: 0,
    activeJobId: 0,
    pendingStopReason: null,
  };
  activeCampaign = campaign;

  const remainingMs = () => {
    if (campaign.maxDurationMs === null) return null;
    return Math.max(0, campaign.maxDurationMs - (performance.now() - state.run.startedPerf));
  };

  const launchNextWindow = () => {
    if (campaign.halted || state.run?.id !== runId || state.run.status !== 'running') return;
    if (state.run.stopping) {
      finalizeRun('stopped');
      return;
    }
    const rem = remainingMs();
    if (rem !== null && rem <= 0) {
      finalizeRun('time_limit');
      return;
    }

    // Advance to next valid (candidateIdx, windowStep)
    let cand = null;
    let offset = null;
    while (campaign.candidateIdx < campaign.candidates.length) {
      if (options.autoWindows > 0 && campaign.windowStep >= options.autoWindows) {
        campaign.candidateIdx += 1;
        campaign.windowStep = 0;
        continue;
      }
      cand = campaign.candidates[campaign.candidateIdx];
      offset = nextWindowOffset({
        centerOffset: options.startOffset,
        windowSpan: options.windowSpan,
        stepIndex: campaign.windowStep,
        direction: options.direction,
        maxSpace: cand.maxSpace,
      });
      if (offset === null) {
        campaign.candidateIdx += 1;
        campaign.windowStep = 0;
        continue;
      }
      break;
    }

    if (offset === null || !cand) {
      finalizeRun('exhausted');
      return;
    }

    const rawWinOpts = {
      strategy: options.strategy,
      bookSize: options.bookSize || DEFAULT_BOOK_SIZE,
      giantSteps: options.giantSteps,
      maxSeconds: options.maxSeconds ? String(options.maxSeconds) : '',
      lastBits: options.lastBits ?? DEFAULT_LAST_BITS,
      middleBits: options.middleBits ?? 32,
      upperPrefix: cand.kind === 'prefix' ? cand.upperPrefix : `0x${options.upperPrefix.toString(16)}`,
      suffixHex: cand.kind === 'suffix' ? cand.suffixHex : (options.suffix ? options.suffix.hex : '0xaaaa'),
      startOffset: offset.toString(),
      strideOverride: options.strategy === 'pure_mitm' ? options.stride.toString() : '',
      workers: options.workers,
      autoWindows: 1,
      direction: options.direction,
    };
    const validatedWin = validateMitmOptions(rawWinOpts);
    const rangeHex = computeScalarRangeHex(validatedWin, offset);

    state.run.phase = 'meet';
    state.run.currentCandidateIndex = campaign.candidateIdx;
    state.run.candidatesTested = Math.max(state.run.candidatesTested, campaign.candidateIdx + 1);
    state.run.activeCandidateLabel = cand.label;
    state.run.currentWindowIndex = campaign.windowStep;
    state.run.currentOffset = offset.toString();
    state.run.upperPrefix = validatedWin.upperPrefix.toString();
    state.run.suffixHex = validatedWin.suffix ? validatedWin.suffix.hex : '';
    state.run.rangeHex = rangeHex;
    state.run.giantChecked = 0;
    if (options.strategy !== 'hybrid_seq_addr') {
      state.run.bookBuilt = options.bookSize;
      // Compute next offset after this window completes
      const afterOff = nextWindowOffset({
        centerOffset: options.startOffset,
        windowSpan: options.windowSpan,
        stepIndex: campaign.windowStep + 1,
        direction: options.direction,
        maxSpace: cand.maxSpace,
      });
      state.run.nextResumeOffset = (afterOff ?? (offset + options.windowSpan)).toString();
    } else {
      state.run.nextResumeOffset = (offset + BigInt(options.giantSteps)).toString();
    }

    jobCounter += 1;
    const jobId = jobCounter;
    campaign.activeJobId = jobId;
    campaign.sliceChecked.fill(0);
    campaign.sliceDone = 0;
    campaign.pendingStopReason = null;

    const totalG = options.giantSteps;
    const wCount = pool.length;
    const baseSlice = Math.floor(totalG / wCount);
    const extra = totalG % wCount;
    let cursor = 0;
    let activeSlices = 0;

    for (let i = 0; i < wCount; i += 1) {
      const count = baseSlice + (i < extra ? 1 : 0);
      if (count <= 0) {
        campaign.sliceDone += 1;
        continue;
      }
      activeSlices += 1;
      const sliceStart = cursor;
      cursor += count;
      const entry = pool[i];
      entry.worker.onmessage = (ev) => {
        const msg = ev.data ?? {};
        if (campaign.halted || msg.runId !== runId || msg.jobId !== jobId) return;

        if (msg.type === 'progress') {
          campaign.sliceChecked[i] = msg.giantChecked || 0;
          const sumG = campaign.sliceChecked.reduce((a, b) => a + b, 0);
          state.run.giantChecked = sumG;
          state.run.totalOpsExecuted = state.run.completedOps + sumG;
          const elapsed = Math.max(performance.now() - state.run.startedPerf, 0.01);
          state.run.ratePerSec = (state.run.totalOpsExecuted * 1000) / elapsed;
          if (msg.lastMeetHex) state.run.lastMeetHex = msg.lastMeetHex;
          if (msg.lastPointHex) state.run.lastMeetHex = msg.lastPointHex;
          if (msg.lastD2) state.run.lastD2 = msg.lastD2;
          updateLiveScanDom();
          return;
        }

        if (msg.type === 'match') {
          campaign.halted = true;
          campaign.sliceChecked[i] = msg.giantChecked || 0;
          const sumG = campaign.sliceChecked.reduce((a, b) => a + b, 0);
          state.run.giantChecked = sumG;
          state.run.totalOpsExecuted = state.run.completedOps + sumG;
          stopAllPoolWorkers();
          finalizeRun('match', {
            d1: msg.d1,
            d2: msg.d2,
            scalarDecimal: msg.scalarDecimal,
            scalarHex: msg.scalarHex,
            verified: Boolean(msg.verified),
            receipt: msg.receipt,
            lastD2: msg.d2,
            lastMeetHex: msg.lastMeetHex || msg.lastPointHex || state.run.lastMeetHex,
          });
          return;
        }

        if (msg.type === 'error') {
          campaign.halted = true;
          stopAllPoolWorkers();
          finalizeRun('error', { message: msg.message || 'Worker error.' });
          return;
        }

        if (msg.type === 'exhausted' || msg.type === 'stopped' || msg.type === 'time_limit') {
          campaign.sliceChecked[i] = msg.giantChecked || 0;
          campaign.sliceDone += 1;
          if (msg.type === 'stopped') {
            campaign.pendingStopReason = 'stopped';
            stopAllPoolWorkers();
          } else if (msg.type === 'time_limit' && campaign.pendingStopReason !== 'stopped') {
            campaign.pendingStopReason = 'time_limit';
            stopAllPoolWorkers();
          }
          const sumG = campaign.sliceChecked.reduce((a, b) => a + b, 0);
          state.run.giantChecked = sumG;
          state.run.totalOpsExecuted = state.run.completedOps + sumG;

          if (campaign.sliceDone >= wCount) {
            if (campaign.pendingStopReason) {
              // Partial window halted: point resume offset to the start of this unfinished window so nothing is skipped!
              state.run.nextResumeOffset = offset.toString();
              finalizeRun(campaign.pendingStopReason);
              return;
            }
            // Full window completed!
            state.run.completedOps += sumG;
            state.run.totalOpsExecuted = state.run.completedOps;
            state.run.windowsCompleted += 1;
            const winKeys = options.strategy === 'hybrid_seq_addr'
              ? BigInt(totalG)
              : BigInt(options.bookSize) * BigInt(totalG);
            state.run.completedWindowsKeys = (BigInt(state.run.completedWindowsKeys) + winKeys).toString();
            state.run.totalKeysCovered = state.run.completedWindowsKeys;
            state.run.bookReused = options.strategy !== 'hybrid_seq_addr';
            campaign.windowStep += 1;
            updateLiveScanDom();
            launchNextWindow();
          }
        }
      };
      entry.worker.onerror = (err) => {
        if (campaign.halted) return;
        campaign.halted = true;
        stopAllPoolWorkers();
        finalizeRun('error', { message: err?.message || 'Worker crashed unexpectedly.' });
      };
      entry.worker.postMessage({
        type: 'meet_slice',
        runId,
        jobId,
        workerIndex: i,
        publicKeyHex: campaign.publicKeyHex,
        expectedAddress: campaign.expectedAddress,
        options: rawWinOpts,
        sliceStart,
        sliceCount: count,
        maxDurationMs: rem,
        chunkSize: options.strategy === 'hybrid_seq_addr' ? 512 : 1024,
        bookElapsedMs: state.run.bookElapsedMs,
        bookReused: state.run.bookReused,
      });
    }
    if (activeSlices === 0) finalizeRun('exhausted');
    updateLiveScanDom();
  };

  render();
  elapsedTimer = setInterval(() => {
    if (state.run?.status === 'running') updateLiveScanDom();
  }, 100);

  if (options.strategy === 'hybrid_seq_addr') {
    launchNextWindow();
    return;
  }

  // Phase 1: check if all workers already have the Book cached for `options.bookSize`.
  const missingPeers = pool.slice(1).filter((e) => e.bookSize !== options.bookSize);
  if (pool[0].bookSize === options.bookSize && missingPeers.length === 0) {
    state.run.bookBuilt = options.bookSize;
    state.run.bookReused = true;
    state.run.bookElapsedMs = 0;
    state.run.lastBookHex = 'cached';
    launchNextWindow();
    return;
  }

  jobCounter += 1;
  const buildJobId = jobCounter;
  const needShare = missingPeers.length > 0;
  const w0 = pool[0];
  w0.worker.onmessage = (ev) => {
    const msg = ev.data ?? {};
    if (campaign.halted || msg.runId !== runId || msg.jobId !== buildJobId) return;

    if (msg.type === 'progress') {
      state.run.bookBuilt = msg.bookBuilt || 0;
      state.run.bookElapsedMs = msg.bookElapsedMs || 0;
      state.run.totalOpsExecuted = msg.bookBuilt || 0;
      state.run.ratePerSec = msg.ratePerSec || 0;
      if (msg.lastBookHex) state.run.lastBookHex = msg.lastBookHex;
      updateLiveScanDom();
      return;
    }

    if (msg.type === 'stopped' || msg.type === 'time_limit') {
      campaign.halted = true;
      state.run.bookBuilt = msg.bookBuilt || 0;
      state.run.totalOpsExecuted = msg.bookBuilt || 0;
      finalizeRun(msg.type === 'stopped' ? 'stopped' : 'time_limit');
      return;
    }

    if (msg.type === 'error') {
      campaign.halted = true;
      finalizeRun('error', { message: msg.message || 'Book build error.' });
      return;
    }

    if (msg.type === 'book_ready') {
      w0.bookSize = options.bookSize;
      state.run.bookBuilt = options.bookSize;
      state.run.bookReused = Boolean(msg.reused);
      state.run.bookElapsedMs = msg.reused ? 0 : (msg.elapsedMs || 0);
      if (!msg.reused) {
        state.run.completedOps += options.bookSize;
        state.run.totalOpsExecuted = state.run.completedOps;
      }
      if (msg.lastBookHex) state.run.lastBookHex = msg.lastBookHex;

      if (!needShare) {
        launchNextWindow();
        return;
      }

      // Broadcast compact typed arrays to peers missing this bookSize.
      state.run.phase = 'broadcast';
      updateLiveScanDom();
      let loaded = 0;
      const keysArr = msg.keys;
      const valsArr = msg.vals;
      const infIndex = msg.infIndex;
      for (const peer of missingPeers) {
        peer.worker.onmessage = (pev) => {
          const pmsg = pev.data ?? {};
          if (campaign.halted || pmsg.runId !== runId) return;
          if (pmsg.type === 'book_loaded') {
            peer.bookSize = options.bookSize;
            loaded += 1;
            if (loaded >= missingPeers.length) {
              launchNextWindow();
            }
          } else if (pmsg.type === 'error') {
            campaign.halted = true;
            finalizeRun('error', { message: pmsg.message || 'Failed to load Book into peer worker.' });
          }
        };
        peer.worker.postMessage({
          type: 'load_book',
          runId,
          workerIndex: peer.index,
          bookSize: options.bookSize,
          keys: keysArr,
          vals: valsArr,
          infIndex,
        });
      }
    }
  };
  w0.worker.onerror = (err) => {
    if (campaign.halted) return;
    campaign.halted = true;
    finalizeRun('error', { message: err?.message || 'Book worker crashed.' });
  };
  w0.worker.postMessage({
    type: 'build_book',
    runId,
    jobId: buildJobId,
    bookSize: options.bookSize,
    maxDurationMs: remainingMs(),
    chunkSize: 1024,
    shareBook: needShare,
  });
}

function runIntegrityProof() {
  if (state.integrity.running || isRunning()) return;
  if (integrityWorker) {
    integrityWorker.terminate();
    integrityWorker = null;
  }
  // Pick a fresh random 48-bit upper prefix so the test proves recovery with nonzero upper bits.
  const rnd = new Uint32Array(2);
  globalThis.crypto.getRandomValues(rnd);
  const randPrefix = (BigInt(rnd[0]) << 16n) | BigInt(rnd[1] & 0xffff);
  const proofOpts = validateMitmOptions({
    strategy: 'hybrid_low_bits',
    lastBits: 64,
    upperPrefix: `0x${randPrefix.toString(16)}`,
    startOffset: '0',
    bookSize: 8_192,
    giantSteps: 8_192, // 2^26 = 67,108,864 real secp256k1 keys
  });
  const secret = buildSyntheticMitmTarget(proofOpts, { preferFarEdge: true });
  const expectedScalar = (randPrefix << 64n) + BigInt(secret.sampleD1) + BigInt(secret.sampleD2);

  state.integrity = { running: true, result: null, error: '' };
  render();

  const w = new Worker(new URL('./mitm-worker.js', import.meta.url), { type: 'module' });
  integrityWorker = w;
  const started = performance.now();

  w.onmessage = (ev) => {
    const msg = ev.data ?? {};
    if (msg.type === 'match') {
      const elapsedMs = Math.max(performance.now() - started, 0.01);
      const totalOps = (msg.bookBuilt || 0) + (msg.giantChecked || 0);
      const exactMatch = BigInt(msg.scalarDecimal) === expectedScalar && Boolean(msg.verified);
      w.terminate();
      integrityWorker = null;
      state.integrity = {
        running: false,
        error: '',
        result: {
          address: secret.address,
          d1: msg.d1,
          d2: msg.d2,
          scalarHex: msg.scalarHex,
          totalOps,
          elapsedMs,
          opsPerSec: (totalOps * 1000) / elapsedMs,
          effKeysPerSec: (67_108_864 * 1000) / elapsedMs,
          exactMatch,
        },
      };
      render();
      toast('Real-scan integrity proof passed! Exact 256-bit secret recovered.');
    } else if (msg.type === 'exhausted' || msg.type === 'error') {
      w.terminate();
      integrityWorker = null;
      state.integrity = {
        running: false,
        result: null,
        error: msg.message || 'Window exhausted without recovering synthetic secret.',
      };
      render();
    }
  };
  w.onerror = (err) => {
    w.terminate();
    integrityWorker = null;
    state.integrity = { running: false, result: null, error: err?.message || 'Worker error.' };
    render();
  };
  // Pass ONLY public key & address — NEVER the secret d!
  w.postMessage({
    type: 'start',
    runId: 999_001,
    publicKeyHex: secret.publicKeyHex,
    expectedAddress: secret.address,
    options: {
      strategy: 'hybrid_low_bits',
      lastBits: 64,
      upperPrefix: `0x${randPrefix.toString(16)}`,
      startOffset: '0',
      bookSize: 8_192,
      giantSteps: 8_192,
    },
  });
}

function requestStop() {
  if (!isRunning() || state.run.stopping) return;
  state.run.stopping = true;
  stopAllPoolWorkers();
  render();
}

function resetWorkspace() {
  if (isRunning()) return;
  state.run = null;
  state.formError = '';
  resetChain();
  render();
}

function applySyntheticTarget() {
  if (isRunning()) return;
  const parsed = safeCurrentOptions();
  if (!parsed.ok) {
    state.formError = parsed.error;
    render();
    return;
  }
  const sample = buildSyntheticMitmTarget(parsed.options);
  state.addressInput = sample.address;
  state.publicKeyInput = sample.publicKeyHex;
  state.formError = '';
  state.run = null;
  render();
  toast('Loaded fresh ephemeral in-window secp256k1 target (secret hidden from worker).');
}

function executeVerifier() {
  const v = state.verifier;
  try {
    const receipt = verifyMitmMatch({
      d1: v.d1,
      d2: v.d2,
      base: v.base || '0',
      suffixHex: v.suffixHex,
      publicKeyHex: v.publicKeyHex,
      expectedAddress: v.expectedAddress,
    });
    v.error = '';
    v.receipt = receipt;
  } catch (error) {
    v.error = error?.message ?? String(error);
    v.receipt = null;
  }
  render();
}

function applyCheckpoint(rawText) {
  try {
    const cp = parseCheckpoint(rawText);
    state.strategy = cp.strategy;
    state.addressInput = cp.addressInput;
    state.publicKeyInput = cp.publicKeyInput;
    state.lastBits = cp.lastBits;
    state.middleBits = cp.middleBits;
    state.upperPrefix = cp.upperPrefix;
    state.suffixHex = cp.suffixHex;
    state.batchList = cp.batchList;
    state.startOffset = cp.startOffset;
    state.bookSize = cp.bookSize;
    state.giantSteps = cp.giantSteps;
    state.strideOverride = cp.strideOverride;
    state.workers = cp.workers;
    state.autoWindows = cp.autoWindows;
    state.direction = cp.direction;
    state.maxSeconds = cp.maxSeconds;
    state.formError = '';
    state.run = null;
    const restored = readOffsetCampaignSnapshot({ autoOffset: cp.autoOffset });
    if (cp.autoOffset) {
      state.autoWindows = String(restored.autoWindows);
      state.chain = {
        chainedRuns: restored.chainedRuns,
        collisionsSeen: restored.collisionsSeen,
        lastResumeOffset: restored.resumeOffset ?? null,
        lastDecision: null,
        stopReason: restored.atEdge ? 'space_edge' : '',
        pendingRestore: true,
      };
    } else {
      resetChain();
    }
    render();
    const planNote = cp.autoOffset ? ` · auto-offset ${restored.modeLabel} (${restored.chainedRuns} chained)` : '';
    toast(`Checkpoint loaded · resuming at offset ${formatBigIntCompact(BigInt(cp.startOffset))} (${cp.cumulativeWindows} prior window(s))${planNote}.`);
    if (cp.resumeWarning) toast(cp.resumeWarning, true);
  } catch (error) {
    toast(`Invalid checkpoint: ${error?.message ?? String(error)}`, true);
  }
}

app.addEventListener('click', (event) => {
  const target = event.target.closest('button, [data-action]');
  if (!target) return;

  if (target.dataset.mitmTab) {
    state.tab = target.dataset.mitmTab;
    render();
    return;
  }
  if (target.dataset.copy !== undefined) {
    copyText(target.dataset.copy);
    return;
  }
  if (target.id === 'start-scan') {
    startCampaign();
    return;
  }
  if (target.id === 'stop-scan') {
    requestStop();
    return;
  }
  if (target.id === 'reset-scan') {
    resetWorkspace();
    return;
  }
  if (target.id === 'btn-integrity-proof') {
    runIntegrityProof();
    return;
  }
  if (target.dataset.winBook && target.dataset.winGiant && !isRunning()) {
    state.bookSize = target.dataset.winBook;
    state.giantSteps = target.dataset.winGiant;
    // Automatically reduce worker count if total Book RAM would exceed safety cap.
    const perW = estimateCompactBookBytes(Number(state.bookSize));
    const maxSafeW = Math.max(1, Math.floor(MAX_TOTAL_BOOK_RAM_BYTES / Math.max(1, perW)));
    if (Number(state.workers) > maxSafeW) {
      state.workers = String(maxSafeW);
      toast(`Adjusted workers to ${maxSafeW} to stay under ${formatBytes(MAX_TOTAL_BOOK_RAM_BYTES)} Book RAM.`);
    }
    state.formError = '';
    render();
    return;
  }
  if (target.dataset.bookPreset && !isRunning()) {
    state.bookSize = target.dataset.bookPreset;
    const perW = estimateCompactBookBytes(Number(state.bookSize));
    const maxSafeW = Math.max(1, Math.floor(MAX_TOTAL_BOOK_RAM_BYTES / Math.max(1, perW)));
    if (Number(state.workers) > maxSafeW) state.workers = String(maxSafeW);
    state.formError = '';
    render();
    return;
  }
  if (target.dataset.giantPreset && !isRunning()) {
    state.giantSteps = target.dataset.giantPreset;
    state.formError = '';
    render();
    return;
  }
  if (target.dataset.bitsPreset && !isRunning()) {
    state.lastBits = target.dataset.bitsPreset;
    state.formError = '';
    render();
    return;
  }
  if (target.dataset.midPreset && !isRunning()) {
    state.middleBits = target.dataset.midPreset;
    state.formError = '';
    render();
    return;
  }
  if (target.dataset.offsetMode !== undefined && !isRunning()) {
    state.autoWindows = target.dataset.offsetMode;
    state.formError = '';
    render();
    return;
  }
  if (target.dataset.autoPreset !== undefined && !isRunning()) {
    state.autoWindows = target.dataset.autoPreset;
    state.formError = '';
    render();
    return;
  }
  if (target.dataset.dir && !isRunning()) {
    state.direction = target.dataset.dir === 'bidirectional' ? 'bidirectional' : 'forward';
    render();
    return;
  }
  if (target.dataset.timePreset !== undefined && !isRunning()) {
    state.maxSeconds = target.dataset.timePreset;
    state.formError = '';
    render();
    return;
  }

  const action = target.dataset.action;
  if (action === 'load-synthetic') {
    applySyntheticTarget();
  } else if (action === 'clear-book-cache' && !isRunning()) {
    clearWorkerPool(true);
    render();
    toast('Cleared cached Book from worker memory.');
  } else if (action === 'import-checkpoint' && !isRunning()) {
    const input = document.querySelector('#checkpoint-file-input');
    if (input) input.click();
  } else if (action === 'export-checkpoint' && state.run) {
    const plan = currentOffsetPlan();
    const cursor = cursorForRun(state.run);
    const snapshot = currentFormSnapshot();
    snapshot.autoOffset = buildOffsetCampaignSnapshot({
      plan,
      cursor,
      chainedRuns: state.chain.chainedRuns,
      collisions: state.chain.collisionsSeen,
    });
    const cp = serializeCheckpoint(state.run, snapshot);
    downloadJson(`seedlab-mitm-checkpoint-run-${state.run.id}.json`, cp);
    toast('Saved resumable JSON checkpoint.');
  } else if (action === 'advance-offset' && state.run && !isRunning()) {
    const rep = state.run.postProcessing || buildMitmPostProcessingReport(state.run);
    const cursor = cursorForRun(state.run);
    const nextOffset = cursor?.atEdge ? null : rep.checkpoint.nextResumeOffset;
    if (!nextOffset) {
      toast('Offset sweep is already at the edge of its space — nothing left to advance into.', true);
      return;
    }
    state.startOffset = nextOffset;
    state.chain.lastResumeOffset = nextOffset;
    state.run = null;
    render();
    toast(`Offset advanced to ${formatBigIntCompact(BigInt(state.startOffset))} — cached Book stays hot!`);
  } else if (action === 'export-report-json' && state.run) {
    const rep = state.run.postProcessing || buildMitmPostProcessingReport(state.run);
    downloadJson(`seedlab-mitm-report-run-${state.run.id}.json`, rep);
    toast('Exported post-processing JSON report.');
  } else if (action === 'copy-report-text' && state.run) {
    const rep = state.run.postProcessing || buildMitmPostProcessingReport(state.run);
    copyText(formatMitmPostProcessingText(rep, state.run));
  } else if (action === 'open-in-verifier' && state.run?.receipt) {
    const r = state.run.receipt;
    state.verifier = {
      publicKeyHex: state.run.targetPubKey || r.derivedPublicKeyUncompressed || '',
      expectedAddress: state.run.targetAddress || r.derivedAddress || '',
      base: r.base || '0',
      suffixHex: r.suffix?.hex || '',
      d1: r.d1,
      d2: r.d2,
      error: '',
      receipt: r,
    };
    state.tab = 'verifier';
    render();
  } else if (action === 'verifier-synthetic') {
    const sampleOpts = validateMitmOptions({ strategy: 'hybrid_suffix', suffixHex: '0xbeef', bookSize: 256, giantSteps: 256 });
    const s = buildSyntheticMitmTarget(sampleOpts);
    state.verifier = {
      publicKeyHex: s.publicKeyHex,
      expectedAddress: s.address,
      base: s.sampleBase,
      suffixHex: s.sampleSuffixHex,
      d1: s.sampleD1,
      d2: s.sampleD2,
      error: '',
      receipt: null,
    };
    executeVerifier();
  } else if (action === 'verifier-from-run' && state.run?.receipt) {
    const r = state.run.receipt;
    state.verifier = {
      publicKeyHex: state.run.targetPubKey || '',
      expectedAddress: state.run.targetAddress || '',
      base: r.base || '0',
      suffixHex: r.suffix?.hex || '',
      d1: r.d1,
      d2: r.d2,
      error: '',
      receipt: r,
    };
    render();
  } else if (action === 'verifier-clear') {
    state.verifier = { publicKeyHex: '', expectedAddress: '', base: '0', suffixHex: '', d1: '', d2: '', error: '', receipt: null };
    render();
  } else if (action === 'verifier-execute') {
    executeVerifier();
  } else if (action === 'export-history') {
    downloadJson('seedlab-mitm-history.json', state.history);
    toast('Exported session scan history.');
  } else if (action === 'clear-history') {
    state.history = [];
    render();
  }
});

app.addEventListener('change', (event) => {
  const el = event.target;
  if (el.name === 'offset-mode' && !isRunning()) {
    state.autoWindows = el.value;
    state.formError = '';
    render();
    return;
  }
  if (el.name === 'mitm-strategy' && !isRunning()) {
    state.strategy = el.value;
    state.formError = '';
    state.run = null;
    resetChain();
    render();
    return;
  }
  if (el.id === 'worker-count' && !isRunning()) {
    state.workers = el.value;
    state.formError = '';
    render();
    return;
  }
  if (el.id === 'checkpoint-file-input' && el.files?.[0]) {
    const file = el.files[0];
    file.text().then((text) => applyCheckpoint(text)).catch(() => toast('Could not read checkpoint file.', true));
    el.value = '';
  }
});

app.addEventListener('input', (event) => {
  const el = event.target;
  const id = el.id;
  if (id === 'target-address') {
    state.addressInput = el.value;
    updateValidationDom();
  } else if (id === 'target-pubkey') {
    state.publicKeyInput = el.value;
    updateValidationDom();
  } else if (id === 'last-bits') {
    state.lastBits = el.value;
    updateIdleBudgetDom();
  } else if (id === 'middle-bits') {
    state.middleBits = el.value;
    updateIdleBudgetDom();
  } else if (id === 'upper-prefix') {
    state.upperPrefix = el.value;
    updateIdleBudgetDom();
  } else if (id === 'suffix-hex') {
    state.suffixHex = el.value;
    updateIdleBudgetDom();
  } else if (id === 'start-offset') {
    state.startOffset = el.value;
    updateIdleBudgetDom();
  } else if (id === 'mm-batch-list') {
    state.batchList = el.value;
    updateIdleBudgetDom();
  } else if (id === 'book-size') {
    state.bookSize = el.value;
    updateIdleBudgetDom();
  } else if (id === 'giant-steps') {
    state.giantSteps = el.value;
    updateIdleBudgetDom();
  } else if (id === 'auto-windows') {
    state.autoWindows = el.value;
    updateIdleBudgetDom();
  } else if (id === 'max-seconds') {
    state.maxSeconds = el.value;
    updateIdleBudgetDom();
  } else if (id === 'stride-override') {
    state.strideOverride = el.value;
    updateIdleBudgetDom();
  } else if (id === 'vf-pubkey') {
    state.verifier.publicKeyHex = el.value;
  } else if (id === 'vf-addr') {
    state.verifier.expectedAddress = el.value;
  } else if (id === 'vf-d1') {
    state.verifier.d1 = el.value;
  } else if (id === 'vf-d2') {
    state.verifier.d2 = el.value;
  } else if (id === 'vf-base') {
    state.verifier.base = el.value;
  } else if (id === 'vf-suffix') {
    state.verifier.suffixHex = el.value;
  }
});

app.addEventListener('toggle', (event) => {
  if (event.target.id === 'advanced-stride') state.advancedOpen = event.target.open;
  if (event.target.id === 'batch-details') state.batchOpen = event.target.open;
}, true);

window.addEventListener('beforeunload', () => {
  stopElapsedClock();
  clearWorkerPool(true);
  if (integrityWorker) integrityWorker.terminate();
});

render();
