import './style.css';
import {
  BOOK_PRESETS,
  COMPLEXITY_MATRIX,
  DEFAULT_BOOK_SIZE,
  DEFAULT_GIANT_STEPS,
  DEFAULT_LAST_BITS,
  GIANT_PRESETS,
  LAST_BITS_PRESETS,
  MAX_BOOK_SIZE,
  MAX_GIANT_STEPS,
  MAX_TIME_BUDGET_SECONDS,
  MITM_STRATEGIES,
  TIME_BUDGET_PRESETS,
  buildMitmPostProcessingReport,
  buildSyntheticMitmTarget,
  estimateBookMemoryBytes,
  evaluateMitmBudget,
  formatBigIntCompact,
  formatBytes,
  formatCompactHex,
  formatDuration,
  formatLongEta,
  formatMitmPostProcessingText,
  parseEthereumAddress,
  pow2Display,
  validateMitmOptions,
  validateTargetPair,
  verifyMitmMatch,
} from './mitm-core.js';

const TABS = [
  ['scanner', 'MITM & Hybrid'],
  ['verifier', 'Match verifier'],
  ['complexity', 'Complexity & strategy'],
  ['results', 'Results'],
];

const app = document.querySelector('#mitm-scanner-app');

const state = {
  tab: 'scanner',
  strategy: 'hybrid_low_bits', // 'hybrid_low_bits' | 'hybrid_suffix' | 'pure_mitm' | 'hybrid_seq_addr'
  addressInput: '',
  publicKeyInput: '',
  lastBits: String(DEFAULT_LAST_BITS),
  upperPrefix: '0x0',
  suffixHex: '0xaaaa',
  startOffset: '0',
  bookSize: String(DEFAULT_BOOK_SIZE),
  giantSteps: String(DEFAULT_GIANT_STEPS),
  strideOverride: '',
  maxSeconds: '',
  advancedOpen: false,
  formError: '',
  run: null,
  history: [],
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

let activeWorker = null;
let elapsedTimer = null;
let runCounter = 0;
let toastTimer = null;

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
  toastTimer = setTimeout(() => el.remove(), 3400);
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

function terminateWorker() {
  stopElapsedClock();
  if (activeWorker) {
    activeWorker.terminate();
    activeWorker = null;
  }
}

function formatRate(rate) {
  if (!Number.isFinite(rate) || rate <= 0) return '—';
  if (rate >= 1e6) return `${(rate / 1e6).toFixed(2)} M/s`;
  if (rate >= 1e3) return `${(rate / 1e3).toFixed(1)} K/s`;
  return `${Math.round(rate).toLocaleString('en-US')} /s`;
}

function safeCurrentOptions() {
  try {
    return {
      ok: true,
      options: validateMitmOptions({
        strategy: state.strategy,
        bookSize: state.bookSize,
        giantSteps: state.giantSteps,
        maxSeconds: state.maxSeconds,
        lastBits: state.lastBits,
        upperPrefix: state.upperPrefix,
        startOffset: state.startOffset,
        suffixHex: state.suffixHex,
        strideOverride: state.strideOverride,
      }),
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
      estimatedMemoryBytes: estimateBookMemoryBytes(run.bookSize),
      strategy: run.strategy,
    });
  }
  const parsed = safeCurrentOptions();
  if (parsed.ok) {
    const o = parsed.options;
    return evaluateMitmBudget({
      opsCompleted: 0,
      totalOpsBudget: o.totalOpsBudget,
      elapsedMs: 0,
      maxSeconds: o.maxSeconds,
      ratePerSec: 0,
      effectiveSpaceBits: o.effectiveSpaceBits,
      windowWidth: o.windowWidth,
      estimatedMemoryBytes: o.estimatedMemoryBytes,
      strategy: o.strategy,
    });
  }
  return evaluateMitmBudget({});
}

function statusMeta(run) {
  if (!run) {
    return { code: 'IDLE', cls: 'violet', label: 'Idle — configure a Hybrid or Meet-in-the-Middle window and start.' };
  }
  if (run.status === 'running') {
    if (run.stopping) {
      return { code: 'STOPPING', cls: 'amber', label: 'Stopping worker after current chunk → post-processing…' };
    }
    if (run.strategy === 'hybrid_seq_addr') {
      return { code: 'SCANNING', cls: 'cyan', label: `Sequential range scan · checking ${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')} scalars…` };
    }
    if (run.phase === 'book') {
      return { code: 'PHASE 1 · BOOK', cls: 'violet', label: `Building Book R₁ = d₁·G (${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')})…` };
    }
    return { code: 'PHASE 2 · MEET', cls: 'cyan', label: `Sweeping R_target = P − d₂·G (${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')})…` };
  }
  if (run.status === 'match') {
    const saved = Math.max(0, run.totalOpsBudget - (run.bookBuilt + run.giantChecked));
    return { code: 'MATCH FOUND', cls: 'lime', label: `Halted early — verified match R₁ = R_target (${saved.toLocaleString('en-US')} ops saved).` };
  }
  if (run.status === 'exhausted') {
    return { code: 'HARD STOP', cls: 'amber', label: `Window exhausted (${formatBigIntCompact(run.windowWidth)} keys checked) — post-processing ready.` };
  }
  if (run.status === 'time_limit') {
    return { code: 'TIME STOP', cls: 'amber', label: `Hard stop — ${run.maxSeconds}s time budget reached — post-processing ready.` };
  }
  if (run.status === 'stopped') {
    return { code: 'STOPPED', cls: 'amber', label: `Stopped manually — post-processing & resume offset ready.` };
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
    return o.maxSeconds
      ? `${o.totalOpsBudget.toLocaleString('en-US')} ops or ${formatDuration(o.maxSeconds * 1000)}`
      : `${o.totalOpsBudget.toLocaleString('en-US')} ops cap`;
  }
  if (run.status === 'running') {
    if (budget.effectiveHardStopMs === null) return 'measuring…';
    const tag = budget.bindingHardStop === 'time_budget' ? ' (time)' : '';
    return `~${formatLongEta(budget.effectiveHardStopMs)}${tag}`;
  }
  if (run.status === 'match') return 'halted early';
  if (run.status === 'exhausted') return '00:00.0 (window cap)';
  if (run.status === 'time_limit') return '00:00.0 (time cap)';
  if (run.status === 'stopped') return 'manual stop';
  return '—';
}

function fullSpaceEtaLabel(run, budget) {
  if (run && budget.fullSpaceEtaMs !== null) return formatLongEta(budget.fullSpaceEtaMs);
  return budget.effectiveSpaceBits > 40
    ? `2^${budget.effectiveSpaceBits} space`
    : pow2Display(budget.effectiveSpaceBits);
}

function keysCoveredForRun(run) {
  if (!run) return 0n;
  if (run.strategy === 'hybrid_seq_addr') return BigInt(run.giantChecked || 0);
  return BigInt(run.bookBuilt || 0) * BigInt(run.giantChecked || 0);
}

function statusBarMarkup() {
  const run = state.run;
  const meta = statusMeta(run);
  const { bookPct, meetPct, totalPct } = progressWidths(run);
  const budget = budgetSnapshot(run);
  const opsDone = run ? (run.bookBuilt + run.giantChecked) : 0;
  const opsCap = run ? run.totalOpsBudget : (safeCurrentOptions().options?.totalOpsBudget || (DEFAULT_BOOK_SIZE + DEFAULT_GIANT_STEPS));
  const covered = run ? formatBigIntCompact(keysCoveredForRun(run)) : '0';
  const totalWin = formatBigIntCompact(budget.windowWidth);
  const timeNote = run?.maxSeconds
    ? ` · Time cap: ${formatDuration(run.maxSeconds * 1000)}`
    : (!run && safeCurrentOptions().options?.maxSeconds ? ` · Time cap: ${formatDuration(safeCurrentOptions().options.maxSeconds * 1000)}` : '');

  return `<section class="status-bar" id="mitm-status-bar" data-state="${esc(run?.status || 'idle')}" aria-live="polite">
    <div class="status-bar-top">
      <div class="status-bar-left">
        <span class="status-pulse" aria-hidden="true"></span>
        <b id="sb-label">${esc(meta.label)}</b>
      </div>
      <div class="status-bar-meta">
        <span>ELAPSED <strong id="sb-elapsed">${formatDuration(currentElapsedMs())}</strong></span>
        <span>PROGRESS <strong id="sb-pct">${totalPct.toFixed(2)}%</strong></span>
        <span title="Deterministic time remaining until the Book+Meet op cap or optional wall-clock time cap halts the worker.">HARD STOP ETA <strong id="sb-eta">${esc(hardEtaLabel(run, budget))}</strong></span>
        <span title="Estimate for the full un-capped 2^k space using this strategy at current throughput.">FULL SPACE <strong id="sb-full-eta">${esc(fullSpaceEtaLabel(run, budget))}</strong></span>
        ${isRunning() ? `<button class="button danger small" id="sb-stop" type="button" ${run.stopping ? 'disabled' : ''}>${run.stopping ? 'Stopping…' : 'Stop → Post-process'}</button>` : ''}
      </div>
    </div>
    <div class="progress-track" id="sb-track" role="progressbar" aria-label="MITM dual-phase progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${totalPct.toFixed(2)}">
      <div class="progress-fill-book" id="sb-fill-book" style="width:${bookPct.toFixed(3)}%"></div>
      <div class="progress-fill-meet" id="sb-fill-meet" style="width:${meetPct.toFixed(3)}%"></div>
    </div>
    <div class="status-bar-foot">
      <span id="sb-ops">EC ops: ${opsDone.toLocaleString('en-US')} / ${opsCap.toLocaleString('en-US')} · Effective keys covered: ${esc(covered)} / ${esc(totalWin)}${esc(timeNote)}</span>
      <span id="sb-rate">Rate: ${formatRate(run?.ratePerSec)} · Book RAM: ~${esc(formatBytes(budget.estimatedMemoryBytes))}</span>
    </div>
  </section>`;
}

function stoppingStageState(run) {
  if (!run) return ['idle', 'idle', 'idle', 'idle'];
  if (run.status === 'running') {
    if (run.strategy === 'hybrid_seq_addr') return ['done', 'active', 'armed', 'pending'];
    return run.phase === 'book'
      ? ['active', 'pending', 'armed', 'pending']
      : ['done', 'active', 'armed', 'pending'];
  }
  if (run.status === 'match') return ['done', 'done', 'done', 'done'];
  if (run.status === 'exhausted' || run.status === 'time_limit' || run.status === 'stopped') {
    return [run.bookBuilt >= run.bookSize ? 'done' : 'warn', 'warn', 'idle', 'idle'];
  }
  return ['warn', 'warn', 'warn', 'warn'];
}

function monitorsMarkup(run) {
  const budget = budgetSnapshot(run);
  const stages = stoppingStageState(run);
  const opsDone = run ? (run.bookBuilt + run.giantChecked) : 0;
  const opsCap = run ? run.totalOpsBudget : (safeCurrentOptions().options?.totalOpsBudget || (DEFAULT_BOOK_SIZE + DEFAULT_GIANT_STEPS));
  const saved = Math.max(0, opsCap - opsDone);
  const savedPct = opsCap > 0 ? (saved / opsCap) * 100 : 100;

  let smBadge = 'ARMED';
  let smCls = 'emerald';
  let smText = 'Every giant step looks up R_target = P_reduced − d₂·G in the Book hash map. On the first hit, the worker halts immediately, recombines d, and verifies d · G = P_target.';
  if (run?.status === 'running') {
    smBadge = run.phase === 'book' ? 'BOOK SETUP' : 'WATCHING';
    smCls = run.phase === 'book' ? 'violet' : 'cyan';
    smText = run.phase === 'book'
      ? `Phase 1: indexing ${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')} baby-step points R₁ = d₁·G into the local Map…`
      : `Phase 2: checked ${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')} giant steps (${formatBigIntCompact(keysCoveredForRun(run))} effective keys). Will halt instantly on match.`;
  } else if (run?.status === 'match') {
    smBadge = 'HALTED EARLY';
    smCls = 'lime';
    smText = `Match R₁ = R_target hit on step ${run.giantChecked.toLocaleString('en-US')} — skipped ${saved.toLocaleString('en-US')} remaining ops (${savedPct.toFixed(1)}% saved) and verified d · G = P_target.`;
  } else if (run?.status === 'exhausted') {
    smBadge = 'HARD STOP · CAP';
    smCls = 'amber';
    smText = `Exhausted all ${opsCap.toLocaleString('en-US')} configured EC ops (${formatBigIntCompact(run.windowWidth)} keys) with no match. Hard stop transitioned cleanly to post-processing.`;
  } else if (run?.status === 'time_limit') {
    smBadge = 'HARD STOP · TIME';
    smCls = 'amber';
    smText = `Wall-clock budget (${run.maxSeconds}s) reached — skipped ${saved.toLocaleString('en-US')} ops and saved resume checkpoint below.`;
  } else if (run?.status === 'stopped') {
    smBadge = 'MANUAL STOP';
    smCls = 'amber';
    smText = `Stopped manually with ${saved.toLocaleString('en-US')} ops remaining. Resume offset saved below.`;
  }

  const bmCls = budget.advisoryLevel === 'within_budget' ? 'emerald' : 'amber';
  const speedupLabel = budget.speedupVsBruteForce >= 1.5
    ? `${Math.round(budget.speedupVsBruteForce).toLocaleString('en-US')}× vs brute-force`
    : '1× (sequential O(W))';

  return `<div class="monitors-grid">
    <article class="monitor-card" id="mm-stopping-monitor">
      <div class="monitor-head">
        <div>
          <label>STOPPING CONDITION MONITOR</label>
          <h4>Book-and-Meet early halt &amp; direct verify</h4>
        </div>
        <span class="mon-badge ${smCls}" id="sm-badge">${esc(smBadge)}</span>
      </div>
      <div class="stage-strip" aria-label="MITM stopping pipeline">
        <span class="stage ${stages[0]}"><i>1</i>Book R₁=d₁·G</span>
        <span class="stage ${stages[1]}"><i>2</i>Meet P−d₂·G</span>
        <span class="stage ${stages[2]}"><i>3</i>Halt early</span>
        <span class="stage ${stages[3]}"><i>4</i>Verify d·G=P</span>
      </div>
      <p class="monitor-text" id="sm-summary">${esc(smText)}</p>
      <div class="monitor-kpis">
        <span>Ops run <b id="sm-ops">${opsDone.toLocaleString('en-US')}</b></span>
        <span>Remaining / saved <b id="sm-saved">${saved.toLocaleString('en-US')} (${savedPct.toFixed(1)}%)</b></span>
      </div>
    </article>
    <article class="monitor-card" id="mm-budget-monitor" data-level="${esc(budget.advisoryLevel)}">
      <div class="monitor-head">
        <div>
          <label>BUDGET, RAM &amp; KEYSPACE MONITOR</label>
          <h4>Hard-stop window vs. full 2^${budget.effectiveSpaceBits} space</h4>
        </div>
        <span class="mon-badge ${bmCls}" id="bm-badge">${esc(budget.advisoryBadge)}</span>
      </div>
      <div class="eta-compare">
        <div>
          <span>Deterministic hard stop</span>
          <strong id="bm-hard-eta">${esc(hardEtaLabel(run, budget))}</strong>
          <small id="bm-hard-sub">${esc(speedupLabel)} · ~${esc(formatBytes(budget.estimatedMemoryBytes))} RAM</small>
        </div>
        <div>
          <span>Full 2^${budget.effectiveSpaceBits} space ETA</span>
          <strong id="bm-full-eta">${esc(fullSpaceEtaLabel(run, budget))}</strong>
          <small>Window: ${esc(formatBigIntCompact(budget.windowWidth))} keys</small>
        </div>
      </div>
      <p class="monitor-text" id="bm-advisory">${esc(budget.advisoryText)}</p>
    </article>
  </div>`;
}

function phaseTelemetryMarkup(run) {
  const isSeq = run.strategy === 'hybrid_seq_addr';
  const bookPct = run.bookSize > 0 ? Math.min(100, (run.bookBuilt / run.bookSize) * 100) : 100;
  const meetPct = run.giantSteps > 0 ? Math.min(100, (run.giantChecked / run.giantSteps) * 100) : 0;
  return `<div class="phase-grid">
    <article class="phase-card">
      <div class="phase-head">
        <b>Phase 1 · The “Book” (R₁ = d₁·G)</b>
        <span class="mon-badge ${isSeq ? 'emerald' : run.bookBuilt >= run.bookSize ? 'lime' : 'violet'}" id="ph-book-badge">${isSeq ? 'SKIPPED (O(1) RAM)' : `${bookPct.toFixed(1)}%`}</span>
      </div>
      <div class="mini-track"><div class="mini-fill" id="ph-book-fill" style="width:${isSeq ? 0 : bookPct.toFixed(2)}%"></div></div>
      <dl class="phase-dl">
        <div><dt>Indexed entries</dt><dd id="ph-book-count">${isSeq ? '0 (sequential)' : `${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')}`}</dd></div>
        <div><dt>Est. Map RAM</dt><dd id="ph-book-ram">${esc(formatBytes(estimateBookMemoryBytes(run.bookBuilt)))}</dd></div>
        <div><dt>Last d₁</dt><dd id="ph-book-d1">${isSeq ? '—' : esc(run.lastD1 || '0')}</dd></div>
        <div><dt>Last R₁ key</dt><dd id="ph-book-key" title="${esc(run.lastBookHex || '')}">${esc(formatCompactHex(run.lastBookHex || '—', 12, 8))}</dd></div>
      </dl>
    </article>
    <article class="phase-card">
      <div class="phase-head">
        <b>${isSeq ? 'Sequential walk (d·G)' : 'Phase 2 · Meet (P_red − d₂·G)'}</b>
        <span class="mon-badge ${run.status === 'match' ? 'lime' : 'cyan'}" id="ph-meet-badge">${meetPct.toFixed(1)}%</span>
      </div>
      <div class="mini-track"><div class="mini-fill meet" id="ph-meet-fill" style="width:${meetPct.toFixed(2)}%"></div></div>
      <dl class="phase-dl">
        <div><dt>${isSeq ? 'Keys tested' : 'Giant steps (j)'}</dt><dd id="ph-meet-count">${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')}</dd></div>
        <div><dt>Effective keys</dt><dd id="ph-meet-keys">${esc(formatBigIntCompact(keysCoveredForRun(run)))}</dd></div>
        <div><dt>${isSeq ? 'Offset i' : 'Last d₂ = j·stride'}</dt><dd id="ph-meet-d2">${esc(formatBigIntCompact(run.lastD2 || '0'))}</dd></div>
        <div><dt>Last R_target key</dt><dd id="ph-meet-key" title="${esc(run.lastMeetHex || run.lastPointHex || '')}">${esc(formatCompactHex(run.lastMeetHex || run.lastPointHex || '—', 12, 8))}</dd></div>
      </dl>
    </article>
  </div>`;
}

function matchReceiptMarkup(receipt, { context = 'live' } = {}) {
  if (!receipt) return '';
  const { match, recombine, verify } = receipt.steps;
  const badge = (ok, skipped = false) => skipped
    ? '<span class="mon-badge amber">PENDING TARGET</span>'
    : ok
      ? '<span class="mon-badge lime">PASS</span>'
      : '<span class="mon-badge red">FAIL</span>';

  return `<div class="finishline-card" id="${context === 'live' ? 'mitm-finishline' : 'verifier-receipt'}" data-status="${esc(receipt.status)}">
    <div class="finishline-head">
      <div>
        <label>ALGEBRAIC MITM FINISH LINE · 3-STEP VERIFICATION</label>
        <h4>${receipt.verified ? 'Verified match — R₁ = R_target and d · G = P_target' : receipt.status === 'mismatch' ? 'Verification mismatch — R₁ ≠ R_target or d · G ≠ P_target' : receipt.status === 'invalid' ? 'Invalid scalar (0 mod N)' : 'Scalar recombined — supply P_target or address to verify'}</h4>
      </div>
      <div class="button-row">
        ${context === 'live' ? `<button class="button small ghost" type="button" data-action="inspect-in-verifier">Inspect in verifier →</button>` : `<button class="button small" type="button" data-action="export-verifier-receipt">Export receipt JSON</button>`}
      </div>
    </div>
    <ol class="finishline-steps">
      <li class="${match.passed ? 'ok' : 'fail'}">
        <div class="fl-step-head"><b>1. MATCH &amp; STOP — Confirm R₁ = d₁·G equals R_target = P_reduced − d₂·G</b>${badge(match.passed, match.meetConfirmed === null && context !== 'live')}</div>
        <p>${esc(match.detail)}</p>
        ${receipt.r1Key ? `<div class="kv-grid">
          <div class="kv-row"><div><label>Book point R₁ = d₁·G (compressed)</label><code>${esc(receipt.r1Key)}</code></div></div>
          ${receipt.rTargetKey ? `<div class="kv-row"><div><label>Target point R_target = P_red − d₂·G (compressed)</label><code>${esc(receipt.rTargetKey)}</code></div></div>` : ''}
        </div>` : ''}
      </li>
      <li class="${recombine.passed ? 'ok' : 'fail'}">
        <div class="fl-step-head"><b>2. RECOMBINE — ${esc(recombine.formula || 'd = base + d₁ + d₂ mod N')}</b>${badge(recombine.passed)}</div>
        <p>${esc(recombine.detail)}</p>
        <div class="kv-grid">
          <div class="kv-row"><div><label>Components · base / d₁ (Book) / d₂ (Meet)${receipt.suffix ? ` / suffix (${receipt.suffix.bits}b)` : ''}</label><code>base=${esc(receipt.base)} · d₁=${esc(receipt.d1)} · d₂=${esc(receipt.d2)}${receipt.suffix ? ` · suffix=${esc(receipt.suffix.hex)}` : ''}</code></div></div>
          <div class="kv-row"><div><label>Private scalar d (decimal)</label><code>${esc(receipt.scalarDecimal)}</code></div><button class="button small ghost" type="button" data-copy="${esc(receipt.scalarDecimal)}">Copy</button></div>
          <div class="kv-row"><div><label>32-byte hex private key (sensitive — keep secret)</label><code>${esc(receipt.scalarHex)}</code></div><button class="button small ghost" type="button" data-copy="${esc(receipt.scalarHex)}">Copy</button></div>
        </div>
      </li>
      <li class="${verify.passed ? 'ok' : verify.skipped ? 'pending' : 'fail'}">
        <div class="fl-step-head"><b>3. VERIFY — Reconstruct d · G and check EIP-55 address</b>${badge(verify.passed, verify.skipped)}</div>
        <p>${esc(verify.detail)}</p>
        ${receipt.derivedAddress ? `<div class="kv-grid">
          <div class="kv-row"><div><label>Derived d · G (compressed)</label><code>${esc(receipt.derivedPublicKeyCompressed)}</code></div><button class="button small ghost" type="button" data-copy="${esc(receipt.derivedPublicKeyCompressed)}">Copy</button></div>
          <div class="kv-row"><div><label>Derived d · G (uncompressed)</label><code>${esc(receipt.derivedPublicKeyUncompressed)}</code></div><button class="button small ghost" type="button" data-copy="${esc(receipt.derivedPublicKeyUncompressed)}">Copy</button></div>
          <div class="kv-row"><div><label>Derived EIP-55 address · Keccak-256(X‖Y)[12:]</label><code>${esc(receipt.derivedAddress)}</code></div><button class="button small ghost" type="button" data-copy="${esc(receipt.derivedAddress)}">Copy</button></div>
        </div>` : ''}
      </li>
    </ol>
  </div>`;
}

function postProcessingMarkup(run) {
  if (!run || run.status === 'running') return '';
  const report = run.postProcessing || buildMitmPostProcessingReport(run);
  const tone = run.status === 'match' ? 'lime' : run.status === 'error' ? 'red' : 'amber';
  const canAdvance = run.status === 'exhausted' || run.status === 'time_limit' || run.status === 'stopped';
  return `<section class="postproc-panel" id="mitm-postproc" data-tone="${tone}">
    <div class="postproc-head">
      <div>
        <label>AUTOMATIC POST-PROCESSING · ${esc(report.stopCode)}</label>
        <h4>${esc(report.stopTitle)}</h4>
      </div>
      <div class="button-row">
        ${canAdvance ? `<button class="button small primary" type="button" data-action="advance-offset" data-next-offset="${esc(report.checkpoint.nextResumeOffset)}">Advance offset →</button>` : ''}
        <button class="button small" type="button" data-action="export-postproc">Export post-processing JSON</button>
        <button class="button small ghost" type="button" data-action="copy-postproc">Copy summary</button>
      </div>
    </div>
    <p class="postproc-detail">${esc(report.nextAction)}</p>
    <div class="postproc-grid">
      <div><span>Halt mode</span><strong>${report.haltedEarly ? 'Early halt (ops saved)' : 'Full window cap'}</strong></div>
      <div><span>Book entries built</span><strong>${report.bookBuilt.toLocaleString('en-US')} / ${report.bookSize.toLocaleString('en-US')} (${esc(report.estimatedBookRam)})</strong></div>
      <div><span>Giant steps checked</span><strong>${report.giantChecked.toLocaleString('en-US')} / ${report.giantSteps.toLocaleString('en-US')}</strong></div>
      <div><span>EC ops saved</span><strong>${report.opsSaved.toLocaleString('en-US')} (${report.budgetSavedPercent.toFixed(1)}%)</strong></div>
      <div><span>Effective keys covered</span><strong>${esc(report.keysCoveredDisplay)} / ${esc(report.windowWidthDisplay)}</strong></div>
      <div><span>Effective keyspace</span><strong>2^${report.effectiveSpaceBits}</strong></div>
      <div><span>Book setup time</span><strong>${formatDuration(report.bookElapsedMs)}</strong></div>
      <div><span>Throughput</span><strong>${formatRate(report.ratePerSec)}</strong></div>
    </div>
    <div class="postproc-checkpoint">
      <span>Checkpoint · start <code>${esc(formatBigIntCompact(report.checkpoint.startOffset))}</code> · next resume offset <code>${esc(report.checkpoint.nextResumeOffset)}</code>${report.checkpoint.suffixHex ? ` · suffix <code>${esc(report.checkpoint.suffixHex)}</code>` : ''}</span>
      <span>stride <code>${esc(report.checkpoint.stride)}</code></span>
    </div>
  </section>`;
}

function outcomeMarkup(run) {
  if (!run) {
    return `${monitorsMarkup(null)}
    <div class="empty">
      <div>
        <div class="empty-icon">M</div>
        <h3>Ready for Meet-in-the-Middle &amp; Hybrid search</h3>
        <p>Paste a secp256k1 public key (and optional Ethereum address) on the left, choose <strong>Hybrid · Last 64 bits</strong>, <strong>Known suffix</strong>, or <strong>Pure MITM</strong> — or click <strong>Synthetic in-window target</strong> to verify a real <code>d = d₁ + d₂</code> collision live in milliseconds.</p>
      </div>
    </div>`;
  }

  let banner = '';
  if (run.status === 'running') {
    banner = `<div class="outcome-banner">
      <div>
        <label>ACTIVE WEB WORKER · ${esc(run.strategyTitle.toUpperCase())}</label>
        <strong>${run.stopping ? 'Stopping after current chunk → post-processing…' : run.phase === 'book' ? 'Phase 1: building baby-step Book R₁ = d₁·G…' : 'Phase 2: meeting target via R_target = P_reduced − d₂·G…'}</strong>
        <p>Target: <code>${esc(run.targetLabel)}</code> · Window: ${esc(formatBigIntCompact(run.windowWidth))} keys · Auto-halts instantly on first match.</p>
      </div>
      <span class="panel-tag">${run.phase === 'book' ? 'PHASE 1 · BOOK' : 'PHASE 2 · MEET'}</span>
    </div>`;
  } else if (run.status === 'match') {
    const saved = Math.max(0, run.totalOpsBudget - (run.bookBuilt + run.giantChecked));
    banner = `<div class="outcome-banner match">
      <div>
        <label>VERIFIED MITM MATCH · EARLY HALT → d × G = P</label>
        <strong>Solved in ${formatDuration(run.elapsedMs)} (${(run.bookBuilt + run.giantChecked).toLocaleString('en-US')} EC ops across ${esc(formatBigIntCompact(keysCoveredForRun(run)))} keys)</strong>
        <p>Matched <code>d₁ = ${esc(run.d1)}</code> + <code>d₂ = ${esc(run.d2)}</code> · Skipped ${saved.toLocaleString('en-US')} remaining ops.</p>
      </div>
      <button class="button small" type="button" data-action="export-current">Export JSON</button>
    </div>
    ${matchReceiptMarkup(run.receipt, { context: 'live' })}`;
  } else if (run.status === 'exhausted') {
    banner = `<div class="outcome-banner warn">
      <div>
        <label>HARD STOP · WINDOW EXHAUSTED · POST-PROCESSING READY</label>
        <strong>No match in ${esc(formatBigIntCompact(run.windowWidth))} keys (${run.totalOpsBudget.toLocaleString('en-US')} EC ops)</strong>
        <p>Elapsed ${formatDuration(run.elapsedMs)} at ${formatRate(run.ratePerSec)}. No placeholder key is returned — advance the offset below to check the next window.</p>
      </div>
      <button class="button small" type="button" data-action="export-current">Export JSON</button>
    </div>`;
  } else if (run.status === 'time_limit') {
    banner = `<div class="outcome-banner warn">
      <div>
        <label>HARD STOP · WALL-CLOCK TIME BUDGET REACHED</label>
        <strong>Stopped at ${run.maxSeconds}s (${esc(formatBigIntCompact(keysCoveredForRun(run)))} effective keys covered)</strong>
        <p>Elapsed ${formatDuration(run.elapsedMs)} at ${formatRate(run.ratePerSec)}. Checkpoint &amp; next resume offset recorded below.</p>
      </div>
      <button class="button small" type="button" data-action="export-current">Export JSON</button>
    </div>`;
  } else if (run.status === 'stopped') {
    banner = `<div class="outcome-banner warn">
      <div>
        <label>MANUAL STOP · POST-PROCESSING READY</label>
        <strong>Stopped after ${(run.bookBuilt + run.giantChecked).toLocaleString('en-US')} / ${run.totalOpsBudget.toLocaleString('en-US')} EC ops</strong>
        <p>Elapsed ${formatDuration(run.elapsedMs)} · Effective keys checked: ${esc(formatBigIntCompact(keysCoveredForRun(run)))}.</p>
      </div>
      <button class="button small" type="button" data-action="export-current">Export JSON</button>
    </div>`;
  } else if (run.status === 'error') {
    banner = `<div class="outcome-banner error">
      <div>
        <label>WORKER ERROR</label>
        <strong>Scan halted</strong>
        <p>${esc(run.message)}</p>
      </div>
    </div>`;
  }

  return `${banner}${monitorsMarkup(run)}${postProcessingMarkup(run)}${phaseTelemetryMarkup(run)}
    <div class="formula-note">
      <strong>Strided MITM invariant:</strong> Naive <code>d = d₁ + d₂</code> with <code>d₁, d₂ ∈ [0, B)</code> only spans <code>[0, 2B)</code> redundantly. Stepping <code>d₂ = j · B</code> spans the full <code>B × M</code> interval with zero overlap in <code>B + M</code> point ops. For known hex suffixes (<code>s</code> bits), <code>P_red = (2ˢ)⁻¹ · (P_target − suffix·G) mod N</code> directly shrinks the effective key space by <code>2ˢ</code>.
    </div>`;
}

function scannerTabMarkup(validation) {
  const busy = isRunning();
  const activeStrat = MITM_STRATEGIES.find((s) => s.id === state.strategy) || MITM_STRATEGIES[0];
  const parsedOpts = safeCurrentOptions();
  const o = parsedOpts.ok ? parsedOpts.options : null;
  const isSeq = state.strategy === 'hybrid_seq_addr';
  const curBook = Number(String(state.bookSize).replace(/[,\s_]/g, ''));
  const curGiant = Number(String(state.giantSteps).replace(/[,\s_]/g, ''));
  const curBits = Number(String(state.lastBits).replace(/[,\s_]/g, ''));
  const curSecStr = String(state.maxSeconds ?? '').trim().replace(/[,\s_]/g, '');
  const curSec = curSecStr && curSecStr !== '0' ? Number(curSecStr) : null;

  let strategyFields = '';
  if (state.strategy === 'hybrid_low_bits' || state.strategy === 'hybrid_seq_addr') {
    strategyFields = `<div class="field">
        <label for="last-bits">Unknown low-bit tail width k (default: 64 bits → tests d mod 2⁶⁴)</label>
        <input id="last-bits" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.lastBits)}" ${busy ? 'disabled' : ''}>
        <div class="preset-row">
          ${LAST_BITS_PRESETS.map((b) => `<button class="preset-pill ${curBits === b ? 'active' : ''}" type="button" data-bits-preset="${b}" ${busy ? 'disabled' : ''}>${b}-bit</button>`).join('')}
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="upper-prefix">Assumed upper prefix (${Math.max(0, 256 - (Number.isFinite(curBits) ? curBits : 64))}b)</label>
          <input id="upper-prefix" type="text" spellcheck="false" autocomplete="off" placeholder="0x0" value="${esc(state.upperPrefix)}" ${busy ? 'disabled' : ''}>
          <small>Upper bits shifted by <code>2^k</code>.</small>
        </div>
        <div class="field">
          <label for="start-offset">Window start offset</label>
          <input id="start-offset" type="text" spellcheck="false" autocomplete="off" placeholder="0 or 0x…" value="${esc(state.startOffset)}" ${busy ? 'disabled' : ''}>
          <small>Starting low scalar inside <code>[0, 2^k)</code>.</small>
        </div>
      </div>`;
  } else if (state.strategy === 'hybrid_suffix') {
    strategyFields = `<div class="field-row">
        <div class="field">
          <label for="suffix-hex">Known hex suffix (e.g. 0xAAAA)</label>
          <input id="suffix-hex" type="text" spellcheck="false" autocomplete="off" placeholder="0xaaaa" value="${esc(state.suffixHex)}" ${busy ? 'disabled' : ''}>
          <small>Reduces keyspace from <code>2²⁵⁶</code> to <code>2^(256−4·len)</code>.</small>
        </div>
        <div class="field">
          <label for="start-offset">High-part start offset</label>
          <input id="start-offset" type="text" spellcheck="false" autocomplete="off" placeholder="0 or 0x…" value="${esc(state.startOffset)}" ${busy ? 'disabled' : ''}>
          <small>Starting index for <code>high = d >> s</code>.</small>
        </div>
      </div>`;
  } else {
    strategyFields = `<div class="field">
        <label for="start-offset">Base anchor scalar (decimal or 0x…)</label>
        <input id="start-offset" type="text" spellcheck="false" autocomplete="off" placeholder="0" value="${esc(state.startOffset)}" ${busy ? 'disabled' : ''}>
        <small>Searches <code>d = base + d₁ + j · stride</code> across the full secp256k1 group.</small>
      </div>`;
  }

  return `<div class="grid" role="tabpanel" aria-labelledby="tab-scanner">
    <section class="panel" id="mitm-scanner-controls">
      <div class="panel-head">
        <div><h3>Target &amp; strategy setup</h3><p>Browser-local Web Worker · inputs start blank.</p></div>
        <button class="link-btn" type="button" data-action="generate-synthetic" ${busy ? 'disabled' : ''}>Synthetic in-window target</button>
      </div>
      <div class="panel-body">
        <div class="strategy-grid" role="radiogroup" aria-label="MITM attack strategy">
          ${MITM_STRATEGIES.map((s) => `<label class="strategy-opt ${state.strategy === s.id ? 'active' : ''}">
            <input type="radio" name="mitm-strategy" value="${esc(s.id)}" ${state.strategy === s.id ? 'checked' : ''} ${busy ? 'disabled' : ''}>
            <span><b>${esc(s.shortLabel)}</b><small>${s.id === 'hybrid_low_bits' ? 'd mod 2⁶⁴ window' : s.id === 'hybrid_suffix' ? 'Ends in 0xAAAA…' : s.id === 'pure_mitm' ? 'Book + Meet split' : 'Address-only O(W)'}</small></span>
          </label>`).join('')}
        </div>
        <div class="strategy-summary">${esc(activeStrat.summary)}</div>
        <div class="field">
          <div class="field-head">
            <label for="target-address">Ethereum address ${isSeq ? '' : '(optional)'}</label>
            <button class="link-btn" type="button" data-action="derive-address" ${busy ? 'disabled' : ''}>Derive from pubkey</button>
          </div>
          <input id="target-address" type="text" spellcheck="false" autocomplete="off" placeholder="0x…" value="${esc(state.addressInput)}" ${busy ? 'disabled' : ''}>
        </div>
        <div class="field">
          <label for="target-pubkey">secp256k1 public key P_target ${isSeq ? '(optional)' : ''}</label>
          <textarea id="target-pubkey" spellcheck="false" autocomplete="off" placeholder="0x04… (65-byte uncompressed) or 0x02/0x03… (33-byte compressed)" ${busy ? 'disabled' : ''}>${esc(state.publicKeyInput)}</textarea>
        </div>
        <div class="validation-box${validation.tone === 'idle' ? '' : ` ${validation.tone}`}" id="target-validation" role="status" aria-live="polite">
          <strong>${esc(validation.title)}</strong>
          <span>${esc(validation.message)}</span>
        </div>
        ${strategyFields}
        ${!isSeq ? `<div class="field">
          <label for="book-size">Book size B — d₁ entries (max: ${MAX_BOOK_SIZE.toLocaleString('en-US')})</label>
          <input id="book-size" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.bookSize)}" ${busy ? 'disabled' : ''}>
          <div class="preset-row">
            ${BOOK_PRESETS.map((p) => `<button class="preset-pill ${curBook === p ? 'active' : ''}" type="button" data-book-preset="${p}" ${busy ? 'disabled' : ''}>${p >= 1024 ? `${p / 1024}K` : p}</button>`).join('')}
          </div>
        </div>` : ''}
        <div class="field">
          <label for="giant-steps">${isSeq ? `Max sequential keys (max: ${MAX_GIANT_STEPS.toLocaleString('en-US')})` : `Giant steps M — d₂ checks (max: ${MAX_GIANT_STEPS.toLocaleString('en-US')})`}</label>
          <input id="giant-steps" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.giantSteps)}" ${busy ? 'disabled' : ''}>
          <div class="preset-row">
            ${GIANT_PRESETS.map((p) => `<button class="preset-pill ${curGiant === p ? 'active' : ''}" type="button" data-giant-preset="${p}" ${busy ? 'disabled' : ''}>${p >= 1024 ? `${p / 1024}K` : p}</button>`).join('')}
          </div>
        </div>
        <div class="window-pill-box" id="window-summary">
          <div><span>Keys covered</span><b id="ws-keys">${o ? esc(formatBigIntCompact(o.windowWidth)) : '—'}</b></div>
          <div><span>Max EC ops</span><b id="ws-ops">${o ? o.totalOpsBudget.toLocaleString('en-US') : '—'}</b></div>
          <div><span>Est. Book RAM</span><b id="ws-ram">${o ? esc(formatBytes(o.estimatedMemoryBytes)) : '—'}</b></div>
        </div>
        <div class="field">
          <label for="max-seconds">Optional time budget — seconds (max: ${MAX_TIME_BUDGET_SECONDS.toLocaleString('en-US')}s)</label>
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
          <button class="button primary" id="start-scan" type="button" ${busy || !validation.valid || !parsedOpts.ok ? 'disabled' : ''}>${busy ? 'Running…' : 'Start MITM scan ↗'}</button>
          ${busy ? `<button class="button danger" id="stop-scan" type="button" ${state.run?.stopping ? 'disabled' : ''}>${state.run?.stopping ? 'Stopping…' : 'Stop'}</button>` : ''}
          <button class="button ghost" id="reset-scan" type="button" ${busy ? 'disabled' : ''}>Reset</button>
        </div>
      </div>
    </section>
    <section class="panel" id="mitm-scanner-workspace">
      <div class="panel-head">
        <div><h3>Live Book &amp; Meet telemetry</h3><p>${state.run ? `${esc(state.run.strategyTitle)} · 2^${state.run.effectiveSpaceBits} target space` : 'Dual-phase baby-step book indexing and giant-step target subtraction.'}</p></div>
        <span class="panel-tag">${isSeq ? 'SEQUENTIAL O(W)' : 'MITM O(√W)'}</span>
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
        <div><h3>Algebraic verification receipt</h3><p>Point subtraction proof + independent EIP-55 Keccak-256 reconstruction.</p></div>
        <span class="panel-tag">${v.receipt ? esc(v.receipt.status.toUpperCase()) : 'READY'}</span>
      </div>
      <div class="panel-body">
        ${v.receipt ? matchReceiptMarkup(v.receipt, { context: 'verifier' }) : `<div class="empty">
          <div>
            <div class="empty-icon">✓</div>
            <h3>Ready to verify a Meet-in-the-Middle match</h3>
            <p>Click <strong>Load ephemeral synthetic match</strong> to test a fresh 256-bit secp256k1 <code>d = d₁ + d₂</code> pair end to end, or paste your own <code>(d₁, d₂)</code> coefficients on the left.</p>
          </div>
        </div>`}
      </div>
    </section>
  </div>`;
}

function complexityTabMarkup() {
  return `<section class="panel" id="mitm-complexity" role="tabpanel" aria-labelledby="tab-complexity">
    <div class="panel-head">
      <div><h3>MITM vs. Pollard’s Rho vs. Hybrid keyspace reductions</h3><p>Why pure 256-bit MITM is RAM-bound and how semi-known bits change the math.</p></div>
      <span class="panel-tag">EC COMPLEXITY</span>
    </div>
    <div class="panel-body">
      <div class="table-wrap">
        <table>
          <thead><tr><th>Scenario</th><th>Unknown bits</th><th>Brute-force</th><th>Pollard’s Rho</th><th>MITM (Book + Meet)</th><th>MITM RAM</th><th>Honest feasibility</th></tr></thead>
          <tbody>
            ${COMPLEXITY_MATRIX.map((row) => `<tr>
              <td><strong>${esc(row.scenario)}</strong></td>
              <td class="mono">${row.effectiveBits}-bit</td>
              <td class="mono">${esc(row.bruteForce)}</td>
              <td class="mono">${esc(row.rhoOps)}</td>
              <td class="mono">${esc(row.mitmOps)}</td>
              <td class="mono">${esc(row.mitmRam)}</td>
              <td>${esc(row.feasibility)}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
      <div class="insight-grid">
        <article class="insight-card">
          <h4>1. Why naive <code>d = d₁ + d₂</code> must use a stride</h4>
          <p>If both <code>d₁</code> and <code>d₂</code> run <code>0..B−1</code> with stride 1, their sum only covers <code>[0, 2B−2]</code> with <code>B²</code> redundant duplicates. Using <code>d = base + d₁ + j · B</code> (Baby-Step Giant-Step) covers the full <code>B × M</code> interval with zero collisions in <code>B + M</code> group ops.</p>
        </article>
        <article class="insight-card">
          <h4>2. Exact math behind known hex suffixes</h4>
          <p>Knowing a key ends in an <code>s</code>-bit hex suffix means <code>d = high · 2ˢ + suffix</code>. We compute <code>P_red = (2ˢ)⁻¹ · (P_target − suffix · G) (mod N)</code>. Since secp256k1 order <code>N</code> is prime and odd, <code>2ˢ</code> always has an exact modular inverse, shrinking the search strictly by factor <code>2ˢ</code>.</p>
        </article>
        <article class="insight-card">
          <h4>3. Memory wall: MITM vs. Pollard’s Rho</h4>
          <p>MITM has deterministic coverage and a smaller constant factor than Rho on bounded intervals, at the cost of storing <code>B</code> affine points. That makes MITM ideal for bounded windows (e.g. up to 32–40 bits locally), while Rho / Kangaroo (distinguished points) use near-constant memory on larger ranges.</p>
        </article>
        <article class="insight-card">
          <h4>4. Why Index Calculus doesn’t break secp256k1</h4>
          <p>Classic Index Calculus achieves sub-exponential time on finite-field DLP because integers factor into small primes (a factor base). On prime-order Koblitz curve <code>secp256k1</code>, no efficient small-factor-base decomposition of curve points is known; best generic classical attacks remain <code>O(√N) ≈ 2¹²⁸</code>.</p>
        </article>
      </div>
    </div>
  </section>`;
}

function resultsTabMarkup() {
  return `<section class="panel" id="mitm-scanner-results" role="tabpanel" aria-labelledby="tab-results">
    <div class="panel-head">
      <div><h3>Session MITM results</h3><p>Stored strictly in browser tab memory — cleared on reload, never uploaded.</p></div>
      <div class="button-row">
        <button class="button small" type="button" data-action="export-history" ${state.history.length ? '' : 'disabled'}>Export all JSON</button>
        <button class="button small ghost" type="button" data-action="clear-history" ${state.history.length ? '' : 'disabled'}>Clear</button>
      </div>
    </div>
    <div class="panel-body">
      ${state.history.length ? `<div class="table-wrap">
        <table>
          <thead><tr><th>#</th><th>Strategy</th><th>Target</th><th>Outcome</th><th>Stop code</th><th>Book / Giant</th><th>Keys covered</th><th>Ops saved</th><th>Elapsed</th><th>Verified scalar d</th></tr></thead>
          <tbody>
            ${state.history.map((item, idx) => `<tr>
              <td>${state.history.length - idx}</td>
              <td><code>${esc(item.strategy)}</code></td>
              <td><code title="${esc(item.targetLabel)}">${esc(formatCompactHex(item.targetLabel, 12, 8))}</code></td>
              <td><span class="pill ${esc(item.status)}">${esc(item.status === 'time_limit' ? 'TIME STOP' : item.status === 'exhausted' ? 'HARD STOP' : item.status.toUpperCase())}</span></td>
              <td><code>${esc(item.stopReason || '—')}</code></td>
              <td class="mono">${item.bookBuilt.toLocaleString('en-US')} / ${item.giantChecked.toLocaleString('en-US')}</td>
              <td class="mono">${esc(item.postProcessing?.keysCoveredDisplay || '—')}</td>
              <td class="mono">${(item.opsSaved || 0).toLocaleString('en-US')}</td>
              <td class="mono">${formatDuration(item.elapsedMs)}</td>
              <td>${item.status === 'match' ? `<code>${esc(formatCompactHex(item.scalarHex, 12, 8))}</code>` : '—'}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>` : `<div class="empty"><div><div class="empty-icon">✓</div><h3>No completed MITM runs yet</h3><p>Finished, stopped, or matched MITM &amp; Hybrid runs from this session will be listed here.</p></div></div>`}
    </div>
  </section>`;
}

function render() {
  if (!app) return;
  const validation = currentValidation();
  const run = state.run;
  const meta = statusMeta(run);
  const coveredStr = run ? formatBigIntCompact(keysCoveredForRun(run)) : '0';
  const budget = budgetSnapshot(run);
  const stratLabel = MITM_STRATEGIES.find((s) => s.id === (run?.strategy || state.strategy))?.shortLabel || 'Hybrid';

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
    <span class="status"><i class="dot"></i>BROWSER WEB WORKER</span>
  </header>
  <main class="content">
    <div class="hero">
      <div>
        <span class="eyebrow">MEET-IN-THE-MIDDLE &amp; HYBRID ECDLP · SECP256K1</span>
        <h1>MITM scanner</h1>
        <p>Separate browser-local workspace for strided <strong>Meet-in-the-Middle</strong> (<code>R₁ = d₁·G</code> book vs. <code>P_target − d₂·G</code>) and <strong>Hybrid semi-known key</strong> attacks — target the last <code>64</code> bits first, reduce by a known hex suffix (<code>0xAAAA…</code>), or scan sequential ranges with hard caps and automatic post-processing.</p>
      </div>
      <span class="chip">O(√W) BOOK + MEET · SEPARATE PAGE</span>
    </div>
    <div class="notice">
      <span>!</span>
      <span><strong>Educational bounded workspace — not real wallet recovery.</strong> Full 256-bit MITM needs <code>2¹²⁸</code> table entries (&gt;10²⁹ TB RAM), and fixing a 64-bit suffix still leaves <code>2¹⁹²</code> keys (<code>2⁹⁶</code> MITM ops). MITM shines when a key is <em>genuinely bounded</em> inside a small unknown window (e.g. ≤ 32–36 bits in a browser). Runs strictly inside an isolated Web Worker with hard stop limits, zero balance checks, and zero hardcoded targets.</span>
    </div>
    <div class="metrics">
      <div class="metric"><label>STATE</label><strong class="${meta.cls}" id="m-state">${esc(meta.code)}</strong><small id="m-state-sub">${esc(stratLabel)} · 2^${budget.effectiveSpaceBits} space</small></div>
      <div class="metric"><label>ELAPSED TIME</label><strong class="cyan" id="m-elapsed">${formatDuration(currentElapsedMs())}</strong><small id="m-elapsed-sub">${run?.status === 'running' ? 'Live worker clock' : run ? 'Last run total' : 'Starts on scan'}</small></div>
      <div class="metric"><label>KEYS COVERED</label><strong class="violet" id="m-keys">${esc(coveredStr)}</strong><small id="m-keys-sub">of ${esc(formatBigIntCompact(budget.windowWidth))} window</small></div>
      <div class="metric"><label>THROUGHPUT</label><strong class="lime" id="m-rate">${formatRate(run?.ratePerSec)}</strong><small id="m-rate-sub">${run?.bookSize ? `~${formatBytes(estimateBookMemoryBytes(run.bookBuilt))} Book RAM` : `~${formatBytes(budget.estimatedMemoryBytes)} est. RAM`}</small></div>
    </div>
    ${statusBarMarkup()}
    <div class="tabs" role="tablist" aria-label="MITM scanner views">
      ${TABS.map(([id, label]) => `<button class="tab-button ${state.tab === id ? 'active' : ''}" id="tab-${id}" type="button" role="tab" aria-selected="${state.tab === id}" data-mitm-tab="${id}">${label}${id === 'results' && state.history.length ? `<span class="tab-count">${state.history.length}</span>` : ''}</button>`).join('')}
    </div>
    ${state.tab === 'scanner' ? scannerTabMarkup(validation) : state.tab === 'verifier' ? verifierTabMarkup() : state.tab === 'complexity' ? complexityTabMarkup() : resultsTabMarkup()}
    <footer class="footer">
      <span>SEEDLAB MITM SCANNER · BOOK &amp; MEET / HYBRID ATTACK LAB</span>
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
  setText('ws-ram', o ? formatBytes(o.estimatedMemoryBytes) : '—');
  const startBtn = document.querySelector('#start-scan');
  if (startBtn) startBtn.disabled = isRunning() || !currentValidation().valid || !parsed.ok;

  if (state.run || !o) return;
  const budget = budgetSnapshot(null);
  const timeNote = o.maxSeconds ? ` · Time cap: ${formatDuration(o.maxSeconds * 1000)}` : '';
  setText('m-keys-sub', `of ${formatBigIntCompact(o.windowWidth)} window`);
  setText('m-rate-sub', `~${formatBytes(o.estimatedMemoryBytes)} est. RAM`);
  setText('sb-eta', hardEtaLabel(null, budget));
  setText('sb-full-eta', fullSpaceEtaLabel(null, budget));
  setText('sb-ops', `EC ops: 0 / ${o.totalOpsBudget.toLocaleString('en-US')} · Effective keys covered: 0 / ${formatBigIntCompact(o.windowWidth)}${timeNote}`);
  setText('sb-rate', `Rate: — · Book RAM: ~${formatBytes(o.estimatedMemoryBytes)}`);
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
  const elapsedStr = formatDuration(elapsed);
  const opsDone = (run.bookBuilt || 0) + (run.giantChecked || 0);
  const effectiveRate = run.status === 'running' && elapsed > 0 && opsDone > 0
    ? (opsDone * 1000) / elapsed
    : run.ratePerSec;
  const budget = budgetSnapshot(run, effectiveRate, elapsed);
  const meta = statusMeta(run);
  const { bookPct, meetPct, totalPct } = progressWidths(run);
  const covered = formatBigIntCompact(keysCoveredForRun(run));
  const saved = Math.max(0, run.totalOpsBudget - opsDone);
  const savedPct = run.totalOpsBudget > 0 ? (saved / run.totalOpsBudget) * 100 : 0;
  const timeNote = run.maxSeconds ? ` · Time cap: ${formatDuration(run.maxSeconds * 1000)}` : '';
  const hardEta = hardEtaLabel(run, budget);
  const fullEta = fullSpaceEtaLabel(run, budget);

  const mState = document.querySelector('#m-state');
  if (mState) { mState.className = meta.cls; mState.textContent = meta.code; }
  setText('m-elapsed', elapsedStr);
  setText('m-keys', covered);
  setText('m-keys-sub', `of ${formatBigIntCompact(run.windowWidth)} window`);
  setText('m-rate', formatRate(effectiveRate));
  setText('m-rate-sub', `~${formatBytes(estimateBookMemoryBytes(run.bookBuilt))} Book RAM`);

  setText('sb-label', meta.label);
  setText('sb-elapsed', elapsedStr);
  setText('sb-pct', `${totalPct.toFixed(2)}%`);
  setText('sb-eta', hardEta);
  setText('sb-full-eta', fullEta);
  setText('sb-ops', `EC ops: ${opsDone.toLocaleString('en-US')} / ${run.totalOpsBudget.toLocaleString('en-US')} · Effective keys covered: ${covered} / ${formatBigIntCompact(run.windowWidth)}${timeNote}`);
  setText('sb-rate', `Rate: ${formatRate(effectiveRate)} · Book RAM: ~${formatBytes(estimateBookMemoryBytes(run.bookBuilt))}`);
  setWidth('sb-fill-book', bookPct);
  setWidth('sb-fill-meet', meetPct);
  const track = document.querySelector('#sb-track');
  if (track) track.setAttribute('aria-valuenow', totalPct.toFixed(2));

  setText('sm-ops', opsDone.toLocaleString('en-US'));
  setText('sm-saved', `${saved.toLocaleString('en-US')} (${savedPct.toFixed(1)}%)`);
  if (run.status === 'running') {
    setText('sm-badge', run.phase === 'book' ? 'BOOK SETUP' : 'WATCHING');
    setText('sm-summary', run.phase === 'book'
      ? `Phase 1: indexing ${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')} baby-step points R₁ = d₁·G into the local Map…`
      : `Phase 2: checked ${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')} giant steps (${covered} effective keys). Will halt instantly on match.`);
  }
  setText('bm-hard-eta', hardEta);
  setText('bm-full-eta', fullEta);

  if (run.strategy !== 'hybrid_seq_addr') {
    const bPct = run.bookSize > 0 ? (run.bookBuilt / run.bookSize) * 100 : 100;
    setText('ph-book-badge', `${Math.min(100, bPct).toFixed(1)}%`);
    setWidth('ph-book-fill', bPct);
    setText('ph-book-count', `${run.bookBuilt.toLocaleString('en-US')} / ${run.bookSize.toLocaleString('en-US')}`);
    setText('ph-book-ram', formatBytes(estimateBookMemoryBytes(run.bookBuilt)));
    setText('ph-book-d1', run.lastD1 || '0');
    setText('ph-book-key', formatCompactHex(run.lastBookHex || '—', 12, 8));
  }
  const gPct = run.giantSteps > 0 ? (run.giantChecked / run.giantSteps) * 100 : 0;
  setText('ph-meet-badge', `${Math.min(100, gPct).toFixed(1)}%`);
  setWidth('ph-meet-fill', gPct);
  setText('ph-meet-count', `${run.giantChecked.toLocaleString('en-US')} / ${run.giantSteps.toLocaleString('en-US')}`);
  setText('ph-meet-keys', covered);
  setText('ph-meet-d2', formatBigIntCompact(run.lastD2 || '0'));
  setText('ph-meet-key', formatCompactHex(run.lastMeetHex || run.lastPointHex || '—', 12, 8));
}

function recordHistory(run) {
  const report = run.postProcessing || buildMitmPostProcessingReport(run);
  run.postProcessing = report;
  const entry = {
    id: run.id,
    finishedAt: new Date().toISOString(),
    strategy: run.strategy,
    targetLabel: run.targetLabel,
    status: run.status,
    stopReason: run.stopReason || report.stopCode,
    bookBuilt: run.bookBuilt,
    bookSize: run.bookSize,
    giantChecked: run.giantChecked,
    giantSteps: run.giantSteps,
    opsSaved: report.opsSaved,
    elapsedMs: Number(run.elapsedMs.toFixed(2)),
    ratePerSec: Number((run.ratePerSec || 0).toFixed(2)),
    d1: run.d1 || null,
    d2: run.d2 || null,
    scalarDecimal: run.scalarDecimal || null,
    scalarHex: run.scalarHex || null,
    verified: Boolean(run.verified),
    postProcessing: report,
  };
  state.history = [entry, ...state.history].slice(0, 50);
}

function startScan() {
  if (isRunning()) return;
  state.formError = '';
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
  const o = parsed.options;
  const strat = MITM_STRATEGIES.find((s) => s.id === o.strategy) || MITM_STRATEGIES[0];

  terminateWorker();
  runCounter += 1;
  const runId = runCounter;
  const startedPerf = performance.now();

  const targetPubKey = validation.checked?.publicKey.uncompressedHex || '';
  const targetAddress = validation.checked?.effectiveAddress || validation.effectiveAddress || '';

  const run = {
    id: runId,
    status: 'running',
    stopping: false,
    strategy: o.strategy,
    strategyTitle: strat.shortLabel,
    phase: o.strategy === 'hybrid_seq_addr' ? 'meet' : 'book',
    targetLabel: targetAddress || targetPubKey,
    targetAddress,
    targetPubKey,
    bookSize: o.bookSize,
    bookBuilt: 0,
    giantSteps: o.giantSteps,
    giantChecked: 0,
    totalOpsBudget: o.totalOpsBudget,
    opsSaved: o.totalOpsBudget,
    windowWidth: o.windowWidth.toString(),
    effectiveSpaceBits: o.effectiveSpaceBits,
    stride: o.stride.toString(),
    startOffset: o.startOffset.toString(),
    upperPrefix: o.upperPrefix.toString(),
    suffixHex: o.suffix ? o.suffix.hex : '',
    maxSeconds: o.maxSeconds,
    elapsedMs: 0,
    bookElapsedMs: 0,
    ratePerSec: 0,
    startedPerf,
    lastD1: '0',
    lastD2: '0',
    lastBookHex: '—',
    lastMeetHex: '—',
    lastPointHex: '—',
    receipt: null,
    postProcessing: null,
  };

  state.run = run;
  render();

  try {
    const worker = new Worker(new URL('./mitm-worker.js', import.meta.url), { type: 'module' });
    activeWorker = worker;
    elapsedTimer = setInterval(() => {
      if (state.run?.id === runId && state.run.status === 'running') {
        updateLiveScanDom();
      }
    }, 100);

    worker.onmessage = ({ data }) => {
      if (!data || data.runId !== runId || state.run?.id !== runId) return;
      const prevPhase = state.run.phase;
      state.run.phase = data.phase ?? state.run.phase;
      state.run.bookBuilt = data.bookBuilt ?? state.run.bookBuilt;
      state.run.giantChecked = data.giantChecked ?? state.run.giantChecked;
      state.run.elapsedMs = data.elapsedMs ?? currentElapsedMs();
      state.run.bookElapsedMs = data.bookElapsedMs ?? state.run.bookElapsedMs;
      state.run.ratePerSec = data.ratePerSec ?? state.run.ratePerSec;
      state.run.opsSaved = data.opsSaved ?? state.run.opsSaved;
      if (data.lastD1 !== undefined) state.run.lastD1 = data.lastD1;
      if (data.lastD2 !== undefined) state.run.lastD2 = data.lastD2;
      if (data.lastBookHex !== undefined) state.run.lastBookHex = data.lastBookHex;
      if (data.lastMeetHex !== undefined) state.run.lastMeetHex = data.lastMeetHex;
      if (data.lastPointHex !== undefined) state.run.lastPointHex = data.lastPointHex;

      if (data.type === 'progress') {
        if (prevPhase !== state.run.phase) {
          render();
        } else {
          updateLiveScanDom();
        }
        return;
      }

      terminateWorker();
      state.run.status = data.type;
      state.run.stopping = false;
      state.run.stopReason = data.stopReason || null;
      state.run.haltedEarly = Boolean(data.haltedEarly);
      state.run.d1 = data.d1 || null;
      state.run.d2 = data.d2 || null;
      state.run.scalarDecimal = data.scalarDecimal || null;
      state.run.scalarHex = data.scalarHex || null;
      state.run.verified = Boolean(data.verified);
      state.run.receipt = data.receipt || null;
      state.run.message = data.message || '';
      state.run.postProcessing = buildMitmPostProcessingReport(state.run);
      recordHistory(state.run);
      render();
    };

    worker.onerror = (event) => {
      if (state.run?.id !== runId) return;
      terminateWorker();
      state.run.status = 'error';
      state.run.stopping = false;
      state.run.stopReason = 'WORKER_ERROR';
      state.run.elapsedMs = currentElapsedMs();
      state.run.message = event?.message || 'Web Worker crashed unexpectedly.';
      state.run.postProcessing = buildMitmPostProcessingReport(state.run);
      recordHistory(state.run);
      render();
    };

    worker.postMessage({
      type: 'start',
      runId,
      publicKeyHex: targetPubKey,
      expectedAddress: targetAddress,
      options: {
        strategy: state.strategy,
        bookSize: state.bookSize,
        giantSteps: state.giantSteps,
        maxSeconds: state.maxSeconds,
        lastBits: state.lastBits,
        upperPrefix: state.upperPrefix,
        startOffset: state.startOffset,
        suffixHex: state.suffixHex,
        strideOverride: state.strideOverride,
      },
    });
  } catch (error) {
    terminateWorker();
    state.run.status = 'error';
    state.run.stopReason = 'WORKER_ERROR';
    state.run.message = error?.message ?? String(error);
    state.run.postProcessing = buildMitmPostProcessingReport(state.run);
    recordHistory(state.run);
    render();
  }
}

function stopScan() {
  if (!isRunning() || !activeWorker || state.run.stopping) return;
  state.run.stopping = true;
  activeWorker.postMessage({ type: 'stop' });
  render();
}

function resetWorkspace() {
  if (isRunning()) return;
  state.run = null;
  state.addressInput = '';
  state.publicKeyInput = '';
  state.lastBits = String(DEFAULT_LAST_BITS);
  state.upperPrefix = '0x0';
  state.suffixHex = '0xaaaa';
  state.startOffset = '0';
  state.bookSize = String(DEFAULT_BOOK_SIZE);
  state.giantSteps = String(DEFAULT_GIANT_STEPS);
  state.strideOverride = '';
  state.maxSeconds = '';
  state.formError = '';
  render();
}

app?.addEventListener('input', (event) => {
  const t = event.target;
  if (t.id === 'target-address') {
    state.addressInput = t.value;
    state.formError = '';
    updateValidationDom();
  } else if (t.id === 'target-pubkey') {
    state.publicKeyInput = t.value;
    state.formError = '';
    updateValidationDom();
  } else if (t.id === 'last-bits') {
    state.lastBits = t.value;
    state.formError = '';
    const v = Number(t.value.replace(/[,\s_]/g, ''));
    document.querySelectorAll('[data-bits-preset]').forEach((b) => b.classList.toggle('active', Number(b.dataset.bitsPreset) === v));
    updateIdleBudgetDom();
  } else if (t.id === 'upper-prefix') {
    state.upperPrefix = t.value;
    state.formError = '';
    updateIdleBudgetDom();
  } else if (t.id === 'suffix-hex') {
    state.suffixHex = t.value;
    state.formError = '';
    updateIdleBudgetDom();
  } else if (t.id === 'start-offset') {
    state.startOffset = t.value;
    state.formError = '';
    updateIdleBudgetDom();
  } else if (t.id === 'book-size') {
    state.bookSize = t.value;
    state.formError = '';
    const v = Number(t.value.replace(/[,\s_]/g, ''));
    document.querySelectorAll('[data-book-preset]').forEach((b) => b.classList.toggle('active', Number(b.dataset.bookPreset) === v));
    updateIdleBudgetDom();
  } else if (t.id === 'giant-steps') {
    state.giantSteps = t.value;
    state.formError = '';
    const v = Number(t.value.replace(/[,\s_]/g, ''));
    document.querySelectorAll('[data-giant-preset]').forEach((b) => b.classList.toggle('active', Number(b.dataset.giantPreset) === v));
    updateIdleBudgetDom();
  } else if (t.id === 'stride-override') {
    state.strideOverride = t.value;
    state.formError = '';
    updateIdleBudgetDom();
  } else if (t.id === 'max-seconds') {
    state.maxSeconds = t.value;
    state.formError = '';
    const clean = t.value.trim().replace(/[,\s_]/g, '');
    const cur = clean && clean !== '0' ? Number(clean) : null;
    document.querySelectorAll('[data-time-preset]').forEach((b) => {
      const val = b.dataset.timePreset === '' ? null : Number(b.dataset.timePreset);
      b.classList.toggle('active', val === cur);
    });
    updateIdleBudgetDom();
  } else if (t.id === 'vf-pubkey') {
    state.verifier.publicKeyHex = t.value;
    state.verifier.error = '';
  } else if (t.id === 'vf-addr') {
    state.verifier.expectedAddress = t.value;
    state.verifier.error = '';
  } else if (t.id === 'vf-d1') {
    state.verifier.d1 = t.value;
    state.verifier.error = '';
  } else if (t.id === 'vf-d2') {
    state.verifier.d2 = t.value;
    state.verifier.error = '';
  } else if (t.id === 'vf-base') {
    state.verifier.base = t.value;
    state.verifier.error = '';
  } else if (t.id === 'vf-suffix') {
    state.verifier.suffixHex = t.value;
    state.verifier.error = '';
  }
});

app?.addEventListener('change', (event) => {
  const t = event.target;
  if (t.name === 'mitm-strategy' && !isRunning()) {
    state.strategy = t.value;
    state.formError = '';
    render();
  }
});

app?.addEventListener('toggle', (event) => {
  if (event.target.id === 'advanced-stride') {
    state.advancedOpen = event.target.open;
  }
}, true);

app?.addEventListener('click', (event) => {
  const tabBtn = event.target.closest('[data-mitm-tab]');
  if (tabBtn) {
    const next = tabBtn.dataset.mitmTab;
    if (next && TABS.some(([id]) => id === next) && state.tab !== next) {
      state.tab = next;
      render();
    }
    return;
  }

  const bitsBtn = event.target.closest('[data-bits-preset]');
  if (bitsBtn && !isRunning()) {
    state.lastBits = String(bitsBtn.dataset.bitsPreset);
    state.formError = '';
    render();
    return;
  }
  const bookBtn = event.target.closest('[data-book-preset]');
  if (bookBtn && !isRunning()) {
    state.bookSize = String(bookBtn.dataset.bookPreset);
    state.formError = '';
    render();
    return;
  }
  const giantBtn = event.target.closest('[data-giant-preset]');
  if (giantBtn && !isRunning()) {
    state.giantSteps = String(giantBtn.dataset.giantPreset);
    state.formError = '';
    render();
    return;
  }
  const timeBtn = event.target.closest('[data-time-preset]');
  if (timeBtn && !isRunning()) {
    state.maxSeconds = String(timeBtn.dataset.timePreset ?? '');
    state.formError = '';
    render();
    return;
  }

  const copyBtn = event.target.closest('[data-copy]');
  if (copyBtn) {
    copyText(copyBtn.dataset.copy);
    return;
  }

  if (event.target.closest('#start-scan')) { startScan(); return; }
  if (event.target.closest('#stop-scan') || event.target.closest('#sb-stop')) { stopScan(); return; }
  if (event.target.closest('#reset-scan')) { resetWorkspace(); return; }

  const actionBtn = event.target.closest('[data-action]');
  if (!actionBtn) return;
  const action = actionBtn.dataset.action;

  if (action === 'derive-address' && !isRunning()) {
    const checked = validateTargetPair('', state.publicKeyInput);
    if (!checked.valid) {
      toast('Paste a valid secp256k1 public key first.', true);
      return;
    }
    state.addressInput = checked.publicKey.derivedAddress;
    render();
    toast(`Derived EIP-55 address: ${checked.publicKey.derivedAddress}`);
  } else if (action === 'generate-synthetic' && !isRunning()) {
    const parsed = safeCurrentOptions();
    if (!parsed.ok) {
      toast(parsed.error, true);
      return;
    }
    if (!globalThis.crypto?.getRandomValues) {
      toast('Secure browser randomness is unavailable in this context.', true);
      return;
    }
    const sample = buildSyntheticMitmTarget(parsed.options);
    state.publicKeyInput = sample.publicKeyHex;
    state.addressInput = sample.address;
    state.formError = '';
    render();
    toast('Generated ephemeral synthetic secp256k1 target inside your configured window (secret discarded).');
  } else if (action === 'advance-offset' && !isRunning()) {
    state.startOffset = String(actionBtn.dataset.nextOffset || '0');
    state.run = null;
    state.formError = '';
    render();
    toast(`Advanced start offset to ${state.startOffset}.`);
  } else if (action === 'export-current' && state.run) {
    const { startedPerf, stopping, ...rest } = state.run;
    downloadJson(`mitm-run-${state.run.id}.json`, rest);
  } else if (action === 'export-postproc' && state.run && state.run.status !== 'running') {
    const report = state.run.postProcessing || buildMitmPostProcessingReport(state.run);
    downloadJson(`mitm-postproc-${state.run.id}.json`, report);
  } else if (action === 'copy-postproc' && state.run && state.run.status !== 'running') {
    const report = state.run.postProcessing || buildMitmPostProcessingReport(state.run);
    copyText(formatMitmPostProcessingText(report, state.run));
  } else if (action === 'export-history' && state.history.length) {
    downloadJson('mitm-session-history.json', { exportedAt: new Date().toISOString(), runs: state.history });
  } else if (action === 'clear-history') {
    state.history = [];
    render();
  } else if (action === 'inspect-in-verifier' || action === 'verifier-from-run') {
    const r = state.run?.receipt;
    if (!r) return;
    state.verifier.publicKeyHex = state.run.targetPubKey || '';
    state.verifier.expectedAddress = state.run.targetAddress || '';
    state.verifier.base = r.base;
    state.verifier.suffixHex = r.suffix?.hex || '';
    state.verifier.d1 = r.d1;
    state.verifier.d2 = r.d2;
    state.verifier.error = '';
    state.verifier.receipt = r;
    state.tab = 'verifier';
    render();
  } else if (action === 'verifier-synthetic') {
    if (!globalThis.crypto?.getRandomValues) {
      toast('Secure browser randomness is unavailable in this context.', true);
      return;
    }
    const opts = validateMitmOptions({
      strategy: state.strategy === 'hybrid_seq_addr' ? 'hybrid_low_bits' : state.strategy,
      bookSize: 4096,
      giantSteps: 4096,
      lastBits: 64,
      upperPrefix: '0x1234abcd',
      suffixHex: state.suffixHex || '0xaaaa',
    });
    const sample = buildSyntheticMitmTarget(opts);
    state.verifier.publicKeyHex = sample.publicKeyHex;
    state.verifier.expectedAddress = sample.address;
    state.verifier.base = sample.sampleBase;
    state.verifier.suffixHex = sample.sampleSuffixHex;
    state.verifier.d1 = sample.sampleD1;
    state.verifier.d2 = sample.sampleD2;
    state.verifier.error = '';
    state.verifier.receipt = verifyMitmMatch({
      d1: sample.sampleD1,
      d2: sample.sampleD2,
      base: sample.sampleBase,
      suffixHex: sample.sampleSuffixHex,
      publicKeyHex: sample.publicKeyHex,
      expectedAddress: sample.address,
    });
    render();
    toast('Loaded & verified an ephemeral synthetic MITM match.');
  } else if (action === 'verifier-execute') {
    const v = state.verifier;
    v.error = '';
    try {
      v.receipt = verifyMitmMatch({
        d1: v.d1,
        d2: v.d2,
        base: v.base,
        suffixHex: v.suffixHex,
        publicKeyHex: v.publicKeyHex,
        expectedAddress: v.expectedAddress,
      });
    } catch (error) {
      v.receipt = null;
      v.error = error?.message ?? String(error);
    }
    render();
  } else if (action === 'verifier-clear') {
    state.verifier = { publicKeyHex: '', expectedAddress: '', base: '0', suffixHex: '', d1: '', d2: '', error: '', receipt: null };
    render();
  } else if (action === 'export-verifier-receipt' && state.verifier.receipt) {
    downloadJson('mitm-match-receipt.json', { exportedAt: new Date().toISOString(), ...state.verifier.receipt });
  }
});

window.addEventListener('beforeunload', terminateWorker);

render();
