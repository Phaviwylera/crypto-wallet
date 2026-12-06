import './style.css';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import {
  DEFAULT_MAX_ITERATIONS,
  ITERATION_PRESETS,
  MAX_ALLOWED_ITERATIONS,
  SECP256K1_ORDER,
  SNIPPET_FIXES,
  TOY_CURVES,
  birthdayProbabilityDisplay,
  eip55Checksum,
  formatCompactHex,
  formatDuration,
  getToyCurve,
  toyMul,
  validateRhoOptions,
  validateTargetPair,
} from './rho-core.js';

const TABS = [
  ['scanner', 'Scanner'],
  ['ranges', 'Ranges & targets'],
  ['results', 'Results'],
];

const app = document.querySelector('#scalar-scanner-app');

const state = {
  tab: 'scanner',
  mode: 'secp256k1', // 'secp256k1' | 'toy'
  addressInput: '',
  publicKeyInput: '',
  toyCurveId: 'toy-15',
  toySecretInput: '12345',
  maxIterations: String(DEFAULT_MAX_ITERATIONS),
  startA: '1',
  startB: '0',
  advancedOpen: false,
  formError: '',
  run: null, // { id, status, mode, curveLabel, targetLabel, targetAddress, targetPubKey, order, iteration, maxIterations, elapsedMs, ratePerSec, branchCounts, tortoise, hare, scalarDecimal, scalarHex, verified, congruence, reason, message, startedAtWall }
  history: [],
};

let activeWorker = null;
let elapsedTimer = null;
let runCounter = 0;

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[ch]);
}

function toast(message, isError = false) {
  document.querySelector('#toast')?.remove();
  const node = document.createElement('div');
  node.id = 'toast';
  node.className = `toast${isError ? ' error' : ''}`;
  node.setAttribute('role', isError ? 'alert' : 'status');
  node.textContent = message;
  document.body.append(node);
  setTimeout(() => node.remove(), 4200);
}

async function copyText(text, label = 'Copied to clipboard.') {
  try {
    await navigator.clipboard.writeText(text);
    toast(label);
  } catch {
    toast('Clipboard copy is unavailable in this browser context.', true);
  }
}

function downloadJson(filename, payload) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function isRunning() {
  return state.run?.status === 'running';
}

function currentElapsedMs() {
  if (!state.run) return 0;
  if (state.run.status === 'running' && state.run.startedPerf != null) {
    return Math.max(performance.now() - state.run.startedPerf, state.run.elapsedMs || 0);
  }
  return state.run.elapsedMs || 0;
}

function stopElapsedClock() {
  if (elapsedTimer !== null) {
    clearInterval(elapsedTimer);
    elapsedTimer = null;
  }
}

function terminateWorker() {
  if (activeWorker) {
    activeWorker.terminate();
    activeWorker = null;
  }
  stopElapsedClock();
}

function currentValidation() {
  if (state.mode === 'toy') {
    const curve = getToyCurve(state.toyCurveId);
    const clean = state.toySecretInput.trim().replace(/[,\s_]/g, '');
    if (!/^\d+$/.test(clean)) {
      return { valid: false, tone: 'err', title: 'INVALID TEST SCALAR', message: `Enter a whole decimal integer between 1 and ${(curve.n - 1n).toLocaleString('en-US')}.` };
    }
    const d = BigInt(clean);
    if (d < 1n || d >= curve.n) {
      return { valid: false, tone: 'err', title: 'OUT OF CURVE ORDER', message: `Scalar d must satisfy 1 ≤ d ≤ ${(curve.n - 1n).toLocaleString('en-US')} for ${curve.label}.` };
    }
    const point = toyMul(d, curve.G, curve.p);
    return {
      valid: true,
      tone: 'ok',
      title: 'SYNTHETIC TOY TARGET READY',
      message: `P = d × G = (${point.x}, ${point.y}) on y² = x³ + 7 (mod ${curve.p}). Expected collision ≈ ${curve.expectedSteps.toLocaleString('en-US')} steps.`,
      curve,
      secret: d,
      point,
    };
  }

  if (!state.addressInput.trim() && !state.publicKeyInput.trim()) {
    return {
      valid: false,
      tone: 'idle',
      title: 'AWAITING INPUT',
      message: 'Paste an Ethereum address (0x…) and its secp256k1 public key (0x04… uncompressed or 0x02/0x03… compressed), or generate an ephemeral test pair.',
    };
  }
  const checked = validateTargetPair(state.addressInput, state.publicKeyInput);
  if (!checked.valid) {
    return {
      valid: false,
      tone: 'err',
      title: checked.addressMatched === false ? 'ADDRESS / KEY MISMATCH' : 'INVALID TARGET',
      message: checked.reason,
      checked,
    };
  }
  if (checked.warning) {
    return {
      valid: true,
      tone: 'warn',
      title: 'PUBLIC KEY VALID · CHECK ADDRESS',
      message: checked.warning,
      checked,
    };
  }
  return {
    valid: true,
    tone: 'ok',
    title: 'POINT & ADDRESS VERIFIED',
    message: `Valid ${checked.publicKey.format} secp256k1 point; Keccak-256(X‖Y) matches ${checked.effectiveAddress}.`,
    checked,
  };
}

function statusMeta(run) {
  if (!run) {
    return { code: 'IDLE', cls: 'emerald', label: 'Idle — ready to configure and run a bounded Pollard’s Rho walk.' };
  }
  switch (run.status) {
    case 'running':
      return {
        code: run.stopping ? 'STOPPING' : 'SCANNING',
        cls: 'cyan',
        label: run.stopping
          ? 'Stopping worker after current chunk…'
          : `Running Floyd’s Pollard’s Rho on ${run.curveLabel}…`,
      };
    case 'collision':
      return { code: 'COLLISION', cls: 'lime', label: `Verified collision found at iteration ${run.iteration.toLocaleString('en-US')}.` };
    case 'degenerate':
      return { code: 'DEGENERATE', cls: 'amber', label: `Degenerate collision at iteration ${run.iteration.toLocaleString('en-US')} (b_h ≡ b_t mod n).` };
    case 'timeout':
      return { code: 'CAP REACHED', cls: 'amber', label: `Reached limit of ${run.maxIterations.toLocaleString('en-US')} iterations with no collision.` };
    case 'stopped':
      return { code: 'STOPPED', cls: 'amber', label: `Scan stopped at iteration ${run.iteration.toLocaleString('en-US')} of ${run.maxIterations.toLocaleString('en-US')}.` };
    case 'error':
      return { code: 'ERROR', cls: 'red', label: run.message || 'Worker reported an error.' };
    default:
      return { code: 'IDLE', cls: 'emerald', label: 'Ready.' };
  }
}

function progressPercent(run) {
  if (!run || !run.maxIterations) return 0;
  if (run.status === 'collision' || run.status === 'degenerate') return 100;
  return Math.min(100, (run.iteration / run.maxIterations) * 100);
}

function etaLabel(run) {
  if (!run) return '—';
  if (run.status === 'running') {
    if (!run.ratePerSec || run.ratePerSec <= 0 || run.iteration === 0) return 'measuring…';
    const remaining = Math.max(0, run.maxIterations - run.iteration);
    return `~${formatDuration((remaining / run.ratePerSec) * 1000)}`;
  }
  if (run.status === 'timeout') return '00:00.0 (complete)';
  if (run.status === 'collision' || run.status === 'degenerate') return 'halted on collision';
  if (run.status === 'stopped') return 'cancelled';
  return '—';
}

function formatRate(rate) {
  if (!Number.isFinite(rate) || rate <= 0) return '—';
  if (rate >= 1e6) return `${(rate / 1e6).toFixed(2)} M/s`;
  if (rate >= 1e3) return `${(rate / 1e3).toFixed(1)} K/s`;
  return `${Math.round(rate).toLocaleString('en-US')} /s`;
}

function branchPercentages(counts) {
  const dbl = counts?.dbl || 0;
  const addG = counts?.addG || 0;
  const addP = counts?.addP || 0;
  const inf = counts?.inf || 0;
  const total = dbl + addG + addP + inf;
  if (total === 0) return { total: 0, dbl: 0, addG: 0, addP: 0, inf: 0 };
  return {
    total,
    dbl: (dbl / total) * 100,
    addG: (addG / total) * 100,
    addP: (addP / total) * 100,
    inf: (inf / total) * 100,
  };
}

function validationMarkup(info) {
  const cls = info.tone === 'idle' ? '' : ` ${info.tone}`;
  return `<div class="validation-box${cls}" id="target-validation" role="status" aria-live="polite">
    <strong>${esc(info.title)}</strong>
    <span>${esc(info.message)}</span>
  </div>`;
}

function statusBarMarkup() {
  const run = state.run;
  const meta = statusMeta(run);
  const pct = progressPercent(run);
  const elapsed = formatDuration(currentElapsedMs());
  const iterText = run
    ? `${run.iteration.toLocaleString('en-US')} / ${run.maxIterations.toLocaleString('en-US')}`
    : `0 / ${Number(state.maxIterations.replace(/[,\s_]/g, '') || DEFAULT_MAX_ITERATIONS).toLocaleString('en-US')}`;
  const curveSteps = run ? (run.iteration * 3).toLocaleString('en-US') : '0';
  const birthday = run ? birthdayProbabilityDisplay(run.iteration * 3, run.order) : '—';

  return `<section class="status-bar" id="scan-status-bar" data-state="${esc(run?.status || 'idle')}" aria-live="polite">
    <div class="status-bar-top">
      <div class="status-bar-left">
        <span class="status-pulse" aria-hidden="true"></span>
        <b id="sb-label">${esc(meta.label)}</b>
      </div>
      <div class="status-bar-meta">
        <span>ELAPSED <strong id="sb-elapsed">${elapsed}</strong></span>
        <span>PROGRESS <strong id="sb-pct">${pct.toFixed(2)}%</strong></span>
        <span>ETA TO CAP <strong id="sb-eta">${esc(etaLabel(run))}</strong></span>
        ${isRunning() ? `<button class="button danger small" id="sb-stop" type="button" ${run.stopping ? 'disabled' : ''}>${run.stopping ? 'Stopping…' : 'Stop scan'}</button>` : ''}
      </div>
    </div>
    <div class="progress-track" id="sb-track" role="progressbar" aria-label="Pollard's Rho iteration progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct.toFixed(2)}">
      <div class="progress-fill" id="sb-fill" style="width:${pct.toFixed(3)}%"></div>
    </div>
    <div class="status-bar-foot">
      <span id="sb-iters">Floyd iterations: ${iterText} (${curveSteps} curve steps)</span>
      <span id="sb-rate">Rate: ${formatRate(run?.ratePerSec)} · Est. birthday bound k²/(2n): ${esc(birthday)}</span>
    </div>
  </section>`;
}

function walkerTelemetryMarkup(run) {
  const t = run?.tortoise;
  const h = run?.hare;
  const bp = branchPercentages(run?.branchCounts);
  const bc = run?.branchCounts || { dbl: 0, addG: 0, addP: 0, inf: 0 };
  return `<div class="walkers-grid">
    <article class="walker-card">
      <div class="walker-head"><b>Tortoise (slow · Rᵢ)</b><span class="walker-badge">1 step / iter</span></div>
      <dl class="walker-dl">
        <div><dt>x</dt><dd id="wk-tx" title="${esc(t?.xHex || '')}">${esc(t ? formatCompactHex(t.xHex, 14, 10) : '—')}</dd></div>
        <div><dt>y</dt><dd id="wk-ty" title="${esc(t?.yHex || '')}">${esc(t ? formatCompactHex(t.yHex, 14, 10) : '—')}</dd></div>
        <div><dt>aₜ</dt><dd id="wk-ta" title="${esc(t?.aHex || '')}">${esc(t ? formatCompactHex(t.aHex, 14, 10) : '—')}</dd></div>
        <div><dt>bₜ</dt><dd id="wk-tb" title="${esc(t?.bHex || '')}">${esc(t ? formatCompactHex(t.bHex, 14, 10) : '—')}</dd></div>
      </dl>
    </article>
    <article class="walker-card">
      <div class="walker-head"><b>Hare (fast · R₂ᵢ)</b><span class="walker-badge hare">2 steps / iter</span></div>
      <dl class="walker-dl">
        <div><dt>x</dt><dd id="wk-hx" title="${esc(h?.xHex || '')}">${esc(h ? formatCompactHex(h.xHex, 14, 10) : '—')}</dd></div>
        <div><dt>y</dt><dd id="wk-hy" title="${esc(h?.yHex || '')}">${esc(h ? formatCompactHex(h.yHex, 14, 10) : '—')}</dd></div>
        <div><dt>aₕ</dt><dd id="wk-ha" title="${esc(h?.aHex || '')}">${esc(h ? formatCompactHex(h.aHex, 14, 10) : '—')}</dd></div>
        <div><dt>bₕ</dt><dd id="wk-hb" title="${esc(h?.bHex || '')}">${esc(h ? formatCompactHex(h.bHex, 14, 10) : '—')}</dd></div>
      </dl>
    </article>
  </div>
  <div class="branch-box">
    <h4>Partition branch balance · <code>x mod 3</code> (<span id="br-total">${bp.total.toLocaleString('en-US')}</span> curve steps)</h4>
    <div class="branch-bar" aria-label="Partition branch distribution">
      <span class="seg-dbl" id="br-seg-dbl" style="width:${bp.dbl.toFixed(2)}%"></span>
      <span class="seg-addg" id="br-seg-addg" style="width:${bp.addG.toFixed(2)}%"></span>
      <span class="seg-addp" id="br-seg-addp" style="width:${bp.addP.toFixed(2)}%"></span>
      <span class="seg-inf" id="br-seg-inf" style="width:${bp.inf.toFixed(2)}%"></span>
    </div>
    <div class="branch-legend">
      <span><i class="swatch seg-dbl"></i>S₀ · 2R: <b id="br-dbl">${bc.dbl.toLocaleString('en-US')}</b> (<span id="br-dbl-pct">${bp.dbl.toFixed(1)}%</span>)</span>
      <span><i class="swatch seg-addg"></i>S₁ · R+G: <b id="br-addg">${bc.addG.toLocaleString('en-US')}</b> (<span id="br-addg-pct">${bp.addG.toFixed(1)}%</span>)</span>
      <span><i class="swatch seg-addp"></i>S₂ · R+P: <b id="br-addp">${bc.addP.toLocaleString('en-US')}</b> (<span id="br-addp-pct">${bp.addP.toFixed(1)}%</span>)</span>
      <span><i class="swatch seg-inf"></i>∞ → G: <b id="br-inf">${bc.inf.toLocaleString('en-US')}</b></span>
    </div>
  </div>`;
}

function outcomeMarkup(run) {
  if (!run) {
    return `<div class="empty">
      <div>
        <div class="empty-icon">ρ</div>
        <h3>Ready to run Floyd’s Pollard’s Rho</h3>
        <p>Paste an Ethereum address and its secp256k1 public key on the left (or switch to <strong>Toy curve demo</strong> to watch a real collision solve in milliseconds), then click <strong>Start Pollard’s Rho scan</strong>.</p>
      </div>
    </div>`;
  }

  let bannerHtml = '';
  if (run.status === 'running') {
    bannerHtml = `<div class="outcome-banner">
      <div>
        <label>ACTIVE WEB WORKER · ${esc(run.curveLabel.toUpperCase())}</label>
        <strong>${run.stopping ? 'Stopping after current chunk…' : 'Walking tortoise & hare…'}</strong>
        <p>Target: <code>${esc(run.targetLabel)}</code> · Maintaining invariant <code>R = a·G + b·P</code>.</p>
      </div>
      <span class="panel-tag">RUNNING</span>
    </div>`;
  } else if (run.status === 'collision') {
    const c = run.congruence;
    bannerHtml = `<div class="outcome-banner collision">
      <div>
        <label>VERIFIED COLLISION · d × G = P</label>
        <strong>Discrete log solved at iteration ${run.iteration.toLocaleString('en-US')}</strong>
        <p>Elapsed ${formatDuration(run.elapsedMs)} · ${formatRate(run.ratePerSec)} · Independently re-verified by scalar multiplication.</p>
      </div>
      <button class="button small" type="button" data-action="export-current">Export JSON</button>
    </div>
    <div class="solved-card">
      <h4>${run.mode === 'toy' ? 'Solved toy-curve scalar (synthetic demo)' : 'Verified private scalar (sensitive — do not share)'}</h4>
      <div class="kv-grid">
        <div class="kv-row"><div><label>Decimal scalar (d)</label><code>${esc(run.scalarDecimal)}</code></div><button class="button small ghost" type="button" data-copy="${esc(run.scalarDecimal)}">Copy</button></div>
        <div class="kv-row"><div><label>${run.mode === 'secp256k1' ? '32-byte hex private key' : 'Hex scalar'}</label><code>${esc(run.scalarHex)}</code></div><button class="button small ghost" type="button" data-copy="${esc(run.scalarHex)}">Copy</button></div>
        <div class="kv-row"><div><label>Congruence · d ≡ (aₜ − aₕ)·(bₕ − bₜ)⁻¹ (mod n)</label><code>Δa = ${esc(c.da)} · Δb = ${esc(c.db)} · Δb⁻¹ = ${esc(c.inverse)} (mod ${esc(c.order)})</code></div></div>
      </div>
    </div>`;
  } else if (run.status === 'degenerate') {
    bannerHtml = `<div class="outcome-banner degenerate">
      <div>
        <label>DEGENERATE COLLISION · NOT INVERTIBLE</label>
        <strong>Tortoise &amp; hare met with bₕ ≡ bₜ (mod n)</strong>
        <p>${esc(run.reason)}</p>
      </div>
      <button class="button small" type="button" data-action="randomize-seed">Randomize (a₀, b₀)</button>
    </div>`;
  } else if (run.status === 'timeout') {
    bannerHtml = `<div class="outcome-banner timeout">
      <div>
        <label>ITERATION CAP REACHED · NO COLLISION</label>
        <strong>No collision found in ${run.maxIterations.toLocaleString('en-US')} iterations</strong>
        <p>Elapsed ${formatDuration(run.elapsedMs)} at ${formatRate(run.ratePerSec)}. ${run.mode === 'secp256k1' ? `On secp256k1 (n ≈ 2²⁵⁶), expected work is √(πn/2) ≈ 2¹²⁸·³ steps regardless of key size, so birthday probability for this run is ≈ ${esc(birthdayProbabilityDisplay(run.iteration * 3, run.order))}. No placeholder key is returned.` : 'Increase the iteration cap or change the starting seed (a₀, b₀) and run again.'}</p>
      </div>
      <button class="button small" type="button" data-action="export-current">Export JSON</button>
    </div>`;
  } else if (run.status === 'stopped') {
    bannerHtml = `<div class="outcome-banner stopped">
      <div>
        <label>SCAN CANCELLED BY USER</label>
        <strong>Stopped at ${run.iteration.toLocaleString('en-US')} / ${run.maxIterations.toLocaleString('en-US')} iterations</strong>
        <p>Elapsed ${formatDuration(run.elapsedMs)} at ${formatRate(run.ratePerSec)}. No collision was encountered before cancellation.</p>
      </div>
      <button class="button small" type="button" data-action="export-current">Export JSON</button>
    </div>`;
  } else if (run.status === 'error') {
    bannerHtml = `<div class="outcome-banner error">
      <div>
        <label>WORKER ERROR</label>
        <strong>Scan halted</strong>
        <p>${esc(run.message)}</p>
      </div>
    </div>`;
  }

  return `${bannerHtml}${walkerTelemetryMarkup(run)}
    <div class="formula-note">
      <strong>Step invariant:</strong> At each iteration, tortoise takes 1 step and hare takes 2 steps using <code>f(R, a, b)</code> partitioned on affine <code>x mod 3</code>: <code>0 → (2R, 2a, 2b)</code>, <code>1 → (R+G, a+1, b)</code>, <code>2 → (R+P, a, b+1)</code>, and <code>∞ → (G, a+1, b)</code> (mod <code>n</code>). On collision <code>Rᵢ = R₂ᵢ</code> with <code>bₕ ≠ bₜ</code>, <code>d = (aₜ − aₕ)·(bₕ − bₜ)⁻¹ mod n</code> and is checked via <code>d·G = P</code>.
    </div>`;
}

function scannerTabMarkup(validation) {
  const busy = isRunning();
  const numericIter = Number(state.maxIterations.replace(/[,\s_]/g, ''));

  const targetFields = state.mode === 'secp256k1'
    ? `<div class="field">
        <div class="field-head">
          <label for="target-address">Ethereum address</label>
          <button class="link-btn" type="button" data-action="derive-address" ${busy ? 'disabled' : ''}>Derive from public key</button>
        </div>
        <input id="target-address" type="text" spellcheck="false" autocomplete="off" placeholder="0x…" value="${esc(state.addressInput)}" ${busy ? 'disabled' : ''}>
        <small>Optional if public key is pasted; when entered, verified against <code>Keccak-256(X‖Y)</code>.</small>
      </div>
      <div class="field">
        <div class="field-head">
          <label for="target-pubkey">Secp256k1 public key (hex)</label>
          <button class="link-btn" type="button" data-action="generate-test-pair" ${busy ? 'disabled' : ''}>Generate test pair</button>
        </div>
        <textarea id="target-pubkey" rows="3" spellcheck="false" autocomplete="off" placeholder="0x04… (65-byte uncompressed) or 0x02/0x03… (33-byte compressed)" ${busy ? 'disabled' : ''}>${esc(state.publicKeyInput)}</textarea>
        <small>Validated on-curve locally in this browser. Never uploaded.</small>
      </div>`
    : `<div class="field">
        <label for="toy-curve">Prime-order toy curve (<code>y² = x³ + 7 mod p</code>)</label>
        <select id="toy-curve" ${busy ? 'disabled' : ''}>
          ${TOY_CURVES.map((curve) => `<option value="${curve.id}" ${curve.id === state.toyCurveId ? 'selected' : ''}>${esc(curve.label)} · E[steps] ≈ ${curve.expectedSteps}</option>`).join('')}
        </select>
        <small>Same equation family as secp256k1, scaled down so Floyd’s cycle-finding collides quickly.</small>
      </div>
      <div class="field">
        <div class="field-head">
          <label for="toy-secret">Synthetic secret scalar <code>d</code> (to form <code>P = d·G</code>)</label>
          <button class="link-btn" type="button" data-action="random-toy-secret" ${busy ? 'disabled' : ''}>Random d</button>
        </div>
        <input id="toy-secret" type="text" inputmode="numeric" spellcheck="false" autocomplete="off" value="${esc(state.toySecretInput)}" ${busy ? 'disabled' : ''}>
        <small>The worker only searches using <code>P</code> and solves <code>d</code> from the collision congruence.</small>
      </div>`;

  return `<div class="grid" role="tabpanel" aria-labelledby="tab-scanner">
    <section class="panel" id="scalar-scanner-controls">
      <div class="panel-head">
        <div><h3>Pollard’s Rho controls</h3><p>Paste target pair and configure bounded iterations.</p></div>
        <span class="panel-tag">LOCAL WORKER</span>
      </div>
      <div class="panel-body">
        <div class="modes" role="radiogroup" aria-label="Curve mode">
          <label class="mode ${state.mode === 'secp256k1' ? 'active' : ''}">
            <input type="radio" name="curve-mode" value="secp256k1" ${state.mode === 'secp256k1' ? 'checked' : ''} ${busy ? 'disabled' : ''}>
            <span><b>secp256k1 · Address + Public key</b><small>256-bit Ethereum curve (n ≈ 2²⁵⁶). Bounded real walk &amp; throughput test.</small></span>
          </label>
          <label class="mode ${state.mode === 'toy' ? 'active' : ''}">
            <input type="radio" name="curve-mode" value="toy" ${state.mode === 'toy' ? 'checked' : ''} ${busy ? 'disabled' : ''}>
            <span><b>Toy curve demo · Verified collision</b><small>11–19 bit prime-order curve. Watch a real collision &amp; inverse solve live.</small></span>
          </label>
        </div>
        ${targetFields}
        ${validationMarkup(validation)}
        <div class="field">
          <label for="max-iterations">Max iterations (cap: ${MAX_ALLOWED_ITERATIONS.toLocaleString('en-US')})</label>
          <input id="max-iterations" type="text" inputmode="numeric" spellcheck="false" value="${esc(state.maxIterations)}" ${busy ? 'disabled' : ''}>
          <div class="preset-row">
            ${ITERATION_PRESETS.map((preset) => `<button class="preset-pill ${numericIter === preset ? 'active' : ''}" type="button" data-preset="${preset}" ${busy ? 'disabled' : ''}>${preset >= 1_000_000 ? `${preset / 1_000_000}M` : `${preset / 1_000}K`}</button>`).join('')}
          </div>
        </div>
        <details class="advanced" id="advanced-seed" ${state.advancedOpen ? 'open' : ''}>
          <summary>Starting walk seed (a₀, b₀) · R₀ = a₀·G + b₀·P</summary>
          <div class="field-row">
            <div class="field" style="margin-bottom:0">
              <label for="start-a">Seed a₀</label>
              <input id="start-a" type="text" inputmode="numeric" value="${esc(state.startA)}" ${busy ? 'disabled' : ''}>
            </div>
            <div class="field" style="margin-bottom:0">
              <label for="start-b">Seed b₀</label>
              <input id="start-b" type="text" inputmode="numeric" value="${esc(state.startB)}" ${busy ? 'disabled' : ''}>
            </div>
          </div>
          <div class="preset-row" style="margin-top:8px">
            <button class="preset-pill" type="button" data-action="randomize-seed" ${busy ? 'disabled' : ''}>Randomize seed</button>
            <button class="preset-pill" type="button" data-action="default-seed" ${busy ? 'disabled' : ''}>Default (1, 0)</button>
          </div>
        </details>
        ${state.formError ? `<div class="notice error" role="alert" style="margin-bottom:12px"><span>!</span><span>${esc(state.formError)}</span></div>` : ''}
        <div class="button-row">
          <button class="button primary" id="start-scan" type="button" ${busy || !validation.valid ? 'disabled' : ''}>${busy ? 'Scanning…' : 'Start Pollard’s Rho scan ↗'}</button>
          ${busy ? `<button class="button danger" id="stop-scan" type="button" ${state.run?.stopping ? 'disabled' : ''}>${state.run?.stopping ? 'Stopping…' : 'Stop'}</button>` : ''}
          <button class="button ghost" id="reset-scan" type="button" ${busy ? 'disabled' : ''}>Reset</button>
        </div>
      </div>
    </section>
    <section class="panel" id="scalar-scanner-workspace">
      <div class="panel-head">
        <div><h3>Live walk telemetry &amp; output</h3><p>${state.run ? `${esc(state.run.curveLabel)} · seed (${esc(state.run.startA)}, ${esc(state.run.startB)})` : 'Floyd cycle detection with exact (a, b) coefficient tracking.'}</p></div>
        <span class="panel-tag">${state.mode === 'toy' ? 'TOY VERIFICATION' : 'SECP256K1'}</span>
      </div>
      <div class="panel-body">
        ${outcomeMarkup(state.run)}
      </div>
    </section>
  </div>`;
}

function rangesTabMarkup(validation) {
  let targetDetail = '<div class="empty"><div><div class="empty-icon">[]</div><h3>No validated secp256k1 public key loaded</h3><p>Paste a secp256k1 public key in the <strong>Scanner</strong> tab to inspect its affine X/Y coordinates, compressed/uncompressed encodings, and Keccak-256 address derivation.</p></div></div>';
  if (state.mode === 'secp256k1' && validation.checked?.publicKey?.valid) {
    const pk = validation.checked.publicKey;
    const addr = validation.checked.address;
    targetDetail = `<div class="kv-grid">
      <div class="kv-row"><div><label>Derived Ethereum address (EIP-55)</label><code>${esc(pk.derivedAddress)}</code></div><button class="button small ghost" type="button" data-copy="${esc(pk.derivedAddress)}">Copy</button></div>
      <div class="kv-row"><div><label>Pasted address check</label><code>${addr.empty ? 'Empty (using derived address)' : validation.checked.addressMatched ? `Matched (${addr.checksumStatus === 'valid' ? 'EIP-55 checksum valid' : addr.checksumStatus === 'mismatch' ? 'bytes match; mixed-case EIP-55 differs' : 'unchecked single-case hex'})` : `MISMATCH vs ${addr.input}`}</code></div></div>
      <div class="kv-row"><div><label>Uncompressed public key (65 bytes · 04 ‖ X ‖ Y)</label><code>${esc(pk.uncompressedHex)}</code></div><button class="button small ghost" type="button" data-copy="${esc(pk.uncompressedHex)}">Copy</button></div>
      <div class="kv-row"><div><label>Compressed public key (33 bytes)</label><code>${esc(pk.compressedHex)}</code></div><button class="button small ghost" type="button" data-copy="${esc(pk.compressedHex)}">Copy</button></div>
      <div class="kv-row"><div><label>Affine X coordinate (32 bytes)</label><code>${esc(pk.xHex)}</code></div></div>
      <div class="kv-row"><div><label>Affine Y coordinate (32 bytes)</label><code>${esc(pk.yHex)}</code></div></div>
      <div class="kv-row"><div><label>Keccak-256(X ‖ Y) digest (last 20 bytes = address)</label><code>${esc(pk.keccakDigestHex)}</code></div></div>
    </div>`;
  } else if (state.mode === 'toy' && validation.valid) {
    const { curve, secret, point } = validation;
    targetDetail = `<div class="kv-grid">
      <div class="kv-row"><div><label>Curve equation</label><code>y² ≡ x³ + 7 (mod ${curve.p.toString()})</code></div></div>
      <div class="kv-row"><div><label>Prime group order n</label><code>${curve.n.toString()} (${curve.bits}-bit)</code></div></div>
      <div class="kv-row"><div><label>Generator G</label><code>(${curve.G.x.toString()}, ${curve.G.y.toString()})</code></div></div>
      <div class="kv-row"><div><label>Target point P = ${secret.toString()} × G</label><code>(${point.x.toString()}, ${point.y.toString()})</code></div></div>
    </div>`;
  }

  return `<div role="tabpanel" aria-labelledby="tab-ranges">
    <section class="panel" id="scalar-scanner-ranges">
      <div class="panel-head"><div><h3>Target point &amp; address inspection</h3><p>Verified locally using secp256k1 point validation and legacy Keccak-256.</p></div><span class="panel-tag">${state.mode === 'toy' ? 'TOY CURVE' : 'EIP-55 CHECK'}</span></div>
      <div class="panel-body">${targetDetail}</div>
    </section>
    <section class="panel">
      <div class="panel-head"><div><h3>Corrections applied vs. pasted Python draft</h3><p>Exact mathematical and runtime bugs fixed in this worker implementation.</p></div><span class="panel-tag">6 FIXES</span></div>
      <div class="panel-body">
        <div class="table-wrap">
          <table>
            <thead><tr><th>Area</th><th>Original draft issue</th><th>Implemented fix</th></tr></thead>
            <tbody>
              ${SNIPPET_FIXES.map((row) => `<tr><td><strong>${esc(row.item)}</strong></td><td>${esc(row.original)}</td><td>${esc(row.corrected)}</td></tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head"><div><h3>Expected Pollard’s Rho complexity · √(πn / 2)</h3><p>Unlike bounded interval search (BSGS/Kangaroo), Pollard’s Rho walks the full prime-order group regardless of how small d is.</p></div><span class="panel-tag">O(√n)</span></div>
      <div class="panel-body">
        <div class="table-wrap">
          <table>
            <thead><tr><th>Curve</th><th>Bit length</th><th>Group order n</th><th>Expected steps √(πn/2)</th><th>Feasibility in browser</th></tr></thead>
            <tbody>
              ${TOY_CURVES.map((c) => `<tr><td><code>${esc(c.id)}</code></td><td>${c.bits}-bit</td><td><code>${c.n.toLocaleString('en-US')}</code></td><td><code>~${c.expectedSteps.toLocaleString('en-US')}</code></td><td>Instant (&lt; 1 s)</td></tr>`).join('')}
              <tr><td><code>secp256k1</code></td><td>256-bit</td><td><code>1.158 × 10⁷⁷</code></td><td><code>~4.26 × 10³⁸ (≈ 2¹²⁸·³)</code></td><td>Computationally infeasible</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>
  </div>`;
}

function resultsTabMarkup() {
  return `<section class="panel" id="scalar-scanner-results" role="tabpanel" aria-labelledby="tab-results">
    <div class="panel-head">
      <div><h3>Session scan results</h3><p>Kept strictly in page memory for this session — cleared on reload, never uploaded.</p></div>
      <div class="button-row">
        <button class="button small" type="button" data-action="export-history" ${state.history.length ? '' : 'disabled'}>Export all JSON</button>
        <button class="button small ghost" type="button" data-action="clear-history" ${state.history.length ? '' : 'disabled'}>Clear</button>
      </div>
    </div>
    <div class="panel-body">
      ${state.history.length ? `<div class="table-wrap">
        <table>
          <thead><tr><th>#</th><th>Curve</th><th>Target</th><th>Outcome</th><th>Iterations</th><th>Elapsed</th><th>Rate</th><th>Verified scalar d</th></tr></thead>
          <tbody>
            ${state.history.map((item, idx) => `<tr>
              <td>${state.history.length - idx}</td>
              <td><code>${esc(item.curveLabel)}</code></td>
              <td><code title="${esc(item.targetLabel)}">${esc(formatCompactHex(item.targetLabel, 12, 8))}</code></td>
              <td><span class="pill ${esc(item.status)}">${esc(item.status.toUpperCase())}</span></td>
              <td class="mono">${item.iteration.toLocaleString('en-US')} / ${item.maxIterations.toLocaleString('en-US')}</td>
              <td class="mono">${formatDuration(item.elapsedMs)}</td>
              <td class="mono">${formatRate(item.ratePerSec)}</td>
              <td>${item.status === 'collision' ? `<code>${esc(item.scalarDecimal)}</code>` : '—'}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>` : `<div class="empty"><div><div class="empty-icon">✓</div><h3>No completed runs yet</h3><p>Finished, stopped, or collided Pollard’s Rho runs from this browser session will be recorded here.</p></div></div>`}
    </div>
  </section>`;
}

function render() {
  if (!app) return;
  const validation = currentValidation();
  const run = state.run;
  const meta = statusMeta(run);
  const pct = progressPercent(run);

  app.innerHTML = `<header class="topbar">
    <a class="brand" href="/"><span class="brand-mark">d</span><span>SEEDLAB<small>SCALAR SCANNER</small></span></a>
    <nav class="nav" aria-label="Main navigation">
      <a href="/">Wallet lab</a>
      <a href="/#native-puzzle">Native scanner</a>
      <a class="active" href="/scalar-scanner.html" aria-current="page">Scalar scanner</a>
      <a href="/auditor.html">Security auditor</a>
      <a href="/quantum.html">Quantum lab</a>
    </nav>
    <span class="status"><i class="dot"></i>BROWSER WEB WORKER</span>
  </header>
  <main class="content">
    <div class="hero">
      <div>
        <span class="eyebrow">SCALAR SCANNER · POLLARD'S RHO ECDLP</span>
        <h1>Scalar scanner</h1>
        <p>Run a mathematically corrected, browser-local <strong>Floyd’s Pollard’s Rho</strong> cycle-finding walk against a validated Ethereum address &amp; secp256k1 public key pair, or verify real collisions live on small prime-order <code>y² = x³ + 7 (mod p)</code> curves.</p>
      </div>
      <span class="chip">3-BRANCH WALK · R = aG + bP</span>
    </div>
    <div class="notice">
      <span>!</span>
      <span><strong>Educational bounded demo — not real wallet recovery.</strong> On 256-bit <code>secp256k1</code>, standard Pollard’s Rho has expected cost <code>√(πn/2) ≈ 2¹²⁸·³</code> group operations regardless of whether <code>d</code> is small or large. A bounded browser run will almost certainly reach its iteration cap with no collision — unlike the broken snippet’s hardcoded <code>return 10000000</code>, this tool never fabricates a key. All math runs locally in a Web Worker with zero balance checks or uploads.</span>
    </div>
    <div class="metrics">
      <div class="metric"><label>STATE</label><strong class="${meta.cls}" id="m-state">${esc(meta.code)}</strong><small id="m-state-sub">${esc(run ? run.curveLabel : state.mode === 'toy' ? getToyCurve(state.toyCurveId).label : 'secp256k1')}</small></div>
      <div class="metric"><label>ELAPSED TIME</label><strong class="cyan" id="m-elapsed">${formatDuration(currentElapsedMs())}</strong><small id="m-elapsed-sub">${run?.status === 'running' ? 'Live worker clock' : run ? 'Last run total' : 'Starts on scan'}</small></div>
      <div class="metric"><label>ITERATIONS</label><strong id="m-iters">${run ? run.iteration.toLocaleString('en-US') : '0'}</strong><small id="m-iters-sub">${run ? `of ${run.maxIterations.toLocaleString('en-US')} (${pct.toFixed(2)}%)` : 'Floyd steps (3 curve ops ea.)'}</small></div>
      <div class="metric"><label>THROUGHPUT</label><strong class="lime" id="m-rate">${formatRate(run?.ratePerSec)}</strong><small id="m-rate-sub">${run?.ratePerSec ? `${formatRate(run.ratePerSec * 3)} curve ops` : 'Measured live'}</small></div>
    </div>
    ${statusBarMarkup()}
    <div class="tabs" role="tablist" aria-label="Scalar scanner views">
      ${TABS.map(([id, label]) => `<button class="tab-button ${state.tab === id ? 'active' : ''}" id="tab-${id}" type="button" role="tab" aria-selected="${state.tab === id}" data-scalar-tab="${id}">${label}${id === 'results' && state.history.length ? `<span class="tab-count">${state.history.length}</span>` : ''}</button>`).join('')}
    </div>
    ${state.tab === 'scanner' ? scannerTabMarkup(validation) : state.tab === 'ranges' ? rangesTabMarkup(validation) : resultsTabMarkup()}
    <footer class="footer">
      <span>SEEDLAB SCALAR SCANNER · FLOYD'S POLLARD'S RHO</span>
      <span>100% browser-local · No hardcoded targets · No balance checks</span>
    </footer>
  </main>`;
}

function updateValidationDom() {
  const info = currentValidation();
  const box = document.querySelector('#target-validation');
  if (box) {
    box.className = `validation-box${info.tone === 'idle' ? '' : ` ${info.tone}`}`;
    box.innerHTML = `<strong>${esc(info.title)}</strong><span>${esc(info.message)}</span>`;
  }
  const startBtn = document.querySelector('#start-scan');
  if (startBtn) {
    startBtn.disabled = isRunning() || !info.valid;
  }
}

function updateLiveScanDom() {
  const run = state.run;
  if (!run) return;
  const elapsed = currentElapsedMs();
  const elapsedStr = formatDuration(elapsed);
  const pct = progressPercent(run);
  const pctStr = `${pct.toFixed(2)}%`;
  const effectiveRate = run.status === 'running' && elapsed > 0 && run.iteration > 0
    ? (run.iteration * 1000) / elapsed
    : run.ratePerSec;

  const setText = (id, text) => {
    const el = document.querySelector(`#${id}`);
    if (el) el.textContent = text;
  };

  setText('m-elapsed', elapsedStr);
  setText('m-iters', run.iteration.toLocaleString('en-US'));
  setText('m-iters-sub', `of ${run.maxIterations.toLocaleString('en-US')} (${pctStr})`);
  setText('m-rate', formatRate(effectiveRate));
  setText('m-rate-sub', effectiveRate ? `${formatRate(effectiveRate * 3)} curve ops` : 'Measured live');

  setText('sb-elapsed', elapsedStr);
  setText('sb-pct', pctStr);
  setText('sb-eta', etaLabel({ ...run, ratePerSec: effectiveRate }));
  setText('sb-iters', `Floyd iterations: ${run.iteration.toLocaleString('en-US')} / ${run.maxIterations.toLocaleString('en-US')} (${(run.iteration * 3).toLocaleString('en-US')} curve steps)`);
  setText('sb-rate', `Rate: ${formatRate(effectiveRate)} · Est. birthday bound k²/(2n): ${birthdayProbabilityDisplay(run.iteration * 3, run.order)}`);

  const fill = document.querySelector('#sb-fill');
  if (fill) fill.style.width = `${pct.toFixed(3)}%`;
  const track = document.querySelector('#sb-track');
  if (track) track.setAttribute('aria-valuenow', pct.toFixed(2));

  if (run.tortoise) {
    setText('wk-tx', formatCompactHex(run.tortoise.xHex, 14, 10));
    setText('wk-ty', formatCompactHex(run.tortoise.yHex, 14, 10));
    setText('wk-ta', formatCompactHex(run.tortoise.aHex, 14, 10));
    setText('wk-tb', formatCompactHex(run.tortoise.bHex, 14, 10));
  }
  if (run.hare) {
    setText('wk-hx', formatCompactHex(run.hare.xHex, 14, 10));
    setText('wk-hy', formatCompactHex(run.hare.yHex, 14, 10));
    setText('wk-ha', formatCompactHex(run.hare.aHex, 14, 10));
    setText('wk-hb', formatCompactHex(run.hare.bHex, 14, 10));
  }
  if (run.branchCounts) {
    const bp = branchPercentages(run.branchCounts);
    setText('br-total', bp.total.toLocaleString('en-US'));
    setText('br-dbl', (run.branchCounts.dbl || 0).toLocaleString('en-US'));
    setText('br-addg', (run.branchCounts.addG || 0).toLocaleString('en-US'));
    setText('br-addp', (run.branchCounts.addP || 0).toLocaleString('en-US'));
    setText('br-inf', (run.branchCounts.inf || 0).toLocaleString('en-US'));
    setText('br-dbl-pct', `${bp.dbl.toFixed(1)}%`);
    setText('br-addg-pct', `${bp.addG.toFixed(1)}%`);
    setText('br-addp-pct', `${bp.addP.toFixed(1)}%`);
    const setW = (id, width) => {
      const el = document.querySelector(`#${id}`);
      if (el) el.style.width = `${width.toFixed(2)}%`;
    };
    setW('br-seg-dbl', bp.dbl);
    setW('br-seg-addg', bp.addG);
    setW('br-seg-addp', bp.addP);
    setW('br-seg-inf', bp.inf);
  }
}

function recordHistory(run) {
  const entry = {
    id: run.id,
    finishedAt: new Date().toISOString(),
    mode: run.mode,
    curveLabel: run.curveLabel,
    targetLabel: run.targetLabel,
    targetAddress: run.targetAddress || null,
    targetPublicKey: run.targetPubKey || null,
    startA: run.startA,
    startB: run.startB,
    status: run.status,
    iteration: run.iteration,
    maxIterations: run.maxIterations,
    elapsedMs: Number(run.elapsedMs.toFixed(2)),
    ratePerSec: Number((run.ratePerSec || 0).toFixed(2)),
    branchCounts: run.branchCounts,
    scalarDecimal: run.scalarDecimal || null,
    scalarHex: run.scalarHex || null,
    verified: Boolean(run.verified),
    congruence: run.congruence || null,
    reason: run.reason || run.message || null,
  };
  state.history = [entry, ...state.history].slice(0, 50);
}

function randomSmallInt(min, max) {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return min + (arr[0] % (max - min + 1));
}

function randomizeSeed() {
  const order = state.mode === 'toy' ? getToyCurve(state.toyCurveId).n : SECP256K1_ORDER;
  const cap = order < 1_000_000n ? Number(order - 1n) : 999_999;
  state.startA = String(randomSmallInt(1, Math.max(1, cap)));
  state.startB = String(randomSmallInt(1, Math.max(1, cap)));
  state.advancedOpen = true;
  state.formError = '';
  render();
}

function generateSyntheticTestPair() {
  if (!globalThis.crypto?.getRandomValues) {
    toast('Secure browser randomness is unavailable in this context.', true);
    return;
  }
  const priv = new Uint8Array(32);
  let scalar = 0n;
  while (scalar < 1n || scalar >= SECP256K1_ORDER) {
    crypto.getRandomValues(priv);
    scalar = BigInt(`0x${bytesToHex(priv)}`);
  }
  const pub = secp256k1.getPublicKey(priv, false);
  priv.fill(0);
  const addr = eip55Checksum(keccak_256(pub.slice(1)).slice(12));
  state.addressInput = addr;
  state.publicKeyInput = `0x${bytesToHex(pub)}`;
  state.formError = '';
  render();
  toast('Generated ephemeral synthetic test keypair (private key discarded).');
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

  const order = state.mode === 'toy' ? validation.curve.n : SECP256K1_ORDER;
  let options;
  try {
    options = validateRhoOptions({
      maxIterations: state.maxIterations,
      startA: state.startA,
      startB: state.startB,
      order,
    });
  } catch (error) {
    state.formError = error.message;
    render();
    return;
  }

  terminateWorker();
  runCounter += 1;
  const runId = runCounter;
  const startedPerf = performance.now();

  const run = state.mode === 'toy'
    ? {
        id: runId,
        status: 'running',
        stopping: false,
        mode: 'toy',
        curveLabel: validation.curve.label,
        targetLabel: `P=(${validation.point.x}, ${validation.point.y})`,
        targetAddress: '',
        targetPubKey: '',
        order: validation.curve.n,
        startA: options.startA.toString(),
        startB: options.startB.toString(),
        iteration: 0,
        maxIterations: options.maxIterations,
        elapsedMs: 0,
        ratePerSec: 0,
        startedPerf,
        branchCounts: { dbl: 0, addG: 0, addP: 0, inf: 0 },
        tortoise: null,
        hare: null,
      }
    : {
        id: runId,
        status: 'running',
        stopping: false,
        mode: 'secp256k1',
        curveLabel: 'secp256k1 (256-bit)',
        targetLabel: validation.checked.effectiveAddress,
        targetAddress: validation.checked.effectiveAddress,
        targetPubKey: validation.checked.publicKey.uncompressedHex,
        order: SECP256K1_ORDER,
        startA: options.startA.toString(),
        startB: options.startB.toString(),
        iteration: 0,
        maxIterations: options.maxIterations,
        elapsedMs: 0,
        ratePerSec: 0,
        startedPerf,
        branchCounts: { dbl: 0, addG: 0, addP: 0, inf: 0 },
        tortoise: null,
        hare: null,
      };

  state.run = run;
  render();

  try {
    const worker = new Worker(new URL('./rho-worker.js', import.meta.url), { type: 'module' });
    activeWorker = worker;
    elapsedTimer = setInterval(() => {
      if (state.run?.id === runId && state.run.status === 'running') {
        updateLiveScanDom();
      }
    }, 100);

    worker.onmessage = ({ data }) => {
      if (!data || data.runId !== runId || state.run?.id !== runId) return;
      state.run.iteration = data.iteration ?? state.run.iteration;
      state.run.elapsedMs = data.elapsedMs ?? currentElapsedMs();
      state.run.ratePerSec = data.ratePerSec ?? state.run.ratePerSec;
      if (data.branchCounts) state.run.branchCounts = data.branchCounts;
      if (data.tortoise) state.run.tortoise = data.tortoise;
      if (data.hare) state.run.hare = data.hare;

      if (data.type === 'progress') {
        updateLiveScanDom();
        return;
      }

      terminateWorker();
      state.run.status = data.type;
      state.run.stopping = false;
      state.run.scalarDecimal = data.scalarDecimal || null;
      state.run.scalarHex = data.scalarHex || null;
      state.run.verified = Boolean(data.verified);
      state.run.congruence = data.congruence || null;
      state.run.reason = data.reason || '';
      state.run.message = data.message || '';
      recordHistory(state.run);
      render();
    };

    worker.onerror = (event) => {
      if (state.run?.id !== runId) return;
      terminateWorker();
      state.run.status = 'error';
      state.run.stopping = false;
      state.run.elapsedMs = currentElapsedMs();
      state.run.message = event?.message || 'Web Worker crashed unexpectedly.';
      recordHistory(state.run);
      render();
    };

    if (state.mode === 'toy') {
      worker.postMessage({
        type: 'start',
        runId,
        mode: 'toy',
        curveId: validation.curve.id,
        secretScalar: validation.secret.toString(),
        maxIterations: options.maxIterations,
        startA: options.startA.toString(),
        startB: options.startB.toString(),
      });
    } else {
      worker.postMessage({
        type: 'start',
        runId,
        mode: 'secp256k1',
        publicKeyHex: validation.checked.publicKey.uncompressedHex,
        maxIterations: options.maxIterations,
        startA: options.startA.toString(),
        startB: options.startB.toString(),
      });
    }
  } catch (error) {
    terminateWorker();
    state.run.status = 'error';
    state.run.message = error?.message ?? String(error);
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
  state.formError = '';
  if (state.mode === 'secp256k1') {
    state.addressInput = '';
    state.publicKeyInput = '';
  }
  state.maxIterations = String(DEFAULT_MAX_ITERATIONS);
  state.startA = '1';
  state.startB = '0';
  render();
}

app?.addEventListener('input', (event) => {
  const target = event.target;
  if (target.id === 'target-address') {
    state.addressInput = target.value;
    state.formError = '';
    updateValidationDom();
  } else if (target.id === 'target-pubkey') {
    state.publicKeyInput = target.value;
    state.formError = '';
    updateValidationDom();
  } else if (target.id === 'toy-secret') {
    state.toySecretInput = target.value;
    state.formError = '';
    updateValidationDom();
  } else if (target.id === 'max-iterations') {
    state.maxIterations = target.value;
    state.formError = '';
    const cleaned = Number(target.value.replace(/[,\s_]/g, ''));
    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.classList.toggle('active', Number(btn.dataset.preset) === cleaned);
    });
  } else if (target.id === 'start-a') {
    state.startA = target.value;
    state.formError = '';
  } else if (target.id === 'start-b') {
    state.startB = target.value;
    state.formError = '';
  }
});

app?.addEventListener('change', (event) => {
  const target = event.target;
  if (target.name === 'curve-mode' && !isRunning()) {
    state.mode = target.value === 'toy' ? 'toy' : 'secp256k1';
    state.formError = '';
    if (state.mode === 'toy') {
      const curve = getToyCurve(state.toyCurveId);
      const current = /^\d+$/.test(state.toySecretInput.trim()) ? BigInt(state.toySecretInput.trim()) : 0n;
      if (current < 1n || current >= curve.n) {
        state.toySecretInput = String(Math.max(1, Math.floor(Number(curve.n) * 0.63)));
      }
      if (state.maxIterations === String(DEFAULT_MAX_ITERATIONS)) {
        state.maxIterations = '100000';
      }
    } else if (state.maxIterations === '100000') {
      state.maxIterations = String(DEFAULT_MAX_ITERATIONS);
    }
    render();
  } else if (target.id === 'toy-curve' && !isRunning()) {
    state.toyCurveId = target.value;
    const curve = getToyCurve(state.toyCurveId);
    state.toySecretInput = String(randomSmallInt(2, Number(curve.n - 2n)));
    state.formError = '';
    render();
  }
});

app?.addEventListener('toggle', (event) => {
  if (event.target.id === 'advanced-seed') {
    state.advancedOpen = event.target.open;
  }
}, true);

app?.addEventListener('click', (event) => {
  const tabBtn = event.target.closest('[data-scalar-tab]');
  if (tabBtn) {
    const nextTab = tabBtn.dataset.scalarTab;
    if (nextTab && TABS.some(([id]) => id === nextTab) && state.tab !== nextTab) {
      state.tab = nextTab;
      render();
    }
    return;
  }

  const presetBtn = event.target.closest('[data-preset]');
  if (presetBtn && !isRunning()) {
    state.maxIterations = String(presetBtn.dataset.preset);
    state.formError = '';
    render();
    return;
  }

  const copyBtn = event.target.closest('[data-copy]');
  if (copyBtn) {
    copyText(copyBtn.dataset.copy);
    return;
  }

  if (event.target.closest('#start-scan')) {
    startScan();
    return;
  }
  if (event.target.closest('#stop-scan') || event.target.closest('#sb-stop')) {
    stopScan();
    return;
  }
  if (event.target.closest('#reset-scan')) {
    resetWorkspace();
    return;
  }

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
    state.formError = '';
    render();
    toast(`Derived EIP-55 address: ${checked.publicKey.derivedAddress}`);
  } else if (action === 'generate-test-pair' && !isRunning()) {
    generateSyntheticTestPair();
  } else if (action === 'random-toy-secret' && !isRunning()) {
    const curve = getToyCurve(state.toyCurveId);
    state.toySecretInput = String(randomSmallInt(2, Number(curve.n - 2n)));
    state.formError = '';
    render();
  } else if (action === 'randomize-seed' && !isRunning()) {
    randomizeSeed();
  } else if (action === 'default-seed' && !isRunning()) {
    state.startA = '1';
    state.startB = '0';
    state.formError = '';
    render();
  } else if (action === 'export-current' && state.run) {
    const { startedPerf, stopping, order, ...rest } = state.run;
    downloadJson(`pollard-rho-run-${state.run.id}.json`, { ...rest, order: order.toString() });
  } else if (action === 'export-history' && state.history.length) {
    downloadJson('pollard-rho-session-history.json', { exportedAt: new Date().toISOString(), runs: state.history });
  } else if (action === 'clear-history') {
    state.history = [];
    render();
  }
});

window.addEventListener('beforeunload', terminateWorker);

render();
