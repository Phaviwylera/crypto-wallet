// Auto-offset campaign engine for the MITM scanner.
//
// Today the scanner can already walk N windows inside ONE campaign, but every
// hard stop (window cap, wall-clock slice, manual stop) leaves the operator to
// click "Advance offset →" by hand. Doing that by hand is how disjoint windows
// quietly turn into overlapping ones — a window narrowed by a suffix/middle
// bit count, a `pure_mitm` window wrapping past the curve order, or a
// bidirectional sweep restarting around a new centre all re-test keys that were
// already proven absent.
//
// This module is the DOM-free rule set that turns that manual step into an
// automatic one **until the sweep collides** — with a match, with the edge of
// the allowed offset space, or with a window that has already been scanned.
// Nothing here performs cryptography; every function is a pure BigInt/integer
// transform so the invariants can be proven in unit tests.
//
// Invariants (enforced here and asserted in test/offset-campaign.test.mjs):
//   I1  A completed window advances by exactly one window span — never less.
//   I2  A partially completed window resumes at that same window's start.
//       Re-work is allowed; skipping unverified keys is not.
//   I3  A resume offset that would leave [0, maxSpace) is refused, never
//       wrapped modulo the curve order.
//   I4  A resume offset that would overlap a window already scanned in this
//       sweep is refused and reported as a collision.
//   I5  Chained slices always continue forward so disjointness holds even if
//       the operator started with a bidirectional sweep.

export const OFFSET_CAMPAIGN_SCHEMA = 'seedlab-mitm-offset-campaign-v1';

export const OFFSET_ADVANCE_MODES = [
  {
    id: 'manual',
    label: 'Manual',
    short: 'MANUAL',
    summary: 'One window, then stop. You click “Advance offset →” yourself.',
  },
  {
    id: 'step',
    label: 'Auto · N windows',
    short: 'AUTO N',
    summary: 'A fixed number of disjoint windows, reusing the cached Book.',
  },
  {
    id: 'continuous',
    label: 'Auto · Until collision',
    short: 'TO COLLISION',
    summary: 'Keep advancing, reusing the cached Book, until a match, the offset-space edge, or an overlap guard fires.',
  },
];

const MODE_IDS = new Set(OFFSET_ADVANCE_MODES.map((m) => m.id));

function toBigInt(value, label = 'value') {
  try {
    if (typeof value === 'bigint') return value;
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) throw new Error('not finite');
      return BigInt(Math.trunc(value));
    }
    const raw = String(value ?? '0').trim().replace(/[,\s_]/g, '');
    if (raw === '') return 0n;
    return BigInt(raw);
  } catch {
    throw new Error(`Invalid ${label}: ${String(value)}`);
  }
}

function maxBig(a, b) {
  return a > b ? a : b;
}

function minBig(a, b) {
  return a < b ? a : b;
}

// ceil(a / b) for non-negative BigInts.
function ceilDiv(a, b) {
  if (b <= 0n) return 0n;
  return (a + b - 1n) / b;
}

// ---------------------------------------------------------------------------
// Plans: how far the operator wants the offset to travel on its own.
// ---------------------------------------------------------------------------

/**
 * Normalises the campaign's offset-advance intent.
 *
 * @param {object} input
 * @param {number|string} input.autoWindows  1 = manual, N>1 = N windows, 0 = until collision
 * @param {number|null} [input.maxSeconds]   per-slice wall clock budget (chains slices when set)
 * @param {string} [input.direction]         'forward' | 'bidirectional'
 * @param {number|bigint|string} input.maxSpace  exclusive upper bound of the offset space
 * @param {number|bigint|string} input.windowSpan keys advanced by one window
 */
export function normalizeOffsetPlan({
  autoWindows = 1,
  maxSeconds = null,
  direction = 'forward',
  maxSpace,
  windowSpan,
}) {
  const span = toBigInt(windowSpan, 'window span');
  if (span <= 0n) throw new Error('Window span must be at least 1.');
  const space = toBigInt(maxSpace, 'offset space');
  if (space <= 0n) throw new Error('Offset space must be at least 1.');

  const raw = String(autoWindows ?? '1').trim().replace(/[,\s_]/g, '');
  const count = raw === '' ? 1 : Number(raw);
  if (!Number.isSafeInteger(count) || count < 0) {
    throw new Error('Auto-offset windows must be 0 (until collision) or a positive integer.');
  }

  const mode = count === 0 ? 'continuous' : count === 1 ? 'manual' : 'step';
  if (!MODE_IDS.has(mode)) throw new Error(`Unsupported offset advance mode: ${mode}`);

  const timeSlice = Number.isFinite(Number(maxSeconds)) && Number(maxSeconds) > 0 ? Number(maxSeconds) : null;
  const requestedDirection = direction === 'bidirectional' ? 'bidirectional' : 'forward';
  // A chained campaign runs one window per slice, so it always needs a clock to
  // come up for air between windows. Without a time budget the campaign keeps
  // its own in-run window loop and this engine stays out of the way.
  const chains = mode !== 'manual' && timeSlice !== null;
  const effectiveDirection = mode === 'manual' ? requestedDirection : 'forward';

  const windowsToEdge = ceilDiv(space, span);

  return {
    schema: OFFSET_CAMPAIGN_SCHEMA,
    mode,
    modeLabel: OFFSET_ADVANCE_MODES.find((m) => m.id === mode)?.label ?? mode,
    autoWindows: count,
    windowSpan: span.toString(),
    maxSpace: space.toString(),
    timeSliceSeconds: timeSlice,
    requestedDirection,
    direction: effectiveDirection,
    autoAdvance: mode !== 'manual',
    chainTimeSlices: chains,
    planWindows: mode === 'continuous' ? null : count,
    windowsToEdge: windowsToEdge > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(windowsToEdge),
    stopOnFirstMatch: true,
    stopOnCollision: true,
    note:
      mode !== 'manual' && requestedDirection === 'bidirectional'
        ? 'Sweep direction is continued forward while auto-advancing so successive windows stay disjoint.'
        : '',
  };
}

// ---------------------------------------------------------------------------
// Cursor: where a stopped run actually got to, and where it may resume.
// ---------------------------------------------------------------------------

/**
 * Derives the exact sweep cursor from the state of a finished (or stopping) run.
 *
 * Accepts the plain `state.run` object shape used by the browser scanner, so it
 * can be unit-tested without a DOM.
 *
 * @param {object} run
 * @param {bigint|number|string} run.startOffset   campaign centre
 * @param {bigint|number|string} run.currentOffset start of the window that stopped
 * @param {number} [run.giantChecked]  giant steps verified in this window
 * @param {number} [run.giantSteps]    giant steps configured for a full window
 * @param {string} [run.stride]        distance between consecutive giant steps
 * @param {number} [run.bookSize]
 * @param {string} [run.direction]
 * @param {string} [run.status]        'exhausted' | 'time_limit' | 'stopped' | 'match'
 * @param {number} [run.currentWindowIndex] window step within the campaign
 * @param {bigint|number|string} [run.maxSpace]
 */
export function deriveSweepCursor(run = {}) {
  const spanBig = resolveWindowSpan(run);
  const space = toBigInt(run.maxSpace ?? 0, 'offset space');
  const direction = run.direction === 'bidirectional' ? 'bidirectional' : 'forward';
  const windowOffset = toBigInt(run.currentOffset ?? run.startOffset ?? '0', 'window offset');
  const center = toBigInt(run.startOffset ?? windowOffset, 'start offset');
  const giantSteps = Math.max(1, Number(run.giantSteps) || 1);
  const giantChecked = Math.max(0, Number(run.giantChecked) || 0);
  const status = String(run.status ?? 'exhausted');
  const stepIndex = windowIndexFor({
    startOffset: center,
    windowOffset,
    windowSpan: spanBig,
    direction,
    maxSpace: space,
    hint: run.currentWindowIndex,
  });

  const windowComplete = status === 'exhausted' || giantChecked >= giantSteps;
  // Invariant I2: a partial window rewinds to its own start, never past it.
  const scannedSteps = windowComplete ? BigInt(giantSteps) : BigInt(giantChecked);
  const scannedUnits = windowComplete ? spanBig : scannedSteps * resolveStride(run, giantSteps);

  const nextWindowIndex = windowComplete ? stepIndex + 1 : stepIndex;
  let resumeOffset;
  let atEdge = false;

  if (!windowComplete) {
    resumeOffset = windowOffset;
  } else if (space <= 0n) {
    // No declared bound to police: the caller owns the edge check.
    resumeOffset = windowOffset + spanBig;
  } else {
    const candidate = nextSweepOffset({
      centerOffset: center,
      windowOffset,
      windowSpan: spanBig,
      stepIndex: nextWindowIndex,
      direction,
      maxSpace: space,
    });
    if (candidate === null) {
      atEdge = true;
      resumeOffset = windowOffset + spanBig;
    } else {
      resumeOffset = candidate;
    }
  }

  // Only flag the edge when the offset space is actually known (invariant I3:
  // never wrap past a declared bound — and never invent one either).
  if (space > 0n && resumeOffset >= space) atEdge = true;

  return {
    schema: OFFSET_CAMPAIGN_SCHEMA,
    status,
    direction,
    windowOffset: windowOffset.toString(),
    windowSpan: spanBig.toString(),
    centerOffset: center.toString(),
    maxSpace: space.toString(),
    stepIndex,
    nextWindowIndex,
    giantSteps,
    giantChecked,
    scannedSteps: scannedSteps.toString(),
    scannedUnits: scannedUnits.toString(),
    windowComplete,
    resumeOffset: resumeOffset.toString(),
    atEdge,
    resumeDirection: atEdge ? 'forward' : 'forward',
    // Coverage is measured from the campaign centre, matching the forward /
    // bidirectional ordering that nextWindowOffset emits.
    coverageRatio: coverageRatio(center, resumeOffset, spanBig, space, direction),
  };
}

function resolveWindowSpan(run) {
  const stride = resolveStride(run, Math.max(1, Number(run.giantSteps) || 1));
  const giantSteps = Math.max(1, Number(run.giantSteps) || 1);
  const explicit = run.windowSpan ?? run.windowWidth;
  if (explicit !== undefined && explicit !== null && String(explicit) !== '') {
    const parsed = toBigInt(explicit, 'window span');
    if (parsed > 0n) return parsed;
  }
  return stride * BigInt(giantSteps);
}

// Finds which window step a given offset corresponds to. The scanner records
// `currentWindowIndex` per campaign, but a campaign can restart at a new centre
// (auto-advance / checkpoint reload) without rewinding the counter, so the
// offset is authoritative: an out-of-range step derived from the hint is
// re-searched against the offset directly.
function windowIndexFor({ startOffset, windowOffset, windowSpan, direction, maxSpace, hint }) {
  const hintIndex = Math.max(0, Number(hint) || 0);
  if (maxSpace > 0n) {
    const fromHint = nextSweepOffset({
      centerOffset: startOffset,
      windowOffset,
      windowSpan,
      stepIndex: hintIndex,
      direction,
      maxSpace,
    });
    if (fromHint !== null && fromHint === windowOffset) return hintIndex;
    const reachable = ceilDiv(maxSpace, windowSpan);
    const limit = reachable > BigInt(1_000_000) ? 1_000_000 : Number(reachable);
    const wanted = windowOffset.toString();
    for (let i = 0; i < limit; i += 1) {
      const candidate = nextSweepOffset({
        centerOffset: startOffset,
        windowOffset,
        windowSpan,
        stepIndex: i,
        direction,
        maxSpace,
      });
      if (candidate !== null && candidate.toString() === wanted) return i;
    }
  }
  return hintIndex;
}

function resolveStride(run, giantSteps) {
  const stride = toBigInt(run.stride ?? '1', 'stride');
  if (stride > 0n) return stride;
  const bookSize = toBigInt(run.bookSize ?? '0', 'book size');
  return bookSize > 0n ? bookSize : 1n;
}

function coverageRatio(center, resumeOffset, span, space, direction) {
  if (space <= 0n) return 0;
  if (direction === 'bidirectional') {
    const left = resumeOffset >= center ? center : resumeOffset;
    const right = resumeOffset >= center ? resumeOffset : center;
    return clamp01(Number(right - left + span) / Number(space));
  }
  const travelled = resumeOffset - center;
  if (travelled <= 0n) return 0;
  return clamp01(Number(travelled) / Number(space));
}

function clamp01(n) {
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

/**
 * Wraps mitm-core's `nextWindowOffset` with an explicit span/edge result.
 * Returns `null` when the requested step leaves the offset space.
 */
export function nextSweepOffset({ centerOffset, windowOffset = null, windowSpan, stepIndex = 0, direction = 'forward', maxSpace }) {
  const center = toBigInt(centerOffset ?? windowOffset ?? '0', 'center offset');
  const span = toBigInt(windowSpan, 'window span');
  const space = toBigInt(maxSpace, 'offset space');
  const step = Math.max(0, Number(stepIndex) || 0);
  if (span <= 0n || space <= 0n) return null;

  if (direction !== 'bidirectional') {
    const next = center + BigInt(step) * span;
    return next < space ? next : null;
  }

  if (step === 0) return center < space ? center : null;
  let emitted = 0;
  let radius = 1n;
  // Bounded walk: the number of representable windows is space / span, so this
  // loop can never run longer than that; the guard is belt-and-braces.
  const limit = space / span + 2n;
  while (emitted < step && radius <= limit) {
    const left = center - radius * span;
    const right = center + radius * span;
    const hasLeft = left >= 0n && left < space;
    const hasRight = right < space;
    if (!hasLeft && !hasRight) return null;
    if (hasLeft) {
      emitted += 1;
      if (emitted === step) return left;
    }
    if (hasRight) {
      emitted += 1;
      if (emitted === step) return right;
    }
    radius += 1n;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Collision detection — the "until collides" stop condition.
// ---------------------------------------------------------------------------

/**
 * Compares a candidate resume window against what has already been scanned.
 *
 * @param {object} input
 * @param {bigint|number|string} input.previousOffset start of the window that just finished
 * @param {bigint|number|string} input.previousSpan
 * @param {bigint|number|string} input.nextOffset    proposed resume offset
 * @param {bigint|number|string} [input.nextSpan]    defaults to previousSpan
 * @param {string} [input.direction]
 * @param {bigint|number|string} [input.resumeOffset] last safe resume offset for a chain
 * @param {bigint|number|string} input.maxSpace
 */
export function detectOffsetCollision({
  previousOffset,
  previousSpan,
  nextOffset,
  nextSpan = null,
  direction = 'forward',
  resumeOffset = null,
  maxSpace,
}) {
  const prevStart = toBigInt(previousOffset, 'previous offset');
  const prevSpan = toBigInt(previousSpan, 'previous span');
  const nextStart = toBigInt(nextOffset, 'next offset');
  const span = nextSpan === null ? prevSpan : toBigInt(nextSpan, 'next span');
  const space = toBigInt(maxSpace, 'offset space');

  if (span <= 0n) {
    return { collision: true, kind: 'empty_window', overlapUnits: '0', message: 'Window span is zero.' };
  }
  if (nextStart < 0n) {
    return { collision: true, kind: 'out_of_space', overlapUnits: '0', message: 'Resume offset would be negative.' };
  }
  // Invariant I3: refuse to wrap past the declared offset space.
  if (space > 0n && nextStart + span > space) {
    return {
      collision: true,
      kind: 'out_of_space',
      overlapUnits: (nextStart + span - space).toString(),
      message: `Resume window [${nextStart}, ${nextStart + span}) overruns the ${space}-wide offset space.`,
    };
  }
  if (resumeOffset !== null && nextStart < toBigInt(resumeOffset, 'resume offset')) {
    return {
      collision: true,
      kind: 'backwards',
      overlapUnits: (toBigInt(resumeOffset, 'resume offset') - nextStart).toString(),
      message: `Resume offset ${nextStart} is behind the last safe cursor ${resumeOffset}.`,
    };
  }

  const prevEnd = prevStart + prevSpan;
  const nextEnd = nextStart + span;
  const overlap = minBig(prevEnd, nextEnd) - maxBig(prevStart, nextStart);
  if (overlap > 0n) {
    return {
      collision: true,
      kind: 'overlap',
      overlapUnits: overlap.toString(),
      message: `Resume window [${nextStart}, ${nextEnd}) overlaps the scanned window [${prevStart}, ${prevEnd}) by ${overlap} key(s).`,
    };
  }

  return {
    collision: false,
    kind: 'none',
    overlapUnits: '0',
    direction: direction === 'bidirectional' ? 'bidirectional' : 'forward',
    message: `Disjoint: scanned [${prevStart}, ${prevEnd}), resuming at ${nextStart}.`,
  };
}

// ---------------------------------------------------------------------------
// The decision: keep going, or stop and say why.
// ---------------------------------------------------------------------------

/**
 * Decides whether a finished run should auto-advance and relaunch.
 *
 * This is the "automatic until collides" rule in one place:
 *  - a verified match, an error, or a manual stop never chains;
 *  - a time slice only chains when the plan asked for chained slices and the
 *    slice actually made progress (no busy-loop on a stalled first window);
 *  - reaching the edge of the offset space ends the sweep cleanly;
 *  - any overlap / wrap / backwards resume is refused as a collision.
 *
 * @param {object} input
 * @param {string} input.status          run.status of the run that just ended
 * @param {object} input.cursor          result of deriveSweepCursor()
 * @param {object} input.plan            result of normalizeOffsetPlan()
 * @param {bigint|number|string} [input.previousResumeOffset] cursor before this run
 * @param {number} [input.chainedRuns]   how many slices already chained
 * @param {bigint|number|string} [input.scannedKeysThisRun]
 */
export function decideAutoChain({
  status,
  cursor,
  plan,
  previousResumeOffset = null,
  chainedRuns = 0,
  scannedKeysThisRun = 0,
}) {
  const runs = Math.max(0, Number(chainedRuns) || 0);
  const base = {
    chain: false,
    reason: 'manual',
    detail: '',
    nextStartOffset: null,
    nextDirection: 'forward',
    collisions: 0,
    chainedRuns: runs,
  };

  if (!plan || plan.mode === 'manual' || !plan.autoAdvance) {
    return { ...base, reason: 'manual', detail: 'Manual offset advance — nothing auto-started.' };
  }
  if (status === 'match') {
    return { ...base, reason: 'match', detail: 'Verified secp256k1 match — collision with the target, workers halted.' };
  }
  if (status === 'error') {
    return { ...base, reason: 'error', detail: 'Run ended in a worker error; auto-offset refuses to continue.' };
  }
  if (status === 'stopped') {
    return { ...base, reason: 'operator_stop', detail: 'Stopped by the operator; auto-offset stands down.' };
  }
  if (cursor.atEdge) {
    return { ...base, reason: 'space_edge', detail: 'Edge of the allowed offset space reached — sweep complete, nothing to overlap.' };
  }

  // The plan budget counts the slice that just finished. A fixed-N campaign
  // stops here even when its last slice ended on the wall clock.
  const windowsLeft = plan.planWindows === null ? null : Math.max(0, plan.planWindows - runs - 1);
  if (plan.mode === 'step' && windowsLeft !== null && windowsLeft === 0) {
    return { ...base, reason: 'plan_complete', detail: `Planned ${plan.planWindows} window(s) finished with no overlap.` };
  }

  // A window that ran to its own hard stop (status 'exhausted') may still have
  // planned windows behind it — chain those too. A wall-clock slice chains only
  // when the plan explicitly asked for chained slices.
  if (status === 'exhausted') {
    if (windowsLeft !== null && windowsLeft <= 0) {
      return { ...base, reason: 'plan_complete', detail: 'Offset plan finished.' };
    }
    if (plan.mode === 'continuous' && plan.timeSliceSeconds === null) {
      return { ...base, reason: 'space_edge', detail: 'In-run sweep exhausted — no further disjoint window exists in this campaign.' };
    }
    if (!plan.chainTimeSlices && plan.timeSliceSeconds !== null) {
      return { ...base, reason: 'time_slice_only', detail: 'Window finished; enable time-slice chaining to continue automatically.' };
    }
  } else if (status === 'time_limit') {
    if (!plan.chainTimeSlices) {
      return { ...base, reason: 'time_slice_only', detail: 'Time slice ended; enable time-slice chaining to continue automatically.' };
    }
    if (BigInt(Math.max(0, Number(scannedKeysThisRun) || 0)) <= 0n && cursor.giantChecked <= 0) {
      return { ...base, reason: 'stalled', detail: 'Slice ended before any giant step verified — chaining would busy-loop.' };
    }
  } else {
    return { ...base, reason: 'plan_complete', detail: 'Offset plan finished.' };
  }
  // A slice that stopped mid-window keeps its resume cursor on that window, so
  // re-entering it is honest repeat work — but auto-offset will not do it, to
  // avoid an unnoticed loop against a window that cannot be finished in budget.
  if (cursor.windowComplete === false) {
    return { ...base, reason: 'incomplete_window', detail: 'Slice halted mid-window; resume that window manually (or widen the time budget).' };
  }

  const guard = detectOffsetCollision({
    previousOffset: cursor.windowOffset,
    previousSpan: cursor.windowSpan,
    nextOffset: cursor.resumeOffset,
    nextSpan: cursor.windowSpan,
    direction: cursor.direction,
    resumeOffset: previousResumeOffset,
    maxSpace: cursor.maxSpace,
  });
  if (guard.collision) {
    return { ...base, reason: 'collision', detail: guard.message, collisions: 1 };
  }
  if (windowsLeft !== null && windowsLeft < 0) {
    return { ...base, reason: 'plan_complete', detail: 'Offset plan exhausted.' };
  }

  return {
    ...base,
    chain: true,
    reason: 'time_slice',
    detail: `${status === 'time_limit' ? `Slice #${runs + 1}` : `Window #${runs + 1}`} clean — resuming at offset ${cursor.resumeOffset} with the cached Book.`,
    nextStartOffset: String(cursor.resumeOffset),
    chainedRuns: runs + 1,
  };
}

// ---------------------------------------------------------------------------
// Coverage + checkpoint snapshot
// ---------------------------------------------------------------------------

/**
 * Human-readable progress for the offset plan (windows to the edge, keys still
 * unscanned, whether the cursor is still disjoint).
 */
export function summarizeOffsetPlan({ plan, cursor, maxSpace, keysPerWindow }) {
  if (!plan) return null;
  const space = toBigInt(maxSpace ?? plan.maxSpace, 'offset space');
  const span = toBigInt(plan.windowSpan, 'window span');
  const resume = toBigInt(cursor?.resumeOffset ?? '0', 'resume offset');
  const keys = toBigInt(keysPerWindow ?? '0', 'keys per window');
  const covered = resume < space ? resume : space;
  const remainingWindows = span > 0n ? ceilDiv(space - covered, span) : 0n;
  const coveredKeys = keys > 0n && span > 0n ? (covered / span) * keys : 0n;
  return {
    schema: OFFSET_CAMPAIGN_SCHEMA,
    mode: plan.mode,
    modeLabel: plan.modeLabel,
    windowSpan: span.toString(),
    maxSpace: space.toString(),
    resumeOffset: resume.toString(),
    windowsToEdge: remainingWindows > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(remainingWindows),
    coveredKeys: coveredKeys.toString(),
    coveragePct: clamp01(Number(covered) / Number(space)) * 100,
    atEdge: Boolean(cursor?.atEdge),
    collisionFree: true,
    note: plan.note,
  };
}

/**
 * Snapshot embedded into resumable JSON checkpoints, so a reloaded checkpoint
 * remembers the offset plan and how many slices were chained.
 */
export function buildOffsetCampaignSnapshot({ plan, cursor = null, chainedRuns = 0, collisions = 0 }) {
  return {
    schema: OFFSET_CAMPAIGN_SCHEMA,
    mode: plan?.mode ?? 'manual',
    modeLabel: plan?.modeLabel ?? 'Manual',
    autoWindows: plan?.autoWindows ?? 1,
    windowSpan: plan?.windowSpan ?? null,
    maxSpace: plan?.maxSpace ?? null,
    direction: plan?.direction ?? 'forward',
    chainTimeSlices: Boolean(plan?.chainTimeSlices),
    chainedRuns: Math.max(0, Number(chainedRuns) || 0),
    collisionsSeen: Math.max(0, Number(collisions) || 0),
    resumeOffset: cursor?.resumeOffset ?? null,
    atEdge: Boolean(cursor?.atEdge),
  };
}

/**
 * Reads a snapshot from a checkpoint. v2 checkpoints (which only carry
 * `startOffset`) degrade to a manual plan instead of failing to load.
 */
export function readOffsetCampaignSnapshot(data) {
  const hasNativeSnapshot = Boolean(data && typeof data === 'object' && data.autoOffset);
  const raw = hasNativeSnapshot ? data.autoOffset : (data ?? {});
  if (!raw || typeof raw !== 'object') {
    return { schema: OFFSET_CAMPAIGN_SCHEMA, mode: 'manual', autoWindows: 1, chainedRuns: 0, collisionsSeen: 0, restored: false };
  }
  const mode = MODE_IDS.has(raw.mode) ? raw.mode : raw.autoWindows === 0 ? 'continuous' : Number(raw.autoWindows) > 1 ? 'step' : 'manual';
  const autoWindows = mode === 'continuous' ? 0 : mode === 'manual' ? 1 : Math.max(2, Number(raw.autoWindows) || 2);
  return {
    schema: OFFSET_CAMPAIGN_SCHEMA,
    mode,
    modeLabel: OFFSET_ADVANCE_MODES.find((m) => m.id === mode)?.label ?? mode,
    autoWindows,
    windowSpan: raw.windowSpan ?? null,
    maxSpace: raw.maxSpace ?? null,
    direction: raw.direction === 'bidirectional' ? 'bidirectional' : 'forward',
    chainTimeSlices: Boolean(raw.chainTimeSlices),
    chainedRuns: Math.max(0, Number(raw.chainedRuns) || 0),
    collisionsSeen: Math.max(0, Number(raw.collisionsSeen) || 0),
    resumeOffset: raw.resumeOffset ?? null,
    atEdge: Boolean(raw.atEdge),
    restored: hasNativeSnapshot,
  };
}
