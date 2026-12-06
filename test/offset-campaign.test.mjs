import test from 'node:test';
import assert from 'node:assert/strict';
import {
  OFFSET_ADVANCE_MODES,
  OFFSET_CAMPAIGN_SCHEMA,
  buildOffsetCampaignSnapshot,
  decideAutoChain,
  deriveSweepCursor,
  detectOffsetCollision,
  nextSweepOffset,
  normalizeOffsetPlan,
  readOffsetCampaignSnapshot,
  summarizeOffsetPlan,
} from '../src/mitm-scanner/offset-campaign.js';
import { nextWindowOffset } from '../src/mitm-scanner/mitm-core.js';

// A 2^20 offset space with 2^16-key windows: 16 windows to the edge.
const SPACE = 1n << 20n;
const SPAN = 1n << 16n;
const KEYS_PER_WINDOW = 65_536n * 16_384n;

function plan(overrides = {}) {
  return normalizeOffsetPlan({
    autoWindows: 0,
    maxSeconds: 5,
    direction: 'forward',
    maxSpace: SPACE,
    windowSpan: SPAN,
    ...overrides,
  });
}

function cursor(overrides = {}) {
  return deriveSweepCursor({
    status: 'time_limit',
    direction: 'forward',
    startOffset: '0',
    currentOffset: String(SPAN * 3n),
    currentWindowIndex: 3,
    giantSteps: 16_384,
    giantChecked: 16_384,
    stride: '65536',
    bookSize: 65_536,
    windowSpan: String(SPAN),
    maxSpace: String(SPACE),
    ...overrides,
  });
}

test('offset advance modes are declared and normalised into plans', () => {
  assert.deepEqual(OFFSET_ADVANCE_MODES.map((m) => m.id), ['manual', 'step', 'continuous']);

  const manual = plan({ autoWindows: 1, maxSeconds: null });
  assert.equal(manual.mode, 'manual');
  assert.equal(manual.autoAdvance, false);
  assert.equal(manual.planWindows, 1);

  const step = plan({ autoWindows: 5 });
  assert.equal(step.mode, 'step');
  assert.equal(step.autoAdvance, true);
  assert.equal(step.planWindows, 5);
  assert.equal(step.chainTimeSlices, true);

  const continuous = plan({ autoWindows: 0 });
  assert.equal(continuous.mode, 'continuous');
  assert.equal(continuous.planWindows, null);
  assert.equal(continuous.windowsToEdge, 16);
  assert.equal(continuous.schema, OFFSET_CAMPAIGN_SCHEMA);

  assert.throws(() => plan({ autoWindows: 'many' }));
  assert.throws(() => plan({ windowSpan: 0 }));
});

test('chained campaigns force a forward sweep so windows stay disjoint', () => {
  const bidirManual = plan({ autoWindows: 1, direction: 'bidirectional' });
  assert.equal(bidirManual.direction, 'bidirectional');
  assert.equal(bidirManual.requestedDirection, 'bidirectional');

  const bidirContinuous = plan({ autoWindows: 0, direction: 'bidirectional' });
  assert.equal(bidirContinuous.requestedDirection, 'bidirectional');
  assert.equal(bidirContinuous.direction, 'forward');
  assert.match(bidirContinuous.note, /forward/);
});

test('deriveSweepCursor advances a completed window by exactly one span (I1)', () => {
  const c = cursor();
  assert.equal(c.windowComplete, true);
  assert.equal(c.nextWindowIndex, 4);
  assert.equal(c.resumeOffset, (SPAN * 4n).toString());
  assert.equal(c.scannedUnits, SPAN.toString());
  assert.equal(c.atEdge, false);
});

test('deriveSweepCursor rewinds a partial window to its own start (I2)', () => {
  const c = cursor({ status: 'time_limit', giantChecked: 4_000, currentOffset: String(SPAN * 3n) });
  assert.equal(c.windowComplete, false);
  assert.equal(c.nextWindowIndex, 3);
  assert.equal(c.resumeOffset, (SPAN * 3n).toString());
  assert.equal(c.scannedUnits, (4_000n * 65_536n).toString());
});

test('deriveSweepCursor reports the edge instead of wrapping (I3)', () => {
  const lastWindow = SPACE - SPAN;
  const c = cursor({ status: 'exhausted', currentOffset: String(lastWindow), currentWindowIndex: 15 });
  assert.equal(c.windowComplete, true);
  assert.equal(c.atEdge, true);
  assert.equal(c.resumeOffset, (lastWindow + SPAN).toString());
  assert.equal(c.coverageRatio, 1);
});

test('deriveSweepCursor handles a missing maxSpace without inventing a wrap', () => {
  const c = cursor({ maxSpace: '0' });
  assert.equal(c.resumeOffset, (SPAN * 4n).toString());
  assert.equal(c.atEdge, false);
});

test('nextSweepOffset matches mitm-core ordering and refuses out-of-space steps', () => {
  for (let step = 0; step < 20; step += 1) {
    const ours = nextSweepOffset({ centerOffset: 60n, windowSpan: 50n, stepIndex: step, direction: 'bidirectional', maxSpace: 250n });
    const theirs = nextWindowOffset({ centerOffset: 60n, windowSpan: 50n, stepIndex: step, direction: 'bidirectional', maxSpace: 250n });
    assert.equal(ours, theirs, `step ${step}`);
  }
  assert.equal(nextSweepOffset({ centerOffset: 100n, windowSpan: 50n, stepIndex: 0, maxSpace: 500n }), 100n);
  assert.equal(nextSweepOffset({ centerOffset: 100n, windowSpan: 50n, stepIndex: 9, maxSpace: 500n }), null);
});

test('detectOffsetCollision catches overlap, wrap, and backwards resumes (I3, I4)', () => {
  const clean = detectOffsetCollision({
    previousOffset: 0n,
    previousSpan: SPAN,
    nextOffset: SPAN,
    maxSpace: SPACE,
  });
  assert.equal(clean.collision, false);

  const overlap = detectOffsetCollision({
    previousOffset: 0n,
    previousSpan: SPAN,
    nextOffset: SPAN / 2n,
    maxSpace: SPACE,
  });
  assert.equal(overlap.collision, true);
  assert.equal(overlap.kind, 'overlap');
  assert.equal(overlap.overlapUnits, (SPAN / 2n).toString());

  const wrap = detectOffsetCollision({
    previousOffset: SPACE - SPAN,
    previousSpan: SPAN,
    nextOffset: SPACE,
    maxSpace: SPACE,
  });
  assert.equal(wrap.collision, true);
  assert.equal(wrap.kind, 'out_of_space');

  const backwards = detectOffsetCollision({
    previousOffset: SPAN,
    previousSpan: SPAN,
    nextOffset: 0n,
    resumeOffset: SPAN,
    maxSpace: SPACE,
  });
  assert.equal(backwards.collision, true);
  assert.equal(backwards.kind, 'backwards');
});

test('decideAutoChain keeps advancing disjoint time slices until the edge', () => {
  const p = plan();
  let previousResumeOffset = null;
  let chainedRuns = 0;
  const visited = [];
  for (let i = 0; i < 20; i += 1) {
    const c = cursor({ currentOffset: String(SPAN * BigInt(i)), currentWindowIndex: i });
    const decision = decideAutoChain({
      status: 'time_limit',
      cursor: c,
      plan: p,
      previousResumeOffset,
      chainedRuns,
      scannedKeysThisRun: Number(KEYS_PER_WINDOW),
    });
    visited.push(decision.reason);
    if (!decision.chain) {
      assert.equal(decision.reason, 'space_edge');
      // The 16th slice finished the last window: the sweep stops at the edge
      // having chained 15 times, because no 17th window exists to start.
      assert.equal(i, 15);
      break;
    }
    assert.equal(decision.nextStartOffset, (SPAN * BigInt(i + 1)).toString());
    previousResumeOffset = decision.nextStartOffset;
    chainedRuns = decision.chainedRuns;
  }
  assert.equal(chainedRuns, 15);
  assert.equal(visited.filter((r) => r === 'time_slice').length, 15);
  assert.deepEqual(visited.slice(0, 3), ['time_slice', 'time_slice', 'time_slice']);
});

test('decideAutoChain refuses to re-enter, repeat, or skip work', () => {
  const p = plan();

  const reversed = decideAutoChain({
    status: 'time_limit',
    cursor: cursor(),
    plan: p,
    previousResumeOffset: String(SPAN * 9n),
    chainedRuns: 1,
    scannedKeysThisRun: Number(KEYS_PER_WINDOW),
  });
  assert.equal(reversed.chain, false);
  assert.equal(reversed.reason, 'collision');
  assert.equal(reversed.collisions, 1);

  const stalled = decideAutoChain({
    status: 'time_limit',
    cursor: cursor({ giantChecked: 0, windowComplete: false }),
    plan: p,
    chainedRuns: 0,
    scannedKeysThisRun: 0,
  });
  assert.equal(stalled.chain, false);
  assert.equal(stalled.reason, 'stalled');
});

test('decideAutoChain never chains a match, error, manual stop, or exhausted window', () => {
  const p = plan();
  for (const [status, reason] of [
    ['match', 'match'],
    ['error', 'error'],
    ['stopped', 'operator_stop'],
  ]) {
    const d = decideAutoChain({ status, cursor: cursor({ status }), plan: p, scannedKeysThisRun: KEYS_PER_WINDOW });
    assert.equal(d.chain, false, status);
    assert.equal(d.reason, reason, status);
  }

  const exhaustedAtEdge = decideAutoChain({
    status: 'exhausted',
    cursor: cursor({ status: 'exhausted', currentOffset: String(SPACE - SPAN), currentWindowIndex: 15 }),
    plan: p,
    scannedKeysThisRun: Number(KEYS_PER_WINDOW),
  });
  assert.equal(exhaustedAtEdge.chain, false);
  assert.equal(exhaustedAtEdge.reason, 'space_edge');

  const manual = decideAutoChain({ status: 'time_limit', cursor: cursor(), plan: plan({ autoWindows: 1, maxSeconds: 5 }), scannedKeysThisRun: KEYS_PER_WINDOW });
  assert.equal(manual.chain, false);
  assert.equal(manual.reason, 'manual');
});

test('a fixed N-window plan stops exactly after N chained slices', () => {
  const p = plan({ autoWindows: 3 });
  assert.equal(p.planWindows, 3);
  let chainedRuns = 0;
  const reasons = [];
  for (let i = 0; i < 6; i += 1) {
    const d = decideAutoChain({
      status: 'time_limit',
      cursor: cursor({ currentOffset: String(SPAN * BigInt(i)), currentWindowIndex: i }),
      plan: p,
      chainedRuns,
      scannedKeysThisRun: Number(KEYS_PER_WINDOW),
    });
    reasons.push(d.reason);
    if (!d.chain) break;
    chainedRuns = d.chainedRuns;
  }
  assert.deepEqual(reasons, ['time_slice', 'time_slice', 'plan_complete']);
  assert.equal(chainedRuns, 2);
});

test('summarizeOffsetPlan reports remaining windows, keys, and coverage', () => {
  const p = plan();
  const c = cursor({ currentOffset: String(SPAN * 7n), currentWindowIndex: 7 });
  const s = summarizeOffsetPlan({ plan: p, cursor: c, maxSpace: SPACE, keysPerWindow: KEYS_PER_WINDOW });
  assert.equal(s.mode, 'continuous');
  assert.equal(s.windowsToEdge, 8);
  assert.equal(s.coveredKeys, (8n * KEYS_PER_WINDOW).toString());
  assert.equal(s.coveragePct, 50);
  assert.equal(s.atEdge, false);
  assert.equal(s.collisionFree, true);
});

test('offset campaign snapshots round-trip through checkpoints and legacy v2 files', () => {
  const p = plan({ autoWindows: 12 });
  const c = cursor();
  const snap = buildOffsetCampaignSnapshot({ plan: p, cursor: c, chainedRuns: 2, collisions: 1 });
  assert.equal(snap.schema, OFFSET_CAMPAIGN_SCHEMA);
  assert.equal(snap.mode, 'step');
  assert.equal(snap.chainedRuns, 2);
  assert.equal(snap.collisionsSeen, 1);
  assert.equal(snap.resumeOffset, (SPAN * 4n).toString());

  const restored = readOffsetCampaignSnapshot({ autoOffset: snap });
  assert.equal(restored.restored, true);
  assert.equal(restored.mode, 'step');
  assert.equal(restored.autoWindows, 12);
  assert.equal(restored.chainedRuns, 2);

  const legacy = readOffsetCampaignSnapshot({ schema: 'seedlab-mitm-checkpoint-v2', startOffset: '1024' });
  assert.equal(legacy.mode, 'manual');
  assert.equal(legacy.restored, false);

  const continuous = readOffsetCampaignSnapshot({ autoOffset: { mode: 'continuous' } });
  assert.equal(continuous.autoWindows, 0);
});

test('a whole auto-offset campaign covers [centre, edge) exactly once', () => {
  const plan = normalizeOffsetPlan({
    autoWindows: 0,
    maxSeconds: 3,
    direction: 'bidirectional', // requested, but chained sweeps go forward
    maxSpace: SPACE,
    windowSpan: SPAN,
  });
  const visited = [];
  let previousResumeOffset = null;
  let chainedRuns = 0;
  for (let step = 0; step < 100; step += 1) {
    const c = deriveSweepCursor({
      status: 'time_limit',
      startOffset: '0',
      currentOffset: String(SPAN * BigInt(step)),
      currentWindowIndex: step,
      giantSteps: 16_384,
      giantChecked: 16_384,
      stride: String(SPAN / 16_384n),
      windowSpan: String(SPAN),
      maxSpace: String(SPACE),
    });
    visited.push([c.windowOffset, c.resumeOffset]);
    const d = decideAutoChain({
      status: 'time_limit',
      cursor: c,
      plan,
      previousResumeOffset,
      chainedRuns,
      scannedKeysThisRun: Number(KEYS_PER_WINDOW),
    });
    if (!d.chain) {
      assert.equal(d.reason, 'space_edge');
      break;
    }
    previousResumeOffset = d.nextStartOffset;
    chainedRuns = d.chainedRuns;
  }

  // Every window is disjoint from the one before it (I1 + I4).
  for (let i = 1; i < visited.length; i += 1) {
    assert.equal(BigInt(visited[i][0]), BigInt(visited[i - 1][1]));
    const guard = detectOffsetCollision({
      previousOffset: BigInt(visited[i - 1][0]),
      previousSpan: SPAN,
      nextOffset: BigInt(visited[i][0]),
      maxSpace: SPACE,
    });
    assert.equal(guard.collision, false, `window ${i}`);
  }
  // Contiguous, gap-free coverage of the whole offset space.
  assert.equal(BigInt(visited.at(-1)[1]), SPACE);
  assert.equal(visited.length, 16);
});

test('offset advance is wired into the MITM scanner UI, checkpoints, and tests', async () => {
  const { readFile } = await import('node:fs/promises');
  const main = await readFile(new URL('../src/mitm-scanner/main.js', import.meta.url), 'utf8');
  assert.match(main, /from '\.\/offset-campaign\.js'/);
  assert.match(main, /function maybeAutoAdvanceChain/);
  assert.match(main, /maybeAutoAdvanceChain\(status\)/);
  assert.match(main, /id="offset-campaign-box"/);
  assert.match(main, /data-offset-mode=/);
  assert.match(main, /snapshot\.autoOffset = buildOffsetCampaignSnapshot/);
  assert.match(main, /readOffsetCampaignSnapshot\(\{ autoOffset: cp\.autoOffset \}\)/);

  const core = await readFile(new URL('../src/mitm-scanner/mitm-core.js', import.meta.url), 'utf8');
  assert.match(core, /checkpoint\.autoOffset = formSnapshot\.autoOffset/);
  assert.match(core, /resumeWarning: checkpointResumeWarning\(data\)/);

  const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  assert.match(pkg.scripts['test:search'], /test\/offset-campaign\.test\.mjs/);
});

test('a completed window still chains when the plan has windows left', () => {
  const p = normalizeOffsetPlan({ autoWindows: 4, maxSeconds: 30, maxSpace: SPACE, windowSpan: SPAN });
  // The window ran to completion inside its time budget: status 'exhausted',
  // but the plan has three windows left, so the campaign must keep going.
  const first = decideAutoChain({
    status: 'exhausted',
    cursor: cursor({ status: 'exhausted', currentOffset: '0', currentWindowIndex: 0 }),
    plan: p,
    chainedRuns: 0,
    scannedKeysThisRun: Number(KEYS_PER_WINDOW),
  });
  assert.equal(first.chain, true);
  assert.equal(first.reason, 'time_slice');
  assert.equal(first.nextStartOffset, SPAN.toString());

  const last = decideAutoChain({
    status: 'exhausted',
    cursor: cursor({ status: 'exhausted', currentOffset: String(SPAN * 3n), currentWindowIndex: 3 }),
    plan: p,
    chainedRuns: 3,
    scannedKeysThisRun: Number(KEYS_PER_WINDOW),
  });
  assert.equal(last.chain, false);
  assert.equal(last.reason, 'plan_complete');
});

test('a continuous plan with no time budget does not re-chain an exhausted in-run sweep', () => {
  const p = normalizeOffsetPlan({ autoWindows: 0, maxSeconds: null, maxSpace: SPACE, windowSpan: SPAN });
  const d = decideAutoChain({
    status: 'exhausted',
    cursor: cursor({ status: 'exhausted', currentOffset: String(SPACE - SPAN), currentWindowIndex: 15 }),
    plan: p,
    scannedKeysThisRun: Number(KEYS_PER_WINDOW),
  });
  assert.equal(d.chain, false);
  assert.equal(d.reason, 'space_edge');
});
