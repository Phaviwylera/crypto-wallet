import './style.css';

const TABS = [
  ['scanner', 'Scanner'],
  ['ranges', 'Ranges & targets'],
  ['results', 'Results'],
];

const state = {
  tab: 'scanner',
};

const app = document.querySelector('#scalar-scanner-app');

function tabPanelMarkup() {
  if (state.tab === 'ranges') {
    return `<section class="panel" id="scalar-scanner-ranges" role="tabpanel" aria-labelledby="tab-ranges">
      <div class="panel-head"><div><h3>Ranges &amp; targets</h3><p>Reserved section for scalar interval inputs, stepping rules, and target lists.</p></div><span class="panel-tag">STANDBY</span></div>
      <div class="panel-body">
        <div class="empty"><div><div class="empty-icon">[]</div><h3>No scalar ranges configured yet</h3><p>This tab is ready for your target format, interval bounds, or batch rules once you specify what Scalar scanner should run.</p></div></div>
      </div>
    </section>`;
  }

  if (state.tab === 'results') {
    return `<section class="panel" id="scalar-scanner-results" role="tabpanel" aria-labelledby="tab-results">
      <div class="panel-head"><div><h3>Results</h3><p>Reserved section for verified scalar matches, run history, and exports.</p></div><span class="panel-tag">STANDBY</span></div>
      <div class="panel-body">
        <div class="empty"><div><div class="empty-icon">✓</div><h3>No scan results yet</h3><p>Output rows, verification summaries, and export actions will appear here once the scanner logic is added.</p></div></div>
      </div>
    </section>`;
  }

  return `<div class="grid" role="tabpanel" aria-labelledby="tab-scanner">
    <section class="panel" id="scalar-scanner-controls">
      <div class="panel-head"><div><h3>Scanner controls</h3><p>Dedicated control column for scalar-scanner inputs.</p></div><span class="panel-tag">READY</span></div>
      <div class="panel-body">
        <ul class="slot-list">
          <li><b>Network &amp; target inputs</b><span>Reserved for address, key, or batch file configuration.</span></li>
          <li><b>Scalar interval &amp; mode</b><span>Reserved for lower/upper bounds, sampling, or stepping options.</span></li>
          <li><b>Run &amp; worker controls</b><span>Reserved for start, pause/stop, and checkpoint actions.</span></li>
        </ul>
      </div>
    </section>
    <section class="panel" id="scalar-scanner-workspace">
      <div class="panel-head"><div><h3>Workspace output</h3><p>Live progress and scan output will render here.</p></div><span class="panel-tag">ISOLATED</span></div>
      <div class="panel-body">
        <div class="empty">
          <div>
            <div class="empty-icon">dG</div>
            <h3>Scalar scanner page is ready</h3>
            <p>This standalone page is separated from the <strong>Native scanner</strong> (<code>pzsolve</code>) and the main Wallet lab. No scan job is active or mocked—ready for your specifications.</p>
          </div>
        </div>
        <div class="link-row">
          <a class="button" href="/#scalar-scanner">← Back to Scalar scanner section</a>
          <a class="button" href="/#native-puzzle">Go to Native scanner</a>
        </div>
      </div>
    </section>
  </div>`;
}

function render() {
  if (!app) return;
  app.innerHTML = `<header class="topbar">
    <a class="brand" href="/"><span class="brand-mark">d</span><span>SEEDLAB<small>SCALAR SCANNER</small></span></a>
    <nav class="nav" aria-label="Main navigation">
      <a href="/">Wallet lab</a>
      <a href="/#native-puzzle">Native scanner</a>
      <a class="active" href="/scalar-scanner.html" aria-current="page">Scalar scanner</a>
      <a href="/auditor.html">Security auditor</a>
      <a href="/quantum.html">Quantum lab</a>
    </nav>
    <span class="status"><i class="dot"></i>SEPARATE WORKSPACE</span>
  </header>
  <main class="content">
    <div class="hero">
      <div>
        <span class="eyebrow">SCALAR SCANNER · DEDICATED PAGE</span>
        <h1>Scalar scanner</h1>
        <p>Standalone workspace for scalar scanning workflows. Existing tools—including the <strong>Native scanner</strong> (<code>pzsolve</code>), address search, BSGS, and scalar exporters—remain unchanged on the main Wallet lab.</p>
      </div>
      <span class="chip">ROUTE · /scalar-scanner.html</span>
    </div>
    <div class="notice">
      <span>◇</span>
      <span><strong>Clean workspace scaffold.</strong> No scanner job, backend route, or simulated data is attached yet. Ready to implement your next instructions directly inside <code>src/scalar-scanner/</code>.</span>
    </div>
    <div class="metrics">
      <div class="metric"><label>STATE</label><strong class="emerald">IDLE</strong><small>Workspace initialized</small></div>
      <div class="metric"><label>TARGETS</label><strong class="cyan">—</strong><small>Awaiting configuration</small></div>
      <div class="metric"><label>CHECKED</label><strong>—</strong><small>No active run</small></div>
      <div class="metric"><label>MATCHES</label><strong class="lime">—</strong><small>Verified results only</small></div>
    </div>
    <div class="tabs" role="tablist" aria-label="Scalar scanner views">
      ${TABS.map(([id, label]) => `<button class="tab-button ${state.tab === id ? 'active' : ''}" id="tab-${id}" type="button" role="tab" aria-selected="${state.tab === id}" data-scalar-tab="${id}">${label}</button>`).join('')}
    </div>
    ${tabPanelMarkup()}
    <footer class="footer">
      <span>SEEDLAB SCALAR SCANNER · STANDALONE ENTRY</span>
      <span>Independent of Native pzsolve scanner</span>
    </footer>
  </main>`;
}

app?.addEventListener('click', (event) => {
  const button = event.target.closest('[data-scalar-tab]');
  if (!button) return;
  const nextTab = button.dataset.scalarTab;
  if (nextTab && TABS.some(([id]) => id === nextTab) && state.tab !== nextTab) {
    state.tab = nextTab;
    render();
  }
});

render();
