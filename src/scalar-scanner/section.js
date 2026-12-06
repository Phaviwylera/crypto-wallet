export function scalarScannerSectionMarkup() {
  return `<section class="backward-panel dlog-panel scalar-scanner-panel" id="scalar-scanner">
    <div class="backward-heading"><div><span class="eyebrow">SEPARATE WORKSPACE · SCALAR SCANNER</span><h3>Scalar scanner</h3></div><span class="live-example">POLLARD'S RHO · WEB WORKER</span></div>
    <p class="step-explanation">Dedicated browser-local workspace for bounded <strong>Floyd’s Pollard’s Rho</strong> ECDLP walks on user-supplied Ethereum address + secp256k1 public key pairs, plus verified toy prime-order curve demos. Runs in an isolated Web Worker with a live status bar and elapsed timer, kept completely separate from the Native pzsolve scanner.</p>
    <div class="scalar-scanner-summary-grid">
      <div><span>PAGE ROUTE</span><code>/scalar-scanner.html</code></div>
      <div><span>ALGORITHM</span><b>3-branch Pollard’s Rho (aG + bP)</b></div>
      <div><span>SEPARATION</span><b>Browser-local · no balance checks</b></div>
    </div>
    <div class="dlog-actions"><a class="action-button" href="/scalar-scanner.html">Open Scalar scanner page <span aria-hidden="true">↗</span></a><a class="search-file-button" href="/scalar-scanner.html" target="_blank" rel="noopener noreferrer">Open in new tab ↗</a></div>
  </section>`;
}
