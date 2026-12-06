export function mitmScannerSectionMarkup() {
  return `<section class="backward-panel dlog-panel mitm-scanner-panel" id="mitm-scanner">
    <div class="backward-heading"><div><span class="eyebrow">SEPARATE WORKSPACE · MITM &amp; HYBRID SCANNER</span><h3>MITM scanner</h3></div><span class="live-example">MEET-IN-THE-MIDDLE · WEB WORKER</span></div>
    <p class="step-explanation">Dedicated browser-local workspace for bounded <strong>Meet-in-the-Middle (d = d₁ + d₂)</strong> book-and-meet lookups and <strong>Hybrid semi-known key</strong> attacks (targeted last-64-bit window, known hex suffix reduction <code>d = high·2ˢ + suffix</code>, and prefix-anchored scans) with live dual-phase status bar, elapsed timer, and independent <code>d·G = P</code> verification. Kept separate from both Native scanner and Scalar scanner.</p>
    <div class="scalar-scanner-summary-grid">
      <div><span>PAGE ROUTE</span><code>/mitm-scanner.html</code></div>
      <div><span>STRATEGIES</span><b>Hybrid last-k-bit · Suffix · MITM</b></div>
      <div><span>SEPARATION</span><b>Browser-local · no balance checks</b></div>
    </div>
    <div class="dlog-actions"><a class="action-button" href="/mitm-scanner.html">Open MITM scanner page <span aria-hidden="true">↗</span></a><a class="search-file-button" href="/mitm-scanner.html" target="_blank" rel="noopener noreferrer">Open in new tab ↗</a></div>
  </section>`;
}
