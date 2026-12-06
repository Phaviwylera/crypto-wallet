import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { scalarScannerSectionMarkup } from '../src/scalar-scanner/section.js';

test('Scalar scanner has its own page entry, CSP and Vercel rewrites', async () => {
  const vite = await readFile(new URL('../vite.config.js', import.meta.url), 'utf8');
  assert.match(vite, /scalarScanner: new URL\('\.\/scalar-scanner\.html'/);
  assert.match(vite, /main: new URL\('\.\/index\.html'/);
  assert.match(vite, /auditor: new URL\('\.\/auditor\.html'/);
  assert.match(vite, /quantum: new URL\('\.\/quantum\.html'/);

  const vercel = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
  assert.deepEqual(vercel.rewrites[0], { source: '/auditor', destination: '/auditor.html' });
  assert.deepEqual(vercel.rewrites.find((r) => r.source === '/scalar-scanner'), { source: '/scalar-scanner', destination: '/scalar-scanner.html' });
  assert.deepEqual(vercel.rewrites.find((r) => r.source === '/scalar-scanner.html'), { source: '/scalar-scanner.html', destination: '/scalar-scanner.html' });
  assert.deepEqual(vercel.rewrites.at(-1), { source: '/(.*)', destination: '/index.html' });

  const html = await readFile(new URL('../scalar-scanner.html', import.meta.url), 'utf8');
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /id="scalar-scanner-app"/);
  assert.match(html, /src\/scalar-scanner\/main\.js/);
});

test('main lab renames Scanner to Native scanner and adds Scalar scanner tab and section', async () => {
  const main = await readFile(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.doesNotMatch(main, /<a href="#native-puzzle">Scanner<\/a>/);
  assert.match(main, /<a href="#native-puzzle">Native scanner<\/a>/);
  assert.match(main, /<a href="\/scalar-scanner\.html">Scalar scanner/);
  assert.match(main, /href="#scalar-scanner">Scalar scanner<\/a>/);
  assert.match(main, /scalarScannerSectionMarkup\(\)/);

  const section = scalarScannerSectionMarkup();
  assert.match(section, /id="scalar-scanner"/);
  assert.match(section, /href="\/scalar-scanner\.html"/);

  const quantum = await readFile(new URL('../src/quantum/main.js', import.meta.url), 'utf8');
  assert.match(quantum, /href="\/scalar-scanner\.html">Scalar scanner<\/a>/);
  const auditor = await readFile(new URL('../src/security/main.js', import.meta.url), 'utf8');
  assert.match(auditor, /href="\/scalar-scanner\.html"/);
});

test('production Node server serves the Scalar scanner page when built', async () => {
  const dist = new URL('../dist/scalar-scanner.html', import.meta.url);
  if (!existsSync(dist)) return;
  const { createApp } = await import('../server/index.js');
  const app = createApp();
  const response = await app.request('/scalar-scanner.html');
  assert.equal(response.status, 200);
  assert.match(await response.text(), /Seedlab Scalar Scanner/);
});
