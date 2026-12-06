import { defineConfig } from 'vite';
import { getStatusSnapshot } from './scripts/puzzle-status-server.mjs';
import { nativePuzzleApi } from './scripts/native-puzzle-api.mjs';

function puzzleCampaignApi() {
  const middleware = async (request, response) => {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      response.statusCode = 405;
      response.setHeader('allow', 'GET, HEAD');
      response.end('Method not allowed.');
      return;
    }
    try {
      const body = JSON.stringify(await getStatusSnapshot());
      response.statusCode = 200;
      response.setHeader('content-type', 'application/json; charset=utf-8');
      response.setHeader('cache-control', 'no-store');
      response.setHeader('x-content-type-options', 'nosniff');
      response.end(request.method === 'HEAD' ? undefined : body);
    } catch {
      response.statusCode = 500;
      response.setHeader('content-type', 'application/json; charset=utf-8');
      response.end(JSON.stringify({ error: 'Unable to read campaign status.' }));
    }
  };

  return {
    name: 'puzzle-campaign-api',
    configureServer(server) {
      server.middlewares.use('/api/puzzle-campaigns', middleware);
    },
    configurePreviewServer(server) {
      server.middlewares.use('/api/puzzle-campaigns', middleware);
    },
  };
}

export default defineConfig({
  plugins: [puzzleCampaignApi(), nativePuzzleApi()],
  // Additive multi-page entry: the existing lab remains the default page.
  build: {
    rollupOptions: {
      input: {
        main: new URL('./index.html', import.meta.url).pathname,
        scalarScanner: new URL('./scalar-scanner.html', import.meta.url).pathname,
        mitmScanner: new URL('./mitm-scanner.html', import.meta.url).pathname,
        auditor: new URL('./auditor.html', import.meta.url).pathname,
        quantum: new URL('./quantum.html', import.meta.url).pathname,
      },
    },
  },
  server: {
    host: '0.0.0.0',
    allowedHosts: true,
    proxy: {
      // Dev: optional educational Shor N=15 simulator API (loopback Python service).
      '/api/quantum': {
        target: process.env.QUANTUM_SERVER_URL || 'http://127.0.0.1:8789',
        changeOrigin: true,
      },
      // Dev: the independent scalar-export service never shares the puzzle lifecycle.
      '/api/native-scalar-export': {
        target: process.env.SCALAR_EXPORT_SERVER_URL || 'http://localhost:8788',
        changeOrigin: true,
      },
      // Dev: forward other API calls to the local scan server (npm run server).
      '/api': {
        target: process.env.SCAN_SERVER_URL || 'http://localhost:8787',
        changeOrigin: true,
      },
    },
  },
});
