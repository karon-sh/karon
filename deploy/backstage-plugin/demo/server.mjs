#!/usr/bin/env node
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INDEX_HTML_PATH = path.join(__dirname, 'index.html');

function parseArgs(argv) {
  const config = {
    karonUrl: process.env.KARON_SERVER_URL || 'http://127.0.0.1:8080',
    port: Number(process.env.PORT || 17007),
    apiKey: process.env.KARON_API_KEY || '',
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--karon' && argv[i + 1]) {
      config.karonUrl = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--karon=')) {
      config.karonUrl = arg.slice('--karon='.length);
    } else if (arg === '--port' && argv[i + 1]) {
      config.port = Number(argv[i + 1]);
      i += 1;
    } else if (arg.startsWith('--port=')) {
      config.port = Number(arg.slice('--port='.length));
    } else if (arg === '--api-key' && argv[i + 1]) {
      config.apiKey = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--api-key=')) {
      config.apiKey = arg.slice('--api-key='.length);
    }
  }

  config.karonUrl = config.karonUrl.replace(/\/+$/, '');
  if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) {
    throw new Error(`Invalid --port value: ${config.port}`);
  }
  return config;
}

function proxyToKaron(req, res, upstreamBaseUrl, apiKey, suffixPath) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Read-only Backstage proxy only allows GET requests' }));
    return;
  }

  // Only allow read-only Karon API v1 paths through this preview proxy.
  if (!suffixPath.startsWith('/api/v1/')) {
    res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Blocked proxy path: only /api/v1/* endpoints are permitted' }));
    return;
  }

  let target;
  try {
    target = new URL(suffixPath, `${upstreamBaseUrl}/`);
  } catch (err) {
    res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: `Invalid upstream URL: ${err.message}` }));
    return;
  }

  const transport = target.protocol === 'https:' ? https : http;
  const headers = {
    Accept: req.headers.accept || 'application/json',
    'User-Agent': 'karon-backstage-plugin-demo/2.3.0',
  };
  if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }

  const upstreamReq = transport.request(
    target,
    {
      method: req.method,
      headers,
      timeout: 10000,
    },
    (upstreamRes) => {
      const contentType = upstreamRes.headers['content-type'] || 'application/octet-stream';
      res.writeHead(upstreamRes.statusCode || 502, {
        'Content-Type': contentType,
        'Cache-Control': 'no-store',
      });
      upstreamRes.pipe(res);
    },
  );

  upstreamReq.on('timeout', () => {
    upstreamReq.destroy(new Error('Upstream karon-server timed out'));
  });

  upstreamReq.on('error', (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          error: `Unable to reach karon-server at ${upstreamBaseUrl}: ${err.message}`,
        }),
      );
    }
  });

  upstreamReq.end();
}

export function createDemoServer(config) {
  const proxyPrefix = '/api/proxy/karon';

  return http.createServer((req, res) => {
    const rawUrl = req.url || '/';

    if (rawUrl === '/' || rawUrl.startsWith('/?')) {
      fs.readFile(INDEX_HTML_PATH, 'utf8', (err, html) => {
        if (err) {
          res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end(`Failed to read demo/index.html: ${err.message}`);
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(html);
      });
      return;
    }

    if (rawUrl === '/demo-config.json') {
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(JSON.stringify({ karonBaseUrl: config.karonUrl }));
      return;
    }

    if (rawUrl.startsWith(`${proxyPrefix}/`)) {
      const suffixPath = rawUrl.slice(proxyPrefix.length);
      proxyToKaron(req, res, config.karonUrl, config.apiKey, suffixPath);
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const config = parseArgs(process.argv.slice(2));
  const server = createDemoServer(config);
  server.listen(config.port, '127.0.0.1', () => {
    console.log(`[karon-backstage-demo] Listening on http://127.0.0.1:${config.port}`);
    console.log(`[karon-backstage-demo] Proxying /api/proxy/karon -> ${config.karonUrl}`);
  });
}
