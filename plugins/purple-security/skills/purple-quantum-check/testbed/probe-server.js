// Wraps the Vercel-style handler in a plain HTTP server so the probe runs in Docker.
// PQ_ALLOW_PRIVATE=1 is for this testbed only: it lets the probe scan the vulnsite container.
const http = require('http');
const handler = require('./pq-scan.js');
http.createServer((req, res) => {
  if (req.url.startsWith('/healthz')) { res.end('ok'); return; }
  if (req.url.startsWith('/api/pq-scan')) return handler(req, res);
  res.statusCode = 404; res.end('not found');
}).listen(8080, () => console.log('probe on :8080'));
