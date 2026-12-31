// Recording reverse proxy for the efficacy harness: forwards GoTestWAF's HTTP
// requests to the gateway unchanged, keeping the requested Host header, and
// writes one JSON line per request with the stable GoTestWAF test hash and the
// gateway's X-Request-ID response header. tests/efficacy.py adds it in front
// of the gateway only when --request-records is set, so decisions, matched
// rules, scores and inspection state of every GoTestWAF request can be joined
// with Aegis's own log records.
const http = require('http');

const target = new URL(process.env.AEGIS_UPSTREAM || 'http://app:8080');
const listenPort = Number(process.env.RECORDER_PORT || '8080');

const server = http.createServer((req, res) => {
  const debug = req.headers['x-gotestwaf-test'] || '';
  let recorded = false;
  const record = (requestId, status, error) => {
    if (recorded) {
      return;
    }
    recorded = true;
    const line = { gotestwaf_test: debug, request_id: requestId || '', status: status || 0 };
    if (error) {
      line.error = error;
    }
    process.stdout.write(JSON.stringify(line) + '\n');
  };
  const proxyReq = http.request({
    host: target.hostname,
    port: target.port || 80,
    method: req.method,
    path: req.url,
    headers: { ...req.headers },
  }, (proxyRes) => {
    record(proxyRes.headers['x-request-id'], proxyRes.statusCode, null);
    const headers = { ...proxyRes.headers };
    delete headers.connection;
    delete headers['keep-alive'];
    res.writeHead(proxyRes.statusCode, headers);
    proxyRes.pipe(res);
  });
  proxyReq.on('error', (err) => {
    if (recorded) {
      return;
    }
    record('', 0, err.code || 'proxy-error');
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'upstream request failed' }));
    }
  });
  req.on('error', () => {});
  req.on('aborted', () => proxyReq.destroy());
  req.pipe(proxyReq);
});

server.listen(listenPort, '0.0.0.0', () => console.log('gotestwaf recorder listening'));
