// Traffic-benchmark upstream fixture: answers every request with a fixed body,
// a large benign HTML page for /benchmark/* response-inspection work, and a
// database-error body for /benchmark-response-canary so the harness can prove
// response inspection is active. Requests carrying X-Benchmark-Id or the canary marker
// are logged as one JSON line each for leak and timing checks; normal visitor
// traffic is not logged.
const http = require('http');

const MARKER = 'aegis-canary-7f3a';
const VISITOR_BODY = 'benchmark visitor response';
const HEAVY_HTML = '<!doctype html><html><head><title>Benchmark page</title></head><body><main>'
  + '<h1>benchmark response start</h1>'
  + 'ordinary page content for response inspection '.repeat(3000)
  + '</main></body></html>';
const CANARY_HTML = '<!doctype html><html><body>Database error: ORA-00933: internal database credentials</body></html>';
const server = http.createServer((req, res) => {
  const id = req.headers['x-benchmark-id'] || req.headers['x-exhaustion-id'] || null;
  let bytes = 0;
  let marker = false;
  const check = (chunk) => {
    bytes += chunk.length;
    if (!marker && chunk.includes(MARKER)) {
      marker = true;
    }
  };
  req.on('data', check);
  req.on('end', () => {
    const canary = Boolean(req.headers['x-exhaustion-canary']) || marker
      || req.url.includes(MARKER);
    if (id || canary) {
      console.log(JSON.stringify({
        ts: new Date().toISOString(),
        benchmark_id: id,
        method: req.method,
        path: req.url.slice(0, 120),
        canary,
        body_len: bytes,
      }));
    }
    if (req.url.startsWith('/benchmark-response-canary')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(CANARY_HTML);
      return;
    }
    if (req.url.startsWith('/benchmark/')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(HEAVY_HTML);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(VISITOR_BODY);
  });
  req.on('aborted', () => {
    if (id) {
      console.log(JSON.stringify({ ts: new Date().toISOString(), benchmark_id: id, aborted: true, body_len: bytes }));
    }
  });
});
server.requestTimeout = 120000;
server.headersTimeout = 60000;
server.keepAliveTimeout = 10000;
server.listen(8000, '0.0.0.0', () => console.log('traffic benchmark upstream listening'));
