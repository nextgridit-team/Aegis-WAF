// Resource-exhaustion harness upstream: records every request it receives as
// one JSON stdout line and answers 200 with a small JSON document. Requests
// carrying X-Exhaustion-Id passed the WAF (or were admitted by design); the
// harness reads this log with `docker logs` to tell what reached the origin.
// canary is true when a request carries X-Exhaustion-Canary or the marker
// text, which the baseline policy blocks when it inspects the request.
const http = require('http');

const MARKER = 'aegis-canary-7f3a';
const server = http.createServer((req, res) => {
  const id = req.headers['x-exhaustion-id'] || null;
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
    const head = req.url.slice(0, 120);
    const canary = Boolean(req.headers['x-exhaustion-canary']) || marker
      || req.url.includes(MARKER);
    if (id || canary) {
      console.log(JSON.stringify({
        ts: new Date().toISOString(),
        exhaustion_id: id,
        method: req.method,
        path: head,
        canary,
        body_len: bytes,
      }));
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, received: bytes }));
  });
  req.on('aborted', () => {
    if (id) {
      console.log(JSON.stringify({ ts: new Date().toISOString(), exhaustion_id: id, aborted: true, body_len: bytes }));
    }
  });
});
server.requestTimeout = 120000;
server.headersTimeout = 60000;
server.keepAliveTimeout = 10000;
server.listen(8000, '0.0.0.0', () => console.log('resource exhaustion upstream listening'));
