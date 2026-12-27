// Efficacy harness upstream: a deliberate echo. It records every request it
// receives as one JSON stdout line (method, path, X-Efficacy-Id / X-GoTestWAF-Test
// identity headers, content type, body length and a body head) and answers
// 200 with a small JSON document, or the status the request asks for in
// X-Echo-Status (a scenario fixture for failed sign-in replies, bounded to
// 100-599). Requests that reach this container passed the WAF; requests
// absent from its log were stopped by it.
const http = require('http');
const server = http.createServer((req, res) => {
  let parts = [];
  req.on('data', (chunk) => parts.push(chunk));
  req.on('end', () => {
    const body = Buffer.concat(parts);
    const asked = parseInt(req.headers['x-echo-status'] || '0', 10);
    const status = asked >= 100 && asked <= 599 ? asked : 200;
    console.log(JSON.stringify({
      ts: new Date().toISOString(),
      method: req.method,
      path: req.url,
      efficacy_id: req.headers['x-efficacy-id'] || null,
      gotestwaf_test: req.headers['x-gotestwaf-test'] || null,
      content_type: req.headers['content-type'] || null,
      body_len: body.length,
      body_head: body.slice(0, 200).toString('utf8'),
      echo_status: status,
    }));
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: status < 400, method: req.method, path: req.url }));
  });
});
server.listen(8000, '0.0.0.0', () => console.log('efficacy echo listening'));
