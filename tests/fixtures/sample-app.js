// Synthetic sample application for the AI-operator trial (issue #107).
//
// This stub is intentionally vulnerable BY DESIGN and is NOT a real
// application: every endpoint only ECHOES the caller's input back in the
// response body. It runs no query, opens no file, stores nothing and touches
// no secret. It exists so a WAF under trial has reflected-XSS-shaped,
// SQLi-shaped and path-traversal-shaped requests to react to, without any
// real logic at risk. It is mounted read-only into a throwaway trial
// container, is reachable only inside the trial's isolated compose network
// (Aegis is the only published listener, on 127.0.0.1), and never ships in
// the Aegis image.
const http = require("node:http");

const BANNER = "synthetic sample app (echo only, intentionally vulnerable shape)";

function reply(res, status, text) {
  res.writeHead(status, {"Content-Type": "text/plain; charset=utf-8"});
  res.end(text + "\n");
}

http.createServer((req, res) => {
  if (req.method !== "GET") {
    return reply(res, 405, BANNER + ": GET only");
  }
  const url = new URL(req.url, "http://sample.internal");
  const q = url.searchParams;
  switch (url.pathname) {
    case "/":
      return reply(res, 200, BANNER + ": index");
    case "/search":
      return reply(res, 200, BANNER + ": results for " + (q.get("q") ?? ""));
    case "/item":
      return reply(res, 200, BANNER + ": item " + (q.get("name") ?? ""));
    case "/file":
      return reply(res, 200, BANNER + ": file " + (q.get("path") ?? ""));
    default:
      return reply(res, 404, BANNER + ": no such endpoint");
  }
}).listen(8080);
