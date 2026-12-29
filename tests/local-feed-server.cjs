/* Serves the complete browser suite's checked-in rule feeds and country
   database over HTTPS inside the isolated test network. tests/acme-browser.py
   supplies the certificate, files and private-network address; nothing here
   contacts another host. */
const fs = require("node:fs");
const https = require("node:https");

const required = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`missing ${name}`);
  return value;
};

const files = {
  "/repos/nextgridit-team/Aegis-WAF/contents/rules/starter.json": {
    path: required("FEED_STARTER"),
    type: "application/json",
  },
  "/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release.json": {
    path: required("FEED_RELEASE_V1"),
    type: "application/json",
  },
  "/repos/nextgridit-team/Aegis-WAF/contents/rules/community/community-rules.zip":
    { path: required("FEED_PACKAGE_V1"), type: "application/zip" },
  "/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release-v5.json": {
    path: required("FEED_RELEASE"),
    type: "application/json",
  },
  "/repos/nextgridit-team/Aegis-WAF/contents/rules/community/community-rules-v5.zip":
    { path: required("FEED_PACKAGE"), type: "application/zip" },
};

const geo = { path: required("FEED_GEO"), type: "application/gzip" };

const server = https.createServer(
  {
    cert: fs.readFileSync(required("FEED_CERT")),
    key: fs.readFileSync(required("FEED_KEY")),
  },
  (request, response) => {
    const pathname = new URL(request.url, "https://local.invalid").pathname;
    response.on("finish", () => {
      process.stdout.write(`${request.method} ${pathname} ${response.statusCode}\n`);
    });
    if (request.method !== "GET") {
      response.writeHead(405).end();
      return;
    }
    const entry = files[pathname] ||
      (/^\/free\/dbip-country-lite-[0-9]{4}-[0-9]{2}\.mmdb\.gz$/.test(pathname)
        ? geo
        : null);
    if (!entry) {
      response.writeHead(404).end();
      return;
    }
    let raw;
    try {
      raw = fs.readFileSync(entry.path);
    } catch {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, {
      "Content-Type": entry.type,
      "Content-Length": raw.length,
      "Cache-Control": "no-store",
    });
    response.end(raw);
  },
);

server.listen(443, "0.0.0.0", () => {
  process.stdout.write("local feed server listening on 443\n");
});
