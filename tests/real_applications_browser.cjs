/* aegis-browser-suite: {"skip": "measurement tool driver; run through tests/real_applications.py"} */
/* Drive one real application in a real browser and record every request.
 *
 * Started by tests/real_applications.py for each application and run phase.
 * Loads the application's scenario module (tests/real_applications/<app>.cjs),
 * creates a Chromium context, and records every response with its
 * X-Request-ID header so the Python harness can join the browser's actions to
 * Aegis access-log rows.  Nothing here knows about any one application.
 */
const { chromium, request } = require("playwright");
const fs = require("node:fs");
const path = require("node:path");

const MAX_BODY = 262144;

function argument(name, fallback = "") {
  const prefix = `--${name}=`;
  const found = process.argv.slice(2).find((item) => item.startsWith(prefix));
  return found ? found.slice(prefix.length) : fallback;
}

function decodeBody(request) {
  let buffer = null;
  try {
    buffer = request.postDataBuffer();
  } catch (error) {
    buffer = null;
  }
  if (!buffer || buffer.length === 0) return { post_data: null, post_data_b64: null };
  const slice = buffer.length > MAX_BODY ? buffer.subarray(0, MAX_BODY) : buffer;
  const contentType = (request.headers()["content-type"] || "").toLowerCase();
  const textual = !contentType || /json|form|text|xml|graphql|javascript|urlencoded|multipart/.test(contentType);
  let text = null;
  if (textual) {
    try {
      text = slice.toString("utf8");
      if (text.includes("\uFFFD")) text = null;
    } catch (error) {
      text = null;
    }
  }
  if (text !== null) return { post_data: text, post_data_b64: null };
  return { post_data: null, post_data_b64: slice.toString("base64") };
}

(async () => {
  const scenarioFile = argument("scenario");
  const baseURL = argument("base-url");
  const out = argument("out");
  const uploads = argument("uploads");
  const stateFile = argument("state");
  const hostResolver = argument("host-resolver");
  const apiBase = argument("api-base") || baseURL;
  const apiHost = argument("api-host");
  if (!scenarioFile || !baseURL || !out) {
    console.error("usage: real_applications_browser.cjs --scenario=F --base-url=U --out=J --uploads=D --state=J [--host-resolver=LIST]");
    process.exit(2);
  }
  const state = stateFile ? JSON.parse(fs.readFileSync(stateFile, "utf8")) : {};
  const args = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"];
  if (hostResolver) args.push(`--host-resolver-rules=${hostResolver}`);
  const secureOrigin = argument("secure-origin");
  if (secureOrigin) args.push(`--unsafely-treat-insecure-origin-as-secure=${secureOrigin}`);
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE || undefined,
    headless: true,
    args,
  });
  const contextOptions = {
    baseURL,
    ignoreHTTPSErrors: true,
    viewport: { width: 1440, height: 1000 },
    reducedMotion: "reduce",
  };
  const context = await browser.newContext(contextOptions);
  const page = await context.newPage();
  const tasks = [];
  const responses = [];
  let action = "start";

  const record = (response, extra = {}) => {
    const request = response.request();
    const headers = response.headers();
    const requestId = headers["x-request-id"] || headers["X-Request-ID"] || "";
    const body = decodeBody(request);
    const entry = {
      action,
      method: request.method(),
      url: request.url(),
      status: response.status(),
      request_id: requestId,
      headers: request.headers(),
      resource_type: request.resourceType(),
      ...body,
      ...extra,
    };
    responses.push(entry);
    return entry;
  };
  const attachRecorder = (targetPage) => {
    targetPage.on("response", (response) => {
      try {
        record(response);
      } catch (error) {
        responses.push({ action, error: String(error), url: response.url() });
      }
    });
    targetPage.on("pageerror", (error) => pageErrors.push(error.message));
  };
  const pageErrors = [];
  attachRecorder(page);

  let failed = null;
  const ctx = {
    page,
    context,
    baseURL,
    uploads,
    state,
    argument,
    async freshPage() {
      const freshContext = await browser.newContext(contextOptions);
      const freshPage = await freshContext.newPage();
      attachRecorder(freshPage);
      ctx.page = freshPage;
      ctx.context = freshContext;
      return freshPage;
    },
    async task(name, fn) {
      action = name;
      const started = Date.now();
      try {
        await fn(ctx);
        tasks.push({ name, ok: true, ms: Date.now() - started });
        console.log(`TASK PASS: ${name}`);
      } catch (error) {
        const raw = error && error.message ? error.message : String(error);
        const message = raw.split("\n").slice(0, 4).join(" | ").slice(0, 700);
        tasks.push({ name, ok: false, error: message, ms: Date.now() - started });
        console.log(`TASK FAIL: ${name}: ${message}`);
        try {
          await ctx.page.screenshot({ path: out.replace(/\.json$/, "") + "-fail.png" }).catch(() => {});
        } catch (shot) {
          // screenshot is diagnostic only
        }
      }
    },
    async api(method, target, options = {}) {
      const headers = { ...(options.headers || {}) };
      if (apiHost) headers.Host = apiHost;
      const url = /^https?:/.test(target) ? target : apiBase.replace(/\/$/, "") + (target.startsWith("/") ? target : `/${target}`);
      const client = await request.newContext({ ignoreHTTPSErrors: true });
      let response;
      try {
        response = await client.fetch(url, { method, maxRedirects: 0, ...options, headers });
      } finally {
        await client.dispose().catch(() => {});
      }
      const responseHeaders = typeof response.headers === "function" ? await response.headers() : {};
      const requestId = responseHeaders["x-request-id"] || "";
      const recorded = {
        action,
        method,
        url: response.url(),
        status: response.status(),
        request_id: requestId,
        headers: options.headers || {},
        resource_type: "api",
        post_data: options.data !== undefined && typeof options.data === "string" ? options.data : null,
        post_data_b64: options.data !== undefined && typeof options.data !== "string"
          ? Buffer.from(JSON.stringify(options.data)).toString("base64") : null,
        api_headers: responseHeaders,
      };
      responses.push(recorded);
      let body = "";
      try {
        body = await response.text();
      } catch (error) {
        body = "";
      }
      return { status: response.status(), headers: responseHeaders, body };
    },
    async inPage(method, target, options = {}) {
      return await page.evaluate(async ({ method, target, headers, body }) => {
        const response = await fetch(target, { method, headers, body, credentials: "same-origin", redirect: "manual" });
        const text = await response.text();
        return { status: response.status, body: text };
      }, { method, target, headers: options.headers || {}, body: options.body === undefined ? null : options.body });
    },
  };

  try {
    const scenario = require(path.resolve(scenarioFile));
    const run = typeof scenario === "function" ? scenario : scenario.run;
    if (typeof run !== "function") throw new Error(`scenario ${scenarioFile} exports no run function`);
    await run(ctx);
  } catch (error) {
    failed = error && error.stack ? error.stack : String(error);
  } finally {
    const result = { baseURL, tasks, responses, pageErrors, error: failed };
    fs.writeFileSync(out, JSON.stringify(result, null, 2));
    await browser.close().catch(() => {});
  }
  console.log(`RESULT: ${tasks.filter((t) => t.ok).length}/${tasks.length} tasks passed, ${responses.length} responses recorded`);
  process.exit(failed ? 1 : 0);
})();
