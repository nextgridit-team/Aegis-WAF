/* aegis-browser-suite: {"name": "route-interception"} */
"use strict";

// Regression test for the shared route control. A slowed response keeps the
// interception running while the route is removed; the old immediate unroute
// let Playwright continue the request and failed with "Route is already
// handled!" when the handler later fulfilled it.
const assert = require("node:assert/strict");
const http = require("node:http");
const { chromium } = require("playwright");
const { createRouteControl } = require("./browser-routes.cjs");

const PATTERN = "**/api/slow";

(async () => {
  const server = http.createServer((request, response) => {
    if (request.url === "/api/slow") {
      setTimeout(() => {
        response.setHeader("Content-Type", "application/json");
        response.end(JSON.stringify({ value: "from-server" }));
      }, 250);
      return;
    }
    response.setHeader("Content-Type", "text/html");
    response.end(
      "<!doctype html><title>route interception</title><body>ready</body>",
    );
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
    });
    const page = await browser.newPage();
    await page.goto(base);
    const routes = createRouteControl(page);
    let started = () => {};
    const startedPromise = new Promise((resolve) => {
      started = resolve;
    });
    let completed = 0;
    await routes.intercept(PATTERN, async (route) => {
      started();
      const response = await route.fetch();
      const data = await response.json();
      data.value = "changed-by-interception";
      await route.fulfill({ response, json: data });
      completed += 1;
    });
    const fetched = page.evaluate(async () => (await fetch("/api/slow")).json());
    await startedPromise;
    await routes.release(PATTERN);
    assert.equal(
      completed,
      1,
      "release must wait for the running interception to finish",
    );
    assert.equal((await fetched).value, "changed-by-interception");
    const passthrough = await page.evaluate(
      async () => (await fetch("/api/slow")).json(),
    );
    assert.equal(
      passthrough.value,
      "from-server",
      "requests pass through after the route is removed",
    );

    // A handler error is reported to the caller of the interception and again
    // when the route is released; it is never swallowed.
    const fake = {
      handlers: new Map(),
      removed: [],
      async route(pattern, handler) {
        this.handlers.set(pattern, handler);
      },
      async unroute(pattern, handler) {
        assert.equal(this.handlers.get(pattern), handler);
        this.handlers.delete(pattern);
        this.removed.push(pattern);
      },
    };
    const failing = createRouteControl(fake);
    const failure = new Error("interception failed");
    await failing.intercept("**/api/fail", async () => {
      throw failure;
    });
    await assert.rejects(
      fake.handlers.get("**/api/fail")({}, {}),
      (error) => error === failure,
    );
    await assert.rejects(
      failing.release("**/api/fail"),
      (error) => error === failure,
    );
    assert.deepEqual(fake.removed, ["**/api/fail"]);

    const gated = createRouteControl(fake);
    let finish = () => {};
    const gate = new Promise((resolve) => {
      finish = resolve;
    });
    await gated.intercept("**/api/gate", async () => {
      await gate;
    });
    const running = fake.handlers.get("**/api/gate")();
    const released = gated.release("**/api/gate");
    let releasedEarly = false;
    released.then(() => {
      releasedEarly = true;
    });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(releasedEarly, false, "release waits for a running interception");
    assert.deepEqual(fake.removed, ["**/api/fail"]);
    finish();
    await running;
    await released;
    assert.deepEqual(fake.removed, ["**/api/fail", "**/api/gate"]);

    console.log(
      "PASS: route interception waits for the slowed handler before unroute, passes requests through afterwards, and reports handler errors.",
    );
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
