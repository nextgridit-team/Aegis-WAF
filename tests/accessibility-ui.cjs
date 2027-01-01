/* aegis-browser-suite: {"name": "accessibility", "timeout": 420} */
/* Dashboard accessibility suite (issue #349): production bundle, stubbed API.
 *
 * Walks every dashboard view at 1440 and 390 px in light and dark themes and
 * checks:
 * - axe-core (WCAG 2.0/2.1/2.2 A and AA tags) has no serious or critical
 *   violations;
 * - every visible text node meets its WCAG contrast threshold, every text is
 *   at least 12 px, and form, button, chart-line and focus-ring non-text
 *   contrast is at least 3:1, both themes;
 * - every click target is at least 24 px (inline links inside a sentence use
 *   the WCAG 2.5.8 inline exception);
 * - at 390 px the mobile menu opens with the keyboard, moves focus into the
 *   drawer, exposes every destination and returns focus on Escape;
 * - the recent-requests client cell stays one line instead of stacking its
 *   notes vertically.
 *
 * The contrast audit is written to BROWSER_ARTIFACT_DIR (default
 * /tmp/aegis-accessibility-ui/contrast-audit.json).
 */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { createFixtures, attachApi } = require("./accessibility-fixtures.cjs");

const repo = path.join(__dirname, "..");
const OUT = process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-accessibility-ui";
fs.mkdirSync(OUT, { recursive: true });
const axeSource = fs.readFileSync(
  path.join(path.dirname(require.resolve("axe-core")), "axe.min.js"),
  "utf8",
);

const ROUTES = [
  "dashboard",
  "applications",
  "applications/2",
  "applications/2/declarations",
  "applications/2/protection",
  "applications/2/traffic",
  "traffic",
  "activity",
  "activity/audit",
  "policies",
  "rules",
  "address-objects",
  "application-access",
  "ai",
  "proposals",
  "certificates",
  "authorities",
  "alerts",
  "system",
  "account",
  "cloudflare",
  "policies/7/edit",
  "requests/31",
  "live-map",
];
// One distinctive rendered value per route, from the deterministic fixtures.
// The walk waits for it before running axe and the audits, so a slow render
// cannot be audited while it still shows a loading skeleton.
const ROUTE_READY = {
  dashboard: "Traffic over time",
  applications: "Payments API",
  "applications/2": "Routing & TLS",
  "applications/2/declarations": "No fields declared",
  "applications/2/protection": "Office VPN bypass",
  "applications/2/traffic": "Recent traffic",
  traffic: "Captured samples appear here after capture is enabled",
  activity: "Application requests",
  "activity/audit": "5 events",
  policies: "External traffic baseline",
  rules: "Rules you create or import appear here",
  "address-objects": "Office VPN",
  "application-access": "Active sign-in sessions appear here",
  ai: "nudge",
  proposals: "Activate rule",
  certificates: "0 automatically managed",
  authorities: "Certificate authority accounts appear here",
  alerts: "Alert inbox",
  system: "Rate-limit state",
  account: "Administrators",
  cloudflare: "Required permissions",
  "policies/7/edit": "External traffic baseline · version 12",
  "requests/31": "Verification required",
  "live-map": "Live request log",
};
const VIEWPORTS = [
  { width: 1440, height: 1000 },
  { width: 390, height: 844 },
];
const THEMES = ["light", "dark"];

function auditPage() {
  const TEXT_CONTRAST = 4.5;
  const LARGE_TEXT_CONTRAST = 3;
  const NON_TEXT_CONTRAST = 3;
  const TARGET_SIZE_PX = 24;
  const LARGE_TEXT_PX = 24;
  const LARGE_BOLD_TEXT_PX = 18.66;
  const parse = (value) => {
    if (!value) return null;
    const match = value.match(/rgba?\(([^)]+)\)/);
    if (!match) return null;
    const parts = match[1].split(/[ ,/]+/).map(Number);
    return { r: parts[0], g: parts[1], b: parts[2], a: parts[3] ?? 1 };
  };
  const blend = (fg, bg) => ({
    r: fg.r * fg.a + bg.r * (1 - fg.a),
    g: fg.g * fg.a + bg.g * (1 - fg.a),
    b: fg.b * fg.a + bg.b * (1 - fg.a),
    a: 1,
  });
  const luminance = (color) => {
    const channel = (v) => {
      const s = v / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
  };
  const contrast = (a, b) =>
    (Math.max(luminance(a), luminance(b)) + 0.05) /
    (Math.min(luminance(a), luminance(b)) + 0.05);
  const backgroundOf = (el) => {
    const stack = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = getComputedStyle(cur);
      const color = parse(style.backgroundColor);
      if (color && color.a > 0) stack.push(color);
      cur = cur.parentElement;
    }
    const rootStyle = getComputedStyle(document.documentElement);
    const rootColor = parse(rootStyle.backgroundColor) || { r: 255, g: 255, b: 255, a: 1 };
    let base = rootColor.a < 1 ? blend(rootColor, { r: 255, g: 255, b: 255, a: 1 }) : rootColor;
    for (let i = stack.length - 1; i >= 0; i--) base = blend(stack[i], base);
    return base;
  };
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1) return false;
    const style = getComputedStyle(el);
    if (style.visibility === "hidden" || style.display === "none" || Number(style.opacity) === 0)
      return false;
    const closed = el.closest("details:not([open])");
    if (closed && !el.closest("summary")) return false;
    return true;
  };
  const describe = (el) =>
    el.tagName.toLowerCase() +
    (el.id ? "#" + el.id : "") +
    (typeof el.className === "string" && el.className
      ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".")
      : "");
  const textBad = [];
  const sizeBad = [];
  let minTextRatio = Infinity;
  let textChecks = 0;
  for (const el of document.querySelectorAll("body *")) {
    if (!visible(el)) continue;
    if (el.closest("script,style,noscript,.skip")) continue;
    if (el instanceof SVGElement) continue;
    const direct = [...el.childNodes]
      .filter((node) => node.nodeType === 3)
      .map((node) => node.textContent.trim())
      .join("");
    if (!direct) continue;
    const style = getComputedStyle(el);
    const size = parseFloat(style.fontSize);
    if (size < 12) sizeBad.push({ el: describe(el), text: direct.slice(0, 30), size });
    const fg = parse(style.color);
    if (!fg || fg.a === 0) continue;
    const bg = backgroundOf(el);
    const fgBlended = fg.a < 1 ? blend(fg, bg) : fg;
    const ratio = contrast(fgBlended, bg);
    const large =
      size >= LARGE_TEXT_PX || (size >= LARGE_BOLD_TEXT_PX && Number(style.fontWeight) >= 700);
    const required = large ? LARGE_TEXT_CONTRAST : TEXT_CONTRAST;
    minTextRatio = Math.min(minTextRatio, ratio);
    textChecks++;
    if (ratio < required)
      textBad.push({
        el: describe(el),
        text: direct.slice(0, 30),
        ratio: Math.round(ratio * 100) / 100,
        required,
        fg: style.color,
        size,
      });
  }

  const targetBad = [];
  let targetChecks = 0;
  const targets = document.querySelectorAll(
    'a[href], button, input, select, textarea, summary, [role="button"], [role="switch"]',
  );
  for (const el of targets) {
    if (!visible(el)) continue;
    if (el.closest(".skip, .sidebar-scrim")) continue;
    if (el.tagName === "INPUT" && el.type === "checkbox") {
      const label = el.closest("label");
      const rect = (label || el).getBoundingClientRect();
      targetChecks++;
      if (rect.width < TARGET_SIZE_PX - 0.5 || rect.height < TARGET_SIZE_PX - 0.5)
        targetBad.push({
          el: "checkbox",
          text: (label?.innerText || el.name || "").trim().slice(0, 30),
          w: Math.round(rect.width),
          h: Math.round(rect.height),
        });
      continue;
    }
    if (el.tagName === "A" && getComputedStyle(el).display === "inline") continue;
    if (el.tagName === "path") continue;
    const rect = el.getBoundingClientRect();
    targetChecks++;
    if (rect.width < TARGET_SIZE_PX - 0.5 || rect.height < TARGET_SIZE_PX - 0.5)
      targetBad.push({
        el: describe(el),
        text: (el.getAttribute("aria-label") || el.textContent || el.name || "")
          .trim()
          .slice(0, 30),
        w: Math.round(rect.width),
        h: Math.round(rect.height),
      });
  }

  const nonTextBad = [];
  let minNonTextRatio = Infinity;
  let nonTextChecks = 0;
  const checkNonText = (label, fgValue, bg, context = "") => {
    const fg = parse(fgValue);
    if (!fg || fg.a === 0) return;
    const fgBlended = fg.a < 1 ? blend(fg, bg) : fg;
    const ratio = contrast(fgBlended, bg);
    minNonTextRatio = Math.min(minNonTextRatio, ratio);
    nonTextChecks++;
    if (ratio < NON_TEXT_CONTRAST)
      nonTextBad.push({
        el: label,
        context,
        ratio: Math.round(ratio * 100) / 100,
        colour: fgValue,
      });
  };
  const controls = document.querySelectorAll(
    'input:not([type="checkbox"]):not([type="radio"]):not([type="range"]), select, textarea, button, a.secondary',
  );
  for (const el of controls) {
    if (!visible(el)) continue;
    const style = getComputedStyle(el);
    if (style.borderTopStyle !== "none" && parseFloat(style.borderTopWidth) > 0) {
      const border = parse(style.borderTopColor);
      if (border && border.a > 0) {
        const parentBg = backgroundOf(el.parentElement || el);
        checkNonText(describe(el), style.borderTopColor, parentBg, "border");
      }
    }
  }
  for (const el of document.querySelectorAll(".chart-requests, .chart-blocks")) {
    if (!visible(el)) continue;
    const style = getComputedStyle(el);
    checkNonText(describe(el), style.stroke, backgroundOf(el.parentElement || el), "chart line");
  }
  const probe = document.createElement("div");
  document.body.appendChild(probe);
  const tokenColour = (name) => {
    probe.style.color = `var(${name})`;
    return getComputedStyle(probe).color;
  };
  const surfaces = ["--surface", "--surface-raised", "--surface-sunken"].map((name) => ({
    name,
    value: tokenColour(name),
    colour: parse(tokenColour(name)),
  }));
  const probeBg = document.createElement("div");
  document.body.appendChild(probeBg);
  probeBg.style.backgroundColor = "var(--surface)";
  for (const surface of surfaces) {
    probeBg.style.backgroundColor = `var(${surface.name})`;
    const bg = parse(getComputedStyle(probeBg).backgroundColor);
    checkNonText("focus-ring", tokenColour("--accent"), bg, surface.name);
    checkNonText("control-border-token", tokenColour("--line-strong"), bg, surface.name);
  }
  probe.remove();
  probeBg.remove();

  return {
    textBad,
    textChecks,
    minTextRatio: textChecks ? Math.round(minTextRatio * 100) / 100 : null,
    sizeBad,
    targetBad,
    targetChecks,
    nonTextBad,
    nonTextChecks,
    minNonTextRatio: nonTextChecks ? Math.round(minNonTextRatio * 100) / 100 : null,
  };
}

async function focusInfo(page) {
  return page.evaluate(() => {
    const el = document.activeElement;
    if (!el || el === document.body) return null;
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    const outline =
      style.outlineStyle !== "none" &&
      parseFloat(style.outlineWidth) >= 2 &&
      style.outlineColor !== "rgba(0, 0, 0, 0)";
    return {
      tag: el.tagName,
      action: el.dataset?.action || "",
      id: el.id || "",
      name: el.getAttribute("name") || "",
      href: el.getAttribute("href") || "",
      text: (el.getAttribute("aria-label") || el.innerText || el.value || "")
        .trim()
        .replace(/\s+/g, " ")
        .slice(0, 80),
      visible: rect.width > 0 && rect.height > 0,
      outline,
      inSidebar: Boolean(el.closest("#sidebar")),
    };
  });
}

async function tabTo(page, match, { max = 160, key = "Tab" } = {}) {
  for (let i = 0; i < max; i++) {
    await page.keyboard.press(key);
    const info = await focusInfo(page);
    if (info && match(info)) return info;
  }
  throw new Error("keyboard focus never reached the expected control");
}

async function waitForRoute(page, route) {
  const ready = ROUTE_READY[route];
  if (!ready) throw new Error(`no loaded-content marker for route ${route}`);
  await page.waitForFunction(
    (text) => {
      const view = document.querySelector("#view");
      if (!view || !(view.innerText || "").includes(text)) return false;
      return !view.querySelector(".loading, .skeleton, [aria-busy='true']");
    },
    ready,
    { timeout: 15000 },
  );
}

(async () => {
  const state = createFixtures();
  const server = http.createServer((req, res) => {
    const file = path.join(
      repo,
      "internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]),
    );
    if (!fs.existsSync(file)) return res.writeHead(404).end();
    res.setHeader(
      "Content-Type",
      file.endsWith(".js")
        ? "application/javascript"
        : file.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.end(fs.readFileSync(file));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
      reducedMotion: "reduce",
    });
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message.slice(0, 200)));
    await attachApi(page, state);
    await page.goto(base + "/");
    await waitForRoute(page, "dashboard");

    const auditReport = { generatedAt: new Date().toISOString(), themes: {}, checks: [], axe: [] };
    const failures = [];
    const perTheme = {};
    for (const theme of THEMES) perTheme[theme] = { minTextRatio: null, minNonTextRatio: null };
    const axeCounts = { light: 0, dark: 0, moderate: 0, seriousCritical: 0 };

    for (const theme of THEMES) {
      for (const viewport of VIEWPORTS) {
        await page.setViewportSize(viewport);
        for (const route of ROUTES) {
          await page.goto(base + "/#" + route);
          await waitForRoute(page, route);
          await page.evaluate((value) => {
            document.documentElement.dataset.theme = value;
          }, theme);
          if (!(await page.evaluate(() => typeof window.axe !== "undefined")))
            await page.addScriptTag({ content: axeSource });
          const axeResult = await page.evaluate(async () => {
            const result = await window.axe.run(document, {
              runOnly: {
                type: "tag",
                values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"],
              },
              resultTypes: ["violations"],
            });
            return {
              passes: result.passes.length,
              violations: result.violations.map((violation) => ({
                id: violation.id,
                impact: violation.impact,
                help: violation.help,
                nodes: violation.nodes.slice(0, 3).map((node) => node.target),
              })),
            };
          });
          assert.ok(axeResult.passes > 0, `axe-core reported no passes at ${route} ${theme} ${viewport.width}`);
          for (const violation of axeResult.violations) {
            axeCounts[theme] = (axeCounts[theme] || 0) + 1;
            if (violation.impact === "serious" || violation.impact === "critical") {
              axeCounts.seriousCritical++;
              failures.push(
                `axe ${theme} ${viewport.width}px ${route}: ${violation.impact} ${violation.id} ${violation.help} ${JSON.stringify(violation.nodes)}`,
              );
            } else {
              axeCounts.moderate++;
            }
          }
          const audit = await page.evaluate(auditPage);
          for (const bad of audit.textBad)
            failures.push(
              `text contrast ${theme} ${viewport.width}px ${route}: ${bad.el} "${bad.text}" ${bad.ratio} < ${bad.required}`,
            );
          for (const bad of audit.sizeBad)
            failures.push(`text size ${theme} ${viewport.width}px ${route}: ${bad.el} "${bad.text}" ${bad.size}px`);
          for (const bad of audit.targetBad)
            failures.push(
              `target size ${theme} ${viewport.width}px ${route}: ${bad.el} "${bad.text}" ${bad.w}x${bad.h}`,
            );
          for (const bad of audit.nonTextBad)
            failures.push(
              `non-text contrast ${theme} ${viewport.width}px ${route}: ${bad.el} ${bad.context} ${bad.ratio} (${bad.colour})`,
            );
          const themeEntry = perTheme[theme];
          if (audit.minTextRatio !== null)
            themeEntry.minTextRatio =
              themeEntry.minTextRatio === null
                ? audit.minTextRatio
                : Math.min(themeEntry.minTextRatio, audit.minTextRatio);
          if (audit.minNonTextRatio !== null)
            themeEntry.minNonTextRatio =
              themeEntry.minNonTextRatio === null
                ? audit.minNonTextRatio
                : Math.min(themeEntry.minNonTextRatio, audit.minNonTextRatio);
          auditReport.checks.push({
            route,
            theme,
            width: viewport.width,
            minTextRatio: audit.minTextRatio,
            minNonTextRatio: audit.minNonTextRatio,
            textChecks: audit.textChecks,
            targetChecks: audit.targetChecks,
            nonTextChecks: audit.nonTextChecks,
          });
          if (route === "policies/7/edit") {
            const scrollClearance = await page.evaluate(() => {
              const bar = document.querySelector(".policy-save-bar");
              if (!bar) return null;
              const barRect = bar.getBoundingClientRect();
              const padding =
                parseFloat(getComputedStyle(document.documentElement).scrollPaddingBottom) || 0;
              const controls = [
                ...document.querySelectorAll(
                  "#policy-form input, #policy-form select, #policy-form textarea",
                ),
              ].filter((el) => {
                const rect = el.getBoundingClientRect();
                return rect.width > 0 && rect.height > 0 && !el.closest("[hidden]");
              });
              const last = controls.at(-1);
              if (!last) return null;
              last.focus({ preventScroll: true });
              last.scrollIntoView({ block: "nearest" });
              const rect = last.getBoundingClientRect();
              return {
                barHeight: barRect.height,
                barTop: barRect.top,
                padding,
                bottom: rect.bottom,
                control: last.name || last.id || last.tagName,
              };
            });
            assert.ok(scrollClearance, `policy save bar geometry available at ${viewport.width}px`);
            assert.ok(
              scrollClearance.padding >= scrollClearance.barHeight,
              `scroll padding ${scrollClearance.padding}px is smaller than the sticky save bar ${scrollClearance.barHeight}px at ${viewport.width}px`,
            );
            assert.ok(
              scrollClearance.bottom <= scrollClearance.barTop,
              `focused control ${scrollClearance.control} sits under the sticky save bar (${scrollClearance.bottom} > ${scrollClearance.barTop}) at ${viewport.width}px`,
            );
          }
        }
      }
    }

    // Dialog controls and labels keep the same contrast and target sizes.
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.goto(base + "/#applications");
    await waitForRoute(page, "applications");
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });
    await page.getByRole("button", { name: /Add application/ }).first().click();
    await page.locator("#site-form").waitFor();
    for (const theme of THEMES) {
      for (const viewport of VIEWPORTS) {
        await page.setViewportSize(viewport);
        await page.evaluate((value) => {
          document.documentElement.dataset.theme = value;
        }, theme);
        const audit = await page.evaluate(auditPage);
        for (const bad of audit.textBad)
          failures.push(`dialog text contrast ${theme} ${viewport.width}px: ${bad.el} "${bad.text}" ${bad.ratio}`);
        for (const bad of audit.targetBad)
          failures.push(`dialog target size ${theme} ${viewport.width}px: ${bad.el} "${bad.text}" ${bad.w}x${bad.h}`);
        for (const bad of audit.nonTextBad)
          failures.push(`dialog non-text contrast ${theme} ${viewport.width}px: ${bad.el} ${bad.context} ${bad.ratio}`);
        if (audit.minTextRatio !== null)
          perTheme[theme].minTextRatio = Math.min(perTheme[theme].minTextRatio, audit.minTextRatio);
        if (audit.minNonTextRatio !== null)
          perTheme[theme].minNonTextRatio = Math.min(perTheme[theme].minNonTextRatio, audit.minNonTextRatio);
      }
    }
    await page.keyboard.press("Escape");
    await page.locator("#site-form").waitFor({ state: "detached" }).catch(() => {});

    // Mobile navigation: keyboard opens the drawer, exposes every destination,
    // and returns focus to the menu button on Escape.
    await page.setViewportSize({ width: 390, height: 844 });
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });
    await page.goto(base + "/#dashboard");
    await page.reload();
    await page.getByRole("region", { name: "Recent requests", exact: true }).waitFor({ timeout: 15000 });
    await page.waitForTimeout(250);
    const menuStop = await tabTo(page, (info) => info.action === "toggle-menu" && info.visible, { max: 40 });
    assert.equal(menuStop.text, "Open menu");
    assert.ok(menuStop.outline, "the mobile menu button shows a focus ring");
    await page.keyboard.press("Enter");
    await page.waitForTimeout(300);
    assert.equal(await page.locator("body").evaluate((body) => body.classList.contains("menu-open")), true);
    assert.equal(await page.locator('[data-action="toggle-menu"]').getAttribute("aria-expanded"), "true");
    const afterOpen = await focusInfo(page);
    assert.ok(afterOpen && afterOpen.inSidebar, "opening the mobile menu moves focus into the drawer");
    const destinations = await page.evaluate(() => {
      const drawer = document.getElementById("sidebar");
      const rect = drawer.getBoundingClientRect();
      return [...drawer.querySelectorAll("nav .nav-page-link")].map((link) => {
        const box = link.getBoundingClientRect();
        const style = getComputedStyle(link);
        return {
          label: link.textContent.trim(),
          href: link.getAttribute("href"),
          visible: box.width > 0 && box.height > 0 && style.visibility !== "hidden",
          height: box.height,
          insideDrawer: box.left >= rect.left - 1 && box.right <= rect.right + 1,
        };
      });
    });
    assert.ok(destinations.length >= 16, `all navigation destinations are in the drawer (${destinations.length})`);
    for (const destination of destinations) {
      assert.ok(destination.visible, `mobile nav exposes ${destination.label}`);
      assert.ok(destination.insideDrawer, `mobile nav keeps ${destination.label} inside the drawer`);
      assert.ok(destination.height >= 24, `mobile nav ${destination.label} target height ${destination.height}`);
    }
    const visited = new Set();
    for (let i = 0; i < 60; i++) {
      const info = await focusInfo(page);
      if (info && info.tag === "A" && info.inSidebar && info.href.startsWith("#")) visited.add(info.text);
      if (visited.size >= destinations.length) break;
      await page.keyboard.press("Tab");
    }
    const labels = destinations.map((destination) => destination.label);
    for (const label of labels)
      assert.ok(
        [...visited].some((text) => text === label || text.startsWith(label)),
        `mobile nav destination ${label} is reachable with Tab`,
      );
    await page.keyboard.press("Escape");
    await page.waitForTimeout(250);
    assert.equal(await page.locator("body").evaluate((body) => body.classList.contains("menu-open")), false);
    const afterClose = await focusInfo(page);
    assert.ok(afterClose && afterClose.action === "toggle-menu", "Escape closes the menu and returns focus");

    // Recent requests keeps the client cell on one line, not a vertical stack
    // of block notes, with no cell restacked on a phone.
    await page.goto(base + "/#dashboard");
    await page.reload();
    await page.getByRole("region", { name: "Recent requests", exact: true }).waitFor({ timeout: 15000 });
    const recent = await page.evaluate(() => {
      const region = [...document.querySelectorAll('[role="region"]')].find(
        (element) => element.getAttribute("aria-label") === "Recent requests",
      );
      if (!region) return { error: "Recent requests region missing" };
      const firstRow = region.querySelector("tbody tr");
      const clientWrap = firstRow.querySelector(".recent-client");
      const client = clientWrap ? clientWrap.closest("td") : null;
      if (!client) return { error: "Recent requests client cell missing" };
      const smalls = [...client.querySelectorAll("small")];
      const lineBoxes = new Set();
      const walker = document.createTreeWalker(client, NodeFilter.SHOW_TEXT);
      const range = document.createRange();
      while (walker.nextNode()) {
        if (!walker.currentNode.textContent.trim()) continue;
        range.selectNodeContents(walker.currentNode);
        for (const box of range.getClientRects())
          if (box.height > 0) lineBoxes.add(Math.round(box.top));
      }
      return {
        tabindex: region.getAttribute("tabindex"),
        display: getComputedStyle(firstRow.children[0]).display,
        clientHtml: client.innerHTML,
        hasWrap: Boolean(clientWrap),
        wrapWhiteSpace: clientWrap ? getComputedStyle(clientWrap).whiteSpace : "",
        wrapHeight: clientWrap ? clientWrap.getBoundingClientRect().height : 0,
        smallDisplays: smalls.map((small) => getComputedStyle(small).display),
        textTops: lineBoxes.size,
      };
    });
    assert.ok(!recent.error, recent.error);
    assert.equal(recent.tabindex, "0", "the table scroll region is focusable");
    assert.equal(recent.display, "table-cell", "recent request cells stay a table, not stacked blocks");
    assert.ok(recent.hasWrap, "the recent-requests client cell has a single inline wrapper");
    assert.equal(recent.wrapWhiteSpace, "nowrap", "the client cell stays one line");
    assert.ok(
      recent.smallDisplays.every(
        (display) => display === "inline" || display === "none",
      ),
      `client notes render inline or yield at narrow widths, never stacked: ${recent.smallDisplays.join(",")}`,
    );
    assert.ok(
      recent.wrapHeight < 36,
      `the client cell takes one line (${Math.round(recent.wrapHeight)} px)`,
    );
    assert.ok(
      recent.textTops <= 1,
      `the client cell does not require vertical stacking (${recent.textTops} lines)`,
    );

    for (const error of pageErrors) failures.push("page error: " + error);
    assert.deepEqual(failures, [], "accessibility findings:\n" + failures.join("\n"));
    assert.equal(axeCounts.seriousCritical, 0, "no serious or critical axe-core violations");
    assert.ok(perTheme.light.minTextRatio >= 4.5, `light text contrast ${perTheme.light.minTextRatio}`);
    assert.ok(perTheme.dark.minTextRatio >= 4.5, `dark text contrast ${perTheme.dark.minTextRatio}`);
    assert.ok(perTheme.light.minNonTextRatio >= 3, `light non-text ${perTheme.light.minNonTextRatio}`);
    assert.ok(perTheme.dark.minNonTextRatio >= 3, `dark non-text ${perTheme.dark.minNonTextRatio}`);
    auditReport.themes = perTheme;
    auditReport.axe = axeCounts;
    fs.writeFileSync(path.join(OUT, "contrast-audit.json"), JSON.stringify(auditReport, null, 2));
    console.log(
      `PASS: accessibility across ${ROUTES.length} views at 1440 and 390 px in light and dark; ` +
        `axe-core serious/critical violations ${axeCounts.seriousCritical}; ` +
        `text contrast light ${perTheme.light.minTextRatio}:1 dark ${perTheme.dark.minTextRatio}:1; ` +
        `non-text contrast light ${perTheme.light.minNonTextRatio}:1 dark ${perTheme.dark.minNonTextRatio}:1; ` +
        "keyboard mobile menu with every destination, 24 px targets, and a single-line recent-requests client cell.",
    );
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((error) => {
  console.error(error.stack || error.message || error);
  process.exit(1);
});
