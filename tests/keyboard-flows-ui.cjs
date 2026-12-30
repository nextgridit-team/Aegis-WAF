/* aegis-browser-suite: {"name": "keyboard-flows", "timeout": 360} */
/* Keyboard-only operator flows (issue #349): production bundle, stubbed API.
 *
 * Drives the six operator jobs using only Tab, Shift+Tab, typing, Enter and
 * Escape — never a pointer — and asserts each step reaches its result:
 * 1. create an application and land on its policy assignment;
 * 2. open a blocked request's details from the dashboard;
 * 3. draft and save a scoped exception for a legitimate match;
 * 4. check the internal network scope against an external policy assignment;
 * 5. review an agent proposal and roll back the agent's policy change;
 * 6. check health, expand replica resources and read the System page.
 *
 * Every focused control shows the shared focus ring, stays inside the viewport
 * and is not covered by another element.
 */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { createFixtures, attachApi } = require("./accessibility-fixtures.cjs");

const repo = path.join(__dirname, "..");

async function focusInfo(page) {
  return page.evaluate(() => {
    const el = document.activeElement;
    if (!el || el === document.body) return null;
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    let covered = "";
    if (cx < 0 || cy < 0 || cx > innerWidth || cy > innerHeight) {
      covered = "offscreen";
    } else {
      const top = document.elementFromPoint(cx, cy);
      if (top && top !== el && !el.contains(top) && !el.closest("label")?.contains(top)) {
        covered =
          top.tagName.toLowerCase() +
          (top.id ? "#" + top.id : "") +
          (typeof top.className === "string" && top.className
            ? "." + top.className.trim().split(/\s+/)[0]
            : "");
      }
    }
    return {
      tag: el.tagName,
      id: el.id || "",
      name: el.getAttribute("name") || "",
      href: el.getAttribute("href") || "",
      value: typeof el.value === "string" ? el.value : "",
      text: (el.getAttribute("aria-label") || el.innerText || el.value || "")
        .trim()
        .replace(/\s+/g, " ")
        .slice(0, 120),
      dataset: { ...el.dataset },
      visible: rect.width > 0 && rect.height > 0,
      outline: style.outlineStyle !== "none" && parseFloat(style.outlineWidth) >= 2,
      outlineWidth: parseFloat(style.outlineWidth),
      covered,
      inSidebar: Boolean(el.closest("#sidebar")),
      inGroupTabs: Boolean(el.closest(".group-tabs")),
    };
  });
}

async function tabTo(page, description, match, { key = "Tab", max = 220 } = {}) {
  let last = null;
  const seen = [];
  for (let i = 0; i < max; i++) {
    await page.keyboard.press(key);
    const info = await focusInfo(page);
    last = info;
    if (info) seen.push(`${info.tag}${info.dataset.action ? ":" + info.dataset.action : ""}:${info.text.slice(0, 20)}`);
    if (!info || !match(info)) continue;
    assert.ok(info.visible, `${description}: focused control is visible`);
    assert.ok(info.outline, `${description}: focused control shows a visible focus ring`);
    assert.equal(info.covered, "", `${description}: focused control is not obscured (${info.covered})`);
    return info;
  }
  throw new Error(
    `${description}: keyboard focus never reached the control (last ${last ? last.tag + " " + last.text.slice(0, 40) : "none"}; seen ${seen.slice(-8).join(" | ")})`,
  );
}

async function activate(page, description, match, options = {}) {
  const info = await tabTo(page, description, match, options);
  await page.keyboard.press("Enter");
  return info;
}

async function startAt(page, base, route) {
  await page.goto(base + "/#" + route);
  await page.reload();
  await page.waitForTimeout(700);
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
    const errors = [];
    const dialogs = [];
    page.on("pageerror", (error) => errors.push(error.message.slice(0, 200)));
    page.on("dialog", async (dialog) => {
      dialogs.push({ type: dialog.type(), message: dialog.message() });
      await dialog.accept();
    });
    await attachApi(page, state);

    // Job 1 — create an application and confirm its policy assignment.
    await startAt(page, base, "applications");
    await page.locator("#application-list tbody tr").first().waitFor();
    await activate(page, "Add application", (info) =>
      info.tag === "BUTTON" && info.dataset.action === "new-site" && info.text.includes("Add application"),
    );
    await page.locator("#site-form").waitFor();
    assert.equal(await page.locator("dialog[open]").count(), 1);
    const firstName = await focusInfo(page);
    assert.equal(firstName?.name, "name", "the create dialog starts on the name field");
    await page.keyboard.type("Field trial");
    await tabTo(page, "Domains field", (info) => info.name === "hostnames");
    await page.keyboard.type("field.example.com");
    await tabTo(page, "Upstream field", (info) => info.name === "upstream");
    await page.keyboard.type("http://192.0.2.20:8000");
    // The form has two steps: Continue validates the Connection step and moves
    // focus to the first shown control of the Protection step.
    await activate(page, "Continue", (info) =>
      info.tag === "BUTTON" && info.text.startsWith("Continue"),
    );
    await page.locator('[data-site-step="protection"]').waitFor();
    const policySelect = await focusInfo(page);
    assert.equal(
      policySelect?.name,
      "initial_policy_id",
      "the protection step starts on the initial policy",
    );
    assert.ok(policySelect.visible, "the initial policy selector is visible");
    assert.ok(policySelect.outline, "the initial policy selector shows a focus ring");
    assert.equal(policySelect.covered, "", "the initial policy selector is not obscured");
    assert.equal(policySelect.value, "9", "the default initial policy is the Observe baseline");
    await activate(page, "Save application", (info) =>
      info.tag === "BUTTON" && info.text.startsWith("Save application"),
    );
    await page.locator("#site-form").waitFor({ state: "detached" });
    await page.locator("#application-list tr").filter({ hasText: "Field trial" }).waitFor();
    const createWrite = state.writes.find(
      (entry) => entry.method === "POST" && entry.path === "/api/sites",
    );
    assert.ok(createWrite, "the application save posts to the API");
    assert.equal(createWrite.body.name, "Field trial");
    assert.equal(createWrite.body.initial_policy_id, 9);
    const createdSite = state.sites.find((site) => site.name === "Field trial");
    assert.ok(createdSite, "the fixture API created the application");
    await activate(page, "Field trial application link", (info) =>
      info.tag === "A" && info.text === "Field trial" && info.href === `#applications/${createdSite.id}`,
    );
    await page.waitForFunction((id) => location.hash === `#applications/${id}`, createdSite.id);
    await page
      .locator(`nav.workspace-tabs a[href="#applications/${createdSite.id}/protection"]`)
      .waitFor();
    await activate(page, "Protection tab", (info) =>
      info.tag === "A" &&
      info.text === "Protection" &&
      info.href === `#applications/${createdSite.id}/protection`,
    );
    await page.waitForFunction(
      (id) => location.hash === `#applications/${id}/protection`,
      createdSite.id,
    );
    await page.locator("#application-protection").waitFor();
    const job1Text = await page.locator("#application-protection").innerText();
    assert.match(job1Text, /Who gets which policy/);
    assert.match(job1Text, /Default · all other clients/);
    assert.match(job1Text, /Baseline protection/);
    assert.match(job1Text, /Observe/);

    // Edit mode — the Edit dialog of an application with an assigned policy
    // moves focus to the first control the Protection step actually shows, and
    // Back returns focus to the Connection step's first field.
    await startAt(page, base, "applications");
    await page.locator("#application-list tbody tr").first().waitFor();
    await activate(page, "Portal application row actions", (info) =>
      info.tag === "BUTTON" && info.text === "More actions",
    );
    await activate(page, "Edit Portal application", (info) =>
      info.tag === "BUTTON" && info.dataset.action === "edit-site" && info.dataset.id === "2" && info.text === "Edit",
    );
    await page.locator("#site-form").waitFor();
    assert.equal(await page.locator("dialog[open]").count(), 1);
    const editStart = await focusInfo(page);
    assert.equal(editStart?.name, "name", "the edit dialog starts on the name field");
    assert.equal(editStart.value, "Portal", "the edit dialog is prefilled with the application");
    await activate(page, "Continue", (info) =>
      info.tag === "BUTTON" && info.text.startsWith("Continue"),
    );
    await page.locator('[data-site-step="protection"]').waitFor();
    const editProtectionFocus = await focusInfo(page);
    assert.equal(editProtectionFocus?.tag, "SUMMARY", "the protection step focuses a shown summary");
    assert.equal(
      editProtectionFocus?.text,
      "Client identity, trusted proxies and bypass list",
      "the protection step focuses its first shown control",
    );
    assert.ok(editProtectionFocus.visible, "the focused summary is visible");
    assert.ok(editProtectionFocus.outline, "the focused summary shows a focus ring");
    assert.equal(editProtectionFocus.covered, "", "the focused summary is not obscured");
    await page.keyboard.press("Enter");
    const clientDetailsOpen = await page.evaluate(() => {
      const summary = [...document.querySelectorAll("#site-form details > summary")].find(
        (el) => el.textContent.trim() === "Client identity, trusted proxies and bypass list",
      );
      return Boolean(summary?.parentElement?.open);
    });
    assert.equal(clientDetailsOpen, true, "Enter opens the client identity details");
    await activate(page, "Back", (info) => info.tag === "BUTTON" && info.text === "Back");
    await page.locator('[data-site-step="connection"]').waitFor();
    const editBackFocus = await focusInfo(page);
    assert.equal(editBackFocus?.name, "name", "Back returns focus to the name field");
    assert.ok(editBackFocus.visible, "the name field is visible after Back");
    assert.ok(editBackFocus.outline, "the name field shows a focus ring after Back");
    assert.equal(editBackFocus.covered, "", "the name field is not obscured after Back");

    // Job 2 — understand why a request was blocked.
    await startAt(page, base, "dashboard");
    await page.locator("#dashboard-data .traffic-chart").waitFor({ timeout: 10000 });
    await page
      .getByRole("region", { name: "Recent requests", exact: true })
      .waitFor();
    await activate(page, "View details on the blocked request", (info) =>
      info.tag === "TR" && info.dataset.action === "request-details" && info.dataset.id === "31",
    );
    await page.waitForFunction(() => location.hash === "#requests/31");
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #31", exact: true })
      .waitFor();
    assert.equal(await page.locator("dialog[open]").count(), 0, "request details open as a page");
    const job2Text = await page.locator("#view").innerText();
    for (const expected of [
      "Verification required",
      "Detection rule matches",
      "SQL Injection Attack Detected via libinjection",
      "Decision and signals",
      "Retained request evidence",
    ])
      assert.ok(job2Text.includes(expected), `request details show ${expected}`);
    const job2Focus = await focusInfo(page);
    assert.match(job2Focus?.text || "", /Request #31/, "focus lands on the request heading");

    // Job 3 — fix a false positive safely with a seeded scoped exception.
    await startAt(page, base, "requests/31");
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #31", exact: true })
      .waitFor();
    await activate(page, "Draft exception", (info) =>
      info.tag === "BUTTON" && info.text === "Draft exception",
    );
    await page.waitForFunction(() => location.hash === "#policies/7/edit");
    await page.locator("#policy-form").waitFor();
    assert.equal(await page.locator("dialog[open]").count(), 0, "the policy editor opens as a page");
    const editorText = await page.locator("#policy-form").innerText();
    assert.match(editorText, /Unsaved exception.*request #31/);
    assert.match(editorText, /current policy \(v12\), shared by 3/);
    const seededRule = await page
      .locator(".policy-exception-row")
      .last()
      .getByLabel("Signature rule IDs")
      .inputValue();
    assert.equal(seededRule, "942100", "the exception is seeded with the matched rule");
    await tabTo(page, "Exception path prefix", (info) =>
      Object.prototype.hasOwnProperty.call(info.dataset, "exceptionPath") && info.value === "",
    );
    await page.keyboard.type("/search");
    await activate(page, "Save policy", (info) =>
      info.tag === "BUTTON" && info.text.startsWith("Save policy"),
    );
    const observeDialog = page.getByRole("dialog", {
      name: "Save with Observe first?",
    });
    await observeDialog
      .getByRole("heading", { name: "Save with Observe first?" })
      .waitFor();
    const observeText = await observeDialog.innerText();
    assert.match(observeText, /External traffic baseline/);
    assert.match(observeText, /is in Block mode and shared by 3 applications\./);
    const observeStart = await focusInfo(page);
    assert.equal(
      observeStart?.text,
      "Save in Observe mode",
      "the Observe-first dialog starts on the Observe mode choice",
    );
    await activate(
      page,
      "Save in Block mode",
      (info) => info.tag === "BUTTON" && info.text === "Save in Block mode",
      { key: "Shift+Tab", max: 10 },
    );
    await observeDialog.waitFor({ state: "detached" });
    await page.locator("#policy-form").waitFor({ state: "detached" });
    await page.waitForFunction(() => location.hash === "#requests/31");
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #31", exact: true })
      .waitFor();
    await page.locator("#view").getByText("Policy saved").waitFor();
    const policyWrite = state.writes.find(
      (entry) => entry.method === "PUT" && entry.path === "/api/policies/7",
    );
    assert.ok(policyWrite, "saving the seeded exception updates the policy");
    const exclusions = policyWrite.body.spec.managed_signatures.scoped_exclusions;
    assert.deepEqual(
      exclusions.at(-1),
      { rule_ids: [942100], path_prefix: "/search" },
      "the seeded exception is appended to the scoped exclusions",
    );
    const job3Focus = await focusInfo(page);
    assert.equal(job3Focus?.dataset.requestRule, "942100", "focus returns to the Draft exception control");

    // Job 4 — check an internal network scope against the external policy.
    await startAt(page, base, "address-objects");
    await page.getByRole("heading", { name: "Address objects", exact: true }).waitFor();
    const objectsText = await page.locator("#view").innerText();
    for (const expected of ["Office VPN", "192.0.2.0/24", "Remote team", "203.0.113.0/24"])
      assert.ok(objectsText.includes(expected), `address objects show ${expected}`);
    await activate(page, "Policies navigation link", (info) =>
      info.tag === "A" && info.href === "#policies" && info.text === "Policies",
    );
    await page.waitForFunction(() => location.hash === "#policies");
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    await page
      .getByRole("region", { name: "Protection policies", exact: true })
      .getByRole("row")
      .nth(1)
      .waitFor();
    await activate(page, "Edit policy 7", (info) =>
      info.tag === "BUTTON" && info.dataset.action === "edit-policy" && info.dataset.id === "7",
    );
    await page.waitForFunction(() => location.hash === "#policies/7/edit");
    await page.locator("#policy-form").waitFor();
    const accessJump = await activate(page, "Access & location section", (info) =>
      info.tag === "BUTTON" && info.dataset.policyJump === "access",
    );
    assert.match(accessJump.text, /Access & location/);
    await page.waitForTimeout(250);
    const accessState = await page.evaluate(() => ({
      focused: document.activeElement?.id || "",
      detailsOpen: Boolean(
        document.querySelector('[name="network_geo_mode"]')?.closest("details")?.open,
      ),
      allowSelected: [...document.querySelectorAll('[name="network_allow_addresses"] option')]
        .filter((option) => option.selected)
        .map((option) => option.textContent.trim()),
    }));
    assert.equal(accessState.focused, "policy-section-access");
    assert.equal(accessState.detailsOpen, true, "jumping to Access & location opens its details");
    assert.ok(
      accessState.allowSelected.some((label) => label.includes("Office VPN")),
      `the internal object is selected for allow: ${accessState.allowSelected.join(",")}`,
    );
    await activate(
      page,
      "Applications navigation link",
      (info) => info.tag === "A" && info.href === "#applications" && info.text === "Applications",
      { key: "Shift+Tab", max: 120 },
    );
    await page.waitForFunction(() => location.hash === "#applications");
    await page.locator("#application-list tbody tr").first().waitFor();
    await activate(page, "Portal application link", (info) =>
      info.tag === "A" && info.text === "Portal" && info.href === "#applications/2",
    );
    await page.waitForFunction(() => location.hash === "#applications/2");
    await page
      .locator('nav.workspace-tabs a[href="#applications/2/protection"]')
      .waitFor();
    await activate(page, "Protection tab", (info) =>
      info.tag === "A" && info.text === "Protection" && info.href === "#applications/2/protection",
    );
    await page.waitForFunction(() => location.hash === "#applications/2/protection");
    await page.locator("#application-protection").waitFor();
    const scopedText = await page.locator("#application-protection").innerText();
    assert.match(scopedText, /Default · all other clients/);
    assert.match(scopedText, /External traffic baseline/);
    assert.match(scopedText, /Priority 100 · 192\.0\.2\.0\/24/);
    assert.match(scopedText, /Office VPN bypass/);
    assert.equal(await page.locator(".application-policy").count(), 2, "both client scopes are shown");

    // Job 5 — review an agent proposal and roll back the agent's policy change.
    await startAt(page, base, "proposals");
    await page.getByRole("heading", { name: "Proposals", exact: true }).waitFor();
    await page.locator('[data-proposal="7"]').waitFor();
    assert.match(await page.locator('[data-proposal="7"]').innerText(), /false → true/);
    await activate(page, "Approve agent proposal", (info) =>
      info.tag === "BUTTON" && info.dataset.proposalApprove === "7",
    );
    await page.locator("#message").getByText("Proposal approved and applied.").waitFor();
    const approveWrite = state.writes.find(
      (entry) => entry.method === "POST" && entry.path === "/api/agent-proposals/7/approve",
    );
    assert.ok(approveWrite, "approving the proposal posts to the API");
    await activate(page, "Investigate navigation link", (info) =>
      info.tag === "A" && info.href === "#traffic" && info.text === "Investigate",
    );
    await page.waitForFunction(() => location.hash === "#traffic");
    await activate(page, "Activity group tab", (info) =>
      info.tag === "A" && info.href === "#activity" && info.text === "Audit & requests",
    );
    await page.waitForFunction(() => location.hash === "#activity");
    await page.getByRole("region", { name: "Application requests", exact: true }).waitFor();
    await activate(page, "Audit trail view tab", (info) =>
      info.tag === "A" && info.href === "#activity/audit" && info.text === "Audit trail",
    );
    await page.waitForFunction(() => location.hash === "#activity/audit");
    await page.getByRole("region", { name: "Administrative audit", exact: true }).waitFor();
    const auditText = await page
      .getByRole("region", { name: "Administrative audit", exact: true })
      .innerText();
    for (const expected of ["nudge (key 3)", "Policy saved", "External traffic baseline · revision 12"])
      assert.ok(auditText.includes(expected), `audit table shows ${expected}`);
    await activate(page, "Policies navigation link", (info) =>
      info.tag === "A" && info.href === "#policies" && info.text === "Policies",
    );
    await page.waitForFunction(() => location.hash === "#policies");
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    await page
      .getByRole("region", { name: "Protection policies", exact: true })
      .getByRole("row")
      .nth(1)
      .waitFor();
    await tabTo(page, "Edit policy 7", (info) =>
      info.tag === "BUTTON" && info.dataset.action === "edit-policy" && info.dataset.id === "7",
    );
    await activate(page, "Policy 7 row actions", (info) =>
      info.tag === "BUTTON" && info.text === "More actions",
    );
    await activate(page, "Policy history", (info) =>
      info.tag === "BUTTON" && info.dataset.action === "policy-history" && info.dataset.id === "7",
    );
    await page.locator("dialog[open]").waitFor();
    await page.locator("dialog[open]").getByRole("region", { name: "Policy versions" }).waitFor();
    await activate(page, "Restore policy version 11", (info) =>
      info.tag === "BUTTON" &&
      info.dataset.action === "rollback-policy" &&
      info.dataset.version === "11" &&
      info.text === "Restore",
    );
    const restoreDialog = page.getByRole("dialog", {
      name: "Restore version 11",
    });
    await restoreDialog
      .getByRole("heading", { name: "Restore version 11" })
      .waitFor();
    const restoreText = await restoreDialog.innerText();
    assert.match(restoreText, /External traffic baseline/);
    assert.match(restoreText, /Shared by 3 applications\./);
    const restoreStart = await focusInfo(page);
    assert.equal(
      restoreStart?.text,
      "Cancel",
      "the restore dialog starts on Cancel",
    );
    await activate(
      page,
      "Restore version",
      (info) => info.tag === "BUTTON" && info.text === "Restore version",
      { key: "Tab", max: 10 },
    );
    await restoreDialog.waitFor({ state: "detached" });
    await page.locator("dialog[open]").waitFor({ state: "detached" }).catch(() => {});
    await page.locator("#message").getByText("Policy version restored").waitFor();
    assert.deepEqual(dialogs, [], "no native browser dialog is opened");
    const rollbackWrite = state.writes.find(
      (entry) => entry.method === "POST" && entry.path === "/api/policies/7/rollback",
    );
    assert.ok(rollbackWrite, "restoring a policy version posts to the API");
    assert.equal(rollbackWrite.body.target_revision, 11);
    await activate(page, "Access navigation link", (info) =>
      info.tag === "A" && info.href === "#address-objects" && info.text === "Access",
    );
    await page.waitForFunction(() => location.hash === "#address-objects");
    await activate(page, "Agent access group tab", (info) =>
      info.tag === "A" && info.href === "#ai" && info.text === "Agent access",
    );
    await page.waitForFunction(() => location.hash === "#ai");
    await page.getByRole("heading", { name: "Agent access", exact: true }).waitFor();
    const agentText = await page.locator("#view").innerText();
    assert.match(agentText, /nudge/);
    assert.match(agentText, /Create API key/);

    // Job 6 — see capacity and health, keyboard only.
    await startAt(page, base, "dashboard");
    await page.locator("#dashboard-data .traffic-chart").waitFor({ timeout: 10000 });
    const healthText = await page.locator("#view").innerText();
    assert.ok(healthText.includes("Protection status"), "the dashboard leads with protection health");
    assert.match(await page.locator("#connection").innerText(), /Gateway connected/);
    await activate(page, "Per-replica resources summary", (info) =>
      info.tag === "SUMMARY" && info.text.includes("Per-replica resources"),
    );
    await page.locator("[data-replica-resources][open]").waitFor();
    const replicaText = await page.locator("[data-replica-resources]").innerText();
    assert.match(replicaText, /aegis-1/);
    assert.match(replicaText, /aegis-2/);
    await activate(page, "System navigation link", (info) =>
      info.tag === "A" && info.href === "#system" && info.text === "System",
    );
    await page.waitForFunction(() => location.hash === "#system");
    await page.getByRole("heading", { name: "System", exact: true }).waitFor();
    const systemText = await page.locator("#view").innerText();
    for (const expected of ["Rate-limit state", "Logs & retention", "Prometheus metrics"])
      assert.ok(systemText.includes(expected), `System page shows ${expected}`);
    const toggle = await tabTo(page, "Theme toggle", (info) =>
      info.tag === "BUTTON" && info.dataset.action === "toggle-theme",
    );
    assert.equal(toggle.outline, true);
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.documentElement.dataset.theme === "light");

    assert.deepEqual(errors, [], "no page errors during the keyboard flows");
    console.log(
      "PASS: six operator jobs keyboard-only: create application and policy assignment, blocked-request " +
        "investigation, seeded scoped exception save, internal-versus-external scope check, agent proposal " +
        "review and policy rollback, health with replica details, System and theme toggle, and the " +
        "application edit dialog's step focus; focus rings visible and controls unobscured at every stop.",
    );
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((error) => {
  console.error(error.stack || error.message || error);
  process.exit(1);
});
