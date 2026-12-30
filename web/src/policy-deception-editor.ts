import suggestedTraps from "./suggested-traps.json";
import { fieldGroupFor, upgradeFields } from "./field-layout";

type Trap = {
  method?: string;
  path_pattern: string;
  match?: string;
  [key: string]: unknown;
};
type Context = {
  esc: (value: unknown) => string;
};
// The complete key allowlist for a deception trap. The server rejects
// unknown keys by name; the editor mirrors the same contract so the JSON
// never leaves the form with a misspelled field.
const allowedTrapKeys = new Set(["method", "path_pattern", "match"]);
const hiddenRouteKeys = new Set(["path_pattern", "match"]);
type HiddenRouteValue = { path_pattern: string; match: string };
// parsedHiddenRoutes extracts the well-formed hidden_link route list from a
// parsed JSON value, mirroring the server's key allowlist.
function parsedHiddenRoutes(raw: unknown): HiddenRouteValue[] {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return [];
  const routes = (raw as { routes?: unknown }).routes;
  if (!Array.isArray(routes)) return [];
  const out: HiddenRouteValue[] = [];
  for (const entry of routes) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    const record = entry as Record<string, unknown>;
    if (!Object.keys(record).every((key) => hiddenRouteKeys.has(key))) continue;
    out.push({
      path_pattern: String(record.path_pattern ?? ""),
      match: record.match === "exact" ? "exact" : "prefix",
    });
  }
  return out;
}
const trapMethods = [
  "ANY",
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
];
// mountPolicyDeception replaces the deception JSON textarea with a
// structured editor: trap rows, the decoy response settings, and the
// suggested starter list. The textarea stays the form's serialization
// target, hidden inside the advanced details.
export function mountPolicyDeception(form: HTMLFormElement, c: Context) {
  const raw = form.elements.namedItem("deception") as HTMLTextAreaElement;
  const label = fieldGroupFor(raw);
  const originalHelp = label.nextElementSibling;
  const root = document.createElement("section");
  root.className = "policy-deception-editor";
  root.innerHTML =
    '<h4>Deception traps</h4><p class="muted">Decoy routes the gateway answers itself, so the upstream never sees the probe. Every hit records the trap_path client-risk signal (weight 8 by default) and the answer is a decoy, not a block.</p><div data-trap-rows></div><div class="button-row"><button type="button" class="secondary compact" data-add-trap>Add trap</button><button type="button" class="secondary compact" data-load-suggested-traps>Load suggested starter list</button></div><p data-trap-status role="status"></p><h4>Decoy response</h4><label class="field" for="deception-decoy-response">Answer a matched trap with</label><select id="deception-decoy-response" data-decoy-response><option value="not_found">Not found · a standard 404 page</option><option value="ok">Empty page · an empty 200 response</option><option value="content">Static page · serve the decoy content below</option></select><label class="field" for="deception-decoy-content" data-decoy-content-label>Decoy page (HTML, up to 4096 bytes)</label><textarea id="deception-decoy-content" data-decoy-content class="mono" rows="4" maxlength="4096" placeholder="&lt;!doctype html&gt;&lt;html&gt;&lt;body&gt;&lt;/body&gt;&lt;/html&gt;"></textarea><small data-decoy-note>Sticky content invites repeat probing; a plain 404 is the default because it ends scans quickly.</small><h4>Application robots.txt</h4><div class="form-grid"><label class="field">Honor robots.txt<select data-robots-enabled aria-label="Honor the application robots.txt"><option value="false">Off · ignore the application robots.txt</option><option value="true">On · Disallow paths become decoy traps</option></select></label><label class="field">Refresh interval (seconds)<input type="number" data-robots-refresh min="60" max="86400" value="3600"></label></div><small>Off by default. Paths the application robots.txt disallows are answered with this decoy, never forwarded upstream, and record the robots_ignored client-risk signal (weight 4 by default). Up to 32 entries merge with the traps above: hand-picked traps win and identical rules are deduplicated.</small><h4>Hidden link injection</h4><label class="field">Inject hidden link<select data-hidden-link-enabled aria-label="Inject hidden link"><option value="false">Off · pages unchanged</option><option value="true">On · add one hidden link</option></select></label><small>Changes pages: adds one hidden link to a trap path before the closing body tag on the chosen GET routes.</small><div data-hidden-link-routes></div><div class="button-row"><button type="button" class="secondary compact" data-add-hidden-link-route>Add hidden link route</button></div><p data-hidden-link-status role="status"></p><h4>Honeypot form field</h4><label class="field">Inject honeypot field<select data-honeypot-enabled aria-label="Inject honeypot form field"><option value="false">Off · forms unchanged</option><option value="true">On · add one hidden field</option></select></label><small>Changes pages: adds one hidden field to complete same-application POST forms on the chosen GET routes. A filled field records the honeypot_field client-risk signal (weight 8 by default).</small><div data-honeypot-routes></div><div class="button-row"><button type="button" class="secondary compact" data-add-honeypot-route>Add honeypot field route</button></div><p data-honeypot-status role="status"></p>';
  upgradeFields(root);
  const exact = document.createElement("details");
  exact.className = "advanced";
  const summary = document.createElement("summary");
  summary.textContent = "Edit deception as JSON";
  exact.append(summary);
  label.before(root);
  exact.append(label);
  if (originalHelp?.tagName === "SMALL") exact.append(originalHelp);
  root.append(exact);
  const rows = root.querySelector<HTMLElement>("[data-trap-rows]")!;
  const status = root.querySelector<HTMLElement>("[data-trap-status]")!;
  const add = root.querySelector<HTMLButtonElement>("[data-add-trap]")!;
  const suggest = root.querySelector<HTMLButtonElement>(
    "[data-load-suggested-traps]",
  )!;
  const decoyResponse = root.querySelector<HTMLSelectElement>(
    "[data-decoy-response]",
  )!;
  const decoyContent = root.querySelector<HTMLTextAreaElement>(
    "[data-decoy-content]",
  )!;
  const decoyContentLabel = root.querySelector<HTMLElement>(
    "[data-decoy-content-label]",
  )!;
  const robotsEnabled = root.querySelector<HTMLSelectElement>(
    "[data-robots-enabled]",
  )!;
  const robotsRefresh = root.querySelector<HTMLInputElement>(
    "[data-robots-refresh]",
  )!;
  const hiddenEnabled = root.querySelector<HTMLSelectElement>(
    "[data-hidden-link-enabled]",
  )!;
  const hiddenRowsEl = root.querySelector<HTMLElement>(
    "[data-hidden-link-routes]",
  )!;
  const hiddenStatus = root.querySelector<HTMLElement>(
    "[data-hidden-link-status]",
  )!;
  const addHidden = root.querySelector<HTMLButtonElement>(
    "[data-add-hidden-link-route]",
  )!;
  const honeypotEnabled = root.querySelector<HTMLSelectElement>(
    "[data-honeypot-enabled]",
  )!;
  const honeypotRowsEl = root.querySelector<HTMLElement>(
    "[data-honeypot-routes]",
  )!;
  const honeypotStatus = root.querySelector<HTMLElement>(
    "[data-honeypot-status]",
  )!;
  const addHoneypot = root.querySelector<HTMLButtonElement>(
    "[data-add-honeypot-route]",
  )!;
  type Row = { value: Trap; node: HTMLFieldSetElement };
  type HiddenRoute = {
    value: { path_pattern: string; match: string };
    node: HTMLFieldSetElement;
  };
  type HoneypotRoute = HiddenRoute;
  let state: Row[] = [];
  let hiddenRows: HiddenRoute[] = [];
  let honeypotRows: HoneypotRoute[] = [];
  let selfChange = false;
  const robotsOn = () => robotsEnabled.value === "true";
  const hiddenOn = () => hiddenEnabled.value === "true";
  const honeypotOn = () => honeypotEnabled.value === "true";
  const serialize = () => {
    const decoy: Record<string, unknown> = {};
    if (state.length) {
      decoy.traps = state.map((row) => row.value);
    }
    if (robotsOn()) {
      decoy.robots_txt = {
        enabled: true,
        refresh_seconds: Number(robotsRefresh.value || 3600),
      };
    }
    if (hiddenOn() && hiddenRows.length) {
      decoy.hidden_link = {
        routes: hiddenRows.map((row) => ({
          path_pattern: row.value.path_pattern,
          match: row.value.match,
        })),
      };
    }
    if (honeypotOn() && honeypotRows.length) {
      decoy.honeypot_field = {
        routes: honeypotRows.map((row) => ({
          path_pattern: row.value.path_pattern,
          match: row.value.match,
        })),
      };
    }
    if (state.length || robotsOn() || (hiddenOn() && hiddenRows.length) || (honeypotOn() && honeypotRows.length)) {
      if (decoyResponse.value !== "not_found") {
        decoy.decoy_response = decoyResponse.value;
      }
      if (decoyResponse.value === "content" && decoyContent.value.trim()) {
        decoy.decoy_content = decoyContent.value;
      }
      raw.value = JSON.stringify(decoy, null, 2);
    } else {
      raw.value = "";
    }
    raw.setCustomValidity("");
    selfChange = true;
    try {
      raw.dispatchEvent(new Event("change", { bubbles: true }));
    } finally {
      selfChange = false;
    }
  };
  const updateCount = () => {
    state.forEach((row, i) => {
      row.node.querySelector("legend")!.textContent = "Trap " + (i + 1);
      row.node
        .querySelector("[data-trap-remove]")!
        .setAttribute("aria-label", "Remove trap " + (i + 1));
    });
    add.disabled = state.length >= 32;
    status.textContent = `${state.length} / 32 traps${robotsOn() ? " · robots.txt traps on" : ""}. The first matching trap answers; changes apply when the policy is saved.`;
  };
  const updateHiddenCount = () => {
    hiddenRows.forEach((row, i) => {
      row.node.querySelector("legend")!.textContent =
        "Hidden link route " + (i + 1);
      row.node
        .querySelector("[data-hidden-link-remove]")!
        .setAttribute("aria-label", "Remove hidden link route " + (i + 1));
    });
    addHidden.disabled = !hiddenOn() || hiddenRows.length >= 16;
    hiddenStatus.textContent = `${hiddenRows.length} / 16 routes${hiddenOn() ? " · hidden link on" : ""}.`;
  };
  const syncHiddenFields = () => {
    const on = hiddenOn();
    hiddenRowsEl.hidden = !on;
    addHidden.hidden = !on;
    hiddenStatus.hidden = !on;
  };
  const addHiddenRow = (value: HiddenRouteValue) => {
    const node = document.createElement("fieldset");
    node.className = "policy-hidden-link-row";
    node.innerHTML = `<legend>Hidden link route</legend><div class="policy-exception-grid"><label class="field">Path pattern<input data-hidden-link-path required maxlength="1024" placeholder="/docs"></label><label class="field">Match<select data-hidden-link-match aria-label="Match"><option value="prefix">Prefix · /docs also covers /docs/page</option><option value="exact">Exact · only this path</option></select></label></div><div class="row-actions"><button type="button" class="subtle compact" data-hidden-link-remove>Remove route</button></div>`;
    const path = node.querySelector<HTMLInputElement>("[data-hidden-link-path]")!,
      match = node.querySelector<HTMLSelectElement>("[data-hidden-link-match]")!;
    path.value = value.path_pattern;
    match.value = value.match === "exact" ? "exact" : "prefix";
    const row: HiddenRoute = {
      value: { path_pattern: path.value, match: match.value },
      node,
    };
    hiddenRows.push(row);
    hiddenRowsEl.append(node);
    const validate = () => {
      const pattern = path.value.trim();
      if (!pattern.startsWith("/") || pattern.length > 1024) {
        return "Path patterns must start with / and fit 1024 bytes.";
      }
      if (match.value !== "exact" && (pattern === "/" || pattern === "//")) {
        return "A prefix route must not match every path.";
      }
      return "";
    };
    const sync = () => {
      path.setCustomValidity(validate());
      row.value = {
        path_pattern: path.value.trim(),
        match: match.value === "exact" ? "exact" : "prefix",
      };
      updateHiddenCount();
      serialize();
    };
    path.addEventListener("input", sync);
    match.addEventListener("change", sync);
    node
      .querySelector<HTMLButtonElement>("[data-hidden-link-remove]")!
      .addEventListener("click", () => {
        hiddenRows = hiddenRows.filter((candidate) => candidate !== row);
        node.remove();
        if (!hiddenRows.length) {
          hiddenEnabled.value = "false";
          syncHiddenFields();
        }
        updateHiddenCount();
        serialize();
      });
    sync();
  };
  const clearHiddenRows = () => {
    hiddenRows.forEach((row) => row.node.remove());
    hiddenRows = [];
  };
  const updateHoneypotCount = () => {
    honeypotRows.forEach((row, i) => {
      row.node.querySelector("legend")!.textContent =
        "Honeypot field route " + (i + 1);
      row.node
        .querySelector("[data-honeypot-remove]")!
        .setAttribute("aria-label", "Remove honeypot field route " + (i + 1));
    });
    addHoneypot.disabled = !honeypotOn() || honeypotRows.length >= 16;
    honeypotStatus.textContent = `${honeypotRows.length} / 16 routes${honeypotOn() ? " · honeypot field on" : ""}.`;
  };
  const syncHoneypotFields = () => {
    const on = honeypotOn();
    honeypotRowsEl.hidden = !on;
    addHoneypot.hidden = !on;
    honeypotStatus.hidden = !on;
  };
  const addHoneypotRow = (value: HiddenRouteValue) => {
    const node = document.createElement("fieldset");
    node.className = "policy-honeypot-field-row";
    node.innerHTML = `<legend>Honeypot field route</legend><div class="policy-exception-grid"><label class="field">Path pattern<input data-honeypot-path required maxlength="1024" placeholder="/contact"></label><label class="field">Match<select data-honeypot-match aria-label="Match"><option value="prefix">Prefix · /contact also covers /contact/thanks</option><option value="exact">Exact · only this path</option></select></label></div><div class="row-actions"><button type="button" class="subtle compact" data-honeypot-remove>Remove route</button></div>`;
    const path = node.querySelector<HTMLInputElement>("[data-honeypot-path]")!,
      match = node.querySelector<HTMLSelectElement>("[data-honeypot-match]")!;
    path.value = value.path_pattern;
    match.value = value.match === "exact" ? "exact" : "prefix";
    const row: HoneypotRoute = {
      value: { path_pattern: path.value, match: match.value },
      node,
    };
    honeypotRows.push(row);
    honeypotRowsEl.append(node);
    const validate = () => {
      const pattern = path.value.trim();
      if (!pattern.startsWith("/") || pattern.length > 1024) {
        return "Path patterns must start with / and fit 1024 bytes.";
      }
      if (match.value !== "exact" && (pattern === "/" || pattern === "//")) {
        return "A prefix route must not match every path.";
      }
      return "";
    };
    const sync = () => {
      path.setCustomValidity(validate());
      row.value = {
        path_pattern: path.value.trim(),
        match: match.value === "exact" ? "exact" : "prefix",
      };
      updateHoneypotCount();
      serialize();
    };
    path.addEventListener("input", sync);
    match.addEventListener("change", sync);
    node
      .querySelector<HTMLButtonElement>("[data-honeypot-remove]")!
      .addEventListener("click", () => {
        honeypotRows = honeypotRows.filter((candidate) => candidate !== row);
        node.remove();
        if (!honeypotRows.length) {
          honeypotEnabled.value = "false";
          syncHoneypotFields();
        }
        updateHoneypotCount();
        serialize();
      });
    sync();
  };
  const clearHoneypotRows = () => {
    honeypotRows.forEach((row) => row.node.remove());
    honeypotRows = [];
  };
  const addRow = (value: Trap) => {
    const node = document.createElement("fieldset");
    node.className = "policy-deception-trap-row";
    node.innerHTML = `<legend>Trap</legend><div class="policy-exception-grid"><label class="field">Path pattern<input data-trap-path required maxlength="1024" placeholder="/.env"></label><label class="field">Match<select data-trap-match aria-label="Match"><option value="prefix">Prefix · /.git/ also covers /.git/config</option><option value="exact">Exact · only this path</option></select></label><label class="field">Method<select data-trap-method aria-label="Method">${trapMethods.map((method) => `<option value="${method === "ANY" ? "" : method}">${method}</option>`).join("")}</select></label></div><small data-trap-description></small><div class="row-actions"><button type="button" class="subtle compact" data-trap-remove>Remove trap</button></div>`;
    const path = node.querySelector<HTMLInputElement>("[data-trap-path]")!,
      match = node.querySelector<HTMLSelectElement>("[data-trap-match]")!,
      method = node.querySelector<HTMLSelectElement>("[data-trap-method]")!,
      note = node.querySelector<HTMLElement>("[data-trap-description]")!;
    path.value = value.path_pattern;
    match.value = value.match === "exact" ? "exact" : "prefix";
    method.value = value.method || "";
    const row: Row = { value: structuredClone(value), node };
    state.push(row);
    rows.append(node);
    const describe = () => {
      const kind =
        match.value === "exact" ? "exactly this path" : "paths starting with it";
      note.textContent = `Matches ${kind} for ${method.value || "every method"}; the gateway answers with the configured decoy.`;
    };
    const validate = () => {
      const pattern = path.value.trim();
      if (!pattern.startsWith("/") || pattern.length > 1024) {
        return "Path patterns must start with / and fit 1024 bytes.";
      }
      if (pattern === "/" || pattern === "//") {
        return "A trap pattern must not match every path.";
      }
      return "";
    };
    const sync = () => {
      const problem = validate();
      path.setCustomValidity(problem);
      row.value = {
        path_pattern: path.value.trim(),
        match: match.value,
      };
      if (method.value) {
        row.value.method = method.value;
      }
      describe();
      serialize();
    };
    path.addEventListener("input", sync);
    match.addEventListener("change", sync);
    method.addEventListener("change", sync);
    node
      .querySelector<HTMLButtonElement>("[data-trap-remove]")!
      .addEventListener("click", () => {
        state = state.filter((candidate) => candidate !== row);
        node.remove();
        updateCount();
        serialize();
      });
    sync();
  };
  const clearRows = () => {
    state.forEach((row) => row.node.remove());
    state = [];
  };
  const syncDecoyFields = () => {
    const content = decoyResponse.value === "content";
    decoyContent.hidden = !content;
    decoyContentLabel.hidden = !content;
    decoyContent.required = content;
  };
  const syncRobotsFields = () => {
    robotsRefresh.disabled = !robotsOn();
    robotsRefresh.required = robotsOn();
  };
  decoyResponse.addEventListener("change", () => {
    syncDecoyFields();
    serialize();
  });
  decoyContent.addEventListener("input", serialize);
  robotsEnabled.addEventListener("change", () => {
    syncRobotsFields();
    updateCount();
    serialize();
  });
  robotsRefresh.addEventListener("input", serialize);
  hiddenEnabled.addEventListener("change", () => {
    if (hiddenOn() && !hiddenRows.length) {
      addHiddenRow({ path_pattern: "", match: "prefix" });
    }
    syncHiddenFields();
    updateHiddenCount();
    serialize();
  });
  addHidden.addEventListener("click", () => {
    addHiddenRow({ path_pattern: "", match: "prefix" });
    updateHiddenCount();
    serialize();
    hiddenRowsEl
      .querySelector<HTMLElement>(
        ".policy-hidden-link-row:last-child [data-hidden-link-path]",
      )
      ?.focus();
  });
  honeypotEnabled.addEventListener("change", () => {
    if (honeypotOn() && !honeypotRows.length) {
      addHoneypotRow({ path_pattern: "", match: "prefix" });
    }
    syncHoneypotFields();
    updateHoneypotCount();
    serialize();
  });
  addHoneypot.addEventListener("click", () => {
    addHoneypotRow({ path_pattern: "", match: "prefix" });
    updateHoneypotCount();
    serialize();
    honeypotRowsEl
      .querySelector<HTMLElement>(
        ".policy-honeypot-field-row:last-child [data-honeypot-path]",
      )
      ?.focus();
  });
  add.addEventListener("click", () => {
    addRow({ path_pattern: "", match: "prefix" });
    updateCount();
    serialize();
    rows
      .querySelector<HTMLElement>(
        ".policy-deception-trap-row:last-child [data-trap-path]",
      )
      ?.focus();
  });
  suggest.addEventListener("click", () => {
    clearRows();
    for (const entry of suggestedTraps.traps) {
      addRow(structuredClone(entry));
    }
    updateCount();
    serialize();
  });
  raw.addEventListener("change", () => {
    if (selfChange) return;
    let parsed: Record<string, unknown> = {};
    try {
      parsed = JSON.parse(raw.value || "{}");
    } catch {
      return;
    }
    const traps = Array.isArray(parsed.traps) ? parsed.traps : [];
    const robots = parsed.robots_txt as
      | { enabled?: boolean; refresh_seconds?: number }
      | undefined;
    const incomingHidden = parsedHiddenRoutes(parsed.hidden_link);
    const incomingHiddenOn = incomingHidden.length > 0;
    const incomingHoneypot = parsedHiddenRoutes(parsed.honeypot_field);
    const incomingHoneypotOn = incomingHoneypot.length > 0;
    const same =
      traps.length === state.length &&
      traps.every((entry, i) =>
        Object.keys(entry)
          .filter((key) => allowedTrapKeys.has(key))
          .every(
            (key) =>
              JSON.stringify(entry[key]) ===
              JSON.stringify((state[i]?.value as Record<string, unknown>)[key]),
          ),
      ) &&
      !!robots?.enabled === robotsOn() &&
      (!robotsOn() ||
        Number(robots?.refresh_seconds || 3600) ===
          Number(robotsRefresh.value || 3600)) &&
      hiddenOn() === incomingHiddenOn &&
      (!incomingHiddenOn ||
        (hiddenRows.length === incomingHidden.length &&
          hiddenRows.every(
            (row, i) =>
              row.value.path_pattern === incomingHidden[i].path_pattern &&
              row.value.match === incomingHidden[i].match,
          ))) &&
      honeypotOn() === incomingHoneypotOn &&
      (!incomingHoneypotOn ||
        (honeypotRows.length === incomingHoneypot.length &&
          honeypotRows.every(
            (row, i) =>
              row.value.path_pattern === incomingHoneypot[i].path_pattern &&
              row.value.match === incomingHoneypot[i].match,
          )));
    if (same) return;
    clearRows();
    for (const entry of traps) {
      if (
        entry &&
        typeof entry === "object" &&
        !Array.isArray(entry) &&
        Object.keys(entry).every((key) => allowedTrapKeys.has(key))
      ) {
        addRow({
          path_pattern: String(entry.path_pattern || ""),
          match: entry.match === "exact" ? "exact" : "prefix",
          method: entry.method ? String(entry.method) : undefined,
        });
      }
    }
    robotsEnabled.value = robots?.enabled ? "true" : "false";
    robotsRefresh.value = String(
      robots?.enabled && Number(robots.refresh_seconds) > 0
        ? Number(robots.refresh_seconds)
        : 3600,
    );
    clearHiddenRows();
    hiddenEnabled.value = incomingHiddenOn ? "true" : "false";
    for (const entry of incomingHidden) {
      addHiddenRow(entry);
    }
    clearHoneypotRows();
    honeypotEnabled.value = incomingHoneypotOn ? "true" : "false";
    for (const entry of incomingHoneypot) {
      addHoneypotRow(entry);
    }
    syncRobotsFields();
    syncHiddenFields();
    syncHoneypotFields();
    updateCount();
    updateHiddenCount();
    updateHoneypotCount();
    serialize();
  });
  const initial = (() => {
    try {
      return JSON.parse(raw.value || "{}") as Record<string, unknown>;
    } catch {
      return {} as Record<string, unknown>;
    }
  })();
  for (const entry of Array.isArray(initial.traps) ? initial.traps : []) {
    if (
      entry &&
      typeof entry === "object" &&
      !Array.isArray(entry) &&
      Object.keys(entry).every((key) => allowedTrapKeys.has(key))
    ) {
      addRow(entry as Trap);
    }
  }
  decoyResponse.value =
    initial.decoy_response === "ok" || initial.decoy_response === "content"
      ? String(initial.decoy_response)
      : "not_found";
  if (typeof initial.decoy_content === "string") {
    decoyContent.value = initial.decoy_content;
  }
  const initialRobots = initial.robots_txt as
    | { enabled?: boolean; refresh_seconds?: number }
    | undefined;
  if (initialRobots?.enabled) {
    robotsEnabled.value = "true";
    if (Number(initialRobots.refresh_seconds) > 0) {
      robotsRefresh.value = String(initialRobots.refresh_seconds);
    }
  }
  const initialHidden = parsedHiddenRoutes(initial.hidden_link);
  if (initialHidden.length) {
    hiddenEnabled.value = "true";
    for (const entry of initialHidden) {
      addHiddenRow(entry);
    }
  }
  const initialHoneypot = parsedHiddenRoutes(initial.honeypot_field);
  if (initialHoneypot.length) {
    honeypotEnabled.value = "true";
    for (const entry of initialHoneypot) {
      addHoneypotRow(entry);
    }
  }
  syncDecoyFields();
  syncRobotsFields();
  syncHiddenFields();
  syncHoneypotFields();
  updateCount();
  updateHiddenCount();
  updateHoneypotCount();
  serialize();
}
