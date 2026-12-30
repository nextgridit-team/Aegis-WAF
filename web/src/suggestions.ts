import { badge, dateTime, esc, table } from "./ui";
import { pageHeader } from "./page-header";
import { emptyState } from "./empty-state";

export type SuggestionEvidence = {
  top_block_kind?: string;
  window_minutes: number;
  blocked_requests?: number;
  addresses?: number;
  connection_limit_requests?: number;
  flood_capacity_requests?: number;
  direct_requests?: number;
  traffic_data_is_untrusted?: boolean;
  request_examples?: {
    untrusted: boolean;
    host?: string;
    method?: string;
    path_class?: string;
    at: string;
  }[];
};

export type Suggestion = {
  id: number;
  site_id: number;
  site_name: string;
  type: string;
  severity: "info" | "warning" | "critical";
  state: "open" | "done" | "dismissed";
  title: string;
  summary: string;
  action: string;
  details: Record<string, unknown>;
  evidence: SuggestionEvidence;
  first_seen: string;
  last_seen: string;
  opened_at: string;
  state_at?: string;
  state_by?: string;
  state_reason?: string;
  updated_at: string;
};

type C = {
  api: <T>(p: string, m?: string, b?: unknown) => Promise<T>;
  notice: (m: string, e?: boolean) => void;
  handleError: (e: unknown) => Promise<void>;
  openEditor: (t: string, h: string) => void;
  formHandler: (id: string, f: (d: FormData) => Promise<void>) => void;
  closeEditor: () => void;
  canManage: () => boolean;
};

type Details = {
  addresses?: string[];
  address_detail?: { address: string; blocked_requests: number; first_seen: string; last_seen: string; activity?: string }[];
  ports?: number[];
  suggested_end_time?: string;
  activity?: string;
  blocked_requests?: number;
  connection_limit_requests?: number;
  window_minutes?: number;
  allow_cidrs?: string[];
  direct_requests?: number;
  kind?: string;
  policy_id?: number;
  policy_name?: string;
  policy_revision?: number;
  simulate_tool?: string;
  change?: { method: string; path: string; input?: unknown };
  observed?: Record<string, number>;
};

const typeLabels: Record<string, string> = {
  block_at_firewall: "Firewall block",
  cloudflare_connection: "Cloudflare connection",
  put_in_front: "Put something in front",
  cloudflare_bypass: "Around Cloudflare",
  tighten_limit: "Limit in Aegis",
};

function severityBadge(severity: string) {
  const tone = severity === "critical" ? "danger" : severity === "warning" ? "warning" : "info";
  return badge(severity, tone);
}

function stateBadge(state: string) {
  const tone = state === "open" ? "warning" : state === "done" ? "success" : "neutral";
  return badge(state, tone);
}

function evidenceLine(e: SuggestionEvidence) {
  const parts: string[] = [];
  if (e.blocked_requests) parts.push(`${e.blocked_requests} blocked requests`);
  if (e.addresses) parts.push(`${e.addresses} ${e.addresses === 1 ? "address" : "addresses"}`);
  if (e.connection_limit_requests) parts.push(`${e.connection_limit_requests} at the connection limit`);
  if (e.flood_capacity_requests) parts.push(`${e.flood_capacity_requests} while the flood limiter was full`);
  if (e.direct_requests) parts.push(`${e.direct_requests} direct requests`);
  parts.push(`last ${e.window_minutes} minutes`);
  return parts.join(" · ");
}

function copyReadyBlock(label: string, values: string[]) {
  if (!values.length) return "";
  return `<dt>${esc(label)}</dt><dd><pre class="json-view">${esc(values.join("\n"))}</pre></dd>`;
}

function detailsMarkup(d: Details) {
  const rows: string[] = [];
  if (d.addresses?.length) {
    rows.push(copyReadyBlock("Addresses to block", d.addresses));
    if (d.ports?.length) rows.push(`<dt>Ports</dt><dd>${esc(d.ports.join(", "))}</dd>`);
    if (d.suggested_end_time)
      rows.push(`<dt>Suggested end time</dt><dd>${esc(dateTime(d.suggested_end_time))}</dd>`);
  }
  if (d.allow_cidrs?.length) rows.push(copyReadyBlock("Cloudflare addresses to allow", d.allow_cidrs));
  if (d.policy_name) {
    rows.push(
      `<dt>Policy</dt><dd>${esc(d.policy_name)}${d.policy_revision ? ` · revision ${esc(d.policy_revision)}` : ""}</dd>`,
    );
  }
  if (d.change) {
    rows.push(
      `<dt>Prepared change</dt><dd><code>${esc(d.change.method)} ${esc(d.change.path)}</code><small class="domain">Simulate it first with ${esc(d.simulate_tool || "simulate_rule_impact")}.</small></dd>`,
    );
  }
  if (!rows.length) return "";
  const changeJson = d.change
    ? `<details class="advanced"><summary>Prepared change JSON</summary><pre class="json-view">${esc(JSON.stringify(d.change, null, 2))}</pre></details>`
    : "";
  return `<dl class="details">${rows.join("")}</dl>${changeJson}`;
}

function examplesMarkup(e: SuggestionEvidence) {
  const examples = e.request_examples || [];
  if (!examples.length) return "";
  const line = examples
    .map((x) =>
      [x.method, x.host, x.path_class].filter(Boolean).join(" "),
    )
    .filter(Boolean)
    .join("; ");
  if (!line) return "";
  return `<p class="muted suggestion-example"><strong>Untrusted request text:</strong> <span class="untrusted">${esc(line)}</span></p>`;
}

function openCard(s: Suggestion, canManage: boolean) {
  const d = (s.details || {}) as Details;
  const activity = typeof d.activity === "string" ? d.activity : "";
  const evidence = [
    `<dt>Evidence</dt><dd>${esc(evidenceLine(s.evidence || { window_minutes: 15 }))}${s.evidence?.top_block_kind ? ` · mostly ${esc(s.evidence.top_block_kind.replace(/_/g, " "))}` : ""}</dd>`,
    `<dt>First seen</dt><dd>${esc(dateTime(s.first_seen))}<small class="domain">Last seen ${esc(dateTime(s.last_seen))}</small></dd>`,
  ];
  if (activity)
    evidence.push(`<dt>Matching requests</dt><dd><a href="${esc(activity)}">Open in Activity</a></dd>`);
  const actions = canManage
    ? `<div class="row-actions policy-actions"><button type="button" class="secondary compact" data-suggestion-done="${s.id}">Mark done</button><button type="button" class="subtle compact" data-suggestion-dismiss="${s.id}">Dismiss</button></div>`
    : "";
  const details = detailsMarkup(d);
  return `<article class="dashboard-panel suggestion-card" data-suggestion="${s.id}"><div class="section-heading"><div><h2>${esc(s.title)}</h2><p class="muted">${esc(s.site_name)} · ${esc(typeLabels[s.type] || s.type)}</p></div>${severityBadge(s.severity)}</div><p>${esc(s.summary)}</p><p>${esc(s.action)}</p>${details}<dl class="details">${evidence.join("")}</dl>${examplesMarkup(s.evidence || { window_minutes: 15 })}${actions}</article>`;
}

export function makeSuggestionsPage(c: C) {
  let serial = 0;

  function decidedTable(rows: Suggestion[]) {
    if (!rows.length) return "";
    return `<section class="section"><div class="section-heading"><div><h2>Decided suggestions</h2><p>Closed by Aegis when the cause was gone, or marked done or dismissed by a person.</p></div></div>${table(
      ["Suggestion", "Application", "State", "Decided by"],
      rows.map((s) => [
        `<strong>${esc(s.title)}</strong><small class="domain">${esc(typeLabels[s.type] || s.type)}</small>`,
        esc(s.site_name),
        `${stateBadge(s.state)}<small class="domain">${esc(s.state_reason || "")}</small>`,
        `${esc(s.state_by || "—")}${s.state_at ? `<small class="domain">${esc(dateTime(s.state_at))}</small>` : ""}`,
      ]),
      "Decided suggestions",
    )}</section>`;
  }

  function html(rows: Suggestion[], canManage: boolean) {
    const open = rows.filter((s) => s.state === "open");
    const decided = rows.filter((s) => s.state !== "open");
    const headingMarkup = pageHeader({
      title: "Suggestions",
      description:
        "When an attack is better stopped outside Aegis: at your firewall, through Cloudflare or in front of the gateway. Aegis suggests; it never changes your firewall or provider.",
    });
    if (!rows.length) {
      return (
        headingMarkup +
        emptyState({
          description:
            "Suggestions appear here when an attack needs action outside Aegis, such as at your firewall or provider.",
        })
      );
    }
    const openMarkup = open.length
      ? `<section class="section"><div class="section-heading"><div><h2>Open suggestions</h2><p>${open.length} open ${open.length === 1 ? "suggestion" : "suggestions"}</p></div></div>${open.map((s) => openCard(s, canManage)).join("")}</section>`
      : emptyState({ description: "No suggestions are open." });
    return headingMarkup + openMarkup + decidedTable(decided.slice(0, 50));
  }

  async function render(view: HTMLElement) {
    const stamp = ++serial;
    const rows = await c.api<Suggestion[]>("/suggestions?state=all");
    if (stamp !== serial || !view.isConnected) return;
    view.innerHTML = html(rows, c.canManage());
    bind(view, rows);
  }

  function bind(view: HTMLElement, rows: Suggestion[]) {
    const byID = new Map(rows.map((s) => [s.id, s]));
    view.querySelectorAll<HTMLButtonElement>("[data-suggestion-done]").forEach((button) => {
      button.onclick = () => {
        const s = byID.get(Number(button.dataset.suggestionDone));
        if (s) openDecision(view, s, "done");
      };
    });
    view.querySelectorAll<HTMLButtonElement>("[data-suggestion-dismiss]").forEach((button) => {
      button.onclick = () => {
        const s = byID.get(Number(button.dataset.suggestionDismiss));
        if (s) openDecision(view, s, "dismiss");
      };
    });
  }

  function openDecision(view: HTMLElement, s: Suggestion, action: "done" | "dismiss") {
    const title = action === "done" ? "Mark suggestion done" : "Dismiss suggestion";
    const intro =
      action === "done"
        ? "Record that you carried this out elsewhere. Aegis keeps blocking the traffic until the cause is gone."
        : "Record that this cause should not be suggested again. Dismissed causes do not come back.";
    c.openEditor(
      title,
      `<p>${esc(s.title)} · ${esc(s.site_name)}</p><p class="muted">${esc(intro)}</p><form id="suggestion-decision-form"><label class="field">Why<input name="reason" required maxlength="300" placeholder="${action === "done" ? "Blocked these addresses at the office firewall" : "Expected traffic from our own test runner"}"></label><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="${action === "done" ? "primary" : "danger"}">${action === "done" ? "Mark done" : "Dismiss"}</button></div></form>`,
    );
    c.formHandler("suggestion-decision-form", async (f) => {
      await c.api(`/suggestions/${s.id}/${action}`, "POST", {
        reason: String(f.get("reason") || "").trim(),
      });
      c.closeEditor();
      await render(view);
      c.notice(action === "done" ? "Suggestion marked done." : "Suggestion dismissed.");
    });
  }

  return { render };
}
