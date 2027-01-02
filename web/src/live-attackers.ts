// The attacker-view panel of the Live page: groups of addresses that behave
// alike, with what got through first and what was tried, plus the group
// actions (slow down, check the browser, block) with their end time.
// Every figure, label, reason and confidence comes from GET /api/attackers and
// GET /api/attacker-group-actions.
import type {
  LiveAttackerGroup,
  LiveAttackers,
  LiveGroupAction,
  LiveGroupActionKind,
  LiveGroupPreview,
} from "./live-types";
import { clock, many, n0, windowPhrase } from "./live-format";
import { setText } from "./live-dom";
import { esc } from "./ui";

export const groupActionLabel: Record<LiveGroupActionKind, string> = {
  slow: "Slow down",
  challenge: "Check the browser",
  block: "Block",
};

function triedText(parts: string[]): string {
  return parts.length ? parts.join(", ") : "None";
}

function remainingText(seconds: number): string {
  if (seconds <= 0) return "Ended";
  if (seconds >= 3600)
    return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
  if (seconds >= 60) return `${Math.floor(seconds / 60)}m`;
  return `${seconds}s`;
}

function groupMarkup(
  group: LiveAttackerGroup,
  index: number,
  canManage: boolean,
): string {
  const addresses = group.addresses || [];
  const apps = (group.applications || []).map(
    (app) => app.name || `Application ${app.site_id}`,
  );
  const rules = (group.tried?.rules || []).map(
    (rule) => `${rule.rule_id} (${n0(rule.count)})`,
  );
  const paths = (group.tried?.paths || []).map(
    (path) => `${path.path_class} (${n0(path.count)})`,
  );
  const methods = group.tried?.methods || [];
  const addressList = addresses
    .map((address) => `<code>${esc(address)}</code>`)
    .join(", ");
  const omitted =
    group.addresses_omitted && group.addresses_omitted > 0
      ? ` +${n0(group.addresses_omitted)} more`
      : "";
  const addressMarkup = addressList ? `${addressList}${esc(omitted)}` : "None";
  const actions = canManage
    ? `<div class="live-agacts" role="group" aria-label="Respond to this group">${(
        ["slow", "challenge", "block"] as LiveGroupActionKind[]
      )
        .map(
          (kind) =>
            `<button type="button" class="secondary" data-group-action="${kind}" data-group-index="${index}">${esc(groupActionLabel[kind])}${kind === "slow" ? " (suggested)" : ""}</button>`,
        )
        .join("")}</div>`
    : "";
  return `<article class="live-agroup">
<header class="live-aghead">
<div class="live-aget"><span class="live-agcount">${n0(group.got_through)}</span><span>got through</span></div>
<div class="live-agmeta"><strong>${many(group.address_count, "address", "addresses")}</strong><span class="live-agconf">${esc(group.confidence_text)}</span><span>${esc(clock(group.first_seen))}–${esc(clock(group.last_seen))}</span></div>
</header>
<p class="live-agwhy">${esc(group.why)}</p>
<dl class="live-agfacts">
<div><dt>Blocked</dt><dd>${n0(group.blocked)}</dd></div>
<div><dt>Watched only</dt><dd>${n0(group.observed)}</dd></div>
<div><dt>Requests</dt><dd>${n0(group.requests)}</dd></div>
<div><dt>Applications</dt><dd>${esc(triedText(apps))}</dd></div>
<div><dt>Addresses</dt><dd class="live-agaddrs">${addressMarkup}</dd></div>
<div><dt>Paths tried</dt><dd>${esc(triedText(paths))}</dd></div>
<div><dt>Rules matched</dt><dd>${esc(triedText(rules))}</dd></div>
<div><dt>Methods</dt><dd>${esc(triedText(methods))}</dd></div>
</dl>
${actions}
</article>`;
}

// newAddressesForAction finds the addresses in the current groups that look
// like the action's recorded group and are not already applied: the page
// offers them, never adds them silently.
export function newAddressesForAction(
  action: LiveGroupAction,
  groups: LiveAttackerGroup[],
): string[] {
  const known = new Set([
    ...(action.addresses || []),
    ...(action.removed_addresses || []),
  ]);
  const sites = new Set((action.sites || []).map((site) => site.site_id));
  const signs = new Set(action.group?.signs || []);
  const out: string[] = [];
  for (const group of groups) {
    const sameSite = (group.applications || []).some((app) =>
      sites.has(app.site_id),
    );
    const sameSign = (group.signs || []).some((sign) => signs.has(sign));
    if (!sameSite || !sameSign) continue;
    for (const address of group.addresses || []) {
      if (!known.has(address) && !out.includes(address)) out.push(address);
    }
  }
  return out;
}

function actionMarkup(
  action: LiveGroupAction,
  groups: LiveAttackerGroup[],
): string {
  const sites = (action.sites || [])
    .map((site) => site.name || `Application ${site.site_id}`)
    .join(", ");
  const add = newAddressesForAction(action, groups);
  const addresses = (action.addresses || [])
    .map(
      (address) =>
        `<span class="live-agaddr"><code>${esc(address)}</code><button type="button" class="live-link" data-group-action-remove="${action.id}" data-address="${esc(address)}">Take out</button></span>`,
    )
    .join(" ");
  const addMarkup =
    add.length > 0
      ? `<button type="button" class="secondary" data-group-action-add="${action.id}" data-addresses="${esc(add.join(","))}">Add ${many(add.length, "new address", "new addresses")}</button>`
      : "";
  const buttons =
    action.status === "active"
      ? `<button type="button" class="secondary" data-group-action-extend="${action.id}">Extend</button><button type="button" class="secondary" data-group-action-end="${action.id}">End</button>`
      : "";
  return `<article class="live-gact" data-group-action-id="${action.id}">
<header><strong>${esc(groupActionLabel[action.action] || action.action)}</strong><span class="badge ${action.status === "active" ? "warning" : "neutral"}">${action.status === "active" ? `${esc(remainingText(action.remaining_seconds))} left` : esc(action.status)}</span></header>
<p class="live-gact-meta">${esc(sites)} · ${many(action.address_count, "address", "addresses")} · ${esc(action.reason)} · by ${esc(action.created_by)}</p>
<div class="live-gact-addrs">${addresses || '<span class="muted">No addresses left</span>'}</div>
<div class="live-gact-actions">${buttons}${addMarkup}<button type="button" class="secondary" data-group-action-report="${action.id}">View action report</button></div>
</article>`;
}

function actionsMarkup(
  actions: LiveGroupAction[],
  groups: LiveAttackerGroup[],
): string {
  const active = actions.filter((action) => action.status === "active");
  if (!active.length) return "";
  return `<section class="live-gact-list" aria-label="Group actions in effect">${active
    .map((action) => actionMarkup(action, groups))
    .join("")}</section>`;
}

function stateLine(data: LiveAttackers): string {
  let line = `${many(data.groups.length, "group")} in ${windowPhrase(data.minutes)}`;
  if (!data.complete && (data.incomplete_reasons || []).length > 0)
    line += ` · incomplete (${data.incomplete_reasons.join(", ")})`;
  if (data.groups_omitted > 0)
    line += ` · ${n0(data.groups_omitted)} more not shown`;
  return line;
}

export function renderAttackers(
  root: HTMLElement | null,
  data: LiveAttackers | null,
  actions: LiveGroupAction[] = [],
  canManage = true,
): void {
  if (!root) return;
  const body = root.querySelector<HTMLElement>("#live-attackers-body");
  const state = root.querySelector<HTMLElement>("#live-attackers-state");
  if (!body || !state) return;
  if (!data || !Array.isArray(data.groups)) {
    setText(state, "");
    body.innerHTML =
      '<p class="live-none">No addresses behaved alike in this period.</p>';
    return;
  }
  setText(state, stateLine(data));
  const actionsPart = actionsMarkup(actions, data.groups);
  if (!data.groups.length) {
    body.innerHTML = `${actionsPart}<p class="live-none">No addresses behaved alike in ${esc(windowPhrase(data.minutes))}.</p>`;
    return;
  }
  body.innerHTML =
    actionsPart +
    data.groups
      .map((group, index) => groupMarkup(group, index, canManage))
      .join("");
}

// groupActionPreviewMarkup renders the preview dialog for one group action:
// which addresses are selected (normal-use addresses are marked and not
// selected by default), which were left out and why, the applications and the
// end-time choice.
export function groupActionPreviewMarkup(
  preview: LiveGroupPreview,
): string {
  const label = groupActionLabel[preview.action] || preview.action;
  const sites = (preview.applications || [])
    .map((app) => app.name || `Application ${app.site_id}`)
    .join(", ");
  const rows = preview.addresses
    .map((item) => {
      const mark = item.normal_use
        ? '<span class="badge neutral">Normal use</span>'
        : item.signed_in
          ? '<span class="badge neutral">Signed in</span>'
          : "";
      return `<label class="live-gact-pick"><input type="checkbox" name="address" value="${esc(item.address)}"${item.selected ? " checked" : ""}><code>${esc(item.address)}</code>${mark}<small>${n0(item.got_through)} got through, ${n0(item.blocked)} blocked</small></label>`;
    })
    .join("");
  const leftOut = (preview.left_out || [])
    .map(
      (item) =>
        `<li><code>${esc(item.address)}</code> — ${esc(item.reason_text || item.reason)}</li>`,
    )
    .join("");
  const leftOutPart = leftOut
    ? `<p class="live-gact-note">Left out and never included:</p><ul class="live-gact-left">${leftOut}</ul>`
    : "";
  const limitPart = preview.limit_exceeded
    ? `<p class="live-gact-warn" role="alert">Select at most ${n0(preview.address_limit)} addresses.</p>`
    : "";
  return `<form id="live-group-action-form" class="live-gact-form" data-action-kind="${esc(preview.action)}">
<div class="live-gact-formhead"><h3>${esc(label)}${preview.action === "slow" ? " (suggested)" : ""}: check first</h3><button type="button" class="secondary" data-group-action-cancel>Cancel</button></div>
<p class="live-gact-summary">${many(preview.addresses.length, "address")} eligible · ${n0(preview.selected_count)} selected by default · ${n0(preview.normal_use_count)} with normal use (marked, not selected) · ${n0(preview.signed_in_count)} signed in</p>
<p class="live-gact-meta">Applications: ${esc(sites || "None")}</p>
<div class="live-gact-picks">${rows || '<p class="live-none">No address can be included.</p>'}</div>
${limitPart}
${leftOutPart}
<label class="field">Ends after<select name="ttl_seconds"><option value="3600" selected>1 hour</option><option value="7200">2 hours</option><option value="21600">6 hours</option><option value="43200">12 hours</option><option value="86400">24 hours</option></select></label>
<label class="field">Reason<input name="reason" maxlength="500" required placeholder="Live attack from this group"></label>
<div class="form-actions"><button type="button" class="secondary" data-group-action-cancel>Cancel</button><button type="submit" class="primary" data-label="Apply">Apply</button></div>
</form>`;
}
