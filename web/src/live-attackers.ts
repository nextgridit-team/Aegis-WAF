// The attacker-view panel of the Live page: groups of addresses that behave
// alike, with what got through first and what was tried. Every figure, label,
// reason and confidence comes from GET /api/attackers.
import type { LiveAttackerGroup, LiveAttackers } from "./live-types";
import { clock, many, n0, windowPhrase } from "./live-format";
import { setText } from "./live-dom";
import { esc } from "./ui";

function triedText(parts: string[]): string {
  return parts.length ? parts.join(", ") : "None";
}

function groupMarkup(group: LiveAttackerGroup): string {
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
</article>`;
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
  if (!data.groups.length) {
    body.innerHTML = `<p class="live-none">No addresses behaved alike in ${esc(windowPhrase(data.minutes))}.</p>`;
    return;
  }
  body.innerHTML = data.groups.map(groupMarkup).join("");
}
