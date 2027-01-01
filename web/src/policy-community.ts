import { emptyState } from "./empty-state";
export type CommunityRule = {
  id: number;
  official?: boolean;
  recommended?: boolean;
  retired?: boolean;
  replaced_by?: string;
  revision?: number;
  pack?: string;
  cves?: string[];
  spec: { name: string; [key: string]: unknown };
  metadata?: {
    affected_versions: string;
    technology: string[];
    coverage: string;
    limitations: string;
    false_positive_risk: string;
    references: string[];
  };
};
export type CommunitySelection = {
  enabled: boolean;
  update_mode?: "pinned" | "follow";
  selection?: "recommended" | "all";
  mode?: "inherit" | "observe" | "block";
  technologies?: string[];
  rule_ids?: number[];
  rules: {
    rule_id: number;
    spec: CommunityRule["spec"];
    feed?: { revision: number; digest: string; pack: string };
  }[];
  deselected?: number[];
};
export function communityMarkup(
  available: CommunityRule[],
  saved: CommunitySelection,
  esc: (v: unknown) => string,
) {
  const items = [...available];
  for (const old of saved.rules)
    if (!items.some((r) => r.id === old.rule_id))
      items.push({ id: old.rule_id, spec: old.spec, pack: old.feed?.pack });
  const selected = new Set(saved.rules.map((r) => r.rule_id));
  const mode = saved.mode || "inherit";
  const official = available.filter((r) => r.official && !r.retired);
  const flagged = official.filter((r) => r.recommended);
  const recommendedCount = (flagged.length ? flagged : official).length;
  const savedSelection =
    saved.selection || (saved.update_mode === "follow" ? "all" : "recommended");
  return `<section data-community><h3>Community mitigations</h3><label class="check"><input type="checkbox" name="community_enabled" ${saved.enabled ? "checked" : ""}><span>Enable community mitigations</span></label><p class="muted">Choose the recommended set, all available rules or individual mitigations for this policy. These mitigations can block legitimate requests; review compatibility before enforcing. Follow the official feed to apply future releases automatically, or keep a pinned selection for manual review.</p><div data-community-options ${saved.enabled ? "" : "hidden"}><label class="field">Community enforcement<select name="community_mode"><option value="inherit" ${mode === "inherit" ? "selected" : ""}>Follow policy</option><option value="observe" ${mode === "observe" ? "selected" : ""}>Observe</option><option value="block" ${mode === "block" ? "selected" : ""}>Block</option></select><small>Follow policy uses the policy mode. Observe records matches without blocking. Policy Observe or Off always limits enforcement. This setting also applies to catalogue rules in custom groups.</small></label><label class="check"><input type="checkbox" name="community_follow" ${saved.update_mode === "follow" ? "checked" : ""}><span>Follow official feed automatically</span></label><small>New, revised and withdrawn official rules apply after each successful sync. Custom sources stay pinned. Disabled and Observe settings are preserved.</small><label class="field" data-community-selection-field>Official update set<select name="community_selection"><option value="recommended" ${savedSelection === "recommended" ? "selected" : ""}>Recommended (${recommendedCount})</option><option value="all" ${savedSelection === "all" ? "selected" : ""}>All available (${official.length})</option></select></label><small>Following adopts the reviewed recommended set by default. All available selects the active catalogue up to the 100-rule cap.</small><label class="field">Application technologies<input type="text" name="community_technologies" value="${esc((saved.technologies || []).join(", "))}" placeholder="php, nodejs"></label><small>Technology-scoped guards enforce only when the protected application's technology is listed here; otherwise they observe. Each mitigation lists its technology under coverage and compatibility. In follow mode, unchecking an official rule keeps it deselected across syncs.</small><label class="check"><input type="checkbox" data-community-all><span>All available mitigations</span></label><label class="field">Find community mitigations<input type="search" data-community-search placeholder="Name, CVE or technology"></label><div class="policy-rule-picker" role="group" aria-label="Community mitigation rules">${
    items
      .map((rule) => {
        const pinned = saved.rules.find((r) => r.rule_id === rule.id)?.feed
          ?.revision;
        const current = available.some((r) => r.id === rule.id);
        const availability = rule.retired
          ? `retired${rule.replaced_by ? ` · replaced by ${rule.replaced_by}` : ""}`
          : current
            ? `available r${rule.revision}`
            : "Source unavailable; frozen copy";
        return `<article class="feed-candidate" data-community-item data-search="${esc([rule.spec.name, rule.pack, ...(rule.cves || []), ...(rule.metadata?.technology || []), availability].join(" ").toLowerCase())}"><label class="check"><input type="checkbox" data-community-rule value="${rule.id}" ${selected.has(rule.id) ? "checked" : ""}><span>${esc(rule.spec.name)}<small>${esc((rule.cves || []).join(", "))} · ${availability}${pinned ? ` · pinned r${pinned}` : ""}</small></span></label>${rule.metadata ? `<details class="advanced"><summary>Coverage and compatibility</summary><p><strong>Affected versions:</strong> ${esc(rule.metadata.affected_versions)}</p><p>${esc(rule.metadata.coverage)}</p><p><strong>Compatibility:</strong> ${esc(rule.metadata.false_positive_risk)}</p><p><strong>Limits:</strong> ${esc(rule.metadata.limitations)}</p>${rule.metadata.references.map((url) => `<p><a href="${esc(url)}" target="_blank" rel="noreferrer">${esc(url)}</a></p>`).join("")}</details>` : ""}</article>`;
      })
      .join("") ||
    emptyState({
      description:
        "No catalogue rules available. Configure or sync a source to add community mitigations.",
      link: { href: "#rule-feeds", label: "Open rule feeds" },
    })
  }</div><small data-community-count></small><label class="check"><input type="checkbox" name="community_refresh"><span>Refresh selected mitigation snapshots</span></label><small>All available selects the current catalogue. Automatic following applies only to the official Aegis source; turn it off to keep individual frozen selections.</small></div></section>`;
}
export function mountCommunity(
  form: HTMLFormElement,
  available: CommunityRule[],
) {
  const root = form.querySelector<HTMLElement>("[data-community]")!;
  const enabled = root.querySelector<HTMLInputElement>(
    '[name="community_enabled"]',
  )!;
  const all = root.querySelector<HTMLInputElement>("[data-community-all]")!;
  const follow = root.querySelector<HTMLInputElement>(
    '[name="community_follow"]',
  )!;
  const selection = root.querySelector<HTMLSelectElement>(
    '[name="community_selection"]',
  )!;
  const selectionField = root.querySelector<HTMLElement>(
    "[data-community-selection-field]",
  )!;
  const officialIDs = new Set(
    available.filter((r) => r.official && !r.retired).map((r) => r.id),
  );
  const retiredIDs = new Set(
    available.filter((r) => r.retired).map((r) => r.id),
  );
  const flagged = available.filter(
    (r) => r.official && !r.retired && r.recommended,
  );
  const recommendedIDs = new Set(
    (flagged.length
      ? flagged
      : available.filter((r) => r.official && !r.retired)
    ).map((r) => r.id),
  );
  const inputs = Array.from(
    root.querySelectorAll<HTMLInputElement>("[data-community-rule]"),
  );
  const availableIDs = new Set(available.map((r) => r.id));
  const update = () => {
    selectionField.hidden = !follow.checked;
    inputs.forEach((i) => {
      const value = Number(i.value);
      const official = officialIDs.has(value);
      const retired = retiredIDs.has(value);
      i.disabled = follow.checked && (official || retired);
      if (follow.checked && retired) i.checked = false;
      if (follow.checked && official)
        i.checked =
          selection.value === "recommended" ? recommendedIDs.has(value) : true;
    });
    root.querySelector<HTMLElement>("[data-community-options]")!.hidden =
      !enabled.checked;
    const availableInputs = inputs.filter((i) =>
      availableIDs.has(Number(i.value)),
    );
    const selected = availableInputs.filter((i) => i.checked).length;
    all.checked =
      !!availableInputs.length && selected === availableInputs.length;
    all.indeterminate = selected > 0 && selected < availableInputs.length;
    all.disabled = follow.checked || !availableInputs.length;
    root.querySelector("[data-community-count]")!.textContent =
      `${inputs.filter((i) => i.checked).length} selected`;
  };
  enabled.onchange = update;
  follow.onchange = update;
  selection.onchange = update;
  inputs.forEach((i) => (i.onchange = update));
  all.onchange = () => {
    if (!all.checked) follow.checked = false;
    inputs
      .filter((i) => availableIDs.has(Number(i.value)))
      .forEach((i) => (i.checked = all.checked));
    update();
  };
  root.querySelector<HTMLInputElement>("[data-community-search]")!.oninput = (
    event,
  ) => {
    const query = (event.target as HTMLInputElement).value.trim().toLowerCase();
    root
      .querySelectorAll<HTMLElement>("[data-community-item]")
      .forEach((row) => (row.hidden = !row.dataset.search!.includes(query)));
  };
  update();
  return () => ({
    enabled: enabled.checked,
    update_mode: follow.checked ? "follow" : "pinned",
    ...(follow.checked ? { selection: selection.value } : {}),
    mode: root.querySelector<HTMLSelectElement>('[name="community_mode"]')!
      .value,
    technologies: [
      ...new Set(
        root
          .querySelector<HTMLInputElement>('[name="community_technologies"]')!
          .value.split(/[, ]+/)
          .map((value) => value.trim())
          .filter(Boolean),
      ),
    ],
    rule_ids: inputs.filter((i) => i.checked).map((i) => Number(i.value)),
  });
}
