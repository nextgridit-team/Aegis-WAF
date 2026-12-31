import { ruleTabs } from "./rule-tabs";
import { pageHeader } from "./page-header";
import { emptyState } from "./empty-state";
import { drawSection, loadArray, sectionFailure } from "./failure";
import { confirmDialog } from "./confirm-dialog";
type Source = {
  id: number;
  name: string;
  url: string;
  site_id: number | null;
  last_attempt: string | null;
  last_success: string | null;
  next_sync: string;
  error: string;
  notice: string;
  candidates: number;
  pending: number;
  rule_count: number;
  rule_limit: number;
};
type Candidate = {
  catalog_id?: number;
  revision?: number;
  retired?: boolean;
  replaced_by?: string;
  metadata?: {
    pack: string;
    cves: string[];
    technology: string[];
    description: string;
    affected_versions: string;
    coverage: string;
    limitations: string;
    false_positive_risk: string;
    references: string[];
  };
  policies?: {
    id: number;
    name: string;
    revision: number;
    update_available: boolean;
  }[];
  entry_id: string;
  spec: { name: string; all: unknown[] };
  available: boolean;
  rule_id: number | null;
  pending: boolean;
};
type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  sites: () => { id: number; name: string }[];
  esc: (v: unknown) => string;
  table: typeof import("./ui").table;
  openEditor: (title: string, html: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, submit: (f: FormData) => Promise<void>) => void;
  refresh: () => Promise<void>;
  notice: (message: string, error?: boolean) => void;
};
const community =
  "https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release-v5.json";
// v1.0 installations read the published schema-3/4 channel; both official
// addresses are release-signed and verified by the server.
const communityV1 =
  "https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release.json";
const isOfficial = (url: string) => url === community || url === communityV1;
export function makeFeedsUI(c: Context) {
  const { api, esc } = c;
  let sources: Source[] = [];
  const button = (action: string, label: string, id?: number) =>
    `<button type="button" class="secondary compact" data-action="${action}" ${id ? `data-id="${id}"` : ""}>${label}</button>`;
  const date = (value: string | null) =>
    value ? new Date(value).toLocaleString() : "Not yet";
  // Only the two official release channels are signature-verified by the
  // client; every other catalogue is surfaced as an explicitly untrusted
  // source.
  const trustBadge = (s: Source) =>
    isOfficial(s.url)
      ? `<span class="badge ${s.error ? "warning" : s.last_success ? "success" : s.notice ? "info" : "warning"}">${s.error ? "Official · sync needs attention" : s.last_success ? "Official · signature-verified" : s.notice ? "Official · built-in rules" : "Official · not yet synced"}</span>`
      : '<span class="badge warning">Custom · untrusted source</span>';
  async function render() {
    const result = await loadArray("Rule sources", () =>
      api<Source[]>("/rule-feeds"),
    );
    sources = result.ok ? result.value : [];
    const sourcesMarkup = result.ok
      ? drawSection(
          "Rule sources",
          sources,
          () =>
            `${
              (sources.length
                ? c.table(
                    ["Source", "Scope", "Sync status", "Rules", ""],
                    sources.map((s) => ({
                      cells: [
                        `<strong>${esc(s.name)}</strong><small class="domain">${esc(s.url)}</small>${trustBadge(s)}`,
                        esc(
                          !s.site_id
                            ? "Workspace catalogue"
                            : c.sites().find((site) => site.id === s.site_id)
                                ?.name || s.site_id,
                        ),
                        `<span>${s.error ? "Needs attention" : s.last_success ? "Up to date" : s.notice ? "Built-in rules" : "Queued"}</span>${s.error ? `<small class="error-text">${esc(s.error)}</small>` : s.notice && !s.last_success ? `<small>${esc(s.notice)}</small>` : ""}<small>Last success: ${esc(date(s.last_success))}</small><small>Next check: ${esc(date(s.next_sync))}</small>`,
                        `<strong>${s.candidates} available</strong><small>${s.rule_count} of ${s.rule_limit} rules stored</small>${s.rule_count > s.rule_limit ? `<small class="error-text">Over the per-source rule cap; further growth is refused</small>` : ""}<small>${s.site_id ? `${s.pending} pending import` : "Select in Policies"}</small>`,
                      ],
                      actions: [
                        {
                          label: "Sync now",
                          action: "sync-feed",
                          id: s.id,
                          visible: true,
                        },
                        {
                          label: "Review",
                          action: "review-feed",
                          id: s.id,
                        },
                        {
                          label: "Remove",
                          action: "remove-feed",
                          id: s.id,
                          danger: true,
                        },
                      ],
                    })),
                    "Rule sources",
                  )
                : emptyState({
                    description:
                      "Rule sources appear here once you add a manifest URL. Use Add source to subscribe to one.",
                  })) +
              (sources.some((s) => s.error)
                ? `<div class="notice error" role="alert"><span><strong>Rule feed problems.</strong> Feeds marked as needing attention keep retrying every 12 hours and protection stays on the last synced rules. <a href="#alerts">Create a feed-stale alert rule</a> to be notified instead of checking here.</span></div>`
                : "")
            }`,
          "section",
        )
      : sectionFailure(result.kind, "Rule sources", "section");
    return (
      pageHeader({
        title: "Rules",
        description:
          "Subscribe to simple JSON signatures. Check for updates every 12 hours, or sync whenever you need.",
        primary:
          '<button type="button" class="primary" data-action="add-feed">Add source</button>',
      }) +
      ruleTabs(true) +
      `<div class="info-panel"><h3>Automatic and pinned protection</h3><p>Sync updates the shared catalogue. Policies following the official feed automatically adopt its new and revised rules; pinned selections need review in Policies. Legacy application feeds import disabled drafts. Disabled and Observe policy settings are preserved. Official releases are signature-verified by Aegis; custom sources are marked untrusted and never inherit official trust.</p></div>` +
      sourcesMarkup +
      `<section class="section"><h2>Aegis community mitigation feed</h2><p class="muted">Independent CVE-labelled rules with checksums, revisions, regression cases and explicit partial-mitigation limits. Select only rules compatible with each application.</p>${button("community-feed", "Use Aegis community feed")}<p><a href="${community}" target="_blank" rel="noreferrer">View release metadata</a></p></section>`
    );
  }
  function add(communityFeed = false) {
    c.openEditor(
      "Add rule source",
      `<form id="feed-form"><label class="field">Name<input name="name" maxlength="120" required value="${communityFeed ? "Aegis community mitigations" : ""}" placeholder="My rule source"></label><label class="field">Feed URL<input name="url" type="url" required maxlength="2048" value="${communityFeed ? community : ""}" placeholder="https://example.com/aegis-rules.json"></label><label class="field" for="feed-site">Application</label><select id="feed-site" name="site_id"><option value="0" selected>Workspace catalogue · all policies (release v3-v5 / legacy v2)</option>${c
        .sites()
        .map(
          (s) => `<option value="${s.id}" >${esc(s.name)} · legacy v1</option>`,
        )
        .join(
          "",
        )}</select><p class="muted">Public HTTPS only. Workspace catalogues use a small release descriptor (schema 3, 4 or 5) and one verified package of individual rule files. Legacy version 2 manifests remain supported. Application-bound sources retain legacy version 1 JSON imports. ModSecurity and vendor formats need conversion. Sync is coordinated across replicas and checks every 12 hours. The first check runs within 30 seconds, or use Sync now. Only the official community release is signature-verified; any other URL is marked as an untrusted source.</p><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Add source">Add source</button></div></form>`,
    );
    c.formHandler("feed-form", async (f) => {
      await api("/rule-feeds", "POST", {
        name: f.get("name"),
        url: f.get("url"),
        site_id: Number(f.get("site_id")),
      });
      c.closeEditor();
      await c.refresh();
      c.notice(
        "Source added. Its first sync is queued; review rules before applying them.",
      );
    });
  }
  async function review(id: number) {
    const source = sources.find((s) => s.id === id);
    if (!source) return;
    const items = await api<Candidate[]>(`/rule-feeds/${id}/items`);
    if (!source.site_id) {
      catalogueReview(source, items);
      return;
    }
    c.openEditor(
      source.name,
      `<p class="muted">New and changed candidates can be imported as drafts. Existing local rules remain unchanged, including rules that were imported previously. Disable older rules yourself after reviewing a replacement.</p>${items.length ? items.map((item) => `<article class="feed-candidate"><strong>${esc(item.spec.name)}</strong><small>${esc(item.entry_id)} · ${!item.available ? "Removed from source" : item.retired ? `Retired · replaced by ${esc(item.replaced_by || "")}` : item.pending ? "Pending import" : "Imported"}${item.rule_id ? ` · local rule #${item.rule_id}` : ""}</small><details class="advanced"><summary>View rule JSON</summary><pre>${esc(JSON.stringify(item.spec, null, 2))}</pre></details></article>`).join("") : emptyState({ description: "No candidates available. Sync the source first." })}<div class="form-actions">${button("cancel", "Close")}${items.some((item) => item.available && item.pending) ? button("import-feed", "Import pending as drafts", id) : ""}</div>`,
    );
  }
  function catalogueReview(source: Source, items: Candidate[]) {
    c.openEditor(
      source.name,
      `<p class="muted">This page manages subscriptions and shows downloaded rules. Enable mitigations and choose individual rules in the policy editor.</p><p>Configure selections under Policies → Edit → Community mitigations.</p>${items.length ? items.map((item) => `<article class="feed-candidate"><strong>${esc(item.spec.name)}</strong><small>r${item.revision} · ${!item.available ? "Removed from feed" : item.retired ? `Retired · replaced by ${esc(item.replaced_by || "")}` : "Available"} · ${esc((item.metadata?.cves || []).join(", "))}</small><p>${esc(item.metadata?.description)}</p><p><strong>Compatibility:</strong> ${esc(item.metadata?.false_positive_risk)}</p><small>${(item.policies || []).map((p) => `${esc(p.name)}: pinned r${p.revision}${p.update_available ? " · Update available" : ""}`).join(" · ")}</small><details class="advanced"><summary>Coverage, advisories and rule definition</summary><p><strong>Affected versions:</strong> ${esc(item.metadata?.affected_versions)}</p><p>${esc(item.metadata?.coverage)}</p><p>${esc(item.metadata?.limitations)}</p>${(item.metadata?.references || []).map((url) => `<p><a href="${esc(url)}" target="_blank" rel="noreferrer">${esc(url)}</a></p>`).join("")}<pre>${esc(JSON.stringify(item.spec, null, 2))}</pre></details></article>`).join("") : emptyState({ description: "No candidates available." })}<div class="form-actions">${button("cancel", "Close")}</div>`,
    );
  }
  async function handle(action: string | undefined, id: number) {
    switch (action) {
      case "add-feed":
        add();
        return true;
      case "community-feed": {
        const existing =
          sources.find(
            (source) => !source.site_id && source.url === community,
          ) ||
          sources.find((source) => !source.site_id && isOfficial(source.url));
        if (existing) {
          if (!existing.candidates) {
            await api(`/rule-feeds/${existing.id}/sync`, "POST", {});
            await c.refresh();
          }
          await review(existing.id);
        } else add(true);
        return true;
      }
      case "sync-feed": {
        const result = await api<{ notice?: string }>(
          `/rule-feeds/${id}/sync`,
          "POST",
          {},
        );
        await c.refresh();
        c.notice(
          result.notice ||
            (sources.find((source) => source.id === id)?.site_id
              ? "Source synced. Review pending candidates before importing."
              : "Source synced. Following policies are updated automatically; review updates for pinned policies."),
        );
        return true;
      }
      case "review-feed":
        await review(id);
        return true;
      case "import-feed": {
        const result = await api<{ rule_ids: number[] }>(
          `/rule-feeds/${id}/import`,
          "POST",
          {},
        );
        c.closeEditor();
        await c.refresh();
        c.notice(
          `${result.rule_ids.length} draft rules imported. Open Rules to review, observe and activate them.`,
        );
        return true;
      }
      case "remove-feed": {
        const source = sources.find((s) => s.id === id);
        if (!source) return true;
        const confirmed = await confirmDialog({
          title: "Remove rule source",
          body: `<p>Remove <strong>${esc(source.name)}</strong>? Published policy snapshots and previously imported rules are kept.</p>`,
          action: "Remove source",
        });
        if (confirmed) {
          await api(`/rule-feeds/${id}`, "DELETE");
          await c.refresh();
          c.notice(
            "Source removed. Published policies and imported rules are unchanged.",
          );
        }
        return true;
      }
      default:
        return false;
    }
  }
  return { render, handle };
}
