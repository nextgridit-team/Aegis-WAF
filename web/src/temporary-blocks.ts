import { drawSection, loadSection, sectionFailure, UserError } from "./failure";
import { confirmDialog } from "./confirm-dialog";
import { emptyState } from "./empty-state";
import { showActionReport } from "./action-report";
import { temporaryBlockStatusLabel } from "./plain-labels";
export type TemporaryBlock = {
  id: number;
  site_id: number;
  source_cidrs: string[];
  path_prefix: string;
  reason: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  cancelled_at?: string;
  cancelled_by?: string;
  status: "active" | "expired" | "cancelled";
  remaining_seconds: number;
};

type Site = { id: number; name: string; hostnames?: string[] };

type C = {
  api: <T>(p: string, m?: string, b?: unknown) => Promise<T>;
  sites: () => Site[];
  esc: (v: unknown) => string;
  table: typeof import("./ui").table;
  openEditor: (t: string, h: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, f: (d: FormData) => Promise<void>) => void;
  refresh: () => Promise<void>;
  notice: (m: string, e?: boolean) => void;
  canManage: () => boolean;
};

const remaining = (seconds: number) => {
  if (seconds <= 0) return "Ended";
  if (seconds >= 3600)
    return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
  if (seconds >= 60) return `${Math.floor(seconds / 60)}m`;
  return `${seconds}s`;
};

const conditionText = (b: TemporaryBlock, esc: (v: unknown) => string) => {
  const parts: string[] = [];
  if (b.source_cidrs.length) parts.push(esc(b.source_cidrs.join(", ")));
  if (b.path_prefix) parts.push(`path ${esc(b.path_prefix)}`);
  return parts.join(" · ") || "all";
};

export function makeTemporaryBlocks(c: C) {
  const { api, esc } = c;
  const siteName = (id: number) =>
    c.sites().find((s) => s.id === id)?.name || `Application #${id}`;
  async function renderSection() {
    const result = await loadSection("Temporary blocks", () =>
      api<TemporaryBlock[]>("/temporary-blocks"),
    );
    if (!result.ok)
      return sectionFailure(result.kind, "Temporary blocks", "section");
    const blocks = result.value;
    const canManage = c.canManage() && c.sites().length > 0;
    const createButton = canManage
      ? '<div class="heading-actions"><button type="button" class="secondary compact" data-action="new-temporary-block">Create block</button></div>'
      : "";
    const rows = blocks.map((b) => {
      const active = b.status === "active";
      const ends = active
        ? `${remaining(b.remaining_seconds)} remaining<small class="domain">Ends ${esc(new Date(b.expires_at).toLocaleString())}</small>`
        : `${esc(new Date(b.expires_at).toLocaleString())}<small class="domain">${esc(b.cancelled_at ? `Cancelled ${new Date(b.cancelled_at).toLocaleString()}` : "Expired")}</small>`;
      return {
        cells: [
          `<strong>${esc(siteName(b.site_id))}</strong>`,
          conditionText(b, esc),
          esc(b.created_by),
          esc(b.reason),
          `<span class="badge ${active ? "danger" : "neutral"}" title="${esc(b.status)}">${esc(temporaryBlockStatusLabel(b.status))}</span><small class="domain">${ends}</small>`,
        ],
        actions: [
          ...(active && c.canManage()
            ? [
                {
                  label: "Cancel",
                  action: "cancel-temporary-block",
                  id: b.id,
                  danger: true,
                },
              ]
            : []),
          {
            label: "Report",
            action: "report-temporary-block",
            id: b.id,
          },
        ],
      };
    });
    return drawSection(
      "Temporary blocks",
      blocks,
      () =>
        `<section class="section"><div class="section-heading"><div><h2>Temporary blocks</h2><p>Short-lived blocks that apply over any assigned policy without changing it. They never affect management access.</p></div>${createButton}</div>${
          blocks.length
            ? c.table(
                [
                  "Application",
                  "Condition",
                  "Creator",
                  "Reason",
                  "Remaining",
                  "",
                ],
                rows,
                "Temporary blocks",
              )
            : emptyState({
                description:
                  "Temporary blocks appear here while active or recently ended. Use Create block to block a source or path for up to 24 hours.",
              })
        }</section>`,
      "section",
    );
  }
  function openCreate() {
    const options = c
      .sites()
      .map(
        (s) =>
          `<option value="${s.id}">${esc(s.name)}${s.hostnames?.length ? ` · ${esc(s.hostnames.join(", "))}` : ""}</option>`,
      )
      .join("");
    c.openEditor(
      "Create temporary block",
      `<form id="temporary-block-form"><p class="form-intro">Blocks apply only to this application's public traffic. Management access stays reachable. The block ends by itself at expiry.</p><label class="field">Application<select name="site_id" required>${options}</select></label><label class="field">Source CIDRs<input name="source_cidrs" maxlength="2048" placeholder="203.0.113.7 or 203.0.113.0/24, 198.51.100.0/24"></label><small>Separate addresses or CIDRs with commas. Leave empty to match every source when a path prefix is set.</small><label class="field">Path prefix<input name="path_prefix" maxlength="1024" placeholder="/login"></label><small>Optional normalized path prefix. Leave empty to match every path when a source CIDR is set.</small><label class="field">Duration (seconds)<input name="ttl_seconds" type="number" min="60" max="86400" value="900" required></label><small>60 seconds to 24 hours (86400 seconds).</small><label class="field">Reason<input name="reason" maxlength="500" required placeholder="Temporary block during live attack"></label><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Create block">Create block</button></div></form>`,
    );
    c.formHandler("temporary-block-form", async (f) => {
      const cidrs = String(f.get("source_cidrs") || "")
        .split(/[\s,]+/)
        .filter(Boolean);
      const pathPrefix = String(f.get("path_prefix") || "").trim();
      if (!cidrs.length && !pathPrefix)
        throw new UserError(
          "Provide at least one source CIDR or a path prefix.",
        );
      await api("/temporary-blocks", "POST", {
        site_id: Number(f.get("site_id")),
        source_cidrs: cidrs,
        path_prefix: pathPrefix,
        ttl_seconds: Number(f.get("ttl_seconds")),
        reason: String(f.get("reason") || "").trim(),
      });
      c.closeEditor();
      await c.refresh();
      c.notice("Temporary block created. It ends automatically at its expiry.");
    });
  }
  async function handle(action: string | undefined, id: number) {
    if (action === "new-temporary-block") {
      openCreate();
      return true;
    }
    if (action === "report-temporary-block") {
      if (!id) return true;
      await showActionReport(c, esc, "temporary_block", id);
      return true;
    }
    if (action === "cancel-temporary-block") {
      if (!id) return true;
      const blocks = await api<TemporaryBlock[]>("/temporary-blocks");
      const block = blocks.find((b) => b.id === id);
      if (!block) return true;
      const confirmed = await confirmDialog({
        title: "Stop temporary block",
        body: `<p>Stop the temporary block on <strong>${esc(siteName(block.site_id))}</strong> (${conditionText(block, esc)}) now? Matching traffic is no longer blocked.</p>`,
        action: "Stop block",
      });
      if (!confirmed) return true;
      await api(`/temporary-blocks/${id}/cancel`, "POST", {});
      await c.refresh();
      c.notice("Temporary block cancelled.");
      return true;
    }
    return false;
  }
  return { renderSection, handle };
}
