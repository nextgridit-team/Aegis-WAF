import { drawSection, loadSection, sectionFailure, UserError } from "./failure";
import { confirmDialog } from "./confirm-dialog";
import { emptyState } from "./empty-state";
import { showActionReport } from "./action-report";
import { emergencyStatusLabel, ruleActionLabel } from "./plain-labels";
export type EmergencyRule = {
  id: number;
  site_id: number;
  rule_id: number;
  rule_name: string;
  rule_action: string;
  reason: string;
  created_by: string;
  created_at: string;
  expires_at?: string;
  permanent: boolean;
  cancelled_at?: string;
  cancelled_by?: string;
  extended_at?: string;
  extended_by?: string;
  made_permanent_at?: string;
  made_permanent_by?: string;
  status: "active" | "permanent" | "expired" | "cancelled";
  remaining_seconds: number;
  warning: boolean;
};

type Site = { id: number; name: string; hostnames?: string[] };
type RuleOption = {
  id: number;
  site_id: number;
  name: string;
  action: string;
  status: string;
};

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

export function makeEmergencyRules(c: C) {
  const { api, esc } = c;
  const siteName = (id: number) =>
    c.sites().find((s) => s.id === id)?.name || `Application #${id}`;
  async function renderSection() {
    const result = await loadSection("Emergency rules", () =>
      api<EmergencyRule[]>("/emergency-rules"),
    );
    if (!result.ok)
      return sectionFailure(result.kind, "Emergency rules", "section");
    const entries = result.value;
    const canManage = c.canManage() && c.sites().length > 0;
    const createButton = canManage
      ? '<div class="heading-actions"><button type="button" class="secondary compact" data-action="new-emergency-rule">Add emergency rule</button></div>'
      : "";
    const rows = entries.map((e) => {
      const active = e.status === "active";
      const permanent = e.status === "permanent";
      const live = active || permanent;
      let timing = "No expiry";
      if (active) {
        timing = `${remaining(e.remaining_seconds)} remaining<small class="domain">Ends ${esc(new Date(e.expires_at || "").toLocaleString())}</small>`;
        if (e.warning)
          timing += '<span class="badge warning">Expiring soon</span>';
      } else if (e.status === "cancelled") {
        timing = `<small class="domain">Cancelled ${esc(new Date(e.cancelled_at || "").toLocaleString())}</small>`;
      } else if (e.status === "expired") {
        timing = `<small class="domain">Expired ${esc(new Date(e.expires_at || "").toLocaleString())}</small>`;
      }
      const statusClass = live ? "danger" : "neutral";
      const actions: {
        label: string;
        action: string;
        id: number;
        visible?: boolean;
        danger?: boolean;
      }[] = [];
      if (live && c.canManage()) {
        if (active)
          actions.push({
            label: "Extend",
            action: "extend-emergency-rule",
            id: e.id,
            visible: true,
          });
        if (active)
          actions.push({
            label: "Make permanent",
            action: "permanent-emergency-rule",
            id: e.id,
          });
        actions.push({
          label: "Cancel",
          action: "cancel-emergency-rule",
          id: e.id,
          danger: true,
        });
      }
      actions.push({
        label: "Report",
        action: "report-emergency-rule",
        id: e.id,
      });
      return {
        cells: [
          `<strong>${esc(siteName(e.site_id))}</strong>`,
          `<strong>${esc(e.rule_name || `Rule #${e.rule_id}`)}</strong><small class="domain">#${e.rule_id}</small><small class="domain"><span class="emergency-rule-action" title="${esc(e.rule_action)}">${esc(ruleActionLabel(e.rule_action))}</span></small>`,
          esc(e.created_by),
          esc(e.reason),
          `<span class="badge ${statusClass}" title="${esc(e.status)}">${esc(emergencyStatusLabel(e.status))}</span><small class="domain">${timing}</small>`,
        ],
        actions,
      };
    });
    return drawSection(
      "Emergency rules",
      entries,
      () =>
        `<section class="section"><div class="section-heading"><div><h2>Emergency rules</h2><p>Scoped native rules that apply over any assigned policy outside its 100-rule budget. At most 5 active per application; they never affect management access.</p></div>${createButton}</div>${
          entries.length
            ? c.table(
                ["Application", "Rule", "Creator", "Reason", "Status", ""],
                rows,
                "Emergency rules",
              )
            : emptyState({
                description:
                  "Emergency rules appear here while active or recently ended. Use Add emergency rule to attach a scoped rule when a policy is full.",
              })
        }</section>`,
      "section",
    );
  }
  function ruleOptions(rules: RuleOption[], siteId: number) {
    const options = rules
      .filter((r) => r.site_id === siteId)
      .map(
        (r) =>
          `<option value="${r.id}">#${r.id} · ${esc(r.name || "Unnamed rule")} · ${esc(ruleActionLabel(r.action))}</option>`,
      )
      .join("");
    return options || '<option value="">No rules for this application</option>';
  }
  async function openCreate() {
    const rules = await api<RuleOption[]>("/rules?summary=true");
    const sites = c.sites();
    const firstSite = sites[0]?.id || 0;
    const siteOptions = sites
      .map(
        (s) =>
          `<option value="${s.id}">${esc(s.name)}${s.hostnames?.length ? ` · ${esc(s.hostnames.join(", "))}` : ""}</option>`,
      )
      .join("");
    c.openEditor(
      "Add emergency rule",
      `<form id="emergency-rule-form"><p class="form-intro">The rule applies only to this application's public traffic and ends by itself at expiry. Management access stays reachable.</p><label class="field">Application<select name="site_id" required>${siteOptions}</select></label><label class="field">Rule<select name="rule_id" required>${ruleOptions(rules, firstSite)}</select></label><small>Only rules scoped to the chosen application are listed. Create a rule first if none appear.</small><label class="field">Duration (seconds)<input name="ttl_seconds" type="number" min="60" max="86400" value="3600" required></label><small>60 seconds to 24 hours (86400 seconds).</small><label class="field">Reason<input name="reason" maxlength="500" required placeholder="Virtual patch while the CVE is unpatched"></label><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Add emergency rule">Add emergency rule</button></div></form>`,
    );
    const form = document.getElementById(
      "emergency-rule-form",
    ) as HTMLFormElement | null;
    const siteSelect = form?.querySelector<HTMLSelectElement>(
      'select[name="site_id"]',
    );
    const ruleSelect = form?.querySelector<HTMLSelectElement>(
      'select[name="rule_id"]',
    );
    if (siteSelect && ruleSelect) {
      siteSelect.onchange = () => {
        ruleSelect.innerHTML = ruleOptions(rules, Number(siteSelect.value));
      };
    }
    c.formHandler("emergency-rule-form", async (f) => {
      const ruleId = Number(f.get("rule_id"));
      if (!ruleId)
        throw new UserError("Choose a rule scoped to this application.");
      await api("/emergency-rules", "POST", {
        site_id: Number(f.get("site_id")),
        rule_id: ruleId,
        ttl_seconds: Number(f.get("ttl_seconds")),
        reason: String(f.get("reason") || "").trim(),
      });
      c.closeEditor();
      await c.refresh();
      c.notice(
        "Emergency rule added. It ends at its expiry unless extended or made permanent.",
      );
    });
  }
  function openExtend(entry: EmergencyRule) {
    if (!entry) return;
    c.openEditor(
      "Extend emergency rule",
      `<form id="emergency-extend-form"><p class="form-intro">Extend ${esc(entry.rule_name || `rule #${entry.rule_id}`)} on ${esc(siteName(entry.site_id))}. Each extension adds at most 24 hours from the current expiry.</p><label class="field">Add (seconds)<input name="ttl_seconds" type="number" min="60" max="86400" value="3600" required></label><small>60 seconds to 24 hours (86400 seconds).</small><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Extend">Extend</button></div></form>`,
    );
    c.formHandler("emergency-extend-form", async (f) => {
      await api(`/emergency-rules/${entry.id}/extend`, "POST", {
        ttl_seconds: Number(f.get("ttl_seconds")),
      });
      c.closeEditor();
      await c.refresh();
      c.notice("Emergency rule extended.");
    });
  }
  async function handle(action: string | undefined, id: number) {
    if (action === "new-emergency-rule") {
      await openCreate();
      return true;
    }
    if (action === "report-emergency-rule") {
      if (!id) return true;
      await showActionReport(c, esc, "emergency_rule", id);
      return true;
    }
    if (
      action === "extend-emergency-rule" ||
      action === "permanent-emergency-rule" ||
      action === "cancel-emergency-rule"
    ) {
      const entries = await api<EmergencyRule[]>("/emergency-rules");
      const entry = entries.find((e) => e.id === id);
      if (!entry) return true;
      if (action === "extend-emergency-rule") {
        openExtend(entry);
        return true;
      }
      if (action === "permanent-emergency-rule") {
        const confirmed = await confirmDialog({
          title: "Make emergency rule permanent",
          body: `<p>Keep <strong>${esc(entry.rule_name || `Rule #${entry.rule_id}`)}</strong> on <strong>${esc(siteName(entry.site_id))}</strong> until you cancel it?</p>`,
          action: "Make permanent",
          tone: "primary",
        });
        if (!confirmed) return true;
        await api(`/emergency-rules/${id}/make-permanent`, "POST", {});
        await c.refresh();
        c.notice("Emergency rule made permanent.");
        return true;
      }
      const confirmed = await confirmDialog({
        title: "Cancel emergency rule",
        body: `<p>Stop <strong>${esc(entry.rule_name || `Rule #${entry.rule_id}`)}</strong> on <strong>${esc(siteName(entry.site_id))}</strong> now? Its protection ends immediately.</p>`,
        action: "Stop protection",
      });
      if (!confirmed) return true;
      await api(`/emergency-rules/${id}/cancel`, "POST", {});
      await c.refresh();
      c.notice("Emergency rule cancelled.");
      return true;
    }
    return false;
  }
  return { renderSection, handle };
}
