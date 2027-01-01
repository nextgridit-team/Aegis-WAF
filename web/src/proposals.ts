import { esc, table, badge, dateTime } from "./ui";
import { pageHeader } from "./page-header";
import { drawSection, loadArray, sectionFailure } from "./failure";
import { emptyState } from "./empty-state";

type Change = { field: string; before?: string; after?: string };
type TestResult = {
  index: number;
  evaluable: boolean;
  outcome: string;
  passed: boolean;
  rule_ids?: number[];
};
type Summary = {
  eligible_for_enforcement: boolean;
  sampled_requests: number;
  sample_truncated: boolean;
  previously_allowed: number;
  newly_blocked: number;
  newly_unblocked: number;
  unknown: number;
  test_results?: TestResult[];
  warnings?: string[];
};
type Proposal = {
  id: number;
  key_id: number;
  key_name: string;
  status: string;
  method: string;
  path: string;
  operation: string;
  reason: string;
  diff: Change[];
  simulation: Summary;
  created_at: string;
  expires_at: string;
  decided_at?: string;
  decided_by?: string;
  can_approve: boolean;
  can_reject: boolean;
};
type ApprovalResult = {
  applied: boolean;
  outcome: string;
  message?: string;
  status?: string;
  simulation?: Summary;
  previous_simulation?: Summary;
  confirmation_fingerprint?: string;
};
type C = {
  api: <T>(p: string, m?: string, b?: unknown) => Promise<T>;
  notice: (m: string, e?: boolean) => void;
  handleError: (e: unknown) => Promise<void>;
  openEditor: (t: string, h: string) => void;
  formHandler: (id: string, fn: (f: FormData) => Promise<void>) => void;
  closeEditor: () => void;
  canManage: () => boolean;
};

const opLabels: Record<string, string> = {
  "POST /api/rules": "Create rule",
  "PUT /api/rules/{id}": "Update rule",
  "DELETE /api/rules/{id}": "Delete rule",
  "POST /api/rules/{id}/activate": "Activate rule",
  "POST /api/rules/{id}/disable": "Disable rule",
  "POST /api/rules/{id}/rollback": "Roll back rule",
  "POST /api/policies": "Create policy",
  "PUT /api/policies/{id}": "Update policy",
  "DELETE /api/policies/{id}": "Delete policy",
  "POST /api/policies/{id}/rollback": "Roll back policy",
  "POST /api/policies/{id}/client-risk-zero-weights/keep-off":
    "Keep client-risk weights off",
  "POST /api/sites": "Create application",
  "PUT /api/sites/{id}": "Update application",
  "DELETE /api/sites/{id}": "Delete application",
  "PUT /api/protection-settings/{id}": "Update protection settings",
  "PUT /api/application-access/{id}": "Update application access",
  "PUT /api/application-declarations/{id}": "Update field declarations",
  "PUT /api/address-objects/{id}": "Update address object",
  "DELETE /api/address-objects/{id}": "Delete address object",
  "PUT /api/address-groups/{id}": "Update address group",
  "DELETE /api/address-groups/{id}": "Delete address group",
  "POST /api/rule-feeds/{id}/import": "Import rules from feed",
};

function operationLabel(pattern: string) {
  return opLabels[pattern] || pattern;
}

type Confirmation = {
  fingerprint: string;
  simulation: Summary;
  previous?: Summary;
  message: string;
};

// Reason and difference text are agent-supplied: always render through esc()
// as text, never as markup.
export function makeProposalsPage(c: C) {
  let serial = 0;
  const confirmations = new Map<number, Confirmation>();

  function statusBadge(status: string) {
    const tone =
      status === "approved"
        ? "success"
        : status === "open"
          ? "info"
          : status === "expired"
            ? "warning"
            : "neutral";
    const label =
      status === "open"
        ? "Open"
        : status === "approved"
          ? "Approved"
          : status === "rejected"
            ? "Rejected"
            : status === "expired"
              ? "Expired"
              : status;
    return badge(label, tone);
  }

  function summaryText(s: Summary) {
    const results = s.test_results || [];
    const passed = results.filter((r) => r.passed).length;
    const failed = results.length - passed;
    const truncated = s.sample_truncated ? " Sample truncated." : "";
    return `${s.sampled_requests} requests sampled, ${s.newly_blocked} newly blocked, ${s.newly_unblocked} newly unblocked, ${s.unknown} unknown.${truncated} Tests: ${passed} passed, ${failed} failed.`;
  }

  function simulationDetails(s: Summary, label = "Stored result") {
    const warnings = (s.warnings || []).filter(Boolean);
    return (
      `<dl class="details"><dt>${esc(label)}</dt><dd>${esc(summaryText(s))}</dd>` +
      (warnings.length
        ? `<dt>Notes</dt><dd>${esc(warnings.join(" "))}</dd>`
        : "") +
      `</dl>`
    );
  }

  function diffDetails(diff: Change[]) {
    if (!diff.length) return `<p class="muted">No visible difference.</p>`;
    return `<dl class="details">${diff
      .map(
        (ch) =>
          `<dt>${esc(ch.field)}</dt><dd>${esc(ch.before || "—")} → ${esc(ch.after || "—")}</dd>`,
      )
      .join("")}</dl>`;
  }

  function openCard(p: Proposal) {
    const confirm = confirmations.get(p.id);
    const approveButton =
      p.status === "open" && p.can_approve
        ? confirm
          ? `<button type="button" class="secondary" data-proposal-confirm="${p.id}">Approve with this result</button>`
          : `<button type="button" class="secondary" data-proposal-approve="${p.id}">Approve</button>`
        : "";
    const rejectButton =
      p.status === "open" && p.can_reject
        ? `<button type="button" class="danger" data-proposal-reject="${p.id}">Reject</button>`
        : "";
    const actions =
      approveButton || rejectButton
        ? `<div class="row-actions policy-actions">${approveButton}${rejectButton}</div>`
        : "";
    const permission =
      p.status === "open" && !p.can_approve && !p.can_reject
        ? `<p class="muted">Your role or application scope cannot decide this change.</p>`
        : "";
    const changed = confirm
      ? `<div class="notice warning" role="status"><span>${esc(confirm.message)}</span></div>${simulationDetails(confirm.simulation, "New simulation result")}${confirm.previous ? simulationDetails(confirm.previous, "Proposal result") : ""}`
      : simulationDetails(p.simulation, "Simulation result");
    return `<article class="dashboard-panel" data-proposal="${p.id}"><div class="section-heading"><div><h2>${esc(operationLabel(p.operation))}</h2><p class="muted">Proposed by ${esc(p.key_name)} · expires ${esc(dateTime(p.expires_at))}</p></div>${statusBadge(p.status)}</div><p class="proposal-reason">${esc(p.reason)}</p><h3 class="proposal-section">Operation</h3><dl class="details"><dt>Request</dt><dd><code>${esc(p.method)} ${esc(p.path)}</code></dd></dl><h3 class="proposal-section">Difference</h3>${diffDetails(p.diff)}<h3 class="proposal-section">Simulation result</h3>${changed}${permission}${actions}</article>`;
  }

  function decidedTable(proposals: Proposal[]) {
    return table(
      ["Change", "Proposed by", "Status", "Decided"],
      proposals.map((p) => [
        `<strong>${esc(operationLabel(p.operation))}</strong><small>${esc(p.reason)}</small>`,
        esc(p.key_name),
        statusBadge(p.status),
        p.decided_at
          ? `${esc(p.decided_by || "")}<small>${esc(dateTime(p.decided_at))}</small>`
          : "—",
      ]),
      "Decided proposals",
    );
  }

  function html(proposals: Proposal[], canManage: boolean) {
    const headingMarkup = pageHeader({
      title: "Proposals",
      description:
        "Changes an agent proposed for approval. Nothing applies until a person approves it.",
    });
    if (!proposals.length) {
      return (
        headingMarkup +
        emptyState({
          description:
            "Change proposals from agents appear here for review. An agent with the propose permission can stage one.",
        }) +
        `<div class="info-panel"><h3>Who can decide</h3><p>Approving applies the change as you: your role and application scope must allow it. Approval simulates the change again against the present configuration.</p></div>`
      );
    }
    const open = proposals.filter((p) => p.status === "open");
    const decided = proposals.filter((p) => p.status !== "open");
    const pendingMarkup = open.length
      ? `<div class="section-heading"><div><h2>Waiting for a decision</h2><p>${open.length} open ${open.length === 1 ? "proposal" : "proposals"}</p></div></div>${open.map(openCard).join("")}`
      : emptyState({
          description: "No proposals are waiting for a decision.",
        });
    const decidedMarkup = decided.length
      ? `<section class="section"><div class="section-heading"><div><h2>Recent decisions</h2></div></div>${decidedTable(decided.slice(0, 20))}</section>`
      : "";
    const note = canManage
      ? `<div class="info-panel"><h3>Who can decide</h3><p>Approving applies the change as you: your role and application scope must allow it.</p></div>`
      : `<div class="info-panel"><h3>Read-only</h3><p>Only an operator or owner can approve or reject a proposal.</p></div>`;
    return headingMarkup + pendingMarkup + decidedMarkup + note;
  }

  async function render(view: HTMLElement) {
    const stamp = ++serial;
    const result = await loadArray("Proposals", () =>
      c.api<Proposal[]>("/agent-proposals"),
    );
    if (stamp !== serial || !view.isConnected) return;
    const proposals = result.ok ? result.value : [];
    view.innerHTML = result.ok
      ? drawSection(
          "Proposals",
          proposals,
          (rows) => html(rows, c.canManage()),
          "section",
        )
      : pageHeader({
          title: "Proposals",
          description:
            "Changes an agent proposed for approval. Nothing applies until a person approves it.",
        }) + sectionFailure(result.kind, "Proposals", "section");
    if (result.ok) bind(view, proposals);
  }

  function bind(view: HTMLElement, proposals: Proposal[]) {
    const byId = new Map(proposals.map((p) => [p.id, p]));
    view
      .querySelectorAll<HTMLButtonElement>("[data-proposal-approve]")
      .forEach((button) => {
        button.onclick = () => {
          const id = Number(button.dataset.proposalApprove);
          void approve(view, id);
        };
      });
    view
      .querySelectorAll<HTMLButtonElement>("[data-proposal-confirm]")
      .forEach((button) => {
        button.onclick = () => {
          const id = Number(button.dataset.proposalConfirm);
          const confirm = confirmations.get(id);
          if (confirm) void approve(view, id, confirm.fingerprint);
        };
      });
    view
      .querySelectorAll<HTMLButtonElement>("[data-proposal-reject]")
      .forEach((button) => {
        button.onclick = () => {
          const p = byId.get(Number(button.dataset.proposalReject));
          if (p) openReject(view, p);
        };
      });
  }

  async function approve(view: HTMLElement, id: number, fingerprint?: string) {
    try {
      const body = fingerprint ? { confirmed_fingerprint: fingerprint } : {};
      const result = await c.api<ApprovalResult>(
        `/agent-proposals/${id}/approve`,
        "POST",
        body,
      );
      if (result.applied) {
        confirmations.delete(id);
        c.notice("Proposal approved and applied.");
      } else if (result.outcome === "simulation_changed") {
        confirmations.set(id, {
          fingerprint: result.confirmation_fingerprint || "",
          simulation: result.simulation!,
          previous: result.previous_simulation,
          message:
            result.message ||
            "The simulation result differs. Review it and approve again to apply.",
        });
        c.notice(
          result.message ||
            "The simulation result differs. Review it and approve again to apply.",
        );
      } else {
        c.notice(
          result.message || "The proposal was not applied. Review it again.",
        );
      }
      await render(view);
    } catch (e) {
      await c.handleError(e);
      await render(view);
    }
  }

  function openReject(view: HTMLElement, p: Proposal) {
    c.openEditor(
      "Reject proposal",
      `<p>Reject this proposed change? Nothing is applied.</p><p class="muted">${esc(operationLabel(p.operation))}</p><form id="proposal-reject-form"><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="danger">Reject proposal</button></div></form>`,
    );
    c.formHandler("proposal-reject-form", async () => {
      await c.api(`/agent-proposals/${p.id}/reject`, "POST", {});
      confirmations.delete(p.id);
      c.closeEditor();
      await render(view);
      c.notice("Proposal rejected.");
    });
  }

  return { render };
}
