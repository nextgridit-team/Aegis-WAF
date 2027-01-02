export type ActionReport = {
  action: {
    kind: "temporary_block" | "emergency_rule" | "activated_rule" | "group_action";
    id: number;
    site_id: number;
    site_name: string;
    status: string;
    started_at: string;
    ended_at: string | null;
    reason?: string;
    source_cidrs?: string[];
    path_prefix?: string;
    rule_id?: number;
    rule_name?: string;
    rule_action?: string;
    site_ids?: number[];
    attacker_action?: string;
    addresses?: string[];
  };
  refused: {
    requests: number;
    addresses: number;
    first_at: string | null;
    last_at: string | null;
    paths: { path_class: string; requests: number }[];
    paths_truncated: boolean;
    applications: { site_id: number; name: string; refused_requests: number }[];
  };
  looks_like_normal_visitors: {
    addresses: number;
    refused_requests: number;
    reasons: Record<string, number>;
    samples: {
      address: string;
      refused_requests: number;
      reasons: string[];
    }[];
    analysed_addresses: number;
    truncated: boolean;
  };
  came_back: {
    while_active_addresses: number;
    after_end_addresses: number;
    samples: {
      address: string;
      refused_requests: number;
      while_active: boolean;
      after_end: boolean;
    }[];
  };
  logs_coverage: {
    period_from: string;
    period_to: string;
    logs_from: string | null;
    logs_to: string;
    complete: boolean;
    uncovered_from?: string;
    uncovered_to?: string;
    uncovered_seconds?: number;
    note: string;
  };
  result: { decision: "keep" | "narrow" | "end"; summary: string };
};

type C = {
  api: <T>(p: string, m?: string, b?: unknown) => Promise<T>;
  openEditor: (t: string, h: string) => void;
};

const kindLabels: Record<string, string> = {
  temporary_block: "Temporary block",
  emergency_rule: "Emergency rule",
  activated_rule: "Activated rule",
  group_action: "Group action",
};

const statusLabels: Record<string, string> = {
  active: "Active",
  permanent: "Permanent",
  expired: "Expired",
  cancelled: "Cancelled",
  ended: "Ended",
  disabled: "Disabled",
};

const attackerActionLabels: Record<string, string> = {
  slow: "Slow down",
  challenge: "Check the browser",
  block: "Block",
};

const decisionLabels: Record<string, string> = {
  keep: "Keep",
  narrow: "Narrow",
  end: "End",
};

const reasonLabels: Record<string, string> = {
  signed_in_session: "Signed-in session",
  passed_challenge: "Passed challenge",
  ordinary_use_before: "Ordinary use before",
};

const when = (value: string | null | undefined) =>
  value ? new Date(value).toLocaleString() : "None";

const applicationText = (
  items: { name: string; refused_requests: number }[],
  esc: (v: unknown) => string,
) =>
  items.length
    ? items
        .map((a) => `${esc(a.name || "Application")} (${a.refused_requests})`)
        .join(", ")
    : "None";

const pathText = (
  items: { path_class: string; requests: number }[],
  esc: (v: unknown) => string,
) =>
  items.length
    ? items.map((p) => `${esc(p.path_class)} (${p.requests})`).join(", ")
    : "None";

const reasonList = (reasons: string[]) =>
  reasons
    .map((r) => reasonLabels[r] || r)
    .sort()
    .join(", ");

function reportMarkup(r: ActionReport, esc: (v: unknown) => string) {
  const action = r.action;
  const refused = r.refused;
  const visitors = r.looks_like_normal_visitors;
  const cameBack = r.came_back;
  const coverage = r.logs_coverage;
  const kind = kindLabels[action.kind] || action.kind;
  const status = statusLabels[action.status] || action.status;
  const decision = decisionLabels[r.result.decision] || r.result.decision;
  const visitorText = visitors.addresses
    ? `${visitors.addresses} of ${visitors.analysed_addresses} analysed refused addresses look like normal visitors, accounting for ${visitors.refused_requests} refused requests: ${esc(
        Object.entries(visitors.reasons)
          .map(([key, count]) => `${reasonLabels[key] || key} (${count})`)
          .join(", "),
      )}.`
    : `No refused source among the ${visitors.analysed_addresses} analysed addresses looks like a normal visitor.`;
  const visitorSamples = visitors.samples.length
    ? `<small class="domain">${visitors.samples
        .map(
          (s) =>
            `${esc(s.address)} · ${s.refused_requests} refused · ${esc(reasonList(s.reasons))}`,
        )
        .join("<br>")}</small>`
    : "";
  const cameBackText = `Same source after the action, as far as the stored logs show: ${cameBack.while_active_addresses} addresses came back another way while it was active and ${cameBack.after_end_addresses} after it ended.`;
  const cameBackSamples = cameBack.samples.length
    ? `<small class="domain">${cameBack.samples
        .map((s) => {
          const parts = [];
          if (s.while_active) parts.push("while active");
          if (s.after_end) parts.push("after end");
          return `${esc(s.address)} · ${esc(parts.join(", "))}`;
        })
        .join("<br>")}</small>`
    : "";
  const coverageExtra = coverage.complete
    ? ""
    : `<small class="domain">Not covered: ${esc(when(coverage.uncovered_from))} to ${esc(
        when(coverage.uncovered_to),
      )}${coverage.uncovered_seconds ? ` (${coverage.uncovered_seconds} seconds)` : ""}</small>`;
  const period = `${esc(when(action.started_at))} to ${
    action.ended_at ? esc(when(action.ended_at)) : "now"
  }`;
  return `<div class="detail-status"><span class="badge ${action.status === "active" ? "danger" : "neutral"}">${esc(
    kind,
  )} #${action.id}</span><span class="muted">${esc(status)} · ${period}</span></div><div class="info-panel"><h3>Result: ${esc(
    decision,
  )}</h3><p>${esc(r.result.summary)}</p></div><dl class="details"><dt>Application</dt><dd>${esc(
    action.site_name || `Application #${action.site_id}`,
  )}</dd>${action.reason ? `<dt>Reason</dt><dd>${esc(action.reason)}</dd>` : ""}${
    action.source_cidrs?.length
      ? `<dt>Source CIDRs</dt><dd class="domain">${esc(action.source_cidrs.join(", "))}</dd>`
      : ""
  }${
    action.path_prefix
      ? `<dt>Path prefix</dt><dd class="domain">${esc(action.path_prefix)}</dd>`
      : ""
  }${
    action.rule_id
      ? `<dt>Rule</dt><dd>${esc(action.rule_name || `Rule #${action.rule_id}`)} (${esc(
          action.rule_action || "",
        )})</dd>`
      : ""
  }${
    action.kind === "group_action"
      ? `<dt>Group action</dt><dd>${esc(
          attackerActionLabels[action.attacker_action || ""] || action.attacker_action || "",
        )} on ${esc(
          (action.site_ids || []).length
            ? (action.site_ids || []).map((id) => `Application #${id}`).join(", ")
            : "no application",
        )}</dd><dt>Addresses</dt><dd class="domain">${esc(
          (action.addresses || []).length
            ? (action.addresses || []).join(", ")
            : "No address left",
        )}</dd>`
      : ""
  }<dt>Refused requests</dt><dd>${refused.requests} from ${refused.addresses} addresses</dd><dt>First / last refused</dt><dd>${esc(
    when(refused.first_at),
  )} · ${esc(when(refused.last_at))}</dd><dt>Applications</dt><dd>${applicationText(
    refused.applications,
    esc,
  )}</dd><dt>Paths (stored classes)</dt><dd class="domain">${pathText(refused.paths, esc)}${
    refused.paths_truncated ? " · more paths not shown" : ""
  }</dd></dl><div class="info-panel"><h3>Looks like normal visitors</h3><p>${esc(
    visitorText,
  )}${visitors.truncated ? " Only the busiest refused addresses were examined." : ""}</p>${visitorSamples}</div><div class="info-panel"><h3>Came back another way</h3><p>${esc(
    cameBackText,
  )}</p>${cameBackSamples}</div><div class="notice${coverage.complete ? "" : " warning"}" role="status"><div><p>${esc(
    coverage.note,
  )}</p>${coverageExtra}</div></div><p class="muted">Nothing was changed by this report.</p>`;
}

export async function showActionReport(
  c: C,
  esc: (v: unknown) => string,
  kind: string,
  id: number,
) {
  const report = await c.api<ActionReport>(
    `/action-report?kind=${encodeURIComponent(kind)}&id=${id}`,
  );
  c.openEditor("Action report", reportMarkup(report, esc));
}
