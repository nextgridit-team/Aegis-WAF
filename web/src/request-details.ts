import { localLocationNote } from "./location";
import { pageHeader } from "./page-header";
import { responseSource } from "./response-status";
import type { Access } from "./types";
import { managedSignatureSummary } from "./signature-sets";
import { botDecisionLabel, exemptionLabel, networkDecisionLabel, networkModeLabel, ruleActionLabel, ruleResultLabel } from "./plain-labels";
import { requestOutcome, statusBadge, statusTable } from "./status";
import type { SignatureEntry } from "./signature-browser";
import type { ExceptionDraft } from "./policy-page";
import { emptyState } from "./empty-state";
type Detail = {
  event: Access & {
    request_id?: string;
    country: string;
    blocked: boolean;
    signals: string[];
    policy_id: number;
  };
  application: { name: string | null; current_hostnames: string[] | null };
  policy_snapshot: unknown;
  custom_rules: {
    rule_id: number;
    name: string;
    action: string;
    result: string;
    group?: string;
    definition_source: string;
    definition?: unknown;
  }[];
  managed_rules: SignatureEntry[];
  managed_metadata: string;
  managed_pack_metadata?: string;
  evidence_state: string;
  evidence_expires_at: string | null;
  evidence: {
    facts: Record<string, { state: string; values?: string[] }>;
    content_type?: string;
    body_length: number;
  } | null;
};
type Context = {
  api: <T>(p: string) => Promise<T>;
  esc: (v: unknown) => string;
  table: (headers: string[], rows: string[][], label: string) => string;
  openPolicy: (id: number, draft?: ExceptionDraft) => Promise<void>;
  back: (fallback?: string) => void;
  handleError: (error: unknown) => Promise<void>;
};
export function makeRequestDetails(c: Context) {
  return async (view: HTMLElement, id: number) => {
    const detail = await c.api<Detail>(`/access-logs/${id}?include_policy_snapshot=true`);
    if (!view.isConnected) return;
    const { event } = detail;
    const { esc } = c;
    const outcome = requestOutcome(event);
    const row = (key: string, value: unknown) =>
      `<div><dt>${esc(key)}</dt><dd>${esc(value ?? "Unavailable")}</dd></div>`;
    const unavailable =
      detail.evidence_state === "not_captured"
        ? "No request-content sample was retained. Capture may be disabled or this request may not have been sampled."
        : "The retained request-content sample has expired or was removed.";
    const definitions = detail.custom_rules.map((rule) => [
      `#${rule.rule_id} · ${esc(rule.name || "Definition unavailable")}`,
      `<span title="${esc(rule.action)} · ${esc(rule.result)}">${esc(ruleActionLabel(rule.action))} · ${esc(ruleResultLabel(rule.result))}</span>${rule.group ? `<small>Group: ${esc(rule.group)}</small>` : ""}`,
      `${rule.definition_source === "policy_snapshot" ? "Recorded policy snapshot" : rule.definition_source === "current_library" ? "Current library definition · may differ from the original" : "Historical definition unavailable"}${rule.definition ? `<details><summary>Rule definition</summary><pre>${esc(JSON.stringify(rule.definition, null, 2))}</pre></details>` : ""}`,
    ]);
    const facts = Object.entries(detail.evidence?.facts || {}).map(
      ([key, fact]) => [
        esc(key),
        esc(fact.state),
        (fact.values || []).map((value) => esc(value)).join("<br>") || "—",
      ],
    );
    const controlMatches = detail.managed_rules.filter(
      (rule) => rule.has_message === false,
    );
    const managed = detail.managed_rules
      .filter((rule) => rule.has_message !== false)
      .map((rule) => [
        `#${rule.id} · ${esc(rule.name)}`,
        `${esc(rule.category)}<small>${esc(rule.severity)} · phase ${rule.phase}${rule.paranoia_level ? ` · paranoia ${rule.paranoia_level}` : ""}</small>`,
        esc(rule.tags.join(", ")),
        event.policy_id &&
        event.managed_signatures?.set_id &&
        ((rule.id >= 600000 && rule.id < 610000) ||
          (rule.id >= 910000 && rule.id < 949000) ||
          (rule.id >= 950000 && rule.id < 959000))
          ? `<button type="button" class="secondary compact" data-request-rule="${rule.id}">Draft exception</button>`
          : "—",
      ]);
    const back =
      '<button type="button" class="secondary compact" data-request-back>Back</button>';
    view.innerHTML =
      pageHeader({
        title: `Request #${id}`,
        description: "Recorded request and the protection decisions on it.",
        secondary: [back],
      }) +
      '<div id="route-message" aria-live="polite"></div>' +
      `<section class="request-detail"><div class="request-context"><a data-request-application href="#applications/${event.site_id}">Back to application</a>${event.policy_id ? '<button type="button" class="secondary compact" data-request-policy>Review current policy</button>' : ""}</div><div class="request-decision request-decision--${statusTable[outcome].tone}"><h3>${statusBadge(outcome)}</h3><p>${esc(event.method)} · HTTP ${event.status} · ${esc(detail.application.name || `Application ${event.site_id}`)}</p></div><dl class="request-summary">${row("Time", new Date(event.at).toLocaleString())}${event.request_id ? row("Request ID", event.request_id) : ""}${row("Client IP", event.peer)}${event.client_fingerprint ? row("Client fingerprint", event.client_fingerprint) : ""}${event.client_objects?.length ? row("Current IP objects", event.client_objects.join(", ")) : ""}${row("Response source", responseSource(event.response_source || (event.blocked ? "waf" : "unknown")))}${row("Duration", `${event.duration_ms} ms`)}${row("Country", event.country || "Unknown")}${localLocationNote(event) ? row("Location source", localLocationNote(event)) : ""}${event.location_source?.startsWith("local_") ? row("Observed client country", event.observed_country || "Unknown / private") : ""}${row("Region / state", event.region_name || event.region_code || "Unknown")}${row("Policy", event.policy_name ? `${event.policy_name} · v${event.policy_revision}` : "Local application settings")}${row("Current application domains", detail.application.current_hostnames?.join(", ") || "Application removed")}</dl>${event.network_access?.decision ? `<h3>Network access decision</h3><p><span title="${esc(event.network_access.decision)} · ${esc(event.network_access.mode)}">${esc(networkDecisionLabel(event.network_access.decision))} · ${esc(networkModeLabel(event.network_access.mode))}</span>${event.network_access.cidr ? ` · ${esc(event.network_access.cidr)}` : ""}</p><p>${event.network_access.allow_scope ? `CIDR allow scope: ${esc(event.network_access.allow_scope === "all" ? "All WAF protections" : "Geo only")}` : event.network_access.geo_checked ? `Geo country: ${esc(event.network_access.country || "Unknown")}` : "Geo lookup skipped after CIDR decision"}</p>` : ""}${event.bot?.decision ? `<h3>Bot verification</h3><p><span title="${esc(event.bot.decision)}">${esc(botDecisionLabel(event.bot.decision))}</span> · suspicion ${event.bot.score} / threshold ${event.bot.threshold}</p><p>${(event.bot.reasons || []).map((reason) => esc(reason.replaceAll("_", " "))).join(", ") || "No additional bot signals."}</p>` : ""}<h3>Decision and signals</h3><p>${event.signals.length ? event.signals.map((signal) => esc(signal.replaceAll("_", " "))).join(", ") : "No bot/flood or detection rule signals recorded."}</p><p>Bypass list: ${event.protection_exemptions?.length ? event.protection_exemptions.map((value) => esc(exemptionLabel(value))).join(", ") : "None"}</p><h3>Custom rule results</h3>${definitions.length ? c.table(["Rule", "Recorded result", "Definition"], definitions, "Request custom rule results") : emptyState({ description: "Custom rule results appear here when recorded rules match this request." })}<h3>Detection rule matches</h3>${event.policy_id ? '<p class="muted">Draft an exception only after reviewing a legitimate request. A draft opens the current shared policy and requires a scope before saving.</p>' : ""}${managedSignatureSummary(event.managed_signatures, esc)}${controlMatches.length ? `<p>${controlMatches.length} engine control matches in this older record are not attack detections.</p><details><summary>Engine control entries</summary><p>${controlMatches.map((rule) => `#${rule.id}`).join(", ")}</p></details>` : ""}${managed.length ? c.table(["Signature", "Classification", "Tags", ""], managed, "Request detection rule matches") : detail.managed_metadata === "unavailable" ? "<p>Stored detection rule metadata is unavailable. Recorded IDs above are retained.</p>" : emptyState({ description: "Detection rule matches appear here when signatures inspect this request. An earlier decision may have skipped inspection." })}${detail.managed_pack_metadata === "unavailable" && detail.managed_metadata === "available" ? '<p class="muted">Detection pack rule metadata is unavailable for the recorded revision.</p>' : ""}<h3>Retained request evidence</h3>${detail.evidence ? `<p>${esc(detail.evidence.content_type || "Content type unavailable")} · declared body length ${detail.evidence.body_length} · expires ${esc(new Date(detail.evidence_expires_at!).toLocaleString())}</p>${facts.length ? c.table(["Field", "Capture state", "Retained values"], facts, "Request retained facts") : emptyState({ description: "Retained request fields appear here when capture recorded values for this request." })}` : `<p>${esc(unavailable)}</p><p>Headers, query fields and body facts require opt-in capture under Traffic. Uncaptured data cannot be reconstructed.</p>`}${detail.policy_snapshot ? `<details><summary>Recorded policy definition</summary><pre>${esc(JSON.stringify(detail.policy_snapshot, null, 2))}</pre></details>` : ""}<details><summary>Recorded event JSON</summary><pre>${esc(JSON.stringify(event, null, 2))}</pre></details></section>`;
    view
      .querySelectorAll<HTMLButtonElement>(
        "[data-request-rule], [data-request-policy]",
      )
      .forEach((button) => {
        button.addEventListener("click", async () => {
          button.disabled = true;
          try {
            const ruleID = Number(button.dataset.requestRule);
            await c.openPolicy(
              event.policy_id,
              ruleID
                ? {
                    ruleID,
                    requestID: id,
                    setID: event.managed_signatures!.set_id!,
                  }
                : undefined,
            );
          } catch (error) {
            await c.handleError(error);
          } finally {
            button.disabled = false;
          }
        });
      });
    view
      .querySelector("[data-request-back]")
      ?.addEventListener("click", () => c.back("activity"));
  };
}
