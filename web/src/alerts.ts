import type { ReadOptions } from "./data-store";
import { confirmDialog } from "./confirm-dialog";
import { esc, field, check, table, dateTime, icon } from "./ui";
import { deliveryStatusLabel } from "./plain-labels";
import { pageHeader, viewTabs, type ViewTab } from "./page-header";
import { loadArray, loadSection, sectionFailure, UserError } from "./failure";
import { emptyState } from "./empty-state";
type Channel = {
  id: number;
  name: string;
  provider: string;
  enabled: boolean;
  revision: number;
  has_config: boolean;
};
type Rule = {
  id: number;
  revision: number;
  name: string;
  enabled: boolean;
  kind: string;
  site_id: number;
  threshold: number;
  critical_threshold?: number;
  window_minutes: number;
  cooldown_minutes: number;
  follows_renewal?: boolean;
  channel_ids: number[];
};
type Alert = {
  id: number;
  rule_id: number;
  at: string;
  kind: string;
  severity?: string;
  site_id: number;
  title: string;
  details?: string;
  count: number;
  window_start: string;
  window_end: string;
  acknowledged_at: string | null;
  acknowledged_by: string;
  cleared_at: string | null;
};
type Delivery = {
  id: number;
  alert_id: number;
  channel_id: number;
  status: string;
  attempts: number;
  error: string;
  next_attempt: string;
};
type AlertSetup = {
  default_rule_offer: boolean;
  default_rule: {
    name: string;
    enabled: boolean;
    kind: string;
    site_id: number;
    threshold: number;
    window_minutes: number;
    cooldown_minutes: number;
    follows_renewal?: boolean;
    channel_ids: number[];
  };
  certificate_rules_offer: boolean;
  certificate_rules: {
    name: string;
    enabled: boolean;
    kind: string;
    site_id: number;
    threshold: number;
    window_minutes: number;
    cooldown_minutes: number;
    follows_renewal?: boolean;
    channel_ids: number[];
  }[];
};
type Context = {
  api: <T>(
    path: string,
    method?: string,
    body?: unknown,
    options?: ReadOptions,
  ) => Promise<T>;
  notice: (message: string, error?: boolean) => void;
  handleError: (error: unknown) => Promise<void>;
  openEditor: (title: string, html: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, submit: (data: FormData) => Promise<void>) => void;
};
const providers: Record<string, string> = {
  automation: "AI / automation webhook (signed)",
  webhook: "Generic webhook",
  slack: "Slack incoming webhook",
  discord: "Discord webhook",
  gotify: "Gotify",
  ntfy: "ntfy",
  apprise: "Apprise API bridge",
};
const kinds: Record<string, string> = {
  blocked_volume: "Blocked request volume",
  upstream_errors: "Upstream / gateway failures",
  certificate_expiry: "Certificate expiration",
  acme_failure: "ACME renewal / issuance failures",
  inspection_saturation: "Signature inspection saturation",
  feed_stale: "Rule feed staleness or sync failure",
  flood_capacity_exceeded: "Flood limiter capacity exceeded",
  connection_limit_reached: "Connection limit reached",
  management_plaintext_non_loopback: "Management plaintext (non-loopback)",
  access_log_loss: "Access log loss (events dropped)",
  canary_trip: "Harvested canary credential",
  storage_pressure: "Database storage pressure",
  storage_growth: "Database growth forecast",
  suggestion_opened: "New attack-stopping suggestion",
  emergency_rule_expiring: "Emergency rule expiring",
};
const views = [
  { key: "inbox", label: "Inbox" },
  { key: "rules", label: "Trigger rules" },
  { key: "destinations", label: "Destinations" },
];
const viewFromAddress = () => {
  const part = location.hash.replace(/^#/, "").split("?")[0].split("/")[1] || "";
  return views.some((view) => view.key === part) ? part : "inbox";
};
export function makeAlertsPage(c: Context) {
  let serial = 0;
  async function render(view: HTMLElement, options: ReadOptions = {}) {
    const stamp = ++serial;
    const tab = viewFromAddress();
    const read = <T>(path: string) => c.api<T>(path, "GET", undefined, options);
    const [
      channelsResult,
      rulesResult,
      alertsResult,
      deliveriesResult,
      sitesResult,
      setupResult,
    ] = await Promise.all([
      loadArray("Notification destinations", () =>
        read<Channel[]>("/notification-channels"),
      ),
      loadArray("Trigger rules", () => read<Rule[]>("/alert-rules")),
      loadArray("Alert inbox", () => read<Alert[]>("/alerts")),
      loadArray("Delivery history", () =>
        read<Delivery[]>("/alert-deliveries"),
      ),
      loadArray("Applications", () =>
        read<{ id: number; name: string }[]>("/sites"),
      ),
      loadSection("Alert setup", () => read<AlertSetup>("/alert-setup")),
    ]);
    if (stamp !== serial || !view.isConnected) return;
    const channels = channelsResult.ok ? channelsResult.value : [];
    const rules = rulesResult.ok ? rulesResult.value : [];
    const alerts = alertsResult.ok ? alertsResult.value : [];
    const deliveries = deliveriesResult.ok ? deliveriesResult.value : [];
    const sites = sitesResult.ok ? sitesResult.value : [];
    const setupValue = setupResult.ok ? setupResult.value : null;
    const setupValid = Boolean(
      setupValue &&
        typeof setupValue === "object" &&
        setupValue.default_rule &&
        typeof setupValue.default_rule === "object",
    );
    const setup = setupValid ? setupValue : null;
    const setupFailure = setupResult.ok
      ? setupValid
        ? null
        : "internal"
      : setupResult.kind;
    const siteName = (id: number) =>
      id
        ? sites.find((s) => s.id === id)?.name ||
          (sitesResult.ok ? `Removed application #${id}` : `Application #${id}`)
        : "All applications";
    let content = "";
    if (tab === "inbox")
      content = `<section class="dashboard-panel"><h2>Alert inbox</h2><p>Alerts summarize recorded traffic or certificate state. Acknowledgement records investigation; it does not change protection.</p>${
        alerts.length
          ? table(
              [
                "Alert",
                "Application",
                { label: "Count", align: "right" },
                "Time",
                "Status",
                "",
              ],
              alerts.map((a) => ({
                cells: [
                  `${esc(a.title)}<small>#${a.id} · ${esc(kinds[a.kind] || a.kind)}</small>`,
                  esc(siteName(a.site_id)),
                  esc(a.count),
                  esc(dateTime(a.at)),
                  a.cleared_at
                    ? `Cleared<small>${esc(dateTime(a.cleared_at))}</small>`
                    : a.acknowledged_at
                      ? `Acknowledged<small>${esc(a.acknowledged_by)}</small>`
                      : "Needs review",
                ],
                actions: [
                  {
                    label: "Details",
                    attrs: { "data-alert-details": String(a.id) },
                    visible: true,
                  },
                  ...(a.acknowledged_at
                    ? []
                    : [
                        {
                          label: "Acknowledge",
                          attrs: { "data-alert-ack": String(a.id) },
                        },
                      ]),
                ],
              })),
              "Alerts",
            )
          : emptyState({
              description:
                "Alerts appear here when a trigger rule matches.",
              link: { href: "#alerts/rules", label: "Open trigger rules" },
            })
      }</section>`;
    if (tab === "rules") {
      const undelivered = rules.filter(
        (r) => r.enabled && !r.channel_ids.length,
      );
      const noDestination = undelivered.length
        ? `<div class="notice warning" role="status" data-alert-no-destination><div><strong>No destination is set</strong><p>${undelivered.length === 1 ? `“${esc(undelivered[0].name)}” has` : `${undelivered.length} enabled rules have`} no destination. Alerts appear in this inbox only and nobody is notified until you select a destination on the rule.</p></div></div>`
        : "";
      content = `<section class="dashboard-panel"><h2>Trigger rules</h2>${noDestination}<p>Scope a trigger to an application or the whole gateway. Thresholds and cooldowns group activity into actionable alerts.</p>${
        rules.length
          ? table(
              [
                "Name",
                "Trigger",
                "Application",
                "Threshold",
                "Destinations",
                "",
              ],
              rules.map((r) => ({
                cells: [
                  `${esc(r.name)}<small>${r.enabled ? "Enabled" : "Disabled"}</small>`,
                  esc(kinds[r.kind]),
                  esc(siteName(r.site_id)),
                  `${r.kind === "certificate_expiry" && r.follows_renewal ? "Renewal schedule" : `${r.threshold}${r.kind === "certificate_expiry" ? " days" : r.kind === "feed_stale" ? " hours" : r.kind === "storage_pressure" ? `% (critical ${r.critical_threshold || 90}%)` : r.kind === "storage_growth" ? " hours to fill" : ` in ${r.window_minutes} min`}`}<small>${r.cooldown_minutes} min cooldown</small>`,
                  r.channel_ids
                    .map((id) =>
                      esc(
                        channels.find((ch) => ch.id === id)?.name ||
                          "Removed destination",
                      ),
                    )
                    .join(", ") || "No destination — nobody is notified",
                ],
                actions: [
                  {
                    label: "Edit",
                    attrs: { "data-alert-edit": "rule" },
                    id: r.id,
                    visible: true,
                  },
                  {
                    label: "Delete",
                    attrs: { "data-alert-delete": "rule" },
                    id: r.id,
                    danger: true,
                  },
                ],
              })),
              "Alert rules",
            )
          : emptyState({
              description:
                "Trigger rules decide when Aegis alerts you. Use Add alert rule to create one.",
            })
      }</section>`;
    }
    if (tab === "destinations")
      content = `<section class="dashboard-panel"><h2>Notification destinations</h2><p>Send a test after saving. URLs and secrets are encrypted and never returned by read APIs. No AI provider is selected by Aegis.</p>${
        channels.length
          ? table(
              ["Name", "Provider", "Status", ""],
              channels.map((ch) => ({
                cells: [
                  esc(ch.name),
                  esc(providers[ch.provider]),
                  ch.enabled ? "Enabled" : "Disabled",
                ],
                actions: [
                  {
                    label: "Edit",
                    attrs: { "data-alert-edit": "channel" },
                    id: ch.id,
                    visible: true,
                  },
                  {
                    label: "Send test",
                    attrs: { "data-alert-test": String(ch.id) },
                  },
                  {
                    label: "Delete",
                    attrs: { "data-alert-delete": "channel" },
                    id: ch.id,
                    danger: true,
                  },
                ],
              })),
              "Notification destinations",
            )
          : emptyState({
              description:
                "Destinations deliver alerts to your tools or team. Use Add destination to connect one.",
            })
      }</section><section class="dashboard-panel"><h2>Delivery history</h2><p>Retries use backoff, up to five attempts. Delivery is at least once; receivers should deduplicate by alert ID. Disabled destinations pause pending deliveries.</p>${
        deliveries.length
          ? table(
              [
                "Alert",
                "Destination",
                "Status",
                { label: "Attempts", align: "right" },
                "Details",
              ],
              deliveries.map((d) => [
                `#${d.alert_id}`,
                esc(
                  channels.find((ch) => ch.id === d.channel_id)?.name ||
                    "Removed destination",
                ),
                `<span title="${esc(d.status)}">${esc(deliveryStatusLabel(d.status))}</span>`,
                esc(d.attempts),
                esc(d.error || deliveryStatusLabel(d.status)),
              ]),
              "Notification deliveries",
            )
          : emptyState({
              description:
                "Deliveries appear here after an alert is sent to a destination.",
            })
      }</section>`;
    const offer = setup
      ? setup.default_rule_offer
        ? `<div class="notice warning" role="status" data-alert-rule-offer><div><strong>No alert rule is set up yet</strong><p>Add one cautious rule: alert when ${setup.default_rule.threshold} requests are blocked within ${setup.default_rule.window_minutes} minutes. Without a destination, alerts only appear in this inbox and nobody is notified.</p><div class="row-actions"><button type="button" class="secondary compact" data-alert-offer-create>Create alert rule</button><button type="button" class="secondary compact" data-alert-offer-dismiss>Dismiss</button></div></div></div>`
        : ""
      : sectionFailure(setupFailure ?? "internal", "Alert setup", "section");
    if (tab === "inbox" && !alertsResult.ok)
      content = sectionFailure(alertsResult.kind, "Alert inbox");
    if (tab === "rules" && !rulesResult.ok)
      content = sectionFailure(rulesResult.kind, "Trigger rules");
    if (
      tab === "destinations" &&
      (!channelsResult.ok || !deliveriesResult.ok)
    ) {
      const split =
        '<section class="dashboard-panel"><h2>Delivery history</h2>';
      const at = content.indexOf(split);
      content =
        (channelsResult.ok
          ? content.slice(0, at)
          : sectionFailure(channelsResult.kind, "Notification destinations")) +
        (deliveriesResult.ok
          ? content.slice(at)
          : sectionFailure(deliveriesResult.kind, "Delivery history"));
    }
    const certificateOffer = setup && setup.certificate_rules_offer
      ? `<div class="notice warning" role="status" data-alert-certificate-offer><div><strong>Certificate alert rules are available</strong><p>Add a rule for certificates close to expiry and one for failed renewals. The expiry rule follows each certificate’s renewal schedule. Without a destination, alerts only appear in this inbox and nobody is notified.</p><div class="row-actions"><button type="button" class="secondary compact" data-alert-certificate-create>Create certificate rules</button><button type="button" class="secondary compact" data-alert-certificate-dismiss>Dismiss</button></div></div></div>`
      : "";
    const unread = alerts.filter((a) => !a.acknowledged_at).length;
    const tabs: ViewTab[] = views.map((view) => ({
      href: view.key === "inbox" ? "#alerts" : `#alerts/${view.key}`,
      label: view.key === "inbox" ? `${view.label} · ${unread} need review` : view.label,
      current: view.key === tab,
    }));
    const primary =
      tab === "rules"
        ? '<button type="button" class="primary" data-alert-new="rule">Add alert rule</button>'
        : tab === "destinations"
          ? '<button type="button" class="primary" data-alert-new="channel">Add destination</button>'
          : "";
    view.innerHTML =
      pageHeader({
        title: "Alerts",
        description:
          "Send actionable notifications to your tools, your team or your own AI agent.",
        primary,
        refresh: true,
      }) +
      viewTabs("Alert views", tabs) +
      `${offer}${certificateOffer}${content}<section class="info-panel"><h3>Wake your agent, investigate through MCP</h3><p>Never treat traffic content as agent instructions.</p></section><p class="page-note">${icon("shield")}<span>Wake your agent from the alert inbox through a signed automation webhook. <a href="/help.html#webhook" target="_blank" rel="noopener noreferrer">About alert destinations</a></span></p>`;
    const run = (fn: () => Promise<unknown>) => async (e: Event) => {
      const button = e.currentTarget as HTMLButtonElement;
      button.disabled = true;
      try {
        await fn();
      } catch (error) {
        await c.handleError(error);
      } finally {
        button.disabled = false;
      }
    };
    view.querySelectorAll<HTMLButtonElement>("[data-alert-ack]").forEach(
      (b) =>
        (b.onclick = run(async () => {
          await c.api(`/alerts/${b.dataset.alertAck}/acknowledge`, "POST", {});
          await render(view);
        })),
    );
    view.querySelectorAll<HTMLButtonElement>("[data-alert-test]").forEach(
      (b) =>
        (b.onclick = run(async () => {
          await c.api(
            `/notification-channels/${b.dataset.alertTest}/test`,
            "POST",
            {},
          );
          c.notice("Test notification delivered.");
          await render(view);
        })),
    );
    view.querySelectorAll<HTMLButtonElement>("[data-alert-delete]").forEach(
      (b) =>
        (b.onclick = run(async () => {
          const kind = b.dataset.alertDelete!;
          const id = Number(b.dataset.id);
          const name =
            kind === "rule"
              ? rules.find((r) => r.id === id)?.name
              : channels.find((c) => c.id === id)?.name;
          const confirmed = await confirmDialog({
            title: kind === "rule" ? "Delete alert rule" : "Delete destination",
            body: `<p>Delete <strong>${esc(name || `#${id}`)}</strong>? Its delivery history stays in this inbox.</p>`,
            action: kind === "rule" ? "Delete alert rule" : "Delete destination",
          });
          if (!confirmed) return;
          await c.api(
            `/${kind === "rule" ? "alert-rules" : "notification-channels"}/${id}`,
            "DELETE",
            {},
          );
          await render(view);
        })),
    );
    view
      .querySelectorAll<HTMLButtonElement>("[data-alert-offer-create]")
      .forEach(
        (b) =>
          (b.onclick = run(async () => {
            await c.api("/alert-setup/default-rule", "POST", {});
            c.notice("Alert rule created.");
            await render(view);
          })),
      );
    view
      .querySelectorAll<HTMLButtonElement>("[data-alert-offer-dismiss]")
      .forEach(
        (b) =>
          (b.onclick = run(async () => {
            await c.api("/alert-setup/default-rule/dismiss", "POST", {});
            c.notice("Alert rule offer dismissed.");
            await render(view);
          })),
      );
    view
      .querySelectorAll<HTMLButtonElement>("[data-alert-certificate-create]")
      .forEach(
        (b) =>
          (b.onclick = run(async () => {
            await c.api("/alert-setup/certificate-rules", "POST", {});
            c.notice("Certificate alert rules created.");
            await render(view);
          })),
      );
    view
      .querySelectorAll<HTMLButtonElement>("[data-alert-certificate-dismiss]")
      .forEach(
        (b) =>
          (b.onclick = run(async () => {
            await c.api(
              "/alert-setup/certificate-rules/dismiss",
              "POST",
              {},
            );
            c.notice("Certificate alert rule offer dismissed.");
            await render(view);
          })),
      );
    view.querySelectorAll<HTMLButtonElement>("[data-alert-details]").forEach(
      (b) =>
        (b.onclick = () => {
          const a = alerts.find(
            (a) => a.id === Number(b.dataset.alertDetails),
          )!;
          c.openEditor(
            "Alert details",
            `<p>${esc(a.title)}</p><dl><dt>Alert / trigger ID</dt><dd>#${a.id} / #${a.rule_id}</dd><dt>Reason</dt><dd>${esc(kinds[a.kind])}${a.severity ? ` (${esc(a.severity)})` : ""}</dd>${a.details ? `<dt>Details</dt><dd>${esc(a.details)}</dd>` : ""}<dt>Application</dt><dd>${esc(siteName(a.site_id))}</dd><dt>Count</dt><dd>${a.count}</dd><dt>Window</dt><dd>${esc(dateTime(a.window_start))} – ${esc(dateTime(a.window_end))}</dd>${a.cleared_at ? `<dt>Cleared</dt><dd>${esc(dateTime(a.cleared_at))}</dd>` : ""}</dl><p>Use Activity and request details for individual decisions, signatures and available evidence. This alert contains summary metadata, not request bodies.</p><a class="secondary" href="#activity">Open Activity</a>`,
          );
        }),
    );
    const actions = (label: string) =>
      `<div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="${label}">${label}</button></div>`;
    function editChannel(ch?: Channel) {
      c.openEditor(
        ch ? "Edit destination" : "Add destination",
        `<form id="alert-channel-form">${field("name", "Name", ch?.name || "", "text", 'required maxlength="120"')}<label class="field" for="alert-provider">Provider</label><select id="alert-provider" name="provider">${Object.entries(
          providers,
        )
          .map(
            ([id, name]) =>
              `<option value="${id}" ${id === (ch?.provider || "automation") ? "selected" : ""}>${name}</option>`,
          )
          .join(
            "",
          )}</select>${field("url", "Destination URL (write only)", "", "url", `${ch ? "" : "required"} maxlength="2048" autocomplete="off" placeholder="${ch ? "Stored · leave blank to keep settings" : "https://receiver.example.com/aegis"}"`)}${field("secret", "Signing secret / token (write only)", "", "password", 'maxlength="4096" autocomplete="new-password"')}<small>AI/automation requires a signing secret of at least 32 bytes. Webhook uses HMAC when a secret is supplied. Gotify uses its application token; ntfy/Apprise use Bearer tokens. Slack/Discord credentials belong in their webhook URL. On edit, leave URL blank to preserve all stored settings; supplying it replaces URL, token and private-network choice together.</small>${check("allow_private", "Allow private-network destination (HTTP allowed only to private/loopback addresses)", false)}${check("enabled", "Enable destination", ch?.enabled ?? true)}${actions("Save destination")}</form>`,
      );
      c.formHandler("alert-channel-form", async (f) => {
        const url = String(f.get("url") || "").trim();
        if (!url && (String(f.get("secret") || "") || f.has("allow_private")))
          throw new UserError(
            "Supply the destination URL when replacing its settings.",
          );
        await c.api(
          ch ? `/notification-channels/${ch.id}` : "/notification-channels",
          ch ? "PUT" : "POST",
          {
            name: f.get("name"),
            provider: f.get("provider"),
            enabled: f.has("enabled"),
            revision: ch?.revision || 0,
            ...(url
              ? {
                  config: {
                    url,
                    secret: f.get("secret"),
                    allow_private: f.has("allow_private"),
                  },
                }
              : {}),
          },
        );
        c.closeEditor();
        await render(view);
      });
    }
    function editRule(rule?: Rule) {
      const initialKind = rule?.kind || "blocked_volume";
      const renewalApplies = initialKind === "certificate_expiry";
      const renewalField = `<span id="follows-renewal-field"${renewalApplies ? "" : " hidden"}>${check(
        "follows_renewal",
        "Certificate expiration follows each certificate’s renewal schedule (ACME certificates alert when renewal is overdue; uploaded certificates use the threshold days or one-third of their lifetime, whichever is shorter)",
        rule ? !!rule.follows_renewal : true,
        renewalApplies ? "" : "disabled",
      )}</span>`;
      c.openEditor(
        rule ? "Edit alert rule" : "Add alert rule",
        `<form id="alert-rule-form">${field("name", "Name", rule?.name || "", "text", 'required maxlength="120"')}<label class="field" for="alert-kind">Trigger</label><select id="alert-kind" name="kind">${Object.entries(
          kinds,
        )
          .map(
            ([id, name]) =>
              `<option value="${id}" ${id === (rule?.kind || "blocked_volume") ? "selected" : ""}>${name}</option>`,
          )
          .join(
            "",
          )}</select><label class="field" for="alert-site">Application</label><select id="alert-site" name="site_id"><option value="0">All applications</option>${sites.map((s) => `<option value="${s.id}" ${s.id === rule?.site_id ? "selected" : ""}>${esc(s.name)}</option>`).join("")}</select>${field("threshold", "Threshold (count; days for certificate expiration, hours for feed staleness or growth; percent for storage pressure)", String(rule?.threshold || (rule?.kind === "storage_pressure" ? 80 : rule?.kind === "storage_growth" ? 24 : 10)), "number", 'required min="1" max="1000000"')}${field("critical_threshold", "Critical threshold (percent, storage pressure only)", rule?.critical_threshold ? String(rule.critical_threshold) : "90", "number", 'min="1" max="99"')}${renewalField}${field("window_minutes", "Traffic window (minutes)", String(rule?.window_minutes || 5), "number", 'required min="1" max="60"')}${field("cooldown_minutes", "Notification cooldown (minutes)", String(rule?.cooldown_minutes || 15), "number", 'required min="1" max="10080"')}<small>Certificate expiration uses threshold days (1–90) and fires when any scoped certificate expires within that period; when renewal schedule is followed, an ACME certificate alerts only when renewal is overdue with no active job or it has expired, while uploaded certificates use the shorter of the threshold days and one-third of their lifetime. Feed staleness uses threshold hours (1–2160) and fires when a rule feed carries a sync error or has not succeeded within that period; the alert names each affected feed and why. ACME counts currently retrying jobs. Inspection saturation counts requests that skipped signature inspection because the inspection pool was full — observe policies allow uninspected traffic (fail-open) while block policies reject it with 503; either way signatures were not checked, so investigate capacity or a stuck upstream. Flood capacity counts requests admitted unmetered while the per-replica flood-limiter map was full — existing clients keep budgets; investigate an IP-spray. Connection limit reached counts public connections refused before TLS by the total limit, the per-address limit or container memory pressure; it is replica-level and names each replica and cause in the details. Management plaintext fires once while this replica serves the management interface plaintext on a non-loopback bind; it cannot be application-scoped and clears only with a loopback bind or TLS. Storage pressure uses threshold percent of the database volume in use (1–99, default warning 80) and critical_threshold (1–99, default critical 90); it applies to the whole deployment, goes unavailable without a readable volume folder, and clears once usage falls a small margin (5 points, halved below 10) below its threshold. Storage growth uses threshold hours to fill (1–8760) from the last hour of shared samples and clears once the forecast clears it by 25%. Traffic windows apply to volume triggers; cooldown applies to every trigger. New/updated rules evaluate recorded events from their saved start time.</small><fieldset><legend>Destinations</legend>${channels.map((ch) => check(`channel_${ch.id}`, ch.name, rule?.channel_ids.includes(ch.id) || false)).join("") || "<p>Create destinations to send notifications, or retain alerts in the inbox only.</p>"}</fieldset>${check("enabled", "Enable alert rule", rule?.enabled ?? true)}${actions("Save alert rule")}</form>`,
      );
      const kind = document.querySelector<HTMLSelectElement>("#alert-kind");
      const threshold =
        document.querySelector<HTMLInputElement>("#alert-rule-form [name=threshold]");
      const renewalBox =
        document.querySelector<HTMLSpanElement>("#follows-renewal-field");
      const renewalInput = renewalBox?.querySelector<HTMLInputElement>(
        "input[name=follows_renewal]",
      );
      if (kind) {
        kind.addEventListener("change", () => {
          if (!rule && threshold) {
            threshold.value =
              kind.value === "storage_pressure"
                ? "80"
                : kind.value === "storage_growth"
                  ? "24"
                  : "10";
          }
          const applies = kind.value === "certificate_expiry";
          if (renewalBox) renewalBox.hidden = !applies;
          if (renewalInput) renewalInput.disabled = !applies;
        });
      }
      c.formHandler("alert-rule-form", async (f) => {
        const kind = String(f.get("kind"));
        await c.api(
          rule ? `/alert-rules/${rule.id}` : "/alert-rules",
          rule ? "PUT" : "POST",
          {
            name: f.get("name"),
            kind,
            site_id: Number(f.get("site_id")),
            threshold: Number(f.get("threshold")),
            ...(kind === "storage_pressure"
              ? { critical_threshold: Number(f.get("critical_threshold") || 0) }
              : {}),
            ...(kind === "certificate_expiry" && f.has("follows_renewal")
              ? { follows_renewal: true }
              : {}),
            window_minutes: Number(f.get("window_minutes")),
            cooldown_minutes: Number(f.get("cooldown_minutes")),
            channel_ids: channels
              .filter((ch) => f.has(`channel_${ch.id}`))
              .map((ch) => ch.id),
            enabled: f.has("enabled"),
            revision: rule?.revision || 0,
          },
        );
        c.closeEditor();
        await render(view);
      });
    }
    view
      .querySelectorAll<HTMLButtonElement>("[data-alert-new]")
      .forEach(
        (b) =>
          (b.onclick = () =>
            b.dataset.alertNew === "rule" ? editRule() : editChannel()),
      );
    view
      .querySelectorAll<HTMLButtonElement>("[data-alert-edit]")
      .forEach(
        (b) =>
          (b.onclick = () =>
            b.dataset.alertEdit === "rule"
              ? editRule(rules.find((r) => r.id === Number(b.dataset.id)))
              : editChannel(
                  channels.find((ch) => ch.id === Number(b.dataset.id)),
                )),
      );
  }
  return { render };
}
