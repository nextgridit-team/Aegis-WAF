import { esc, badge, icon } from "./ui";
import { pageHeader } from "./page-header";
import { inlineCopy } from "./failure";

export type CloudflarePermissionDef = {
  key: string;
  name: string;
  purpose: string;
};
export type CloudflarePermission = CloudflarePermissionDef & {
  status: string;
  detail?: string;
};
export type CloudflareHost = {
  hostname: string;
  zone_id?: string;
  zone_name?: string;
  proxied: boolean;
  status: string;
};
export type CloudflareApplication = {
  site_id: number;
  name: string;
  hostnames: string[];
  selected: boolean;
  proxied: boolean;
  zone_id?: string;
  zone_name?: string;
  status: string;
  hosts: CloudflareHost[];
};
export type CloudflareReport = {
  ok: boolean;
  token_status: string;
  token_expires_on: string | null;
  account?: { id: string; name: string };
  permissions: CloudflarePermission[];
  applications: CloudflareApplication[];
  problems: string[];
  create_token_url: string;
};
export type CloudflareSelected = {
  site_id: number;
  name: string;
  hostnames: string[];
  proxied: boolean;
  zone_id?: string;
  zone_name?: string;
};
export type CloudflareGroupChoice = {
  id: number;
  name: string;
  description: string;
  object_count: number;
};
export type CloudflareBlocklistPreview = {
  allowlist_only: boolean;
  entries: string[];
  entry_count: number;
  added: string[];
  removed: string[];
  added_count: number;
  removed_count: number;
  warning?: string;
};
export type CloudflareAutoBlock = {
  address: string;
  reason: string;
  sent: boolean;
  expires_at: string;
  created_at: string;
};
export type CloudflareView = {
  configured: boolean;
  account_id?: string;
  account_name?: string;
  token_status?: string;
  token_expires_on?: string | null;
  verified_at?: string | null;
  revision: number;
  application_ids: number[];
  applications: CloudflareSelected[];
  required_permissions: CloudflarePermissionDef[];
  create_token_url: string;
  block_group_ids?: number[];
  allow_group_ids?: number[];
  allowlist_only?: boolean;
  blocklist_entry_count?: number;
  blocklist_synced_at?: string | null;
  blocklist_sync_error?: string;
  address_groups?: CloudflareGroupChoice[];
  auto_block_mode?: string;
  auto_blocks?: CloudflareAutoBlock[];
  auto_block_active_count?: number;
  auto_block_hourly_count?: number;
  auto_block_max_active?: number;
  auto_block_max_per_hour?: number;
  auto_block_warning?: string;
};

type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  formHandler: (id: string, submit: (data: FormData) => Promise<void>) => void;
  notice: (message: string, error?: boolean | "warning") => void;
  handleError: (error: unknown) => Promise<void>;
  openEditor: (title: string, html: string) => void;
  closeEditor: () => void;
  refresh: () => Promise<void>;
  canManage: () => boolean;
};

const applicationStatus: Record<string, { label: string; tone: string }> = {
  proxied: { label: "Proxied by Cloudflare", tone: "success" },
  not_proxied: { label: "Not proxied · DNS only", tone: "warning" },
  no_dns_record: { label: "Not proxied · no DNS record", tone: "warning" },
  not_in_zone: { label: "Not in a zone this token can manage", tone: "warning" },
  zone_inactive: { label: "Zone is not active", tone: "warning" },
  dns_unavailable: { label: "DNS access denied", tone: "warning" },
  not_checked: { label: "Not checked", tone: "neutral" },
};

const permissionTone: Record<string, { label: string; tone: string }> = {
  ok: { label: "Verified", tone: "success" },
  missing: { label: "Missing", tone: "danger" },
  unchecked: { label: "Not checked", tone: "neutral" },
};

const tokenTone: Record<string, string> = {
  active: "success",
  expired: "danger",
  disabled: "danger",
  invalid: "danger",
  unknown: "warning",
  unchecked: "neutral",
};

const dateTime = (value?: string | null) =>
  value ? new Date(value).toLocaleString() : "Not yet";

const permissionTones = (status: string) =>
  permissionTone[status] || { label: "Not checked", tone: "neutral" };

const applicationTones = (status: string) =>
  applicationStatus[status] || {
    label: "Not proxied by Cloudflare",
    tone: "warning",
  };

function permissionsTable(permissions: CloudflarePermission[]) {
  const rows = permissions
    .map((permission) => {
      const state = permissionTones(permission.status);
      return [
        `<strong>${esc(permission.name)}</strong>`,
        esc(permission.purpose),
        `${badge(state.label, state.tone)}${permission.detail ? `<small>${esc(permission.detail)}</small>` : ""}`,
      ];
    })
    .map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join("")}</tr>`)
    .join("");
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Required Cloudflare permissions"><table><thead><tr><th scope="col">Permission</th><th scope="col">Why Aegis needs it</th><th scope="col">Status</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function requiredPermissionsTable(permissions: CloudflarePermissionDef[]) {
  const rows = permissions
    .map(
      (permission) =>
        `<tr><td><strong>${esc(permission.name)}</strong></td><td>${esc(permission.purpose)}</td></tr>`,
    )
    .join("");
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Required Cloudflare permissions"><table><thead><tr><th scope="col">Permission</th><th scope="col">Why Aegis needs it</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function problemsPanel(report: CloudflareReport) {
  if (!report.problems.length) return "";
  return `<section class="info-panel"><h3>Check this token</h3><ul>${report.problems
    .map((problem) => `<li>${esc(problem)}</li>`)
    .join("")}</ul></section>`;
}

function applicationsTable(
  applications: CloudflareApplication[],
  selected: Set<number>,
  canManage: boolean,
) {
  if (!applications.length) {
    return `<p class="muted">No applications yet. <a href="#applications">Add an application</a> before choosing which take part.</p>`;
  }
  const rows = applications
    .map((application) => {
      const state = applicationTones(application.status);
      const partly =
        application.proxied &&
        application.hosts.some((host) => !host.proxied);
      const hosts = application.hostnames.map(esc).join(", ");
      const box =
        canManage && application.proxied
          ? `<label class="check"><input type="checkbox" name="application_id" value="${application.site_id}" ${selected.has(application.site_id) ? "checked" : ""}><span>Include</span></label>`
          : `<span class="muted">Not available</span>`;
      return `<tr><td><strong>${esc(application.name)}</strong><small class="domain">${hosts}</small></td><td>${badge(state.label, state.tone)}${partly ? '<small>Some hostnames are not proxied by Cloudflare.</small>' : ""}${application.status !== "proxied" ? '<small>Blocks at Cloudflare would have no effect on it.</small>' : ""}</td><td>${box}</td></tr>`;
    })
    .join("");
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Cloudflare applications"><table><thead><tr><th scope="col">Application</th><th scope="col">Cloudflare</th><th scope="col">Take part</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function selectedApplicationsTable(applications: CloudflareSelected[]) {
  if (!applications.length) {
    return `<p class="muted">No applications selected yet. Check access to choose which applications take part.</p>`;
  }
  const rows = applications
    .map(
      (application) =>
        `<tr><td><strong>${esc(application.name)}</strong><small class="domain">${application.hostnames.map(esc).join(", ")}</small></td><td>${badge(application.proxied ? "Proxied by Cloudflare" : "Not proxied", application.proxied ? "success" : "warning")}${application.zone_name ? `<small class="domain">${esc(application.zone_name)}</small>` : ""}</td></tr>`,
    )
    .join("");
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Selected Cloudflare applications"><table><thead><tr><th scope="col">Application</th><th scope="col">Cloudflare</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function blocklistTable(
  groups: CloudflareGroupChoice[],
  blocked: Set<number>,
  allowed: Set<number>,
  canManage: boolean,
) {
  if (!groups.length) {
    return `<p class="muted">No address groups yet. <a href="#address-objects">Create address groups</a> before choosing a blocklist.</p>`;
  }
  const rows = groups
    .map((group) => {
      const box = (name: string, checked: boolean, label: string) =>
        canManage
          ? `<label class="check"><input type="checkbox" name="${name}" value="${group.id}" ${checked ? "checked" : ""}><span>${label}</span></label>`
          : checked
            ? "Yes"
            : "No";
      const description = group.description
        ? `<small>${esc(group.description)}</small>`
        : "";
      return `<tr><td><strong>${esc(group.name)}</strong>${description}<small>${group.object_count} address object${group.object_count === 1 ? "" : "s"}</small></td><td>${box("block_group_id", blocked.has(group.id), "Block")}</td><td>${box("allow_group_id", allowed.has(group.id), "Allow")}</td></tr>`;
    })
    .join("");
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Address groups for the Cloudflare blocklist"><table><thead><tr><th scope="col">Address group</th><th scope="col">Blocklist</th><th scope="col">Allowlist</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function entrySummary(entries: string[]) {
  const shown = entries.slice(0, 40).map(esc).join(", ");
  const more = entries.length > 40 ? ` and ${entries.length - 40} more` : "";
  return `${shown}${more}`;
}

function blocklistPreviewPanel(preview: CloudflareBlocklistPreview | null, previewError: string) {
  if (previewError) {
    return `<section class="info-panel"><h3>Preview unavailable</h3><p>${esc(previewError)}</p></section>`;
  }
  if (!preview) return "";
  const warning = preview.warning
    ? `<p class="muted"><strong>Warning:</strong> ${esc(preview.warning)}</p>`
    : "";
  const changes =
    preview.added_count || preview.removed_count
      ? `<p>${preview.added_count} entries added, ${preview.removed_count} removed, ${preview.entry_count} in total.</p>${preview.added_count ? `<p class="muted">Added: ${entrySummary(preview.added)}</p>` : ""}${preview.removed_count ? `<p class="muted">Removed: ${entrySummary(preview.removed)}</p>` : ""}`
      : `<p>No list changes: Cloudflare already matches this selection (${preview.entry_count} entries).</p>`;
  return `${warning}${changes}`;
}

const autoBlockReason: Record<string, string> = {
  flood: "Flood",
  temporary_block: "Temporary block",
  client_risk: "Client risk",
};

function automaticBlocksTable(blocks: CloudflareAutoBlock[]) {
  if (!blocks.length) {
    return `<p class="muted">No automatic blocks recorded.</p>`;
  }
  const rows = blocks
    .map(
      (block) =>
        `<tr><td><strong>${esc(block.address)}</strong></td><td>${esc(autoBlockReason[block.reason] || block.reason)}</td><td>${esc(dateTime(block.expires_at))}</td><td>${badge(block.sent ? "Sent" : "Not sent", block.sent ? "success" : "neutral")}</td></tr>`,
    )
    .join("");
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Automatic Cloudflare blocks"><table><thead><tr><th scope="col">Address</th><th scope="col">Reason</th><th scope="col">Ends</th><th scope="col">State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

export function makeCloudflarePage(c: Context) {
  let root: HTMLElement | null = null;
  let state: CloudflareView | null = null;
  let report: CloudflareReport | null = null;
  let testedToken = "";
  let testError = "";
  let preview: CloudflareBlocklistPreview | null = null;
  let previewError = "";
  let serial = 0;

  function connectPanel() {
    if (!state) return "";
    const tokenUrl = esc(state.create_token_url);
    const canManage = c.canManage();
    const connectForm = canManage
      ? `<form id="cloudflare-connect-form"><label class="field">Cloudflare edge token<input name="api_token" type="password" required maxlength="256" autocomplete="new-password" autocapitalize="none" spellcheck="false"></label><small>Tested before saving, stored encrypted and never shown again.</small><div class="form-actions"><button type="submit" class="secondary" data-label="Check token">Check token${icon("arrow")}</button></div></form>`
      : `<p class="muted">An operator or administrator can connect Cloudflare.</p>`;
    return (
      pageHeader({
        title: "Cloudflare",
        description: "Enforce Aegis blocks at Cloudflare's edge.",
      }) +
      `<section class="dashboard-panel"><h2>Required permissions</h2><p>Create a separate Cloudflare API token with only these permissions:</p>${requiredPermissionsTable(state.required_permissions)}<p><a href="${tokenUrl}" target="_blank" rel="noopener noreferrer">Create a Cloudflare API token ↗</a></p><p class="muted">Use a separate token, not your certificate DNS token: that one only has DNS permissions.</p></section>` +
      `<section class="dashboard-panel"><h2>Connect the edge token</h2>${connectForm}<p class="muted">Checking the token reads zones, DNS records and permissions only. Aegis creates its Cloudflare list and rule only after you save a blocklist.</p></section>` +
      connectResult()
    );
  }

  function connectResult() {
    if (testError) {
      return `<section class="info-panel"><h3>Token check failed</h3><p>${esc(testError)}</p></section>`;
    }
    if (!report) return "";
    const permissions = report.permissions.length
      ? permissionsTable(report.permissions)
      : "";
    if (!report.ok) {
      return `${problemsPanel(report)}<section class="dashboard-panel"><h2>Token permissions</h2>${permissions}</section>`;
    }
    const canManage = c.canManage();
    if (!canManage) {
      return `${problemsPanel(report)}<section class="dashboard-panel"><h2>Token permissions</h2>${permissions}</section>`;
    }
    return (
      `${problemsPanel(report)}<section class="dashboard-panel"><h2>Token permissions</h2>${permissions}</section>` +
      `<section class="dashboard-panel"><h2>Applications taking part</h2><p>Choose which applications Cloudflare should protect for Aegis. Applications that are not proxied by Cloudflare cannot take part because blocks there would have no effect.</p><form id="cloudflare-connect-apps-form">${applicationsTable(report.applications, new Set(), canManage)}<div class="form-actions"><button type="submit" class="primary" data-label="Connect Cloudflare">Connect Cloudflare${icon("arrow")}</button></div></form></section>`
    );
  }

  function connectedPanel() {
    if (!state) return "";
    const canManage = c.canManage();
    const status = tokenTone[state.token_status || "unchecked"] || "neutral";
    const account = state.account_name || state.account_id || "Unknown account";
    const actions = canManage
      ? ['<button type="button" class="secondary" data-action="cloudflare-check">Check again</button>', '<button type="button" class="danger" data-action="cloudflare-disconnect">Disconnect</button>']
      : [];
    const permissions =
      report && report.permissions.length
        ? `<section class="dashboard-panel"><h2>Token permissions</h2>${permissionsTable(report.permissions)}</section>`
        : "";
    const applicationPanel =
      report && report.ok
        ? `<section class="dashboard-panel"><h2>Applications taking part</h2><p>Choose which applications Cloudflare should protect for Aegis. Applications that are not proxied by Cloudflare cannot take part because blocks there would have no effect.</p><form id="cloudflare-applications-form">${applicationsTable(report.applications, new Set(state.application_ids), canManage)}${canManage ? `<div class="form-actions"><button type="submit" class="secondary" data-label="Save applications">Save applications${icon("arrow")}</button></div>` : ""}</form></section>`
        : `<section class="dashboard-panel"><h2>Applications taking part</h2>${selectedApplicationsTable(state.applications)}</section>`;
    const replaceToken = canManage
      ? `<details class="advanced"><summary>Replace API token</summary><form id="cloudflare-token-form"><label class="field">New Cloudflare edge token<input name="api_token" type="password" required maxlength="256" autocomplete="new-password" autocapitalize="none" spellcheck="false"></label><small>The replacement token is tested with the saved application selection before it replaces the stored token.</small><div class="form-actions"><button type="submit" class="secondary" data-label="Replace token">Replace token${icon("arrow")}</button></div></form></details>`
      : "";
    return (
      pageHeader({
        title: "Cloudflare",
        description: "Enforce Aegis blocks at Cloudflare's edge.",
        secondary: actions,
      }) +
      (testError
        ? `<section class="info-panel"><h3>Cloudflare check unavailable</h3><p>${esc(testError)}</p></section>`
        : "") +
      (report && !report.ok ? problemsPanel(report) : "") +
      `<section class="dashboard-panel"><h2>Connection</h2><dl class="details"><dt>Account</dt><dd>${esc(account)}</dd><dt>API token</dt><dd>${badge(state.token_status || "unchecked", status)}${state.token_expires_on ? `<small>Expires ${esc(dateTime(state.token_expires_on))}</small>` : ""}</dd><dt>Last verified</dt><dd>${esc(dateTime(state.verified_at))}</dd></dl>${replaceToken}</section>` +
      permissions +
      applicationPanel +
      blocklistPanel() +
      automaticBlocksPanel()
    );
  }

  function blocklistPanel() {
    if (!state) return "";
    const canManage = c.canManage();
    const syncError = state.blocklist_sync_error || "";
    const summary = `<dl class="details"><dt>List entries</dt><dd>${state.blocklist_entry_count ?? 0}</dd><dt>Last synced</dt><dd>${esc(dateTime(state.blocklist_synced_at))}</dd></dl>`;
    const errorPanel = syncError
      ? `<section class="info-panel"><h3>Cloudflare list is not in step</h3><p>${esc(syncError)}</p></section>`
      : "";
    const intro =
      "Choose address groups to block for the chosen applications. Aegis blocks them itself and sends them to Cloudflare. An address on the allowlist wins over a block and is never sent to Cloudflare.";
    if (!canManage) {
      return `<section class="dashboard-panel"><h2>Blocklist and allowlist</h2><p>${intro}</p>${summary}${errorPanel}<p class="muted">An operator or administrator can change the blocklist.</p></section>`;
    }
    const groups = state.address_groups ?? [];
    const blocked = new Set(state.block_group_ids ?? []);
    const allowed = new Set(state.allow_group_ids ?? []);
    const form = `<form id="cloudflare-blocklist-form">${blocklistTable(groups, blocked, allowed, true)}<label class="check"><input type="checkbox" name="allowlist_only" ${state.allowlist_only ? "checked" : ""}><span>Only these addresses may enter</span></label><small>Blocks every visitor not on the allowlist for the chosen applications. Check the allowlist before enabling this; it can lock out your visitors.</small><div class="form-actions stacked-actions"><button type="button" class="secondary" data-action="cloudflare-blocklist-preview">Preview changes</button><button type="button" class="secondary" data-action="cloudflare-blocklist-sync">Sync now</button><button type="submit" class="primary" data-label="Save blocklist">Save blocklist${icon("arrow")}</button></div></form>`;
    return `<section class="dashboard-panel"><h2>Blocklist and allowlist</h2><p>${intro}</p>${summary}${errorPanel}${form}${blocklistPreviewPanel(preview, previewError)}</section>`;
  }

  function bindConnect() {
    if (!c.canManage()) return;
    c.formHandler("cloudflare-connect-form", async (form) => {
      const token = String(form.get("api_token") || "").trim();
      if (!token) throw new Error("Enter a Cloudflare API token.");
      const result = await c.api<CloudflareReport>(
        "/cloudflare/test",
        "POST",
        { api_token: token },
      );
      testedToken = token;
      report = result;
      testError = "";
      paint();
    });
    if (report?.ok) {
      c.formHandler("cloudflare-connect-apps-form", async (form) => {
        const ids = form.getAll("application_id").map(Number);
        await c.api("/cloudflare", "PUT", {
          api_token: testedToken,
          application_ids: ids,
          revision: 0,
        });
        testedToken = "";
        report = null;
        await c.refresh();
        c.notice("Cloudflare connected. Choose a blocklist to create the Cloudflare list and rule.");
      });
    }
  }

  function bindConnected() {
    if (!c.canManage()) return;
    c.formHandler("cloudflare-applications-form", async (form) => {
      const ids = form.getAll("application_id").map(Number);
      await c.api("/cloudflare", "PUT", {
        application_ids: ids,
        revision: state?.revision ?? 0,
      });
      await c.refresh();
      c.notice("Application selection saved.");
    });
    c.formHandler("cloudflare-token-form", async (form) => {
      const token = String(form.get("api_token") || "").trim();
      if (!token) throw new Error("Enter a new Cloudflare API token.");
      await c.api("/cloudflare", "PUT", {
        api_token: token,
        application_ids: state?.application_ids ?? [],
        revision: state?.revision ?? 0,
      });
      await c.refresh();
      c.notice("Cloudflare API token replaced.");
    });
    c.formHandler("cloudflare-blocklist-form", async (form) => {
      const saved = await c.api<CloudflareView>("/cloudflare/blocklist", "PUT", {
        block_group_ids: form.getAll("block_group_id").map(Number),
        allow_group_ids: form.getAll("allow_group_id").map(Number),
        allowlist_only: form.has("allowlist_only"),
        revision: state?.revision ?? 0,
      });
      preview = null;
      previewError = "";
      await c.refresh();
      c.notice(
        saved.blocklist_sync_error
          ? "Blocklist saved. Aegis is enforcing it; the Cloudflare list could not be updated."
          : "Blocklist saved. Aegis is enforcing it and the Cloudflare list was updated.",
      );
    });
    c.formHandler("cloudflare-auto-blocks-form", async (form) => {
      const mode = String(form.get("auto_block_mode") || "off");
      const saved = await c.api<CloudflareView>("/cloudflare/auto-blocks", "PUT", {
        mode,
        revision: state?.revision ?? 0,
      });
      await c.refresh();
      c.notice(
        saved.blocklist_sync_error
          ? "Automatic blocks saved; the Cloudflare list could not be updated."
          : "Automatic blocks saved.",
      );
    });
  }

  function blocklistFormInput() {
    const form = document.getElementById("cloudflare-blocklist-form") as HTMLFormElement | null;
    if (!form) return { block_group_ids: [] as number[], allow_group_ids: [] as number[], allowlist_only: false };
    return {
      block_group_ids: [...form.querySelectorAll<HTMLInputElement>('input[name="block_group_id"]:checked')].map((input) => Number(input.value)),
      allow_group_ids: [...form.querySelectorAll<HTMLInputElement>('input[name="allow_group_id"]:checked')].map((input) => Number(input.value)),
      allowlist_only: form.querySelector<HTMLInputElement>('input[name="allowlist_only"]')?.checked ?? false,
    };
  }

function automaticBlocksPanel() {
  if (!state) return "";
  const canManage = c.canManage();
  const mode = state.auto_block_mode || "off";
  const modeBadge = mode === "on" ? badge("On", "success") : mode === "watch" ? badge("Watch only", "warning") : badge("Off", "neutral");
  const counts = `<dl class="details"><dt>Active</dt><dd>${state.auto_block_active_count ?? 0} of ${state.auto_block_max_active ?? 1000}</dd><dt>Added last hour</dt><dd>${state.auto_block_hourly_count ?? 0} of ${state.auto_block_max_per_hour ?? 60}</dd><dt>Mode</dt><dd>${modeBadge}</dd></dl>`;
  const warning = `<p class="muted"><strong>Warning:</strong> ${esc(state.auto_block_warning || "An IP address can be shared by many people, for example on a mobile network. Blocking it at Cloudflare blocks everyone using that address.")}</p>`;
  const intro =
    "Send the blocks Aegis already makes during an attack (floods, temporary blocks and high client risk) to Cloudflare, each with an end time. Off by default; watch mode records what would be sent and sends nothing.";
  const table = automaticBlocksTable(state.auto_blocks ?? []);
  if (!canManage) {
    return `<section class="dashboard-panel"><h2>Automatic blocks during an attack</h2><p>${intro}</p>${counts}${warning}${table}<p class="muted">An operator or administrator can change automatic blocks.</p></section>`;
  }
  const option = (value: string, label: string) =>
    `<option value="${value}" ${mode === value ? "selected" : ""}>${label}</option>`;
  const form = `<form id="cloudflare-auto-blocks-form"><label class="field">Automatic block mode<select name="auto_block_mode" aria-label="Automatic block mode">${option("off", "Off")}${option("watch", "Watch only")}${option("on", "Send to Cloudflare")}</select></label><div class="form-actions"><button type="submit" class="secondary" data-label="Save automatic blocks">Save automatic blocks${icon("arrow")}</button></div></form>`;
  return `<section class="dashboard-panel"><h2>Automatic blocks during an attack</h2><p>${intro}</p>${counts}${warning}${form}${table}</section>`;
}

  function paint() {
    if (!root || !state) return;
    root.innerHTML = state.configured ? connectedPanel() : connectPanel();
    if (state.configured) bindConnected();
    else bindConnect();
  }

  async function render(target: HTMLElement) {
    root = target;
    const stamp = ++serial;
    const data = await c.api<CloudflareView>("/cloudflare");
    if (stamp !== serial || !target.isConnected) return;
    state = data;
    report = null;
    testError = "";
    testedToken = "";
    preview = null;
    previewError = "";
    if (data.configured && c.canManage()) {
      try {
        report = await c.api<CloudflareReport>(
          "/cloudflare/test",
          "POST",
          {},
        );
      } catch (error) {
        testError = inlineCopy(error, "Cloudflare did not answer the check.");
      }
    }
    if (stamp !== serial || !target.isConnected) return;
    serial++;
    paint();
  }

  async function handle(action: string | undefined, _id: number) {
    if (action === "cloudflare-blocklist-preview" && state?.configured) {
      try {
        preview = await c.api<CloudflareBlocklistPreview>("/cloudflare/blocklist/preview", "POST", blocklistFormInput());
        previewError = "";
      } catch (error) {
        preview = null;
        previewError = inlineCopy(error, "Cloudflare blocklist preview failed.");
      }
      paint();
      return true;
    }
    if (action === "cloudflare-blocklist-sync" && state?.configured) {
      try {
        await c.api("/cloudflare/blocklist/sync", "POST", {});
        preview = null;
        previewError = "";
        await c.refresh();
        c.notice("Cloudflare list is in step with Aegis.");
      } catch (error) {
        await c.refresh();
        c.notice(inlineCopy(error, "Cloudflare blocklist sync failed."), true);
      }
      return true;
    }
    if (action === "cloudflare-check" && state?.configured) {
      try {
        report = await c.api<CloudflareReport>("/cloudflare/test", "POST", {});
        testError = "";
      } catch (error) {
        testError = inlineCopy(error, "Cloudflare did not answer the check.");
      }
      paint();
      return true;
    }
    if (action === "cloudflare-disconnect" && state?.configured) {
      const revision = state.revision;
      c.openEditor(
        "Disconnect Cloudflare",
        `<p>Disconnect Cloudflare? This removes the stored token, application selection and blocklist from Aegis and deletes only the IP list and custom rules Aegis created at Cloudflare. If Cloudflare cannot be reached the connection is kept so cleanup can be retried.</p><form id="cloudflare-disconnect-form"><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="danger" data-label="Disconnect">Disconnect</button></div></form>`,
      );
      c.formHandler("cloudflare-disconnect-form", async () => {
        await c.api("/cloudflare", "DELETE", { revision });
        c.closeEditor();
        await c.refresh();
        c.notice("Cloudflare disconnected and Aegis's Cloudflare list and rules were removed.");
      });
      return true;
    }
    return false;
  }

  return { render, handle };
}
