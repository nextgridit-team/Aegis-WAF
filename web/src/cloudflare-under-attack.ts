import { badge, esc, icon } from "./ui";

export type CloudflareUnderAttack = {
  zone_id: string;
  zone_name: string;
  previous_level: string;
  confirmed: boolean;
  started_at: string;
  started_by: string;
  expires_at: string;
  error?: string;
};

export type CloudflareUnderAttackState = {
  configured: boolean;
  revision: number;
  applications: { zone_id?: string; zone_name?: string }[];
  under_attack?: CloudflareUnderAttack[];
  under_attack_warning?: string;
};

type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  formHandler: (id: string, submit: (data: FormData) => Promise<void>) => void;
  notice: (message: string, error?: boolean | "warning") => void;
  openEditor: (title: string, html: string) => void;
  closeEditor: () => void;
  refresh: () => Promise<void>;
  canManage: () => boolean;
};

const levelLabels: Record<string, string> = {
  off: "Off",
  essentially_off: "Essentially off",
  low: "Low",
  medium: "Medium",
  high: "High",
  under_attack: "Under Attack mode",
};

export const underAttackLevelLabel = (level: string) =>
  levelLabels[level] || level;

const dateTime = (value: string) => new Date(value).toLocaleString();

function zoneChoices(applications: { zone_id?: string; zone_name?: string }[]) {
  const seen = new Set<string>();
  const zones: { id: string; name: string }[] = [];
  for (const app of applications) {
    if (!app.zone_id || seen.has(app.zone_id)) continue;
    seen.add(app.zone_id);
    zones.push({ id: app.zone_id, name: app.zone_name || app.zone_id });
  }
  return zones;
}

function switchesTable(rows: CloudflareUnderAttack[], canManage: boolean) {
  if (!rows.length) return "";
  const body = rows
    .map((row, index) => {
      const state = row.error
        ? badge("Failed", "danger")
        : row.confirmed
          ? badge("On", "success")
          : badge("Pending", "warning");
      const detail = row.error ? `<small>${esc(row.error)}</small>` : "";
      const restore = canManage
        ? `<button type="button" class="subtle compact row-action" data-action="cloudflare-under-attack-cancel" data-id="${index}">Restore now</button>`
        : "";
      return `<tr><td><strong>${esc(row.zone_name || row.zone_id)}</strong></td><td>${esc(underAttackLevelLabel(row.previous_level))}</td><td>${esc(dateTime(row.expires_at))}</td><td>${state}${detail}${restore}</td></tr>`;
    })
    .join("");
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Under Attack mode switches"><table><thead><tr><th scope="col">Zone</th><th scope="col">Previous setting</th><th scope="col">Ends</th><th scope="col">State</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

export function underAttackPanel(
  state: CloudflareUnderAttackState,
  canManage: boolean,
) {
  if (!state.configured) return "";
  const warning =
    state.under_attack_warning ||
    "Under Attack mode applies to the whole zone, including every site and API client in it, and can block ordinary visitors. Aegis restores the previous security level at the end time.";
  const intro =
    "Switch one Cloudflare zone to Under Attack mode until an end time, then restore its earlier security level.";
  const warningText = `<p class="muted"><strong>Warning:</strong> ${esc(warning)}</p>`;
  const rows = state.under_attack ?? [];
  const table = switchesTable(rows, canManage);
  if (!canManage) {
    return `<section class="dashboard-panel"><h2>Under Attack mode</h2><p>${intro}</p>${warningText}${table}<p class="muted">An operator or administrator can change Under Attack mode.</p></section>`;
  }
  const zones = zoneChoices(state.applications);
  if (!zones.length) {
    return `<section class="dashboard-panel"><h2>Under Attack mode</h2><p>${intro}</p>${warningText}${table}<p class="muted">Choose the applications taking part before switching Under Attack mode.</p></section>`;
  }
  const options = zones
    .map((zone) => `<option value="${esc(zone.id)}">${esc(zone.name)}</option>`)
    .join("");
  const form = `<form id="cloudflare-under-attack-form"><label class="field">Zone<select name="zone_id" required aria-label="Zone">${options}</select></label><label class="field">Duration (seconds)<input name="ttl_seconds" type="number" min="60" max="86400" value="3600" required></label><small>60 seconds to 24 hours (86400 seconds). Aegis restores the earlier security level at the end time.</small><div class="form-actions"><button type="submit" class="secondary" data-label="Turn on Under Attack mode">Turn on Under Attack mode${icon("arrow")}</button></div></form>`;
  return `<section class="dashboard-panel"><h2>Under Attack mode</h2><p>${intro}</p>${warningText}${form}${table}</section>`;
}

export function bindUnderAttack(
  c: Context,
  current: () => CloudflareUnderAttackState | null,
) {
  if (!c.canManage()) return;
  const state = current();
  if (!state || zoneChoices(state.applications).length === 0) return;
  c.formHandler("cloudflare-under-attack-form", async (form) => {
    const zoneId = String(form.get("zone_id") || "");
    const ttl = Number(form.get("ttl_seconds") || 0);
    if (!zoneId) throw new Error("Choose a zone.");
    if (!Number.isInteger(ttl) || ttl < 60 || ttl > 86400)
      throw new Error("Enter a duration from 60 to 86400 seconds.");
    const state = current();
    await c.api("/cloudflare/under-attack", "PUT", {
      zone_id: zoneId,
      ttl_seconds: ttl,
      revision: state?.revision ?? 0,
    });
    await c.refresh();
    c.notice(
      "Under Attack mode is on for the zone until its end time; Aegis restores the earlier security level then.",
    );
  });
}

export function openUnderAttackCancel(
  c: Context,
  state: CloudflareUnderAttackState,
  index: number,
) {
  const row = state.under_attack?.[index];
  if (!row) return;
  const zone = row.zone_name || row.zone_id;
  c.openEditor(
    "Restore security level",
    `<p>Turn off Under Attack mode for <strong>${esc(zone)}</strong> now? Aegis restores the earlier security level (${esc(underAttackLevelLabel(row.previous_level))}).</p><form id="cloudflare-under-attack-cancel-form"><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Restore now">Restore now</button></div></form>`,
  );
  c.formHandler("cloudflare-under-attack-cancel-form", async () => {
    await c.api("/cloudflare/under-attack", "DELETE", {
      zone_id: row.zone_id,
      revision: state.revision,
    });
    c.closeEditor();
    await c.refresh();
    c.notice(
      "Under Attack mode is off and the earlier security level was restored.",
    );
  });
}
