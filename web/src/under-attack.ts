import { esc } from "./ui";

export type UnderAttackLimits = {
  client_requests_per_second: number;
  client_burst: number;
  application_requests_per_second: number;
  application_burst: number;
  browser_check_threshold: number;
  browser_check: boolean;
};

export type UnderAttackActive = {
  id: number;
  site_id: number;
  started_by: string;
  reason: string;
  started_at: string;
  expires_at: string;
  remaining_seconds: number;
};

export type UnderAttackSummary = {
  stopped: number;
  rate_limited: number;
  challenged: number;
};

export type UnderAttackEnded = {
  started_by: string;
  reason: string;
  started_at: string;
  expires_at: string;
  ended_at: string;
  ended_by?: string;
  status: string;
  summary: UnderAttackSummary;
};

export type UnderAttackView = {
  site_id: number;
  site_name: string;
  active?: UnderAttackActive | null;
  last?: UnderAttackEnded | null;
  limits: UnderAttackLimits;
};

export type UnderAttackPreview = {
  site_id: number;
  site_name: string;
  window_seconds: number;
  recent_visitors: number;
  would_slow_down: number;
  would_check: number;
  browser_check: boolean;
  truncated?: boolean;
};

type SiteInfo = { id: number; name: string };

type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  state: () => { sites: SiteInfo[] };
  openEditor: (title: string, html: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, submit: (data: FormData) => Promise<void>) => void;
  notice: (message: string, error?: boolean) => void;
  refresh: () => Promise<void>;
  canManage: () => boolean;
};

const when = (value: string) => new Date(value).toLocaleString();

const rates = (view: UnderAttackView | null | undefined) => {
  const limits = view?.limits;
  if (!limits) return "";
  const client = `${limits.client_requests_per_second} requests per second per visitor with a burst of ${limits.client_burst}`;
  const app = `${limits.application_requests_per_second} requests per second for the application with a burst of ${limits.application_burst}`;
  const check = limits.browser_check
    ? ` Website visitors whose suspicion score reaches ${limits.browser_check_threshold} get the existing browser check.`
    : " API applications get only the lower request limits, because programs cannot pass a browser check.";
  return `Lower limits: ${client}, and ${app}.${check}`;
};

const activeSentence = (view: UnderAttackView) => {
  const active = view.active;
  if (!active) return "";
  const reason = active.reason || "none given";
  return `Under attack is on for ${view.site_name}. Started by ${active.started_by}. Reason: ${reason}. Ends ${when(active.expires_at)}.`;
};

export const underAttackSummaryText = (last: UnderAttackEnded) => {
  const summary = last.summary || { stopped: 0, rate_limited: 0, challenged: 0 };
  const who =
    last.status === "expired"
      ? "ended by itself"
      : `ended by ${last.ended_by || "an operator"}`;
  if (!summary.stopped) return `Last switch ${who} at ${when(last.ended_at)}. It stopped no requests.`;
  return `Last switch ${who} at ${when(last.ended_at)}. It stopped ${summary.stopped} ${summary.stopped === 1 ? "request" : "requests"}: ${summary.rate_limited} above the lower request limit and ${summary.challenged} at the browser check.`;
};

const actions = (view: UnderAttackView, canManage: boolean) =>
  canManage
    ? `<div class="under-attack-actions"><button type="button" class="secondary compact" data-action="under-attack-extend" data-id="${view.site_id}">Extend</button><button type="button" class="secondary compact" data-action="under-attack-end" data-id="${view.site_id}">End now</button></div>`
    : "";

// underAttackPanel is the application page section: the button to turn the
// switch on, the clear note while it is on, and the summary after it ended.
export function underAttackPanel(
  site: { id: number; name: string; traffic_profile?: string },
  view: UnderAttackView | null | undefined,
  watching: boolean,
  canManage: boolean,
) {
  const machine =
    site.traffic_profile === "api" || site.traffic_profile === "streaming";
  const saved = "Saved policy and protection settings do not change, and a stricter saved value stays. Rule matches keep their saved mode, so a watching application keeps watching.";
  if (view?.active) {
    const watchingNote = watching
      ? '<p class="muted">This application still only watches its rules; the switch does not start blocking rule matches.</p>'
      : "";
    const apiNote = machine
      ? '<p class="muted">API applications get only the lower request limits, because programs cannot pass a browser check.</p>'
      : "";
    return `<section class="application-panel under-attack-panel" id="application-under-attack" aria-label="Under attack"><div class="section-heading"><div><h2>Under attack is on</h2><p>${esc(activeSentence(view))}</p>${watchingNote}${apiNote}<p class="muted">${esc(saved)}</p></div>${actions(view, canManage)}</div></section>`;
  }
  const last = view?.last ? `<p class="muted">${esc(underAttackSummaryText(view.last))}</p>` : "";
  const button = canManage
    ? `<button type="button" class="secondary compact" data-action="under-attack-start" data-id="${site.id}">Under attack</button>`
    : "";
  const intro = machine
    ? "Temporarily lowers this application's request limits. API applications do not get a browser check."
    : "Temporarily lowers this application's request limits and asks suspicious visitors to complete the existing browser check.";
  return `<section class="application-panel under-attack-panel" id="application-under-attack" aria-label="Under attack"><div class="section-heading"><div><h2>Under attack</h2><p class="muted">${esc(intro)}</p><p class="muted">${esc(saved)}</p>${last}</div>${button}</div></section>`;
}

// underAttackNotices renders the active switch notes on the dashboard and the
// live page, with Extend and End now buttons.
export function underAttackNotices(
  views: UnderAttackView[] | null | undefined,
  canManage: boolean,
  panelClass = "dashboard-panel",
) {
  const active = (views || [])
    .filter((view) => view && view.active)
    .sort((left, right) => left.site_name.localeCompare(right.site_name));
  if (!active.length) return "";
  const rows = active
    .map(
      (view) =>
        `<div class="under-attack-notice"><div><strong>${esc(view.site_name)}</strong><p>${esc(activeSentence(view))}</p></div>${actions(view, canManage)}</div>`,
    )
    .join("");
  return `<section class="${esc(panelClass)} under-attack-notices" aria-label="Under attack" role="status"><div class="section-heading"><h2>Under attack is on</h2></div>${rows}</section>`;
}

const durationFields = (prefix: string) =>
  `<label class="field" for="${prefix}-duration">Duration<select id="${prefix}-duration" name="duration_preset"><option value="900">15 minutes</option><option value="3600" selected>1 hour</option><option value="14400">4 hours</option><option value="custom">Custom time</option></select></label><label class="field" id="${prefix}-minutes-field" for="${prefix}-minutes" hidden>Custom duration (minutes, 1 to 1440)<input id="${prefix}-minutes" name="duration_minutes" type="number" min="1" max="1440" value="30" disabled></label>`;

const customMinutesToggle = (prefix: string) => {
  const select = document.getElementById(
    `${prefix}-duration`,
  ) as HTMLSelectElement | null;
  const field = document.getElementById(`${prefix}-minutes-field`);
  const input = document.getElementById(
    `${prefix}-minutes`,
  ) as HTMLInputElement | null;
  if (!select || !field || !input) return;
  const sync = () => {
    const custom = select.value === "custom";
    field.hidden = !custom;
    const group = field.closest<HTMLElement>(".field-group");
    if (group) group.hidden = !custom;
    input.disabled = !custom;
  };
  select.addEventListener("change", sync);
  sync();
};

const durationSeconds = (form: FormData, prefix: string) => {
  const preset = String(form.get("duration_preset") || "");
  if (preset !== "custom") return Number(preset);
  const minutes = Number(form.get("duration_minutes") || 0);
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440)
    throw new Error("Enter a custom duration from 1 to 1440 minutes.");
  return minutes * 60;
};

const previewText = (preview: UnderAttackPreview) => {
  const mins = Math.round(preview.window_seconds / 60);
  if (!preview.recent_visitors) return `No visitors arrived in the last ${mins} minutes.`;
  const slow = `slow down ${preview.would_slow_down} of them with the lower request limit`;
  const check = preview.browser_check
    ? preview.would_check
      ? ` and ask ${preview.would_check} to complete the browser check`
      : " and ask none to complete the browser check"
    : "";
  return `In the last ${mins} minutes, ${preview.recent_visitors} ${preview.recent_visitors === 1 ? "visitor" : "visitors"} arrived. This would ${slow}${check}.${preview.truncated ? " The estimate uses part of the traffic." : ""}`;
};

export function makeUnderAttack(c: Context) {
  const siteFor = (id: number) =>
    c.state().sites.find((site) => site.id === id) || {
      id,
      name: `Application ${id}`,
      traffic_profile: "web",
    };
  const finish = async (message: string) => {
    c.closeEditor();
    await c.refresh();
    c.notice(message);
  };
  const start = async (id: number) => {
    const site = siteFor(id);
    c.openEditor(
      "Turn on Under attack",
      `<p>Turn on Under attack for <strong>${esc(site.name)}</strong>?</p><div id="under-attack-preview" class="notice" role="status">Checking recent visitors…</div><p class="muted">Lower request limits apply for the chosen time. Saved policy and protection settings do not change; a stricter saved value stays. Rule matches keep their saved mode, so a watching application keeps watching.</p><form id="under-attack-form">${durationFields("under-attack")}<label class="field" for="under-attack-reason">Reason (optional)<textarea id="under-attack-reason" name="reason" rows="2" maxlength="500"></textarea></label><p class="muted" id="under-attack-limits"></p><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Turn on Under attack">Turn on Under attack</button></div></form>`,
    );
    customMinutesToggle("under-attack");
    c.formHandler("under-attack-form", async (form) => {
      const reason = String(form.get("reason") || "").trim();
      await c.api(`/sites/${id}/under-attack`, "POST", {
        duration_seconds: durationSeconds(form, "under-attack"),
        reason,
      });
      await finish(
        "Under attack is on. It ends by itself at the chosen time, or end it early from the application page.",
      );
    });
    let view: UnderAttackView | null = null;
    try {
      view = await c.api<UnderAttackView>(`/sites/${id}/under-attack`);
    } catch {
      view = null;
    }
    const limits = document.getElementById("under-attack-limits");
    if (limits && view) limits.textContent = rates(view);
    const preview = document.getElementById("under-attack-preview");
    try {
      const estimate = await c.api<UnderAttackPreview>(
        `/sites/${id}/under-attack/preview`,
      );
      if (preview && !Array.isArray(estimate))
        preview.textContent = previewText(estimate);
    } catch {
      if (preview) preview.textContent = "Recent visitor estimate unavailable.";
    }
  };
  const extend = async (id: number) => {
    const site = siteFor(id);
    let view: UnderAttackView | null = null;
    try {
      view = await c.api<UnderAttackView>(`/sites/${id}/under-attack`);
    } catch {
      view = null;
    }
    const ends = view?.active ? when(view.active.expires_at) : "its current end";
    c.openEditor(
      "Extend Under attack",
      `<p>Extend Under attack for <strong>${esc(site.name)}</strong> (currently ends ${esc(ends)}).</p><form id="under-attack-extend-form">${durationFields("under-attack-extend")}<div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Extend">Extend</button></div></form>`,
    );
    customMinutesToggle("under-attack-extend");
    c.formHandler("under-attack-extend-form", async (form) => {
      await c.api(`/sites/${id}/under-attack/extend`, "POST", {
        duration_seconds: durationSeconds(form, "under-attack-extend"),
      });
      await finish("Under attack now ends later.");
    });
  };
  const end = async (id: number) => {
    const site = siteFor(id);
    c.openEditor(
      "End Under attack",
      `<p>End Under attack for <strong>${esc(site.name)}</strong> now? The lower limits and browser check stop at once, and what the switch stopped is summarized.</p><form id="under-attack-end-form"><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="End now">End now</button></div></form>`,
    );
    c.formHandler("under-attack-end-form", async () => {
      const ended = await c.api<UnderAttackView>(
        `/sites/${id}/under-attack/end`,
        "POST",
        {},
      );
      const summary = ended?.last
        ? ` ${underAttackSummaryText(ended.last)}`
        : "";
      await finish(`Under attack ended for ${site.name}.${summary}`);
    });
  };
  return {
    start,
    extend,
    end,
    async handle(action: string | undefined, id: number) {
      if (action === "under-attack-start") {
        await start(id);
        return true;
      }
      if (action === "under-attack-extend") {
        await extend(id);
        return true;
      }
      if (action === "under-attack-end") {
        await end(id);
        return true;
      }
      return false;
    },
  };
}
