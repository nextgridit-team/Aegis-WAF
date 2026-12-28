import { esc, heading, field, check } from "./ui";
import {
  logSettingsMarkup,
  bindLogSettings,
  type LogSettings,
} from "./log-settings";
import { configBackupMarkup, bindConfigBackup } from "./config-backup";
import { drawSection, loadSection, sectionFailure } from "./failure";
type Settings = {
  backend: "memory" | "redis";
  address: string;
  username: string;
  tls: boolean;
  timeout_ms: number;
};
type Status = {
  settings: Settings;
  revision: number;
  has_password: boolean;
  loaded_revision: number;
  backend_failures: number;
};
type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  formHandler: (id: string, submit: (data: FormData) => Promise<void>) => void;
  notice: (message: string, error?: boolean) => void;
  handleError: (error: unknown) => Promise<void>;
};
export function makeSystemPage(c: Context) {
  let serial = 0;
  function ratePanel(status: Status): string {
    const s = status.settings;
    return `<section class="dashboard-panel"><h2>Rate-limit state</h2><p>Rules, IP lists and policy settings already share PostgreSQL. Choose where live HTTP flood and bot-frequency counters are coordinated.</p><form id="rate-state-form"><label class="field" for="rate-state-backend">Counter backend</label><select id="rate-state-backend" name="backend"><option value="memory" ${s.backend === "memory" ? "selected" : ""}>Local memory · budget per replica</option><option value="redis" ${s.backend === "redis" ? "selected" : ""}>Redis / Dragonfly · shared budget</option></select><div id="redis-options" ${s.backend === "memory" ? "hidden" : ""}>${field("address", "Server address", s.address, "text", 'maxlength="300" placeholder="redis:6379"')}${field("username", "Username (optional)", s.username, "text", 'maxlength="128" autocomplete="off"')}${field("password", "Password (write only)", "", "password", `maxlength="4096" autocomplete="new-password" placeholder="${status.has_password ? "Stored · leave blank to keep" : "No stored password"}"`)}${check("clear_password", "Clear stored password")}${check("tls", "Use TLS with certificate verification", s.tls)}${field("timeout_ms", "Maximum counter lookup time (milliseconds)", String(s.timeout_ms), "number", 'min="20" max="250" required')}<p class="muted">Use a private backend shared by all replicas. Credentials are encrypted in PostgreSQL and never returned. Changing the address, username or TLS requires resupplying or explicitly clearing stored credentials.</p><button type="button" class="secondary" id="rate-test">Test connection</button><p id="rate-test-result" aria-live="polite"></p></div><p class="muted">If shared counters are unavailable, enforcing controls return 503. Observe records incomplete coverage. There is no automatic fallback to local budgets. Store restarts/eviction can reset counters; use a dedicated, non-evicting backend.</p><div class="form-actions"><button type="submit" class="primary" data-label="Save rate state">Save rate state</button></div></form><p>Saved revision ${status.revision} · this replica loaded ${status.loaded_revision} · backend failures ${status.backend_failures}</p></section><section class="dashboard-panel"><h2>Prometheus metrics</h2><p><a href="/metrics" target="_blank" rel="noopener">View this replica’s metrics</a> using your dashboard session. Scrapers can use a source-restricted Read API key from Agent access over HTTPS; the MCP endpoint can remain disabled.</p><p>Request totals, inspection histograms, MCP action counts and process resources are replica-local. Scrape every replica and aggregate in your monitoring system.</p></section><section class="info-panel"><h3>Deployment stays simple</h3><p>Local mode needs only Aegis and PostgreSQL. The optional Compose overlay adds a private Redis container; an existing Redis or Dragonfly endpoint can also be used. Configure settings here, then allow the normal two-second propagation interval. Test an application before enforcing.</p></section>`;
  }
  function bindRatePanel(view: HTMLElement, status: Status) {
    const form = view.querySelector<HTMLFormElement>("#rate-state-form")!;
    const input = () => {
      const f = new FormData(form);
      return {
        backend: f.get("backend"),
        address: f.get("address"),
        username: f.get("username"),
        tls: f.has("tls"),
        timeout_ms: Number(f.get("timeout_ms")),
        password: f.get("password"),
        clear_password: f.has("clear_password"),
        revision: status.revision,
      };
    };
    form
      .querySelector<HTMLSelectElement>("[name=backend]")!
      .addEventListener("change", (e) => {
        view.querySelector<HTMLElement>("#redis-options")!.hidden =
          (e.target as HTMLSelectElement).value === "memory";
      });
    const button = view.querySelector<HTMLButtonElement>("#rate-test")!;
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await c.api("/rate-state/test", "POST", input());
        view.querySelector<HTMLElement>("#rate-test-result")!.textContent =
          "Connection and authentication succeeded. Save to activate this backend.";
      } catch (error) {
        await c.handleError(error);
      } finally {
        button.disabled = false;
      }
    });
    c.formHandler("rate-state-form", async () => {
      await c.api("/rate-state", "PUT", input());
      await render(view);
      c.notice(
        "Rate-state settings saved. Replicas normally refresh within two seconds.",
      );
    });
  }
  async function render(view: HTMLElement) {
    const stamp = ++serial;
    const [statusResult, logsResult] = await Promise.all([
      loadSection("Rate-limit state", () => c.api<Status>("/rate-state")),
      loadSection("Logs & retention", () =>
        c.api<LogSettings>("/log-settings"),
      ),
    ]);
    if (stamp !== serial || !view.isConnected) return;
    const logsMarkup = logsResult.ok
      ? drawSection("Logs & retention", logsResult.value, logSettingsMarkup)
      : sectionFailure(logsResult.kind, "Logs & retention");
    const rateMarkup = statusResult.ok
      ? drawSection("Rate-limit state", statusResult.value, ratePanel)
      : sectionFailure(statusResult.kind, "Rate-limit state");
    view.innerHTML =
      heading(
        "System",
        "Manage logging, retention and shared gateway settings.",
      ) +
      logsMarkup +
      configBackupMarkup() +
      rateMarkup +
      `<section class="dashboard-panel"><h2>Prometheus metrics</h2><p><a href="/metrics" target="_blank" rel="noopener">View this replica’s metrics</a> using your dashboard session. Scrapers can use a source-restricted Read API key from Agent access over HTTPS; the MCP endpoint can remain disabled.</p><p>Request totals, inspection histograms, MCP action counts and process resources are replica-local. Scrape every replica and aggregate in your monitoring system.</p></section><section class="info-panel"><h3>Deployment stays simple</h3><p>Local mode needs only Aegis and PostgreSQL. The optional Compose overlay adds a private Redis container; an existing Redis or Dragonfly endpoint can also be used. Configure settings here, then allow the normal two-second propagation interval. Test an application before enforcing.</p></section>`;
    if (logsResult.ok && view.querySelector("#log-settings-form"))
      bindLogSettings(view, logsResult.value, c, () => render(view));
    bindConfigBackup(view, c);
    if (statusResult.ok && view.querySelector("#rate-state-form"))
      bindRatePanel(view, statusResult.value);
  }
  return { render };
}
