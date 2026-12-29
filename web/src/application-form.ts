import { check, esc, field, helper, helpLink, icon } from "./ui";
import { defaultProtection, type Protection } from "./dashboard";
import { policySummary, type PolicySummary } from "./policy-page";
import { botChallengeMarkup, readBotChallenge } from "./bot-challenge";
import { bindHeaderEditor, headerMarkup, readHeaders } from "./headers";
import { emptyInventory, type AddressInventory } from "./address-objects";
import { protectionOptions, readProtectionOptions } from "./protection-options";
import {
  bindUpstreamCheck,
  readUpstreamTLS,
  upstreamCheckMarkup,
} from "./upstream-check";
import type { Certificate, Site, State } from "./types";

type InitialPolicy = {
  id: number;
  built_in?: boolean;
  built_in_key?: string;
  spec: { name: string; mode: string };
};

type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  state: () => State;
  inventory: () => AddressInventory;
  openEditor: (title: string, html: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, f: (d: FormData) => Promise<void>) => void;
  notice: (m: string) => void;
  refresh: () => Promise<void>;
};

function modeSelect(name: string, label: string, value: string) {
  return `<label class="field" for="site-${name}">${label}</label><select id="site-${name}" name="${name}">${[
    "off",
    "observe",
    "block",
  ]
    .map(
      (m) =>
        `<option value="${m}" ${m === value ? "selected" : ""}>${m === "off" ? "Off" : m === "observe" ? "Observe · log and allow" : "Block · reject matching requests"}</option>`,
    )
    .join("")}</select>`;
}

function siteProtectionMarkup(
  p: Protection,
  policies: PolicySummary[],
  inventory: AddressInventory,
) {
  return `<div class="form-divider"></div><h3>Application protection</h3>${policySummary(policies, esc)}<div ${policies.length ? "hidden" : ""}>${helper("Start in Observe to check impact before blocking.", "observe-block")}${modeSelect("flood_mode", "HTTP flood protection", p.mode)}<div id="site-flood-rates" ${p.mode === "off" ? "hidden" : ""}>${field("client_rate", "Requests / second per client", String(p.requests_per_second), "number", 'required min="1" max="100000"')}${field("client_burst", "Client burst allowance", String(p.burst), "number", 'required min="1" max="1000000"')}${field("application_rate", "Requests / second per application", String(p.site_requests_per_second), "number", 'required min="1" max="1000000"')}${field("application_burst", "Application burst allowance", String(p.site_burst), "number", 'required min="1" max="2000000"')}${helper("Rate budgets follow System rate state and burst must cover the requests per second.", "request-rate")}</div>${modeSelect("bot_mode", "Anti-bot protection", p.bot_mode)}${helper("Observe first and tune for your application; legitimate tools can look automated.", "bot")}${botChallengeMarkup(p.bot_challenge)}</div><details class="advanced"><summary>Client identity, trusted proxies and bypass list</summary><div ${policies.length ? "hidden" : ""}>${check("empty_user_agent", "Flag requests without a User-Agent header", p.block_empty_user_agent)}</div>${protectionOptions(p, inventory)}</details>`;
}

function initialPolicyText(name: string, mode: string, isDefault: boolean) {
  if (!name || mode === "none")
    return "No policy is assigned; local bot and flood settings apply.";
  if (mode === "block") return `${name}: matching attacks are blocked.`;
  if (mode === "off") return `${name}: protection settings are paused.`;
  if (mode === "observe")
    return isDefault
      ? `New applications start with ${name}: matches are recorded without blocking.`
      : `${name}: matches are recorded without blocking.`;
  return `${name} is selected.`;
}

function siteFormMarkup(
  site: Site | undefined,
  certificate: Certificate | undefined,
  state: State,
  initialPolicies: InitialPolicy[],
  defaultInitialPolicy: InitialPolicy | undefined,
  inventory: AddressInventory,
) {
  const selectedCertificate = site
    ? state.certs.find((c) => c.id === site.certificate_id)
    : certificate;
  const defaultID = defaultInitialPolicy?.id || 0;
  const initialPolicy = !site
    ? `<label class="field" for="site-initial-policy">Initial protection policy</label><select id="site-initial-policy" name="initial_policy_id" aria-label="Initial protection policy" data-default-policy="${defaultID}"><option value="0" data-mode="none" data-policy-name="" ${defaultInitialPolicy ? "" : "selected"}>Local application settings · no policy assignment</option>${initialPolicies
        .map(
          (p) =>
            `<option value="${p.id}" data-mode="${esc(p.spec.mode)}" data-policy-name="${esc(p.spec.name)}" ${p.id === defaultInitialPolicy?.id ? "selected" : ""}>${esc(p.spec.name)} · ${esc(p.spec.mode)}</option>`,
        )
        .join(
          "",
        )}</select><small class="field-help"><span data-initial-policy-summary>${esc(initialPolicyText(defaultInitialPolicy?.spec.name || "", defaultInitialPolicy?.spec.mode || "none", Boolean(defaultInitialPolicy)))}</span> ${helpLink("policy")}</small>`
    : "";
  const legacyWindow =
    site && site.stream_window_bytes !== 8192
      ? `<small>Legacy host window: ${(site.stream_window_bytes || 8192) / 1024} KiB, used only when the policy has no override.</small>`
      : "";
  const local = site?.protection || defaultProtection;
  return `<p class="form-intro">Choose the domain visitors will use and the address where your application runs.</p><form id="site-form" novalidate>${site?.recovery_pending ? '<div class="notice">Recovery pending: restore the missing items or waive them in the application recovery checklist before enabling routing.</div>' : ""}<div class="form-step" data-site-step="connection" role="group" aria-labelledby="site-step-connection-label"><p class="step-label" id="site-step-connection-label">STEP 1 OF 2 · CONNECTION</p>${field("name", "Name", site?.name || certificate?.name || "", "text", 'required maxlength="120" placeholder="My application"')}${field("hostnames", "Domains", site?.hostnames.join(", ") || certificate?.domains.filter((h) => !h.includes("*")).join(", ") || "", "text", 'required placeholder="app.example.com"')}${helper("Separate multiple domains with commas.")}${field("upstream", "Upstream URL", site?.upstream || "", "url", 'required placeholder="http://192.168.1.20:3000"')}${upstreamCheckMarkup(site?.upstream_tls)}<label class="field" for="site-traffic-profile">Endpoint type</label><select id="site-traffic-profile" name="traffic_profile"><option value="web" ${!site?.traffic_profile || site.traffic_profile === "web" ? "selected" : ""}>Website · browser protection and optional CAPTCHA</option><option value="api" ${site?.traffic_profile === "api" ? "selected" : ""}>API · JSON denials, no browser CAPTCHA</option><option value="streaming" ${site?.traffic_profile === "streaming" ? "selected" : ""}>SSE / streaming API · immediate chunk forwarding</option></select>${helper("One option per service type; policies control signatures and body limits.", "endpoint-type")}${helper("Streaming inspection windows and connection limits are configured in the assigned policy.", "stream-window")}${legacyWindow}<div class="form-divider"></div><label class="field" for="site-certificate">TLS certificate</label><select id="site-certificate" name="certificate_id"><option value="">HTTP only · no certificate</option>${state.certs
    .filter((v) => v.validity === "valid" || v.id === site?.certificate_id)
    .map(
      (v) =>
        `<option value="${v.id}" ${v.id === selectedCertificate?.id ? "selected" : ""}>${esc(v.name)} · ${esc(v.domains.join(", "))}${v.validity !== "valid" ? " (expired)" : ""}</option>`,
    )
    .join(
      "",
    )}</select>${check("redirect_https", "Redirect HTTP to HTTPS", site?.redirect_https ?? Boolean(certificate), certificate ? "" : "disabled")}${headerMarkup(site?.headers)}</div><div class="form-step" data-site-step="protection" role="group" aria-labelledby="site-step-protection-label" hidden><p class="step-label" id="site-step-protection-label">STEP 2 OF 2 · PROTECTION &amp; SETTINGS</p>${initialPolicy}${siteProtectionMarkup(local, site?.policies || [], inventory)}<details class="advanced"><summary>Advanced settings</summary>${check("preserve_host", "Preserve the original Host header", site?.preserve_host ?? true)}${check("enabled", "Enable routing", site?.enabled ?? true)}<div class="form-divider"></div><label class="field" for="site-block-title">Visitor block page</label>${helper("Denied visitors see a page with a request ID they can quote for support.", "block-page")}${field("block_title", "Page title", site?.block_title || "", "text", 'maxlength="80" placeholder="Access denied — example service"')}${field("block_contact", "Contact line", site?.block_contact || "", "text", 'maxlength="200" placeholder="security@example.com"')}${field("block_reference", "Reference line", site?.block_reference || "", "text", 'maxlength="80" placeholder="Reference to quote when contacting support"')}</details></div><div class="form-actions site-form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="button" class="secondary" data-site-step-back hidden>Back</button><button type="button" class="primary" data-site-step-next>Continue${icon("arrow")}</button><button type="submit" class="primary" data-label="Save application" hidden disabled>Save application${icon("arrow")}</button></div></form>`;
}

function bindSiteSteps(form: HTMLFormElement) {
  const steps = [...form.querySelectorAll<HTMLElement>("[data-site-step]")];
  const back = form.querySelector<HTMLButtonElement>("[data-site-step-back]")!,
    next = form.querySelector<HTMLButtonElement>("[data-site-step-next]")!,
    submit = form.querySelector<HTMLButtonElement>('button[type="submit"]')!;
  let current = 0;
  const show = (index: number) => {
    current = index;
    steps.forEach((step, i) => {
      step.hidden = i !== index;
    });
    back.hidden = index === 0;
    next.hidden = index === steps.length - 1;
    submit.hidden = index !== steps.length - 1;
    submit.disabled = index !== steps.length - 1;
  };
  const focusStep = (index: number) => {
    // A step's first control can sit in a section hidden while a policy is
    // assigned, so focus the first control the step actually shows, and bring
    // it into view when the previous step scrolled the dialog away from it.
    const controls = [
      ...steps[index].querySelectorAll<HTMLElement>(
        'input:not([type="hidden"]):not(:disabled), select:not(:disabled), textarea:not(:disabled), summary',
      ),
    ].filter((control) => control.getClientRects().length > 0);
    controls[0]?.scrollIntoView({ block: "nearest" });
    controls[0]?.focus({ preventScroll: true });
  };
  const validate = (index: number) => {
    const controls = [
      ...steps[index].querySelectorAll<
        HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement
      >("input, select, textarea"),
    ];
    for (const control of controls) {
      if (control.disabled || !control.willValidate) continue;
      if (!control.checkValidity()) {
        show(index);
        control.reportValidity();
        return false;
      }
    }
    return true;
  };
  const initialSelect = form.querySelector<HTMLSelectElement>(
    "#site-initial-policy",
  );
  if (initialSelect) {
    const summary = form.querySelector<HTMLElement>(
      "[data-initial-policy-summary]",
    )!;
    const defaultID = Number(initialSelect.dataset.defaultPolicy || 0);
    const syncSummary = () => {
      const option = initialSelect.selectedOptions[0];
      summary.textContent = initialPolicyText(
        option?.dataset.policyName || "",
        option?.dataset.mode || "none",
        Number(option?.value) === defaultID && defaultID !== 0,
      );
    };
    initialSelect.addEventListener("change", syncSummary);
    syncSummary();
  }
  next.addEventListener("click", () => {
    if (!validate(current)) return;
    show(current + 1);
    focusStep(current);
  });
  back.addEventListener("click", () => {
    show(Math.max(0, current - 1));
    focusStep(current);
  });
  form.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || event.defaultPrevented) return;
    const target = event.target as HTMLElement;
    if (current < steps.length - 1 && !target.matches("textarea, button")) {
      event.preventDefault();
      next.click();
    }
  });
  form.addEventListener("submit", (event) => {
    for (let index = 0; index < steps.length; index++) {
      if (!validate(index)) {
        event.preventDefault();
        event.stopImmediatePropagation();
        return;
      }
    }
  });
  show(0);
}

export function makeApplicationForm(c: Context) {
  return async function siteForm(site?: Site, certificate?: Certificate) {
    const initialPolicies: InitialPolicy[] = site
      ? []
      : await c.api<InitialPolicy[]>("/policies");
    const defaultInitialPolicy =
      initialPolicies.find(
        (p) => p.built_in_key === "baseline-protection-observe",
      ) || initialPolicies.find((p) => p.built_in && p.spec.mode === "observe");
    c.openEditor(
      site ? "Edit application" : "Connect an application",
      siteFormMarkup(
        site,
        certificate,
        c.state(),
        initialPolicies,
        defaultInitialPolicy,
        c.inventory() || emptyInventory,
      ),
    );
    const form = document.getElementById("site-form") as HTMLFormElement;
    const select = document.getElementById(
      "site-certificate",
    ) as HTMLSelectElement;
    select.addEventListener("change", () => {
      const redirect = form.querySelector<HTMLInputElement>(
        "[name=redirect_https]",
      )!;
      redirect.disabled = !select.value;
      redirect.checked = Boolean(select.value);
    });
    document
      .getElementById("site-flood_mode")!
      .addEventListener("change", (e) => {
        document.getElementById("site-flood-rates")!.hidden =
          (e.target as HTMLSelectElement).value === "off";
      });
    bindHeaderEditor(form);
    bindUpstreamCheck(form, c.api);
    bindSiteSteps(form);
    c.formHandler("site-form", async (f) => {
      await c.api(
        "/sites" + (site ? "/" + site.id : ""),
        site ? "PUT" : "POST",
        {
          ...(!site
            ? { initial_policy_id: Number(f.get("initial_policy_id")) || 0 }
            : {}),
          name: f.get("name"),
          hostnames: String(f.get("hostnames") || "")
            .split(/[\s,]+/)
            .filter(Boolean),
          upstream: f.get("upstream"),
          upstream_tls: readUpstreamTLS(f),
          traffic_profile: f.get("traffic_profile"),
          stream_window_bytes: site?.stream_window_bytes || 8192,
          block_title: String(f.get("block_title") || ""),
          block_contact: String(f.get("block_contact") || ""),
          block_reference: String(f.get("block_reference") || ""),
          certificate_id: f.get("certificate_id")
            ? Number(f.get("certificate_id"))
            : null,
          redirect_https: f.has("redirect_https"),
          preserve_host: f.has("preserve_host"),
          enabled: f.has("enabled"),
          headers: readHeaders(form),
          protection: {
            mode: String(f.get("flood_mode")),
            bot_mode: String(f.get("bot_mode")),
            bot_challenge: readBotChallenge(f),
            requests_per_second: Number(f.get("client_rate")),
            burst: Number(f.get("client_burst")),
            site_requests_per_second: Number(f.get("application_rate")),
            site_burst: Number(f.get("application_burst")),
            block_empty_user_agent: f.has("empty_user_agent"),
            ...readProtectionOptions(f),
          },
        },
      );
      c.closeEditor();
      await c.refresh();
      c.notice(
        "Application saved. Changes reach replicas during their next configuration refresh.",
      );
    });
  };
}
