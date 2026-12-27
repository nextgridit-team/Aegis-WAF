import { esc } from "../ui";
import { enhanceScale } from "../policy-editor-controls";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { managed, policy } = c;
  const isNew = !policy;
  const window = managed.stream_window_bytes || 8192;
  return `<section class="policy-api-start"><h4>API starting settings</h4><p class="muted">For a new API or AI service, use Observe, Standard sensitivity, a 1 MiB request limit, common API methods and response checks off. Bot signals are turned off. Rules, assignments, flood rates and connection limits are kept.</p><button type="button" class="secondary compact" data-api-start>Use API starting settings</button><p data-api-start-status role="status"></p></section><details class="advanced"><summary>API methods and stream inspection</summary><label class="check"><input type="checkbox" name="signature_methods_auto" ${managed.allowed_methods?.length ? "" : "checked"}><span>Use endpoint method defaults</span></label><small>Website uses the CRS source default (GET, HEAD, POST, OPTIONS in the bundled set). API/SSE also allow PUT, PATCH and DELETE. Explicit lists are enforced natively by the gateway; the automatic defaults rely on the CRS method-enforcement rule.</small><div data-api-methods><div class="policy-method-chips">${["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((m) => `<button type="button" data-api-method="${m}" aria-pressed="false">${m}</button>`).join("")}</div><label class="field">CRS allowed HTTP methods<input name="signature_allowed_methods" value="${esc((managed.allowed_methods || []).join(", "))}" placeholder="GET, POST, PUT"></label><small>Choose up to 16 methods. TRACE and CONNECT are excluded from the automatic defaults. This setting does not grant upstream authorization.</small></div><label class="check"><input type="checkbox" name="signature_types_auto" ${managed.allowed_content_types?.length ? "" : "checked"}><span>Use endpoint content-type defaults</span></label><div data-api-content-types><label class="field">Extra allowed request content types<input name="signature_allowed_content_types" value="${esc((managed.allowed_content_types || []).join(", "))}" placeholder="application/x-protobuf, application/msgpack"></label><small>Up to 16 lowercase type/subtype tokens without parameters. Entries extend the built-in form, JSON and XML families; they do not remove them, and an explicit list replaces the API/SSE profile defaults (NDJSON, octet-stream, CSP reports). Types outside the parsed families are forwarded as raw bytes: they are never scanned as text arguments. Unknown types stay rejected by CRS 920420.</small></div><label class="check"><input name="signature_stream_window_policy" type="checkbox" ${isNew || managed.stream_window_bytes ? "checked" : ""}><span>Set the streaming inspection window in this policy</span></label><div data-policy-stream-window><label class="field">Streaming inspection window (KiB)<input name="signature_stream_window_kib" type="number" min="4" max="64" step="any" required value="${window / 1024}"></label></div><small>When unchecked, existing per-application window settings remain the compatibility fallback. A policy override is capped by its response-body limit. SSE checks run after delivery: Block can stop future output, not recall sent bytes. Each window has its own score.</small><p class="muted">Prompts containing SQL, HTML or attack examples can match website signatures. Keep new AI services in Observe while reviewing matches and narrow exceptions. The API preset does not disable SQLi/XSS protection or claim prompt-injection detection.</p></details>`;
}

export function mount(form: HTMLFormElement) {
  const field = (name: string) =>
    form.elements.namedItem(name) as HTMLInputElement;
  const auto = field("signature_methods_auto"),
    methods = field("signature_allowed_methods"),
    typesAuto = field("signature_types_auto"),
    contentTypes = field("signature_allowed_content_types"),
    useWindow = field("signature_stream_window_policy"),
    window = field("signature_stream_window_kib");
  const update = () => {
    form.querySelector<HTMLElement>("[data-api-methods]")!.hidden =
      auto.checked;
    form.querySelector<HTMLElement>("[data-api-content-types]")!.hidden =
      typesAuto.checked;
    form.querySelector<HTMLElement>("[data-policy-stream-window]")!.hidden =
      !useWindow.checked;
    const set = new Set(methods.value.toUpperCase().split(/[\s,]+/));
    form
      .querySelectorAll<HTMLButtonElement>("[data-api-method]")
      .forEach((b) =>
        b.setAttribute("aria-pressed", String(set.has(b.dataset.apiMethod!))),
      );
    methods.setCustomValidity(
      !auto.checked && !methods.value.trim()
        ? "Choose at least one allowed method or use endpoint defaults."
        : "",
    );
    contentTypes.setCustomValidity(
      !typesAuto.checked && !contentTypes.value.trim()
        ? "Choose at least one content type or use endpoint defaults."
        : "",
    );
  };
  form
    .querySelectorAll<HTMLButtonElement>("[data-api-method]")
    .forEach((button) =>
      button.addEventListener("click", () => {
        const set = new Set(
          methods.value
            .toUpperCase()
            .split(/[\s,]+/)
            .filter(Boolean),
        );
        const name = button.dataset.apiMethod!;
        if (set.has(name)) set.delete(name);
        else set.add(name);
        methods.value = [...set].join(", ");
        methods.dispatchEvent(new Event("input", { bubbles: true }));
      }),
    );
  auto.addEventListener("change", update);
  methods.addEventListener("input", update);
  typesAuto.addEventListener("change", update);
  contentTypes.addEventListener("input", update);
  useWindow.addEventListener("change", update);
  enhanceScale(window, {
    unit: "KiB per inspection window",
    low: "Smaller windows",
    high: "Larger windows",
  });
  form
    .querySelector<HTMLButtonElement>("[data-api-start]")!
    .addEventListener("click", () => {
      for (const [name, value] of [
        ["mode", "observe"],
        ["signature_mode", "observe"],
        ["signature_paranoia", "1"],
        ["signature_threshold", "5"],
        ["signature_outbound_threshold", "4"],
        ["signature_body_kib", "1024"],
        ["signature_body_action", "reject"],
        ["signature_response_mode", "off"],
      ]) {
        const control = form.elements.namedItem(name) as
          | HTMLInputElement
          | HTMLSelectElement;
        control.value = value;
        control.dispatchEvent(new Event("input", { bubbles: true }));
        control.dispatchEvent(new Event("change", { bubbles: true }));
      }
      for (const name of [
        "bot_enabled",
        "bot_challenge_enabled",
        "block_empty_user_agent",
      ]) {
        field(name).checked = false;
        field(name).dispatchEvent(new Event("change", { bubbles: true }));
      }
      auto.checked = false;
      methods.value = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS";
      useWindow.checked = true;
      window.value = "8";
      for (const control of [auto, methods, useWindow, window]) {
        control.dispatchEvent(new Event("input", { bubbles: true }));
        control.dispatchEvent(new Event("change", { bubbles: true }));
      }
      update();
      form.querySelector<HTMLElement>("[data-api-start-status]")!.textContent =
        "API starting values applied to this form. Review the selected rules, methods and application assignments, then Save policy.";
    });
  update();
  return () => ({
    managed: {
      ...(auto.checked
        ? {}
        : {
            allowed_methods: methods.value
              .toUpperCase()
              .split(/[\s,]+/)
              .filter(Boolean),
          }),
      ...(typesAuto.checked
        ? {}
        : {
            allowed_content_types: contentTypes.value
              .toLowerCase()
              .split(/[\s,]+/)
              .filter(Boolean),
          }),
      ...(useWindow.checked
        ? { stream_window_bytes: Number(window.value) * 1024 }
        : {}),
    },
  });
}

const apiSettings: PolicySection = {
  id: "api-settings",
  group: groups.signatures,
  markup,
  mount,
};
export default apiSettings;
