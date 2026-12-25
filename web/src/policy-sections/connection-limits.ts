import { enhanceScale } from "../policy-editor-controls";
import { groups } from "./groups";
import type {
  ConnectionLimits,
  PolicyFormContext,
  PolicySection,
} from "./types";

const defaults: ConnectionLimits = {
  enabled: false,
  max_concurrent: 100,
  max_per_client: 10,
  max_duration_seconds: 900,
  idle_timeout_seconds: 60,
};

export function markup(c: PolicyFormContext) {
  const v = { ...defaults, ...c.spec.connection_limits };
  const number = (name: string, title: string, value: number, max: number) =>
    `<label class="field">${title}<input name="${name}" type="number" min="1" max="${max}" required value="${value}"></label>`;
  return `<details class="advanced"><summary>Connection and stream limits</summary><label class="check"><input name="connection_limits_enabled" type="checkbox" ${v.enabled ? "checked" : ""}><span>Enable connection and stream limits</span></label><p class="muted">Per application, selected policy and replica, including when rate counters use Redis. Block enforces; Observe records exceedances; Off pauses these controls. Full WAF bypass skips them.</p><div class="form-grid" data-connection-limits>${number("connection_max", "Concurrent requests per application", v.max_concurrent, 10000)}${number("connection_client_max", "Concurrent requests per client", v.max_per_client, 10000)}${number("connection_duration", "Maximum request duration (seconds)", v.max_duration_seconds, 86400)}${number("connection_idle", "Upstream idle timeout (seconds)", v.idle_timeout_seconds, 3600)}</div><small>Counts include long-lived SSE requests and other admitted upstream requests. Rejected requests get 429. Duration/idle failures before response headers get 504; after streaming starts the connection can end with its original status. Client caps use resolved IPs, so shared public IPs share a budget. WebSocket frame activity is not idle-inspected; the maximum duration still applies.</small></details>`;
}

export function mount(form: HTMLFormElement, c: PolicyFormContext) {
  const saved = c.spec.connection_limits;
  const field = (name: string) =>
    form.elements.namedItem(name) as HTMLInputElement;
  const enabled = field("connection_limits_enabled");
  let changedLimits = !!saved;
  const update = () => {
    form.querySelector<HTMLElement>("[data-connection-limits]")!.hidden =
      !enabled.checked;
  };
  enabled.addEventListener("change", () => {
    changedLimits = true;
    update();
  });
  const validate = () => {
    const max = field("connection_max"),
      client = field("connection_client_max");
    client.setCustomValidity(
      Number(client.value) > Number(max.value)
        ? "The client cap cannot exceed the application cap."
        : "",
    );
  };
  for (const name of [
    "connection_max",
    "connection_client_max",
    "connection_duration",
    "connection_idle",
  ])
    field(name).addEventListener("input", () => {
      changedLimits = true;
      validate();
    });
  for (const [name, unit, lo, hi] of [
    [
      "connection_max",
      "concurrent requests",
      "Fewer connections",
      "More connections",
    ],
    [
      "connection_client_max",
      "concurrent requests per client",
      "Fewer connections",
      "More connections",
    ],
    ["connection_duration", "seconds", "Shorter requests", "Longer requests"],
    [
      "connection_idle",
      "seconds without progress",
      "Shorter idle period",
      "Longer idle period",
    ],
  ])
    enhanceScale(field(name), {
      unit,
      low: lo,
      high: hi,
      log: name.startsWith("connection_"),
    });
  update();
  validate();
  return () => ({
    spec: changedLimits
      ? {
          connection_limits: {
            enabled: enabled.checked,
            max_concurrent: Number(field("connection_max").value),
            max_per_client: Number(field("connection_client_max").value),
            max_duration_seconds: Number(field("connection_duration").value),
            idle_timeout_seconds: Number(field("connection_idle").value),
          },
        }
      : {},
  });
}

const connectionLimits: PolicySection = {
  id: "connection-limits",
  group: groups.traffic,
  markup,
  mount,
};
export default connectionLimits;
