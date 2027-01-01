import { enhanceScale } from "../policy-editor-controls";
import { groups } from "./groups";
import type {
  PolicyFormContext,
  PolicySection,
  WebsocketSettings,
} from "./types";

const defaults: WebsocketSettings = {
  mode: "observe",
  allow: true,
  allowed_origins: [],
  max_message_bytes: 65536,
  max_messages_per_second: 100,
  max_open_per_client: 10,
};

function parseOrigins(value: string) {
  return value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export function markup(c: PolicyFormContext) {
  const saved = c.spec.websocket;
  const v: WebsocketSettings = {
    ...defaults,
    ...(saved || {}),
    mode: saved?.mode || (c.policy ? "off" : "observe"),
    allow: saved?.allow !== false,
    allowed_origins: saved?.allowed_origins || [],
  };
  const number = (name: string, title: string, value: number, max: number) =>
    `<label class="field">${title}<input name="${name}" type="number" min="1" max="${max}" required value="${value}"></label>`;
  return `<details class="advanced"><summary>WebSocket protection</summary><div class="form-grid"><label class="field">WebSocket mode<select name="websocket_mode"><option value="off" ${v.mode === "off" ? "selected" : ""}>Off</option><option value="observe" ${v.mode === "observe" ? "selected" : ""}>Observe</option><option value="block" ${v.mode === "block" ? "selected" : ""}>Block</option></select></label><label class="check"><input name="websocket_allow" type="checkbox" ${v.allow ? "checked" : ""}><span>Allow WebSocket connections</span></label></div><p class="muted">Off keeps today's behavior (existing policies stay Off). Observe records what it would refuse or close; Block enforces. Full WAF bypass skips these controls.</p><label class="field">Allowed origins<textarea name="websocket_origins" rows="3" placeholder="https://app.example.com">${c.esc(v.allowed_origins.join("\n"))}</textarea></label><small>One exact http or https origin per line. Empty allows only the request's own origin; requests without an Origin header (non-browser clients) pass.</small><div class="form-grid" data-websocket-limits>${number("websocket_message_bytes", "Maximum WebSocket message size (bytes)", v.max_message_bytes, 16777216)}${number("websocket_messages_per_second", "WebSocket messages per second", v.max_messages_per_second, 100000)}${number("websocket_open_per_client", "Open WebSocket sockets per client", v.max_open_per_client, 10000)}</div><small>Limits count payload bytes as received on the wire per message, client messages per second in a one-second window, and open sockets per client per policy and replica. Block closes a violating socket with a WebSocket close code, including a message match or inspection failure; Observe records the exceedance and keeps it open. A close summary (duration, counts and reason, never message content) is logged.</small></details>`;
}

export function mount(form: HTMLFormElement, c: PolicyFormContext) {
  const saved = c.spec.websocket;
  const field = (name: string) =>
    form.elements.namedItem(name) as HTMLInputElement;
  const mode = form.elements.namedItem("websocket_mode") as HTMLSelectElement;
  let changed = !c.policy || !!saved;
  const update = () => {
    form.querySelector<HTMLElement>("[data-websocket-limits]")!.hidden =
      mode.value === "off";
  };
  const mark = () => {
    changed = true;
  };
  for (const name of ["websocket_allow", "websocket_origins"]) {
    field(name).addEventListener("input", mark);
    field(name).addEventListener("change", mark);
  }
  mode.addEventListener("change", () => {
    mark();
    update();
  });
  for (const name of [
    "websocket_message_bytes",
    "websocket_messages_per_second",
    "websocket_open_per_client",
  ]) {
    field(name).addEventListener("input", mark);
    field(name).addEventListener("change", mark);
  }
  for (const [name, unit, lo, hi] of [
    [
      "websocket_message_bytes",
      "bytes per message",
      "Smaller messages",
      "Larger messages",
    ],
    [
      "websocket_messages_per_second",
      "messages per second",
      "Slower messages",
      "Faster messages",
    ],
    [
      "websocket_open_per_client",
      "open sockets per client",
      "Fewer sockets",
      "More sockets",
    ],
  ])
    enhanceScale(field(name), { unit, low: lo, high: hi, log: true });
  const origins = field("websocket_origins");
  const validate = () => {
    const count = parseOrigins(origins.value).length;
    origins.setCustomValidity(
      count > 32 ? "List at most 32 allowed origins." : "",
    );
  };
  origins.addEventListener("input", validate);
  update();
  validate();
  return () => ({
    spec: changed
      ? {
          websocket: {
            mode: mode.value,
            allow: field("websocket_allow").checked,
            allowed_origins: parseOrigins(origins.value),
            max_message_bytes: Number(field("websocket_message_bytes").value),
            max_messages_per_second: Number(
              field("websocket_messages_per_second").value,
            ),
            max_open_per_client: Number(
              field("websocket_open_per_client").value,
            ),
          },
        }
      : {},
  });
}

const websocket: PolicySection = {
  id: "websocket",
  group: groups.traffic,
  markup,
  mount,
};
export default websocket;
