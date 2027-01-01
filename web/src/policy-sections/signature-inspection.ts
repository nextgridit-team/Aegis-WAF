import { numberField } from "./fields";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { managed } = c;
  const bodyKib = managed.body_limit_bytes / 1024;
  return `<details class="advanced policy-options-panel" data-policy-inspection><summary><span>Body and response inspection</span><small>Request ${bodyKib} KiB · responses ${managed.response_mode}</small></summary>${numberField("signature_body_kib", "Inspected body limit (KiB)", bodyKib, 1024)}${numberField("signature_argument_limit", "Inspected argument limit (values)", managed.argument_limit || 1000, 10000)}<label class="field">Oversized request action<select name="signature_body_action" aria-label="Oversized request action"><option value="reject" ${managed.body_limit_action === "reject" ? "selected" : ""}>Reject · 413 in Block mode</option><option value="process_partial" ${managed.body_limit_action === "process_partial" ? "selected" : ""}>Inspect prefix and forward full body</option></select></label><small>Prefix inspection leaves the remaining upload uninspected. Matching signatures or invalid structured bodies can still be rejected. Observe always forwards oversized bodies with incomplete-inspection metadata.</small><h4>Response inspection</h4><label class="field">Response inspection mode<select name="signature_response_mode" aria-label="Response inspection mode">${["off", "observe", "block"].map((mode) => `<option value="${mode}" ${managed.response_mode === mode ? "selected" : ""}>${mode === "off" ? "Off · stream responses" : mode === "observe" ? "Observe · record matches and allow" : "Block · enforce response checks"}</option>`).join("")}</select></label>${numberField("signature_outbound_threshold", "CRS outbound anomaly threshold", managed.outbound_threshold, 100)}${numberField("signature_response_body_kib", "Response inspection limit (KiB)", managed.response_body_limit_bytes / 1024, 1024)}<label class="field">Oversized response action<select name="signature_response_action" aria-label="Oversized response action"><option value="reject" ${managed.response_body_limit_action === "reject" ? "selected" : ""}>Reject · 502 in response Block mode</option><option value="process_partial" ${managed.response_body_limit_action === "process_partial" ? "selected" : ""}>Inspect prefix and forward full response</option></select></label><small>Web profiles buffer eligible text up to this limit before forwarding, with a 5-second read deadline. SSE/streaming profiles inspect bounded windows after delivery and can stop future output; sent bytes cannot be recalled. WebSocket client text messages are inspected in Observe and blocked on a match in Block; binary WebSocket messages, binary gRPC and unsupported types are not body-inspected. Response Block is capped by policy and signature Observe. Response inspection is off by default.</small></details>`;
}

export function mount(form: HTMLFormElement) {
  const update = () => {
    const inspection = form.querySelector<HTMLElement>(
      "[data-policy-inspection]",
    )!;
    inspection.querySelector("summary small")!.textContent =
      `Request ${(form.elements.namedItem("signature_body_kib") as HTMLInputElement).value} KiB · responses ${(form.elements.namedItem("signature_response_mode") as HTMLSelectElement).value}`;
  };
  form.addEventListener("input", update);
  form.addEventListener("change", update);
  update();
  return (f: FormData) => ({
    managed: {
      body_limit_bytes: Number(f.get("signature_body_kib")) * 1024,
      body_limit_action: String(f.get("signature_body_action")),
      argument_limit: Number(f.get("signature_argument_limit")),
      response_mode: String(f.get("signature_response_mode")),
      response_body_limit_bytes:
        Number(f.get("signature_response_body_kib")) * 1024,
      response_body_limit_action: String(f.get("signature_response_action")),
      outbound_threshold: Number(f.get("signature_outbound_threshold")),
    },
  });
}

const signatureInspection: PolicySection = {
  id: "signature-inspection",
  group: groups.signatures,
  markup,
  mount,
};
export default signatureInspection;
