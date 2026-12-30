import { mountPolicyDeception } from "../policy-deception-editor";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { esc, spec } = c;
  return `<label class="field">Deception traps (JSON)<textarea name="deception" class="mono" aria-label="Deception traps (JSON)" rows="5">${esc(JSON.stringify(spec.deception || { traps: [] }, null, 2))}</textarea></label><small>Example: {"traps":[{"path_pattern":"/.env"}]}. Decoy routes the gateway answers itself; every hit scores the trap_path client-risk signal. Maximum 32 traps, and a decoy route never forwards upstream. hidden_link changes pages on the chosen routes, and honeypot_field changes forms there.</small>`;
}

export function mount(form: HTMLFormElement, c: PolicyFormContext) {
  mountPolicyDeception(form, { esc: c.esc });
  return (f: FormData) => ({
    spec: {
      deception: JSON.parse(String(f.get("deception") || "null")),
    },
  });
}

const deception: PolicySection = {
  id: "deception",
  group: groups.traffic,
  markup,
  mount,
};
export default deception;
