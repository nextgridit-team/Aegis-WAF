import { mountPolicyEndpointRates } from "../policy-endpoint-rates-editor";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { esc, spec } = c;
  return `<label class="field">Endpoint rate overrides (JSON)<textarea name="endpoint_rates" class="mono" aria-label="Endpoint rate overrides (JSON)" rows="5">${esc(JSON.stringify(spec.endpoint_rates || [], null, 2))}</textarea></label><small>Example: [{"path_pattern":"/login","match":"prefix","requests_per_second":1,"burst":1,"scope":"per-client"}]. First matching pattern wins; overrides apply underneath the client and application budgets. Maximum 32 entries.</small>`;
}

export function mount(form: HTMLFormElement, c: PolicyFormContext) {
  mountPolicyEndpointRates(form, { esc: c.esc });
  return (f: FormData) => ({
    spec: {
      endpoint_rates: JSON.parse(String(f.get("endpoint_rates") || "[]")),
    },
  });
}

const endpointRates: PolicySection = {
  id: "endpoint-rates",
  group: groups.traffic,
  markup,
  mount,
};
export default endpointRates;
