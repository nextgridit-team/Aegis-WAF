import { checkField, numberField } from "./fields";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { spec } = c;
  return `${checkField("flood_enabled", "Enable HTTP flood protection", spec.flood_enabled)}<div class="form-grid">${numberField("requests_per_second", "Requests / second per client", spec.requests_per_second, 100000)}${numberField("burst", "Client burst allowance", spec.burst, 1000000)}${numberField("site_requests_per_second", "Requests / second per application", spec.site_requests_per_second, 1000000)}${numberField("site_burst", "Application burst allowance", spec.site_burst, 2000000)}</div><small>Budgets are per application and selected policy; Local mode is per replica, while Redis/Dragonfly mode is shared. Internal-policy traffic does not consume External-policy budgets.</small>`;
}

export function mount() {
  return (f: FormData) => ({
    spec: {
      flood_enabled: f.has("flood_enabled"),
      requests_per_second: Number(f.get("requests_per_second")),
      burst: Number(f.get("burst")),
      site_requests_per_second: Number(f.get("site_requests_per_second")),
      site_burst: Number(f.get("site_burst")),
    },
  });
}

const floodProtection: PolicySection = {
  id: "flood-protection",
  group: groups.traffic,
  markup,
  mount,
};
export default floodProtection;
