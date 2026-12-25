import { clientRiskMarkup, readClientRisk } from "../policy-client-risk";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  return clientRiskMarkup(c.spec.client_risk);
}

export function mount() {
  return (f: FormData) => ({
    spec: { client_risk: readClientRisk(f) },
  });
}

const clientRisk: PolicySection = {
  id: "client-risk",
  group: groups.traffic,
  markup,
  mount,
};
export default clientRisk;
