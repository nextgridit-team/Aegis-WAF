import { networkAccessMarkup, readNetworkAccess } from "../network-access";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  return networkAccessMarkup(c.spec.network_access, c.esc, {
    objects: c.objects,
    groups: c.addressGroups,
  });
}

export function mount() {
  return (f: FormData) => ({
    spec: { network_access: readNetworkAccess(f) },
  });
}

const access: PolicySection = {
  id: "access",
  group: groups.access,
  markup,
  mount,
};
export default access;
