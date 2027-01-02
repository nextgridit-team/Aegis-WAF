import { networkAccessMarkup, readNetworkAccess } from "../network-access";
import { privateCountryRefusalWarning } from "../private-country-warning";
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

// The private-address warning follows the form as it is edited: every change
// to the allow entries, Geo mode or unknown location behavior re-evaluates
// whether the policy would refuse private addresses no allow entry covers.
export function finalize(form: HTMLFormElement, context: PolicyFormContext) {
  const target = form.querySelector<HTMLElement>(
    "[data-private-country-warning]",
  );
  if (!target) return;
  const update = () => {
    const warning = privateCountryRefusalWarning(
      readNetworkAccess(new FormData(form)),
      { objects: context.objects, groups: context.addressGroups },
    );
    target.hidden = warning === null;
    target.textContent = warning || "";
  };
  form.addEventListener("input", update);
  form.addEventListener("change", update);
  update();
}

const access: PolicySection = {
  id: "access",
  group: groups.access,
  markup,
  mount,
  finalize,
};
export default access;
