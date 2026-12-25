import { communityMarkup, mountCommunity } from "../policy-community";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  return (
    communityMarkup(c.catalogue, c.community, c.esc) +
    `<small data-community-capacity>Community catalogue: ${c.capacity.community_rules.stored} of ${c.capacity.community_rules.limit} rules stored across ${c.capacity.community_rules.sources} source${c.capacity.community_rules.sources === 1 ? "" : "s"}, per-source cap ${c.capacity.community_rules.per_source_limit}. Growth past the budget is refused and the previous catalogue stays applied.</small>`
  );
}

export function mount(form: HTMLFormElement, c: PolicyFormContext) {
  const readCommunity = mountCommunity(form, c.catalogue);
  return (f: FormData) => {
    const community_mitigations = readCommunity();
    return {
      spec: { community_mitigations },
      request: {
        refresh_rule_ids: f.has("community_refresh")
          ? community_mitigations.rule_ids
          : [],
      },
    };
  };
}

const community: PolicySection = {
  id: "community",
  group: groups.rules,
  markup,
  mount,
};
export default community;
