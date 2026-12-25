import { checkField } from "./fields";
import { groups } from "./groups";
import type {
  Group,
  PolicyFormContext,
  PolicySection,
  PolicySectionShared,
  Rule,
} from "./types";

export function markup(c: PolicyFormContext) {
  const { policy } = c;
  return `<h3>Rule groups</h3><div id="policy-groups"></div><button type="button" class="secondary compact" data-add-policy-group>Add rule group</button>${policy ? checkField("refresh_rules", "Refresh selected rule snapshots from the library", false) : ""}<small>Groups contain frozen copies of selected signatures. Library edits and feed syncs do not change a published policy until you explicitly refresh and save.</small>`;
}

export function mount(
  form: HTMLFormElement,
  c: PolicyFormContext,
  shared: PolicySectionShared,
) {
  const { esc, rules } = c;
  const addGroup = (g?: Group) => {
    const all: Rule[] = [...rules];
    for (const old of g?.rules || [])
      if (!all.some((r) => r.id === old.rule_id))
        all.push({ id: old.rule_id, spec: old.spec });
    const selected = new Set((g?.rules || []).map((r) => r.rule_id));
    form
      .querySelector("#policy-groups")!
      .insertAdjacentHTML(
        "beforeend",
        `<fieldset class="policy-group" data-policy-group><legend>Rule group</legend><label class="field">Group name<input data-group-name required maxlength="120" value="${esc(g?.name || "Baseline")}"></label><label class="field">Path prefix<input data-group-path maxlength="1024" value="${esc(g?.path_prefix || "")}" placeholder="/api/ (empty means all paths)"></label><label class="field">Methods<input data-group-methods value="${esc((g?.methods || []).join(", "))}" placeholder="GET, POST (empty means all methods)"></label><div class="policy-rule-picker" role="group" aria-label="Group signatures">${all.length ? all.map((rule) => `<label class="check"><input type="checkbox" data-group-rule value="${rule.id}" ${selected.has(rule.id) ? "checked" : ""}><span>${esc(rule.spec.name)} <small>#${rule.id}${rule.pack ? ` · ${esc(rule.pack)} · available r${rule.revision}${g?.rules.find((old) => old.rule_id === rule.id)?.feed ? ` · pinned r${g.rules.find((old) => old.rule_id === rule.id)!.feed!.revision}` : ""}` : ""}</small></span></label>`).join("") : '<p class="muted">Create or import signatures in Rules first.</p>'}</div><button type="button" class="subtle compact" data-remove-policy-group>Remove group</button></fieldset>`,
      );
    shared.pickers.enhanceGroup(
      form.querySelector<HTMLElement>("[data-policy-group]:last-child")!,
    );
  };
  for (const group of c.spec.groups) addGroup(group);
  form.addEventListener("click", (e) => {
    const target = (e.target as HTMLElement).closest<HTMLElement>(
      "[data-add-policy-group],[data-remove-policy-group]",
    );
    if (!target) return;
    if (target.hasAttribute("data-add-policy-group")) {
      if (form.querySelectorAll("[data-policy-group]").length < 10) addGroup();
    } else target.closest("[data-policy-group]")!.remove();
  });
  return (f: FormData) => ({
    spec: {
      groups: Array.from(
        form.querySelectorAll<HTMLElement>("[data-policy-group]"),
      ).map((g) => ({
        name: g.querySelector<HTMLInputElement>("[data-group-name]")!.value,
        path_prefix:
          g.querySelector<HTMLInputElement>("[data-group-path]")!.value,
        methods: g
          .querySelector<HTMLInputElement>("[data-group-methods]")!
          .value.split(/[\s,]+/)
          .filter(Boolean),
        rule_ids: Array.from(
          g.querySelectorAll<HTMLInputElement>("[data-group-rule]:checked"),
        ).map((el) => Number(el.value)),
      })),
    },
    request: { refresh_rules: f.has("refresh_rules") },
  });
}

const ruleGroups: PolicySection = {
  id: "rule-groups",
  group: groups.rules,
  markup,
  mount,
};
export default ruleGroups;
