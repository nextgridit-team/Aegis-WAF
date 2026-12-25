import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { applicationPresets: presets, managed, esc } = c;
  return presets.length
    ? `<div data-application-presets><h4>Application presets</h4>${presets
        .map(
          (preset) =>
            `<label class="check"><input type="checkbox" name="application_preset" value="${esc(preset.id)}" ${(managed.application_presets || []).includes(preset.id) ? "checked" : ""}><span><strong>${esc(preset.name)}</strong> · ${esc(preset.description)}</span></label>`,
        )
        .join(
          "",
        )}<small>Opt-in exclusion presets for known applications, scoped to their editor paths and content arguments. Selections expand to scoped exclusions at compile time and compose with your own exceptions; the excluded rules still apply everywhere else. Presets ship as data with the rule catalogue, so more applications can be added without code changes.</small></div>`
    : "";
}

export function mount() {
  return (f: FormData) => ({
    managed: {
      application_presets: f.getAll("application_preset").length
        ? f.getAll("application_preset").map(String)
        : undefined,
    },
  });
}

const applicationPresets: PolicySection = {
  id: "application-presets",
  group: groups.signatures,
  markup,
  mount,
};
export default applicationPresets;
