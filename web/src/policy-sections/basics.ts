import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { esc, spec } = c;
  return `<label class="field">Policy name<input name="name" required maxlength="120" value="${esc(spec.name)}" placeholder="External traffic"></label><label class="field">Description<textarea name="description" aria-label="Policy description" maxlength="2000" rows="2">${esc(spec.description)}</textarea></label><label class="field" for="policy-mode">Policy mode</label><select id="policy-mode" name="mode">${["off", "observe", "block"].map((mode) => `<option value="${mode}" ${spec.mode === mode ? "selected" : ""}>${mode === "off" ? "Off" : mode === "observe" ? "Observe · evaluate and allow" : "Block · enforce protection"}</option>`).join("")}</select>`;
}

export function mount() {
  return (f: FormData) => ({
    spec: {
      name: f.get("name"),
      description: f.get("description"),
      mode: f.get("mode"),
    },
  });
}

const basics: PolicySection = {
  id: "basics",
  group: groups.basics,
  markup,
  mount,
};
export default basics;
