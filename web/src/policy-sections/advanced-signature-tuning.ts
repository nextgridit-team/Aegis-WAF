import { numberField } from "./fields";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { managed } = c;
  return `<details class="advanced"><summary>Advanced signature tuning</summary><label class="field" for="signature-paranoia">CRS paranoia level</label><select id="signature-paranoia" name="signature_paranoia">${[1, 2, 3, 4].map((level) => `<option value="${level}" ${managed.paranoia_level === level ? "selected" : ""}>${level}${level === 1 ? " · baseline" : " · stricter"}</option>`).join("")}</select>${numberField("signature_threshold", "CRS inbound anomaly threshold", managed.inbound_threshold, 100)}</details>`;
}

export function mount() {
  return (f: FormData) => ({
    managed: {
      paranoia_level: Number(f.get("signature_paranoia")),
      inbound_threshold: Number(f.get("signature_threshold")),
    },
  });
}

const advancedSignatureTuning: PolicySection = {
  id: "advanced-signature-tuning",
  group: groups.signatures,
  markup,
  mount,
};
export default advancedSignatureTuning;
