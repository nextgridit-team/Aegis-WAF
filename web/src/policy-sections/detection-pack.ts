import { checkField } from "./fields";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  return (
    checkField(
      "signature_detection_pack",
      "Enable the Aegis detection pack (NoSQL operators, LDAP filters, mail commands, template and modern XSS variants)",
      c.managed.detection_pack || false,
    ) +
    "<small>The detection pack ships inside the community rule feed and scores through the CRS anomaly engine: matches raise the inbound anomaly score and your mode and threshold keep deciding. Excluded rule IDs and scoped exclusions accept its 600000–609999 rule IDs.</small>"
  );
}

export function mount() {
  return (f: FormData) => ({
    managed: f.has("signature_detection_pack") ? { detection_pack: true } : {},
  });
}

const detectionPack: PolicySection = {
  id: "detection-pack",
  group: groups.signatures,
  markup,
  mount,
};
export default detectionPack;
