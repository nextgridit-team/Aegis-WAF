import type { PolicyGroup } from "./types";

export const groups: Record<string, PolicyGroup> = {
  basics: {
    id: "basics",
    title: "Policy basics",
    description: "Name the policy and decide how it handles matching traffic.",
  },
  signatures: {
    id: "signatures",
    title: "Signature protection",
    description:
      "Choose a detection set and its sensitivity. Start in Observe while tuning.",
  },
  traffic: {
    id: "traffic",
    title: "Bot & flood protection",
    description:
      "Control request volume and challenge suspicious browser traffic.",
  },
  access: {
    id: "access",
    title: "Access & location",
    description:
      "Use trusted address objects, client ranges and country restrictions.",
  },
  rules: {
    id: "rules",
    title: "Targeted rules",
    description:
      "Choose community mitigations and optional application-specific rule groups.",
  },
  applications: {
    id: "applications",
    title: "Application assignments",
    description:
      "Choose where this policy runs and which clients it applies to.",
  },
};
