import { mountPolicyControls } from "../policy-editor-controls";
import { upgradeFields } from "../field-layout";
import { mountPolicyLayout } from "../policy-editor-layout";
import { mountPolicyPickers } from "../policy-editor-pickers";
import type {
  PolicyFormContext,
  PolicyFormRead,
  PolicySection,
  PolicySectionRead,
} from "./types";

type MergedSection = {
  id: string;
  title: string;
  description: string;
  nodes: Node[];
};

export function mountPolicyForm(
  form: HTMLFormElement,
  sections: PolicySection[],
  context: PolicyFormContext,
) {
  const merged: MergedSection[] = [];
  for (const section of sections) {
    const template = document.createElement("template");
    template.innerHTML = section.markup(context);
    upgradeFields(template.content);
    const nodes = Array.from(template.content.childNodes);
    const existing = merged.find((entry) => entry.id === section.group.id);
    if (existing) existing.nodes.push(...nodes);
    else merged.push({ ...section.group, nodes });
  }
  const layout = mountPolicyLayout(form, merged);
  const controls = mountPolicyControls(form);
  const pickers = mountPolicyPickers(form);
  const shared = { layout, controls, pickers };
  const readers: PolicySectionRead[] = [];
  for (const section of sections) {
    const reader = section.mount(form, context, shared);
    if (reader) readers.push(reader);
  }
  for (const section of [...sections].reverse())
    section.finalize?.(form, context);
  const read = (data: FormData): PolicyFormRead => {
    const spec: Record<string, unknown> = {};
    const managed: Record<string, unknown> = {};
    const request: Record<string, unknown> = {};
    for (const reader of readers) {
      const part = reader(data);
      if (part.spec) Object.assign(spec, part.spec);
      if (part.managed) Object.assign(managed, part.managed);
      if (part.request) Object.assign(request, part.request);
    }
    spec.managed_signatures = managed;
    return { spec, managed, request };
  };
  return { layout, read };
}
