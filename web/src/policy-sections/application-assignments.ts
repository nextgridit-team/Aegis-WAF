import { groups } from "./groups";
import { UserError } from "../failure";
import type {
  Assignment,
  PolicyFormContext,
  PolicySection,
  PolicySectionShared,
} from "./types";

export function markup() {
  return `<section id="policy-assignment-section"><p class="muted">Select All other clients for a default-scope policy. An application needs a default scope before adding CIDR policies. Assignments sharing one client scope stack (up to four) and compose at compile time — a second default joins the scope instead of replacing the first; priority orders scopes and stacked members. Assigned policies replace local bot/flood and local-rule activation; client identity, headers and CIDR exceptions stay local.</p><div id="policy-assignments"></div><button type="button" class="secondary compact" data-add-policy-assignment>Add application</button></section>`;
}

export function mount(
  form: HTMLFormElement,
  c: PolicyFormContext,
  shared: PolicySectionShared,
) {
  const { esc } = c;
  const addAssignment = (a?: Assignment) => {
    const sites = c.sites();
    if (!sites.length) {
      c.notice("Create an application before assigning a policy.", true);
      return;
    }
    const assigned = new Set(
      Array.from(
        form.querySelectorAll<HTMLSelectElement>("[data-assignment-site]"),
      ).map((el) => Number(el.value)),
    );
    const first = sites.find((s) => !assigned.has(s.id)) || sites[0];
    form
      .querySelector("#policy-assignments")!
      .insertAdjacentHTML(
        "beforeend",
        `<fieldset class="policy-assignment" data-policy-assignment><legend>Application assignment</legend><label class="field">Application<select data-assignment-site aria-label="Assignment application">${sites.map((site) => `<option value="${site.id}" ${site.id === (a?.site_id || first.id) ? "selected" : ""}>${esc(site.name)}</option>`).join("")}</select></label><label class="field">Client scope<select data-assignment-scope aria-label="Client scope"><option value="default" ${!a?.source_cidrs.length ? "selected" : ""}>All other clients · default</option><option value="cidr" ${a?.source_cidrs.length ? "selected" : ""}>Specific IPs / CIDRs</option></select></label><div data-assignment-specific ${a?.source_cidrs.length ? "" : "hidden"}><label class="field">Client IPs / CIDRs<textarea data-assignment-cidrs class="mono" aria-label="Policy client IPs / CIDRs" rows="2" placeholder="192.168.0.0/16">${esc((a?.source_cidrs || []).join("\n"))}</textarea></label><label class="field">Priority<input data-assignment-priority type="number" min="0" max="9999" value="${a && a.priority < 10000 ? a.priority : 100}"></label><small>Lowest matching priority wins. Defaults always run last.</small></div><button type="button" class="subtle compact" data-remove-policy-assignment>Remove assignment</button></fieldset>`,
      );
    shared.controls.enhanceAssignment(
      form.querySelector<HTMLElement>("[data-policy-assignment]:last-child")!,
    );
    shared.layout.update();
  };
  for (const a of c.policy?.applications || []) addAssignment(a);
  form.addEventListener("click", (e) => {
    const target = (e.target as HTMLElement).closest<HTMLElement>(
      "[data-add-policy-assignment],[data-remove-policy-assignment]",
    );
    if (!target) return;
    if (target.hasAttribute("data-add-policy-assignment")) addAssignment();
    else target.closest("[data-policy-assignment]")!.remove();
  });
  form.addEventListener("change", (e) => {
    const el = e.target as HTMLSelectElement;
    if (el.hasAttribute("data-assignment-scope"))
      el
        .closest("[data-policy-assignment]")!
        .querySelector<HTMLElement>("[data-assignment-specific]")!.hidden =
        el.value !== "cidr";
  });
  return () => ({
    request: {
      applications: Array.from(
        form.querySelectorAll<HTMLElement>("[data-policy-assignment]"),
      ).map((a) => {
        const specific =
          a.querySelector<HTMLSelectElement>("[data-assignment-scope]")!
            .value === "cidr";
        const cidrs = a
          .querySelector<HTMLTextAreaElement>("[data-assignment-cidrs]")!
          .value.split(/[\s,]+/)
          .filter(Boolean);
        if (specific && !cidrs.length)
          throw new UserError(
            "Enter at least one IP or CIDR for a scoped assignment.",
          );
        return {
          site_id: Number(
            a.querySelector<HTMLSelectElement>("[data-assignment-site]")!.value,
          ),
          source_cidrs: specific ? cidrs : [],
          priority: specific
            ? Number(
                a.querySelector<HTMLInputElement>("[data-assignment-priority]")!
                  .value,
              )
            : 10000,
        };
      }),
    },
  });
}

export function finalize(form: HTMLFormElement, c: PolicyFormContext) {
  if (c.assignmentFocus)
    form
      .querySelector("#policy-assignment-section")!
      .scrollIntoView({ block: "start" });
}

const applicationAssignments: PolicySection = {
  id: "application-assignments",
  group: groups.applications,
  markup,
  mount,
  finalize,
};
export default applicationAssignments;
