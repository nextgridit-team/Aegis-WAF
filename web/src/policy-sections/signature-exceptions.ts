import { mountPolicyExceptions } from "../policy-exceptions-editor";
import { browseMarkup } from "./managed-signatures";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { esc, managed } = c;
  const initial = `${(managed.scoped_exclusions || []).length} scoped · ${managed.excluded_rule_ids.length} global exclusions`;
  return `<details class="advanced policy-options-panel" data-policy-exceptions><summary><span>Signature exceptions</span><small>${initial}</small></summary>${browseMarkup()}<label class="field">Excluded CRS rule IDs<input name="signature_exclusions" value="${esc(managed.excluded_rule_ids.join(", "))}" placeholder="942100, 941100"></label><small>Use IDs from observed matches for targeted policy exclusions. This does not disable your custom signature groups.</small><label class="field">Scoped signature exclusions (JSON)<textarea name="signature_scoped_exclusions" class="mono" aria-label="Scoped signature exclusions (JSON)" rows="5">${esc(JSON.stringify(managed.scoped_exclusions || [], null, 2))}</textarea></label><small>Example: [{"rule_ids":[942100],"path_prefix":"/search","parameters":["q"]}]. Optional client_cidrs narrow by verified client IP. Path and client scopes combine; parameters exclude only that argument for those rules. Maximum 32 entries.</small><label class="field" for="signature-declarations">Field declarations</label><select id="signature-declarations" name="signature_declarations"><option value="on" ${managed.declarations !== "off" ? "selected" : ""}>Honour · apply the fields each application declares</option><option value="off" ${managed.declarations === "off" ? "selected" : ""}>Off · ignore application field declarations</option></select><label class="field">Declaration content types<input name="signature_declaration_content_types" value="${esc((managed.declaration_content_types || []).join(", "))}" placeholder="rich-text, shell, sql, code, markdown"></label><small>Applications declare which form, query and JSON fields carry rich text, markdown, shell commands, SQL or source code (managed on each application page). Each content type sets aside only its fixed rule families; every other rule still counts and waived hits stay logged. Content types lists the honoured types; leave empty to honour all five.</small></details>`;
}

export function mount(form: HTMLFormElement, c: PolicyFormContext) {
  const update = () => {
    let count = 0;
    try {
      const parsed = JSON.parse(
        (
          form.elements.namedItem(
            "signature_scoped_exclusions",
          ) as HTMLTextAreaElement
        ).value || "[]",
      );
      if (Array.isArray(parsed)) count = parsed.length;
    } catch {
      count = -1;
    }
    const exceptions = form.querySelector<HTMLElement>(
      "[data-policy-exceptions]",
    )!;
    exceptions.querySelector("summary small")!.textContent =
      count < 0
        ? "Check exception JSON"
        : `${count} scoped · ${
            String(
              (
                form.elements.namedItem(
                  "signature_exclusions",
                ) as HTMLInputElement
              ).value,
            )
              .split(/[\s,]+/)
              .filter(Boolean).length
          } global exclusions`;
  };
  form.addEventListener("input", update);
  form.addEventListener("change", update);
  update();
  mountPolicyExceptions(form, { api: c.api, esc: c.esc });
  return (f: FormData) => {
    const declarationContentTypes = String(
      f.get("signature_declaration_content_types") || "",
    )
      .split(/[\s,]+/)
      .filter(Boolean);
    return {
      managed: {
        scoped_exclusions: JSON.parse(
          String(f.get("signature_scoped_exclusions") || "[]"),
        ),
        declaration_content_types: declarationContentTypes.length
          ? declarationContentTypes
          : undefined,
        excluded_rule_ids: String(f.get("signature_exclusions") || "")
          .split(/[\s,]+/)
          .filter(Boolean)
          .map(Number),
        declarations:
          String(f.get("signature_declarations") || "on") === "off"
            ? "off"
            : undefined,
      },
    };
  };
}

export function finalize(form: HTMLFormElement, c: PolicyFormContext) {
  const draft = c.exceptionDraft;
  const p = c.policy;
  if (!draft || !p) return;
  const panel = form.querySelector<HTMLDetailsElement>(
    "[data-policy-exceptions]",
  )!;
  panel.open = true;
  const draftNotice = document.createElement("p");
  draftNotice.className = "notice";
  draftNotice.textContent = `Unsaved exception for rule #${draft.ruleID} from request #${draft.requestID}. Choose a path, parameter or client range before saving. This edits the current policy (v${p.revision}), shared by ${new Set(p.applications.map((a) => a.site_id)).size} applications. Review the scope and all assignments; no change has been applied.`;
  panel.prepend(draftNotice);
  form
    .querySelector<HTMLButtonElement>('[data-policy-jump="signatures"]')
    ?.click();
  panel
    .querySelector<HTMLInputElement>(
      ".policy-exception-row:last-child [data-exception-path]",
    )
    ?.focus();
}

const signatureExceptions: PolicySection = {
  id: "signature-exceptions",
  group: groups.signatures,
  markup,
  mount,
  finalize,
};
export default signatureExceptions;
