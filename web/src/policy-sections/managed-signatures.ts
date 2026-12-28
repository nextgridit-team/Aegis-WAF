import { inlineCopy, logFailure, UserError } from "../failure";
import {
  clearSignatureBrowser,
  mountSignatureBrowser,
} from "../signature-browser";
import type { SignatureSet } from "../signature-sets";
import { mib } from "./fields";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { capacity, esc, managed, sets } = c;
  return `<p class="muted">Choose a loaded set for request signatures and optional response inspection. Browse the list to inspect descriptions and choose individual exclusions.</p><small data-policy-capacity>Managed-signature engines: ${capacity.distinct} distinct configuration${capacity.distinct === 1 ? "" : "s"} (~${mib(capacity.estimated_bytes)} MiB estimated of ${mib(capacity.memory_budget)} MiB budget), ${capacity.engines} resident, ${capacity.evictions} eviction${capacity.evictions === 1 ? "" : "s"}, ${capacity.recompiles} recompile${capacity.recompiles === 1 ? "" : "s"} on this replica. Policies differing only in mode, thresholds, exclusions, methods or content types share one engine, and stacked scopes compile their merged combination; compile-relevant differences compile a separate engine per replica and evict least-recently-used inside the memory budget.</small><label class="field" for="policy-signature-mode">Signature mode</label><select id="policy-signature-mode" name="signature_mode" ${sets.length ? "" : "disabled"}>${["off", "observe", "block"].map((mode) => `<option value="${mode}" ${managed.mode === mode ? "selected" : ""}>${mode === "off" ? "Off" : mode === "observe" ? "Observe · log matches and allow" : "Block · enforce signatures"}</option>`).join("")}</select><label class="field" for="policy-signature-set">Signature set</label><select id="policy-signature-set" name="signature_set"><option value="">Select a loaded set</option>${sets.map((set) => `<option value="${esc(set.id)}" ${managed.set_id === set.id ? "selected" : ""}>${esc(set.name)} ${esc(set.version)}${set.curation ? " · curated" : ""}</option>`).join("")}</select>${!sets.length ? '<button type="button" class="secondary compact" data-policy-load-signatures>Load bundled OWASP CRS</button>' : ""}<small>Policy Off disables signatures; policy Observe caps enforcement at Observe. Start with Observe and review false positives before blocking.</small><p data-curated-threshold-warning hidden class="info-panel"></p>`;
}

export function browseMarkup() {
  return '<button type="button" class="secondary compact" data-policy-browse-signatures>Browse signatures and exclusions</button><div data-policy-signature-browser hidden></div>';
}

export function mount(form: HTMLFormElement, c: PolicyFormContext) {
  const { api, esc } = c;
  const modeSelect = form.elements.namedItem(
    "signature_mode",
  ) as HTMLSelectElement;
  const setSelect = form.elements.namedItem(
    "signature_set",
  ) as HTMLSelectElement;
  const updateRequired = () => {
    setSelect.required = modeSelect.value !== "off";
  };
  modeSelect.addEventListener("change", updateRequired);
  updateRequired();
  const updateCurationWarning = () => {
    const selected = c.sets.find((set) => set.id === setSelect.value);
    const warning = form.querySelector<HTMLElement>(
      "[data-curated-threshold-warning]",
    )!;
    warning.hidden = !selected?.curation;
    if (selected?.curation)
      warning.textContent = `Curated set: ${selected.curation.selected_rule_ids.length} detection rules. Sparse selections may not reach thresholds calibrated for the full CRS bundle. Consider lower thresholds in Observe and validate legitimate traffic.`;
  };
  setSelect.addEventListener("change", updateCurationWarning);
  updateCurationWarning();
  form
    .querySelector<HTMLButtonElement>("[data-policy-load-signatures]")
    ?.addEventListener("click", async (e) => {
      const button = e.currentTarget as HTMLButtonElement;
      button.disabled = true;
      try {
        const available = await api<{ set: SignatureSet }[]>(
          "/signature-sets/catalogue",
        );
        if (!available.length)
          throw new UserError("No bundled signature sets available");
        const loaded = await api<SignatureSet>("/signature-sets", "POST", {
          id: available[0].set.id,
        });
        c.sets.push(loaded);
        setSelect.add(
          new Option(loaded.name + " " + loaded.version, loaded.id),
        );
        setSelect.value = loaded.id;
        modeSelect.disabled = false;
        modeSelect.value = "observe";
        modeSelect.dispatchEvent(new Event("change", { bubbles: true }));
        setSelect.dispatchEvent(new Event("change", { bubbles: true }));
        updateRequired();
        button.textContent = "Signature set loaded";
        updateBrowse();
      } catch (error) {
        logFailure("Signature set load", error);
        button.disabled = false;
        c.notice(inlineCopy(error, "Could not load signature set"), true);
      }
    });
  const browser = form.querySelector<HTMLElement>(
    "[data-policy-signature-browser]",
  )!;
  const browseButton = form.querySelector<HTMLButtonElement>(
    "[data-policy-browse-signatures]",
  )!;
  let browserSet = "";
  const updateBrowse = () => {
    browseButton.disabled = !setSelect.value;
  };
  updateBrowse();
  setSelect.addEventListener("change", () => {
    browser.hidden = true;
    clearSignatureBrowser(browser);
    browserSet = "";
    updateBrowse();
  });
  browseButton.addEventListener("click", async () => {
    if (!setSelect.value) return;
    browseButton.disabled = true;
    try {
      browser.hidden = false;
      if (browserSet !== setSelect.value) {
        const selectedSet = setSelect.value;
        await mountSignatureBrowser(browser, selectedSet, {
          api,
          esc,
          exclusions: form.elements.namedItem(
            "signature_exclusions",
          ) as HTMLInputElement,
        });
        if (selectedSet === setSelect.value) browserSet = selectedSet;
      }
      browser.scrollIntoView({ block: "nearest" });
    } catch (error) {
      logFailure("Signature browser", error);
      c.notice(inlineCopy(error, "Could not load signatures"), true);
    } finally {
      updateBrowse();
    }
  });
  return (f: FormData) => ({
    managed: {
      set_id: String(f.get("signature_set") || ""),
      mode: String(f.get("signature_mode") || "off"),
    },
  });
}

const managedSignatures: PolicySection = {
  id: "managed-signatures",
  group: groups.signatures,
  markup,
  mount,
};
export default managedSignatures;
