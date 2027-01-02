// Private-address refusal notices on the Live page (issue #1396): a device on
// the owner's own network was refused by a country rule. The server builds the
// notice, its reason and its remedy; this module renders them and offers the
// one confirmed click that adds the network to the allow entries. Nothing is
// allowed automatically: the dialog says first what allow entries do in that
// policy, and the save is a second explicit choice.
import type { LivePrivateRefusal, LiveSummary } from "./live-types";
import { confirmDialog } from "./confirm-dialog";
import { esc } from "./ui";

function countPhrase(count: number): string {
  return count === 1 ? "1 request" : `${count} requests`;
}

function policyNames(notice: LivePrivateRefusal): string {
  const names = (notice.remedy.policies || []).map(
    (policy) => policy.name || `policy ${policy.id}`,
  );
  return names.join(", ");
}

// privateRefusalNoticesMarkup renders the notices box for one summary. An
// empty answer hides the box.
export function privateRefusalNoticesMarkup(summary: LiveSummary | null): {
  hidden: boolean;
  markup: string;
} {
  const items = summary?.private_refusals?.items || [];
  if (!items.length) return { hidden: true, markup: "" };
  const markup = items
    .map((notice, index) => {
      const where = notice.site_name ? ` to ${esc(notice.site_name)}` : "";
      const name = notice.name ? ` (${esc(notice.name)})` : "";
      const offer =
        notice.remedy.addable && notice.remedy.policies?.length
          ? `<div class="live-acts"><button type="button" class="live-btn" data-allow-network="${index}">Add ${esc(notice.network)} to allow entries</button></div>`
          : "";
      return `<div class="notice warning live-notice" role="status" data-private-refusal="${index}"><div><strong>${esc(countPhrase(notice.count))} from ${esc(notice.network)}${name}${where} refused by a country rule</strong><p>${esc(notice.remedy.text)}</p>${offer}</div></div>`;
    })
    .join("");
  return { hidden: false, markup };
}

// privateRefusalMarkup builds the notice box that follows the verdict.
export function privateRefusalMarkup(summary: LiveSummary | null): string {
  return privateRefusalNoticesMarkup(summary).markup;
}

// allowNetworkBody is the exact request the server expects: the application,
// the network and the policies with the revisions the notice named.
export function allowNetworkBody(notice: LivePrivateRefusal): {
  site_id: number;
  network: string;
  policies: { id: number; revision: number }[];
} {
  return {
    site_id: notice.site_id,
    network: notice.network,
    policies: (notice.remedy.policies || []).map((policy) => ({
      id: policy.id,
      revision: policy.revision,
    })),
  };
}

// allowEffectText says what adding the network to this policy's allow entries
// allows, before anything is saved.
export function allowEffectText(notice: LivePrivateRefusal): string {
  const policies = policyNames(notice);
  if (notice.remedy.allow_scope === "all")
    return `Allow entries in ${policies} bypass every WAF protection (signatures, bot, flood and rate checks); only routing, TLS and logging stay active.`;
  return `Allow entries in ${policies} skip only the country rule; other WAF protections stay active.`;
}

// confirmAllowNetwork asks the operator before the network is added. It
// resolves true only when the operator chose to add it.
export async function confirmAllowNetwork(
  notice: LivePrivateRefusal,
): Promise<boolean> {
  const site = notice.site_name ? ` for ${esc(notice.site_name)}` : "";
  return confirmDialog({
    title: `Add ${notice.network} to the allow entries?`,
    body: `<p>Devices on <strong>${esc(notice.network)}</strong>${site} would then pass the country rule.</p><p>${esc(allowEffectText(notice))}</p>`,
    action: "Add to allow entries",
    tone: "primary",
  });
}
