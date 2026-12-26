// Status first: the plain-language verdict, incident shortcuts and the four
// live figures. Every word and number comes from the server summary.
import type { LiveSummary } from "./live-types";
import { n0, clock } from "./live-format";
import { quoteAttr, swapHtml } from "./live-dom";
import { esc } from "./ui";

const QUIET_ICON =
  "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 12l2 2 4-4";
const ATTACK_ICON =
  "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M12 8v4.5M12 15.5v.2";

export type VerdictOptions = {
  paused: boolean;
  waiting: number;
  analyst: boolean;
  at: string;
  window: LiveSummary;
};

export function updateVerdict(
  root: HTMLElement,
  minute: LiveSummary,
  options: VerdictOptions,
): void {
  const state = minute.status.state || "quiet";
  root.className = "live-verdict " + state;
  const icon = root.querySelector<SVGPathElement>("#live-vi");
  if (icon) icon.setAttribute("d", state === "quiet" ? QUIET_ICON : ATTACK_ICON);
  const heading = root.querySelector<HTMLElement>("#live-vh");
  const headline = minute.status.headline || "All quiet";
  if (heading && heading.textContent !== headline)
    heading.textContent = headline;
  const message = root.querySelector<HTMLElement>("#live-vp");
  if (message && message.textContent !== minute.status.message)
    message.textContent = minute.status.message;
  const advice = root.querySelector<HTMLElement>("#live-vd");
  const adviceText = minute.status.advice?.text || "";
  if (advice && advice.textContent !== adviceText)
    advice.textContent = adviceText;
  const incidents = minute.incidents.items;
  const acts: string[] = incidents.map((incident, index) => {
    const label = `${incident.lan ? "Blocked device on your network" : incident.kind_name}, ${n0(incident.per_minute)}`;
    return `<button type="button" class="live-btn" id="live-incident-${index}" data-incident-kind="${quoteAttr(incident.kind)}" data-incident-lan="${incident.lan ? "1" : ""}" aria-label="Filter to ${quoteAttr(incident.kind_name)}">${esc(label)}</button>`;
  });
  if (options.analyst && state !== "quiet")
    acts.push(
      '<button type="button" class="live-btn pro" id="live-copy-summary">Copy summary</button>',
    );
  swapHtml(
    root.querySelector<HTMLElement>("#live-va")!,
    acts.join(""),
  );
  const totals = minute.totals;
  const blocked = totals.blocked;
  const requests = totals.requests;
  // The application list renders the selected window with each application's
  // last-minute status, so its figure counts the same rows.
  const windowApps = options.window.applications;
  const statuses = new Map(
    minute.applications.items.map((app) => [app.site_id, app.status]),
  );
  const check = windowApps.items.filter((app) => {
    const status = statuses.get(app.site_id) || app.status;
    return status !== "normal" && status !== "disabled";
  });
  const badNames = check
    .filter((app) => app.site_id !== 0)
    .map((app) => app.name);
  const known = windowApps.items.length + windowApps.idle.length;
  const figures: [string, string, string][] = [
    [
      "Requests a minute",
      n0(requests),
      options.paused
        ? `Paused, ${n0(options.waiting)} waiting`
        : `Live at ${clock(options.at || minute.coverage.at)}`,
    ],
    [
      "Blocked a minute",
      n0(blocked),
      requests ? `${Math.round((blocked / requests) * 100)}% of requests` : "No requests",
    ],
    [
      "From the internet",
      n0(totals.internet.requests),
      `${n0(totals.lan.requests)} from your network`,
    ],
    [
      "Apps to check",
      `${check.length} of ${known}`,
      badNames.length ? esc(badNames.join(", ")) : "All working normally",
    ],
  ];
  swapHtml(
    root.querySelector<HTMLElement>("#live-figs")!,
    figures
      .map(
        ([label, value, sub]) =>
          `<div><dt>${esc(label)}</dt><dd>${esc(value)}<small>${sub}</small></dd></div>`,
      )
      .join(""),
  );
}

export function copySummaryText(minute: LiveSummary): string {
  const top = minute.incidents.items[0];
  const apps = top ? top.applications.map((a) => a.name).join(", ") : "";
  const sources = top
    ? top.sources.map((s) => s.name || (s.lan ? "Your network" : "")).join(", ")
    : "";
  return [
    minute.status.headline,
    minute.status.message,
    minute.status.advice?.text || "",
    `Apps: ${apps}`,
    `Sources: ${sources}`,
    `Main address: ${top?.main_address?.address || ""}`,
    `Seen at: ${minute.coverage.at}`,
  ].join("\n");
}
