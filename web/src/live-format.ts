// Pure presentation helpers of the Live page. No DOM access and no
// re-aggregation: values arrive already counted and classified by the server.
import type {
  LiveEvent,
  LiveSummary,
  LiveMapPoint,
  LiveAddressCount,
} from "./live-types";
import { esc } from "./ui";

export const n0 = (n: number) => Math.round(n).toLocaleString("en-US");
export const many = (n: number, one: string, other = one + "s") =>
  `${n0(n)} ${n === 1 ? one : other}`;
export const joinNames = (names: string[]) =>
  names.length <= 2
    ? names.join(" and ")
    : `${names.slice(0, 2).join(", ")} and ${names.length - 2} more`;
export const clock = (value: string | number) =>
  new Date(value).toLocaleTimeString([], {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
  });
export const clockText = (value: string) => clock(value);
export const minutesText = (minutes: number) =>
  minutes === 1 ? "1 minute" : `${minutes} minutes`;
export const windowPhrase = (minutes: number) =>
  minutes === 1 ? "the last minute" : `the last ${minutes} minutes`;

export const STATUS_WORDS: Record<string, string> = {
  under_attack: "Under attack",
  above_usual: "Above usual",
  blocked_from_lan: "Blocked from LAN",
  normal: "Working normally",
  disabled: "Disabled",
};
export const RESULT_WORDS: Record<string, string> = {
  allowed: "Allowed",
  blocked: "Blocked",
  observed: "Watched only",
};
export const STATE_WORDS: Record<string, string> = {
  quiet: "Quiet",
  raised: "More than normal",
  attack: "Under attack",
};

export const validPoint = (
  point?: LiveMapPoint,
): point is LiveMapPoint =>
  !!point &&
  Number.isFinite(point.latitude) &&
  Number.isFinite(point.longitude) &&
  Math.abs(point.latitude) <= 90 &&
  Math.abs(point.longitude) <= 180;

export function addressNames(item?: LiveAddressCount): string {
  if (!item) return "";
  const names = item.names || [];
  return names.length ? names.join(", ") : "";
}

export function withNames(address: string, item?: LiveAddressCount): string {
  const names = item?.names || [];
  return names.length
    ? `${address} (${names.join(", ")})`
    : address;
}

let regionNames: Intl.DisplayNames | undefined;
try {
  regionNames = new Intl.DisplayNames(["en"], { type: "region" });
} catch {
  regionNames = undefined;
}

function regionName(code: string): string {
  try {
    const name = regionNames?.of(code);
    return name && name.toLowerCase() !== code.toLowerCase() ? name : code;
  } catch {
    return code;
  }
}

export function placeWord(
  country: string,
  countries: Map<string, string>,
  sourceNetwork?: string,
): string {
  if (sourceNetwork === "lan" || country === "LAN") return "Your network";
  if (!country) return "Unknown location";
  return countries.get(country) || regionName(country);
}

export function eventClient(event: LiveEvent): string {
  const names = event.client_objects || [];
  return names.length ? `${event.peer} (${names.join(", ")})` : event.peer;
}

export function eventPlace(event: LiveEvent, names: Map<string, string>): string {
  if (event.source_network === "lan") return "Your network";
  return placeWord(event.country, names, event.source_network);
}

export function eventSentence(
  event: LiveEvent,
  names: Map<string, string>,
): string {
  const app = event.site_name || "No matching application";
  const place = eventPlace(event, names);
  const who =
    event.source_network === "lan"
      ? `${event.client_objects?.[0] || event.peer || "A device"} on your network`
      : `Someone in ${place}`;
  if (event.result === "blocked")
    return `${who} sent a request to ${app} that Aegis stopped${
      event.kind_name ? ` (${event.kind_name})` : ""
    }.`;
  if (event.result === "observed")
    return `${who} used ${app}; watched only${
      event.kind_name ? ` (${event.kind_name})` : ""
    }.`;
  return `${who} used ${app}.`;
}

export function resultIcon(result: string): string {
  const icon =
    result === "blocked"
      ? "M4 4l8 8M12 4l-8 8"
      : result === "observed"
        ? "M8 3v6M8 12v.5"
        : "M3 8.5 6.5 12 13 4.5";
  return `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icon}"/></svg>`;
}

export function resultMarkup(result: string): string {
  const tone =
    result === "blocked" ? "danger" : result === "observed" ? "warn" : "accent";
  const label = RESULT_WORDS[result] || result;
  return `<span class="live-res" style="--c:var(--${tone})">${resultIcon(result)}${esc(label)}</span>`;
}

export function statusWord(status: string): string {
  return STATUS_WORDS[status] || status;
}

export function stateWord(state: string): string {
  return STATE_WORDS[state] || state;
}

export function available(App: LiveSummary | null): boolean {
  return !!App;
}

export function countryNames(summary: LiveSummary | null): Map<string, string> {
  const names = new Map<string, string>();
  if (!summary) return names;
  for (const country of summary.sources.countries)
    names.set(country.country, country.name);
  for (const country of summary.top.countries)
    names.set(country.country, country.name);
  return names;
}

export function appNames(summary: LiveSummary | null): Map<number, string> {
  const names = new Map<number, string>();
  if (!summary) return names;
  for (const app of summary.applications.items)
    names.set(app.site_id, app.name);
  for (const app of summary.applications.idle) names.set(app.site_id, app.name);
  return names;
}

export function resultOf(event: LiveEvent): string {
  if (event.result) return event.result;
  if (event.blocked) return "blocked";
  return event.observed ? "observed" : "allowed";
}

// csvCell quotes one CSV field and defuses spreadsheet formulas by prefixing
// an apostrophe before a leading = + - @ tab or carriage return.
export function csvCell(value: unknown): string {
  let text = String(value ?? "");
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return `"${text.replace(/"/g, '""')}"`;
}

export function copyText(
  text: string,
  state: HTMLElement | null,
  what: string,
): void {
  const say = (message: string) => {
    if (!state) return;
    state.textContent = message;
    setTimeout(() => {
      if (state.textContent === message) state.textContent = "";
    }, 4000);
  };
  try {
    navigator.clipboard.writeText(text).then(
      () => say(`${what} copied`),
      () => say("Your browser blocked copying"),
    );
  } catch {
    say("Your browser blocked copying");
  }
}
