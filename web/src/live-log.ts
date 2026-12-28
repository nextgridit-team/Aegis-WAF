// The live request log: newest-first rows from the bounded event tail in a
// simple sentence or an analyst table, one open row kept open, CSV copy that
// cannot start a formula, and a hold-still-while-reading rule.
import type { LiveEvent } from "./live-types";
import {
  clock,
  eventSentence,
  eventPlace,
  eventClient,
  resultMarkup,
  resultOf,
  many,
  n0,
  copyText,
  csvCell,
} from "./live-format";
import { quoteAttr, swapHtml, setText } from "./live-dom";
import { responseSource } from "./response-status";
import { esc } from "./ui";

export type LogOptions = {
  names: Map<string, string>;
  analyst: boolean;
  rows: number;
  openId: number;
  paused: boolean;
  force: boolean;
  resetScroll: boolean;
  message: HTMLElement | null;
};

export type LogResult = {
  held: boolean;
  shown: LiveEvent[];
  count: number;
};

let lastShown: LiveEvent[] = [];
let lastEvents: LiveEvent[] = [];
let lastNames = new Map<string, string>();
let openId = 0;
let rows = 50;
export function logShown(): LiveEvent[] {
  return lastShown;
}

export function logRows(): number {
  return rows;
}
export function setLogRows(value: number): void {
  rows = value;
}
export function logOpenId(): number {
  return openId;
}

export function renderLog(root: HTMLElement, events: LiveEvent[], options: LogOptions): LogResult {
  lastEvents = events;
  lastNames = options.names;
  openId = options.openId;
  rows = options.rows;
  const scroll = root.querySelector<HTMLElement>("#live-scroll")!;
  const tbody = root.querySelector<HTMLElement>("#live-tbody")!;
  const thead = root.querySelector<HTMLElement>("#live-thead")!;
  const state = root.querySelector<HTMLElement>("#live-log-state");
  const more = root.querySelector<HTMLButtonElement>("#live-more")!;
  const reading =
    !options.force &&
    (scroll.matches(":hover") ||
      tbody.contains(document.activeElement) ||
      scroll.scrollTop > 8);
  if (reading) {
    setText(state, "Holding still while you read");
    return { held: true, shown: lastShown, count: events.length };
  }
  const scrollTop = scroll.scrollTop;
  const active = document.activeElement as HTMLElement | null;
  const focusId = active && tbody.contains(active) ? active.id : "";
  const shown = events.slice(0, rows);
  lastShown = shown;
  more.hidden = events.length <= rows;
  const columns = options.analyst
    ? ["Time", "Result", "App", "Client", "Location", "Request", "Status", "Rule", "Details"]
    : ["Time", "What happened", "Result"];
  thead.innerHTML =
    "<tr>" +
    columns.map((column) => `<th scope="col">${column}</th>`).join("") +
    "</tr>";
  const colspan = columns.length;
  const rowsMarkup = shown
    .map((event) => {
      const result = resultOf(event);
      const place = eventPlace(event, options.names);
      const location = `${esc(place)}${
        event.region_name && event.source_network !== "lan"
          ? `<br><small>${esc(event.region_name)}</small>`
          : ""
      }`;
      const time = `<td class="tm" data-label="Time"><button type="button" id="live-e-${event.id}" data-row-toggle="${event.id}" aria-expanded="${openId === event.id}" aria-label="Details for ${clock(event.at)}">${clock(event.at)}</button></td>`;
      const detail =
        openId === event.id
          ? `<tr class="live-det"><td colspan="${colspan}"><p>${esc(eventSentence(event, options.names))} ${
              result === "blocked"
                ? "Aegis stopped it before it reached the app."
                : result === "observed"
                  ? "It was let in because this app only watches."
                  : "It reached the app as normal."
            }</p><dl style="margin-top:10px">${[
              ["Address", eventClient(event)],
              [
                "Location",
                [place, event.source_network === "lan" ? "" : event.region_name]
                  .filter(Boolean)
                  .join(", "),
              ],
              ["App", event.site_name || "No matching application"],
              ["Request", `${event.method} ${event.path_class}`],
              ["Response", `${event.status} · ${responseSource(event.response_source)}`],
              ["Kind", event.kind_name || "Ordinary use"],
              ["Rules", event.rule_ids?.length ? event.rule_ids.join(", ") : "None"],
            ]
              .map(([key, value]) => `<div><dt>${key}</dt><dd>${esc(value)}</dd></div>`)
              .join("")}</dl><button type="button" class="live-btn" data-filter-ip="${quoteAttr(event.peer)}">Only this address</button><button type="button" class="live-btn" data-filter-app="${event.site_id}">Only this app</button><button type="button" class="live-btn" data-copy-row="${event.id}">Copy details</button><button type="button" class="live-btn" data-action="request-details" data-id="${event.id}">View request details</button></td></tr>`
          : "";
      if (options.analyst) {
        return `<tr class="live-e" data-id="${event.id}">${time}<td data-label="Result">${resultMarkup(result, event)}</td><td data-label="App">${esc(event.site_name || "No matching application")}</td><td data-label="Client"><code>${esc(event.peer)}</code>${
          event.client_objects?.length
            ? `<br><small>${esc(event.client_objects.join(", "))}</small>`
            : ""
        }</td><td data-label="Location">${location}</td><td data-label="Request"><code>${esc(event.method)} ${esc(event.path_class)}</code></td><td data-label="Status">${event.status}<br><small>${esc(responseSource(event.response_source))}</small></td><td data-label="Rule">${
          event.rule_ids?.length
            ? esc(event.rule_ids.join(", "))
            : '<small>None</small>'
        }</td><td data-label=""><button type="button" class="live-btn live-btn-sm" data-action="request-details" data-id="${event.id}">Details</button></td></tr>${detail}`;
      }
      return `<tr class="live-e" data-id="${event.id}">${time}<td>${esc(eventSentence(event, options.names))}</td><td>${resultMarkup(result, event)}</td></tr>${detail}`;
    })
    .join("");
  swapHtml(
    tbody,
    rowsMarkup ||
      `<tr><td colspan="${colspan}" class="live-none">No requests match in this time.</td></tr>`,
  );
  if (focusId) {
    const next = tbody.querySelector<HTMLElement>("#" + CSS.escape(focusId));
    if (next) next.focus({ preventScroll: true });
  }
  scroll.scrollTop = options.resetScroll ? 0 : scrollTop;
  setText(
    state,
    options.paused
      ? "Paused"
      : `${many(events.length, "request")}${events.length >= 200 ? " (bounded sample)" : ""}, newest first`,
  );
  return { held: false, shown, count: events.length };
}

export function bindLog(root: HTMLElement, actions: {
  onToggleRow: (id: number) => void;
  onFilterIp: (ip: string) => void;
  onFilterApp: (id: string) => void;
  onResult: (result: string) => void;
  onMore: () => void;
  onCsv: () => void;
  message: HTMLElement | null;
}): () => void {
  const tbody = root.querySelector<HTMLElement>("#live-tbody")!;
  const click = (event: Event) => {
    const target = event.target as HTMLElement;
    const details = target.closest<HTMLElement>("[data-action]");
    if (details?.dataset.action === "request-details") return; // handled by the shell
    const copyRow = target.closest<HTMLElement>("[data-copy-row]");
    if (copyRow) {
      const id = Number(copyRow.dataset.copyRow);
      const entry = lastEvents.find((item) => item.id === id);
      if (entry) copyText(copyDetails(entry), actions.message, "Details");
      return;
    }
    const filterIp = target.closest<HTMLElement>("[data-filter-ip]");
    if (filterIp) {
      actions.onFilterIp(filterIp.dataset.filterIp || "");
      return;
    }
    const filterApp = target.closest<HTMLElement>("[data-filter-app]");
    if (filterApp) {
      actions.onFilterApp(filterApp.dataset.filterApp || "");
      return;
    }
    const toggle = target.closest<HTMLElement>("[data-row-toggle]");
    if (toggle) {
      actions.onToggleRow(Number(toggle.dataset.rowToggle));
      return;
    }
    if (target.closest(".live-det")) return;
    const row = target.closest<HTMLElement>("tr.live-e");
    if (row) actions.onToggleRow(Number(row.dataset.id));
  };
  tbody.addEventListener("click", click);
  root
    .querySelector<HTMLElement>("#live-more")
    ?.addEventListener("click", () => actions.onMore());
  root
    .querySelector<HTMLElement>("#live-csv")
    ?.addEventListener("click", () => actions.onCsv());
  root
    .querySelector<HTMLElement>("#live-result")
    ?.addEventListener("click", (event) => {
      const button = (event.target as HTMLElement).closest<HTMLElement>("button[data-result]");
      if (button) actions.onResult(button.dataset.result || "");
    });
  return () => tbody.removeEventListener("click", click);
}

function copyDetails(event: LiveEvent): string {
  const result = resultOf(event);
  return [
    `Time: ${new Date(event.at).toISOString()}`,
    `Result: ${result}`,
    `App: ${event.site_name || "No matching application"}`,
    `Address: ${event.peer}`,
    `Location: ${eventPlace(event, lastNames)}`,
    `Request: ${event.method} ${event.path_class}`,
    `Response: ${event.status}`,
    `Kind: ${event.kind_name || "Ordinary use"}`,
    `Rules: ${event.rule_ids?.length ? event.rule_ids.join(", ") : "None"}`,
  ].join("\n");
}

export function copyCsv(shown: LiveEvent[], message: HTMLElement | null): void {
  const header = [
    "time",
    "result",
    "app",
    "address",
    "client",
    "location",
    "method",
    "path_class",
    "status",
    "response_source",
    "kind",
    "rule_ids",
  ];
  const lines = [header.join(",")];
  for (const event of shown) {
    lines.push(
      [
        new Date(event.at).toISOString(),
        resultOf(event),
        event.site_name || "No matching application",
        event.peer,
        (event.client_objects || []).join(", "),
        eventPlace(event, new Map()),
        event.method,
        event.path_class,
        event.status,
        responseSource(event.response_source),
        event.kind_name || "",
        (event.rule_ids || []).join(" "),
      ]
        .map(csvCell)
        .join(","),
    );
  }
  copyText(lines.join("\n"), message, `${n0(shown.length)} rows`);
}

export function toggleButtonPressed(root: HTMLElement, result: string): void {
  for (const button of root.querySelectorAll<HTMLButtonElement>("#live-result button")) {
    button.setAttribute(
      "aria-pressed",
      String((button.dataset.result || "") === result),
    );
  }
}
