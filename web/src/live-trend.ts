// The traffic trend chart and the "Who and what" ranked lists. Both read
// server counts only: timeline steps and the already ranked top lists.
import type { LiveSummary } from "./live-types";
import {
  n0,
  clock,
  many,
  minutesText,
  withNames,
} from "./live-format";
import { setText } from "./live-dom";
import { esc } from "./ui";

let bar = {
  allowed: [] as number[],
  observed: [] as number[],
  blocked: [] as number[],
  end: 0,
  step: 1,
  from: "",
};

function coverageNote(summary: LiveSummary): string {
  const coverage = summary.coverage;
  if (coverage.lost_events > 0)
    return `Incomplete: ${many(coverage.lost_events, "event")} not recorded`;
  if (coverage.retention_limited)
    return `Only the last ${n0(coverage.retained_hours)} hours are kept`;
  if (coverage.truncated) return "Some lists are shortened";
  return "";
}

export function renderChart(root: HTMLElement, summary: LiveSummary): void {
  const timeline = summary.timeline;
  const allowed = timeline.allowed || [];
  const observed = timeline.observed || [];
  const blocked = timeline.blocked || [];
  const count = Math.max(allowed.length, observed.length, blocked.length);
  setText(
    root.querySelector("#live-trend-title"),
    `Last ${minutesText(summary.minutes)}`,
  );
  let busiest = 0;
  for (let index = 0; index < count; index++)
    busiest = Math.max(
      busiest,
      (allowed[index] || 0) + (observed[index] || 0) + (blocked[index] || 0),
    );
  setText(
    root.querySelector("#live-trend-note"),
    coverageNote(summary) || `Busiest half minute: ${n0(busiest)} requests`,
  );
  const svg = root.querySelector<SVGSVGElement>("#live-bars")!;
  const label = `Requests in each ${n0(timeline.step_seconds)} second step over the last ${minutesText(summary.minutes)}. Allowed above the line, blocked below.`;
  if (svg.getAttribute("aria-label") !== label) svg.setAttribute("aria-label", label);
  const maxAllowed = Math.max(0, ...allowed);
  const maxObserved = Math.max(0, ...observed);
  const maxBlocked = Math.max(0, ...blocked);
  const top = Math.max(4, maxAllowed + maxObserved);
  const bottom = Math.max(2, maxBlocked);
  const y = (100 * top) / (top + bottom);
  const k = 100 / (top + bottom);
  const width = 600 / Math.max(1, count);
  let markup = "";
  for (let index = 0; index < count; index++) {
    const a = allowed[index] || 0;
    const o = observed[index] || 0;
    const b = blocked[index] || 0;
    const x = index * width + 1;
    const w = Math.max(1, width - 2);
    if (a) markup += `<rect x="${x}" y="${y - a * k}" width="${w}" height="${a * k}" fill="var(--accent)"/>`;
    if (o) markup += `<rect x="${x}" y="${y - (a + o) * k}" width="${w}" height="${o * k}" fill="var(--warning)"/>`;
    if (b) markup += `<rect x="${x}" y="${y + 0.8}" width="${w}" height="${b * k}" fill="var(--danger)"/>`;
  }
  markup += `<path d="M0 ${y}H600" stroke="var(--line)" vector-effect="non-scaling-stroke"/>`;
  svg.innerHTML = markup;
  bar = {
    allowed,
    observed,
    blocked,
    end: new Date(timeline.to).getTime(),
    step: timeline.step_seconds * 1000,
    from: timeline.from,
  };
  setText(
    root.querySelector("#live-from"),
    summary.minutes === 1 ? "1 min ago" : `${summary.minutes} min ago`,
  );
  setText(root.querySelector("#live-to"), "Now");
}

export function bindChartTooltip(root: HTMLElement): void {
  const chart = root.querySelector<HTMLElement>("#live-chart")!;
  const tip = root.querySelector<HTMLElement>("#live-tip")!;
  chart.addEventListener("pointermove", (event) => {
    const svg = root.querySelector<SVGSVGElement>("#live-bars")!;
    const box = svg.getBoundingClientRect();
    const count = Math.max(
      1,
      bar.allowed.length,
      bar.observed.length,
      bar.blocked.length,
    );
    const index = Math.floor(((event.clientX - box.left) / box.width) * count);
    if (!(index >= 0 && index < count)) {
      tip.hidden = true;
      return;
    }
    const start = bar.end - (count - index) * bar.step;
    tip.hidden = false;
    const observed = bar.observed[index] || 0;
    tip.textContent = `${clock(start)}: ${n0(bar.allowed[index] || 0)} let in, ${n0(bar.blocked[index] || 0)} blocked${
      observed ? `, ${n0(observed)} watched only` : ""
    }`;
    const width = chart.clientWidth;
    tip.style.left =
      Math.max(130, Math.min(width - 130, event.clientX - box.left + 18)) + "px";
  });
  chart.addEventListener("pointerleave", () => {
    tip.hidden = true;
  });
}

type TopRow = {
  key: string;
  value: string;
  name: string;
  count: number;
  blocked: number;
  disabled?: boolean;
};

// Lists longer than the six shown rows open on request, so every entry the
// server sent is reachable from the keyboard.
const TOP_SHOWN = 6;
const expandedTops = new Set<string>();

export function toggleTopList(key: string): boolean {
  if (expandedTops.has(key)) {
    expandedTops.delete(key);
    return false;
  }
  expandedTops.add(key);
  return true;
}

// The ranked lists are replaced on every update. Keep keyboard focus on the
// row or "more" control the person was on instead of dropping it to the page.
function topFocusSelector(box: HTMLElement): string {
  const active = document.activeElement as HTMLElement | null;
  if (!active || !box.contains(active)) return "";
  if (active.dataset.more !== undefined)
    return `button[data-more="${CSS.escape(active.dataset.more)}"]`;
  if (active.dataset.f !== undefined && active.dataset.v !== undefined)
    return `button[data-f="${CSS.escape(active.dataset.f)}"][data-v="${CSS.escape(active.dataset.v)}"]`;
  return "";
}

function topList(
  title: string,
  key: string,
  rows: TopRow[],
  active: string,
  pro: boolean,
  omitted: number,
): string {
  const open = expandedTops.has(key);
  const shown = open ? rows : rows.slice(0, TOP_SHOWN);
  const hidden = rows.length - shown.length;
  const max = Math.max(1, ...shown.map((row) => row.count));
  return `<div class="${pro ? "pro" : ""}"><h3>${esc(title)}</h3>${
    shown
      .map((row) => {
        const width = (row.count / max) * 100;
        const blockedShare = row.count ? (row.blocked / row.count) * 100 : 0;
        const tag = row.disabled ? "span" : "button";
        const attrs = row.disabled
          ? ""
          : `type="button" data-f="${esc(key)}" data-v="${esc(row.value)}" aria-pressed="${active === row.value}"`;
        return `<${tag} class="live-t" ${attrs} style="--w:${width}%;--b:${blockedShare}%" title="${n0(row.count - row.blocked)} let in, ${n0(row.blocked)} blocked"><span>${esc(row.name)}</span><span>${n0(row.count)}</span><i></i></${tag}>`;
      })
      .join("") || `<small>${key === "ip" || key === "rule" ? "Nothing blocked here." : "No traffic here."}</small>`
  }${
    rows.length > TOP_SHOWN
      ? `<button type="button" class="live-more-t" data-more="${esc(key)}" aria-expanded="${open}">${open ? "Show fewer" : `${n0(hidden)} more`}</button>`
      : ""
  }${omitted > 0 ? `<small>${n0(omitted)} more not listed</small>` : ""}</div>`;
}

export function renderTops(
  root: HTMLElement,
  summary: LiveSummary,
  options: { analyst: boolean; active: Record<string, string> },
): void {
  const top = summary.top;
  const sources = summary.sources;
  // Countries rank by the number each row shows; the two named rows that are
  // not countries stay after them, so neither is ranked into the middle.
  const where: TopRow[] = sources.countries
    .map((country) => ({
      key: "src",
      value: country.country,
      name: country.name || country.country,
      count: country.allowed + country.blocked + country.observed,
      blocked: country.blocked,
    }))
    .sort((a, b) => b.count - a.count || b.blocked - a.blocked);
  if (sources.unknown.requests > 0)
    where.push({
      key: "src",
      value: "",
      name: "Unknown location",
      count: sources.unknown.requests,
      blocked: sources.unknown.blocked,
      disabled: true,
    });
  if (sources.lan.requests > 0)
    where.push({
      key: "src",
      value: "LAN",
      name: "Your network",
      count: sources.lan.requests,
      blocked: sources.lan.blocked,
    });
  const kinds: TopRow[] = top.kinds.map((kind) => ({
    key: "kind",
    value: kind.kind,
    name: kind.name,
    count: kind.blocked + kind.observed,
    blocked: kind.blocked,
  }));
  kinds.sort((a, b) => b.count - a.count);
  const addresses: TopRow[] = top.stopped_addresses.map((address) => ({
    key: "ip",
    value: address.address,
    name: withNames(address.address, address),
    count: address.blocked + (address.observed || 0),
    blocked: address.blocked,
  }));
  const rules: TopRow[] = top.rules.map((rule) => ({
    key: "rule",
    value: String(rule.rule_id),
    name: `#${rule.rule_id}`,
    count: rule.blocked + rule.observed,
    blocked: rule.blocked,
  }));
  const box = root.querySelector<HTMLElement>("#live-tops")!;
  const focus = topFocusSelector(box);
  box.innerHTML =
    topList("Where from", "src", where, options.active.src || "", false, sources.omitted) +
    topList("What was tried", "kind", kinds, options.active.kind || "", false, top.kinds_omitted) +
    topList(
      "Stopped addresses",
      "ip",
      addresses,
      options.active.ip || "",
      false,
      top.stopped_addresses_omitted,
    ) +
    topList(
      "Rules that fired",
      "rule",
      rules,
      options.active.rule || "",
      true,
      top.rules_omitted,
    );
  if (focus) box.querySelector<HTMLElement>(focus)?.focus({ preventScroll: true });
}
