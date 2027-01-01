// "What it reaches": the Aegis gate, one row per application with status,
// trend, let-in and blocked counts, idle applications folded away, and the
// lines and dots that carry allowed requests from the gate to their row.
import type { LiveSummary, LiveApplication, LiveEvent } from "./live-types";
import { n0, statusWord, many, windowPhrase } from "./live-format";
import { quoteAttr, swapHtml, setText } from "./live-dom";
import { esc } from "./ui";

type Anchor = { x: number; y: number };
type RouteDot = { app: string; result: string; lan: boolean; t: number };
type ReachOptions = {
  onApp: (id: string) => void;
  canManage: () => boolean;
};
const RANK: Record<string, number> = {
  under_attack: 0,
  above_usual: 1,
  blocked_from_lan: 2,
  normal: 3,
  disabled: 4,
};

function statusTone(status: string): string {
  if (status === "under_attack") return "attack";
  if (status === "above_usual" || status === "blocked_from_lan") return "raised";
  return "";
}

function sparkline(values: number[], tone: string): string {
  const list = values && values.length ? values : new Array(30).fill(0);
  const max = Math.max(1, ...list);
  const bars = list
    .map((value, index) =>
      value
        ? `<rect x="${index * 2}" y="${28 - (26 * value) / max}" width="1.5" height="${(26 * value) / max}" fill="var(--${tone === "attack" ? "danger" : "text-muted"})"/>`
        : "",
    )
    .join("");
  return `<svg class="live-spark" viewBox="0 0 60 28" preserveAspectRatio="none" aria-hidden="true">${bars}</svg>`;
}

function appRow(
  app: LiveApplication,
  status: string,
  activeApp: string,
  noMatch: boolean,
  canManage: boolean,
): string {
  const tone = statusTone(status);
  const letIn = app.allowed + app.observed;
  const sub = noMatch
    ? "Requests before an application"
    : status === "normal" && app.observed > 0
      ? "Watching only"
      : statusWord(status);
  const underAttack =
    canManage && app.site_id !== 0
      ? `<button type="button" class="live-btn live-btn-sm live-under-btn" data-action="under-attack-start" data-id="${app.site_id}" aria-label="Under attack for ${quoteAttr(app.name)}">Under attack</button>`
      : "";
  return `<li class="live-app-item"><button type="button" class="live-app ${tone}" id="live-app-${app.site_id}" data-app-id="${app.site_id}" data-status="${quoteAttr(status)}" aria-pressed="${activeApp === String(app.site_id)}"><span class="live-app-name"><b>${esc(app.name)}</b><span class="st">${esc(sub)}</span></span>${sparkline(app.trend_requests, tone)}<span class="num"><strong>${n0(letIn)}</strong>let in</span><span class="num${app.blocked ? " bad" : ""}"><strong>${n0(app.blocked)}</strong>blocked</span></button>${underAttack}</li>`;
}

export function mountLiveReach(container: HTMLElement, options: ReachOptions) {
  const list = container.querySelector<HTMLElement>("#live-apps")!;
  const idle = container.querySelector<HTMLDetailsElement>("#live-idle")!;
  const idleName = container.querySelector<HTMLElement>("#live-idle-n")!;
  const idleList = container.querySelector<HTMLElement>("#live-idle-l")!;
  const gate = container.querySelector<HTMLElement>("#live-gate")!;
  const route = container.querySelector<HTMLElement>("#live-route")!;
  const canvas = container.querySelector<HTMLCanvasElement>("#live-route-cv")!;
  const context = canvas.getContext("2d")!;
  const gateIn = container.querySelector<HTMLElement>("#live-g1")!;
  const gateOut = container.querySelector<HTMLElement>("#live-g2")!;
  let anchors = new Map<string, Anchor>();
  let gatePoint = { x: 0, y: 0 };
  let width = 0,
    height = 0;
  let dots: RouteDot[] = [];
  let lit = new Map<string, number>();
  let paused = false;
  let active = true;
  let reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let lastOrder: string[] = [];
  let items = new Map<number, LiveApplication>();
  let statuses = new Map<number, string>();

  const resizeCanvas = () => {
    const box = route.getBoundingClientRect();
    width = box.width;
    height = box.height;
    const dpr = Math.min(2, devicePixelRatio || 1);
    const a = Math.round(width * dpr),
      b = Math.round(height * dpr);
    if (canvas.width !== a || canvas.height !== b) {
      canvas.width = a;
      canvas.height = b;
    }
    context.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  const measure = () => {
    const box = route.getBoundingClientRect();
    resizeCanvas();
    const gateBox = gate.getBoundingClientRect();
    gatePoint = {
      x: gateBox.right - box.left,
      y: gateBox.top - box.top + gateBox.height / 2,
    };
    anchors = new Map();
    for (const row of list.querySelectorAll<HTMLElement>(".live-app")) {
      const rect = row.getBoundingClientRect();
      anchors.set(row.dataset.appId || "", {
        x: rect.left - box.left,
        y: rect.top - box.top + rect.height / 2,
      });
    }
  };
  let frame = 0;
  const paint = (time: number) => {
    if (!active) return;
    frame = requestAnimationFrame(paint);
    if (!context || !width || !height) return;
    context.clearRect(0, 0, width, height);
    if (reduced) {
      dots = [];
      return;
    }
    context.lineCap = "round";
    const ink = (name: string) =>
      getComputedStyle(document.documentElement)
        .getPropertyValue(name)
        .trim() || "#000";
    for (const [id, point] of anchors) {
      const app = items.get(Number(id));
      const weight = 1.5 + Math.min(6, Math.log2(1 + (app?.allowed || 0)));
      const mid = (gatePoint.x + point.x) / 2;
      const litAt = lit.get(id);
      const flash = Math.max(0, 1 - (time - (litAt || -1e9)) / 2500);
      if (flash > 0) {
        context.globalAlpha = flash * 0.8;
        context.strokeStyle = ink("--success");
        context.lineWidth = 2.5;
        context.beginPath();
        context.moveTo(gatePoint.x, gatePoint.y);
        context.bezierCurveTo(mid, gatePoint.y, mid, point.y, point.x, point.y);
        context.stroke();
      }
      context.globalAlpha = 0.55;
      context.strokeStyle = ink("--line");
      context.lineWidth = weight;
      context.beginPath();
      context.moveTo(gatePoint.x, gatePoint.y);
      context.bezierCurveTo(mid, gatePoint.y, mid, point.y, point.x, point.y);
      context.stroke();
    }
    if (!paused) {
      dots = dots.filter((dot) => {
        const point = anchors.get(dot.app);
        const f = (time - dot.t) / 750;
        if (!point || f >= 1) {
          if (point && f >= 1) lit.set(dot.app, time);
          return false;
        }
        const mid = (gatePoint.x + point.x) / 2;
        const r = 1 - f;
        const s = f * f * (3 - 2 * f);
        const x =
          r * r * r * gatePoint.x +
          3 * r * r * f * mid +
          3 * r * f * f * mid +
          f * f * f * point.x;
        const y = gatePoint.y + (point.y - gatePoint.y) * s;
        context.globalAlpha = 1;
        context.fillStyle =
          dot.result === "observed"
            ? ink("--warning")
            : dot.lan
              ? ink("--lan")
              : ink("--success");
        context.beginPath();
        context.arc(x, y, 4, 0, Math.PI * 2);
        context.fill();
        return true;
      });
    }
    context.globalAlpha = 1;
  };
  frame = requestAnimationFrame(paint);

  const render = (
    summary: LiveSummary,
    minute: LiveSummary,
    state: { activeApp: string; paused: boolean; range: number },
  ) => {
    paused = state.paused;
    items = new Map(summary.applications.items.map((app) => [app.site_id, app]));
    statuses = new Map(
      minute.applications.items.map((app) => [app.site_id, app.status]),
    );
    setText(gateIn, n0(summary.totals.allowed + summary.totals.observed));
    setText(gateOut, n0(summary.totals.blocked));
    const all = summary.applications.items.map((app) => ({
      app,
      status: statuses.get(app.site_id) || app.status,
    }));
    all.sort(
      (a, b) =>
        (RANK[a.status] ?? 3) - (RANK[b.status] ?? 3) ||
        Number(b.app.site_id === 0) - Number(a.app.site_id === 0) ||
        a.app.name.localeCompare(b.app.name, undefined, { sensitivity: "base" }),
    );
    const hold =
      state.paused ||
      list.matches(":hover") ||
      list.contains(document.activeElement);
    let order = all.map((entry) => String(entry.app.site_id));
    if (hold && lastOrder.length) {
      const known = new Set(order);
      order = [
        ...lastOrder.filter((id) => known.has(id)),
        ...order.filter((id) => !lastOrder.includes(id)),
      ];
    }
    lastOrder = order;
    const byId = new Map(all.map((entry) => [String(entry.app.site_id), entry]));
    const markup = order
      .map((id) => {
        const entry = byId.get(id);
        return entry
          ? appRow(entry.app, entry.status, state.activeApp, entry.app.site_id === 0, options.canManage())
          : "";
      })
      .join("");
    swapHtml(
      list,
      markup || '<li class="live-none">No requests match.</li>',
    );
    const idleApps = summary.applications.idle;
    idle.hidden = !idleApps.length;
    setText(
      idleName,
      idleApps.length
        ? `${many(idleApps.length, "app")} ${
            summary.filters &&
            Object.values(summary.filters).some((value) => value !== "")
              ? "with nothing matching"
              : `with no traffic in ${windowPhrase(summary.minutes)}`
          }`
        : "",
    );
    swapHtml(
      idleList,
      idleApps
        .map(
          (app) =>
            `<button type="button" class="live-idle-btn" data-app-id="${app.site_id}" aria-pressed="${state.activeApp === String(app.site_id)}">${esc(app.name)}</button>`,
        )
        .join("") +
        (summary.applications.idle_omitted
          ? `<small>${n0(summary.applications.idle_omitted)} more not listed</small>`
          : ""),
    );
    requestAnimationFrame(measure);
  };
  const click = (event: Event) => {
    const button = (event.target as HTMLElement).closest<HTMLElement>("[data-app-id]");
    if (!button) return;
    options.onApp(button.dataset.appId || "");
  };
  list.addEventListener("click", click);
  idleList.addEventListener("click", click);
  const layout = new ResizeObserver(() => measure());
  layout.observe(route);
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const motionChange = () => {
    reduced = motion.matches;
    if (reduced) dots = [];
  };
  motion.addEventListener("change", motionChange);
  return {
    render,
    spawn(event: LiveEvent) {
      if (reduced || paused) return;
      if (event.blocked || event.result === "blocked") return;
      if (!anchors.has(String(event.site_id))) return;
      if (dots.length >= 60) return;
      dots.push({
        app: String(event.site_id),
        result: event.result,
        lan: event.source_network === "lan",
        t: performance.now() + Math.random() * 300,
      });
    },
    dispose() {
      active = false;
      cancelAnimationFrame(frame);
      layout.disconnect();
      motion.removeEventListener("change", motionChange);
      list.removeEventListener("click", click);
      idleList.removeEventListener("click", click);
    },
  };
}
