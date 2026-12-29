// World map of where traffic comes from: Natural Earth projection of the
// shapes in world.ts without Antarctica, shaded countries, request circles
// with a blocked ring, lines to Aegis, an Aegis hub, a separate LAN circle and
// moving dots sampled from the event tail.
import { world } from "./world";
import type { LiveSummary, LiveEvent } from "./live-types";
import { n0, validPoint } from "./live-format";
import { quoteAttr } from "./live-dom";
import { esc } from "./ui";

type Point = { x: number; y: number };
type Shape = {
  code: string;
  name: string;
  path: string;
  center: Point;
};
type Pin = {
  id: string;
  name: string;
  count: number;
  blocked: number;
  observed: number;
  lan: boolean;
  hot?: { text: string; perMinute: number };
  point: Point;
  radius: number;
  x?: number;
  y?: number;
  lane?: {
    x: number;
    y: number;
    a: number;
    b: number;
    R: number;
  };
};
type Dot = {
  event: LiveEvent;
  src: string;
  t: number;
  ms: number;
  r: number;
};
type Burst = {
  t: number;
  n: number;
  p: [number, number][];
};

const MW = 1000;
const RAD = Math.PI / 180;

function naturalEarth(lon: number, lat: number): Point {
  const l = lon * RAD;
  const p = lat * RAD;
  const p2 = p * p;
  const p4 = p2 * p2;
  return {
    x: l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4))),
    y: p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4))),
  };
}

type Projection = {
  shapes: Shape[];
  byCode: Map<string, Shape>;
  height: number;
  project: (lon: number, lat: number) => Point;
  projectPoint: (point?: { latitude: number; longitude: number }) => Point | undefined;
};

let cached: Projection | undefined;

function buildProjection(): Projection {
  if (cached) return cached;
  const raw: { code: string; name: string }[] = [];
  let minX = Infinity,
    maxX = -Infinity,
    minY = Infinity,
    maxY = -Infinity;
  for (const country of world) {
    if (country.code === "AQ") continue;
    country.path.replace(
      /(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)/g,
      (_all, rawX: string, rawY: string) => {
        const lon = Number(rawX) - 180;
        const lat = 90 - Number(rawY);
        const point = naturalEarth(lon, lat);
        minX = Math.min(minX, point.x);
        maxX = Math.max(maxX, point.x);
        minY = Math.min(minY, point.y);
        maxY = Math.max(maxY, point.y);
        return "";
      },
    );
    raw.push({ code: country.code, name: country.name });
  }
  const width = maxX - minX;
  const height = maxY - minY;
  const scale = MW / width;
  const project = (lon: number, lat: number): Point => {
    const point = naturalEarth(lon, lat);
    return {
      x: (point.x - minX) * scale,
      y: (maxY - point.y) * scale,
    };
  };
  const shapes: Shape[] = [];
  for (const country of raw) {
    let sx = 0,
      sy = 0,
      count = 0;
    const source = world.find(
      (entry) => entry.code === country.code && entry.name === country.name,
    )!;
    const path = source.path.replace(
      /(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)/g,
      (_all, rawX: string, rawY: string) => {
        const point = project(Number(rawX) - 180, 90 - Number(rawY));
        sx += point.x;
        sy += point.y;
        count++;
        return `${point.x.toFixed(1)},${point.y.toFixed(1)}`;
      },
    );
    shapes.push({
      code: country.code,
      name: country.name,
      path,
      center: count
        ? { x: sx / count, y: sy / count }
        : { x: MW / 2, y: height / 2 },
    });
  }
  const byCode = new Map<string, Shape>();
  for (const shape of shapes) {
    if (!byCode.has(shape.code)) byCode.set(shape.code, shape);
  }
  const projectPoint = (point?: { latitude: number; longitude: number }) =>
    validPoint(point) ? project(point.longitude, point.latitude) : undefined;
  cached = {
    shapes,
    byCode,
    height: Math.round(height * scale),
    project,
    projectPoint,
  };
  return cached;
}

export type MapOptions = {
  onSource: (src: string) => void;
  onArrival: (event: LiveEvent) => void;
};

export type MapState = {
  activeSource: string;
  paused: boolean;
};

export function mountLiveMap(
  container: HTMLElement,
  options: MapOptions,
): {
  update: (summary: LiveSummary, minute: LiveSummary, state: MapState) => void;
  spawn: (events: LiveEvent[]) => void;
  setPaused: (paused: boolean) => void;
  dispose: () => void;
} {
  const projection = buildProjection();
  const H = projection.height;
  const land = container.querySelector<SVGGElement>("#live-land")!;
  const arcs = container.querySelector<SVGGElement>("#live-arcs")!;
  const pinsLayer = container.querySelector<SVGGElement>("#live-pins")!;
  const base = container.querySelector<SVGSVGElement>("#live-base")!;
  const topSvg = container.querySelector<SVGSVGElement>("#live-map-svg")!;
  const canvas = container.querySelector<HTMLCanvasElement>("#live-map-cv")!;
  const context = canvas.getContext("2d")!;
  const scale = (element: HTMLCanvasElement, width: number, height: number) => {
    const dpr = Math.min(2, devicePixelRatio || 1);
    const a = Math.round(width * dpr),
      b = Math.round(height * dpr);
    if (element.width !== a || element.height !== b) {
      element.width = a;
      element.height = b;
    }
    context.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  const landNodes = new Map<string, SVGPathElement>();
  for (const shape of projection.shapes) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", "path");
    node.setAttribute("d", shape.path);
    node.setAttribute("class", "live-c");
    node.dataset.c = shape.code;
    node.dataset.name = shape.name;
    land.append(node);
    if (!landNodes.has(shape.code + shape.name)) landNodes.set(shape.code + shape.name, node);
  }

  let z = 1,
    cx = MW / 2,
    cy = H / 2,
    vw = 0,
    vh = 0;
  let hub: Point & { R: number } = { x: MW * 0.3, y: H * 0.5, R: 24 };
  let hubLabel = "Aegis";
  let lanes = new Map<string, { x: number; y: number; a: number; b: number; R: number }>();
  let hotSources = new Set<string>();
  let dots: Dot[] = [];
  let bursts: Burst[] = [];
  let state: MapState = { activeSource: "", paused: false };
  let reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let active = true;
  let drag: { x: number; y: number; cx: number; cy: number } | null = null;
  let moved = false;
  let pins: Pin[] = [];
  let summary: LiveSummary | undefined;
  const dotsLimit = 80;

  const size = () => {
    vw = container.clientWidth;
    vh = container.clientHeight;
    if (!vw || !vh) return false;
    scale(canvas, vw, vh);
    return true;
  };
  const toScreen = (point: Point, k: number) => ({
    x: (point.x - cx) * k + vw / 2,
    y: (point.y - cy) * k + vh / 2,
  });
  const clampView = () => {
    const baseK = Math.min(vw / MW, vh / H);
    const k = baseK * z;
    const mx = vw / 2 / k,
      my = vh / 2 / k;
    cx = mx * 2 >= MW ? MW / 2 : Math.min(MW - mx, Math.max(mx, cx));
    cy = my * 2 >= H ? H / 2 : Math.min(H - my, Math.max(my, cy));
  };
  const buildPins = () => {
    const list: Pin[] = [];
    if (!summary) return list;
    const countries = summary.sources.countries;
    const attackByCountry = new Map<string, { text: string; perMinute: number }>();
    for (const incident of summary.incidents.items) {
      if (incident.level !== "attack" || incident.lan) continue;
      const country = incident.sources[0]?.country;
      if (country && !attackByCountry.has(country))
        attackByCountry.set(country, {
          text: `${incident.kind_name}, ${n0(incident.per_minute)}/min`,
          perMinute: incident.per_minute,
        });
    }
    for (const country of countries) {
      const count = country.allowed + country.blocked + country.observed;
      if (!count) continue;
      const shape = projection.byCode.get(country.country);
      const point =
        projection.projectPoint(country.map_point) ||
        shape?.center ||
        { x: MW * 0.8, y: H * 0.4 };
      list.push({
        id: country.country,
        name: country.name,
        count,
        blocked: country.blocked,
        observed: country.observed,
        lan: false,
        hot: attackByCountry.get(country.country),
        point,
        radius: 0,
      });
    }
    const lan = summary.sources.lan;
    if (lan.requests > 0) {
      list.push({
        id: "LAN",
        name: "Your network",
        count: lan.requests,
        blocked: lan.blocked,
        observed: lan.observed,
        lan: true,
        point: { x: 0, y: 0 },
        radius: 0,
      });
    }
    list.sort(
      (a, b) =>
        Number(!!b.hot) - Number(!!a.hot) ||
        Number(b.lan) - Number(a.lan) ||
        a.id.localeCompare(b.id),
    );
    return list;
  };
  const draw = () => {
    if (!size()) return;
    const baseK = Math.min(vw / MW, vh / H);
    const k = baseK * z;
    clampView();
    base.setAttribute("viewBox", `0 0 ${vw} ${vh}`);
    topSvg.setAttribute("viewBox", `0 0 ${vw} ${vh}`);
    land.setAttribute(
      "transform",
      `translate(${vw / 2 - cx * k} ${vh / 2 - cy * k}) scale(${k})`,
    );
    const small = vw < 600;
    const gatewayPoint =
      projection.projectPoint(summary?.sources.gateway.map_point) ||
      projection.byCode.get(summary?.sources.gateway.country || "")?.center ||
      { x: MW * 0.3, y: H * 0.45 };
    hubLabel = summary?.sources.gateway.country
      ? "Aegis"
      : "Aegis · location unavailable";
    const hubScreen = toScreen(gatewayPoint, k);
    hub = { ...hubScreen, R: small ? 16 : 24 };
    const Hh = hub;
    const offset = small ? 40 : 64;
    pins = buildPins();
    const nodes = pins.map((pin) => {
      const basePoint = pin.lan
        ? { x: Hh.x + offset, y: Hh.y + offset }
        : toScreen(pin.point, k);
      return {
        pin,
        x: basePoint.x,
        y: basePoint.y,
        R: Math.min(small ? 11 : 16, (small ? 5 : 6) + Math.log2(1 + pin.count)),
      };
    });
    for (let iteration = 0; iteration < 40; iteration++)
      for (let a = 0; a < nodes.length; a++)
        for (const other of [...nodes.slice(a + 1), { x: Hh.x, y: Hh.y, R: Hh.R, pin: undefined as Pin | undefined }]) {
          const m = nodes[a];
          const dx = m.x - other.x || 0.1;
          const dy = m.y - other.y || 0.1;
          const distance = Math.hypot(dx, dy);
          const gap = m.R + other.R + (other.pin ? 5 : 16) - distance;
          if (gap > 0) {
            const f = other.pin ? gap / 2 : gap;
            m.x += (dx / distance) * f;
            m.y += (dy / distance) * f;
            if (other.pin) {
              other.x -= (dx / distance) * f;
              other.y -= (dy / distance) * f;
            }
          }
        }
    const boxes: { l: number; r: number; t: number; b: number }[] = [
      { l: Hh.x - Hh.R - 8, r: Hh.x + Hh.R + 8, t: Hh.y - Hh.R - 8, b: Hh.y + Hh.R + 8 },
      ...nodes.map((n) => ({ l: n.x - n.R, r: n.x + n.R, t: n.y - n.R, b: n.y + n.R })),
    ];
    const fits = (l: number, t: number, tw: number) => {
      const box = { l, r: l + tw, t, b: t + 18 };
      if (
        l > 4 &&
        box.r < vw - 4 &&
        t > 4 &&
        box.b < vh - 4 &&
        !(box.r > vw - 250 && t < 60) &&
        !boxes.some(
          (other) =>
            box.l < other.r && box.r > other.l && box.t < other.b && box.b > other.t,
        )
      ) {
        boxes.push(box);
        return true;
      }
      return false;
    };
    const put = (x: number, y: number, radius: number, tw: number, must: boolean) => {
      for (const [l, t] of [
        [x + radius + 6, y - 9],
        [x - radius - 6 - tw, y - 9],
        [x - tw / 2, y - radius - 22],
        [x - tw / 2, y + radius + 4],
      ])
        if (fits(l, t, tw)) return { x: l, y: t + 14, lead: 0 };
      const l = Math.max(6, Math.min(vw - tw - 6, x - tw / 2));
      for (let step = 26; step < (must ? 230 : 80); step += 9)
        for (const t of [y - radius - step, y + radius + step])
          if (fits(l, t, tw)) return { x: l, y: t + 14, lead: t < y ? t + 18 : t };
      return undefined;
    };
    const activeSource = state.activeSource;
    const counts = new Map<string, Pin>();
    for (const pin of pins) counts.set(pin.id, pin);
    const max = Math.max(1, ...[...counts.values()].map((p) => p.count));
    for (const node of landNodes.values()) {
      const pin = counts.get(node.dataset.c || "");
      let className = "live-c";
      if (pin) {
        className += " has";
        if (activeSource === pin.id) className += " on";
        node.style.setProperty(
          "--h",
          `var(--${pin.blocked * 2 > pin.count ? "danger" : pin.observed * 2 > pin.count ? "warning" : "success"})`,
        );
        node.style.setProperty(
          "--k",
          `${16 + (34 * Math.log2(1 + pin.count)) / Math.log2(1 + max)}%`,
        );
      }
      if (node.getAttribute("class") !== className) node.setAttribute("class", className);
    }
    const hubLabelBox = put(Hh.x, Hh.y, Hh.R + 6, 46, true);
    lanes = new Map();
    let arcMarkup = "";
    let pinMarkup = "";
    for (const node of nodes) {
      const pin = node.pin;
      const lan = pin.id === "LAN";
      const distance = Math.hypot(Hh.x - node.x, Hh.y - node.y) || 1;
      const away = activeSource && activeSource !== pin.id ? " dim" : "";
      const lane = {
        x: node.x,
        y: node.y,
        a: (node.x + Hh.x) / 2,
        b: (node.y + Hh.y) / 2 - (lan ? 0 : Math.min(150, distance * 0.28)),
        R: node.R,
      };
      lanes.set(pin.id, lane);
      arcMarkup += `<path class="live-arc${away}" style="--h:var(--${pin.blocked ? "danger" : pin.observed ? "warning" : lan ? "lan" : "success"})" d="M${lane.x},${lane.y}Q${lane.a},${lane.b} ${Hh.x},${Hh.y}"/>`;
      const v = node.R - 2;
      const circumference = 2 * Math.PI * v;
      const fraction = pin.count ? pin.blocked / pin.count : 0;
      const fullText = pin.hot
        ? pin.hot.text
        : pin.blocked && !lan
          ? `${n0(pin.blocked)} blocked`
          : n0(pin.count);
      let long = true;
      let label = put(node.x, node.y, node.R, (pin.name.length + fullText.length + 1) * 7.2, !!pin.hot || lan);
      if (!label) {
        long = false;
        label = put(node.x, node.y, node.R, pin.name.length * 7.4, !!pin.hot || lan);
      }
      pinMarkup += `<g class="live-pin${lan ? " lan" : ""}${pin.observed ? " w" : ""}${away}${activeSource === pin.id ? " on" : ""}" data-src="${quoteAttr(pin.id)}"><title>${esc(pin.name)}: ${n0(pin.count - pin.blocked)} let in, ${n0(pin.blocked)} blocked</title><circle class="hit" cx="${node.x}" cy="${node.y}" r="${Math.max(20, node.R)}"/><circle class="bg" cx="${node.x}" cy="${node.y}" r="${node.R}"/><circle class="g" cx="${node.x}" cy="${node.y}" r="${v}" stroke-width="4"/>${
        fraction
          ? `<circle class="r" cx="${node.x}" cy="${node.y}" r="${v}" stroke-width="4" stroke-dasharray="${Math.max(3, circumference * fraction)} ${circumference}" transform="rotate(-90 ${node.x} ${node.y})"/>`
          : ""
      }${
        label?.lead
          ? `<path class="lead" d="M${node.x},${label.lead < node.y ? node.y - node.R : node.y + node.R}V${label.lead}"/>`
          : ""
      }${
        label
          ? `<text class="live-lb" x="${label.x}" y="${label.y}">${esc(pin.name)}${
              long
                ? ` <tspan class="${pin.blocked && !lan ? "b" : ""}">${esc(fullText)}</tspan>`
                : ""
            }</text>`
          : ""
      }</g>`;
    }
    const u = Hh.R / 16;
    pinMarkup += `<g class="live-hub"><circle class="halo" cx="${Hh.x}" cy="${Hh.y}" r="${Hh.R + 8}"/><circle class="edge" cx="${Hh.x}" cy="${Hh.y}" r="${Hh.R}"/><path transform="translate(${Hh.x - 10 * u} ${Hh.y - 10 * u}) scale(${0.83 * u})" d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 12l2 2 4-4"/>${
      hubLabelBox
        ? `<text class="live-lb" x="${hubLabelBox.x}" y="${hubLabelBox.y}">${hubLabel}</text>`
        : ""
    }</g>`;
    arcs.innerHTML = arcMarkup;
    pinsLayer.innerHTML = pinMarkup;
    for (const node of nodes) {
      node.pin.x = node.x;
      node.pin.y = node.y;
      node.pin.radius = node.R;
      node.pin.lane = lanes.get(node.pin.id);
    }
  };

  const pointOnArc = (
    lane: { x: number; y: number; a: number; b: number },
    target: Point,
    q: number,
  ): [number, number] => {
    const r = 1 - q;
    return [
      r * r * lane.x + 2 * r * q * lane.a + q * q * target.x,
      r * r * lane.y + 2 * r * q * lane.b + q * q * target.y,
    ];
  };
  let frame = 0;
  const paint = (time: number) => {
    if (!active) return;
    frame = requestAnimationFrame(paint);
    if (!context || !vw || !vh) return;
    context.clearRect(0, 0, vw, vh);
    if (reduced) {
      dots = [];
      bursts = [];
      return;
    }
    context.lineCap = "round";
    const ink = (name: string) =>
      getComputedStyle(document.documentElement)
        .getPropertyValue(name)
        .trim() || "#000";
    if (!state.paused)
      for (const id of hotSources) {
        const lane = lanes.get(id);
        if (!lane) continue;
        for (const offset of [0, 0.5]) {
          const f = (time / 1600 + offset) % 1;
          context.globalAlpha = (1 - f) * 0.7;
          context.strokeStyle = ink("--danger");
          context.lineWidth = 2;
          context.beginPath();
          context.arc(lane.x, lane.y, lane.R + f * 26, 0, Math.PI * 2);
          context.stroke();
        }
      }
    if (!state.paused) {
      dots = dots.filter((dot) => {
        const lane = lanes.get(dot.src);
        if (!lane) return false;
        const f = (time - dot.t) / dot.ms;
        const blocked = dot.event.blocked || dot.event.result === "blocked";
        if (f < 0) return true;
        const [x, y] = pointOnArc(lane, hub, Math.min(1, f));
        if (blocked && Math.hypot(x - hub.x, y - hub.y) < hub.R + 7) {
          const angle = Math.atan2(y - hub.y, x - hub.x);
          if (bursts.length < 100)
            bursts.push({
              t: time,
              n: angle,
              p: Array.from(
                { length: 6 },
                () =>
                  [angle + (Math.random() - 0.5) * 2.2, 12 + Math.random() * 20] as [
                    number,
                    number,
                  ],
              ),
            });
          return false;
        }
        if (f >= 1) return false;
        const observed = dot.event.result === "observed" || dot.event.observed;
        context.strokeStyle = context.fillStyle = blocked
          ? ink("--danger")
          : observed
            ? ink("--warning")
            : dot.src === "LAN"
              ? ink("--lan")
              : ink("--success");
        let px = x,
          py = y;
        for (let i = 1; i <= 4; i++) {
          const [sx, sy] = pointOnArc(lane, hub, Math.max(0, f - i * 0.018));
          context.globalAlpha = 0.55 - i * 0.11;
          context.lineWidth = dot.r * (1.5 - i * 0.2);
          context.beginPath();
          context.moveTo(px, py);
          context.lineTo(sx, sy);
          context.stroke();
          px = sx;
          py = sy;
        }
        context.globalAlpha = 1;
        context.beginPath();
        context.arc(x, y, dot.r, 0, Math.PI * 2);
        context.fill();
        return true;
      });
      bursts = bursts.filter((burst) => {
        const f = (time - burst.t) / 520;
        if (f >= 1) return false;
        context.strokeStyle = context.fillStyle = ink("--danger");
        context.globalAlpha = 1 - f;
        context.lineWidth = 4;
        context.beginPath();
        context.arc(hub.x, hub.y, hub.R + 5, burst.n - 0.38, burst.n + 0.38);
        context.stroke();
        for (const [angle, distance] of burst.p) {
          const s = hub.R + 7 + distance * (1 - (1 - f) ** 2);
          context.beginPath();
          context.arc(
            hub.x + Math.cos(angle) * s,
            hub.y + Math.sin(angle) * s,
            1.8 * (1 - f) + 0.3,
            0,
            Math.PI * 2,
          );
          context.fill();
        }
        return true;
      });
    }
    context.globalAlpha = 1;
  };
  frame = requestAnimationFrame(paint);

  const zoom = (factor: number) => {
    if (factor > 1 && state.activeSource) {
      const shape = projection.byCode.get(state.activeSource);
      if (shape) {
        cx = shape.center.x;
        cy = shape.center.y;
      }
    }
    z = Math.max(1, Math.min(8, z * factor));
    draw();
  };
  container.querySelector("#live-zin")?.addEventListener("click", () => zoom(1.5));
  container.querySelector("#live-zout")?.addEventListener("click", () => zoom(1 / 1.5));
  container.querySelector("#live-fit")?.addEventListener("click", () => {
    const active = pins.filter((pin) => !pin.lan && pin.point);
    if (z > 1.01 || !active.length) {
      z = 1;
      cx = MW / 2;
      cy = H / 2;
    } else {
      const xs = [...active.map((p) => p.point.x), hub.x / Math.min(vw / MW, vh / H)];
      const ys = [...active.map((p) => p.point.y), hub.y / Math.min(vw / MW, vh / H)];
      const minPX = Math.min(...xs),
        maxPX = Math.max(...xs),
        minPY = Math.min(...ys),
        maxPY = Math.max(...ys);
      const baseK = Math.min(vw / MW, vh / H) || 1;
      z = Math.max(
        1.02,
        Math.min(5, vw / baseK / (maxPX - minPX + 300), vh / baseK / (maxPY - minPY + 220)),
      );
      cx = (minPX + maxPX) / 2;
      cy = (minPY + maxPY) / 2;
    }
    draw();
  });
  container.addEventListener("pointerdown", (event) => {
    if ((event.target as HTMLElement).closest(".live-zoom")) return;
    drag = { x: event.clientX, y: event.clientY, cx, cy };
    moved = false;
  });
  const onMove = (event: PointerEvent) => {
    if (!drag || z < 1.01) return;
    const dx = event.clientX - drag.x,
      dy = event.clientY - drag.y;
    if (!moved && Math.hypot(dx, dy) < 5) return;
    moved = true;
    container.classList.add("drag");
    const k = Math.min(vw / MW, vh / H) * z;
    cx = drag.cx - dx / k;
    cy = drag.cy - dy / k;
    draw();
  };
  const onUp = () => {
    drag = null;
    container.classList.remove("drag");
    setTimeout(() => {
      moved = false;
    }, 0);
  };
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", onUp);
  window.addEventListener("pointercancel", onUp);
  container.addEventListener("click", (event) => {
    if (moved) return;
    const target = event.target as Element;
    if (target.closest(".live-zoom")) return;
    const pin = target.closest<SVGElement>(".live-pin");
    const id = pin?.dataset.src || (target as HTMLElement).dataset?.c;
    if (id && lanes.has(id)) options.onSource(id);
  });
  const layout = new ResizeObserver(() => draw());
  layout.observe(container);
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const motionChange = () => {
    reduced = motion.matches;
    if (reduced) {
      dots = [];
      bursts = [];
    }
  };
  motion.addEventListener("change", motionChange);

  return {
    update(next: LiveSummary, minute: LiveSummary, nextState: MapState) {
      summary = next;
      state = nextState;
      hotSources = new Set(
        minute.incidents.items
          .filter((incident) => incident.level === "attack" && !incident.lan)
          .map((incident) => incident.sources[0]?.country || "")
          .filter(Boolean),
      );
      draw();
    },
    spawn(events: LiveEvent[]) {
      if (reduced || state.paused) return;
      if (!events.length) return;
      const room = dotsLimit - dots.length;
      if (room <= 0) return;
      const step = Math.max(1, Math.ceil(events.length / Math.min(20, room)));
      const now = performance.now();
      for (let index = 0; index < events.length && dots.length < dotsLimit; index += step) {
        const event = events[index];
        const src = event.source_network === "lan" ? "LAN" : event.country;
        if (!lanes.has(src)) continue;
        dots.push({
          event,
          src,
          t: now + Math.random() * 250,
          ms: 1300 + Math.random() * 400,
          r:
            dots.length < 90
              ? 2.4
              : 2.2,
        });
      }
    },
    setPaused(paused: boolean) {
      state = { ...state, paused };
    },
    dispose() {
      active = false;
      cancelAnimationFrame(frame);
      layout.disconnect();
      motion.removeEventListener("change", motionChange);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
    },
  };
}
