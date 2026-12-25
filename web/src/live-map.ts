import { hideLocalTraffic, saveHideLocalTraffic } from "./map-preferences";
import { mountLocalFlow } from "./local-flow";
import type { FlowDetail } from "./local-flow";
import type { Site } from "./types";
import { localLocationNote } from "./location";
import { world } from "./world";
import { esc, heading } from "./ui";
import { clientAddress, responseSource } from "./response-status";
type MapPoint = { latitude: number; longitude: number };
function project(point?: MapPoint) {
  return point &&
    Number.isFinite(point.latitude) &&
    Number.isFinite(point.longitude) &&
    Math.abs(point.latitude) <= 90 &&
    Math.abs(point.longitude) <= 180
    ? { x: point.longitude + 180, y: 90 - point.latitude }
    : undefined;
}
type GatewayLocation = {
  country: string;
  public_ip: string;
  region?: string;
  map_point?: MapPoint;
};
type Event = {
  map_point?: MapPoint;
  id: number;
  at: string;
  site_id: number;
  site_name: string | null;
  method: string;
  status: number;
  blocked: boolean;
  peer: string;
  country: string;
  region_name: string;
  client_objects?: string[];
  response_source: string;
  location_source?: string;
  location_reference_ip?: string;
  source_network?: string;
};
type AppTotal = {
  site_id: number;
  allowed?: number;
  blocked?: number;
  internet?: { allowed?: number; blocked?: number };
  lan?: { allowed?: number; blocked?: number };
};
type AppStatus = {
  site_id: number;
  status?: string;
  usual?: number | null;
  trend_blocked?: number[];
  trend_lan_blocked?: number[];
};
type FlowSnapshot = {
  events: Event[];
  totals?: AppTotal[];
  statuses?: AppStatus[];
  shared?: string;
};
type C = {
  api: <T>(p: string) => Promise<T>;
  sites: () => Site[];
  handleError: (e: unknown) => Promise<void>;
};
export function makeLiveMap(c: C) {
  let active = false,
    generation = 0,
    timer: ReturnType<typeof setTimeout> | undefined;
  let dispose = () => {};
  const effects = new Set<ReturnType<typeof setTimeout>>();
  const stop = () => {
    active = false;
    generation++;
    clearTimeout(timer);
    effects.forEach(clearTimeout);
    effects.clear();
    dispose();
    dispose = () => {};
  };
  async function mount(view: HTMLElement) {
    stop();
    active = true;
    let hideLocal = hideLocalTraffic();
    let selected = "",
      paused = false,
      first = true;
    const seen = new Set<number>();
    let reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
    view.innerHTML =
      heading(
        "Live traffic map",
        "Traffic observed by this gateway. Green passed WAF checks; red was blocked.",
        '<a class="secondary" href="#dashboard">Back to dashboard</a>',
      ) +
      `<div class="live-controls"><label class="field">Application<select aria-label="Live map application"><option value="">All proxy hosts</option>${c
        .sites()
        .map((s) => `<option value="${s.id}">${esc(s.name)}</option>`)
        .join(
          "",
        )}</select></label><label class="check"><input type="checkbox" data-live-follow ${reduced ? "" : "checked"}><span>Follow new requests</span></label><span data-live-state role="status">Connecting…</span></div><section class="dashboard-panel live-map-panel"><div class="live-map-legend"><span class="live-allowed">● Allowed</span><span class="live-blocked">● Blocked</span><span data-live-counts></span></div><svg class="live-world" viewBox="0 5 360 170" role="img" aria-label="Observed requests by country; gateway uses the configured country when available"><g>${world.map((country) => `<path d="${country.path}" data-live-country="${esc(country.code)}" class="live-country"><title>${esc(country.name)}</title></path>`).join("")}</g><g data-live-effects aria-hidden="true"></g><g class="live-gateway"><g data-unknown-marker><circle cx="25" cy="155" r="2"/><text x="30" y="156" data-unknown-label>Unknown / private</text></g><g data-gateway-marker transform="translate(185 155)"><circle r="2.5"/><text x="5" y="1" data-gateway-label>Aegis · location unavailable</text></g></g></svg><p class="muted">Locations use approximate regional coordinates from the local City/region database when available, with a country-area fallback. They are not precise client locations. Aegis uses the configured Gateway public IP location; the fallback marker below the map means its location is unavailable. Unknown/private locations use a separate logical marker and remain in the log. Enable local Geo data from Dashboard to locate public clients.</p><small>IP geolocation by <a href="https://db-ip.com" target="_blank" rel="noreferrer">DB-IP</a> · Map boundaries: Natural Earth</small></section><section class="dashboard-panel" data-local-flow></section><section class="dashboard-panel"><div class="section-heading"><h2>Live request log</h2><span>Green = allowed · red = blocked</span></div><div class="table-wrap live-log" role="region" aria-label="Live request log" tabindex="0"><table><thead><tr><th scope="col">Time</th><th scope="col">Proxy host</th><th scope="col">Client</th><th scope="col">Location</th><th scope="col">Result</th><th scope="col">HTTP / source</th><th scope="col">Details</th></tr></thead><tbody data-live-rows></tbody></table><p data-live-empty class="muted">Waiting for completed requests…</p></div><p class="muted">Completed requests arrive after asynchronous logging, usually with a 1–2 second delay; long streams appear when they finish. Each refresh reads up to 200 recorded requests from the last minute; this is a best-effort live view. The log retains 200 rows and animations are capped at 30 simultaneous effects. Activity provides the persisted request records.</p></section>`;
    const select = view.querySelector<HTMLSelectElement>("select")!,
      follow = view.querySelector<HTMLInputElement>("[data-live-follow]")!,
      state = view.querySelector<HTMLElement>("[data-live-state]")!,
      body = view.querySelector<HTMLElement>("[data-live-rows]")!,
      log = view.querySelector<HTMLElement>(".live-log")!,
      layer = view.querySelector<SVGGElement>("[data-live-effects]")!;
    const countryPaths = new Map<string, SVGPathElement>();
    view
      .querySelectorAll<SVGPathElement>("[data-live-country]")
      .forEach((path) => countryPaths.set(path.dataset.liveCountry!, path));
    const countryNames = new Map(
      world.map((country) => [country.code, country.name]),
    );
    let destination = { x: 185, y: 155 };
    const applyFlowControls = () =>
      updateFlow.setControls(hideLocal, paused);
    function setPaused(next: boolean) {
      paused = next;
      generation++;
      clearTimeout(timer);
      state.textContent = paused
        ? "Paused · WAF protection continues"
        : "Reconnecting…";
      effects.forEach(clearTimeout);
      effects.clear();
      layer.replaceChildren();
      applyFlowControls();
      if (!paused) void poll();
    }
    function setHideLan(next: boolean) {
      hideLocal = next;
      saveHideLocalTraffic(hideLocal);
      applyFlowControls();
      select.dispatchEvent(new Event("change"));
    }
    const updateFlow = mountLocalFlow(
      view.querySelector<HTMLElement>("[data-local-flow]")!,
      c.sites(),
      (id) => {
        select.value = id;
        select.dispatchEvent(new Event("change"));
      },
      {
        hideLan: hideLocal,
        paused,
        onHideLan: setHideLan,
        onPause: setPaused,
        loadDetail: (siteId, source) =>
          c.api<FlowDetail>(
            `/live-traffic/applications/${siteId}` +
              (source ? `?source=${source}` : ""),
          ),
      },
    );
    let snapshot: FlowSnapshot = { events: [] };
    const showFlow = (fresh: Event[], current: boolean) => {
      updateFlow.update(snapshot.events, selected, fresh, {
        totals: snapshot.totals,
        statuses: snapshot.statuses,
        sharedPrivateClient: snapshot.shared || "",
        current,
      });
    };
    function positionGateway(location?: GatewayLocation) {
      const bounds = countryPaths.get(location?.country || "")?.getBBox();
      const regional = project(location?.map_point);
      destination =
        regional ||
        (bounds && bounds.width
          ? { x: bounds.x + bounds.width / 2, y: bounds.y + bounds.height / 2 }
          : { x: 185, y: 155 });
      const marker = view.querySelector<SVGGElement>("[data-gateway-marker]")!;
      marker.setAttribute(
        "transform",
        `translate(${destination.x} ${destination.y})`,
      );
      marker.dataset.country = bounds ? location!.country : "";
      marker.dataset.precision = regional
        ? "regional"
        : bounds
          ? "country"
          : "unknown";
      const label = view.querySelector<SVGTextElement>("[data-gateway-label]")!;
      label.textContent = bounds
        ? "Aegis · " +
          (location!.region ? location!.region + ", " : "") +
          countryNames.get(location!.country)
        : "Aegis · location unavailable";
      label.setAttribute("x", destination.x > 290 ? "-5" : "5");
      label.setAttribute("text-anchor", destination.x > 290 ? "end" : "start");
    }
    function animate(event: Event) {
      if (reduced || effects.size >= 30) return;
      const path = countryPaths.get(event.country);
      const bounds = path?.getBBox();
      const regional = project(event.map_point);
      let x =
          regional?.x ??
          (bounds && bounds.width ? bounds.x + bounds.width / 2 : 25),
        y =
          regional?.y ??
          (bounds && bounds.height ? bounds.y + bounds.height / 2 : 155);
      if (Math.abs(x - destination.x) < 1 && Math.abs(y - destination.y) < 1)
        x -= 4;
      const node = document.createElementNS("http://www.w3.org/2000/svg", "g");
      node.setAttribute(
        "class",
        event.blocked ? "live-blocked" : "live-allowed",
      );
      const arc = document.createElementNS(node.namespaceURI, "path");
      arc.setAttribute(
        "d",
        `M${x},${y} Q${(x + destination.x) / 2},${Math.max(8, Math.min(y, destination.y) - 28)} ${destination.x},${destination.y}`,
      );
      arc.setAttribute("pathLength", "1");
      arc.setAttribute("class", "live-flow");
      const pulse = document.createElementNS(node.namespaceURI, "circle");
      pulse.setAttribute("cx", String(x));
      pulse.setAttribute("cy", String(y));
      pulse.setAttribute("r", "2");
      pulse.setAttribute("class", "live-pulse");
      node.append(arc, pulse);
      layer.append(node);
      const cleanup = setTimeout(() => {
        node.remove();
        effects.delete(cleanup);
      }, 1800);
      effects.add(cleanup);
    }
    function append(events: Event[]) {
      let removedHeight = 0;
      const oldTop = log.scrollTop;
      body.insertAdjacentHTML(
        "beforeend",
        events
          .map(
            (event) =>
              `<tr class="${event.blocked ? "live-row-blocked" : "live-row-allowed"}"><td>${esc(new Date(event.at).toLocaleTimeString())}</td><td>${esc(event.site_name || "Deleted proxy host #" + event.site_id)}</td><td>${clientAddress(event.peer, event.client_objects)}</td><td>${esc(countryNames.get(event.country) || (event.location_source?.startsWith("local_") ? "Local network · location unavailable" : "Unknown location"))}${localLocationNote(event) ? `<small>${esc(localLocationNote(event))}</small>` : ""}${event.region_name ? `<small>${esc(event.region_name)}</small>` : ""}</td><td><span class="badge ${event.blocked ? "danger" : "success"}">${event.blocked ? "Blocked" : "Allowed"}</span></td><td>${esc(event.method)} · ${event.status}<small>${esc(responseSource(event.response_source))}</small></td><td><button type="button" class="secondary compact" data-action="request-details" data-id="${event.id}">View details</button></td></tr>`,
          )
          .join(""),
      );
      while (body.children.length > 200) {
        removedHeight += (body.firstElementChild as HTMLElement).offsetHeight;
        body.firstElementChild!.remove();
      }
      if (body.children.length)
        view.querySelector<HTMLElement>("[data-live-empty]")!.hidden = true;
      log.scrollTop = follow.checked
        ? log.scrollHeight
        : Math.max(0, oldTop - removedHeight);
    }
    async function poll() {
      if (!active || !view.isConnected || paused) return;
      if (document.hidden) {
        timer = setTimeout(poll, 1000);
        return;
      }
      const stamp = ++generation;
      const query = new URLSearchParams();
      if (selected) query.set("site_id", selected);
      if (hideLocal) query.set("exclude_local", "true");
      try {
        const report = await c.api<{
          events: Event[];
          gateway_location?: GatewayLocation;
          shared_private_client?: string;
          application_totals?: AppTotal[];
          application_status?: AppStatus[];
        }>("/live-traffic" + (query.size ? "?" + query.toString() : ""));
        if (!active || stamp !== generation || !view.isConnected) return;
        positionGateway(report.gateway_location);
        const unknown = report.events.filter(
          (event) => !countryPaths.has(event.country) && !event.map_point,
        ).length;
        view
          .querySelector<SVGGElement>("[data-unknown-marker]")!
          .setAttribute("visibility", unknown ? "visible" : "hidden");
        view.querySelector<SVGTextElement>(
          "[data-unknown-label]",
        )!.textContent = "Unknown / private · " + unknown;
        snapshot = {
          events: report.events,
          totals: report.application_totals,
          statuses: report.application_status,
          shared: report.shared_private_client,
        };
        const fresh = report.events.filter((event) => !seen.has(event.id));
        showFlow(first ? [] : fresh, true);
        report.events.forEach((event) => seen.add(event.id));
        while (seen.size > 2000) seen.delete(seen.values().next().value!);
        const visible = first ? fresh.slice(-20) : fresh;
        append(visible);
        if (!first) fresh.slice(-30).forEach(animate);
        first = false;
        const blocked = report.events.filter((event) => event.blocked).length;
        view.querySelector<HTMLElement>("[data-live-counts]")!.textContent =
          `Recent window: ${report.events.length - blocked} allowed · ${blocked} blocked`;
        if (state.textContent !== "Live · refreshes every second")
          state.textContent = "Live · refreshes every second";
      } catch (error) {
        if (!active || stamp !== generation) return;
        state.textContent = "Connection interrupted · retrying";
        showFlow([], false);
        await c.handleError(error);
      } finally {
        if (active && view.isConnected && !paused && stamp === generation)
          timer = setTimeout(poll, 1000);
      }
    }
    select.onchange = () => {
      selected = select.value;
      showFlow([], false);
      generation++;
      clearTimeout(timer);
      seen.clear();
      body.innerHTML = "";
      first = true;
      view.querySelector<HTMLElement>("[data-live-empty]")!.hidden = false;
      effects.forEach(clearTimeout);
      effects.clear();
      layer.replaceChildren();
      if (!paused) void poll();
    };
    follow.onchange = () => {
      if (follow.checked) log.scrollTop = log.scrollHeight;
    };
    log.addEventListener(
      "wheel",
      (event) => {
        if (event.deltaY < 0) follow.checked = false;
      },
      { passive: true },
    );
    log.addEventListener(
      "touchmove",
      () => {
        follow.checked = false;
      },
      { passive: true },
    );
    log.addEventListener("keydown", (event) => {
      if (["ArrowUp", "PageUp", "Home"].includes(event.key))
        follow.checked = false;
    });
    const preference = matchMedia("(prefers-reduced-motion: reduce)");
    const change = () => {
      reduced = preference.matches;
      if (reduced) {
        effects.forEach(clearTimeout);
        effects.clear();
        layer.replaceChildren();
      }
    };
    preference.addEventListener("change", change);
    const cleanup = stop;
    const observer = new MutationObserver(() => {
      if (!view.isConnected) {
        cleanup();
        preference.removeEventListener("change", change);
        observer.disconnect();
      }
    });
    dispose = () => {
      updateFlow.dispose();
      preference.removeEventListener("change", change);
      observer.disconnect();
    };
    observer.observe(document.getElementById("app")!, {
      childList: true,
      subtree: true,
    });
    await poll();
  }
  return { mount, stop };
}
