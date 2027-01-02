// The Live page: status first, then the map and applications, the trend,
// ranked lists and the request log, with one filter for everything. Every
// figure, status, label and advice comes from the shared summary; the bounded
// event tail feeds the log and the moving dots.
import type { ReadOptions } from "./data-store";
import type { Site } from "./types";
import type {
  LiveSummary,
  LiveFeed,
  LiveEvent,
  LiveAttackers,
  LiveGroupAction,
  LiveGroupPreview,
  LivePrivateRefusal,
} from "./live-types";
import {
  EMPTY_FILTERS,
  filterParams,
  attackerParams,
  filterChips,
  hasFilter,
  incidentShortcut,
  type LiveFilters,
  type LiveFilterState,
} from "./live-query";
import {
  renderAttackers,
  groupActionPreviewMarkup,
} from "./live-attackers";
import { confirmDialog } from "./confirm-dialog";
import { showActionReport } from "./action-report";
import { updateVerdict, copySummaryText } from "./live-status";
import {
  privateRefusalNoticesMarkup,
  confirmAllowNetwork,
  allowNetworkBody,
} from "./live-notices";
import { mountLiveMap } from "./live-world";
import { mountLiveReach } from "./live-reach";
import {
  renderChart,
  bindChartTooltip,
  renderTops,
  toggleTopList,
} from "./live-trend";
import {
  renderLog,
  bindLog,
  copyCsv,
  toggleButtonPressed,
  setLogRows,
  logShown,
} from "./live-log";
import {
  countryNames,
  n0,
  many,
  windowPhrase,
  copyText,
} from "./live-format";
import { setText, swapHtml } from "./live-dom";
import { esc } from "./ui";

type C = {
  api: <T>(
    p: string,
    m?: string,
    b?: unknown,
    options?: ReadOptions,
  ) => Promise<T>;
  sites: () => Site[];
  handleError: (e: unknown) => Promise<void>;
  openEditor: (title: string, html: string) => void;
  canManage: () => boolean;
};

type State = {
  filters: LiveFilters;
  q: string;
  range: number;
  analyst: boolean;
  paused: boolean;
  connected: boolean;
  minute: LiveSummary | null;
  window: LiveSummary | null;
  attackers: LiveAttackers | null;
  attackersAt: number;
  attackersDue: boolean;
  actions: LiveGroupAction[];
  feed: LiveFeed | null;
  events: LiveEvent[];
  seen: Set<number>;
  waiting: Set<number>;
  openId: number;
  rows: number;
};

const VIEW_KEY = "aegis-live-view";

function storedView(): boolean {
  try {
    return localStorage.getItem(VIEW_KEY) === "analyst";
  } catch {
    return false;
  }
}

function saveView(analyst: boolean): void {
  try {
    localStorage.setItem(VIEW_KEY, analyst ? "analyst" : "simple");
  } catch {
    /* The view works when browser storage is disabled. */
  }
}

const HELP = `<details class="live-panel live-help"><summary>How to read this</summary><ul>
<li>Each moving dot is a sample of recent requests. Blocked requests break on the edge of Aegis; allowed ones pass through and continue to their application on the right. The figures and lists hold every recorded request of the selected time.</li>
<li>Selecting a country, your network, an application, an address, a kind or a rule filters every section. Press Escape to clear.</li>
<li>Status compares the last minute with what is usual for the application: 10 or more blocked and more than twice usual is more than normal; 20 or more and more than six times is under attack. A device on your network with a blocked request is always flagged. Aegis learns what is usual from your own traffic.</li>
<li>Amber means an application only watches: Aegis let the request in, but its rules would have blocked it.</li>
<li>The log shows the newest requests from the last minute, up to 200. Each row records a short path class and never a query string. Open a row or View request details for the retained record.</li>
<li>Addresses that belong together shows groups sharing the connection fingerprint or matched rules plus one more sign, with what got through to the application.</li>
<li>Locations are approximate and appear from the local City database when it is installed. A country shows where traffic came from, not who sent it. Map shapes: Natural Earth. IP geolocation by DB-IP.</li>
</ul></details>`;

function shellMarkup(): string {
  return `<div class="live-page simple">
<header class="live-bar"><h1><svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 12l2 2 4-4"/></svg>Aegis live</h1>
<div class="live-seg" id="live-view" role="group" aria-label="Level of detail"><button type="button" data-view="simple" aria-pressed="true">Simple</button><button type="button" data-view="analyst" aria-pressed="false">Analyst</button></div>
<button type="button" class="live-btn" id="live-pause" aria-pressed="false">Pause</button>
<button type="button" class="live-btn" id="live-wall">Wall view</button>
</header>
<section class="live-verdict" id="live-verdict" aria-label="Status now"><div class="live-say"><svg class="live-vicon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path id="live-vi" d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 12l2 2 4-4"/></svg><div><h2 id="live-vh" role="status" aria-live="polite" aria-atomic="true"></h2><p id="live-vp"></p><p class="live-do" id="live-vd"></p><div class="live-acts" id="live-va"></div><div class="live-notices" id="live-notices" hidden></div></div></div><dl class="live-figs" id="live-figs"></dl></section>
<p class="live-conn" id="live-conn" role="status" hidden>Connection interrupted · retrying</p>
<div class="live-tools"><input id="live-q" type="search" placeholder="Find an app, country, address or rule" aria-label="Find an app, country, address or rule" autocomplete="off">
<div class="live-seg" id="live-range" role="group" aria-label="Time shown"><button type="button" data-range="1" aria-pressed="false">1 min</button><button type="button" data-range="5" aria-pressed="false">5 min</button><button type="button" data-range="30" aria-pressed="true">30 min</button></div>
<div class="live-chips" id="live-chips" hidden></div><small id="live-msg" class="live-msg" role="status" aria-live="polite"></small></div>
<div class="live-duo">
<section class="live-panel live-map-panel" aria-label="Where traffic comes from"><div class="live-ph"><h2>Where traffic comes from</h2><p id="live-map-summary"></p></div>
<div class="live-map" id="live-map"><svg id="live-base" aria-hidden="true"><g id="live-land"></g><g id="live-arcs"></g></svg><canvas id="live-map-cv" aria-hidden="true"></canvas><svg id="live-map-svg" role="img" aria-label="World map of requests arriving at Aegis. The lists below hold the same figures."><g id="live-pins"></g></svg><div class="live-zoom"><button type="button" class="live-btn" id="live-zin" aria-label="Zoom in">+</button><button type="button" class="live-btn" id="live-zout" aria-label="Zoom out">−</button><button type="button" class="live-btn" id="live-fit">Fit to traffic</button></div></div>
<p class="live-key"><span><i style="color:var(--success)"></i>Allowed</span><span><i style="color:var(--danger)"></i>Blocked at Aegis</span><span><i style="color:var(--warning)"></i>Watched only, let through</span><span><i style="color:var(--lan)"></i>Your network</span></p>
<p class="live-foot">Approximate locations · Dots are a sample of recent requests · IP geolocation by DB-IP · Map: Natural Earth.</p></section>
<section class="live-panel live-reach" aria-label="What it reaches"><div class="live-ph"><h2>What it reaches</h2><p>Pick an app to focus on it</p></div><div class="live-route" id="live-route"><canvas id="live-route-cv" aria-hidden="true"></canvas><div class="live-gate" id="live-gate"><svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 12l2 2 4-4"/></svg><b id="live-g1"></b>let in<b class="no" id="live-g2"></b>stopped</div><ul class="live-apps" id="live-apps"></ul></div><details class="live-idle" id="live-idle" hidden><summary id="live-idle-n"></summary><div id="live-idle-l"></div></details></section>
</div>
<section class="live-panel" id="live-trend" aria-label="Traffic trend"><div class="live-ph"><h2 id="live-trend-title">Last 30 minutes</h2><p id="live-trend-note"></p></div><div class="live-chart" id="live-chart"><svg id="live-bars" viewBox="0 0 600 100" preserveAspectRatio="none" role="img" aria-label="Requests in each half minute. Allowed above the line, blocked below."></svg><div class="live-tip" id="live-tip" hidden></div><footer><span id="live-from"></span><span>Allowed above, blocked below</span><span id="live-to">Now</span></footer></div></section>
<section class="live-panel live-tops-panel" id="live-top" aria-label="Who and what"><div class="live-ph"><h2>Who and what</h2><p>Select any line to filter everything</p></div><div class="live-tops" id="live-tops"></div></section>
<section class="live-panel" id="live-attackers" aria-label="Addresses that belong together"><div class="live-ph"><h2>Addresses that belong together</h2><p id="live-attackers-state" role="status"></p></div><div id="live-attackers-body"><p class="live-none">Checking addresses&hellip;</p></div><div id="live-attackers-editor" class="live-gact-editor" hidden></div></section>
<section class="live-panel" id="live-log" aria-label="Live request log"><div class="live-ph"><h2>Live request log</h2><p id="live-log-state" role="status"></p><div class="live-seg" id="live-result" role="group" aria-label="Results shown"><button type="button" data-result="" aria-pressed="true">All</button><button type="button" data-result="blocked" aria-pressed="false">Blocked</button><button type="button" data-result="allowed" aria-pressed="false">Allowed</button></div></div><div class="live-scroll" id="live-scroll" tabindex="0" role="region" aria-label="Request log"><table><thead id="live-thead"></thead><tbody id="live-tbody"></tbody></table></div><p class="live-log-note">Each row records a bounded path class and no query string; open a row or View request details for the retained record.</p><div class="live-lf"><button type="button" class="live-btn" id="live-more">Show more</button><button type="button" class="live-btn pro" id="live-csv">Copy these rows as CSV</button><small id="live-copy-state" role="status"></small></div></section>
${HELP}
</div><button type="button" class="live-btn live-exit" id="live-exit-wall" hidden>Exit wall view</button>`;
}

function initialState(): State {
  return {
    filters: { ...EMPTY_FILTERS },
    q: "",
    range: 30,
    analyst: storedView(),
    paused: false,
    connected: true,
    minute: null,
    window: null,
    attackers: null,
    attackersAt: 0,
    attackersDue: true,
    actions: [],
    feed: null,
    events: [],
    seen: new Set(),
    waiting: new Set(),
    openId: 0,
    rows: 50,
  };
}

export function makeLivePage(c: C) {
  // Every live read must reach the gateway; a cached feed would freeze the
  // page, and live filter variants are not kept in the store.
  const readLive = <T>(path: string): Promise<T> =>
    c.api<T>(path, "GET", undefined, { fresh: true, remember: false });
  let active = false;
  let generation = 0;
  let attackerGeneration = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let dispose = () => {};
  let state = initialState();
  let pressed = false;
  // Set on a pause and on a reset during a pause: the next paused tick marks
  // the feed it fetched as a baseline before counting, so the waiting figure
  // holds only requests that arrive from that moment.
  let pausedBaseline = false;
  let searchTimer: ReturnType<typeof setTimeout> | undefined;
  const stop = () => {
    active = false;
    generation++;
    attackerGeneration++;
    clearTimeout(timer);
    clearTimeout(searchTimer);
    dispose();
    dispose = () => {};
  };

  async function mount(view: HTMLElement) {
    stop();
    active = true;
    pausedBaseline = false;
    state = initialState();
    view.innerHTML = shellMarkup();
    const root = view.querySelector<HTMLElement>(".live-page")!;
    const exitWall = view.querySelector<HTMLButtonElement>("#live-exit-wall")!;
    const search = root.querySelector<HTMLInputElement>("#live-q")!;
    const message = root.querySelector<HTMLElement>("#live-msg");
    const copyState = root.querySelector<HTMLElement>("#live-copy-state");
    const pauseButton = root.querySelector<HTMLButtonElement>("#live-pause")!;
    const wallButton = root.querySelector<HTMLButtonElement>("#live-wall")!;

    const setView = (analyst: boolean) => {
      state.analyst = analyst;
      saveView(analyst);
      root.classList.toggle("analyst", analyst);
      root.classList.toggle("simple", !analyst);
      for (const button of root.querySelectorAll<HTMLButtonElement>("#live-view button"))
        button.setAttribute("aria-pressed", String((button.dataset.view === "analyst") === analyst));
      paint(true);
    };
    const pressRange = () => {
      for (const button of root.querySelectorAll<HTMLButtonElement>("#live-range button"))
        button.setAttribute("aria-pressed", String(Number(button.dataset.range) === state.range));
    };
    const pressResult = () => toggleButtonPressed(root, state.filters.res);

    const map = mountLiveMap(root.querySelector<HTMLElement>("#live-map")!, {
      onSource: (src) => toggleFilter("src", src),
      onArrival: (event) => reach.spawn(event),
    });
    const reach = mountLiveReach(root.querySelector<HTMLElement>(".live-reach")!, {
      onApp: (id) => toggleFilter("app", id),
    });
    bindChartTooltip(root);

    const resetLog = () => {
      state.events = [];
      state.seen.clear();
      state.waiting.clear();
      state.openId = 0;
      state.rows = 50;
      setLogRows(50);
    };
    const resetAndPoll = () => {
      resetLog();
      state.attackersDue = true;
      attackerGeneration++;
      if (state.paused) {
        // Restart the paused poll rather than leaving it to its pending tick:
        // the generation bump drops any tick in flight, and the fresh tick
        // takes the feed it fetches as the baseline before counting (see
        // pollPaused). The last feed was fetched with the previous filter, so
        // seeding seen from it would count the whole wider feed as waiting when
        // a reset clears or widens a filter. Cancelling the paused timer
        // without rescheduling is what froze the count when a search debounce
        // or a range change landed during a pause: poll() returns at once
        // while paused, so nothing was left to reschedule pollPaused.
        generation++;
        clearTimeout(timer);
        pausedBaseline = true;
        void pollPaused();
        return;
      }
      generation++;
      clearTimeout(timer);
      void poll();
    };
    const toggleFilter = (key: keyof LiveFilters, value: string) => {
      const filters = { ...state.filters };
      filters[key] = filters[key] === value ? "" : value;
      state.filters = filters;
      pressResult();
      const scroll = root.querySelector<HTMLElement>("#live-scroll");
      if (scroll) scroll.scrollTop = 0;
      resetAndPoll();
    };
    const clearAll = () => {
      state.filters = { ...EMPTY_FILTERS };
      state.q = "";
      search.value = "";
      pressResult();
      resetAndPoll();
    };
    const setWall = (on: boolean) => {
      root.classList.toggle("wall", on);
      exitWall.hidden = !on;
      wallButton.hidden = on;
      if (on) {
        document.documentElement.requestFullscreen?.()?.catch(() => {});
        exitWall.focus({ preventScroll: true });
      } else {
        if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
        wallButton.focus({ preventScroll: true });
      }
      requestAnimationFrame(() => {
        if (state.window && state.minute)
          map.update(state.window, state.minute, {
            activeSource: state.filters.src,
            paused: state.paused,
          });
        paint(true);
      });
    };
    const setPaused = (next: boolean) => {
      state.paused = next;
      state.waiting.clear();
      pauseButton.textContent = next ? "Resume" : "Pause";
      pauseButton.setAttribute("aria-pressed", String(next));
      map.setPaused(next);
      if (!next) {
        // Resume: stop the paused poll before starting the live one. Its timer
        // is the shared handle the live poll's reschedule would overwrite, so
        // without cancelling it here the paused poll survives the resume and,
        // on the next pause, fires into a second pollPaused loop.
        generation++;
        clearTimeout(timer);
        pausedBaseline = false;
        void poll();
      } else {
        generation++;
        clearTimeout(timer);
        pausedBaseline = true;
        void pollPaused();
      }
      if (state.minute)
        updateVerdict(root.querySelector<HTMLElement>("#live-verdict")!, state.minute, {
          paused: state.paused,
          waiting: state.waiting.size,
          analyst: state.analyst,
          at: state.minute.coverage.at,
          window: state.window || state.minute,
        });
    };

    const noticesBox = root.querySelector<HTMLElement>("#live-notices")!;
    const renderNotices = (summary: LiveSummary) => {
      const notices = privateRefusalNoticesMarkup(summary);
      noticesBox.hidden = notices.hidden;
      swapHtml(noticesBox, notices.markup);
    };

    const paint = (force = false) => {
      if (!state.window || !state.minute) return;
      const windowSummary = state.window;
      const minute = state.minute;
      const names = countryNames(windowSummary);
      updateVerdict(root.querySelector<HTMLElement>("#live-verdict")!, minute, {
        paused: state.paused,
        waiting: state.waiting.size,
        analyst: state.analyst,
        at: minute.coverage.at,
        window: windowSummary,
      });
      renderNotices(windowSummary);
      const chips = filterChips(
        {
          filters: state.filters,
          q: state.q,
          range: state.range,
        },
        windowSummary,
      );
      const chipsBox = root.querySelector<HTMLElement>("#live-chips")!;
      chipsBox.hidden = !chips.length;
        chipsBox.innerHTML =
        chips
          .map(
            (chip) =>
              `<button type="button" class="live-chip" data-remove="${chip.key}">${esc(chip.text)} ×</button>`,
          )
          .join("") +
        (chips.length > 0
          ? '<button type="button" class="live-chip" data-clear-all>Clear all</button>'
          : "");
      const countries = windowSummary.sources.countries.length;
      const unknown = windowSummary.sources.unknown.requests;
      setText(
        root.querySelector("#live-map-summary"),
        `${many(countries, "country", "countries")} in ${windowPhrase(windowSummary.minutes)}${
          unknown ? `, ${n0(unknown)} from unknown places` : ""
        }`,
      );
      map.update(windowSummary, minute, {
        activeSource: state.filters.src,
        paused: state.paused,
      });
      reach.render(windowSummary, minute, {
        activeApp: state.filters.app,
        paused: state.paused,
        range: state.range,
      });
      renderChart(root, windowSummary);
      renderTops(root, windowSummary, {
        analyst: state.analyst,
        active: state.filters,
      });
      if (state.feed) {
        renderLog(root, state.feed.events, {
          names,
          analyst: state.analyst,
          rows: state.rows,
          openId: state.openId,
          paused: state.paused,
          force,
          resetScroll: false,
          message,
        });
      }
    };

    const refreshAttackers = async (stamp: number, query: URLSearchParams) => {
      try {
        const [data, actions] = await Promise.all([
          readLive<LiveAttackers>("/attackers?" + query.toString()),
          readLive<LiveGroupAction[]>("/attacker-group-actions").catch(
            () => state.actions,
          ),
        ]);
        if (!active || !root.isConnected || stamp !== attackerGeneration)
          return;
        state.attackers = data;
        state.actions = actions;
        renderAttackers(
          root.querySelector<HTMLElement>("#live-attackers"),
          data,
          state.actions,
          c.canManage(),
        );
      } catch {
        /* The attacker view retries on a later poll without interrupting the page. */
      }
    };
    const editor = root.querySelector<HTMLElement>("#live-attackers-editor")!;
    let pendingGroupSiteIds: number[] = [];
    const closeGroupActionEditor = () => {
      editor.hidden = true;
      editor.innerHTML = "";
      pendingGroupSiteIds = [];
    };
    const reloadAttackers = async () => {
      attackerGeneration++;
      state.attackersDue = false;
      state.attackersAt = Date.now();
      await refreshAttackers(
        attackerGeneration,
        attackerParams({ filters: state.filters, q: state.q, range: state.range }),
      );
    };
    const openGroupActionPreview = async (kind: string, index: number) => {
      const group = state.attackers?.groups[index];
      if (!group) return;
      const siteIds = (group.applications || [])
        .map((app) => app.site_id)
        .filter((id) => id > 0);
      if (!siteIds.length) return;
      try {
        const preview = await c.api<LiveGroupPreview>(
          "/attacker-group-actions/preview",
          "POST",
          {
            action: kind,
            addresses: group.addresses || [],
            site_ids: siteIds,
            minutes: state.range,
          },
        );
        pendingGroupSiteIds = siteIds;
        editor.innerHTML = groupActionPreviewMarkup(preview);
        editor.dataset.groupSigns = (group.signs || []).join(",");
        editor.dataset.groupConfidence = group.confidence || "";
        editor.dataset.groupWhy = group.why || "";
        editor.hidden = false;
        editor.querySelector<HTMLElement>("input, select, button")?.focus();
      } catch (e) {
        await c.handleError(e);
      }
    };
    const submitGroupAction = async (form: HTMLFormElement) => {
      const kind = form.dataset.actionKind || "";
      const addresses = Array.from(
        form.querySelectorAll<HTMLInputElement>('input[name="address"]:checked'),
      ).map((input) => input.value);
      if (!addresses.length) {
        setText(message, "Select at least one address.");
        return;
      }
      if (addresses.length > 16) {
        setText(message, "Select at most 16 addresses.");
        return;
      }
      const reason = String(
        form.querySelector<HTMLInputElement>('input[name="reason"]')?.value || "",
      ).trim();
      if (!reason) {
        setText(message, "Give a short reason.");
        return;
      }
      const ttl = Number(
        form.querySelector<HTMLSelectElement>('select[name="ttl_seconds"]')?.value || 3600,
      );
      try {
        await c.api<LiveGroupAction>("/attacker-group-actions", "POST", {
          action: kind,
          addresses,
          site_ids: pendingGroupSiteIds,
          ttl_seconds: ttl,
          reason,
          signs: (editor.dataset.groupSigns || "").split(",").filter(Boolean),
          confidence: editor.dataset.groupConfidence || "",
          why: editor.dataset.groupWhy || "",
        });
        closeGroupActionEditor();
        setText(message, "Group action created. It ends by itself at its end time.");
        await reloadAttackers();
      } catch (e) {
        await c.handleError(e);
      }
    };
    const changeGroupAction = async (
      path: string,
      body: unknown,
      notice: string,
    ) => {
      try {
        await c.api<unknown>(path, "POST", body);
        setText(message, notice);
        await reloadAttackers();
      } catch (e) {
        await c.handleError(e);
      }
    };

    const poll = async () => {
      if (!active || !root.isConnected || state.paused) return;
      if (document.hidden) {
        timer = setTimeout(poll, 1000);
        return;
      }
      const stamp = ++generation;
      const rangeQuery = filterParams(
        { filters: state.filters, q: state.q, range: state.range },
        true,
      );
      const minuteQuery = filterParams(
        { filters: state.filters, q: state.q, range: 1 },
        true,
      );
      const feedQuery = filterParams(
        { filters: state.filters, q: state.q, range: state.range },
        false,
      );
      let retryMs = 1000;
      try {
        const [windowBody, minuteBody, feed] = await Promise.all([
          readLive<LiveSummary>(
            "/live-traffic/summary?" + rangeQuery.toString(),
          ),
          state.range === 1
            ? Promise.resolve(null)
            : readLive<LiveSummary>(
                "/live-traffic/summary?" + minuteQuery.toString(),
              ),
          readLive<LiveFeed>(
            "/live-traffic" +
              (feedQuery.toString() ? "?" + feedQuery.toString() : ""),
          ),
        ]);
        if (!active || stamp !== generation || !root.isConnected) return;
        const minute = minuteBody || windowBody;
        state.window = windowBody;
        state.minute = minute;
        state.connected = true;
        root.querySelector<HTMLElement>("#live-conn")!.hidden = true;
        if (pressed) {
          // Hold the page still under the pointer and retry quickly; the
          // finally below owns the one reschedule timer, so this only picks
          // the delay. Setting a timer here as well would orphan it: the
          // finally overwrites the handle and clearTimeout could never cancel
          // the 250 ms one.
          retryMs = 250;
          return;
        }
        const feedEvents = [...(feed.events || [])].sort(
          (left, right) =>
            Date.parse(right.at) - Date.parse(left.at) || right.id - left.id,
        );
        state.feed = feed;
        state.events = feedEvents;
        paint(false);
        if (state.attackersDue || Date.now() - state.attackersAt >= 10000) {
          state.attackersDue = false;
          state.attackersAt = Date.now();
          void refreshAttackers(
            attackerGeneration,
            attackerParams({
              filters: state.filters,
              q: state.q,
              range: state.range,
            }),
          );
        }
        const fresh = feedEvents.filter((event) => !state.seen.has(event.id));
        feedEvents.forEach((event) => state.seen.add(event.id));
        while (state.seen.size > 2000) {
          const first = state.seen.values().next().value;
          if (first === undefined) break;
          state.seen.delete(first);
        }
        map.spawn(fresh);
        for (const event of fresh) {
          if (event.blocked || event.result === "blocked") continue;
          reach.spawn(event);
        }
      } catch (error) {
        if (!active || stamp !== generation) return;
        const wasConnected = state.connected;
        state.connected = false;
        root.querySelector<HTMLElement>("#live-conn")!.hidden = false;
        setText(root.querySelector("#live-log-state"), "Connection interrupted · retrying");
        if (wasConnected) await c.handleError(error);
      } finally {
        if (active && root.isConnected && !state.paused && stamp === generation)
          timer = setTimeout(poll, retryMs);
      }
    };

    const pollPaused = async () => {
      if (!active || !state.paused || !root.isConnected) return;
      if (document.hidden) {
        timer = setTimeout(pollPaused, 1000);
        return;
      }
      const feedQuery = filterParams(
        { filters: state.filters, q: state.q, range: state.range },
        false,
      );
      const stamp = ++generation;
      try {
        const feed = await readLive<LiveFeed>(
          "/live-traffic" +
            (feedQuery.toString() ? "?" + feedQuery.toString() : ""),
        );
        if (!active || stamp !== generation || !state.paused) return;
        const events = feed.events || [];
        if (pausedBaseline) {
          // First tick after a pause or a reset: mark the feed's own events
          // seen before counting, so the waiting figure holds only requests
          // that arrive from now on. The last feed may have been fetched with
          // an older filter, so seeding from it instead would count every
          // event of a widened feed as waiting.
          for (const event of events) state.seen.add(event.id);
          pausedBaseline = false;
        } else {
          for (const event of events)
            if (!state.seen.has(event.id)) state.waiting.add(event.id);
        }
        if (state.minute)
          updateVerdict(root.querySelector<HTMLElement>("#live-verdict")!, state.minute, {
            paused: true,
            waiting: state.waiting.size,
            analyst: state.analyst,
            at: state.minute.coverage.at,
            window: state.window || state.minute,
          });
      } catch {
        /* Pause keeps the last view; the next poll retries. */
      } finally {
        if (active && root.isConnected && state.paused && stamp === generation)
          timer = setTimeout(pollPaused, 1000);
      }
    };

    // Controls
    root.querySelector("#live-view")!.addEventListener("click", (event) => {
      const button = (event.target as HTMLElement).closest<HTMLElement>("button[data-view]");
      if (button) setView(button.dataset.view === "analyst");
    });
    root.querySelector("#live-range")!.addEventListener("click", (event) => {
      const button = (event.target as HTMLElement).closest<HTMLElement>("button[data-range]");
      if (!button) return;
      state.range = Number(button.dataset.range);
      pressRange();
      resetAndPoll();
    });
    pauseButton.addEventListener("click", () => setPaused(!state.paused));
    wallButton.addEventListener("click", () => setWall(true));
    exitWall.addEventListener("click", () => setWall(false));
    const fullscreenChange = () => {
      if (!document.fullscreenElement && root.classList.contains("wall")) setWall(false);
    };
    addEventListener("fullscreenchange", fullscreenChange);
    search.addEventListener("input", () => {
      state.q = search.value.trim();
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => resetAndPoll(), 250);
    });
    root.querySelector("#live-chips")!.addEventListener("click", (event) => {
      const button = (event.target as HTMLElement).closest<HTMLElement>("button");
      if (!button) return;
      if (button.hasAttribute("data-clear-all")) {
        clearAll();
        return;
      }
      const key = button.dataset.remove;
      if (!key) return;
      if (key === "q") {
        state.q = "";
        search.value = "";
      } else {
        state.filters = { ...state.filters, [key]: "" } as LiveFilters;
      }
      pressResult();
      resetAndPoll();
    });
    // One confirmed click adds the refused network to the allow entries of
    // the policies the notice named. Nothing changes until the operator
    // confirms, and a failed save leaves the notice in place.
    const allowPrivateNetworkNotice = async (notice: LivePrivateRefusal) => {
      if (!notice.remedy.addable || !notice.remedy.policies?.length) return;
      if (!(await confirmAllowNetwork(notice))) return;
      try {
        await c.api<unknown>(
          "/policies/allow-private-network",
          "POST",
          allowNetworkBody(notice),
        );
        setText(message, `${notice.network} added to the allow entries.`);
        await poll();
      } catch (e) {
        await c.handleError(e);
      }
    };
    root.querySelector("#live-verdict")!.addEventListener("click", (event) => {
      const target = event.target as HTMLElement;
      const allowButton = target.closest<HTMLElement>("button[data-allow-network]");
      if (allowButton && state.window) {
        const notice =
          state.window.private_refusals?.items[
            Number(allowButton.dataset.allowNetwork)
          ];
        if (notice) void allowPrivateNetworkNotice(notice);
        return;
      }
      const incident = target.closest<HTMLElement>("[data-incident-kind]");
      if (incident) {
        state.filters = incidentShortcut(
          incident.dataset.incidentKind || "",
          !!incident.dataset.incidentLan,
        );
        state.q = "";
        search.value = "";
        pressResult();
        resetAndPoll();
        return;
      }
      if (target.closest("#live-copy-summary") && state.minute) {
        copyText(copySummaryText(state.minute), message, "Summary");
      }
    });
    root.querySelector("#live-tops")!.addEventListener("click", (event) => {
      const target = event.target as HTMLElement;
      const more = target.closest<HTMLElement>("button[data-more]");
      if (more) {
        const key = more.dataset.more || "";
        toggleTopList(key);
        paint(true);
        for (const button of root.querySelectorAll<HTMLElement>("#live-tops button[data-more]"))
          if (button.dataset.more === key) button.focus({ preventScroll: true });
        return;
      }
      const button = target.closest<HTMLElement>("button[data-f]");
      if (!button) return;
      const key = button.dataset.f as keyof LiveFilters;
      toggleFilter(key, button.dataset.v || "");
    });
    root.querySelector("#live-attackers")!.addEventListener("click", (event) => {
      const target = event.target as HTMLElement;
      if (target.closest("[data-group-action-cancel]")) {
        closeGroupActionEditor();
        return;
      }
      const previewButton = target.closest<HTMLElement>("[data-group-action]");
      if (previewButton) {
        void openGroupActionPreview(
          previewButton.dataset.groupAction || "",
          Number(previewButton.dataset.groupIndex || 0),
        );
        return;
      }
      const extendButton = target.closest<HTMLElement>("[data-group-action-extend]");
      if (extendButton) {
        void (async () => {
          const id = Number(extendButton.dataset.groupActionExtend);
          if (!id) return;
          const ok = await confirmDialog({
            title: "Extend group action",
            body: "<p>Extend this group action by 1 hour? The 24-hour maximum still applies.</p>",
            action: "Extend 1 hour",
          });
          if (ok) void changeGroupAction(`/attacker-group-actions/${id}/extend`, { ttl_seconds: 3600 }, "Group action extended.");
        })();
        return;
      }
      const endButton = target.closest<HTMLElement>("[data-group-action-end]");
      if (endButton) {
        void (async () => {
          const id = Number(endButton.dataset.groupActionEnd);
          if (!id) return;
          const ok = await confirmDialog({
            title: "End group action",
            body: "<p>End this whole group action now? Every address in it is released at once.</p>",
            action: "End group action",
          });
          if (ok) void changeGroupAction(`/attacker-group-actions/${id}/end`, {}, "Group action ended.");
        })();
        return;
      }
      const removeButton = target.closest<HTMLElement>("[data-group-action-remove]");
      if (removeButton) {
        void (async () => {
          const id = Number(removeButton.dataset.groupActionRemove);
          const address = removeButton.dataset.address || "";
          if (!id || !address) return;
          const ok = await confirmDialog({
            title: "Take out one address",
            body: `<p>Take <code>${esc(address)}</code> out of this group action? The other addresses stay in effect.</p>`,
            action: "Take out address",
          });
          if (ok) void changeGroupAction(`/attacker-group-actions/${id}/members/remove`, { address }, "Address taken out.");
        })();
        return;
      }
      const addButton = target.closest<HTMLElement>("[data-group-action-add]");
      if (addButton) {
        void (async () => {
          const id = Number(addButton.dataset.groupActionAdd);
          const addresses = (addButton.dataset.addresses || "").split(",").filter(Boolean);
          if (!id || !addresses.length) return;
          const ok = await confirmDialog({
            title: "Add addresses that joined",
            body: `<p>Add ${esc(addresses.length)} new addresses to this group action? The 16-address limit and the exclusions apply.</p>`,
            action: "Add addresses",
          });
          if (ok) void changeGroupAction(`/attacker-group-actions/${id}/members`, { addresses }, "Addresses added.");
        })();
        return;
      }
      const reportButton = target.closest<HTMLElement>("[data-group-action-report]");
      if (reportButton) {
        const id = Number(reportButton.dataset.groupActionReport);
        if (id) {
          void showActionReport(
            { api: c.api, openEditor: c.openEditor },
            esc,
            "group_action",
            id,
          ).catch((e) => c.handleError(e));
        }
      }
    });
    editor.addEventListener("submit", (event) => {
      const form = event.target as HTMLFormElement;
      if (!form || form.id !== "live-group-action-form") return;
      event.preventDefault();
      void submitGroupAction(form);
    });
    bindLog(root, {
      onToggleRow: (id) => {
        state.openId = state.openId === id ? 0 : id;
        if (state.feed) {
          const names = countryNames(state.window);
          const scroll = root.querySelector<HTMLElement>("#live-scroll")!;
          const top = scroll.scrollTop;
          renderLog(root, state.feed.events, {
            names,
            analyst: state.analyst,
            rows: state.rows,
            openId: state.openId,
            paused: state.paused,
            force: true,
            resetScroll: false,
            message,
          });
          scroll.scrollTop = top;
        }
      },
      onFilterIp: (ip) => {
        if (ip) toggleFilter("ip", ip);
      },
      onFilterApp: (id) => toggleFilter("app", id),
      onResult: (result) => {
        state.filters = { ...state.filters, res: result };
        pressResult();
        root.querySelector<HTMLElement>("#live-scroll")!.scrollTop = 0;
        resetAndPoll();
      },
      onMore: () => {
        state.rows += 50;
        setLogRows(state.rows);
        if (state.feed) {
          const scroll = root.querySelector<HTMLElement>("#live-scroll")!;
          const top = scroll.scrollTop;
          renderLog(root, state.feed.events, {
            names: countryNames(state.window),
            analyst: state.analyst,
            rows: state.rows,
            openId: state.openId,
            paused: state.paused,
            force: true,
            resetScroll: false,
            message,
          });
          scroll.scrollTop = top;
        }
      },
      onCsv: () => {
        if (!state.feed) return;
        copyCsv(logShown(), copyState);
      },
      message: copyState,
    });
    const keydown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        if (root.classList.contains("wall")) setWall(false);
        else clearAll();
      } else if (
        event.key === "/" &&
        !/INPUT|TEXTAREA|SELECT/.test((document.activeElement as HTMLElement)?.tagName || "")
      ) {
        event.preventDefault();
        search.focus();
      }
    };
    addEventListener("keydown", keydown);
    const pointerDown = () => {
      pressed = true;
    };
    const pointerUp = () => {
      setTimeout(() => {
        pressed = false;
      }, 0);
    };
    addEventListener("pointerdown", pointerDown, true);
    addEventListener("pointerup", pointerUp, true);
    addEventListener("pointercancel", pointerUp, true);

    dispose = () => {
      map.dispose();
      reach.dispose();
      removeEventListener("keydown", keydown);
      removeEventListener("pointerdown", pointerDown, true);
      removeEventListener("pointerup", pointerUp, true);
      removeEventListener("pointercancel", pointerUp, true);
      removeEventListener("fullscreenchange", fullscreenChange);
    };
    root.classList.toggle("analyst", state.analyst);
    root.classList.toggle("simple", !state.analyst);
    for (const button of root.querySelectorAll<HTMLButtonElement>("#live-view button"))
      button.setAttribute("aria-pressed", String((button.dataset.view === "analyst") === state.analyst));
    pressRange();
    pressResult();
    exitWall.hidden = true;
    await poll();
  }
  return { mount, stop };
}
