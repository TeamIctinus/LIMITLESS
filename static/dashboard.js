/* =========================================================================
   LIMITLESS Live Monitor - client
   - prefers a direct FastAPI WebSocket for live frames
   - falls back to the dashboard server's SSE stream, then REST polling
   - virtualised event list, session sidebar, inspector, filters, URL sync
   ========================================================================= */

(() => {
  "use strict";

  const CONFIG = window.LIMITLESS_CONFIG || {};
  const ROW_HEIGHT = 60;
  const OVERSCAN = 6;
  const MAX_EVENTS = 6000;
  const DEBOUNCE_MS = 300;
  const SESSION_REFRESH_MS = 4000;
  const FILTER_STORAGE_KEY = "limitless-filters-v1";

  const RISK_RANK = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const ACTION_ICONS = {
    READ: "📖",
    WRITE: "📝",
    RUN_COMMAND: "⚡",
    HTTP_REQUEST: "🌐",
    TOOL_REQUEST: "🧰",
    ISOLATE_AGENT: "⛔",
    CONTAINER_PULL: "📦",
  };
  const ACTION_ALIASES = {
    HTTP: "HTTP_REQUEST",
    RUN: "RUN_COMMAND",
    EXEC: "RUN_COMMAND",
  };

  const $ = (id) => document.getElementById(id);

  const els = {
    livePill: $("live-pill"),
    liveLabel: $("live-label"),
    transport: $("transport"),
    overview: $("view-overview"),
    live: $("view-live"),
    rules: $("view-rules"),
    mainTabs: $("main-tabs"),
    ovUpdated: $("overview-updated"),
    ovActive: $("ov-active"),
    ovActiveSub: $("ov-active-sub"),
    ovActiveBars: $("ov-active-bars"),
    ovEvents: $("ov-events"),
    ovEventsSub: $("ov-events-sub"),
    ovEventsFoot: $("ov-events-foot"),
    ovBlocked: $("ov-blocked"),
    ovBlockedSub: $("ov-blocked-sub"),
    ovBlockedFoot: $("ov-blocked-foot"),
    ovIsolated: $("ov-isolated"),
    ovIsolatedSub: $("ov-isolated-sub"),
    ovIsolatedRing: $("ov-isolated-ring"),
    ovPostureRing: $("ov-posture-ring"),
    ovAllowRate: $("ov-allow-rate"),
    ovPostureNote: $("ov-posture-note"),
    ovAllowed: $("ov-allowed"),
    ovBlockedMetric: $("ov-blocked-metric"),
    ovCritical: $("ov-critical"),
    ovActivityLabel: $("ov-activity-label"),
    ovActivityTotal: $("ov-activity-total"),
    ovActivityBars: $("ov-activity-bars"),
    ovRiskTotal: $("ov-risk-total"),
    ovRiskList: $("ov-risk-list"),
    ovBlockedTargets: $("ov-blocked-targets"),
    ovBlockedTargetsCount: $("ov-blocked-targets-count"),
    ovActionCounts: $("ov-action-counts"),
    ovRecent: $("ov-recent"),
    ovWatch: $("ov-watch"),
    ovWatchCount: $("ov-watch-count"),
    ovOpenLive: $("ov-open-live"),
    ovWatchAll: $("ov-watch-all"),
    ovExport: $("btn-overview-export"),
    ovRange: $("overview-range"),
    pause: $("btn-pause"),
    autoscroll: $("btn-autoscroll"),
    clear: $("btn-clear"),
    export: $("btn-export"),
    theme: $("btn-theme"),
    filters: $("filters"),
    filterSession: $("filter-session"),
    filterAgent: $("filter-agent"),
    filterHours: $("filter-hours"),
    filterSearch: $("filter-search"),
    reset: $("btn-reset"),
    sessions: $("sessions"),
    sessionCount: $("session-count"),
    refreshSessions: $("btn-refresh-sessions"),
    scroller: $("stream-scroll"),
    rows: $("event-rows"),
    top: $("virtual-top"),
    bottom: $("virtual-bottom"),
    emptyState: $("empty-state"),
    emptyDefault: $("empty-default"),
    emptyFiltered: $("empty-filtered"),
    emptyReset: $("btn-empty-reset"),
    viewCount: $("view-count"),
    pausedBadge: $("paused-badge"),
    pausedCount: $("paused-count"),
    jump: $("btn-jump"),
    loadMore: $("btn-load-more"),
    inspectorEmpty: $("inspector-empty"),
    inspectorContent: $("inspector-content"),
    inspectorFields: $("inspector-fields"),
    inspectorJson: $("inspector-json"),
    copy: $("btn-copy"),
    closeInspector: $("btn-close-inspector"),
    toast: $("toast"),
    mobileTabs: $("mobile-tabs"),
  };

  const state = {
    events: new Map(),
    order: [],
    view: [],
    activeView: "overview",
    overviewHours: "0",
    overview: { events: [], sessions: [], updated: 0 },
    overviewRecent: new Map(),
    overviewTimer: null,
    overviewRefreshTimer: null,
    sessions: [],
    selected: null,
    paused: false,
    autoscroll: true,
    transport: "connecting",
    minorExpanded: false,
    filters: {
      actions: [],
      verdicts: [],
      risks: [],
      session: "",
      agent: "",
      hours: "0",
      q: "",
    },
    pausedNew: 0,
    loadingMore: false,
    noMore: false,
    usingSSE: false,
    ws: null,
    wsTimer: null,
    sse: null,
    pollTimer: null,
    sessionsTimer: null,
    sessionsRefreshTimer: null,
    renderQueued: false,
    renderStick: false,
  };

  /* ---------------------------------------------------------------------
     Small helpers
     --------------------------------------------------------------------- */

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (ch) => {
      switch (ch) {
        case "&": return "&amp;";
        case "<": return "&lt;";
        case ">": return "&gt;";
        case '"': return "&quot;";
        default: return "&#39;";
      }
    });
  }

  function shortId(value) {
    const text = String(value || "");
    if (!text) return "—";
    return text.length > 10 ? `${text.slice(0, 8)}…` : text;
  }

  function fmtTime(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleTimeString([], { hour12: false });
  }

  function fmtDateTime(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleString([], { hour12: false });
  }

  function relTime(value) {
    const ts = typeof value === "number" ? value : Date.parse(value);
    if (!Number.isFinite(ts)) return "—";

    const diff = Math.max(0, Date.now() - ts);
    const minutes = Math.floor(diff / 60000);

    if (minutes < 1) return "just now";
    if (minutes < 60) return `${minutes}m ago`;

    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours}h ago`;

    const days = Math.floor(hours / 24);
    if (days < 7) return `${days}d ago`;

    if (days < 35) return `${Math.floor(days / 7)}w ago`;

    return `${Math.floor(days / 30)}mo ago`;
  }

  function riskMeta(risk) {
    const value = String(risk || "").toUpperCase();
    if (!RISK_RANK[value]) {
      return { label: "UNKNOWN", cls: "UNKNOWN" };
    }
    return { label: value, cls: value };
  }

  function statusMeta(status) {
    const value = String(status || "").toUpperCase();
    switch (value) {
      case "ACTIVE": return { icon: "🟢", label: "ACTIVE" };
      case "COMPLETED": return { icon: "🟡", label: "COMPLETED" };
      case "ISOLATED": return { icon: "🔴", label: "ISOLATED" };
      default: return { icon: "⚪", label: value || "UNKNOWN" };
    }
  }

  function toast(message) {
    els.toast.textContent = message;
    els.toast.hidden = false;
    requestAnimationFrame(() => els.toast.classList.add("show"));
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => {
      els.toast.classList.remove("show");
      setTimeout(() => { els.toast.hidden = true; }, 220);
    }, 2200);
  }

  async function fetchJSON(url) {
    const response = await fetch(url, { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  }

  function fmtNumber(value) {
    return new Intl.NumberFormat().format(Number(value) || 0);
  }

  function pct(part, total) {
    if (!total) return "0%";
    return `${((part / total) * 100).toFixed(1)}%`;
  }

  function clampPct(value) {
    return Math.max(0, Math.min(100, Math.round(Number(value) || 0)));
  }

  function rangeLabel() {
    if (state.overviewHours === "1") return "Last 1h";
    if (state.overviewHours === "24") return "Last 24h";
    return "All time";
  }

  /* ---------------------------------------------------------------------
     Tabs + overview
     --------------------------------------------------------------------- */

  function setView(view, { sync = true } = {}) {
    const next = view === "live" ? "live" : view === "rules" ? "rules" : "overview";
    state.activeView = next;
    document.body.dataset.view = next;

    if (els.overview) {
      els.overview.hidden = next !== "overview";
      els.overview.classList.toggle("active", next === "overview");
    }
    if (els.live) {
      els.live.hidden = next !== "live";
      els.live.classList.toggle("active", next === "live");
    }
    if (els.rules) {
      els.rules.hidden = next !== "rules";
      els.rules.classList.toggle("active", next === "rules");
    }

    document.querySelectorAll("#main-tabs [data-view]").forEach((button) => {
      const active = button.dataset.view === next;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
    });

    if (sync) syncURL();

    if (next !== "rules" && window.LIMITLESS_RULES && window.LIMITLESS_RULES.close) {
      window.LIMITLESS_RULES.close();
    }

    if (next === "overview") {
      loadOverview();
    } else if (next === "rules") {
      if (window.LIMITLESS_RULES) window.LIMITLESS_RULES.activate();
    } else {
      requestAnimationFrame(() => render(false));
    }
  }

  async function loadOverview() {
    if (state.activeView !== "overview") return;

    const params = new URLSearchParams({ limit: "2000" });
    if (state.overviewHours !== "0") params.set("hours", state.overviewHours);

    try {
      const [eventData, sessionData] = await Promise.all([
        fetchJSON(`${CONFIG.events_url || "/api/events"}?${params}`),
        fetchJSON(CONFIG.sessions_url || "/api/sessions"),
      ]);

      state.overview = {
        events: eventData.events || [],
        sessions: sessionData.sessions || [],
        updated: Date.now(),
      };
      renderOverview();
    } catch (error) {
      if (els.ovUpdated) {
        els.ovUpdated.textContent = "Dashboard API unreachable — retrying";
      }
    }
  }

  function renderOverview() {
    if (!els.ovUpdated) return;

    const rawEvents = state.overview.events || [];
    const sessions = state.overview.sessions || [];
    const total = rawEvents.length;

    let allowed = 0;
    let blocked = 0;
    const riskCounts = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    const actionCounts = {};
    const blockedTargets = {};

    for (const raw of rawEvents) {
      const event = normalize(raw, raw._stream);
      if (!event) continue;

      if (event.verdict === "ALLOW") {
        allowed += 1;
      } else if (event.verdict === "BLOCK") {
        blocked += 1;
        const target = event.target || "unknown target";
        blockedTargets[target] = (blockedTargets[target] || 0) + 1;
      }

      if (riskCounts[event.risk] !== undefined) riskCounts[event.risk] += 1;
      if (event.action) actionCounts[event.action] = (actionCounts[event.action] || 0) + 1;
    }

    const active = sessions.filter((session) => session.status === "ACTIVE").length;
    const isolated = sessions.filter((session) => session.status === "ISOLATED").length;
    const critical = riskCounts.CRITICAL;
    const allowRate = total ? (allowed / total) * 100 : 0;

    els.ovUpdated.textContent = `Updated ${new Date().toLocaleTimeString([], { hour12: false })} · ${fmtNumber(total)} events · ${rangeLabel().toLowerCase()}`;

    els.ovActive.textContent = fmtNumber(active);
    els.ovActiveSub.textContent = `${fmtNumber(sessions.length)} sessions recorded`;

    els.ovEvents.textContent = fmtNumber(total);
    els.ovEventsSub.textContent = `${fmtNumber(allowed)} allowed · ${fmtNumber(blocked)} blocked`;
    els.ovEventsFoot.textContent = rangeLabel();

    els.ovBlocked.textContent = fmtNumber(blocked);
    els.ovBlockedSub.textContent = `${pct(blocked, total)} of events in range`;
    els.ovBlockedFoot.textContent = `${fmtNumber(critical)} critical risk`;

    els.ovIsolated.textContent = fmtNumber(isolated);
    els.ovIsolatedSub.textContent = `of ${fmtNumber(sessions.length)} sessions`;
    if (els.ovIsolatedRing) {
      els.ovIsolatedRing.style.setProperty(
        "--p",
        clampPct(sessions.length ? (isolated / sessions.length) * 100 : 0)
      );
    }

    els.ovPostureRing.style.setProperty("--p", clampPct(allowRate));
    els.ovAllowRate.textContent = `${allowRate.toFixed(1)}%`;
    els.ovPostureNote.textContent = total
      ? `${fmtNumber(allowed)} of ${fmtNumber(total)} actions were allowed after the pre-execution policy check.`
      : "Every action is checked against the policy engine before it runs.";
    els.ovAllowed.textContent = fmtNumber(allowed);
    els.ovBlockedMetric.textContent = fmtNumber(blocked);
    els.ovCritical.textContent = fmtNumber(critical);

    renderActivity(rawEvents);
    renderRiskList(riskCounts, total);
    renderBlockedTargets(blockedTargets);
    renderActionCounts(actionCounts);
    renderRecentEvents(rawEvents);
    renderWatchSessions(sessions);
  }

  function renderActivity(rawEvents) {
    const byDay = state.overviewHours === "0";
    const DAYS = 14;
    const DAY_MS = 86400000;
    const now = new Date();
    const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    const firstDay = todayStart - (DAYS - 1) * DAY_MS;

    let buckets;
    let labels;

    if (byDay) {
      buckets = new Array(DAYS).fill(0);
      labels = Array.from({ length: DAYS }, (_, index) =>
        new Date(firstDay + index * DAY_MS).toLocaleDateString([], {
          month: "short",
          day: "numeric",
        })
      );
    } else {
      buckets = new Array(24).fill(0);
      labels = Array.from({ length: 24 }, (_, hour) => `${String(hour).padStart(2, "0")}:00`);
    }

    let counted = 0;

    for (const raw of rawEvents) {
      const ts = Date.parse(raw.timestamp || raw.time || "");
      if (!Number.isFinite(ts)) continue;

      const date = new Date(ts);
      let index;

      if (byDay) {
        const dayStart = new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
        index = Math.round((dayStart - firstDay) / DAY_MS);
      } else {
        index = date.getHours();
      }

      if (index < 0 || index >= buckets.length) continue;

      buckets[index] += 1;
      counted += 1;
    }

    const max = Math.max(...buckets, 1);

    if (els.ovActivityLabel) {
      els.ovActivityLabel.textContent = byDay
        ? "Event activity · last 14 days"
        : "Event activity · by hour of day";
    }

    if (els.ovActivityTotal) {
      els.ovActivityTotal.textContent = `${fmtNumber(counted)} events`;
    }

    const bars = buckets
      .map((count, index) => {
        const height = count ? Math.max(8, Math.round((count / max) * 100)) : 4;
        const opacity = count ? (0.35 + 0.6 * (count / max)).toFixed(2) : "0.14";
        return `<div class="bar" style="height:${height}%;opacity:${opacity}" title="${esc(`${labels[index]} · ${fmtNumber(count)} events`)}"></div>`;
      })
      .join("");

    if (els.ovActivityBars) els.ovActivityBars.innerHTML = bars;

    if (els.ovActiveBars) {
      els.ovActiveBars.innerHTML = buckets
        .map((count) => {
          const height = count ? Math.max(10, Math.round((count / max) * 100)) : 6;
          return `<i style="height:${height}%;opacity:${count ? "0.85" : "0.18"}"></i>`;
        })
        .join("");
    }
  }

  function renderRiskList(riskCounts, total) {
    if (!els.ovRiskList) return;

    const riskTotal = ["LOW", "MEDIUM", "HIGH", "CRITICAL"].reduce(
      (sum, level) => sum + riskCounts[level],
      0
    );

    els.ovRiskTotal.textContent = `${fmtNumber(total)} events`;

    els.ovRiskList.innerHTML = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
      .map((level) => {
        const count = riskCounts[level];
        const width = riskTotal ? Math.round((count / riskTotal) * 100) : 0;
        return `<div class="risk-row" data-risk="${level}">
          <span class="risk-name">${level}</span>
          <div class="risk-track"><i style="width:${width}%"></i></div>
          <span class="risk-count">${fmtNumber(count)}</span>
        </div>`;
      })
      .join("");
  }

  function renderBlockedTargets(counts) {
    if (!els.ovBlockedTargets) return;

    const top = Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3);

    if (els.ovBlockedTargetsCount) {
      els.ovBlockedTargetsCount.textContent = top.length ? "top 3" : "—";
    }

    els.ovBlockedTargets.innerHTML = top.length
      ? top
          .map(
            ([target, count]) => `<div class="target-row">
              <span class="target-name" title="${esc(target)}">${esc(target)}</span>
              <span class="target-count">${fmtNumber(count)}</span>
            </div>`
          )
          .join("")
      : '<p class="empty-note">No blocked actions in this range.</p>';
  }

  function renderActionCounts(actionCounts) {
    if (!els.ovActionCounts) return;

    const top = Object.entries(actionCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4);

    els.ovActionCounts.innerHTML = top.length
      ? top.map(([action, count]) => `<span>${esc(action)} ${fmtNumber(count)}</span>`).join("")
      : "<span>No actions</span>";
  }

  function renderRecentEvents(rawEvents) {
    if (!els.ovRecent) return;

    state.overviewRecent = new Map();
    const rows = [];

    for (const raw of rawEvents.slice(0, 8)) {
      const event = normalize(raw, raw._stream);
      if (!event) continue;

      state.overviewRecent.set(event.key, { raw, stream: event.stream });
      const verdictClass =
        event.verdict === "BLOCK" ? "block" : event.verdict === "ALLOW" ? "allow" : "";
      const verdict = event.verdict || "—";

      rows.push(`<div class="table-row" role="button" tabindex="0"
          data-event-key="${esc(event.key)}">
        <span class="time">${esc(fmtTime(event.ts))}</span>
        <span class="action">${esc(event.action || "EVENT")}</span>
        <span class="target" title="${esc(event.target)}">${esc(event.target || "—")}</span>
        <span>${event.risk && RISK_RANK[event.risk]
          ? `<span class="badge ${esc(event.risk)}">${esc(event.risk)}</span>`
          : '<span class="muted">—</span>'}</span>
        <span><span class="badge ${verdictClass}">${esc(verdict)}</span></span>
      </div>`);
    }

    els.ovRecent.innerHTML = `
      <div class="table-row head"><span>Time</span><span>Action</span><span>Target</span><span>Risk</span><span>Verdict</span></div>
      ${rows.join("") || '<p class="empty-note">No events in this range.</p>'}
    `;
  }

  function renderWatchSessions(sessions) {
    if (!els.ovWatch) return;

    const rank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };

    const watch = [...sessions]
      .filter((session) => {
        const risk = String(session.risk || "UNKNOWN").toUpperCase();
        return session.status === "ISOLATED" || rank[risk] >= 3;
      })
      .sort((a, b) => {
        const riskDelta =
          (rank[String(b.risk || "UNKNOWN").toUpperCase()] || 0) -
          (rank[String(a.risk || "UNKNOWN").toUpperCase()] || 0);
        if (riskDelta !== 0) return riskDelta;
        return String(b.last_event_at || "").localeCompare(String(a.last_event_at || ""));
      })
      .slice(0, 5);

    if (els.ovWatchCount) {
      els.ovWatchCount.textContent = watch.length ? `${watch.length} flagged` : "all clear";
    }

    els.ovWatch.innerHTML = watch.length
      ? watch
          .map((session) => {
            const status = statusMeta(session.status);
            const risk = riskMeta(session.risk);
            return `<button type="button" class="watch-item" data-session="${esc(session.session_id)}">
              <span class="watch-top">
                <span class="watch-id" title="${esc(session.session_id)}">${esc(shortId(session.session_id))}</span>
                <span class="status-badge ${esc(status.label)}">${esc(status.label)}</span>
              </span>
              <span class="watch-meta">
                <span>${esc(session.agent_id || "unknown agent")}</span>
                <span class="risk risk-${esc(risk.cls)}">${esc(risk.label)}</span>
                <span>${Number(session.total_actions || 0)} actions</span>
                <span>${Number(session.blocked_actions || 0)} blocked</span>
              </span>
            </button>`;
          })
          .join("")
      : '<p class="empty-note">No isolated or high-risk sessions. All clear.</p>';
  }

  function scheduleOverviewRefresh() {
    if (state.activeView !== "overview" || state.overviewRefreshTimer) return;

    state.overviewRefreshTimer = setTimeout(() => {
      state.overviewRefreshTimer = null;
      loadOverview();
    }, 1500);
  }

  function exportOverviewCSV() {
    const params = new URLSearchParams({ limit: "100000" });
    if (state.overviewHours !== "0") params.set("hours", state.overviewHours);

    const anchor = document.createElement("a");
    anchor.href = `${CONFIG.export_url || "/api/export.csv"}?${params.toString()}`;
    anchor.download = "limitless-overview.csv";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();

    toast("Exporting overview events…");
  }

  function openEventInInspector(raw, stream) {
    const event = normalize(raw, stream);
    if (!event) return;

    addEvent(event);
    setView("live");
    selectEvent(event.key);
  }

  /* ---------------------------------------------------------------------
     Event normalization
     --------------------------------------------------------------------- */

  function normalize(raw, streamHint) {
    if (!raw || typeof raw !== "object") return null;

    const stream = String(raw._stream || streamHint || "sandbox_events");
    const details = raw.details && typeof raw.details === "object" ? raw.details : {};

    const actionRaw = String(raw.action || "").toUpperCase();
    const action = ACTION_ALIASES[actionRaw] || actionRaw;

    const verdictRaw =
      raw.security_decision ||
      raw.decision ||
      (String(raw.execution_result || "").toUpperCase() === "BLOCK" ? "BLOCK" : "");
    let verdict = String(verdictRaw || "").toUpperCase();
    if (verdict !== "ALLOW" && verdict !== "BLOCK") verdict = "";

    const target =
      raw.requested_target ||
      raw.target ||
      raw.resolved_path ||
      details.command ||
      details.url ||
      details.path ||
      "";

    const risk = String(raw.risk || details.risk || "").toUpperCase();
    const timestamp = raw.timestamp || raw.time || "";
    let ts = Date.parse(timestamp);
    if (!Number.isFinite(ts) || ts <= 0) ts = Date.now();

    const identifier =
      raw.event_id ||
      raw.request_id ||
      `${timestamp}|${action}|${target}`;

    const policy = raw.policy_result && typeof raw.policy_result === "object" ? raw.policy_result : {};

    return {
      key: `${stream}:${identifier}`,
      id: String(identifier),
      stream,
      streamName: stream.includes("security") ? "security" : "sandbox",
      timestamp: timestamp || new Date(ts).toISOString(),
      ts,
      session_id: String(raw.session_id || details.session_id || ""),
      agent_id: String(raw.agent_id || details.agent_id || ""),
      action,
      target: String(target),
      verdict,
      risk,
      reason: String(raw.reason || policy.reason || details.reason || ""),
      reasoning: String(raw.reasoning || policy.reasoning || details.reasoning || ""),
      matched_pattern: String(raw.matched_pattern || policy.matched_pattern || details.matched_pattern || ""),
      mitigation: String(raw.mitigation || policy.mitigation || details.mitigation || ""),
      resource_type: String(raw.resource_type || details.resource_type || ""),
      raw,
    };
  }

  function insertSorted(event) {
    let low = 0;
    let high = state.order.length;

    while (low < high) {
      const mid = (low + high) >> 1;
      const other = state.events.get(state.order[mid]);
      if ((other ? other.ts : 0) <= event.ts) low = mid + 1;
      else high = mid;
    }

    state.order.splice(low, 0, event.key);
  }

  function addEvent(event, { prepend = false } = {}) {
    if (!event) return false;

    const existing = state.events.get(event.key);
    if (existing) {
      const oldSize = existing.raw ? Object.keys(existing.raw).length : 0;
      const newSize = event.raw ? Object.keys(event.raw).length : 0;
      if (newSize >= oldSize) state.events.set(event.key, event);
      return false;
    }

    state.events.set(event.key, event);
    insertSorted(event);

    if (state.order.length > MAX_EVENTS) {
      const overflow = state.order.splice(0, state.order.length - MAX_EVENTS);
      overflow.forEach((key) => state.events.delete(key));
    }

    return true;
  }

  /* ---------------------------------------------------------------------
     Filtering
     --------------------------------------------------------------------- */

  function filtersActive() {
    const filters = state.filters;
    return Boolean(
      filters.actions.length ||
      filters.verdicts.length ||
      filters.risks.length ||
      filters.session ||
      filters.agent ||
      filters.hours !== "0" ||
      filters.q
    );
  }

  function saveFilters() {
    try {
      localStorage.setItem(FILTER_STORAGE_KEY, JSON.stringify(state.filters));
    } catch (ignored) {
      /* storage may be unavailable */
    }
  }

  function loadStoredFilters() {
    const empty = {
      actions: [],
      verdicts: [],
      risks: [],
      session: "",
      agent: "",
      hours: "0",
      q: "",
    };

    try {
      const raw = localStorage.getItem(FILTER_STORAGE_KEY);
      if (!raw) return empty;

      const data = JSON.parse(raw);
      if (!data || typeof data !== "object") return empty;

      const list = (value) =>
        Array.isArray(value) ? value.map(String).filter(Boolean) : [];

      return {
        actions: list(data.actions),
        verdicts: list(data.verdicts),
        risks: list(data.risks),
        session: typeof data.session === "string" ? data.session : "",
        agent: typeof data.agent === "string" ? data.agent : "",
        hours: typeof data.hours === "string" && data.hours ? data.hours : "0",
        q: typeof data.q === "string" ? data.q : "",
      };
    } catch (ignored) {
      return empty;
    }
  }

  function matches(event) {
    const filters = state.filters;

    if (filters.actions.length && !filters.actions.includes(event.action)) return false;
    if (filters.verdicts.length && !filters.verdicts.includes(event.verdict)) return false;
    if (filters.risks.length && !filters.risks.includes(event.risk)) return false;
    if (filters.session && event.session_id !== filters.session) return false;

    if (filters.agent && !event.agent_id.toLowerCase().includes(filters.agent.toLowerCase())) {
      return false;
    }

    if (filters.hours !== "0") {
      const cutoff = Date.now() - Number(filters.hours) * 3600 * 1000;
      if (event.ts < cutoff) return false;
    }

    if (filters.q) {
      const haystack = [
        event.target,
        event.reason,
        event.action,
        event.agent_id,
        event.session_id,
        event.matched_pattern,
      ].join(" ").toLowerCase();
      if (!haystack.includes(filters.q.toLowerCase())) return false;
    }

    return true;
  }

  function refreshView() {
    state.view = state.order
      .map((key) => state.events.get(key))
      .filter(Boolean)
      .filter(matches);
  }

  function filterParams() {
    const params = new URLSearchParams();
    const filters = state.filters;

    if (filters.actions.length) params.set("action", filters.actions.join(","));
    if (filters.verdicts.length) params.set("verdict", filters.verdicts.join(","));
    if (filters.risks.length) params.set("risk", filters.risks.join(","));
    if (filters.session) params.set("session_id", filters.session);
    if (filters.agent) params.set("agent_id", filters.agent);
    if (filters.hours !== "0") params.set("hours", filters.hours);
    if (filters.q) params.set("q", filters.q);

    return params;
  }

  /* ---------------------------------------------------------------------
     Rendering: event rows + virtual window
     --------------------------------------------------------------------- */

  function rowHtml(event) {
    const verdictClass =
      event.verdict === "BLOCK" ? "block" : event.verdict === "ALLOW" ? "allow" : "unknown";
    const icon = ACTION_ICONS[event.action] || "🔎";
    const target = event.target || "—";

    const chips = [];
    if (event.session_id) {
      chips.push(`<span class="chip-mini" title="session ${esc(event.session_id)}">${esc(shortId(event.session_id))}</span>`);
    }
    if (event.agent_id) {
      chips.push(`<span class="chip-mini" title="agent ${esc(event.agent_id)}">${esc(event.agent_id)}</span>`);
    }
    if (event.resource_type) {
      chips.push(`<span class="chip-mini">${esc(event.resource_type)}</span>`);
    }
    if (event.streamName === "security") {
      chips.push('<span class="chip-mini security">security</span>');
    }

    const reason = event.reason
      ? `<span class="reason" title="${esc(event.reason)}">${esc(event.reason)}</span>`
      : "";

    const label = [
      event.action || "event",
      target,
      event.verdict || "",
      event.risk || "",
    ].join(" ");

    return `<div class="event-row verdict-${verdictClass}${event.streamName === "security" ? " from-security" : ""}"
        data-key="${esc(event.key)}" tabindex="0" role="listitem"
        aria-label="${esc(label)}">
      <span class="dot" aria-hidden="true"></span>
      <span class="icon" aria-hidden="true">${icon}</span>
      <div class="event-main">
        <div class="event-line1">
          <span class="action">${esc(event.action || "EVENT")}</span>
          <span class="target" title="${esc(target)}">${esc(target)}</span>
        </div>
        <div class="event-line2">
          ${event.verdict ? `<span class="badge ${verdictClass}">${esc(event.verdict)}</span>` : ""}
          ${event.risk && RISK_RANK[event.risk] ? `<span class="badge ${event.risk}">${esc(event.risk)}</span>` : ""}
          ${chips.join("")}
          ${reason}
        </div>
      </div>
      <time datetime="${esc(event.timestamp)}" title="${esc(fmtDateTime(event.ts))}">${esc(relTime(event.ts))}</time>
    </div>`;
  }

  function markSelected() {
    if (!state.selected) return;
    Array.from(els.rows.children).forEach((row) => {
      row.classList.toggle("selected", row.dataset.key === state.selected);
    });
  }

  function render(stick) {
    refreshView();

    const total = state.view.length;
    els.viewCount.textContent = String(total);
    els.emptyState.hidden = total > 0;

    if (!total) {
      const filtered = filtersActive();
      if (els.emptyDefault) els.emptyDefault.hidden = filtered;
      if (els.emptyFiltered) els.emptyFiltered.hidden = !filtered;
      els.rows.innerHTML = "";
      els.top.style.height = "0px";
      els.bottom.style.height = "0px";
      updateHeaderStats();
      return;
    }

    const height = els.scroller.clientHeight || 520;
    const scrollTop = els.scroller.scrollTop;
    const start = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
    const visible = Math.ceil(height / ROW_HEIGHT) + OVERSCAN * 2;
    const end = Math.min(total, start + visible);

    els.top.style.height = `${start * ROW_HEIGHT}px`;
    els.bottom.style.height = `${Math.max(0, (total - end)) * ROW_HEIGHT}px`;
    els.rows.innerHTML = state.view.slice(start, end).map(rowHtml).join("");
    markSelected();
    updateHeaderStats();

    if (stick && state.autoscroll && !state.paused) {
      requestAnimationFrame(() => {
        els.scroller.scrollTop = els.scroller.scrollHeight;
      });
    }
  }

  function scheduleRender(stick = true) {
    if (state.paused) {
      updatePausedBadge();
      updateHeaderStats();
      return;
    }

    state.renderStick = state.renderStick || stick;

    if (state.renderQueued) return;
    state.renderQueued = true;

    requestAnimationFrame(() => {
      state.renderQueued = false;
      const shouldStick = state.renderStick;
      state.renderStick = false;
      render(shouldStick);
    });
  }

  function updateHeaderStats() {
    // Counts live in the overview tab and the stream header.
  }

  function updatePausedBadge() {
    if (state.paused && state.pausedNew > 0) {
      els.pausedBadge.hidden = false;
      els.pausedCount.textContent = String(state.pausedNew);
    } else {
      els.pausedBadge.hidden = true;
    }
  }

  /* ---------------------------------------------------------------------
     Sessions
     --------------------------------------------------------------------- */

  function renderSessions() {
    const current = state.filters.session;
    const scrollTop = els.sessions.scrollTop;
    const items = [];

    const isMinor = (session) =>
      String(session.status || "").toUpperCase() === "UNKNOWN" &&
      Number(session.total_actions || 0) <= 1 &&
      Number(session.blocked_actions || 0) === 0 &&
      session.session_id !== current;

    const sessionScore = (session) => {
      const status = String(session.status || "").toUpperCase();
      const risk = String(session.risk || "").toUpperCase();

      if (status === "ISOLATED") return 0;
      if (risk === "CRITICAL" || risk === "HIGH") return 1;
      if (status === "ACTIVE") return 2;
      if (risk === "MEDIUM") return 3;
      return 4;
    };

    const sorted = [...state.sessions].sort((a, b) => {
      const delta = sessionScore(a) - sessionScore(b);
      if (delta !== 0) return delta;
      return String(b.last_event_at || b.started_at || "").localeCompare(
        String(a.last_event_at || a.started_at || "")
      );
    });

    const minors = sorted.filter(isMinor);
    const visible = sorted.filter((session) => !isMinor(session));

    items.push(`<button type="button" class="session-item${current ? "" : " active"}"
        data-session="" role="listitem" aria-pressed="${current ? "false" : "true"}">
      <div class="session-top"><span class="sid">All sessions</span><span class="count">${state.sessions.length}</span></div>
      <div class="session-agent">${current ? "Click to clear the session filter" : "Showing every agent and stream"}</div>
    </button>`);

    const sessionHtml = (session) => {
      const status = statusMeta(session.status);
      const risk = riskMeta(session.risk);
      const active = session.session_id === current;
      const statusClass = status.label;
      const classes = ["session-item"];
      if (active) classes.push("active");
      if (statusClass === "ISOLATED") classes.push("isolated");
      else if (statusClass === "COMPLETED") classes.push("completed");
      else if (statusClass === "ACTIVE") classes.push("active-session");

      const reason = session.isolation_reason
        ? `<div class="session-reason" title="${esc(session.isolation_reason)}">${esc(session.isolation_reason)}</div>`
        : "";

      return `<button type="button" class="${classes.join(" ")}"
          data-session="${esc(session.session_id)}" role="listitem" aria-pressed="${active ? "true" : "false"}">
        <div class="session-top">
          <span class="sid" title="${esc(session.session_id)}">${esc(shortId(session.session_id))}</span>
          <span class="status-badge ${esc(statusClass)}">${status.icon} ${esc(status.label)}</span>
        </div>
        <div class="session-agent" title="${esc(session.agent_id)}">${esc(session.agent_id || "unknown agent")}</div>
        <div class="session-meta">
          <span>${Number(session.total_actions || 0)} actions</span>
          <span class="blocked">${Number(session.blocked_actions || 0)} blocked</span>
          <span class="risk risk-${risk.cls}">${esc(risk.label)}</span>
        </div>
        ${reason}
      </button>`;
    };

    for (const session of visible) items.push(sessionHtml(session));

    if (minors.length) {
      const expanded = state.minorExpanded;
      const label = minors.length === 1 ? "1 minor session" : `${minors.length} minor sessions`;

      items.push(`<button type="button" class="session-item minor-summary" data-minor-toggle
          aria-expanded="${expanded ? "true" : "false"}">
        <div class="session-top">
          <span class="sid">… and ${label}</span>
          <span class="count">${minors.length}</span>
        </div>
        <div class="session-agent">${expanded ? "Hide low-signal sessions" : "1 event · no blocks · click to expand"}</div>
      </button>`);

      if (expanded) {
        for (const session of minors) items.push(sessionHtml(session));
      }
    }

    els.sessions.innerHTML = items.join("");
    els.sessions.scrollTop = scrollTop;
    els.sessionCount.textContent = String(state.sessions.length);
  }

  function updateSessionSelect() {
    const current = state.filters.session;
    const options = ['<option value="">All sessions</option>'];

    for (const session of state.sessions) {
      const label = `${shortId(session.session_id)} · ${session.status || "?"} · ${session.agent_id || "unknown"}`;
      options.push(`<option value="${esc(session.session_id)}">${esc(label)}</option>`);
    }

    els.filterSession.innerHTML = options.join("");
    els.filterSession.value = current;
  }

  async function loadSessions() {
    try {
      const data = await fetchJSON(CONFIG.sessions_url || "/api/sessions");
      state.sessions = Array.isArray(data) ? data : data.sessions || [];
      renderSessions();
      updateSessionSelect();
    } catch (error) {
      /* keep the previous list */
    }
  }

  function scheduleSessionsRefresh() {
    if (state.sessionsRefreshTimer) return;
    state.sessionsRefreshTimer = setTimeout(() => {
      state.sessionsRefreshTimer = null;
      loadSessions();
    }, 1200);
  }

  function resetLoadMore() {
    state.noMore = false;
    state.loadingMore = false;
    els.loadMore.disabled = false;
    els.loadMore.textContent = "Load older events";
  }

  function setSessionFilter(sessionId) {
    if (state.activeView !== "live") setView("live", { sync: false });
    state.filters.session = sessionId || "";
    els.filterSession.value = state.filters.session;
    saveFilters();

    const selected = state.selected ? state.events.get(state.selected) : null;
    if (sessionId && selected && selected.session_id !== sessionId) {
      closeInspector();
    }

    resetLoadMore();
    renderSessions();
    render(true);
    syncURL();
    updateSessionSelect();

    if (state.usingSSE) connectSSE("session filter changed");

    if (window.matchMedia("(max-width: 900px)").matches) setMobileTab("stream");

    toast(sessionId ? `Filtered to ${shortId(sessionId)}` : "Session filter cleared");
  }

  /* ---------------------------------------------------------------------
     Inspector
     --------------------------------------------------------------------- */

  function highlightJSON(json) {
    const pattern = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+\-]?\d+)?)/g;
    let output = "";
    let last = 0;
    let match;

    while ((match = pattern.exec(json)) !== null) {
      output += esc(json.slice(last, match.index));
      const token = match[0];
      let cls = "num";

      if (token.startsWith('"')) {
        cls = /:\s*$/.test(token) ? "key" : "str";
      } else if (token === "true" || token === "false") {
        cls = "bool";
      } else if (token === "null") {
        cls = "null";
      }

      output += `<span class="j-${cls}">${esc(token)}</span>`;
      last = match.index + token.length;
    }

    output += esc(json.slice(last));
    return output;
  }

  function inspectorFields(event) {
    const fields = [];

    function add(label, value, wide) {
      if (value === undefined || value === null || value === "") return;
      fields.push(`<div class="field${wide ? " wide" : ""}">
        <span class="field-label">${esc(label)}</span>
        <span class="field-value">${esc(value)}</span>
      </div>`);
    }

    add("stream", event.streamName);
    add("action", event.action);
    add("verdict", event.verdict);
    add("risk", event.risk);
    add("session", event.session_id);
    add("agent", event.agent_id);
    add("resource", event.resource_type);
    add("time", event.timestamp);
    add("target", event.target, true);
    add("reason", event.reason, true);
    add("reasoning", event.reasoning, true);
    add("matched pattern", event.matched_pattern, true);
    add("mitigation", event.mitigation, true);

    return fields.join("");
  }

  function selectEvent(key) {
    const event = state.events.get(key);
    if (!event) return;

    state.selected = key;
    els.inspectorEmpty.hidden = true;
    els.inspectorContent.hidden = false;
    els.copy.disabled = false;
    els.inspectorFields.innerHTML = inspectorFields(event);
    els.inspectorJson.innerHTML = highlightJSON(JSON.stringify(event.raw || {}, null, 2));
    els.inspectorJson.scrollTop = 0;
    document.body.classList.add("inspector-open");

    if (window.matchMedia("(max-width: 900px)").matches) setMobileTab("inspector");

    markSelected();
    syncURL();
  }

  function closeInspector() {
    state.selected = null;
    document.body.classList.remove("inspector-open");
    els.inspectorEmpty.hidden = false;
    els.inspectorContent.hidden = true;
    els.copy.disabled = true;
    markSelected();
    syncURL();

    if (window.matchMedia("(max-width: 900px)").matches) setMobileTab("stream");
  }

  function stepSelection(delta) {
    if (!state.selected || !state.view.length) return;

    const currentIndex = state.view.findIndex((event) => event.key === state.selected);
    const start = currentIndex < 0 ? 0 : currentIndex;
    const nextIndex = (start + delta + state.view.length) % state.view.length;
    const key = state.view[nextIndex].key;

    const rowTop = nextIndex * ROW_HEIGHT;
    const viewTop = els.scroller.scrollTop;
    const viewBottom = viewTop + els.scroller.clientHeight;

    if (rowTop < viewTop) {
      els.scroller.scrollTop = rowTop;
    } else if (rowTop + ROW_HEIGHT > viewBottom) {
      els.scroller.scrollTop = rowTop + ROW_HEIGHT - els.scroller.clientHeight;
    }

    if (state.autoscroll) setAutoscroll(false);

    selectEvent(key);
    render(false);

    const row = Array.from(els.rows.children).find((el) => el.dataset.key === key);
    if (row) row.scrollIntoView({ block: "nearest" });
  }

  async function copySelected() {
    const event = state.selected ? state.events.get(state.selected) : null;
    if (!event) return;

    const text = JSON.stringify(event.raw || {}, null, 2);

    try {
      await navigator.clipboard.writeText(text);
      toast("Event JSON copied to clipboard");
    } catch (error) {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try { document.execCommand("copy"); } catch (ignored) { /* noop */ }
      area.remove();
      toast("Event JSON copied");
    }
  }

  /* ---------------------------------------------------------------------
     Frame handling
     --------------------------------------------------------------------- */

  function handleFrame(frame) {
    if (!frame || typeof frame !== "object") return;

    if (frame.type === "connected") {
      return;
    }

    if (frame.type === "snapshot") {
      const stream = frame.stream || "sandbox_events";
      for (const raw of frame.events || []) {
        addEvent(normalize(raw, stream));
      }

      if (state.selected && state.events.has(state.selected) && els.inspectorContent.hidden) {
        selectEvent(state.selected);
      }

      if (!state.paused) scheduleRender(true);
      else updateHeaderStats();

      scheduleSessionsRefresh();
      scheduleOverviewRefresh();
      return;
    }

    if (frame.stream && frame.event) {
      const event = normalize(frame.event, frame.stream);
      if (!addEvent(event)) return;

      if (state.paused) {
        state.pausedNew += 1;
        updatePausedBadge();
        updateHeaderStats();
      } else {
        scheduleRender(true);
      }

      scheduleSessionsRefresh();
      scheduleOverviewRefresh();
    }
  }

  /* ---------------------------------------------------------------------
     Transport: WebSocket -> SSE -> polling
     --------------------------------------------------------------------- */

  function setTransport(kind, detail) {
    state.transport = kind;

    const labels = {
      ws: "WS LIVE",
      sse: "SSE LIVE",
      polling: "POLLING",
      connecting: "CONNECTING",
      down: "DISCONNECTED",
    };

    els.transport.className = `transport ${kind}`;
    els.transport.textContent = labels[kind] || kind.toUpperCase();
    els.transport.title = detail || labels[kind] || kind;

    const live = kind === "ws" || kind === "sse" || kind === "polling";
    els.livePill.classList.toggle("ok", live);
    els.livePill.classList.toggle("down", kind === "down");
    els.liveLabel.textContent = live ? "LIVE" : kind === "down" ? "OFFLINE" : "CONNECTING";

    if (detail) els.livePill.title = detail;
  }

  function connectSSE(reason) {
    state.usingSSE = true;

    if (state.ws) {
      state.ws.onclose = null;
      try { state.ws.close(); } catch (ignored) { /* noop */ }
      state.ws = null;
    }
    clearTimeout(state.wsTimer);

    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }

    setTransport("connecting", reason || "Connecting to dashboard SSE…");

    const params = filterParams().toString();
    const base = CONFIG.sse_url || "/events-stream";
    const url = `${base}${params ? `?${params}` : ""}`;

    let source;
    try {
      source = new EventSource(url);
    } catch (error) {
      setTransport("down", "EventSource unavailable");
      startPolling();
      return;
    }

    state.sse = source;
    source.onopen = () => setTransport("sse", "Server-Sent Events from dashboard server");
    source.onmessage = (message) => {
      try { handleFrame(JSON.parse(message.data)); } catch (ignored) { /* noop */ }
    };
    source.onerror = () => {
      setTransport("polling", "SSE interrupted; polling the REST API");
      startPolling();
    };
  }

  function tryWebSocket() {
    let opened = false;
    let socket;

    try {
      socket = new WebSocket(CONFIG.ws_url);
    } catch (error) {
      connectSSE("WebSocket unavailable");
      return;
    }

    state.ws = socket;
    state.wsTimer = setTimeout(() => {
      if (opened) return;
      try { socket.close(); } catch (ignored) { /* noop */ }
      connectSSE("WebSocket timed out; using SSE");
    }, 2500);

    socket.onopen = () => {
      opened = true;
      clearTimeout(state.wsTimer);
      setTransport("ws", `Direct WebSocket ${CONFIG.ws_url}`);
    };

    socket.onmessage = (message) => {
      try { handleFrame(JSON.parse(message.data)); } catch (ignored) { /* noop */ }
    };

    socket.onerror = () => { /* onclose is the single fallback path */ };

    socket.onclose = () => {
      clearTimeout(state.wsTimer);

      if (!opened) {
        connectSSE("WebSocket refused; using SSE");
        return;
      }

      if (!state.usingSSE) {
        setTransport("down", "WebSocket closed; reconnecting");
        setTimeout(() => {
          if (!state.usingSSE) tryWebSocket();
        }, 2500);
      }
    };
  }

  function startPolling() {
    if (state.pollTimer) return;

    setTransport("polling", "Polling the REST API every 3s");

    state.pollTimer = setInterval(async () => {
      try {
        const params = filterParams();
        params.set("limit", "50");
        const data = await fetchJSON(`${CONFIG.events_url || "/api/events"}?${params}`);
        for (const raw of data.events || []) {
          handleFrame({ stream: raw._stream, event: raw });
        }
      } catch (error) {
        setTransport("down", "Dashboard API unreachable");
      }
    }, 3000);
  }

  function connect() {
    if (state.ws) {
      state.ws.onclose = null;
      try { state.ws.close(); } catch (ignored) { /* noop */ }
      state.ws = null;
    }
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }

    state.usingSSE = false;
    setTransport("connecting", "Trying FastAPI WebSocket…");

    if (CONFIG.ws_url) tryWebSocket();
    else connectSSE("No WebSocket URL configured");
  }

  /* ---------------------------------------------------------------------
     URL sync
     --------------------------------------------------------------------- */

  function syncURL() {
    const params = new URLSearchParams();
    const filters = state.filters;

    if (state.activeView === "live") params.set("view", "live");
    else if (state.activeView === "rules") params.set("view", "rules");
    if (state.activeView === "overview" && state.overviewHours !== "0") {
      params.set("range", state.overviewHours);
    }
    if (filters.actions.length) params.set("actions", filters.actions.join(","));
    if (filters.verdicts.length) params.set("verdicts", filters.verdicts.join(","));
    if (filters.risks.length) params.set("risks", filters.risks.join(","));
    if (filters.session) params.set("session", filters.session);
    if (filters.agent) params.set("agent", filters.agent);
    if (filters.hours !== "0") params.set("hours", filters.hours);
    if (filters.q) params.set("q", filters.q);
    if (state.selected) params.set("event", state.selected);

    const query = params.toString();
    history.replaceState(null, "", query ? `${location.pathname}?${query}` : location.pathname);
  }

  function splitParam(params, name) {
    return String(params.get(name) || "")
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);
  }

  function readURL() {
    const params = new URLSearchParams(location.search);
    const stored = loadStoredFilters();

    state.filters.actions = params.has("actions")
      ? splitParam(params, "actions")
      : stored.actions;
    state.filters.verdicts = params.has("verdicts")
      ? splitParam(params, "verdicts")
      : stored.verdicts;
    state.filters.risks = params.has("risks")
      ? splitParam(params, "risks")
      : stored.risks;
    state.filters.session = params.has("session")
      ? params.get("session") || ""
      : stored.session;
    state.filters.agent = params.has("agent")
      ? params.get("agent") || ""
      : stored.agent;
    state.filters.hours = params.has("hours")
      ? params.get("hours") || "0"
      : stored.hours;
    state.filters.q = params.has("q") ? params.get("q") || "" : stored.q;
    state.selected = params.get("event") || null;
    const view = params.get("view");
    state.activeView = view === "live" || view === "rules" ? view : "overview";

    const range = params.get("range");
    if (range === "1" || range === "24") {
      state.overviewHours = range;
      document.querySelectorAll("#overview-range [data-hours]").forEach((button) => {
        button.classList.toggle("active", button.dataset.hours === range);
      });
    }

    applyControlsFromState();
  }

  function applyControlsFromState() {
    syncChips();
    els.filterSession.value = state.filters.session;
    els.filterAgent.value = state.filters.agent;
    els.filterHours.value = state.filters.hours;
    els.filterSearch.value = state.filters.q;
  }

  function syncChips() {
    document.querySelectorAll(".chip[data-filter]").forEach((chip) => {
      const list = state.filters[chip.dataset.filter];
      const active = Array.isArray(list) && list.includes(chip.dataset.value);
      chip.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  /* ---------------------------------------------------------------------
     Actions
     --------------------------------------------------------------------- */

  function refreshFilters({ reconnect = false } = {}) {
    saveFilters();
    resetLoadMore();
    render(true);
    syncURL();

    if (reconnect && state.usingSSE) {
      connectSSE("filters changed");
    }
  }

  let debounceTimer = null;

  function debounce(callback) {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(callback, DEBOUNCE_MS);
  }

  function resetFilters() {
    state.filters = {
      actions: [],
      verdicts: [],
      risks: [],
      session: "",
      agent: "",
      hours: "0",
      q: "",
    };

    applyControlsFromState();
    syncChips();
    saveFilters();
    renderSessions();
    updateSessionSelect();
    render(true);
    syncURL();

    if (state.usingSSE) connectSSE("filters reset");

    toast("Filters reset");
  }

  function togglePause() {
    state.paused = !state.paused;
    els.pause.setAttribute("aria-pressed", state.paused ? "true" : "false");
    els.pause.classList.toggle("active", state.paused);
    els.pause.textContent = state.paused ? "▶" : "⏸";
    els.pause.title = state.paused ? "Resume live updates (P)" : "Pause live updates (P)";
    els.pause.setAttribute("aria-label", state.paused ? "Resume live updates" : "Pause live updates");

    if (!state.paused) {
      state.pausedNew = 0;
      updatePausedBadge();
      render(true);
    }
  }

  function setAutoscroll(value) {
    state.autoscroll = value;
    els.autoscroll.setAttribute("aria-pressed", value ? "true" : "false");
    els.autoscroll.classList.toggle("active", value);

    if (value) els.scroller.scrollTop = els.scroller.scrollHeight;
  }

  function clearEvents() {
    state.events.clear();
    state.order = [];
    state.view = [];
    state.pausedNew = 0;
    state.noMore = false;
    els.loadMore.disabled = false;
    els.loadMore.textContent = "Load older events";
    closeInspector();
    render(false);
    updatePausedBadge();
    toast("Event view cleared");
  }

  async function loadMore() {
    if (state.loadingMore || state.noMore) return;

    const oldest = state.order.length ? state.events.get(state.order[0]) : null;
    const params = filterParams();
    params.set("limit", "100");

    if (oldest && oldest.timestamp) params.set("before", oldest.timestamp);

    state.loadingMore = true;
    els.loadMore.disabled = true;
    els.loadMore.textContent = "Loading…";

    try {
      const data = await fetchJSON(`${CONFIG.events_url || "/api/events"}?${params}`);
      const items = data.events || [];
      let added = 0;

      const anchorIndex = Math.min(
        state.view.length - 1,
        Math.max(0, Math.floor(els.scroller.scrollTop / ROW_HEIGHT))
      );
      const anchorKey = state.view[anchorIndex] ? state.view[anchorIndex].key : null;
      const keepAnchor = els.scroller.scrollTop > 0;

      for (const raw of items) {
        const event = normalize(raw, raw._stream);
        if (event && addEvent(event, { prepend: true })) added += 1;
      }

      if (!data.has_more || items.length === 0 || added === 0) {
        state.noMore = true;
      }

      els.loadMore.textContent = state.noMore ? "No older events" : "Load older events";
      render(false);

      if (keepAnchor && anchorKey) {
        const nextIndex = state.view.findIndex((event) => event.key === anchorKey);
        if (nextIndex >= 0 && nextIndex !== anchorIndex) {
          els.scroller.scrollTop += (nextIndex - anchorIndex) * ROW_HEIGHT;
          render(false);
        }
      }
    } catch (error) {
      els.loadMore.textContent = "Load failed — retry";
    } finally {
      state.loadingMore = false;
      els.loadMore.disabled = state.noMore;
    }
  }

  function exportCSV() {
    const params = filterParams();
    params.set("limit", "100000");

    const anchor = document.createElement("a");
    anchor.href = `${CONFIG.export_url || "/api/export.csv"}?${params.toString()}`;
    anchor.download = "limitless-events.csv";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();

    toast("Exporting filtered events…");
  }

  /* ---------------------------------------------------------------------
     Theme + tabs
     --------------------------------------------------------------------- */

  function applyTheme(theme) {
    const value = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = value;
    els.theme.textContent = value === "dark" ? "☀" : "☾";
    els.theme.setAttribute("aria-label", value === "dark" ? "Switch to light mode" : "Switch to dark mode");
  }

  function toggleTheme() {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("limitless-theme-v2", next); } catch (ignored) { /* noop */ }
    applyTheme(next);
  }

  function setMobileTab(tab) {
    document.body.dataset.tab = tab;

    document.querySelectorAll("#mobile-tabs button").forEach((button) => {
      button.classList.toggle("active", button.dataset.tab === tab);
    });

    if (tab === "stream") requestAnimationFrame(() => render(false));
  }

  /* ---------------------------------------------------------------------
     Wiring
     --------------------------------------------------------------------- */

  function wire() {
    document.querySelectorAll("#main-tabs [data-view]").forEach((button) => {
      button.addEventListener("click", () => setView(button.dataset.view));
    });

    document.querySelectorAll("#overview-range [data-hours]").forEach((button) => {
      button.addEventListener("click", () => {
        state.overviewHours = button.dataset.hours;
        document.querySelectorAll("#overview-range [data-hours]").forEach((other) => {
          other.classList.toggle("active", other === button);
        });
        syncURL();
        loadOverview();
      });
    });

    if (els.ovExport) els.ovExport.addEventListener("click", exportOverviewCSV);
    if (els.ovOpenLive) els.ovOpenLive.addEventListener("click", () => setView("live"));
    if (els.ovWatchAll) els.ovWatchAll.addEventListener("click", () => setView("live"));

    if (els.ovRecent) {
      const openRecent = (target) => {
        const row = target.closest("[data-event-key]");
        if (!row) return;
        const entry = state.overviewRecent.get(row.dataset.eventKey);
        if (entry) openEventInInspector(entry.raw, entry.stream);
      };

      els.ovRecent.addEventListener("click", (event) => openRecent(event.target));
      els.ovRecent.addEventListener("keydown", (event) => {
        if (event.key !== "Enter" && event.key !== " ") return;
        if (!event.target.closest("[data-event-key]")) return;
        event.preventDefault();
        openRecent(event.target);
      });
    }

    if (els.ovWatch) {
      els.ovWatch.addEventListener("click", (event) => {
        const item = event.target.closest("[data-session]");
        if (!item) return;
        setSessionFilter(item.dataset.session || "");
      });
    }

    document.querySelectorAll(".chip[data-filter]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const list = state.filters[chip.dataset.filter];
        const value = chip.dataset.value;
        const index = list.indexOf(value);

        if (index >= 0) list.splice(index, 1);
        else list.push(value);

        chip.setAttribute("aria-pressed", index >= 0 ? "false" : "true");
        refreshFilters();
      });
    });

    els.filterSession.addEventListener("change", () => setSessionFilter(els.filterSession.value));
    els.filterHours.addEventListener("change", () => {
      state.filters.hours = els.filterHours.value;
      refreshFilters({ reconnect: true });
    });

    els.filterAgent.addEventListener("input", () => {
      state.filters.agent = els.filterAgent.value.trim();
      debounce(() => refreshFilters());
    });

    els.filterSearch.addEventListener("input", () => {
      state.filters.q = els.filterSearch.value.trim();
      debounce(() => refreshFilters());
    });

    els.reset.addEventListener("click", resetFilters);
    if (els.emptyReset) els.emptyReset.addEventListener("click", resetFilters);

    els.sessions.addEventListener("click", (event) => {
      const toggle = event.target.closest("[data-minor-toggle]");
      if (toggle) {
        state.minorExpanded = !state.minorExpanded;
        renderSessions();
        return;
      }

      const item = event.target.closest("[data-session]");
      if (!item) return;
      setSessionFilter(item.dataset.session || "");
    });

    els.refreshSessions.addEventListener("click", loadSessions);

    els.pause.addEventListener("click", togglePause);

    els.autoscroll.addEventListener("click", () => setAutoscroll(!state.autoscroll));

    els.clear.addEventListener("click", clearEvents);

    els.export.addEventListener("click", exportCSV);

    els.theme.addEventListener("click", toggleTheme);

    els.jump.addEventListener("click", () => {
      setAutoscroll(true);
      els.scroller.scrollTop = els.scroller.scrollHeight;
      render(false);
    });

    els.loadMore.addEventListener("click", loadMore);

    els.rows.addEventListener("click", (event) => {
      const row = event.target.closest(".event-row");
      if (row) selectEvent(row.dataset.key);
    });

    els.rows.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      const row = event.target.closest(".event-row");
      if (!row) return;
      event.preventDefault();
      selectEvent(row.dataset.key);
    });

    els.copy.addEventListener("click", copySelected);
    els.closeInspector.addEventListener("click", closeInspector);

    let scrollFrame = false;
    els.scroller.addEventListener("scroll", () => {
      const atBottom =
        els.scroller.scrollTop + els.scroller.clientHeight >=
        els.scroller.scrollHeight - 28;

      if (!atBottom && state.autoscroll && !state.paused) {
        setAutoscroll(false);
      }

      if (scrollFrame) return;
      scrollFrame = true;
      requestAnimationFrame(() => {
        scrollFrame = false;
        render(false);
      });
    });

    els.mobileTabs.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-tab]");
      if (button) setMobileTab(button.dataset.tab);
    });

    window.addEventListener("resize", () => {
      requestAnimationFrame(() => render(false));
    });

    document.addEventListener("keydown", (event) => {
      const tag = (event.target.tagName || "").toLowerCase();
      const typing = tag === "input" || tag === "textarea" || tag === "select";

      if (event.key === "Escape") {
        if (state.selected) closeInspector();
        return;
      }

      if (typing) return;
      if (state.activeView !== "live") return;

      if ((event.key === "ArrowDown" || event.key === "ArrowUp") && state.selected) {
        event.preventDefault();
        stepSelection(event.key === "ArrowDown" ? 1 : -1);
        return;
      }

      if (event.key === "/") {
        event.preventDefault();
        els.filterSearch.focus();
      } else if (event.key.toLowerCase() === "p") {
        togglePause();
      } else if (event.key === "End") {
        els.scroller.scrollTop = els.scroller.scrollHeight;
      } else if (event.key === "Home") {
        els.scroller.scrollTop = 0;
      }
    });
  }

  function init() {
    let theme = "light";
    try { theme = localStorage.getItem("limitless-theme-v2") || "light"; } catch (ignored) { /* noop */ }
    applyTheme(theme);

    readURL();
    wire();
    setView(state.activeView, { sync: false });

    loadSessions();
    state.sessionsTimer = setInterval(loadSessions, SESSION_REFRESH_MS);

    updateHeaderStats();
    render(false);

    state.overviewTimer = setInterval(() => {
      if (state.activeView === "overview") loadOverview();
    }, 5000);

    connect();

    if (state.selected) {
      // The event may arrive with the first snapshot; handleFrame opens it.
      els.inspectorEmpty.hidden = false;
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
