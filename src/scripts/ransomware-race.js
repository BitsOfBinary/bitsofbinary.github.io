const MILESTONES = [
  { month: "2020-11", label: "Maze shuts down" },
  { month: "2021-07", label: "REvil disappears after Kaseya attack" },
  { month: "2022-02", label: "Conti chat leaks & eventual splintering" },
  { month: "2023-06", label: "Cl0p MOVEit Transfer mass exploitation" },
  { month: "2023-12", label: "ALPHV / BlackCat law enforcement disruption" },
  { month: "2024-02", label: "Operation Cronos disrupts LockBit" },
  { month: "2024-05", label: "RansomHub surges absorbing displaced affiliates" },
  { month: "2025-04", label: "RansomHub goes offline; affiliates scatter" },
];

// Colorblind-conscious, high-contrast palette suitable for dark and light backgrounds
const PALETTE = [
  "#d98a3c", // amber
  "#3b82f6", // blue
  "#10b981", // emerald
  "#ec4899", // pink
  "#8b5cf6", // violet
  "#06b6d4", // cyan
  "#f59e0b", // gold
  "#ef4444", // coral red
  "#14b8a6", // teal
  "#6366f1", // indigo
  "#84cc16", // lime
  "#f97316", // orange
  "#a855f7", // purple
  "#0ea5e9", // sky
  "#eab308", // yellow
  "#22c55e", // green
  "#fb7185", // rose
  "#38bdf8", // light sky
];

const MONTH_NAMES = [
  "Jan", "Feb", "Mar", "Apr", "May", "Jun",
  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

function formatMonth(ym) {
  if (!ym || !ym.includes("-")) return ym || "";
  const [y, m] = ym.split("-");
  const idx = Number(m) - 1;
  return `${MONTH_NAMES[idx] || m} ${y}`;
}

function hashId(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function colorForGroup(id, rankHint = 0) {
  const idx = (hashId(id) + rankHint) % PALETTE.length;
  return PALETTE[idx];
}

function niceStep(maxVal, targetTicks = 5) {
  if (maxVal <= 0) return 10;
  const rough = maxVal / targetTicks;
  const pow = Math.pow(10, Math.floor(Math.log10(rough)));
  const frac = rough / pow;
  let nice;
  if (frac <= 1.2) nice = 1;
  else if (frac <= 2.5) nice = 2;
  else if (frac <= 5) nice = 5;
  else nice = 10;
  return Math.max(1, nice * pow);
}

function injectStyles() {
  if (document.getElementById("rw-race-styles")) return;
  const style = document.createElement("style");
  style.id = "rw-race-styles";
  style.textContent = `
    .rw-race {
      --rw-bg-page: var(--bg-page, #151514);
      --rw-bg-surface: var(--bg-surface, #1d1c1a);
      --rw-bg-muted: var(--bg-surface-muted, #252421);
      --rw-border: var(--border-subtle, #2b2926);
      --rw-border-strong: var(--border-strong, #3f3c37);
      --rw-text: var(--text-primary, #e7e5e0);
      --rw-text-sec: var(--text-secondary, #a6a196);
      --rw-text-muted: var(--text-muted, #736f66);
      --rw-accent: var(--accent, #d98a3c);
      --rw-accent-hover: var(--accent-hover, #ebb06e);
      --rw-accent-soft: var(--accent-soft, rgba(217, 138, 60, 0.14));
      --rw-sans: var(--font-sans, "IBM Plex Sans", ui-sans-serif, system-ui, -apple-system, sans-serif);
      --rw-mono: var(--font-mono, "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);

      font-family: var(--rw-sans);
      color: var(--rw-text);
      background: var(--rw-bg-surface);
      border: 1px solid var(--rw-border);
      border-radius: 0.5rem;
      padding: 1.15rem 1.25rem;
    }

    .rw-race *, .rw-race *::before, .rw-race *::after {
      box-sizing: border-box;
    }

    .rw-race-toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding-bottom: 0.9rem;
      border-bottom: 1px solid var(--rw-border);
    }

    .rw-race-group {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem;
    }

    .rw-seg {
      display: inline-flex;
      border: 1px solid var(--rw-border-strong);
      border-radius: 0.375rem;
      overflow: hidden;
      background: var(--rw-bg-page);
    }

    .rw-seg button {
      appearance: none;
      border: 0;
      border-right: 1px solid var(--rw-border);
      background: transparent;
      color: var(--rw-text-sec);
      font-family: var(--rw-mono);
      font-size: 0.75rem;
      padding: 0.38rem 0.68rem;
      cursor: pointer;
      transition: background-color 140ms ease, color 140ms ease;
      white-space: nowrap;
    }

    .rw-seg button:last-child {
      border-right: 0;
    }

    .rw-seg button:hover {
      color: var(--rw-text);
      background: var(--rw-bg-muted);
    }

    .rw-seg button[aria-pressed="true"] {
      background: var(--rw-accent-soft);
      color: var(--rw-accent);
      font-weight: 600;
    }

    .rw-btn {
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      border: 1px solid var(--rw-border-strong);
      border-radius: 0.375rem;
      background: var(--rw-bg-page);
      color: var(--rw-text);
      font-family: var(--rw-mono);
      font-size: 0.75rem;
      font-weight: 500;
      padding: 0.38rem 0.72rem;
      cursor: pointer;
      transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
      white-space: nowrap;
    }

    .rw-btn:hover {
      border-color: var(--rw-accent);
      color: var(--rw-accent);
    }

    .rw-btn-primary {
      border-color: var(--rw-accent);
      background: var(--rw-accent-soft);
      color: var(--rw-accent);
      font-weight: 600;
    }

    .rw-btn-primary:hover {
      background: var(--rw-accent);
      color: var(--rw-bg-page);
    }

    .rw-race-status {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-top: 0.9rem;
      min-height: 2.4rem;
    }

    .rw-readout {
      display: flex;
      align-items: baseline;
      gap: 0.9rem;
      flex-wrap: wrap;
    }

    .rw-period {
      font-family: var(--rw-mono);
      font-size: 1.55rem;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--rw-text);
      line-height: 1.1;
    }

    .rw-total {
      font-family: var(--rw-mono);
      font-size: 0.8rem;
      color: var(--rw-text-sec);
    }

    .rw-total strong {
      color: var(--rw-text);
      font-weight: 600;
    }

    .rw-badges {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }

    .rw-milestone {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.25rem 0.6rem;
      border-radius: 999px;
      border: 1px solid var(--rw-accent);
      background: var(--rw-accent-soft);
      color: var(--rw-accent);
      font-family: var(--rw-mono);
      font-size: 0.72rem;
      font-weight: 500;
      opacity: 0;
      transform: translateY(2px);
      transition: opacity 220ms ease, transform 220ms ease;
    }

    .rw-milestone.is-visible {
      opacity: 1;
      transform: translateY(0);
    }

    .rw-pin-chip {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.22rem 0.55rem;
      border-radius: 0.25rem;
      border: 1px solid var(--rw-border-strong);
      background: var(--rw-bg-muted);
      color: var(--rw-text);
      font-family: var(--rw-mono);
      font-size: 0.72rem;
      cursor: pointer;
    }

    .rw-pin-chip:hover {
      border-color: var(--rw-accent);
      color: var(--rw-accent);
    }

    .rw-mode-explain {
      margin: 0.45rem 0 0;
      font-size: 0.8rem;
      line-height: 1.45;
      color: var(--rw-text-sec);
    }

    .rw-mode-explain strong {
      color: var(--rw-text);
      font-weight: 600;
    }

    .rw-chart-wrap {
      position: relative;
      width: 100%;
      margin-top: 0.65rem;
      user-select: none;
    }

    .rw-chart-svg {
      display: block;
      width: 100%;
      height: auto;
      overflow: visible;
    }

    .rw-bar-row {
      cursor: pointer;
    }

    .rw-bar-row text {
      pointer-events: none;
    }

    .rw-scrubber-row {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      margin-top: 0.85rem;
      padding-top: 0.8rem;
      border-top: 1px solid var(--rw-border);
    }

    .rw-scrubber-label {
      font-family: var(--rw-mono);
      font-size: 0.72rem;
      color: var(--rw-text-muted);
      white-space: nowrap;
    }

    .rw-range {
      flex: 1;
      accent-color: var(--rw-accent);
      cursor: pointer;
      height: 4px;
    }

    .rw-race-footer {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.65rem;
      margin-top: 0.75rem;
      font-family: var(--rw-mono);
      font-size: 0.72rem;
      color: var(--rw-text-muted);
    }

    .rw-race-footer a {
      color: var(--rw-text-sec);
      text-decoration: underline;
      text-decoration-color: var(--rw-border-strong);
      text-underline-offset: 3px;
    }

    .rw-race-footer a:hover {
      color: var(--rw-accent);
      text-decoration-color: var(--rw-accent);
    }

    .rw-loading, .rw-error {
      padding: 3rem 1rem;
      text-align: center;
      font-family: var(--rw-mono);
      font-size: 0.85rem;
      color: var(--rw-text-sec);
    }

    .rw-error {
      color: #ef4444;
    }

    @media (max-width: 640px) {
      .rw-race {
        padding: 0.85rem 0.85rem;
      }
      .rw-period {
        font-size: 1.25rem;
      }
    }
  `;
  document.head.appendChild(style);
}

async function loadFirstAvailable(urls) {
  const errors = [];
  for (const url of urls) {
    try {
      const res = await fetch(url, { cache: "no-cache" });
      if (!res.ok) {
        errors.push(`${url}: HTTP ${res.status}`);
        continue;
      }
      const data = await res.json();
      if (!data || !Array.isArray(data.months) || !Array.isArray(data.groups)) {
        errors.push(`${url}: invalid schema`);
        continue;
      }
      return { data, url };
    } catch (err) {
      errors.push(`${url}: ${err.message}`);
    }
  }
  throw new Error(`Unable to load dataset (${errors.join("; ")})`);
}

function buildModeSeries(data, mode) {
  const T = data.months.length;
  const series = new Map();

  for (const g of data.groups) {
    const arr = data.monthly[g.id];
    if (!arr) continue;
    const out = new Float64Array(T);
    if (mode === "cumulative") {
      let acc = 0;
      for (let i = 0; i < T; i++) {
        acc += arr[i] || 0;
        out[i] = acc;
      }
    } else {
      const win = mode === "rolling3" ? 3 : 12;
      let acc = 0;
      for (let i = 0; i < T; i++) {
        acc += arr[i] || 0;
        if (i >= win) acc -= arr[i - win] || 0;
        out[i] = acc;
      }
    }
    series.set(g.id, out);
  }

  const totals = new Float64Array(T);
  const mTotals = data.monthlyTotals || [];
  if (mode === "cumulative") {
    let acc = 0;
    for (let i = 0; i < T; i++) {
      acc += mTotals[i] || 0;
      totals[i] = acc;
    }
  } else {
    const win = mode === "rolling3" ? 3 : 12;
    let acc = 0;
    for (let i = 0; i < T; i++) {
      acc += mTotals[i] || 0;
      if (i >= win) acc -= mTotals[i - win] || 0;
      totals[i] = acc;
    }
  }

  return { series, totals };
}

function modeDescription(mode) {
  if (mode === "rolling3") return "Trailing 3-month total";
  if (mode === "cumulative") return "Cumulative total since Jan 2020";
  return "Trailing 12-month total";
}

function windowExplanation(mode, months, idx) {
  const endLabel = formatMonth(months[idx]);
  if (mode === "rolling3") {
    const startIdx = Math.max(0, idx - 2);
    return `Showing victims posted over the trailing 3 months (<strong>${formatMonth(months[startIdx])} &ndash; ${endLabel}</strong>). Highlights short-term surges and sudden takedowns.`;
  }
  if (mode === "cumulative") {
    return `Showing cumulative victims posted since Jan 2020 (<strong>${formatMonth(months[0])} &ndash; ${endLabel}</strong>). Totals only grow and never shrink.`;
  }
  const startIdx = Math.max(0, idx - 11);
  return `Showing victims posted over the trailing 12 months (<strong>${formatMonth(months[startIdx])} &ndash; ${endLabel}</strong>). Groups shrink and drop off once they go quiet.`;
}

function downloadCsv(data, mode, series) {
  const headers = ["Group", ...data.months];
  const escape = (v) => {
    const s = String(v);
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [headers.map(escape).join(",")];
  for (const g of data.groups) {
    const arr = series.get(g.id);
    if (!arr) continue;
    lines.push([escape(g.name), ...Array.from(arr, (n) => Math.round(n))].join(","));
  }
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `ransomware-live-${mode}.csv`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(link.href);
}

export async function mountRansomwareRace(container, options = {}) {
  if (!container) throw new Error("mountRansomwareRace requires a container element");
  injectStyles();

  const opts = {
    dataUrls: options.dataUrls || ["./data/ransomware-race.json"],
    defaultMode: options.defaultMode || "rolling12",
    defaultTopN: options.defaultTopN || 15,
    defaultSpeed: options.defaultSpeed || 1,
    repoUrl: options.repoUrl || "https://github.com/BitsOfBinary/ransomware-bar-chart-race",
  };

  container.innerHTML = `<div class="rw-race"><div class="rw-loading">Loading Ransomware.live dataset...</div></div>`;

  let loaded;
  try {
    loaded = await loadFirstAvailable(opts.dataUrls);
  } catch (err) {
    container.innerHTML = `<div class="rw-race"><div class="rw-error">${err.message}</div></div>`;
    return null;
  }

  const { data } = loaded;
  const T = data.months.length;
  const milestoneIndices = MILESTONES.map((m) => ({
    ...m,
    index: data.months.indexOf(m.month),
  })).filter((m) => m.index >= 0);

  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches ?? false;

  const state = {
    mode: opts.defaultMode,
    topN: opts.defaultTopN,
    speed: opts.defaultSpeed,
    playing: !reducedMotion,
    cursor: reducedMotion ? T - 1 : 0,
    pinnedId: null,
    seriesData: null,
    yMap: new Map(),
    alphaMap: new Map(),
    xMax: 100,
    lastTs: null,
    rafId: null,
  };

  const seriesCache = new Map();
  function getSeries(mode) {
    if (!seriesCache.has(mode)) {
      seriesCache.set(mode, buildModeSeries(data, mode));
    }
    return seriesCache.get(mode);
  }
  state.seriesData = getSeries(state.mode);

  const colorMap = new Map();
  data.groups.forEach((g, idx) => {
    colorMap.set(g.id, colorForGroup(g.id, idx));
  });

  // Build DOM
  container.innerHTML = `
    <div class="rw-race" tabindex="0" aria-label="Interactive ransomware leak site bar chart race">
      <div class="rw-race-toolbar">
        <div class="rw-race-group">
          <button type="button" class="rw-btn rw-btn-primary" data-action="toggle-play">Pause</button>
          <button type="button" class="rw-btn" data-action="replay" title="Restart from Jan 2020">Replay</button>
        </div>

        <div class="rw-race-group">
          <div class="rw-seg" role="group" aria-label="Aggregation window">
            <button type="button" data-mode="rolling12" title="Victims posted in the trailing 12 months">12-Month Rolling</button>
            <button type="button" data-mode="rolling3" title="Victims posted in the trailing 3 months">3-Month Rolling</button>
            <button type="button" data-mode="cumulative" title="Cumulative victims posted since Jan 2020">All-Time Total</button>
          </div>
        </div>

        <div class="rw-race-group">
          <div class="rw-seg" role="group" aria-label="Playback speed">
            <button type="button" data-speed="0.5">0.5&times;</button>
            <button type="button" data-speed="1">1&times;</button>
            <button type="button" data-speed="2">2&times;</button>
            <button type="button" data-speed="3">3&times;</button>
          </div>
          <div class="rw-seg" role="group" aria-label="Visible bars">
            <button type="button" data-topn="10">Top 10</button>
            <button type="button" data-topn="15">Top 15</button>
          </div>
          <button type="button" class="rw-btn" data-action="export-csv" title="Download CSV for this view">Export CSV</button>
        </div>
      </div>

      <div class="rw-race-status">
        <div class="rw-readout">
          <span class="rw-period" data-el="period"></span>
          <span class="rw-total" data-el="total"></span>
        </div>
        <div class="rw-badges">
          <span class="rw-milestone" data-el="milestone" aria-live="polite"></span>
          <button type="button" class="rw-pin-chip" data-el="pin-chip" hidden></button>
        </div>
      </div>

      <p class="rw-mode-explain" data-el="mode-explain"></p>

      <div class="rw-chart-wrap" data-el="chart-wrap">
        <svg class="rw-chart-svg" data-el="svg"></svg>
      </div>

      <div class="rw-scrubber-row">
        <span class="rw-scrubber-label">${formatMonth(data.startMonth)}</span>
        <input
          type="range"
          class="rw-range"
          data-el="scrubber"
          min="0"
          max="${Math.max(0, T - 1)}"
          step="0.05"
          value="${state.cursor}"
          aria-label="Timeline month scrubber"
        />
        <span class="rw-scrubber-label">${formatMonth(data.endMonth)}</span>
      </div>

      <div class="rw-race-footer">
        <span>
          Data: <a href="${data.sourceUrl}" target="_blank" rel="noopener noreferrer">${data.source}</a>
          &middot; Updated ${data.generatedAt.slice(0, 10)}
          &middot; ${data.totalRecords.toLocaleString()} victim posts across ${data.totalGroups} groups
        </span>
        <span>
          Click any bar to highlight &middot;
          <a href="${opts.repoUrl}" target="_blank" rel="noopener noreferrer">Source &amp; weekly updater</a>
        </span>
      </div>
    </div>
  `;

  const rootEl = container.querySelector(".rw-race");
  const playBtn = rootEl.querySelector('[data-action="toggle-play"]');
  const replayBtn = rootEl.querySelector('[data-action="replay"]');
  const exportBtn = rootEl.querySelector('[data-action="export-csv"]');
  const periodEl = rootEl.querySelector('[data-el="period"]');
  const totalEl = rootEl.querySelector('[data-el="total"]');
  const modeExplainEl = rootEl.querySelector('[data-el="mode-explain"]');
  const milestoneEl = rootEl.querySelector('[data-el="milestone"]');
  const pinChip = rootEl.querySelector('[data-el="pin-chip"]');
  const scrubber = rootEl.querySelector('[data-el="scrubber"]');
  const chartWrap = rootEl.querySelector('[data-el="chart-wrap"]');
  const svg = rootEl.querySelector('[data-el="svg"]');

  const modeBtns = [...rootEl.querySelectorAll("[data-mode]")];
  const speedBtns = [...rootEl.querySelectorAll("[data-speed]")];
  const topNBtns = [...rootEl.querySelectorAll("[data-topn]")];

  const SVG_NS = "http://www.w3.org/2000/svg";
  const gridGroup = document.createElementNS(SVG_NS, "g");
  const barsGroup = document.createElementNS(SVG_NS, "g");
  svg.appendChild(gridGroup);
  svg.appendChild(barsGroup);

  const rowNodes = new Map();
  function getOrCreateRowNode(group) {
    let entry = rowNodes.get(group.id);
    if (entry) return entry;

    const gEl = document.createElementNS(SVG_NS, "g");
    gEl.setAttribute("class", "rw-bar-row");
    gEl.dataset.groupId = group.id;

    const labelEl = document.createElementNS(SVG_NS, "text");
    labelEl.setAttribute("text-anchor", "end");
    labelEl.setAttribute("dominant-baseline", "central");
    labelEl.setAttribute("font-family", "var(--rw-sans)");
    labelEl.setAttribute("font-size", "12.5");
    labelEl.setAttribute("font-weight", "500");
    labelEl.setAttribute("fill", "var(--rw-text)");
    labelEl.textContent = group.name;

    const rectEl = document.createElementNS(SVG_NS, "rect");
    rectEl.setAttribute("rx", "3");
    rectEl.setAttribute("ry", "3");
    rectEl.setAttribute("fill", colorMap.get(group.id) || "#d98a3c");

    const valEl = document.createElementNS(SVG_NS, "text");
    valEl.setAttribute("text-anchor", "start");
    valEl.setAttribute("dominant-baseline", "central");
    valEl.setAttribute("font-family", "var(--rw-mono)");
    valEl.setAttribute("font-size", "12");
    valEl.setAttribute("font-weight", "600");
    valEl.setAttribute("fill", "var(--rw-text-sec)");

    gEl.appendChild(labelEl);
    gEl.appendChild(rectEl);
    gEl.appendChild(valEl);
    gEl.addEventListener("click", () => {
      state.pinnedId = state.pinnedId === group.id ? null : group.id;
      syncControls();
      renderFrame(0.016, true);
    });

    barsGroup.appendChild(gEl);
    entry = { gEl, labelEl, rectEl, valEl };
    rowNodes.set(group.id, entry);
    return entry;
  }

  function syncControls() {
    if (state.playing) {
      playBtn.textContent = "Pause";
    } else if (state.cursor >= T - 1.001) {
      playBtn.textContent = "Replay";
    } else {
      playBtn.textContent = "Play";
    }

    for (const btn of modeBtns) {
      btn.setAttribute("aria-pressed", String(btn.dataset.mode === state.mode));
    }
    for (const btn of speedBtns) {
      btn.setAttribute("aria-pressed", String(Number(btn.dataset.speed) === state.speed));
    }
    for (const btn of topNBtns) {
      btn.setAttribute("aria-pressed", String(Number(btn.dataset.topn) === state.topN));
    }

    if (state.pinnedId) {
      const grp = data.groups.find((g) => g.id === state.pinnedId);
      pinChip.hidden = false;
      pinChip.textContent = `Pinned: ${grp ? grp.name : state.pinnedId} ×`;
    } else {
      pinChip.hidden = true;
    }
  }

  function interpolateAt(arr, cursor) {
    const i0 = Math.max(0, Math.min(T - 1, Math.floor(cursor)));
    const i1 = Math.min(T - 1, i0 + 1);
    const frac = cursor - i0;
    return arr[i0] + (arr[i1] - arr[i0]) * frac;
  }

  function getChartDimensions() {
    const width = Math.max(360, Math.round(chartWrap.clientWidth || 900));
    const isNarrow = width < 600;
    const marginLeft = isNarrow ? 116 : 168;
    const marginRight = isNarrow ? 54 : 74;
    const marginTop = 26;
    const marginBottom = 10;
    const rowStep = isNarrow ? 30 : 33;
    const barHeight = isNarrow ? 21 : 23;
    const height = marginTop + state.topN * rowStep + marginBottom;
    return { width, height, marginLeft, marginRight, marginTop, rowStep, barHeight, isNarrow };
  }

  function renderFrame(dt, snap = false) {
    const dims = getChartDimensions();
    svg.setAttribute("viewBox", `0 0 ${dims.width} ${dims.height}`);
    const plotWidth = Math.max(120, dims.width - dims.marginLeft - dims.marginRight);

    const { series, totals } = state.seriesData;
    const c = state.cursor;
    const nearestIdx = Math.max(0, Math.min(T - 1, Math.round(c)));

    // Header readout
    periodEl.textContent = formatMonth(data.months[nearestIdx]);
    const periodTotal = Math.round(interpolateAt(totals, c));
    totalEl.innerHTML = `${modeDescription(state.mode)}: <strong>${periodTotal.toLocaleString()}</strong>`;
    modeExplainEl.innerHTML = windowExplanation(state.mode, data.months, nearestIdx);

    // Milestone callout
    let activeMilestone = null;
    let bestDist = Infinity;
    for (const m of milestoneIndices) {
      const dist = Math.abs(c - m.index);
      if (dist <= 1.25 && dist < bestDist) {
        bestDist = dist;
        activeMilestone = m;
      }
    }
    if (activeMilestone) {
      milestoneEl.textContent = `${formatMonth(activeMilestone.month)} — ${activeMilestone.label}`;
      milestoneEl.classList.add("is-visible");
    } else {
      milestoneEl.classList.remove("is-visible");
    }

    // Score and rank all groups at current cursor
    const ranked = [];
    for (const g of data.groups) {
      const arr = series.get(g.id);
      if (!arr) continue;
      const val = interpolateAt(arr, c);
      if (val > 0.05) {
        ranked.push({ group: g, val });
      }
    }
    ranked.sort((a, b) => b.val - a.val || b.group.total - a.group.total || a.group.id.localeCompare(b.group.id));

    const visible = ranked.slice(0, state.topN);
    const visibleRankMap = new Map();
    visible.forEach((item, idx) => visibleRankMap.set(item.group.id, idx));

    const maxVal = visible.length > 0 ? visible[0].val : 10;
    const targetXMax = Math.max(10, maxVal * 1.12);
    if (snap) {
      state.xMax = targetXMax;
    } else {
      const xEase = 1 - Math.exp(-8 * dt);
      state.xMax += (targetXMax - state.xMax) * xEase;
    }

    // Render gridlines + x-axis ticks
    const step = niceStep(state.xMax, dims.isNarrow ? 4 : 5);
    const ticks = [];
    for (let v = 0; v <= state.xMax * 1.001; v += step) {
      ticks.push(v);
    }
    gridGroup.innerHTML = "";
    for (const t of ticks) {
      const x = dims.marginLeft + (t / state.xMax) * plotWidth;
      const line = document.createElementNS(SVG_NS, "line");
      line.setAttribute("x1", x.toFixed(1));
      line.setAttribute("x2", x.toFixed(1));
      line.setAttribute("y1", String(dims.marginTop - 4));
      line.setAttribute("y2", String(dims.height - 6));
      line.setAttribute("stroke", t === 0 ? "var(--rw-border-strong)" : "var(--rw-border)");
      line.setAttribute("stroke-width", "1");
      if (t > 0) line.setAttribute("stroke-dasharray", "2 3");
      gridGroup.appendChild(line);

      const label = document.createElementNS(SVG_NS, "text");
      label.setAttribute("x", x.toFixed(1));
      label.setAttribute("y", String(dims.marginTop - 10));
      label.setAttribute("text-anchor", "middle");
      label.setAttribute("font-family", "var(--rw-mono)");
      label.setAttribute("font-size", "10.5");
      label.setAttribute("fill", "var(--rw-text-muted)");
      label.textContent = Math.round(t).toLocaleString();
      gridGroup.appendChild(label);
    }

    // Update bars with damped y rank and smooth entry/exit opacity
    const yEase = snap ? 1 : 1 - Math.exp(-14 * dt);
    const aEase = snap ? 1 : 1 - Math.exp(-10 * dt);

    // Ensure visible items have nodes
    for (const item of visible) {
      getOrCreateRowNode(item.group);
    }

    const activeIds = new Set(visible.map((v) => v.group.id));
    const valueById = new Map(ranked.map((r) => [r.group.id, r.val]));

    for (const [id, node] of rowNodes.entries()) {
      const isVisible = activeIds.has(id);
      const targetRank = isVisible ? visibleRankMap.get(id) : state.topN + 0.8;
      const prevY = state.yMap.has(id) ? state.yMap.get(id) : state.topN + 0.8;
      const nextY = snap ? targetRank : prevY + (targetRank - prevY) * yEase;
      state.yMap.set(id, nextY);

      const targetAlpha = isVisible
        ? state.pinnedId && state.pinnedId !== id
          ? 0.28
          : 1
        : 0;
      const prevAlpha = state.alphaMap.has(id) ? state.alphaMap.get(id) : 0;
      const nextAlpha = snap ? targetAlpha : prevAlpha + (targetAlpha - prevAlpha) * aEase;
      state.alphaMap.set(id, nextAlpha);

      if (nextAlpha < 0.02 && !isVisible) {
        node.gEl.style.display = "none";
        continue;
      }

      node.gEl.style.display = "";
      node.gEl.style.opacity = nextAlpha.toFixed(3);

      const val = valueById.get(id) || 0;
      const barW = Math.max(2, (val / state.xMax) * plotWidth);
      const cy = dims.marginTop + nextY * dims.rowStep + dims.barHeight / 2;
      const ry = dims.marginTop + nextY * dims.rowStep;

      node.labelEl.setAttribute("x", String(dims.marginLeft - 10));
      node.labelEl.setAttribute("y", cy.toFixed(2));
      node.labelEl.setAttribute("font-size", dims.isNarrow ? "11" : "12.5");
      node.labelEl.setAttribute(
        "font-weight",
        state.pinnedId === id ? "700" : "500"
      );

      node.rectEl.setAttribute("x", String(dims.marginLeft));
      node.rectEl.setAttribute("y", ry.toFixed(2));
      node.rectEl.setAttribute("width", barW.toFixed(2));
      node.rectEl.setAttribute("height", String(dims.barHeight));

      node.valEl.setAttribute("x", (dims.marginLeft + barW + 8).toFixed(2));
      node.valEl.setAttribute("y", cy.toFixed(2));
      node.valEl.setAttribute("font-size", dims.isNarrow ? "11" : "12");
      node.valEl.textContent = Math.round(val).toLocaleString();
    }

    scrubber.value = String(c);
  }

  function tick(ts) {
    if (state.lastTs === null) state.lastTs = ts;
    const dt = Math.min(0.05, Math.max(0.001, (ts - state.lastTs) / 1000));
    state.lastTs = ts;

    if (state.playing) {
      const monthsPerSec = 1.2 * state.speed;
      state.cursor += monthsPerSec * dt;
      if (state.cursor >= T - 1) {
        state.cursor = T - 1;
        state.playing = false;
        syncControls();
      }
    }

    renderFrame(dt, false);
    state.rafId = requestAnimationFrame(tick);
  }

  // Event handlers
  playBtn.addEventListener("click", () => {
    if (state.playing) {
      state.playing = false;
    } else {
      if (state.cursor >= T - 1.001) {
        state.cursor = 0;
        state.yMap.clear();
        state.alphaMap.clear();
      }
      state.playing = true;
    }
    syncControls();
  });

  replayBtn.addEventListener("click", () => {
    state.cursor = 0;
    state.yMap.clear();
    state.alphaMap.clear();
    state.playing = true;
    syncControls();
  });

  for (const btn of modeBtns) {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.mode;
      if (!mode || mode === state.mode) return;
      state.mode = mode;
      state.seriesData = getSeries(mode);
      syncControls();
      renderFrame(0.016, false);
    });
  }

  for (const btn of speedBtns) {
    btn.addEventListener("click", () => {
      state.speed = Number(btn.dataset.speed) || 1;
      syncControls();
    });
  }

  for (const btn of topNBtns) {
    btn.addEventListener("click", () => {
      state.topN = Number(btn.dataset.topn) || 15;
      syncControls();
      renderFrame(0.016, false);
    });
  }

  pinChip.addEventListener("click", () => {
    state.pinnedId = null;
    syncControls();
  });

  scrubber.addEventListener("input", () => {
    state.playing = false;
    state.cursor = Number(scrubber.value);
    syncControls();
    renderFrame(0.016, true);
  });

  exportBtn.addEventListener("click", () => {
    downloadCsv(data, state.mode, state.seriesData.series);
  });

  rootEl.addEventListener("keydown", (e) => {
    if (e.code === "Space" && e.target.tagName !== "BUTTON") {
      e.preventDefault();
      playBtn.click();
    } else if (e.code === "ArrowRight") {
      e.preventDefault();
      state.playing = false;
      state.cursor = Math.min(T - 1, Math.floor(state.cursor) + 1);
      syncControls();
      renderFrame(0.016, true);
    } else if (e.code === "ArrowLeft") {
      e.preventDefault();
      state.playing = false;
      state.cursor = Math.max(0, Math.ceil(state.cursor) - 1);
      syncControls();
      renderFrame(0.016, true);
    }
  });

  const ro = new ResizeObserver(() => renderFrame(0.016, true));
  ro.observe(chartWrap);

  syncControls();
  renderFrame(0.016, true);
  state.rafId = requestAnimationFrame(tick);

  return {
    destroy() {
      if (state.rafId) cancelAnimationFrame(state.rafId);
      ro.disconnect();
    },
  };
}
