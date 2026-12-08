// graph2web frontend: sigma.js (WebGL) + graphology, no build step.
/* global graphology, graphologyLibrary, Sigma */
"use strict";

// ---------------------------------------------------------------------------
// Visual encoding
// ---------------------------------------------------------------------------
// Categorical palette (8 fixed slots per theme; dark validated with the dataviz
// validator against surface #1a1a19). Assigned in fixed order; labels beyond
// 8 fold into the neutral "other" gray, never a generated 9th hue.
// Light mode uses the same 8 hues stepped for the light surface #fcfcfb (same
// slot order, so a label keeps its hue in both themes); validated with
// validate_palette.js --mode light: all hard checks pass, contrast WARN for
// aqua/yellow/magenta is relieved by the visible node labels and legend.
// The graph is drawn by WebGL (sigma), so its colors live here, not in CSS.
const THEMES = {
  dark: {
    palette: ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#0ca30c", "#9085e9", "#e66767"],
    other: "#8a8984",
    dimNode: "#3a3a37",
    dimEdge: "#2b2b29",
    edge: "#55554f",
    edgeTouch: "#a9a89f",
    ring: "#f0efec",
    surface: [26, 26, 25],
    label: "#c3c2b7",
    edgeLabel: "#8f8e86",
    hoverRing: "#f0efec",
    hoverFill: "#212120",
    hoverLine: "#4a4a47",
    hoverInk: "#f0efec",
  },
  light: {
    palette: ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"],
    other: "#898781",
    dimNode: "#e2e1dc",
    dimEdge: "#ebeae6",
    edge: "#c3c2b7",
    edgeTouch: "#6f6e69",
    ring: "#1f1f1e",
    surface: [252, 252, 251],
    label: "#3d3c39",
    edgeLabel: "#6f6e69",
    hoverRing: "#0b0b0b",
    hoverFill: "#ffffff",
    hoverLine: "#c3c2b7",
    hoverInk: "#0b0b0b",
  },
};
const PALETTE_SIZE = 8;
let T = THEMES.light;   // current theme colors (set by applyTheme)

// Primary label of a node = first of these it has (most specific first)
const LABEL_ORDER = ["HighLevelEvent", "HTTPRequest", "AuthEvent", "SystemEvent", "IPAddress",
                     "User", "Page", "UserAgent", "Service", "LogFile", "Event",
                     "OmittedRequests", "OmittedEvents"];   // last two: summary mode only
// Palette slot per label (fixed, never by rank)
const LABEL_SLOT = {
  HTTPRequest: 0, AuthEvent: 1, SystemEvent: 2, IPAddress: 3,
  User: 4, Page: 5, HighLevelEvent: 6, UserAgent: 7,
};
function labelColor(label) { return label in LABEL_SLOT ? T.palette[LABEL_SLOT[label]] : T.other; }
const BASE_SIZE = { HighLevelEvent: 8, IPAddress: 7, User: 7 };
// One zoom step for the + / − buttons and one mouse-wheel tick (sigma defaults: 1.5 and 1.7)
const ZOOM_STEP = 1.1;
// Relationship labels Always: warn above this many shown relationships
const EDGE_LABEL_WARN = 2000;

const EXAMPLES = [
  ["High-level event chain", "MATCH (h:HighLevelEvent)-[r:FOLLOWED_BY]->(n) RETURN h, r, n"],
  ["All activity of one IP", "MATCH p=(ip:IPAddress {ip: '172.17.130.196'})-[:REQUEST|CONNECT]->(e)<-[:CONTAINS]-(h:HighLevelEvent)\nRETURN p"],
  ["Web attacker -> user -> sudo (cross-log)", "MATCH p=(ip:IPAddress)-[:REQUEST]->(:HTTPRequest)-[:RELATED_TO]->(u:User)-[:PERFORMED]->(a:AuthEvent)\nRETURN p"],
];

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
const $ = (id) => document.getElementById(id);
const state = {
  db: null,
  dbPrefix: "sigmadft-",  // only databases with this prefix are listed (from /api/connection)
  fullData: null,        // {nodes, edges} of the whole database
  fullStale: null,       // case whose fullData predates its last event reconstruction
  view: "full",          // "full" | "query" (a Cypher result or the high-level event chain)
  viewName: "",          // what the "query" view shows, e.g. "Query result"
  graph: null,
  renderer: null,
  layout: null,          // running ForceAtlas2 (web worker), force-directed only
  layoutTimer: null,
  layoutAlgo: "force",   // force | hierarchical | circular | spectral | reduction
  layoutOpts: { layering: "role", direction: "tb", order: "label" },
  forcePos: null,        // Map id -> {x, y} of the force-directed layout, kept while another layout shows
  layoutRun: 0,          // token: a newer layout request cancels an older one
  moveFrame: 0,          // animation frame of a layout transition
  hiddenLabels: new Set(),
  notLoaded: new Set(["UserAgent", "Service", "LogFile"]),
  sampleK: null,          // summary mode: K per group (null = whole case), see /api/graph?sample=   // labels left out when loading (see fetchGraph)
  hiddenTypes: new Set(),
  keywords: [],          // keyword filters from the search box (AND, case-insensitive)
  keywordHidden: new Set(), // node ids hidden by the keyword filters
  hovered: null,
  selected: null,        // {kind: "node"|"edge", id}
  neighbors: new Set(),
  colorMode: "label",
  communityColor: new Map(),
  communities: [],       // communities of the last run, largest first
  communityAlgo: "louvain",
  communityOpts: { resolution: 1, k: "auto" },
  communityRun: 0,       // number of the last run; nodes carry the run they were computed in
  communityStale: true,  // the graph changed since the last run (computed on demand)
  communityInfo: null,   // facts of the last run for the legend
  centrality: {
    result: null,        // last GraphCentrality.compute() result (+ ms, actorOnly, signature)
    busy: false,
    error: "",
    actorOnly: true,     // ignore NEXT, FOLLOWED_BY, CONTAINS, FROM_FILE
    show: "entities",    // entities | events | all (rows of the Centrality tab)
    sort: "betweenness", // degree | betweenness | pagerank | closeness
    sizeBy: "degree",    // node size: degree | betweenness | pagerank
    tabDb: null,         // case whose Centrality tab was opened from Analysis (hidden until then)
  },
  path: {
    db: null,            // case of the chosen ends (another case clears them)
    start: null,         // {id, name}
    end: null,
    actorOnly: true,     // ignore NEXT, FOLLOWED_BY, CONTAINS, FROM_FILE
    anomalyOnly: true,   // inner events / high-level events must be anomalies (after detection)
    result: null,        // facts of the last search, for the step status
    error: "",
  },
  labelMode: "auto",    // node labels: auto | always | off
  edgeLabelMode: "hover", // relationship labels: hover | auto | always | off
  profile: { tabDb: null },   // case whose actor profiles were opened from Analysis
  split: {
    key: "ip",           // actor of an event with both an IP and a user: ip | user
    result: null,        // last split (per-actor high-level events), for the step and the export
  },
  temporal: {
    tabDb: null,         // case whose Temporal tab was opened from Analysis (hidden until then)
    result: null,        // last GraphTemporal.analyse() result (+ ms, signature, actorNode)
    error: "",
    kind: "all",         // rows: all | burst | gap
    scope: "all",        // all | overall | actor | log
    bin: "auto",         // "auto" or ms
    minGap: 600000,      // ms
    anomalyOnly: false,  // only anomaly events (after detection)
  },
  time: {
    extent: null,        // {from, to} ms of all event times in the graph
    domain: null,        // {from, to} ms shown on the histogram (zoom)
    range: null,         // {from, to} ms selected (inclusive), null = no time filter
    hidden: new Set(),   // node ids hidden by the time filter
    drag: null,          // {start, end} bin indexes while brushing
  },
};
const TIME_BINS = 56;
const HIST_W = 224;
const HIST_H = 56;

function setStatus(text, isError = false) {
  const el = $("status");
  el.textContent = text;
  el.classList.toggle("error", isError);
}

// ---------------------------------------------------------------------------
// Loading indicator: Query -> Download -> Build -> Layout, then "Ready"
// ---------------------------------------------------------------------------
const loader = { t0: 0, clock: null, hideTimer: null, loading: false };
const LOAD_STEPS = ["Query", "Download", "Build", "Layout"];

// Names of the steps in the loader (case load, or the steps of a job)
function setLoaderSteps(names) {
  const list = $("loader-steps");
  if ([...list.children].map((li) => li.textContent).join("|") === names.join("|")) return;
  list.replaceChildren(...names.map((n) => el("li", "", n)));
}

function loaderTick() {
  $("loader-time").textContent = `${((performance.now() - loader.t0) / 1000).toFixed(1)} s`;
}

// step: index into the steps list (null hides the list, used for a manual layout);
// progress: 0..1, or null when the amount of work is unknown
function showLoader(step, text, progress = null) {
  clearTimeout(loader.hideTimer);
  const box = $("loader");
  if (box.hidden || box.classList.contains("done")) {
    loader.t0 = performance.now();
    clearInterval(loader.clock);
    loader.clock = setInterval(loaderTick, 100);
  }
  box.hidden = false;
  box.classList.remove("done");
  box.classList.toggle("indeterminate", progress === null);
  $("loader-bar").style.width = progress === null ? "" : `${Math.round(progress * 100)}%`;
  $("loader-text").textContent = text;
  const steps = $("loader-steps");
  steps.hidden = step === null;
  [...steps.children].forEach((li, i) => {
    li.classList.toggle("done", step !== null && i < step);
    li.classList.toggle("current", i === step);
  });
  // The old graph stays visible but dimmed while new data is on its way
  $("stage").classList.toggle("busy", loader.loading && step !== null && step < 3);
  loaderTick();
}

function finishLoader(text) {
  const box = $("loader");
  if (box.hidden) return;
  clearInterval(loader.clock);
  loaderTick();
  box.classList.remove("indeterminate");
  box.classList.add("done");
  $("loader-text").textContent = text;
  [...$("loader-steps").children].forEach((li) => { li.classList.add("done"); li.classList.remove("current"); });
  $("stage").classList.remove("busy");
  loader.hideTimer = setTimeout(() => { box.hidden = true; box.classList.remove("done"); }, 4000);
}

// End of a case load: the graph is fully loaded and arranged
function finishLoaded() {
  loader.loading = false;
  const g = state.graph;
  finishLoader(`Ready: ${g.order.toLocaleString()} nodes, ${g.size.toLocaleString()} relationships`);
}

function hideLoader() {
  clearInterval(loader.clock);
  clearTimeout(loader.hideTimer);
  $("loader").hidden = true;
  $("stage").classList.remove("busy");
  loader.loading = false;
}

const nextPaint = () => new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve)));
const megabytes = (n) => `${(n / 1048576).toFixed(1)} MB`;

async function api(path, options) {
  const res = await fetch(path, options);
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch (_) { /* not JSON */ }
    throw new Error(detail);
  }
  return res.json();
}

// ---------------------------------------------------------------------------
// Node helpers
// ---------------------------------------------------------------------------
function primaryLabel(labels) {
  for (const l of LABEL_ORDER) if (labels.includes(l)) return l;
  return labels[0] || "Node";
}

function shorten(text, n = 40) {
  text = String(text ?? "");
  return text.length > n ? text.slice(0, n - 1) + "…" : text;
}

// Full, untruncated name (inspector title)
// Summary mode stand-ins for the events left out of a group / high-level event
function omittedCaption(label, p) {
  const n = Number(p.omitted || 0).toLocaleString();
  return label === "OmittedRequests" ? `… ${n} more requests (${p.ip ?? "no IP"}, ${p.type ?? "-"})`
    : `… ${n} more events of HLE ${p.hle_id}`;
}

function fullCaption(labels, p) {
  const label = primaryLabel(labels);
  if (label === "OmittedRequests" || label === "OmittedEvents") return omittedCaption(label, p);
  if (label === "HighLevelEvent") return `HLE ${p.hle_id}: ${p.type ?? ""}`;
  if ("event_id" in p) return `LLE ${p.event_id}: ${p.sigmadft_type || p.pattern || p.log_type || ""}`;
  return p.ip ?? p.username ?? p.path ?? p.value ?? p.name ?? caption(labels, p);
}

function caption(labels, p) {
  const label = primaryLabel(labels);
  switch (label) {
    case "OmittedRequests":
    case "OmittedEvents": return shorten(omittedCaption(label, p), 50);
    case "HighLevelEvent": return `HLE ${p.hle_id}: ${p.type ?? ""}`;
    case "IPAddress": return p.ip;
    case "User": return p.username;
    case "Page": return shorten(p.path, 50);
    case "UserAgent": return shorten(p.value, 40);
    case "Service": return p.name;
    case "LogFile": return String(p.path ?? "").split("/").pop();
    default:
      if ("event_id" in p) return `LLE ${p.event_id}: ${shorten(p.sigmadft_type || p.pattern || p.log_type || "", 36)}`;
      return shorten(Object.values(p)[0], 30);
  }
}

function mute(hex, amount = 0.55) {
  // Blend toward the surface (used for events SigmaDFT did not detect)
  const n = parseInt(hex.slice(1), 16);
  const rgb = [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  const mixed = rgb.map((c, i) => Math.round(c * (1 - amount) + T.surface[i] * amount));
  return `rgb(${mixed.join(",")})`;
}

// Anomaly (Anomaly detection, graph icon): an Event / HighLevelEvent whose type
// comes from a rule of level low, medium, high or critical (the highest level among
// type_candidate, which is how SigmaDFT picks the type). A rule without a level
// counts as an anomaly. Not anomaly: unrecognized, no type yet ("-"), informational
// only, and every entity node (no type of its own).
const LEVEL_RANK = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

function isAnomaly(labels, p) {
  const event = labels.includes("Event"), hle = labels.includes("HighLevelEvent");
  if (!event && !hle) return false;
  const type = event ? p.sigmadft_type : p.type;
  if (!type || type === "-" || type === "unrecognized") return false;
  let cand = event ? p.sigmadft_type_candidate : p.type_candidate;
  if (typeof cand === "string") { try { cand = JSON.parse(cand); } catch (_) { cand = null; } }
  const levels = cand && typeof cand === "object" ? Object.values(cand).map((c) => c && c.level) : [];
  // Same rule as pipeline.event_level: the highest level among the rules; "no level"
  // (an anomaly) only if none of them has one
  const known = levels.filter((l) => l in LEVEL_RANK);
  if (!known.length) return true;
  return Math.max(...known.map((l) => LEVEL_RANK[l])) > LEVEL_RANK.informational;
}

function nodeColor(attrs) {
  if (state.colorMode === "anomaly") return attrs.anomaly ? T.palette[7] : T.other;   // two colors only
  let color;
  if (state.colorMode === "community") {
    const slot = attrs.communityRun === state.communityRun ? state.communityColor.get(attrs.community) : undefined;
    color = slot === undefined ? T.other : T.palette[slot];
  } else color = labelColor(attrs.nodeLabel);
  return attrs.isEvent && !attrs.detected ? mute(color) : color;
}

// ---------------------------------------------------------------------------
// Graph building
// ---------------------------------------------------------------------------
const NodeBorderProgram = Sigma.rendering.createNodeBorderProgram({
  borders: [
    { size: { value: 0.18 }, color: { attribute: "borderColor" } },
    { size: { fill: true }, color: { attribute: "color" } },
  ],
});

function buildGraph(data) {
  stopLayout();
  if (state.renderer) { state.renderer.kill(); state.renderer = null; }
  state.hovered = null;
  state.selected = null;
  state.neighbors = new Set();
  state.forcePos = null;

  const graph = new graphology.MultiDirectedGraph();
  for (const n of data.nodes) {
    const label = primaryLabel(n.labels);
    graph.addNode(n.id, {
      label: caption(n.labels, n.props),
      labels: n.labels,
      props: n.props,
      nodeLabel: label,
      isEvent: n.labels.includes("Event"),
      detected: n.labels.includes("Detected"),
      anomaly: isAnomaly(n.labels, n.props),
      x: Math.random() * 100,
      y: Math.random() * 100,
    });
  }
  for (const e of data.edges) {
    if (graph.hasNode(e.source) && graph.hasNode(e.target)) {
      graph.addDirectedEdgeWithKey(e.id, e.source, e.target, {
        relType: e.type, props: e.props, label: e.type, size: 1, type: "arrow",
      });
    }
  }
  graph.forEachNode((id, a) => {
    const deg = graph.degree(id);
    const base = BASE_SIZE[a.nodeLabel] || (a.isEvent ? 4 : 5);
    graph.mergeNodeAttributes(id, {
      baseSize: Math.min(base + 1.6 * Math.log2(1 + deg), 22),
      type: a.isEvent && a.detected ? "border" : "circle",
      borderColor: T.ring,
    });
  });
  state.graph = graph;
  applySizes();
  state.communityStale = true;
  state.communityRun = 0;
  state.communities = [];
  state.communityColor = new Map();
  state.communityInfo = null;
  state.centrality.result = null;
  state.centrality.error = "";
  state.temporal.result = null;
  state.temporal.error = "";
  if (state.colorMode === "community" || (state.layoutAlgo === "circular" && state.layoutOpts.order === "community")) computeCommunities();
  applyColors();
  computeKeywordHidden();
  initTime();

  const big = graph.size > 20000;
  state.renderer = new Sigma(graph, $("graph"), {
    nodeProgramClasses: { border: NodeBorderProgram },
    defaultEdgeType: "arrow",
    renderEdgeLabels: true,
    labelColor: { color: T.label },
    edgeLabelColor: { color: T.edgeLabel },
    labelFont: '"Atkinson Hyperlegible Next", system-ui, sans-serif',
    labelSize: 11,
    edgeLabelSize: 10,
    labelRenderedSizeThreshold: 7,
    zoomingRatio: ZOOM_STEP,  // mouse wheel: same step as the + / − buttons
    hideEdgesOnMove: big,
    defaultDrawNodeHover: drawNodeHover,
    zIndex: true,
    nodeReducer,
    edgeReducer,
  });
  bindRendererEvents();
  renderRotation(0);   // a new renderer starts unrotated
  renderFilters();
  renderDetails();
  runLayout({ initial: true });
  if (state.centrality.sizeBy !== "degree") runCentrality();   // node sizes need it
}

// Node size = size from label + degree, times an automatic factor (node sizes are
// screen pixels, so thousands of full-size nodes cover each other and every
// relationship when the graph is fitted to the view), times the Node size slider.
function sizeScale() {
  const auto = Math.min(1, Math.max(0.15, Math.sqrt(1500 / Math.max(1, state.graph.order))));
  return auto * Number($("opt-node-size").value) / 100;
}

// Size by degree (baseSize, set when the graph is built) or by a centrality of the
// last Centrality run: small base per label + sqrt of the value relative to the largest
function applySizes() {
  const k = sizeScale();
  const c = state.centrality;
  const key = c.sizeBy === "pagerank" ? "pagerank" : "betweenness_norm";
  let max = 0;
  if (c.sizeBy !== "degree" && c.result) c.result.values.forEach((v) => { if (v[key] > max) max = v[key]; });
  const byCentrality = c.sizeBy !== "degree" && c.result && max > 0;
  state.graph.updateEachNodeAttributes((id, a) => {
    let s = a.baseSize;
    if (byCentrality) {
      const v = c.result.values.get(id);
      const base = BASE_SIZE[a.nodeLabel] || (a.isEvent ? 4 : 5);
      s = Math.min(base * 0.6 + 18 * Math.sqrt(v ? v[key] / max : 0), 24);
    }
    return { ...a, size: Math.max(1, s * k) };
  }, { attributes: ["size"] });
}

function showDisplayValues() {
  $("opt-node-size-val").textContent = `${$("opt-node-size").value}%`;
  $("opt-spacing-val").textContent = `${Number($("opt-spacing").value)}×`;
}

// Hover label in the interface's dark panel style (sigma's default is a white box)
function drawNodeHover(context, data, settings) {
  const size = settings.labelSize;
  const font = settings.labelFont;
  context.font = `600 ${size}px ${font}`;
  const label = data.label || "";
  const padX = 6;
  const textWidth = label ? context.measureText(label).width : 0;
  const x = data.x + data.size + 4;
  const h = size + 8;
  context.beginPath();
  context.arc(data.x, data.y, data.size + 3, 0, Math.PI * 2);
  context.strokeStyle = T.hoverRing;
  context.lineWidth = 1.5;
  context.stroke();
  if (!label) return;
  context.fillStyle = T.hoverFill;
  context.strokeStyle = T.hoverLine;
  context.lineWidth = 1;
  context.beginPath();
  context.roundRect(x, data.y - h / 2, textWidth + padX * 2, h, 4);
  context.fill();
  context.stroke();
  context.fillStyle = T.hoverInk;
  context.textBaseline = "middle";
  context.fillText(label, x + padX, data.y + 0.5);
}

// ---------------------------------------------------------------------------
// Communities (Community color mode). The algorithm runs in communities.js:
// first on the whole graph (when the Community colors or the circular layout by
// community need it), then, on Run or a change of algorithm / option, on the
// shown nodes and relationships only (so a hidden relationship type such as NEXT
// does not glue everything together). Nodes left out of the last run keep their
// earlier community but are grey and counted apart in the legend.
// ---------------------------------------------------------------------------
const COMMUNITY_ALGOS = {
  louvain: "Louvain", leiden: "Leiden", labelprop: "Label Propagation",
  infomap: "Infomap", spectral: "Spectral clustering",
};
const COMMUNITY_K = ["auto", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"];

function computeCommunities({ shownOnly = false } = {}) {
  const g = state.graph;
  state.communityColor = new Map();
  state.communities = [];
  state.communityStale = false;
  if (!g || g.order === 0) return;
  const sub = shownOnly ? layoutSubgraph() : g;
  const algo = state.communityAlgo, note = "";
  const t0 = performance.now();
  let res;
  try {
    res = GraphCommunities.compute(algo, sub, state.communityOpts);
  } catch (err) {
    console.error(err);
    state.communityInfo = { error: `${COMMUNITY_ALGOS[algo]} failed: ${err.message}` };
    return;
  }
  const run = ++state.communityRun;
  res.membership.forEach((c, id) => g.mergeNodeAttributes(id, { community: c, communityRun: run }));
  state.communityInfo = {
    algo, count: res.count, modularity: res.modularity, detail: res.detail, note,
    ms: Math.round(performance.now() - t0), nodes: sub.order, edges: sub.size, shownOnly,
  };
  // Largest communities take the 8 palette slots, the rest fold into "other"
  const info = new Map();
  g.forEachNode((id, a) => {
    if (a.communityRun !== run) return;   // left out of this run (hidden)
    if (!info.has(a.community)) info.set(a.community, { id: a.community, size: 0, labels: new Map(), hub: null, hubScore: -1 });
    const c = info.get(a.community);
    c.size += 1;
    c.labels.set(a.nodeLabel, (c.labels.get(a.nodeLabel) || 0) + 1);
    // Name a community after its most connected actor (IP/User), else most connected node
    const score = g.degree(id) + (a.nodeLabel === "IPAddress" || a.nodeLabel === "User" ? 1e6 : 0);
    if (score > c.hubScore) { c.hub = id; c.hubScore = score; }
  });
  state.communities = [...info.values()].sort((a, b) => b.size - a.size);
  // communityColor maps community -> palette slot (the hex comes from the theme)
  state.communities.slice(0, PALETTE_SIZE).forEach((c, i) => state.communityColor.set(c.id, i));
}

function renderAnomalyLegend() {
  const section = $("anomaly-section");
  section.hidden = state.colorMode !== "anomaly" || !state.graph;
  if (section.hidden) return;
  let yes = 0, no = 0;
  state.graph.forEachNode((id, a) => { if (a.anomaly) yes++; else no++; });
  const row = (color, name, n) => {
    const li = el("li");
    const sw = el("span", "swatch");
    sw.style.background = color;
    li.append(sw, el("span", "name", name), el("span", "count", n.toLocaleString()));
    return li;
  };
  $("anomaly-legend").replaceChildren(row(T.palette[7], "Anomaly", yes), row(T.other, "Not anomaly", no));
}

function renderCommunityLegend() {
  renderAnomalyLegend();
  const section = $("community-section");
  section.hidden = state.colorMode !== "community";
  if (section.hidden) return;
  renderCommunityControls();
  const all = state.communities || [];
  const colored = all.slice(0, PALETTE_SIZE);
  const rest = all.slice(PALETTE_SIZE);
  $("community-total").textContent = all.length.toLocaleString();
  // Facts of the last run: modularity Q (same measure for every algorithm), time, scope
  const ci = state.communityInfo;
  const meta = $("community-meta");
  meta.classList.toggle("error", !!(ci && ci.error));
  if (!ci) meta.textContent = "";
  else if (ci.error) meta.textContent = ci.error;
  else {
    const scope = ci.shownOnly ? "shown" : "all";
    meta.replaceChildren(
      el("span", "", `${COMMUNITY_ALGOS[ci.algo]} · Q = ${ci.modularity.toFixed(3)} · ${ci.ms.toLocaleString()} ms`),
      el("span", "", `${ci.nodes.toLocaleString()} ${scope} nodes, ${ci.edges.toLocaleString()} relationships${ci.detail ? ` · ${ci.detail}` : ""}`),
      ...(ci.note ? [el("span", "note", ci.note)] : []));
  }
  const items = colored.map((c, i) => {
    const hub = state.graph.getNodeAttributes(c.hub);
    const li = document.createElement("li");
    li.title = `Community ${i + 1}: click to select ${hub.label}`;
    const sw = Object.assign(document.createElement("span"), { className: "swatch" });
    sw.style.background = T.palette[i];
    const tag = el("span", "tag", `C${i + 1}`);
    const name = el("span", "name", hub.label);
    const count = Object.assign(document.createElement("span"), { className: "count", textContent: c.size.toLocaleString() });
    const comp = [...c.labels.entries()].sort((a, b) => b[1] - a[1]).map(([l, n]) => `${n} ${l}`).join(", ");
    const sub = Object.assign(document.createElement("span"), { className: "sub", textContent: comp });
    sub.title = comp;
    li.append(sw, tag, name, count, sub);
    li.addEventListener("click", () => selectNode(c.hub));
    return li;
  });
  if (rest.length) {
    const li = document.createElement("li");
    li.className = "static";
    const sw = Object.assign(document.createElement("span"), { className: "swatch" });
    sw.style.background = T.other;
    const n = rest.reduce((sum, c) => sum + c.size, 0);
    li.append(sw, el("span", "tag", ""),
      Object.assign(document.createElement("span"), { className: "name", textContent: `Other (${rest.length} communities)` }),
      Object.assign(document.createElement("span"), { className: "count", textContent: n.toLocaleString() }));
    items.push(li);
  }
  // Nodes hidden during the last run (grey until Run again)
  let outside = 0;
  state.graph.forEachNode((_, a) => { if (a.communityRun !== state.communityRun) outside++; });
  if (outside && state.communityRun) {
    const li = el("li", "static");
    const sw = el("span", "swatch");
    sw.style.background = T.other;
    li.title = "Hidden by a filter during the last run. Press Run to include the shown ones.";
    li.append(sw, el("span", "tag", ""), el("span", "name", "Not in the last run"), el("span", "count", outside.toLocaleString()));
    items.push(li);
  }
  $("community-legend").replaceChildren(...items);
}

function renderCommunityControls() {
  const algo = state.communityAlgo;
  $("community-algo").value = algo;
  const hasOpts = algo === "louvain" || algo === "leiden" || algo === "spectral";
  const btn = $("btn-community-opts");
  btn.disabled = !hasOpts;
  btn.title = hasOpts ? `Options of ${COMMUNITY_ALGOS[algo]}` : `No options for ${COMMUNITY_ALGOS[algo]}`;
  if (!hasOpts) setCommunityPanel(false);
  $("copt-resolution").hidden = !(algo === "louvain" || algo === "leiden");
  $("copt-k").hidden = algo !== "spectral";
  $("opt-resolution").value = String(state.communityOpts.resolution);
  $("opt-resolution-val").textContent = Number(state.communityOpts.resolution).toFixed(1);
  $("opt-k").value = String(state.communityOpts.k);
}

function setCommunityPanel(open) {
  $("community-panel").hidden = !open;
  $("btn-community-opts").setAttribute("aria-expanded", String(open));
}

// Compute the communities again on the shown nodes and relationships (Run, a new
// algorithm or option), with the loading indicator, then recolor
function rerunCommunities() {
  const g = state.graph;
  if (!g) return;
  showLoader(null, `${COMMUNITY_ALGOS[state.communityAlgo]}: finding communities…`, null);
  nextPaint().then(() => {
    if (state.graph !== g) return;
    computeCommunities({ shownOnly: true });
    applyColors();
    renderFilters();
    refresh();
    const ci = state.communityInfo;
    if (ci && ci.error) { finishLoader("Communities failed"); setStatus(ci.error, true); return; }
    finishLoader(`${COMMUNITY_ALGOS[ci.algo]}: ${ci.count.toLocaleString()} communities`);
    setStatus(`${COMMUNITY_ALGOS[ci.algo]}: ${ci.count.toLocaleString()} communities, Q = ${ci.modularity.toFixed(3)}, ${ci.ms} ms`);
  });
}

// Communities are computed on demand: when the Community colors or the circular
// layout ordered by community need them
function ensureCommunities() {
  if (state.graph && state.communityStale) computeCommunities();
}

function bindCommunities() {
  try {
    const saved = JSON.parse(localStorage.getItem("graph2web.communityOpts") || "{}");
    const r = Number(saved.resolution);
    if (r >= 0.1 && r <= 3) state.communityOpts.resolution = Math.round(r * 10) / 10;
    if (COMMUNITY_K.includes(String(saved.k))) state.communityOpts.k = String(saved.k);
  } catch { /* ignore a broken stored value */ }
  const algo = localStorage.getItem("graph2web.community");
  if (algo in COMMUNITY_ALGOS) state.communityAlgo = algo;
  const saveOpts = () => localStorage.setItem("graph2web.communityOpts", JSON.stringify(state.communityOpts));
  $("community-algo").addEventListener("change", (e) => {
    state.communityAlgo = e.target.value in COMMUNITY_ALGOS ? e.target.value : "louvain";
    localStorage.setItem("graph2web.community", state.communityAlgo);
    renderCommunityControls();
    rerunCommunities();
  });
  $("btn-community-opts").addEventListener("click", () => setCommunityPanel($("community-panel").hidden));
  $("btn-community-run").addEventListener("click", rerunCommunities);
  $("opt-resolution").addEventListener("input", (e) => { $("opt-resolution-val").textContent = Number(e.target.value).toFixed(1); });
  $("opt-resolution").addEventListener("change", (e) => {
    state.communityOpts.resolution = Number(e.target.value);
    saveOpts();
    rerunCommunities();
  });
  $("opt-k").addEventListener("change", (e) => {
    state.communityOpts.k = e.target.value;
    saveOpts();
    rerunCommunities();
  });
  renderCommunityControls();
}

function applyColors() {
  state.graph.forEachNode((id, a) => state.graph.setNodeAttribute(id, "color", nodeColor(a)));
  state.graph.forEachEdge((id) => state.graph.setEdgeAttribute(id, "color", T.edge));
}

// ---------------------------------------------------------------------------
// Reducers (filtering + highlight)
// ---------------------------------------------------------------------------
function nodeHidden(id) {
  return state.time.hidden.has(id) || state.keywordHidden.has(id)
    || state.hiddenLabels.has(state.graph.getNodeAttribute(id, "nodeLabel"));
}

// Drop the hover / selection when a filter change hid it
function dropHiddenFocus() {
  const g = state.graph;
  if (!g) return;
  const s = state.selected;
  if (s && s.kind === "node" && (!g.hasNode(s.id) || nodeHidden(s.id))) state.selected = null;
  else if (s && s.kind === "edge" && (!g.hasEdge(s.id) || nodeHidden(g.source(s.id)) || nodeHidden(g.target(s.id))
      || state.hiddenTypes.has(g.getEdgeAttribute(s.id, "relType")))) state.selected = null;
  if (state.hovered && (!g.hasNode(state.hovered) || nodeHidden(state.hovered))) state.hovered = null;
  updateNeighbors();
  renderDetails();
}

function focusNode() {
  if (state.hovered) return state.hovered;
  return state.selected && state.selected.kind === "node" ? state.selected.id : null;
}

function nodeReducer(id, data) {
  const res = { ...data };
  if (nodeHidden(id)) { res.hidden = true; return res; }
  const focus = focusNode();
  if (focus && id !== focus && !state.neighbors.has(id)) {
    res.color = T.dimNode;
    res.label = "";
    res.type = "circle";
    res.zIndex = 0;
  } else if (focus) {
    res.zIndex = 1;
    res.forceLabel = true;
  } else if (state.labelMode === "always") res.forceLabel = true;
  else if (state.labelMode === "off") res.label = "";
  if (state.selected && state.selected.kind === "node" && id === state.selected.id) res.highlighted = true;
  return res;
}

function edgeReducer(id, data) {
  const res = { ...data };
  const g = state.graph;
  if (state.hiddenTypes.has(data.relType) || nodeHidden(g.source(id)) || nodeHidden(g.target(id))) {
    res.hidden = true;
    return res;
  }
  const focus = focusNode();
  const selectedEdge = state.selected && state.selected.kind === "edge" && state.selected.id === id;
  const touches = focus && (g.source(id) === focus || g.target(id) === focus);
  if (selectedEdge) {
    res.color = T.ring; res.size = 2.5; res.forceLabel = true;
  } else if (focus && !touches) {
    res.color = T.dimEdge; res.label = "";
  } else if (touches) {
    res.color = T.edgeTouch; res.size = 1.6;
  }
  // Relationship labels (a selected relationship always keeps its own):
  // hover = relationships of the focused node, hidden around hubs with many neighbors;
  // auto = also where sigma shows both end labels (sigma's own rule); always = forced
  // on every shown relationship; off = none. Dimmed ones never have a label.
  const crowded = touches && state.neighbors.size > 15;
  const mode = state.edgeLabelMode;
  if (selectedEdge) return res;
  if (focus && !touches) res.label = "";
  else if (mode === "off") res.label = "";
  else if (mode === "always") res.forceLabel = true;
  else if (crowded) res.label = "";
  else if (mode === "hover" && !touches) res.label = "";
  return res;
}

function refresh() { if (state.renderer) state.renderer.refresh({ skipIndexation: true }); }

function updateNeighbors() {
  const focus = focusNode();
  state.neighbors = new Set(focus ? state.graph.neighbors(focus) : []);
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------
// Node drag: press on a node and move. The dragged node is pinned (`fixed`,
// which ForceAtlas2 leaves in place); double-click a pinned node to release it.
// A click without movement still selects the node.
const drag = { node: null, moved: false };

function bindRendererEvents() {
  const r = state.renderer;
  const g = state.graph;
  const container = $("graph");
  r.on("enterNode", ({ node }) => {
    state.hovered = node; updateNeighbors(); refresh();
    if (!drag.node) container.style.cursor = "grab";
  });
  r.on("leaveNode", () => {
    state.hovered = null; updateNeighbors(); refresh();
    if (!drag.node) container.style.cursor = "";
  });
  r.on("downNode", ({ node }) => {
    drag.node = node;
    drag.moved = false;
  });
  r.on("moveBody", ({ event }) => {
    if (!drag.node) return;
    if (!drag.moved) {
      drag.moved = true;
      if (state.layout) stopLayout();       // the layout would fight the mouse
      cancelAnimationFrame(state.moveFrame);
      // Freeze the graph bounds so the view does not rescale while dragging
      if (!r.getCustomBBox()) r.setCustomBBox(r.getBBox());
      container.style.cursor = "grabbing";
    }
    const pos = r.viewportToGraph(event);
    // Pinned only in the force-directed layout (the others are computed, not simulated)
    g.mergeNodeAttributes(drag.node, state.layoutAlgo === "force" ? { x: pos.x, y: pos.y, fixed: true } : { x: pos.x, y: pos.y });
    event.preventSigmaDefault();             // no camera pan while dragging a node
    event.original.preventDefault();
    event.original.stopPropagation();
  });
  const endDrag = () => {
    if (!drag.node) return;
    const node = drag.node;
    drag.node = null;
    container.style.cursor = state.hovered ? "grab" : "";
    if (drag.moved && state.selected && state.selected.kind === "node" && state.selected.id === node) renderDetails();
  };
  r.on("upNode", endDrag);
  r.on("upStage", endDrag);
  r.on("clickNode", ({ node }) => {
    if (drag.moved) { drag.moved = false; return; }   // end of a drag, not a click
    selectNode(node, false);
  });
  r.on("doubleClickNode", ({ node, event }) => {
    event.preventSigmaDefault();             // no zoom on double-click of a node
    if (g.getNodeAttribute(node, "fixed")) {
      g.setNodeAttribute(node, "fixed", false);
      setStatus(`Released ${g.getNodeAttribute(node, "label")}: it follows the layout again`);
      renderDetails();
    }
  });
  r.on("clickEdge", ({ edge }) => { state.selected = { kind: "edge", id: edge }; updateNeighbors(); renderDetails(); refresh(); });
  r.on("clickStage", clearSelection);
  r.setSetting("enableEdgeEvents", true);
}

function selectNode(id, moveCamera = true) {
  state.selected = { kind: "node", id };
  requestAnimationFrame(() => revealTimelineRow(id));
  updateNeighbors();
  renderDetails();
  refresh();
  if (moveCamera) {
    const pos = state.renderer.getNodeDisplayData(id);
    if (pos) state.renderer.getCamera().animate({ x: pos.x, y: pos.y, ratio: 0.25 }, { duration: 500 });
  }
}

// ---------------------------------------------------------------------------
// Layout (ForceAtlas2 in a web worker)
// ---------------------------------------------------------------------------
// The layout runs on a copy holding only what is shown (label, relationship and
// time filters), so hidden hubs and relationships do not pull the shown nodes;
// positions are copied back every frame. Hidden nodes keep their positions.
function layoutSubgraph() {
  const g = state.graph;
  const communityRank = new Map(state.communities.map((c, i) => [c.id, i]));
  const sub = new graphology.MultiDirectedGraph();
  g.forEachNode((id, a) => {
    if (nodeHidden(id)) return;
    sub.addNode(id, {
      x: a.x, y: a.y, fixed: !!a.fixed, size: a.size,
      // read by the other layouts (layouts.js)
      nodeLabel: a.nodeLabel, isEvent: a.isEvent, tMin: a.tMin, communityRank: communityRank.get(a.community),
    });
  });
  g.forEachEdge((id, a, s, t) => {
    if (!state.hiddenTypes.has(a.relType) && sub.hasNode(s) && sub.hasNode(t)) sub.addDirectedEdgeWithKey(id, s, t);
  });
  return sub;
}

function syncLayout() {
  const sub = state.layoutGraph;
  if (!sub) return;
  state.graph.updateEachNodeAttributes((id, a) => {
    if (!sub.hasNode(id)) return a;
    const p = sub.getNodeAttributes(id);
    return { ...a, x: p.x, y: p.y };
  }, { attributes: ["x", "y"] });
}

// Fit the camera to the nodes currently shown (label and time filters), not to the
// whole graph: hidden nodes keep their positions and would otherwise set the bounds.
function fitVisible() {
  const r = state.renderer, g = state.graph;
  if (!r || !g) return;
  let xMin = Infinity, xMax = -Infinity, yMin = Infinity, yMax = -Infinity, n = 0;
  g.forEachNode((id, a) => {
    if (nodeHidden(id)) return;
    const p = r.normalizationFunction({ x: a.x, y: a.y });
    xMin = Math.min(xMin, p.x); xMax = Math.max(xMax, p.x);
    yMin = Math.min(yMin, p.y); yMax = Math.max(yMax, p.y);
    n++;
  });
  const cam = r.getCamera();
  if (!n) { cam.animate({ x: 0.5, y: 0.5, ratio: 1 }, { duration: 300 }); return; }   // keeps the angle
  // Screen box of the shown nodes at ratio 1 with the current rotation (every node is
  // projected: with an angle, the corners of the unrotated box would cut the graph)
  const atOne = { cameraState: { x: (xMin + xMax) / 2, y: (yMin + yMax) / 2, angle: cam.angle, ratio: 1 } };
  let vxMin = Infinity, vxMax = -Infinity, vyMin = Infinity, vyMax = -Infinity;
  g.forEachNode((id, a) => {
    if (nodeHidden(id)) return;
    const v = r.framedGraphToViewport(r.normalizationFunction({ x: a.x, y: a.y }), atOne);
    vxMin = Math.min(vxMin, v.x); vxMax = Math.max(vxMax, v.x);
    vyMin = Math.min(vyMin, v.y); vyMax = Math.max(vyMax, v.y);
  });
  const { width, height } = r.getDimensions();
  const pad = 40;
  // The result banner (query / high-level event chain) covers the top: keep the graph below it
  const banner = $("view-banner");
  const padTop = banner.hidden ? pad : Math.max(pad, banner.offsetTop + banner.offsetHeight + 12);
  let ratio = Math.max((vxMax - vxMin) / Math.max(1, width - 2 * pad),
                       (vyMax - vyMin) / Math.max(1, height - padTop - pad));
  const minRatio = r.getSetting("minCameraRatio") || 0.02;
  ratio = Math.max(ratio, minRatio, 0.02);
  // Box center on screen = middle of the free area, (padTop - pad) / 2 below the screen center
  const shift = ((padTop - pad) / 2) * ratio;
  const { x, y } = r.viewportToFramedGraph({ x: (vxMin + vxMax) / 2, y: (vyMin + vyMax) / 2 - shift }, atOne);
  cam.animate({ x, y, ratio }, { duration: 300 });
}

// ---------------------------------------------------------------------------
// Rotation of the graph view (camera angle; node positions and the layout are not
// touched). The rotate button under Fit opens a slider (-180..180 degrees,
// positive = clockwise). A new graph (case load, reload, query result) starts at 0.
// ---------------------------------------------------------------------------
function rotationDeg() {
  return state.renderer ? Math.round((state.renderer.getCamera().angle * 180) / Math.PI) : 0;
}

function setRotation(deg) {
  deg = Math.max(-180, Math.min(180, Math.round(deg)));
  if (state.renderer) state.renderer.getCamera().setState({ angle: (deg * Math.PI) / 180 });
  renderRotation(deg);
}

function renderRotation(deg = rotationDeg()) {
  $("rotate-angle").value = String(deg);
  $("rotate-angle-val").textContent = `${deg}°`;
  $("btn-rotate-reset").disabled = deg === 0;
  const btn = $("btn-rotate");
  btn.classList.toggle("rotated", deg !== 0);
  btn.title = deg === 0 ? "Rotate the graph view" : `Rotate the graph view (now ${deg}°)`;
  btn.querySelector("svg").style.transform = deg ? `rotate(${deg}deg)` : "";
}

function setRotatePanel(open) {
  $("rotate-panel").hidden = !open;
  $("btn-rotate").setAttribute("aria-expanded", String(open));
  if (open) $("rotate-angle").focus();
}

function bindRotate() {
  $("btn-rotate").addEventListener("click", () => setRotatePanel($("rotate-panel").hidden));
  $("rotate-angle").addEventListener("input", (e) => setRotation(Number(e.target.value)));
  $("btn-rotate-reset").addEventListener("click", () => { setRotation(0); $("rotate-angle").focus(); });
  $("rotate-panel").addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.stopPropagation(); setRotatePanel(false); $("btn-rotate").focus(); }
  });
  document.addEventListener("pointerdown", (e) => {
    if ($("rotate-panel").hidden || $("rotate-panel").contains(e.target) || $("btn-rotate").contains(e.target)) return;
    setRotatePanel(false);
  });
}

function startLayout(autoStopMs) {
  stopLayout();
  const g = state.graph;
  if (!g) return;
  const sub = layoutSubgraph();
  if (sub.order < 2) {
    if (loader.loading) finishLoaded(); else setStatus("Layout needs at least two shown nodes");
    return;
  }
  // Bounds frozen by a node drag would keep the moving layout from rescaling
  if (state.renderer) state.renderer.setCustomBBox(null);
  // Defaults from graphology, without strong gravity (it packs large graphs into
  // a ball); Node spacing scales the repulsion.
  const settings = graphologyLibrary.layoutForceAtlas2.inferSettings(sub);
  settings.barnesHutOptimize = sub.order > 2000;
  settings.strongGravityMode = false;
  settings.gravity = 1;
  settings.scalingRatio = 10 * Number($("opt-spacing").value);
  state.layoutGraph = sub;
  state.layout = new graphologyLibrary.FA2Layout(sub, { settings });
  state.layout.start();
  // Indicator: the last step of a case load, or a layout started from the toolbar
  const t0 = performance.now();
  const progress = () => (autoStopMs ? Math.min(1, (performance.now() - t0) / autoStopMs) : null);
  const label = loader.loading ? `Arranging layout: ${sub.order.toLocaleString()} nodes…`
    : autoStopMs ? "Arranging layout…" : "Layout running: press Stop layout to end";
  showLoader(loader.loading ? 3 : null, label, progress());
  const tick = () => {
    syncLayout();
    if (autoStopMs) $("loader-bar").style.width = `${Math.round(progress() * 100)}%`;
    state.layoutFrame = requestAnimationFrame(tick);
  };
  state.layoutFrame = requestAnimationFrame(tick);
  $("btn-layout").classList.add("active");
  $("btn-layout").textContent = "Stop layout";
  $("btn-layout").setAttribute("aria-pressed", "true");
  if (autoStopMs) state.layoutTimer = setTimeout(() => {
    stopLayout();
    fitVisible();
  }, autoStopMs);
}

function stopLayout() {
  clearTimeout(state.layoutTimer);
  cancelAnimationFrame(state.layoutFrame);
  if (state.layout) {
    state.layout.kill();
    state.layout = null;
    if (loader.loading) finishLoaded(); else finishLoader("Layout done");
  }
  if (state.layoutGraph) { syncLayout(); state.layoutGraph = null; }
  $("btn-layout").classList.remove("active");
  $("btn-layout").textContent = "Run layout";
  $("btn-layout").setAttribute("aria-pressed", "false");
}

// ---------------------------------------------------------------------------
// Layout algorithms (top bar). Force-directed = ForceAtlas2 above; the others are
// computed in one go by layouts.js on the shown subgraph, then the nodes move there.
// The force-directed positions are kept while another layout shows, so switching
// back does not run ForceAtlas2 again.
// ---------------------------------------------------------------------------
const LAYOUTS = {
  force: "Force-directed", hierarchical: "Hierarchical", circular: "Circular",
  spectral: "Spectral", reduction: "Dimension reduction",
};
const LAYOUT_OPTS = { layering: ["role", "bfs", "time"], direction: ["tb", "lr"], order: ["label", "community", "time"] };
const forceAutoStop = () => Math.min(2500 + state.graph.order * 4, 20000);

function runLayout({ initial = false } = {}) {
  const g = state.graph;
  if (!g) return;
  const algo = state.layoutAlgo;
  state.layoutRun++;
  cancelAnimationFrame(state.moveFrame);
  if (algo === "force") { startLayout(forceAutoStop()); return; }
  stopLayout();
  const run = state.layoutRun;
  if (algo === "circular" && state.layoutOpts.order === "community") ensureCommunities();
  const sub = layoutSubgraph();
  if (sub.order < 1) {
    if (loader.loading) finishLoaded(); else setStatus("Layout needs at least one shown node");
    return;
  }
  showLoader(loader.loading ? 3 : null, `${LAYOUTS[algo]} layout: ${sub.order.toLocaleString()} nodes…`, null);
  // Compute after a paint, so the indicator shows on large graphs
  nextPaint().then(() => {
    if (run !== state.layoutRun || state.graph !== g) return;
    const t0 = performance.now();
    let pos;
    try {
      const sel = state.selected && state.selected.kind === "node" ? state.selected.id : null;
      pos = GraphLayouts.compute(algo, sub, { ...state.layoutOpts, labelOrder: LABEL_ORDER, root: sel });
    } catch (err) {
      console.error(err);
      if (loader.loading) finishLoaded(); else finishLoader("Layout failed");
      setStatus(`${LAYOUTS[algo]} layout failed: ${err.message}`, true);
      return;
    }
    const ms = Math.round(performance.now() - t0);
    moveNodes(fitToShown(pos), !initial);
    if (loader.loading) finishLoaded(); else finishLoader(`${LAYOUTS[algo]} layout done`);
    setStatus(`${LAYOUTS[algo]} layout: ${sub.order.toLocaleString()} nodes in ${ms} ms`);
  });
}

// Place a computed layout over the area the shown nodes use now (same center and
// size, aspect kept): hidden nodes keep their positions, and a layout in very
// different units would otherwise squeeze the shown ones when sigma rescales.
function fitToShown(pos) {
  const g = state.graph;
  let ax0 = Infinity, ax1 = -Infinity, ay0 = Infinity, ay1 = -Infinity;
  let bx0 = Infinity, bx1 = -Infinity, by0 = Infinity, by1 = -Infinity;
  pos.forEach((p, id) => {
    const a = g.getNodeAttributes(id);
    ax0 = Math.min(ax0, a.x); ax1 = Math.max(ax1, a.x); ay0 = Math.min(ay0, a.y); ay1 = Math.max(ay1, a.y);
    bx0 = Math.min(bx0, p.x); bx1 = Math.max(bx1, p.x); by0 = Math.min(by0, p.y); by1 = Math.max(by1, p.y);
  });
  const k = (Math.max(ax1 - ax0, ay1 - ay0) || 100) / (Math.max(bx1 - bx0, by1 - by0) || 1);
  const cx = (ax0 + ax1) / 2, cy = (ay0 + ay1) / 2;
  const out = new Map();
  pos.forEach((p, id) => out.set(id, { x: cx + (p.x - (bx0 + bx1) / 2) * k, y: cy + (p.y - (by0 + by1) / 2) * k }));
  return out;
}

// Move nodes to new positions (animated 400 ms unless reduced motion), then fit
function moveNodes(pos, animate = true) {
  const g = state.graph, r = state.renderer;
  cancelAnimationFrame(state.moveFrame);
  if (r) r.setCustomBBox(null);
  const set = (k, from) => g.updateEachNodeAttributes((id, a) => {
    const p = pos.get(id);
    if (!p) return a;
    if (k >= 1) return { ...a, x: p.x, y: p.y };
    const f = from.get(id);
    return { ...a, x: f.x + (p.x - f.x) * k, y: f.y + (p.y - f.y) * k };
  }, { attributes: ["x", "y"] });
  if (!animate || matchMedia("(prefers-reduced-motion: reduce)").matches) { set(1); fitVisible(); return; }
  const from = new Map();
  pos.forEach((_, id) => { const a = g.getNodeAttributes(id); from.set(id, { x: a.x, y: a.y }); });
  const t0 = performance.now();
  const step = (now) => {
    if (state.graph !== g) return;
    const t = Math.min(1, (now - t0) / 400);
    set(1 - (1 - t) ** 3, from);   // ease-out
    if (t < 1) state.moveFrame = requestAnimationFrame(step);
    else fitVisible();
  };
  state.moveFrame = requestAnimationFrame(step);
}

function setLayoutAlgo(algo) {
  if (!(algo in LAYOUTS)) algo = "force";
  const prev = state.layoutAlgo;
  state.layoutAlgo = algo;
  localStorage.setItem("graph2web.layout", algo);
  renderLayoutPicker();
  if (!state.graph || prev === algo) return;
  const g = state.graph;
  if (prev === "force") {   // keep the force-directed positions for the way back
    stopLayout();
    state.forcePos = new Map();
    g.forEachNode((id, a) => state.forcePos.set(id, { x: a.x, y: a.y }));
  }
  if (algo === "force" && state.forcePos) {
    state.layoutRun++;
    moveNodes(state.forcePos);
    setStatus("Force-directed layout: positions restored (Run layout to continue it)");
  } else {
    runLayout();
  }
}

function setLayoutOption(name, value) {
  if (!LAYOUT_OPTS[name] || !LAYOUT_OPTS[name].includes(value)) return;
  state.layoutOpts[name] = value;
  localStorage.setItem("graph2web.layoutOpts", JSON.stringify(state.layoutOpts));
  renderLayoutPicker();
  runLayout();
}

function renderLayoutPicker() {
  const algo = state.layoutAlgo;
  const name = LAYOUTS[algo].toLowerCase();
  $("layout-algo").value = algo;
  const hasOpts = !!document.querySelector(`.layout-opts[data-algo="${algo}"]`);
  const btn = $("btn-layout-opts");
  btn.disabled = !hasOpts;
  btn.title = hasOpts ? `Options of the ${name} layout` : `No options for the ${name} layout`;
  if (!hasOpts) setLayoutPanel(false);
  document.querySelectorAll(".layout-opts").forEach((box) => { box.hidden = box.dataset.algo !== algo; });
  document.querySelectorAll("#layout-panel [data-opt]").forEach((seg) => {
    seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-checked", String(state.layoutOpts[seg.dataset.opt] === b.dataset.value)));
  });
  $("btn-layout").title = algo === "force" ? "Run or stop the ForceAtlas2 layout on the shown nodes"
    : `Compute the ${name} layout again on the shown nodes`;
}

function setLayoutPanel(open) {
  $("layout-panel").hidden = !open;
  $("btn-layout-opts").setAttribute("aria-expanded", String(open));
}

function bindLayoutPicker() {
  try {
    const saved = JSON.parse(localStorage.getItem("graph2web.layoutOpts") || "{}");
    for (const [k, v] of Object.entries(saved)) if (LAYOUT_OPTS[k] && LAYOUT_OPTS[k].includes(v)) state.layoutOpts[k] = v;
  } catch { /* ignore a broken stored value */ }
  const algo = localStorage.getItem("graph2web.layout");
  state.layoutAlgo = algo in LAYOUTS ? algo : "force";
  renderLayoutPicker();
  $("layout-algo").addEventListener("change", (e) => setLayoutAlgo(e.target.value));
  $("btn-layout-opts").addEventListener("click", () => setLayoutPanel($("layout-panel").hidden));
  document.querySelectorAll("#layout-panel [data-opt] button").forEach((b) => {
    b.addEventListener("click", () => setLayoutOption(b.closest("[data-opt]").dataset.opt, b.dataset.value));
  });
  $("layout-panel").addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.stopPropagation(); setLayoutPanel(false); $("btn-layout-opts").focus(); }
  });
  document.addEventListener("pointerdown", (e) => {
    if ($("layout-panel").hidden || $("layout-panel").contains(e.target) || $("btn-layout-opts").contains(e.target)) return;
    setLayoutPanel(false);
  });
}

// ---------------------------------------------------------------------------
// Sidebar filters / legend
// ---------------------------------------------------------------------------
function renderFilters() {
  renderSampleSection();
  const g = state.graph;
  const labelCounts = new Map();
  g.forEachNode((_, a) => labelCounts.set(a.nodeLabel, (labelCounts.get(a.nodeLabel) || 0) + 1));
  const typeCounts = new Map();
  g.forEachEdge((_, a) => typeCounts.set(a.relType, (typeCounts.get(a.relType) || 0) + 1));
  const detected = g.filterNodes((_, a) => a.isEvent && a.detected).length;

  $("node-total").textContent = g.order.toLocaleString();
  $("edge-total").textContent = g.size.toLocaleString();

  const maxLabel = Math.max(...labelCounts.values());
  const labels = [...labelCounts.keys()].sort((a, b) => LABEL_ORDER.indexOf(a) - LABEL_ORDER.indexOf(b));
  // labels left out of the load (full case view only): tick = reload with them
  const notLoaded = state.view === "full" && state.fullData && state.fullData.not_loaded || {};
  const skipped = Object.keys(notLoaded).filter((l) => !labelCounts.has(l))
    .sort((a, b) => LABEL_ORDER.indexOf(a) - LABEL_ORDER.indexOf(b));
  $("label-filters").replaceChildren(...labels.map((label) => {
    const swatch = state.colorMode === "label" ? labelColor(label) : "transparent";
    return filterItem(label, labelCounts.get(label), swatch, state.hiddenLabels, maxLabel);
  }), ...skipped.map((label) => notLoadedItem(label, notLoaded[label])));
  const hint = $("node-hint");
  hint.textContent = `A ring marks events detected by SigmaDFT (${detected}); faded events were not detected.`
    + (state.colorMode === "community" ? " Colors show communities (legend on the graph, right)."
      : state.colorMode === "anomaly" ? " Colors show anomaly or not (legend on the graph, right)." : "");
  renderCommunityLegend();

  const types = [...typeCounts.keys()].sort((a, b) => typeCounts.get(b) - typeCounts.get(a));
  const maxType = Math.max(...typeCounts.values());
  $("type-filters").replaceChildren(...types.map((t) => filterItem(t, typeCounts.get(t), null, state.hiddenTypes, maxType)));
}

function notLoadedItem(name, info) {
  const li = el("li", "off not-loaded");
  const label = document.createElement("label");
  label.title = `${info.nodes.toLocaleString()} ${name} nodes and ${info.relationships.toLocaleString()} `
    + "relationships were not loaded with the case. Tick to load them (reloads the case).";
  const box = document.createElement("input");
  box.type = "checkbox";
  box.addEventListener("change", () => {
    if (!box.checked) return;
    box.disabled = true;
    state.notLoaded.delete(name);
    loadGraph(state.db);
  });
  const sw = el("span", "swatch");
  sw.style.background = state.colorMode === "label" ? labelColor(name) : "transparent";
  label.append(box, sw, el("span", "name", name), el("span", "count", "not loaded"));
  li.append(label);
  return li;
}

function filterItem(name, count, color, hiddenSet, max) {
  const li = document.createElement("li");
  li.classList.toggle("off", hiddenSet.has(name));
  const label = document.createElement("label");
  const box = document.createElement("input");
  box.type = "checkbox";
  box.checked = !hiddenSet.has(name);
  box.addEventListener("change", () => {
    if (box.checked) hiddenSet.delete(name); else hiddenSet.add(name);
    li.classList.toggle("off", !box.checked);
    dropHiddenFocus();
    renderTime();
    refresh();
  });
  const sw = el("span", color === null ? "swatch line" : "swatch");
  if (color) sw.style.background = color;
  const bar = el("span", "bar");
  const fill = document.createElement("span");
  fill.style.setProperty("--w", `${Math.max(2, (100 * count) / (max || count))}%`);
  bar.append(fill);
  label.append(box, sw, el("span", "name", name), el("span", "count", count.toLocaleString()), bar);
  li.append(label);
  return li;
}

// ---------------------------------------------------------------------------
// Time range filter (all times UTC)
// ---------------------------------------------------------------------------
// Event: shown when its datetime is inside the range. HighLevelEvent: shown
// when its [min, max] overlaps the range. Nodes without a time of their own
// (IP, User, Page, ...): shown when linked to at least one event inside the
// range. Combined (AND) with the label and relationship filters.
function parseTime(value) {
  if (!value) return NaN;
  // Neo4j/SigmaDFT strings carry 6-9 fractional digits; Date.parse wants <= 3
  return Date.parse(String(value).replace(/(\.\d{3})\d+/, "$1"));
}

function isoUTC(ms) { return new Date(ms).toISOString(); }
// From/To inputs use yyyy/mm/dd hh:mm:ss (UTC)
function inputValue(ms) { return isoUTC(ms).slice(0, 19).replace("T", " ").replace(/-/g, "/"); }

// Parse "yyyy/mm/dd[ hh:mm[:ss]]" ("-" also accepted) as UTC. Returns {from, to}:
// the start and the end of what was typed (a day, a minute or a second), or null.
function parseInputTime(text) {
  const m = text.trim().match(/^(\d{4})[/-](\d{1,2})[/-](\d{1,2})(?:[ T]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/);
  if (!m) return null;
  const [, y, mo, d, h, mi, s] = m.map((v) => (v === undefined ? undefined : Number(v)));
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || (h ?? 0) > 23 || (mi ?? 0) > 59 || (s ?? 0) > 59) return null;
  const from = Date.UTC(y, mo - 1, d, h ?? 0, mi ?? 0, s ?? 0);
  if (new Date(from).getUTCDate() !== d) return null;   // e.g. 2022/02/30
  const unit = h === undefined ? 86400e3 : s === undefined ? 60e3 : 1e3;
  return { from, to: from + unit - 1 };
}
function axisText(ms, span) {
  const s = isoUTC(ms).replace("T", " ");
  return span < 2 * 86400e3 ? s.slice(0, 19) : s.slice(0, 16);
}

// Chart span around [lo, hi] with ~1 bin of air on each side, so the first and
// last events do not sit under the chart border
function paddedSpan(lo, hi) {
  if (hi - lo < 2e3) { lo -= 1e3; hi += 1e3; }
  const pad = (hi - lo) / (TIME_BINS - 2);
  return { from: lo - pad, to: hi + pad };
}

function initTime() {
  const g = state.graph;
  const t = state.time;
  let min = Infinity, max = -Infinity;
  g.forEachNode((id, a) => {
    let lo = NaN, hi = NaN;
    if (a.isEvent) lo = hi = parseTime(a.props.timestamp ?? a.props.datetime);
    else if (a.nodeLabel === "HighLevelEvent") {
      lo = parseTime(a.props.timestamp_min ?? a.props.date_time_min);
      hi = parseTime(a.props.timestamp_max ?? a.props.date_time_max);
      if (!Number.isFinite(hi)) hi = lo;
    }
    g.mergeNodeAttributes(id, { tMin: lo, tMax: hi });
    if (a.isEvent && Number.isFinite(lo)) { min = Math.min(min, lo); max = Math.max(max, lo); }
  });
  t.extent = Number.isFinite(min) ? paddedSpan(min, max) : null;
  t.first = min;   // first and last event time (unpadded), used for empty inputs
  t.last = max;
  t.domain = t.extent ? { ...t.extent } : null;
  t.drag = null;
  computeTimeHidden();
  renderTime();
}

function computeTimeHidden() {
  const g = state.graph;
  const r = state.time.range;
  const hidden = new Set();
  if (r && g) {
    const timed = (a) => a.isEvent || a.nodeLabel === "HighLevelEvent";
    g.forEachNode((id, a) => {
      if (timed(a) && !(Number.isFinite(a.tMin) && a.tMax >= r.from && a.tMin <= r.to)) hidden.add(id);
    });
    g.forEachNode((id, a) => {
      if (timed(a)) return;
      if (!g.someNeighbor(id, (n, na) => na.isEvent && !hidden.has(n))) hidden.add(id);
    });
  }
  state.time.hidden = hidden;
}

function setTimeRange(range) {
  const t = state.time;
  if (range && range.from > range.to) range = { from: range.to, to: range.from };
  t.range = range;
  // Keep the selection visible on the chart: leave the zoom if it falls outside
  if (range && t.domain && (range.from < t.domain.from || range.to > t.domain.to)) t.domain = { ...t.extent };
  computeTimeHidden();
  const g = state.graph;
  if (state.selected && state.selected.kind === "node" && t.hidden.has(state.selected.id)) state.selected = null;
  if (state.selected && state.selected.kind === "edge" && g.hasEdge(state.selected.id)
      && (t.hidden.has(g.source(state.selected.id)) || t.hidden.has(g.target(state.selected.id)))) state.selected = null;
  if (state.hovered && t.hidden.has(state.hovered)) state.hovered = null;
  updateNeighbors();
  renderDetails();
  renderTime();
  refresh();
}

// Clear button, filter bar chip and Clear all: empty inputs, no time filter
function clearTimeFilter() {
  ["time-from", "time-to"].forEach((id) => { $(id).value = ""; $(id).removeAttribute("aria-invalid"); });
  setTimeRange(null);
}

function binSpan(i) {
  const d = state.time.domain;
  const w = (d.to - d.from) / TIME_BINS;
  return { from: d.from + i * w, to: i === TIME_BINS - 1 ? d.to : d.from + (i + 1) * w - 1 };
}

function renderTime() {
  scheduleTimeline();
  const t = state.time;
  const g = state.graph;
  const hasTime = Boolean(t.extent);
  $("time-body").hidden = !hasTime;
  let total = 0, inRange = 0;
  if (g) g.forEachNode((id, a) => {
    if (!a.isEvent || !Number.isFinite(a.tMin)) return;
    total += 1;
    if (!t.range || (a.tMin >= t.range.from && a.tMin <= t.range.to)) inRange += 1;
  });
  // The section header shows that a time filter is on even while the panel is closed
  const active = Boolean(hasTime && t.range);
  $("time-total").textContent = active ? `${inRange.toLocaleString()}/${total.toLocaleString()} events` : "";
  $("btn-time").classList.toggle("active", active);
  $("btn-time").title = active
    ? `Time filter on: ${inRange} of ${total} events, ${inputValue(t.range.from)} to ${inputValue(t.range.to)} UTC`
    : "Show or hide the time range filter";
  if (!hasTime) {
    $("time-hint").textContent = "No event timestamps in this graph.";
    return;
  }
  $("time-hint").classList.remove("error");
  const shown = g.order - g.filterNodes((id) => nodeHidden(id)).length;
  $("time-hint").textContent = t.range
    ? `${shown.toLocaleString()} of ${g.order.toLocaleString()} nodes shown. Entities stay when linked to an event in range.`
    : "Drag on the chart or click a bar to filter, or type a range and Apply.";

  // Histogram of event counts per bin over the current domain
  const d = t.domain;
  const span = d.to - d.from;
  const counts = new Array(TIME_BINS).fill(0);
  let first = Infinity, last = -Infinity;
  g.forEachNode((id, a) => {
    if (!a.isEvent || !Number.isFinite(a.tMin) || a.tMin < d.from || a.tMin > d.to) return;
    first = Math.min(first, a.tMin);
    last = Math.max(last, a.tMin);
    counts[Math.min(TIME_BINS - 1, Math.floor(((a.tMin - d.from) / span) * TIME_BINS))] += 1;
  });
  t.counts = counts;
  const max = Math.max(1, ...counts);
  const svg = $("time-hist");
  const NS = "http://www.w3.org/2000/svg";
  const bw = HIST_W / TIME_BINS;
  const sel = t.drag
    ? { a: Math.min(t.drag.start, t.drag.end), b: Math.max(t.drag.start, t.drag.end) } : null;
  const nodes = [];
  counts.forEach((c, i) => {
    if (!c) return;
    const h = Math.max(2, ((HIST_H - 6) * c) / max);
    const rect = document.createElementNS(NS, "rect");
    const b = binSpan(i);
    const inSel = sel ? i >= sel.a && i <= sel.b : t.range && b.to >= t.range.from && b.from <= t.range.to;
    rect.setAttribute("class", inSel ? "bar in" : "bar");
    rect.setAttribute("x", i * bw + 0.5);
    rect.setAttribute("width", Math.max(1, bw - 1));
    rect.setAttribute("y", HIST_H - h);
    rect.setAttribute("height", h);
    const title = document.createElementNS(NS, "title");
    title.textContent = `${c} event${c === 1 ? "" : "s"}, ${axisText(b.from, span)} to ${axisText(b.to, span)} UTC`;
    rect.append(title);
    nodes.push(rect);
  });
  let brush = null;
  if (sel) brush = { x0: sel.a * bw, x1: (sel.b + 1) * bw };
  else if (t.range && t.range.to >= d.from && t.range.from <= d.to) {
    const x = (ms) => ((Math.min(d.to, Math.max(d.from, ms)) - d.from) / span) * HIST_W;
    brush = { x0: x(t.range.from), x1: Math.max(x(t.range.from) + 1, x(t.range.to)) };
  }
  if (brush) {
    const rect = document.createElementNS(NS, "rect");
    rect.setAttribute("class", "brush");
    rect.setAttribute("x", brush.x0);
    rect.setAttribute("width", brush.x1 - brush.x0);
    rect.setAttribute("y", 0.5);
    rect.setAttribute("height", HIST_H - 1);
    rect.style.pointerEvents = "none";
    nodes.push(rect);
  }
  svg.replaceChildren(...temporalMarks(d, span), ...nodes);
  svg.classList.toggle("has-range", Boolean(sel || t.range));

  // Axis ends = first and last event on the chart (the domain itself is padded)
  $("time-axis-from").textContent = axisText(Number.isFinite(first) ? first : d.from, span);
  $("time-axis-to").textContent = axisText(Number.isFinite(last) ? last : d.to, span);
  const zoomed = d.from !== t.extent.from || d.to !== t.extent.to;
  $("btn-time-zoom").disabled = !t.range;
  $("btn-time-full").disabled = !zoomed;
  $("btn-time-clear").disabled = !t.range;
  const r = sel ? { from: binSpan(sel.a).from, to: binSpan(sel.b).to } : t.range;
  if (r) {
    $("time-from").value = inputValue(r.from);
    $("time-to").value = inputValue(r.to);
    ["time-from", "time-to"].forEach((id) => $(id).removeAttribute("aria-invalid"));
  }
}

function histBin(e) {
  const box = $("time-hist").getBoundingClientRect();
  const x = Math.min(Math.max(e.clientX - box.left, 0), box.width - 0.01);
  return Math.floor((x / box.width) * TIME_BINS);
}

function bindTimeControls() {
  const svg = $("time-hist");
  svg.addEventListener("pointerdown", (e) => {
    if (!state.time.domain || e.button !== 0) return;
    svg.setPointerCapture(e.pointerId);
    const i = histBin(e);
    state.time.drag = { start: i, end: i };
    renderTime();
  });
  svg.addEventListener("pointermove", (e) => {
    const drag = state.time.drag;
    if (!drag) return;
    const i = histBin(e);
    if (i !== drag.end) { drag.end = i; renderTime(); }
  });
  const finish = () => {
    const drag = state.time.drag;
    if (!drag) return;
    state.time.drag = null;
    let a = Math.min(drag.start, drag.end), b = Math.max(drag.start, drag.end);
    // A plain click on a thin or empty spot picks the nearest bar (within 2 bins)
    const counts = state.time.counts || [];
    if (a === b && !counts[a]) {
      for (let k = 1; k <= 2; k++) {
        if (counts[a - k]) { a = b = a - k; break; }
        if (counts[a + k]) { a = b = a + k; break; }
      }
    }
    setTimeRange({ from: binSpan(a).from, to: binSpan(b).to });
  };
  svg.addEventListener("pointerup", finish);
  svg.addEventListener("pointercancel", () => { state.time.drag = null; renderTime(); });

  const apply = () => {
    const t = state.time;
    if (!t.extent) return;
    // Empty = first/last event. "To" covers the whole day, minute or second typed.
    const read = (id) => {
      const input = $(id);
      const text = input.value.trim();
      const parsed = text ? parseInputTime(text) : null;
      input.setAttribute("aria-invalid", String(Boolean(text && !parsed)));
      return text ? parsed : undefined;
    };
    const from = read("time-from");
    const to = read("time-to");
    if (from === null || to === null) {
      $("time-hint").textContent = "Use yyyy/mm/dd, yyyy/mm/dd hh:mm or yyyy/mm/dd hh:mm:ss (UTC).";
      $("time-hint").classList.add("error");
      return;
    }
    setTimeRange({ from: from ? from.from : t.first, to: to ? to.to : t.last });
  };
  $("btn-time-apply").addEventListener("click", apply);
  ["time-from", "time-to"].forEach((id) => $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") apply(); }));
  $("btn-time-clear").addEventListener("click", clearTimeFilter);
  $("btn-time-zoom").addEventListener("click", () => {
    const t = state.time;
    if (!t.range) return;
    // Fit the chart to the events actually inside the range (bins are wide on sparse data)
    let lo = Infinity, hi = -Infinity;
    state.graph.forEachNode((id, a) => {
      if (a.isEvent && a.tMin >= t.range.from && a.tMin <= t.range.to) { lo = Math.min(lo, a.tMin); hi = Math.max(hi, a.tMin); }
    });
    t.domain = Number.isFinite(lo) ? paddedSpan(lo, hi) : { ...t.range };
    renderTime();
  });
  $("btn-time-full").addEventListener("click", () => {
    state.time.domain = { ...state.time.extent };
    renderTime();
  });
}

// ---------------------------------------------------------------------------
// Inspector
// ---------------------------------------------------------------------------
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function parseJSON(value) {
  if (typeof value !== "string" || !/^[[{]/.test(value.trim())) return null;
  try { return JSON.parse(value); } catch (_) { return null; }
}

function formatTime(value) {
  if (!value) return "";
  return String(value).replace("T", " ").replace(/\.0+(?=[+-]|Z|$)/, "").replace("+00:00", " UTC");
}

function valueCell(value) {
  const parsed = parseJSON(value);
  if (parsed !== null || Array.isArray(value) || (value && typeof value === "object")) {
    return el("pre", null, JSON.stringify(parsed ?? value, null, 2));
  }
  return document.createTextNode(String(value));
}

function fieldName(key) {
  const text = key.replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function facts(rows) {
  const dl = el("dl", "facts");
  for (const [term, value] of rows) {
    if (value === undefined || value === null || value === "" || (Array.isArray(value) && !value.length)) continue;
    dl.append(el("dt", null, term));
    const dd = el("dd");
    dd.textContent = Array.isArray(value) ? value.join(", ") : String(value);
    dl.append(dd);
  }
  return dl;
}

function evidence(title, text) {
  const wrap = el("div", "evidence");
  wrap.append(el("h3", null, title), el("pre", null, text));
  return wrap;
}

function allProperties(props) {
  const details = el("details", "all");
  details.append(el("summary", null, `All properties (${Object.keys(props).length})`));
  const table = document.createElement("table");
  for (const key of Object.keys(props).sort()) {
    const tr = document.createElement("tr");
    const td = el("td");
    td.append(valueCell(props[key]));
    tr.append(el("th", null, key), td);
    table.append(tr);
  }
  details.append(table);
  return details;
}

function kindLine(a) {
  const line = el("p", "kind");
  const sw = el("span", "swatch");
  sw.style.background = a.color;
  let text = a.labels.filter((l) => l !== "Detected" && l !== "Event").join(", ") || a.nodeLabel;
  if (a.isEvent) text += a.detected ? ", detected by SigmaDFT" : ", not detected by SigmaDFT";
  line.append(sw, document.createTextNode(text));
  return line;
}

// Raw Plaso columns and bookkeeping fields: shown under "All properties" only
const RAW_FIELDS = new Set(["datetime", "timestamp", "timestamp_desc", "source", "source_long", "message", "parser",
  "display_name", "tag", "event_id", "log_file", "log_type", "pattern", "decoded_payload",
  "sigmadft_type", "sigmadft_category", "sigmadft_description", "sigmadft_type_candidate"]);

function eventSummary(a) {
  const p = a.props;
  const extracted = Object.keys(p).filter((k) => !RAW_FIELDS.has(k)).sort()
    .map((k) => [fieldName(k), p[k]]);
  const parts = [facts([
    ["Time", formatTime(p.datetime)],
    ["SigmaDFT", p.sigmadft_type],
    ["Category", p.sigmadft_category],
    ["Log", [p.log_type, p.pattern].filter(Boolean).join(", ")],
    ["File", p.log_file],
    ...extracted,
  ]), evidence("Log message", p.message ?? "")];
  if (p.decoded_payload) parts.push(evidence("Decoded payload", p.decoded_payload));
  return parts;
}

// First and last member event of a high-level event (older graphs: the ids list)
function hleEnds(p) {
  if (p.first_event_id != null) return [p.first_event_id, p.last_event_id];
  return Array.isArray(p.ids) && p.ids.length ? [p.ids[0], p.ids[p.ids.length - 1]] : [null, null];
}

// Member events of a high-level event, listed on demand (Show member events): from
// Neo4j through CONTAINS (read-only Cypher, the first MEMBER_LIMIT by time), or for
// a part of HLE per actor (not in Neo4j) from its CONTAINS in the view
const MEMBER_LIMIT = 500;
const MEMBER_QUERY = "MATCH (h:HighLevelEvent {hle_id: $hle})-[:CONTAINS]->(e:Event) "
  + "WITH e ORDER BY coalesce(e.datetime, ''), e.event_id "
  + "WITH collect(e.event_id) AS ids RETURN size(ids) AS total, ids[..$limit] AS ids";

function memberBlock(nodeId, p) {
  const block = el("div", "block");
  const btn = el("button", null, "Show member events");
  btn.type = "button";
  const out = el("div");
  block.append(el("h3", null, "Member events"), btn, out);
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    btn.textContent = "Loading…";
    out.replaceChildren();
    const db = state.db;
    let ids = [], total = 0;
    try {
      if (String(nodeId).startsWith("split:")) {   // HLE per actor part: its view CONTAINS
        state.graph.forEachOutEdge(nodeId, (e, ea, s, t, sa, ta) => { if (ea.relType === "CONTAINS") ids.push(Number(ta.props.event_id)); });
        ids.sort((x, y) => x - y);
        total = ids.length;
        ids = ids.slice(0, MEMBER_LIMIT);
      } else {
        const res = await api("/api/cypher", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ db, query: MEMBER_QUERY, params: { hle: p.hle_id, limit: MEMBER_LIMIT } }),
        });
        if (db !== state.db) return;
        const row = res.rows[0] || [0, []];
        [total, ids] = [row[0] || 0, row[1] || []];
      }
    } catch (err) {
      out.append(el("p", "more", `Could not load the member events: ${err.message}`));
      btn.disabled = false;
      btn.textContent = "Show member events";
      return;
    }
    btn.hidden = true;
    // events of the graph are links (select them); the others are plain ids
    const byEventId = new Map();
    state.graph.forEachNode((id, a) => { if (a.isEvent && a.props.event_id != null) byEventId.set(Number(a.props.event_id), id); });
    const ul = el("ul", "member-list");
    for (const n of ids) {
      const id = byEventId.get(Number(n));
      ul.append(id ? nodeLink(id) : el("li", "more", `LLE ${n}: not loaded in the graph`));
    }
    out.append(el("p", "more", total > ids.length
      ? `First ${ids.length.toLocaleString()} of ${total.toLocaleString()} by time` : `${total.toLocaleString()} by time`), ul);
  });
  return block;
}

function hleSummary(a, nodeId) {
  const p = a.props;
  const parts = [];
  const range = p.date_time_min === p.date_time_max
    ? formatTime(p.date_time_min) : `${formatTime(p.date_time_min)} to ${formatTime(p.date_time_max)}`;
  const [first, last] = hleEnds(p);
  const count = Number(p.count ?? 0).toLocaleString();
  parts.push(facts([
    ["Time", range],
    ["Events", first == null ? count : first === last ? `${count} (LLE ${first})` : `${count} (LLE ${first} … LLE ${last})`],
    ["Category", p.category],
    ["Actors", p.actor_count],
  ]));
  if (p.description) {
    const block = el("div", "block");
    const text = el("p", null, p.description);
    text.style.margin = "0";
    block.append(el("h3", null, "Description"), text);
    parts.push(block);
  }
  const actors = parseJSON(p.actor_details) || [];
  if (actors.length) {
    const block = el("div", "block");
    const table = el("table", "actors");
    const head = document.createElement("tr");
    ["Actor", "Events", "First seen", "Last seen"].forEach((h) => head.append(el("th", null, h)));
    table.append(head);
    for (const x of actors) {
      const tr = document.createElement("tr");
      tr.append(el("td", null, `${x.kind === "ip" ? "IP" : "User"} ${x.value}`),
        el("td", null, Number(x.event_count ?? (x.event_ids || []).length).toLocaleString()),
        el("td", null, formatTime(x.first_seen).slice(11)),
        el("td", null, formatTime(x.last_seen).slice(11)));
      table.append(tr);
    }
    block.append(el("h3", null, "Actors"), table);
    parts.push(block);
  }
  parts.push(memberBlock(nodeId, p));
  const keys = parseJSON(p.keys) || {};
  if (Object.keys(keys).length) {
    const block = el("div", "block");
    block.append(el("h3", null, "Keys"), facts(Object.entries(keys).map(([k, v]) => [k.replace(/_/g, " "), v])));
    parts.push(block);
  }
  if (p.evidence_message) parts.push(evidence("First event message", p.evidence_message));
  return parts;
}

function entitySummary(id) {
  // Events directly linked to the entity and the high-level events containing them
  const g = state.graph;
  const events = new Set();
  g.forEachNeighbor(id, (n, na) => { if (na.isEvent) events.add(n); });
  const hles = new Set();
  events.forEach((e) => g.forEachInNeighbor(e, (n, na) => { if (na.nodeLabel === "HighLevelEvent") hles.add(n); }));
  const times = [...events].map((e) => g.getNodeAttribute(e, "props").datetime).filter(Boolean).sort();
  return [facts([
    ["Events", events.size],
    ["High-level events", hles.size],
    ["First seen", formatTime(times[0])],
    ["Last seen", formatTime(times[times.length - 1])],
  ])];
}

function openInspector(open) {
  $("inspector").hidden = !open;
  $("layout").classList.toggle("has-inspector", open);
}

function renderDetails() {
  scheduleTimeline();
  const body = $("details-body");
  const sel = state.selected;
  const g = state.graph;
  if (!sel || !g || (sel.kind === "node" ? !g.hasNode(sel.id) : !g.hasEdge(sel.id))) {
    body.replaceChildren();
    openInspector(false);
    return;
  }
  const parts = [];
  if (sel.kind === "node") {
    const a = g.getNodeAttributes(sel.id);
    parts.push(kindLine(a), el("h2", "title", fullCaption(a.labels, a.props)), pathPickButtons(sel.id));
    if (a.fixed) parts.push(el("p", "pinned", "Pinned where you dragged it (force-directed layout). Double-click the node to release it."));
    if (a.nodeLabel === "HighLevelEvent") parts.push(...hleSummary(a, sel.id));
    else if (a.isEvent) parts.push(...eventSummary(a));
    else parts.push(...entitySummary(sel.id), ...profileSummary(sel.id));
    parts.push(...centralitySummary(sel.id));
    parts.push(allProperties(a.props), neighborList(sel.id));
  } else {
    const a = g.getEdgeAttributes(sel.id);
    const ends = el("div", "neighbors");
    const ul = document.createElement("ul");
    ul.append(nodeLink(g.source(sel.id), "From"), nodeLink(g.target(sel.id), "To"));
    ends.append(ul);
    parts.push(el("p", "kind", "Relationship"), el("h2", "title", a.relType), ends);
    if (Object.keys(a.props).length) parts.push(allProperties(a.props));
  }
  body.replaceChildren(...parts);
  openInspector(true);
}

function nodeLink(id, prefix) {
  const a = state.graph.getNodeAttributes(id);
  const li = el("li", "node-link");
  const sw = el("span", "swatch");
  sw.style.background = a.color;
  li.append(sw, el("span", "text", `${prefix ? prefix + ": " : ""}${a.label}`));
  li.title = `${a.nodeLabel}: ${a.label}`;
  li.addEventListener("click", () => selectNode(id));
  return li;
}

function neighborList(id) {
  const g = state.graph;
  const groups = new Map();
  const add = (key, other) => {
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(other);
  };
  g.forEachOutEdge(id, (_, a, s, t) => add(`${a.relType} (outgoing)`, t));
  g.forEachInEdge(id, (_, a, s) => add(`${a.relType} (incoming)`, s));
  const wrap = el("div", "neighbors");
  for (const [key, ids] of [...groups.entries()].sort()) {
    const ul = document.createElement("ul");
    ids.slice(0, 200).forEach((other) => ul.append(nodeLink(other)));
    if (ids.length > 200) ul.append(el("li", "more", `${ids.length - 200} more not listed`));
    wrap.append(el("h3", null, `${key}, ${ids.length}`), ul);
  }
  return wrap;
}

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------
function nodeText(a) {
  // full caption too, so the keyword added by clicking a suggestion always matches its node
  if (a.searchText === undefined) {
    a.searchText = `${fullCaption(a.labels, a.props)} ${a.label} ${Object.values(a.props).join(" ")}`.toLowerCase();
  }
  return a.searchText;
}

// First row = add the typed text as a keyword filter (also Enter); other rows =
// nodes that contain it (click = add the node's full name as the keyword, e.g. the
// whole IP, then select the node; the node contains its name, so it stays visible)
function runSearch() {
  const raw = $("search").value.trim();
  const q = raw.toLowerCase();
  const list = $("search-results");
  if (!q || !state.graph) { list.hidden = true; return; }
  const hits = [];
  state.graph.forEachNode((id, a) => {
    if (hits.length >= 50) return;
    if (nodeText(a).includes(q)) hits.push(id);
  });
  const add = el("li", "node-link filter-add");
  add.append(el("span", "text", `Filter graph by "${raw}"`), el("kbd", null, "Enter"));
  add.title = "Keep only nodes containing this keyword (and the events / entities linked to them)";
  add.addEventListener("click", () => addKeyword(raw));
  list.replaceChildren(add, ...(hits.length ? hits.map((id) => {
    const li = nodeLink(id);
    const a = state.graph.getNodeAttributes(id);
    li.addEventListener("click", (e) => {
      e.stopImmediatePropagation();   // replaces nodeLink's own select-on-click
      addKeyword(String(fullCaption(a.labels, a.props)));
      if (nodeHidden(id)) state.selected = null; // other filters hide it (keywords are AND)
      else selectNode(id);
    }, { capture: true });
    return li;
  }) : [el("li", "more", `No node matches "${raw}"`)]));
  list.hidden = false;
}

// ---------------------------------------------------------------------------
// Keyword filter (search box, Enter). A node matches when its caption or a
// property contains every keyword (case-insensitive). Shown: Events that match
// or are linked to a matching entity (IP, User, Page, LogFile, ...); HLEs and
// entities that match or are linked to a shown Event. Combined (AND) with the
// label, relationship and time filters.
// ---------------------------------------------------------------------------
function computeKeywordHidden() {
  const g = state.graph;
  const kws = state.keywords.map((k) => k.toLowerCase());
  const hidden = new Set();
  if (g && kws.length) {
    const timed = (a) => a.isEvent || a.nodeLabel === "HighLevelEvent";
    const match = new Set();
    g.forEachNode((id, a) => { const t = nodeText(a); if (kws.every((k) => t.includes(k))) match.add(id); });
    const events = new Set();
    g.forEachNode((id, a) => {
      if (a.isEvent && (match.has(id) || g.someNeighbor(id, (n, na) => match.has(n) && !timed(na)))) events.add(id);
    });
    g.forEachNode((id, a) => {
      if (a.isEvent ? !events.has(id) : !match.has(id) && !g.someNeighbor(id, (n) => events.has(n))) hidden.add(id);
    });
  }
  state.keywordHidden = hidden;
}

function setKeywords(list) {
  state.keywords = list;
  computeKeywordHidden();
  dropHiddenFocus();
  renderTime();
  refresh();
}

function addKeyword(raw) {
  const k = raw.trim();
  $("search").value = "";
  $("search-results").hidden = true;
  if (!k || !state.graph || state.keywords.some((x) => x.toLowerCase() === k.toLowerCase())) return;
  setKeywords([...state.keywords, k]);
}

// ---------------------------------------------------------------------------
// Active filter bar (under the top bar): one chip per active filter, x removes it
// ---------------------------------------------------------------------------
function filterChip(kind, value, title, onRemove, color) {
  const li = el("li", "chip");
  li.title = title;
  if (color) { const sw = el("span", "swatch"); sw.style.background = color; li.append(sw); }
  li.append(el("span", "chip-kind", kind), el("span", "chip-val", value));
  const x = el("button", null, "×");
  x.type = "button";
  x.setAttribute("aria-label", `Remove filter: ${kind} ${value}`);
  x.title = "Remove this filter";
  x.addEventListener("click", onRemove);
  li.append(x);
  return li;
}

function afterViewFilter() {
  if (state.graph) renderFilters();
  dropHiddenFocus();
  renderTime();
  refresh();
}

function renderFilterBar() {
  const chips = [];
  const r = state.time.range;
  if (r) {
    const text = `${inputValue(r.from)} – ${inputValue(r.to)}`;
    chips.push(filterChip("Time", text, `Time range (UTC): ${text}`, clearTimeFilter));
  }
  for (const k of state.keywords) {
    chips.push(filterChip("Keyword", `"${k}"`, `Keyword: ${k}`,
      () => setKeywords(state.keywords.filter((x) => x !== k))));
  }
  for (const l of state.hiddenLabels) {
    chips.push(filterChip("Hidden node", l, `Nodes with label ${l} are hidden`,
      () => { state.hiddenLabels.delete(l); afterViewFilter(); }, state.colorMode === "label" ? labelColor(l) : null));
  }
  for (const t of state.hiddenTypes) {
    chips.push(filterChip("Hidden relationship", t, `Relationships ${t} are hidden`,
      () => { state.hiddenTypes.delete(t); afterViewFilter(); }));
  }
  $("filter-chips").replaceChildren(...chips);
  $("filter-empty").hidden = chips.length > 0;
  $("btn-filters-clear").hidden = chips.length < 2;
}

function clearAllFilters() {
  state.hiddenLabels.clear();
  state.hiddenTypes.clear();
  state.keywords = [];
  computeKeywordHidden();
  if (state.graph) renderFilters();
  clearTimeFilter();   // recomputes, re-renders and refreshes
}

// ---------------------------------------------------------------------------
// Cypher
// ---------------------------------------------------------------------------
// Run a read-only query and show its nodes and relationships as the graph right
// away (the Timeline then lists the events of the result); Back to full graph
// returns to the whole case
async function runCypher() {
  const query = $("cypher").value.trim();
  if (!query || !state.db) return;
  const msg = $("cypher-msg");
  const say = (text, error = false) => {
    msg.textContent = text;
    msg.classList.toggle("error", error);
    msg.hidden = !text;
  };
  say("");
  setStatus("Running query…");
  try {
    const res = await api("/api/cypher", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ db: state.db, query }),
    });
    const rows = `${res.rows.length.toLocaleString()} ${res.rows.length === 1 ? "row" : "rows"}${res.truncated ? " (truncated)" : ""}`;
    if (res.nodes.length === 0) {
      say(`The query returned ${rows} but no nodes, so the graph did not change. Return nodes (e.g. RETURN e) to see them in the graph.`);
      setStatus(`${rows}, no nodes`);
      return;
    }
    state.view = "query";
    state.viewName = "Query result";
    buildGraph(res);
    $("view-banner-text").textContent = `Query result: ${res.nodes.length.toLocaleString()} nodes, `
      + `${res.edges.length.toLocaleString()} relationships`;
    $("view-banner").hidden = false;
    setStatus(`${rows}, ${res.nodes.length} nodes, ${res.edges.length} relationships`);
  } catch (err) {
    say(err.message, true);
    setStatus("Query failed", true);
  }
}

// High-level event chain (Event reconstruction step, graph icon): every
// HighLevelEvent node of the case and the FOLLOWED_BY relationships between them,
// taken from the loaded case graph (no query; a lone HLE without FOLLOWED_BY stays).
// Shown like a query result, with Back to full graph.
// After Event reconstruction the loaded case graph is stale (state.fullStale =
// the case): the chain is then read from Neo4j (read-only Cypher, one row) and
// the whole case graph is loaded again only on Back to full graph.
const HLE_CHAIN_QUERY = "MATCH (h:HighLevelEvent) "
  + "OPTIONAL MATCH (h)-[r:FOLLOWED_BY]->(:HighLevelEvent) "
  + "RETURN collect(DISTINCT h) AS hles, collect(r) AS followed_by";

async function showHleChain() {
  const d = state.fullData;
  if (!d) return;
  let nodes, edges;
  if (state.fullStale === state.db) {
    setStatus("Loading high-level event chain…");
    const db = state.db;
    try {
      const res = await api("/api/cypher", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ db, query: HLE_CHAIN_QUERY }),
      });
      if (db !== state.db) return;
      nodes = res.nodes.filter((n) => n.labels.includes("HighLevelEvent"));
      const ids = new Set(nodes.map((n) => n.id));
      edges = res.edges.filter((e) => e.type === "FOLLOWED_BY" && ids.has(e.source) && ids.has(e.target));
    } catch (err) {
      setStatus(`High-level event chain failed: ${err.message}`, true);
      return;
    }
  } else {
    nodes = d.nodes.filter((n) => n.labels.includes("HighLevelEvent"));
    const ids = new Set(nodes.map((n) => n.id));
    edges = d.edges.filter((e) => e.type === "FOLLOWED_BY" && ids.has(e.source) && ids.has(e.target));
  }
  if (!nodes.length) { setStatus("No high-level events yet: run Event reconstruction first", true); return; }
  state.view = "query";
  state.viewName = "High-level event chain";
  setAnalysisOpen(false);
  buildGraph({ nodes, edges });
  $("view-banner-text").textContent = `High-level event chain: ${nodes.length.toLocaleString()} high-level events, `
    + `${edges.length.toLocaleString()} FOLLOWED_BY`;
  $("view-banner").hidden = false;
  setStatus(`High-level event chain: ${nodes.length} high-level events, ${edges.length} relationships`);
}

function backToFull() {
  if (state.fullStale === state.db) { loadGraph(); return; }   // after reconstruction
  state.view = "full";
  $("view-banner").hidden = true;
  if (state.fullData) buildGraph(state.fullData);
  setStatus(state.db);
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------
let databasesRequest = 0;

async function loadDatabases({ pick = true } = {}) {
  // The picker opens at once and says it is connecting: the first request has to open
  // the Neo4j connection, which can take a while. A picker closed meanwhile stays closed.
  const req = ++databasesRequest;
  if (pick) showCasePickerMessage("Connecting to Neo4j…", { busy: true });
  let dbs;
  try {
    dbs = await api("/api/databases");
  } catch (err) {
    if (pick && req === databasesRequest && $("case-dialog").open) {
      showCasePickerMessage(`${err.message}. Change it in Settings > Database.`, { error: true });
    }
    throw err;
  }
  if (dbs.length === 0) setStatus(`No '${state.dbPrefix}*' database yet. Make one with New case… in this dialog.`);
  // No case is loaded until the user picks one (a large case takes a while to load)
  if (pick && req === databasesRequest && $("case-dialog").open) openCasePicker(dbs);
  return dbs;
}

// ---------------------------------------------------------------------------
// Case picker: shown when the app opens, after reconnecting to Neo4j, and when
// the case name in the top bar is clicked (the only way to switch cases)
// ---------------------------------------------------------------------------
function renderCaseButton() {
  $("btn-full-graph").disabled = !state.db;
  $("case-current").textContent = state.db || "Choose a case…";
  $("btn-case").classList.toggle("empty", !state.db);
  $("btn-case").title = state.db ? `${state.db}: click to choose another case` : "Choose a case";
}

function showCaseDialog() {
  if (!$("case-dialog").open) $("case-dialog").showModal();
}

// Picker with a message instead of the case list (connecting, or the connection failed)
function showCasePickerMessage(text, { busy = false, error = false } = {}) {
  const list = $("case-list");
  const msg = el("p", error ? "empty error" : "empty", text);
  list.setAttribute("aria-busy", String(busy));
  list.replaceChildren(list.querySelector("legend"), msg);
  $("btn-case-open").disabled = true;
  $("btn-case-open").textContent = "Open case";
  showCaseDialog();
  if (!list.contains(document.activeElement)) $("btn-case-cancel").focus();
}

// Choose a case: node count per case (from /api/stats), for the summary mode offer
const caseNodes = new Map();

// Summary mode is offered for every case; recommended (and ticked by default,
// until the user changes it) when the picked case has more than SUMMARY_NODES nodes
let caseSampleTouched = false;

function renderCaseSample() {
  const picked = $("case-list").querySelector("input:checked");
  $("case-sample").hidden = !picked;
  if (!picked) return;
  // Open case waits for the size of the picked case, so a large one cannot be opened
  // whole before summary mode is ticked for it. null = size unknown (stats failed): big.
  const pending = !caseNodes.has(picked.value);
  const open = $("btn-case-open");
  open.disabled = pending;
  open.textContent = pending ? "Checking size…" : "Open case";
  const nodes = caseNodes.get(picked.value);
  const big = !pending && (nodes === null || nodes > SUMMARY_NODES);
  const rec = $("case-sample-rec");
  rec.hidden = !big;
  rec.title = !big ? "" : nodes === null ? "Size unknown: summary mode is the safe choice"
    : `${nodes.toLocaleString()} nodes: loading all of them may run the browser and the server out of memory`;
  if (!caseSampleTouched) $("case-sample-on").checked = big;
  $("case-sample-k").disabled = !$("case-sample-on").checked;
}

const TRASH_ICON = '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" '
  + 'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 4h11M6 4V2.5h4V4M4 4l.7 9.5h6.6L12 4M6.7 6.5v4.5M9.3 6.5v4.5"/></svg>';

// Delete a case (Choose a case > trash icon): confirm in the row, then DROP DATABASE on
// the server. Files on disk (uploaded CSV, results/) are kept.
function askDeleteCase(label, db) {
  const list = $("case-list");
  list.querySelectorAll(".case-confirm").forEach((x) => x.remove());
  const box = el("div", "case-confirm");
  box.setAttribute("role", "alert");
  const msg = el("p", "", "");
  msg.append("Delete database ", el("code", "", db), " permanently? Its graph, detection and high-level events "
    + "are removed and cannot be restored. Files on disk (dataset/, results/) are kept.");
  const yes = el("button", "danger", "Delete case");
  yes.type = "button";
  const no = el("button", "", "Cancel");
  no.type = "button";
  const row = el("div", "case-confirm-row");
  row.append(no, yes);
  box.append(msg, row);
  label.after(box);
  no.addEventListener("click", () => { box.remove(); label.querySelector(".case-delete").focus(); });
  yes.addEventListener("click", async () => {
    yes.disabled = no.disabled = true;
    yes.textContent = "Deleting…";
    try {
      await api(`/api/cases/${encodeURIComponent(db)}`, { method: "DELETE" });
    } catch (err) {
      msg.textContent = `Could not delete ${db}: ${err.message}`;
      msg.classList.add("error");
      yes.textContent = "Delete case";
      yes.disabled = no.disabled = false;
      return;
    }
    caseNodes.delete(db);
    if (localStorage.getItem("graph2web.db") === db) localStorage.removeItem("graph2web.db");
    if (db === state.db) { location.reload(); return; }   // the open case is gone: start over (the picker opens)
    setStatus(`Case ${db} deleted.`);
    loadDatabases();
  });
  no.focus();
}

function openCasePicker(dbs) {
  const saved = localStorage.getItem("graph2web.db");
  const chosen = dbs.includes(state.db) ? state.db : dbs.includes(saved) ? saved : dbs[0];
  const list = $("case-list");
  list.setAttribute("aria-busy", "false");
  $("btn-case-open").disabled = dbs.length === 0;
  if (dbs.length === 0) {
    list.replaceChildren(list.querySelector("legend"), el("p", "empty", "No case yet. Upload a Plaso timeline CSV with New case."));
    showCaseDialog();
    $("btn-case-new").focus();
    return;
  }
  list.replaceChildren(list.querySelector("legend"), ...dbs.map((db) => {
    const label = el("label");
    const radio = Object.assign(document.createElement("input"), { type: "radio", name: "case", value: db, checked: db === chosen });
    const sub = el("span", "case-sub", db === saved ? "Last opened · counting…" : "Counting…");
    const trash = el("button", "icon-btn case-delete");
    trash.type = "button";
    trash.title = `Delete case ${db}`;
    trash.setAttribute("aria-label", `Delete case ${db}`);
    trash.innerHTML = TRASH_ICON;
    trash.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); askDeleteCase(label, db); });
    label.append(radio, el("span", "case-name", db), trash, sub);
    // Size of each case, so a large one is not opened by surprise
    api(`/api/stats?db=${encodeURIComponent(db)}`).then((s) => {
      const n = (k) => (s.labels[k] || 0).toLocaleString();
      caseNodes.set(db, s.nodes || 0);
      sub.textContent = `${db === saved ? "Last opened · " : ""}${n("Event")} events, ${n("HighLevelEvent")} high-level events`
        + (s.nodes ? `, ${s.nodes.toLocaleString()} nodes` : "");
      renderCaseSample();
    }).catch(() => {
      caseNodes.set(db, null);   // size unknown
      sub.textContent = db === saved ? "Last opened · size unknown" : "Size unknown";
      renderCaseSample();
    });
    radio.addEventListener("change", renderCaseSample);
    radio.addEventListener("dblclick", () => $("case-form").requestSubmit());
    label.addEventListener("dblclick", () => $("case-form").requestSubmit());
    return label;
  }));
  const savedK = Number(localStorage.getItem("graph2web.sampleK"));
  $("case-sample-k").value = state.sampleK || (Number.isInteger(savedK) && savedK >= 1 ? savedK : DEFAULT_SAMPLE_K);
  caseSampleTouched = false;
  renderCaseSample();
  showCaseDialog();
  const checked = list.querySelector("input:checked");
  if (checked) checked.focus();
}

function bindCasePicker() {
  const dialog = $("case-dialog");
  $("case-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const picked = $("case-list").querySelector("input:checked");
    if (!picked || !caseNodes.has(picked.value)) return;   // size still loading (double click)
    let k = null;
    if (!$("case-sample").hidden && $("case-sample-on").checked) {
      k = readK($("case-sample-k"));
      if (!k) { $("case-sample-k").focus(); return; }
    }
    dialog.close();
    openCase(picked.value, k);
  });
  $("btn-case-cancel").addEventListener("click", () => dialog.close());
  $("case-sample-on").addEventListener("change", () => { caseSampleTouched = true; renderCaseSample(); });
  $("btn-case-new").addEventListener("click", () => { dialog.close(); openNewCase(); });
  dialog.addEventListener("click", (e) => { if (e.target === dialog) dialog.close(); });
  dialog.addEventListener("close", () => {
    if (!state.db) setStatus("No case open. Click Case in the top bar to choose one.");
  });
}

// ---------------------------------------------------------------------------
// Settings > Database: Neo4j connection dialog
// ---------------------------------------------------------------------------
function connectionLabel(c) {
  let host = c.uri;
  try { host = new URL(c.uri).host || c.uri; } catch (_) { /* keep the raw URI */ }
  return `${c.user}@${host}`;
}

async function refreshConnectionLabel() {
  try {
    const c = await api("/api/connection");
    $("settings-db-sub").textContent = connectionLabel(c);
    $("btn-settings-db").title = `Neo4j connection: ${c.uri} as ${c.user}`;
    return c;
  } catch (_) { return null; }
}

function dbResult(text, kind = "") {
  $("db-result").textContent = text;
  $("db-result").className = `db-result ${kind}`;
}

function dbFormValues() {
  const uri = $("db-uri").value.trim(), user = $("db-user").value.trim();
  $("db-uri").setAttribute("aria-invalid", String(!uri));
  $("db-user").setAttribute("aria-invalid", String(!user));
  if (!uri || !user) { dbResult("URI and username are required.", "error"); return null; }
  return { uri, user, password: $("db-pass").value || null };
}

function dbBusy(busy) {
  ["btn-db-test", "btn-db-save", "btn-db-cancel"].forEach((id) => { $(id).disabled = busy; });
}

function dbFound(dbs) {
  return dbs.length
    ? `${dbs.length} '${state.dbPrefix}*' database${dbs.length > 1 ? "s" : ""}: ${dbs.join(", ")}`
    : `no '${state.dbPrefix}*' database on this server`;
}

async function openDbSettings() {
  const c = await refreshConnectionLabel();
  $("db-uri").value = c ? c.uri : "";
  $("db-user").value = c ? c.user : "";
  $("db-pass").value = "";
  ["db-uri", "db-user"].forEach((id) => $(id).removeAttribute("aria-invalid"));
  dbResult(c ? "" : "Cannot read the current settings from the backend.", c ? "" : "error");
  dbBusy(false);
  $("db-dialog").showModal();
  $("db-uri").focus();
}

async function submitDbSettings(apply) {
  const body = dbFormValues();
  if (!body) return;
  dbBusy(true);
  dbResult(apply ? "Connecting…" : "Testing…");
  try {
    const res = await api(apply ? "/api/connection" : "/api/connection/test", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    if (!apply) { dbResult(`Connected: ${dbFound(res.databases)}.`, "ok"); return; }
    $("db-dialog").close();
    await refreshConnectionLabel();
    setStatus(`Connected to ${body.uri}: ${dbFound(res.databases)}`);
    await loadDatabases();
  } catch (err) {
    dbResult(err.message, "error");
  } finally {
    dbBusy(false);
    $("db-pass").value = "";
  }
}

function bindDbSettings() {
  // Settings (sidebar button) opens a dialog with Database and Theme; Database
  // replaces it with the connection dialog
  const settings = $("settings-dialog");
  $("btn-settings").addEventListener("click", () => settings.showModal());
  $("btn-settings-close").addEventListener("click", () => settings.close());
  settings.addEventListener("click", (e) => { if (e.target === settings) settings.close(); });
  $("btn-settings-db").addEventListener("click", () => { settings.close(); openDbSettings(); });
  $("btn-db-cancel").addEventListener("click", () => $("db-dialog").close());
  $("btn-db-test").addEventListener("click", () => submitDbSettings(false));
  $("db-form").addEventListener("submit", (e) => { e.preventDefault(); submitDbSettings(true); });
  // Click on the backdrop (outside the form) closes the dialog
  $("db-dialog").addEventListener("click", (e) => { if (e.target === $("db-dialog")) $("db-dialog").close(); });
}

// Load a case (default: the open one again, as Reload does)
async function loadGraph(db = state.db) {
  if (!db) return;
  if (db !== state.db && state.loadOptionsFor !== db) {   // another case: default again
    state.notLoaded = new Set(DEFAULT_NOT_LOADED);
    state.sampleK = null;
  }
  state.loadOptionsFor = null;
  state.db = db;
  renderCaseButton();
  localStorage.setItem("graph2web.db", state.db);
  setStatus(`Loading ${state.db}…`);
  // A newer load (another case picked meanwhile) cancels this one
  if (state.loadAbort) state.loadAbort.abort();
  const abort = state.loadAbort = new AbortController();
  stopLayout();
  loader.loading = true;
  setLoaderSteps(LOAD_STEPS);
  showLoader(0, `Querying ${state.db}…`);
  loadCaseInfo();
  resetTimeline();
  await document.fonts.ready;
  try {
    const data = await fetchGraph(state.db, abort.signal);
    showLoader(2, `Building graph: ${data.nodes.length.toLocaleString()} nodes…`);
    await nextPaint();
    if (abort.signal.aborted) return;
    state.fullData = data;
    state.fullStale = null;
    // Size of the whole case graph, shown in the Analysis case facts
    const skipped = Object.values(data.not_loaded || {});
    state.graphSize = { db: state.db, nodes: data.nodes.length, edges: data.edges.length,
      skippedNodes: skipped.reduce((n, x) => n + x.nodes, 0),
      // a relationship between two left-out labels would be counted twice (none in timeline2graphdft graphs)
      skippedEdges: skipped.reduce((n, x) => n + x.relationships, 0) };
    renderCase();
    // A (re)loaded database starts without a time filter
    state.time.range = null;
    state.keywords = [];
    $("time-from").value = "";
    $("time-to").value = "";
    state.view = "full";
    $("view-banner").hidden = true;
    buildGraph(state.fullData);
    renderCase();   // again: buttons that need the graph (state.graph) are enabled only now
    setStatus(state.db);
  } catch (err) {
    if (abort.signal.aborted) return;   // replaced by a newer load
    hideLoader();
    setStatus(`Failed to load: ${err.message}`, true);
  }
}

// GET /api/graph with download progress (the response carries Content-Length)
// Node labels not loaded with the case (small context entities linked to
// almost every event: leaving them out drops ~2 relationships per log line).
// They are listed in Filter view > Nodes as "not loaded"; ticking one reloads
// the case with it. Back to this default when another case is opened.
const DEFAULT_NOT_LOADED = ["UserAgent", "Service", "LogFile"];
// Summary mode (sampled load) is offered in Choose a case above this many nodes
const SUMMARY_NODES = 20000;
const DEFAULT_SAMPLE_K = 16;

function readK(input) {
  const k = Number(input.value);
  return Number.isInteger(k) && k >= 1 && k <= 100000 ? k : null;
}

// Open a case with explicit load options (Choose a case): summary mode K or null.
// Summary mode starts without the high-level events (tick them in Filter view > Nodes).
function openCase(db, sampleK) {
  state.sampleK = sampleK || null;
  state.notLoaded = new Set([...DEFAULT_NOT_LOADED, ...(state.sampleK ? ["HighLevelEvent"] : [])]);
  state.loadOptionsFor = db;
  if (state.sampleK) localStorage.setItem("graph2web.sampleK", String(state.sampleK));
  loadGraph(db);
}

// Filter view > Summary mode: Apply = reload the case with the new setting
function applySampleSetting() {
  if (!state.db) return;
  const on = $("opt-sample").checked;
  const k = readK($("sample-k"));
  if (on && !k) { $("sample-k").focus(); setStatus("N node must be a whole number from 1 to 100,000", true); return; }
  const wasOn = Boolean(state.sampleK);
  state.sampleK = on ? k : null;
  if (on && !wasOn) state.notLoaded.add("HighLevelEvent");        // as when opened in summary mode
  if (!on && wasOn) state.notLoaded.delete("HighLevelEvent");
  if (on) localStorage.setItem("graph2web.sampleK", String(k));
  loadGraph(state.db);
}

function renderSampleSection() {
  const s = state.fullData && state.fullData.sample;
  $("opt-sample").checked = Boolean(state.sampleK);
  if (state.sampleK) $("sample-k").value = state.sampleK;
  $("sample-k").disabled = !$("opt-sample").checked;
  $("btn-sample-apply").disabled = !state.db;
  $("sample-hint").textContent = !state.db ? "" : !s ? "Off: every event of the case is loaded."
    : `${s.events_loaded.toLocaleString()} of ${s.events_total.toLocaleString()} events loaded. HTTP requests: `
      + `${s.http_loaded.toLocaleString()} of ${s.http_total.toLocaleString()} (max ${s.k} per IP and type, `
      + `${s.groups_cut} of ${s.groups} groups cut; the rest as "… more requests" nodes). `
      + (s.hle_loaded ? `High-level events: at most ${s.k} member events each. ` : "")
      + "Analyses in the browser use this sample.";
}

function bindSampleSection() {
  $("opt-sample").addEventListener("change", () => { $("sample-k").disabled = !$("opt-sample").checked; });
  $("btn-sample-apply").addEventListener("click", applySampleSetting);
  $("sample-k").addEventListener("keydown", (e) => { if (e.key === "Enter") applySampleSetting(); });
  const saved = Number(localStorage.getItem("graph2web.sampleK"));
  $("sample-k").value = Number.isInteger(saved) && saved >= 1 ? saved : DEFAULT_SAMPLE_K;
}

async function fetchGraph(db, signal) {
  const exclude = [...state.notLoaded].join(",");
  const res = await fetch(`/api/graph?db=${encodeURIComponent(db)}`
    + (exclude ? `&exclude=${encodeURIComponent(exclude)}` : "")
    + (state.sampleK ? `&sample=${state.sampleK}` : ""), { signal });
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch (_) { /* not JSON */ }
    throw new Error(detail);
  }
  const total = Number(res.headers.get("content-length")) || 0;
  const reader = res.body.getReader();
  const chunks = [];
  let received = 0;
  showLoader(1, "Downloading…", total ? 0 : null);
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    received += value.length;
    showLoader(1, `Downloading ${megabytes(received)}${total ? ` of ${megabytes(total)}` : ""}`, total ? received / total : null);
  }
  showLoader(2, "Reading data…");
  await nextPaint();
  return JSON.parse(await new Blob(chunks).text());
}

// ---------------------------------------------------------------------------
// Case pipeline: New case (upload -> graph), Analysis (anomaly detection ->
// event reconstruction) and Export. Each step is a background job on the
// server; the loader shows its steps and progress.
// ---------------------------------------------------------------------------
const PLASO_HEADER = "datetime,timestamp_desc,source,source_long,message,parser,display_name,tag";
const JOB_NAMES = { import: "Import", detect: "Anomaly detection", reconstruct: "Event reconstruction" };
const RULE_NAMES = { all: "all rules", atlas: "atlas rules", sigma: "Sigma rules" };
const STAGE_NAMES = { imported: "graph only", detected: "detected", reconstructed: "reconstructed" };
const caseState = { info: null, loaded: false, error: "", busy: false };

// Event reconstruction: which event levels go into the high-level events
// (pipeline.HLE_LEVELS). An event's level is the highest rule level in its
// type_candidate (the rule its type comes from); "none" = only rules without a
// level; "unrecognized" = matched by no rule. Excluded events are in no
// high-level event and do not split one.
const HLE_LEVELS = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"],
  ["informational", "Informational"], ["none", "No level"], ["unrecognized", "Unrecognized"]];
const ANOMALY_LEVELS = ["critical", "high", "medium", "low", "none"];
// chosen: Set of levels; key: case + reconstruction it was taken from
const hleLevels = { chosen: new Set(HLE_LEVELS.map(([l]) => l)), key: null };

// Events per level of the whole case, from the server (/api/levels): the browser may
// hold only a sample (summary mode). Fetched once per case and detection run;
// null while loading (the counts are left blank).
const levelCountCache = { key: null, counts: null, loading: null };

function levelCounts() {
  const info = caseState.info;
  const key = `${state.db}|${info ? info.detected_at || "" : ""}`;
  if (levelCountCache.key === key) return levelCountCache.counts;
  if (levelCountCache.loading !== key) {
    levelCountCache.loading = key;
    api(`/api/levels?db=${encodeURIComponent(state.db)}`).then((r) => {
      if (levelCountCache.loading !== key) return;
      Object.assign(levelCountCache, { key, counts: r.counts, loading: null });
      renderLevelPicks();
    }).catch(() => { if (levelCountCache.loading === key) levelCountCache.loading = null; });
  }
  return null;
}

function buildLevelPicks() {
  $("hle-level-list").replaceChildren(...HLE_LEVELS.map(([level, name]) => {
    const label = el("label", "check");
    const box = Object.assign(document.createElement("input"), { type: "checkbox", value: level });
    box.addEventListener("change", () => {
      if (box.checked) hleLevels.chosen.add(level); else hleLevels.chosen.delete(level);
      renderLevelPicks();
    });
    label.append(box, el("span", "name", name), el("span", "n", ""));
    return label;
  }));
  const preset = (levels) => { hleLevels.chosen = new Set(levels); renderLevelPicks(); };
  $("btn-levels-all").addEventListener("click", () => preset(HLE_LEVELS.map(([l]) => l)));
  $("btn-levels-anomaly").addEventListener("click", () => preset(ANOMALY_LEVELS));
}

function renderLevelPicks() {
  const info = caseState.info;
  const detected = Boolean(info && (info.stage === "detected" || info.stage === "reconstructed"));
  // start from the levels of the case's current reconstruction (all if none)
  const key = `${state.db}|${info ? info.reconstructed_at || "" : ""}`;
  if (info && key !== hleLevels.key) {
    hleLevels.key = key;
    const saved = info.stage === "reconstructed" && Array.isArray(info.hle_levels) ? info.hle_levels : null;
    hleLevels.chosen = new Set(saved || HLE_LEVELS.map(([l]) => l));
  }
  const counts = detected ? levelCounts() : null;
  const off = caseState.busy || !detected;
  for (const label of $("hle-level-list").children) {
    const box = label.querySelector("input"), n = counts ? counts[box.value] : null;
    box.checked = hleLevels.chosen.has(box.value);
    box.disabled = off;
    label.classList.toggle("empty", n === 0);
    label.querySelector(".n").textContent = n === null ? "" : n.toLocaleString();
    label.title = n === null ? "" : `${n.toLocaleString()} events of this level`;
  }
  $("btn-levels-all").disabled = off;
  $("btn-levels-anomaly").disabled = off;
  const none = !hleLevels.chosen.size;
  $("btn-reconstruct").disabled = off || !info || none;
  $("btn-reconstruct").title = none ? "Choose at least one level to include"
    : "Group adjacent events of the same type (of the included levels) into high-level events";
}

// "excluded: unrecognized, informational" for the status line ("" = all included)
function excludedLevels(levels) {
  if (!Array.isArray(levels)) return "";
  const out = HLE_LEVELS.filter(([l]) => !levels.includes(l)).map(([, name]) => name.toLowerCase());
  return out.length ? out.join(", ") : "";
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Same rule as graph2web/cases.py case_slug (file name and database name)
function caseSlug(name) {
  return name.trim().replace(/\.csv$/i, "").toLowerCase().replace(/[^a-z0-9.]+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "").replace(/-{2,}/g, "-").slice(0, 54).replace(/[-.]+$/, "");
}

function shortTime(iso) {
  return iso ? `${iso.slice(0, 16).replace("T", " ").replace(/-/g, "/")} UTC` : "";
}

async function loadCaseInfo() {
  // Keep showing the same case while it refreshes; clear only when the case changes
  if (!caseState.info || caseState.info.name !== state.db) {
    caseState.info = null;
    caseState.loaded = false;
  }
  caseState.error = "";
  renderCase();
  if (!state.db) return;
  const db = state.db;
  try {
    const res = await api(`/api/case?db=${encodeURIComponent(db)}`);
    if (db !== state.db) return;
    caseState.info = res.case;
    caseState.loaded = true;
    renderCase();
    // A job that was still running when the page was (re)opened
    if (res.job && !caseState.busy) followJob(res.job, { onDone: () => reloadAfterJob(db) });
  } catch (err) {
    if (db !== state.db) return;
    caseState.error = `Case details unavailable: ${err.message}`;
    renderCase();
  }
}

// Analysis popover: opened by the floating button, closed by it, Esc, or a click elsewhere
function setAnalysisOpen(open) {
  $("analysis-panel").hidden = !open;
  $("btn-analysis").setAttribute("aria-expanded", String(open));
}

function bindAnalysis() {
  // Analysis steps start closed; a click on the step title shows its status and buttons
  document.querySelectorAll("#analysis-panel .step-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const open = btn.getAttribute("aria-expanded") !== "true";
      btn.setAttribute("aria-expanded", String(open));
      $(btn.getAttribute("aria-controls")).hidden = !open;
    });
  });
  $("btn-analysis").addEventListener("click", () => setAnalysisOpen($("analysis-panel").hidden));
  document.addEventListener("pointerdown", (e) => {
    if ($("analysis-panel").hidden || $("analysis-float").contains(e.target)) return;
    if (e.target.closest("dialog")) return;
    setAnalysisOpen(false);
  });
}

function renderCase() {
  const info = caseState.info;
  const open = Boolean(state.db);
  $("case-empty").hidden = open;
  $("case-body").hidden = !open;
  $("btn-case-new").disabled = caseState.busy;
  $("analysis-total").textContent = info ? STAGE_NAMES[info.stage] || "" : "";
  if (!open) return;

  const err = $("case-error");
  const facts = $("case-facts");
  if (!info) {
    facts.replaceChildren();
    const missing = caseState.loaded && !caseState.error;
    err.hidden = !(missing || caseState.error);
    err.textContent = caseState.error || (missing
      ? "This case has no analysis metadata yet. Import it again (New case, or timeline2graphdft) to analyse it here."
      : "");
  } else {
    err.hidden = !caseState.error;
    err.textContent = caseState.error;
    const file = info.source_csv.split(/[\\/]/).pop();
    const size = state.graphSize && state.graphSize.db === state.db ? state.graphSize : null;
    const rows = [["File", file, info.source_csv], ["Log lines", Number(info.rows).toLocaleString()],
      ["Decode", info.decode ? "yes" : "no"], ["Imported", shortTime(info.imported_at)],
      ["Nodes", size ? size.nodes.toLocaleString() + (size.skippedNodes ? ` (+${size.skippedNodes.toLocaleString()} not loaded)` : "") : "…",
        "Nodes in the case graph (without the :Case node); not loaded = labels left out of the load (Filter view > Nodes)"],
      ["Relationships", size ? size.edges.toLocaleString() + (size.skippedEdges ? ` (+${size.skippedEdges.toLocaleString()} not loaded)` : "") : "…",
        "Relationships in the case graph; not loaded = relationships of the labels left out of the load"]];
    const smp = state.fullData && state.fullData.sample && state.db === (size && size.db) ? state.fullData.sample : null;
    if (smp) rows.push(["Loaded", `summary, N node = ${smp.k} per IP & type: ${smp.events_loaded.toLocaleString()} of ${smp.events_total.toLocaleString()} events`,
      "Summary mode (Filter view > Summary mode): analyses in the browser use this sample"]);
    facts.replaceChildren(...rows.flatMap(([k, v, title]) => {
      const dd = el("dd", "", v);
      if (title) dd.title = title;
      return [el("dt", "", k), dd];
    }));
  }

  const stage = info ? info.stage : null;
  const detected = stage === "detected" || stage === "reconstructed";
  const reconstructed = stage === "reconstructed";
  const disabled = caseState.busy || !info;
  $("step-detect").classList.toggle("done", detected);
  $("step-reconstruct").classList.toggle("done", reconstructed);
  $("step-reconstruct").classList.toggle("locked", !detected);
  if (info && info.rule_source && !caseState.busy) $("rule-source").value = info.rule_source;
  $("rule-source").disabled = disabled;
  $("btn-detect").disabled = disabled;
  $("btn-detect").textContent = detected ? "Run again" : "Run";
  $("btn-reconstruct").disabled = disabled || !detected;
  $("btn-reconstruct").textContent = reconstructed ? "Build again" : "Build high-level events";
  renderLevelPicks();   // also sets btn-reconstruct.disabled (no level chosen)
  $("btn-anomaly-color").disabled = !info || !detected || !state.graph;
  if (state.colorMode === "anomaly" && info && !detected) setColorMode("label");   // nothing detected to color
  // chain needs high-level events in the loaded case graph
  $("btn-hle-chain").disabled = disabled || !reconstructed || !state.fullData;

  $("detect-status").textContent = !info ? "" : detected
    ? `${Number(info.detected_events).toLocaleString()} events detected with ${RULE_NAMES[info.rule_source] || "unknown rules"}, `
      + `${shortTime(info.detected_at)}. Running again replaces this result and the high-level events.`
    : "Not run yet. Marks the log lines matched by SigmaDFT rules.";
  const excluded = reconstructed ? excludedLevels(info.hle_levels) : "";
  $("reconstruct-status").textContent = !info ? "" : reconstructed
    ? `${Number(info.hle_count).toLocaleString()} high-level events`
      + (info.hle_events != null ? ` from ${Number(info.hle_events).toLocaleString()} events` : "")
      + (excluded ? ` (excluded: ${excluded})` : "") + `, ${shortTime(info.reconstructed_at)}.`
    : detected ? "Not run yet. Groups adjacent detected events of the same type." : "Needs anomaly detection first.";
  renderTimelineExport();
  scheduleTimeline();   // tabs follow the stage (High-level events needs reconstruction)
}

// Poll a job until it ends; prefix = loader steps shown before the job's own (e.g. Upload)
async function followJob(job, { prefix = [], onDone = null } = {}) {
  caseState.busy = true;
  renderCase();
  const name = JOB_NAMES[job.kind] || job.kind;
  while (job.status === "running") {
    setLoaderSteps([...prefix, ...job.steps]);
    showLoader(prefix.length + job.step, `${name}: ${job.text}`, job.progress);
    await sleep(500);
    try {
      job = await api(`/api/jobs/${job.id}`);
    } catch (err) {
      job = { ...job, status: "error", error: err.message };
    }
  }
  caseState.busy = false;
  if (job.status === "done") {
    setLoaderSteps([...prefix, ...job.steps]);
    finishLoader(`${name}: ${job.text}`);
    const summary = `${job.db}: ${job.text} (${job.elapsed} s)`;
    setStatus(summary);
    if (onDone) await onDone(job);
    setStatus(summary);
  } else {
    hideLoader();
    caseState.error = `${name} failed: ${job.error}`;
    setStatus(caseState.error, true);
  }
  renderCase();
}

// After a step: reload the graph so :Detected rings / HLE nodes show up
async function reloadAfterJob(db) {
  if (state.db === db) await loadGraph();
}

// After Event reconstruction: show only the high-level event chain (not the whole
// case graph again); the case graph is reloaded on Back to full graph.
async function showChainAfterJob(db) {
  if (state.db !== db) return;
  state.fullStale = db;
  await loadCaseInfo();   // stage = reconstructed
  if (state.db === db) await showHleChain();
}

// After Anomaly detection: reload the case graph (:Detected rings) and color it by anomaly
async function showAnomalyAfterJob(db) {
  if (state.db !== db) return;
  await loadCaseInfo();   // stage = detected first, or renderCase would fall back to Label
  if (state.db !== db) return;
  await loadGraph();
  if (state.db === db && state.graph) setColorMode("anomaly");
}

async function runAnalysis(kind) {
  if (!state.db || caseState.busy) return;
  caseState.error = "";
  const db = state.db;
  try {
    const body = kind === "detect" ? JSON.stringify({ rule_source: $("rule-source").value })
      : kind === "reconstruct" ? JSON.stringify({ levels: HLE_LEVELS.map(([l]) => l).filter((l) => hleLevels.chosen.has(l)) })
      : "{}";
    const res = await api(`/api/cases/${encodeURIComponent(db)}/${kind}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body,
    });
    const onDone = kind === "reconstruct" ? showChainAfterJob : kind === "detect" ? showAnomalyAfterJob : reloadAfterJob;
    await followJob(res.job, { onDone: () => onDone(db) });
  } catch (err) {
    caseState.error = `${JOB_NAMES[kind]}: ${err.message}`;
    setStatus(caseState.error, true);
    renderCase();
  }
}

// rows: "events" (SigmaDFT output) or "hles" (grouped output); omitted = the case's stage
async function exportCase(format, rows) {
  if (!state.db) return;
  try {
    const res = await fetch(`/api/export?db=${encodeURIComponent(state.db)}&format=${format}`
      + (rows ? `&rows=${rows}` : ""));
    if (!res.ok) {
      let detail = res.statusText;
      try { detail = (await res.json()).detail || detail; } catch (_) { /* not JSON */ }
      throw new Error(detail);
    }
    const match = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") || "");
    const url = URL.createObjectURL(await res.blob());
    const a = Object.assign(document.createElement("a"), { href: url, download: match ? match[1] : `${state.db}.${format}` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    setStatus(`Exported ${a.download}`);
  } catch (err) {
    setStatus(`Export failed: ${err.message}`, true);
  }
}

// --- New case dialog --------------------------------------------------------
function ncResult(text, kind = "") {
  $("nc-result").textContent = text;
  $("nc-result").className = `db-result ${kind}`;
}

function ncTarget() {
  const slug = caseSlug($("nc-name").value);
  $("nc-target").replaceChildren(...(slug
    ? ["Database ", el("strong", "", `${state.dbPrefix}${slug}`)]
    : []));
  return slug;
}

function ncBusy(busy) {
  ["nc-file", "nc-name", "nc-decode", "nc-overwrite", "btn-nc-submit"].forEach((id) => { $(id).disabled = busy; });
}

function openNewCase() {
  if (caseState.busy) return;
  $("new-case-form").reset();
  $("nc-overwrite-row").hidden = true;
  ["nc-file", "nc-name"].forEach((id) => $(id).removeAttribute("aria-invalid"));
  ncTarget();
  ncResult("");
  ncBusy(false);
  $("new-case-dialog").showModal();
  $("nc-file").focus();
}

// The raw file is the request body (no multipart), so the upload shows real progress
function uploadCase(file, name, decode, overwrite = false) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `/api/cases?name=${encodeURIComponent(name)}&decode=${decode}&overwrite=${overwrite}`);
    xhr.setRequestHeader("Content-Type", "text/csv");
    xhr.upload.onprogress = (e) => showLoader(0, `Uploading ${megabytes(e.loaded)}${e.lengthComputable ? ` of ${megabytes(e.total)}` : ""}`,
      e.lengthComputable ? e.loaded / e.total : null);
    xhr.onload = () => {
      let body = null;
      try { body = JSON.parse(xhr.responseText); } catch (_) { /* not JSON */ }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body);
      else reject(Object.assign(new Error((body && body.detail) || xhr.statusText || `HTTP ${xhr.status}`), { status: xhr.status }));
    };
    xhr.onerror = () => reject(new Error("Upload failed: the server could not be reached."));
    xhr.send(file);
  });
}

async function submitNewCase() {
  const file = $("nc-file").files[0];
  const slug = ncTarget();
  $("nc-file").setAttribute("aria-invalid", String(!file));
  $("nc-name").setAttribute("aria-invalid", String(!slug));
  if (!file) { ncResult("Choose a timeline CSV file.", "error"); return; }
  if (!slug) { ncResult("Give the case a name with at least one letter or digit.", "error"); return; }
  // Check the header before sending a large file
  const head = (await file.slice(0, 4096).text()).replace(/^﻿/, "").split(/\r?\n/)[0].trim();
  if (head !== PLASO_HEADER) {
    $("nc-file").setAttribute("aria-invalid", "true");
    ncResult(`Not a Plaso timeline CSV. The first line must be: ${PLASO_HEADER}`, "error");
    return;
  }
  ncBusy(true);
  ncResult(`Uploading ${megabytes(file.size)}…`);
  caseState.busy = true;
  renderCase();
  const prefix = ["Upload"];
  setLoaderSteps([...prefix, "Create database", "Read log", "Write graph"]);
  showLoader(0, "Uploading…", 0);
  let res;
  try {
    res = await uploadCase(file, $("nc-name").value, $("nc-decode").checked,
                           !$("nc-overwrite-row").hidden && $("nc-overwrite").checked);
  } catch (err) {
    caseState.busy = false;
    hideLoader();
    renderCase();
    ncBusy(false);
    if (err.status === 409 && /already exists/.test(err.message)) $("nc-overwrite-row").hidden = false;
    ncResult(err.message.replace("or overwrite it.", "or tick Overwrite."), "error");
    return;
  }
  $("new-case-dialog").close();
  await followJob(res.job, {
    prefix,
    onDone: async () => {
      // A large case opens in summary mode (as Choose a case recommends): the whole
      // graph of a few hundred thousand events does not fit in the server's memory
      let nodes = Infinity;   // size unknown: the safe choice is summary mode
      try { nodes = (await api(`/api/stats?db=${encodeURIComponent(res.db)}`)).nodes || 0; } catch (_) { /* keep */ }
      if (Number.isFinite(nodes)) caseNodes.set(res.db, nodes);
      const savedK = Number(localStorage.getItem("graph2web.sampleK"));
      const k = Number.isInteger(savedK) && savedK >= 1 ? savedK : DEFAULT_SAMPLE_K;
      openCase(res.db, nodes > SUMMARY_NODES ? k : null);
    },
  });
}

function bindNewCase() {
  $("nc-file").addEventListener("change", () => {
    const file = $("nc-file").files[0];
    $("nc-file").removeAttribute("aria-invalid");
    if (file && !$("nc-name").value) $("nc-name").value = caseSlug(file.name);
    ncTarget();
    ncResult(file ? `${file.name}, ${megabytes(file.size)}` : "");
  });
  $("nc-name").addEventListener("input", () => {
    $("nc-name").removeAttribute("aria-invalid");
    $("nc-overwrite-row").hidden = true;      // shown again if the server says the new name is taken
    $("nc-overwrite").checked = false;
    ncTarget();
  });
  $("new-case-form").addEventListener("submit", (e) => { e.preventDefault(); submitNewCase(); });
  $("btn-nc-cancel").addEventListener("click", () => $("new-case-dialog").close());
  $("new-case-dialog").addEventListener("click", (e) => { if (e.target === $("new-case-dialog")) $("new-case-dialog").close(); });
  $("btn-detect").addEventListener("click", () => runAnalysis("detect"));
  $("btn-reconstruct").addEventListener("click", () => runAnalysis("reconstruct"));
  $("btn-hle-chain").addEventListener("click", showHleChain);
  $("btn-centrality").addEventListener("click", showCentralityRanking);
  bindPath();
  bindTemporal();
  bindProfileSplit();
  $("btn-anomaly-color").addEventListener("click", () => setColorMode(state.colorMode === "anomaly" ? "label" : "anomaly"));
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------
function setColorMode(mode) {
  state.colorMode = mode;
  document.querySelectorAll("#color-mode button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.mode === mode)));
  $("btn-anomaly-color").setAttribute("aria-pressed", String(mode === "anomaly"));
  if (!state.graph) return;
  if (mode === "community") ensureCommunities();
  applyColors();
  renderFilters();
  renderDetails();
  refresh();
}

// Light (default) or dark. CSS follows <html data-theme>; the WebGL graph is
// recolored from THEMES without touching the layout.
function applyTheme(name) {
  if (!(name in THEMES)) name = "light";
  T = THEMES[name];
  document.documentElement.dataset.theme = name;
  localStorage.setItem("graph2web.theme", name);
  document.querySelectorAll("#theme-mode button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.theme === name)));
  if (!state.graph) return;
  state.graph.forEachNode((id) => state.graph.setNodeAttribute(id, "borderColor", T.ring));
  applyColors();
  if (state.renderer) {
    state.renderer.setSetting("labelColor", { color: T.label });
    state.renderer.setSetting("edgeLabelColor", { color: T.edgeLabel });
  }
  renderFilters();
  renderDetails();
  refresh();
}

// Manual query: the header stays; its caret button (or Ctrl+K) hides / shows the
// editor below it (minimized by default)
function toggleDrawer(open) {
  const body = $("cypher-body");
  const willOpen = open ?? body.hidden;
  body.hidden = !willOpen;
  ["btn-toggle-cypher", "btn-cypher-title"].forEach((id) => $(id).setAttribute("aria-expanded", String(willOpen)));
  if (willOpen) $("cypher").focus();
  else if (body.contains(document.activeElement)) $("btn-toggle-cypher").focus();
}

// ---------------------------------------------------------------------------
// Timeline: the Event (or HighLevelEvent) nodes shown in the graph, as rows of the
// SigmaDFT output (same columns as the CSV result). Rows come from /api/timeline,
// fetched when the drawer is open for a case; the table is virtualised (fixed row
// height) so cases with thousands of events stay fast.
// ---------------------------------------------------------------------------
const TL_PAGE = 100; // rows shown at once; the export has them all
const TL_WIDTHS = {
  id: 64, date_time_min: 250, date_time_max: 250, evidence_message: 460, type_candidate: 260,
  type: 200, description: 280, category: 130, plugin: 150, files: 220, keys: 260, count: 64,
  first_event_id: 130, last_event_id: 130,
  actor: 300, "anomaly activity": 150, "unrecognized activity": 170, "total activities": 150,
  rank: 64, name: 340, label: 130, degree: 90, betweenness: 120, pagerank: 110, closeness: 110,
  "first seen": 170, "last seen": 170, "active span": 120, "highest level": 120, "top event types": 360,
  targets: 200, "linked actors": 260, pages: 80, "user agents": 110, "high-level events": 140,
  kind: 70, scope: 250, start: 170, end: 170, duration: 120, events: 80, "rate/min": 90, "top actor": 220, note: 400,
};
// Actors tab: IP addresses and users shown in the graph, with the shown events they
// performed (same actor rule as timeline2graphdft: IP via REQUEST / CONNECT, User via PERFORMED;
// a user reached by RUN_AS or RELATED_TO is a target, not an actor). Anomaly = event
// detected by SigmaDFT, unrecognized = event of type "unrecognized".
const ACTOR_FIELDS = ["actor", "anomaly activity", "unrecognized activity", "total activities"];
const ACTOR_NUM = new Set(ACTOR_FIELDS.slice(1));
const ACTOR_RELS = { IPAddress: new Set(["REQUEST", "CONNECT"]), User: new Set(["PERFORMED"]) };
const TL_MONO = new Set(["evidence_message", "type_candidate", "keys", "files"]);
const timeline = { db: null, data: null, loading: false, error: "", mode: "events", rows: [], nodeOf: new Map(), frame: 0, fields: [], page: 0 };

function timelineOpen() { return !$("timeline-panel").classList.contains("collapsed"); }

function toggleTimeline(open) {
  const panel = $("timeline-panel");
  const willOpen = open ?? panel.classList.contains("collapsed");
  panel.classList.toggle("collapsed", !willOpen);
  $("btn-toggle-timeline").setAttribute("aria-expanded", String(willOpen));
  if (willOpen) { loadTimeline(); scheduleTimeline(); }
}

// A (re)loaded case (also after an analysis step) fetches its rows again; the rows
// are fetched when the drawer is open and the graph is (re)built (renderTimeline)
function resetTimeline() {
  timeline.db = state.db;
  timeline.data = null;
  timeline.error = "";
  timeline.page = 0;
  scheduleTimeline();
}

// Rows are fetched only for the Event / HighLevelEvent nodes of the active graph
// (POST /api/timeline with their ids), not for every line of the case: a case of a
// few hundred thousand lines does not fit in memory as rows. Fetched rows are kept
// (timeline.data.events / .hles: id -> row) until the case or its analysis changes;
// a new graph (query, chain, back to full graph) fetches only the ids it lacks.
const TL_FETCH = 20000;   // ids per request

function timelineKey() {
  const info = caseState.info;
  return `${state.db}|${info ? `${info.detected_at || ""}|${info.reconstructed_at || ""}` : ""}`;
}

function neededTimelineIds() {
  const want = { events: [], hles: [] };
  const g = state.graph, d = timeline.data;
  if (!g) return want;
  g.forEachNode((id, a) => {
    const kind = a.isEvent ? "events" : a.nodeLabel === "HighLevelEvent" ? "hles" : null;
    if (!kind) return;
    const n = Number(kind === "events" ? a.props.event_id : a.props.hle_id);
    if (!Number.isInteger(n)) return;   // e.g. the parts of HLE per actor ("12a")
    if (!d || (!d[kind].has(n) && !d.missing[kind].has(n))) want[kind].push(n);
  });
  return want;
}

async function loadTimeline() {
  const db = state.db;
  if (!db || timeline.loading) return;
  const key = timelineKey();
  if (timeline.db !== db || timeline.key !== key) {
    timeline.db = db;
    timeline.key = key;
    timeline.data = null;
    timeline.error = "";
  }
  const want = neededTimelineIds();
  if (timeline.data && !want.events.length && !want.hles.length) return;
  timeline.loading = true;
  timeline.error = "";
  scheduleTimeline();
  try {
    const chunks = [];
    for (let i = 0; i < want.events.length; i += TL_FETCH) chunks.push({ events: want.events.slice(i, i + TL_FETCH), hles: [] });
    for (let i = 0; i < want.hles.length; i += TL_FETCH) chunks.push({ events: [], hles: want.hles.slice(i, i + TL_FETCH) });
    if (!chunks.length) chunks.push({ events: [], hles: [] });   // a graph without events: the columns only
    for (const chunk of chunks) {
      const res = await api("/api/timeline", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ db, ...chunk }),
      });
      if (db !== state.db || key !== timeline.key) return;
      if (!timeline.data) {
        timeline.data = { fields: res.fields, grouped_fields: res.grouped_fields, hlesAvailable: res.hles_available,
          events: new Map(), hles: new Map(), missing: { events: new Set(), hles: new Set() } };
      }
      const d = timeline.data;
      for (const row of res.events) d.events.set(Number(row.id), row);
      for (const row of res.hles) d.hles.set(Number(row.id), row);
      // ids without a row are not asked for again (e.g. HLEs before reconstruction)
      for (const kind of ["events", "hles"]) chunk[kind].forEach((n) => { if (!d[kind].has(n)) d.missing[kind].add(n); });
      scheduleTimeline();
    }
  } catch (err) {
    if (db === state.db) timeline.error = `Timeline unavailable: ${err.message}`;
  } finally {
    timeline.loading = false;
    if (db !== state.db || timelineKey() !== timeline.key) loadTimeline(); else scheduleTimeline();
  }
}

// Output order of two rows (_order from the server: a list compared element by element)
function compareOrder(a, b) {
  const x = a._order || [], y = b._order || [];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if ((x[i] ?? -Infinity) !== (y[i] ?? -Infinity)) return (x[i] ?? -Infinity) < (y[i] ?? -Infinity) ? -1 : 1;
  }
  return 0;
}

function setTimelineMode(mode) {
  timeline.mode = mode;
  timeline.page = 0;
  document.querySelectorAll("#timeline-tabs [role=tab]").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.mode === mode)));
  scheduleTimeline();
}

function setTimelinePage(page) {
  timeline.page = page;
  $("timeline-scroll").scrollTop = 0;
  scheduleTimeline();
}

function scheduleTimeline() {
  if (timeline.frame) return;
  timeline.frame = requestAnimationFrame(() => { timeline.frame = 0; renderGraphCount(); renderFilterBar(); renderTimeline(); });
}

// Status bar: nodes / relationships shown in the active graph (full case or query
// result) after the label, relationship and time filters, "shown/total" when filtered
// Shown relationships of the active graph (label, relationship, time and keyword filters)
function shownEdgeCount() {
  const g = state.graph;
  if (!g) return 0;
  let n = 0;
  g.forEachEdge((id, a, s, t) => {
    if (!state.hiddenTypes.has(a.relType) && !nodeHidden(s) && !nodeHidden(t)) n++;
  });
  return n;
}

function renderGraphCount() {
  const g = state.graph, out = $("graph-count");
  $("btn-export-graph").disabled = !g;
  if (!g) { out.textContent = ""; return; }
  let nodes = 0;
  g.forEachNode((id) => { if (!nodeHidden(id)) nodes++; });
  const edges = shownEdgeCount();
  const part = (n, total, noun) => `${n === total ? "" : `${n.toLocaleString()}/`}${total.toLocaleString()} ${noun}`;
  out.textContent = `${state.view === "query" ? `${state.viewName || "Query result"}: ` : ""}${part(nodes, g.order, "nodes")}, ${part(edges, g.size, "relationships")}`;
}

// Rows of the shown nodes, in the output order (by time), for both tabs: low-level
// events (Event nodes) and high-level events (HighLevelEvent nodes)
function timelineRows() {
  const g = state.graph, data = timeline.data;
  const nodeOf = { events: new Map(), hles: new Map() };
  if (!g || !data || timeline.db !== state.db) return { nodeOf, events: [], hles: [] };
  g.forEachNode((id, a) => {
    if (nodeHidden(id)) return;
    if (a.isEvent && a.props.event_id != null) nodeOf.events.set(Number(a.props.event_id), id);
    else if (a.nodeLabel === "HighLevelEvent" && a.props.hle_id != null) nodeOf.hles.set(Number(a.props.hle_id), id);
  });
  // HLE per actor view: its own rows (the parts carry their node)
  const split = state.view === "query" && state.viewName === SPLIT_VIEW && state.split.result;
  const rowsOf = (rows, ids) => {
    const out = [];
    for (const n of ids.keys()) { const row = rows.get(n); if (row) out.push(row); }
    return out.sort(compareOrder);
  };
  return {
    nodeOf,
    events: rowsOf(data.events, nodeOf.events),
    hles: split ? split.rows.filter((row) => g.hasNode(row.node) && !nodeHidden(row.node))
      : rowsOf(data.hles, nodeOf.hles),
  };
}

// unfiltered = every actor of the active graph, ignoring the filters (export)
function actorRows(unfiltered = false) {
  const hidden = unfiltered ? () => false : nodeHidden;
  const typeHidden = unfiltered ? () => false : (t) => state.hiddenTypes.has(t);
  const g = state.graph;
  const rows = [];
  let total = 0;
  if (!g) return { rows, total };
  const analysed = !caseState.info || caseState.info.stage !== "imported";   // "-" before detection
  g.forEachNode((id, a) => {
    const rels = ACTOR_RELS[a.nodeLabel];
    if (!rels) return;
    total += 1;
    if (hidden(id)) return;
    const seen = new Set();
    let anomaly = 0, unrecognized = 0;
    g.forEachOutEdge(id, (e, ea, s, t, sa, ta) => {
      if (!rels.has(ea.relType) || typeHidden(ea.relType) || !ta.isEvent || hidden(t) || seen.has(t)) return;
      seen.add(t);
      if (ta.props.sigmadft_type === "unrecognized") unrecognized += 1;
      else if (ta.detected) anomaly += 1;
    });
    const row = {
      node: id, kind: a.nodeLabel, actor: String(fullCaption(a.labels, a.props)),
      "anomaly activity": analysed ? anomaly : "-",
      "unrecognized activity": analysed ? unrecognized : "-",
      "total activities": seen.size,
    };
    if (profileShown()) Object.assign(row, profileColumns(actorProfile(id, hidden, typeHidden)));
    rows.push(row);
  });
  const n = (v) => (typeof v === "number" ? v : 0);
  rows.sort((x, y) => n(y["anomaly activity"]) - n(x["anomaly activity"])
    || y["total activities"] - x["total activities"] || x.actor.localeCompare(y.actor));
  return { rows, total };
}

// Export of the Actors tab, made in the browser: every actor of the active graph
// (the whole case, or the query result), not only the filtered ones, like the
// other tabs' "Export all". JSON = {"0": {...}, ...} as the SigmaDFT output; CSV
// with a header row. actor = raw value, actor_type = IPAddress | User.
const ACTOR_EXPORT_FIELDS = ["actor", "actor_type", ...ACTOR_FIELDS.slice(1)];

function exportActors(format) {
  if (!state.graph || !state.db) return;
  const fields = [...ACTOR_EXPORT_FIELDS, ...(profileShown() ? PROFILE_FIELDS : [])];
  const rows = actorRows(true).rows.map((r) => {
    const out = {};
    for (const f of fields) out[f] = f === "actor_type" ? r.kind : r[f];
    return out;
  });
  downloadTable(profileShown() ? "actor_profiles" : "actors", format, fields, rows, "actors");
}

// ---------------------------------------------------------------------------
// Actor profile (Analysis, step 6): what an IP address or a user did, from the shown
// graph: activity span, event types, highest rule level, targets (users reached by
// RUN_AS / RELATED_TO from its events), linked actors (other IPs / users of the same
// events, e.g. the IP and the account of one SSH login), pages, user agents, services,
// log files and high-level events. Shown as extra columns of the Actors tab and as a
// block of the inspector, once "Show actor profiles" is clicked for the open case.
// ---------------------------------------------------------------------------
const PROFILE_FIELDS = ["first seen", "last seen", "active span", "highest level", "top event types", "targets",
                        "linked actors", "pages", "user agents", "high-level events"];
const PROFILE_NUM = new Set(["pages", "user agents", "high-level events"]);

function profileShown() { return Boolean(state.db) && state.profile.tabDb === state.db; }

// Highest rule level among the rules that matched an event / HLE ("" = none)
function ruleLevel(p) {
  let cand = p.sigmadft_type_candidate ?? p.type_candidate;
  if (typeof cand === "string") { try { cand = JSON.parse(cand); } catch (_) { cand = null; } }
  if (!cand || typeof cand !== "object") return "";
  let best = "";
  for (const c of Object.values(cand)) {
    const l = c && c.level;
    if (l in LEVEL_RANK && (!best || LEVEL_RANK[l] > LEVEL_RANK[best])) best = l;
  }
  return best;
}

const actorName = (a) => `${a.nodeLabel === "IPAddress" ? "IP" : "User"}: ${fullCaption(a.labels, a.props)}`;

function actorProfile(id, hidden = nodeHidden, typeHidden = (t) => state.hiddenTypes.has(t)) {
  const g = state.graph, a = g.getNodeAttributes(id), rels = ACTOR_RELS[a.nodeLabel];
  const events = new Set();
  g.forEachOutEdge(id, (e, ea, s, t, sa, ta) => {
    if (rels.has(ea.relType) && !typeHidden(ea.relType) && ta.isEvent && !hidden(t)) events.add(t);
  });
  const prof = { events: events.size, anomaly: 0, unrecognized: 0, first: Infinity, last: -Infinity, level: "",
    types: new Map(), targets: new Map(), linked: new Map(), pages: new Map(), userAgents: new Map(),
    services: new Map(), logFiles: new Map(), hles: new Set() };
  const bump = (m, k) => m.set(k, (m.get(k) || 0) + 1);
  for (const ev of events) {
    const ea = g.getNodeAttributes(ev), p = ea.props;
    if (Number.isFinite(ea.tMin)) { prof.first = Math.min(prof.first, ea.tMin); prof.last = Math.max(prof.last, ea.tMin); }
    if (p.sigmadft_type === "unrecognized") prof.unrecognized += 1;
    else if (ea.detected) prof.anomaly += 1;
    if (p.sigmadft_type && p.sigmadft_type !== "-") bump(prof.types, p.sigmadft_type);
    const l = ruleLevel(p);
    if (l && (!prof.level || LEVEL_RANK[l] > LEVEL_RANK[prof.level])) prof.level = l;
    const seen = new Set();
    g.forEachEdge(ev, (e, xa, s, t) => {
      const o = s === ev ? t : s;
      if (o === id || typeHidden(xa.relType) || hidden(o) || seen.has(`${o}|${xa.relType}`)) return;
      seen.add(`${o}|${xa.relType}`);
      const oa = g.getNodeAttributes(o);
      const name = String(fullCaption(oa.labels, oa.props));
      if (t === ev && ACTOR_RELS[oa.nodeLabel] && ACTOR_RELS[oa.nodeLabel].has(xa.relType)) bump(prof.linked, actorName(oa));
      else if (oa.nodeLabel === "User" && (xa.relType === "RUN_AS" || xa.relType === "RELATED_TO")) bump(prof.targets, name);
      else if (oa.nodeLabel === "Page") bump(prof.pages, name);
      else if (oa.nodeLabel === "HighLevelEvent") prof.hles.add(o);
    });
    // user agent, service and log file are Event properties (timeline2graphdft makes no
    // UserAgent/Service/LogFile nodes since 2026-12-08; older cases have both)
    if (p.user_agent) bump(prof.userAgents, String(p.user_agent));
    if (p.service) bump(prof.services, String(p.service));
    if (p.log_file || p.display_name) bump(prof.logFiles, String(p.log_file || p.display_name));
  }
  return prof;
}

// Entries of a count map, most first (ties alphabetical)
const ranked = (m) => [...m.entries()].sort((x, y) => y[1] - x[1] || String(x[0]).localeCompare(String(y[0])));

function profileColumns(prof) {
  const timed = Number.isFinite(prof.first);
  return {
    "first seen": timed ? inputValue(prof.first) : "",
    "last seen": timed ? inputValue(prof.last) : "",
    "active span": timed ? formatDuration(prof.last - prof.first) : "",
    "highest level": prof.level,
    "top event types": ranked(prof.types).slice(0, 3).map(([k, n]) => `${k} (${n})`).join("; "),
    targets: ranked(prof.targets).map(([k]) => k).join(", "),
    "linked actors": ranked(prof.linked).map(([k]) => k).join(", "),
    pages: prof.pages.size,
    "user agents": prof.userAgents.size,
    "high-level events": prof.hles.size,
  };
}

// Inspector block of an IP address or a user
function profileSummary(id) {
  if (!profileShown() || !ACTOR_RELS[state.graph.getNodeAttribute(id, "nodeLabel")]) return [];
  const prof = actorProfile(id);
  const timed = Number.isFinite(prof.first);
  const parts = [el("p", "kind", "Actor profile"), facts([
    ["Active", timed ? `${formatDuration(prof.last - prof.first)} (${inputValue(prof.first)} to ${inputValue(prof.last)} UTC)` : "-"],
    ["Events", `${prof.events} (${prof.anomaly} anomaly, ${prof.unrecognized} unrecognized)`],
    ["Highest level", prof.level || "-"],
  ])];
  const list = (title, m, limit = 8) => {
    if (!m.size) return;
    const block = el("div", "block");
    const ul = el("ul", "profile-list");
    const rows = ranked(m);
    for (const [k, n] of rows.slice(0, limit)) {
      const li = el("li");
      const name = el("span", "", k);
      name.title = k;
      li.append(name, el("span", "", String(n)));
      ul.append(li);
    }
    if (rows.length > limit) ul.append(el("li", "", `… ${rows.length - limit} more`));
    block.append(el("h3", null, `${title} (${rows.length})`), ul);
    parts.push(block);
  };
  list("Event types", prof.types);
  list("Targets", prof.targets);
  list("Linked actors", prof.linked);
  list("Pages", prof.pages, 5);
  list("User agents", prof.userAgents, 5);
  list("Services", prof.services, 5);
  list("Log files", prof.logFiles, 5);
  return parts;
}

function showActorProfiles() {
  if (!state.graph) return;
  state.profile.tabDb = state.db;
  setAnalysisOpen(false);
  if (timeline.mode !== "actors") setTimelineMode("actors");
  if (!timelineOpen()) toggleTimeline(true);
  renderDetails();   // profile block of a selected actor; also schedules the Timeline
}

function renderProfileStep() {
  const shown = profileShown();
  $("step-profile").classList.toggle("done", shown);
  $("btn-profile").disabled = !state.graph;
  $("btn-profile").textContent = shown ? "Open actor profiles" : "Show actor profiles";
  $("profile-status").textContent = shown
    ? "Profile columns in the Actors tab of the Timeline; select an IP address or a user for its profile."
    : "Not shown yet. What each IP address and user did: span, event types, targets, linked actors.";
}

// ---------------------------------------------------------------------------
// HLE per actor (Analysis, step 7): every SigmaDFT high-level event split by the
// actor of its events (IP via REQUEST / CONNECT, user via PERFORMED; an event with
// both goes to the IP or the user, by the option; no actor = its own part). The
// parts of one actor are chained by FOLLOWED_BY in time order, so each actor gets
// its own storyline. Shown as a view (parts + their events + actors), computed in
// the browser from the case graph; Neo4j and results/ are not changed.
// ---------------------------------------------------------------------------
const SPLIT_VIEW = "HLE per actor";
const SPLIT_EXPORT_FIELDS = ["id", "parent_hle_id", "actor", "actor_type", "date_time_min", "date_time_max", "type",
                             "category", "description", "count", "first_event_id", "last_event_id"];

function computeSplit() {
  const d = state.fullData, key = state.split.key;
  const byId = new Map(d.nodes.map((n) => [n.id, n]));
  const contains = new Map(), actorsOf = new Map();
  for (const e of d.edges) {
    const s = byId.get(e.source), t = byId.get(e.target);
    if (!s || !t) continue;
    const label = primaryLabel(s.labels);
    if (e.type === "CONTAINS" && label === "HighLevelEvent") {
      if (!contains.has(e.source)) contains.set(e.source, []);
      contains.get(e.source).push(e.target);
    } else if (ACTOR_RELS[label] && ACTOR_RELS[label].has(e.type) && t.labels.includes("Event")) {
      if (!actorsOf.has(e.target)) actorsOf.set(e.target, { ip: [], user: [] });
      actorsOf.get(e.target)[label === "IPAddress" ? "ip" : "user"].push(e.source);
    }
  }
  const name = (id) => (id ? String(fullCaption(byId.get(id).labels, byId.get(id).props)) : "(no actor)");
  const actorOf = (ev) => {
    const x = actorsOf.get(ev) || { ip: [], user: [] };
    const order = key === "ip" ? [x.ip, x.user] : [x.user, x.ip];
    for (const list of order) if (list.length) return [...list].sort((p, q) => name(p).localeCompare(name(q)))[0];
    return null;
  };
  const evTime = (id) => parseTime(byId.get(id).props.timestamp ?? byId.get(id).props.datetime);
  const evId = (id) => Number(byId.get(id).props.event_id);
  const hles = d.nodes.filter((n) => n.labels.includes("HighLevelEvent"))
    .sort((x, y) => Number(x.props.seq ?? x.props.hle_id) - Number(y.props.seq ?? y.props.hle_id));
  const parts = [];
  let split = 0;
  for (const h of hles) {
    const groups = new Map();
    for (const ev of (contains.get(h.id) || []).sort((x, y) => evId(x) - evId(y))) {
      const actor = actorOf(ev);
      if (!groups.has(actor)) groups.set(actor, []);
      groups.get(actor).push(ev);
    }
    if (groups.size > 1) split += 1;
    const ordered = [...groups.entries()].sort((x, y) => evId(x[1][0]) - evId(y[1][0]));
    ordered.forEach(([actor, evs], i) => {
      const suffix = groups.size > 1 ? String.fromCharCode(97 + (i % 26)) + (i >= 26 ? Math.floor(i / 26) : "") : "";
      const times = evs.map((e) => byId.get(e).props.datetime).filter(Boolean).sort();
      const stamps = evs.map((e) => byId.get(e).props.timestamp).filter(Boolean).sort();
      const actorLabel = actor ? primaryLabel(byId.get(actor).labels) : "";
      parts.push({
        id: `split:${h.id}:${actor || "-"}`, parent: h, actor, events: evs, t: Math.min(...evs.map(evTime)),
        props: {
          hle_id: `${h.props.hle_id}${suffix}`, parent_hle_id: h.props.hle_id,
          actor: name(actor), actor_type: actorLabel || "-",
          type: h.props.type, category: h.props.category, description: h.props.description,
          type_candidate: h.props.type_candidate, count: evs.length,
          first_event_id: evId(evs[0]), last_event_id: evId(evs[evs.length - 1]),
          date_time_min: times[0], date_time_max: times[times.length - 1],
          timestamp_min: stamps[0], timestamp_max: stamps[stamps.length - 1],
          actor_count: actor ? 1 : 0,
          actor_details: actor ? JSON.stringify([{ kind: actorLabel === "IPAddress" ? "ip" : "user", value: name(actor),
            event_count: evs.length, first_seen: times[0], last_seen: times[times.length - 1] }]) : "[]",
        },
      });
    });
  }
  const chains = new Map();
  for (const p of parts) { if (!chains.has(p.actor)) chains.set(p.actor, []); chains.get(p.actor).push(p); }
  chains.forEach((list) => list.sort((x, y) => x.t - y.t || Number(x.props.parent_hle_id) - Number(y.props.parent_hle_id)));
  return { parts, chains, hles: hles.length, split, key, byId };
}

function showSplit() {
  if (!state.fullData) return;
  const res = computeSplit();
  state.split.result = { db: state.db, hles: res.hles, parts: res.parts.length, split: res.split, chains: res.chains.size,
                         key: res.key, rows: res.parts.map((p) => ({ id: p.props.hle_id, node: p.id, ...p.props })) };
  const nodes = [], edges = [], inView = new Set();
  const add = (n) => { if (!inView.has(n.id)) { inView.add(n.id); nodes.push(n); } };
  for (const p of res.parts) {
    add({ id: p.id, labels: ["HighLevelEvent"], props: p.props });
    for (const ev of p.events) {
      add(res.byId.get(ev));
      edges.push({ id: `${p.id}>${ev}`, type: "CONTAINS", source: p.id, target: ev, props: {} });
    }
    if (p.actor) add(res.byId.get(p.actor));
  }
  for (const e of state.fullData.edges) {
    const s = res.byId.get(e.source);
    if (s && ACTOR_RELS[primaryLabel(s.labels)] && ACTOR_RELS[primaryLabel(s.labels)].has(e.type)
        && inView.has(e.source) && inView.has(e.target)) edges.push(e);
  }
  res.chains.forEach((list) => list.forEach((p, i) => {
    if (i) edges.push({ id: `${list[i - 1].id}~${p.id}`, type: "FOLLOWED_BY", source: list[i - 1].id, target: p.id,
                        props: { actor: p.props.actor } });
  }));
  state.view = "query";
  state.viewName = SPLIT_VIEW;
  setAnalysisOpen(false);
  buildGraph({ nodes, edges });
  const r = state.split.result;
  const text = `${SPLIT_VIEW}: ${r.hles} high-level events → ${r.parts} per actor (${r.split} split), ${r.chains} actor chains`;
  $("view-banner-text").textContent = text;
  $("view-banner").hidden = false;
  setStatus(`${text} (${r.key === "ip" ? "IP first" : "user first"})`);
}

function exportSplit(format) {
  const r = state.split.result;
  if (!r || !state.db) return;
  const rows = r.rows.map((p) => Object.fromEntries(SPLIT_EXPORT_FIELDS.map((f) => [f, p[f]])));
  downloadTable("hle_per_actor", format, SPLIT_EXPORT_FIELDS, rows, "per-actor high-level events", false);
}

function renderSplitStep() {
  const sp = state.split;
  const r = sp.result && sp.result.db === state.db ? sp.result : null;
  const info = caseState.info;
  const reconstructed = Boolean(info && info.stage === "reconstructed");
  document.querySelectorAll("#split-key button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.key === sp.key)));
  $("step-split").classList.toggle("locked", !reconstructed);
  $("step-split").classList.toggle("done", Boolean(r && reconstructed));
  const stale = state.fullStale === state.db;   // new HLEs not in the loaded graph yet
  $("btn-split").disabled = !reconstructed || !state.fullData || caseState.busy || stale;
  $("btn-split-json").disabled = $("btn-split-csv").disabled = !r;
  $("split-status").textContent = !reconstructed ? "Needs event reconstruction first (step 2)."
    : stale ? "Back to full graph first: it loads the new high-level events with their events."
    : r ? `${r.hles} high-level events → ${r.parts} per actor (${r.split} split), ${r.chains} actor chains (${r.key === "ip" ? "IP first" : "user first"}).`
    : "Not run yet. Splits each high-level event by the actor of its events, one chain per actor.";
}

function bindProfileSplit() {
  $("btn-profile").addEventListener("click", showActorProfiles);
  $("btn-split").addEventListener("click", showSplit);
  $("btn-split-json").addEventListener("click", () => exportSplit("json"));
  $("btn-split-csv").addEventListener("click", () => exportSplit("csv"));
  document.querySelectorAll("#split-key button").forEach((b) => b.addEventListener("click", () => {
    state.split.key = b.dataset.key;
    renderSplitStep();
  }));
}


// Download rows made in the browser: JSON = {"0": {...}, ...} as the SigmaDFT output,
// CSV with a header row. File <what>_[query_|hle_chain_]<case>.<format>
function downloadTable(what, format, fields, rows, noun, viewPrefix = true) {
  let text;
  if (format === "json") {
    text = JSON.stringify(Object.fromEntries(rows.map((r, i) => [String(i), r])), null, 4);
  } else {
    const cell = (v) => { const s = String(v); return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    text = [fields, ...rows.map((r) => fields.map((f) => r[f]))]
      .map((line) => line.map(cell).join(",")).join("\r\n") + "\r\n";
  }
  const name = state.db.startsWith(state.dbPrefix) ? state.db.slice(state.dbPrefix.length) : state.db;
  const prefix = !viewPrefix || state.view !== "query" ? "" : state.viewName === "High-level event chain" ? "hle_chain_"
    : state.viewName === PATH_VIEW ? "path_" : state.viewName === SPLIT_VIEW ? "split_" : "query_";
  const file = `${what}_${prefix}${name}.${format}`;
  saveFile(file, text, format === "json" ? "application/json" : "text/csv");
  setStatus(`Exported ${file} (${rows.length} ${noun})`);
}

function saveFile(file, text, type) {
  saveBlob(file, new Blob([text], { type: `${type};charset=utf-8` }));
}

// ---------------------------------------------------------------------------
// Export graph (status bar): GraphML of the shown graph (after every filter, in any
// view) or of the whole case (all nodes and relationships loaded from Neo4j), made
// in the browser (graphml.js). Node data = Neo4j id, labels, every property, plus,
// when chosen, the layout and analysis attributes the browser holds: position,
// size, color, anomaly, community, centrality, and whether the node is shown.
// File graph_<case>.graphml.
// ---------------------------------------------------------------------------
// Names used by the export itself; a Neo4j property with one of these names is
// written as neo4j_<name>
const GRAPHML_RESERVED = new Set(["label", "labels", "node_type", "shown", "x", "y", "size", "color", "r", "g", "b",
  "anomaly", "detected", "community", "degree", "degree_norm", "betweenness", "betweenness_norm", "pagerank",
  "closeness", "closeness_norm"]);

function colorRgb(color) {
  const s = String(color || "");
  if (s.startsWith("#")) {
    const n = parseInt(s.slice(1), 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  const m = s.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/);
  return m ? m.slice(1, 4).map(Number) : null;
}

function graphShownCounts() {
  const g = state.graph;
  let nodes = 0, edges = 0;
  if (!g) return { nodes, edges };
  g.forEachNode((id) => { if (!nodeHidden(id)) nodes++; });
  g.forEachEdge((id, a, s, t) => { if (!state.hiddenTypes.has(a.relType) && !nodeHidden(s) && !nodeHidden(t)) edges++; });
  return { nodes, edges };
}

function edgeShown(id) {
  const g = state.graph;
  return g.hasEdge(id) && !state.hiddenTypes.has(g.getEdgeAttribute(id, "relType"))
    && !nodeHidden(g.source(id)) && !nodeHidden(g.target(id));
}

function graphmlProps(props, data) {
  for (const [k, v] of Object.entries(props || {})) data[GRAPHML_RESERVED.has(k) ? `neo4j_${k}` : k] = v;
  return data;
}

// Time from which a node exists (GEXF start): Event = its timestamp, HLE = its first
// event; entities get the earliest exported event they are linked to
function nodeStart(labels, props) {
  if (!props) return NaN;
  if (labels.includes("Event")) return parseTime(props.timestamp ?? props.datetime);
  if (labels.includes("HighLevelEvent")) return parseTime(props.timestamp_min ?? props.date_time_min);
  return NaN;
}

function exportGraph(scope, analysis, format = "graphml") {
  const g = state.graph;
  if (!g || !state.db) return;
  const whole = scope === "case" && state.fullData;
  const communityNo = new Map(state.communities.map((c, i) => [c.id, i + 1]));
  const cent = state.centrality.result;
  const nodeData = (id, labels, props) => {
    const data = {
      label: fullCaption(labels, props || {}),
      labels: labels.map((l) => `:${l}`).join(""),   // as apoc.export.graphml
      node_type: primaryLabel(labels),
    };
    graphmlProps(props, data);
    if (!analysis) return data;
    const inGraph = g.hasNode(id);
    if (whole) data.shown = inGraph && !nodeHidden(id);
    if (!inGraph) return data;
    const a = g.getNodeAttributes(id);
    const rgb = colorRgb(nodeColor(a));
    Object.assign(data, { x: a.x, y: a.y, size: a.size });
    if (rgb) Object.assign(data, { color: `#${rgb.map((c) => c.toString(16).padStart(2, "0")).join("")}`, r: rgb[0], g: rgb[1], b: rgb[2] });
    data.anomaly = !!a.anomaly;
    data.detected = !!a.detected;
    if (state.communityRun && a.communityRun === state.communityRun) data.community = communityNo.get(a.community);
    const c = cent && cent.values.get(id);
    if (c) Object.assign(data, c);
    return data;
  };
  const edgeData = (id, type, props) => {
    const data = graphmlProps(props, { label: type });
    if (analysis && whole) data.shown = edgeShown(id);
    return data;
  };
  const nodes = [], edges = [];
  if (whole) {
    for (const n of state.fullData.nodes) nodes.push({ id: n.id, labels: n.labels, props: n.props, data: nodeData(n.id, n.labels, n.props) });
    const ids = new Set(nodes.map((n) => n.id));
    for (const e of state.fullData.edges) {
      if (ids.has(e.source) && ids.has(e.target)) edges.push({ id: e.id, source: e.source, target: e.target, data: edgeData(e.id, e.type, e.props) });
    }
  } else {
    g.forEachNode((id, a) => { if (!nodeHidden(id)) nodes.push({ id, labels: a.labels, props: a.props, data: nodeData(id, a.labels, a.props) }); });
    g.forEachEdge((id, a, s, t) => {
      if (edgeShown(id)) edges.push({ id, source: s, target: t, data: edgeData(id, a.relType, a.props) });
    });
  }
  const name = state.db.startsWith(state.dbPrefix) ? state.db.slice(state.dbPrefix.length) : state.db;
  const graph = {
    case: name, database: state.db, scope: whole ? "whole case" : "shown graph",
    view: state.view === "query" ? state.viewName || "Query result" : "Full graph",
    exported_at: new Date().toISOString(), nodes: nodes.length, relationships: edges.length,
  };
  if (analysis) {
    const ci = state.communityInfo;
    Object.assign(graph, {
      layout: state.layoutAlgo, color_mode: state.colorMode,
      time_range: state.time.range ? `${new Date(state.time.range.from).toISOString()}/${new Date(state.time.range.to).toISOString()}` : null,
      keywords: state.keywords.length ? state.keywords.join(" ") : null,
      hidden_labels: state.hiddenLabels.size ? [...state.hiddenLabels].join(" ") : null,
      hidden_relationships: state.hiddenTypes.size ? [...state.hiddenTypes].join(" ") : null,
    });
    if (state.communityRun && ci && !ci.error) {
      Object.assign(graph, { community_algorithm: COMMUNITY_ALGOS[ci.algo], community_count: ci.count, community_modularity: ci.modularity });
    }
    if (cent) graph.centrality = cent.exact ? "exact" : `approx. (${cent.samples} sampled sources)`;
  }
  let text;
  if (format === "gexf") {
    // Start times: events and HLEs from their own time, entities from their earliest
    // linked event, relationships from the later of their two ends
    const start = new Map(nodes.map((n) => [n.id, nodeStart(n.labels, n.props)]));
    const isEvent = new Set(nodes.filter((n) => n.labels.includes("Event")).map((n) => n.id));
    const timed = new Set([...start].filter(([, t]) => Number.isFinite(t)).map(([id]) => id));
    for (const e of edges) {
      for (const [a, b] of [[e.source, e.target], [e.target, e.source]]) {
        const tb = start.get(b);
        if (!isEvent.has(b) || timed.has(a) || !Number.isFinite(tb)) continue;
        const ta = start.get(a);
        if (!(ta <= tb)) start.set(a, tb);
      }
    }
    const iso = (t) => (Number.isFinite(t) ? new Date(t).toISOString().replace(/\.000Z$/, "Z") : null);
    const VIZ = ["label", "x", "y", "size", "color", "r", "g", "b"];
    const gNodes = nodes.map((n) => {
      const data = { ...n.data };
      const viz = { x: data.x, y: data.y, size: data.size, r: data.r, g: data.g, b: data.b };
      VIZ.forEach((k) => delete data[k]);
      return { id: n.id, label: n.data.label, data, viz, start: iso(start.get(n.id)) };
    });
    const gEdges = edges.map((e) => {
      const data = { ...e.data };
      delete data.label;
      const ts = [start.get(e.source), start.get(e.target)].filter(Number.isFinite);
      return { id: e.id, source: e.source, target: e.target, label: e.data.label, data, start: ts.length ? iso(Math.max(...ts)) : null };
    });
    const description = Object.entries(graph).filter(([, v]) => v !== null && v !== undefined)
      .map(([k, v]) => `${k}: ${v}`).join("; ");
    text = GEXF.write({ nodes: gNodes, edges: gEdges, meta: { creator: "SigmaDFT", keywords: `${name} ${graph.view}`, description } });
  } else {
    text = GraphML.write({ nodes, edges, graph });
  }
  const file = `graph_${name}.${format}`;
  saveFile(file, text, format === "gexf" ? "application/gexf+xml" : "application/graphml+xml");
  setStatus(`Exported ${file} (${nodes.length.toLocaleString()} nodes, ${edges.length.toLocaleString()} relationships)`);
}

// ---------------------------------------------------------------------------
// Export picture (PNG / SVG, graphimage.js): the graph redrawn from sigma's display
// data (positions after the camera, rendered sizes, colors and labels after the
// reducers), so the picture matches the screen without reading the WebGL buffer.
// mode "view" = the current view as on screen (zoom, rotation, highlight);
// "fit" = every shown node, fitted to the graph area as the Fit button does.
// ---------------------------------------------------------------------------
const IMAGE_FONT = '"Atkinson Hyperlegible Next", system-ui, sans-serif';
const IMAGE_PAD = 40;

// Legend of the picture: what the node colors mean in the current color mode,
// counted on the nodes in the picture
function imageLegend(order) {
  const css = getComputedStyle(document.documentElement);
  const tok = (name) => css.getPropertyValue(name).trim();
  const panel = { fill: tok("--raised") || "#fff", line: tok("--line") || "#ccc", ink: tok("--ink") || "#000", soft: tok("--ink-soft") || "#555" };
  const g = state.graph;
  const items = [];
  let dimmed = 0;
  const focus = focusNode();
  const live = order.filter((n) => {
    if (focus && n.id !== focus && !state.neighbors.has(n.id)) { dimmed++; return false; }
    return true;
  });
  let title;
  if (state.colorMode === "anomaly") {
    title = "Anomaly";
    const yes = live.filter((n) => g.getNodeAttribute(n.id, "anomaly")).length;
    items.push({ color: T.palette[7], text: "Anomaly", count: yes }, { color: T.other, text: "Not anomaly", count: live.length - yes });
  } else if (state.colorMode === "community") {
    const ci = state.communityInfo;
    title = ci && !ci.error ? `Communities (${COMMUNITY_ALGOS[ci.algo]})` : "Communities";
    const counts = new Map();
    let other = 0, outside = 0;
    for (const n of live) {
      const a = g.getNodeAttributes(n.id);
      if (a.communityRun !== state.communityRun) { outside++; continue; }
      if (state.communityColor.has(a.community)) counts.set(a.community, (counts.get(a.community) || 0) + 1);
      else other++;
    }
    state.communities.slice(0, PALETTE_SIZE).forEach((c, i) => {
      if (!counts.get(c.id)) return;
      items.push({ color: T.palette[i], text: `C${i + 1} ${g.getNodeAttribute(c.hub, "label")}`, count: counts.get(c.id) });
    });
    if (other) items.push({ color: T.other, text: "Other communities", count: other });
    if (outside) items.push({ color: T.other, text: "Not in the last run", count: outside });
  } else {
    title = "Node label";
    const counts = new Map();
    let ring = 0, faded = 0;
    for (const n of live) {
      const a = g.getNodeAttributes(n.id);
      counts.set(a.nodeLabel, (counts.get(a.nodeLabel) || 0) + 1);
      if (a.isEvent && a.detected) ring++;
      if (a.isEvent && !a.detected) faded++;
    }
    const known = LABEL_ORDER.filter((l) => counts.has(l));
    const rest = [...counts.keys()].filter((l) => !LABEL_ORDER.includes(l)).sort();
    for (const l of [...known, ...rest]) items.push({ color: labelColor(l), text: l, count: counts.get(l) });
    if (ring) items.push({ color: T.other, ring: T.ring, text: "Ring: detected event", count: ring });
    if (faded) items.push({ color: mute(T.other), text: "Faded: event not detected", count: faded });
  }
  if (dimmed) items.push({ color: T.dimNode, text: "Not linked to the selection", count: dimmed });
  return { title, items, panel };
}

function imageScene(mode, { transparent = false, caption = true, legend = true } = {}) {
  const r = state.renderer, g = state.graph;
  const { width, height } = r.getDimensions();
  const nodes = [];
  g.forEachNode((id) => {
    const d = r.getNodeDisplayData(id);
    if (!d || d.hidden) return;
    const p = r.framedGraphToViewport(d);
    nodes.push({ id, d, x: p.x, y: p.y, r: mode === "fit" ? d.size : r.scaleSize(d.size) });
  });
  // Fit: same picture size, positions scaled into it (rotation kept), sizes at zoom 1,
  // left of the legend panel when there is one
  const legendData = legend && mode === "fit" ? imageLegend(nodes) : null;
  const room = legendData ? GraphImage.legendSize(legendData, IMAGE_FONT) : null;
  const usable = room ? width - room.w - room.margin : width;
  if (mode === "fit" && nodes.length) {
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    for (const n of nodes) { x0 = Math.min(x0, n.x); x1 = Math.max(x1, n.x); y0 = Math.min(y0, n.y); y1 = Math.max(y1, n.y); }
    const maxR = Math.max(...nodes.map((n) => n.r));
    const k = Math.min((usable - 2 * (IMAGE_PAD + maxR)) / Math.max(x1 - x0, 1e-9), (height - 2 * (IMAGE_PAD + maxR)) / Math.max(y1 - y0, 1e-9));
    const cx = (x0 + x1) / 2, cy = (y0 + y1) / 2;
    const scale = Number.isFinite(k) && k > 0 ? k : 1;
    for (const n of nodes) { n.x = usable / 2 + (n.x - cx) * scale; n.y = height / 2 + (n.y - cy) * scale; }
  }
  const visible = (n) => n.x + n.r >= 0 && n.x - n.r <= width && n.y + n.r >= 0 && n.y - n.r <= height;
  const shown = mode === "view" ? nodes.filter(visible) : nodes;
  const at = new Map(nodes.map((n) => [n.id, n]));
  // Labels: as sigma shows them now (view), or chosen again for the fitted picture
  // the way sigma does: forced labels, then the largest node per 100 px grid cell
  // from 7 px radius (Auto), all (Always), none (Off)
  let labelled;
  if (mode === "view") labelled = new Set(r.getNodeDisplayedLabels());
  else {
    labelled = new Set();
    const cells = new Set();
    const cands = [...nodes].sort((a, b) => b.r - a.r);
    for (const n of cands) {
      if (!n.d.label) continue;
      if (n.d.forceLabel) { labelled.add(n.id); continue; }
      if (state.labelMode !== "auto" || n.r < 7) continue;
      const cell = `${Math.floor(n.x / 100)},${Math.floor(n.y / 100)}`;
      if (cells.has(cell)) continue;
      cells.add(cell);
      labelled.add(n.id);
    }
  }
  const edges = [];
  g.forEachEdge((id, a, s, t) => {
    const d = r.getEdgeDisplayData(id);
    const ns = at.get(s), nt = at.get(t);
    if (!d || d.hidden || !ns || !nt) return;
    if (mode === "view" && !visible(ns) && !visible(nt)) {
      // keep an edge that crosses the picture between two nodes outside it
      const minX = Math.min(ns.x, nt.x), maxX = Math.max(ns.x, nt.x), minY = Math.min(ns.y, nt.y), maxY = Math.max(ns.y, nt.y);
      if (maxX < 0 || minX > width || maxY < 0 || minY > height) return;
    }
    const label = d.label && (d.forceLabel || (labelled.has(s) && labelled.has(t))) ? d.label : "";
    edges.push({
      x1: ns.x, y1: ns.y, x2: nt.x, y2: nt.y, r2: nt.r, color: d.color,
      thickness: Math.max(mode === "fit" ? d.size : r.scaleSize(d.size), 1), label, labelColor: T.edgeLabel, labelSize: 10,
    });
  });
  const order = [...shown].sort((a, b) => (a.d.zIndex || 0) - (b.d.zIndex || 0));
  const sceneNodes = order.map((n) => ({
    x: n.x, y: n.y, r: n.r, color: n.d.color,
    border: n.d.type === "border" ? { color: n.d.borderColor || T.ring, ratio: 0.18 } : null,
  }));
  const labels = [];
  for (const n of order) {
    if (!n.d.label) continue;
    if (n.d.highlighted) {
      labels.push({ text: n.d.label, x: n.x + n.r + 4, y: n.y, nx: n.x, ny: n.y, nr: n.r, size: 11, weight: 600,
        box: { fill: T.hoverFill, line: T.hoverLine, ink: T.hoverInk, ring: T.hoverRing } });
    } else if (labelled.has(n.id)) {
      labels.push({ text: n.d.label, x: n.x + n.r + 3, y: n.y + 11 / 3, color: T.label, size: 11 });
    }
  }
  const name = state.db.startsWith(state.dbPrefix) ? state.db.slice(state.dbPrefix.length) : state.db;
  const view = state.view === "query" ? state.viewName || "Query result" : "Full graph";
  const stamp = new Date().toISOString().slice(0, 16).replace("T", " ");
  return {
    width, height, font: IMAGE_FONT,
    background: transparent ? null : `rgb(${T.surface.join(",")})`,
    edges, nodes: sceneNodes, labels,
    caption: caption ? {
      text: `SigmaDFT · ${name} · ${view} · ${sceneNodes.length.toLocaleString()} nodes, ${edges.length.toLocaleString()} relationships · ${stamp} UTC`,
      color: T.edgeLabel, size: 10,
    } : null,
    legend: legendData || (legend ? imageLegend(order) : null),
    counts: { nodes: sceneNodes.length, edges: edges.length }, name,
  };
}

async function exportImage(format, mode, opts) {
  if (!state.renderer || !state.db) return;
  await document.fonts.ready;
  const scene = imageScene(mode, opts);
  const file = `graph_${scene.name}.${format}`;
  let blob;
  if (format === "png") blob = await GraphImage.png(scene, opts.scale);
  else if (format === "pdf") {
    blob = await GraphImage.pdf(scene, {
      title: `SigmaDFT graph: ${scene.name}`,
      subject: `${state.view === "query" ? state.viewName || "Query result" : "Full graph"}, ${scene.counts.nodes} nodes, ${scene.counts.edges} relationships`,
    });
  }
  else blob = new Blob([GraphImage.svg(scene)], { type: "image/svg+xml;charset=utf-8" });
  saveBlob(file, blob);
  const px = format === "png" ? `, ${Math.round(scene.width * opts.scale)}×${Math.round(scene.height * opts.scale)} px` : "";
  setStatus(`Exported ${file} (${scene.counts.nodes.toLocaleString()} nodes, ${scene.counts.edges.toLocaleString()} relationships${px})`);
}

function saveBlob(file, blob) {
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: file });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

const XG_FORMATS = {
  graphml: "graph_<case>.graphml for Gephi, Cytoscape, yEd, NetworkX, igraph or apoc.import.graphml",
  gexf: "graph_<case>.gexf for Gephi: colors, positions and sizes as drawn, event times for its timeline",
  png: "graph_<case>.png picture of the graph as drawn, for reports",
  svg: "graph_<case>.svg vector picture of the graph as drawn, for reports (scales without blur, editable)",
  pdf: "graph_<case>.pdf vector page of the graph as drawn, for reports and printing (text in Helvetica)",
};
const xg = { format: "graphml", scale: 2 };

function isImageFormat(f) { return f === "png" || f === "svg" || f === "pdf"; }

function renderExportGraph() {
  const image = isImageFormat(xg.format);
  document.querySelectorAll("#xg-format [data-format]").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.format === xg.format)));
  document.querySelectorAll("#xg-scale [data-scale]").forEach((b) => b.setAttribute("aria-checked", String(Number(b.dataset.scale) === xg.scale)));
  $("xg-format-sub").textContent = XG_FORMATS[xg.format];
  // Scope: data = shown graph | whole case; picture = current view | shown graph (fitted)
  $("xg-opt-view").hidden = !image;
  $("xg-opt-case").hidden = image;
  $("xg-shown-how").textContent = image ? "after every filter, fitted as Fit does" : "after every filter";
  if (image && $("xg-scope-case").checked) $("xg-scope-view").checked = true;
  if (!image && $("xg-scope-view").checked) $("xg-scope-shown").checked = true;
  $("xg-data-opts").hidden = image;
  $("xg-image-opts").hidden = !image;
  $("xg-scale-row").hidden = xg.format !== "png";
  const dims = state.renderer ? state.renderer.getDimensions() : null;
  $("xg-scale-px").textContent = dims ? `${Math.round(dims.width * xg.scale)} × ${Math.round(dims.height * xg.scale)} px` : "";
}

function openExportGraph() {
  if (!state.graph) return;
  const shown = graphShownCounts();
  const whole = state.fullData ? { nodes: state.fullData.nodes.length, edges: state.fullData.edges.length } : null;
  const fmt = (c) => `${c.nodes.toLocaleString()} nodes, ${c.edges.toLocaleString()} relationships`;
  $("xg-shown-count").textContent = fmt(shown);
  $("xg-case-count").textContent = whole ? fmt(whole) : "";
  $("xg-scope-case").disabled = !whole;
  if (!whole && $("xg-scope-case").checked) $("xg-scope-shown").checked = true;
  $("xg-view").textContent = state.view === "query" ? `in the view ${state.viewName || "Query result"}, ` : "";
  if (isImageFormat(xg.format) && !$("xg-scope-shown").checked) $("xg-scope-view").checked = true;
  renderExportGraph();
  $("export-graph-dialog").showModal();
}

function bindExportGraph() {
  const dlg = $("export-graph-dialog");
  const saved = localStorage.getItem("graph2web.graphFormat");
  if (saved in XG_FORMATS) xg.format = saved;
  try {
    const o = JSON.parse(localStorage.getItem("graph2web.imageOpts") || "{}");
    if ([1, 2, 3].includes(o.scale)) xg.scale = o.scale;
    if (typeof o.transparent === "boolean") $("xg-transparent").checked = o.transparent;
    if (typeof o.caption === "boolean") $("xg-caption").checked = o.caption;
    if (typeof o.legend === "boolean") $("xg-legend").checked = o.legend;
  } catch { /* ignore a broken stored value */ }
  $("btn-export-graph").addEventListener("click", openExportGraph);
  $("btn-xg-cancel").addEventListener("click", () => dlg.close());
  dlg.addEventListener("click", (e) => { if (e.target === dlg) dlg.close(); });
  document.querySelectorAll("#xg-format [data-format]").forEach((b) => b.addEventListener("click", () => {
    const wasImage = isImageFormat(xg.format);
    xg.format = b.dataset.format;
    // Default scope per kind: the picture as on screen, the data after the filters
    if (isImageFormat(xg.format) && !wasImage) $("xg-scope-view").checked = true;
    renderExportGraph();
  }));
  document.querySelectorAll("#xg-scale [data-scale]").forEach((b) => b.addEventListener("click", () => {
    xg.scale = Number(b.dataset.scale);
    renderExportGraph();
  }));
  $("export-graph-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const scope = document.querySelector('#export-graph-form input[name="xg-scope"]:checked').value;
    const format = xg.format;
    localStorage.setItem("graph2web.graphFormat", format);
    dlg.close();
    try {
      if (isImageFormat(format)) {
        const opts = { scale: xg.scale, transparent: $("xg-transparent").checked, caption: $("xg-caption").checked, legend: $("xg-legend").checked };
        localStorage.setItem("graph2web.imageOpts", JSON.stringify(opts));
        await exportImage(format, scope === "view" ? "view" : "fit", opts);
      } else exportGraph(scope === "case" ? "case" : "shown", $("xg-analysis").checked, format);
    } catch (err) { console.error(err); setStatus(`Export graph failed: ${err.message}`, true); }
  });
}

// ---------------------------------------------------------------------------
// Centrality tab (centrality.js): degree, betweenness, PageRank and harmonic
// closeness of the shown graph, read as undirected. Computed on demand (Run, first
// opening of the tab, or Size by), in the browser only; a filter change does not
// recompute (the tab says the result is out of date). "Actor network only" leaves out
// the relationships of time order, high-level events and log files.
// ---------------------------------------------------------------------------
const STRUCTURAL_RELS = new Set(["NEXT", "FOLLOWED_BY", "CONTAINS", "FROM_FILE"]);
const ENTITY_LABELS = new Set(["IPAddress", "User", "Page", "UserAgent", "Service"]);
const CENT_FIELDS = ["rank", "name", "label", "degree", "betweenness", "pagerank", "closeness"];
const CENT_HEAD = { name: "node" };
const CENT_NUM = new Set(["rank", "degree", "betweenness", "pagerank", "closeness"]);
const CENT_KEY = { degree: "degree", betweenness: "betweenness_norm", pagerank: "pagerank", closeness: "closeness_norm" };
const CENT_EXPORT_FIELDS = ["node", "node_type", "degree", "degree_norm", "betweenness", "betweenness_norm",
                            "pagerank", "closeness", "closeness_norm"];
const CENT_NOUN = { entities: "entities", events: "events", other: "other nodes" };

function centralityCategory(a) {
  return a.isEvent ? "events" : ENTITY_LABELS.has(a.nodeLabel) ? "entities" : "other";
}

// The graph the centrality reads: shown nodes, shown relationships, minus the
// structural relationship types when "Actor network only" is on
function centralitySubgraph() {
  const g = state.graph, sub = new graphology.MultiDirectedGraph();
  g.forEachNode((id) => { if (!nodeHidden(id)) sub.addNode(id); });
  g.forEachEdge((id, a, s, t) => {
    if (state.hiddenTypes.has(a.relType) || (state.centrality.actorOnly && STRUCTURAL_RELS.has(a.relType))) return;
    if (sub.hasNode(s) && sub.hasNode(t)) sub.addDirectedEdgeWithKey(id, s, t);
  });
  return sub;
}

// What the last run was computed on, to tell when the filters changed since
// (counted, not built: it runs on every render of the tab)
function centralitySignature() {
  const g = state.graph, c = state.centrality;
  let nodes = 0, edges = 0;
  g.forEachNode((id) => { if (!nodeHidden(id)) nodes++; });
  g.forEachEdge((id, a, s, t) => {
    if (state.hiddenTypes.has(a.relType) || (c.actorOnly && STRUCTURAL_RELS.has(a.relType))) return;
    if (!nodeHidden(s) && !nodeHidden(t)) edges++;
  });
  return `${nodes}|${edges}|${c.actorOnly}|${[...state.hiddenTypes].sort().join(",")}`;
}

function runCentrality() {
  const g = state.graph, c = state.centrality;
  if (!g || c.busy) return;
  c.busy = true;
  c.error = "";
  scheduleTimeline();
  if (!loader.loading) showLoader(null, "Centrality: computing…", null);
  nextPaint().then(() => {
    c.busy = false;
    if (state.graph !== g) return;
    const t0 = performance.now();
    const sub = centralitySubgraph();
    try {
      const res = GraphCentrality.compute(sub);
      res.ms = Math.round(performance.now() - t0);
      res.actorOnly = c.actorOnly;
      res.signature = centralitySignature();
      c.result = res;
    } catch (err) {
      console.error(err);
      c.error = `Centrality failed: ${err.message}`;
      if (!loader.loading) finishLoader("Centrality failed");
      setStatus(c.error, true);
      scheduleTimeline();
      return;
    }
    if (c.sizeBy !== "degree") { applySizes(); refresh(); }
    const r = c.result;
    if (!loader.loading) finishLoader(`Centrality: ${r.nodes.toLocaleString()} nodes`);
    setStatus(`Centrality: ${r.nodes.toLocaleString()} nodes, ${r.relationships.toLocaleString()} relationships, ${r.exact ? "exact" : `approx. (${r.samples} sampled sources)`}, ${r.ms} ms`);
    renderDetails();   // inspector values; also schedules the Timeline
  });
}

const centValue = (v, f) => (f === "degree" ? v.degree : f === "pagerank" ? v.pagerank.toFixed(5) : v[CENT_KEY[f]].toFixed(4));

// Rows of the tab: computed nodes still shown, of the chosen kind, ranked by the sort metric
function centralityRows() {
  const c = state.centrality, g = state.graph;
  const out = { rows: [], total: 0 };
  if (!g || !c.result) return out;
  const key = CENT_KEY[c.sort];
  c.result.values.forEach((v, id) => {
    if (!g.hasNode(id)) return;
    const a = g.getNodeAttributes(id);
    if (c.show !== "all" && centralityCategory(a) !== c.show) return;
    out.total += 1;
    if (nodeHidden(id)) return;
    out.rows.push({ node: id, v, name: String(fullCaption(a.labels, a.props)), label: a.nodeLabel });
  });
  out.rows.sort((x, y) => y.v[key] - x.v[key] || x.name.localeCompare(y.name));
  out.rows.forEach((r, i) => {
    r.rank = i + 1;
    for (const f of ["degree", "betweenness", "pagerank", "closeness"]) r[f] = centValue(r.v, f);
  });
  return out;
}

// Rank of a node among the computed nodes of its kind (inspector)
function centralityRank(id, key) {
  const g = state.graph, res = state.centrality.result;
  const cat = centralityCategory(g.getNodeAttributes(id));
  const mine = res.values.get(id)[key];
  let rank = 1, of = 0;
  res.values.forEach((v, other) => {
    if (!g.hasNode(other) || centralityCategory(g.getNodeAttributes(other)) !== cat) return;
    of += 1;
    if (v[key] > mine) rank += 1;
  });
  return { rank, of, noun: CENT_NOUN[cat] };
}

function centralitySummary(id) {
  const res = state.centrality.result;
  if (!res || !res.values.has(id)) return [];
  const v = res.values.get(id);
  const line = (f) => {
    const { rank, of, noun } = centralityRank(id, CENT_KEY[f]);
    return `${centValue(v, f)} (#${rank} of ${of.toLocaleString()} ${noun})`;
  };
  return [
    el("p", "kind", `Centrality${res.exact ? "" : " (approx.)"}${res.actorOnly ? ", actor network" : ""}`),
    facts([["Betweenness", line("betweenness")], ["PageRank", line("pagerank")], ["Closeness", line("closeness")], ["Degree", line("degree")]]),
  ];
}

// Export: every computed node (all kinds, ignoring the filters since the run), raw and
// normalized values, ranked by betweenness
function exportCentrality(format) {
  const res = state.centrality.result, g = state.graph;
  if (!res || !g || !state.db) return;
  const rows = [];
  res.values.forEach((v, id) => {
    if (!g.hasNode(id)) return;
    const a = g.getNodeAttributes(id);
    rows.push({ node: String(fullCaption(a.labels, a.props)), node_type: a.nodeLabel, ...v });
  });
  rows.sort((x, y) => y.betweenness_norm - x.betweenness_norm || x.node.localeCompare(y.node));
  downloadTable("centrality", format, CENT_EXPORT_FIELDS, rows, "nodes");
}

// The Centrality tab appears once "Show ranking" (Analysis, Centrality ranking) is
// clicked for the open case; another case hides it again
function centralityTabShown() { return Boolean(state.db) && state.centrality.tabDb === state.db; }

function showCentralityRanking() {
  if (!state.graph) return;
  const c = state.centrality;
  c.tabDb = state.db;
  setAnalysisOpen(false);
  if (timeline.mode !== "centrality") setTimelineMode("centrality");
  if (!timelineOpen()) toggleTimeline(true);
  // a fresh run when none exists (also started by the tab) or the shown graph changed
  if (c.result && !c.busy && c.result.signature !== centralitySignature()) runCentrality();
  scheduleTimeline();
}

// Analysis step 3: status of the last run, done mark, button
function renderCentralityStep() {
  const c = state.centrality, res = c.result;
  const shown = centralityTabShown();
  $("step-centrality").classList.toggle("done", Boolean(shown && res));
  $("btn-centrality").disabled = !state.graph || c.busy;
  $("btn-centrality").textContent = shown && res ? "Open ranking" : "Show ranking";
  $("centrality-status").textContent = c.busy ? "Computing…"
    : shown && res ? `${res.nodes.toLocaleString()} nodes, ${res.relationships.toLocaleString()} relationships, `
      + `${res.exact ? "exact" : "approx."}. Ranking in the Centrality tab of the Timeline.`
    : "Not run yet. Ranks the shown nodes by degree, betweenness, PageRank and closeness.";
}

// ---------------------------------------------------------------------------
// Attack path (Analysis, step 4; paths.js): every shortest path between a start and
// an end node in the shown graph, read as undirected, shown as a view of its own
// (banner + Back to full graph). Ends are picked from the selected node (Use selected
// in the step, or Path start / Path end in the inspector) and kept while the case is open.
// ---------------------------------------------------------------------------
const PATH_VIEW = "Attack path";

function pathState() {
  const p = state.path;
  if (p.db !== state.db) Object.assign(p, { db: state.db, start: null, end: null, result: null, error: "" });
  return p;
}

function caseDetected() {
  const info = caseState.info;
  return Boolean(info && (info.stage === "detected" || info.stage === "reconstructed"));
}

function setPathEnd(which, id = state.selected && state.selected.kind === "node" ? state.selected.id : null) {
  const p = pathState();
  if (!id || !state.graph || !state.graph.hasNode(id)) return;
  const a = state.graph.getNodeAttributes(id);
  p[which] = { id, name: String(fullCaption(a.labels, a.props)), label: a.nodeLabel };
  p.result = null;
  p.error = "";
  setStatus(`Attack path ${which}: ${p[which].name}`);
  renderPathStep();
}

function findAttackPath() {
  const p = pathState(), g = state.graph;
  p.error = "";
  p.result = null;
  if (!g || !p.start || !p.end) return;
  const missing = [p.start, p.end].find((n) => !g.hasNode(n.id) || nodeHidden(n.id));
  if (missing) {
    p.error = `${missing.name} is not shown in the graph (filters, or another view): show it, or Back to full graph.`;
    renderPathStep();
    return;
  }
  const anomalyOnly = p.anomalyOnly && caseDetected();
  const res = GraphPaths.shortest(g, p.start.id, p.end.id, {
    maxPaths: 50,
    allowNode: (id, a) => !nodeHidden(id)
      && (!anomalyOnly || !(a.isEvent || a.nodeLabel === "HighLevelEvent") || a.anomaly),
    allowEdge: (e, a) => !state.hiddenTypes.has(a.relType) && !(p.actorOnly && STRUCTURAL_RELS.has(a.relType)),
  });
  const how = [p.actorOnly ? "actor network" : "all relationships", anomalyOnly ? "anomaly events only" : ""].filter(Boolean).join(", ");
  if (!res) {
    p.error = `No path from ${p.start.name} to ${p.end.name} in the shown graph (${how}).`;
    setStatus(p.error, true);
    renderPathStep();
    return;
  }
  const ids = new Set(res.paths.flat());
  p.result = { length: res.length, count: res.count, listed: res.paths.length, nodes: ids.size, how,
               from: p.start.name, to: p.end.name };
  // The view is built from the active graph's own nodes and relationships
  const nodes = [...ids].map((id) => { const a = g.getNodeAttributes(id); return { id, labels: a.labels, props: a.props }; });
  const edges = res.edges.map((e) => {
    const a = g.getEdgeAttributes(e);
    return { id: e, type: a.relType, source: g.source(e), target: g.target(e), props: a.props };
  });
  state.view = "query";
  state.viewName = PATH_VIEW;
  setAnalysisOpen(false);
  buildGraph({ nodes, edges });
  const r = p.result;
  const text = `${PATH_VIEW}: ${r.from} → ${r.to}: ${r.count.toLocaleString()} shortest path${r.count === 1 ? "" : "s"} of `
    + `${r.length} step${r.length === 1 ? "" : "s"}${r.listed < r.count ? ` (first ${r.listed} shown)` : ""}, ${r.nodes} nodes`;
  $("view-banner-text").textContent = text;
  $("view-banner").hidden = false;
  setStatus(`${text} (${how})`);
  if (state.graph.hasNode(p.start.id)) selectNode(p.start.id, false);
}

function renderPathStep() {
  const p = pathState();
  const sel = state.selected && state.selected.kind === "node" && state.graph && state.graph.hasNode(state.selected.id)
    ? state.selected.id : null;
  for (const which of ["start", "end"]) {
    const out = $(`path-${which}-name`);
    const end = p[which];
    out.textContent = end ? end.name : "none: select a node, then Use selected";
    out.title = end ? `${end.label}: ${end.name}` : "";
    out.classList.toggle("empty", !end);
    $(`btn-path-${which}`).disabled = !sel;
  }
  $("opt-path-actor").checked = p.actorOnly;
  const detected = caseDetected();
  $("opt-path-anomaly").checked = p.anomalyOnly && detected;
  $("opt-path-anomaly").disabled = !detected;
  $("opt-path-anomaly").parentElement.title = detected
    ? "Events and high-level events inside the path must be anomalies (rule level low or higher)"
    : "Needs anomaly detection first (Analysis, step 1)";
  $("btn-path").disabled = !state.graph || !p.start || !p.end;
  $("btn-path-swap").disabled = !p.start && !p.end;
  $("step-path").classList.toggle("done", Boolean(p.result));
  const r = p.result;
  const status = $("path-status");
  status.classList.toggle("error", Boolean(p.error));
  status.textContent = p.error || (r
    ? `${r.count.toLocaleString()} shortest path${r.count === 1 ? "" : "s"} of ${r.length} step${r.length === 1 ? "" : "s"}, ${r.nodes} nodes (${r.how}).`
    : "Shortest paths between two nodes, e.g. an attacker IP and a user, over the shown graph.");
}

function bindPath() {
  $("btn-path-start").addEventListener("click", () => setPathEnd("start"));
  $("btn-path-end").addEventListener("click", () => setPathEnd("end"));
  $("btn-path-swap").addEventListener("click", () => {
    const p = pathState();
    [p.start, p.end] = [p.end, p.start];
    p.result = null;
    p.error = "";
    renderPathStep();
  });
  $("opt-path-actor").addEventListener("change", (e) => { pathState().actorOnly = e.target.checked; });
  $("opt-path-anomaly").addEventListener("change", (e) => { pathState().anomalyOnly = e.target.checked; });
  $("btn-path").addEventListener("click", findAttackPath);
}

// Inspector: pick the shown node as an end of the attack path
function pathPickButtons(id) {
  const p = pathState();
  const row = el("div", "path-pick");
  for (const which of ["start", "end"]) {
    const b = el("button", "", p[which] && p[which].id === id ? `Path ${which} ✓` : `Path ${which}`);
    b.type = "button";
    b.title = `Use this node as the ${which} of the attack path (Analysis, Attack path)`;
    b.addEventListener("click", () => { setPathEnd(which, id); renderDetails(); });
    row.append(b);
  }
  return row;
}

// ---------------------------------------------------------------------------
// Temporal analysis (Analysis, step 5; temporal.js): bursts (a time bin far busier
// than usual) and gaps (unusual silence) of the shown events. The time filter is
// ignored (a row click sets it), the other filters apply. Overall + per actor bursts,
// overall + per log file gaps. On demand; the Temporal tab is hidden until "Show
// bursts & gaps" is clicked for the open case.
// ---------------------------------------------------------------------------
const TEMP_FIELDS = ["kind", "scope", "start", "end", "duration", "events", "rate/min", "top actor", "note"];
const TEMP_NUM = new Set(["duration", "events", "rate/min"]);
const TEMP_EXPORT_FIELDS = ["kind", "scope_type", "scope", "start", "end", "duration_s", "events", "rate_per_min",
                            "top_actor", "note"];

function temporalTabShown() { return Boolean(state.db) && state.temporal.tabDb === state.db; }

function formatDuration(ms) {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`;
  const units = [["d", 86400000], ["h", 3600000], ["min", 60000], ["s", 1000]];
  const parts = [];
  let rest = ms;
  for (const [u, size] of units) {
    const n = Math.floor(rest / size);
    if (n || parts.length) parts.push(`${n} ${u}`);
    rest -= n * size;
    if (parts.length === 2) break;
  }
  return parts.filter((p) => !p.startsWith("0 ")).join(" ");
}

// Shown events (every filter but time), with their actors and log file
function temporalEvents() {
  const g = state.graph, t = state.temporal;
  const anomalyOnly = t.anomalyOnly && caseDetected();
  const hidden = (id) => state.keywordHidden.has(id) || state.hiddenLabels.has(g.getNodeAttribute(id, "nodeLabel"));
  const events = [], actorNode = new Map();
  g.forEachNode((id, a) => {
    if (!a.isEvent || hidden(id) || !Number.isFinite(a.tMin) || (anomalyOnly && !a.anomaly)) return;
    const actors = new Set();
    g.forEachInEdge(id, (e, ea, s, _t, sa) => {
      const rels = ACTOR_RELS[sa.nodeLabel];
      if (!rels || !rels.has(ea.relType) || state.hiddenTypes.has(ea.relType) || hidden(s)) return;
      const name = `${sa.nodeLabel === "IPAddress" ? "IP" : "User"}: ${fullCaption(sa.labels, sa.props)}`;
      actors.add(name);
      actorNode.set(name, s);
    });
    events.push({ id, t: a.tMin, actors: [...actors], logFile: a.props.log_file || a.props.display_name || "" });
  });
  return { events, actorNode, anomalyOnly };
}

function temporalSignature() {
  const t = state.temporal;
  const { events, anomalyOnly } = temporalEvents();
  return `${events.length}|${events.reduce((s, e) => s + e.actors.length, 0)}|${anomalyOnly}|${t.bin}|${t.minGap}`;
}

function runTemporal() {
  const g = state.graph, t = state.temporal;
  if (!g) return;
  t.error = "";
  const t0 = performance.now();
  try {
    const { events, actorNode, anomalyOnly } = temporalEvents();
    const res = GraphTemporal.analyse(events, { bin: t.bin === "auto" ? "auto" : Number(t.bin), minGap: Number(t.minGap) });
    res.ms = Math.round(performance.now() - t0);
    res.actorNode = actorNode;
    res.anomalyOnly = anomalyOnly;
    res.signature = temporalSignature();
    t.result = res;
    setStatus(`Temporal analysis: ${res.events.toLocaleString()} events, ${res.bursts.length} bursts, ${res.gaps.length} gaps, `
      + `bin ${formatDuration(res.bin)}${res.auto ? " (auto)" : ""}, ${res.ms} ms`);
  } catch (err) {
    console.error(err);
    t.error = `Temporal analysis failed: ${err.message}`;
    setStatus(t.error, true);
  }
  timeline.page = 0;
  renderTime();   // histogram marks; also schedules the Timeline
}

function showTemporalAnalysis() {
  if (!state.graph) return;
  const t = state.temporal;
  t.tabDb = state.db;
  setAnalysisOpen(false);
  if (!t.result || t.result.signature !== temporalSignature()) runTemporal();
  if (timeline.mode !== "temporal") setTimelineMode("temporal");
  if (!timelineOpen()) toggleTimeline(true);
  scheduleTimeline();
}

function temporalNote(r, res) {
  if (r.kind === "burst") {
    return `${r.bins} bin${r.bins === 1 ? "" : "s"} of ${formatDuration(res.bin)}; usual ${r.baseline} per bin, `
      + `burst above ${r.threshold.toFixed(1)}${r.scopeType === "actor" ? " (all events)" : ""}`;
  }
  const limit = `silence above ${formatDuration(r.limit)}`;
  return r.scopeType === "log"
    ? `${r.othersDuring.toLocaleString()} events in other logs meanwhile; ${limit}` : `no event in any log; ${limit}`;
}

function temporalRows() {
  const t = state.temporal, res = t.result;
  const out = { rows: [], total: 0 };
  if (!res || !state.graph) return out;
  const all = [...res.bursts, ...res.gaps].sort((x, y) => x.start - y.start || x.scope.localeCompare(y.scope));
  out.total = all.length;
  for (const r of all) {
    if (t.kind !== "all" && r.kind !== t.kind) continue;
    if (t.scope !== "all" && r.scopeType !== t.scope) continue;
    out.rows.push({
      item: r,
      node: r.scopeType === "actor" ? res.actorNode.get(r.scope) : undefined,
      kind: r.kind,
      scope: r.scopeType === "log" ? `Log: ${r.scope}` : r.scope,
      start: inputValue(r.start),
      end: inputValue(r.end),
      duration: formatDuration(r.end - r.start),
      events: r.kind === "burst" ? r.events : "-",
      "rate/min": r.kind === "burst" ? r.ratePerMin.toFixed(1) : "-",
      "top actor": r.kind === "burst" && r.scopeType === "overall" && r.topActor ? `${r.topActor} (${r.topActorEvents})` : "",
      note: temporalNote(r, res),
    });
  }
  return out;
}

// A row sets the time filter to its window (burst: its bins; gap: the two events
// around it) and selects the actor of an actor burst
function applyTemporalRow(row) {
  setTimeRange({ from: row.item.windowFrom, to: row.item.windowTo });
  if (row.node && state.graph.hasNode(row.node) && !nodeHidden(row.node)) selectNode(row.node, false);
  setStatus(`Time filter set to the ${row.kind} ${row.start} to ${row.end} UTC (${row.scope})`);
}

function exportTemporal(format) {
  const res = state.temporal.result;
  if (!res || !state.db) return;
  const rows = [...res.bursts, ...res.gaps].sort((x, y) => x.start - y.start || x.scope.localeCompare(y.scope)).map((r) => ({
    kind: r.kind, scope_type: r.scopeType, scope: r.scope, start: isoUTC(r.start), end: isoUTC(r.end),
    duration_s: (r.end - r.start) / 1000, events: r.events,
    rate_per_min: r.kind === "burst" ? Number(r.ratePerMin.toFixed(3)) : 0,
    top_actor: r.topActor || "", note: temporalNote(r, res),
  }));
  downloadTable("temporal", format, TEMP_EXPORT_FIELDS, rows, "bursts and gaps");
}

function renderTemporalBar() {
  const t = state.temporal, res = t.result;
  document.querySelectorAll("#temporal-kind button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.kind === t.kind)));
  $("temporal-scope").value = t.scope;
  $("temporal-bin").value = String(t.bin);
  $("temporal-mingap").value = String(t.minGap);
  const detected = caseDetected();
  $("opt-temporal-anomaly").checked = t.anomalyOnly && detected;
  $("opt-temporal-anomaly").disabled = !detected;
  $("btn-temporal-run").disabled = !state.graph;
  const meta = $("temporal-meta");
  const stale = res && res.signature !== temporalSignature();
  meta.classList.toggle("stale", Boolean(stale));
  meta.textContent = !res ? ""
    : `${res.events.toLocaleString()} events${res.anomalyOnly ? " (anomalies)" : ""} · bin ${formatDuration(res.bin)}${res.auto ? " (auto)" : ""} · `
      + `${res.bursts.length} bursts, ${res.gaps.length} gaps · ${res.ms.toLocaleString()} ms`
      + (stale ? " · the shown events changed: Run again" : "");
}

function renderTemporalStep() {
  const t = state.temporal, res = t.result;
  const shown = temporalTabShown();
  $("step-temporal").classList.toggle("done", Boolean(shown && res));
  $("btn-temporal").disabled = !state.graph;
  $("btn-temporal").textContent = shown && res ? "Open bursts & gaps" : "Show bursts & gaps";
  const count = (list, scope) => list.filter((r) => r.scopeType === scope).length;
  $("temporal-status").textContent = shown && res
    ? `${res.bursts.length} bursts (${count(res.bursts, "overall")} overall, ${count(res.bursts, "actor")} per actor), `
      + `${res.gaps.length} gaps (${count(res.gaps, "overall")} overall, ${count(res.gaps, "log")} per log file), bin ${formatDuration(res.bin)}.`
    : "Not run yet. Finds bursts (sudden rise of events) and gaps (unusual silence, e.g. a deleted log).";
}

function bindTemporal() {
  const t = state.temporal;
  $("btn-temporal").addEventListener("click", showTemporalAnalysis);
  document.querySelectorAll("#temporal-kind button").forEach((b) => b.addEventListener("click", () => {
    t.kind = b.dataset.kind;
    timeline.page = 0;
    scheduleTimeline();
  }));
  $("temporal-scope").addEventListener("change", (e) => { t.scope = e.target.value; timeline.page = 0; scheduleTimeline(); });
  $("temporal-bin").addEventListener("change", (e) => { t.bin = e.target.value === "auto" ? "auto" : Number(e.target.value); runTemporal(); });
  $("temporal-mingap").addEventListener("change", (e) => { t.minGap = Number(e.target.value); runTemporal(); });
  $("opt-temporal-anomaly").addEventListener("change", (e) => { t.anomalyOnly = e.target.checked; runTemporal(); });
  $("btn-temporal-run").addEventListener("click", runTemporal);
}

// Time histogram marks of the overall bursts (red tick on top) and gaps (hatched band)
function temporalMarks(d, span) {
  const res = state.temporal.result;
  if (!res || !temporalTabShown()) return [];
  const NS = "http://www.w3.org/2000/svg";
  const x = (ms) => ((Math.min(d.to, Math.max(d.from, ms)) - d.from) / span) * HIST_W;
  const out = [];
  const defs = document.createElementNS(NS, "defs");
  defs.innerHTML = '<pattern id="gap-hatch" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="4"/></pattern>';
  out.push(defs);
  const mark = (cls, r, y, h, text) => {
    if (r.windowTo < d.from || r.windowFrom > d.to) return;
    const rect = document.createElementNS(NS, "rect");
    rect.setAttribute("class", cls);
    rect.setAttribute("x", x(r.windowFrom));
    rect.setAttribute("width", Math.max(2, x(r.windowTo) - x(r.windowFrom)));
    rect.setAttribute("y", y);
    rect.setAttribute("height", h);
    const title = document.createElementNS(NS, "title");
    title.textContent = text;
    rect.append(title);
    out.push(rect);
  };
  for (const r of res.gaps) if (r.scopeType === "overall") {
    mark("gap-band", r, 0, HIST_H, `Gap: ${formatDuration(r.end - r.start)} without events, ${inputValue(r.start)} to ${inputValue(r.end)} UTC`);
  }
  for (const r of res.bursts) if (r.scopeType === "overall") {
    mark("burst-mark", r, 0, 3, `Burst: ${r.events} events, ${inputValue(r.start)} to ${inputValue(r.end)} UTC`);
  }
  return out;
}

function renderCentralityBar() {
  const c = state.centrality, res = c.result;
  document.querySelectorAll("#centrality-show button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.show === c.show)));
  $("opt-actor-network").checked = c.actorOnly;
  $("btn-centrality-run").disabled = !state.graph || c.busy;
  const meta = $("centrality-meta");
  const stale = res && res.signature !== centralitySignature();
  meta.classList.toggle("stale", Boolean(stale));
  meta.textContent = c.busy ? "Computing…" : !res ? ""
    : `${res.nodes.toLocaleString()} nodes, ${res.relationships.toLocaleString()} relationships · `
      + `${res.exact ? "exact" : `approx. (${res.samples} sampled sources)`} · ${res.ms.toLocaleString()} ms`
      + (stale ? " · the shown graph changed: Run again" : "");
}

// Graph node of a timeline row (actor rows carry it, event / HLE rows by id)
function rowNode(row) { return row.node ?? timeline.nodeOf.get(Number(row.id)); }

function tlText(v) {
  if (v === null || v === undefined) return "";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

function renderTimeline() {
  const data = timeline.db === state.db ? timeline.data : null;
  // High-level events exist only after event reconstruction: known from the case
  // stage right away (the drawer may be closed, rows not fetched yet), else from the rows
  const info = caseState.info;
  const hlesAvailable = info && info.stage ? info.stage === "reconstructed" : Boolean(data && data.hlesAvailable);
  const hlesKnown = Boolean(info && info.stage) || Boolean(data);
  if (hlesKnown && !hlesAvailable && timeline.mode === "hles") { setTimelineMode("events"); return; }
  const hleBtn = document.querySelector('#timeline-tabs [data-mode="hles"]');
  hleBtn.disabled = hlesKnown && !hlesAvailable;
  hleBtn.title = hleBtn.disabled ? "Needs event reconstruction first (Analysis, step 2)" : "High-level events shown in the graph";
  const shownTabs = { actors: actorsTabShown(), centrality: centralityTabShown(), temporal: temporalTabShown() };
  for (const [tab, shown] of Object.entries(shownTabs)) document.querySelector(`#timeline-tabs .tab-wrap[data-tab="${tab}"]`).hidden = !shown;
  if (timeline.mode in shownTabs && !shownTabs[timeline.mode]) { setTimelineMode("events"); return; }
  renderCentralityStep();
  renderPathStep();
  renderTemporalStep();
  renderProfileStep();
  renderSplitStep();
  renderTimelineExport();

  const mode = timeline.mode;
  const actorsMode = mode === "actors";
  const all = timelineRows();
  const actors = actorRows();
  const centMode = mode === "centrality";
  const cent = centralityRows();
  const tempMode = mode === "temporal";
  const temp = temporalRows();
  const rows = actorsMode ? actors.rows : centMode ? cent.rows : tempMode ? temp.rows : all[mode];
  timeline.rows = rows;
  timeline.nodeOf = actorsMode || centMode || tempMode ? new Map() : all.nodeOf[mode];
  // Tab counts come from the active graph (shown/total Event and HighLevelEvent
  // nodes), so they show before /api/timeline is fetched (the drawer is closed)
  const nodeCounts = { events: { shown: 0, total: 0 }, hles: { shown: 0, total: 0 } };
  if (state.graph) state.graph.forEachNode((id, a) => {
    const k = a.isEvent ? "events" : a.nodeLabel === "HighLevelEvent" ? "hles" : null;
    if (!k) return;
    nodeCounts[k].total += 1;
    if (!nodeHidden(id)) nodeCounts[k].shown += 1;
  });
  document.querySelectorAll("#timeline-tabs .tab-count").forEach((span) => {
    const k = span.dataset.count;
    if (k === "actors") {
      span.textContent = actors.total ? `${actors.rows.length.toLocaleString()}/${actors.total.toLocaleString()}` : "";
      return;
    }
    if (k === "temporal") {
      span.textContent = temp.total ? `${temp.rows.length.toLocaleString()}/${temp.total.toLocaleString()}` : "";
      return;
    }
    if (k === "centrality") {
      span.textContent = cent.total ? `${cent.rows.length.toLocaleString()}/${cent.total.toLocaleString()}` : "";
      return;
    }
    const c = nodeCounts[k];
    span.textContent = c.total ? `${c.shown.toLocaleString()}/${c.total.toLocaleString()}` : "";
  });
  const noun = mode === "hles" ? "high-level events" : actorsMode ? "IP addresses or users"
    : centMode ? CENT_NOUN[state.centrality.show] || "nodes" : tempMode ? "bursts or gaps" : "low-level events";
  $("centrality-bar").hidden = !centMode || !timelineOpen();
  $("temporal-bar").hidden = !tempMode || !timelineOpen();
  if (tempMode && timelineOpen()) renderTemporalBar();
  if (!timelineOpen()) return;
  // Rows of nodes new to the graph (another view, a reloaded case); not retried after an error
  if ((mode === "events" || mode === "hles") && !timeline.loading
    && !(timeline.error && timeline.key === timelineKey())) loadTimeline();
  const c = state.centrality;
  if (centMode) {
    renderCentralityBar();
    if (state.graph && !c.result && !c.busy && !c.error) runCentrality();   // first opening of the tab
  }

  // Actors and centrality come from the graph itself, so they do not wait for /api/timeline
  const hint = $("timeline-hint");
  const tlError = actorsMode ? "" : centMode ? c.error : tempMode ? state.temporal.error : timeline.error;
  hint.classList.toggle("error", Boolean(tlError));
  hint.textContent = !state.db ? "Open a case to see its timeline."
    : tlError ? tlError
    : centMode && !c.result ? "Computing centrality…"
    : tempMode && !state.temporal.result ? "Not computed yet: Run."
    : !data && !actorsMode && !centMode && !tempMode ? "Loading timeline…"
    : rows.length === 0 ? (tempMode ? "No bursts or gaps found with these options."
      : `No ${noun} shown in the graph${centMode ? " among the computed nodes" : ""}.`) : "";
  hint.hidden = !hint.textContent;

  const fields = actorsMode ? [...ACTOR_FIELDS, ...(profileShown() ? PROFILE_FIELDS : [])] : centMode ? CENT_FIELDS : tempMode ? TEMP_FIELDS : !data ? [] : mode === "hles" ? data.grouped_fields : data.fields;
  const sortKey = centMode ? `|${c.sort}` : "";   // the sort arrow is in the header
  if (fields.join() + sortKey !== timeline.fields.join() + (timeline.sortKey || "")) {
    timeline.fields = fields;
    timeline.sortKey = sortKey;
    const tr = el("tr");
    fields.forEach((f) => {
      const num = (actorsMode && (ACTOR_NUM.has(f) || PROFILE_NUM.has(f))) || (centMode && CENT_NUM.has(f)) || (tempMode && TEMP_NUM.has(f));
      const th = el("th", num ? "num" : "", centMode ? CENT_HEAD[f] || f : f);
      th.style.width = `${TL_WIDTHS[f] || 160}px`;
      if (centMode && f in CENT_KEY) {
        th.classList.add("sortable");
        th.dataset.sort = f;
        th.title = `Rank by ${f}`;
        th.setAttribute("aria-sort", c.sort === f ? "descending" : "none");
      }
      tr.append(th);
    });
    $("timeline-thead").replaceChildren(tr);
    $("timeline-table").style.width = `${fields.reduce((w, f) => w + (TL_WIDTHS[f] || 160), 0)}px`;
  }
  $("timeline-scroll").hidden = !rows.length;

  // At most TL_PAGE rows at once, with pages for the rest (a filter change keeps
  // the page when it still exists)
  const pages = Math.max(1, Math.ceil(rows.length / TL_PAGE));
  timeline.page = Math.min(timeline.page, pages - 1);
  const first = timeline.page * TL_PAGE, last = Math.min(rows.length, first + TL_PAGE);
  $("timeline-pager").hidden = rows.length <= TL_PAGE;
  $("timeline-range").textContent = rows.length
    ? `${(first + 1).toLocaleString()}–${last.toLocaleString()} of ${rows.length.toLocaleString()}` : "";
  $("btn-tl-prev").disabled = timeline.page === 0;
  $("btn-tl-next").disabled = timeline.page >= pages - 1;

  const selected = state.selected && state.selected.kind === "node" ? state.selected.id : null;
  const out = [];
  for (let i = first; i < last; i++) {
    const row = rows[i];
    const node = rowNode(row);
    const tr = el("tr");
    tr.dataset.node = node;
    if (tempMode) {
      tr.dataset.row = String(i);
      const r = state.time.range;
      if (r && r.from === row.item.windowFrom && r.to === row.item.windowTo) tr.classList.add("selected");
    } else if (node === selected) tr.classList.add("selected");
    for (const f of fields) {
      const text = tlText(row[f]);
      if (tempMode) {
        const td = el("td", TEMP_NUM.has(f) ? "num" : f === "start" || f === "end" ? "mono" : "", text);
        if (f === "kind") td.classList.add(`temporal-${text}`);
        if (text.length > 20) td.title = text;
        tr.append(td);
        continue;
      }
      if (centMode) {
        const td = el("td", CENT_NUM.has(f) ? "num" : "");
        if (f === "name") {
          const sw = el("span", "swatch");
          sw.style.background = state.graph.getNodeAttribute(node, "color");
          td.append(sw, text);
          td.title = `${row.label}: ${text}`;
        } else td.textContent = text;
        tr.append(td);
        continue;
      }
      if (actorsMode) {
        const td = el("td", ACTOR_NUM.has(f) || PROFILE_NUM.has(f) ? "num" : "");
        if (f !== "actor" && text.length > 20) td.title = text;
        if (f === "actor") {
          const sw = el("span", "swatch");
          sw.style.background = state.graph.getNodeAttribute(node, "color");
          td.append(sw, `${row.kind === "IPAddress" ? "IP" : "User"}: ${text}`);
          td.title = `${row.kind}: ${text}`;
        } else td.textContent = text;
        tr.append(td);
        continue;
      }
      const td = el("td", TL_MONO.has(f) ? "mono" : "", text);
      if (text.length > 20) td.title = text.length > 2000 ? `${text.slice(0, 2000)}…` : text;
      tr.append(td);
    }
    out.push(tr);
  }
  $("timeline-tbody").replaceChildren(...out);
}

// Show the selected node's row when it was picked in the graph (its page, then scroll)
// The Actors tab (with the profile columns) appears with Show actor profiles (Analysis, step 6)
function actorsTabShown() { return profileShown(); }

function closeTimelineTab(tab) {
  if (tab === "actors") { state.profile.tabDb = null; renderDetails(); }   // the inspector profile goes too
  else if (tab === "centrality") state.centrality.tabDb = null;
  else if (tab === "temporal") { state.temporal.tabDb = null; renderTime(); }   // histogram marks go too
  const focusLost = document.activeElement && document.activeElement.closest("#timeline-tabs");
  if (timeline.mode === tab) setTimelineMode("events");
  scheduleTimeline();
  if (focusLost) document.querySelector('#timeline-tabs [data-mode="events"]').focus();
}

function revealTimelineRow(node) {
  if (!timelineOpen()) return;
  const i = timeline.rows.findIndex((row) => rowNode(row) === node);
  if (i < 0) return;
  const page = Math.floor(i / TL_PAGE);
  if (page !== timeline.page) { timeline.page = page; renderTimeline(); }
  const tr = $("timeline-tbody").querySelector(`tr[data-node="${CSS.escape(node)}"]`);
  if (tr) tr.scrollIntoView({ block: "nearest" });
}

// Export (all rows, not only the shown ones) follows the open tab
function renderTimelineExport() {
  const info = caseState.info;
  const hles = timeline.mode === "hles";
  const actorsMode = timeline.mode === "actors";
  if (timeline.mode === "temporal") {
    for (const fmt of ["json", "csv"]) {
      const btn = $(`btn-export-${fmt}`);
      btn.disabled = !state.db || !state.temporal.result;
      btn.title = btn.disabled ? "Run the temporal analysis first"
        : `Download every burst and gap, all scopes (${fmt.toUpperCase()})`;
    }
    return;
  }
  if (timeline.mode === "centrality") {
    for (const fmt of ["json", "csv"]) {
      const btn = $(`btn-export-${fmt}`);
      btn.disabled = !state.db || !state.centrality.result;
      btn.title = btn.disabled ? "Compute the centrality first"
        : `Download every computed node with raw and normalized values (${fmt.toUpperCase()})`;
    }
    return;
  }
  // Low-level / high-level events: only once the result file exists (after anomaly
  // detection / event reconstruction); a case not detected yet has nothing to export
  const notDetected = Boolean(info) && info.stage !== "detected" && info.stage !== "reconstructed";
  const off = actorsMode ? !state.db || !state.graph
    : !state.db || !info || caseState.busy || notDetected || (hles && info.stage !== "reconstructed");
  const what = !info ? "" : hles ? "every high-level event, as the SigmaDFT _grouped output"
    : "every log line, as the SigmaDFT output";
  for (const fmt of ["json", "csv"]) {
    const btn = $(`btn-export-${fmt}`);
    btn.disabled = off;
    btn.title = actorsMode ? `Download every actor of the ${state.view === "query" ? (state.viewName || "query result").toLowerCase() : "case graph"}, without the filters (${fmt.toUpperCase()})`
      : notDetected ? "Run anomaly detection first (Analysis, step 1)"
      : hles && info.stage !== "reconstructed" ? "Run event reconstruction first (Analysis, step 2)"
      : what ? `Download ${what} (${fmt.toUpperCase()})` : "Open a case first";
  }
}

function bindTimeline() {
  $("btn-toggle-timeline").addEventListener("click", () => toggleTimeline());
  // A tab opens the drawer on that tab; the open tab again closes it
  // x of a tab: hide it (Analysis opens it again; another case shows Actors again)
  document.querySelectorAll("#timeline-tabs .tab-close").forEach((b) => b.addEventListener("click", () => closeTimelineTab(b.dataset.close)));
  document.querySelectorAll("#timeline-tabs [role=tab]").forEach((b) => b.addEventListener("click", () => {
    if (b.disabled) return;
    if (timelineOpen() && timeline.mode === b.dataset.mode) { toggleTimeline(false); return; }
    if (timeline.mode !== b.dataset.mode) setTimelineMode(b.dataset.mode);
    if (!timelineOpen()) toggleTimeline(true);
  }));
  $("btn-tl-prev").addEventListener("click", () => setTimelinePage(timeline.page - 1));
  $("btn-tl-next").addEventListener("click", () => setTimelinePage(timeline.page + 1));
  const exportTab = (fmt) => (timeline.mode === "actors" ? exportActors(fmt)
    : timeline.mode === "centrality" ? exportCentrality(fmt)
    : timeline.mode === "temporal" ? exportTemporal(fmt) : exportCase(fmt, timeline.mode));
  // Centrality tab: a metric header ranks by it; options above the table
  $("timeline-thead").addEventListener("click", (e) => {
    const th = e.target.closest("th[data-sort]");
    if (!th || timeline.mode !== "centrality") return;
    state.centrality.sort = th.dataset.sort;
    timeline.page = 0;
    scheduleTimeline();
  });
  document.querySelectorAll("#centrality-show button").forEach((b) => b.addEventListener("click", () => {
    state.centrality.show = b.dataset.show;
    localStorage.setItem("graph2web.centralityShow", b.dataset.show);
    timeline.page = 0;
    scheduleTimeline();
  }));
  $("opt-actor-network").addEventListener("change", (e) => {
    state.centrality.actorOnly = e.target.checked;
    localStorage.setItem("graph2web.actorNetwork", String(e.target.checked));
    runCentrality();
  });
  $("btn-centrality-run").addEventListener("click", runCentrality);
  $("btn-export-json").addEventListener("click", () => exportTab("json"));
  $("btn-export-csv").addEventListener("click", () => exportTab("csv"));
  $("timeline-tbody").addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-row]");
    if (row && timeline.mode === "temporal") { const r = timeline.rows[Number(row.dataset.row)]; if (r) applyTemporalRow(r); return; }
    const tr = e.target.closest("tr[data-node]");
    if (tr && state.graph && state.graph.hasNode(tr.dataset.node)) selectNode(tr.dataset.node);
  });
}

function clearSelection() {
  state.selected = null;
  updateNeighbors();
  renderDetails();
  refresh();
}

function init() {
  $("btn-case").addEventListener("click", () => {
    loadDatabases().catch((err) => setStatus(`${err.message}. Change it in Settings > Database.`, true));
  });
  $("btn-reload").addEventListener("click", () => loadGraph());
  bindLayoutPicker();
  bindCommunities();
  $("btn-layout").addEventListener("click", () => {
    if (state.layoutAlgo !== "force") runLayout();
    else if (state.layout) stopLayout();
    else startLayout();
  });
  // Floating zoom buttons: same camera zoom as the mouse wheel, animated
  $("btn-zoom-in").addEventListener("click", () => { if (state.renderer) state.renderer.getCamera().animatedZoom({ factor: ZOOM_STEP, duration: 200 }); });
  $("btn-zoom-out").addEventListener("click", () => { if (state.renderer) state.renderer.getCamera().animatedUnzoom({ factor: ZOOM_STEP, duration: 200 }); });
  $("btn-zoom-fit").addEventListener("click", fitVisible);
  bindRotate();
  document.querySelectorAll("#color-mode button").forEach((btn) => btn.addEventListener("click", () => setColorMode(btn.dataset.mode)));
  document.querySelectorAll("#theme-mode button").forEach((btn) => btn.addEventListener("click", () => applyTheme(btn.dataset.theme)));
  applyTheme(document.documentElement.dataset.theme);
  $("btn-sidebar").addEventListener("click", (e) => {
    const hidden = $("layout").classList.toggle("no-sidebar");
    e.currentTarget.setAttribute("aria-pressed", String(!hidden));
  });
  $("btn-close-inspector").addEventListener("click", clearSelection);
  bindTimeControls();
  bindDbSettings();
  bindExportGraph();
  bindCasePicker();
  bindNewCase();
  renderCase();
  bindAnalysis();
  buildLevelPicks();
  bindSampleSection();
  // Footer: About dialog (Esc, Close or a click on the backdrop closes it)
  $("btn-about").addEventListener("click", () => $("about-dialog").showModal());
  $("btn-about-close").addEventListener("click", () => $("about-dialog").close());
  $("about-dialog").addEventListener("click", (e) => { if (e.target === $("about-dialog")) $("about-dialog").close(); });
  bindTimeline();
  // Collapsible sidebar sections: each header opens/closes the panel it controls
  document.querySelectorAll("#sidebar .section-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const panel = $(btn.getAttribute("aria-controls"));
      const open = panel.hidden;
      panel.hidden = !open;
      btn.setAttribute("aria-expanded", String(open));
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "k" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); toggleDrawer(); return; }
    if ($("db-dialog").open || $("case-dialog").open || $("new-case-dialog").open || $("about-dialog").open || $("settings-dialog").open) return; // dialogs handle their own Esc
    const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName);
    if (e.key === "Escape" && !$("analysis-panel").hidden) { setAnalysisOpen(false); $("btn-analysis").focus(); return; }
    if (e.key === "Escape" && !typing) clearSelection();
  });
  // Node labels: auto (sigma: size threshold + label grid, more when zoomed in) |
  // always (forceLabel on every shown node) | off (hovered / selected keep theirs)
  const renderLabelMode = () => document.querySelectorAll("#label-mode button")
    .forEach((b) => b.setAttribute("aria-checked", String(b.dataset.labels === state.labelMode)));
  if (["auto", "always", "off"].includes(localStorage.getItem("graph2web.labels"))) state.labelMode = localStorage.getItem("graph2web.labels");
  renderLabelMode();
  document.querySelectorAll("#label-mode button").forEach((b) => b.addEventListener("click", () => {
    state.labelMode = b.dataset.labels;
    localStorage.setItem("graph2web.labels", state.labelMode);
    renderLabelMode();
    refresh();
  }));
  // Relationship labels: hover (default) | auto | always | off
  const renderEdgeLabelMode = () => document.querySelectorAll("#edge-label-mode button")
    .forEach((b) => b.setAttribute("aria-checked", String(b.dataset.edgeLabels === state.edgeLabelMode)));
  if (["hover", "auto", "always", "off"].includes(localStorage.getItem("graph2web.edgeLabels"))) {
    state.edgeLabelMode = localStorage.getItem("graph2web.edgeLabels");
  }
  renderEdgeLabelMode();
  document.querySelectorAll("#edge-label-mode button").forEach((b) => b.addEventListener("click", () => {
    state.edgeLabelMode = b.dataset.edgeLabels;
    localStorage.setItem("graph2web.edgeLabels", state.edgeLabelMode);
    renderEdgeLabelMode();
    refresh();
    // Always draws every shown relationship name each frame: say so on a large graph
    const shown = shownEdgeCount();
    if (state.edgeLabelMode === "always" && shown > EDGE_LABEL_WARN) {
      setStatus(`Relationship labels: Always on ${shown.toLocaleString()} shown relationships may be slow. Hover or Auto is lighter.`);
    }
  }));
  // Display sliders, remembered between visits
  for (const [id, key] of [["opt-node-size", "graph2web.nodeSize"], ["opt-spacing", "graph2web.spacing"]]) {
    const saved = localStorage.getItem(key);
    if (saved !== null) $(id).value = saved;
    $(id).addEventListener("change", () => localStorage.setItem(key, $(id).value));
  }
  showDisplayValues();
  // Centrality choices, remembered between visits
  const cs = state.centrality;
  if (["entities", "events", "all"].includes(localStorage.getItem("graph2web.centralityShow"))) cs.show = localStorage.getItem("graph2web.centralityShow");
  if (localStorage.getItem("graph2web.actorNetwork") === "false") cs.actorOnly = false;
  if (["degree", "betweenness", "pagerank"].includes(localStorage.getItem("graph2web.sizeBy"))) cs.sizeBy = localStorage.getItem("graph2web.sizeBy");
  $("opt-size-by").value = cs.sizeBy;
  $("opt-size-by").addEventListener("change", (e) => {
    cs.sizeBy = e.target.value;
    localStorage.setItem("graph2web.sizeBy", cs.sizeBy);
    if (!state.graph) return;
    if (cs.sizeBy !== "degree" && !cs.result) { runCentrality(); return; }   // sizes follow when computed
    applySizes();
    refresh();
  });
  $("opt-node-size").addEventListener("input", () => {
    showDisplayValues();
    if (state.graph) { applySizes(); refresh(); }
  });
  $("opt-spacing").addEventListener("input", showDisplayValues);
  $("opt-spacing").addEventListener("change", () => {
    if (state.graph && state.layoutAlgo === "force") startLayout(forceAutoStop());
  });

  $("search").addEventListener("input", runSearch);
  $("search").addEventListener("keydown", (e) => {
    if (e.key === "Escape") $("search-results").hidden = true;
    if (e.key === "Enter") addKeyword($("search").value);
  });
  document.addEventListener("click", (e) => { if (!$("search-box").contains(e.target)) $("search-results").hidden = true; });
  $("btn-filters-clear").addEventListener("click", clearAllFilters);
  renderFilterBar();

  const ex = $("cypher-examples");
  EXAMPLES.forEach(([name, q]) => ex.append(Object.assign(document.createElement("option"), { value: q, textContent: name })));
  ex.addEventListener("change", () => { if (ex.value) $("cypher").value = ex.value; ex.value = ""; });
  $("btn-run").addEventListener("click", runCypher);
  $("cypher").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) runCypher(); });
  $("btn-back").addEventListener("click", backToFull);
  $("btn-toggle-cypher").addEventListener("click", () => toggleDrawer());
  $("btn-cypher-title").addEventListener("click", () => toggleDrawer());

  // Keep the WebGL canvas in sync with its container (panels resize it)
  new ResizeObserver(() => {
    if (state.renderer) { state.renderer.resize(); state.renderer.refresh(); }
  }).observe($("graph"));

  refreshConnectionLabel().then((c) => { if (c) state.dbPrefix = c.database_prefix; });
  loadDatabases().catch((err) => setStatus(`${err.message}. Change it in Settings > Database.`, true));
}

init();

// Full graph: the whole case on the GPU (webdft, mounted by the server at
// /overview/), locked to the open case. Temporary until webdft replaces graph2web.
$("btn-full-graph").addEventListener("click", () => {
  if (state.db) window.open(`/overview/?case=${encodeURIComponent(state.db)}`, "_blank", "noopener");
});
