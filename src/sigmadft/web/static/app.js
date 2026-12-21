// sigmadft.web: SigmaDFT web app on cosmos.gl (GPU layout + drawing), stage 1 (read only).
//
// Data model: the whole case arrives as the compact binary structure
// (/api/structure, sigmadft/web/structure.py): per node its main label and flags,
// per relationship its two ends and type, all in typed arrays. Properties are
// fetched only for nodes shown in detail (hover, inspector) via /api/nodes,
// by node index, and cached.
"use strict";

// Colors per theme: 8-slot categorical palette, the same slot per label in both themes
const THEMES = {
  light: { palette: ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"],
           other: "#898781", edge: "#c3c2b7", canvas: "#fcfcfb", ink: "#0b0b0b" },
  dark: { palette: ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#0ca30c", "#9085e9", "#e66767"],
          other: "#8a8984", edge: "#55554f", canvas: "#1a1a19", ink: "#f0efec" },
};
// Graph schema (rules-graph/_schema.yaml, GET api/schema, applySchema): label colours,
// main label order, node names, event / actor labels, structural relationships.
// The defaults are the shipped schema, so the page also works without the endpoint.
// label colours per theme (hex)
let LABEL_COLOR = {
  light: { HTTPRequest: "#2a78d6", AuthEvent: "#eb6834", SystemEvent: "#1baf7a", IPAddress: "#eda100", User: "#e87ba4", Page: "#008300", HighLevelEvent: "#6250d6", UserAgent: "#e34948" },
  dark: { HTTPRequest: "#3987e5", AuthEvent: "#d95926", SystemEvent: "#199e70", IPAddress: "#c98500", User: "#d55181", Page: "#0ca30c", HighLevelEvent: "#9085e9", UserAgent: "#e66767" },
};
const FLAG = { detected: 1, anomaly: 2, unrecognized: 4 };
// Large case: layout starts without the sequence/containment relationships and
// without drawing relationships
const LARGE_NODES = 100000;
let NOT_ACTOR = new Set(["NEXT", "FOLLOWED_BY", "CONTAINS", "FROM_FILE"]);
// cosmos.gl computes the link force per node in one GPU pass over its links:
// a hub with ±430k relationships (ait-v2-wheeler: the dirb IP and its user
// agent) keeps that pass busy past the Windows GPU timeout (TDR, ±2 s), the
// GPU is reset and Chrome then blocks WebGL for the site. A hub keeps an
// evenly spread LINK_CAP of its relationships in the layout and the drawing.
// The user can change it (Filter view > Relationships, or the pencil after
// "hub relationships left out" in the status bar); kept per browser.
const LINK_CAP_DEFAULT = 5000, LINK_CAP_MIN = 100, LINK_CAP_MAX = 10000000, LINK_CAP_RISKY = 20000;
let LINK_CAP = (() => {
  const v = Math.round(Number(localStorage.getItem("webdft.linkCap")));
  return Number.isFinite(v) && v >= LINK_CAP_MIN && v <= LINK_CAP_MAX ? v : LINK_CAP_DEFAULT;
})();
const MAX_HIGHLIGHT = 5000;    // neighbours highlighted on selection
const NB_FETCH = 300;          // neighbours whose captions the inspector fetches
const NB_SHOW = 25;            // neighbours listed per relationship group
const ZOOM_STEP = 1.25;

const $ = (id) => document.getElementById(id);
const state = {
  cases: [], db: null, s: null, csr: null, graph: null,
  colorMode: "label", shownTypes: new Set(), positions: null,
  selected: null, simRunning: false, simStart: 0, contextLost: false,
  // filters: label (per label index), relationship types (shownTypes), time range
  labelHidden: null, range: null,
  keywords: [],                // keyword filter (every keyword must be in the node text)
  kwMatch: null,               // Uint8Array: node contains every keyword (from /api/search)
  kwKeep: null,                // Uint8Array: node passes the keyword filter
  kwToken: 0,                  // newest keyword search (older answers are dropped)
  lkind: null,                 // node kind from its main label (GraphFilters.labelKinds)
  labelMode: localStorage.getItem("webdft.labels") === "off" ? "off" : "auto",
  labelTrack: null,            // label candidates (node indexes, highest degree first)
  labelAsked: new Set(),       // nodes whose texts were requested for a label
  rotation: 0, rotationTarget: 0,   // degrees the positions are turned / slider value
  tl: { order: null, page: 0, token: 0, rows: new Map(), rowsH: new Map(), tab: "events", hClosed: false },
  sel: new Set(),              // multi-selected node indices
  labelAlways: new Set(),      // nodes whose label is always shown (inspector button)
  pinned: new Set(),   // timeline: shown events in order, page, event_id -> output row
  labelFrame: 0, labelDrawn: 0, labelTrackSet: new Set(), labelHubs: new Set(),
  labelSampled: new Map(), labelSampleStale: true,
  visible: null,               // Uint8Array (1 = shown) or null = every node shown
  times: null,                 // {tMin, tMax, kind, span} from /api/times
  histView: null,              // [lo, hi] of the time chart
  hist: null,                  // {lo, hi, counts} as drawn
  props: new Map(),            // node index -> {labels, props}
  pending: new Map(),          // node index -> promise
};
let T = THEMES[document.documentElement.dataset.theme === "dark" ? "dark" : "light"];

// ---------------------------------------------------------------- helpers

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function fmt(n) { return Number(n).toLocaleString("en-US"); }
function secs(ms) { return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`; }
function rgba(hex, alpha = 1) {
  const v = parseInt(hex.slice(1), 16);
  return [((v >> 16) & 255) / 255, ((v >> 8) & 255) / 255, (v & 255) / 255, alpha];
}
function labelColor(name) { return LABEL_COLOR[T === THEMES.dark ? "dark" : "light"][name] || T.other; }
function nodeLabel(i) { return state.s.meta.labels[state.s.nodeLabel[i]]; }
function nodeColor(i) {
  if (state.colorMode === "anomaly") return state.s.nodeFlags[i] & FLAG.anomaly ? T.palette[7] : T.other;
  return labelColor(nodeLabel(i));
}
function setStatus(text, error = false) {
  $("status").textContent = text;
  $("status").classList.toggle("error", error);
}
function shorten(s, n) { s = String(s ?? ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; }

// Main label of a node = first of LABEL_ORDER it has; names as in fullCaption
let LABEL_ORDER = ["HighLevelEvent", "HTTPRequest", "AuthEvent", "SystemEvent", "IPAddress",
                   "User", "Page", "UserAgent", "Service", "LogFile", "Event"];
let CAPTION_KEYS = { IPAddress: "ip", User: "username", Page: "path", UserAgent: "value",
                     Service: "name", LogFile: "path" };
function primaryLabel(labels) { return LABEL_ORDER.find((l) => labels.includes(l)) || labels[0] || "Node"; }
function fullCaption(labels, p) {
  if (!p) return "(not found)";
  if (primaryLabel(labels) === "HighLevelEvent") return `HLE ${p.hle_id}: ${p.type ?? ""}`;
  if ("event_id" in p) return `LLE ${p.event_id}: ${p.sigmadft_type || p.pattern || p.log_type || ""}`;
  const key = CAPTION_KEYS[primaryLabel(labels)];
  if (key && p[key] != null) return String(p[key]);
  return String(p.ip ?? p.username ?? p.path ?? p.value ?? p.name ?? Object.values(p)[0] ?? "");
}

// ---------------------------------------------------------------- loader

function showLoader(text, frac = null) {
  $("loader").hidden = false;
  $("loader-text").textContent = text;
  $("loader-bar").style.width = frac == null ? "100%" : `${Math.round(frac * 100)}%`;
  $("loader-bar").style.opacity = frac == null ? "0.3" : "1";
}
function hideLoader() { $("loader").hidden = true; }

// ---------------------------------------------------------------- structure

function parseStructure(buf) {
  const dv = new DataView(buf);
  if (new TextDecoder().decode(new Uint8Array(buf, 0, 4)) !== "SDGS") throw new Error("Not a SigmaDFT structure file");
  const version = dv.getUint32(4, true), len = dv.getUint32(8, true);
  if (version !== 1) throw new Error(`Unsupported structure version ${version}`);
  const meta = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, 12, len)));
  const n = meta.nodes, m = meta.edges;
  let off = 12 + len;
  const nodeLabel = new Uint8Array(buf, off, n), nodeFlags = new Uint8Array(buf, off + n, n);
  off += 2 * n; off += (4 - (off % 4)) % 4;
  const src = new Uint32Array(buf, off, m); off += 4 * m;
  const dst = new Uint32Array(buf, off, m); off += 4 * m;
  const type = new Uint8Array(buf, off, m);
  return { meta, n, m, nodeLabel, nodeFlags, src, dst, type };
}

// Compressed adjacency: edges of node v = edge[offset[v] .. offset[v+1])
function buildCsr(s) {
  const offset = new Uint32Array(s.n + 1);
  for (let i = 0; i < s.m; i++) { offset[s.src[i] + 1]++; offset[s.dst[i] + 1]++; }
  for (let v = 0; v < s.n; v++) offset[v + 1] += offset[v];
  const fill = offset.slice(0, s.n), edge = new Uint32Array(2 * s.m);
  for (let i = 0; i < s.m; i++) { edge[fill[s.src[i]]++] = i; edge[fill[s.dst[i]]++] = i; }
  return { offset, edge };
}
function degree(v) { return state.csr.offset[v + 1] - state.csr.offset[v]; }

async function fetchStructure(db) {
  const res = await fetch(`api/structure?db=${encodeURIComponent(db)}`);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `HTTP ${res.status}`);
  }
  const total = Number(res.headers.get("content-length")) || 0;
  const reader = res.body.getReader();
  const out = total ? new Uint8Array(total) : null;
  const chunks = [];
  let got = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (out) out.set(value, got); else chunks.push(value);
    got += value.length;
    showLoader(`Downloading the case: ${(got / 1e6).toFixed(1)}${total ? ` of ${(total / 1e6).toFixed(1)}` : ""} MB`,
               total ? got / total : null);
  }
  if (out) return out.buffer;
  const all = new Uint8Array(got);
  let o = 0;
  for (const c of chunks) { all.set(c, o); o += c.length; }
  return all.buffer;
}

// ---------------------------------------------------------------- arrays for cosmos.gl

// Relationship i is shown: its type is on (or the view needs it) and both ends are shown
function shownEdgeFn() {
  const s = state.s, vis = state.visible;
  const keep = new Uint8Array(s.meta.rel_types.length);
  s.meta.rel_types.forEach((t, i) => {
    keep[i] = state.shownTypes.has(t) || (state.view === "hles" && t === "FOLLOWED_BY") ? 1 : 0;
  });
  const pathEdges = state.view === "path" ? pathS.edgeMask : null;
  return pathEdges ? (i) => pathEdges[i] && (!vis || (vis[s.src[i]] && vis[s.dst[i]]))
    : (i) => keep[s.type[i]] && (!vis || (vis[s.src[i]] && vis[s.dst[i]]));
}

function buildLinks() {
  const s = state.s;
  const shown = shownEdgeFn();
  const deg = new Uint32Array(s.n);
  for (let i = 0; i < s.m; i++) if (shown(i)) { deg[s.src[i]]++; deg[s.dst[i]]++; }
  const seen = new Uint32Array(s.n);
  // the k-th link of a node with degree d > cap is kept when floor(k*cap/d) steps up
  const take = (v) => {
    const d = deg[v], k = seen[v]++;
    return d <= LINK_CAP || Math.floor((k + 1) * LINK_CAP / d) > Math.floor(k * LINK_CAP / d);
  };
  const out = new Uint32Array(s.m * 2);
  let count = 0, wanted = 0;
  for (let i = 0; i < s.m; i++) {
    if (!shown(i)) continue;
    wanted++;
    const a = s.src[i], b = s.dst[i];
    const ka = take(a), kb = take(b);   // both counted, so each side stays evenly spread
    if (!ka || !kb) continue;
    out[2 * count] = a;
    out[2 * count + 1] = b;
    count++;
  }
  state.linkCount = { count, wanted };
  const links = state.linkArr = Float32Array.from(out.subarray(0, 2 * count));
  return { links, count, wanted };
}

function pointColors() {
  const s = state.s, colors = new Float32Array(s.n * 4);
  const byLabel = s.meta.labels.map((l) => rgba(labelColor(l)));
  const anomaly = rgba(T.palette[7]), other = rgba(T.other, 0.55);
  const palette = T.palette.map((c) => rgba(c)), outOfRun = rgba(T.other, 0.2);
  const community = state.colorMode === "community" && commResult();
  for (let i = 0; i < s.n; i++) {
    const c = community ? communityColor(i, palette, other, outOfRun)
      : state.colorMode === "anomaly" ? (s.nodeFlags[i] & FLAG.anomaly ? anomaly : other) : byLabel[s.nodeLabel[i]];
    colors.set(c, i * 4);
  }
  return colors;
}

function pointSizes() {
  const s = state.s, sizes = new Float32Array(s.n);
  for (let i = 0; i < s.n; i++) sizes[i] = Math.min(28, 2 + 1.6 * Math.log2(1 + degree(i)));
  return sizes;
}

// ---------------------------------------------------------------- properties on demand

async function fetchProps(indexes) {
  const s = state.s, db = state.db;
  const need = [...new Set(indexes)].filter((i) => !state.props.has(i) && !state.pending.has(i));
  for (let k = 0; k < need.length; k += 2000) {
    const part = need.slice(k, k + 2000);
    const p = fetch("api/nodes", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ db, built_at: s.meta.built_at, idx: part }),
    }).then(async (res) => {
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
      if (state.db !== db) return;
      for (const n of body.nodes) state.props.set(n.i, { labels: n.labels, props: n.props });
    }).finally(() => { for (const i of part) state.pending.delete(i); });
    for (const i of part) state.pending.set(i, p);
  }
  await Promise.all(indexes.map((i) => state.pending.get(i)).filter(Boolean));
}

// ---------------------------------------------------------------- cases

async function loadCases() {
  const list = $("case-list");
  list.innerHTML = `<p class="muted">Connecting to Neo4j…</p>`;
  $("btn-case-open").disabled = true;
  try {
    const res = await fetch("api/cases");
    const body = await res.json();
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    state.cases = body;
  } catch (e) {
    // the Neo4j server is not reachable or refuses the login: say where to change it
    list.innerHTML = `<div class="conn-error"><p class="error">${esc(e.message)}</p>`
      + `<p class="muted">Start Neo4j, or change the connection in Settings &gt; Database.</p>`
      + `<button type="button" id="btn-case-conn">Change connection…</button></div>`;
    $("btn-case-conn").addEventListener("click", openDbDialog);
    // first failure on this page (e.g. a new install without a saved connection): ask for it
    if (!state.connAsked) { state.connAsked = true; openDbDialog(); }
    return;
  }
  const want = state.db || localStorage.getItem("webdft.db");
  list.innerHTML = state.cases.length ? state.cases.map((c, k) => {
    const cs = c.case || {};
    const sub = [cs.stage ? `stage ${cs.stage}` : "no case facts", cs.rows != null ? `${fmt(cs.rows)} log rows` : null,
                 cs.rule_source ? `rules ${cs.rule_source}` : null].filter(Boolean).join(" · ");
    return `<label><input type="radio" name="case" value="${esc(c.db)}" ${c.db === want || (!want && k === 0) ? "checked" : ""}>` +
      `<span class="name">${esc(c.db)}</span>` +
      `<span class="size">${fmt(c.nodes)} nodes · ${fmt(c.relationships)} rel.</span>` +
      `<button type="button" class="icon-btn case-delete" data-delete="${esc(c.db)}" title="Delete case ${esc(c.db)}" ` +
      `aria-label="Delete case ${esc(c.db)}">${TRASH_ICON}</button>` +
      `<span class="sub">${esc(sub)}${c.db === localStorage.getItem("webdft.db") ? " · last opened" : ""}</span></label>`;
  }).join("") : `<p class="muted">No sigmadft-* database found.</p>`;
  $("btn-case-open").disabled = !list.querySelector("input:checked");
}

const TRASH_ICON = '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" '
  + 'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 4h11M6 4V2.5h4V4M4 4l.7 9.5h6.6L12 4M6.7 6.5v4.5M9.3 6.5v4.5"/></svg>';

// Delete a case (Choose a case > trash icon): confirm inline under the row, then
// DROP DATABASE on the server and remove its files in results/.
function askDeleteCase(label, db) {
  const list = $("case-list");
  list.querySelectorAll(".case-confirm").forEach((x) => x.remove());
  const box = document.createElement("div");
  box.className = "case-confirm";
  box.setAttribute("role", "alert");
  box.innerHTML = `<p>Delete database <code>${esc(db)}</code> permanently? Its graph, detection and high-level events `
    + `and its result files are removed and cannot be restored.</p>`
    + `<div class="case-confirm-row"><button type="button" data-act="no">Cancel</button>`
    + `<button type="button" class="danger" data-act="yes">Delete case</button></div>`;
  label.after(box);
  const msg = box.querySelector("p"), yes = box.querySelector('[data-act="yes"]'), no = box.querySelector('[data-act="no"]');
  no.addEventListener("click", () => { box.remove(); label.querySelector(".case-delete").focus(); });
  yes.addEventListener("click", async () => {
    yes.disabled = no.disabled = true;
    yes.textContent = "Deleting…";
    try {
      const res = await fetch(`api/cases/${encodeURIComponent(db)}`, { method: "DELETE" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    } catch (err) {
      msg.textContent = `Could not delete ${db}: ${err.message}`;
      msg.classList.add("error");
      yes.textContent = "Delete case";
      yes.disabled = no.disabled = false;
      return;
    }
    if (localStorage.getItem("webdft.db") === db) localStorage.removeItem("webdft.db");
    if (db === state.db) { location.reload(); return; }   // the open case is gone: start over
    setStatus(`Case ${db} deleted.`);
    loadCases();
  });
  no.focus();
}

function openCasePicker() {
  if (LOCKED_CASE) return;
  if (!$("case-dialog").open) $("case-dialog").showModal();
  loadCases();
}

function bindCasePicker() {
  $("btn-case").addEventListener("click", openCasePicker);
  $("btn-case-cancel").addEventListener("click", () => $("case-dialog").close());
  $("case-list").addEventListener("change", () => { $("btn-case-open").disabled = false; });
  const open = () => {
    const pick = $("case-list").querySelector("input:checked");
    if (!pick) return;
    $("case-dialog").close();
    openCase(pick.value).catch((e) => { hideLoader(); setStatus(`Could not open ${pick.value}: ${e.message}`, true); });
  };
  $("btn-case-open").addEventListener("click", open);
  $("case-list").addEventListener("click", (e) => {
    const trash = e.target.closest(".case-delete");
    if (!trash) return;
    e.preventDefault(); e.stopPropagation();
    askDeleteCase(trash.closest("label"), trash.dataset.delete);
  });
  $("case-list").addEventListener("dblclick", (e) => {
    if (e.target.closest(".case-delete, .case-confirm")) return;
    if (e.target.closest("label")) open();
  });
  $("case-dialog").addEventListener("click", (e) => { if (e.target === $("case-dialog")) $("case-dialog").close(); });
}

// ---------------------------------------------------------------- open a case

// Anomaly colors need anomaly detection (Analysis, step 1) to have run on the case
function anomalyReady() {
  const stage = analysis.info && analysis.info.stage;
  return stage === "detected" || stage === "reconstructed";
}

function setColorMode(mode) {
  if (mode === "community" && !commResult()) mode = "label";
  if (mode === "anomaly" && !anomalyReady()) mode = "label";
  state.colorMode = mode;
  renderChips();
  renderColorLegend();
  document.querySelectorAll("[data-color]").forEach((x) => x.setAttribute("aria-pressed", String(x.dataset.color === mode)));
  $("btn-anomaly-color").setAttribute("aria-pressed", String(mode === "anomaly"));
  $("btn-community-color").setAttribute("aria-pressed", String(mode === "community"));
  if (!state.graph) return;
  state.graph.setPointColors(pointColors());
  state.graph.render();
  renderLegend();
}

// opts.view "hles": open straight in the high-level event chain (after event
// reconstruction): only the HighLevelEvent nodes are drawn and laid out.
async function openCase(db, opts = {}) {
  if (!document.createElement("canvas").getContext("webgl2")) {
    setStatus("WebGL2 is not available (blocked after a GPU reset? restart the browser).", true);
    return;
  }
  closeInspector();
  if (state.graph) { state.graph.destroy(); state.graph = null; }
  $("graph").innerHTML = "";
  state.db = db;
  state.s = state.csr = null;
  state.props = new Map();
  state.pending = new Map();
  state.labelTrack = null;
  state.labelAsked = new Set();
  state.rotation = state.rotationTarget = 0;
  state.tl = { order: null, page: 0, token: (state.tl ? state.tl.token : 0) + 1, rows: new Map(), rowsH: new Map(),
               tab: "events", hClosed: false };
  renderRotation();
  $("labels").replaceChildren();
  state.contextLost = false;
  state.userMoved = false;
  state.lastFit = performance.now();   // the first fit is cosmos.gl's fitViewOnInit
  state.visible = state.range = state.times = state.histView = state.hist = null;
  state.keywords = [];
  state.kwMatch = state.kwKeep = state.lkind = null;
  state.view = null;
  $("view-banner").hidden = true;
  state.kwToken++;
  $("search").value = "";
  $("search").disabled = true;
  renderTimeSection("Loading the case…");
  renderChips();
  if (!LOCKED_CASE) localStorage.setItem("webdft.db", db);
  if (analysis.info && analysis.dbInfo !== db) analysis.info = null;
  analysis.dbInfo = db;
  renderAnalysis();
  loadCaseInfo();
  $("btn-case").textContent = db;
  $("btn-case").classList.remove("empty");
  $("btn-layout").disabled = true;
  setStatus(`Opening ${db}…`);

  const t0 = performance.now();
  showLoader("Preparing the case on the server…");
  const buf = await fetchStructure(db);
  const tDown = performance.now() - t0;
  showLoader("Reading the structure…");
  await new Promise((r) => setTimeout(r, 0));
  const s = state.s = parseStructure(buf);
  state.csr = buildCsr(s);
  state.labelHidden = new Uint8Array(s.meta.labels.length);
  state.lkind = GraphFilters.labelKinds(s.n, s.nodeLabel, s.meta.labels);
  const large = s.n > LARGE_NODES;
  state.shownTypes = new Set(s.meta.rel_types.filter((t) => !large || !NOT_ACTOR.has(t)));
  state.linkPref = null;               // "Draw relationships" follows the shown nodes again
  state.linkMasked = false;
  state.shownN = null;
  const positions = state.positions = new Float32Array(s.n * 2);
  const r = 4096 * 0.45;
  for (let i = 0; i < s.n; i++) {   // random start in a disk around the centre
    const a = Math.random() * 2 * Math.PI, d = r * Math.sqrt(Math.random());
    positions[2 * i] = 2048 + d * Math.cos(a);
    positions[2 * i + 1] = 2048 + d * Math.sin(a);
  }
  if (opts.view === "hles") {          // known from the labels already, before the times arrive
    const hle = s.meta.labels.indexOf("HighLevelEvent");
    const vis = state.visible = new Uint8Array(s.n);
    for (let i = 0; i < s.n; i++) if (s.nodeLabel[i] === hle) vis[i] = 1;
    state.view = "hles";
  }
  renderLegend();
  renderTypes();
  showLoader("Drawing…");
  await new Promise((r2) => setTimeout(r2, 0));
  lay.forcePos = null;
  lay.token++;
  lay.busy = false;
  const drawn = draw();
  if (lay.algo !== "force") state.graph.pause();     // the chosen layout is computed below
  hideLoader();
  renderAnalysis();
  setStatus(`${db}: ${(buf.byteLength / 1e6).toFixed(1)} MB in ${secs(tDown)}, ` +
            `drawn in ${secs(performance.now() - t0 - tDown)}` +
            (large ? ". Large case: sequence relationships are off and relationships are not drawn (Display)." : "."));
  renderChips();
  $("search").disabled = false;
  const timesLoaded = loadTimes(db, s);
  if (state.view === "hles") {
    await timesLoaded;
    if (state.s !== s || !state.times) return;
    showTimelineTab("hles");
    await applyFilters();
    renderViewBanner();
    $("btn-hle-show").setAttribute("aria-pressed", "true");
    state.userMoved = false;
    relayout();
    setStatus("High-level event chain: only the high-level events are shown. Back to full graph to see everything.");
    return;
  }
  if (lay.algo !== "force") timesLoaded.then(() => { if (state.s === s) runLayoutAlgo(); });
}

// Link style follows the number of SHOWN nodes, not the size of the case: more
// than LARGE_NODES shown = faint links without arrows, and none unless "Draw
// relationships" is on; fewer = the normal style, drawn. The high-level event
// chain and the event path are always drawn normally. "Draw relationships" set
// by hand (state.linkPref) wins over the automatic choice until the case is
// opened again. When links are not drawn, the selected node's own
// relationships still are (the others get a transparent color).
function shownNodeCount() {
  const vis = state.visible, s = state.s;
  if (!vis) return s.n;
  let k = 0;
  for (let i = 0; i < s.n; i++) if (vis[i]) k++;
  return k;
}

function linksDrawn() {
  const focused = state.view === "hles" || state.view === "path";
  if (focused) return true;
  return state.linkPref != null ? state.linkPref : (state.shownN ?? state.s.n) <= LARGE_NODES;
}

function linkStyle() {
  const focused = state.view === "hles" || state.view === "path";
  const big = (state.shownN ?? state.s.n) > LARGE_NODES && !focused;
  const drawn = linksDrawn();
  const selOnly = !drawn && state.selected != null;      // only the selected node's relationships
  return {
    linkOpacity: big && !selOnly ? 0.25 : 0.6,
    linkDefaultWidth: big && !selOnly ? 0.5 : 1,
    linkDefaultArrows: !big || selOnly,
    renderLinks: drawn || selOnly,
    // cosmos.gl fades links that are long on screen (to 0.25); with a node
    // selected its relationships must stay readable, so no fading then
    linkVisibilityMinTransparency: state.selected != null ? 1 : 0.25,
  };
}

function applyLinkStyle() {
  const g = state.graph;
  if (!g || !state.s) return;
  const cfg = linkStyle();
  $("opt-links").checked = linksDrawn();
  g.setConfigPartial(cfg);
  const selOnly = !linksDrawn() && state.selected != null;
  const links = state.linkArr;
  if (state.selected != null && links) {
    // the selected node's relationships in ink; the others keep the edge color
    // (or are transparent when relationships are not drawn)
    const i = state.selected, n = links.length / 2;
    const colors = new Float32Array(n * 4);
    const on = rgba(T.ink, 0.85);
    if (!selOnly) {
      const off = rgba(T.edge);
      for (let e = 0; e < n; e++) colors.set(off, e * 4);
    }
    let k = 0;
    for (let e = 0; e < n; e++) {
      if (links[2 * e] === i || links[2 * e + 1] === i) { colors.set(on, e * 4); k++; }
    }
    g.setLinkColors(colors);
    state.linkMasked = true;
    state.selLinkCount = k;
  } else if (state.linkMasked) {
    g.setLinkColors(new Float32Array(0));            // back to the default color
    state.linkMasked = false;
    state.selLinkCount = 0;
  }
  g.render(undefined, 0);
}

function draw() {
  const s = state.s;
  state.shownN = shownNodeCount();
  $("opt-links").checked = linksDrawn();
  const { links, count, wanted } = buildLinks();
  const big = s.n > LARGE_NODES;
  const graph = state.graph = new Cosmos.Graph($("graph"), {
    backgroundColor: T.canvas,
    pointDefaultColor: T.other,
    linkDefaultColor: T.edge,
    ...linkStyle(),
    scalePointsOnZoom: true,
    hoveredPointRingColor: T.ink,
    focusedPointRingColor: T.ink,
    pointGreyoutOpacity: 0.12,
    linkGreyoutOpacity: 0.04,
    showFPSMonitor: false,            // shown only while the layout runs (renderLayoutButton)
    fitViewOnInit: true,
    fitViewDelay: 1200,
    randomSeed: 20261202,
    attribution: "",
    onSimulationStart: () => { state.simRunning = true; state.simStart = performance.now(); renderLayoutButton(); },
    onSimulationTick: () => {
      if (state.contextLost) return;
      if (!state.simRunning) { state.simRunning = true; renderLayoutButton(); }
      if (performance.now() - state.lastFit > 1500) autoFit(400);   // follow the layout as it spreads
      if (performance.now() - state.labelDrawn > 120) scheduleLabels();
    },
    onSimulationEnd: () => { state.simRunning = false; renderLayoutButton(); autoFit(500); refreshLabelSample(); },
    onSimulationPause: () => { state.simRunning = false; renderLayoutButton(); refreshLabelSample(); },
    onSimulationUnpause: () => { state.simRunning = true; renderLayoutButton(); },
    onZoomStart: (_e, userDriven) => { if (userDriven) state.userMoved = true; },
    onZoom: () => scheduleLabels(),
    onZoomEnd: () => refreshLabelSample(),
    onPointMouseOver: (i) => { state.hoverIdx = i; showTooltip(i); },
    onPointMouseOut: () => { state.hoverIdx = null; hideTooltip(); },
    onPointClick: (i, _pos, e) => { if (!state.justDragged && !(e && (e.ctrlKey || e.metaKey))) select(i); },
    // Drag a node: the camera does not move, the layout keeps
    // running, and the dragged node is pinned (double-click unpins it)
    enableDrag: true,
    onDragStart: (e) => { state.drag = startGroupDrag(state.hoverIdx, e); hideTooltip(); },
    onDrag: (e) => { if (state.drag) { state.drag.moved = true; moveGroup(state.drag, e); } scheduleLabels(); },
    onDragEnd: () => {
      const d = state.drag;
      state.drag = null;
      if (!d || d.i == null || !d.moved) return;
      state.justDragged = true;                  // the click that ends a drag does not select
      setTimeout(() => { state.justDragged = false; }, 0);
      if (lay.algo === "force") {                // pins only matter while the force layout runs
        if (d.group) pinNodes([d.i, ...d.group]);
        else pinNode(d.i, true);
      }
      refreshLabelSample();
    },
    onBackgroundClick: (e) => {
      if (e && (e.ctrlKey || e.metaKey)) return;     // Ctrl + click/box = selection
      if (state.sel.size) clearSelection();
      closeInspector();
    },
  });
  const start = new Float32Array(state.positions);
  if (state.visible) for (let i = 0; i < s.n; i++) if (!state.visible[i]) start[2 * i] = start[2 * i + 1] = NaN;
  graph.setPointPositions(start);
  state.pinned = new Set();
  state.labelAlways = new Set();
  state.sel = new Set();
  renderSelection();
  if (!state.dblBound) { state.dblBound = true; $("graph").addEventListener("dblclick", onGraphDblClick, true); }
  graph.setPointColors(pointColors());
  graph.setPointSizes(state.sizes = pointSizes());
  graph.setLinks(links);
  graph.render();
  state.simRunning = true;
  watchContext();
  renderLayoutButton();
  renderCounts();
  updateLabelTrack();
  return { count, wanted };
}

// A GPU reset ends the WebGL context: say so instead of showing an empty canvas
function watchContext() {
  const canvas = $("graph").querySelector("canvas");
  if (!canvas) { setTimeout(watchContext, 100); return; }
  if (canvas.dataset.watched) return;
  canvas.dataset.watched = "1";
  canvas.addEventListener("webglcontextlost", () => {
    state.contextLost = true;
    state.simRunning = false;
    renderLayoutButton();
    $("btn-layout").disabled = true;
    setStatus("The GPU stopped drawing this graph (WebGL context lost). The browser may now block WebGL " +
              "for this site: restart it before trying again, with fewer relationship types.", true);
  });
}

// Fit again until the user pans or zooms: the first fit is wrong when the page
// was hidden (a tab opened in the background has no size yet) and the layout
// keeps spreading after it.
function autoFit(duration) {
  if (!state.graph || state.userMoved || document.hidden) return;
  state.lastFit = performance.now();
  fitShown(duration);
}

// Fit the view to the shown nodes (hidden nodes keep their place far away, so
// fitView alone may show a few filtered nodes as dots in an empty area)
function fitShown(duration = 500) {
  const g = state.graph, vis = state.visible;
  if (!g) return;
  if (!vis) { g.fitView(duration, undefined, true); return; }
  const idx = [];
  let maxSize = 0;
  for (let i = 0; i < vis.length; i++) {
    if (!vis[i]) continue;
    idx.push(i);
    if (state.sizes && state.sizes[i] > maxSize) maxSize = state.sizes[i];
  }
  if (!idx.length) return;
  g.fitViewByPointIndices(idx, duration, 0.1, true);
  // A few close nodes make the fit zoom far in, and points grow with the zoom:
  // keep the biggest shown node at most ±1/6 of the graph area high
  const cap = maxSize ? $("graph").clientHeight / 6 / maxSize : Infinity;
  setTimeout(() => {
    if (state.graph === g && g.getZoomLevel() > cap) g.zoom(cap, 200);
  }, duration + 30);
}
document.addEventListener("visibilitychange", () => autoFit(0));

function renderLayoutButton() {
  $("btn-layout").disabled = !state.graph || state.contextLost || lay.busy;
  $("btn-layout").textContent = lay.algo !== "force" ? (lay.busy ? "Computing layout…" : "Run layout")
    : state.simRunning ? "Pause layout" : "Run layout";
  $("btn-layout").title = lay.algo !== "force" ? `Compute the ${LAYOUT_NAMES[lay.algo]} layout again for the shown nodes`
    : "Run or pause the force-directed layout (GPU)";
  syncFpsMonitor();
}

// FPS monitor (top right of the graph) only while the layout runs; it closes
// itself when the layout ends or is paused. Display > FPS monitor turns it off.
function syncFpsMonitor() {
  const g = state.graph;
  if (!g) return;
  const want = state.simRunning && !state.contextLost && $("opt-fps").checked;
  if (!!g.config.showFPSMonitor !== want) g.setConfigPartial({ showFPSMonitor: want });
}

function shownCount() {
  const s = state.s, vis = state.visible;
  if (!vis) return s.n;
  let k = 0;
  for (let i = 0; i < s.n; i++) k += vis[i];
  return k;
}

const PENCIL_ICON = '<svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true" fill="none" stroke="currentColor" ' +
  'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M11 2.5 13.5 5 5.5 13H3v-2.5z"/><path d="M9.5 4 12 6.5"/></svg>';

// Relationships per node in the layout (LINK_CAP): input in Filter view > Relationships
function renderLinkCap() {
  const input = $("opt-link-cap");
  if (document.activeElement !== input) input.value = LINK_CAP;
  input.classList.remove("invalid");
  $("link-cap-warn").hidden = LINK_CAP <= LINK_CAP_RISKY;
}

function setLinkCap(value) {
  const v = Math.round(Number(value));
  if (!Number.isFinite(v) || v < LINK_CAP_MIN || v > LINK_CAP_MAX) { $("opt-link-cap").classList.add("invalid"); return false; }
  if (v !== LINK_CAP) {
    LINK_CAP = v;
    if (v === LINK_CAP_DEFAULT) localStorage.removeItem("webdft.linkCap"); else localStorage.setItem("webdft.linkCap", String(v));
    const g = state.graph;
    if (g && state.s) {
      const wasRunning = g.isSimulationRunning;
      g.setLinks(buildLinks().links);
      state.linkMasked = false;
      applyLinkStyle();
      g.render(undefined, 0);
      if (wasRunning && !g.isSimulationRunning) g.unpause();
      renderCounts();
      setStatus(`Relationships per node in the layout: ${fmt(v)}; ${state.linkCount.wanted > state.linkCount.count
        ? `${fmt(state.linkCount.wanted - state.linkCount.count)} hub relationships left out` : "every shown relationship is in the layout"}.`);
    }
  }
  renderLinkCap();
  return true;
}

// The pencil in the status bar: open the Graph panel at "Most relationships per node"
function editLinkCap() {
  if ($("graph-float").hidden) $("btn-overlays").click();
  if ($("graph-panel-body").hidden) $("btn-graph-panel").click();
  if ($("display-body").hidden) $("btn-display").click();
  const input = $("opt-link-cap");
  input.scrollIntoView({ block: "center", behavior: "smooth" });
  input.focus();
  input.select();
}

function renderCounts() {
  const s = state.s, lc = state.linkCount;
  $("btn-export-graph").disabled = !s;
  if (!s) { $("counts").textContent = ""; return; }
  const left = lc && lc.wanted > lc.count ? lc.wanted - lc.count : 0;
  const shown = shownCount();
  $("counts").innerHTML = esc(`${shown === s.n ? fmt(s.n) : `${fmt(shown)}/${fmt(s.n)}`} nodes · ` +
    `${fmt(s.m)} relationships, ${fmt(lc ? lc.count : 0)} in the layout`) +
    (left ? esc(` (${fmt(left)} hub relationships left out`) +
      `<button type="button" class="sb-btn sb-edit" data-edit-link-cap title="Change the limit of ${esc(fmt(LINK_CAP))} relationships per node in the layout" ` +
      `aria-label="Change the limit of relationships per node">${PENCIL_ICON}</button>)` : "");
}

function renderLegend() { renderColorLegend(); }

// Floating legend of the node colors at the top right of the graph (counts of the
// shown nodes). Label colors = one row per node label with a check box: it is also
// the node label filter (shown/total when filtered). Anomaly = Anomaly / Not anomaly,
// Community = C1..C8; there a last row says to switch to Label colors to filter.
// Rows marked data-pic go into the exported pictures (data-count = shown nodes).
// The header folds it (kept per browser). Also draws the Relationships section.
function renderColorLegend() {
  const s = state.s, el = $("color-legend");
  $("graph-panel").hidden = !s;
  const gOpen = localStorage.getItem("webdft.graphPanelOpen") !== "0";
  $("graph-panel-body").hidden = !gOpen;
  $("btn-graph-panel").setAttribute("aria-expanded", String(gOpen));
  $("graph-panel-sub").textContent = gOpen ? "" : `color by ${state.colorMode} · ${LAYOUT_NAMES[lay.algo].toLowerCase()}`;
  if (!s) { el.hidden = true; return; }
  const vis = state.visible, open = localStorage.getItem("webdft.legendOpen") !== "0";
  let rows = [], labelRows = null, n = 0;
  if (state.colorMode === "community" && commResult()) {
    ({ rows, n } = communityLegend());
  } else if (state.colorMode === "anomaly") {
    let a = 0;
    for (let i = 0; i < s.n; i++) {
      if (vis && !vis[i]) continue;
      n++;
      if (s.nodeFlags[i] & FLAG.anomaly) a++;
    }
    rows = [["Anomaly", T.palette[7], a], ["Not anomaly", T.other, n - a]];
  } else {
    const shown = new Uint32Array(s.meta.labels.length);
    for (let i = 0; i < s.n; i++) if (!vis || vis[i]) shown[s.nodeLabel[i]]++;
    labelRows = s.meta.labels.map((l, k) => [l, k, s.meta.label_counts[l] || 0, shown[k]]).sort((x, y) => y[2] - x[2]);
    n = labelRows.reduce((t, r) => t + (state.labelHidden[r[1]] ? 0 : r[3]), 0);
  }
  $("color-legend-total").textContent = `${fmt(n)} nodes`;
  $("btn-legend").title = `${state.colorMode === "anomaly" ? "Anomaly" : state.colorMode === "community" ? "Community" : "Label"} colors: show or hide the legend`;
  if (labelRows) {
    $("color-legend-list").innerHTML = labelRows.map(([l, k, c, sh]) => {
      const off = state.labelHidden[k], pic = !off && sh > 0;
      return `<li class="${off ? "off" : ""}"${pic ? ` data-pic data-count="${sh}"` : ""}><label title="Show or hide ${esc(l)} nodes">` +
        `<input type="checkbox" data-label="${k}" ${off ? "" : "checked"}>` +
        `<span class="sw" style="background:${labelColor(l)}"></span><span class="nm">${esc(l)}</span>` +
        `<span class="n">${!off && vis && sh !== c ? `${fmt(sh)}/` : ""}${fmt(c)}</span></label></li>`;
    }).join("");
  } else {
    $("color-legend-list").innerHTML = rows.map(([name, color, c, node, tip]) =>
      `<li data-pic data-count="${c}"${node >= 0 ? ` data-node="${node}" title="${esc(tip || `Select the hub: ${name}`)}"` : ""}><span class="sw" style="background:${color}"></span><span class="nm"${node >= 0 ? "" : ` title="${esc(name)}"`}>${esc(name)}</span>` +
      `<span class="n">${fmt(c)}</span></li>`).join("") +
      `<li class="legend-note">Switch to Label colors to show or hide node labels.</li>`;
  }
  $("color-legend-list").hidden = !open;
  $("btn-legend").setAttribute("aria-expanded", String(open));
  el.hidden = false;
  renderRelPanel();
}

// Relationships section under the legend: one check box per relationship type
// (closed by default; kept per browser)
function renderRelPanel() {
  const s = state.s, el = $("rel-panel");
  el.hidden = !s;
  if (!s) return;
  const open = localStorage.getItem("webdft.relPanelOpen") === "1";
  $("rel-panel-body").hidden = !open;
  $("btn-rel-panel").setAttribute("aria-expanded", String(open));
  const all = s.meta.rel_types.length, on = s.meta.rel_types.filter((t) => state.shownTypes.has(t)).length;
  $("rel-panel-total").textContent = on === all ? `${fmt(all)} types` : `${fmt(on)}/${fmt(all)} types`;
}

function renderTypes() {
  const s = state.s;
  $("types").innerHTML = s.meta.rel_types.map((t) => {
    const on = state.shownTypes.has(t);
    return `<li class="${on ? "" : "off"}"><label><input type="checkbox" value="${esc(t)}" ${on ? "checked" : ""}>` +
      `<span>${esc(t)}</span><span class="n">${fmt(s.meta.rel_counts[t] || 0)}</span></label></li>`;
  }).join("");
  renderRelPanel();
}

// ---------------------------------------------------------------- filters

function filterGraph() {
  const s = state.s, t = state.times;
  return { n: s.n, nodeLabel: s.nodeLabel, kind: t ? t.kind : new Uint8Array(s.n),
           tMin: t ? t.tMin : null, tMax: t ? t.tMax : null,
           lkind: state.lkind, offset: state.csr.offset, edge: state.csr.edge, src: s.src, dst: s.dst };
}

// Large cases: cosmos.gl needs ±2 s to take new positions or relationships of
// ±875k nodes (wheeler: positions 1.9 s, relationships 1.6 s, our part ±0.5 s),
// so show that it is working before the page blocks.
// Returns a promise that resolves once the filters are applied.
function applyFilters() {
  if (!state.s || state.s.n <= LARGE_NODES) { applyFiltersNow(); return Promise.resolve(); }
  showLoader("Applying filters…");
  return new Promise((resolve) => setTimeout(() => {
    try { applyFiltersNow(); } finally { hideLoader(); resolve(); }
  }, 30));
}

// Recompute the shown nodes and hand cosmos.gl the new positions (a hidden
// node gets NaN = absent, its position kept aside in state.positions) and the
// relationships between shown nodes. The layout is not restarted.
function applyFiltersNow() {
  const s = state.s, g = state.graph;
  if (!s || !g) return;
  const prev = state.visible;
  const chain = state.view === "hles", onPath = state.view === "path" && pathS.nodeMask;
  const anyNode = chain || onPath || !!state.range || !!state.kwMatch || state.labelHidden.some(Boolean);
  const vis = anyNode ? GraphFilters.visible(filterGraph(), state.labelHidden, state.range, state.kwMatch) : null;
  if (chain) {             // high-level event chain: only HighLevelEvent nodes
    const kind = state.times.kind;
    for (let i = 0; i < s.n; i++) if (kind[i] !== GraphFilters.KIND_HLE) vis[i] = 0;
  }
  if (onPath) {            // event path: only the nodes of the listed paths
    const mask = pathS.nodeMask;
    for (let i = 0; i < s.n; i++) if (!mask[i]) vis[i] = 0;
  }
  let changed = !prev !== !vis;
  if (!changed && vis) for (let i = 0; i < s.n; i++) if (prev[i] !== vis[i]) { changed = true; break; }
  const wasRunning = state.simRunning;
  if (changed) {
    const cur = g.getPointPositionsArray(), saved = state.positions;
    for (let i = 0; i < s.n; i++) {
      if (prev && !prev[i]) continue;
      saved[2 * i] = cur[2 * i];
      saved[2 * i + 1] = cur[2 * i + 1];
    }
    const pos = new Float32Array(saved);
    if (vis) for (let i = 0; i < s.n; i++) if (!vis[i]) pos[2 * i] = pos[2 * i + 1] = NaN;
    state.visible = vis;
    g.setPointPositions(pos, true);
  }
  g.setLinks(buildLinks().links);
  state.shownN = shownNodeCount();
  state.linkMasked = false;              // new links: the colors start over
  applyLinkStyle();
  g.render(undefined, 0);
  if (wasRunning && !g.isSimulationRunning) g.unpause();
  if (state.selected != null && vis && !vis[state.selected]) closeInspector();
  if (vis && state.sel.size) {
    let dropped = 0;
    for (const i of [...state.sel]) if (!vis[i]) { state.sel.delete(i); dropped++; }
    if (dropped) applySelection();
  }
  if (changed) updateLabelTrack();
  renderLegend();
  renderTypes();
  renderCounts();
  renderChips();
  renderTimeSection();
  if (changed) timelineChanged();
  renderViewBanner();
}

// Active filter bar under the top bar: one chip per filter,
// x removes it; "Clear all" from two chips; "None active" without filters
function renderChips() {
  const s = state.s, chips = [];   // [kind, value, chip kind, chip value, title, swatch color]
  if (s) {
    if (state.range) {
      const text = `${GraphFilters.formatTime(state.range[0])} – ${GraphFilters.formatTime(state.range[1])}`;
      chips.push(["time", "", "Time", text, `Time range (UTC): ${text}`, null]);
    }
    state.keywords.forEach((k) => chips.push(["keyword", k, "Keyword", `"${k}"`, `Keyword: ${k}`, null]));
    s.meta.labels.forEach((l, k) => {
      if (state.labelHidden[k]) {
        chips.push(["label", k, "Hidden node", l, `Nodes with label ${l} are hidden`,
                    state.colorMode === "label" ? labelColor(l) : null]);
      }
    });
    s.meta.rel_types.forEach((t) => {
      if (state.view === "hles" && t === "FOLLOWED_BY") return;   // the chain always shows it
      if (!state.shownTypes.has(t)) chips.push(["type", t, "Hidden relationship", t, `Relationships ${t} are hidden`, null]);
    });
  }
  $("filter-chips").innerHTML = chips.map(([kind, val, ckind, cval, title, color]) =>
    `<li class="fchip" title="${esc(title)}">` +
    (color ? `<span class="sw" style="background:${color}"></span>` : "") +
    `<span class="fchip-kind">${esc(ckind)}</span><span class="fchip-val">${esc(cval)}</span>` +
    `<button type="button" data-clear="${kind}" data-value="${esc(val)}" ` +
    `aria-label="Remove filter: ${esc(ckind)} ${esc(cval)}" title="Remove this filter">×</button></li>`).join("");
  $("filter-empty").hidden = chips.length > 0;
  $("btn-filters-clear").hidden = chips.length < 2;
}

function clearFilter(kind, value) {
  const s = state.s;
  if (!s) return;
  if (kind === "keyword") { setKeywords(state.keywords.filter((k) => k !== value)); return; }
  if (kind === "time" || kind === "all") setRange(null, false);
  if (kind === "label") state.labelHidden[Number(value)] = 0;
  if (kind === "type") state.shownTypes.add(value);
  if (kind === "all") {
    state.labelHidden.fill(0);
    state.shownTypes = new Set(s.meta.rel_types);
    state.keywords = [];
    state.kwMatch = state.kwKeep = null;
    state.kwToken++;
  }
  applyFilters();
}

// ---------------------------------------------------------------- keywords
// The server keeps a text index per case (full name + every property value,
// lowercase; built once, wheeler ±150 s) and answers which nodes contain every
// keyword; the rule that also shows linked nodes is GraphFilters.keywordMask.

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function searchNodes(s, keywords, token) {
  for (;;) {
    const res = await fetch("api/search", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ db: state.db, built_at: s.meta.built_at, keywords }),
    });
    const body = await res.json().catch(() => ({}));
    if (state.s !== s || state.kwToken !== token) return null;
    if (res.status === 202) {
      showLoader(`Indexing the node text for search (once per case): ${fmt(body.done)} of ${fmt(body.total)} nodes`,
                 body.total ? body.done / body.total : null);
      await sleep(1000);
      if (state.s !== s || state.kwToken !== token) return null;
      continue;
    }
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    const bin = atob(body.indices);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const view = new DataView(bytes.buffer), match = new Uint8Array(s.n);
    for (let k = 0; k < body.count; k++) match[view.getUint32(4 * k, true)] = 1;
    return { match, count: body.count };
  }
}

async function setKeywords(list) {
  const s = state.s;
  if (!s) return;
  const token = ++state.kwToken;
  if (!list.length) {
    state.keywords = [];
    state.kwMatch = state.kwKeep = null;
    applyFilters();
    return;
  }
  $("search").disabled = true;
  showLoader("Searching…");
  try {
    const found = await searchNodes(s, list, token);
    if (!found) return;
    state.keywords = list;
    state.kwMatch = found.match;
    state.kwKeep = GraphFilters.keywordMask(filterGraph(), found.match);
    hideLoader();
    await applyFilters();
    if (state.kwToken !== token) return;
    state.userMoved = false;          // a new keyword = a new view: fit it
    autoFit(500);
    const quoted = list.map((k) => `"${k}"`).join(" and ");
    setStatus(found.count
      ? `${fmt(found.count)} nodes contain ${quoted}; ${fmt(shownCount())} nodes shown (with linked events and entities).`
      : `No node contains ${quoted}.`, !found.count);
  } catch (e) {
    if (state.kwToken === token) { hideLoader(); setStatus(`Search failed: ${e.message}`, true); }
  } finally {
    if (state.s === s && state.kwToken === token) $("search").disabled = false;
  }
}

function addKeyword(raw) {
  const k = raw.trim();
  if (!k || !state.s) return;
  $("search").value = "";
  if (state.keywords.some((x) => x.toLowerCase() === k.toLowerCase())) return;
  setKeywords([...state.keywords, k]);
}

// ---------------------------------------------------------------- node labels
// cosmos.gl draws no text, so labels are HTML over the canvas (#labels). Only
// the most connected shown nodes are candidates (LABEL_TRACK, highest degree
// first; the selected node always), their positions read back from the GPU by
// cosmos.gl's point tracker. A label is drawn when its node is at least
// LABEL_MIN_R px on screen (the LABEL_HUBS most connected: at any size) (so zooming in shows more), on screen, and not over
// a label already placed (more connected nodes win), at most LABEL_MAX.
// Texts come from /api/nodes (fetched for the nodes about to be labeled).

const LABEL_HUBS = 10;          // most connected shown nodes: labeled at any size
const LABEL_GAP = 8;            // free space kept around each label (px)
const LABEL_TRACK = 2000, LABEL_MAX = 60, LABEL_MIN_R = 4, LABEL_CHARS = 32, LABEL_H = 16;

// Shown nodes with the highest degree (degree threshold from a count per
// degree, then sorted: no sort of all 875k nodes)
function updateLabelTrack() {
  const s = state.s, g = state.graph;
  if (!s || !g) return;
  const vis = state.visible, off = state.csr.offset, cap = 4096;
  const count = new Uint32Array(cap + 1);
  for (let i = 0; i < s.n; i++) if (!vis || vis[i]) count[Math.min(cap, off[i + 1] - off[i])]++;
  let min = cap, total = 0;
  for (; min > 0; min--) { total += count[min]; if (total >= LABEL_TRACK) break; }
  const idx = [];
  for (let i = 0; i < s.n; i++) if ((!vis || vis[i]) && off[i + 1] - off[i] >= min) idx.push(i);
  idx.sort((a, b) => (off[b + 1] - off[b]) - (off[a + 1] - off[a]) || a - b);
  idx.length = Math.min(idx.length, LABEL_TRACK);
  state.labelHubs = new Set(idx.slice(0, LABEL_HUBS));
  if (state.selected != null && !idx.includes(state.selected)) idx.push(state.selected);
  for (const i of state.labelAlways) if (!idx.includes(i)) idx.push(i);
  state.labelTrack = idx;
  state.labelTrackSet = new Set(idx);
  g.trackPointPositionsByIndices(idx);
  refreshLabelSample();
}

// Shown nodes on screen that are at least LABEL_MIN_R px, most connected first
// (at most LABEL_LOCAL): Map index -> [x, y] in space coordinates. cosmos.gl's
// own sampler (getSampledPointPositionsMap) keeps one point per cell, mostly the
// small Page nodes, so it misses the more connected nodes next to them.
const LABEL_LOCAL = 400;
function onScreenCandidates(g, W, H) {
  const out = new Map(), s = state.s, vis = state.visible, sizes = state.sizes, off = state.csr.offset;
  const pos = g.getPointPositionsArray();
  if (!pos.length) return out;
  const a = g.screenToSpacePosition([0, 0]), b = g.screenToSpacePosition([W, H]);
  const x0 = Math.min(a[0], b[0]), x1 = Math.max(a[0], b[0]), y0 = Math.min(a[1], b[1]), y1 = Math.max(a[1], b[1]);
  const perUnit = g.spaceToScreenRadius(100) / 100;          // screen px per unit of point radius
  const minSize = (2 * LABEL_MIN_R) / perUnit;               // point size (diameter) needed
  const cand = [];
  for (let i = 0; i < s.n; i++) {
    if (sizes[i] < minSize || (vis && !vis[i])) continue;
    const x = pos[2 * i], y = pos[2 * i + 1];
    if (x >= x0 && x <= x1 && y >= y0 && y <= y1) cand.push(i);
  }
  cand.sort((p, q) => (off[q + 1] - off[q]) - (off[p + 1] - off[p]) || p - q);
  for (let k = 0; k < Math.min(cand.length, LABEL_LOCAL); k++) {
    const i = cand[k];
    out.set(i, [pos[2 * i], pos[2 * i + 1]]);
  }
  return out;
}

function refreshLabelSample() {
  state.labelSampleStale = true;
  scheduleLabels();
}

function scheduleLabels() {
  if (!state.labelFrame) state.labelFrame = requestAnimationFrame(renderLabels);
}

let labelCtx = null;
const labelWidths = new Map();
function labelWidth(text) {
  let w = labelWidths.get(text);
  if (w === undefined) {
    if (!labelCtx) labelCtx = document.createElement("canvas").getContext("2d");
    labelCtx.font = `12px ${getComputedStyle(document.body).fontFamily}`;
    w = Math.ceil(labelCtx.measureText(text).width) + 4;
    if (labelWidths.size > 20000) labelWidths.clear();
    labelWidths.set(text, w);
  }
  return w;
}

function renderLabels() {
  state.labelFrame = 0;
  state.labelDrawn = performance.now();
  const box = $("labels"), g = state.graph;
  const placed = [], want = [];
  const labelsOff = state.labelMode === "off";
  if (g && state.labelTrack && !state.contextLost && (!labelsOff || state.labelAlways.size)) {
    const pos = g.getTrackedPointPositionsMap({ nonBlocking: true });   // the first read blocks, later ones are cached + refreshed
    // plus the most connected nodes on screen, so zooming in also labels local
    // nodes that are not among the most connected of the whole graph
    // Reading every position back is ±40 ms on wheeler, so the on-screen nodes are
    // found again only when the view settles (labelSampleStale: zoom/pan end,
    // layout stop, filters); while the layout runs points move, so only the
    // tracked nodes are labeled.
    if (state.simRunning || labelsOff) state.labelSampled = new Map();
    else if (state.labelSampleStale) {
      state.labelSampled = onScreenCandidates(g, box.clientWidth, box.clientHeight);
      state.labelSampleStale = false;
    }
    const sampled = state.labelSampled;
    const off = state.csr.offset, deg = (v) => off[v + 1] - off[v];
    const extra = [...sampled.keys()].filter((i) => !state.labelTrackSet.has(i)).sort((a, b) => deg(b) - deg(a) || a - b);
    const merged = [], track = labelsOff ? [] : state.labelTrack;
    for (let a = 0, b = 0; a < track.length || b < extra.length;) {
      if (b >= extra.length || (a < track.length && deg(track[a]) >= deg(extra[b]))) merged.push(track[a++]);
      else merged.push(extra[b++]);
    }
    const W = box.clientWidth, H = box.clientHeight, vis = state.visible;
    // forced first: the selected node (bold), then the always-shown labels
    const sel = labelsOff ? null : state.selected;          // labels Off: only the always-shown ones
    const forcedList = [...(sel != null ? [sel] : []), ...[...state.labelAlways].filter((i) => i !== sel)];
    const forcedSet = new Set(forcedList);
    const order = [...forcedList, ...merged];
    for (let k = 0; k < order.length; k++) {
      const i = order[k];
      const forced = k < forcedList.length;
      if (!forced && (placed.length >= LABEL_MAX || forcedSet.has(i))) { if (placed.length >= LABEL_MAX) break; continue; }
      if (vis && !vis[i]) continue;
      const p = pos.get(i) || sampled.get(i);
      if (!p || !Number.isFinite(p[0])) continue;
      const r = g.spaceToScreenRadius(state.sizes[i] / 2);
      if (!forced && r < LABEL_MIN_R && !state.labelHubs.has(i)) continue;
      const [x, y] = g.spaceToScreenPosition(p);
      if (x < -r || x > W + r || y < -LABEL_H || y > H + LABEL_H) continue;
      const q = state.props.get(i);
      if (!q) { if (!state.labelAsked.has(i)) want.push(i); continue; }
      const text = shorten(fullCaption(q.labels, q.props), LABEL_CHARS);
      const w = labelWidth(text), bx = x + r + 3, by = y - LABEL_H / 2;
      const G = LABEL_GAP;
      if (!forced && placed.some((b) => bx < b.x + b.w + G && bx + w + G > b.x && by < b.y + LABEL_H + G && by + LABEL_H + G > b.y)) continue;
      placed.push({ x: bx, y: by, w, text, sel: i === state.selected });
    }
  }
  const kids = box.children;
  for (let k = 0; k < placed.length; k++) {
    const b = placed[k];
    let d = kids[k];
    if (!d) { d = document.createElement("div"); d.className = "nlabel"; box.append(d); }
    if (d.textContent !== b.text) d.textContent = b.text;
    d.classList.toggle("sel", b.sel);
    d.style.transform = `translate(${Math.round(b.x)}px, ${Math.round(b.y)}px)`;
  }
  while (kids.length > placed.length) box.lastChild.remove();
  if (want.length) {
    const part = want.slice(0, 300);
    part.forEach((i) => state.labelAsked.add(i));
    const s = state.s;
    fetchProps(part).then(() => { if (state.s === s) scheduleLabels(); }).catch(() => {});
  }
}

function setLabelMode(mode) {
  state.labelMode = mode;
  localStorage.setItem("webdft.labels", mode);
  document.querySelectorAll("[data-labels]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.labels === mode)));
  scheduleLabels();
}

// ---------------------------------------------------------------- rotation
// cosmos.gl's camera (d3-zoom) has no rotation, and a CSS-rotated canvas would
// break hover and click, so rotating turns the node positions (shown and
// hidden) around the centre of the view: the picture turns, labels, hover and
// the layout stay right. Positive = clockwise on screen. Large cases apply the
// angle when the slider is released (cosmos.gl takes ±2 s for 875k positions).

function rotateBy(deg) {
  const g = state.graph, s = state.s;
  if (!g || !s || !deg) return;
  const box = $("graph");
  const c = g.screenToSpacePosition([box.clientWidth / 2, box.clientHeight / 2]);
  const p0 = g.spaceToScreenPosition(c), p1 = g.spaceToScreenPosition([c[0], c[1] + 1]);
  const sign = p1[1] > p0[1] ? 1 : -1;            // space y down (as the screen) or up
  const t = sign * deg * Math.PI / 180, cos = Math.cos(t), sin = Math.sin(t);
  const cur = g.getPointPositionsArray(), saved = state.positions, vis = state.visible;
  const wasRunning = state.simRunning;
  for (let i = 0; i < s.n; i++) {
    if (!vis || vis[i]) { saved[2 * i] = cur[2 * i]; saved[2 * i + 1] = cur[2 * i + 1]; }
    const dx = saved[2 * i] - c[0], dy = saved[2 * i + 1] - c[1];
    saved[2 * i] = c[0] + dx * cos - dy * sin;
    saved[2 * i + 1] = c[1] + dx * sin + dy * cos;
  }
  const pos = new Float32Array(saved);
  if (vis) for (let i = 0; i < s.n; i++) if (!vis[i]) pos[2 * i] = pos[2 * i + 1] = NaN;
  g.setPointPositions(pos, true);
  g.render(undefined, 0);
  if (wasRunning && !g.isSimulationRunning) g.unpause();
  refreshLabelSample();
}

function renderRotation() {
  const a = state.rotationTarget;
  $("rotate-angle").value = String(a);
  $("rotate-angle-val").textContent = `${a}°`;
  $("btn-rotate-reset").disabled = a === 0;
  $("btn-rotate").classList.toggle("rotated", a !== 0);
  $("btn-rotate").querySelector("svg").style.transform = a ? `rotate(${a}deg)` : "";
}

// Turn the graph to angle (degrees, -180..180, relative to the case as loaded)
function setRotation(angle, now = true) {
  state.rotationTarget = Math.max(-180, Math.min(180, Math.round(angle)));
  renderRotation();
  if (!now) return;
  const delta = state.rotationTarget - state.rotation;
  if (!delta || !state.graph) return;
  const big = state.s && state.s.n > LARGE_NODES;
  const run = () => { rotateBy(state.rotationTarget - state.rotation); state.rotation = state.rotationTarget; };
  if (!big) { run(); return; }
  showLoader("Rotating…");
  setTimeout(() => { try { run(); } finally { hideLoader(); } }, 30);
}

function toggleRotatePanel(open = $("rotate-panel").hidden) {
  $("rotate-panel").hidden = !open;
  $("btn-rotate").setAttribute("aria-expanded", String(open));
}

function bindRotation() {
  let frame = 0;
  $("btn-rotate").addEventListener("click", (e) => { e.stopPropagation(); toggleRotatePanel(); });
  $("rotate-angle").addEventListener("input", (e) => {
    const big = state.s && state.s.n > LARGE_NODES;
    setRotation(Number(e.target.value), false);
    if (big || frame) return;                      // large: applied on release ("change")
    frame = requestAnimationFrame(() => { frame = 0; setRotation(state.rotationTarget); });
  });
  $("rotate-angle").addEventListener("change", (e) => setRotation(Number(e.target.value)));
  $("btn-rotate-reset").addEventListener("click", () => setRotation(0));
  document.addEventListener("click", (e) => {
    if (!$("rotate-panel").hidden && !e.target.closest("#rotate-panel, #btn-rotate")) toggleRotatePanel(false);
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("rotate-panel").hidden) toggleRotatePanel(false);
  });
}

// ---------------------------------------------------------------- analysis
// "Analysis" section at the top of the sidebar (open by default): case facts + steps. Anomaly detection and
// event reconstruction run on the server as jobs (cases.py). When it ends the case is opened again (new structure: :Detected,
// anomaly flags) and colored by anomaly.

const analysis = { info: null, job: null, busy: false, token: 0, levels: null, levelsKey: null, checked: null };
// Event levels (pipeline.HLE_LEVELS) for the reconstruction; anomaly = low and up + no level
const HLE_LEVELS = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"],
                    ["informational", "Informational"], ["none", "No level"], ["unrecognized", "Unrecognized"]];
const ANOMALY_LEVELS = new Set(["critical", "high", "medium", "low", "none"]);

function analysisOpen() { return $("btn-analysis").getAttribute("aria-expanded") === "true"; }

function toggleAnalysis(open = !analysisOpen()) {
  $("btn-analysis").setAttribute("aria-expanded", String(open));
  $("analysis-panel").hidden = !open;
  if (!open) hideHelp(true);
  if (open) loadCaseInfo();
}

const shortTime = (v) => (v ? String(v).replace("T", " ").replace(/\.\d+/, "").replace(/(\+00:00|Z)$/, " UTC") : "-");

async function loadCaseInfo() {
  const db = state.db, token = ++analysis.token;
  if (!db) return;
  try {
    const res = await fetch(`api/case?db=${encodeURIComponent(db)}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    if (token !== analysis.token || state.db !== db) return;
    analysis.info = body.case;
    analysis.job = body.job;
    renderAnalysis();
    loadLevels();
    if (body.job && body.job.status === "running" && !analysis.busy) runJob(db, body.job);   // resumed after a reload
  } catch (e) {
    if (token === analysis.token) { analysis.info = null; renderAnalysis(`Could not read the case: ${e.message}`); }
  }
}

// ---- density and average degree of a graph (Analysis > case facts, communities).
// Read as undirected and simple, like the other analyses: a pair of nodes counts
// once however many relationships link it, self loops are ignored.
// density = links / (n(n-1)/2), average degree = 2 links / n.
const DENSITY_HELP = "How many of all the possible links between nodes are there: 0 = none, 1 = every node linked to every other.";
const AVG_DEGREE_HELP = "How many other nodes a node is linked to, on average.";
const densityCache = { key: null, value: null, shownKey: null, shown: null };

function densityOf(n, links) {
  return { density: n > 1 ? links / (n * (n - 1) / 2) : 0, avg: n ? 2 * links / n : 0 };
}

const plural = (k, word) => `${fmt(k)} ${word}${k === 1 ? "" : "s"}`;

function fmtDensity(d) {
  return !d ? "0" : d >= 0.001 ? d.toFixed(4) : d.toExponential(2);
}

// Distinct node pairs among the relationships that pass ok(i)
function distinctPairs(ok) {
  const s = state.s;
  let raw = 0;
  for (let i = 0; i < s.m; i++) if (ok(i)) raw++;
  const keys = new Float64Array(raw);
  let k = 0;
  for (let i = 0; i < s.m; i++) {
    if (!ok(i)) continue;
    const a = s.src[i], b = s.dst[i];
    if (a !== b) keys[k++] = a < b ? a * s.n + b : b * s.n + a;
  }
  const sorted = keys.subarray(0, k).sort();
  let pairs = 0;
  for (let q = 0; q < sorted.length; q++) if (q === 0 || sorted[q] !== sorted[q - 1]) pairs++;
  return { raw, pairs };
}

function caseDensity() {
  const s = state.s, key = `${state.db}|${s.meta.built_at}`;
  if (densityCache.key !== key) {
    const { pairs } = distinctPairs(() => true);
    densityCache.key = key;
    densityCache.value = { n: s.n, links: pairs, ...densityOf(s.n, pairs) };
  }
  return densityCache.value;
}

// The shown graph (filters and view), only while the Analysis panel is open
function shownDensity() {
  const s = state.s;
  if (!state.visible && state.view == null && state.shownTypes.size === s.meta.rel_types.length) return null;
  if (!analysisOpen()) return densityCache.shown;
  const n = state.shownN ?? shownNodeCount(), ok = shownEdgeFn();
  let raw = 0;
  for (let i = 0; i < s.m; i++) if (ok(i)) raw++;
  const key = `${state.db}|${s.meta.built_at}|${n}|${raw}|${state.view}|${[...state.shownTypes].sort().join(",")}`;
  if (densityCache.shownKey !== key) {
    const { pairs } = distinctPairs(ok);
    densityCache.shownKey = key;
    densityCache.shown = { n, raw, links: pairs, ...densityOf(n, pairs) };
  }
  return densityCache.shown;
}

function renderAnalysis(error = "") {
  $("analysis-section").hidden = !state.db;
  if (!state.db) return;
  const info = analysis.info, stage = info ? info.stage : null;
  $("analysis-stage").textContent = !info ? "" : stage === "imported" ? "graph only" : stage || "";
  const facts = [];
  if (info) {
    const file = String(info.source_csv || "").split(/[\\/]/).pop();
    facts.push(["File", file || "-"], ["Rows", info.rows != null ? fmt(info.rows) : "-"],
               ["Decode", info.decode ? "yes" : "no"], ["Imported", shortTime(info.imported_at)]);
  }
  if (state.s) {
    const whole = caseDensity(), shown = shownDensity();
    facts.push(["Nodes", fmt(state.s.n)], ["Relationships", fmt(state.s.m)],
               ["Density", fmtDensity(whole.density), DENSITY_HELP], ["Average degree", whole.avg.toFixed(2), AVG_DEGREE_HELP]);
    if (shown && (shown.n !== state.s.n || shown.raw !== state.s.m))
      facts.push(["Shown graph", `${fmt(shown.n)} nodes, ${fmt(shown.raw)} relationships, density ${fmtDensity(shown.density)}, ` +
                                 `average degree ${shown.avg.toFixed(2)}`, "The same measures for the nodes and relationships shown now."]);
  }
  $("case-facts").innerHTML = facts.map(([k, v, tip]) =>
    `<dt${tip ? ` title="${esc(tip)}" class="has-tip"` : ""}>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
  const detected = stage === "detected" || stage === "reconstructed";
  $("step-detect").classList.toggle("done", detected && !analysis.busy);
  const busy = analysis.busy || !!(analysis.job && analysis.job.status === "running");
  $("btn-detect").textContent = analysis.busy ? "Running…" : detected ? "Run again" : "Run";
  $("btn-detect").disabled = busy || !info;
  $("detect-source").disabled = busy || !info;
  $("btn-anomaly-color").disabled = busy || !detected || !state.graph;
  $("btn-anomaly-color").setAttribute("aria-pressed", String(state.colorMode === "anomaly"));
  const seg = document.querySelector('[data-color="anomaly"]');
  if (seg) seg.disabled = !detected;
  if (!detected && state.colorMode === "anomaly") setColorMode("label");
  if (detected && info.rule_source && !busy) $("detect-source").value = info.rule_source;
  let status;
  if (error) status = error;
  else if (!info) status = "Reading the case…";
  else if (busy) status = `Running: ${(analysis.job && analysis.job.text) || "starting…"}`;
  else if (detected) {
    status = `${fmt(info.detected_events || 0)} events detected with ${info.rule_source} rules, ${shortTime(info.detected_at)}.`;
    if (stage === "reconstructed") status += " Running it again also removes the high-level events.";
  } else status = "Match every log line against the SigmaDFT rules. Lines no rule matches become \u201cunrecognized\u201d.";
  $("detect-status").textContent = status;
  renderReconstruct(detected, busy);
  renderProfileStep();
  renderCentStep();
  renderCommunityStep();
  renderPathStep();
}

// Event counts per level of the whole case (once per case + detection)
async function loadLevels() {
  const info = analysis.info, db = state.db;
  if (!info || !(info.stage === "detected" || info.stage === "reconstructed")) return;
  const key = `${db}|${info.detected_at}`;
  if (analysis.levelsKey === key) return;
  analysis.levelsKey = key;
  analysis.levels = null;
  try {
    const res = await fetch(`api/levels?db=${encodeURIComponent(db)}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    if (analysis.levelsKey === key) { analysis.levels = body.counts; renderAnalysis(); }
  } catch (e) {
    if (analysis.levelsKey === key) analysis.levelsKey = null;
  }
}

function renderReconstruct(detected, busy) {
  const info = analysis.info, stage = info && info.stage;
  const done = stage === "reconstructed";
  $("step-reconstruct").classList.toggle("done", done && !analysis.busy);
  // ticks = levels of the last reconstruction, set again only when a new one is
  // known (a build keeps the user's ticks until its :Case arrives)
  const tickKey = `${state.db}|${info ? info.reconstructed_at || "" : "?"}`;
  if (info && (!analysis.checked || analysis.checkedKey !== tickKey)) {
    analysis.checked = new Set(Array.isArray(info.hle_levels) ? info.hle_levels : HLE_LEVELS.map(([k]) => k));
    analysis.checkedKey = tickKey;
  }
  if (!analysis.checked) analysis.checked = new Set(HLE_LEVELS.map(([k]) => k));
  $("btn-hle-show").disabled = busy || !done;
  $("btn-hle-show").setAttribute("aria-pressed", String(state.view === "hles"));
  const counts = analysis.levels;
  $("hle-level-list").innerHTML = HLE_LEVELS.map(([k, name]) => {
    const n = counts ? counts[k] || 0 : null;
    return `<label class="${n === 0 ? "zero" : ""}"><input type="checkbox" data-level="${k}"${analysis.checked.has(k) ? " checked" : ""}` +
      `${!detected || busy ? " disabled" : ""}> ${esc(name)}<span class="n">${n == null ? "" : fmt(n)}</span></label>`;
  }).join("");
  $("lv-all").disabled = $("lv-anomalies").disabled = !detected || busy;
  $("hle-levels").hidden = !detected;
  const none = analysis.checked.size === 0;
  $("btn-reconstruct").disabled = !detected || busy || none;
  $("btn-reconstruct").textContent = analysis.busy && analysis.job && analysis.job.kind === "reconstruction" ? "Building…"
    : done ? "Build again" : "Build high-level events";
  let status;
  if (!info) status = "";
  else if (!detected) status = "Run anomaly detection first.";
  else if (busy && analysis.job && analysis.job.kind === "reconstruction") status = `Running: ${analysis.job.text || "starting…"}`;
  else if (done) {
    const levels = info.hle_levels;
    const excluded = Array.isArray(levels) ? HLE_LEVELS.filter(([k]) => !levels.includes(k)).map(([, n]) => n) : [];
    status = `${fmt(info.hle_count || 0)} high-level events` +
      (info.hle_events != null ? ` from ${fmt(info.hle_events)} events` : "") +
      (excluded.length ? ` (excluded: ${excluded.join(", ").toLowerCase()})` : "") + `, ${shortTime(info.reconstructed_at)}.`;
  } else status = "Group adjacent events of the same type into high-level events. Events of an unticked level are left out before grouping.";
  if (none && detected) status = "Tick at least one level.";
  $("reconstruct-status").textContent = status;
}

// ---------------------------------------------------------------- layouts
// Graph panel > Layout: Force-directed (cosmos.gl's GPU simulation, as before),
// Hierarchical, Circular, Spectral and Dimension reduction (PivotMDS) (static/layouts.js, in a
// Web Worker). A static layout is computed on the shown nodes and relationships
// (hub relationships included), the simulation is paused, cosmos.gl animates
// the nodes to their place (case <= LARGE_NODES) and the view is fitted.
// The force positions are kept when leaving Force-directed and given back when
// coming back, without running the simulation again. Run layout = compute the
// static layout again (after a filter change, another BFS root). Dragging in a
// static layout moves a node for the moment only (no pin).

const LAYOUT_NAMES = { force: "Force-directed", hierarchical: "Hierarchical", circular: "Circular",
                       spectral: "Spectral", reduction: "Dimension reduction" };
const LAYOUT_SPACE = 3600;           // a static layout fits in this square of cosmos.gl's space (4096)
const LAYOUT_GAP = 25;               // space units between neighbouring nodes of a static layout (node size 2-28)
const lay = (() => {
  let opts = {};
  try { opts = JSON.parse(localStorage.getItem("webdft.layoutOpts") || "{}") || {}; } catch (_) { opts = {}; }
  const algo = localStorage.getItem("webdft.layout");
  return {
    algo: algo in LAYOUT_NAMES ? algo : "force",
    opts: { layering: ["role", "bfs", "time"].includes(opts.layering) ? opts.layering : "role",
            direction: opts.direction === "lr" ? "lr" : "tb",
            order: ["label", "community", "time"].includes(opts.order) ? opts.order : "label" },
    forcePos: null, forceRot: 0, worker: null, token: 0, busy: false,
  };
})();

// Space y axis down (as the screen) = 1, up = -1
function spaceYSign(g) {
  const p0 = g.spaceToScreenPosition([2048, 2048]), p1 = g.spaceToScreenPosition([2048, 2049]);
  return p1[1] > p0[1] ? 1 : -1;
}

function layoutDuration() {
  return state.s.n > LARGE_NODES || window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 600;
}

// Hand cosmos.gl positions for every node (hidden ones NaN), animated
function placePositions(duration) {
  const g = state.graph, s = state.s, vis = state.visible;
  const pos = new Float32Array(state.positions);
  if (vis) for (let i = 0; i < s.n; i++) if (!vis[i]) pos[2 * i] = pos[2 * i + 1] = NaN;
  if (state.simRunning) g.pause();
  g.setPointPositions(pos, true);
  g.render(undefined, duration);
  state.userMoved = false;
  setTimeout(() => {
    if (state.graph !== g) return;
    fitShown(400);
    updateLabelTrack();
    refreshLabelSample();
  }, duration + 30);
}

// Keep the current positions of the shown nodes in state.positions
function savePositions() {
  const g = state.graph, s = state.s, vis = state.visible;
  const cur = g.getPointPositionsArray(), saved = state.positions;
  for (let i = 0; i < s.n; i++) {
    if (vis && !vis[i]) continue;
    saved[2 * i] = cur[2 * i];
    saved[2 * i + 1] = cur[2 * i + 1];
  }
}

// Run the chosen layout on the current view: force = restart the simulation
function relayout() {
  const g = state.graph;
  if (!g) return;
  if (lay.algo === "force") { state.userMoved = false; g.start(1); fitShown(400); }
  else runLayoutAlgo();
}

async function runLayoutAlgo(fromForce = false) {
  const g = state.graph, s = state.s;
  if (!g || !s || lay.algo === "force") return;
  const algo = lay.algo, opts = { ...lay.opts }, token = ++lay.token;
  const vis = state.visible;
  // compact subgraph of the shown nodes and relationships
  const ids = [], local = new Int32Array(s.n).fill(-1);
  for (let i = 0; i < s.n; i++) if (!vis || vis[i]) { local[i] = ids.length; ids.push(i); }
  const n = ids.length;
  if (!n) return;
  const shown = shownEdgeFn();
  let m = 0;
  for (let e = 0; e < s.m; e++) if (shown(e)) m++;
  const src = new Uint32Array(m), dst = new Uint32Array(m);
  for (let e = 0, k = 0; e < s.m; e++) if (shown(e)) { src[k] = local[s.src[e]]; dst[k++] = local[s.dst[e]]; }
  const rankOf = s.meta.labels.map((l) => { const r = LABEL_ORDER.indexOf(l); return r < 0 ? LABEL_ORDER.length : r; });
  const actorOf = s.meta.labels.map((l) => (ACTOR_LABELS.has(l) ? 1 : 0));
  const rank = new Uint8Array(n), kind = new Uint8Array(n), actor = new Uint8Array(n), time = new Float64Array(n);
  const tMin = state.times ? state.times.tMin : null, cr = commResult();
  const comm = algo === "circular" && opts.order === "community" && cr ? new Int32Array(n) : null;
  ids.forEach((i, k) => {
    const l = s.nodeLabel[i];
    rank[k] = rankOf[l];
    actor[k] = actorOf[l];
    kind[k] = state.lkind[i];
    time[k] = tMin ? tMin[i] : NaN;
    if (comm) comm[k] = cr.memb[i];
  });
  const root = state.selected != null && local[state.selected] >= 0 ? local[state.selected] : -1;
  const input = { n, src, dst, rank, kind, actor, time, comm, root };

  lay.busy = true;
  renderLayoutButton();
  const big = s.n > LARGE_NODES;
  if (big) showLoader(`Computing the ${LAYOUT_NAMES[algo].toLowerCase()} layout…`);
  setStatus(`Computing the ${LAYOUT_NAMES[algo].toLowerCase()} layout of ${fmt(n)} nodes…`);
  const t0 = performance.now();
  let xy;
  try {
    if (!lay.worker) lay.worker = new Worker("static/layouts.js");
    xy = await new Promise((resolve, reject) => {
      lay.worker.onmessage = (e) => {
        if (e.data.token !== lay.token) return;
        if (e.data.error) reject(new Error(e.data.error)); else resolve(e.data.xy);
      };
      lay.worker.onerror = (e) => reject(new Error(e.message || "layout worker failed"));
      lay.worker.postMessage({ algo, input, opts, token }, [src.buffer, dst.buffer]);
    });
  } catch (e) {
    if (token === lay.token) {
      lay.busy = false;
      renderLayoutButton();
      if (big) hideLoader();
      setStatus(`Layout failed: ${e.message}`, true);
    }
    return;
  }
  if (token !== lay.token || state.graph !== g) return;
  const tCalc = performance.now() - t0;
  if (big) showLoader("Placing the nodes…");
  await new Promise((r) => setTimeout(r, 0));
  if (token !== lay.token || state.graph !== g) return;

  // leaving Force-directed: keep its positions to give them back later
  if (fromForce && !lay.forcePos) {
    savePositions();
    lay.forcePos = new Float32Array(state.positions);
    lay.forceRot = state.rotation;
  }
  // fit the layout (y down) in the space square, turned by the current rotation
  let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
  for (let k = 0; k < n; k++) {
    const x = xy[2 * k], y = xy[2 * k + 1];
    if (x < x0) x0 = x; if (x > x1) x1 = x;
    if (y < y0) y0 = y; if (y > y1) y1 = y;
  }
  const ext = Math.max(x1 - x0, y1 - y0, 1e-9);
  // 10 layout units between nodes = LAYOUT_GAP in space (about 2-3 node sizes), less when it would not fit
  const scale = Math.min(LAYOUT_SPACE / ext, LAYOUT_GAP / 10);
  const cx = (x0 + x1) / 2, cy = (y0 + y1) / 2, ys = spaceYSign(g);
  const t = ys * state.rotation * Math.PI / 180, cos = Math.cos(t), sin = Math.sin(t);
  const out = state.positions;
  for (let k = 0; k < n; k++) {
    const dx = (xy[2 * k] - cx) * scale, dy = (xy[2 * k + 1] - cy) * scale * ys;
    out[2 * ids[k]] = 2048 + dx * cos - dy * sin;
    out[2 * ids[k] + 1] = 2048 + dx * sin + dy * cos;
  }
  placePositions(layoutDuration());
  lay.busy = false;
  renderLayoutButton();
  if (big) hideLoader();
  setStatus(`${LAYOUT_NAMES[algo]} layout of ${fmt(n)} nodes and ${fmt(m)} relationships in ${secs(tCalc)}` +
            (algo === "hierarchical" && opts.layering === "bfs" ? ` (root: ${root >= 0 ? "the selected node" : "the most connected actor"})` : "") +
            (algo === "circular" && opts.order === "community" && !cr ? " (no community result: run Analysis > Community detection)" : "") + ".");
}

// Back to Force-directed: the kept force positions (turned by the rotation made since)
function restoreForce() {
  const g = state.graph, s = state.s;
  lay.token++;
  lay.busy = false;
  if (!g || !s) { renderLayoutButton(); return; }
  if (!lay.forcePos) {               // the case opened in another layout: run the simulation
    renderLayoutButton();
    relayout();
    setStatus("Force-directed layout: the simulation runs from the current positions.");
    return;
  }
  const saved = lay.forcePos, out = state.positions;
  const d = state.rotation - lay.forceRot;
  if (d) {
    const ys = spaceYSign(g), t = ys * d * Math.PI / 180, cos = Math.cos(t), sin = Math.sin(t);
    const box = $("graph"), c = g.screenToSpacePosition([box.clientWidth / 2, box.clientHeight / 2]);
    for (let i = 0; i < s.n; i++) {
      const dx = saved[2 * i] - c[0], dy = saved[2 * i + 1] - c[1];
      out[2 * i] = c[0] + dx * cos - dy * sin;
      out[2 * i + 1] = c[1] + dx * sin + dy * cos;
    }
  } else out.set(saved);
  lay.forcePos = null;
  placePositions(layoutDuration());
  renderLayoutButton();
  setStatus("Force-directed layout: positions as they were. Run layout runs the simulation again.");
}

function setLayoutAlgo(algo) {
  if (!(algo in LAYOUT_NAMES)) return;
  const prev = lay.algo;
  lay.algo = algo;
  localStorage.setItem("webdft.layout", algo);
  renderLayoutPanel();
  if (!state.graph || prev === algo) { renderLayoutButton(); return; }
  if (algo === "force") restoreForce();
  else runLayoutAlgo(prev === "force");
}

function setLayoutOpt(name, value) {
  lay.opts[name] = value;
  localStorage.setItem("webdft.layoutOpts", JSON.stringify(lay.opts));
  renderLayoutPanel();
  if (state.graph && lay.algo !== "force") runLayoutAlgo();
}

function renderLayoutPanel() {
  $("layout-algo").value = lay.algo;
  // hover help = the use of the chosen layout (the option texts)
  $("layout-algo").title = $("layout-algo").selectedOptions[0].title;
  $("layout-opts-h").hidden = lay.algo !== "hierarchical";
  $("layout-opts-c").hidden = lay.algo !== "circular";
  document.querySelectorAll("[data-layout-opt]").forEach((b) => {
    b.setAttribute("aria-pressed", String(lay.opts[b.dataset.layoutOpt] === b.dataset.value));
  });
  const commBtn = document.querySelector('[data-layout-opt="order"][data-value="community"]');
  if (commBtn) commBtn.disabled = !commResult();
  renderColorLegend();
}

function bindLayouts() {
  $("layout-algo").addEventListener("change", (e) => setLayoutAlgo(e.target.value));
  document.querySelectorAll("[data-layout-opt]").forEach((b) => b.addEventListener("click", () => {
    if (lay.opts[b.dataset.layoutOpt] !== b.dataset.value) setLayoutOpt(b.dataset.layoutOpt, b.dataset.value);
  }));
  renderLayoutPanel();
}

// ---- views: a part of the graph shown on its own (banner + Back to full graph).
// "hles" = high-level event chain: only the HLE nodes and their
// FOLLOWED_BY, laid out again; the other filters (time, keyword) still apply.
async function setView(view) {
  if (!state.s || !state.times || state.view === view) return;
  state.view = view;
  applyLinkStyle();
  await applyFilters();
  renderViewBanner();
  $("btn-hle-show").setAttribute("aria-pressed", String(view === "hles"));
  state.userMoved = false;          // auto-fit follows the new layout
  relayout();
}

function renderViewBanner() {
  if (state.view === "path") {
    $("view-banner").hidden = false;
    $("view-banner-text").textContent = pathBannerText();
    return;
  }
  const on = state.view === "hles";
  $("view-banner").hidden = !on;
  if (!on) return;
  const vis = state.visible, s = state.s;
  let n = 0;
  for (let i = 0; i < s.n; i++) if ((!vis || vis[i]) && state.times.kind[i] === GraphFilters.KIND_HLE) n++;
  const links = state.linkCount ? state.linkCount.wanted : 0;
  $("view-banner-text").textContent = `High-level event chain: ${fmt(n)} high-level events, ${fmt(links)} FOLLOWED_BY`;
}

async function showHleChain() {
  showTimelineTab("hles");
  await setView("hles");
  setStatus("High-level event chain: only the high-level events are shown. Back to full graph to see everything.");
}

// Analysis plugins (sigmadft.analyses): /api/analyses/<analysis>/<case>, the case
// named without the database prefix (sigmadft-sample -> sample)
const DB_PREFIX = "sigmadft-";
const analysisUrl = (name, db) =>
  `api/analyses/${encodeURIComponent(name)}/${encodeURIComponent(db.startsWith(DB_PREFIX) ? db.slice(DB_PREFIX.length) : db)}`;

async function runReconstruct() {
  const db = state.db;
  $("reconstruct-msg").textContent = "";
  $("reconstruct-msg").className = "db-result";
  const levels = HLE_LEVELS.map(([k]) => k).filter((k) => analysis.checked.has(k));
  try {
    const res = await fetch(analysisUrl("reconstruction", db), {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params: { levels: levels.length === HLE_LEVELS.length ? null : levels } }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    await runJob(db, body.job);
  } catch (e) {
    $("reconstruct-msg").textContent = e.message;
    $("reconstruct-msg").className = "db-result error";
  }
}

async function runJob(db, job) {
  analysis.busy = true;
  analysis.job = job;
  renderAnalysis();
  try {
    const t0 = performance.now();
    for (;;) {
      if (job.status === "done") break;
      if (job.status === "error") throw new Error(job.error || "The job failed");
      const n = job.steps.length;
      showLoader(`${job.text} (${secs(performance.now() - t0)})`, n ? (job.step + (job.progress || 0)) / n : null);
      if (analysisOpen()) renderAnalysis();
      await new Promise((r) => setTimeout(r, 700));
      const res = await fetch(`api/jobs/${job.id}`);
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
      job = analysis.job = body;
    }
    hideLoader();
    analysis.busy = false;
    analysis.job = null;
    let said = false;
    if (state.db === db && job.result && job.result.kind === "node_scores") {
      if (job.kind === "centrality") await centralityJobDone(db);   // numbers per node: the graph stays
    } else if (state.db === db && job.result && job.result.kind === "node_labels") {
      if (job.kind === "community") said = await commJobDone(db);  // a group per node: the graph stays
    } else if (state.db === db && job.result && job.result.kind === "table") {
      if (job.kind === "actor-profile") await actorJobDone(db);    // rows per actor: the graph stays
    } else if (state.db === db && job.result && job.result.kind === "subgraph") {
      if (job.kind === "event-path") said = await pathJobDone(db);  // a part of the graph: shown as a view
    } else if (state.db === db) {
      // the structure changed (detected events, anomaly flags / new high-level events);
      // after event reconstruction the case opens straight in the high-level event chain
      await openCase(db, job.kind === "reconstruction" ? { view: "hles" } : {});
      if (job.kind === "anomaly") {
        await loadCaseInfo();        // stage is "detected" now, so anomaly colors are allowed
        setColorMode("anomaly");
      }
    }
    if (!said) setStatus(`${db}: ${(job.result && job.result.summary) || "done"}.`);
  } catch (e) {
    hideLoader();
    analysis.busy = false;
    if (job.kind === "centrality") cent.error = `Centrality failed: ${e.message}`;   // shown in the Centrality tab
    else if (job.kind === "event-path") pathS.error = `Event path failed: ${e.message}`;
    else if (job.kind === "actor-profile") actors.error = `Actor profile failed: ${e.message}`;
    else if (job.kind === "community") comm.error = `Community detection failed: ${e.message}`;
    else {
      const msg = $(job.kind === "reconstruction" ? "reconstruct-msg" : "detect-msg");
      msg.textContent = e.message;
      msg.className = "db-result error";
    }
    setStatus(`${db}: ${e.message}`, true);
  }
  analysis.job = null;
  loadCaseInfo();
}

async function runDetect() {
  const db = state.db;
  $("detect-msg").textContent = "";
  $("detect-msg").className = "db-result";
  try {
    const res = await fetch(analysisUrl("anomaly", db), {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params: { rules: $("detect-source").value } }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    await runJob(db, body.job);
  } catch (e) {
    $("detect-msg").textContent = e.message;
    $("detect-msg").className = "db-result error";
  }
}

// ---- "?" help of each analysis: shown on hover / focus, kept open by a click
const ANALYSIS_HELP = {
  detect: ["Anomaly detection", "Analysis to detect anomalous events."],
  community: ["Community detection", "Analysis to find groups of nodes that are closely connected to each other."],
  path: ["Event path", "Analysis of the shortest paths that connect two nodes through events."],
  centrality: ["Centrality ranking", "Analysis to rank the most important nodes by their position in the graph."],
  profile: ["Actor profile", "Analysis of what each IP address and user did in the case."],
  linkCap: ["Most relationships per node",
    "Keeps the drawing light and safe for the graphics card: a very connected node draws only this many of its relationships, while the data and the analyses keep them all."],
  reconstruct: ["Event reconstruction",
    "Analysis of the main sequence of events, built by aggregating low-level events that share the same anomaly type."],
};

function showHelp(btn) {
  const tip = $("help-tip"), h = ANALYSIS_HELP[btn.dataset.help];
  if (!h) return;
  tip.innerHTML = `<strong>${esc(h[0])}</strong>` + h.slice(1).map((t) => `<p>${t}</p>`).join("");
  tip.hidden = false;
  const r = btn.getBoundingClientRect(), w = tip.offsetWidth, hgt = tip.offsetHeight;
  let x = r.right + 8, y = r.top - 6;                       // right of the "?", else left of it
  if (x + w > innerWidth - 8) x = Math.max(8, r.left - w - 8);
  if (y + hgt > innerHeight - 8) y = Math.max(8, innerHeight - hgt - 8);
  tip.style.left = `${x}px`;
  tip.style.top = `${y}px`;
  state.helpFor = btn;
}

function hideHelp(force = false) {
  const btn = state.helpFor;
  if (!btn || (!force && btn.getAttribute("aria-expanded") === "true")) return;
  btn.setAttribute("aria-expanded", "false");
  $("help-tip").hidden = true;
  state.helpFor = null;
}

function bindHelp() {
  for (const b of document.querySelectorAll(".help-btn")) {
    b.setAttribute("aria-expanded", "false");
    b.addEventListener("mouseenter", () => { if (!state.helpFor || state.helpFor === b) showHelp(b); });
    b.addEventListener("mouseleave", () => hideHelp());
    b.addEventListener("focus", () => showHelp(b));
    b.addEventListener("blur", () => hideHelp(true));
    b.addEventListener("click", (e) => {            // click keeps it open (touch, reading)
      e.stopPropagation();
      const open = b.getAttribute("aria-expanded") === "true";
      if (state.helpFor && state.helpFor !== b) hideHelp(true);
      if (open) { hideHelp(true); return; }
      showHelp(b);
      b.setAttribute("aria-expanded", "true");
    });
  }
  document.addEventListener("pointerdown", (e) => { if (state.helpFor && !e.target.closest(".help-btn, #help-tip")) hideHelp(true); }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.helpFor) { hideHelp(true); e.stopPropagation(); }   // first Esc: only the help
  }, true);
  $("analysis-panel").addEventListener("scroll", () => hideHelp(true));
  $("sidebar").addEventListener("scroll", () => hideHelp(true), true);
}

function bindAnalysis() {
  $("btn-analysis").addEventListener("click", () => toggleAnalysis());
  for (const b of document.querySelectorAll("#analysis-panel .step-toggle")) b.addEventListener("click", () => {
    const open = b.getAttribute("aria-expanded") !== "true";
    b.setAttribute("aria-expanded", String(open));
    $(b.getAttribute("aria-controls")).hidden = !open;
  });
  $("btn-detect").addEventListener("click", runDetect);
  $("btn-reconstruct").addEventListener("click", runReconstruct);
  $("btn-profile").addEventListener("click", showActorProfiles);
  $("btn-hle-show").addEventListener("click", () => {
    if (state.view === "hles") { setView(null); renderAnalysis(); return; }   // pressed = back to the full graph
    showHleChain();
  });
  $("btn-anomaly-color").addEventListener("click", () => {
    setColorMode(state.colorMode === "anomaly" ? "label" : "anomaly");
    renderAnalysis();
  });
  $("btn-view-back").addEventListener("click", () => setView(null));
  $("hle-level-list").addEventListener("change", (e) => {
    const k = e.target.dataset.level;
    if (!k) return;
    if (e.target.checked) analysis.checked.add(k); else analysis.checked.delete(k);
    renderAnalysis();
  });
  $("lv-all").addEventListener("click", () => { analysis.checked = new Set(HLE_LEVELS.map(([k]) => k)); renderAnalysis(); });
  $("lv-anomalies").addEventListener("click", () => { analysis.checked = new Set(ANOMALY_LEVELS); renderAnalysis(); });
}

// ---------------------------------------------------------------- timeline
// Drawer under the status bar: the Event nodes shown in the
// graph (all filters), 100 rows a page, in the SigmaDFT output format
// (pipeline.FIELDS). Order: the row of the detection output once detected
// (times pos), before that time then event_id. The rows of a page come from
// /api/timeline (detection output, or "-" rows from the Event node before
// detection). Row click = select the node; selecting an event in the graph opens
// its page. Export: current list (shown rows) or full list, JSON or CSV.

const TL_PAGE = 100;
const TL_TABS = { events: GraphFilters.KIND_EVENT, hles: GraphFilters.KIND_HLE };
const TL_FETCH = 5000;
const jsonCell = (v) => (v == null ? "" : typeof v === "string" ? v : JSON.stringify(v));
const TL_COLUMNS = [
  ["id", (r) => r.id, "num"],
  ["date_time_min", (r) => r.date_time_min, "mono"],
  ["date_time_max", (r) => r.date_time_max, "mono"],
  ["evidence_message", (r) => r.evidence_message, "mono wide"],
  ["type_candidate", (r) => jsonCell(r.type_candidate), "mono wide"],
  ["type", (r) => r.type],
  ["description", (r) => r.description, "wide"],
  ["category", (r) => r.category],
  ["plugin", (r) => r.plugin],
  ["files", (r) => r.files, "wide"],
  ["keys", (r) => jsonCell(r.keys), "mono wide"],
];
// High-level events: the grouped output (pipeline.GROUPED_FIELDS)
const TL_COLUMNS_H = TL_COLUMNS.concat([
  ["count", (r) => r.count, "num"],
  ["first_event_id", (r) => r.first_event_id, "num"],
  ["last_event_id", (r) => r.last_event_id, "num"],
]);
const tlColumns = () => (state.tl.tab === "hles" ? TL_COLUMNS_H : TL_COLUMNS);
const tlRows = () => (state.tl.tab === "hles" ? state.tl.rowsH : state.tl.rows);

function timelineOpen() { return $("btn-timeline").getAttribute("aria-expanded") === "true"; }

// Shown Event (HLE) nodes in timeline order; HLEs by hle_id = grouped output order
function timelineOrder(all = false, tab = state.tl.tab) {
  const s = state.s, t = state.times, vis = all ? null : state.visible;
  if (!s || !t) return null;
  const idx = [], want = TL_TABS[tab];
  for (let i = 0; i < s.n; i++) if (t.kind[i] === want && (!vis || vis[i])) idx.push(i);
  const tm = t.tMin, seq = t.seq, pos = t.pos;
  if (tab === "hles") { idx.sort((a, b) => (seq ? seq[a] - seq[b] : 0) || (tm[a] - tm[b]) || a - b); return idx; }
  if (pos) idx.sort((a, b) => ((pos[a] || 4294967296) - (pos[b] || 4294967296)) || seq[a] - seq[b] || a - b);
  else idx.sort((a, b) => (tm[a] - tm[b]) || (seq ? seq[a] - seq[b] : 0) || a - b);
  return idx;
}

function setTimelineOpen(open) {
  $("btn-timeline").setAttribute("aria-expanded", String(open));
  $("tl-body").hidden = !open;
  $("stage").classList.toggle("tl-open", open);
  window.dispatchEvent(new Event("resize"));      // canvas and labels follow the smaller graph area
  if (open) renderTimeline(true);
  else renderTimelineCount();
}

// Header counts: shown/total events and HLEs (cheap, also while the drawer is closed)
function eventCounts(tab = state.tl.tab) {
  const s = state.s, t = state.times, vis = state.visible, want = TL_TABS[tab];
  let all = 0, shown = 0;
  if (s && t) for (let i = 0; i < s.n; i++) {
    if (t.kind[i] !== want) continue;
    all++;
    if (!vis || vis[i]) shown++;
  }
  return { all, shown };
}

const countText = ({ all, shown }) => (shown === all ? fmt(all) : `${fmt(shown)}/${fmt(all)}`);

// The High-level events tab: shown while the case has HLEs, until closed (x)
function hleTabShown() {
  return !!(state.times && state.times.hles > 0 && !state.tl.hClosed);
}

function renderTimelineCount() {
  const ready = !!(state.s && state.times), tl = state.tl;
  if (tl.tab === "hles" && !hleTabShown()) tl.tab = "events";
  if (tl.tab === "actors" && !profileShown()) tl.tab = "events";
  if (tl.tab === "cent" && !centTabShown()) tl.tab = "events";
  $("tl-tab-cent").hidden = !centTabShown();
  const cc = ready && centTabShown() ? centCounts() : null;
  $("tl-count-c").textContent = cc ? countText(cc) : "";
  $("tl-tab-hles").hidden = !hleTabShown();
  $("tl-tab-actors").hidden = !profileShown();
  $("tl-count-a").textContent = ready && profileShown() ? countText(actorCounts()) : "";
  $("tl-count").textContent = ready ? countText(eventCounts("events")) : "";
  $("tl-count-h").textContent = ready && hleTabShown() ? countText(eventCounts("hles")) : "";
  for (const b of document.querySelectorAll("#tl-tabs [role=tab]")) b.setAttribute("aria-selected", String(b.dataset.tab === tl.tab));
  $("btn-tl-export").disabled = !ready || !(tl.tab === "cent" ? !!centResult() && !cent.busy
    : tl.tab === "actors" ? actorCounts().all : eventCounts().all);
}

// Open the drawer on a tab (the HLE tab is shown again if it was closed)
function showTimelineTab(tab) {
  const tl = state.tl;
  if (tab === "hles") tl.hClosed = false;
  if (tl.tab !== tab) { tl.tab = tab; tl.order = null; tl.page = 0; }
  if (!timelineOpen()) setTimelineOpen(true);
  else renderTimeline(true);
}

// Filters changed (or a case/times loaded): new order, page kept if it still exists
function timelineChanged() {
  state.tl.order = null;
  cent.rows = null;
  renderTimelineCount();
  if (comm.result && !$("step-community-body").hidden) renderCommunityStep();
  if (timelineOpen()) renderTimeline(true);
}

// Output rows of these nodes (event_id / hle_id = times seq), cached per case
async function fetchTimelineRows(indexes, tab = state.tl.tab) {
  const db = state.db, seq = state.times.seq, rows = tab === "hles" ? state.tl.rowsH : state.tl.rows;
  const need = indexes.map((i) => seq[i]).filter((id) => id && !rows.has(id));
  for (let k = 0; k < need.length; k += TL_FETCH) {
    const res = await fetch("api/timeline", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ db, kind: tab, ids: need.slice(k, k + TL_FETCH) }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    if (state.db !== db) return;
    for (const r of body.rows) rows.set(r.id, r);
  }
}

async function renderTimeline(reorder = false) {
  const tl = state.tl;
  renderTimelineCount();
  if (!timelineOpen()) return;
  $("cent-bar").hidden = tl.tab !== "cent";
  if (tl.tab === "cent") {
    if (!state.s) { tlMessage("No case loaded."); return; }
    renderCentTable(reorder);
    return;
  }
  if (tl.tab === "actors") {
    if (!state.s) { tlMessage("No case loaded."); return; }
    renderActorTable(reorder);
    return;
  }
  $("tl-headrow").innerHTML = tlColumns().map(([name]) => `<th scope="col">${esc(name)}</th>`).join("");
  if (!state.s) { tlMessage("No case loaded."); return; }
  if (!state.times) { tlMessage("Loading the event times…"); return; }
  if (reorder || !tl.order) tl.order = timelineOrder();
  const n = tl.order.length, pages = Math.max(1, Math.ceil(n / TL_PAGE));
  tl.page = Math.min(tl.page, pages - 1);
  $("tl-pager").hidden = n <= TL_PAGE;
  $("tl-range").textContent = n ? `${fmt(tl.page * TL_PAGE + 1)}–${fmt(Math.min(n, (tl.page + 1) * TL_PAGE))} of ${fmt(n)}` : "";
  $("btn-tl-prev").disabled = tl.page === 0;
  $("btn-tl-next").disabled = tl.page >= pages - 1;
  if (!n) { tlMessage(tl.tab === "hles" ? "No high-level events shown in the graph." : "No events shown in the graph."); return; }
  tlMessage("");
  const part = tl.order.slice(tl.page * TL_PAGE, (tl.page + 1) * TL_PAGE);
  const token = ++tl.token, tab = tl.tab;
  drawTimelineRows(part);                         // known rows now, the others greyed until fetched
  const seq = state.times.seq, cache = tlRows();
  if (part.some((i) => !cache.has(seq[i]))) {
    try { await fetchTimelineRows(part, tab); } catch (e) { if (token === tl.token) tlMessage(`Could not load the rows: ${e.message}`); return; }
    if (token === tl.token) drawTimelineRows(part);
  }
}

function tlMessage(text) {
  $("tl-msg").textContent = text;
  if (text) $("tl-rows").innerHTML = "";
}

function drawTimelineRows(part) {
  const seq = state.times.seq, cache = tlRows(), cols = tlColumns();
  $("tl-rows").innerHTML = part.map((i) => {
    const r = cache.get(seq[i]);
    if (!r) return `<tr class="pending" data-i="${i}"><td class="num">${seq[i] || "…"}</td><td colspan="${cols.length - 1}">loading</td></tr>`;
    const cells = cols.map(([, get, cls = ""]) => {
      const v = get(r);
      const text = v == null ? "" : String(v);
      return `<td class="${cls}" title="${esc(text)}">${esc(text)}</td>`;
    }).join("");
    return `<tr data-i="${i}"${i === state.selected ? ' class="sel"' : ""}>${cells}</tr>`;
  }).join("");
}

// Selecting an event in the graph: open its page and scroll to its row
function timelineFollow(i) {
  const tl = state.tl;
  for (const tr of $("tl-rows").querySelectorAll("tr.sel")) tr.classList.remove("sel");
  if (timelineOpen() && i != null && tl.tab === "cent" && centResult()) {
    const r = centResult(), pos = r.pos[i] >= 0 ? centRows().indexOf(r.pos[i]) : -1;
    if (pos < 0) return;
    const page = Math.floor(pos / TL_PAGE);
    if (page !== tl.page) { tl.page = page; renderCentTable(false).then(() => timelineFollow(i)); return; }
    const tr = $("tl-rows").querySelector(`tr[data-i="${i}"]`);
    if (tr) { tr.classList.add("sel"); tr.scrollIntoView({ block: "nearest" }); }
    return;
  }
  if (timelineOpen() && i != null && tl.tab === "actors" && actors.rows) {
    const pos = actors.rows.findIndex((r) => r.i === i);
    if (pos < 0) return;
    const page = Math.floor(pos / TL_PAGE);
    const show = () => {
      const tr = $("tl-rows").querySelector(`tr[data-i="${i}"]`);
      if (tr) { tr.classList.add("sel"); tr.scrollIntoView({ block: "nearest" }); }
    };
    if (page !== tl.page) { tl.page = page; renderActorTable(false); }
    show();
    return;
  }
  if (!timelineOpen() || i == null || !state.times || state.times.kind[i] !== TL_TABS[tl.tab]) return;
  if (!tl.order) tl.order = timelineOrder();
  const pos = tl.order.indexOf(i);
  if (pos < 0) return;
  const page = Math.floor(pos / TL_PAGE);
  const show = () => {
    const tr = $("tl-rows").querySelector(`tr[data-i="${i}"]`);
    if (tr) { tr.classList.add("sel"); tr.scrollIntoView({ block: "nearest" }); }
  };
  if (page !== tl.page) { tl.page = page; renderTimeline().then(show); } else show();
}

// ---- export: current list (the shown rows, in this order) or full list
const xt = { scope: "current", format: localStorage.getItem("webdft.timelineFormat") || "json" };
const BIG_EXPORT = 100000;

function renderExportDialog() {
  const people = state.tl.tab === "actors", ranking = state.tl.tab === "cent";
  const cr = ranking ? centResult() : null;
  const { all, shown } = ranking ? { all: cr ? cr.nodes : 0, shown: cr ? centRows().length : 0 }
    : people ? actorCounts() : eventCounts();
  $("xt-hint").hidden = people || ranking;
  for (const b of document.querySelectorAll("[data-xt-scope]")) {
    b.setAttribute("aria-pressed", String(b.dataset.xtScope === xt.scope));
    b.textContent = `${b.dataset.xtScope === "current" ? "Current list" : "Full list"} (${fmt(b.dataset.xtScope === "current" ? shown : all)})`;
  }
  for (const b of document.querySelectorAll("[data-xt-format]")) b.setAttribute("aria-pressed", String(b.dataset.xtFormat === xt.format));
  const rows = xt.scope === "current" ? shown : all;
  const detected = state.times && state.times.order === "output";
  const hles = state.tl.tab === "hles";
  $("tl-export-title").textContent = ranking ? "Export centrality" : people ? "Export actor profiles"
    : hles ? "Export high-level events" : "Export timeline";
  const lines = [ranking
    ? (xt.scope === "current" ? "The rows of the Centrality tab (shown nodes of the chosen kind), in this order, raw and normalized values."
      : "Every node of the case: the report file of the last run, ranked by betweenness, with raw and normalized values.")
    : people
    ? (xt.scope === "current" ? "The IP addresses and users shown in the graph, as in the Actors tab."
      : "Every IP address and user of the case: the report file of the last run.")
    : hles
    ? (xt.scope === "current" ? "The high-level events shown in the graph and the timeline (all filters)."
      : "Every high-level event of the case: the SigmaDFT grouped output file as it is.")
    : xt.scope === "current"
    ? "The events shown in the graph and the timeline (all filters), in timeline order."
    : detected ? "Every event of the case: the SigmaDFT detection output file as it is." : "Every event of the case (not detected yet: analysis fields are \u201c-\u201d)."];
  if (rows > BIG_EXPORT && !people && !ranking) lines.push(`${fmt(rows)} rows: about ${Math.round(rows * (xt.format === "json" ? 0.95 : 0.65) / 1000)} MB; the file is written while it downloads.`);
  $("xt-sub").textContent = lines.join(" ");
  $("btn-xt-download").disabled = !rows;
}

function openExportDialog() {
  $("xt-result").textContent = "";
  $("xt-result").className = "db-result";
  $("btn-xt-download").textContent = "Download";
  renderExportDialog();
  $("tl-export-dialog").showModal();
}

async function downloadTimeline() {
  if (state.tl.tab === "actors") { downloadActors(); return; }
  if (state.tl.tab === "cent") { downloadCentrality(); return; }
  const db = state.db;
  const btn = $("btn-xt-download");
  const body = { db, scope: xt.scope, format: xt.format, kind: state.tl.tab, ids: [] };
  if (xt.scope === "current") {
    const order = state.tl.order || (state.tl.order = timelineOrder());
    const seq = state.times.seq;
    body.ids = order.map((i) => seq[i]).filter(Boolean);
  }
  btn.disabled = true;
  btn.textContent = "Preparing…";
  try {
    const res = await fetch("api/export", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(out.detail || `HTTP ${res.status}`);
    const a = document.createElement("a");
    a.href = `api/export/${encodeURIComponent(out.token)}`;
    a.download = out.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    $("tl-export-dialog").close();
    setStatus(`Downloading ${out.name}${out.rows != null ? ` (${fmt(out.rows)} rows)` : ""}.`);
  } catch (e) {
    $("xt-result").textContent = `Export failed: ${e.message}`;
    $("xt-result").className = "db-result error";
  } finally {
    btn.disabled = false;
    btn.textContent = "Download";
  }
}

function bindTimeline() {
  $("btn-timeline").addEventListener("click", () => setTimelineOpen(!timelineOpen()));
  for (const b of document.querySelectorAll("#tl-tabs [role=tab]")) b.addEventListener("click", () => {
    if (timelineOpen() && state.tl.tab === b.dataset.tab) setTimelineOpen(false);   // the open tab closes the drawer
    else showTimelineTab(b.dataset.tab);
  });
  $("btn-tl-close-a").addEventListener("click", closeActorTab);
  $("btn-tl-close-h").addEventListener("click", () => {
    const tl = state.tl;
    tl.hClosed = true;
    if (tl.tab === "hles") { tl.tab = "events"; tl.order = null; tl.page = 0; renderTimeline(true); }
    renderTimelineCount();
  });
  $("btn-tl-prev").addEventListener("click", () => { state.tl.page--; renderTimeline(); $("tl-body").scrollTop = 0; });
  $("btn-tl-next").addEventListener("click", () => { state.tl.page++; renderTimeline(); $("tl-body").scrollTop = 0; });
  $("tl-rows").addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-i]");
    if (tr) select(Number(tr.dataset.i), true);
  });
  $("btn-tl-export").addEventListener("click", openExportDialog);
  for (const b of document.querySelectorAll("[data-xt-scope]")) b.addEventListener("click", (e) => { e.preventDefault(); xt.scope = b.dataset.xtScope; renderExportDialog(); });
  for (const b of document.querySelectorAll("[data-xt-format]")) b.addEventListener("click", (e) => {
    e.preventDefault();
    xt.format = b.dataset.xtFormat;
    localStorage.setItem("webdft.timelineFormat", xt.format);
    renderExportDialog();
  });
  $("btn-xt-cancel").addEventListener("click", () => $("tl-export-dialog").close());
  $("btn-xt-download").addEventListener("click", downloadTimeline);
  $("tl-export-dialog").addEventListener("click", (e) => { if (e.target === $("tl-export-dialog")) $("tl-export-dialog").close(); });
}

// ---------------------------------------------------------------- actor profile
// Analysis "Actor profile": computed on the server by the Python plugin
// sigmadft/analyses/actor_profile/plugin.py on the WHOLE case (every relationship, no
// filters): what each IP address and user did. Saved as a Table result
// (/api/analyses/actor-profile/<case>/table: columns, rows with _node = node index
// of the structure it was made on, details per row for the inspector). The filters
// only choose the rows (the actors shown in the graph). Shown in the Actors tab of
// the timeline and as a block of the inspector.
let EVENT_LABEL_NAMES = ["HTTPRequest", "AuthEvent", "SystemEvent", "Event"];
let ACTOR_LABELS = new Set(["IPAddress", "User"]);
const actors = { db: null, table: null, rows: null, busy: false, error: "" };

function profileShown() { return !!state.db && actors.db === state.db; }
const caption = (i) => { const q = state.props.get(i); return q ? String(fullCaption(q.labels, q.props)) : `${nodeLabel(i)} #${i}`; };

// The saved table of the open case, when made on the loaded structure
function actorTable() {
  const t = actors.table;
  return t && state.s && t.db === state.db && t.built_at === state.s.meta.built_at ? t : null;
}

async function loadActorTable() {
  const db = state.db;
  const res = await fetch(analysisUrl("actor-profile", db) + "/table");
  if (state.db !== db) return null;
  if (res.status === 404) { actors.table = null; return null; }
  const doc = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(doc.detail || `HTTP ${res.status}`);
  doc.db = db;
  doc.byNode = new Map(doc.rows.map((r, k) => [r._node, k]));
  actors.table = doc;
  return doc;
}

// Run the plugin on the server (whole case) as a job; the table is loaded after it
async function runActorProfile() {
  const db = state.db;
  if (!db || actors.busy) return;
  actors.busy = true;
  actors.error = "";
  renderProfileStep();
  renderTimeline();
  try {
    const res = await fetch(analysisUrl("actor-profile", db), {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ params: {} }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    await runJob(db, body.job);
  } catch (e) {
    actors.error = `Actor profile failed: ${e.message}`;
    setStatus(actors.error, true);
  }
  actors.busy = false;
  renderProfileStep();
  renderTimeline(true);
}

// After an actor profile job (runJob): load what the server saved
async function actorJobDone(db) {
  if (state.db !== db) return;
  try { await loadActorTable(); } catch (e) { actors.error = `Could not load the actor profiles: ${e.message}`; }
  actors.rows = null;
  renderTimeline(true);
  renderProfileStep();
  if (state.selected != null) renderProfileBlock(state.selected);
}

function actorNodes() {
  const s = state.s, out = [];
  const isActor = s.meta.labels.map((l) => ACTOR_LABELS.has(l));
  for (let i = 0; i < s.n; i++) if (isActor[s.nodeLabel[i]]) out.push(i);
  return out;
}

function actorCounts() {
  const vis = state.visible, all = actorNodes();
  return { all: all.length, shown: vis ? all.filter((i) => vis[i]).length : all.length };
}

// Rows of the table whose actor is shown in the graph, in the order of the table
function shownActorRows(unfiltered = false) {
  const t = actorTable(), vis = unfiltered ? null : state.visible;
  if (!t) return [];
  return t.rows.filter((r) => r._node == null || !vis || vis[r._node]).map((r) => Object.assign({ i: r._node }, r));
}

async function renderActorTable(reorder) {
  const tl = state.tl, t = actorTable();
  const cols = t ? t.columns : [{ name: "actor", label: "actor" }];
  $("tl-headrow").innerHTML = cols.map((c) => `<th scope="col" title="${esc(c.help || "")}">${esc(c.label || c.name)}</th>`).join("");
  if (!t) {
    tlMessage(actors.busy ? `Profiling the actors on the server: ${(analysis.job && analysis.job.text) || "starting…"}`
      : actors.error || "No actor profiles yet: Analysis, Actor profile.");
    $("tl-pager").hidden = true;
    return;
  }
  if (reorder || !actors.rows) actors.rows = shownActorRows();
  if (tl.tab !== "actors" || !timelineOpen()) return;
  const rows = actors.rows, n = rows.length, pages = Math.max(1, Math.ceil(n / TL_PAGE));
  tl.page = Math.min(tl.page, pages - 1);
  $("tl-pager").hidden = n <= TL_PAGE;
  $("tl-range").textContent = n ? `${fmt(tl.page * TL_PAGE + 1)}–${fmt(Math.min(n, (tl.page + 1) * TL_PAGE))} of ${fmt(n)}` : "";
  $("btn-tl-prev").disabled = tl.page === 0;
  $("btn-tl-next").disabled = tl.page >= pages - 1;
  if (!n) { tlMessage("No IP addresses or users shown in the graph."); return; }
  $("tl-msg").textContent = "";
  $("tl-rows").innerHTML = rows.slice(tl.page * TL_PAGE, (tl.page + 1) * TL_PAGE).map((r) => {
    const cells = cols.map((c, k) => {
      const text = String(r[c.name] ?? "");
      const cls = c.numeric ? "num" : c.wide ? "wide" : "";
      const sw = k === 0 && r.i != null ? `<span class="sw" style="background:${nodeColor(r.i)}"></span>` : "";
      return `<td class="${cls}" title="${esc(text)}">${sw}${esc(text)}</td>`;
    }).join("");
    return `<tr data-i="${r.i}"${r.i === state.selected ? ' class="sel"' : ""}>${cells}</tr>`;
  }).join("");
}

async function showActorProfiles() {
  if (!state.s) return;
  actors.db = state.db;
  actors.rows = null;
  showTimelineTab("actors");
  renderProfileStep();
  if (!actorTable()) {
    try { await loadActorTable(); } catch (e) { actors.error = `Could not load the actor profiles: ${e.message}`; }
  }
  if (!actorTable() && !actors.busy && !actors.error) runActorProfile();   // never run, or the case changed
  renderProfileStep();
  renderTimeline(true);
  if (state.selected != null) renderInspector(state.selected);
}

function closeActorTab() {
  const tl = state.tl;
  actors.db = null;
  actors.rows = null;
  if (tl.tab === "actors") { tl.tab = "events"; tl.order = null; tl.page = 0; renderTimeline(true); }
  renderTimelineCount();
  renderProfileStep();
  if (state.selected != null) renderInspector(state.selected);
}

function renderProfileStep() {
  const on = profileShown(), t = actorTable();
  $("step-profile").classList.toggle("done", on && !!t);
  $("btn-profile").disabled = !state.s || actors.busy;
  $("btn-profile").textContent = on ? "Open actor profiles" : "Show actor profiles";
  $("profile-status").textContent = actors.busy ? `Profiling on the server: ${(analysis.job && analysis.job.text) || "starting…"}`
    : actors.error && on ? actors.error
    : on && t ? `${fmt(t.rows.length)} actors of the whole case, in the Actors tab of the timeline; select an IP address or a user for its profile.`
    : "What each IP address and user did in the whole case: span, event types, targets, linked actors.";
}

// Inspector block of an IP address or a user (from the details of its row)
function renderProfileBlock(i) {
  const box = $("ins-profile");
  if (!box || !profileShown() || !ACTOR_LABELS.has(nodeLabel(i))) return;
  const t = actorTable();
  if (!t) {
    box.innerHTML = `<h3>Actor profile</h3><p class="muted">${esc(actors.busy ? "Profiling…" : actors.error || "No actor profiles yet.")}</p>`;
    return;
  }
  const k = t.byNode.get(i);
  if (k == null) { box.innerHTML = `<h3>Actor profile</h3><p class="muted">No profile for this node.</p>`; return; }
  const d = t.details[k];
  const timed = d.first != null;
  const facts = [
    ["Active", timed ? `${t.rows[k]["active span"]} (${GraphFilters.formatTime(d.first)} to ${GraphFilters.formatTime(d.last)} UTC)` : "-"],
    ["Events", d.anomaly != null ? `${fmt(d.events)} (${fmt(d.anomaly)} anomaly, ${fmt(d.unrecognized)} unrecognized)` : fmt(d.events)],
    ["Highest level", d.level || "-"],
    ["High-level events", fmt(d["high-level events"])],
  ].map(([key, v]) => `<dt>${esc(key)}</dt><dd>${esc(v)}</dd>`).join("");
  const list = (title, name, limit = 8) => {
    const rows = d.lists[name] || [], total = d.totals[name] || 0;
    if (!total) return "";
    const items = rows.slice(0, limit).map(([label, n]) =>
      `<li><span class="k" title="${esc(label)}">${esc(label)}</span><span class="n">${fmt(n)}</span></li>`).join("");
    const more = total > Math.min(limit, rows.length) ? `<li class="more">… ${fmt(total - Math.min(limit, rows.length))} more</li>` : "";
    return `<h3>${esc(title)} (${fmt(total)})</h3><ul class="profile-list">${items}${more}</ul>`;
  };
  box.innerHTML = `<h3>Actor profile</h3><dl class="facts">${facts}</dl>` +
    list("Event types", "event types") + list("Targets", "targets") + list("Linked actors", "linked actors") +
    list("Pages", "pages", 5) + list("User agents", "user agents", 5) + list("Services", "services", 5) +
    list("Log files", "log files", 5);
}

// Export of the Actors tab: current = shown actors (this order, made in the
// browser), full = the report the server wrote with the result
async function downloadActors() {
  const t = actorTable();
  if (!t) return;
  if (xt.scope !== "current") {
    const a = document.createElement("a");
    a.href = analysisUrl("actor-profile", state.db) + `/report?format=${xt.format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    $("tl-export-dialog").close();
    setStatus(`Downloading the actor profile report (${fmt(t.rows.length)} actors).`);
    return;
  }
  const fields = t.columns.map((c) => c.name);
  const out = (actors.rows || shownActorRows()).map((r) => Object.fromEntries(fields.map((f) => [f, r[f]])));
  let text;
  if (xt.format === "json") {
    text = JSON.stringify(Object.fromEntries(out.map((r, k) => [String(k), r])), null, 4);
  } else {
    const cell = (v) => { const x = v == null ? "" : String(v); return /[",\r\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x; };
    text = [fields.map(cell).join(","), ...out.map((r) => fields.map((f) => cell(r[f])).join(","))].join("\r\n") + "\r\n";
  }
  const name = `actor_profiles_${state.db.replace(/^sigmadft-/, "")}_filtered.${xt.format}`;
  const url = URL.createObjectURL(new Blob([text], { type: xt.format === "json" ? "application/json" : "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  $("tl-export-dialog").close();
  setStatus(`Downloaded ${name} (${fmt(out.length)} actors).`);
}

// ---------------------------------------------------------------- community detection
// Analysis "Community detection": computed on the server by the Python plugin
// sigmadft/analyses/community/plugin.py (python-igraph: Louvain, Leiden, Label
// Propagation, Infomap, Connected components) on the WHOLE case (minus NEXT,
// FOLLOWED_BY, CONTAINS, FROM_FILE with "Actor network only"). Saved as a
// NodeLabels result (/api/analyses/community/<case>/labels: a community number
// per node index of the structure it was made on, C1 = largest, and the first
// communities with their hub). The 8 largest get a color in "Color by:
// Community", the others are gray. The filters only hide nodes.
const COMM_COLORS = 8;
const comm = {
  result: null, busy: false, error: "", restoredDb: null,
  algo: ({ louvain: 1, leiden: 1, labelprop: 1, infomap: 1, components: 1 })[localStorage.getItem("webdft.community")]
    ? localStorage.getItem("webdft.community") : "louvain",
  resolution: Number(localStorage.getItem("webdft.communityRes")) || 1,
  actorOnly: localStorage.getItem("webdft.communityActor") !== "0",
};

function commResult() {
  const r = comm.result;
  return r && state.s && r.db === state.db && r.built === state.s.meta.built_at ? r : null;
}
const commStale = () => !!(comm.result && state.s && comm.result.db === state.db && comm.result.built !== state.s.meta.built_at);

// The NodeLabels file of the last server run (sigmadft/analyses/labels.py layout):
// "SDNL", uint32 version, uint32 L, metadata JSON, int32 labels[nodes]
function parseLabels(buf) {
  const dv = new DataView(buf);
  if (String.fromCharCode(...new Uint8Array(buf, 0, 4)) !== "SDNL") throw new Error("not a labels file");
  const len = dv.getUint32(8, true), meta = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, 12, len)));
  return { meta, labels: new Int32Array(buf, 12 + len, meta.nodes) };
}

async function loadCommunities() {
  const db = state.db;
  const res = await fetch(analysisUrl("community", db) + "/labels");
  if (state.db !== db) return null;
  if (res.status === 404) { comm.result = null; return null; }
  if (!res.ok) { const body = await res.json().catch(() => ({})); throw new Error(body.detail || `HTTP ${res.status}`); }
  const { meta, labels } = parseLabels(await res.arrayBuffer());
  const d = meta.data, head = meta.groups.slice(0, COMM_COLORS);
  comm.result = { db, built: meta.built_at, algo: d.algorithm, resolution: d.resolution, actorOnly: d.actor_network,
                  memb: labels, count: d.count, modularity: d.modularity, detail: d.detail || "",
                  nodes: d.nodes, relationships: d.relationships, ranAt: meta.ran_at,
                  sizes: meta.groups.map((g) => g.size), inside: meta.groups.map((g) => g.links_inside),
                  hubs: Int32Array.from(head, (g) => (g.hub == null ? -1 : g.hub)), hubNames: head.map((g) => g.hub_name || "") };
  return comm.result;
}

// Run the plugin on the server (whole case) as a job; the result is loaded after it
async function runCommunities() {
  const db = state.db;
  if (!state.s || comm.busy) return;
  comm.busy = true;
  comm.error = "";
  renderCommunityStep();
  try {
    const res = await fetch(analysisUrl("community", db), {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params: { algorithm: comm.algo, resolution: comm.resolution, actor_network: comm.actorOnly } }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    await runJob(db, body.job);
  } catch (e) {
    comm.error = `Community detection failed: ${e.message}`;
    setStatus(comm.error, true);
  }
  comm.busy = false;
  renderCommunityStep();
}

// After a community job (runJob): load what the server saved and color by it
async function commJobDone(db) {
  if (state.db !== db) return false;
  try { await loadCommunities(); } catch (e) { comm.error = `Could not load the communities: ${e.message}`; return false; }
  const r = commResult();
  if (!r) return false;
  setStatus(`Community detection (${algoName(r.algo)}): ${fmt(r.count)} communities, modularity ${r.modularity.toFixed(3)}.`);
  renderCommunityStep();
  setColorMode("community");
  return true;
}

// Opening a case: the last result, when it was made on this structure
async function restoreCommunities() {
  const db = state.db;
  if (comm.restoredDb === db || !state.s || !analysis.info) return;
  comm.restoredDb = db;
  let record = null;
  try { record = JSON.parse(analysis.info.analyses || "{}").community; } catch (e) { record = null; }
  if (!record || commResult()) return;
  try {
    await loadCommunities();
    renderCommunityStep();
  } catch (e) { /* no saved result to show */ }
}

const ALGO_NAMES = { louvain: "Louvain", leiden: "Leiden", labelprop: "Label Propagation", infomap: "Infomap",
                     components: "Connected components" };
const algoName = (a) => ALGO_NAMES[a] || "Louvain";
const usesResolution = (a) => a === "louvain" || a === "leiden";

function renderCommunityStep() {
  restoreCommunities();
  const r = commResult();
  $("step-community").classList.toggle("done", !!r);
  $("community-algo").value = comm.algo;
  $("community-algo").title = $("community-algo").selectedOptions[0].title;   // hover help = the chosen algorithm
  $("community-res").value = String(comm.resolution);
  $("community-res").disabled = !usesResolution(comm.algo);      // only Louvain and Leiden have a resolution
  $("opt-community-actor").checked = comm.actorOnly;
  $("btn-community").disabled = !state.s || comm.busy || analysis.busy;
  $("btn-community").textContent = comm.busy ? "Running…" : r ? "Run again" : "Run";
  $("btn-community-color").disabled = !r;
  $("btn-community-color").setAttribute("aria-pressed", String(state.colorMode === "community"));
  const seg = document.querySelector('[data-color="community"]');
  if (seg) seg.disabled = !r;
  const layComm = document.querySelector('[data-layout-opt="order"][data-value="community"]');
  if (layComm) layComm.disabled = !r;
  const status = $("community-status");
  status.classList.toggle("error", !!comm.error);
  status.textContent = comm.busy ? `Running ${algoName(comm.algo)} on the server: ${(analysis.job && analysis.job.text) || "starting…"}`
    : comm.error ? comm.error
    : r ? `${fmt(r.count)} communities (${algoName(r.algo)}${usesResolution(r.algo) ? `, resolution ${r.resolution}` : ""}${r.detail ? `, ${r.detail}` : ""}), modularity ${r.modularity.toFixed(3)}, ` +
          `whole case: ${fmt(r.nodes)} nodes, ${fmt(r.relationships)} linked pairs${r.actorOnly ? ", actor network" : ""}, ${shortTime(r.ranAt)}.`
    : commStale() ? "The case changed since the last run: Run again."
    : "Groups of nodes that are more linked to each other than to the rest of the whole case.";
}

// Color of node i in the community mode
function communityColor(i, palette, other, out) {
  const r = commResult(), c = r ? r.memb[i] : -1;
  return c >= 0 && c < COMM_COLORS ? palette[c] : c >= 0 ? other : out;
}

// Legend rows of the community mode: C1.. (hub), other communities, not in the run
function communityLegend() {
  const s = state.s, r = commResult(), vis = state.visible;
  if (!r) return { rows: [], n: 0 };
  const shown = new Uint32Array(COMM_COLORS);
  let others = 0, out = 0, n = 0;
  for (let i = 0; i < s.n; i++) {
    if (vis && !vis[i]) continue;
    n++;
    const c = r.memb[i];
    if (c < 0) out++; else if (c < COMM_COLORS) shown[c]++; else others++;
  }
  const rows = [];
  for (let c = 0; c < r.hubs.length; c++) {
    if (!shown[c]) continue;
    const h = r.hubs[c];
    const name = `C${c + 1} · ${r.hubNames[c] || ""}`, k = r.sizes[c], d = densityOf(k, r.inside[c]);
    rows.push([name, T.palette[c], shown[c], h,
      `${name}: ${plural(k, "node")}, ${plural(r.inside[c], "link")} inside` +
      (k > 1 ? `, density ${fmtDensity(d.density)}, average degree ${d.avg.toFixed(2)}` : "") + ". Click to select the hub."]);
  }
  if (others) rows.push([`Other communities (${fmt(r.count - COMM_COLORS)})`, T.other, others, -1]);
  if (out) rows.push(["Not in the last run", `${T.other}55`, out, -1]);
  return { rows, n };
}

function bindCommunity() {
  $("community-algo").addEventListener("change", (e) => { comm.algo = e.target.value; localStorage.setItem("webdft.community", comm.algo);
    e.target.title = e.target.selectedOptions[0].title; renderCommunityStep(); });
  $("community-res").addEventListener("change", (e) => {
    const v = Math.min(3, Math.max(0.1, Number(e.target.value) || 1));
    comm.resolution = Math.round(v * 10) / 10;
    localStorage.setItem("webdft.communityRes", String(comm.resolution));
    renderCommunityStep();
  });
  $("opt-community-actor").addEventListener("change", (e) => {
    comm.actorOnly = e.target.checked;
    localStorage.setItem("webdft.communityActor", comm.actorOnly ? "1" : "0");
    renderCommunityStep();
  });
  $("btn-community").addEventListener("click", runCommunities);
  $("btn-community-color").addEventListener("click", () => {
    setColorMode(state.colorMode === "community" ? "label" : "community");
    renderCommunityStep();
  });
  $("color-legend-list").addEventListener("click", (e) => {
    const li = e.target.closest("li[data-node]");
    if (li) select(Number(li.dataset.node), true);
  });
}

// ---------------------------------------------------------------- event path
// Analysis "Event path": computed on the server by the Python plugin
// sigmadft/analyses/event_path/plugin.py on the WHOLE case: every shortest path between a
// start and an end node, read as undirected (an IP REQUESTs an event that a user is
// RELATED_TO). "Actor network only" ignores NEXT, FOLLOWED_BY, CONTAINS, FROM_FILE;
// "Through anomaly events only" lets only anomaly events / HLEs inside a path (the
// ends are free). Ends from the selected node (Use selected, or Path start / Path
// end in the inspector). The result (/api/analyses/event-path/<case>/subgraph, node
// and relationship indexes) is a view: only the path nodes and relationships; the
// filters still hide nodes of the view, they do not change the paths.
const pathS = { db: null, start: null, end: null, actorOnly: true, anomalyOnly: true, result: null, error: "",
                nodeMask: null, edgeMask: null, busy: false, restoredDb: null };

function pathState() {
  if (pathS.db !== state.db) Object.assign(pathS, { db: state.db, start: null, end: null, result: null, error: "",
                                                    nodeMask: null, edgeMask: null, busy: false, restoredDb: null });
  return pathS;
}
const caseDetected = () => !!(analysis.info && (analysis.info.stage === "detected" || analysis.info.stage === "reconstructed"));

// Shown nodes by the filters alone (not the view)
function filterVisible() {
  const any = !!state.range || !!state.kwMatch || state.labelHidden.some(Boolean);
  return any ? GraphFilters.visible(filterGraph(), state.labelHidden, state.range, state.kwMatch) : null;
}

async function setPathEnd(which, i = state.selected) {
  const p = pathState();
  if (i == null || !state.s) return;
  if (p[which] && p[which].i === i) {        // the same node again: unset this end
    p[which] = null;
    p.result = null;
    p.error = "";
    setStatus(`Event path ${which} cleared`);
    renderPathStep();
    if (state.selected === i) renderPathPick(i);
    return;
  }
  await fetchProps([i]);
  p[which] = { i, name: caption(i), label: nodeLabel(i) };
  p.result = null;
  p.error = "";
  setStatus(`Event path ${which}: ${p[which].name}`);
  renderPathStep();
  if (state.selected === i) renderPathPick(i);
}

// Run the plugin on the server (whole case) as a job; the view opens after it
async function findEventPath() {
  const p = pathState(), s = state.s, db = state.db;
  if (!s || !p.start || !p.end || p.busy) return;
  p.error = "";
  p.result = null;
  p.busy = true;
  renderPathStep();
  try {
    const res = await fetch(analysisUrl("event-path", db), {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params: { start: p.start.i, end: p.end.i, actor_network: p.actorOnly,
                                       anomaly_only: p.anomalyOnly && caseDetected(), built_at: s.meta.built_at } }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    await runJob(db, body.job);
  } catch (e) {
    p.error = `Event path failed: ${e.message}`;
    setStatus(p.error, true);
  }
  p.busy = false;
  renderPathStep();
}

async function fetchPathResult(db) {
  const res = await fetch(analysisUrl("event-path", db) + "/subgraph");
  if (res.status === 404) return null;
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
  return body;
}

// The saved result as masks + summary; show = open the view. false = not usable.
async function applyPathResult(doc, show) {
  const p = pathState(), s = state.s, d = doc.data || {};
  if (!s || doc.built_at !== s.meta.built_at) {
    if (show) p.error = "The case changed since the paths were found: Find paths again.";
    return false;
  }
  if (!d.found) {
    p.error = `${doc.summary}.`;
    if (show) setStatus(p.error, true);
    return false;
  }
  const nodeMask = new Uint8Array(s.n), edgeMask = new Uint8Array(s.m);
  for (const v of doc.nodes) nodeMask[v] = 1;
  for (const e of doc.edges) edgeMask[e] = 1;
  Object.assign(p, { nodeMask, edgeMask });
  p.result = { length: d.length, count: d.count, listed: d.listed, nodes: d.node_count, how: d.how, from: d.name_from, to: d.name_to };
  if (!show) return true;
  if (state.view === "path") state.view = null;      // a new result in the same view
  await setView("path");
  renderPathStep();
  const vis = filterVisible();
  const hidden = vis ? doc.nodes.filter((v) => !vis[v]).length : 0;
  setStatus(`${pathBannerText()} (${d.how})` + (hidden ? `; ${fmt(hidden)} of them hidden by the filters` : ""));
  if (state.selected != null) closeInspector();     // a selection would grey out part of the path
  return true;
}

// After an event path job (runJob): load what the server saved and show it
async function pathJobDone(db) {
  if (state.db !== db) return false;
  const doc = await fetchPathResult(db);
  if (!doc) return false;
  return applyPathResult(doc, true);
}

// Opening a case: the ends and the summary of the last run, when it was made on
// this structure (the view itself opens again with Find paths)
async function restorePath() {
  const p = pathState(), db = state.db;
  if (p.restoredDb === db || !state.s || !analysis.info) return;
  p.restoredDb = db;
  let record = null;
  try { record = JSON.parse(analysis.info.analyses || "{}")["event-path"]; } catch (e) { record = null; }
  if (!record || p.start || p.end) return;
  try {
    const doc = await fetchPathResult(db);
    if (!doc || state.db !== db || doc.built_at !== state.s.meta.built_at || p.start || p.end) return;
    const d = doc.data || {};
    p.start = { i: d.start, name: d.name_from, label: nodeLabel(d.start) };
    p.end = { i: d.end, name: d.name_to, label: nodeLabel(d.end) };
    p.actorOnly = !!d.actor_network;
    if (caseDetected()) p.anomalyOnly = !!d.anomaly_only;
    if (!(await applyPathResult(doc, false))) p.error = d.found ? "" : `${doc.summary}.`;
    renderPathStep();
  } catch (e) { /* no saved result to show */ }
}

function pathBannerText() {
  const r = pathS.result;
  if (!r) return "";
  return `Event path: ${r.from} → ${r.to}: ${fmt(r.count)} shortest path${r.count === 1 ? "" : "s"} of ` +
    `${r.length} step${r.length === 1 ? "" : "s"}${r.listed < r.count ? ` (first ${r.listed} shown)` : ""}, ${fmt(r.nodes)} nodes`;
}

function renderPathStep() {
  const p = pathState();
  const sel = state.selected;
  restorePath();
  for (const which of ["start", "end"]) {
    const out = $(`path-${which}-name`), end = p[which];
    out.textContent = end ? end.name : "none: select a node, then Use selected";
    out.title = end ? `${end.label}: ${end.name}` : "";
    out.classList.toggle("empty", !end);
    $(`btn-path-${which}`).disabled = sel == null;
  }
  $("opt-path-actor").checked = p.actorOnly;
  const detected = caseDetected();
  $("opt-path-anomaly").checked = p.anomalyOnly && detected;
  $("opt-path-anomaly").disabled = !detected;
  $("opt-path-anomaly").parentElement.title = detected
    ? "Events and high-level events inside the path must be anomalies (rule level low or higher)"
    : "Needs anomaly detection first";
  $("btn-path").disabled = !state.s || !p.start || !p.end || p.busy || analysis.busy;
  $("btn-path-swap").disabled = !p.start && !p.end;
  $("step-path").classList.toggle("done", !!p.result);
  const r = p.result, status = $("path-status");
  status.classList.toggle("error", !!p.error);
  status.textContent = p.busy ? `Finding the paths on the server: ${(analysis.job && analysis.job.text) || "starting…"}`
    : p.error || (r
    ? `${fmt(r.count)} shortest path${r.count === 1 ? "" : "s"} of ${r.length} step${r.length === 1 ? "" : "s"}, ${fmt(r.nodes)} nodes (${r.how}).`
    : "Shortest paths between two nodes, e.g. an IP address and a user, over the whole case.");
}

// Inspector: use the shown node as an end of the event path
// Inspector: keep the label of this node on the graph, whatever its size or the label mode
function renderLabelPick(i) {
  const box = $("ins-label");
  if (!box) return;
  const on = state.labelAlways.has(i), n = state.labelAlways.size;
  box.innerHTML = `<button type="button" data-label-always aria-pressed="${on}" title="${on ? "Click again to show this label only when there is room"
    : "Keep this node's label on the graph, at any zoom"}">Always show label${on ? " ✓" : ""}</button>` +
    (n && !(n === 1 && on) ? `<button type="button" class="mini" data-label-always-clear title="Stop always showing the labels of ${fmt(n)} node${n === 1 ? "" : "s"}">Clear all (${fmt(n)})</button>` : "");
}

function setLabelAlways(i, on) {
  if (on) state.labelAlways.add(i); else state.labelAlways.delete(i);
  updateLabelTrack();
  scheduleLabels();
  if (state.selected != null) renderLabelPick(state.selected);
}

function renderPathPick(i) {
  const box = $("ins-path");
  if (!box) return;
  const p = pathState();
  box.innerHTML = ["start", "end"].map((w) =>
    {
      const on = !!(p[w] && p[w].i === i);
      return `<button type="button" data-path-end="${w}" aria-pressed="${on}" title="${on ? `Click again to clear the ${w} of the event path`
        : `Use this node as the ${w} of the event path (Analysis, Event path)`}">Path ${w}${on ? " ✓" : ""}</button>`;
    }).join("");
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
    if (state.selected != null) renderPathPick(state.selected);
  });
  $("opt-path-actor").addEventListener("change", (e) => { pathState().actorOnly = e.target.checked; });
  $("opt-path-anomaly").addEventListener("change", (e) => { pathState().anomalyOnly = e.target.checked; });
  $("btn-path").addEventListener("click", findEventPath);
  $("ins-body").addEventListener("click", (e) => {
    const b = e.target.closest("[data-path-end]");
    if (b && state.selected != null) setPathEnd(b.dataset.pathEnd, state.selected);
    if (e.target.closest("[data-label-always]") && state.selected != null) setLabelAlways(state.selected, !state.labelAlways.has(state.selected));
    if (e.target.closest("[data-label-always-clear]")) { state.labelAlways.clear(); updateLabelTrack(); scheduleLabels(); renderLabelPick(state.selected); }
  });
}

// ---------------------------------------------------------------- centrality ranking
// Analysis "Centrality ranking": computed on the server by the Python plugin
// sigmadft/analyses/centrality/plugin.py on the WHOLE case (degree, betweenness, PageRank,
// harmonic closeness; "Actor network only" = parameter actor_network), saved as a
// NodeScores result (/api/analyses/centrality/<case>/scores, one value per node
// index of the structure it was computed on). The filters only filter the table.
// Shown in the Centrality tab of the timeline and as a block of the inspector.
let ENTITY_NAMES = new Set(["IPAddress", "User", "Page", "UserAgent", "Service"]);
const CENT_METRICS = ["degree", "betweenness", "pagerank", "closeness"];
const CENT_NOUN = { entities: "entities", events: "events", other: "other nodes" };
const CENT_EXPORT_FIELDS = ["node", "node_type", "degree", "degree_norm", "betweenness", "betweenness_norm",
                            "pagerank", "closeness", "closeness_norm"];
const cent = {
  tabDb: null, result: null, busy: false, error: "", token: 0, rows: null, loadedDb: null,
  actorOnly: localStorage.getItem("webdft.actorNetwork") !== "0",
  show: localStorage.getItem("webdft.centralityShow") || "entities",
  sort: "betweenness",
};

function centTabShown() { return !!state.db && cent.tabDb === state.db; }
function centResult() {
  const r = cent.result;
  return r && state.s && r.db === state.db && r.built === state.s.meta.built_at ? r : null;
}
function centCategory(i) {
  const l = nodeLabel(i);
  return EVENT_LABEL_NAMES.includes(l) ? "events" : ENTITY_NAMES.has(l) ? "entities" : "other";
}

// The NodeScores file of the last server run (sigmadft/analyses/scores.py layout):
// "SDNS", uint32 version, uint32 L, metadata JSON, float64 values per column
function parseScores(buf) {
  const dv = new DataView(buf);
  if (String.fromCharCode(...new Uint8Array(buf, 0, 4)) !== "SDNS") throw new Error("not a scores file");
  const len = dv.getUint32(8, true), meta = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, 12, len)));
  const n = meta.nodes, values = {};
  let pos = 12 + len;
  for (const c of meta.columns) { values[c.name] = new Float64Array(buf, pos, n); pos += 8 * n; }
  return { meta, values };
}

// Load the saved centrality of the open case (null when it was never run).
// Its values are keyed by node index, so a result made on an older structure
// (the case changed: detection, reconstruction) is kept only to say so.
async function loadCentrality() {
  const db = state.db, token = ++cent.token;
  const res = await fetch(analysisUrl("centrality", db) + "/scores");
  if (token !== cent.token || state.db !== db) return;
  cent.loadedDb = db;
  if (res.status === 404) { cent.result = null; renderCentAll(); return; }
  if (!res.ok) { const body = await res.json().catch(() => ({})); throw new Error(body.detail || `HTTP ${res.status}`); }
  const { meta, values } = parseScores(await res.arrayBuffer());
  const n = meta.nodes, ident = Int32Array.from({ length: n }, (_, i) => i);
  const norm = {};
  for (const c of meta.columns) norm[c.name] = c.norm == null ? 1 : c.norm;
  cent.result = Object.assign({ db, built: meta.built_at, columns: meta.columns, meta, norm, idx: ident, pos: ident,
    nodes: n, relationships: meta.data.relationships, exact: meta.data.exact, samples: meta.data.samples,
    actorOnly: !!meta.params.actor_network, ranAt: meta.ran_at }, values);
  cent.rows = null;
  renderCentAll();
  if (state.selected != null) renderCentBlock(state.selected);
}

// Run the plugin on the server (whole case) as a job; the result is loaded after it
async function runCentrality() {
  const db = state.db;
  if (!db || cent.busy) return;
  cent.busy = true;
  cent.error = "";
  renderCentAll();
  try {
    const res = await fetch(analysisUrl("centrality", db), {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params: { actor_network: cent.actorOnly } }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    await runJob(db, body.job);
  } catch (e) {
    cent.error = `Centrality failed: ${e.message}`;
    setStatus(cent.error, true);
  }
  cent.busy = false;
  renderCentAll();
}

// After a centrality job (runJob): load what the server saved
async function centralityJobDone(db) {
  if (state.db !== db) return;
  try { await loadCentrality(); } catch (e) { cent.error = `Could not load the centrality: ${e.message}`; }
  const r = centResult();
  if (r) setStatus(`Centrality: ${fmt(r.nodes)} nodes, ${fmt(r.relationships)} relationships, ` +
                   `${r.exact ? "exact" : `approx. (${r.samples} sampled sources)`}.`);
}

// A saved result made on another structure than the loaded one (the case changed)
function centStale() {
  const r = cent.result;
  return !!(r && state.s && r.db === state.db && r.built !== state.s.meta.built_at);
}

function renderCentAll() {
  renderCentStep();
  renderTimelineCount();
  if (timelineOpen() && state.tl.tab === "cent") renderCentTable(false);
}

function renderCentMeta() {
  const r = centResult(), meta = $("cent-meta"), stale = centStale();
  meta.classList.toggle("stale", stale);
  meta.textContent = cent.busy ? `Computing on the server: ${(analysis.job && analysis.job.text) || "starting…"}`
    : cent.error ? cent.error : stale ? "The case changed since the last run: Run again"
    : !r ? "" : `Whole case: ${fmt(r.nodes)} nodes, ${fmt(r.relationships)} relationships · ` +
      `${r.exact ? "exact" : `approx. (${r.samples} sampled sources)`}${r.actorOnly ? " · actor network" : ""} · ${shortTime(r.ranAt)}`;
  for (const b of document.querySelectorAll("[data-cshow]")) b.setAttribute("aria-pressed", String(b.dataset.cshow === cent.show));
  $("opt-actor-network").checked = cent.actorOnly;
  $("btn-cent-run").disabled = !state.s || cent.busy || analysis.busy;
}

// Ranked rows (compact indexes of the result): shown nodes of the chosen kind
function centRows(all = false) {
  const r = centResult();
  if (!r) return null;
  if (!all && cent.rows) return cent.rows;
  const vis = state.visible, out = [];
  for (let k = 0; k < r.idx.length; k++) {
    const i = r.idx[k];
    if (!all && ((vis && !vis[i]) || (cent.show !== "all" && centCategory(i) !== cent.show))) continue;
    out.push(k);
  }
  const key = r[all ? "betweenness" : cent.sort];
  out.sort((a, b) => key[b] - key[a] || r.idx[a] - r.idx[b]);
  if (!all) cent.rows = out;
  return out;
}

function centCounts() {
  const r = centResult();
  if (!r) return null;
  const vis = state.visible;
  let all = 0, shown = 0;
  for (let k = 0; k < r.idx.length; k++) {
    const i = r.idx[k];
    if (cent.show !== "all" && centCategory(i) !== cent.show) continue;
    all++;
    if (!vis || vis[i]) shown++;
  }
  return { all, shown };
}

// Columns of the result (ScoreColumn: name, label, help, norm, integer, digits)
const centColumns = (r) => (r ? r.columns : []);
function centCell(r, f, k) {
  const c = r.columns.find((x) => x.name === f), v = r[f][k];
  return c.integer ? fmt(v) : (c.norm == null ? v : v * c.norm).toFixed(c.digits);
}

async function renderCentTable(reorder) {
  const tl = state.tl;
  renderCentMeta();
  const cols = centColumns(centResult()).length ? centColumns(centResult()) : CENT_METRICS.map((name) => ({ name, label: name }));
  if (!cols.some((c) => c.name === cent.sort)) cent.sort = cols[0].name;
  $("tl-headrow").innerHTML = `<th scope="col">rank</th><th scope="col">node</th><th scope="col">label</th>` + cols.map((c) =>
    `<th scope="col" data-sort="${esc(c.name)}"${c.name === cent.sort ? ' aria-sort="descending"' : ""} title="${esc(c.help || "")} Sort by ${esc(c.label)}.">${esc(c.label)}</th>`).join("");
  if (!centResult()) {
    tlMessage(cent.busy ? "Computing the centrality on the server…" : cent.error
      || (centStale() ? "The case changed since the last run: Run again." : "No centrality yet: Run computes it on the whole case."));
    $("tl-pager").hidden = true;
    return;
  }
  if (reorder) cent.rows = null;
  const r = centResult(), rows = centRows(), n = rows.length, pages = Math.max(1, Math.ceil(n / TL_PAGE));
  tl.page = Math.min(tl.page, pages - 1);
  $("tl-pager").hidden = n <= TL_PAGE;
  $("tl-range").textContent = n ? `${fmt(tl.page * TL_PAGE + 1)}–${fmt(Math.min(n, (tl.page + 1) * TL_PAGE))} of ${fmt(n)}` : "";
  $("btn-tl-prev").disabled = tl.page === 0;
  $("btn-tl-next").disabled = tl.page >= pages - 1;
  if (!n) { tlMessage("No computed nodes of this kind are shown in the graph."); return; }
  const start = tl.page * TL_PAGE, part = rows.slice(start, start + TL_PAGE), token = ++tl.token;
  const draw = () => {
    $("tl-msg").textContent = "";
    $("tl-rows").innerHTML = part.map((k, j) => {
      const i = r.idx[k], name = state.props.has(i) ? caption(i) : "…";
      return `<tr data-i="${i}"${i === state.selected ? ' class="sel"' : ""}><td class="num">${fmt(start + j + 1)}</td>` +
        `<td class="wide" title="${esc(name)}"><span class="sw" style="background:${nodeColor(i)}"></span>${esc(name)}</td>` +
        `<td>${esc(nodeLabel(i))}</td>` + cols.map((c) => `<td class="num">${centCell(r, c.name, k)}</td>`).join("") + "</tr>";
    }).join("");
  };
  draw();
  const need = part.map((k) => r.idx[k]).filter((i) => !state.props.has(i));
  if (need.length) {
    try { await fetchProps(need); } catch (e) { if (token === tl.token) tlMessage(`Could not load the names: ${e.message}`); return; }
    if (token === tl.token && tl.tab === "cent") draw();
  }
}

// Inspector block: values + rank among the computed nodes of the same kind
function renderCentBlock(i) {
  const box = $("ins-cent"), r = centResult();
  if (!box) return;
  if (!r || !centTabShown() || r.pos[i] < 0) { box.innerHTML = ""; return; }
  const k = r.pos[i], cat = centCategory(i);
  const same = [];
  for (let q = 0; q < r.idx.length; q++) if (centCategory(r.idx[q]) === cat) same.push(q);
  const line = (f) => {
    const mine = r[f][k];
    let rank = 1;
    for (const q of same) if (r[f][q] > mine) rank++;
    return `${centCell(r, f, k)} (#${fmt(rank)} of ${fmt(same.length)} ${CENT_NOUN[cat]})`;
  };
  const facts = r.columns.map((c) => `<dt>${esc(c.label)}</dt><dd>${esc(line(c.name))}</dd>`).join("");
  box.innerHTML = `<h3>Centrality${r.exact ? "" : " (approx.)"}${r.actorOnly ? ", actor network" : ""}</h3><dl class="facts">${facts}</dl>`;
}

async function showCentralityRanking() {
  if (!state.s) return;
  cent.tabDb = state.db;
  showTimelineTab("cent");
  renderCentStep();
  if (cent.loadedDb !== state.db) {
    try { await loadCentrality(); } catch (e) { cent.error = `Could not load the centrality: ${e.message}`; }
  }
  if (!centResult() && !cent.busy && !cent.error) runCentrality();   // never run, or the case changed
  renderCentAll();
  if (state.selected != null) renderInspector(state.selected);
}

function closeCentTab() {
  const tl = state.tl;
  cent.tabDb = null;
  if (tl.tab === "cent") { tl.tab = "events"; tl.order = null; tl.page = 0; renderTimeline(true); }
  renderTimelineCount();
  renderCentStep();
  if (state.selected != null) renderCentBlock(state.selected);
}

function renderCentStep() {
  const r = centResult(), on = centTabShown();
  $("step-centrality").classList.toggle("done", !!(on && r));
  $("btn-centrality").disabled = !state.s || cent.busy;
  $("btn-centrality").textContent = on && r ? "Open ranking" : "Show ranking";
  $("centrality-status").textContent = cent.busy ? `Computing on the server: ${(analysis.job && analysis.job.text) || "starting…"}`
    : on && r ? `${fmt(r.nodes)} nodes, ${fmt(r.relationships)} relationships, ${r.exact ? "exact" : "approx."}. Ranking in the Centrality tab of the timeline.`
    : "Ranks every node of the case by degree, betweenness, PageRank and closeness.";
}

// Names of many nodes (export): /api/captions, 50,000 a request
async function fetchCaptions(indexes, onProgress) {
  const out = new Array(indexes.length);
  for (let k = 0; k < indexes.length; k += 50000) {
    const part = indexes.slice(k, k + 50000);
    const res = await fetch("api/captions", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ db: state.db, built_at: state.s.meta.built_at, idx: part }) });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    body.captions.forEach((c, j) => { out[k + j] = c; });
    if (onProgress) onProgress(Math.min(1, (k + part.length) / indexes.length));
  }
  return out;
}

// Export of the Centrality tab, made in the browser: current = the rows of the
// tab (shown nodes of the chosen kind, in this order), full = every computed node
// ranked by betweenness. Raw and normalized values.
async function downloadCentrality() {
  const btn = $("btn-xt-download"), r = centResult();
  if (!r) return;
  if (xt.scope !== "current") {   // full list = the report the server wrote with the result
    const a = document.createElement("a");
    a.href = analysisUrl("centrality", state.db) + `/report?format=${xt.format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    $("tl-export-dialog").close();
    setStatus(`Downloading the centrality report (${fmt(r.nodes)} nodes).`);
    return;
  }
  btn.disabled = true;
  btn.textContent = "Preparing…";
  try {
    const rows = xt.scope === "current" ? centRows() : centRows(true);
    const nodes = rows.map((k) => r.idx[k]);
    const names = await fetchCaptions(nodes, (f) => { btn.textContent = `Names ${Math.round(f * 100)}%`; });
    const rec = (j) => {
      const k = rows[j];
      return { node: names[j], node_type: nodeLabel(nodes[j]),
               degree: r.degree[k], degree_norm: r.degree[k] * r.norm.degree,
               betweenness: r.betweenness[k], betweenness_norm: r.betweenness[k] * r.norm.betweenness,
               pagerank: r.pagerank[k], closeness: r.closeness[k], closeness_norm: r.closeness[k] * r.norm.closeness };
    };
    const parts = [];
    if (xt.format === "json") {
      parts.push("{");
      for (let j = 0; j < rows.length; j++) {
        const body = JSON.stringify(rec(j), null, 4).replace(/\n/g, "\n    ");
        parts.push(`${j ? "," : ""}\n    ${JSON.stringify(String(j))}: ${body}`);
      }
      parts.push(rows.length ? "\n}" : "}");
    } else {
      const cell = (v) => { const t = v == null ? "" : String(v); return /[",\r\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; };
      parts.push(CENT_EXPORT_FIELDS.join(",") + "\r\n");
      for (let j = 0; j < rows.length; j++) { const o = rec(j); parts.push(CENT_EXPORT_FIELDS.map((f) => cell(o[f])).join(",") + "\r\n"); }
    }
    const name = `centrality_${state.db.replace(/^sigmadft-/, "")}${xt.scope === "current" ? "_filtered" : ""}.${xt.format}`;
    const url = URL.createObjectURL(new Blob(parts, { type: xt.format === "json" ? "application/json" : "text/csv" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    $("tl-export-dialog").close();
    setStatus(`Downloaded ${name} (${fmt(rows.length)} nodes).`);
  } catch (e) {
    $("xt-result").textContent = `Export failed: ${e.message}`;
    $("xt-result").className = "db-result error";
  } finally {
    btn.disabled = false;
    btn.textContent = "Download";
  }
}

function bindCentrality() {
  $("btn-centrality").addEventListener("click", showCentralityRanking);
  $("btn-tl-close-c").addEventListener("click", closeCentTab);
  $("btn-cent-run").addEventListener("click", runCentrality);
  $("opt-actor-network").addEventListener("change", (e) => {
    cent.actorOnly = e.target.checked;
    localStorage.setItem("webdft.actorNetwork", cent.actorOnly ? "1" : "0");
    runCentrality();   // a parameter of the analysis: computed again on the server
  });
  for (const b of document.querySelectorAll("[data-cshow]")) b.addEventListener("click", () => {
    cent.show = b.dataset.cshow;
    localStorage.setItem("webdft.centralityShow", cent.show);
    cent.rows = null;
    state.tl.page = 0;
    renderTimelineCount();
    renderCentTable(false);
  });
  $("tl-headrow").addEventListener("click", (e) => {
    const th = e.target.closest("th[data-sort]");
    if (!th || state.tl.tab !== "cent") return;
    cent.sort = th.dataset.sort;
    cent.rows = null;
    state.tl.page = 0;
    renderCentTable(false);
  });
}

// ---------------------------------------------------------------- time range

const BINS = 56;

async function loadTimes(db, s) {
  renderTimeSection();
  try {
    const res = await fetch(`api/times?db=${encodeURIComponent(db)}&built_at=${encodeURIComponent(s.meta.built_at)}`);
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `HTTP ${res.status}`);
    }
    const buf = await res.arrayBuffer();
    if (state.s !== s) return;
    if (new TextDecoder().decode(new Uint8Array(buf, 0, 4)) !== "SDGT") throw new Error("Not a SigmaDFT times file");
    const off = 12 + new DataView(buf).getUint32(8, true);
    const tMin = new Float64Array(buf, off, s.n), tMax = new Float64Array(buf, off + 8 * s.n, s.n);
    const view = new DataView(buf), version = view.getUint32(4, true);
    const tmeta = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, 12, view.getUint32(8, true))));
    const seq = version >= 2 ? new Uint32Array(buf, off + 16 * s.n, s.n) : null;   // event_id / hle_id
    // row in the detection output (timeline order once detected)
    const pos = version >= 3 && tmeta.order === "output" ? new Uint32Array(buf, off + 20 * s.n, s.n) : null;
    const kind = GraphFilters.kinds(s.n, s.nodeLabel, s.meta.labels, tMin);
    const span = GraphFilters.eventSpan(kind, tMin);
    state.times = { tMin, tMax, kind, span, seq, pos, order: tmeta.order || "time", hles: tmeta.hles || 0 };
    state.histView = span;
    renderTimeSection();
    timelineChanged();
  } catch (e) {
    if (state.s === s) renderTimeSection(`Could not load the event times: ${e.message}`);
  }
}

// Events in range that the chart counts too: label not hidden, keyword filter passed
function eventsInRange(range) {
  const t = state.times, keep = state.kwKeep, hidden = state.labelHidden, lab = state.s.nodeLabel;
  let k = 0, first = Infinity, last = -Infinity;
  for (let i = 0; i < t.kind.length; i++) {
    if (t.kind[i] !== GraphFilters.KIND_EVENT || hidden[lab[i]] || (keep && !keep[i])) continue;
    const v = t.tMin[i];
    if (range && (v < range[0] || v > range[1])) continue;
    k++;
    if (v < first) first = v;
    if (v > last) last = v;
  }
  return { count: k, first, last };
}

// Floating "Time range" button at the top left of the graph; its panel stays open
// until the button is clicked again (kept per browser, closed by default)
function setTimePanel(open) {
  $("time-panel").hidden = !open;
  $("btn-time").setAttribute("aria-expanded", String(open));
  if (open) drawHistogram();   // the canvas had no size while closed
}

function renderTimeSection(message) {
  const t = state.times;
  $("time-float").hidden = !state.s;
  $("time-total").textContent = "";
  $("btn-time").classList.remove("active");
  if (message || !t) {
    $("time-status").textContent = message || (state.s ? "Loading the event times…" : "No case loaded.");
    $("time-body").hidden = true;
    return;
  }
  if (!t.span) {
    $("time-status").textContent = "This case has no event times.";
    $("time-body").hidden = true;
    return;
  }
  const all = eventsInRange(null).count;
  const inRange = state.range ? eventsInRange(state.range).count : all;
  $("time-status").textContent = state.range
    ? `${fmt(inRange)} of ${fmt(all)} events in the range`
    : `${fmt(all)} events; drag on the chart or type a range.`;
  // header: the filter stays visible while the section is closed
  $("time-total").textContent = state.range ? `${fmt(inRange)}/${fmt(all)} events` : "";
  $("btn-time").classList.toggle("active", !!state.range);
  $("btn-time").title = state.range
    ? `Time filter on: ${fmt(inRange)} of ${fmt(all)} events, ${GraphFilters.formatTime(state.range[0])} to ` +
      `${GraphFilters.formatTime(state.range[1])} UTC`
    : "Show or hide the time range filter";
  $("time-body").hidden = false;
  $("btn-time-zoom").disabled = !state.range;
  $("btn-time-full").disabled = state.histView[0] === t.span[0] && state.histView[1] === t.span[1];
  drawHistogram();
}

function histDomain() {
  let [lo, hi] = state.histView;
  if (hi - lo < 1) { lo -= 30; hi += 30; }
  return [lo, hi];
}

function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

function drawHistogram(drag = null) {
  const c = $("hist"), t = state.times;
  if (!t || !t.span || $("time-body").hidden || $("time-panel").hidden) return;
  const dpr = window.devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight;
  c.width = Math.round(w * dpr);
  c.height = Math.round(h * dpr);
  const ctx = c.getContext("2d");
  ctx.scale(dpr, dpr);
  const [lo, hi] = histDomain();
  const counts = GraphFilters.histogram(filterGraph(), state.labelHidden, lo, hi, BINS, state.kwKeep);
  state.hist = { lo, hi, counts };
  let max = 1;
  for (const v of counts) if (v > max) max = v;
  const bw = w / BINS, step = (hi - lo) / BINS;
  const ink = cssVar("--ink"), off = cssVar("--line");
  for (let b = 0; b < BINS; b++) {
    if (!counts[b]) continue;
    const s0 = lo + b * step, s1 = s0 + step;
    const inRange = !state.range || (s1 >= state.range[0] && s0 <= state.range[1]);
    const bh = Math.max(2, (h - 4) * counts[b] / max);
    ctx.fillStyle = inRange ? ink : off;
    ctx.fillRect(b * bw + 0.5, h - bh, Math.max(1, bw - 1), bh);
  }
  if (drag) {
    const x0 = Math.min(drag.x0, drag.x1), x1 = Math.max(drag.x0, drag.x1);
    ctx.fillStyle = document.documentElement.dataset.theme === "dark" ? "rgba(240,239,236,.12)" : "rgba(11,11,11,.08)";
    ctx.fillRect(x0, 0, Math.max(1, x1 - x0), h);
  }
  ctx.fillStyle = off;
  ctx.fillRect(0, h - 1, w, 1);
  $("hist-lo").textContent = GraphFilters.formatTime(lo).slice(0, 16);
  $("hist-hi").textContent = GraphFilters.formatTime(hi).slice(0, 16);
}

// range = [from, to] in seconds, or null; apply = recompute the shown nodes
function setRange(range, apply = true) {
  state.range = range;
  $("time-from").value = range ? GraphFilters.formatTime(range[0]) : "";
  $("time-to").value = range ? GraphFilters.formatTime(range[1]) : "";
  $("time-from").removeAttribute("aria-invalid");
  $("time-to").removeAttribute("aria-invalid");
  if (apply) applyFilters();
}

function applyTimeInputs() {
  const t = state.times;
  if (!t || !t.span) return;
  const fromText = $("time-from").value.trim(), toText = $("time-to").value.trim();
  if (!fromText && !toText) { setRange(null); return; }
  const from = fromText ? GraphFilters.parseTime(fromText) : t.span[0];
  const to = toText ? GraphFilters.parseTime(toText, true) : t.span[1];
  const bad = from == null || to == null || from > to;
  $("time-from").setAttribute("aria-invalid", String(from == null || bad && from != null && to != null));
  $("time-to").setAttribute("aria-invalid", String(to == null || bad && from != null && to != null));
  if (bad) {
    setStatus(from == null || to == null ? "Type times as yyyy/mm/dd hh:mm:ss (UTC)." : "From must be before To.", true);
    return;
  }
  setRange([from, to]);
}

function bindTime() {
  const c = $("hist");
  let drag = null;
  const binAt = (x) => Math.max(0, Math.min(BINS - 1, Math.floor(x / (c.clientWidth / BINS))));
  c.addEventListener("pointerdown", (e) => {
    if (!state.hist) return;
    c.setPointerCapture(e.pointerId);
    drag = { x0: e.offsetX, x1: e.offsetX };
    drawHistogram(drag);
  });
  c.addEventListener("pointermove", (e) => {
    if (!drag) return;
    drag.x1 = Math.max(0, Math.min(c.clientWidth, e.offsetX));
    drawHistogram(drag);
  });
  c.addEventListener("pointerup", () => {
    if (!drag) return;
    const { lo, hi, counts } = state.hist, step = (hi - lo) / BINS;
    let a, b;
    if (Math.abs(drag.x1 - drag.x0) < 3) {
      // click: that bar, or the nearest bar with events within 2 bins
      const k = binAt(drag.x0);
      const near = [0, -1, 1, -2, 2].map((d) => k + d).find((j) => j >= 0 && j < BINS && counts[j]);
      if (near === undefined) { drag = null; drawHistogram(); return; }
      a = b = near;
    } else {
      a = binAt(Math.min(drag.x0, drag.x1));
      b = binAt(Math.max(drag.x0, drag.x1));
    }
    drag = null;
    setRange([lo + a * step, lo + (b + 1) * step]);
  });
  setTimePanel(localStorage.getItem("webdft.timeOpen") === "1");
  $("btn-time").addEventListener("click", () => {
    const open = $("time-panel").hidden;
    localStorage.setItem("webdft.timeOpen", open ? "1" : "0");
    setTimePanel(open);
  });
  $("btn-time-apply").addEventListener("click", applyTimeInputs);
  for (const id of ["time-from", "time-to"]) {
    $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") applyTimeInputs(); });
  }
  $("btn-time-clear").addEventListener("click", () => setRange(null));
  $("btn-time-zoom").addEventListener("click", () => {
    if (!state.range) return;
    const { count, first, last } = eventsInRange(state.range);
    if (!count) return;
    const pad = Math.max(1, (last - first) / (BINS - 2));
    state.histView = [first - pad, last + pad];
    renderTimeSection();
  });
  $("btn-time-full").addEventListener("click", () => { state.histView = state.times.span; renderTimeSection(); });
  window.addEventListener("resize", () => { drawHistogram(); refreshLabelSample(); });
  document.querySelectorAll("[data-labels]").forEach((b) => b.addEventListener("click", () => setLabelMode(b.dataset.labels)));
  setLabelMode(state.labelMode);
}

// ---------------------------------------------------------------- hover

let hoverTimer = 0, hoverIndex = null, mouse = { x: 0, y: 0 };

function showTooltip(i) {
  hoverIndex = i;
  clearTimeout(hoverTimer);
  const tip = $("tooltip");
  const place = () => {
    const rect = $("stage").getBoundingClientRect();
    tip.style.left = `${Math.min(mouse.x - rect.left + 14, rect.width - 370)}px`;
    tip.style.top = `${mouse.y - rect.top + 14}px`;
  };
  const fill = () => {
    if (hoverIndex !== i) return;
    const p = state.props.get(i);
    tip.innerHTML = `<div class="lab">${esc(nodeLabel(i))} · ${fmt(degree(i))} relationships</div>` +
      (p ? `<div class="cap">${esc(shorten(fullCaption(p.labels, p.props), 160))}</div>` : "");
    tip.hidden = false;
    place();
  };
  fill();
  if (!state.props.has(i)) hoverTimer = setTimeout(() => fetchProps([i]).then(fill).catch(() => {}), 120);
}
function hideTooltip() { hoverIndex = null; clearTimeout(hoverTimer); $("tooltip").hidden = true; }

// ---------------------------------------------------------------- selection + inspector

function neighbourEdges(i) {
  const { offset, edge } = state.csr;
  return edge.subarray(offset[i], offset[i + 1]);
}

function select(i, zoom = false) {
  const g = state.graph;
  if (!g) return;
  state.selected = i;
  hideTooltip();
  const edges = neighbourEdges(i), s = state.s;
  let highlight;
  if (edges.length <= MAX_HIGHLIGHT) {
    const set = new Set([i]);
    for (const e of edges) set.add(s.src[e] === i ? s.dst[e] : s.src[e]);
    highlight = [...set];
  } else {
    highlight = undefined;   // hub: only the focus ring, greying out the rest would hide the graph
  }
  if (state.sel.size) highlight = [...state.sel];
  g.setConfigPartial({ focusedPointIndex: i, highlightedPointIndices: highlight });
  applyLinkStyle();
  if (zoom) { state.userMoved = true; g.zoomToPointByIndex(i, 600, 3, false); }
  renderInspector(i);
  if (state.labelTrack && !state.labelTrack.includes(i)) updateLabelTrack();
  else scheduleLabels();
  timelineFollow(i);
}

// ---- multi-select: Ctrl + drag a box on the graph adds the shown nodes in it,
// Ctrl + click a node adds or removes it; Esc / a plain click on the background
// clears. Dragging a selected node moves them all (then all are pinned).
function renderSelection() {
  const n = state.sel ? state.sel.size : 0;
  $("sel-info").hidden = !n;
  $("sel-count").textContent = `${fmt(n)} node${n === 1 ? "" : "s"} selected`;
}

function applySelection() {
  const g = state.graph;
  renderSelection();
  if (!g) return;
  if (state.selected != null) { select(state.selected); return; }      // keeps the focus ring
  g.setConfigPartial({ highlightedPointIndices: state.sel.size ? [...state.sel] : undefined });
}

function clearSelection() {
  if (!state.sel.size) return;
  state.sel.clear();
  applySelection();
  if (state.selected == null && state.graph) state.graph.setConfigPartial({ highlightedPointIndices: undefined });
}

function addToSelection(indices) {
  const vis = state.visible;
  for (const i of indices) if (!vis || vis[i]) state.sel.add(i);
  applySelection();
}

function bindSelection() {
  const host = $("graph"), box = $("select-box");
  let start = null;
  const local = (e) => {
    const r = host.getBoundingClientRect();
    return [Math.max(0, Math.min(r.width, e.clientX - r.left)), Math.max(0, Math.min(r.height, e.clientY - r.top))];
  };
  host.addEventListener("pointerdown", (e) => {
    if (!(e.ctrlKey || e.metaKey) || e.button !== 0 || !state.graph) return;
    start = { p: local(e), id: e.pointerId, moved: false, node: state.hoverIdx };
    try { host.setPointerCapture(e.pointerId); } catch (_) { /* pointer already gone */ }
    e.preventDefault();
  }, true);
  host.addEventListener("pointermove", (e) => {
    if (!start || e.pointerId !== start.id) return;
    const p = local(e);
    if (!start.moved && Math.hypot(p[0] - start.p[0], p[1] - start.p[1]) < 4) return;
    start.moved = true;
    const hr = host.getBoundingClientRect(), sr = $("stage").getBoundingClientRect();
    box.hidden = false;
    box.style.left = `${hr.left - sr.left + Math.min(p[0], start.p[0])}px`;
    box.style.top = `${hr.top - sr.top + Math.min(p[1], start.p[1])}px`;
    box.style.width = `${Math.abs(p[0] - start.p[0])}px`;
    box.style.height = `${Math.abs(p[1] - start.p[1])}px`;
  });
  const end = (e) => {
    if (!start || e.pointerId !== start.id) return;
    const s0 = start;
    start = null;
    box.hidden = true;
    try { host.releasePointerCapture(e.pointerId); } catch (_) { /* already released */ }
    if (s0.moved) {
      const p = local(e);
      addToSelection(Array.from(state.graph.findPointsInRect([s0.p, p]) || []));
    } else if (s0.node != null) {               // Ctrl + click a node: add or remove it
      if (state.sel.has(s0.node)) state.sel.delete(s0.node); else state.sel.add(s0.node);
      applySelection();
    }
  };
  host.addEventListener("pointerup", end);
  host.addEventListener("pointercancel", end);
  $("btn-sel-clear").addEventListener("click", clearSelection);
  $("btn-sel-unpin").addEventListener("click", () => {
    const g = state.graph;
    let k = 0;
    for (const i of state.sel) if (state.pinned.delete(i)) k++;
    if (g) g.setPinnedPoints([...state.pinned]);
    if (state.selected != null) renderInspector(state.selected);
    setStatus(`Unpinned ${fmt(k)} node${k === 1 ? "" : "s"}. ${fmt(state.pinned.size)} pinned left.`);
  });
}

// Group drag: the dragged node is moved by cosmos.gl, the other selected nodes
// by us, by the same offset in graph space (from the pointer), once a frame
function startGroupDrag(i, e) {
  const d = { i, moved: false };
  const g = state.graph;
  if (i == null || !state.sel.has(i) || state.sel.size < 2 || !g) return d;
  d.group = [...state.sel].filter((j) => j !== i);
  const pos = g.getPointPositionsArray();
  d.base = new Float32Array(d.group.length * 2);
  d.group.forEach((j, k) => { d.base[2 * k] = pos[2 * j]; d.base[2 * k + 1] = pos[2 * j + 1]; });
  d.from = pointerSpace(e);
  return d;
}

function pointerSpace(e) {
  const src = e && e.sourceEvent ? e.sourceEvent : e;
  const r = $("graph").getBoundingClientRect();
  const x = src && src.clientX != null ? src.clientX - r.left : (e ? e.x : 0);
  const y = src && src.clientY != null ? src.clientY - r.top : (e ? e.y : 0);
  return state.graph.screenToSpacePosition([x, y]);
}

function moveGroup(d, e) {
  if (!d.group) return;
  d.last = e;
  if (d.frame) return;
  d.frame = requestAnimationFrame(() => {
    d.frame = 0;
    const g = state.graph;
    if (!g || state.drag !== d) return;
    const to = pointerSpace(d.last), dx = to[0] - d.from[0], dy = to[1] - d.from[1];
    const out = new Float32Array(d.base.length);
    for (let k = 0; k < out.length; k += 2) { out[k] = d.base[k] + dx; out[k + 1] = d.base[k + 1] + dy; }
    g.setPointPositionsByIndices(d.group, out);
  });
}

function pinNodes(indices) {
  const g = state.graph;
  if (!g) return;
  for (const i of indices) state.pinned.add(i);
  g.setPinnedPoints([...state.pinned]);
  if (state.selected != null) renderInspector(state.selected);
  setStatus(`Moved and pinned ${fmt(indices.length)} nodes (${fmt(state.pinned.size)} pinned): double-click a pinned node to unpin it, or Unpin.`);
}

// Pinned nodes stay where they were dropped while the layout runs; not saved
function pinNode(i, on) {
  const g = state.graph;
  if (!g || i == null) return;
  g.setPinnedPoint(i, on);
  if (on) state.pinned.add(i); else state.pinned.delete(i);
  if (state.selected === i) renderInspector(i);
  setStatus(on ? `Pinned ${state.pinned.size} node${state.pinned.size === 1 ? "" : "s"}: double-click a pinned node to unpin it.`
               : `Unpinned. ${state.pinned.size} pinned node${state.pinned.size === 1 ? "" : "s"} left.`);
}

function onGraphDblClick(e) {
  const i = state.hoverIdx;
  if (i == null || !state.pinned || !state.pinned.has(i)) return;
  e.preventDefault();
  e.stopPropagation();
  pinNode(i, false);
}

function closeInspector() {
  state.selected = null;
  if (state.s) renderPathStep();
  $("inspector").hidden = true;
  scheduleLabels();
  timelineFollow(null);
  if (state.graph) state.graph.setConfigPartial({ focusedPointIndex: undefined,
    highlightedPointIndices: state.sel && state.sel.size ? [...state.sel] : undefined });
  applyLinkStyle();
}

const SHOW_FIRST = ["datetime", "timestamp_desc", "sigmadft_type", "sigmadft_category", "log_file", "log_type",
                    "pattern", "type", "category", "count", "first_event_id", "last_event_id",
                    "date_time_min", "date_time_max", "description"];
const LONG_TEXT = ["message", "decoded_payload", "evidence_message", "sigmadft_description"];

async function renderInspector(i) {
  const s = state.s, ins = $("inspector");
  ins.hidden = false;
  $("ins-title").textContent = `${nodeLabel(i)} (loading…)`;
  $("ins-body").innerHTML = "";

  // neighbours grouped by relationship type and direction (from the structure)
  const groups = new Map();
  for (const e of neighbourEdges(i)) {
    const out = s.src[e] === i;
    const key = `${out ? "→" : "←"} ${s.meta.rel_types[s.type[e]]}`;
    let g = groups.get(key);
    if (!g) groups.set(key, g = []);
    g.push(out ? s.dst[e] : s.src[e]);
  }
  const groupList = [...groups.entries()].sort((a, b) => a[1].length - b[1].length);
  const fetchList = [i];
  for (const [, nb] of groupList) for (const v of nb.slice(0, NB_SHOW)) if (fetchList.length < NB_FETCH) fetchList.push(v);
  try {
    await fetchProps(fetchList);
  } catch (e) {
    if (state.selected === i) $("ins-body").innerHTML = `<p class="error">${esc(e.message)}</p>`;
    return;
  }
  if (state.selected !== i) return;

  const me = state.props.get(i) || { labels: [nodeLabel(i)], props: null };
  const p = me.props || {};
  $("ins-title").textContent = fullCaption(me.labels, me.props);
  const f = s.nodeFlags[i];
  const chips = me.labels.map((l) => `<span class="chip"><span class="sw" style="background:${labelColor(l)}"></span>${esc(l)}</span>`);
  if (f & FLAG.anomaly) chips.push(`<span class="chip"><span class="sw" style="background:${T.palette[7]}"></span>anomaly</span>`);
  if (f & FLAG.unrecognized) chips.push(`<span class="chip">unrecognized</span>`);
  if (state.pinned && state.pinned.has(i)) chips.push(`<span class="chip" title="Dragged here: the layout does not move it. Double-click the node to unpin it.">pinned</span>`);

  const facts = SHOW_FIRST.filter((k) => p[k] != null && p[k] !== "")
    .map((k) => `<dt>${esc(k)}</dt><dd>${esc(shorten(p[k], 300))}</dd>`).join("");
  const longs = LONG_TEXT.filter((k) => p[k]).map((k) => `<h3>${esc(k)}</h3><pre class="log">${esc(p[k])}</pre>`).join("");

  const nb = groupList.map(([key, list]) => {
    const items = list.slice(0, NB_SHOW).map((v) => {
      const q = state.props.get(v);
      const cap = q ? fullCaption(q.labels, q.props) : `${nodeLabel(v)} #${v}`;
      return `<li><button type="button" data-node="${v}"><span class="sw" style="background:${nodeColor(v)}"></span>` +
        `<span class="t">${esc(shorten(cap, 90))}` +
        `${state.visible && !state.visible[v] ? ' <span class="muted">(hidden by filters)</span>' : ""}</span></button></li>`;
    }).join("");
    const more = list.length > NB_SHOW ? `<li class="more">and ${fmt(list.length - NB_SHOW)} more</li>` : "";
    return `<div class="nb-group"><div class="head">${esc(key)} · ${fmt(list.length)}</div><ul>${items}${more}</ul></div>`;
  }).join("");

  const all = Object.keys(p).sort().map((k) =>
    `<tr><td>${esc(k)}</td><td>${esc(typeof p[k] === "object" ? JSON.stringify(p[k]) : p[k])}</td></tr>`).join("");

  $("ins-body").innerHTML =
    `<div class="chips">${chips.join("")}</div>` +
    (facts ? `<h3>Facts</h3><dl class="facts">${facts}</dl>` : "") + `<div id="ins-label" class="path-pick"></div><div id="ins-path" class="path-pick"></div><div id="ins-cent"></div><div id="ins-profile"></div>` + longs +
    `<h3>Relationships · ${fmt(degree(i))}</h3>${nb || `<p class="muted">None.</p>`}` +
    `<details><summary>All properties (${Object.keys(p).length})</summary><table class="props">${all}</table></details>`;
  renderProfileBlock(i);
  renderCentBlock(i);
  renderLabelPick(i);
  renderPathPick(i);
  renderPathStep();
}

// ---------------------------------------------------------------- theme

function applyTheme(name) {
  document.documentElement.dataset.theme = name;
  localStorage.setItem("webdft.theme", name);
  T = THEMES[name];
  document.querySelectorAll("[data-theme-choice]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.themeChoice === name)));
  if (state.graph) {
    state.graph.setConfigPartial({ backgroundColor: T.canvas, linkDefaultColor: T.edge, pointDefaultColor: T.other,
                                   hoveredPointRingColor: T.ink, focusedPointRingColor: T.ink });
    state.graph.setPointColors(pointColors());
    applyLinkStyle();                  // the selected node's link colors follow the theme
    state.graph.render();
  }
  renderLegend();
  drawHistogram();
  if (state.selected != null) renderInspector(state.selected);
}

// ---------------------------------------------------------------- wiring

// ---------------------------------------------------------------- export graph (status bar)
// GraphML / GEXF are written by the server (sigmadft/web/graphexport.py) from the node and
// relationship indexes sent here plus the analysis columns; PNG = the graph area as shown.

const xg = {
  format: ["graphml", "gexf", "png", "svg", "pdf"].includes(localStorage.getItem("webdft.graphFormat")) ? localStorage.getItem("webdft.graphFormat") : "graphml",
  area: localStorage.getItem("webdft.imageArea") === "fit" ? "fit" : "view",     // SVG / PDF: current view | shown graph
  limit: Math.max(1000, Number(localStorage.getItem("webdft.vectorLimit")) || 50000),   // most elements in SVG / PDF
  countKey: "", count: null,
  scope: "shown",
  attrs: localStorage.getItem("webdft.graphAttrs") !== "0",
  legend: localStorage.getItem("webdft.imageLegend") !== "0",
  caption: localStorage.getItem("webdft.imageCaption") !== "0",
};

function viewName() {
  return state.view === "hles" ? "High-level event chain" : state.view === "path" ? "Event path" : "Full graph";
}

// Exported node and relationship indexes
function exportSelection(scope) {
  const s = state.s, vis = state.visible, shownEdge = shownEdgeFn();
  const whole = scope === "whole";
  let n = 0, m = 0;
  for (let i = 0; i < s.n; i++) if (whole || !vis || vis[i]) n++;
  for (let e = 0; e < s.m; e++) if (whole || shownEdge(e)) m++;
  const nodes = new Uint32Array(n), edges = new Uint32Array(m);
  for (let i = 0, k = 0; i < s.n; i++) if (whole || !vis || vis[i]) nodes[k++] = i;
  for (let e = 0, k = 0; e < s.m; e++) if (whole || shownEdge(e)) edges[k++] = e;
  return { nodes, edges, shownEdge };
}

function exportCounts(scope) {
  const s = state.s;
  if (scope === "whole") return { n: s.n, m: s.m };
  const shownEdge = shownEdgeFn();
  let m = 0;
  for (let e = 0; e < s.m; e++) if (shownEdge(e)) m++;
  return { n: shownCount(), m };
}

function exportColumns(nodes, edges, shownEdge, scope) {
  const s = state.s, g = state.graph, t = state.times, cols = [];
  const col = (name, of, type, kind, values, missing) => cols.push({ name, of, type, kind, values, ...(missing != null ? { missing } : {}) });
  // start time (GEXF, Gephi timeline): events and high-level events from their own
  // time, entities from the earliest exported event linked to them
  if (xg.format === "gexf" && t) {
    const { KIND_EVENT, KIND_HLE } = GraphFilters, inFile = new Uint8Array(s.n), ent = new Float64Array(s.n).fill(NaN);
    for (const i of nodes) inFile[i] = 1;
    for (const e of edges) {
      const a = s.src[e], b = s.dst[e];
      if (!inFile[a] || !inFile[b]) continue;
      for (const [x, y] of [[a, b], [b, a]]) {
        if (t.kind[x] !== KIND_EVENT || t.kind[y] === KIND_EVENT || t.kind[y] === KIND_HLE) continue;
        const v = t.tMin[x];
        if (Number.isFinite(v) && !(ent[y] <= v)) ent[y] = v;
      }
    }
    col("start", "node", "f64", "start", Float64Array.from(nodes, (i) =>
      (t.kind[i] === KIND_EVENT || t.kind[i] === KIND_HLE ? t.tMin[i] : ent[i])));
  }
  if (xg.attrs) {
    const cur = g.getPointPositionsArray(), saved = state.positions, vis = state.visible, sign = spaceYSign(g);
    const xy = (i, k) => {
      const v = (!vis || vis[i]) && Number.isFinite(cur[2 * i + k]) ? cur[2 * i + k] : saved ? saved[2 * i + k] : NaN;
      return k ? sign * v : v;          // y as on screen: down
    };
    col("x", "node", "f32", "double", Float32Array.from(nodes, (i) => xy(i, 0)));
    col("y", "node", "f32", "double", Float32Array.from(nodes, (i) => xy(i, 1)));
    const sizes = pointSizes();
    col("size", "node", "f32", "double", Float32Array.from(nodes, (i) => sizes[i]));
    const colors = pointColors(), byte = (v) => Math.max(0, Math.min(255, Math.round(v * 255)));
    col("color", "node", "u32", "color", Uint32Array.from(nodes, (i) =>
      ((byte(colors[4 * i]) << 16) | (byte(colors[4 * i + 1]) << 8) | byte(colors[4 * i + 2])) >>> 0));
    col("anomaly", "node", "u8", "boolean", Uint8Array.from(nodes, (i) => (s.nodeFlags[i] & FLAG.anomaly ? 1 : 0)));
    col("detected", "node", "u8", "boolean", Uint8Array.from(nodes, (i) => (s.nodeFlags[i] & FLAG.detected ? 1 : 0)));
    const cr = commResult();
    if (cr) col("community", "node", "i32", "long", Int32Array.from(nodes, (i) => (cr.memb[i] >= 0 ? cr.memb[i] + 1 : 0)), 0);
    const r = centResult();
    if (r) {
      const metric = (name, norm) => Float64Array.from(nodes, (i) => (r.pos[i] >= 0 ? r[name][r.pos[i]] * norm : NaN));
      col("degree", "node", "f64", "long", metric("degree", 1));
      col("degree_norm", "node", "f64", "double", metric("degree", r.norm.degree));
      col("betweenness", "node", "f64", "double", metric("betweenness", 1));
      col("betweenness_norm", "node", "f64", "double", metric("betweenness", r.norm.betweenness));
      col("pagerank", "node", "f64", "double", metric("pagerank", 1));
      col("closeness", "node", "f64", "double", metric("closeness", 1));
      col("closeness_norm", "node", "f64", "double", metric("closeness", r.norm.closeness));
    }
    if (scope === "whole") {
      col("shown", "node", "u8", "boolean", Uint8Array.from(nodes, (i) => (!vis || vis[i] ? 1 : 0)));
      col("shown", "edge", "u8", "boolean", Uint8Array.from(edges, (e) => (shownEdge(e) ? 1 : 0)));
    }
  }
  return cols;
}

function exportGraphInfo(scope, n, m) {
  const s = state.s, info = {
    case: state.db.replace(/^sigmadft-/, ""), database: state.db, scope: scope === "whole" ? "Whole case" : "Shown graph",
    view: viewName(), exported_at: new Date().toISOString(), nodes: n, relationships: m,
  };
  if (!xg.attrs) return info;
  Object.assign(info, { layout: LAYOUT_NAMES[lay.algo], color_mode: state.colorMode });
  if (state.range) info.time_range = `${GraphFilters.formatTime(state.range[0])} - ${GraphFilters.formatTime(state.range[1])} UTC`;
  if (state.keywords.length) info.keywords = state.keywords.join(", ");
  const hiddenLabels = s.meta.labels.filter((l, k) => state.labelHidden && state.labelHidden[k]);
  if (hiddenLabels.length) info.hidden_labels = hiddenLabels.join(", ");
  const hiddenRels = s.meta.rel_types.filter((t) => !state.shownTypes.has(t));
  if (hiddenRels.length) info.hidden_relationships = hiddenRels.join(", ");
  const cr = commResult();
  if (cr) Object.assign(info, { community_algorithm: algoName(cr.algo), community_count: cr.count, community_modularity: cr.modularity });
  const r = centResult();
  if (r) info.centrality = r.exact ? "exact" : `approx. (${r.samples} sampled sources)`;
  return info;
}

// Request body of /api/graph-export (layout in sigmadft/web/graphexport.py)
function packExport(head, nodes, edges, cols) {
  head.node_count = nodes.length;
  head.edge_count = edges.length;
  head.columns = cols.map(({ values, ...c }) => c);
  const hb = new TextEncoder().encode(JSON.stringify(head));
  const pre = new DataView(new ArrayBuffer(12));
  "SDGX".split("").forEach((ch, k) => pre.setUint8(k, ch.charCodeAt(0)));
  pre.setUint32(4, 1, true);
  pre.setUint32(8, hb.length, true);
  const parts = [pre.buffer, hb];
  let off = 12 + hb.length;
  const pad = () => { const p = (8 - (off % 8)) % 8; if (p) parts.push(new Uint8Array(p)); off += p; };
  pad();
  for (const a of [nodes, edges, ...cols.map((c) => c.values)]) { parts.push(a); off += a.byteLength; pad(); }
  return new Blob(parts, { type: "application/octet-stream" });
}

async function exportGraphFile() {
  const { nodes, edges, shownEdge } = exportSelection(xg.scope);
  const cols = exportColumns(nodes, edges, shownEdge, xg.scope);
  const head = { db: state.db, built_at: state.s.meta.built_at, format: xg.format, scope: xg.scope,
                 graph: exportGraphInfo(xg.scope, nodes.length, edges.length) };
  const res = await fetch("api/graph-export", { method: "POST", headers: { "Content-Type": "application/octet-stream" },
                                                 body: packExport(head, nodes, edges, cols) });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.detail || `HTTP ${res.status}`);
  const a = document.createElement("a");
  a.href = `api/export/${encodeURIComponent(out.token)}`;
  a.download = out.name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setStatus(`Downloading ${out.name} (${fmt(out.nodes)} nodes, ${fmt(out.relationships)} relationships): the file is written while it downloads.`);
}

// PNG: the cosmos.gl canvas as drawn, plus the node labels, the color legend and a caption
// PNG of the shown graph: the fitted scene drawn again on a 2D canvas (no element
// limit: a bitmap stays the same size), at PNG_FIT_SCALE times the graph area
const PNG_FIT_SCALE = 2;

async function exportPngFit() {
  const scene = await vectorScene("fit", false);
  const blob = await GraphImage.png(scene, PNG_FIT_SCALE);
  const name = `graph_${state.db.replace(/^sigmadft-/, "")}.png`;
  saveBlob(blob, name);
  setStatus(`Saved ${name} (${Math.round(scene.width * PNG_FIT_SCALE)} × ${Math.round(scene.height * PNG_FIT_SCALE)} px, ` +
            `${fmt(scene.nodes.length)} nodes, ${fmt(scene.edges.length)} relationships).`);
}

async function exportPng() {
  if (xg.area === "fit") { await exportPngFit(); return; }
  const canvas = $("graph").querySelector("canvas");
  if (!canvas) throw new Error("no graph drawn");
  const box = canvas.getBoundingClientRect(), k = canvas.width / box.width;
  const out = document.createElement("canvas");
  out.width = canvas.width;
  out.height = canvas.height;
  const c = out.getContext("2d");
  c.drawImage(canvas, 0, 0);
  const ink = cssVar("--ink"), soft = cssVar("--ink-soft"), bg = cssVar("--canvas");
  const family = getComputedStyle(document.body).fontFamily;
  const halo = (text, x, y) => {
    c.lineJoin = "round";
    c.lineWidth = 3 * k;
    c.strokeStyle = bg;
    c.strokeText(text, x, y);
    c.fillText(text, x, y);
  };
  c.textBaseline = "middle";
  for (const d of document.querySelectorAll("#labels .nlabel")) {
    if (!d.textContent || getComputedStyle(d).display === "none") continue;
    const r = d.getBoundingClientRect();
    if (r.right < box.left || r.left > box.right || r.bottom < box.top || r.top > box.bottom) continue;
    const cs = getComputedStyle(d);
    c.font = `${cs.fontWeight} ${parseFloat(cs.fontSize) * k}px ${cs.fontFamily}`;
    c.fillStyle = ink;
    halo(d.textContent, (r.left - box.left) * k, (r.top - box.top + r.height / 2) * k);
  }
  if (xg.legend) {
    const rows = [...document.querySelectorAll("#color-legend-list li[data-pic]")].map((li) => [
      li.querySelector(".sw").style.background, li.querySelector(".nm").textContent, fmt(Number(li.dataset.count))]);
    const cr = state.colorMode === "community" && commResult();
    const title = cr ? `Communities (${algoName(cr.algo)})` : state.colorMode === "anomaly" ? "Anomaly" : "Labels";
    const lh = 18 * k, pad = 10 * k, fit = Math.max(2, Math.floor((out.height - 4 * pad) / lh) - 1);
    const shown = rows.length > fit ? rows.slice(0, fit - 1).concat([[null, `… ${fmt(rows.length - fit + 1)} more`, ""]]) : rows;
    c.font = `600 ${12 * k}px ${family}`;
    let w = c.measureText(title).width;
    c.font = `400 ${12 * k}px ${family}`;
    for (const [, name, n] of shown) w = Math.max(w, 18 * k + c.measureText(shorten(name, 42)).width + 16 * k + c.measureText(n).width);
    const W = w + 2 * pad, H = 2 * pad + lh * (shown.length + 1), x0 = out.width - W - pad, y0 = pad;
    c.fillStyle = cssVar("--raised");
    c.strokeStyle = cssVar("--line");
    c.lineWidth = k;
    c.beginPath();
    c.roundRect(x0, y0, W, H, 6 * k);
    c.fill();
    c.stroke();
    c.font = `600 ${12 * k}px ${family}`;
    c.fillStyle = ink;
    c.fillText(title, x0 + pad, y0 + pad + lh / 2);
    c.font = `400 ${12 * k}px ${family}`;
    shown.forEach(([color, name, n], j) => {
      const y = y0 + pad + lh * (j + 1.5);
      if (color) { c.fillStyle = color; c.beginPath(); c.arc(x0 + pad + 5 * k, y, 5 * k, 0, 2 * Math.PI); c.fill(); }
      c.fillStyle = ink;
      c.fillText(shorten(name, 42), x0 + pad + 18 * k, y);
      c.fillStyle = soft;
      c.textAlign = "right";
      c.fillText(n, x0 + W - pad, y);
      c.textAlign = "left";
    });
  }
  if (xg.caption) {
    const { n, m } = exportCounts("shown");
    const when = new Date().toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
    c.font = `400 ${11 * k}px ${family}`;
    c.fillStyle = soft;
    halo(`SigmaDFT · ${state.db.replace(/^sigmadft-/, "")} · ${viewName()} · ${fmt(n)} nodes, ${fmt(m)} relationships · ${when}`,
         10 * k, out.height - 12 * k);
  }
  const blob = await new Promise((ok) => out.toBlob(ok, "image/png"));
  if (!blob) throw new Error("the image could not be made");
  const name = `graph_${state.db.replace(/^sigmadft-/, "")}.png`;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  setStatus(`Saved ${name} (${out.width} × ${out.height} px).`);
}

// ---- SVG / PDF: the picture is drawn again as vector shapes (static/graphimage.js)
// from the positions, sizes and colors cosmos.gl uses. Every
// node, relationship and label is one element of the file, so big pictures are
// refused above a limit the user can change (xg.limit, default VECTOR_LIMIT).

const VECTOR_LIMIT = 50000;

function hexToRgb(hex) {
  const s = String(hex).replace("#", ""), h = s.length === 3 ? s.split("").map((c) => c + c).join("") : s.slice(0, 6);
  const n = parseInt(h, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

// A color with opacity, blended into the background (PDF has no transparency here)
function blend(rgb01, alpha, bg) {
  const c = (k) => Math.round(255 * rgb01[k] * alpha + bg[k] * (1 - alpha));
  return `#${[0, 1, 2].map((k) => c(k).toString(16).padStart(2, "0")).join("")}`;
}

// Screen position + radius of the shown nodes (CSS px of the graph area), from
// the camera's affine transform (three probes instead of one call per node)
function projectShown() {
  const g = state.graph, s = state.s, vis = state.visible, pos = g.getPointPositionsArray();
  const o = g.spaceToScreenPosition([0, 0]), ex = g.spaceToScreenPosition([1000, 0]), ey = g.spaceToScreenPosition([0, 1000]);
  const ax = [(ex[0] - o[0]) / 1000, (ex[1] - o[1]) / 1000], ay = [(ey[0] - o[0]) / 1000, (ey[1] - o[1]) / 1000];
  const perUnit = g.spaceToScreenRadius(100) / 100;
  const x = new Float64Array(s.n).fill(NaN), y = new Float64Array(s.n).fill(NaN), r = new Float64Array(s.n);
  for (let i = 0; i < s.n; i++) {
    if (vis && !vis[i]) continue;
    const px = pos[2 * i], py = pos[2 * i + 1];
    if (!Number.isFinite(px) || !Number.isFinite(py)) continue;
    x[i] = o[0] + ax[0] * px + ay[0] * py;
    y[i] = o[1] + ax[1] * px + ay[1] * py;
    r[i] = perUnit * state.sizes[i] / 2;
  }
  return { x, y, r };
}

// What goes into the picture: node indexes, relationship pairs, positions (fitted
// for "fit"), and the label room of the legend. No texts yet (for the count).
function vectorLayout(area) {
  const s = state.s, box = $("graph").querySelector("canvas").getBoundingClientRect();
  const W = box.width, H = box.height, { x, y, r } = projectShown();
  const nodes = [];
  for (let i = 0; i < s.n; i++) {
    if (!Number.isFinite(x[i])) continue;
    if (area === "view" && (x[i] + r[i] < 0 || x[i] - r[i] > W || y[i] + r[i] < 0 || y[i] - r[i] > H)) continue;
    nodes.push(i);
  }
  const pairs = [];
  if (linksDrawn()) {
    const links = buildLinks().links;
    for (let k = 0; k < links.length; k += 2) {
      const a = links[k], b = links[k + 1];
      if (!Number.isFinite(x[a]) || !Number.isFinite(x[b])) continue;
      if (area === "view" && (Math.max(x[a], x[b]) < 0 || Math.min(x[a], x[b]) > W
                              || Math.max(y[a], y[b]) < 0 || Math.min(y[a], y[b]) > H)) continue;
      pairs.push(a, b);
    }
  }
  const labels = area === "view" ? $("labels").children.length : Math.min(LABEL_MAX, nodes.length);
  return { W, H, x, y, r, nodes, pairs, labels, count: nodes.length + pairs.length / 2 + labels };
}

// Legend rows counted on the nodes of the picture, as the color mode shows them
function vectorLegend(nodes, panel) {
  const s = state.s, cr = state.colorMode === "community" && commResult();
  let title, items;
  if (cr) {
    title = `Communities (${algoName(cr.algo)})`;
    const dom = [...document.querySelectorAll("#color-legend-list li[data-pic]")].map((li) => [li.querySelector(".sw").style.background, li.querySelector(".nm").textContent]);
    const per = new Map();
    for (const i of nodes) { const c = cr.memb[i]; const k = c < 0 ? "out" : c < COMM_COLORS ? c : "other"; per.set(k, (per.get(k) || 0) + 1); }
    items = dom.map(([color, text]) => {
      const m = /^C(\d+)/.exec(text), k = m ? Number(m[1]) - 1 : /^Other/.test(text) ? "other" : "out";
      return { color, text, count: per.get(k) || 0 };
    }).filter((it) => it.count);
  } else if (state.colorMode === "anomaly") {
    title = "Anomaly";
    let a = 0;
    for (const i of nodes) if (s.nodeFlags[i] & FLAG.anomaly) a++;
    items = [{ color: T.palette[7], text: "Anomaly", count: a }, { color: T.other, text: "Not anomaly", count: nodes.length - a }].filter((it) => it.count);
  } else {
    title = "Labels";
    const per = new Uint32Array(s.meta.labels.length);
    for (const i of nodes) per[s.nodeLabel[i]]++;
    items = s.meta.labels.map((l, k) => ({ color: labelColor(l), text: l, count: per[k] })).filter((it) => it.count)
      .sort((p, q) => q.count - p.count);
  }
  return items.length ? { title, items, panel } : null;
}

async function vectorScene(area, limited = true) {
  const s = state.s, g = state.graph, L = vectorLayout(area);
  if (limited && L.count > xg.limit) throw new Error(`${fmt(L.count)} elements, more than the limit of ${fmt(xg.limit)}`);
  const font = getComputedStyle(document.body).fontFamily, bg = hexToRgb(T.canvas), ink = cssVar("--ink");
  const panel = { fill: cssVar("--raised"), line: cssVar("--line"), ink, soft: cssVar("--ink-soft") };
  const legend = xg.legend ? vectorLegend(L.nodes, panel) : null;
  const { x, y, r } = L;
  const px = new Map(), py = new Map(), pr = new Map();
  let scale = 1;
  if (area === "fit" && L.nodes.length) {
    // every shown node into the picture: padding 40 px + the largest radius, legend room on the right
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity, rMax = 0;
    for (const i of L.nodes) {
      x0 = Math.min(x0, x[i]); x1 = Math.max(x1, x[i]); y0 = Math.min(y0, y[i]); y1 = Math.max(y1, y[i]); rMax = Math.max(rMax, r[i]);
    }
    const room = legend ? GraphImage.legendSize(legend, font) : null;
    const usable = L.W - (room ? room.w + room.margin : 0);
    const pad = 40;
    scale = Math.min((usable - 2 * pad) / Math.max(x1 - x0 + 2 * rMax, 1), (L.H - 2 * pad) / Math.max(y1 - y0 + 2 * rMax, 1));
    if (!Number.isFinite(scale) || scale <= 0) scale = 1;
    const cx = (x0 + x1) / 2, cy = (y0 + y1) / 2;
    for (const i of L.nodes) { px.set(i, usable / 2 + (x[i] - cx) * scale); py.set(i, L.H / 2 + (y[i] - cy) * scale); pr.set(i, Math.max(r[i] * scale, 0.5)); }
  } else {
    for (const i of L.nodes) { px.set(i, x[i]); py.set(i, y[i]); pr.set(i, Math.max(r[i], 0.5)); }
  }
  const X = (i) => (px.has(i) ? px.get(i) : x[i]), Y = (i) => (py.has(i) ? py.get(i) : y[i]), R = (i) => (pr.has(i) ? pr.get(i) : r[i] * scale);
  // what cosmos.gl greys out: everything but the highlighted nodes (selection, neighbours)
  const cfg = g.config || {}, hl = cfg.highlightedPointIndices ? new Set(cfg.highlightedPointIndices) : null;
  const focus = cfg.focusedPointIndex;
  const big = s.n > LARGE_NODES, edgeRgb = hexToRgb(T.edge).map((v) => v / 255);
  const edgeOn = blend(edgeRgb, big ? 0.25 : 0.6, bg), edgeOff = blend(edgeRgb, 0.04, bg);
  const edges = [];
  for (let k = 0; k < L.pairs.length; k += 2) {
    const a = L.pairs[k], b = L.pairs[k + 1];
    edges.push({ x1: X(a), y1: Y(a), x2: X(b), y2: Y(b), r2: R(b), thickness: big ? 0.5 : 1,
                 color: hl && !(hl.has(a) && hl.has(b)) ? edgeOff : edgeOn });
  }
  const colors = pointColors();
  const nodes = L.nodes.map((i) => {
    const a = colors[4 * i + 3] * (hl && !hl.has(i) ? 0.12 : 1);
    return { x: X(i), y: Y(i), r: R(i), color: blend([colors[4 * i], colors[4 * i + 1], colors[4 * i + 2]], a, bg),
             border: i === focus ? { color: ink, ratio: 0.18 } : null };
  });
  // labels: as shown now (view), or chosen again for the fitted picture as the
  // page does (selected node first, then the most connected, 4 px or a hub, no overlap)
  const labels = [];
  if (area === "view") {
    const cbox = $("graph").querySelector("canvas").getBoundingClientRect();
    for (const d of $("labels").children) {
      const rr = d.getBoundingClientRect(), sel = d.classList.contains("sel");
      labels.push({ text: d.textContent, x: rr.left - cbox.left, y: rr.top - cbox.top + LABEL_H / 2 + 4, color: ink, size: 12,
                    weight: sel ? 700 : 400, box: null });
    }
  } else {
    const order = state.labelMode === "off" ? [] : [...L.nodes].sort((p, q) => degree(q) - degree(p) || p - q);
    const hubs = new Set(order.slice(0, LABEL_HUBS));
    const forcedSet = new Set([state.labelMode === "off" ? null : state.selected, ...state.labelAlways].filter((i) => i != null && px.has(i)));
    const cand = [...forcedSet, ...order.filter((i) => !forcedSet.has(i) && (R(i) >= LABEL_MIN_R || hubs.has(i))).slice(0, 400)];
    const names = cand.length ? await fetchCaptions(cand) : [];
    const placed = [];
    cand.forEach((i, k) => {
      const forced = forcedSet.has(i);
      if (!forced && placed.length >= LABEL_MAX) return;
      const text = shorten(names[k], LABEL_CHARS), w = labelWidth(text);
      const bx = X(i) + R(i) + 3, by = Y(i) - LABEL_H / 2, G = LABEL_GAP;
      if (bx > L.W || by > L.H || by + LABEL_H < 0) return;
      if (!forced && placed.some((b) => bx < b.x + b.w + G && bx + w + G > b.x && by < b.y + LABEL_H + G && by + LABEL_H + G > b.y)) return;
      placed.push({ x: bx, y: by, w });
      labels.push({ text, x: bx, y: by + LABEL_H / 2 + 4, color: ink, size: 12, weight: i === state.selected ? 700 : 400, box: null });
    });
  }
  const { n, m } = exportCounts("shown");
  const when = new Date().toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  return {
    width: L.W, height: L.H, background: T.canvas, font, edges, nodes, labels, legend,
    caption: xg.caption ? { text: `SigmaDFT · ${state.db.replace(/^sigmadft-/, "")} · ${viewName()} · ${fmt(n)} nodes, ${fmt(m)} relationships · ${when}`,
                            color: cssVar("--ink-soft"), size: 11 } : null,
    elements: nodes.length + edges.length + labels.length,
  };
}

async function exportVector() {
  const scene = await vectorScene(xg.area);
  const name = `graph_${state.db.replace(/^sigmadft-/, "")}.${xg.format}`;
  const blob = xg.format === "svg" ? new Blob([GraphImage.svg(scene)], { type: "image/svg+xml" })
    : await GraphImage.pdf(scene, { title: `SigmaDFT graph: ${state.db.replace(/^sigmadft-/, "")}`,
                                    subject: `${viewName()}: ${fmt(scene.nodes.length)} nodes, ${fmt(scene.edges.length)} relationships` });
  saveBlob(blob, name);
  setStatus(`Saved ${name} (${fmt(scene.nodes.length)} nodes, ${fmt(scene.edges.length)} relationships, ${fmt(scene.labels.length)} labels, ${Math.max(1, Math.round(blob.size / 1024))} KB).`);
}

function saveBlob(blob, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

function renderGraphExport() {
  if (!state.s) return;
  const image = xg.format === "png" || xg.format === "svg" || xg.format === "pdf", vector = image && xg.format !== "png";
  for (const b of document.querySelectorAll("[data-xg-format]")) b.setAttribute("aria-pressed", String(b.dataset.xgFormat === xg.format));
  const shown = exportCounts("shown"), whole = exportCounts("whole");
  for (const b of document.querySelectorAll("[data-xg-scope]")) {
    const c = b.dataset.xgScope === "whole" ? whole : shown;
    b.setAttribute("aria-pressed", String(b.dataset.xgScope === xg.scope));
    b.textContent = `${b.dataset.xgScope === "whole" ? "Whole case" : "Shown graph"} (${fmt(c.n)})`;
  }
  $("xg-scope-row").hidden = $("xg-attrs-row").hidden = image;
  $("xg-image-opts").hidden = !image;
  $("xg-attrs").checked = xg.attrs;
  $("xg-legend").checked = xg.legend;
  $("xg-caption").checked = xg.caption;
  $("xg-area-row").hidden = !image;
  $("xg-limit-row").hidden = !vector;
  for (const b of document.querySelectorAll("[data-xg-area]")) b.setAttribute("aria-pressed", String(b.dataset.xgArea === xg.area));
  if (document.activeElement !== $("xg-limit")) $("xg-limit").value = xg.limit;
  $("xg-sub").classList.remove("warn");
  if (vector) {
    // elements of the picture (nodes, relationships, labels), counted once per view
    const key = `${xg.area}|${state.visible ? shown.n : "all"}|${shown.m}|${state.colorMode}|${$("labels").children.length}`;
    if (xg.countKey !== key) { xg.count = vectorLayout(xg.area).count; xg.countKey = key; }
    const over = xg.count > xg.limit;
    $("xg-sub").textContent = (xg.area === "view" ? "What the graph area shows now (zoom, rotation, labels)" : "Every shown node, fitted into the picture") +
      `, as vector shapes: ${fmt(xg.count)} elements (nodes, relationships, labels), limit ${fmt(xg.limit)}.` +
      (over ? " Too many: filter or zoom in, use PNG, or raise the limit (big files open slowly)." : "");
    $("xg-sub").classList.toggle("warn", over);
    $("btn-xg-download").disabled = over;
    return;
  }
  const c = xg.scope === "whole" ? whole : shown;
  const canvas = $("graph").querySelector("canvas");
  $("xg-sub").textContent = image
    ? (xg.area === "fit"
      ? `Every shown node, fitted into the picture and drawn again${canvas ? ` (${Math.round(canvas.clientWidth * PNG_FIT_SCALE)} × ${Math.round(canvas.clientHeight * PNG_FIT_SCALE)} px)` : ""}` +
        (shown.n > 100000 ? `; ${fmt(shown.n)} nodes take a few seconds.` : ".")
      : `What the graph area shows now (zoom, rotation, labels), at screen resolution${canvas ? ` (${canvas.width} × ${canvas.height} px)` : ""}.`)
    : `${fmt(c.n)} nodes and ${fmt(c.m)} relationships with every Neo4j property` +
      (xg.scope === "whole" ? ", filters ignored (shown = passes the filters)" : ", as filtered") +
      (xg.format === "gexf" ? "; start times for the Gephi timeline" : "") +
      (xg.attrs ? "; plus position, size, color and the analysis results." : ".") +
      (c.n > BIG_EXPORT ? " The file is written while it downloads." : "");
  $("btn-xg-download").disabled = !image && !c.n;
}

function openGraphExport() {
  if (!state.s) return;
  xg.countKey = "";
  $("xg-result").textContent = "";
  $("xg-result").className = "db-result";
  $("btn-xg-download").textContent = "Download";
  renderGraphExport();
  $("graph-export-dialog").showModal();
}

async function downloadGraph() {
  const btn = $("btn-xg-download");
  btn.disabled = true;
  btn.textContent = "Preparing…";
  // drawing a big picture blocks the page for seconds: say so before it starts
  const slow = (xg.format === "png" && xg.area === "fit") && shownCount() > LARGE_NODES;
  if (slow) {
    $("graph-export-dialog").close();
    showLoader(`Drawing the picture of ${fmt(shownCount())} nodes…`);
    await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 50)));
  }
  try {
    if (xg.format === "png") await exportPng();
    else if (xg.format === "svg" || xg.format === "pdf") await exportVector();
    else await exportGraphFile();
    $("graph-export-dialog").close();
  } catch (e) {
    $("xg-result").textContent = `Export failed: ${e.message}`;
    $("xg-result").className = "db-result error";
  } finally {
    btn.disabled = false;
    btn.textContent = "Download";
    if (slow) {
      hideLoader();
      if ($("xg-result").textContent) $("graph-export-dialog").showModal();   // show the error
    }
  }
}

function bindGraphExport() {
  $("btn-export-graph").addEventListener("click", openGraphExport);
  $("btn-xg-cancel").addEventListener("click", () => $("graph-export-dialog").close());
  $("btn-xg-download").addEventListener("click", downloadGraph);
  for (const b of document.querySelectorAll("[data-xg-format]")) b.addEventListener("click", (e) => {
    e.preventDefault();
    xg.format = b.dataset.xgFormat;
    localStorage.setItem("webdft.graphFormat", xg.format);
    renderGraphExport();
  });
  for (const b of document.querySelectorAll("[data-xg-scope]")) b.addEventListener("click", (e) => {
    e.preventDefault();
    xg.scope = b.dataset.xgScope;
    renderGraphExport();
  });
  for (const b of document.querySelectorAll("[data-xg-area]")) b.addEventListener("click", (e) => {
    e.preventDefault();
    xg.area = b.dataset.xgArea;
    localStorage.setItem("webdft.imageArea", xg.area);
    renderGraphExport();
  });
  $("xg-limit").addEventListener("input", () => {
    const v = Math.round(Number($("xg-limit").value));
    const ok = Number.isFinite(v) && v >= 1000;
    $("xg-limit").classList.toggle("invalid", !ok);
    if (!ok) return;
    xg.limit = v;
    localStorage.setItem("webdft.vectorLimit", String(v));
    renderGraphExport();
  });
  $("xg-limit").addEventListener("change", () => { $("xg-limit").classList.remove("invalid"); $("xg-limit").value = xg.limit; });
  for (const [id, key, store] of [["xg-attrs", "attrs", "webdft.graphAttrs"], ["xg-legend", "legend", "webdft.imageLegend"],
                                   ["xg-caption", "caption", "webdft.imageCaption"]]) {
    $(id).addEventListener("change", () => {
      xg[key] = $(id).checked;
      localStorage.setItem(store, xg[key] ? "1" : "0");
      renderGraphExport();
    });
  }
}

function bind() {
  bindCasePicker();
  bindGraphExport();
  renderLinkCap();
  $("opt-link-cap").min = LINK_CAP_MIN;
  $("opt-link-cap").max = LINK_CAP_MAX;
  $("opt-link-cap").addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); setLinkCap($("opt-link-cap").value); }
    else if (e.key === "Escape") { e.stopPropagation(); $("opt-link-cap").value = LINK_CAP; $("opt-link-cap").blur(); }
  });
  $("opt-link-cap").addEventListener("change", () => setLinkCap($("opt-link-cap").value));
  $("btn-link-cap-reset").addEventListener("click", () => setLinkCap(LINK_CAP_DEFAULT));
  $("counts").addEventListener("click", (e) => { if (e.target.closest("[data-edit-link-cap]")) editLinkCap(); });
  $("stage").addEventListener("mousemove", (e) => { mouse = { x: e.clientX, y: e.clientY }; });
  $("btn-layout").addEventListener("click", () => {
    const g = state.graph;
    if (!g) return;
    if (lay.algo !== "force") { runLayoutAlgo(); return; }
    if (state.simRunning) g.pause();
    else if (g.progress > 0 && g.progress < 1) g.unpause();
    else g.start(1);
  });
  bindLayouts();
  const zoomBy = (f) => {
    if (!state.graph) return;
    state.userMoved = true;
    state.graph.zoom(state.graph.getZoomLevel() * f, 200);
  };
  $("btn-zoom-in").addEventListener("click", () => zoomBy(ZOOM_STEP));
  $("btn-zoom-out").addEventListener("click", () => zoomBy(1 / ZOOM_STEP));
  $("btn-zoom-fit").addEventListener("click", () => fitShown(500));
  bindRotation();
  // FPS monitor under the Graph section + legend, whatever their height
  new ResizeObserver(() => {
    $("stage").style.setProperty("--legend-h", `${$("graph-float").offsetHeight}px`);
  }).observe($("graph-float"));
  // top bar, left of the brand: show / hide the sidebar (kept per browser)
  const setSidebar = (on) => {
    document.body.classList.toggle("no-sidebar", !on);
    $("btn-sidebar").setAttribute("aria-pressed", String(on));
    localStorage.setItem("webdft.sidebar", on ? "1" : "0");
    window.dispatchEvent(new Event("resize"));      // canvas, histogram and labels follow the new width
  };
  setSidebar(localStorage.getItem("webdft.sidebar") !== "0");
  $("btn-sidebar").addEventListener("click", () => setSidebar(document.body.classList.contains("no-sidebar")));
  // top bar: show / hide the Graph and Legend panels together; always shown when
  // the page opens (not kept)
  const setOverlays = (on) => {
    $("graph-float").hidden = !on;
    $("btn-overlays").setAttribute("aria-pressed", String(on));
  };
  localStorage.removeItem("webdft.overlays");
  setOverlays(true);
  $("btn-overlays").addEventListener("click", () => setOverlays($("graph-float").hidden));
  $("btn-graph-panel").addEventListener("click", () => {
    localStorage.setItem("webdft.graphPanelOpen", $("graph-panel-body").hidden ? "1" : "0");
    renderColorLegend();
  });
  $("btn-legend").addEventListener("click", () => {
    localStorage.setItem("webdft.legendOpen", $("color-legend-list").hidden ? "1" : "0");
    renderColorLegend();
  });
  // Graph panel > Display: closed by default, kept per browser
  const setDisplay = (open) => {
    $("display-body").hidden = !open;
    $("btn-display").setAttribute("aria-expanded", String(open));
  };
  setDisplay(localStorage.getItem("webdft.displayOpen") === "1");
  $("btn-display").addEventListener("click", () => {
    const open = $("display-body").hidden;
    localStorage.setItem("webdft.displayOpen", open ? "1" : "0");
    setDisplay(open);
  });
  $("btn-rel-panel").addEventListener("click", () => {
    localStorage.setItem("webdft.relPanelOpen", $("rel-panel-body").hidden ? "1" : "0");
    renderRelPanel();
  });
  $("opt-links").addEventListener("change", (e) => { state.linkPref = e.target.checked; applyLinkStyle(); });
  $("opt-fps").addEventListener("change", syncFpsMonitor);
  document.querySelectorAll("[data-color]").forEach((b) => b.addEventListener("click", () => setColorMode(b.dataset.color)));
  document.querySelectorAll("[data-theme-choice]").forEach((b) => {
    b.setAttribute("aria-pressed", String(b.dataset.themeChoice === document.documentElement.dataset.theme));
    b.addEventListener("click", () => applyTheme(b.dataset.themeChoice));
  });
  bindSettings();
  bindNewCase();
  bindTimeline();
  bindAnalysis();
  bindHelp();
  bindSelection();
  bindCentrality();
  bindPath();
  bindCommunity();
  $("types").addEventListener("change", (e) => {
    const box = e.target.closest("input");
    if (!box || !state.s) return;
    if (box.checked) state.shownTypes.add(box.value); else state.shownTypes.delete(box.value);
    renderRelPanel();
    applyFilters();
  });
  $("color-legend-list").addEventListener("change", (e) => {
    const box = e.target.closest("input[data-label]");
    if (!box || !state.s) return;
    state.labelHidden[Number(box.dataset.label)] = box.checked ? 0 : 1;
    applyFilters();
  });
  $("btn-filters-clear").addEventListener("click", () => clearFilter("all"));
  // Collapsible sidebar sections: each header opens/closes the panel it controls
  document.querySelectorAll("#sidebar .section-toggle:not(#btn-analysis)").forEach((btn) => {
    btn.addEventListener("click", () => {
      const panel = $(btn.getAttribute("aria-controls"));
      const open = panel.hidden;
      panel.hidden = !open;
      btn.setAttribute("aria-expanded", String(open));
      if (open && panel.id === "time-panel") drawHistogram();   // canvas had no size while closed
    });
  });
  $("filter-chips").addEventListener("click", (e) => {
    const b2 = e.target.closest("[data-clear]");
    if (b2) clearFilter(b2.dataset.clear, b2.dataset.value);
  });
  bindTime();
  $("btn-search").addEventListener("click", () => {
    if (!$("search").disabled) addKeyword($("search").value);
    $("search").focus();
  });
  $("search").addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); addKeyword($("search").value); }
    else if (e.key === "Escape") $("search").value = "";
  });
  $("btn-ins-close").addEventListener("click", closeInspector);
  $("ins-body").addEventListener("click", (e) => {
    const b = e.target.closest("[data-node]");
    if (b) select(Number(b.dataset.node), true);
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !document.querySelector("dialog[open]")) {
      if (state.sel && state.sel.size) clearSelection();
      else if (state.selected != null) closeInspector();
    }
  });
}

// ?case=<db>: the case is fixed (a link can open one case this way); no case
// picker, the case name is plain text.
// ---------------------------------------------------------------- settings
// Gear in the top bar = Settings dialog: Database (connection dialog) and Theme,
// The password never comes to the browser; a saved change is written to
// db.json on the server (ignored by git) and kept after a restart.

function hostOf(uri) { return String(uri).replace(/^[a-z+]+:\/\//i, ""); }

// Current connection settings (no password), from the server
async function fetchConnection() {
  const res = await fetch("api/connection");
  const c = await res.json();
  if (!res.ok) throw new Error(c.detail || `HTTP ${res.status}`);
  state.connection = c;
  return c;
}

async function openSettings() {
  $("settings-db-sub").textContent = "…";
  $("settings-dialog").showModal();
  try {
    const c = await fetchConnection();
    $("settings-db-sub").textContent = `${c.user}@${hostOf(c.uri)}`;
  } catch (e) {
    $("settings-db-sub").textContent = "unknown";
  }
}

function dbResult(text, kind = "") {
  $("db-result").textContent = text;
  $("db-result").className = `db-result ${kind}`;
}

// Settings > Database, also from the "Change connection…" button of Choose a case
async function openDbDialog() {
  if (!state.connection) await fetchConnection().catch(() => null);
  const c = state.connection || {};
  $("settings-dialog").close();
  $("db-uri").value = c.uri || "";
  $("db-user").value = c.user || "";
  $("db-pass").value = "";
  $("db-pass").placeholder = c.has_password ? "Leave empty to keep the current password" : "Neo4j password";
  dbResult("");
  $("db-dialog").showModal();
}

async function submitConnection(apply) {
  const body = { uri: $("db-uri").value, user: $("db-user").value, password: $("db-pass").value || null };
  const buttons = ["btn-db-test", "btn-db-save"].map($);
  buttons.forEach((b) => { b.disabled = true; });
  dbResult(apply ? "Connecting…" : "Testing…");
  try {
    const res = await fetch(apply ? "api/connection" : "api/connection/test", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(out.detail || `HTTP ${res.status}`);
    const n = out.databases.length;
    if (!apply) { dbResult(`Connected: ${n} case database${n === 1 ? "" : "s"} found.`, "ok"); return; }
    $("db-dialog").close();
    const keep = !out.saved ? " Could not save it: it lasts until the server restarts."
      : out.env_override.length ? " Saved, but environment variables override it at the next start." : "";
    setStatus(`Connected to ${hostOf(body.uri)}: ${n} case database${n === 1 ? "" : "s"}.${keep}`, !out.saved);
    if (LOCKED_CASE) openCase(LOCKED_CASE).catch((e) => { hideLoader(); setStatus(`Could not open ${LOCKED_CASE}: ${e.message}`, true); });
    else openCasePicker();
  } catch (e) {
    dbResult(e.message, "error");
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
  }
}

function bindSettings() {
  $("btn-settings").addEventListener("click", openSettings);
  $("btn-settings-close").addEventListener("click", () => $("settings-dialog").close());
  $("btn-settings-db").addEventListener("click", openDbDialog);
  // a click on the Theme box outside its buttons must not press "Light" (label activation)
  $("theme-row").addEventListener("click", (e) => { if (!e.target.closest("button")) e.preventDefault(); });
  $("btn-db-cancel").addEventListener("click", () => $("db-dialog").close());
  $("btn-db-test").addEventListener("click", () => submitConnection(false));
  $("db-form").addEventListener("submit", (e) => { e.preventDefault(); submitConnection(true); });
  for (const id of ["settings-dialog", "db-dialog"]) {   // click on the backdrop closes
    $(id).addEventListener("click", (e) => { if (e.target === $(id)) $(id).close(); });
  }
}

// ---------------------------------------------------------------- new case
// Choose a case > New case…: the CSV is sent as the raw request body (progress
// shown), the server creates sigmadft-<slug> and imports the graph in a job
// (cases.py), then the new case opens. Anomaly detection and event
// reconstruction are run afterwards from Analysis.

const PLASO_HEADER = "datetime,timestamp_desc,source,source_long,message,parser,display_name,tag";

// Same rule as cases.py case_slug (file name and database name)
function caseSlug(name) {
  return name.trim().replace(/\.csv$/i, "").toLowerCase().replace(/[^a-z0-9.]+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "").replace(/-{2,}/g, "-").slice(0, 54).replace(/[-.]+$/, "");
}
const megabytes = (n) => `${(n / 1e6).toFixed(n < 1e7 ? 1 : 0)} MB`;

function ncResult(text, kind = "") {
  $("nc-result").textContent = text;
  $("nc-result").className = `db-result ${kind}`;
}

// Show "Overwrite" when the name is already a case (or the server said so)
function ncTaken(slug, known = false) {
  const taken = known || !!(slug && state.cases && state.cases.some((c) => c.db === `sigmadft-${slug}`));
  $("nc-overwrite-row").hidden = !taken;
  if (!taken) $("nc-overwrite").checked = false;
  return taken;
}

function ncTarget() {
  const slug = caseSlug($("nc-name").value);
  ncTaken(slug);
  $("nc-target").innerHTML = slug
    ? `Database <strong>sigmadft-${esc(slug)}</strong>` : "";
  return slug;
}

function ncBusy(busy) {
  ["nc-file", "nc-name", "nc-decode", "nc-overwrite", "btn-nc-submit"].forEach((id) => { $(id).disabled = busy; });
}

function openNewCase() {
  $("case-dialog").close();
  $("new-case-form").reset();
  ["nc-file", "nc-name"].forEach((id) => $(id).removeAttribute("aria-invalid"));
  ncTarget();
  ncResult("");
  ncBusy(false);
  $("new-case-dialog").showModal();
  $("nc-file").focus();
}

function uploadCase(file, name, decode, overwrite = false) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `api/cases?name=${encodeURIComponent(name)}&decode=${decode}&overwrite=${overwrite}`);
    xhr.setRequestHeader("Content-Type", "text/csv");
    xhr.upload.onprogress = (e) => {
      const text = `Uploading ${megabytes(e.loaded)}${e.lengthComputable ? ` of ${megabytes(e.total)}` : ""}…`;
      ncResult(text);
      showLoader(text, e.lengthComputable ? e.loaded / e.total : null);
    };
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

// Poll the import job until it ends; the loader shows its step
async function followJob(job) {
  const t0 = performance.now();
  for (;;) {
    if (job.status === "done") return job;
    if (job.status === "error") throw new Error(job.error || "Import failed");
    const n = job.steps.length;
    showLoader(`${job.text} (${secs(performance.now() - t0)})`, n ? (job.step + (job.progress || 0)) / n : null);
    await new Promise((r) => setTimeout(r, 700));
    const res = await fetch(`api/jobs/${job.id}`);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
    job = body;
  }
}

async function submitNewCase() {
  const file = $("nc-file").files[0];
  const slug = ncTarget();
  $("nc-file").setAttribute("aria-invalid", String(!file));
  $("nc-name").setAttribute("aria-invalid", String(!slug));
  if (!file) { ncResult("Choose a timeline CSV file.", "error"); return; }
  if (!slug) { ncResult("Give the case a name with at least one letter or digit.", "error"); return; }
  const overwrite = ncTaken(slug) && $("nc-overwrite").checked;
  if (ncTaken(slug) && !overwrite) {
    $("nc-name").setAttribute("aria-invalid", "true");
    ncResult(`Case 'sigmadft-${slug}' already exists. Choose another name, or tick Overwrite.`, "error");
    return;
  }
  // Check the header before sending a large file
  const head = (await file.slice(0, 4096).text()).replace(/^\uFEFF/, "").split(/\r?\n/)[0].trim();
  if (head !== PLASO_HEADER) {
    $("nc-file").setAttribute("aria-invalid", "true");
    ncResult(`Not a Plaso timeline CSV. The first line must be: ${PLASO_HEADER}`, "error");
    return;
  }
  ncBusy(true);
  let res;
  try {
    res = await uploadCase(file, $("nc-name").value, $("nc-decode").checked, overwrite);
  } catch (e) {
    hideLoader();
    ncBusy(false);
    if (e.status === 409 && /already exists/.test(e.message)) ncTaken(slug, true);
    ncResult(e.message.replace("or overwrite it.", "or tick Overwrite."), "error");
    return;
  }
  $("new-case-dialog").close();
  try {
    const job = await followJob(res.job);
    hideLoader();
    await openCase(res.db);
    setStatus(`${res.db}: ${(job.result && job.result.summary) || "imported"} as a new case. ` +
              "Anomaly detection and event reconstruction run from Analysis.");
  } catch (e) {
    hideLoader();
    setStatus(`New case ${res.db}: ${e.message}`, true);
  }
}

function bindNewCase() {
  $("btn-new-case").addEventListener("click", openNewCase);
  $("nc-file").addEventListener("change", () => {
    const file = $("nc-file").files[0];
    $("nc-file").removeAttribute("aria-invalid");
    if (file && !$("nc-name").value) $("nc-name").value = caseSlug(file.name);
    ncTarget();
    ncResult(file ? `${file.name}, ${megabytes(file.size)}` : "");
  });
  $("nc-name").addEventListener("input", () => { $("nc-name").removeAttribute("aria-invalid"); ncTarget(); });
  $("new-case-form").addEventListener("submit", (e) => { e.preventDefault(); submitNewCase(); });
  $("btn-nc-cancel").addEventListener("click", () => { $("new-case-dialog").close(); openCasePicker(); });
  $("new-case-dialog").addEventListener("click", (e) => { if (e.target === $("new-case-dialog")) $("new-case-dialog").close(); });
}

const LOCKED_CASE = new URLSearchParams(location.search).get("case");

// Graph schema from the server (the defaults above stay when it cannot be read)
function applySchema(sc) {
  LABEL_COLOR = { light: { ...sc.colors.light }, dark: { ...sc.colors.dark } };
  LABEL_ORDER = [...sc.label_order];
  CAPTION_KEYS = { ...sc.caption_keys };
  NOT_ACTOR = new Set(sc.structural_relations);
  EVENT_LABEL_NAMES = [...sc.event_labels];
  ACTOR_LABELS = new Set(sc.actor_labels);
  // the Centrality "Entities" choice: entity labels plus the legacy ones (names known)
  ENTITY_NAMES = new Set([...sc.entity_labels,
    ...Object.keys(sc.caption_keys).filter((l) => !sc.entity_labels.includes(l) && l !== "LogFile")]);
  GraphFilters.setEventLabels(sc.event_labels);
}

async function loadSchema() {
  try {
    const r = await fetch("api/schema");
    if (r.ok) applySchema(await r.json());
    else console.warn(`Graph schema: ${r.status} ${await r.text()}`);
  } catch (e) {
    console.warn(`Graph schema: ${e.message}`);
  }
}

bind();
loadSchema().then(() => {
  if (LOCKED_CASE) {
    $("btn-case").disabled = true;
    $("btn-case").title = "This view shows one case only";
    document.title = `${LOCKED_CASE}: full graph · SigmaDFT`;
    openCase(LOCKED_CASE).catch((e) => { hideLoader(); setStatus(`Could not open ${LOCKED_CASE}: ${e.message}`, true); });
  } else {
    openCasePicker();
  }
});
