// sigmadft.web filters: pure functions on the typed arrays of the case structure
// (no DOM, no cosmos.gl), so they also run headless (node) for tests.
//
// Rules:
//   - an Event is in the time range if its timestamp is in [from, to];
//   - a HighLevelEvent if [timestamp_min, timestamp_max] overlaps [from, to];
//   - a node without time (IP, User, Page, ...) if it is linked to at least
//     one Event in the range (judged on time only, not on the label filter);
//   - the label filter hides every node whose main label is unchecked;
//   - keyword filter: a node matches when its
//     text contains every keyword (the server says which, /api/search); an
//     Event is shown if it matches or is linked to a matching node that is
//     neither an Event nor a HighLevelEvent; any other node if it matches or is
//     linked to a shown Event;
//   - a node is shown when it passes all three.
"use strict";

const GraphFilters = (() => {
  const KIND_NONE = 0, KIND_EVENT = 1, KIND_HLE = 2;

  // Node kinds from the times: NaN = no time; HLE = main label HighLevelEvent
  function kinds(n, nodeLabel, labels, tMin) {
    const hle = labels.indexOf("HighLevelEvent");
    const kind = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      if (Number.isNaN(tMin[i])) continue;
      kind[i] = nodeLabel[i] === hle ? KIND_HLE : KIND_EVENT;
    }
    return kind;
  }

  // Kinds from the main label (for the keyword rule, which also covers nodes
  // without a time): Event labels = 1, HighLevelEvent = 2, other = 0
  // event labels: graph schema (GET api/schema, setEventLabels); default = the shipped one
  let EVENT_LABELS = new Set(["HTTPRequest", "AuthEvent", "SystemEvent", "Event"]);
  function setEventLabels(list) { EVENT_LABELS = new Set(list); }
  function labelKinds(n, nodeLabel, labels) {
    const byLabel = labels.map((l) => (l === "HighLevelEvent" ? KIND_HLE : EVENT_LABELS.has(l) ? KIND_EVENT : KIND_NONE));
    const kind = new Uint8Array(n);
    for (let i = 0; i < n; i++) kind[i] = byLabel[nodeLabel[i]];
    return kind;
  }

  // 1 = passes the keyword filter, from match[i] = 1 (node contains every keyword)
  function keywordMask(g, match) {
    const { n, lkind, offset, edge, src, dst } = g;
    const events = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      if (lkind[i] !== KIND_EVENT) continue;
      if (match[i]) { events[i] = 1; continue; }
      for (let k = offset[i]; k < offset[i + 1]; k++) {
        const e = edge[k], v = src[e] === i ? dst[e] : src[e];
        if (match[v] && lkind[v] === KIND_NONE) { events[i] = 1; break; }
      }
    }
    const mask = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      if (lkind[i] === KIND_EVENT) { mask[i] = events[i]; continue; }
      if (match[i]) { mask[i] = 1; continue; }
      for (let k = offset[i]; k < offset[i + 1]; k++) {
        const e = edge[k], v = src[e] === i ? dst[e] : src[e];
        if (events[v]) { mask[i] = 1; break; }
      }
    }
    return mask;
  }

  // Earliest and latest Event time (null if there is none)
  function eventSpan(kind, tMin) {
    let lo = Infinity, hi = -Infinity;
    for (let i = 0; i < kind.length; i++) {
      if (kind[i] !== KIND_EVENT) continue;
      const t = tMin[i];
      if (t < lo) lo = t;
      if (t > hi) hi = t;
    }
    return lo <= hi ? [lo, hi] : null;
  }

  // 1 = passes the time range (range null = every node passes)
  function timeMask(g, range) {
    const { n, kind, tMin, tMax, offset, edge, src, dst } = g;
    const mask = new Uint8Array(n);
    if (!range) { mask.fill(1); return mask; }
    const [from, to] = range;
    for (let i = 0; i < n; i++) {
      if (kind[i] === KIND_EVENT) mask[i] = tMin[i] >= from && tMin[i] <= to ? 1 : 0;
      else if (kind[i] === KIND_HLE) mask[i] = tMin[i] <= to && tMax[i] >= from ? 1 : 0;
    }
    for (let i = 0; i < n; i++) {
      if (kind[i] !== KIND_NONE) continue;
      for (let k = offset[i]; k < offset[i + 1]; k++) {
        const e = edge[k], v = src[e] === i ? dst[e] : src[e];
        if (kind[v] === KIND_EVENT && mask[v]) { mask[i] = 1; break; }
      }
    }
    return mask;
  }

  // Shown nodes: label filter AND time filter AND keyword filter (match null = none)
  function visible(g, labelHidden, range, match = null) {
    const mask = timeMask(g, range);
    const { n, nodeLabel } = g;
    for (let i = 0; i < n; i++) if (labelHidden[nodeLabel[i]]) mask[i] = 0;
    if (match) {
      const kw = keywordMask(g, match);
      for (let i = 0; i < n; i++) mask[i] &= kw[i];
    }
    return mask;
  }

  // Event counts per bin over [lo, hi]; only Events whose label is not hidden
  // and that pass the keyword filter (keep: Uint8Array or null), not the time filter
  function histogram(g, labelHidden, lo, hi, bins, keep = null) {
    const counts = new Uint32Array(bins);
    const width = (hi - lo) / bins || 1;
    const { n, kind, tMin, nodeLabel } = g;
    for (let i = 0; i < n; i++) {
      if (kind[i] !== KIND_EVENT || labelHidden[nodeLabel[i]] || (keep && !keep[i])) continue;
      const t = tMin[i];
      if (t < lo || t > hi) continue;
      counts[Math.min(bins - 1, Math.floor((t - lo) / width))]++;
    }
    return counts;
  }

  // "yyyy/mm/dd[ hh:mm[:ss]]" (UTC, "-" also accepted between date parts).
  // end = true: the end of the smallest unit typed (whole day, minute, second).
  // Returns seconds since 1970, or null when the text is not a time.
  function parseTime(text, end = false) {
    const m = String(text).trim().match(
      /^(\d{4})[/-](\d{1,2})[/-](\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?$/);
    if (!m) return null;
    const [y, mo, d, h, mi, s] = m.slice(1).map((v) => (v === undefined ? undefined : Number(v)));
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null;
    const start = Date.UTC(y, mo - 1, d, h ?? 0, mi ?? 0, s ?? 0) / 1000;
    if (new Date(start * 1000).getUTCDate() !== d) return null;   // e.g. 2025/02/30
    if (!end) return start;
    const unit = s !== undefined ? 1 : mi !== undefined ? 60 : 86400;
    return start + unit - 0.001;
  }

  function formatTime(sec) {
    const d = new Date(Math.round(sec * 1000));
    const p = (v) => String(v).padStart(2, "0");
    return `${d.getUTCFullYear()}/${p(d.getUTCMonth() + 1)}/${p(d.getUTCDate())} ` +
           `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
  }

  return { KIND_NONE, KIND_EVENT, KIND_HLE, setEventLabels, kinds, labelKinds, keywordMask, eventSpan, timeMask, visible, histogram,
           parseTime, formatTime };
})();

if (typeof module !== "undefined") module.exports = GraphFilters;
