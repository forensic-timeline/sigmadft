/* Temporal analysis for graph2web (Analysis, Temporal analysis): bursts and gaps.
 *   burst  events counted per time bin (bins aligned to UTC multiples of the bin
 *          size). A bin is a burst when its count is above median + 3 x MAD of the
 *          non-empty bins of the same scope (MAD scaled by 1.4826, at least 1, so
 *          a busy bin needs a real excess), with at least MIN_BURST events.
 *          Adjacent burst bins are merged. Empty bins are left out of the baseline:
 *          it is the usual rate while active, not diluted by quiet days.
 *   gap    interval between consecutive events of a scope above both the minimum
 *          gap (option) and Q3 + 3 x IQR of the log10 intervals of that scope
 *          (Tukey far-out rule on a log scale; only the minimum below 4 intervals).
 * Scopes: overall (every event), per actor for bursts, per log file for gaps. An
 * actor burst = the actor alone above the overall threshold (its own baseline would
 * miss an actor that is only ever active in one burst, such as a scanner).
 * Auto bin: the smallest of 1 s, 10 s, 1 min, 5 min, 15 min, 1 h, 6 h, 1 day that
 * is at least 10 x the median nonzero interval of all events.
 * Pure function, no DOM. analyse(events, opts): events = [{id, t (ms), actors:
 * [name], logFile}], opts = {bin: "auto" | ms, minGap: ms}. Returns {bin, auto,
 * bursts, gaps} (rows sorted by start time).
 */
(function (root) {
  "use strict";

  const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN, DAY = 24 * HOUR;
  const LADDER = [SEC, 10 * SEC, MIN, 5 * MIN, 15 * MIN, HOUR, 6 * HOUR, DAY];
  const MIN_BURST = 3;

  function median(sorted) {
    const n = sorted.length;
    if (!n) return 0;
    return n % 2 ? sorted[(n - 1) / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2;
  }

  function quantile(sorted, q) {
    const pos = (sorted.length - 1) * q, lo = Math.floor(pos), hi = Math.ceil(pos);
    return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
  }

  function autoBin(times) {
    const d = [];
    for (let i = 1; i < times.length; i++) if (times[i] > times[i - 1]) d.push(times[i] - times[i - 1]);
    d.sort((a, b) => a - b);
    const target = 10 * (d.length ? median(d) : MIN);
    return LADDER.find((b) => b >= target) || DAY;
  }

  // Most frequent value of a list (ties: alphabetical), with its count
  function top(values) {
    const c = new Map();
    for (const v of values) c.set(v, (c.get(v) || 0) + 1);
    let best = null, n = 0;
    c.forEach((k, v) => { if (k > n || (k === n && v < best)) { best = v; n = k; } });
    return best === null ? null : { value: best, count: n };
  }

  // base = {median, threshold} of another scope (actors use the overall one), else own
  function baseline(counts) {
    const sizes = [...counts.values()].map((l) => l.length).sort((a, b) => a - b);
    const med = median(sizes);
    const mad = median(sizes.map((s) => Math.abs(s - med)).sort((a, b) => a - b));
    return { median: med, threshold: med + 3 * Math.max(1.4826 * mad, 1) };
  }

  function bursts(scopeType, scope, evs, bin, base) {
    const counts = new Map();
    for (const e of evs) {
      const b = Math.floor(e.t / bin);
      if (!counts.has(b)) counts.set(b, []);
      counts.get(b).push(e);
    }
    const own = baseline(counts);
    const med = base ? base.median : own.median, threshold = base ? base.threshold : own.threshold;
    const hot = [...counts.keys()].filter((b) => counts.get(b).length > threshold && counts.get(b).length >= MIN_BURST)
      .sort((a, b) => a - b);
    const out = [];
    for (let i = 0; i < hot.length;) {
      let j = i;
      while (j + 1 < hot.length && hot[j + 1] === hot[j] + 1) j++;
      const list = hot.slice(i, j + 1).flatMap((b) => counts.get(b));
      const times = list.map((e) => e.t);
      const winFrom = hot[i] * bin, winTo = (hot[j] + 1) * bin - 1;
      const t = scopeType === "overall" ? top(list.flatMap((e) => e.actors)) : null;
      out.push({
        kind: "burst", scopeType, scope,
        start: Math.min(...times), end: Math.max(...times), windowFrom: winFrom, windowTo: winTo,
        events: list.length, ratePerMin: list.length / ((winTo + 1 - winFrom) / MIN),
        topActor: t ? t.value : scopeType === "actor" ? scope : null, topActorEvents: t ? t.count : list.length,
        ids: list.map((e) => e.id),
        baseline: med, threshold, bins: j - i + 1,
      });
      i = j + 1;
    }
    return out;
  }

  function gaps(scopeType, scope, evs, minGap, allTimes) {
    const times = evs.map((e) => e.t);
    const d = [];
    for (let i = 1; i < times.length; i++) if (times[i] > times[i - 1]) d.push(Math.log10(times[i] - times[i - 1]));
    let limit = minGap;
    let rule = null;
    if (d.length >= 4) {
      const s = [...d].sort((a, b) => a - b);
      const q1 = quantile(s, 0.25), q3 = quantile(s, 0.75);
      rule = 10 ** (q3 + 3 * (q3 - q1));
      limit = Math.max(minGap, rule);
    }
    const out = [];
    for (let i = 1; i < evs.length; i++) {
      const a = evs[i - 1], b = evs[i];
      if (b.t - a.t <= limit) continue;
      // events of other scopes during the gap (a log silent while others write)
      let others = 0;
      if (scopeType !== "overall") {
        let lo = 0, hi = allTimes.length;
        while (lo < hi) { const m = (lo + hi) >> 1; if (allTimes[m] <= a.t) lo = m + 1; else hi = m; }
        for (let k = lo; k < allTimes.length && allTimes[k] < b.t; k++) others++;
      }
      out.push({
        kind: "gap", scopeType, scope, start: a.t, end: b.t, windowFrom: a.t, windowTo: b.t,
        events: 0, othersDuring: others, ratePerMin: 0, topActor: null,
        ids: [a.id, b.id], limit, rule,
      });
    }
    return out;
  }

  function analyse(events, opts = {}) {
    const evs = events.filter((e) => Number.isFinite(e.t)).sort((a, b) => a.t - b.t || (a.id < b.id ? -1 : 1));
    const allTimes = evs.map((e) => e.t);
    const auto = opts.bin === "auto" || !opts.bin;
    const bin = auto ? autoBin(allTimes) : opts.bin;
    const minGap = opts.minGap || 10 * MIN;
    const group = (key) => {
      const m = new Map();
      for (const e of evs) for (const k of key(e)) { if (!m.has(k)) m.set(k, []); m.get(k).push(e); }
      return [...m.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
    };
    const binned = new Map();
    for (const e of evs) { const k = Math.floor(e.t / bin); if (!binned.has(k)) binned.set(k, []); binned.get(k).push(e); }
    const base = baseline(binned);
    const b = [...bursts("overall", "All events", evs, bin)];
    for (const [actor, list] of group((e) => e.actors)) b.push(...bursts("actor", actor, list, bin, base));
    const g = [...gaps("overall", "All events", evs, minGap, allTimes)];
    for (const [file, list] of group((e) => (e.logFile ? [e.logFile] : []))) g.push(...gaps("log", file, list, minGap, allTimes));
    const byStart = (x, y) => x.start - y.start || x.scope.localeCompare(y.scope);
    return { bin, auto, minGap, events: evs.length, bursts: b.sort(byStart), gaps: g.sort(byStart) };
  }

  root.GraphTemporal = { analyse, LADDER, MIN_BURST };
})(typeof self !== "undefined" ? self : this);
