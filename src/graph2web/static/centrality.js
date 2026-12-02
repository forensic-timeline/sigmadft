/* Node centrality for graph2web (Centrality tab and "Size by").
 *   degree       distinct neighbors; normalized by n - 1
 *   betweenness  Brandes 2001 (unweighted BFS); undirected; normalized by
 *                (n - 1)(n - 2) / 2. Above EXACT_LIMIT nodes: Brandes with SAMPLES
 *                source nodes picked by a seeded shuffle (Brandes & Pich 2007),
 *                scaled by n / samples
 *   closeness    harmonic (Marchiori & Latora 2000): sum of 1 / distance, works on
 *                disconnected graphs; normalized by n - 1. Same BFS runs as
 *                betweenness; with sampling, estimated from the sampled sources
 *   pagerank     undirected (each relationship both ways), damping 0.85
 * The graph is read as undirected and simple: relationship direction is ignored,
 * parallel relationships count once, self loops are dropped. Deterministic.
 * Pure function on a graphology graph, no DOM. compute() returns
 * {values: Map id -> {degree, degree_norm, betweenness, betweenness_norm, pagerank,
 *  closeness, closeness_norm}, nodes, relationships, exact, samples}.
 */
(function (root) {
  "use strict";

  const EXACT_LIMIT = 5000;
  const SAMPLES = 500;
  const SEED = 20261202;

  function rng(seed) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function compute(g) {
    const ids = g.nodes().sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const n = ids.length;
    const index = new Map(ids.map((id, i) => [id, i]));
    const sets = ids.map(() => new Set());
    g.forEachEdge((_, __, s, t) => {
      const i = index.get(s), j = index.get(t);
      if (i === undefined || j === undefined || i === j) return;
      sets[i].add(j);
      sets[j].add(i);
    });
    const nbr = sets.map((s) => Int32Array.from([...s].sort((a, b) => a - b)));
    let links = 0;
    for (const a of nbr) links += a.length;
    links /= 2;

    // Sources of the BFS runs: every node, or a seeded sample on large graphs
    const exact = n <= EXACT_LIMIT;
    let sources = Int32Array.from({ length: n }, (_, i) => i);
    if (!exact) {
      const rand = rng(SEED);
      for (let i = n - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); const t = sources[i]; sources[i] = sources[j]; sources[j] = t; }
      sources = sources.slice(0, SAMPLES);
    }
    const k = sources.length;
    const inSample = new Uint8Array(n);
    for (const s of sources) inSample[s] = 1;

    const bc = new Float64Array(n), harm = new Float64Array(n);
    const dist = new Int32Array(n).fill(-1), sigma = new Float64Array(n), delta = new Float64Array(n);
    const order = new Int32Array(n);
    for (const s of sources) {
      let head = 0, tail = 0;
      order[tail++] = s;
      dist[s] = 0;
      sigma[s] = 1;
      while (head < tail) {
        const v = order[head++];
        const dv = dist[v] + 1;
        for (const w of nbr[v]) {
          if (dist[w] < 0) { dist[w] = dv; order[tail++] = w; }
          if (dist[w] === dv) sigma[w] += sigma[v];
        }
      }
      for (let i = tail - 1; i >= 0; i--) {
        const w = order[i];
        const dw = dist[w];
        if (w !== s) { harm[w] += 1 / dw; bc[w] += delta[w]; }
        const coef = (1 + delta[w]) / sigma[w];
        for (const v of nbr[w]) if (dist[v] === dw - 1) delta[v] += sigma[v] * coef;
      }
      for (let i = 0; i < tail; i++) { const w = order[i]; dist[w] = -1; sigma[w] = 0; delta[w] = 0; }
    }

    // PageRank on the undirected graph
    const alpha = 0.85;
    let p = new Float64Array(n).fill(n ? 1 / n : 0);
    for (let it = 0; it < 200 && n; it++) {
      const next = new Float64Array(n);
      let dangling = 0;
      for (let v = 0; v < n; v++) {
        const d = nbr[v].length;
        if (!d) { dangling += p[v]; continue; }
        const f = (alpha * p[v]) / d;
        for (const w of nbr[v]) next[w] += f;
      }
      const base = (1 - alpha + alpha * dangling) / n;
      let diff = 0;
      for (let v = 0; v < n; v++) { next[v] += base; diff += Math.abs(next[v] - p[v]); }
      p = next;
      if (diff < 1e-12) break;
    }

    const pairs = ((n - 1) * (n - 2)) / 2;
    const values = new Map();
    for (let v = 0; v < n; v++) {
      // Each pair is counted from both ends in an undirected graph
      let b = bc[v] / 2;
      let h = harm[v];
      if (!exact) {
        b *= n / k;
        const others = k - inSample[v];
        h = others ? (h * (n - 1)) / others : 0;
      }
      values.set(ids[v], {
        degree: nbr[v].length,
        degree_norm: n > 1 ? nbr[v].length / (n - 1) : 0,
        betweenness: b,
        betweenness_norm: pairs > 0 ? b / pairs : 0,
        pagerank: p[v],
        closeness: h,
        closeness_norm: n > 1 ? h / (n - 1) : 0,
      });
    }
    return { values, nodes: n, relationships: links, exact, samples: k };
  }

  root.GraphCentrality = { EXACT_LIMIT, SAMPLES, compute };
})(typeof self !== "undefined" ? self : this);
