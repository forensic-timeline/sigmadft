/* Node centrality for webdft (Analysis > Centrality ranking), the same metrics as
 * graph2web/static/centrality.js but on typed arrays, run in a Web Worker:
 *   degree       distinct neighbors
 *   betweenness  Brandes 2001 (unweighted BFS), undirected; above EXACT_LIMIT
 *                nodes Brandes with SAMPLES source nodes picked by a seeded
 *                shuffle (Brandes & Pich 2007), scaled by n / samples; on
 *                very large graphs fewer sources: WORK / (nodes + 2 x
 *                relationships), at least MIN_SAMPLES
 *   closeness    harmonic (sum of 1 / distance), same BFS runs; with sampling,
 *                estimated from the sampled sources
 *   pagerank     undirected (each relationship both ways), damping 0.85
 * The graph is read as undirected and simple: direction ignored, parallel
 * relationships once, self loops dropped. Deterministic.
 * Input: n, src, dst (Uint32Array, compact node indexes 0..n-1). Output: raw
 * values per compact index (normalized values are computed by the page).
 */
(function (root) {
  "use strict";

  const EXACT_LIMIT = 5000;
  const SAMPLES = 500;
  const SEED = 20261202;
  const WORK = 4e8;          // BFS work budget: fewer sampled sources on very large graphs (>= MIN_SAMPLES)
  const MIN_SAMPLES = 50;

  function rng(seed) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  // Undirected simple adjacency (CSR): neighbors of v = nb[off[v] .. off[v + 1])
  function adjacency(n, src, dst) {
    const cnt = new Uint32Array(n + 1);
    for (let i = 0; i < src.length; i++) {
      if (src[i] === dst[i]) continue;
      cnt[src[i] + 1]++;
      cnt[dst[i] + 1]++;
    }
    for (let v = 0; v < n; v++) cnt[v + 1] += cnt[v];
    const fill = cnt.slice(0, n), raw = new Int32Array(cnt[n]);
    for (let i = 0; i < src.length; i++) {
      const a = src[i], b = dst[i];
      if (a === b) continue;
      raw[fill[a]++] = b;
      raw[fill[b]++] = a;
    }
    const off = new Uint32Array(n + 1);
    let w = 0;
    for (let v = 0; v < n; v++) {      // sort + unique each list, packed in place
      const part = raw.subarray(cnt[v], cnt[v + 1]).sort();
      off[v] = w;
      for (let k = 0; k < part.length; k++) if (k === 0 || part[k] !== part[k - 1]) raw[w++] = part[k];
    }
    off[n] = w;
    return { off, nb: raw.subarray(0, w) };
  }

  function compute(n, src, dst, progress) {
    const { off, nb } = adjacency(n, src, dst);
    const links = nb.length / 2;
    const exact = n <= EXACT_LIMIT;
    let sources = Int32Array.from({ length: n }, (_, i) => i);
    if (!exact) {
      const rand = rng(SEED);
      for (let i = n - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); const t = sources[i]; sources[i] = sources[j]; sources[j] = t; }
      const budget = Math.floor(WORK / (n + nb.length));
      sources = sources.slice(0, Math.max(MIN_SAMPLES, Math.min(SAMPLES, budget)));
    }
    const k = sources.length;
    const inSample = new Uint8Array(n);
    for (const s of sources) inSample[s] = 1;

    const bc = new Float64Array(n), harm = new Float64Array(n);
    const dist = new Int32Array(n).fill(-1), sigma = new Float64Array(n), delta = new Float64Array(n);
    const order = new Int32Array(n);
    let done = 0;
    for (const s of sources) {
      let head = 0, tail = 0;
      order[tail++] = s;
      dist[s] = 0;
      sigma[s] = 1;
      while (head < tail) {
        const v = order[head++], dv = dist[v] + 1;
        for (let q = off[v], e = off[v + 1]; q < e; q++) {
          const w = nb[q];
          if (dist[w] < 0) { dist[w] = dv; order[tail++] = w; }
          if (dist[w] === dv) sigma[w] += sigma[v];
        }
      }
      for (let i = tail - 1; i >= 0; i--) {
        const w = order[i], dw = dist[w];
        if (w !== s) { harm[w] += 1 / dw; bc[w] += delta[w]; }
        const coef = (1 + delta[w]) / sigma[w];
        for (let q = off[w], e = off[w + 1]; q < e; q++) { const v = nb[q]; if (dist[v] === dw - 1) delta[v] += sigma[v] * coef; }
      }
      for (let i = 0; i < tail; i++) { const w = order[i]; dist[w] = -1; sigma[w] = 0; delta[w] = 0; }
      if (progress && (++done % 10 === 0)) progress(done / (k + 20));
    }

    // PageRank on the undirected graph
    const alpha = 0.85;
    let p = new Float64Array(n).fill(n ? 1 / n : 0);
    for (let it = 0; it < 200 && n; it++) {
      const next = new Float64Array(n);
      let dangling = 0;
      for (let v = 0; v < n; v++) {
        const d = off[v + 1] - off[v];
        if (!d) { dangling += p[v]; continue; }
        const f = (alpha * p[v]) / d;
        for (let q = off[v], e = off[v + 1]; q < e; q++) next[nb[q]] += f;
      }
      const base = (1 - alpha + alpha * dangling) / n;
      let diff = 0;
      for (let v = 0; v < n; v++) { next[v] += base; diff += Math.abs(next[v] - p[v]); }
      p = next;
      if (diff < 1e-12) break;
    }

    const degree = new Uint32Array(n);
    for (let v = 0; v < n; v++) {
      degree[v] = off[v + 1] - off[v];
      bc[v] /= 2;                        // each pair is counted from both ends
      if (!exact) {
        bc[v] *= n / k;
        const others = k - inSample[v];
        harm[v] = others ? (harm[v] * (n - 1)) / others : 0;
      }
    }
    return { degree, betweenness: bc, pagerank: p, closeness: harm, nodes: n, relationships: links, exact, samples: k };
  }

  root.WebCentrality = { EXACT_LIMIT, SAMPLES, compute };

  // As a worker: {n, src, dst} in, {progress} messages, then the result
  if (typeof WorkerGlobalScope !== "undefined" && root instanceof WorkerGlobalScope) {
    root.onmessage = (e) => {
      const { n, src, dst, token } = e.data;
      try {
        const r = compute(n, src, dst, (f) => root.postMessage({ token, progress: f }));
        root.postMessage({ token, result: r }, [r.degree.buffer, r.betweenness.buffer, r.pagerank.buffer, r.closeness.buffer]);
      } catch (err) {
        root.postMessage({ token, error: String(err && err.message || err) });
      }
    };
  }
})(typeof self !== "undefined" ? self : this);
