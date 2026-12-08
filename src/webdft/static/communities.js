/* Community detection for webdft (Analysis > Community detection), run in a Web
 * Worker on typed arrays (compressed adjacency), so it also works on cases with
 * hundreds of thousands of nodes:
 *   louvain   Blondel et al. 2008: local moving of nodes, then aggregation of
 *             the communities into nodes, repeated until nothing moves
 *   leiden    Traag, Waltman & van Eck 2019: local moving, refinement (greedy
 *             variant: a node joins the well-connected refined community with
 *             the largest gain), aggregation of the refined partition; the same
 *             algorithm as graph2web/static/communities.js
 * The graph is undirected; parallel relationships add weight 1 each, self loops
 * are ignored. Deterministic (fixed seed). Modularity = Newman, resolution 1.
 * Input: n, src, dst (Uint32Array, compact node indexes 0..n-1), algo, resolution.
 * Output: memb (Int32Array, community 0.. in order of first node), count, modularity.
 */
(function (root) {
  "use strict";

  const SEED = 20261202;
  const MAX_LEVELS = 50;

  function rng(seed) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function shuffled(n, rand) {
    const a = Int32Array.from({ length: n }, (_, i) => i);
    for (let i = n - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); const t = a[i]; a[i] = a[j]; a[j] = t; }
    return a;
  }

  // Weighted undirected simple graph as CSR: neighbors of v = nb[off[v] .. off[v + 1])
  // sorted, wt = summed weight of the parallel relationships, k = strength
  function undirected(n, src, dst) {
    const cnt = new Uint32Array(n + 1);
    for (let i = 0; i < src.length; i++) if (src[i] !== dst[i]) { cnt[src[i] + 1]++; cnt[dst[i] + 1]++; }
    for (let v = 0; v < n; v++) cnt[v + 1] += cnt[v];
    const fill = cnt.slice(0, n), raw = new Int32Array(cnt[n]);
    for (let i = 0; i < src.length; i++) {
      const a = src[i], b = dst[i];
      if (a === b) continue;
      raw[fill[a]++] = b;
      raw[fill[b]++] = a;
    }
    const off = new Uint32Array(n + 1), nb = new Int32Array(cnt[n]), wt = new Float64Array(cnt[n]), k = new Float64Array(n);
    let w = 0;
    for (let v = 0; v < n; v++) {
      const part = raw.subarray(cnt[v], cnt[v + 1]).sort();
      off[v] = w;
      for (let q = 0; q < part.length; q++) {
        if (q > 0 && part[q] === part[q - 1]) wt[w - 1] += 1;
        else { nb[w] = part[q]; wt[w] = 1; w++; }
      }
      k[v] = part.length;
    }
    off[n] = w;
    let m2 = 0;
    for (let v = 0; v < n; v++) m2 += k[v];
    return { n, off, nb: nb.subarray(0, w), wt: wt.subarray(0, w), k, m2 };
  }

  // Newman modularity (resolution 1)
  function modularity(G, memb) {
    if (!G.m2) return 0;
    let C = 0;
    for (const c of memb) if (c + 1 > C) C = c + 1;
    const inW = new Float64Array(C), tot = new Float64Array(C);
    for (let v = 0; v < G.n; v++) {
      const c = memb[v];
      tot[c] += G.k[v];
      for (let q = G.off[v]; q < G.off[v + 1]; q++) if (memb[G.nb[q]] === c) inW[c] += G.wt[q];
    }
    let Q = 0;
    for (let c = 0; c < C; c++) Q += inW[c] / G.m2 - (tot[c] / G.m2) ** 2;
    return Q;
  }

  function maxOf(a) { let m = -1; for (const x of a) if (x > m) m = x; return m; }

  // Renumber communities 0.. in order of first node
  function compact(memb) {
    const map = new Map();
    return Int32Array.from(memb, (c) => { if (!map.has(c)) map.set(c, map.size); return map.get(c); });
  }

  // Local moving (a level: n, off/nb/wt without self loops, k = strength with
  // self loops, m2 = total strength of the original graph)
  function moveNodes(L, comm, gamma, rand) {
    const { n, off, nb, wt, k, m2 } = L;
    const K = new Float64Array(n), size = new Int32Array(n);
    for (let v = 0; v < n; v++) { K[comm[v]] += k[v]; size[comm[v]]++; }
    const empty = [];
    for (let c = n - 1; c >= 0; c--) if (!size[c]) empty.push(c);
    const queue = new Int32Array(n), inQ = new Uint8Array(n);
    let head = 0, count = 0;
    for (const v of shuffled(n, rand)) { queue[(head + count++) % n] = v; inQ[v] = 1; }
    const wTo = new Float64Array(n), stamp = new Int32Array(n).fill(-1);
    let tick = 0;
    const touched = [];
    let moved = 0;
    while (count) {
      const v = queue[head]; head = (head + 1) % n; count--; inQ[v] = 0;
      const cv = comm[v];
      const tk = ++tick;
      touched.length = 0;
      for (let q = off[v]; q < off[v + 1]; q++) {
        const c = comm[nb[q]];
        if (stamp[c] !== tk) { stamp[c] = tk; wTo[c] = 0; touched.push(c); }
        wTo[c] += wt[q];
      }
      K[cv] -= k[v]; size[cv]--;
      let best = cv, bestGain = (stamp[cv] === tk ? wTo[cv] : 0) - (gamma * k[v] * K[cv]) / m2;
      for (const c of touched) {
        if (c === cv) continue;
        const gain = wTo[c] - (gamma * k[v] * K[c]) / m2;
        if (gain > bestGain + 1e-12) { bestGain = gain; best = c; }
      }
      if (bestGain < -1e-12 && size[cv] > 0) best = empty.pop();   // alone is better: an empty community
      if (best === undefined) best = cv;
      K[best] += k[v]; size[best]++;
      if (!size[cv]) empty.push(cv);
      if (best !== cv) {
        comm[v] = best;
        moved++;
        for (let q = off[v]; q < off[v + 1]; q++) {
          const u = nb[q];
          if (!inQ[u] && comm[u] !== best) { queue[(head + count++) % n] = u; inQ[u] = 1; }
        }
      }
    }
    return moved;
  }

  function refine(L, comm, gamma, rand) {
    const { n, off, nb, wt, k, m2 } = L;
    const Kc = new Float64Array(n);
    for (let v = 0; v < n; v++) Kc[comm[v]] += k[v];
    const ref = Int32Array.from({ length: n }, (_, i) => i);
    const Kr = Float64Array.from(k), rsize = new Int32Array(n).fill(1);
    const ext = new Float64Array(n);
    for (let v = 0; v < n; v++) for (let q = off[v]; q < off[v + 1]; q++) if (comm[nb[q]] === comm[v]) ext[v] += wt[q];
    const wTo = new Float64Array(n), stamp = new Int32Array(n).fill(-1);
    let tick = 0;
    const touched = [];
    for (const v of shuffled(n, rand)) {
      const c = comm[v];
      const tk = ++tick;
      if (rsize[ref[v]] !== 1) continue;
      if (ext[v] < (gamma * k[v] * (Kc[c] - k[v])) / m2) continue;
      touched.length = 0;
      for (let q = off[v]; q < off[v + 1]; q++) {
        const u = nb[q];
        if (comm[u] !== c) continue;
        const r = ref[u];
        if (stamp[r] !== tk) { stamp[r] = tk; wTo[r] = 0; touched.push(r); }
        wTo[r] += wt[q];
      }
      const own = ref[v];
      let best = own, bestGain = 0;
      for (const r of touched) {
        if (r === own) continue;
        if (ext[r] < (gamma * Kr[r] * (Kc[c] - Kr[r])) / m2) continue;
        const gain = wTo[r] - (gamma * k[v] * Kr[r]) / m2;
        if (gain > bestGain + 1e-12) { bestGain = gain; best = r; }
      }
      if (best !== own) {
        ext[best] = ext[best] + ext[own] - 2 * wTo[best];
        Kr[best] += k[v]; rsize[best]++;
        Kr[own] = 0; rsize[own] = 0;
        ref[v] = best;
      }
    }
    return ref;
  }

  // One node per community of `part`
  function aggregate(L, part) {
    const r = compact(part);
    const R = maxOf(r) + 1;
    const start = new Uint32Array(R + 1);
    for (let v = 0; v < L.n; v++) start[r[v] + 1]++;
    for (let a = 0; a < R; a++) start[a + 1] += start[a];
    const fill = start.slice(0, R), members = new Int32Array(L.n);
    for (let v = 0; v < L.n; v++) members[fill[r[v]]++] = v;
    const k = new Float64Array(R), off = new Uint32Array(R + 1);
    const nb = new Int32Array(L.nb.length), wt = new Float64Array(L.nb.length);
    const acc = new Float64Array(R), stamp = new Int32Array(R).fill(-1), touched = [];
    let w = 0;
    for (let a = 0; a < R; a++) {
      off[a] = w;
      touched.length = 0;
      for (let p = start[a]; p < start[a + 1]; p++) {
        const v = members[p];
        k[a] += L.k[v];
        for (let q = L.off[v]; q < L.off[v + 1]; q++) {
          const b = r[L.nb[q]];
          if (b === a) continue;
          if (stamp[b] !== a) { stamp[b] = a; acc[b] = 0; touched.push(b); }
          acc[b] += L.wt[q];
        }
      }
      touched.sort((x, y) => x - y);
      for (const b of touched) { nb[w] = b; wt[w] = acc[b]; w++; }
    }
    off[R] = w;
    return { level: { n: R, off, nb: nb.subarray(0, w), wt: wt.subarray(0, w), k, m2: L.m2 }, map: r };
  }

  function leiden(G, gamma, progress) {
    const rand = rng(SEED);
    let L = { ...G, m2: G.m2 || 1 };
    let comm = Int32Array.from({ length: L.n }, (_, i) => i);
    let memberOf = Int32Array.from({ length: G.n }, (_, i) => i);
    for (let it = 0; it < MAX_LEVELS; it++) {
      moveNodes(L, comm, gamma, rand);
      comm = compact(comm);
      if (maxOf(comm) + 1 === L.n) break;
      const ref = refine(L, comm, gamma, rand);
      const { level, map } = aggregate(L, ref);
      if (level.n === L.n) break;
      const next = new Int32Array(level.n);
      for (let v = 0; v < L.n; v++) next[map[v]] = comm[v];
      memberOf = Int32Array.from(memberOf, (x) => map[x]);
      L = level;
      comm = next;
      if (progress) progress(it + 1, L.n);
    }
    return compact(Int32Array.from(memberOf, (x) => comm[x]));
  }

  function louvain(G, gamma, progress) {
    const rand = rng(SEED);
    let L = { ...G, m2: G.m2 || 1 };
    let memberOf = Int32Array.from({ length: G.n }, (_, i) => i);
    for (let it = 0; it < MAX_LEVELS; it++) {
      let comm = Int32Array.from({ length: L.n }, (_, i) => i);
      const moved = moveNodes(L, comm, gamma, rand);
      comm = compact(comm);
      if (!moved || maxOf(comm) + 1 === L.n) { memberOf = Int32Array.from(memberOf, (x) => comm[x]); break; }
      const { level, map } = aggregate(L, comm);
      memberOf = Int32Array.from(memberOf, (x) => map[x]);
      L = level;
      if (progress) progress(it + 1, L.n);
    }
    return compact(memberOf);
  }

  function compute(algo, n, src, dst, opts = {}, progress = null) {
    const G = undirected(n, src, dst);
    const gamma = opts.resolution || 1;
    let memb;
    if (!n) memb = new Int32Array(0);
    else if (algo === "leiden") memb = leiden(G, gamma, progress);
    else if (algo === "louvain") memb = louvain(G, gamma, progress);
    else throw new Error(`Unknown community algorithm: ${algo}`);
    return { memb, count: maxOf(memb) + 1, modularity: modularity(G, memb), nodes: n, relationships: G.nb.length / 2 };
  }

  root.WebCommunities = { compute, undirected, modularity };

  if (typeof WorkerGlobalScope !== "undefined" && root instanceof WorkerGlobalScope) {
    root.onmessage = (e) => {
      const { n, src, dst, algo, resolution, token } = e.data;
      try {
        const r = compute(algo, n, src, dst, { resolution }, (level, size) => root.postMessage({ token, level, size }));
        root.postMessage({ token, result: r }, [r.memb.buffer]);
      } catch (err) {
        root.postMessage({ token, error: String((err && err.message) || err) });
      }
    };
  }
})(typeof self !== "undefined" ? self : this);
