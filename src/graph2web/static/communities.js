/* Community detection for graph2web (the "Community" color mode).
 *   louvain     Blondel et al. 2008, graphology-library implementation, seeded
 *   leiden      Traag, Waltman & van Eck 2019: local moving, refinement (greedy
 *               variant: a node joins the well-connected refined community with the
 *               largest gain), aggregation of the refined partition
 *   labelprop   Raghavan, Albert & Kumara 2007, asynchronous, seeded tie breaks
 *   infomap     Rosvall & Bergstrom 2008, two-level map equation on the directed
 *               graph (PageRank flow, teleportation 0.15, unrecorded), Louvain-style
 *               optimization with aggregation and fine tuning, 1-5 trials
 *   spectral    Ng, Jordan & Weiss 2002: top eigenvectors of the normalized adjacency,
 *               rows normalized, k-means++; k = given, or by the largest eigengap
 * All but Infomap use the undirected graph (parallel relationships add weight 1 each,
 * self loops ignored). Deterministic: every random choice uses a fixed seed.
 * Pure functions on a graphology graph, no DOM. compute() returns
 * {membership: Map id -> community number, count, modularity, detail}.
 */
(function (root) {
  "use strict";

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

  function shuffled(n, rand) {
    const a = Int32Array.from({ length: n }, (_, i) => i);
    for (let i = n - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); const t = a[i]; a[i] = a[j]; a[j] = t; }
    return a;
  }

  const cmpId = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

  // Undirected weighted simple graph: nbr[i] / wt[i] (sorted by neighbor), strength k
  function undirected(g) {
    const ids = g.nodes().sort(cmpId);
    const index = new Map(ids.map((id, i) => [id, i]));
    const maps = ids.map(() => new Map());
    g.forEachEdge((_, __, s, t) => {
      const i = index.get(s), j = index.get(t);
      if (i === undefined || j === undefined || i === j) return;
      maps[i].set(j, (maps[i].get(j) || 0) + 1);
      maps[j].set(i, (maps[j].get(i) || 0) + 1);
    });
    const nbr = [], wt = [];
    const k = new Float64Array(ids.length);
    maps.forEach((m, i) => {
      const keys = [...m.keys()].sort((a, b) => a - b);
      nbr.push(Int32Array.from(keys));
      wt.push(Float64Array.from(keys, (j) => m.get(j)));
      for (const w of wt[i]) k[i] += w;
    });
    let m2 = 0;
    for (const v of k) m2 += v;
    return { ids, index, n: ids.length, nbr, wt, k, m2 };
  }

  // Newman modularity (resolution 1) of a membership on the undirected graph
  function modularity(G, memb) {
    if (!G.m2) return 0;
    const inW = new Map(), tot = new Map();
    for (let i = 0; i < G.n; i++) {
      const c = memb[i];
      tot.set(c, (tot.get(c) || 0) + G.k[i]);
      const nb = G.nbr[i], w = G.wt[i];
      for (let e = 0; e < nb.length; e++) if (memb[nb[e]] === c) inW.set(c, (inW.get(c) || 0) + w[e]);
    }
    let q = 0;
    tot.forEach((t, c) => { q += (inW.get(c) || 0) / G.m2 - (t / G.m2) ** 2; });
    return q;
  }

  function maxOf(a) { let m = -1; for (const x of a) if (x > m) m = x; return m; }

  // Renumber communities 0.. in order of first node
  function compact(memb) {
    const map = new Map();
    return Int32Array.from(memb, (c) => { if (!map.has(c)) map.set(c, map.size); return map.get(c); });
  }

  // ---------------------------------------------------------------------------
  // Louvain (graphology-library)
  // ---------------------------------------------------------------------------
  function louvain(G, opts) {
    const h = new root.graphology.UndirectedGraph();
    G.ids.forEach((id) => h.addNode(id));
    for (let i = 0; i < G.n; i++) {
      G.nbr[i].forEach((j, e) => { if (j > i) h.addEdge(G.ids[i], G.ids[j], { weight: G.wt[i][e] }); });
    }
    const map = root.graphologyLibrary.communitiesLouvain(h, {
      resolution: opts.resolution, rng: rng(SEED), getEdgeWeight: "weight",
    });
    return { memb: compact(Int32Array.from(G.ids, (id) => map[id])) };
  }

  // ---------------------------------------------------------------------------
  // Leiden
  // ---------------------------------------------------------------------------
  // A level graph: n nodes, nbr/wt without self loops, k = strength (self loops
  // included), m2 = total strength of the original graph.
  function moveNodes(L, comm, gamma, rand) {
    const { n, nbr, wt, k, m2 } = L;
    const K = new Float64Array(n), size = new Int32Array(n);
    for (let v = 0; v < n; v++) { K[comm[v]] += k[v]; size[comm[v]]++; }
    const empty = [];
    for (let c = n - 1; c >= 0; c--) if (!size[c]) empty.push(c);
    const queue = new Int32Array(n), inQ = new Uint8Array(n);
    let head = 0, count = 0;
    for (const v of shuffled(n, rand)) { queue[(head + count++) % n] = v; inQ[v] = 1; }
    const wTo = new Float64Array(n), stamp = new Int32Array(n).fill(-1);
    let tick = 0;   // visit counter: marks what one visit has touched
    const touched = [];
    let moved = 0;
    while (count) {
      const v = queue[head]; head = (head + 1) % n; count--; inQ[v] = 0;
      const cv = comm[v];
      const tk = ++tick;
      touched.length = 0;
      for (let e = 0; e < nbr[v].length; e++) {
        const c = comm[nbr[v][e]];
        if (stamp[c] !== tk) { stamp[c] = tk; wTo[c] = 0; touched.push(c); }
        wTo[c] += wt[v][e];
      }
      K[cv] -= k[v]; size[cv]--;
      let best = cv, bestGain = (stamp[cv] === tk ? wTo[cv] : 0) - (gamma * k[v] * K[cv]) / m2;
      for (const c of touched) {
        if (c === cv) continue;
        const gain = wTo[c] - (gamma * k[v] * K[c]) / m2;
        if (gain > bestGain + 1e-12) { bestGain = gain; best = c; }
      }
      if (bestGain < -1e-12 && size[cv] > 0) {   // alone is better: an empty community
        best = empty.pop();
      }
      if (best === undefined) best = cv;
      K[best] += k[v]; size[best]++;
      if (!size[cv]) empty.push(cv);
      if (best !== cv) {
        comm[v] = best;
        moved++;
        for (const u of nbr[v]) {
          if (!inQ[u] && comm[u] !== best) { queue[(head + count++) % n] = u; inQ[u] = 1; }
        }
      }
    }
    return moved;
  }

  function refine(L, comm, gamma, rand) {
    const { n, nbr, wt, k, m2 } = L;
    const Kc = new Float64Array(n);
    for (let v = 0; v < n; v++) Kc[comm[v]] += k[v];
    const ref = Int32Array.from({ length: n }, (_, i) => i);
    const Kr = Float64Array.from(k), rsize = new Int32Array(n).fill(1);
    const ext = new Float64Array(n);   // weight from a refined community to the rest of its community
    for (let v = 0; v < n; v++) for (let e = 0; e < nbr[v].length; e++) if (comm[nbr[v][e]] === comm[v]) ext[v] += wt[v][e];
    const wTo = new Float64Array(n), stamp = new Int32Array(n).fill(-1);
    let tick = 0;   // visit counter: marks what one visit has touched
    const touched = [];
    for (const v of shuffled(n, rand)) {
      const c = comm[v];
      const tk = ++tick;
      if (rsize[ref[v]] !== 1) continue;                               // only singletons move
      if (ext[v] < (gamma * k[v] * (Kc[c] - k[v])) / m2) continue;     // v well connected to c
      touched.length = 0;
      for (let e = 0; e < nbr[v].length; e++) {
        const u = nbr[v][e];
        if (comm[u] !== c) continue;
        const r = ref[u];
        if (stamp[r] !== tk) { stamp[r] = tk; wTo[r] = 0; touched.push(r); }
        wTo[r] += wt[v][e];
      }
      const own = ref[v];
      let best = own, bestGain = 0;
      for (const r of touched) {
        if (r === own) continue;
        if (ext[r] < (gamma * Kr[r] * (Kc[c] - Kr[r])) / m2) continue; // r well connected to c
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

  function aggregate(L, part) {
    const r = compact(part);
    let R = 0;
    for (const x of r) R = Math.max(R, x + 1);
    const k = new Float64Array(R), maps = Array.from({ length: R }, () => new Map());
    for (let v = 0; v < L.n; v++) {
      const a = r[v];
      k[a] += L.k[v];
      for (let e = 0; e < L.nbr[v].length; e++) {
        const b = r[L.nbr[v][e]];
        if (a !== b) maps[a].set(b, (maps[a].get(b) || 0) + L.wt[v][e]);
      }
    }
    const nbr = maps.map((m) => Int32Array.from([...m.keys()].sort((x, y) => x - y)));
    const wt = maps.map((m, a) => Float64Array.from(nbr[a], (b) => m.get(b)));
    return { level: { n: R, nbr, wt, k, m2: L.m2 }, map: r };
  }

  function leiden(G, opts) {
    const rand = rng(SEED);
    const gamma = opts.resolution;
    let L = { n: G.n, nbr: G.nbr, wt: G.wt, k: G.k, m2: G.m2 || 1 };
    let comm = Int32Array.from({ length: L.n }, (_, i) => i);
    let memberOf = Int32Array.from({ length: G.n }, (_, i) => i);
    for (let it = 0; it < 50; it++) {
      moveNodes(L, comm, gamma, rand);
      comm = compact(comm);
      const C = maxOf(comm) + 1;
      if (C === L.n) break;                       // every community is one node: done
      const ref = refine(L, comm, gamma, rand);
      const { level, map } = aggregate(L, ref);
      if (level.n === L.n) break;                 // nothing to aggregate
      const next = new Int32Array(level.n);
      for (let v = 0; v < L.n; v++) next[map[v]] = comm[v];
      memberOf = Int32Array.from(memberOf, (x) => map[x]);
      L = level;
      comm = next;
    }
    return { memb: compact(Int32Array.from(memberOf, (x) => comm[x])) };
  }

  // ---------------------------------------------------------------------------
  // Label propagation
  // ---------------------------------------------------------------------------
  function labelprop(G) {
    const rand = rng(SEED);
    const label = Int32Array.from({ length: G.n }, (_, i) => i);
    const wTo = new Float64Array(G.n), stamp = new Int32Array(G.n).fill(-1);
    let tick = 0;
    const touched = [];
    let passes = 0;
    for (; passes < 30; passes++) {
      let changed = 0;
      for (const v of shuffled(G.n, rand)) {
        if (!G.nbr[v].length) continue;
        const tk = ++tick;
        touched.length = 0;
        for (let e = 0; e < G.nbr[v].length; e++) {
          const l = label[G.nbr[v][e]];
          if (stamp[l] !== tk) { stamp[l] = tk; wTo[l] = 0; touched.push(l); }
          wTo[l] += G.wt[v][e];
        }
        let max = -1;
        for (const l of touched) max = Math.max(max, wTo[l]);
        const ties = touched.filter((l) => wTo[l] >= max - 1e-12).sort((a, b) => a - b);
        if (ties.includes(label[v])) continue;   // keep the current label when it is among the best
        label[v] = ties[Math.floor(rand() * ties.length)];
        changed++;
      }
      if (!changed) break;
    }
    return { memb: compact(label), detail: passes === 30 ? "stopped after 30 passes (labels still changing)" : `${passes + 1} passes` };
  }

  // ---------------------------------------------------------------------------
  // Infomap (two-level, directed)
  // ---------------------------------------------------------------------------
  const plogp = (x) => (x > 0 ? x * Math.log2(x) : 0);

  function infomap(g, G) {
    const n = G.n;
    const outMaps = Array.from({ length: n }, () => new Map());
    g.forEachEdge((_, __, s, t) => {
      const i = G.index.get(s), j = G.index.get(t);
      if (i === undefined || j === undefined || i === j) return;
      outMaps[i].set(j, (outMaps[i].get(j) || 0) + 1);
    });
    const outW = Float64Array.from(outMaps, (m) => { let s = 0; m.forEach((w) => { s += w; }); return s; });
    // PageRank visit rates, teleportation 0.15 to every node
    const alpha = 0.85;
    let p = new Float64Array(n).fill(1 / n);
    for (let it = 0; it < 200; it++) {
      const next = new Float64Array(n);
      let dangling = 0;
      for (let i = 0; i < n; i++) {
        if (!outW[i]) { dangling += p[i]; continue; }
        const f = (alpha * p[i]) / outW[i];
        outMaps[i].forEach((w, j) => { next[j] += f * w; });
      }
      const tele = (1 - alpha + alpha * dangling) / n;
      let diff = 0;
      for (let j = 0; j < n; j++) { next[j] += tele; diff += Math.abs(next[j] - p[j]); }
      p = next;
      if (diff < 1e-12) break;
    }
    // Link flows (teleportation not recorded)
    let level = {
      n,
      flow: p,
      out: outMaps.map((m, i) => [...m.entries()].map(([j, w]) => [j, (alpha * p[i] * w) / outW[i]])),
    };
    let nodeTerm = 0;
    for (const x of p) nodeTerm += plogp(x);
    let rand = rng(SEED);
    const base0 = level;

    // Module flows (flow, exit, enter, size) of a membership on a level
    const moduleFlows = (lv, mod, count) => {
      const M = Array.from({ length: count }, () => ({ flow: 0, exit: 0, enter: 0, size: 0 }));
      for (let v = 0; v < lv.n; v++) {
        const m = M[mod[v]];
        m.flow += lv.flow[v]; m.size++;
        for (const [u, f] of lv.out[v]) if (mod[u] !== mod[v]) { m.exit += f; M[mod[u]].enter += f; }
      }
      return M;
    };
    const codelength = (mods) => {
      let enterSum = 0, a = 0, b = 0, c = 0;
      for (const m of mods) { if (!m || !m.size) continue; enterSum += m.enter; a += plogp(m.enter); b += plogp(m.exit); c += plogp(m.exit + m.flow); }
      return plogp(enterSum) - a - b + c - nodeTerm;
    };

    // Move the nodes of one level between modules (start: init) while the
    // codelength drops; returns the number of moves
    const optimize = (lv, mod) => {
      const N = lv.n;
      const inn = Array.from({ length: N }, () => []);
      const outF = new Float64Array(N), inF = new Float64Array(N);
      lv.out.forEach((links, i) => links.forEach(([j, f]) => { inn[j].push([i, f]); outF[i] += f; inF[j] += f; }));
      const M = moduleFlows(lv, mod, N);
      let enterSum = 0, sA = 0, sB = 0, sC = 0;
      for (const m of M) { if (!m.size) continue; enterSum += m.enter; sA += plogp(m.enter); sB += plogp(m.exit); sC += plogp(m.exit + m.flow); }
      const emptyMods = [];
      for (let c = N - 1; c >= 0; c--) if (!M[c].size) emptyMods.push(c);
      const level = lv;
      const outTo = new Float64Array(N), inFrom = new Float64Array(N), stamp = new Int32Array(N).fill(-1);
      let tick = 0;
      const touched = [];
      let movedTotal = 0;
      for (let pass = 0; pass < 50; pass++) {
        let moved = 0;
        for (const v of shuffled(N, rand)) {
          const o = mod[v];
          const tk = ++tick;
          touched.length = 0;
          const touch = (c) => { if (stamp[c] !== tk) { stamp[c] = tk; outTo[c] = 0; inFrom[c] = 0; touched.push(c); } };
          for (const [u, f] of level.out[v]) { const c = mod[u]; touch(c); outTo[c] += f; }
          for (const [u, f] of inn[v]) { const c = mod[u]; touch(c); inFrom[c] += f; }
          const oOut = stamp[o] === tk ? outTo[o] : 0, oIn = stamp[o] === tk ? inFrom[o] : 0;
          const mo = M[o];
          const oExit = mo.exit - outF[v] + oOut + oIn, oEnter = mo.enter - inF[v] + oOut + oIn, oFlow = mo.flow - level.flow[v];
          const base = { a: sA - plogp(mo.enter) + plogp(oEnter), b: sB - plogp(mo.exit) + plogp(oExit), c: sC - plogp(mo.exit + mo.flow) + plogp(oExit + oFlow), e: enterSum - mo.enter + oEnter };
          const current = plogp(enterSum) - sA - sB + sC;
          let best = -1, bestL = current - 1e-10;
          const cands = touched.filter((c) => c !== o);
          if (mo.size > 1) cands.push(-2);   // an empty module
          for (const c of cands) {
            const mn = c === -2 ? { flow: 0, exit: 0, enter: 0 } : M[c];
            const nOut = c === -2 ? 0 : outTo[c], nIn = c === -2 ? 0 : inFrom[c];
            const nExit = mn.exit + outF[v] - nOut - nIn, nEnter = mn.enter + inF[v] - nOut - nIn, nFlow = mn.flow + level.flow[v];
            const e = base.e - mn.enter + nEnter;
            const a = base.a - plogp(mn.enter) + plogp(nEnter);
            const b = base.b - plogp(mn.exit) + plogp(nExit);
            const cc = base.c - plogp(mn.exit + mn.flow) + plogp(nExit + nFlow);
            const Lnew = plogp(e) - a - b + cc;
            if (Lnew < bestL) { bestL = Lnew; best = c; }
          }
          if (best === -1) continue;
          let target = best;
          if (best === -2) target = emptyMods.length ? emptyMods.pop() : (M.push(null), M.length - 1);
          if (!M[target]) M[target] = { flow: 0, exit: 0, enter: 0, size: 0 };
          const mn = M[target];
          const nOut = best === -2 ? 0 : outTo[target], nIn = best === -2 ? 0 : inFrom[target];
          // apply
          enterSum -= mo.enter + mn.enter; sA -= plogp(mo.enter) + plogp(mn.enter); sB -= plogp(mo.exit) + plogp(mn.exit);
          sC -= plogp(mo.exit + mo.flow) + plogp(mn.exit + mn.flow);
          mo.exit = oExit; mo.enter = oEnter; mo.flow = oFlow; mo.size--;
          mn.exit += outF[v] - nOut - nIn; mn.enter += inF[v] - nOut - nIn; mn.flow += level.flow[v]; mn.size++;
          enterSum += mo.enter + mn.enter; sA += plogp(mo.enter) + plogp(mn.enter); sB += plogp(mo.exit) + plogp(mn.exit);
          sC += plogp(mo.exit + mo.flow) + plogp(mn.exit + mn.flow);
          if (!mo.size) { mo.exit = mo.enter = mo.flow = 0; emptyMods.push(o); }
          mod[v] = target;
          moved++;
        }
        movedTotal += moved;
        if (!moved) break;
      }
      return movedTotal;
    };

    // Merge each module of a level into one node of the next level
    const aggregateFlow = (lv, mod) => {
      const r = compact(mod);
      const R = maxOf(r) + 1;
      const flow = new Float64Array(R);
      const maps = Array.from({ length: R }, () => new Map());
      for (let v = 0; v < lv.n; v++) {
        flow[r[v]] += lv.flow[v];
        for (const [u, f] of lv.out[v]) if (r[u] !== r[v]) maps[r[v]].set(r[u], (maps[r[v]].get(r[u]) || 0) + f);
      }
      return { r, level: { n: R, flow, out: maps.map((m) => [...m.entries()].sort((x, y) => x[0] - y[0])) } };
    };

    // Coarse tuning: optimize, aggregate, repeat on the modules until nothing moves.
    // Fine tuning: start again from the nodes with the modules found so far, so single
    // nodes can still change module and leftover small modules merge; repeat while the
    // codelength drops. Several trials (different node orders, seeds SEED + t; fewer on
    // large graphs) and the shortest codelength wins, as Infomap itself does.
    const singletons = Int32Array.from({ length: n }, (_, i) => i);
    let links = 0;
    for (const l of base0.out) links += l.length;
    const trials = Math.max(1, Math.min(5, Math.floor(1e5 / (n + links))));
    let memb = singletons;
    let bestL = codelength(moduleFlows(base0, singletons, n));
    for (let trial = 0; trial < trials; trial++) {
      rand = rng(SEED + trial);
      let tMemb = singletons, tL = codelength(moduleFlows(base0, singletons, n));
      for (let round = 0; round < 10; round++) {
        let lv = base0;
        let mod = Int32Array.from(tMemb);
        let memberOf = Int32Array.from({ length: n }, (_, i) => i);
        for (let depth = 0; depth < 30; depth++) {
          const moved = optimize(lv, mod);
          if (!moved && depth > 0) break;
          const { r, level: next } = aggregateFlow(lv, mod);
          memberOf = Int32Array.from(memberOf, (x) => r[x]);
          if (next.n === lv.n || next.n === 1) break;
          lv = next;
          mod = Int32Array.from({ length: next.n }, (_, i) => i);
        }
        const cand = compact(memberOf);
        const L = codelength(moduleFlows(base0, cand, maxOf(cand) + 1));
        if (L >= tL - 1e-10) break;
        tL = L;
        tMemb = cand;
      }
      if (tL < bestL - 1e-10) { bestL = tL; memb = tMemb; }
    }
    // All nodes in one module codes a walk as well as this partition: keep one module
    const L1 = -nodeTerm;
    if (bestL >= L1) return { memb: new Int32Array(n), detail: `codelength ${L1.toFixed(3)} bits (one module)` };
    return { memb: compact(memb), detail: `codelength ${bestL.toFixed(3)} bits (one module: ${L1.toFixed(3)})` };
  }

  // ---------------------------------------------------------------------------
  // Spectral clustering
  // ---------------------------------------------------------------------------
  function orthonormalize(V) {
    for (let a = 0; a < V.length; a++) {
      const v = V[a];
      for (let b = 0; b < a; b++) {
        const u = V[b];
        let dot = 0;
        for (let i = 0; i < v.length; i++) dot += v[i] * u[i];
        for (let i = 0; i < v.length; i++) v[i] -= dot * u[i];
      }
      let norm = 0;
      for (let i = 0; i < v.length; i++) norm += v[i] * v[i];
      norm = Math.sqrt(norm) || 1;
      for (let i = 0; i < v.length; i++) v[i] /= norm;
    }
  }

  // Eigen-decomposition of a small symmetric matrix (cyclic Jacobi). Returns
  // {values, vectors (columns)} sorted by value, largest first.
  function jacobi(A, p) {
    const a = A.map((r) => r.slice());
    const V = Array.from({ length: p }, (_, i) => Array.from({ length: p }, (_, j) => (i === j ? 1 : 0)));
    for (let sweep = 0; sweep < 100; sweep++) {
      let off = 0;
      for (let i = 0; i < p; i++) for (let j = i + 1; j < p; j++) off += a[i][j] * a[i][j];
      if (off < 1e-22) break;
      for (let i = 0; i < p; i++) for (let j = i + 1; j < p; j++) {
        if (Math.abs(a[i][j]) < 1e-300) continue;
        const theta = (a[j][j] - a[i][i]) / (2 * a[i][j]);
        const tt = Math.sign(theta || 1) / (Math.abs(theta) + Math.sqrt(theta * theta + 1));
        const c = 1 / Math.sqrt(tt * tt + 1), s = tt * c;
        for (let k = 0; k < p; k++) {
          const aki = a[k][i], akj = a[k][j];
          a[k][i] = c * aki - s * akj; a[k][j] = s * aki + c * akj;
        }
        for (let k = 0; k < p; k++) {
          const aik = a[i][k], ajk = a[j][k];
          a[i][k] = c * aik - s * ajk; a[j][k] = s * aik + c * ajk;
        }
        for (let k = 0; k < p; k++) {
          const vki = V[k][i], vkj = V[k][j];
          V[k][i] = c * vki - s * vkj; V[k][j] = s * vki + c * vkj;
        }
      }
    }
    const order = Array.from({ length: p }, (_, i) => i).sort((x, y) => a[y][y] - a[x][x]);
    return { values: order.map((i) => a[i][i]), vectors: order.map((i) => V.map((row) => row[i])) };
  }

  function kmeans(X, n, dim, k, rand) {
    let best = null, bestInertia = Infinity;
    for (let trial = 0; trial < 5; trial++) {
      // k-means++ start
      const C = new Float64Array(k * dim);
      const d2 = new Float64Array(n).fill(Infinity);
      let pick = Math.floor(rand() * n);
      for (let c = 0; c < k; c++) {
        for (let j = 0; j < dim; j++) C[c * dim + j] = X[pick * dim + j];
        let sum = 0;
        for (let i = 0; i < n; i++) {
          let s = 0;
          for (let j = 0; j < dim; j++) { const x = X[i * dim + j] - C[c * dim + j]; s += x * x; }
          if (s < d2[i]) d2[i] = s;
          sum += d2[i];
        }
        let r = rand() * sum;
        pick = n - 1;
        for (let i = 0; i < n; i++) { r -= d2[i]; if (r <= 0) { pick = i; break; } }
      }
      const assign = new Int32Array(n);
      let inertia = 0;
      for (let it = 0; it < 100; it++) {
        let changed = 0;
        inertia = 0;
        for (let i = 0; i < n; i++) {
          let bc = 0, bs = Infinity;
          for (let c = 0; c < k; c++) {
            let s = 0;
            for (let j = 0; j < dim; j++) { const x = X[i * dim + j] - C[c * dim + j]; s += x * x; }
            if (s < bs) { bs = s; bc = c; }
          }
          if (assign[i] !== bc || it === 0) { if (assign[i] !== bc) changed++; assign[i] = bc; }
          inertia += bs;
        }
        const cnt = new Int32Array(k);
        C.fill(0);
        for (let i = 0; i < n; i++) { cnt[assign[i]]++; for (let j = 0; j < dim; j++) C[assign[i] * dim + j] += X[i * dim + j]; }
        for (let c = 0; c < k; c++) if (cnt[c]) for (let j = 0; j < dim; j++) C[c * dim + j] /= cnt[c];
        if (!changed && it > 0) break;
      }
      if (inertia < bestInertia) { bestInertia = inertia; best = assign; }
    }
    return best;
  }

  // Connected components (lists of node indexes), largest first
  function components(G) {
    const seen = new Uint8Array(G.n), comps = [];
    for (let s = 0; s < G.n; s++) {
      if (seen[s]) continue;
      const comp = [s];
      seen[s] = 1;
      for (let h = 0; h < comp.length; h++) for (const u of G.nbr[comp[h]]) if (!seen[u]) { seen[u] = 1; comp.push(u); }
      comps.push(comp);
    }
    return comps.sort((a, b) => b.length - a.length || a[0] - b[0]);
  }

  // A component splits into at least one cluster, so tiny components (under 3
  // nodes) are communities of their own and k is searched from the number of the
  // remaining components c (with c > 12 components, each one is a community).
  function spectral(G, opts) {
    const memb = new Int32Array(G.n).fill(-1);
    const comps = components(G);
    const big = comps.filter((c) => c.length >= 3);
    let next = 0;
    for (const c of comps) if (c.length < 3) { for (const v of c) memb[v] = next; next++; }
    const kMax = 12;
    const cc = big.length;
    if (cc > kMax || cc === 0) {
      big.forEach((c) => { for (const v of c) memb[v] = next; next++; });
      return { memb: compact(memb), detail: `${cc} components (one community each)` };
    }
    const active = big.flat().sort((a, b) => a - b);
    const m = active.length;
    let k = opts.k === "auto" ? null : Math.max(Number(opts.k), cc);
    let detail = "";
    {
      const local = new Map(active.map((v, i) => [v, i]));
      const nbr = active.map((v) => Int32Array.from(G.nbr[v], (u) => local.get(u)));
      const wt = active.map((v) => G.wt[v]);
      const isq = Float64Array.from(active, (v) => 1 / Math.sqrt(G.k[v]));
      const p = Math.min(m, k === null ? kMax + 1 : Math.max(k, 2));
      const rand = rng(SEED);
      let V = Array.from({ length: p }, () => Float64Array.from({ length: m }, () => rand() - 0.5));
      orthonormalize(V);
      let nnz = 0;
      for (const a of nbr) nnz += a.length;
      const apply = (v) => {   // lazy normalized adjacency (I + D^-1/2 A D^-1/2) / 2
        const w = new Float64Array(m);
        for (let i = 0; i < m; i++) {
          let s = 0;
          const nb = nbr[i], ww = wt[i];
          for (let e = 0; e < nb.length; e++) s += ww[e] * v[nb[e]] * isq[nb[e]];
          w[i] = 0.5 * (v[i] + s * isq[i]);
        }
        return w;
      };
      const iters = Math.max(30, Math.min(300, Math.floor(4e8 / (p * (nnz + m) + (p * p * m) / 3))));
      for (let it = 0; it < iters; it++) {
        V = V.map(apply);
        if (it % 3 === 2 || it === iters - 1) orthonormalize(V);
      }
      // Rayleigh-Ritz: eigenpairs inside the subspace
      const MV = V.map(apply);
      const H = Array.from({ length: p }, (_, a) => Array.from({ length: p }, (_, b) => {
        let s = 0;
        for (let i = 0; i < m; i++) s += V[a][i] * MV[b][i];
        return s;
      }));
      for (let a = 0; a < p; a++) for (let b = a + 1; b < p; b++) { const s = (H[a][b] + H[b][a]) / 2; H[a][b] = H[b][a] = s; }
      const { values, vectors } = jacobi(H, p);
      if (k === null) {   // largest eigengap among k = max(2, c)..12
        let gap = -Infinity;
        k = Math.max(2, cc);
        for (let c = Math.max(2, cc); c <= Math.min(kMax, p - 1); c++) {
          const gp = values[c - 1] - values[c];
          if (gp > gap + 1e-12) { gap = gp; k = c; }
        }
        detail = `k = ${k} by eigengap`;
      } else detail = `k = ${k}`;
      k = Math.min(k, m);
      // U = first k Ritz vectors, rows normalized
      const X = new Float64Array(m * k);
      for (let c = 0; c < k; c++) {
        const coef = vectors[c];
        for (let b = 0; b < p; b++) {
          const f = coef[b];
          if (!f) continue;
          const vb = V[b];
          for (let i = 0; i < m; i++) X[i * k + c] += f * vb[i];
        }
      }
      for (let i = 0; i < m; i++) {
        let s = 0;
        for (let c = 0; c < k; c++) s += X[i * k + c] ** 2;
        s = Math.sqrt(s) || 1;
        for (let c = 0; c < k; c++) X[i * k + c] /= s;
      }
      const assign = kmeans(X, m, k, k, rand);
      active.forEach((v, i) => { memb[v] = next + assign[i]; });
    }
    return { memb: compact(memb), detail };
  }

  // ---------------------------------------------------------------------------
  const ALGOS = { louvain, leiden, labelprop, spectral };

  root.GraphCommunities = {
    compute(algo, g, opts = {}) {
      const G = undirected(g);
      const o = { resolution: 1, k: "auto", ...opts };
      let res;
      if (G.n === 0) res = { memb: new Int32Array(0) };
      else if (algo === "infomap") res = infomap(g, G);
      else if (ALGOS[algo]) res = ALGOS[algo](G, o);
      else throw new Error(`Unknown community algorithm: ${algo}`);
      const membership = new Map(G.ids.map((id, i) => [id, res.memb[i]]));
      let count = 0;
      for (const c of res.memb) count = Math.max(count, c + 1);
      return { membership, count, modularity: modularity(G, res.memb), detail: res.detail || "" };
    },
  };
})(typeof self !== "undefined" ? self : this);
