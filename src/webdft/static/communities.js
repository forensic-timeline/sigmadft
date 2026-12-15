/* Community detection for webdft (Analysis > Community detection), run in a Web
 * Worker on typed arrays (compressed adjacency), so it also works on cases with
 * hundreds of thousands of nodes:
 *   louvain   Blondel et al. 2008: local moving of nodes, then aggregation of
 *             the communities into nodes, repeated until nothing moves
 *   leiden    Traag, Waltman & van Eck 2019: local moving, refinement (greedy
 *             variant: a node joins the well-connected refined community with
 *             the largest gain), aggregation of the refined partition; the same
 *             algorithm as graph2web/static/communities.js
 *   labelprop Raghavan, Albert & Kumara 2007, asynchronous, seeded tie breaks, max 30 passes
 *   infomap   Rosvall & Bergstrom 2008, two-level map equation on the directed graph
 *             (PageRank flow, teleportation 0.15, unrecorded), 1-5 trials
 *   components connected components (any path)
 * All but Infomap read the graph as undirected; parallel relationships add weight 1 each, self loops
 * are ignored. Deterministic (fixed seed). Modularity = Newman, resolution 1.
 * Input: n, src, dst (Uint32Array, compact node indexes 0..n-1), algo, resolution.
 * Output: memb (Int32Array, community 0.. in order of first node), count, modularity,
 * inside (distinct linked node pairs inside each community).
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

  // ---------------------------------------------------------------- label propagation
  // Raghavan, Albert & Kumara 2007, asynchronous: each node (shuffled order)
  // takes the label with the largest weight among its neighbours (ties: seeded
  // random; the current label stays when it is among the best), max 30 passes
  function labelprop(G, progress) {
    const n = G.n, rand = rng(SEED);
    const label = Int32Array.from({ length: n }, (_, i) => i);
    const wTo = new Float64Array(n), stamp = new Int32Array(n).fill(-1), touched = [], ties = [];
    let tick = 0, passes = 0;
    for (; passes < 30; passes++) {
      let changed = 0;
      for (const v of shuffled(n, rand)) {
        if (G.off[v] === G.off[v + 1]) continue;
        const tk = ++tick;
        touched.length = 0;
        for (let q = G.off[v]; q < G.off[v + 1]; q++) {
          const l = label[G.nb[q]];
          if (stamp[l] !== tk) { stamp[l] = tk; wTo[l] = 0; touched.push(l); }
          wTo[l] += G.wt[q];
        }
        let max = -1;
        for (const l of touched) if (wTo[l] > max) max = wTo[l];
        ties.length = 0;
        let keep = false;
        for (const l of touched) if (wTo[l] >= max - 1e-12) { ties.push(l); if (l === label[v]) keep = true; }
        if (keep) continue;
        ties.sort((a, b) => a - b);
        label[v] = ties[Math.floor(rand() * ties.length)];
        changed++;
      }
      if (progress) progress(passes + 1, changed);
      if (!changed) break;
    }
    return { memb: compact(label), detail: passes === 30 ? "stopped after 30 passes (labels still changing)" : `${passes + 1} passes` };
  }

  // ---------------------------------------------------------------- connected components
  // A community = the nodes linked by any path (breadth-first search)
  function components(G) {
    const n = G.n, memb = new Int32Array(n).fill(-1), queue = new Int32Array(n);
    let c = 0;
    for (let s = 0; s < n; s++) {
      if (memb[s] >= 0) continue;
      let head = 0, tail = 0;
      queue[tail++] = s;
      memb[s] = c;
      while (head < tail) {
        const v = queue[head++];
        for (let q = G.off[v]; q < G.off[v + 1]; q++) {
          const u = G.nb[q];
          if (memb[u] < 0) { memb[u] = c; queue[tail++] = u; }
        }
      }
      c++;
    }
    return { memb, detail: "" };
  }

  // ---------------------------------------------------------------- Infomap
  // Rosvall & Bergstrom 2008, two-level map equation on the directed graph
  // (parallel relationships add weight 1 each, self loops dropped): PageRank
  // visit rates (teleportation 0.15, not recorded), Louvain-style moves of
  // nodes between modules while the codelength drops, aggregation of the
  // modules into nodes, then fine tuning (start again from the nodes with the
  // modules found) while the codelength drops; 1-5 trials (fewer on large
  // graphs), the shortest codelength wins. The algorithm of
  // graph2web/static/communities.js, on typed arrays (out-links as CSR).
  const plogp = (x) => (x > 0 ? x * Math.log2(x) : 0);

  // Directed weighted simple graph as CSR: out-links of v = to/w[off[v] .. off[v + 1])
  function directed(n, src, dst) {
    const cnt = new Uint32Array(n + 1);
    for (let i = 0; i < src.length; i++) if (src[i] !== dst[i]) cnt[src[i] + 1]++;
    for (let v = 0; v < n; v++) cnt[v + 1] += cnt[v];
    const fill = cnt.slice(0, n), raw = new Int32Array(cnt[n]);
    for (let i = 0; i < src.length; i++) if (src[i] !== dst[i]) raw[fill[src[i]]++] = dst[i];
    const off = new Uint32Array(n + 1), to = new Int32Array(cnt[n]), w = new Float64Array(cnt[n]);
    let p = 0;
    for (let v = 0; v < n; v++) {
      const part = raw.subarray(cnt[v], cnt[v + 1]).sort();
      off[v] = p;
      for (let q = 0; q < part.length; q++) {
        if (q > 0 && part[q] === part[q - 1]) w[p - 1] += 1;
        else { to[p] = part[q]; w[p] = 1; p++; }
      }
    }
    off[n] = p;
    return { off, to: to.subarray(0, p), w: w.subarray(0, p) };
  }

  function infomap(n, src, dst, progress) {
    const D = directed(n, src, dst);
    const outW = new Float64Array(n);
    for (let v = 0; v < n; v++) for (let q = D.off[v]; q < D.off[v + 1]; q++) outW[v] += D.w[q];
    const alpha = 0.85;
    let p = new Float64Array(n).fill(1 / n), next = new Float64Array(n);
    for (let it = 0; it < 200; it++) {
      next.fill(0);
      let dangling = 0;
      for (let i = 0; i < n; i++) {
        if (!outW[i]) { dangling += p[i]; continue; }
        const f = (alpha * p[i]) / outW[i];
        for (let q = D.off[i]; q < D.off[i + 1]; q++) next[D.to[q]] += f * D.w[q];
      }
      const tele = (1 - alpha + alpha * dangling) / n;
      let diff = 0;
      for (let j = 0; j < n; j++) { next[j] += tele; diff += Math.abs(next[j] - p[j]); }
      const t = p; p = next; next = t;
      if (diff < 1e-12) break;
    }
    // level = {n, flow, off, to, f}: link flows (teleportation not recorded)
    const f0 = new Float64Array(D.to.length);
    for (let i = 0; i < n; i++) for (let q = D.off[i]; q < D.off[i + 1]; q++) f0[q] = (alpha * p[i] * D.w[q]) / outW[i];
    const base0 = { n, flow: p, off: D.off, to: D.to, f: f0 };
    let nodeTerm = 0;
    for (const x of p) nodeTerm += plogp(x);
    let rand = rng(SEED);

    const codelengthOf = (lv, mod) => {
      const count = maxOf(mod) + 1;
      const flow = new Float64Array(count), exit = new Float64Array(count), enter = new Float64Array(count), size = new Int32Array(count);
      for (let v = 0; v < lv.n; v++) {
        const m = mod[v];
        flow[m] += lv.flow[v]; size[m]++;
        for (let q = lv.off[v]; q < lv.off[v + 1]; q++) {
          const u = lv.to[q];
          if (mod[u] !== m) { exit[m] += lv.f[q]; enter[mod[u]] += lv.f[q]; }
        }
      }
      let enterSum = 0, a = 0, b = 0, c = 0;
      for (let m = 0; m < count; m++) {
        if (!size[m]) continue;
        enterSum += enter[m]; a += plogp(enter[m]); b += plogp(exit[m]); c += plogp(exit[m] + flow[m]);
      }
      return plogp(enterSum) - a - b + c - nodeTerm;
    };

    // Move the nodes of one level between modules (mod < lv.n) while the
    // codelength drops; returns the number of moves
    const optimize = (lv, mod) => {
      const N = lv.n, off = lv.off, to = lv.to, f = lv.f;
      // in-links as CSR, out / in flow per node
      const inOff = new Uint32Array(N + 1), outF = new Float64Array(N), inF = new Float64Array(N);
      for (let v = 0; v < N; v++) for (let q = off[v]; q < off[v + 1]; q++) { inOff[to[q] + 1]++; outF[v] += f[q]; inF[to[q]] += f[q]; }
      for (let v = 0; v < N; v++) inOff[v + 1] += inOff[v];
      const fillIn = inOff.slice(0, N), inFrom = new Int32Array(to.length), inFl = new Float64Array(to.length);
      for (let v = 0; v < N; v++) for (let q = off[v]; q < off[v + 1]; q++) { const k = fillIn[to[q]]++; inFrom[k] = v; inFl[k] = f[q]; }
      const Mf = new Float64Array(N), Mx = new Float64Array(N), Me = new Float64Array(N), Ms = new Int32Array(N);
      for (let v = 0; v < N; v++) {
        const m = mod[v];
        Mf[m] += lv.flow[v]; Ms[m]++;
        for (let q = off[v]; q < off[v + 1]; q++) if (mod[to[q]] !== m) { Mx[m] += f[q]; Me[mod[to[q]]] += f[q]; }
      }
      let enterSum = 0, sA = 0, sB = 0, sC = 0;
      for (let m = 0; m < N; m++) {
        if (!Ms[m]) continue;
        enterSum += Me[m]; sA += plogp(Me[m]); sB += plogp(Mx[m]); sC += plogp(Mx[m] + Mf[m]);
      }
      const emptyMods = [];
      for (let c = N - 1; c >= 0; c--) if (!Ms[c]) emptyMods.push(c);
      const outTo = new Float64Array(N), inFromM = new Float64Array(N), stamp = new Int32Array(N).fill(-1);
      const touched = [];
      let tick = 0, movedTotal = 0;
      for (let pass = 0; pass < 50; pass++) {
        let moved = 0;
        for (const v of shuffled(N, rand)) {
          const o = mod[v], tk = ++tick;
          touched.length = 0;
          for (let q = off[v]; q < off[v + 1]; q++) {
            const c = mod[to[q]];
            if (stamp[c] !== tk) { stamp[c] = tk; outTo[c] = 0; inFromM[c] = 0; touched.push(c); }
            outTo[c] += f[q];
          }
          for (let q = inOff[v]; q < inOff[v + 1]; q++) {
            const c = mod[inFrom[q]];
            if (stamp[c] !== tk) { stamp[c] = tk; outTo[c] = 0; inFromM[c] = 0; touched.push(c); }
            inFromM[c] += inFl[q];
          }
          const oOut = stamp[o] === tk ? outTo[o] : 0, oIn = stamp[o] === tk ? inFromM[o] : 0;
          const oExit = Mx[o] - outF[v] + oOut + oIn, oEnter = Me[o] - inF[v] + oOut + oIn, oFlow = Mf[o] - lv.flow[v];
          const bA = sA - plogp(Me[o]) + plogp(oEnter), bB = sB - plogp(Mx[o]) + plogp(oExit);
          const bC = sC - plogp(Mx[o] + Mf[o]) + plogp(oExit + oFlow), bE = enterSum - Me[o] + oEnter;
          const current = plogp(enterSum) - sA - sB + sC;
          let best = -1, bestL = current - 1e-10;
          const tryModule = (c, mFlow, mExit, mEnter, nOut, nIn) => {
            const nExit = mExit + outF[v] - nOut - nIn, nEnter = mEnter + inF[v] - nOut - nIn, nFlow = mFlow + lv.flow[v];
            const L = plogp(bE - mEnter + nEnter) - (bA - plogp(mEnter) + plogp(nEnter))
              - (bB - plogp(mExit) + plogp(nExit)) + (bC - plogp(mExit + mFlow) + plogp(nExit + nFlow));
            if (L < bestL) { bestL = L; best = c; }
          };
          for (const c of touched) if (c !== o) tryModule(c, Mf[c], Mx[c], Me[c], outTo[c], inFromM[c]);
          if (Ms[o] > 1) tryModule(-2, 0, 0, 0, 0, 0);      // an empty module
          if (best === -1) continue;
          const target = best === -2 ? emptyMods.pop() : best;
          const nOut = best === -2 ? 0 : outTo[target], nIn = best === -2 ? 0 : inFromM[target];
          enterSum -= Me[o] + Me[target]; sA -= plogp(Me[o]) + plogp(Me[target]); sB -= plogp(Mx[o]) + plogp(Mx[target]);
          sC -= plogp(Mx[o] + Mf[o]) + plogp(Mx[target] + Mf[target]);
          Mx[o] = oExit; Me[o] = oEnter; Mf[o] = oFlow; Ms[o]--;
          Mx[target] += outF[v] - nOut - nIn; Me[target] += inF[v] - nOut - nIn; Mf[target] += lv.flow[v]; Ms[target]++;
          enterSum += Me[o] + Me[target]; sA += plogp(Me[o]) + plogp(Me[target]); sB += plogp(Mx[o]) + plogp(Mx[target]);
          sC += plogp(Mx[o] + Mf[o]) + plogp(Mx[target] + Mf[target]);
          if (!Ms[o]) { Mx[o] = Me[o] = Mf[o] = 0; emptyMods.push(o); }
          mod[v] = target;
          moved++;
        }
        movedTotal += moved;
        if (!moved) break;
      }
      return movedTotal;
    };

    // One node per module of a level (links between modules merged)
    const aggregateFlow = (lv, mod) => {
      const r = compact(mod), R = maxOf(r) + 1;
      const start = new Uint32Array(R + 1);
      for (let v = 0; v < lv.n; v++) start[r[v] + 1]++;
      for (let a = 0; a < R; a++) start[a + 1] += start[a];
      const fill = start.slice(0, R), members = new Int32Array(lv.n);
      for (let v = 0; v < lv.n; v++) members[fill[r[v]]++] = v;
      const flow = new Float64Array(R), off = new Uint32Array(R + 1);
      const to = new Int32Array(lv.to.length), f = new Float64Array(lv.to.length);
      const acc = new Float64Array(R), stamp = new Int32Array(R).fill(-1), touched = [];
      let w = 0;
      for (let a = 0; a < R; a++) {
        off[a] = w;
        touched.length = 0;
        for (let k = start[a]; k < start[a + 1]; k++) {
          const v = members[k];
          flow[a] += lv.flow[v];
          for (let q = lv.off[v]; q < lv.off[v + 1]; q++) {
            const b = r[lv.to[q]];
            if (b === a) continue;
            if (stamp[b] !== a) { stamp[b] = a; acc[b] = 0; touched.push(b); }
            acc[b] += lv.f[q];
          }
        }
        touched.sort((x, y) => x - y);
        for (const b of touched) { to[w] = b; f[w] = acc[b]; w++; }
      }
      off[R] = w;
      return { r, level: { n: R, flow, off, to: to.subarray(0, w), f: f.subarray(0, w) } };
    };

    const singletons = Int32Array.from({ length: n }, (_, i) => i);
    const trials = Math.max(1, Math.min(5, Math.floor(1e5 / (n + base0.to.length))));
    let memb = singletons, bestL = codelengthOf(base0, singletons);
    for (let trial = 0; trial < trials; trial++) {
      rand = rng(SEED + trial);
      let tMemb = singletons, tL = codelengthOf(base0, singletons);
      for (let round = 0; round < 10; round++) {
        let lv = base0, mod = Int32Array.from(tMemb), memberOf = Int32Array.from({ length: n }, (_, i) => i);
        for (let depth = 0; depth < 30; depth++) {
          const moved = optimize(lv, mod);
          if (!moved && depth > 0) break;
          const { r, level: nextLv } = aggregateFlow(lv, mod);
          for (let i = 0; i < n; i++) memberOf[i] = r[memberOf[i]];
          if (progress) progress(round + 1, nextLv.n);
          if (nextLv.n === lv.n || nextLv.n === 1) break;
          lv = nextLv;
          mod = Int32Array.from({ length: nextLv.n }, (_, i) => i);
        }
        const cand = compact(memberOf);
        const L = codelengthOf(base0, cand);
        if (L >= tL - 1e-10) break;
        tL = L;
        tMemb = cand;
      }
      if (tL < bestL - 1e-10) { bestL = tL; memb = tMemb; }
    }
    // all nodes in one module codes a walk as well as this partition: keep one module
    const L1 = -nodeTerm;
    if (bestL >= L1) return { memb: new Int32Array(n), detail: `codelength ${L1.toFixed(3)} bits (one module)` };
    return { memb: compact(memb), detail: `codelength ${bestL.toFixed(3)} bits (one module: ${L1.toFixed(3)})` };
  }

  function compute(algo, n, src, dst, opts = {}, progress = null) {
    const G = undirected(n, src, dst);
    const gamma = opts.resolution || 1;
    let memb, detail = "";
    if (!n) memb = new Int32Array(0);
    else if (algo === "leiden") memb = leiden(G, gamma, progress);
    else if (algo === "louvain") memb = louvain(G, gamma, progress);
    else if (algo === "labelprop") ({ memb, detail } = labelprop(G, progress));
    else if (algo === "components") ({ memb, detail } = components(G));
    else if (algo === "infomap") ({ memb, detail } = infomap(n, src, dst, progress));
    else throw new Error(`Unknown community algorithm: ${algo}`);
    const count = maxOf(memb) + 1;
    return { memb, count, modularity: modularity(G, memb), nodes: n, relationships: G.nb.length / 2, detail,
             inside: insidePairs(G, memb, count) };
  }

  // Number of distinct linked node pairs inside each community (for its density)
  function insidePairs(G, memb, count) {
    const inside = new Float64Array(Math.max(count, 0));
    for (let v = 0; v < G.n; v++) {
      const c = memb[v];
      for (let q = G.off[v]; q < G.off[v + 1]; q++) if (G.nb[q] > v && memb[G.nb[q]] === c) inside[c]++;
    }
    return inside;
  }

  root.WebCommunities = { compute, undirected, modularity };

  if (typeof WorkerGlobalScope !== "undefined" && root instanceof WorkerGlobalScope) {
    root.onmessage = (e) => {
      const { n, src, dst, algo, resolution, token } = e.data;
      try {
        const r = compute(algo, n, src, dst, { resolution }, (level, size) => root.postMessage({ token, level, size }));
        root.postMessage({ token, result: r }, [r.memb.buffer, r.inside.buffer]);
      } catch (err) {
        root.postMessage({ token, error: String((err && err.message) || err) });
      }
    };
  }
})(typeof self !== "undefined" ? self : this);
