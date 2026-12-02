/* Graph layouts beside ForceAtlas2 (which runs in app.js):
 *   hierarchical  Sugiyama-style: layering -> barycenter crossing reduction -> coordinates
 *   circular      nodes on one circle, in a meaningful order (label, community, time)
 *   spectral      eigenvectors 2 and 3 of the normalized adjacency (Koren 2005), per component
 *   reduction     PivotMDS (Brandes & Pich 2007): classical MDS of shortest-path distances
 *                 to k pivots, per component
 * Pure functions on a graphology graph (the shown subgraph built by app.js, whose nodes
 * carry nodeLabel, isEvent, tMin, communityRank); no DOM, deterministic (no Math.random).
 * compute() returns a Map node id -> {x, y}.
 */

(function (root) {
  "use strict";

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------
  // Deterministic pseudo-random numbers (mulberry32), for the start vectors
  function rng(seed) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  const cmpId = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

  // Undirected simple adjacency (no self loops, parallel edges merged)
  function adjacency(g) {
    const ids = g.nodes().sort(cmpId);
    const index = new Map(ids.map((id, i) => [id, i]));
    const sets = ids.map(() => new Set());
    g.forEachEdge((_, __, s, t) => {
      const i = index.get(s), j = index.get(t);
      if (i === undefined || j === undefined || i === j) return;
      sets[i].add(j);
      sets[j].add(i);
    });
    return { ids, index, adj: sets.map((s) => Int32Array.from([...s].sort((a, b) => a - b))) };
  }

  // Connected components (lists of node indexes), largest first
  function components(adj) {
    const n = adj.length;
    const seen = new Uint8Array(n);
    const comps = [];
    const queue = new Int32Array(n);
    for (let s = 0; s < n; s++) {
      if (seen[s]) continue;
      let head = 0, tail = 0;
      queue[tail++] = s;
      seen[s] = 1;
      const comp = [];
      while (head < tail) {
        const v = queue[head++];
        comp.push(v);
        for (const w of adj[v]) if (!seen[w]) { seen[w] = 1; queue[tail++] = w; }
      }
      comps.push(comp);
    }
    return comps.sort((a, b) => b.length - a.length || a[0] - b[0]);
  }

  // Breadth-first distances from src into dist (only the nodes reached are written;
  // the caller resets them). Returns the nodes reached, in BFS order.
  function bfs(adj, src, dist) {
    const order = [src];
    dist[src] = 0;
    for (let head = 0; head < order.length; head++) {
      const v = order[head];
      for (const w of adj[v]) if (dist[w] < 0) { dist[w] = dist[v] + 1; order.push(w); }
    }
    return order;
  }

  const isActor = (label) => label === "IPAddress" || label === "User";

  // Time of each node for ordering: events and high-level events have their own
  // (tMin); other nodes take the first time of the events they are linked to.
  function nodeTimes(g, ids, adj) {
    const t = new Float64Array(ids.length).fill(Infinity);
    ids.forEach((id, i) => {
      const a = g.getNodeAttributes(id);
      if ((a.isEvent || a.nodeLabel === "HighLevelEvent") && Number.isFinite(a.tMin)) t[i] = a.tMin;
    });
    ids.forEach((id, i) => {
      const a = g.getNodeAttributes(id);
      if (a.isEvent || a.nodeLabel === "HighLevelEvent") return;
      let first = Infinity;
      for (const j of adj[i]) if (g.getNodeAttribute(ids[j], "isEvent") && t[j] < first) first = t[j];
      t[i] = first;
    });
    return t;
  }

  function labelRanker(order) {
    return (label) => { const i = order.indexOf(label); return i < 0 ? order.length : i; };
  }

  // Most connected node of a list, actors (IP / User) first
  function hubOf(g, ids, adj, list) {
    let best = list[0], score = -1;
    for (const i of list) {
      const s = adj[i].length + (isActor(g.getNodeAttribute(ids[i], "nodeLabel")) ? 1e9 : 0);
      if (s > score || (s === score && i < best)) { best = i; score = s; }
    }
    return best;
  }

  // ---------------------------------------------------------------------------
  // Circular
  // ---------------------------------------------------------------------------
  // order: "label" | "community" | "time". Groups (label / community) are separated
  // by a small gap; inside a group nodes follow time, then id.
  function circular(g, opts) {
    const { ids, adj } = adjacency(g);
    const n = ids.length;
    const rank = labelRanker(opts.labelOrder);
    const time = nodeTimes(g, ids, adj);
    const attr = ids.map((id) => g.getNodeAttributes(id));
    const group = (i) => (opts.order === "community" ? (attr[i].communityRank ?? 1e9)
      : opts.order === "time" ? 0 : rank(attr[i].nodeLabel));
    const order = ids.map((_, i) => i).sort((a, b) =>
      group(a) - group(b)
      || (opts.order === "community" ? rank(attr[a].nodeLabel) - rank(attr[b].nodeLabel) : 0)
      || (time[a] === time[b] ? 0 : time[a] < time[b] ? -1 : 1)
      || cmpId(ids[a], ids[b]));
    const gap = opts.order === "time" ? 0 : Math.max(1, Math.round(n * 0.02));
    const slots = [];
    let slot = 0;
    order.forEach((i, k) => {
      if (k > 0 && group(i) !== group(order[k - 1])) slot += gap;
      slots.push(slot++);
    });
    const total = Math.max(1, slot + (gap && slot > n ? gap : 0));
    const radius = Math.max(1, total / (2 * Math.PI)) * 10;
    const pos = new Map();
    order.forEach((i, k) => {
      // clockwise from the top (sigma's y axis points up)
      const angle = Math.PI / 2 - (2 * Math.PI * slots[k]) / total;
      pos.set(ids[i], { x: radius * Math.cos(angle), y: radius * Math.sin(angle) });
    });
    return pos;
  }

  // ---------------------------------------------------------------------------
  // Hierarchical (Sugiyama-style)
  // ---------------------------------------------------------------------------
  // layering: "role"  high-level events -> actors (IP, User) -> events -> other entities
  //           "bfs"   distance from a root (the selected node, else the most connected
  //                   actor); every other component from its own most connected node
  //           "time"  buckets of time rank (events, high-level events; other nodes at
  //                   the first event they are linked to), nodes without time last
  // direction: "tb" (top to bottom) | "lr" (left to right)
  function hierarchical(g, opts) {
    const { ids, index, adj } = adjacency(g);
    const n = ids.length;
    const attr = ids.map((id) => g.getNodeAttributes(id));
    const rank = labelRanker(opts.labelOrder);
    const time = nodeTimes(g, ids, adj);
    let layer = new Int32Array(n);

    if (opts.layering === "bfs") {
      const dist = new Int32Array(n).fill(-1);
      const comps = components(adj);
      const rootIdx = opts.root !== null && index.has(opts.root) ? index.get(opts.root) : null;
      if (rootIdx !== null) {   // the root's component first
        const k = comps.findIndex((c) => c.includes(rootIdx));
        comps.unshift(comps.splice(k, 1)[0]);
      }
      comps.forEach((comp, k) => bfs(adj, k === 0 && rootIdx !== null ? rootIdx : hubOf(g, ids, adj, comp), dist));
      layer = dist;
    } else if (opts.layering === "time") {
      const timed = ids.map((_, i) => i).filter((i) => Number.isFinite(time[i])).sort((a, b) => time[a] - time[b] || a - b);
      const buckets = Math.max(1, Math.min(40, Math.ceil(Math.sqrt(timed.length))));
      let prev = -1;
      timed.forEach((i, r) => {
        let b = Math.floor((r * buckets) / timed.length);
        if (r > 0 && time[i] === time[timed[r - 1]]) b = prev;   // equal times share a layer
        layer[i] = prev = b;
      });
      for (let i = 0; i < n; i++) if (!Number.isFinite(time[i])) layer[i] = buckets;
    } else {
      for (let i = 0; i < n; i++) {
        const l = attr[i].nodeLabel;
        layer[i] = l === "HighLevelEvent" ? 0 : isActor(l) ? 1 : attr[i].isEvent ? 2 : 3;
      }
    }

    // Drop empty layers
    const used = [...new Set(layer)].sort((a, b) => a - b);
    const remap = new Map(used.map((l, k) => [l, k]));
    for (let i = 0; i < n; i++) layer[i] = remap.get(layer[i]);
    const layers = used.map(() => []);
    for (let i = 0; i < n; i++) layers[layer[i]].push(i);

    // Start order: label, time, id
    const tcmp = (a, b) => (time[a] === time[b] ? 0 : time[a] < time[b] ? -1 : 1);
    for (const L of layers) L.sort((a, b) => rank(attr[a].nodeLabel) - rank(attr[b].nodeLabel) || tcmp(a, b) || cmpId(ids[a], ids[b]));

    // Barycenter crossing reduction: sweeps down then up. A node's key is the mean
    // relative position of its neighbors in the layers already placed (relationships
    // may skip layers); a node without such neighbors keeps its place.
    const pos = new Float64Array(n);
    const place = (L) => L.forEach((v, k) => { pos[v] = L.length > 1 ? k / (L.length - 1) : 0.5; });
    layers.forEach(place);
    const sweep = (k, below) => {
      const L = layers[k];
      const key = new Float64Array(n);
      for (const v of L) {
        let sum = 0, cnt = 0;
        for (const w of adj[v]) if (below ? layer[w] < k : layer[w] > k) { sum += pos[w]; cnt++; }
        key[v] = cnt ? sum / cnt : pos[v];
      }
      L.sort((a, b) => key[a] - key[b] || pos[a] - pos[b]);
      place(L);
    };
    const sweeps = n > 20000 ? 2 : 4;
    for (let it = 0; it < sweeps; it++) {
      for (let k = 1; k < layers.length; k++) sweep(k, true);
      for (let k = layers.length - 2; k >= 0; k--) sweep(k, false);
    }

    // Coordinates. A long layer wraps into rows so the drawing keeps a readable shape.
    const unit = 10;
    const width = Math.max(12, Math.ceil(Math.sqrt(n) * 1.6));
    const out = new Map();
    let depth = 0;
    layers.forEach((L) => {
      const rows = Math.ceil(L.length / width);
      for (let r = 0; r < rows; r++) {
        const row = L.slice(r * width, (r + 1) * width);
        row.forEach((v, k) => {
          const across = (k - (row.length - 1) / 2) * unit;
          const along = (depth + r * 1.2) * unit;
          out.set(ids[v], opts.direction === "lr" ? { x: along, y: -across } : { x: across, y: -along });
        });
      }
      depth += (rows - 1) * 1.2 + 3;
    });
    return out;
  }

  // ---------------------------------------------------------------------------
  // Spectral and PivotMDS (per connected component, then packed side by side)
  // ---------------------------------------------------------------------------
  function orthonormalize(vecs, against) {
    for (let k = 0; k < vecs.length; k++) {
      const v = vecs[k];
      for (const u of [...against, ...vecs.slice(0, k)]) {
        let d = 0;
        for (let i = 0; i < v.length; i++) d += v[i] * u[i];
        for (let i = 0; i < v.length; i++) v[i] -= d * u[i];
      }
      let norm = 0;
      for (let i = 0; i < v.length; i++) norm += v[i] * v[i];
      norm = Math.sqrt(norm) || 1;
      for (let i = 0; i < v.length; i++) v[i] /= norm;
    }
  }

  // Koren: x = D^-1/2 v for the 2nd and 3rd eigenvectors v of the lazy normalized
  // adjacency (I + D^-1/2 A D^-1/2) / 2, found by block power iteration with the
  // known first eigenvector sqrt(d) projected out.
  function spectralComponent(adj, comp) {
    const m = comp.length;
    const local = new Map(comp.map((v, k) => [v, k]));
    const nbr = comp.map((v) => Int32Array.from(adj[v], (w) => local.get(w)));
    const sq = Float64Array.from(nbr, (a) => Math.sqrt(Math.max(1, a.length)));
    const u0 = Float64Array.from(sq);
    orthonormalize([u0], []);
    const rand = rng(m * 7919 + 17);
    let V = [Float64Array.from({ length: m }, () => rand() - 0.5), Float64Array.from({ length: m }, () => rand() - 0.5)];
    orthonormalize(V, [u0]);
    let nnz = 0;
    for (const a of nbr) nnz += a.length;
    const iters = Math.max(60, Math.min(600, Math.floor(4e7 / (2 * (nnz + m)))));
    for (let it = 0; it < iters; it++) {
      V = V.map((v) => {
        const w = new Float64Array(m);
        for (let i = 0; i < m; i++) {
          let s = 0;
          for (const j of nbr[i]) s += v[j] / sq[j];
          w[i] = 0.5 * (v[i] + s / sq[i]);
        }
        return w;
      });
      orthonormalize(V, [u0]);
    }
    return comp.map((_, k) => [V[0][k] / sq[k], V[1][k] / sq[k]]);
  }

  // Brandes & Pich: squared BFS distances to k pivots (chosen farthest-first from the
  // most connected node), double-centered; the top 2 eigenvectors of C^T C (k x k,
  // power iteration) project C to 2-D.
  function pivotMdsComponent(adj, comp, dist, maxPivots) {
    const m = comp.length;
    const k = Math.min(maxPivots, m);
    const C = new Float64Array(m * k);
    const minDist = new Float64Array(m).fill(Infinity);
    let pivot = comp.reduce((best, v) => (adj[v].length > adj[best].length ? v : best), comp[0]);
    for (let p = 0; p < k; p++) {
      for (const v of comp) dist[v] = -1;
      bfs(adj, pivot, dist);
      let far = -1, farD = -1;
      for (let i = 0; i < m; i++) {
        const d = dist[comp[i]];
        C[i * k + p] = d * d;
        if (d < minDist[i]) minDist[i] = d;
        if (minDist[i] > farD) { farD = minDist[i]; far = i; }
      }
      pivot = comp[far];
    }
    // Double centering
    const rowMean = new Float64Array(m), colMean = new Float64Array(k);
    let total = 0;
    for (let i = 0; i < m; i++) for (let p = 0; p < k; p++) {
      const c = C[i * k + p];
      rowMean[i] += c / k; colMean[p] += c / m; total += c / (m * k);
    }
    for (let i = 0; i < m; i++) for (let p = 0; p < k; p++) {
      C[i * k + p] = -0.5 * (C[i * k + p] - rowMean[i] - colMean[p] + total);
    }
    // S = C^T C
    const S = new Float64Array(k * k);
    for (let i = 0; i < m; i++) for (let p = 0; p < k; p++) {
      const c = C[i * k + p];
      if (c === 0) continue;
      for (let q = p; q < k; q++) S[p * k + q] += c * C[i * k + q];
    }
    for (let p = 0; p < k; p++) for (let q = 0; q < p; q++) S[p * k + q] = S[q * k + p];
    const rand = rng(m * 104729 + k);
    let V = [Float64Array.from({ length: k }, () => rand() - 0.5), Float64Array.from({ length: k }, () => rand() - 0.5)];
    orthonormalize(V, []);
    for (let it = 0; it < 300; it++) {
      V = V.map((v) => {
        const w = new Float64Array(k);
        for (let p = 0; p < k; p++) { let s = 0; for (let q = 0; q < k; q++) s += S[p * k + q] * v[q]; w[p] = s; }
        return w;
      });
      orthonormalize(V, []);
    }
    const out = [];
    for (let i = 0; i < m; i++) {
      let x = 0, y = 0;
      for (let p = 0; p < k; p++) { x += C[i * k + p] * V[0][p]; y += C[i * k + p] * V[1][p]; }
      out.push([x, y]);
    }
    return out;
  }

  // Scale a component's coordinates into a box whose side grows with sqrt(size)
  // (about 10 units between nodes), fan out nodes sharing one point (leaves of the
  // same hub get identical coordinates in both methods), then push apart overlaps.
  function normalizeComponent(xy) {
    const m = xy.length;
    const side = 10 * Math.sqrt(m) * 1.4;
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    for (const [x, y] of xy) { x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y); }
    const span = Math.max(x1 - x0, y1 - y0) || 1;
    const pts = xy.map(([x, y]) => [((x - (x0 + x1) / 2) / span) * side, ((y - (y0 + y1) / 2) / span) * side]);
    const buckets = new Map();
    pts.forEach(([x, y], i) => {
      const key = `${Math.round(x / 2)},${Math.round(y / 2)}`;
      if (!buckets.has(key)) buckets.set(key, []);
      buckets.get(key).push(i);
    });
    for (const list of buckets.values()) {
      if (list.length < 2) continue;
      const [cx, cy] = pts[list[0]];
      // golden-angle spiral, ~10 units apart
      list.forEach((i, k) => {
        const r = 5 * Math.sqrt(k + 0.5);
        const a = k * 2.399963;
        pts[i] = [cx + r * Math.cos(a), cy + r * Math.sin(a)];
      });
    }
    return separate(pts);
  }

  // Shelf packing of the components (largest first), rows about as wide as the
  // square root of their total area
  function pack(ids, parts) {
    const boxes = parts.map(({ nodes, xy }) => {
      const pts = nodes.length < 3 ? nodes.map((_, k) => [k * 10, 0]) : normalizeComponent(xy);
      let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
      for (const [x, y] of pts) { x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y); }
      return { nodes, pts, x0, y0, w: x1 - x0, h: y1 - y0 };
    });
    const gap = 30;
    const area = boxes.reduce((s, b) => s + (b.w + gap) * (b.h + gap), 0);
    const rowWidth = Math.max(boxes[0] ? boxes[0].w : 0, Math.sqrt(area) * 1.3);
    const out = new Map();
    let cx = 0, cy = 0, rowH = 0;
    for (const b of boxes) {
      if (cx > 0 && cx + b.w > rowWidth) { cx = 0; cy += rowH + gap; rowH = 0; }
      b.nodes.forEach((v, k) => {
        const [x, y] = b.pts[k];
        out.set(ids[v], { x: cx + (x - b.x0), y: -(cy + (y - b.y0)) });
      });
      cx += b.w + gap;
      rowH = Math.max(rowH, b.h);
    }
    return out;
  }

  // Push apart points closer than minDist: a few relaxation passes over a spatial
  // hash (cell = minDist, 3 x 3 neighborhood), linear in the number of points.
  // graphology's noverlap does the same job but grows too fast on large graphs.
  function separate(pts, minDist = 6, passes = 12) {
    const n = pts.length;
    if (n < 2) return pts;
    const md2 = minDist * minDist;
    for (let pass = 0; pass < passes; pass++) {
      const grid = new Map();
      for (let i = 0; i < n; i++) {
        const key = `${Math.floor(pts[i][0] / minDist)},${Math.floor(pts[i][1] / minDist)}`;
        const cell = grid.get(key);
        if (cell) cell.push(i); else grid.set(key, [i]);
      }
      let moved = 0;
      for (let i = 0; i < n; i++) {
        const gx = Math.floor(pts[i][0] / minDist), gy = Math.floor(pts[i][1] / minDist);
        for (let dx = -1; dx <= 1; dx++) for (let dy = -1; dy <= 1; dy++) {
          const cell = grid.get(`${gx + dx},${gy + dy}`);
          if (!cell) continue;
          for (const j of cell) {
            if (j <= i) continue;
            let ex = pts[j][0] - pts[i][0], ey = pts[j][1] - pts[i][1];
            const d2 = ex * ex + ey * ey;
            if (d2 >= md2) continue;
            let d = Math.sqrt(d2);
            if (d < 1e-9) { const a = (i * 7 + j * 13) % 628 / 100; ex = Math.cos(a); ey = Math.sin(a); d = 1; }
            const push = (minDist - Math.min(d, minDist)) / 2 / d;
            pts[i][0] -= ex * push; pts[i][1] -= ey * push;
            pts[j][0] += ex * push; pts[j][1] += ey * push;
            moved++;
          }
        }
      }
      if (!moved) break;
    }
    return pts;
  }

  function spectral(g) {
    const { ids, adj } = adjacency(g);
    const parts = components(adj).map((c) => ({ nodes: c, xy: c.length < 3 ? null : spectralComponent(adj, c) }));
    return pack(ids, parts);
  }

  function reduction(g, opts) {
    const { ids, adj } = adjacency(g);
    const dist = new Int32Array(ids.length).fill(-1);
    const parts = components(adj).map((c) => ({ nodes: c, xy: c.length < 3 ? null : pivotMdsComponent(adj, c, dist, opts.pivots || 50) }));
    return pack(ids, parts);
  }

  // ---------------------------------------------------------------------------
  root.GraphLayouts = {
    compute(algo, g, opts) {
      if (algo === "hierarchical") return hierarchical(g, opts);
      if (algo === "circular") return circular(g, opts);
      if (algo === "spectral") return spectral(g, opts);
      if (algo === "reduction") return reduction(g, opts);
      throw new Error(`Unknown layout: ${algo}`);
    },
  };
})(typeof self !== "undefined" ? self : this);
