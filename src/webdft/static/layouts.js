/* Graph layouts for webdft beside cosmos.gl's GPU force simulation, the same
 * rules as graph2web/static/layouts.js but on typed arrays, run in a Web Worker:
 *   hierarchical  Sugiyama style: layering -> barycenter crossing reduction -> coordinates
 *                 layering "role"  high-level events -> actors (IP, User) -> events -> other
 *                          "bfs"   distance from a root (the selected node, else the most
 *                                  connected actor); every other component from its hub
 *                          "time"  buckets of time rank (max 40); other nodes at the first
 *                                  event they are linked to; nodes without time last
 *                 direction "tb" (top to bottom) | "lr" (left to right)
 *   circular      one circle, clockwise from the top, ordered by "label" | "community" |
 *                 "time"; groups separated by a small gap, inside a group by time, then index
 *   spectral      eigenvectors 2 and 3 of the normalized adjacency (Koren 2005), per component
 *   reduction     PivotMDS (Brandes & Pich 2007): classical MDS of shortest-path distances
 *                 to up to 50 pivots, per component
 * The graph is read as undirected and simple. Deterministic.
 * Input (compact node indexes 0..n-1, in the order of the case's node indexes):
 *   n, src, dst      relationships (Uint32Array)
 *   rank             Uint8Array, place of the node's main label in LABEL_ORDER
 *   kind             Uint8Array, 0 entity, 1 event, 2 high-level event
 *   actor            Uint8Array, 1 = IPAddress or User
 *   time             Float64Array, seconds (events, high-level events: their own) or NaN
 *   comm             Int32Array, community number (0 = largest) or -1
 *   root             compact index of the BFS root or -1
 * Output: Float32Array x, y per node, 10 units between neighbouring nodes, y down.
 */
(function (root) {
  "use strict";

  const UNIT = 10;

  // Undirected simple adjacency in CSR form (no self loops, parallel edges once)
  function adjacency(n, src, dst) {
    const deg = new Uint32Array(n + 1);
    for (let e = 0; e < src.length; e++) if (src[e] !== dst[e]) { deg[src[e] + 1]++; deg[dst[e] + 1]++; }
    for (let v = 0; v < n; v++) deg[v + 1] += deg[v];
    const fill = deg.slice(0, n), nb = new Uint32Array(deg[n]);
    for (let e = 0; e < src.length; e++) {
      const a = src[e], b = dst[e];
      if (a === b) continue;
      nb[fill[a]++] = b;
      nb[fill[b]++] = a;
    }
    // sort and dedupe each list
    const off = new Uint32Array(n + 1);
    let w = 0;
    for (let v = 0; v < n; v++) {
      const part = nb.subarray(deg[v], deg[v + 1]).sort();
      off[v] = w;
      let prev = -1;
      for (let k = 0; k < part.length; k++) if (part[k] !== prev) { prev = part[k]; nb[w++] = prev; }
    }
    off[n] = w;
    return { off, nb: nb.slice(0, w) };
  }

  // Time per node for ordering: events and high-level events their own, other
  // nodes the first time of the events they are linked to; Infinity = none
  function nodeTimes(n, G, kind, time) {
    const t = new Float64Array(n).fill(Infinity);
    for (let i = 0; i < n; i++) if (kind[i] && Number.isFinite(time[i])) t[i] = time[i];
    for (let i = 0; i < n; i++) {
      if (kind[i]) continue;
      let first = Infinity;
      for (let k = G.off[i]; k < G.off[i + 1]; k++) {
        const j = G.nb[k];
        if (kind[j] === 1 && t[j] < first) first = t[j];
      }
      t[i] = first;
    }
    return t;
  }

  // Connected components, largest first (ties: smallest first node)
  function components(n, G) {
    const comp = new Int32Array(n).fill(-1), queue = new Uint32Array(n), list = [];
    for (let s = 0; s < n; s++) {
      if (comp[s] >= 0) continue;
      const id = list.length;
      let head = 0, tail = 0;
      queue[tail++] = s;
      comp[s] = id;
      while (head < tail) {
        const v = queue[head++];
        for (let k = G.off[v]; k < G.off[v + 1]; k++) {
          const w = G.nb[k];
          if (comp[w] < 0) { comp[w] = id; queue[tail++] = w; }
        }
      }
      list.push(Uint32Array.from(queue.subarray(0, tail)));
    }
    return list.sort((a, b) => b.length - a.length || a[0] - b[0]);
  }

  // ---------------------------------------------------------------- circular

  function circular(inp, opts) {
    const { n, rank, kind, comm } = inp;
    const G = adjacency(n, inp.src, inp.dst);
    const t = nodeTimes(n, G, kind, inp.time);
    const by = opts.order === "community" || opts.order === "time" ? opts.order : "label";
    const group = (i) => (by === "community" ? (comm && comm[i] >= 0 ? comm[i] : 1e9) : by === "time" ? 0 : rank[i]);
    const order = new Uint32Array(n);
    for (let i = 0; i < n; i++) order[i] = i;
    order.sort((a, b) =>
      group(a) - group(b)
      || (by === "community" ? rank[a] - rank[b] : 0)
      || (t[a] === t[b] ? 0 : t[a] < t[b] ? -1 : 1)
      || a - b);
    const gap = by === "time" ? 0 : Math.max(1, Math.round(n * 0.02));
    const slots = new Float64Array(n);
    let slot = 0;
    for (let k = 0; k < n; k++) {
      if (k > 0 && group(order[k]) !== group(order[k - 1])) slot += gap;
      slots[k] = slot++;
    }
    const total = Math.max(1, slot + (gap && slot > n ? gap : 0));
    const radius = Math.max(1, total / (2 * Math.PI)) * UNIT;
    const out = new Float32Array(2 * n);
    for (let k = 0; k < n; k++) {
      const i = order[k], a = -Math.PI / 2 + (2 * Math.PI * slots[k]) / total;   // clockwise from the top (y down)
      out[2 * i] = radius * Math.cos(a);
      out[2 * i + 1] = radius * Math.sin(a);
    }
    return out;
  }

  // ---------------------------------------------------------------- hierarchical

  function hierarchical(inp, opts) {
    const { n, rank, kind, actor } = inp;
    const G = adjacency(n, inp.src, inp.dst);
    const t = nodeTimes(n, G, kind, inp.time);
    let layer = new Int32Array(n);

    if (opts.layering === "bfs") {
      layer.fill(-1);
      const comps = components(n, G);
      const r = inp.root >= 0 && inp.root < n ? inp.root : -1;
      if (r >= 0) {           // the root's component first
        const k = comps.findIndex((c) => c.includes(r));
        comps.unshift(comps.splice(k, 1)[0]);
      }
      const queue = new Uint32Array(n);
      comps.forEach((c, k) => {
        let s = k === 0 && r >= 0 ? r : c[0], best = -1;
        if (!(k === 0 && r >= 0)) {          // most connected node, actors first
          for (const v of c) {
            const sc = G.off[v + 1] - G.off[v] + (actor[v] ? 1e9 : 0);
            if (sc > best) { best = sc; s = v; }
          }
        }
        let head = 0, tail = 0;
        queue[tail++] = s;
        layer[s] = 0;
        while (head < tail) {
          const v = queue[head++];
          for (let q = G.off[v]; q < G.off[v + 1]; q++) {
            const w = G.nb[q];
            if (layer[w] < 0) { layer[w] = layer[v] + 1; queue[tail++] = w; }
          }
        }
      });
    } else if (opts.layering === "time") {
      const timed = [];
      for (let i = 0; i < n; i++) if (Number.isFinite(t[i])) timed.push(i);
      timed.sort((a, b) => t[a] - t[b] || a - b);
      const buckets = Math.max(1, Math.min(40, Math.ceil(Math.sqrt(timed.length))));
      let prev = -1;
      timed.forEach((i, r) => {
        let b = Math.floor((r * buckets) / timed.length);
        if (r > 0 && t[i] === t[timed[r - 1]]) b = prev;   // equal times share a layer
        layer[i] = prev = b;
      });
      for (let i = 0; i < n; i++) if (!Number.isFinite(t[i])) layer[i] = buckets;
    } else {
      for (let i = 0; i < n; i++) layer[i] = kind[i] === 2 ? 0 : actor[i] ? 1 : kind[i] === 1 ? 2 : 3;
    }

    // Drop empty layers
    const used = [...new Set(layer)].sort((a, b) => a - b);
    const remap = new Map(used.map((l, k) => [l, k]));
    for (let i = 0; i < n; i++) layer[i] = remap.get(layer[i]);
    const layers = used.map(() => []);
    for (let i = 0; i < n; i++) layers[layer[i]].push(i);

    // Start order: label, time, index
    const tcmp = (a, b) => (t[a] === t[b] ? 0 : t[a] < t[b] ? -1 : 1);
    for (const L of layers) L.sort((a, b) => rank[a] - rank[b] || tcmp(a, b) || a - b);

    // Barycenter crossing reduction, sweeps down then up. A node's key is the mean
    // relative position of its neighbours in the layers already placed
    // (relationships may skip layers); a node without such neighbours keeps its place.
    const pos = new Float64Array(n), key = new Float64Array(n);
    const place = (L) => { for (let k = 0; k < L.length; k++) pos[L[k]] = L.length > 1 ? k / (L.length - 1) : 0.5; };
    layers.forEach(place);
    const sweep = (k, below) => {
      const L = layers[k];
      for (const v of L) {
        let sum = 0, cnt = 0;
        for (let q = G.off[v]; q < G.off[v + 1]; q++) {
          const w = G.nb[q];
          if (below ? layer[w] < k : layer[w] > k) { sum += pos[w]; cnt++; }
        }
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

    // Coordinates; a long layer wraps into rows so the drawing keeps a readable shape
    const width = Math.max(12, Math.ceil(Math.sqrt(n) * 1.6));
    const out = new Float32Array(2 * n);
    let depth = 0;
    for (const L of layers) {
      const rows = Math.ceil(L.length / width);
      for (let r = 0; r < rows; r++) {
        const from = r * width, to = Math.min(L.length, from + width), len = to - from;
        for (let k = from; k < to; k++) {
          const across = (k - from - (len - 1) / 2) * UNIT, along = (depth + r * 1.2) * UNIT;
          const v = L[k];
          if (opts.direction === "lr") { out[2 * v] = along; out[2 * v + 1] = across; }
          else { out[2 * v] = across; out[2 * v + 1] = along; }
        }
      }
      depth += (rows - 1) * 1.2 + 3;
    }
    return out;
  }

  // ---------------------------------------------------------------- spectral and PivotMDS
  // Per connected component (components of 1-2 nodes in a row), each component
  // scaled to a box of side ~ sqrt(size), nodes on one point fanned out on a
  // spiral, overlaps pushed apart, then the components shelf-packed.

  function rng(seed) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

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

  // Koren 2005: x = D^-1/2 v for the 2nd and 3rd eigenvectors v of the lazy
  // normalized adjacency (I + D^-1/2 A D^-1/2) / 2, by block power iteration
  // with the known first eigenvector sqrt(d) projected out.
  function spectralComponent(G, comp, local) {
    const m = comp.length;
    for (let k = 0; k < m; k++) local[comp[k]] = k;
    const off = new Uint32Array(m + 1);
    for (let k = 0; k < m; k++) off[k + 1] = off[k] + (G.off[comp[k] + 1] - G.off[comp[k]]);
    const nb = new Uint32Array(off[m]);
    for (let k = 0; k < m; k++) {
      const v = comp[k];
      for (let q = G.off[v], w = off[k]; q < G.off[v + 1]; q++) nb[w++] = local[G.nb[q]];
    }
    const sq = new Float64Array(m);
    for (let k = 0; k < m; k++) sq[k] = Math.sqrt(Math.max(1, off[k + 1] - off[k]));
    const u0 = Float64Array.from(sq);
    orthonormalize([u0], []);
    const rand = rng(m * 7919 + 17);
    let V = [Float64Array.from({ length: m }, () => rand() - 0.5), Float64Array.from({ length: m }, () => rand() - 0.5)];
    orthonormalize(V, [u0]);
    const iters = Math.max(60, Math.min(600, Math.floor(4e7 / (2 * (off[m] + m)))));
    const tmp = new Float64Array(m);
    for (let it = 0; it < iters; it++) {
      V = V.map((v) => {
        for (let i = 0; i < m; i++) tmp[i] = v[i] / sq[i];
        const w = new Float64Array(m);
        for (let i = 0; i < m; i++) {
          let s = 0;
          for (let q = off[i]; q < off[i + 1]; q++) s += tmp[nb[q]];
          w[i] = 0.5 * (v[i] + s / sq[i]);
        }
        return w;
      });
      orthonormalize(V, [u0]);
    }
    const xy = new Float64Array(2 * m);
    for (let k = 0; k < m; k++) { xy[2 * k] = V[0][k] / sq[k]; xy[2 * k + 1] = V[1][k] / sq[k]; }
    return xy;
  }

  // Brandes & Pich 2007: squared BFS distances to k pivots (farthest-first from
  // the most connected node), double centered; the top 2 eigenvectors of C^T C
  // (k x k, power iteration) project C to 2-D. Up to 50 pivots, fewer on a very
  // large component (C stays below ±2e7 numbers: wheeler ±22 pivots).
  function pivotMdsComponent(G, comp, dist, queue) {
    const m = comp.length;
    const k = Math.min(m, 50, Math.max(8, Math.floor(2e7 / m)));
    const C = new Float32Array(m * k);
    const minDist = new Float64Array(m).fill(Infinity);
    let pivot = comp[0], best = -1;
    for (const v of comp) { const d = G.off[v + 1] - G.off[v]; if (d > best) { best = d; pivot = v; } }
    for (let p = 0; p < k; p++) {
      for (const v of comp) dist[v] = -1;
      let head = 0, tail = 0;
      queue[tail++] = pivot;
      dist[pivot] = 0;
      while (head < tail) {
        const v = queue[head++];
        for (let q = G.off[v]; q < G.off[v + 1]; q++) {
          const w = G.nb[q];
          if (dist[w] < 0) { dist[w] = dist[v] + 1; queue[tail++] = w; }
        }
      }
      let far = 0, farD = -1;
      for (let i = 0; i < m; i++) {
        const d = dist[comp[i]];
        C[i * k + p] = d * d;
        if (d < minDist[i]) minDist[i] = d;
        if (minDist[i] > farD) { farD = minDist[i]; far = i; }
      }
      pivot = comp[far];
    }
    const rowMean = new Float64Array(m), colMean = new Float64Array(k);
    let total = 0;
    for (let i = 0; i < m; i++) for (let p = 0; p < k; p++) {
      const c = C[i * k + p];
      rowMean[i] += c / k; colMean[p] += c / m; total += c / (m * k);
    }
    for (let i = 0; i < m; i++) for (let p = 0; p < k; p++) {
      C[i * k + p] = -0.5 * (C[i * k + p] - rowMean[i] - colMean[p] + total);
    }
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
    const xy = new Float64Array(2 * m);
    for (let i = 0; i < m; i++) {
      let x = 0, y = 0;
      for (let p = 0; p < k; p++) { x += C[i * k + p] * V[0][p]; y += C[i * k + p] * V[1][p]; }
      xy[2 * i] = x; xy[2 * i + 1] = y;
    }
    return xy;
  }

  // Points (x, y pairs) bucketed on a grid of cell size: for each cell the
  // points in it, by counting sort. Returns {gx0, gy0, w, h, start, items}.
  function gridOf(pts, m, cell) {
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (let i = 0; i < m; i++) {
      const x = pts[2 * i], y = pts[2 * i + 1];
      if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
    }
    const gx0 = Math.floor(x0 / cell), gy0 = Math.floor(y0 / cell);
    const w = Math.floor(x1 / cell) - gx0 + 1, h = Math.floor(y1 / cell) - gy0 + 1;
    const cellOf = new Uint32Array(m), start = new Uint32Array(w * h + 1);
    for (let i = 0; i < m; i++) {
      const c = (Math.floor(pts[2 * i] / cell) - gx0) + (Math.floor(pts[2 * i + 1] / cell) - gy0) * w;
      cellOf[i] = c;
      start[c + 1]++;
    }
    for (let c = 0; c < w * h; c++) start[c + 1] += start[c];
    const fill = start.slice(0, w * h), items = new Uint32Array(m);
    for (let i = 0; i < m; i++) items[fill[cellOf[i]]++] = i;
    return { gx0, gy0, w, h, start, items };
  }

  // Push apart points closer than minDist: relaxation passes over a grid
  // (cell = minDist, 3 x 3 neighbourhood), linear in the number of points
  function separate(pts, m, minDist = 6, passes = 12) {
    if (m < 2) return;
    const md2 = minDist * minDist;
    for (let pass = 0; pass < passes; pass++) {
      const g = gridOf(pts, m, minDist);
      let moved = 0;
      for (let i = 0; i < m; i++) {
        const gx = Math.floor(pts[2 * i] / minDist) - g.gx0, gy = Math.floor(pts[2 * i + 1] / minDist) - g.gy0;
        for (let dy = -1; dy <= 1; dy++) {
          const yy = gy + dy;
          if (yy < 0 || yy >= g.h) continue;
          for (let dx = -1; dx <= 1; dx++) {
            const xx = gx + dx;
            if (xx < 0 || xx >= g.w) continue;
            const c = xx + yy * g.w;
            for (let q = g.start[c]; q < g.start[c + 1]; q++) {
              const j = g.items[q];
              if (j <= i) continue;
              let ex = pts[2 * j] - pts[2 * i], ey = pts[2 * j + 1] - pts[2 * i + 1];
              const d2 = ex * ex + ey * ey;
              if (d2 >= md2) continue;
              let d = Math.sqrt(d2);
              if (d < 1e-9) { const a = ((i * 7 + j * 13) % 628) / 100; ex = Math.cos(a); ey = Math.sin(a); d = 1; }
              const push = (minDist - Math.min(d, minDist)) / 2 / d;
              pts[2 * i] -= ex * push; pts[2 * i + 1] -= ey * push;
              pts[2 * j] += ex * push; pts[2 * j + 1] += ey * push;
              moved++;
            }
          }
        }
      }
      if (!moved) break;
    }
  }

  // Scale a component into a box of side 14 * sqrt(size) (about 10 units between
  // nodes), fan out nodes sharing one point (leaves of one hub get the same
  // coordinates in both methods) on a golden-angle spiral, push apart overlaps
  function normalizeComponent(xy, m) {
    const side = 10 * Math.sqrt(m) * 1.4;
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    for (let i = 0; i < m; i++) {
      const x = xy[2 * i], y = xy[2 * i + 1];
      if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
    }
    const span = Math.max(x1 - x0, y1 - y0) || 1, cx = (x0 + x1) / 2, cy = (y0 + y1) / 2;
    const pts = new Float64Array(2 * m);
    for (let i = 0; i < m; i++) {
      pts[2 * i] = ((xy[2 * i] - cx) / span) * side;
      pts[2 * i + 1] = ((xy[2 * i + 1] - cy) / span) * side;
    }
    // nodes on one point = same cell of 2 x 2 units (sorted by cell, then index)
    const key = new Float64Array(m), order = new Uint32Array(m);
    const cols = Math.ceil(side / 2) + 4;
    for (let i = 0; i < m; i++) {
      key[i] = (Math.round(pts[2 * i + 1] / 2) + cols) * (2 * cols + 1) + Math.round(pts[2 * i] / 2) + cols;
      order[i] = i;
    }
    order.sort((a, b) => key[a] - key[b] || a - b);
    for (let a = 0; a < m;) {
      let b = a + 1;
      while (b < m && key[order[b]] === key[order[a]]) b++;
      if (b - a > 1) {
        const first = order[a], fx = pts[2 * first], fy = pts[2 * first + 1];
        for (let q = a; q < b; q++) {
          const i = order[q], k = q - a, r = 5 * Math.sqrt(k + 0.5), ang = k * 2.399963;
          pts[2 * i] = fx + r * Math.cos(ang);
          pts[2 * i + 1] = fy + r * Math.sin(ang);
        }
      }
      a = b;
    }
    separate(pts, m, 6, m > 100000 ? 4 : 12);
    return pts;
  }

  // Shelf packing of the components (largest first), rows about as wide as the
  // square root of their total area; y down
  function pack(n, parts) {
    const out = new Float32Array(2 * n);
    const boxes = parts.map(({ nodes, xy }) => {
      const m = nodes.length;
      let pts;
      if (!xy) { pts = new Float64Array(2 * m); for (let k = 0; k < m; k++) pts[2 * k] = k * 10; }
      else pts = normalizeComponent(xy, m);
      let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
      for (let k = 0; k < m; k++) {
        const x = pts[2 * k], y = pts[2 * k + 1];
        if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
      }
      return { nodes, pts, x0, y0, w: x1 - x0, h: y1 - y0 };
    });
    const gap = 30;
    let area = 0;
    for (const b of boxes) area += (b.w + gap) * (b.h + gap);
    const rowWidth = Math.max(boxes[0] ? boxes[0].w : 0, Math.sqrt(area) * 1.3);
    let cx = 0, cy = 0, rowH = 0;
    for (const b of boxes) {
      if (cx > 0 && cx + b.w > rowWidth) { cx = 0; cy += rowH + gap; rowH = 0; }
      for (let k = 0; k < b.nodes.length; k++) {
        const v = b.nodes[k];
        out[2 * v] = cx + (b.pts[2 * k] - b.x0);
        out[2 * v + 1] = cy + (b.pts[2 * k + 1] - b.y0);
      }
      cx += b.w + gap;
      rowH = Math.max(rowH, b.h);
    }
    return out;
  }

  function spectral(inp) {
    const n = inp.n, G = adjacency(n, inp.src, inp.dst), local = new Uint32Array(n);
    const parts = components(n, G).map((c) => ({ nodes: c, xy: c.length < 3 ? null : spectralComponent(G, c, local) }));
    return pack(n, parts);
  }

  function reduction(inp) {
    const n = inp.n, G = adjacency(n, inp.src, inp.dst);
    const dist = new Int32Array(n).fill(-1), queue = new Uint32Array(n);
    const parts = components(n, G).map((c) => ({ nodes: c, xy: c.length < 3 ? null : pivotMdsComponent(G, c, dist, queue) }));
    return pack(n, parts);
  }

  function compute(algo, inp, opts = {}) {
    if (!inp.n) return new Float32Array(0);
    if (algo === "hierarchical") return hierarchical(inp, opts);
    if (algo === "circular") return circular(inp, opts);
    if (algo === "spectral") return spectral(inp);
    if (algo === "reduction") return reduction(inp);
    throw new Error(`Unknown layout: ${algo}`);
  }

  root.WebLayouts = { compute };

  if (typeof WorkerGlobalScope !== "undefined" && root instanceof WorkerGlobalScope) {
    root.onmessage = (e) => {
      const { algo, input, opts, token } = e.data;
      try {
        const xy = compute(algo, input, opts);
        root.postMessage({ token, xy }, [xy.buffer]);
      } catch (err) {
        root.postMessage({ token, error: String((err && err.message) || err) });
      }
    };
  }
})(typeof self !== "undefined" ? self : this);
