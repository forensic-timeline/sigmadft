/* Attack path analysis for graph2web (Analysis, Attack path).
 * All shortest paths between two nodes, by BFS on the graph read as undirected
 * (relationship direction ignored: an IP REQUESTs an event that a user is RELATED_TO).
 * allowNode limits the inner nodes of a path (the two ends always count); allowEdge
 * limits the relationships. Paths are listed from the predecessor DAG of the BFS, at
 * most maxPaths of them; count is the number of shortest paths (may be larger).
 * Pure function on a graphology graph, no DOM. shortest() returns
 * {length, count, paths: [[id, ...]], edges: [edge id, ...], truncated} or null.
 */
(function (root) {
  "use strict";

  function shortest(g, from, to, opts = {}) {
    const maxPaths = opts.maxPaths || 50;
    const allowNode = opts.allowNode || (() => true);
    const allowEdge = opts.allowEdge || (() => true);
    if (!g.hasNode(from) || !g.hasNode(to)) return null;
    if (from === to) return { length: 0, count: 1, paths: [[from]], edges: [], truncated: false };

    const passable = (id) => id === to || allowNode(id, g.getNodeAttributes(id));
    const dist = new Map([[from, 0]]), count = new Map([[from, 1]]), preds = new Map();
    let frontier = [from];
    while (frontier.length && !dist.has(to)) {
      const next = [];
      for (const v of frontier) {
        const dv = dist.get(v);
        g.forEachEdge(v, (e, a, s, t) => {
          const w = s === v ? t : s;
          if (w === v || !allowEdge(e, a) || !passable(w)) return;
          if (!dist.has(w)) { dist.set(w, dv + 1); count.set(w, 0); preds.set(w, new Set()); next.push(w); }
          if (dist.get(w) === dv + 1 && !preds.get(w).has(v)) {
            preds.get(w).add(v);
            count.set(w, count.get(w) + count.get(v));
          }
        });
      }
      frontier = next;
    }
    if (!dist.has(to)) return null;

    // Paths from the end back to the start over the predecessors, in a stable order
    const paths = [];
    const walk = (v, tail) => {
      if (paths.length >= maxPaths) return;
      if (v === from) { paths.push([from, ...tail]); return; }
      for (const p of [...preds.get(v)].sort()) walk(p, [v, ...tail]);
    };
    walk(to, []);

    // Every allowed relationship between consecutive nodes of a listed path
    const edges = new Set();
    for (const path of paths) {
      for (let i = 1; i < path.length; i++) {
        const a = path[i - 1], b = path[i];
        g.forEachEdge(a, b, (e, attrs) => { if (allowEdge(e, attrs)) edges.add(e); });
        g.forEachEdge(b, a, (e, attrs) => { if (allowEdge(e, attrs)) edges.add(e); });
      }
    }
    const total = count.get(to);
    return { length: dist.get(to), count: total, paths, edges: [...edges], truncated: total > paths.length };
  }

  root.GraphPaths = { shortest };
})(typeof self !== "undefined" ? self : this);
