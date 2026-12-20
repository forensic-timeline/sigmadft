# src/sigmadft/analyses/event_path/plugin.py

"""Event path: every shortest path between a start and an end node of the whole
case graph, read as undirected (an IP REQUESTs an event that a user is RELATED_TO).

  actor_network  leave out the relationships that only order or group events
                 (NEXT, FOLLOWED_BY, CONTAINS, FROM_FILE)
  anomaly_only   events and high-level events INSIDE a path must be anomalies
                 (rule level low or higher, or no level); the ends are free.
                 Only used once the case has been through anomaly detection.

Breadth-first search from the start, level by level, keeping every predecessor
on a shortest path (a DAG): the number of shortest paths is counted in full, the
first MAX_PATHS of them are listed (predecessors in index order, so the list is
the same on every run). The result keeps the nodes of the listed paths and every
relationship between two consecutive nodes of a path.

start and end are node indexes of the structure the web app draws; built_at, when
given, must name that structure (the indexes of another one mean other nodes).
"""

import numpy as np

from ..base import Analysis, AnalysisError, Param, Subgraph

MAX_PATHS = 50
# Structural relationships and event labels come from the graph schema
# (rules-graph/_schema.yaml: structural_relations, events) plus HighLevelEvent.
FLAG_ANOMALY = 2


def _csr(n, src, dst, eid):
    """Undirected adjacency: for node v, nbr[off[v]:off[v+1]] with the index of the
    relationship of each entry in rel[...]."""
    a = np.concatenate((src, dst)).astype(np.int64)
    b = np.concatenate((dst, src)).astype(np.int64)
    r = np.concatenate((eid, eid)).astype(np.int64)
    order = np.argsort(a, kind="stable")
    off = np.zeros(n + 1, dtype=np.int64)
    np.cumsum(np.bincount(a, minlength=n), out=off[1:])
    return off, b[order], r[order]


def _gather(off, frontier):
    """Positions in the CSR arrays of every entry of the nodes of frontier, and
    the node each one belongs to."""
    starts, counts = off[frontier], off[frontier + 1] - off[frontier]
    total = int(counts.sum())
    first = np.repeat(starts - np.cumsum(counts) + counts, counts)
    return first + np.arange(total), np.repeat(frontier, counts)


def shortest_paths(n, src, dst, eid, start, end, passable, max_paths=MAX_PATHS):
    """{length, count, paths, edges} or None when end cannot be reached.
    passable[w]: w may be inside a path (the end always may)."""
    if start == end:
        return {"length": 0, "count": 1, "paths": [[start]], "edges": []}
    off, nbr, rel = _csr(n, src, dst, eid)
    ok = passable.copy()
    ok[end] = True
    dist = np.full(n, -1, dtype=np.int64)
    count = np.zeros(n, dtype=np.float64)
    dist[start], count[start] = 0, 1.0
    frontier = np.array([start], dtype=np.int64)
    levels = []                                  # (v, w) predecessor pairs per level
    d = 0
    while frontier.size and dist[end] < 0:
        pos, v = _gather(off, frontier)
        w = nbr[pos]
        keep = (w != v) & (dist[w] < 0) & ok[w]
        v, w = v[keep], w[keep]
        if not w.size:
            break
        key = np.unique(v * n + w)               # each (predecessor, node) pair once
        v, w = key // n, key % n
        d += 1
        new = np.unique(w)
        dist[new] = d
        np.add.at(count, w, count[v])
        levels.append((v, w))
        frontier = new
    if dist[end] < 0:
        return None

    preds = {}                                   # only the nodes on a path back from end
    needed = np.array([end], dtype=np.int64)
    for v, w in reversed(levels):
        on = np.isin(w, needed)
        for a, b in zip(v[on].tolist(), w[on].tolist()):
            preds.setdefault(b, []).append(a)
        needed = np.unique(v[on])
    for b in preds:
        preds[b].sort()

    paths = []

    def walk(node, tail):
        if len(paths) >= max_paths:
            return
        if node == start:
            paths.append([start] + tail)
            return
        for q in preds[node]:
            walk(q, [node] + tail)

    walk(end, [])
    edges = set()
    for path in paths:
        for a, b in zip(path, path[1:]):
            lo, hi = off[a], off[a + 1]
            edges.update(rel[lo:hi][nbr[lo:hi] == b].tolist())
    return {"length": int(dist[end]), "count": float(count[end]), "paths": paths, "edges": sorted(edges)}


class EventPath(Analysis):
    name = "event-path"
    title = "Event path"
    help = "Analysis of the shortest paths that connect two nodes through events."
    category = "Graph"
    author = "SigmaDFT"
    version = "1.0"
    steps = ["Read the graph", "Find the paths", "Write results"]
    params = [
        Param("start", "int", minimum=0, label="Start", help="The node the paths start from."),
        Param("end", "int", minimum=0, label="End", help="The node the paths end at."),
        Param("actor_network", "bool", default=True, label="Actor network only",
              help="Leave out the relationships that only order or group events."),
        Param("anomaly_only", "bool", default=True, label="Through anomaly events only",
              help="Only anomaly events may be inside a path."),
        Param("built_at", "str", default="", label="Graph version",
              help="The graph the start and end were picked on; empty = the current one."),
    ]

    def run(self, ctx, start=None, end=None, actor_network=True, anomaly_only=True, built_at=""):
        if start is None or end is None:
            raise AnalysisError("Choose a start and an end node.")
        ctx.step(0, "Reading the case graph…")
        graph = ctx.graph()
        if built_at and built_at != graph.built_at:
            raise AnalysisError("The case changed since the nodes were picked: load it again.", 409)
        for which, i in (("start", start), ("end", end)):
            if i >= graph.n:
                raise AnalysisError(f"Parameter '{which}': no node {i} (the case has {graph.n:,} nodes).")

        from sigmadft.graph import schema as graph_schema
        schema = graph_schema.current()
        event_labels = ("HighLevelEvent",) + schema.all_event_labels
        detected = ctx.case.get("stage") in ("detected", "reconstructed")
        anomaly_only = bool(anomaly_only and detected)
        keep = ~np.isin(graph.edge_type, np.array(
            [k for k, t in enumerate(graph.rel_types) if actor_network and t in schema.structural_relations], dtype=np.uint8))
        eid = np.flatnonzero(keep)
        if anomaly_only:
            event_label = np.isin(np.arange(len(graph.labels)),
                                  [k for k, l in enumerate(graph.labels) if l in event_labels])
            passable = ~event_label[graph.node_label] | ((graph.node_flags & FLAG_ANOMALY) != 0)
        else:
            passable = np.ones(graph.n, dtype=bool)

        ctx.step(1, "Finding the shortest paths…")
        res = shortest_paths(graph.n, graph.src[keep], graph.dst[keep], eid, int(start), int(end), passable)
        name_from, name_to = ctx.captions([int(start), int(end)])
        how = ", ".join(x for x in ("actor network" if actor_network else "all relationships",
                                     "anomaly events only" if anomaly_only else "") if x)
        facts = dict(start=int(start), end=int(end), name_from=name_from, name_to=name_to, how=how,
                     actor_network=bool(actor_network), anomaly_only=anomaly_only)
        ctx.step(2, "Writing results…")
        if res is None:
            return Subgraph(f"No path from {name_from} to {name_to} ({how})", [], [], graph, paths=[],
                            found=False, length=None, count=0, listed=0, node_count=0, relationship_count=0, **facts)
        nodes = sorted({v for p in res["paths"] for v in p})
        count = res["count"]
        count = int(count) if count.is_integer() else count
        summary = (f"{count:,} shortest path{'' if count == 1 else 's'} of {res['length']} "
                   f"step{'' if res['length'] == 1 else 's'} from {name_from} to {name_to}, {len(nodes):,} nodes")
        return Subgraph(summary, nodes, res["edges"], graph, paths=res["paths"], found=True,
                        length=res["length"], count=count, listed=len(res["paths"]), node_count=len(nodes),
                        relationship_count=len(res["edges"]), **facts)
