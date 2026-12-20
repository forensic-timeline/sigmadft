# src/sigmadft/analyses/centrality/plugin.py

"""Centrality ranking: how central each node is in the whole case graph.

The graph is read as undirected and simple (direction ignored, parallel
relationships counted once, self loops dropped), with python-igraph:
  degree       number of distinct neighbours          (normalized: / (n - 1))
  betweenness  Brandes, unweighted                    (normalized: / ((n-1)(n-2)/2))
  pagerank     undirected, damping 0.85
  closeness    harmonic: sum of 1 / distance          (normalized: / (n - 1))
Exact up to EXACT_LIMIT nodes. Above it betweenness and closeness are estimated
from SAMPLES source nodes (Brandes & Pich 2007), fewer on very large graphs
(WORK / (nodes + 2 x relationships), at least MIN_SAMPLES), picked by a seeded
shuffle: the result is the same on every run.

actor_network leaves out the relationships that only order or group events
(NEXT, FOLLOWED_BY, CONTAINS, FROM_FILE), so the ranking follows who did what.
"""

import numpy as np

from ..base import Analysis, NodeScores, Param, ScoreColumn

EXACT_LIMIT = 5000
SAMPLES = 500
MIN_SAMPLES = 50
WORK = 4e8
SEED = 20261202
# Structural relationships come from the graph schema (structural_relations)
_M32 = 0xFFFFFFFF


def _imul(a: int, b: int) -> int:
    return (a * b) & _M32


def _rng(seed: int):
    """mulberry32: the generator the web app used, so the sampled sources match."""
    state = [seed & _M32]

    def next_float() -> float:
        state[0] = (state[0] + 0x6D2B79F5) & _M32
        a = state[0]
        t = _imul(a ^ (a >> 15), 1 | a)
        t = ((t + _imul(t ^ (t >> 7), 61 | t)) & _M32) ^ t
        return ((t ^ (t >> 14)) & _M32) / 4294967296
    return next_float


def sample_sources(n: int, links: int) -> np.ndarray:
    """Seeded Fisher-Yates shuffle of 0..n-1, first k kept."""
    rand = _rng(SEED)
    order = list(range(n))
    for i in range(n - 1, 0, -1):
        j = int(rand() * (i + 1))
        order[i], order[j] = order[j], order[i]
    budget = int(WORK // (n + 2 * links))
    return np.array(order[:max(MIN_SAMPLES, min(SAMPLES, budget))], dtype=np.int64)


def _csr(g):
    """Adjacency of the simple undirected igraph graph as CSR arrays (off, nb)."""
    edges = np.array(g.get_edgelist(), dtype=np.int64).reshape(-1, 2)
    a = np.concatenate((edges[:, 0], edges[:, 1]))
    b = np.concatenate((edges[:, 1], edges[:, 0]))
    order = np.argsort(a, kind="stable")
    off = np.zeros(g.vcount() + 1, dtype=np.int64)
    np.cumsum(np.bincount(a, minlength=g.vcount()), out=off[1:])
    return off, b[order]


def _harmonic_from(off, nb, s, seen, slot, harm):
    """Breadth-first search from s, level by level on numpy arrays: harm[v] += 1 / d(s, v)
    for every node v reached (v != s). seen is all False before and after; slot is a
    scratch int array of n values (repeats in a level are dropped without sorting)."""
    seen[s] = True
    visited = [np.array([s])]
    frontier = visited[0]
    d = 0
    while frontier.size:
        d += 1
        starts, counts = off[frontier], off[frontier + 1] - off[frontier]
        total = int(counts.sum())
        if not total:
            break
        first = np.repeat(starts - np.cumsum(counts) + counts, counts)
        nbrs = nb[first + np.arange(total)]
        nbrs = nbrs[~seen[nbrs]]
        if not nbrs.size:
            break
        pos = np.arange(nbrs.size)
        slot[nbrs] = pos                   # last position of each node wins
        nbrs = nbrs[slot[nbrs] == pos]     # each node once
        seen[nbrs] = True
        harm[nbrs] += 1.0 / d
        visited.append(nbrs)
        frontier = nbrs
    seen[np.concatenate(visited)] = False


class Centrality(Analysis):
    name = "centrality"
    title = "Centrality ranking"
    help = "Analysis to rank the most important nodes by their position in the graph."
    category = "Graph"
    author = "SigmaDFT"
    version = "1.0"
    steps = ["Read the graph", "Compute", "Write results"]
    params = [
        Param("actor_network", "bool", default=True, label="Actor network only",
              help="Leave out the relationships that only order or group events."),
    ]

    def run(self, ctx, actor_network=True):
        import igraph

        ctx.step(0, "Reading the case graph…")
        graph = ctx.graph()
        n = graph.n
        from sigmadft.graph import schema as graph_schema
        structural = graph_schema.current().structural_relations
        src, dst = graph.edges(structural if actor_network else ())
        g = igraph.Graph(n=n, edges=np.column_stack((src, dst)).astype(np.int64), directed=False)
        g.simplify(multiple=True, loops=True)
        links = g.ecount()
        exact = n <= EXACT_LIMIT
        ctx.log(f"{n:,} nodes, {links:,} relationships (undirected, simple)"
                f"{', actor network' if actor_network else ''}")

        ctx.step(1, "Degree and PageRank…", 0.0)
        degree = np.array(g.degree(), dtype=np.float64)
        pagerank = np.array(g.pagerank(directed=False, damping=0.85), dtype=np.float64) if n else np.zeros(0)

        if exact:
            ctx.progress(0.3, "Betweenness (exact)…")
            betweenness = np.array(g.betweenness(directed=False), dtype=np.float64)
            ctx.progress(0.7, "Closeness (exact)…")
            closeness = np.array(g.harmonic_centrality(mode="all", normalized=False), dtype=np.float64)
            samples = n
        else:
            sources = sample_sources(n, links)
            k = len(sources)
            ctx.log(f"Betweenness and closeness from {k} sampled sources")
            betweenness = np.zeros(n)
            closeness = np.zeros(n)
            off, nb = _csr(g)
            seen = np.zeros(n, dtype=bool)
            slot = np.zeros(n, dtype=np.int64)
            batch = 10
            for start in range(0, k, batch):
                part = sources[start:start + batch].tolist()
                betweenness += np.array(g.betweenness(directed=False, sources=part), dtype=np.float64)
                for s in part:
                    _harmonic_from(off, nb, s, seen, slot, closeness)
                ctx.progress(min(1.0, (start + len(part)) / k), f"Sampled sources {start + len(part)}/{k}")
            betweenness *= n / k
            in_sample = np.zeros(n)
            in_sample[sources] = 1
            others = k - in_sample
            closeness = np.where(others > 0, closeness * (n - 1) / np.maximum(others, 1), 0.0)
            samples = k

        pairs = (n - 1) * (n - 2) / 2
        columns = [
            ScoreColumn("degree", "Degree", "Number of distinct linked nodes.",
                        norm=1 / (n - 1) if n > 1 else 0.0, integer=True),
            ScoreColumn("betweenness", "Betweenness", "How often the node lies on the shortest paths between other nodes.",
                        norm=1 / pairs if pairs > 0 else 0.0),
            ScoreColumn("pagerank", "PageRank", "How much the node is linked to by other well-linked nodes.",
                        digits=5),
            ScoreColumn("closeness", "Closeness", "How near the node is to all the other nodes.",
                        norm=1 / (n - 1) if n > 1 else 0.0),
        ]
        ctx.step(2, "Writing results…")
        how = "exact" if exact else f"approx. ({samples} sampled sources)"
        return NodeScores(
            f"Ranked {n:,} nodes on {links:,} relationships, {how}",
            columns, {"degree": degree, "betweenness": betweenness, "pagerank": pagerank,
                      "closeness": closeness},
            graph, sort_by="betweenness",
            nodes=n, relationships=links, exact=exact, samples=samples, actor_network=actor_network)
