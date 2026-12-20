# src/sigmadft/analyses/community/plugin.py

"""Community detection: groups of nodes that are more linked to each other than to
the rest of the whole case graph, with python-igraph:

  louvain     multilevel modularity optimisation (Blondel et al. 2008), resolution
  leiden      Leiden (Traag et al. 2019) on modularity, resolution
  labelprop   label propagation (Raghavan et al. 2007)
  infomap     map equation (Rosvall & Bergstrom 2008) on the DIRECTED graph
  components  connected components, the simplest grouping

All but Infomap read the graph as undirected; parallel relationships add weight 1
each, self loops are dropped. actor_network leaves out the relationships that only
order or group events (NEXT, FOLLOWED_BY, CONTAINS, FROM_FILE). The random choices
of igraph come from Python's random module, seeded with SEED: the same case gives
the same communities on every run.

Communities are numbered by size (C1 = largest; ties: the one with the lowest node
index first). Each has a hub: the IP address or user with the most relationships
(in the whole structure), else the node with the most. The modularity reported is
Newman's (resolution 1) on the undirected weighted graph, the same for every
algorithm.
"""

import random

import numpy as np

from ..base import Analysis, NodeLabels, Param, ScoreColumn

SEED = 20261202
LEIDEN_ITERATIONS = 2   # igraph's default; until stable (-1) gave the same modularity, 8x slower on wheeler
# Structural relationships and actor labels come from the graph schema
# (rules-graph/_schema.yaml: structural_relations, actor_relations).
ALGORITHMS = [("louvain", "Louvain"), ("leiden", "Leiden"), ("labelprop", "Label Propagation"),
              ("infomap", "Infomap"), ("components", "Connected components")]
ALGO_NAMES = dict(ALGORITHMS)


def infomap_trials(n: int) -> int:
    return 5 if n <= 20000 else 3 if n <= 200000 else 1


def _pairs(n, src, dst, directed=False):
    """Distinct (a, b) pairs without self loops and how many relationships each has
    (undirected: a < b)."""
    a, b = src.astype(np.int64), dst.astype(np.int64)
    keep = a != b
    a, b = a[keep], b[keep]
    if not directed:
        a, b = np.minimum(a, b), np.maximum(a, b)
    key, weight = np.unique(a * n + b, return_counts=True)
    return key // n, key % n, weight.astype(np.float64)


class CommunityDetection(Analysis):
    name = "community"
    title = "Community detection"
    help = "Analysis to find groups of nodes that are closely connected to each other."
    category = "Graph"
    author = "SigmaDFT"
    version = "1.0"
    steps = ["Read the graph", "Find the communities", "Write results"]
    params = [
        Param("algorithm", "choice", default="louvain", label="Algorithm", choices=ALGORITHMS,
              help="How the groups are found."),
        Param("resolution", "float", default=1.0, minimum=0.1, maximum=3.0, label="Resolution",
              help="Louvain and Leiden: higher gives more, smaller groups; lower gives fewer, larger groups."),
        Param("actor_network", "bool", default=True, label="Actor network only",
              help="Leave out the relationships that only order or group events."),
    ]

    def run(self, ctx, algorithm="louvain", resolution=1.0, actor_network=True):
        import igraph

        ctx.step(0, "Reading the case graph…")
        g = ctx.graph()
        n = g.n
        from sigmadft.graph import schema as graph_schema
        schema = graph_schema.current()
        src, dst = g.edges(schema.structural_relations if actor_network else ())
        ua, ub, uw = _pairs(n, src, dst)
        und = igraph.Graph(n=n, edges=np.column_stack((ua, ub)), directed=False)
        und.es["weight"] = uw.tolist()
        links = und.ecount()
        ctx.log(f"{n:,} nodes, {links:,} linked pairs{', actor network' if actor_network else ''}")

        ctx.step(1, f"{ALGO_NAMES[algorithm]}…")
        random.seed(SEED)
        detail = ""
        if algorithm == "louvain":
            memb = und.community_multilevel(weights="weight", resolution=resolution).membership
        elif algorithm == "leiden":
            memb = und.community_leiden(objective_function="modularity", weights="weight",
                                        resolution=resolution, n_iterations=LEIDEN_ITERATIONS).membership
        elif algorithm == "labelprop":
            memb = und.community_label_propagation(weights="weight").membership
        elif algorithm == "infomap":
            da, db, dw = _pairs(n, src, dst, directed=True)
            dg = igraph.Graph(n=n, edges=np.column_stack((da, db)), directed=True)
            dg.es["weight"] = dw.tolist()
            trials = infomap_trials(n)
            found = dg.community_infomap(edge_weights="weight", trials=trials)
            memb = found.membership
            detail = f"codelength {found.codelength:.3f} bits, {trials} trial{'s' if trials > 1 else ''}"
        else:
            memb = und.connected_components().membership
        memb = np.asarray(memb, dtype=np.int64)
        modularity = und.modularity(memb.tolist(), weights="weight") if links else 0.0

        ctx.progress(0.8, "Numbering the communities by size…")
        count = int(memb.max()) + 1 if n else 0
        size = np.bincount(memb, minlength=count)
        first = np.full(count, n, dtype=np.int64)
        np.minimum.at(first, memb, np.arange(n))
        order = np.lexsort((first, -size))                 # by size, then lowest node index
        rank = np.empty(count, dtype=np.int64)
        rank[order] = np.arange(count)
        labels = rank[memb].astype(np.int32)
        size = size[order]
        # hub: an IP address / user with the most relationships, else the node with the most
        deg = np.bincount(g.src, minlength=n) + np.bincount(g.dst, minlength=n)
        actor = np.isin(g.node_label, [k for k, l in enumerate(g.labels) if l in schema.actor_labels])
        by = np.lexsort((np.arange(n), -deg, -actor.astype(np.int64), labels))
        lead = np.ones(n, dtype=bool)
        lead[1:] = labels[by][1:] != labels[by][:-1]
        hubs = np.empty(count, dtype=np.int64)
        hubs[labels[by][lead]] = by[lead]
        same = labels[ua] == labels[ub]
        inside = np.bincount(labels[ua[same]], minlength=count)

        groups = []
        for c in range(count):
            k, e = int(size[c]), int(inside[c])
            groups.append({"name": f"C{c + 1}", "size": k, "hub": int(hubs[c]), "links_inside": e,
                           "density": (e / (k * (k - 1) / 2)) if k > 1 else None,
                           "average_degree": (2 * e / k) if k else None})
        ctx.step(2, "Writing results…")
        how = ALGO_NAMES[algorithm] + (f", resolution {resolution:g}" if algorithm in ("louvain", "leiden") else "")
        return NodeLabels(
            f"{count:,} communities ({how}), modularity {modularity:.3f}", labels, groups, g,
            group_columns=[
                ScoreColumn("links_inside", "links inside", "Linked node pairs inside the community.", integer=True),
                ScoreColumn("density", "density", "Linked pairs inside / all possible pairs."),
                ScoreColumn("average_degree", "average degree", "Average number of linked nodes inside."),
            ],
            algorithm=algorithm, resolution=resolution, actor_network=actor_network, count=count,
            modularity=modularity, detail=detail, nodes=n, relationships=links)
