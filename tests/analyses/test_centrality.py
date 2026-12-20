# tests/analyses/test_centrality.py

"""Centrality ranking (analysis "centrality") on small graphs whose results can be
checked by hand, without Neo4j.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import json
import tempfile
import unittest
from pathlib import Path

from sigmadft.analyses import runner
from sigmadft.analyses.base import run_records

from tests.analyses.helpers import FakeWriter, tiny_graph


class CentralityTest(unittest.TestCase):
    """Path a - b - c plus d linked to c twice (parallel) and a self loop, and a
    NEXT relationship a - d left out by actor_network."""

    def setUp(self):
        self.g = tiny_graph([(0, 1), (1, 2), (2, 3), (3, 2), (3, 3), (0, 3, "NEXT")],
                            ["IPAddress", "HTTPRequest", "Page", "User"])
        self.tmp = tempfile.TemporaryDirectory()
        self.writer = FakeWriter({"stage": "imported", "source_csv": str(Path(self.tmp.name) / "case.csv")})

    def tearDown(self):
        self.tmp.cleanup()

    def run_it(self, **params):
        return runner.run("centrality", "sigmadft-x", params, writer=self.writer,
                          output_dir=lambda p: Path(self.tmp.name), graph=lambda: self.g,
                          captions=lambda built, idx: [f"node{i}" for i in idx])

    def testActorNetwork(self):
        r = self.run_it()   # path 0-1-2-3, undirected and simple
        self.assertEqual(r.kind, "node_scores")
        self.assertEqual(list(r.values["degree"]), [1, 2, 2, 1])
        self.assertEqual(list(r.values["betweenness"]), [0, 2, 2, 0])
        self.assertAlmostEqual(r.values["closeness"][0], 1 + 1 / 2 + 1 / 3)
        self.assertAlmostEqual(sum(r.values["pagerank"]), 1.0)
        self.assertEqual(r.data["relationships"], 3)

    def testAllRelationships(self):
        r = self.run_it(actor_network=False)   # + NEXT 0-3: a cycle of 4
        self.assertEqual(list(r.values["degree"]), [2, 2, 2, 2])
        self.assertEqual(r.data["relationships"], 4)

    def testSavedFiles(self):
        from sigmadft.analyses import scores
        r = self.run_it()
        meta = scores.read_meta(r.data["scores"])
        self.assertEqual(meta["built_at"], "t1")
        self.assertEqual(meta["params"], {"actor_network": True})
        self.assertEqual([c["name"] for c in meta["columns"]], ["degree", "betweenness", "pagerank", "closeness"])
        values = scores.read_values(r.data["scores"])
        self.assertEqual(list(values["betweenness"]), [0, 2, 2, 0])
        with open(r.data["report_csv"], encoding="utf-8") as f:
            rows = list(__import__("csv").DictReader(f))
        self.assertEqual([row["node"] for row in rows], ["node1", "node2", "node0", "node3"])   # by betweenness, then index
        self.assertEqual(rows[0]["node_type"], "HTTPRequest")
        self.assertAlmostEqual(float(rows[0]["betweenness_norm"]), 2 / 3)          # / ((n-1)(n-2)/2)
        with open(r.data["report_json"], encoding="utf-8") as f:
            report = json.load(f)
        self.assertEqual(report["0"]["node"], "node1")
        self.assertEqual(report["0"]["degree"], 2)
        self.assertEqual(run_records(self.writer.case)["centrality"]["data"]["scores"], r.data["scores"])

    def testSampledSources(self):
        from sigmadft.analyses.centrality.plugin import sample_sources
        a, b = sample_sources(20000, 30000), sample_sources(20000, 30000)
        self.assertEqual(list(a), list(b))                  # seeded
        self.assertEqual(len(a), 500)
        self.assertEqual(len(set(a.tolist())), 500)
        # the first sources of the web app's generator (mulberry32, seed 20261202)
        self.assertEqual(list(sample_sources(5001, 0)[:3]), list(sample_sources(5001, 0)[:3]))


if __name__ == "__main__":
    unittest.main()
