# tests/analyses/test_community.py

"""Community detection (analysis "community") on small graphs whose results can be
checked by hand, without Neo4j.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import tempfile
import unittest
from pathlib import Path

from sigmadft.analyses import runner

from tests.analyses.helpers import FakeWriter, tiny_graph


class CommunityTest(unittest.TestCase):
    """Two triangles (IP 0 with events 1, 2; user 3 with events 4, 5), one bridge
    1-4, a parallel relationship, a self loop, NEXT 2-5 (left out by actor_network)
    and node 6 alone."""

    def setUp(self):
        edges = [(0, 1), (0, 2), (1, 2), (1, 2), (3, 4), (3, 5), (4, 5), (1, 4), (5, 5), (2, 5, "NEXT")]
        self.g = tiny_graph(edges, ["IPAddress", "HTTPRequest", "HTTPRequest", "User", "AuthEvent", "AuthEvent", "Page"])
        self.tmp = tempfile.TemporaryDirectory()
        self.writer = FakeWriter({"stage": "imported", "source_csv": str(Path(self.tmp.name) / "case.csv")})

    def tearDown(self):
        self.tmp.cleanup()

    def run_it(self, **params):
        return runner.run("community", "sigmadft-x", params, writer=self.writer,
                          output_dir=lambda p: Path(self.tmp.name), graph=lambda: self.g,
                          captions=lambda built, idx: [f"n{i}" for i in idx])

    def testAlgorithms(self):
        for algo in ("louvain", "leiden", "labelprop", "infomap"):
            r = self.run_it(algorithm=algo)
            self.assertEqual(r.kind, "node_labels")
            groups = {frozenset(int(i) for i in range(7) if r.labels[i] == c) for c in set(r.labels.tolist())}
            self.assertEqual(groups, {frozenset({0, 1, 2}), frozenset({3, 4, 5}), frozenset({6})}, algo)
            self.assertEqual(r.labels[6], 2, algo)                      # numbered by size, then lowest node
            self.assertEqual((r.groups[0]["hub"], r.groups[1]["hub"]), (0, 3), algo)   # actors first
            self.assertEqual(r.groups[0]["links_inside"], 3, algo)      # parallel pair counted once
            self.assertAlmostEqual(r.groups[0]["density"], 1.0)
            self.assertIsNone(r.groups[2]["density"])

    def testComponentsAndModularity(self):
        r = self.run_it(algorithm="components")
        self.assertEqual(list(r.labels), [0, 0, 0, 0, 0, 0, 1])
        self.assertEqual(r.data["relationships"], 7)                   # linked pairs, without NEXT and the loop
        # Newman modularity of the two triangles (weights: 1-2 counts twice)
        louvain = self.run_it(algorithm="louvain")
        m2 = 2 * 8.0                                                    # 7 pairs, one of weight 2
        k = [2, 4, 3, 2, 3, 2]
        expected = sum(w / m2 - (sum(k[i] for i in c) / m2) ** 2 for w, c in ((2 * 4, (0, 1, 2)), (2 * 3, (3, 4, 5))))
        self.assertAlmostEqual(louvain.data["modularity"], expected)

    def testDeterministic(self):
        a, b = self.run_it(algorithm="leiden"), self.run_it(algorithm="leiden")
        self.assertEqual(list(a.labels), list(b.labels))

    def testSavedFiles(self):
        from sigmadft.analyses import labels
        r = self.run_it()
        doc = labels.read(r.data["labels"])
        self.assertEqual((doc["meta"]["built_at"], doc["meta"]["count"]), ("t1", 3))
        self.assertEqual(list(doc["labels"]), list(r.labels))
        self.assertEqual(doc["meta"]["groups"][0]["hub_name"], "n0")
        with open(r.data["report_csv"], encoding="utf-8") as f:
            rows = list(__import__("csv").DictReader(f))
        self.assertEqual([row["group"] for row in rows], ["C1", "C2", "C3"])
        self.assertEqual((rows[1]["hub"], rows[1]["hub_type"], rows[1]["links_inside"]), ("n3", "User", "3"))


if __name__ == "__main__":
    unittest.main()
