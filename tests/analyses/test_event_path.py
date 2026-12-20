# tests/analyses/test_event_path.py

"""Event path (analysis "event-path") on small graphs whose results can be
checked by hand, without Neo4j.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import tempfile
import unittest
from pathlib import Path

from sigmadft.analyses import AnalysisError, runner
from sigmadft.analyses.base import run_records

from tests.analyses.helpers import FakeWriter, tiny_graph


class EventPathTest(unittest.TestCase):
    """IP 0 -> events 1 (anomaly) and 2 (not) -> user 3 (two shortest paths), a
    parallel relationship 1-3, and NEXT 0-3 left out by actor_network."""

    def setUp(self):
        self.g = tiny_graph([(0, 1), (0, 2), (1, 3), (1, 3), (2, 3), (0, 3, "NEXT")],
                            ["IPAddress", "HTTPRequest", "HTTPRequest", "User"], flags=[0, 2, 0, 0])
        self.tmp = tempfile.TemporaryDirectory()
        self.writer = FakeWriter({"stage": "detected", "source_csv": str(Path(self.tmp.name) / "case.csv")})

    def tearDown(self):
        self.tmp.cleanup()

    def run_it(self, **params):
        return runner.run("event-path", "sigmadft-x", params, writer=self.writer,
                          output_dir=lambda p: Path(self.tmp.name), graph=lambda: self.g,
                          captions=lambda built, idx: [f"node{i}" for i in idx])

    def testAllShortestPaths(self):
        r = self.run_it(start=0, end=3, anomaly_only=False)
        self.assertEqual(r.kind, "subgraph")
        self.assertEqual(r.paths, [[0, 1, 3], [0, 2, 3]])
        self.assertEqual(r.nodes, [0, 1, 2, 3])
        self.assertEqual(r.edges, [0, 1, 2, 3, 4])          # both parallel relationships 1-3
        self.assertEqual((r.data["count"], r.data["length"]), (2, 2))

    def testAnomalyOnly(self):
        r = self.run_it(start=0, end=3)                      # event 2 is not an anomaly
        self.assertEqual(r.paths, [[0, 1, 3]])
        self.assertEqual(r.data["how"], "actor network, anomaly events only")

    def testAllRelationships(self):
        r = self.run_it(start=0, end=3, actor_network=False)
        self.assertEqual((r.paths, r.edges), ([[0, 3]], [5]))

    def testNotDetectedIgnoresAnomalyOnly(self):
        self.writer.case["stage"] = "imported"
        r = self.run_it(start=0, end=3)
        self.assertEqual(len(r.paths), 2)
        self.assertFalse(r.data["anomaly_only"])

    def testNoPath(self):
        self.g = tiny_graph([(0, 1)], ["IPAddress", "HTTPRequest", "User"], flags=[0, 2, 0])
        r = self.run_it(start=0, end=2)
        self.assertFalse(r.data["found"])
        self.assertEqual((r.nodes, r.edges), ([], []))
        self.assertTrue(r.summary.startswith("No path from node0 to node2"))

    def testChecks(self):
        with self.assertRaises(AnalysisError):
            self.run_it(end=3)                               # no start
        with self.assertRaises(AnalysisError):
            self.run_it(start=0, end=9)                      # no such node
        with self.assertRaises(AnalysisError) as e:
            self.run_it(start=0, end=3, built_at="older")    # picked on another structure
        self.assertEqual(e.exception.status, 409)

    def testSavedFiles(self):
        from sigmadft.analyses import subgraph
        r = self.run_it(start=0, end=3, anomaly_only=False)
        doc = subgraph.read(r.data["subgraph"])
        self.assertEqual((doc["built_at"], doc["nodes"], doc["paths"]), ("t1", [0, 1, 2, 3], [[0, 1, 3], [0, 2, 3]]))
        with open(r.data["report_csv"], encoding="utf-8") as f:
            rows = list(__import__("csv").DictReader(f))
        self.assertEqual([(row["path"], row["step"], row["node"]) for row in rows][:3],
                         [("1", "0", "node0"), ("1", "1", "node1"), ("1", "2", "node3")])
        self.assertEqual(rows[1]["node_type"], "HTTPRequest")
        self.assertEqual(run_records(self.writer.case)["event-path"]["params"]["start"], 0)


if __name__ == "__main__":
    unittest.main()
