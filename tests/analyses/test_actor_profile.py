# tests/analyses/test_actor_profile.py

"""Actor profile (analysis "actor-profile") on small graphs whose results can be
checked by hand, without Neo4j.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import json
import tempfile
import unittest
from pathlib import Path

from sigmadft.analyses import runner

from tests.analyses.helpers import FakeWriter


class ActorProfileTest(unittest.TestCase):
    """IP 0 REQUESTs events 2 (detected) and 3 (unrecognized), each TO_PAGE page 4;
    user 1 PERFORMED event 3 too (a linked actor) and event 5, which RUN_AS user 6
    (a target); HLE 7 CONTAINS event 2."""

    def setUp(self):
        import numpy as np
        from sigmadft.analyses.graphdata import EventAttrs, GraphData, NodeTimes
        labels = ["IPAddress", "User", "HTTPRequest", "HTTPRequest", "Page", "AuthEvent", "User", "HighLevelEvent"]
        names = sorted(set(labels))
        rels = ["REQUEST", "PERFORMED", "TO_PAGE", "RUN_AS", "CONTAINS"]
        edges = [(0, 2, "REQUEST"), (0, 3, "REQUEST"), (2, 4, "TO_PAGE"), (3, 4, "TO_PAGE"),
                 (1, 3, "PERFORMED"), (1, 5, "PERFORMED"), (5, 6, "RUN_AS"), (7, 2, "CONTAINS")]
        meta = {"nodes": 8, "edges": len(edges), "labels": names, "rel_types": rels, "built_at": "t1"}
        flags = [0, 0, 1 | 2, 1 | 4, 0, 1 | 2, 0, 0]
        self.g = GraphData(meta, np.array([names.index(l) for l in labels], np.uint8), np.array(flags, np.uint8),
                           np.array([e[0] for e in edges], np.uint32), np.array([e[1] for e in edges], np.uint32),
                           np.array([rels.index(e[2]) for e in edges], np.uint8))
        nan = float("nan")
        t = np.array([nan, nan, 100.0, 3700.0, nan, 50.0, nan, nan])
        self.times = NodeTimes({"built_at": "t1"}, t, t, np.zeros(8, np.uint32), np.zeros(8, np.uint32))
        u4 = lambda v: np.array(v, np.uint32)
        self.attrs = EventAttrs({"built_at": "t1", "types": ["Web Shell", "unrecognized", "Sudo"],
                                 "user_agents": ["curl"], "services": ["sudo"], "log_files": ["access.log", "auth.log"]},
                                u4([0, 0, 1, 2, 0, 3, 0, 0]), u4([0, 0, 1, 1, 0, 0, 0, 0]), u4([0, 0, 0, 0, 0, 1, 0, 0]),
                                u4([0, 0, 1, 1, 0, 2, 0, 0]), np.array([0, 0, 4, 0, 0, 2, 0, 0], np.uint8))
        self.tmp = tempfile.TemporaryDirectory()
        self.writer = FakeWriter({"stage": "detected", "source_csv": str(Path(self.tmp.name) / "case.csv")})

    def tearDown(self):
        self.tmp.cleanup()

    def run_it(self):
        return runner.run("actor-profile", "sigmadft-x", {}, writer=self.writer,
                          output_dir=lambda p: Path(self.tmp.name), graph=lambda: self.g,
                          captions=lambda built, idx: [f"n{i}" for i in idx],
                          times=lambda: self.times, attrs=lambda: self.attrs)

    def testRows(self):
        r = self.run_it()
        self.assertEqual(r.kind, "table")
        ip, user = r.rows[0], r.rows[1]          # ranked by anomaly activity: IP 1, user 1, user 6 none
        self.assertEqual((ip["actor"], ip["_node"]), ("n0", 0))
        self.assertEqual((ip["anomaly activity"], ip["unrecognized activity"], ip["total activities"]), (1, 1, 2))
        self.assertEqual((ip["first seen"], ip["last seen"], ip["active span"]),
                         ("1970/01/01 00:01:40", "1970/01/01 01:01:40", "1 h"))
        self.assertEqual(ip["highest level"], "high")
        self.assertEqual(ip["top event types"], "Web Shell (1); unrecognized (1)")
        self.assertEqual((ip["linked actors"], ip["pages"], ip["user agents"], ip["high-level events"]),
                         ("User: n1", 1, 1, 1))
        self.assertEqual((user["actor"], user["targets"], user["linked actors"]), ("n1", "n6", "IP: n0"))
        self.assertEqual(r.rows[2]["actor"], "n6")
        self.assertEqual(r.rows[2]["total activities"], 0)
        self.assertEqual(r.details[0]["lists"]["pages"], [["n4", 2]])
        self.assertEqual(r.details[1]["lists"]["log files"], [["access.log", 1], ["auth.log", 1]])

    def testNotDetected(self):
        self.writer.case["stage"] = "imported"
        r = self.run_it()
        self.assertEqual(r.rows[0]["anomaly activity"], "-")
        self.assertIsNone(r.details[0]["anomaly"])

    def testSavedFiles(self):
        from sigmadft.analyses import table
        r = self.run_it()
        doc = table.read(r.data["table"])
        self.assertEqual((doc["built_at"], len(doc["rows"]), doc["rows"][0]["_node"]), ("t1", 3, 0))
        with open(r.data["report_csv"], encoding="utf-8") as f:
            rows = list(__import__("csv").DictReader(f))
        self.assertEqual(list(rows[0])[:2], ["actor", "actor_type"])
        self.assertNotIn("_node", rows[0])
        with open(r.data["report_json"], encoding="utf-8") as f:
            self.assertEqual(json.load(f)["1"]["targets"], "n6")


if __name__ == "__main__":
    unittest.main()
