# tests/analyses/test_framework.py

"""Tests of the analysis plugin framework (sigmadft.analyses): registry,
parameters, requirements and status, without Neo4j.

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import json
import unittest

from sigmadft import analyses, pipeline
from sigmadft.analyses import AnalysisError, Param, runner


class RegistryTest(unittest.TestCase):
    def testDiscovery(self):
        names = analyses.names()
        self.assertIn("anomaly", names)
        self.assertIn("reconstruction", names)
        self.assertIn("centrality", names)
        self.assertLess(names.index("anomaly"), names.index("reconstruction"))   # requirement first
        self.assertNotIn("my-analysis", names)                                     # _template.py

    def testUnknown(self):
        with self.assertRaises(AnalysisError) as cm:
            analyses.get("nope")
        self.assertEqual(cm.exception.status, 404)

    def testDependents(self):
        self.assertEqual(analyses.dependents("anomaly"), ["reconstruction"])
        self.assertEqual(analyses.dependents("reconstruction"), [])

    def testDescribe(self):
        d = analyses.get("reconstruction").describe()
        self.assertEqual(d["requires"], ["anomaly"])
        self.assertEqual([c["value"] for c in d["params"][0]["choices"]], list(pipeline.HLE_LEVELS))
        json.dumps(d)   # serialisable for the API


class ParamTest(unittest.TestCase):
    def testTypes(self):
        self.assertTrue(Param("a", "bool").parse("yes"))
        self.assertEqual(Param("a", "int", minimum=1, maximum=5).parse("3"), 3)
        self.assertEqual(Param("a", "float").parse(2), 2.0)
        self.assertEqual(Param("a", "choice", choices=["x", "y"]).parse("y"), "y")
        multi = Param("a", "multichoice", choices=["x", "y", "z"])
        self.assertEqual(multi.parse("z, x"), ["x", "z"])       # order of the choices
        self.assertEqual(multi.parse(["y"]), ["y"])
        self.assertIsNone(multi.parse(None))                    # default

    def testInvalid(self):
        for param, value in [(Param("a", "int", maximum=5), 9), (Param("a", "int"), "x"),
                             (Param("a", "bool"), "maybe"), (Param("a", "choice", choices=["x"]), "y"),
                             (Param("a", "multichoice", choices=["x"]), []),
                             (Param("a", "multichoice", choices=["x"]), "x,q")]:
            with self.assertRaises(AnalysisError):
                param.parse(value)

    def testUnknownParam(self):
        with self.assertRaises(AnalysisError):
            analyses.get("anomaly").check_params({"rule": "all"})


class RunnerTest(unittest.TestCase):
    def testRequirement(self):
        with self.assertRaises(AnalysisError) as cm:
            runner.prepare("reconstruction", {}, {"stage": "imported"})
        self.assertEqual(cm.exception.status, 409)
        analysis, params = runner.prepare("reconstruction", {"levels": ["high"]}, {"stage": "detected"})
        self.assertEqual(params, {"levels": ["high"]})

    def testNoCase(self):
        with self.assertRaises(AnalysisError) as cm:
            runner.prepare("anomaly", {}, {})
        self.assertEqual(cm.exception.status, 409)

    def testStatus(self):
        st = runner.status("reconstruction", {"stage": "detected"})
        self.assertFalse(st["done"])
        self.assertTrue(st["ready"])
        st = runner.status("reconstruction", {"stage": "imported"})
        self.assertEqual(st["missing"], ["anomaly"])


if __name__ == "__main__":
    unittest.main()
