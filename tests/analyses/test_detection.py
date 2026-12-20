# tests/analyses/test_detection.py

"""Anomaly detection (analysis "anomaly", sigmadft/analyses/detection): the plugin
on dataset/sample.csv writes the same files as the SigmaDFT pipeline (skipped when
dataset/ is not there; it is not in git).

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import json
import tempfile
import unittest
from pathlib import Path

from sigmadft import pipeline
from sigmadft.analyses import runner
from sigmadft.analyses.base import RUNS_PROPERTY, run_records

from tests.analyses.helpers import SAMPLE, FakeWriter, Recorder


@unittest.skipUnless(SAMPLE.is_file(), "dataset/sample.csv not found")
class DetectionTest(unittest.TestCase):
    """The plugin gives the same files as the pipeline steps of the sigmadft CLI (-s all -d)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name)
        # reference: the pipeline steps of the sigmadft CLI (-s all -d)
        low = pipeline.build_low_timeline(str(SAMPLE), decode=True)
        cls.merged = pipeline.detect(low, pipeline.load_rules("all"))
        cls.ref = cls.out / "ref"
        cls.ref.mkdir()
        pipeline.write_timeline(cls.merged, str(cls.ref / "all_decoded_sample.json"))
        pipeline.write_timeline(cls.merged, str(cls.ref / "all_decoded_sample.csv"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_plugin(self, name, writer, params, folder):
        rec = Recorder()
        result = runner.run(name, "sigmadft-sample", params, writer=writer,
                            output_dir=lambda csv_path: folder, reporter=rec)
        return result, rec

    def testSameAsPipeline(self):
        folder = self.out / "plugin"
        writer = FakeWriter({"stage": "reconstructed", "source_csv": str(SAMPLE), "decode": True,
                             RUNS_PROPERTY: json.dumps({"reconstruction": {"summary": "old"}})})
        result, rec = self.run_plugin("anomaly", writer, {"rules": "all"}, folder)
        for ext in (".json", ".csv"):
            name = f"all_decoded_sample{ext}"
            self.assertEqual((folder / name).read_bytes(), (self.ref / name).read_bytes(), name)
        self.assertEqual(result.kind, "graph")
        self.assertEqual(writer.case["stage"], "detected")
        self.assertEqual(writer.calls, ["clear_detection"])
        self.assertEqual(len(writer.annotated), len(self.merged.events))
        self.assertEqual(result.data["events"], pipeline.detected_count(writer.annotated))
        self.assertEqual(rec.steps, [0, 1, 2, 3])
        records = run_records(writer.case)
        self.assertEqual(records["anomaly"]["params"], {"rules": "all"})
        self.assertNotIn("reconstruction", records)   # made from the previous detection


if __name__ == "__main__":
    unittest.main()
