# tests/analyses/test_reconstruction.py

"""Event reconstruction (analysis "reconstruction", sigmadft/analyses/reconstruction):
on a detection of dataset/sample.csv the plugin builds the same high-level events as
the SigmaDFT pipeline (skipped when dataset/ is not there).

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m unittest discover -s tests -t . -v
"""

import tempfile
import unittest
from pathlib import Path

from sigmadft import pipeline
from sigmadft.analyses import runner
from sigmadft.analyses.base import run_records

from tests.analyses.helpers import SAMPLE, FakeWriter, Recorder


@unittest.skipUnless(SAMPLE.is_file(), "dataset/sample.csv not found")
class ReconstructionTest(unittest.TestCase):
    """High-level events of the anomalies only, from the plugin and from the pipeline."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name)
        # reference: the detection of the sigmadft CLI (-s all -d)
        low = pipeline.build_low_timeline(str(SAMPLE), decode=True)
        cls.merged = pipeline.detect(low, pipeline.load_rules("all"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_plugin(self, name, writer, params, folder):
        rec = Recorder()
        result = runner.run(name, "sigmadft-sample", params, writer=writer,
                            output_dir=lambda csv_path: folder, reporter=rec)
        return result, rec

    def testAnomaliesOnly(self):
        folder = self.out / "plugin"
        writer = FakeWriter({"stage": "imported", "source_csv": str(SAMPLE), "decode": True})
        self.run_plugin("anomaly", writer, {"rules": "all"}, folder)   # the requirement

        levels = ["critical", "high", "medium", "low", "none"]
        result, _ = self.run_plugin("reconstruction", writer, {"levels": levels}, folder)
        expected = pipeline.reconstruct(self.merged, levels)
        rows, members = writer.hle
        self.assertEqual(rows, list(pipeline.timeline_rows(expected, grouped=True).values()))
        self.assertEqual(members, [ev.ids for ev in expected.events])
        self.assertEqual(writer.case["stage"], "reconstructed")
        self.assertEqual(writer.case["hle_levels"], levels)
        self.assertTrue((folder / "all_decoded_sample_grouped.json").is_file())
        self.assertEqual(set(run_records(writer.case)), {"anomaly", "reconstruction"})


if __name__ == "__main__":
    unittest.main()
