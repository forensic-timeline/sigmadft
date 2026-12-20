# src/sigmadft/analyses/_template/plugin.py

"""Template of an analysis plugin: copy this folder to a new name without the
leading underscore (e.g. analyses/my_analysis/) and fill in plugin.py. Folders
starting with "_" are not loaded, so this one stays out of the list. Keep
everything of the analysis in its folder (helpers in their own modules next to
plugin.py, imported with "from . import ..."); the shared framework (base,
runner, result files) is one level up, imported with "from ..base import ...".

That is all: the web app (Analysis panel, /api/analyses/<name>/<case>) and the CLI
(python -m sigmadft.analyses run <name> <case>) find the new analysis by itself.

Checklist
  - name: short, lowercase, dashes between words; it is part of URLs and the CLI
  - help: one short, non technical sentence for the user
  - requires: analyses whose result you read (e.g. ["anomaly"] for sigmadft_type)
  - params: every option the user can choose, with a default
  - run(): report progress with ctx.step / ctx.progress / ctx.log, raise
    AnalysisError for problems the user can fix, return a Result
  - a test file tests/analyses/test_<folder>.py with a small case (FakeWriter and
    tiny_graph in tests/analyses/helpers.py; see test_centrality.py)
"""

from ..base import Analysis, AnalysisError, GraphUpdate, Param


class MyAnalysis(Analysis):
    name = "my-analysis"
    title = "My analysis"
    help = "Analysis to ... (one short sentence)."
    category = "Graph"
    author = "Your name"
    version = "1.0"
    requires = []                      # e.g. ["anomaly"]
    steps = ["Read the graph", "Write results"]
    params = [
        Param("threshold", "int", default=10, label="Threshold", minimum=1, maximum=1000,
              help="Nodes with fewer links than this are ignored."),
    ]

    def run(self, ctx, threshold=10):
        ctx.step(0, "Reading the graph…")
        # ctx.db, ctx.case (the :Case properties), ctx.writer (GraphWriter: Neo4j),
        # ctx.output_dir(csv_path) (folder for result files of the case)
        if threshold > 500:
            raise AnalysisError("Choose a threshold of 500 or less.")
        ctx.step(1, "Writing results…")
        return GraphUpdate("Did nothing yet", nodes=0)
