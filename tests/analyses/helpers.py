# tests/analyses/helpers.py

"""Shared by the tests of the analysis plugins: a GraphWriter without Neo4j
(FakeWriter), a progress recorder, a small graph builder (tiny_graph), the
sample dataset and a TempCase base class for runs on a small graph. Not a test
module itself (unittest only collects test*.py)."""

from pathlib import Path

from sigmadft import pipeline

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "dataset" / "sample.csv"


class FakeWriter:
    """The GraphWriter methods the plugins use, recording instead of writing."""

    def __init__(self, case):
        self.case = dict(case)
        self.annotated = None
        self.hle = None
        self.calls = []

    def get_case(self):
        return dict(self.case)

    def set_case(self, props):
        for key, value in props.items():
            if value is None:
                self.case.pop(key, None)
            else:
                self.case[key] = value

    def clear_detection(self):
        self.calls.append("clear_detection")

    def clear_hle(self):
        self.calls.append("clear_hle")

    def annotate_events(self, rows):
        self.annotated = rows
        return pipeline.detected_count(rows)

    def import_hle(self, rows, member_ids):
        self.hle = (rows, member_ids)
        return {"HighLevelEvent": len(rows)}


class Recorder:
    def __init__(self):
        self.steps, self.lines = [], []

    def step(self, index, text, progress=None):
        self.steps.append(index)

    def progress(self, fraction, text=None):
        pass

    def log(self, line):
        self.lines.append(line)


def tiny_graph(edges, labels, rel="TO_PAGE", built_at="t1", flags=None):
    """A GraphData for tests: nodes with main labels, relationships of one type
    (plus NEXT for pairs given as (a, b, "NEXT"))."""
    import numpy as np
    from sigmadft.analyses.graphdata import GraphData
    names = sorted(set(labels))
    rel_types = [rel, "NEXT"]
    src = np.array([e[0] for e in edges], dtype=np.uint32)
    dst = np.array([e[1] for e in edges], dtype=np.uint32)
    typ = np.array([1 if len(e) > 2 and e[2] == "NEXT" else 0 for e in edges], dtype=np.uint8)
    meta = {"nodes": len(labels), "edges": len(edges), "labels": names, "rel_types": rel_types,
            "built_at": built_at}
    return GraphData(meta, np.array([names.index(l) for l in labels], dtype=np.uint8),
                     np.array(flags or [0] * len(labels), dtype=np.uint8), src, dst, typ)
