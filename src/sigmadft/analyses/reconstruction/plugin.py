# src/sigmadft/analyses/reconstruction/plugin.py

"""Event reconstruction: high-level events from the anomaly detection.

Adjacent detected events (in output order) with the same type become one
high-level event (sigmadft.pipeline.reconstruct). Events whose level is not
chosen are left out before grouping: they are in no high-level event and do not
split one.

Writes:
  HighLevelEvent nodes, (HighLevelEvent)-[:CONTAINS]->(Event) for its members,
  (HighLevelEvent)-[:FOLLOWED_BY]->(HighLevelEvent) in output order
  results/.../<detection output>_grouped.json and .csv
  :Case: stage "reconstructed", reconstructed_at, hle_count, grouped_output,
  hle_levels, hle_events
Running it again replaces the previous high-level events.
"""

from pathlib import Path

from sigmadft import pipeline

from ..base import Analysis, AnalysisError, GraphUpdate, Param

LEVEL_LABELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
                "informational": "Informational", pipeline.NO_LEVEL: "No level",
                pipeline.UNRECOGNIZED: "Unrecognized"}


class EventReconstruction(Analysis):
    name = "reconstruction"
    title = "Event reconstruction"
    help = ("Analysis of the main sequence of events, built by aggregating low-level "
            "events that share the same anomaly type.")
    category = "Timeline"
    author = "SigmaDFT"
    version = "1.0"
    requires = ["anomaly"]
    steps = ["Group events", "Write high-level events"]
    params = [
        Param("levels", "multichoice", default=None, label="Include in high-level events",
              choices=[(level, LEVEL_LABELS[level]) for level in pipeline.HLE_LEVELS],
              help="Event levels that take part; the others are left out."),
    ]

    def done(self, case):
        return case.get("stage") == "reconstructed"

    def run(self, ctx, levels=None):
        from sigmadft.graph import cases   # :Case properties of each stage

        if levels is not None and len(levels) == len(pipeline.HLE_LEVELS):
            levels = None   # everything included = the plain reconstruction
        ctx.step(0, "Grouping adjacent events with the same type…")
        out = ctx.case.get("detection_output")
        rows = pipeline.read_rows_json(out) if out else {}
        if levels is not None:
            ctx.log(f"Including levels: {', '.join(levels)}")
        grouped = pipeline.reconstruct(pipeline.timeline_from_rows(rows), levels)
        grouped_rows = pipeline.timeline_rows(grouped, grouped=True)
        included = sum(row["count"] for row in grouped_rows.values())
        grouped_json = pipeline.grouped_path(out) if out else None

        ctx.step(1, f"Writing {len(grouped_rows):,} high-level events…")
        ctx.writer.clear_hle()
        # member ids straight from the grouping (the rows list only first/last)
        stats = ctx.writer.import_hle(list(grouped_rows.values()), [ev.ids for ev in grouped.events])
        # files only once the graph has them: a failed write keeps the grouped
        # output of the reconstruction still in the graph
        if grouped_json:
            for target in (grouped_json, str(Path(grouped_json).with_suffix(".csv"))):
                try:
                    pipeline.write_timeline(grouped, target, grouped=True)
                except PermissionError:
                    raise AnalysisError(f"Cannot write {target}: it is open in another program "
                                        "(e.g. Excel). Close it and build again.", 409)
            ctx.log(f"Saved {grouped_json} and .csv")
        ctx.writer.set_case(cases.reconstruction_props(len(grouped_rows), grouped_json,
                                                       levels, included))
        for key, value in stats.items():
            ctx.log(f"  {key:<28} {value}")
        source = (f"{included:,} of {len(rows):,} events" if included != len(rows)
                  else f"{len(rows):,} events")
        return GraphUpdate(f"Built {len(grouped_rows):,} high-level events from {source}",
                           hle=len(grouped_rows), events=included,
                           output=grouped_json)
