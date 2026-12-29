# src/sigmadft/analyses/detection/plugin.py

"""Anomaly detection: SigmaDFT rules on every log line of the case.

The log of the case (its source CSV) is matched against the chosen rules
(sigmadft.pipeline). Each line gets one result: the type of the highest level
rule that matched it, every matching rule in type_candidate, or "unrecognized".

Writes:
  results/<dataset path>/<rules>_[decoded_]<name>.json and .csv (SigmaDFT output)
  Event nodes: label :Detected (lines matched by a rule) and properties
  sigmadft_type, sigmadft_category, sigmadft_description, sigmadft_type_candidate
  :Case: stage "detected", rule_source, detected_at, detected_events, detection_output
Running it again replaces the previous detection and removes the high-level events.
"""

from pathlib import Path

from sigmadft import pipeline

from ..base import Analysis, AnalysisError, GraphUpdate, Param


class AnomalyDetection(Analysis):
    name = "anomaly"
    title = "Anomaly detection"
    help = "Analysis to detect anomalous events."
    category = "Timeline"
    author = "SigmaDFT"
    version = "1.0"
    steps = ["Read log", "Load rules", "Match rules", "Write results"]
    params = [
        Param("rules", "choice", default="all", label="Rules",
              choices=[("all", "All rules"), ("atlas", "Atlas rules"), ("sigma", "Sigma rules"),
                       ("sec", "SEC rules"), ("wazuh", "Wazuh rules"), ("crs", "OWASP CRS rules")],
              help="Which set of rules to match the log lines against."),
    ]

    def done(self, case):
        return case.get("stage") in ("detected", "reconstructed")

    def run(self, ctx, rules="all"):
        from sigmadft.graph import cases   # :Case properties of each stage

        csv_path = cases.source_csv_path(ctx.case)
        if not csv_path.exists():
            raise AnalysisError(f"The log file of this case is missing: {csv_path}", 409)
        decode = bool(ctx.case.get("decode"))

        ctx.step(0, f"Reading {csv_path.name}{' (decoding payloads)' if decode else ''}…")
        low = pipeline.build_low_timeline(str(csv_path), decode=decode)

        ctx.step(1, f"Loading {rules} rules…")
        loaded = pipeline.load_rules(rules)
        if not loaded:
            raise AnalysisError("No rule could be loaded.")
        ctx.log(f"{len(loaded)} rules loaded")

        ctx.step(2, f"Matching {len(loaded)} rules…", 0.0)
        merged = pipeline.detect(
            low, loaded,
            progress=lambda i, n, title: ctx.progress(i / n, f"Matching rule {i}/{n}: {title}"))

        ctx.step(3, "Writing results…")
        out_json = None
        rows = {}
        if merged is not None:
            out_dir = Path(ctx.output_dir(csv_path))
            out_dir.mkdir(parents=True, exist_ok=True)
            stem = pipeline.output_stem(str(csv_path), rules, decode)
            out_json = out_dir / f"{stem}.json"
            pipeline.write_timeline(merged, str(out_json))
            pipeline.write_timeline(merged, str(out_dir / f"{stem}.csv"))
            rows = pipeline.timeline_rows(merged)
            ctx.log(f"Saved {out_json} and .csv")
        ctx.writer.clear_detection()
        detected = ctx.writer.annotate_events(list(rows.values()))
        ctx.writer.set_case(cases.detection_props(rules, detected, str(out_json) if out_json else None))
        return GraphUpdate(
            f"Detected {detected:,} events with {rules} rules "
            f"({len(rows) - detected:,} {pipeline.UNRECOGNIZED})",
            events=detected, unrecognized=len(rows) - detected,
            output=str(out_json) if out_json else None)
