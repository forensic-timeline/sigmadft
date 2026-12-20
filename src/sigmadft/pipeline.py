# src/sigmadft/pipeline.py

"""SigmaDFT analysis steps as library functions.

Used by the CLI (sigmadft/cli.py), the analysis plugins and the web app
(sigmadft.web), so all of them produce the same results:

    low = build_low_timeline(csv_path, decode)
    rules = load_rules(rule_source)
    merged = detect(low, rules)            # one event per log line
    grouped = reconstruct(merged)          # adjacent events with the same type
    write_timeline(merged, "x.json")       # or .csv; grouped=True for grouped

Every log line is in the detection output: a line no rule matched gets
type "unrecognized" (treated as benign) and "-" in the other analysis
fields, and takes part in event reconstruction like any other type.

timeline_rows() gives the same records as the JSON output, and
undetected_rows() gives every log line in that format with "-" in the
analysis fields (used before any analysis was run).

The steps live in their analyses (sigmadft/analyses/detection,
sigmadft/analyses/reconstruction) and the shared parts in sigmadft/core; this
module only gathers them under one name.
"""

from sigmadft.analyses.detection.detect import (RULE_SOURCES, build_low_timeline, detect,  # noqa: F401
                                                 detected_count, load_rules, rules_root, set_rules_root)
from sigmadft.analyses.detection.levels import NO_LEVEL, RULE_LEVELS, UNRECOGNIZED, event_level  # noqa: F401
from sigmadft.analyses.detection.merge import unrecognized_timeline  # noqa: F401
from sigmadft.analyses.reconstruction.grouping import HLE_LEVELS, check_levels, reconstruct  # noqa: F401
from sigmadft.core.output import (ANALYSIS_FIELDS, FIELDS, GROUPED_FIELDS, NOT_ANALYZED,  # noqa: F401
                                  grouped_path, output_stem, read_rows_json, timeline_from_rows,
                                  timeline_rows, undetected_rows, write_rows_csv, write_rows_json,
                                  write_timeline)
