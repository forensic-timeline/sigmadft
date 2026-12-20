# src/sigmadft/analyses/detection/tools/check_prefilter.py

"""Safety check of the Sigma rule prefilter (sigma.required_literals).

The prefilter skips a log line for a rule when the line lacks text the rule
needs, without running the rule. A wrong prefilter would silently drop
detections. This tool runs every Sigma rule IN FULL on every line the prefilter
skips and reports each line the rule does match (UNSOUND). 0 UNSOUND = the
prefilter changes no result on these lines.

Run it after adding many Sigma rules, after changing the matching in
adapters/sigma.py, or on a new kind of log:

    PYTHONUTF8=1 conda run -n its-2-5-sigmadft-basic python -m sigmadft.analyses.detection.tools.check_prefilter \\
        -i dataset/linux/kyoushi.csv dataset/linux/ait-v2-wheeler.csv --max-lines 30000

Exit code 1 if a line is UNSOUND.
"""

import argparse
import csv
import os
import sys
import tempfile
import time

from sigmadft import pipeline
from sigmadft.analyses.detection.low_timeline import EventText, passes_prefilter


def sample_csv(path: str, max_lines: int, out_path: str) -> int:
    """Copy the header and evenly spread data lines (all if max_lines <= 0)."""
    csv.field_size_limit(2**31 - 1)   # long messages; the max for a C long on Windows
    with open(path, newline="", encoding="utf-8") as f:
        total = sum(1 for _ in csv.reader(f)) - 1
    step = max(1, -(-total // max_lines)) if max_lines > 0 else 1
    with open(path, newline="", encoding="utf-8") as f, \
            open(out_path, "w", newline="", encoding="utf-8") as out:
        writer = csv.writer(out)
        for index, row in enumerate(csv.reader(f)):
            if index == 0 or index % step == 0:
                writer.writerow(row)
    return step


def check(path: str, rules, max_lines: int, decode: bool, show: int) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        sampled = os.path.join(tmp, "sample.csv")
        step = sample_csv(path, max_lines, sampled)
        low = pipeline.build_low_timeline(sampled, decode=decode)
    start = time.time()
    pairs = skipped = unsound = 0
    for event in low.events:
        text = EventText(f"{event.type} {event.evidence} {event.plugin}", event)
        lowered = text.lower() if text.isascii() else None
        for rule in rules:
            gate = rule.detection.event_filter
            if gate is not None and not gate(event):
                continue
            pairs += 1
            if passes_prefilter(rule.detection.prefilter, lowered):
                continue
            skipped += 1
            if rule.detection.matcher(text):
                unsound += 1
                if unsound <= show:
                    print(f"  UNSOUND: rule '{rule.title}' ({rule.rule_file}) "
                          f"matches line {event.id}: {text[:160]}")
    share = f"{skipped / pairs:.0%}" if pairs else "-"
    every = "every line" if step == 1 else f"every {step}th line"
    print(f"{path}: {len(low.events)} lines ({every}), {pairs} rule-line pairs, "
          f"{skipped} skipped by the prefilter ({share}), UNSOUND {unsound} "
          f"({time.time() - start:.0f} s)")
    return unsound


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="check_prefilter", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-i", "--input", nargs="+", required=True, help="Plaso timeline CSV(s)")
    parser.add_argument("--max-lines", type=int, default=30000,
                        help="Lines checked per CSV, spread evenly (0 = all; default 30000)")
    parser.add_argument("--no-decode", action="store_true",
                        help="Do not decode payloads (default: decoded, as sigmadft -d)")
    parser.add_argument("--show", type=int, default=20, help="UNSOUND lines printed (default 20)")
    args = parser.parse_args(argv)

    rules = [r for r in pipeline.load_rules("sigma")
             if r.detection.matcher is not None and r.detection.prefilter is not None]
    print(f"Sigma rules with a prefilter: {len(rules)}")
    unsound = sum(check(p, rules, args.max_lines, not args.no_decode, args.show)
                  for p in args.input)
    print("OK: the prefilter skipped no matching line" if not unsound
          else f"FAILED: {unsound} UNSOUND rule-line pairs")
    return 1 if unsound else 0


if __name__ == "__main__":
    sys.exit(main())
