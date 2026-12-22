# src/sigmadft/analyses/detection/detect.py

"""Anomaly detection: read the log, load the rules, run them.

    low = build_low_timeline(csv_path, decode)
    rules = load_rules(rule_source)
    merged = detect(low, rules)            # one event per log line
"""

import os
from datetime import datetime
from typing import Callable, List, Optional

from sigmadft.analyses.detection import analyzer
from sigmadft.analyses.detection.adapters import ADAPTERS, get_adapter
from sigmadft.analyses.detection.adapters.base import rules_root, set_rules_root  # noqa: F401
from sigmadft.analyses.detection.levels import UNRECOGNIZED
from sigmadft.analyses.detection.low_timeline import LowLevelTimeline
from sigmadft.analyses.detection.merge import MergeHighLevelTimeline, unrecognized_timeline
from sigmadft.analyses.detection.rule import Rule
from sigmadft.core.csv_reader import CSVReader
from sigmadft.core.timeline import HighLevelTimeline

RULE_SOURCES = list(ADAPTERS) + ["all"]

Log = Callable[[str], None]
Progress = Callable[[int, int, str], None]


def _quiet(_message: str) -> None:
    pass


def build_low_timeline(input_path: str, decode: bool = False) -> LowLevelTimeline:
    low_timeline = LowLevelTimeline()
    low_timeline.create_timeline(CSVReader(input_path), decode=decode)
    return low_timeline


def load_rules(rule_source: str, log: Log = _quiet) -> List[Rule]:
    """Every rule of the source (RULE_SOURCES), loaded by its adapter. 'all' = every
    source except those that must be named (RuleAdapter.in_all is False)."""
    if rule_source not in RULE_SOURCES:
        raise ValueError(f"Unknown rule source '{rule_source}' (use {', '.join(RULE_SOURCES)}).")
    sources = ([name for name, adapter in ADAPTERS.items() if adapter.in_all]
               if rule_source == "all" else [rule_source])
    files = []
    for source in sources:
        adapter = get_adapter(source)
        files.extend((adapter, path) for path in adapter.discover())
    log(f"Running analysis with rule source '{rule_source}' ({len(files)} rule files)")
    log("Loading YAML rules ...")

    root = rules_root()
    rules: List[Rule] = []
    for adapter, path in files:
        display_path = os.path.relpath(path, root)
        if not os.path.exists(path):
            log(f"Warning: Rule file not found: {path}")
            continue
        try:
            loaded, warnings = adapter.load_many(path)
            for rule in loaded:
                # Several rules per file (SEC): the adapter preset a suffix such as "#L12"
                rule.rule_file = display_path.replace(os.sep, "/") + (rule.rule_file or "")
                rules.append(rule)
            if len(loaded) == 1 and loaded[0].rule_file == display_path.replace(os.sep, "/"):
                log(f"  ✓ Loaded rule [{adapter.name}]: {display_path}")
            else:
                log(f"  ✓ Loaded {len(loaded)} rules [{adapter.name}]: {display_path}")
            for warning in warnings:
                log(f"  ! {display_path} {warning}")
        except Exception as e:
            log(f"  ✗ Error loading rule [{adapter.name}] {display_path}: {str(e)}")
    return rules


def detect(low_timeline: LowLevelTimeline, rules: List[Rule], log: Log = _quiet,
           progress: Optional[Progress] = None) -> Optional[HighLevelTimeline]:
    """Run every rule; returns the merged timeline with one event per log line:
    the lines matched by rules, and every other line as an "unrecognized" event.
    None only when the log has no lines (the CLI then writes no output file)."""
    high_timelines = []
    total = 0
    for i, rule in enumerate(rules, 1):
        if progress:
            progress(i, len(rules), rule.title)
        log(f"[{i}/{len(rules)}] Processing rule: {rule.title} ...")
        start = datetime.now()
        try:
            high_timeline = analyzer.Run(low_timeline, rule)
            took = _duration((datetime.now() - start).total_seconds())
            if high_timeline and high_timeline.events:
                high_timelines.append(high_timeline)
                total += len(high_timeline.events)
                log(f"  ✓ Found {len(high_timeline.events)} events in {took}")
            else:
                log(f"  ○ No events found in {took}")
        except Exception as e:
            took = _duration((datetime.now() - start).total_seconds())
            log(f"  ✗ Error processing rule in {took}: {str(e)}")
    log(f"  ✓ Total events found: {total}")
    unrecognized = unrecognized_timeline(low_timeline, high_timelines)
    log(f"  ✓ Log lines matched by no rule (type {UNRECOGNIZED}): {len(unrecognized.events)}")
    if not low_timeline.events:
        return None
    # Last in the list: on equal timestamps the detected lines keep their order and
    # come first, so the output without the unrecognized lines is unchanged
    return MergeHighLevelTimeline(high_timelines + [unrecognized]).merge()


def detected_count(rows) -> int:
    """Lines matched by a rule (not "unrecognized"), from rows or events."""
    items = rows.values() if isinstance(rows, dict) else rows
    return sum(1 for r in items
               if (r.get("type") if isinstance(r, dict) else r.type) != UNRECOGNIZED)


def _duration(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds:.3f} seconds"
    if seconds < 60:
        return f"{seconds:.2f} seconds"
    return f"{int(seconds // 60)}m {seconds % 60:.2f}s"
