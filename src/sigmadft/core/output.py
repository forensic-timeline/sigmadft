# src/sigmadft/core/output.py

"""Output records and files of SigmaDFT (JSON / CSV): the detection output (one row
per log line) and the grouped output (one row per high-level event)."""

import csv
import json
import os
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Dict

from sigmadft.core.events import HighLevelEvent
from sigmadft.core.timeline import HighLevelTimeline

# Output fields, in the order of the JSON / CSV output
FIELDS = ["id", "date_time_min", "date_time_max", "evidence_message", "type_candidate",
          "type", "description", "category", "plugin", "files", "keys"]
# Grouped output: the member ids are not listed (a high-level event may hold hundreds
# of thousands of lines), only the first and last; the members are the output rows of
# the same type from the first to the last (HighLevelEvent.ids keeps them in memory)
GROUPED_FIELDS = FIELDS + ["count", "first_event_id", "last_event_id"]
# Fields filled by the analysis; "-" before any analysis was run
ANALYSIS_FIELDS = ["type_candidate", "type", "description", "category", "keys"]
NOT_ANALYZED = "-"


def output_stem(input_path: str, rule_source: str, decode: bool) -> str:
    """Output file name without extension, e.g. all_decoded_sample."""
    return f"{rule_source}_{'decoded_' if decode else ''}{Path(input_path).stem}"


def grouped_path(path: str) -> str:
    p = Path(path)
    return str(p.with_name(f"{p.stem}_grouped{p.suffix}"))


def timeline_rows(timeline: HighLevelTimeline, grouped: bool = False) -> Dict[str, Dict]:
    """Records of the JSON output: {"0": {...}, "1": {...}}."""
    rows = {}
    for index, event in enumerate(timeline.events):
        row = {
            "id": event.id,
            "date_time_min": event.date_time_min,
            "date_time_max": event.date_time_max,
            "evidence_message": event.evidence_message,
            "type_candidate": event.type_candidate,
            "type": event.type,
            "description": event.description,
            "category": event.category,
            "plugin": event.plugin,
            "files": event.files,
            "keys": event.keys,
        }
        if grouped:
            row["count"] = event.count
            row["first_event_id"] = event.ids[0] if event.ids else None
            row["last_event_id"] = event.ids[-1] if event.ids else None
        rows[str(index)] = row
    return rows


def undetected_rows(low_timeline) -> Dict[str, Dict]:
    """Every log line in the output format, analysis fields = "-".

    Sorted like the SigmaDFT output (by date_time_min; an unparseable date
    counts as 1970-01-01, as in MergeHighLevelTimeline.merge).
    """
    default = datetime.fromisoformat("1970-01-01T00:00:00.000000+00:00")

    def when(event):
        try:
            return datetime.fromisoformat(event.date_time_min)
        except (TypeError, ValueError):
            return default

    rows = {}
    for index, event in enumerate(sorted(low_timeline.events, key=when)):
        row = {
            "id": event.id,
            "date_time_min": event.date_time_min,
            "date_time_max": event.date_time_min,
            "evidence_message": event.evidence,
            "plugin": event.plugin,
            "files": event.path,
        }
        row.update({field: NOT_ANALYZED for field in ANALYSIS_FIELDS})
        rows[str(index)] = {field: row[field] for field in FIELDS}
    return rows


def timeline_from_rows(rows: Dict[str, Dict]) -> HighLevelTimeline:
    """Inverse of timeline_rows (detection output read back from JSON), so
    reconstruct() can run later as its own step on a saved detection."""
    timeline = HighLevelTimeline()
    for key in sorted(rows, key=int):
        record = rows[key]
        event = HighLevelEvent()
        for field in FIELDS:
            setattr(event, field, record.get(field))
        event.type_candidate = event.type_candidate or {}
        event.keys = event.keys or {}
        timeline.add_event(event)
    return timeline


def read_rows_json(path: str) -> Dict[str, Dict]:
    with open(path, encoding="utf-8") as file:
        return json.load(file)


@contextmanager
def _output(target, **kwargs):
    """A path is opened for writing; an open text file (e.g. StringIO) is used as is."""
    if isinstance(target, (str, os.PathLike)):
        with open(target, "w", **kwargs) as file:
            yield file
    else:
        yield target


def write_rows_json(rows: Dict[str, Dict], target) -> None:
    with _output(target) as file:
        json.dump(rows, file, indent=4)


def write_rows_csv(rows: Dict[str, Dict], target, grouped: bool = False) -> None:
    """One CSV row per record; dict fields (type_candidate, keys) are stored as
    JSON strings, plain strings such as "-" as they are."""
    fieldnames = GROUPED_FIELDS if grouped else FIELDS
    with _output(target, newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for record in rows.values():
            row = dict(record)
            for field in ("type_candidate", "keys"):
                if field in fieldnames and not isinstance(row.get(field), str):
                    row[field] = json.dumps(row.get(field) or {}, ensure_ascii=False)
            writer.writerow(row)


def write_timeline(timeline: HighLevelTimeline, path: str, grouped: bool = False) -> None:
    """Write a timeline as .json or .csv (chosen from the extension). The folder
    of path is created if it does not exist yet."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    rows = timeline_rows(timeline, grouped)
    if Path(path).suffix.lower() == ".csv":
        write_rows_csv(rows, path, grouped)
    else:
        write_rows_json(rows, path)


# Wrappers kept from the original SigmaDFT
class JSONWriter:
    def __init__(self, timeline: HighLevelTimeline, json_path: str, grouped: bool = False):
        """Initializes the JSONWriter class (grouped: also write count, first_event_id, last_event_id)"""
        self.timeline = timeline
        self.json_path = json_path
        self.grouped = grouped

    def to_dict(self) -> dict:
        """Converts the timeline (list) to a dictionary (see pipeline.timeline_rows).

        'supporting' and 'trigger' are not written (disabled on purpose).
        """
        return timeline_rows(self.timeline, self.grouped)

    def write(self):
        """Writes the timeline to a JSON file"""
        write_rows_json(self.to_dict(), self.json_path)


class CSVWriter:
    def __init__(self, timeline: HighLevelTimeline, csv_path: str, grouped: bool = False):
        """Initializes the CSVWriter class (grouped: also write count, first_event_id, last_event_id)"""
        self.timeline = timeline
        self.csv_path = csv_path
        self.grouped = grouped

    def write(self):
        """Writes the timeline to a CSV file (one row per high-level event).

        Columns follow the JSON output fields; 'type_candidate' and 'keys' are
        stored as JSON string columns.
        """
        write_rows_csv(timeline_rows(self.timeline, self.grouped), self.csv_path, self.grouped)
