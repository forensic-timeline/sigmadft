# src/sigmadft/graph/cases.py

"""Case metadata stored in the :Case node of each sigmadft-* database.

A case goes through three stages, each one needing the previous:
    imported      -> sigmadft.graph wrote the events and entities
    detected      -> SigmaDFT anomaly detection annotated the events (:Detected)
    reconstructed -> high-level events (HLE) were built from the detections

The node is written by the sigmadft.graph CLI and by the web app, so both kinds
of case can be analysed and exported from the web.
"""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

STAGES = ("imported", "detected", "reconstructed")

# Properties of the later stages, cleared when an earlier stage is run again
DETECTION_KEYS = ("rule_source", "detected_at", "detected_events", "detection_output")
RECONSTRUCTION_KEYS = ("reconstructed_at", "hle_count", "grouped_output", "hle_levels", "hle_events")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Uploaded CSVs live in results/uploads/ (since 2026-12-21). Cases uploaded before
# kept the CSV in dataset/uploads/ (with a copy in results/uploads/), and their
# :Case node still names that path; the duplicate in dataset/uploads/ is gone.
UPLOAD_FOLDER = ("results", "uploads")
LEGACY_UPLOAD_FOLDER = ("dataset", "uploads")


def source_csv_path(case: Dict[str, Any]) -> Path:
    """The log file of a case (:Case.source_csv). An old upload path
    dataset/uploads/<name>.csv that no longer exists is read from
    results/uploads/<name>.csv."""
    path = Path(case["source_csv"])
    if path.exists():
        return path
    from sigmadft.graph import config
    if path.parent.resolve() == config.PROJECT_ROOT.joinpath(*LEGACY_UPLOAD_FOLDER).resolve():
        moved = config.PROJECT_ROOT.joinpath(*UPLOAD_FOLDER, path.name)
        if moved.exists():
            return moved
    return path


def import_props(database: str, csv_path: str, rows: int, decode: bool) -> Dict[str, Any]:
    props = {"name": database, "source_csv": str(Path(csv_path).resolve()), "rows": rows,
             "decode": decode, "imported_at": now(), "stage": "imported"}
    props.update({k: None for k in DETECTION_KEYS + RECONSTRUCTION_KEYS})
    return props


def detection_props(rule_source: Optional[str], events: int, output_json: Optional[str]) -> Dict[str, Any]:
    props = {"stage": "detected", "rule_source": rule_source, "detected_at": now(),
             "detected_events": events,
             "detection_output": str(Path(output_json).resolve()) if output_json else None}
    props.update({k: None for k in RECONSTRUCTION_KEYS})
    return props


def reconstruction_props(hle_count: int, grouped_json: Optional[str],
                         levels: Optional[List[str]] = None,
                         events: Optional[int] = None) -> Dict[str, Any]:
    """levels: event levels included in the high-level events (None = all);
    events: number of events in them (None = not known)."""
    return {"stage": "reconstructed", "reconstructed_at": now(), "hle_count": hle_count,
            "grouped_output": str(Path(grouped_json).resolve()) if grouped_json else None,
            "hle_levels": list(levels) if levels is not None else None,
            "hle_events": events}


def rule_source_from_name(path: str) -> Optional[str]:
    """'all_decoded_sample.json' -> 'all' (naming rule of the results folder)."""
    prefix = Path(path).name.split("_", 1)[0]
    return prefix if prefix in ("atlas", "sigma", "sec", "wazuh", "crs", "all") else None
