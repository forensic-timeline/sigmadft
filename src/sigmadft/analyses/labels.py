# src/sigmadft/analyses/labels.py

"""Saving a NodeLabels result (a group number per node, e.g. communities), done by
the framework so that every analysis of this kind gets the same files:

  <results>/<dataset path>/<dataset name>_<analysis>.labels
      for the web app: binary, the metadata (with the first META_GROUPS groups and
      the names of their hubs) then one int32 group number per node index
      (-1 = none), for the structure named by built_at
  <results>/<dataset path>/<dataset name>_<analysis>.csv and .json
      the report: one row per group (group, nodes, hub, hub_type, then the numbers
      named by group_columns), in group order

Labels layout (version 1):
    0   4 bytes   magic b"SDNL"
    4   uint32    version (1)
    8   uint32    L = length of the metadata JSON (padded with spaces so that the
                  array starts on a 4-byte boundary)
    12  L bytes   metadata JSON: analysis, title, version, params, summary, data,
                  ran_at, built_at, nodes, count (groups), group_columns, groups
                  (first META_GROUPS, each with hub_name)
    then          int32 labels[nodes]
"""

import csv
import json
import os
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import numpy as np

MAGIC = b"SDNL"
VERSION = 1
META_GROUPS = 100
NAMES_BATCH = 50000


def paths(ctx, analysis_name: str) -> Dict[str, Path]:
    csv_path = Path(ctx.case["source_csv"])
    folder = Path(ctx.output_dir(csv_path))
    stem = f"{csv_path.stem}_{analysis_name}"
    return {"labels": folder / f"{stem}.labels", "report_csv": folder / f"{stem}.csv",
            "report_json": folder / f"{stem}.json"}


def _hub_names(ctx, groups) -> Dict[int, str]:
    hubs = sorted({g["hub"] for g in groups if g.get("hub") is not None})
    names: Dict[int, str] = {}
    for start in range(0, len(hubs), NAMES_BATCH):
        part = hubs[start:start + NAMES_BATCH]
        names.update(zip(part, ctx.captions(part)))
        if len(hubs) > NAMES_BATCH:
            ctx.progress(min(1.0, (start + len(part)) / len(hubs)), f"Report: {start + len(part):,} of {len(hubs):,} hubs")
    return names


def save(ctx, analysis, params: Dict[str, Any], result) -> Dict[str, str]:
    files = paths(ctx, analysis.name)
    folder = files["labels"].parent
    folder.mkdir(parents=True, exist_ok=True)
    graph = ctx.graph()
    names = _hub_names(ctx, result.groups)
    hub = lambda g: g.get("hub")
    head_groups = [dict(g, hub_name=names.get(hub(g)) if hub(g) is not None else None)
                   for g in result.groups[:META_GROUPS]]
    meta = {"analysis": analysis.name, "title": analysis.title, "version": analysis.version,
            "params": params, "summary": result.summary, "data": result.data,
            "ran_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "built_at": result.built_at, "nodes": len(result.labels), "count": len(result.groups),
            "group_columns": [c.to_dict() for c in result.group_columns], "groups": head_groups}
    meta_bytes = json.dumps(meta, ensure_ascii=False).encode("utf-8")
    meta_bytes += b" " * (-(12 + len(meta_bytes)) % 4)
    tmp = files["labels"].with_name(files["labels"].name + ".part")
    with open(tmp, "wb") as f:
        f.write(MAGIC + struct.pack("<II", VERSION, len(meta_bytes)) + meta_bytes)
        f.write(np.asarray(result.labels, dtype="<i4").tobytes())
    os.replace(tmp, files["labels"])

    extra = [c.name for c in result.group_columns]
    fields = ["group", "nodes", "hub", "hub_type", *extra]
    rows = []
    for g in result.groups:
        h = hub(g)
        row = {"group": g["name"], "nodes": int(g["size"]), "hub": names.get(h, "") if h is not None else "",
               "hub_type": graph.label(h) if h is not None else ""}
        for name in extra:
            row[name] = g.get(name)
        rows.append(row)
    tmp = files["report_csv"].with_name(files["report_csv"].name + ".part")
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        for row in rows:
            writer.writerow(["" if row[k] is None else row[k] for k in fields])
    os.replace(tmp, files["report_csv"])
    tmp = files["report_json"].with_name(files["report_json"].name + ".part")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        # the same layout as the other JSON outputs: {"0": {...}, ...}, indent 4
        f.write("{")
        for k, row in enumerate(rows):
            body = json.dumps(row, indent=4, ensure_ascii=False).replace("\n", "\n    ")
            f.write(f'{"," if k else ""}\n    "{k}": {body}')
        f.write("\n}" if rows else "}")
    os.replace(tmp, files["report_json"])
    return {k: str(v) for k, v in files.items()}


def read(path) -> Optional[Dict[str, Any]]:
    """{meta, labels} of a labels file (None if missing or not one)."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    if data[:4] != MAGIC:
        return None
    version, length = struct.unpack_from("<II", data, 4)
    if version != VERSION:
        return None
    meta = json.loads(data[12:12 + length].decode("utf-8"))
    return {"meta": meta, "labels": np.frombuffer(data, "<i4", meta["nodes"], 12 + length)}
