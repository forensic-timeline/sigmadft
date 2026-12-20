# src/sigmadft/analyses/scores.py

"""Saving a NodeScores result (numbers per node), done by the framework so that
every analysis of this kind gets the same files:

  <results>/<dataset path>/<dataset name>_<analysis>.scores
      for the web app: binary, one float64 array per column by node index
      (the structure it was computed on is named by built_at)
  <results>/<dataset path>/<dataset name>_<analysis>.csv and .json
      the report: one row per node, ranked by the main column, with the node
      name and type, each value and its normalized value (<column>_norm)

Scores layout (version 1):
    0   4 bytes   magic b"SDNS"
    4   uint32    version (1)
    8   uint32    L = length of the metadata JSON (padded with spaces so that the
                  arrays start on an 8-byte boundary)
    12  L bytes   metadata JSON: analysis, title, version, params, summary, data,
                  built_at, nodes, columns (ScoreColumn.to_dict), sort_by, ran_at
    then          float64 values[nodes] for each column, in the order of columns
"""

import csv
import json
import os
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

MAGIC = b"SDNS"
VERSION = 1
NAMES_BATCH = 50000


def paths(ctx, analysis_name: str) -> Dict[str, Path]:
    csv_path = Path(ctx.case["source_csv"])
    folder = Path(ctx.output_dir(csv_path))
    stem = f"{csv_path.stem}_{analysis_name}"
    return {"scores": folder / f"{stem}.scores", "report_csv": folder / f"{stem}.csv",
            "report_json": folder / f"{stem}.json"}


def ranking(result) -> np.ndarray:
    """Node indexes by the main column, highest first, then by index."""
    key = np.asarray(result.values[result.sort_by], dtype=np.float64)
    return np.lexsort((np.arange(len(key)), -key))


def save(ctx, analysis, params: Dict[str, Any], result) -> Dict[str, str]:
    files = paths(ctx, analysis.name)
    folder = files["scores"].parent
    folder.mkdir(parents=True, exist_ok=True)
    n = len(result.values[result.columns[0].name])

    meta = {"analysis": analysis.name, "title": analysis.title, "version": analysis.version,
            "params": params, "summary": result.summary, "data": result.data,
            "built_at": result.built_at, "nodes": n, "sort_by": result.sort_by,
            "columns": [c.to_dict() for c in result.columns],
            "ran_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    meta_bytes = json.dumps(meta, ensure_ascii=False).encode("utf-8")
    meta_bytes += b" " * (-(12 + len(meta_bytes)) % 8)
    tmp = files["scores"].with_suffix(".scores.part")
    with open(tmp, "wb") as f:
        f.write(MAGIC + struct.pack("<II", VERSION, len(meta_bytes)) + meta_bytes)
        for c in result.columns:
            f.write(np.asarray(result.values[c.name], dtype="<f8").tobytes())
    os.replace(tmp, files["scores"])

    _write_report(ctx, result, files, n)
    return {k: str(v) for k, v in files.items()}


def _fields(result) -> List[str]:
    out = ["node", "node_type"]
    for c in result.columns:
        out.append(c.name)
        if c.norm is not None:
            out.append(f"{c.name}_norm")
    return out


def _write_report(ctx, result, files, n: int) -> None:
    graph = ctx.graph()
    order = ranking(result)
    fields = _fields(result)
    columns = [(c, np.asarray(result.values[c.name])) for c in result.columns]
    ctx.log(f"Writing the report of {n:,} nodes…")
    csv_tmp = files["report_csv"].with_suffix(".csv.part")
    json_tmp = files["report_json"].with_suffix(".json.part")
    with open(csv_tmp, "w", newline="", encoding="utf-8") as fc, \
         open(json_tmp, "w", encoding="utf-8") as fj:
        writer = csv.writer(fc)
        writer.writerow(fields)
        fj.write("{")
        row_no = 0
        for start in range(0, n, NAMES_BATCH):
            part = order[start:start + NAMES_BATCH]
            names = ctx.captions(part.tolist())
            for idx, name in zip(part.tolist(), names):
                rec: Dict[str, Any] = {"node": name, "node_type": graph.label(idx)}
                for c, arr in columns:
                    value = int(arr[idx]) if c.integer else float(arr[idx])
                    rec[c.name] = value
                    if c.norm is not None:
                        rec[f"{c.name}_norm"] = float(arr[idx]) * c.norm
                writer.writerow([rec[f] for f in fields])
                # the same layout as the other JSON outputs: {"0": {...}, ...}, indent 4
                body = json.dumps(rec, indent=4, ensure_ascii=False).replace("\n", "\n    ")
                fj.write(f'{"," if row_no else ""}\n    "{row_no}": {body}')
                row_no += 1
            ctx.progress(min(1.0, (start + len(part)) / n), f"Report: {start + len(part):,} of {n:,} nodes")
        fj.write("\n}" if row_no else "}")
    os.replace(csv_tmp, files["report_csv"])
    os.replace(json_tmp, files["report_json"])


def read_meta(path) -> Optional[Dict[str, Any]]:
    """Metadata of a scores file (None if missing or not a scores file)."""
    try:
        with open(path, "rb") as f:
            head = f.read(12)
            if len(head) < 12 or head[:4] != MAGIC:
                return None
            version, length = struct.unpack("<II", head[4:])
            if version != VERSION:
                return None
            return json.loads(f.read(length).decode("utf-8"))
    except (OSError, ValueError):
        return None


def read_values(path) -> Dict[str, np.ndarray]:
    """Columns of a scores file (tests, CLI)."""
    data = Path(path).read_bytes()
    version, length = struct.unpack_from("<II", data, 4)
    meta = json.loads(data[12:12 + length].decode("utf-8"))
    pos, n, out = 12 + length, meta["nodes"], {}
    for c in meta["columns"]:
        out[c["name"]] = np.frombuffer(data, "<f8", n, pos)
        pos += 8 * n
    return out
