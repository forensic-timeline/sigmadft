# src/sigmadft/analyses/subgraph.py

"""Saving a Subgraph result (a part of the graph), done by the framework so that
every analysis of this kind gets the same files:

  <results>/<dataset path>/<dataset name>_<analysis>.subgraph.json
      for the web app: {analysis, title, version, params, summary, data, ran_at,
      built_at, nodes: [node index], edges: [relationship index], paths: [[node
      index]] or null}; built_at names the structure the indexes belong to
  <results>/<dataset path>/<dataset name>_<analysis>.csv and .json
      the report, with node names: one row per step of each path (path, step,
      node, node_type), or one row per node (node, node_type) without paths
"""

import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

NAMES_BATCH = 50000


def paths(ctx, analysis_name: str) -> Dict[str, Path]:
    csv_path = Path(ctx.case["source_csv"])
    folder = Path(ctx.output_dir(csv_path))
    stem = f"{csv_path.stem}_{analysis_name}"
    return {"subgraph": folder / f"{stem}.subgraph.json", "report_csv": folder / f"{stem}.csv",
            "report_json": folder / f"{stem}.json"}


def _replace(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".part")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    os.replace(tmp, path)


def save(ctx, analysis, params: Dict[str, Any], result) -> Dict[str, str]:
    files = paths(ctx, analysis.name)
    files["subgraph"].parent.mkdir(parents=True, exist_ok=True)
    doc = {"analysis": analysis.name, "title": analysis.title, "version": analysis.version,
           "params": params, "summary": result.summary, "data": result.data,
           "ran_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "built_at": result.built_at, "nodes": result.nodes, "edges": result.edges,
           "paths": result.paths}
    _replace(files["subgraph"], json.dumps(doc, ensure_ascii=False))
    _write_report(ctx, result, files)
    return {k: str(v) for k, v in files.items()}


def _names(ctx, indexes: List[int]) -> Dict[int, str]:
    out: Dict[int, str] = {}
    wanted = sorted(set(indexes))
    for start in range(0, len(wanted), NAMES_BATCH):
        part = wanted[start:start + NAMES_BATCH]
        out.update(zip(part, ctx.captions(part)))
    return out


def _write_report(ctx, result, files) -> None:
    graph = ctx.graph() if result.nodes else None
    names = _names(ctx, result.nodes) if result.nodes else {}
    if result.paths is not None:
        fields = ["path", "step", "node", "node_type"]
        rows = [{"path": p + 1, "step": k, "node": names[i], "node_type": graph.label(i)}
                for p, path in enumerate(result.paths) for k, i in enumerate(path)]
    else:
        fields = ["node", "node_type"]
        rows = [{"node": names[i], "node_type": graph.label(i)} for i in result.nodes]
    tmp = files["report_csv"].with_name(files["report_csv"].name + ".part")
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        for row in rows:
            writer.writerow([row[k] for k in fields])
    os.replace(tmp, files["report_csv"])
    # the same layout as the other JSON outputs: {"0": {...}, ...}, indent 4
    _replace(files["report_json"], json.dumps({str(k): row for k, row in enumerate(rows)},
                                              indent=4, ensure_ascii=False))


def read(path) -> Optional[Dict[str, Any]]:
    """The saved subgraph (None if missing or not readable)."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None
