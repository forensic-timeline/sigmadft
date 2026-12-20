# src/sigmadft/analyses/table.py

"""Saving a Table result, done by the framework so that every analysis of this
kind gets the same files:

  <results>/<dataset path>/<dataset name>_<analysis>.table.json
      for the web app: {analysis, title, version, params, summary, data, ran_at,
      built_at, columns: [TableColumn.to_dict()], rows: [{column: value, ...,
      "_node": node index or null}], details: [per row] or null}
  <results>/<dataset path>/<dataset name>_<analysis>.csv and .json
      the report: the rows in their order, the columns only (no _node, no details)
"""

import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional


def paths(ctx, analysis_name: str) -> Dict[str, Path]:
    csv_path = Path(ctx.case["source_csv"])
    folder = Path(ctx.output_dir(csv_path))
    stem = f"{csv_path.stem}_{analysis_name}"
    return {"table": folder / f"{stem}.table.json", "report_csv": folder / f"{stem}.csv",
            "report_json": folder / f"{stem}.json"}


def _replace(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".part")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    os.replace(tmp, path)


def save(ctx, analysis, params: Dict[str, Any], result) -> Dict[str, str]:
    files = paths(ctx, analysis.name)
    files["table"].parent.mkdir(parents=True, exist_ok=True)
    names = [c.name for c in result.columns]
    doc = {"analysis": analysis.name, "title": analysis.title, "version": analysis.version,
           "params": params, "summary": result.summary, "data": result.data,
           "ran_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "built_at": result.built_at, "columns": [c.to_dict() for c in result.columns],
           "rows": [dict({k: row[k] for k in names}, _node=row.get("_node")) for row in result.rows],
           "details": result.details}
    _replace(files["table"], json.dumps(doc, ensure_ascii=False))
    tmp = files["report_csv"].with_name(files["report_csv"].name + ".part")
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(names)
        for row in result.rows:
            writer.writerow(["" if row[k] is None else row[k] for k in names])
    os.replace(tmp, files["report_csv"])
    # the same layout as the other JSON outputs: {"0": {...}, ...}, indent 4
    _replace(files["report_json"], json.dumps({str(k): {n: row[n] for n in names} for k, row in enumerate(result.rows)},
                                              indent=4, ensure_ascii=False))
    return {k: str(v) for k, v in files.items()}


def read(path) -> Optional[Dict[str, Any]]:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None
