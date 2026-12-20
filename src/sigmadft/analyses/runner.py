# src/sigmadft/analyses/runner.py

"""Running an analysis on a case: the one path used by the web app and the CLI.

    prepare(name, params, case)   -> (analysis, checked params); raises
                                     AnalysisError for a wrong parameter or a
                                     missing requirement (before any work starts)
    run(name, db, params, writer=..., output_dir=..., reporter=...) -> Result
                                     prepare, run the plugin, record the run

A NodeScores result is saved here (scores.py), so plugins only compute.

The caller opens and closes the case's GraphWriter and decides where the work
runs (a background job in the web app, the console in the CLI). reporter is any
object with step(index, text, progress), progress(fraction, text) and log(line).
"""

import json
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from . import dependents, get
from .base import RUNS_PROPERTY, Analysis, AnalysisError, Context, Result, run_records


def prepare(name: str, params: Optional[Dict[str, Any]],
            case: Optional[Dict[str, Any]]) -> Tuple[Analysis, Dict[str, Any]]:
    analysis = get(name)
    if not case:
        raise AnalysisError("This case has no metadata (:Case node). Import it again with "
                            "sigmadft.graph or from New case.", 409)
    checked = analysis.check_params(params)
    for required in analysis.requires:
        if not get(required).done(case):
            raise AnalysisError(f"Run {get(required).title or required} first.", 409)
    return analysis, checked


def run(name: str, db: str, params: Optional[Dict[str, Any]] = None, *, writer: Any,
        output_dir: Callable[[Any], Any], reporter: Optional[Any] = None,
        graph: Optional[Callable[[], Any]] = None,
        captions: Optional[Callable[[str, list], list]] = None,
        times: Optional[Callable[[], Any]] = None, attrs: Optional[Callable[[], Any]] = None) -> Result:
    """graph: loader of the whole case graph (graphdata.GraphData), captions:
    (built_at, node indexes) -> node names; both needed by graph analyses."""
    case = writer.get_case()
    analysis, checked = prepare(name, params, case)
    ctx = Context(db, case, writer, output_dir, reporter, graph=graph, captions=captions,
                  times=times, attrs=attrs)
    result = analysis.run(ctx, **checked)
    if not isinstance(result, Result):
        raise TypeError(f"Analysis '{name}' returned {type(result).__name__}, not a Result.")
    if result.kind == "node_scores":
        from . import scores
        result.data.update(scores.save(ctx, analysis, checked, result))
    elif result.kind == "node_labels":
        from . import labels
        result.data.update(labels.save(ctx, analysis, checked, result))
    elif result.kind == "table":
        from . import table
        result.data.update(table.save(ctx, analysis, checked, result))
    elif result.kind == "subgraph":
        from . import subgraph
        result.data.update(subgraph.save(ctx, analysis, checked, result))
    record(writer, analysis, checked, result)
    return result


def record(writer: Any, analysis: Analysis, params: Dict[str, Any], result: Result) -> None:
    """Keep the run in the :Case node (what ran, with which parameters, when);
    the records of the analyses that depend on this one are dropped, since their
    results were made from the previous run."""
    records = run_records(writer.get_case())
    for name in dependents(analysis.name):
        records.pop(name, None)
    records[analysis.name] = {
        "version": analysis.version,
        "params": params,
        "ran_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": result.summary,
        "data": result.data,
    }
    writer.set_case({RUNS_PROPERTY: json.dumps(records, ensure_ascii=False)})


def status(name: str, case: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Whether the analysis has a current result on the case, its last run and
    whether it can run now (requirements done)."""
    analysis = get(name)
    case = case or {}
    missing = [r for r in analysis.requires if not get(r).done(case)]
    return {"analysis": analysis.name, "done": bool(case) and analysis.done(case),
            "last_run": run_records(case).get(analysis.name),
            "ready": bool(case) and not missing, "missing": missing}
