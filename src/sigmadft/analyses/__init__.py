# src/sigmadft/analyses/__init__.py

"""Analysis plugins of SigmaDFT.

Every analysis has its own folder here, holding only that analysis: its plugin
plugin.py defines one subclass of base.Analysis, next to its own helper modules
(e.g. detection/: plugin.py for the analysis "anomaly", plus the detection
engine). Folders starting with "_" are skipped. The modules directly in this
folder (base, runner, cli, graphdata, the result files labels, scores, subgraph,
table) are the shared framework, not analyses. The registry below finds the
plugins on first use, so adding an analysis = adding one folder (copy _template/).

    from sigmadft import analyses
    analyses.names()            # ['anomaly', 'reconstruction', ...]
    analyses.get("anomaly")     # the Analysis instance

Running one goes through runner.py (checks, run record, progress), used by the
web app (sigmadft.web) and the CLI (python -m sigmadft.analyses).
"""

import importlib
import importlib.util
import inspect
import pkgutil
from typing import Dict, List

from .base import (Analysis, AnalysisError, Context, GraphUpdate, NodeLabels, NodeScores, Param, Result,
                   ScoreColumn, Subgraph, Table, TableColumn)

__all__ = ["Analysis", "AnalysisError", "Context", "GraphUpdate", "NodeLabels", "NodeScores", "Param", "Result",
           "ScoreColumn", "Subgraph", "Table", "TableColumn",
           "all_analyses", "get", "names"]

_registry: Dict[str, Analysis] = {}


def _discover() -> Dict[str, Analysis]:
    found: Dict[str, Analysis] = {}
    for info in pkgutil.iter_modules(__path__):
        # an analysis = a folder with a plugin.py; the plain modules here are the framework
        if info.name.startswith("_") or not info.ispkg:
            continue
        if importlib.util.find_spec(f"{__name__}.{info.name}.plugin") is None:
            continue
        module = importlib.import_module(f"{__name__}.{info.name}.plugin")
        classes = [obj for obj in vars(module).values()
                   if inspect.isclass(obj) and issubclass(obj, Analysis) and obj is not Analysis
                   and obj.__module__ == module.__name__]
        if len(classes) != 1:
            raise RuntimeError(f"Analysis folder '{info.name}' (plugin.py) must define exactly one "
                               f"Analysis subclass (found {len(classes)}).")
        analysis = classes[0]()
        if not analysis.name:
            raise RuntimeError(f"Analysis in '{info.name}' has no name.")
        if analysis.name in found:
            raise RuntimeError(f"Two analyses are named '{analysis.name}'.")
        found[analysis.name] = analysis
    for analysis in found.values():
        missing = [r for r in analysis.requires if r not in found]
        if missing:
            raise RuntimeError(f"Analysis '{analysis.name}' requires unknown analysis "
                               f"{', '.join(missing)}.")
    return found


def _ensure() -> Dict[str, Analysis]:
    if not _registry:
        _registry.update(_discover())
    return _registry


def all_analyses() -> List[Analysis]:
    """Every analysis, requirements before the analyses that need them, then by name."""
    reg = _ensure()
    ordered: List[Analysis] = []

    def visit(a: Analysis):
        if a in ordered:
            return
        for r in a.requires:
            visit(reg[r])
        ordered.append(a)

    for name in sorted(reg):
        visit(reg[name])
    return ordered


def names() -> List[str]:
    return [a.name for a in all_analyses()]


def get(name: str) -> Analysis:
    analysis = _ensure().get(name)
    if analysis is None:
        raise AnalysisError(f"Unknown analysis '{name}' (available: {', '.join(names())}).", 404)
    return analysis


def dependents(name: str) -> List[str]:
    """Analyses that need `name`, directly or through another analysis."""
    reg = _ensure()
    out: List[str] = []
    frontier = [name]
    while frontier:
        current = frontier.pop()
        for a in reg.values():
            if current in a.requires and a.name not in out:
                out.append(a.name)
                frontier.append(a.name)
    return out
