# src/sigmadft/analyses/cli.py

"""Command line for the analysis plugins (see __main__.py for the usage)."""

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

from . import all_analyses, get
from .base import AnalysisError
from . import runner


class ConsoleReporter:
    """Progress of a run printed to the console."""

    def __init__(self, steps: List[str]):
        self.steps = steps
        self.started = time.time()
        self._last = 0.0

    def _elapsed(self) -> str:
        return f"{time.time() - self.started:6.1f}s"

    def step(self, index: int, text: str, progress: Optional[float] = None) -> None:
        name = self.steps[index] if 0 <= index < len(self.steps) else ""
        print(f"[{self._elapsed()}] {index + 1}/{len(self.steps)} {name}: {text}", flush=True)

    def progress(self, fraction: float, text: Optional[str] = None) -> None:
        now = time.time()
        if now - self._last >= 2 or fraction >= 1:   # not every rule
            self._last = now
            print(f"[{self._elapsed()}]   {fraction:4.0%} {text or ''}", flush=True)

    def log(self, line: str) -> None:
        print(f"[{self._elapsed()}]   {line}", flush=True)


def mirror_dir(results_root: Path, dataset_root: Path):
    """results/ mirrors dataset/: dataset/<path>/x.csv -> results/<path>/ (as the web app);
    a CSV inside results/ (an upload, results/uploads/x.csv) -> its own folder."""
    def output_dir(csv_path) -> Path:
        folder = Path(csv_path).resolve().parent
        if folder.is_relative_to(results_root.resolve()):
            return folder
        try:
            return results_root / folder.relative_to(dataset_root.resolve())
        except ValueError:
            return results_root
    return output_dir


def graph_loaders(driver, db: str, results_root: Path) -> Dict[str, object]:
    """ctx.graph() / ctx.captions(): the graph structure cache the web app uses
    (results/.graph-structure/), so CLI and web results have the same node indexes."""
    from sigmadft.web import structure
    from .graphdata import read_attrs, read_structure, read_times

    def graph():
        path, _, _ = structure.get(driver, db, results_root)
        return read_structure(path)

    def captions(built_at, indexes):
        return structure.captions(driver, db, results_root, built_at, indexes)

    def nodes():
        return structure.read_meta(structure.cache_path(results_root, db))["nodes"]

    def times():
        from sigmadft.web.cases import row_positions
        path, _ = structure.get_times(driver, db, results_root, row_positions)
        return read_times(path, nodes())

    def attrs():
        path, _ = structure.get_attrs(driver, db, results_root)
        return read_attrs(path, nodes())

    return {"graph": graph, "captions": captions, "times": times, "attrs": attrs}


def parse_params(items: List[str]) -> Dict[str, str]:
    params: Dict[str, str] = {}
    for item in items or []:
        name, sep, value = item.partition("=")
        if not sep or not name.strip():
            raise AnalysisError(f"--param needs name=value (got '{item}').")
        params[name.strip()] = value.strip()
    return params


def _writer(args, db: str):
    from sigmadft.graph import config
    from sigmadft.graph.writer import GraphWriter
    config.check_database_name(db)
    conn = config.load_connection()
    return GraphWriter(args.uri or conn["uri"], args.user or conn["user"],
                       args.password if args.password is not None else conn["password"], db)


def database(case: str) -> str:
    from sigmadft.graph import config
    return case if case.startswith(config.DATABASE_PREFIX) else f"{config.DATABASE_PREFIX}{case}"


def cmd_list(args) -> int:
    for a in all_analyses():
        print(f"{a.name:<16} {a.title}  (v{a.version}, {a.category or '-'})")
        if a.help:
            print(f"{'':<16} {a.help}")
        if a.requires:
            print(f"{'':<16} requires: {', '.join(a.requires)}")
        for p in a.params:
            choices = f" [{', '.join(map(str, p.values))}]" if p.values else ""
            print(f"{'':<16} --param {p.name}=<{p.type}>{choices} (default {p.default})")
    return 0


def cmd_status(args) -> int:
    db = database(args.case)
    writer = _writer(args, db)
    try:
        case = writer.get_case()
    finally:
        writer.close()
    if not case:
        print(f"{db}: no :Case node")
        return 1
    print(f"{db}: stage {case.get('stage')}")
    for a in all_analyses():
        st = runner.status(a.name, case)
        state = "done" if st["done"] else ("ready" if st["ready"] else f"needs {', '.join(st['missing'])}")
        last = st["last_run"]
        extra = f"  last run {last['ran_at']} {json.dumps(last['params'])}: {last['summary']}" if last else ""
        print(f"  {a.name:<16} {state}{extra}")
    return 0


def cmd_run(args) -> int:
    analysis = get(args.analysis)
    params = parse_params(args.param)
    db = database(args.case)
    writer = _writer(args, db)
    try:
        reporter = ConsoleReporter(list(analysis.steps))
        print(f"{analysis.title} on {db}", flush=True)
        result = runner.run(analysis.name, db, params, writer=writer,
                            output_dir=mirror_dir(Path(args.results), Path(args.dataset)),
                            reporter=reporter, **graph_loaders(writer.driver, db, Path(args.results)))
    finally:
        writer.close()
    print(result.summary)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sigmadft.analyses",
                                     description="Run SigmaDFT analyses on a case (Neo4j database sigmadft-<case>).")
    parser.add_argument("--uri", help="Neo4j URI (default: db.json / environment)")
    parser.add_argument("--user", help="Neo4j user")
    parser.add_argument("--password", help="Neo4j password")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list the analyses and their parameters")
    p_status = sub.add_parser("status", help="which analyses have run on a case")
    p_status.add_argument("case", help="case name (database sigmadft-<case>)")
    p_run = sub.add_parser("run", help="run an analysis on a case")
    p_run.add_argument("analysis", help="analysis name (see list)")
    p_run.add_argument("case", help="case name (database sigmadft-<case>)")
    p_run.add_argument("--param", action="append", default=[], metavar="NAME=VALUE",
                       help="analysis parameter; repeat for more (multichoice: a,b,c)")
    p_run.add_argument("--dataset", default="dataset", help="dataset folder (default: ./dataset)")
    p_run.add_argument("--results", default="results",
                       help="results folder mirroring the dataset folder (default: ./results)")
    args = parser.parse_args(argv)
    try:
        return {"list": cmd_list, "status": cmd_status, "run": cmd_run}[args.command](args)
    except (AnalysisError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
