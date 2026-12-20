# src/sigmadft/analyses/base.py

"""Building blocks of an analysis plugin.

An analysis is one module in sigmadft/analyses/ with one subclass of Analysis:

    class Centrality(Analysis):
        name = "centrality"              # used in the URL, the CLI and the run record
        title = "Centrality ranking"     # shown in the web UI
        help = "One short sentence for the user."
        params = [Param("actor_network", "bool", default=True, help="...")]

        def run(self, ctx, actor_network=True):
            ...
            return GraphUpdate("Ranked 120 nodes")

The framework (runner.py) finds it, checks its parameters and requirements, runs
it with a Context (the case, its graph database, progress reporting) and records
the run in the case. The web app and the CLI only call the framework, so a new
analysis needs no change anywhere else.

This module imports nothing from Neo4j: the Context is made by the caller.
"""

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


class AnalysisError(Exception):
    """A run that cannot be done (wrong parameter, missing requirement, ...).
    status = HTTP status code the web app answers with."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ----------------------------------------------------------------------
# Parameters
# ----------------------------------------------------------------------

PARAM_TYPES = ("bool", "int", "float", "str", "choice", "multichoice")


@dataclass
class Param:
    """One parameter of an analysis. The web app builds its form from these and
    the CLI reads them as --param name=value.

    type: bool | int | float | str | choice | multichoice
    choices: allowed values of choice / multichoice (value, label) or value
    default: used when the parameter is not given; for multichoice a list
             (None = every choice)
    """
    name: str
    type: str
    default: Any = None
    label: str = ""
    help: str = ""
    choices: Sequence[Any] = ()
    minimum: Optional[float] = None
    maximum: Optional[float] = None

    def __post_init__(self):
        if self.type not in PARAM_TYPES:
            raise ValueError(f"Parameter '{self.name}': unknown type '{self.type}'.")
        self.choices = [c if isinstance(c, (list, tuple)) else (c, str(c)) for c in self.choices]

    @property
    def values(self) -> List[Any]:
        return [value for value, _ in self.choices]

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "type": self.type, "default": self.default,
                "label": self.label or self.name, "help": self.help,
                "choices": [{"value": v, "label": l} for v, l in self.choices],
                "minimum": self.minimum, "maximum": self.maximum}

    def parse(self, value: Any) -> Any:
        """A given value (JSON from the web, or text from the CLI) checked and
        converted to the parameter type; AnalysisError if it is not valid."""
        if value is None:
            return self.default
        try:
            if self.type == "bool":
                if isinstance(value, str):
                    if value.lower() not in ("true", "false", "1", "0", "yes", "no"):
                        raise ValueError
                    return value.lower() in ("true", "1", "yes")
                return bool(value)
            if self.type in ("int", "float"):
                if isinstance(value, bool):
                    raise ValueError
                number = int(value) if self.type == "int" else float(value)
                if self.minimum is not None and number < self.minimum:
                    raise ValueError
                if self.maximum is not None and number > self.maximum:
                    raise ValueError
                return number
            if self.type == "str":
                return str(value)
            if self.type == "choice":
                if value not in self.values:
                    raise ValueError
                return value
            # multichoice: a list, or comma separated text
            items = value.split(",") if isinstance(value, str) else list(value)
            items = [item.strip() if isinstance(item, str) else item for item in items]
            unknown = [item for item in items if item not in self.values]
            if unknown or not items:
                raise ValueError
            chosen = set(items)
            return [v for v in self.values if v in chosen]   # in the order of the choices
        except (TypeError, ValueError):
            raise AnalysisError(f"Parameter '{self.name}': '{value}' is not valid "
                                f"({self._expected()}).")

    def _expected(self) -> str:
        if self.type in ("choice", "multichoice"):
            kind = "one of" if self.type == "choice" else "one or more of"
            return f"{kind} {', '.join(map(str, self.values))}"
        bounds = ""
        if self.minimum is not None or self.maximum is not None:
            bounds = f" from {self.minimum} to {self.maximum}"
        return f"{self.type}{bounds}"


# ----------------------------------------------------------------------
# Results
# ----------------------------------------------------------------------

@dataclass
class Result:
    """What an analysis returns. kind tells the web app how to show it:
        graph        GraphUpdate: the analysis changed the graph (nodes, labels,
                     properties); the web app loads the case again.
        node_scores  NodeScores: numbers per node (e.g. centrality); saved by the
                     framework (scores.py) and shown as a ranking table, in the
                     inspector, and kept for later visits.
        node_labels  NodeLabels: a group number per node (e.g. communities), with a
                     summary per group (size, hub); saved by the framework
                     (labels.py) and shown as node colors with a legend.
        table        Table: one row per item (e.g. per actor), with columns; saved by
                     the framework (table.py) and shown as a table; a row can name
                     its node (_node) and carry details for the inspector.
        subgraph     Subgraph: a part of the graph (nodes and relationships by index,
                     e.g. the shortest paths between two nodes); saved by the framework
                     (subgraph.py) and shown as a view with only those nodes.
    summary: one line for the user, e.g. "Detected 43 events".
    data: small facts for the run record and the API (counts, file names).
    """
    kind: str
    summary: str
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"kind": self.kind, "summary": self.summary, "data": self.data}


def GraphUpdate(summary: str, **data: Any) -> Result:
    return Result("graph", summary, data)


@dataclass
class ScoreColumn:
    """One number per node of a NodeScores result.
    norm: factor giving the normalized value (value * norm), shown in the table
          and written as <name>_norm in the report; None = the value as it is.
    integer: whole numbers (e.g. degree), digits: decimals shown in the table."""
    name: str
    label: str = ""
    help: str = ""
    norm: Optional[float] = None
    integer: bool = False
    digits: int = 4

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "label": self.label or self.name, "help": self.help,
                "norm": self.norm, "integer": self.integer, "digits": self.digits}


class NodeScoresResult(Result):
    def __init__(self, summary: str, columns: List[ScoreColumn], values: Dict[str, Any],
                 built_at: Optional[str], sort_by: Optional[str] = None, **data: Any):
        super().__init__("node_scores", summary, data)
        missing = [c.name for c in columns if c.name not in values]
        if missing:
            raise ValueError(f"NodeScores without values for {', '.join(missing)}")
        self.columns = list(columns)
        self.values = values               # name -> array of one value per node index
        self.built_at = built_at           # structure the node indexes belong to
        self.sort_by = sort_by or columns[0].name


def NodeScores(summary: str, columns: List[ScoreColumn], values: Dict[str, Any], graph: Any,
               sort_by: Optional[str] = None, **data: Any) -> NodeScoresResult:
    """Numbers per node of graph (ctx.graph()), one array of graph.n values per column."""
    for c in columns:
        if len(values[c.name]) != graph.n:
            raise ValueError(f"Column '{c.name}' has {len(values[c.name])} values for {graph.n} nodes")
    return NodeScoresResult(summary, columns, values, graph.built_at, sort_by, **data)


class NodeLabelsResult(Result):
    def __init__(self, summary: str, labels: Any, groups: List[Dict[str, Any]], built_at: Optional[str],
                 group_columns: Optional[List[ScoreColumn]] = None, **data: Any):
        super().__init__("node_labels", summary, data)
        self.labels = labels                  # int array, one group number per node (0 = first group, -1 = none)
        self.groups = groups                  # per group, in number order: {"name", "size", "hub", <extra>...}
        self.group_columns = list(group_columns or [])   # the extra numbers of each group, for the report
        self.built_at = built_at


def NodeLabels(summary: str, labels: Any, groups: List[Dict[str, Any]], graph: Any,
               group_columns: Optional[List[ScoreColumn]] = None, **data: Any) -> NodeLabelsResult:
    """A group number per node of graph (ctx.graph()); groups[k] describes group k:
    name (e.g. "C1"), size (nodes), hub (a node index that stands for it, or None)
    and the numbers named by group_columns."""
    if len(labels) != graph.n:
        raise ValueError(f"NodeLabels has {len(labels)} labels for {graph.n} nodes")
    for k, grp in enumerate(groups):
        missing = {"name", "size", "hub"} - set(grp)
        if missing:
            raise ValueError(f"Group {k} without {', '.join(sorted(missing))}")
    return NodeLabelsResult(summary, labels, groups, graph.built_at, group_columns, **data)


@dataclass
class TableColumn:
    """One column of a Table result. numeric: right aligned, sorted as a number;
    wide: long text (lists), given more room in the web table."""
    name: str
    label: str = ""
    help: str = ""
    numeric: bool = False
    wide: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "label": self.label or self.name, "help": self.help,
                "numeric": self.numeric, "wide": self.wide}


class TableResult(Result):
    def __init__(self, summary: str, columns: List[TableColumn], rows: List[Dict[str, Any]],
                 built_at: Optional[str], details: Optional[List[Dict[str, Any]]] = None, **data: Any):
        super().__init__("table", summary, data)
        names = {c.name for c in columns}
        for row in rows:
            missing = names - set(row)
            if missing:
                raise ValueError(f"Table row without {', '.join(sorted(missing))}")
        if details is not None and len(details) != len(rows):
            raise ValueError("Table details must have one entry per row")
        self.columns = list(columns)
        self.rows = rows             # dicts: the column values, plus "_node" = node index or None
        self.details = details       # optional, per row: more for the inspector than the columns
        self.built_at = built_at     # structure the _node indexes belong to


def Table(summary: str, columns: List[TableColumn], rows: List[Dict[str, Any]], graph: Any = None,
          details: Optional[List[Dict[str, Any]]] = None, **data: Any) -> TableResult:
    """Rows in the order to show them. graph (ctx.graph()) when rows name nodes."""
    if graph is not None:
        for row in rows:
            i = row.get("_node")
            if i is not None and not 0 <= int(i) < graph.n:
                raise ValueError(f"Table row node index out of range: {i}")
    return TableResult(summary, columns, rows, graph.built_at if graph is not None else None, details, **data)


class SubgraphResult(Result):
    def __init__(self, summary: str, nodes: Any, edges: Any, built_at: Optional[str],
                 paths: Optional[List[List[int]]] = None, **data: Any):
        super().__init__("subgraph", summary, data)
        self.nodes = [int(i) for i in nodes]     # node indexes of the structure
        self.edges = [int(e) for e in edges]     # relationship indexes of the structure
        self.paths = [[int(i) for i in p] for p in paths] if paths is not None else None
        self.built_at = built_at


def Subgraph(summary: str, nodes: Any, edges: Any, graph: Any,
             paths: Optional[List[List[int]]] = None, **data: Any) -> SubgraphResult:
    """A part of graph (ctx.graph()): node and relationship indexes, optionally the
    paths (lists of node indexes) it is made of; empty = nothing found."""
    for i in nodes:
        if not 0 <= int(i) < graph.n:
            raise ValueError(f"Subgraph node index out of range: {i}")
    for e in edges:
        if not 0 <= int(e) < graph.m:
            raise ValueError(f"Subgraph relationship index out of range: {e}")
    return SubgraphResult(summary, nodes, edges, graph.built_at, paths, **data)


# ----------------------------------------------------------------------
# Context
# ----------------------------------------------------------------------

class Context:
    """Everything an analysis can use about the case it runs on. Made by the
    caller (runner.py), so plugins do not open connections themselves.

    db            database name, e.g. "sigmadft-sample"
    case          properties of the :Case node (source_csv, decode, stage, ...)
    writer        GraphWriter of the case database (sigmadft.graph)
    graph()       the whole case graph as arrays (graphdata.GraphData)
    captions(idx) node names (as the web app shows them) of node indexes
    times()       time of each node (graphdata.NodeTimes: t_min, t_max, seq, pos)
    attrs()       SigmaDFT type, rule level, user agent, service, log file of each
                  event (graphdata.EventAttrs)
    output_dir()  folder for result files of the case (results/ mirrors dataset/)
    step(i, text, progress)   report the current step (index into Analysis.steps)
    progress(fraction, text)  report progress within the current step
    log(line)                 one line for the job log
    """

    def __init__(self, db: str, case: Dict[str, Any], writer: Any, output_dir,
                 reporter: Optional[Any] = None, graph: Optional[Any] = None,
                 captions: Optional[Any] = None, times: Optional[Any] = None,
                 attrs: Optional[Any] = None):
        self.db = db
        self.case = case
        self.writer = writer
        self._output_dir = output_dir
        self._reporter = reporter
        self._graph_loader = graph
        self._graph = None
        self._captions = captions
        self._loaders = {"times": times, "attrs": attrs}
        self._loaded: Dict[str, Any] = {}

    def output_dir(self, csv_path) -> Any:
        return self._output_dir(csv_path)

    def graph(self) -> Any:
        if self._graph is None:
            if self._graph_loader is None:
                raise AnalysisError("This analysis needs the case graph, which is not available here.", 500)
            self._graph = self._graph_loader()
        return self._graph

    def _load(self, name: str) -> Any:
        if name not in self._loaded:
            if self._loaders.get(name) is None:
                raise AnalysisError(f"This analysis needs the {name} of the case graph, which are not available here.", 500)
            self._loaded[name] = self._loaders[name]()
        return self._loaded[name]

    def times(self) -> Any:
        return self._load("times")

    def attrs(self) -> Any:
        return self._load("attrs")

    def captions(self, indices) -> List[str]:
        if self._captions is None:
            return [str(i) for i in indices]
        return self._captions(self.graph().built_at, list(indices))

    def step(self, index: int, text: str, progress: Optional[float] = None) -> None:
        if self._reporter:
            self._reporter.step(index, text, progress)

    def progress(self, fraction: float, text: Optional[str] = None) -> None:
        if self._reporter:
            self._reporter.progress(fraction, text)

    def log(self, line: str) -> None:
        if self._reporter:
            self._reporter.log(line)


# ----------------------------------------------------------------------
# Analysis
# ----------------------------------------------------------------------

class Analysis:
    """Base class of every analysis plugin (see the module docstring).

    name      short id, lowercase with dashes: URL /api/analyses/<name>/<case>,
              CLI `run <name> <case>`
    title     name in the web UI
    help      one short, non technical sentence for the user
    category  group in the UI, e.g. "Timeline" or "Graph"
    author, version
    requires  names of analyses that must have run on the case first; running
              this one again clears the run record of the analyses requiring it
    steps     names of the steps, for the progress display
    params    list of Param
    """
    name: str = ""
    title: str = ""
    help: str = ""
    category: str = ""
    author: str = ""
    version: str = "1.0"
    requires: Sequence[str] = ()
    steps: Sequence[str] = ()
    params: Sequence[Param] = ()

    def run(self, ctx: Context, **params: Any) -> Result:
        raise NotImplementedError

    def done(self, case: Dict[str, Any]) -> bool:
        """True if this analysis has a current result on the case (default: its
        run record exists). Override for analyses whose result is visible in the
        case itself, e.g. its stage."""
        return self.name in run_records(case)

    def check_params(self, given: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        given = dict(given or {})
        known = {p.name: p for p in self.params}
        unknown = sorted(set(given) - set(known))
        if unknown:
            raise AnalysisError(f"Unknown parameter(s) for '{self.name}': {', '.join(unknown)}.")
        return {name: p.parse(given.get(name)) for name, p in known.items()}

    def describe(self) -> Dict[str, Any]:
        return {"name": self.name, "title": self.title, "help": self.help,
                "category": self.category, "author": self.author, "version": self.version,
                "requires": list(self.requires), "steps": list(self.steps),
                "params": [p.to_dict() for p in self.params]}


# The run record of each analysis is kept in the :Case node as one JSON string
# property: {name: {version, params, ran_at, summary, data}}.
RUNS_PROPERTY = "analyses"


def run_records(case: Dict[str, Any]) -> Dict[str, Any]:
    raw = (case or {}).get(RUNS_PROPERTY)
    if not raw:
        return {}
    try:
        records = json.loads(raw) if isinstance(raw, str) else dict(raw)
    except (TypeError, ValueError):
        return {}
    return records if isinstance(records, dict) else {}
