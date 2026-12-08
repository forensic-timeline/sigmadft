# src/graph2web/app.py

"""graph2web backend: JSON API over the timeline2graphdft Neo4j databases.

Browsing (graph, stats, Cypher) opens every Neo4j session with READ access,
so a query from the UI can never modify a database. Writing happens only in
the case pipeline (cases.py: upload + import, anomaly detection, event
reconstruction), whose endpoints accept requests from this machine only.
Only databases named 'sigmadft-*' are reachable (same rule as timeline2graphdft,
shared through timeline2graphdft.config).
"""

import json
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from neo4j import READ_ACCESS, GraphDatabase
from neo4j.exceptions import AuthError, DriverError, Neo4jError, ServiceUnavailable
from neo4j.graph import Node, Path as GraphPath, Relationship
from pydantic import BaseModel

from graph2web.cases import RESULTS_DIR, CaseError, Cases, get_job
from graph2web.sampling import sample_graph
from timeline2graphdft import config
from sigmadft.pipeline import HLE_LEVELS, event_level
from webdft import app as webdft_app

STATIC_DIR = Path(__file__).parent / "static"
MAX_CYPHER_ROWS = 5000

_driver = None
# Connection used by the web app. Starts from timeline2graphdft.config (env vars) and can be
# changed from the Settings > Database dialog; changes last until the server restarts.
_conn = {"uri": config.NEO4J_URI, "user": config.NEO4J_USER, "password": config.NEO4J_PASSWORD}


def driver():
    global _driver
    if _driver is None:
        _driver = GraphDatabase.driver(_conn["uri"], auth=(_conn["user"], _conn["password"]))
    return _driver


cases = Cases(lambda: dict(_conn), driver)


@asynccontextmanager
async def lifespan(_app):
    yield
    if _driver is not None:
        _driver.close()


app = FastAPI(title="SigmaDFT", docs_url="/api/docs", openapi_url="/api/openapi.json",
              lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# "Full graph" (temporary, until webdft replaces graph2web): the webdft app,
# read only, served under /overview/ and opened as /overview/?case=<db>. It uses
# this server's Neo4j driver, so a connection changed in Settings applies too.
webdft_app.driver = lambda: driver()
webdft_app.connection = lambda: dict(_conn)
webdft_app.apply_connection = lambda conn, drv: _apply_connection(conn, drv)


@app.get("/overview", include_in_schema=False)
def overview_redirect(request: Request):
    query = f"?{request.url.query}" if request.url.query else ""
    return RedirectResponse(f"/overview/{query}")


app.mount("/overview", webdft_app.app, name="overview")


@app.middleware("http")
async def revalidate_frontend(request, call_next):
    """Make the browser revalidate the page and static files (ETag -> 304), so
    edits to app.js/style.css show up on a normal reload instead of a stale cache."""
    response = await call_next(request)
    if not request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


def _session(database: str):
    try:
        config.check_database_name(database)
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))
    return driver().session(database=database, default_access_mode=READ_ACCESS)


def _value(value: Any) -> Any:
    """Neo4j values -> JSON (temporal types as ISO strings)."""
    if isinstance(value, (list, tuple)):
        return [_value(v) for v in value]
    if isinstance(value, dict):
        return {k: _value(v) for k, v in value.items()}
    if hasattr(value, "iso_format"):
        return value.iso_format()
    return value


def _node(node: Node) -> Dict[str, Any]:
    return {"id": node.element_id, "labels": sorted(node.labels),
            "props": {k: _value(v) for k, v in node.items()}}


def _edge(rel: Relationship) -> Dict[str, Any]:
    return {"id": rel.element_id, "type": rel.type,
            "source": rel.start_node.element_id, "target": rel.end_node.element_id,
            "props": {k: _value(v) for k, v in rel.items()}}


class _Collector:
    """Collect graph objects found anywhere in Cypher results."""

    def __init__(self):
        self.nodes: Dict[str, Dict] = {}
        self.edges: Dict[str, Dict] = {}

    def add(self, value: Any) -> Any:
        if isinstance(value, Node):
            self.nodes.setdefault(value.element_id, _node(value))
            return {"node": value.element_id}
        if isinstance(value, Relationship):
            for end in (value.start_node, value.end_node):
                if end is not None and end.element_id not in self.nodes:
                    self.nodes[end.element_id] = _node(end)
            self.edges.setdefault(value.element_id, _edge(value))
            return {"relationship": value.element_id, "type": value.type}
        if isinstance(value, GraphPath):
            for n in value.nodes:
                self.add(n)
            for r in value.relationships:
                self.add(r)
            return {"path": len(value.relationships)}
        if isinstance(value, (list, tuple)):
            return [self.add(v) for v in value]
        if isinstance(value, dict):
            return {k: self.add(v) for k, v in value.items()}
        return _value(value)


# ----------------------------------------------------------------------
# API
# ----------------------------------------------------------------------

@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    """Browsers that ask for /favicon.ico directly get the SVG icon."""
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


@app.get("/api/databases")
def databases() -> List[str]:
    """Online databases with the project prefix only."""
    try:
        return _list_databases(driver())
    except (DriverError, Neo4jError, ValueError) as e:
        raise HTTPException(status_code=503, detail=f"Cannot connect to Neo4j at {_conn['uri']}: {_error_text(e)}")


def _list_databases(drv) -> List[str]:
    with drv.session(database="system", default_access_mode=READ_ACCESS) as s:
        names = [r["name"] for r in s.run(
            "SHOW DATABASES YIELD name, currentStatus "
            "WHERE currentStatus = 'online' RETURN DISTINCT name ORDER BY name")]
    return [n for n in names if n.startswith(config.DATABASE_PREFIX)]


def _error_text(e: Exception) -> str:
    if isinstance(e, AuthError):
        return "wrong username or password"
    if isinstance(e, ServiceUnavailable):
        return "server not reachable (is Neo4j running, and is the URI right?)"
    return getattr(e, "message", None) or str(e) or type(e).__name__


# ----------------------------------------------------------------------
# Connection settings (Settings > Database)
# ----------------------------------------------------------------------

class ConnectionRequest(BaseModel):
    uri: str
    user: str
    password: Optional[str] = None  # empty/None = keep the current password


def _local_only(request: Request) -> None:
    """Changing the connection or writing to a case is allowed only from this
    machine, even with --host 0.0.0.0."""
    host = request.client.host if request.client else ""
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Only allowed from this machine (localhost).")


_URI_SCHEMES = {"bolt", "bolt+s", "bolt+ssc", "neo4j", "neo4j+s", "neo4j+ssc"}


def _candidate(req: ConnectionRequest) -> Dict[str, str]:
    uri, user = req.uri.strip(), req.user.strip()
    if not uri or not user:
        raise HTTPException(status_code=400, detail="URI and username are required.")
    scheme = uri.split("://", 1)[0] if "://" in uri else ""
    if scheme not in _URI_SCHEMES:
        raise HTTPException(status_code=400, detail="URI must look like bolt://host:7687 or neo4j://host:7687 "
                                                    "(schemes: " + ", ".join(sorted(_URI_SCHEMES)) + ").")
    return {"uri": uri, "user": user, "password": req.password or _conn["password"]}


def _try_connection(conn: Dict[str, str]):
    """Open a driver for conn and list the project databases; returns (driver, databases)."""
    try:
        # Short timeouts so a wrong host/port fails in seconds, not after the default ~30 s
        drv = GraphDatabase.driver(conn["uri"], auth=(conn["user"], conn["password"]),
                                   connection_timeout=5.0, connection_acquisition_timeout=5.0)
    except (DriverError, ValueError) as e:
        raise HTTPException(status_code=400, detail=f"Invalid URI: {_error_text(e)}")
    try:
        drv.verify_connectivity()
        return drv, _list_databases(drv)
    except (DriverError, Neo4jError) as e:
        drv.close()
        raise HTTPException(status_code=400, detail=f"Cannot connect to {conn['uri']}: {_error_text(e)}")


@app.get("/api/connection")
def get_connection() -> Dict[str, Any]:
    """Current connection, without the password."""
    return {"uri": _conn["uri"], "user": _conn["user"], "has_password": bool(_conn["password"]),
            "database_prefix": config.DATABASE_PREFIX}


@app.post("/api/connection/test")
def test_connection(req: ConnectionRequest, request: Request) -> Dict[str, Any]:
    """Try the given settings without applying them."""
    _local_only(request)
    drv, dbs = _try_connection(_candidate(req))
    drv.close()
    return {"ok": True, "databases": dbs}


def _apply_connection(conn: Dict[str, str], drv) -> None:
    """Use drv (already tested) from now on; also for the mounted webdft app."""
    global _driver
    old, _driver = _driver, drv
    _conn.update(conn)
    if old is not None:
        old.close()


@app.post("/api/connection")
def set_connection(req: ConnectionRequest, request: Request) -> Dict[str, Any]:
    """Apply new settings after a successful test; the old driver is closed."""
    _local_only(request)
    conn = _candidate(req)
    drv, dbs = _try_connection(conn)
    _apply_connection(conn, drv)
    return {"ok": True, "databases": dbs}


@app.get("/api/levels")
def levels(db: str = Query(...)) -> Dict[str, Any]:
    """Number of Event nodes per level of the whole case (pipeline.event_level, the
    rule the event reconstruction filters on), independent of what the browser
    loaded (summary mode). Events not detected yet are counted as "pending"."""
    counts = {level: 0 for level in HLE_LEVELS}
    pending = 0
    with _session(db) as s:
        for r in s.run("MATCH (e:Event) RETURN e.sigmadft_type AS type, "
                       "e.sigmadft_type_candidate AS cand, count(*) AS n"):
            if not r["type"] or r["type"] == "-":
                pending += r["n"]
                continue
            cand = r["cand"]
            if isinstance(cand, str):
                try:
                    cand = json.loads(cand)
                except ValueError:
                    cand = None
            counts[event_level({"type": r["type"], "type_candidate": cand})] += r["n"]
    return {"counts": counts, "pending": pending}


@app.get("/api/stats")
def stats(db: str = Query(...)) -> Dict[str, Any]:
    with _session(db) as s:
        labels = {r["l"]: r["c"] for r in s.run(
            "MATCH (n) WHERE NOT n:Case UNWIND labels(n) AS l RETURN l, count(*) AS c ORDER BY c DESC")}
        types = {r["t"]: r["c"] for r in s.run(
            "MATCH ()-[r]->() RETURN type(r) AS t, count(*) AS c ORDER BY c DESC")}
        nodes = s.run("MATCH (n) WHERE NOT n:Case RETURN count(n) AS c").single()["c"]
    return {"labels": labels, "relationships": types, "nodes": nodes}


_LABEL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@app.get("/api/graph")
def graph(db: str = Query(...), exclude: str = Query(""),
          sample: int = Query(0, ge=0, le=100000)) -> Dict[str, Any]:
    """Every node and relationship of the database (no display limit).

    exclude: comma-separated node labels not to load (their nodes and every
    relationship touching them are left out); not_loaded gives their counts.
    sample: K > 0 = summary mode (graph2web/sampling.py): HTTP requests
    limited to K per (IP, type), HLEs (unless excluded) to K member events.
    """
    ex = [label for label in (x.strip() for x in exclude.split(",")) if label]
    bad = [label for label in ex if not _LABEL_RE.match(label)]
    if bad:
        raise HTTPException(status_code=400, detail=f"Invalid label(s): {', '.join(bad)}")
    keep = "NOT any(l IN labels({v}) WHERE l IN $ex)"
    with _session(db) as s:
        if sample:
            result = sample_graph(s, sample, ex, _value)
            result["not_loaded"] = _not_loaded(s, ex)
            return result
        nodes = [{"id": r["id"], "labels": sorted(r["labels"]),
                  "props": {k: _value(v) for k, v in r["props"].items()}}
                 for r in s.run("MATCH (n) WHERE NOT n:Case AND " + keep.format(v="n") + " "
                                "RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS props", ex=ex)]
        edges = [{"id": r["id"], "type": r["type"], "source": r["s"], "target": r["t"],
                  "props": {k: _value(v) for k, v in r["props"].items()}}
                 for r in s.run("MATCH (a)-[r]->(b) WHERE " + keep.format(v="a") + " AND " + keep.format(v="b") + " "
                                "RETURN elementId(r) AS id, type(r) AS type, "
                                "elementId(a) AS s, elementId(b) AS t, properties(r) AS props", ex=ex)]
        not_loaded = _not_loaded(s, ex)
    return {"nodes": nodes, "edges": edges, "not_loaded": not_loaded}


def _not_loaded(s, ex: List[str]) -> Dict[str, Dict[str, int]]:
    """Node and relationship counts of the labels left out of a load."""
    out = {}
    if ex:
        for r in s.run("UNWIND $ex AS l MATCH (n) WHERE l IN labels(n) AND NOT n:Case "
                       "RETURN l AS label, count(n) AS nodes, sum(COUNT { (n)--() }) AS rels", ex=ex):
            if r["nodes"]:
                out[r["label"]] = {"nodes": r["nodes"], "relationships": r["rels"]}
    return out


class CypherRequest(BaseModel):
    db: str
    query: str
    params: Optional[Dict[str, Any]] = None


@app.post("/api/cypher")
def cypher(req: CypherRequest) -> Dict[str, Any]:
    """Run a READ-ONLY Cypher query; returns table rows + the graph objects in them."""
    collector = _Collector()
    rows, truncated = [], False
    try:
        with _session(req.db) as s:
            result = s.run(req.query, req.params or {})
            columns = list(result.keys())
            for i, record in enumerate(result):
                if i >= MAX_CYPHER_ROWS:
                    truncated = True
                    break
                rows.append([collector.add(v) for v in record.values()])
    except Neo4jError as e:
        raise HTTPException(status_code=400, detail=f"{e.code}: {e.message}")
    return {"columns": columns, "rows": rows, "truncated": truncated,
            "nodes": list(collector.nodes.values()), "edges": list(collector.edges.values())}


# ----------------------------------------------------------------------
# Case pipeline: upload -> graph (timeline2graphdft) -> anomaly detection ->
# event reconstruction -> export. Long steps run as background jobs.
# ----------------------------------------------------------------------

def _case_call(fn, *args):
    try:
        return fn(*args)
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=503, detail=f"Neo4j: {_error_text(e)}")


@app.get("/api/case")
def case_info(db: str = Query(...)) -> Dict[str, Any]:
    """Case metadata (:Case node: source file, stage, rule source, ...) and its running job."""
    return _case_call(cases.case_info, db)


@app.post("/api/cases")
async def create_case(request: Request, name: str = Query(...), decode: bool = Query(True),
                      overwrite: bool = Query(False)) -> Dict[str, Any]:
    """New case from a Plaso CSV sent as the raw request body: the file is saved as
    dataset/uploads/<name>.csv, database sigmadft-<name> is created and the import
    job (timeline2graphdft) starts. Returns {db, job}."""
    _local_only(request)
    try:
        job = await cases.upload(name, decode, request.stream(), overwrite)
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=503, detail=f"Neo4j: {_error_text(e)}")
    return {"db": job.db, "job": job.to_dict()}


@app.delete("/api/cases/{db}")
def delete_case(db: str, request: Request) -> Dict[str, Any]:
    """Delete a case: drops its sigmadft-* database (files on disk are kept)."""
    _local_only(request)
    return _case_call(cases.delete_case, db)


class DetectRequest(BaseModel):
    rule_source: str = "all"


@app.post("/api/cases/{db}/detect")
def detect(db: str, req: DetectRequest, request: Request) -> Dict[str, Any]:
    """Anomaly detection with SigmaDFT (replaces an earlier detection and its HLEs)."""
    _local_only(request)
    return {"job": _case_call(cases.start_detect, db, req.rule_source).to_dict()}


class ReconstructRequest(BaseModel):
    # event levels to include (critical, high, medium, low, informational,
    # none, unrecognized); omitted = all
    levels: Optional[List[str]] = None


@app.post("/api/cases/{db}/reconstruct")
def reconstruct(db: str, request: Request, req: Optional[ReconstructRequest] = None) -> Dict[str, Any]:
    """Event reconstruction: high-level events from the current detection."""
    _local_only(request)
    levels = req.levels if req else None
    return {"job": _case_call(cases.start_reconstruct, db, levels).to_dict()}


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str) -> Dict[str, Any]:
    return _case_call(get_job, job_id).to_dict()


class TimelineRequest(BaseModel):
    db: str
    events: List[int] = []   # event_id (line number) of the rows wanted
    hles: List[int] = []     # hle_id of the high-level event rows wanted


# One request asks for the rows of at most this many events + high-level events
MAX_TIMELINE_IDS = 50000


@app.post("/api/timeline")
def timeline(req: TimelineRequest) -> Dict[str, Any]:
    """SigmaDFT output rows of the given log lines and high-level events of the case
    (the browser asks for the nodes of its graph, not every line of the case)."""
    if len(req.events) + len(req.hles) > MAX_TIMELINE_IDS:
        raise HTTPException(400, f"Ask for at most {MAX_TIMELINE_IDS} rows at once.")
    return _case_call(cases.timeline, req.db, req.events, req.hles)


@app.get("/api/export")
def export(db: str = Query(...), format: str = Query("json"), rows: Optional[str] = Query(None)) -> Response:
    """Download the case in the SigmaDFT CLI output format: of its current stage, or
    rows=events (SigmaDFT output) / rows=hles (grouped output)."""
    filename, text, path = _case_call(cases.export, db, format, rows)
    media = "application/json" if format == "json" else "text/csv"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if path is not None:   # a result file in results/: streamed from disk
        return FileResponse(path, media_type=f"{media}; charset=utf-8", headers=headers)
    return Response(content=text, media_type=f"{media}; charset=utf-8", headers=headers)
