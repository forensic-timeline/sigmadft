# src/sigmadft/web/app.py

"""sigmadft.web backend.

Browsing opens every Neo4j session with READ access, and only databases named
'sigmadft-*' are reachable (sigmadft.graph.config.check_database_name). The
writes (from this machine only) are the case pipeline in cases.py: New case
(upload + import), anomaly detection, event reconstruction and Delete case,
each run as a background job.

Data model: the browser gets the whole graph as the compact binary structure
(structure.py: per node its main label and flags, per relationship its ends
and type) and asks for properties only of the nodes it shows in detail
(POST /api/nodes, by node index of that structure).
"""

from array import array
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from neo4j import READ_ACCESS, GraphDatabase
from neo4j.exceptions import AuthError, DriverError, Neo4jError, ServiceUnavailable
from pydantic import BaseModel

from sigmadft.graph import config
import base64

from sigmadft.web.cases import Cases, CaseError, get_job, active_job, row_positions, _rows_by_id, _new_grouped_row
from sigmadft import analyses, pipeline
from sigmadft.analyses import AnalysisError
import csv
import io
import json
import os
import secrets
import threading
import time
from fastapi.responses import StreamingResponse
from sigmadft.web import graphexport, search, structure

STATIC_DIR = Path(__file__).parent / "static"
PROJECT_ROOT = Path(__file__).resolve().parents[3]   # src/sigmadft/web/<file> -> project root
RESULTS_DIR = PROJECT_ROOT / "results"
MAX_NODES_PER_REQUEST = 5000

_driver = None
# Neo4j connection: starts from sigmadft.graph.config (environment variables, then
# db.json, then defaults without a password); Settings > Database changes it
# and saves it to db.json, so it is kept after a restart.
_conn = config.load_connection()


def driver():
    global _driver
    if _driver is None:
        _driver = GraphDatabase.driver(_conn["uri"], auth=(_conn["user"], _conn["password"]),
                                       connection_timeout=5, connection_acquisition_timeout=5)
    return _driver


def _apply_local(conn: Dict[str, str], drv) -> None:
    global _driver
    old, _driver = _driver, drv
    _conn.update(conn)
    if old is not None:
        old.close()


# Current connection settings and how a new one is applied (Settings >
# Database); kept as replaceable hooks for an app that embeds sigmadft.web.
connection: Callable[[], Dict[str, str]] = lambda: dict(_conn)
apply_connection: Callable[[Dict[str, str], Any], None] = _apply_local


@asynccontextmanager
async def lifespan(_app):
    yield
    if _driver is not None:
        _driver.close()


app = FastAPI(title="SigmaDFT (web)", docs_url="/api/docs", openapi_url="/api/openapi.json",
              lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.middleware("http")
async def revalidate_frontend(request, call_next):
    """Revalidate the page and static files (ETag -> 304) so edits show on reload."""
    response = await call_next(request)
    if not request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


def _check(db: str) -> None:
    try:
        config.check_database_name(db)
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))


def _error_text(e: Exception) -> str:
    if isinstance(e, AuthError):
        return "wrong username or password"
    if isinstance(e, ServiceUnavailable):
        return "server not reachable (is Neo4j running?)"
    return getattr(e, "message", None) or str(e) or type(e).__name__


def _value(value: Any) -> Any:
    """Neo4j values -> JSON (temporal types as ISO strings)."""
    if isinstance(value, (list, tuple)):
        return [_value(v) for v in value]
    if isinstance(value, dict):
        return {k: _value(v) for k, v in value.items()}
    if hasattr(value, "iso_format"):
        return value.iso_format()
    return value


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


@app.get("/api/cases")
def cases() -> List[Dict[str, Any]]:
    """Online sigmadft-* databases with their size and :Case facts."""
    try:
        drv = driver()
        with drv.session(database="system", default_access_mode=READ_ACCESS) as s:
            names = [r["name"] for r in s.run(
                "SHOW DATABASES YIELD name, currentStatus "
                "WHERE currentStatus = 'online' RETURN DISTINCT name ORDER BY name")]
        out = []
        for name in names:
            if not name.startswith(config.DATABASE_PREFIX):
                continue
            with drv.session(database=name, default_access_mode=READ_ACCESS) as s:
                case = s.run("MATCH (c:Case) RETURN properties(c) AS p LIMIT 1").single()
                n = s.run("MATCH (n) RETURN count(n) AS c").single()["c"]
                r = s.run("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"]
            props = dict(case["p"]) if case else {}
            out.append({"db": name, "nodes": n - (1 if case else 0), "relationships": r,
                        "case": {k: _value(props.get(k)) for k in (
                            "name", "rows", "stage", "decode", "rule_source", "imported_at",
                            "detected_at", "reconstructed_at", "detected_events", "hle_count")}})
        return out
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=503,
                            detail=f"Cannot connect to Neo4j at {connection()['uri']}: {_error_text(e)}")


# ---------------------------------------------------------------- connection (Settings > Database)

# ---------------------------------------------------------------- Analysis (case pipeline, cases.py)

@app.get("/api/case")
def case_info(db: str = Query(...)) -> Dict[str, Any]:
    """Case metadata (:Case node) and its running job, if any."""
    _check(db)
    try:
        out = _cases.case_info(db)
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    if out.get("case"):
        out["case"] = {k: _value(v) for k, v in out["case"].items()}
    return out


@app.get("/api/levels")
def levels(db: str = Query(...)) -> Dict[str, Any]:
    """Event nodes per level of the whole case (pipeline.event_level, what the
    event reconstruction filters on); events not detected yet = pending."""
    _check(db)
    counts = {level: 0 for level in pipeline.HLE_LEVELS}
    pending = 0
    try:
        with structure.read_session(driver(), db) as s:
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
                counts[pipeline.event_level({"type": r["type"], "type_candidate": cand})] += r["n"]
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    return {"counts": counts, "pending": pending}


# ---------------------------------------------------------------- analyses (sigmadft.analyses plugins)

def _case_db(case: str) -> str:
    """URL case name (without the prefix) -> database name; only sigmadft-* databases."""
    db = f"{config.DATABASE_PREFIX}{case}"
    _check(db)
    return db


@app.get("/api/analyses")
def list_analyses() -> Dict[str, Any]:
    """Every analysis plugin with its title, help, requirements, steps and parameters."""
    return {"analyses": [a.describe() for a in analyses.all_analyses()]}


class AnalysisRequest(BaseModel):
    params: Dict[str, Any] = {}


@app.post("/api/analyses/{analysis}/{case}")
def run_analysis(analysis: str, case: str, request: Request,
                 req: Optional[AnalysisRequest] = None) -> Dict[str, Any]:
    """Run an analysis on a case (database sigmadft-<case>) as a background job;
    poll it with /api/jobs/{id}. From this machine only."""
    _local_only(request)
    db = _case_db(case)
    try:
        return {"job": _cases.start_analysis(analysis, db, req.params if req else None).to_dict()}
    except (CaseError, AnalysisError) as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=502, detail=_error_text(e))


@app.get("/api/analyses/{analysis}/{case}")
def analysis_status(analysis: str, case: str) -> Dict[str, Any]:
    """Whether the analysis has a current result on the case, its last run
    (parameters, time, summary), whether it can run now, and the running job."""
    db = _case_db(case)
    try:
        return _cases.analysis_status(analysis, db)
    except (CaseError, AnalysisError) as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=502, detail=_error_text(e))


def _result_file(analysis: str, case: str, key: str):
    """A result file of the last run of an analysis (its run record names it)."""
    db = _case_db(case)
    try:
        st = _cases.analysis_status(analysis, db)
    except (CaseError, AnalysisError) as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    path = ((st.get("last_run") or {}).get("data") or {}).get(key)
    if not path or not Path(path).is_file():
        raise HTTPException(status_code=404, detail=f"No result of '{analysis}' for this case yet: run it first.")
    return Path(path)


@app.get("/api/analyses/{analysis}/{case}/scores")
def analysis_scores(analysis: str, case: str) -> Response:
    """Numbers per node of a NodeScores analysis (binary, sigmadft/analyses/scores.py),
    for the page: metadata names the structure (built_at) the node indexes belong to."""
    path = _result_file(analysis, case, "scores")
    return FileResponse(path, media_type="application/octet-stream", headers={"Cache-Control": "no-store"})


@app.get("/api/analyses/{analysis}/{case}/subgraph")
def analysis_subgraph(analysis: str, case: str) -> Response:
    """The part of the graph a Subgraph analysis found (sigmadft/analyses/subgraph.py):
    node and relationship indexes of the structure named by built_at."""
    path = _result_file(analysis, case, "subgraph")
    return FileResponse(path, media_type="application/json", headers={"Cache-Control": "no-store"})


@app.get("/api/analyses/{analysis}/{case}/table")
def analysis_table(analysis: str, case: str) -> Response:
    """The rows of a Table analysis (sigmadft/analyses/table.py): columns, rows
    (with _node = node index of the structure named by built_at), details."""
    path = _result_file(analysis, case, "table")
    return FileResponse(path, media_type="application/json", headers={"Cache-Control": "no-store"})


@app.get("/api/analyses/{analysis}/{case}/labels")
def analysis_labels(analysis: str, case: str) -> Response:
    """The group of each node of a NodeLabels analysis (binary, sigmadft/analyses/labels.py),
    for the structure named by built_at in its metadata."""
    path = _result_file(analysis, case, "labels")
    return FileResponse(path, media_type="application/octet-stream", headers={"Cache-Control": "no-store"})


@app.get("/api/analyses/{analysis}/{case}/report")
def analysis_report(analysis: str, case: str, format: str = Query("csv")) -> Response:
    """The report file of the last run (one row per node, with names), sent as it is."""
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="Format must be csv or json.")
    path = _result_file(analysis, case, f"report_{format}")
    return FileResponse(path, filename=path.name,
                        media_type="text/csv" if format == "csv" else "application/json")


class ConnectionRequest(BaseModel):
    uri: str
    user: str
    password: Optional[str] = None  # empty/None = keep the current password


_URI_SCHEMES = {"bolt", "bolt+s", "bolt+ssc", "neo4j", "neo4j+s", "neo4j+ssc"}


def _local_only(request: Request) -> None:
    """Changing the connection is allowed only from this machine, even with --host 0.0.0.0."""
    host = request.client.host if request.client else ""
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Only allowed from this machine (localhost).")


def _candidate(req: ConnectionRequest) -> Dict[str, str]:
    uri, user = req.uri.strip(), req.user.strip()
    if not uri or not user:
        raise HTTPException(status_code=400, detail="URI and username are required.")
    scheme = uri.split("://", 1)[0] if "://" in uri else ""
    if scheme not in _URI_SCHEMES:
        raise HTTPException(status_code=400, detail="URI must look like bolt://host:7687 or neo4j://host:7687 "
                                                    "(schemes: " + ", ".join(sorted(_URI_SCHEMES)) + ").")
    return {"uri": uri, "user": user, "password": req.password or connection()["password"]}


def _try_connection(conn: Dict[str, str]):
    """Open a driver for conn (short timeouts) and count the project databases."""
    try:
        drv = GraphDatabase.driver(conn["uri"], auth=(conn["user"], conn["password"]),
                                   connection_timeout=5.0, connection_acquisition_timeout=5.0)
    except (DriverError, ValueError) as e:
        raise HTTPException(status_code=400, detail=f"Invalid URI: {_error_text(e)}")
    try:
        drv.verify_connectivity()
        with drv.session(database="system", default_access_mode=READ_ACCESS) as s:
            names = [r["name"] for r in s.run("SHOW DATABASES YIELD name, currentStatus "
                                              "WHERE currentStatus = 'online' RETURN DISTINCT name ORDER BY name")]
        return drv, [n for n in names if n.startswith(config.DATABASE_PREFIX)]
    except (DriverError, Neo4jError) as e:
        drv.close()
        raise HTTPException(status_code=400, detail=f"Cannot connect to {conn['uri']}: {_error_text(e)}")


@app.get("/api/schema")
def api_schema():
    """Graph schema (rules-graph/_schema.yaml): main label order, colours, names,
    event / actor labels, structural relationships."""
    from sigmadft.graph import schema as graph_schema
    try:
        return graph_schema.current().to_json()
    except graph_schema.SchemaError as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.get("/api/connection")
def get_connection() -> Dict[str, Any]:
    """Current connection, without the password."""
    c = connection()
    return {"uri": c["uri"], "user": c["user"], "has_password": bool(c["password"]),
            "database_prefix": config.DATABASE_PREFIX,
            "saved": config.CONNECTION_FILE.is_file(), "env_override": config.env_overrides()}


@app.post("/api/connection/test")
def test_connection(req: ConnectionRequest, request: Request) -> Dict[str, Any]:
    """Try the given settings without applying them."""
    _local_only(request)
    drv, dbs = _try_connection(_candidate(req))
    drv.close()
    return {"ok": True, "databases": dbs}


# ---------------------------------------------------------------- New case (upload + import)

_cases = Cases(lambda: connection(), lambda: driver())


@app.post("/api/cases")
async def create_case(request: Request, name: str = Query(...), decode: bool = Query(True),
                      overwrite: bool = Query(False)) -> Dict[str, Any]:
    """New case from a Plaso CSV sent as the raw request body: saved as
    results/uploads/<name>.csv, database sigmadft-<name> created, import job
    started (graph only; analysis runs afterwards from Analysis). Returns {db, job}."""
    _local_only(request)
    try:
        job = await _cases.upload(name, decode, request.stream(), overwrite)
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=503, detail=f"Neo4j: {_error_text(e)}")
    return {"db": job.db, "job": job.to_dict()}


@app.delete("/api/cases/{db}")
def delete_case(db: str, request: Request) -> Dict[str, Any]:
    """Delete a case: DROP DATABASE and the case's files in results/
    (sigmadft-* only, from this machine only). The uploaded CSV is kept."""
    _local_only(request)
    _check(db)
    try:
        return _cases.delete_case(db, remove_results=True)
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=502, detail=_error_text(e))


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str) -> Dict[str, Any]:
    try:
        return get_job(job_id).to_dict()
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))


@app.post("/api/connection")
def set_connection(req: ConnectionRequest, request: Request) -> Dict[str, Any]:
    """Apply new settings after a successful test (the old driver is closed) and save
    them to db.json."""
    _local_only(request)
    conn = _candidate(req)
    drv, dbs = _try_connection(conn)
    apply_connection(conn, drv)
    try:
        config.save_connection(conn)
        saved = True
    except OSError:
        saved = False   # applied anyway; it lasts until the server restarts
    return {"ok": True, "databases": dbs, "saved": saved, "env_override": config.env_overrides()}


@app.get("/api/structure")
def graph_structure(db: str = Query(...)) -> Response:
    """Whole case graph as the compact binary (structure.py), built once per case state."""
    _check(db)
    try:
        path, meta, cached = structure.get(driver(), db, RESULTS_DIR)
    except Neo4jError as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    return FileResponse(path, media_type="application/octet-stream",
                        headers={"X-Structure-Cached": "1" if cached else "0",
                                 "X-Structure-Build-Seconds": str(meta.get("build_seconds", "")),
                                 "Cache-Control": "no-store"})


@app.get("/api/times")
def graph_times(db: str = Query(...), built_at: str = Query(...)) -> Response:
    """Time of each node (structure.py: times layout) for the structure with this
    built_at; 409 if the case changed since that structure was loaded."""
    _check(db)
    meta = structure.read_meta(structure.cache_path(RESULTS_DIR, db))
    if not meta or meta.get("built_at") != built_at:
        raise HTTPException(status_code=409, detail="The case changed since it was loaded: load it again.")
    try:
        path, cached = structure.get_times(driver(), db, RESULTS_DIR, row_positions)
    except FileNotFoundError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Neo4jError as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    return FileResponse(path, media_type="application/octet-stream",
                        headers={"X-Times-Cached": "1" if cached else "0", "Cache-Control": "no-store"})


@app.get("/api/attrs")
def graph_attrs(db: str = Query(...), built_at: str = Query(...)) -> Response:
    """Event attributes for the actor profile (structure.py: attrs layout) for the
    structure with this built_at; 409 if the case changed since it was loaded."""
    _check(db)
    meta = structure.read_meta(structure.cache_path(RESULTS_DIR, db))
    if not meta or meta.get("built_at") != built_at:
        raise HTTPException(status_code=409, detail="The case changed since it was loaded: load it again.")
    try:
        path, cached = structure.get_attrs(driver(), db, RESULTS_DIR)
    except FileNotFoundError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Neo4jError as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    return FileResponse(path, media_type="application/octet-stream",
                        headers={"X-Attrs-Cached": "1" if cached else "0", "Cache-Control": "no-store"})


# ---------------------------------------------------------------- timeline + export
# Rows in the SigmaDFT output format (pipeline.FIELDS): once detected the row of
# the detection output (read by offset), before that the "-" row built from the
# Event node (cases.py: Cases.timeline).

TIMELINE_MAX = 5000
EXPORT_CHUNK = 5000


class TimelineRequest(BaseModel):
    db: str
    ids: List[int]          # event_id (or hle_id) of the rows wanted
    kind: str = "events"    # events | hles (grouped output)


def _case_info(db: str) -> Dict[str, Any]:
    writer = _cases.writer(db)
    try:
        return _cases._case(writer)
    finally:
        writer.close()


def _hle_rows(info: Dict[str, Any], ids: List[int]) -> List[Dict[str, Any]]:
    """Grouped output rows of these hle ids (output order), current columns."""
    grouped = info.get("grouped_output")
    if info.get("stage") != "reconstructed" or not grouped:
        raise CaseError("No high-level events yet: run event reconstruction first.", 409)
    return [_new_grouped_row(row) for row in _rows_by_id(grouped, ids)]


def _rows_of(kind: str, db: str, info: Dict[str, Any], ids: List[int]) -> List[Dict[str, Any]]:
    return _hle_rows(info, ids) if kind == "hles" else _event_rows(db, info, ids)


def _event_rows(db: str, info: Dict[str, Any], ids: List[int]) -> List[Dict[str, Any]]:
    """Output rows of these event ids, each with _order (output order)."""
    detection = info.get("detection_output")
    if info.get("stage") in ("detected", "reconstructed") and detection:
        return _rows_by_id(detection, ids)
    return _cases._undetected_rows(db, ids, bool(info.get("decode")))


@app.post("/api/timeline")
def timeline_rows(req: TimelineRequest) -> Dict[str, Any]:
    _check(req.db)
    if len(req.ids) > TIMELINE_MAX:
        raise HTTPException(status_code=400, detail=f"At most {TIMELINE_MAX} rows per request.")
    if req.kind not in ("events", "hles"):
        raise HTTPException(status_code=400, detail="kind must be events or hles.")
    try:
        info = _case_info(req.db)
        rows = _rows_of(req.kind, req.db, info, req.ids) if req.ids else []
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    for row in rows:
        row.pop("_order", None)
    return {"stage": info.get("stage"), "rows": rows,
            "fields": pipeline.GROUPED_FIELDS if req.kind == "hles" else pipeline.FIELDS}


class ExportRequest(BaseModel):
    db: str
    scope: str              # current | full
    format: str             # json | csv
    ids: List[int] = []     # current: event_id (hle_id) of the shown rows, in timeline order
    kind: str = "events"    # events | hles


_exports: Dict[str, Dict[str, Any]] = {}     # token -> prepared export (10 minutes)
_exports_lock = threading.Lock()
EXPORT_TTL = 600


def _json_rows(rows_iter):
    """json.dump(rows, indent=4) of a dict "0", "1", ... written row by row
    (OS line ending, as the CLI file)."""
    nl = os.linesep
    k = 0
    for rows in rows_iter:
        out = []
        for row in rows:
            text = json.dumps({str(k): row}, indent=4)[2:-2]     # without the outer { }
            out.append(("{" + nl if k == 0 else "," + nl) + text.replace(chr(10), nl))
            k += 1
        if out:
            yield "".join(out).encode("utf-8")
    yield ("{}" if k == 0 else nl + "}").encode("utf-8")


def _csv_rows(rows_iter, fields=None):
    """pipeline.write_rows_csv written chunk by chunk."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields or pipeline.FIELDS, extrasaction="ignore")
    writer.writeheader()
    for rows in rows_iter:
        for record in rows:
            row = dict(record)
            for field in ("type_candidate", "keys"):
                if not isinstance(row.get(field), str):
                    row[field] = json.dumps(row.get(field) or {}, ensure_ascii=False)
            writer.writerow(row)
        yield buf.getvalue().encode("utf-8")
        buf.seek(0)
        buf.truncate()
    if buf.tell():
        yield buf.getvalue().encode("utf-8")


@app.post("/api/export")
def prepare_export(req: ExportRequest) -> Dict[str, Any]:
    """Step 1 of an export: the rows to write are kept under a token, then the
    browser downloads GET /api/export/{token} (a plain link, so the file streams to
    disk instead of the browser's memory). full = every event of the case: the
    detection output file as it is once detected; current = the given rows."""
    _check(req.db)
    if req.scope not in ("current", "full") or req.format not in ("json", "csv") or req.kind not in ("events", "hles"):
        raise HTTPException(status_code=400, detail="scope must be current or full, format json or csv, kind events or hles.")
    if active_job(req.db):
        raise HTTPException(status_code=409, detail="Wait until the running job of this case has finished.")
    try:
        info = _case_info(req.db)
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    detection = info.get("detection_output") if info.get("stage") in ("detected", "reconstructed") else None
    stem = Path(detection).stem if detection else req.db[len("sigmadft-"):]
    job: Dict[str, Any] = {"db": req.db, "format": req.format, "info": info, "kind": req.kind}
    if req.kind == "hles":
        grouped = info.get("grouped_output") if info.get("stage") == "reconstructed" else None
        if not grouped:
            raise HTTPException(status_code=409, detail="No high-level events yet: run event reconstruction first.")
        stem = Path(grouped).stem
        ready = Path(grouped) if req.format == "json" else Path(grouped).with_suffix(".csv")
        if req.scope == "full" and ready.is_file():
            job.update(path=str(ready), name=ready.name)
        elif req.scope == "full":
            positions = row_positions(grouped) or {}
            job.update(ids=sorted(positions, key=positions.get), name=f"{stem}.{req.format}")
        else:
            job.update(ids=list(req.ids), name=f"{stem}_filtered.{req.format}")
    elif req.scope == "full":
        ready = (Path(detection) if req.format == "json" else Path(detection).with_suffix(".csv")) if detection else None
        if ready and ready.is_file():
            job.update(path=str(ready), name=ready.name)
        else:
            try:
                with structure.read_session(driver(), req.db) as s:
                    ids = s.run("MATCH (e:Event) WHERE e.event_id IS NOT NULL "
                                "RETURN e.event_id AS id ORDER BY e.timestamp, e.event_id").value("id")
            except (DriverError, Neo4jError) as e:
                raise HTTPException(status_code=502, detail=_error_text(e))
            job.update(ids=ids, name=f"{stem}.{req.format}")
    else:
        job.update(ids=list(req.ids), name=f"{stem}_filtered.{req.format}")
    token = secrets.token_urlsafe(16)
    now = time.time()
    with _exports_lock:
        for t in [t for t, j in _exports.items() if now - j["at"] > EXPORT_TTL]:
            del _exports[t]
        job["at"] = now
        _exports[token] = job
    return {"token": token, "name": job["name"], "rows": len(job["ids"]) if "ids" in job else None}


def _keep_export(job: Dict[str, Any]) -> str:
    token = secrets.token_urlsafe(16)
    now = time.time()
    with _exports_lock:
        for t in [t for t, j in _exports.items() if now - j["at"] > EXPORT_TTL]:
            del _exports[t]
        job["at"] = now
        _exports[token] = job
    return token


@app.post("/api/graph-export")
async def prepare_graph_export(request: Request) -> Dict[str, Any]:
    """Step 1 of Export graph (GraphML / GEXF, graphexport.py): the browser sends
    the exported node and relationship indexes of its structure plus the
    analysis columns as one binary body; the file is then written by the server
    while GET /api/export/{token} streams it to disk."""
    body = await request.body()
    try:
        head = graphexport.parse_request(body)
    except (graphexport.ExportError, ValueError, KeyError) as e:
        raise HTTPException(status_code=400, detail=f"Bad export request: {e}")
    db = str(head.get("db", ""))
    _check(db)
    if head.get("format") not in ("graphml", "gexf"):
        raise HTTPException(status_code=400, detail="format must be graphml or gexf.")
    path = structure.cache_path(RESULTS_DIR, db)
    meta = structure.read_meta(path)
    ids = structure.node_ids(RESULTS_DIR, db)
    if not meta or ids is None or meta.get("built_at") != head.get("built_at"):
        raise HTTPException(status_code=409, detail="The case changed since it was loaded: load it again.")
    n, m = meta["nodes"], meta["edges"]
    if any(i >= n for i in head["nodes"]) or any(e >= m for e in head["edges"]):
        raise HTTPException(status_code=400, detail="Node or relationship index out of range.")
    name = f"graph_{db[len('sigmadft-'):]}.{head['format']}"
    token = _keep_export({"kind": "graph", "head": head, "ids": ids, "path": None, "structure": path, "name": name,
                          "format": head["format"]})
    return {"token": token, "name": name, "nodes": len(head["nodes"]), "relationships": len(head["edges"])}


@app.get("/api/export/{token}")
def download_export(token: str) -> Response:
    with _exports_lock:
        job = _exports.get(token)
    if not job:
        raise HTTPException(status_code=404, detail="This export has expired: export again.")
    headers = {"Content-Disposition": f'attachment; filename="{job["name"]}"', "Cache-Control": "no-store"}
    if job.get("kind") == "graph":
        with _exports_lock:
            _exports.pop(token, None)          # once: the arrays can be large
        head = job["head"]
        body = graphexport.stream(head, lambda: structure.read_session(driver(), head["db"]), RESULTS_DIR,
                                  job["ids"], job["structure"])
        media = "application/gexf+xml" if job["format"] == "gexf" else "application/graphml+xml"
        return StreamingResponse(body, headers=headers, media_type=media)
    if "path" in job:
        return FileResponse(job["path"], filename=job["name"],
                            media_type="application/json" if job["format"] == "json" else "text/csv")
    db, info, ids, kind = job["db"], job["info"], job["ids"], job["kind"]

    def chunks():
        # once detected the rows come out in output order whatever the order asked
        source = (info.get("grouped_output") if kind == "hles" else
                  info.get("detection_output") if info.get("stage") in ("detected", "reconstructed") else None)
        order = ids
        if source:
            positions = row_positions(source) or {}
            order = sorted(ids, key=lambda i: positions.get(i, 1 << 40))
        for k in range(0, len(order), EXPORT_CHUNK):
            rows = _rows_of(kind, db, info, order[k:k + EXPORT_CHUNK])
            for row in rows:
                row.pop("_order", None)
            yield rows

    body = (_json_rows(chunks()) if job["format"] == "json" else
            _csv_rows(chunks(), pipeline.GROUPED_FIELDS if kind == "hles" else pipeline.FIELDS))
    return StreamingResponse(body, headers=headers,
                             media_type="application/json" if job["format"] == "json" else "text/csv")


class SearchRequest(BaseModel):
    db: str
    built_at: str
    keywords: List[str]


@app.post("/api/search")
def keyword_search(req: SearchRequest) -> Response:
    """Nodes whose text (full name + every property value, lowercase) contains
    every keyword. 202 {status: building, done, total} while the case's text
    index is built (once per structure, search.py); 200 {status: ready, count,
    indices: base64 of uint32 little-endian node indexes}."""
    _check(req.db)
    keywords = [k.strip() for k in req.keywords if k.strip()]
    if not keywords or len(keywords) > search.MAX_KEYWORDS or any(len(k) > search.MAX_KEYWORD_LEN for k in keywords):
        raise HTTPException(status_code=400, detail=f"Give 1 to {search.MAX_KEYWORDS} keywords of at most "
                                                    f"{search.MAX_KEYWORD_LEN} characters")
    meta = structure.read_meta(structure.cache_path(RESULTS_DIR, req.db))
    if not meta or meta.get("built_at") != req.built_at:
        raise HTTPException(status_code=409, detail="The case changed since it was loaded: load it again.")
    try:
        state = search.index(driver(), req.db, RESULTS_DIR, req.built_at)
    except FileNotFoundError as e:
        raise HTTPException(status_code=409, detail=str(e))
    if "error" in state:
        raise HTTPException(status_code=502, detail=f"Building the search index failed: {state['error']}")
    if "building" in state:
        b = state["building"]
        return JSONResponse({"status": "building", "done": b["done"], "total": b["total"]}, status_code=202)
    hits = search.search(state["index"], keywords)
    if hits.itemsize != 4:
        raise RuntimeError("uint32 array of unexpected size")
    data = hits.tobytes() if array("I", [1]).tobytes()[0] == 1 else _swapped(hits)
    return JSONResponse({"status": "ready", "count": len(hits), "indices": base64.b64encode(data).decode("ascii")})


def _swapped(a):
    b = array(a.typecode, a)
    b.byteswap()
    return b.tobytes()


class NodesRequest(BaseModel):
    db: str
    built_at: str              # structure the indexes belong to (meta.built_at)
    idx: List[int]


CAPTIONS_MAX = 50000


@app.post("/api/captions")
def captions(req: NodesRequest) -> Dict[str, Any]:
    """Only the names of nodes (as the page shows them), by structure index: for
    exports of many nodes, where /api/nodes (all properties) would be too heavy."""
    _check(req.db)
    if len(req.idx) > CAPTIONS_MAX:
        raise HTTPException(status_code=400, detail=f"At most {CAPTIONS_MAX} nodes per request")
    try:
        return {"captions": structure.captions(driver(), req.db, RESULTS_DIR, req.built_at, req.idx)}
    except structure.StaleStructure as e:
        raise HTTPException(status_code=409, detail=str(e))
    except IndexError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jError as e:
        raise HTTPException(status_code=502, detail=_error_text(e))


@app.post("/api/nodes")
def nodes(req: NodesRequest) -> Dict[str, Any]:
    """Labels and properties of nodes, by index in the structure the browser has.
    409 when that structure is no longer the cached one (the case changed)."""
    _check(req.db)
    if len(req.idx) > MAX_NODES_PER_REQUEST:
        raise HTTPException(status_code=400, detail=f"At most {MAX_NODES_PER_REQUEST} nodes per request")
    meta = structure.read_meta(structure.cache_path(RESULTS_DIR, req.db))
    ids = structure.node_ids(RESULTS_DIR, req.db)
    if not meta or ids is None or meta.get("built_at") != req.built_at:
        raise HTTPException(status_code=409, detail="The case changed since it was loaded: load it again.")
    wanted = []
    for i in req.idx:
        if not 0 <= i < len(ids):
            raise HTTPException(status_code=400, detail=f"Node index out of range: {i}")
        wanted.append(ids[i])
    try:
        with structure.read_session(driver(), req.db) as s:
            rows = {r["id"]: r for r in s.run(
                "UNWIND $ids AS id MATCH (n) WHERE id(n) = id "
                "RETURN id(n) AS id, labels(n) AS labels, properties(n) AS props", ids=wanted)}
    except Neo4jError as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    out = []
    for i, nid in zip(req.idx, wanted):
        r = rows.get(nid)
        out.append({"i": i, "labels": sorted(r["labels"]) if r else [],
                    "props": {k: _value(v) for k, v in r["props"].items()} if r else None})
    return {"nodes": out}
