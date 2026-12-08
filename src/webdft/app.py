# src/webdft/app.py

"""webdft backend.

Browsing opens every Neo4j session with READ access, and only databases named
'sigmadft-*' are reachable (timeline2graphdft.config.check_database_name). The
only write is New case (upload + import, from this machine only), done by the
case pipeline of graph2web (graph2web.cases: same code, same job registry when
webdft runs inside graph2web). Detection, reconstruction and delete stay in
graph2web for now.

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

from timeline2graphdft import config
import base64

from graph2web.cases import Cases, CaseError, get_job
from webdft import search, structure

STATIC_DIR = Path(__file__).parent / "static"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = PROJECT_ROOT / "results"
MAX_NODES_PER_REQUEST = 5000

_driver = None
# Neo4j connection: starts from timeline2graphdft.config (env vars), can be changed from
# Settings > Database; a change lasts until the server restarts (never written).
_conn = {"uri": config.NEO4J_URI, "user": config.NEO4J_USER, "password": config.NEO4J_PASSWORD}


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


# Mounted in graph2web (Full graph), graph2web owns the connection: it replaces
# driver, connection (current settings) and apply_connection, so a change made
# in either app applies to both.
connection: Callable[[], Dict[str, str]] = lambda: dict(_conn)
apply_connection: Callable[[Dict[str, str], Any], None] = _apply_local


@asynccontextmanager
async def lifespan(_app):
    yield
    if _driver is not None:
        _driver.close()


app = FastAPI(title="SigmaDFT (webdft)", docs_url="/api/docs", openapi_url="/api/openapi.json",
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


@app.get("/api/connection")
def get_connection() -> Dict[str, Any]:
    """Current connection, without the password."""
    c = connection()
    return {"uri": c["uri"], "user": c["user"], "has_password": bool(c["password"]),
            "database_prefix": config.DATABASE_PREFIX}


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
    dataset/uploads/<name>.csv, database sigmadft-<name> created, import job
    started (graph only; analysis runs in graph2web). Returns {db, job}."""
    _local_only(request)
    try:
        job = await _cases.upload(name, decode, request.stream(), overwrite)
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except (DriverError, Neo4jError) as e:
        raise HTTPException(status_code=503, detail=f"Neo4j: {_error_text(e)}")
    return {"db": job.db, "job": job.to_dict()}


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str) -> Dict[str, Any]:
    try:
        return get_job(job_id).to_dict()
    except CaseError as e:
        raise HTTPException(status_code=e.status, detail=str(e))


@app.post("/api/connection")
def set_connection(req: ConnectionRequest, request: Request) -> Dict[str, Any]:
    """Apply new settings after a successful test; the old driver is closed."""
    _local_only(request)
    conn = _candidate(req)
    drv, dbs = _try_connection(conn)
    apply_connection(conn, drv)
    return {"ok": True, "databases": dbs}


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
        path, cached = structure.get_times(driver(), db, RESULTS_DIR)
    except FileNotFoundError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Neo4jError as e:
        raise HTTPException(status_code=502, detail=_error_text(e))
    return FileResponse(path, media_type="application/octet-stream",
                        headers={"X-Times-Cached": "1" if cached else "0", "Cache-Control": "no-store"})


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
