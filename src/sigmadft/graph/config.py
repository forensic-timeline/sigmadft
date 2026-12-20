# src/sigmadft/graph/config.py

"""Neo4j connection settings and graph constants for sigmadft.graph.

Connection values, highest priority first:
1. environment variables TIMELINE2GRAPHDFT_NEO4J_URI, _USER, _PASSWORD
   (and the CLI options --uri/--user/--password);
2. the local file db.json at the project root, written by the web app
   (Settings > Database > Save and reconnect); it is ignored by git;
3. defaults: bolt://127.0.0.1:7687, user neo4j, no password.

There is no default password: a new install asks for the connection in the web
app (or needs the environment variables / CLI options).
"""

import json
import os
from pathlib import Path
from typing import Dict

PROJECT_ROOT = Path(__file__).resolve().parents[3]   # src/sigmadft/graph/config.py -> project root
CONNECTION_FILE = PROJECT_ROOT / "db.json"

# 127.0.0.1, not localhost: on Windows localhost resolves to ::1 first, and a Neo4j
# that listens on IPv4 only refuses it after ~2 s for every new connection.
DEFAULT_CONNECTION = {"uri": "bolt://127.0.0.1:7687", "user": "neo4j", "password": ""}
_ENV = {"uri": "TIMELINE2GRAPHDFT_NEO4J_URI", "user": "TIMELINE2GRAPHDFT_NEO4J_USER",
        "password": "TIMELINE2GRAPHDFT_NEO4J_PASSWORD"}


def _read_file() -> Dict[str, str]:
    try:
        data = json.loads(CONNECTION_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: str(data[k]) for k in _ENV if isinstance(data.get(k), str)}


def env_overrides() -> list:
    """Connection keys set by environment variables (they win over the file)."""
    return [k for k, var in _ENV.items() if os.environ.get(var) is not None]


def load_connection() -> Dict[str, str]:
    """Current connection settings: environment, then db.json, then defaults."""
    conn = dict(DEFAULT_CONNECTION)
    conn.update(_read_file())
    for k, var in _ENV.items():
        if os.environ.get(var) is not None:
            conn[k] = os.environ[var]
    return conn


def save_connection(conn: Dict[str, str]) -> None:
    """Write uri/user/password to db.json (plain text, readable by the owner only where supported)."""
    tmp = CONNECTION_FILE.with_suffix(".json.part")
    tmp.write_text(json.dumps({k: conn[k] for k in _ENV}, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, CONNECTION_FILE)


_conn = load_connection()
NEO4J_URI = _conn["uri"]
NEO4J_USER = _conn["user"]
NEO4J_PASSWORD = _conn["password"]

# Only databases with this prefix may be read or written by sigmadft.graph
DATABASE_PREFIX = "sigmadft-"

# Graph rules (YAML templates, one per kind of log: rows -> nodes and relationships).
# Kept in rules-graph/ at the project root, found in this order:
#   1. the CLI option --templates
#   2. environment variable SIGMADFT_GRAPH_RULES
#   3. rules-graph/ in the current folder
#   4. rules-graph/ in the project root
GRAPH_RULES_FOLDER = "rules-graph"
GRAPH_RULES_ENV = "SIGMADFT_GRAPH_RULES"


_templates_override = None


def set_templates_dir(path) -> None:
    """Use this folder of graph rules (the CLI option --templates; None = back to
    the search order). The graph schema (rules-graph/_schema.yaml) follows it."""
    global _templates_override
    _templates_override = Path(path).resolve() if path else None


def templates_dir() -> Path:
    """The folder of the graph rules (see the search order above). When none
    exists, the project root one, so that messages name the expected place."""
    if _templates_override:
        return _templates_override
    env = os.environ.get(GRAPH_RULES_ENV)
    if env:
        return Path(env).resolve()
    for candidate in (Path.cwd() / GRAPH_RULES_FOLDER, PROJECT_ROOT / GRAPH_RULES_FOLDER):
        if candidate.is_dir():
            return candidate.resolve()
    return PROJECT_ROOT / GRAPH_RULES_FOLDER

# Labels and relationships of the graph: rules-graph/_schema.yaml (graph/schema.py)

# Rows per write transaction (UNWIND). 10,000 is well inside Neo4j's
# transaction memory for sigmadft.graph rows and needs 10x fewer transactions.
BATCH_SIZE = 10000


def check_database_name(name: str) -> None:
    """Refuse any database outside this project (prefix 'sigmadft-')."""
    if not name.startswith(DATABASE_PREFIX) or len(name) <= len(DATABASE_PREFIX):
        raise ValueError(
            f"Database '{name}' is not allowed: sigmadft.graph only uses databases "
            f"named '{DATABASE_PREFIX}<dataset>'."
        )
