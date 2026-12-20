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

TEMPLATES_DIR = Path(__file__).parent / "templates"

# Entity node label -> unique key property (MERGE key + uniqueness constraint)
ENTITY_KEYS = {
    "IPAddress": "ip",
    "User": "username",
    "Page": "path",
}
# UserAgent, Service and LogFile are not nodes (decision 2026-12-08): the values
# stay as Event properties (user_agent, service, log_file / display_name).

# Event sub-labels allowed in templates (every event also gets :Event)
EVENT_LABELS = {"HTTPRequest", "AuthEvent", "SystemEvent"}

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
