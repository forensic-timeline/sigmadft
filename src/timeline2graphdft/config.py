# src/timeline2graphdft/config.py

"""Neo4j connection settings and graph constants for timeline2graphdft.

Connection values can be overridden with environment variables
(TIMELINE2GRAPHDFT_NEO4J_URI, TIMELINE2GRAPHDFT_NEO4J_USER, TIMELINE2GRAPHDFT_NEO4J_PASSWORD) or CLI
options. The defaults are the user's local Neo4j instance.
"""

import os
from pathlib import Path

# 127.0.0.1, not localhost: on Windows localhost resolves to ::1 first, and a Neo4j
# that listens on IPv4 only refuses it after ~2 s for every new connection.
NEO4J_URI = os.environ.get("TIMELINE2GRAPHDFT_NEO4J_URI", "bolt://127.0.0.1:7687")
NEO4J_USER = os.environ.get("TIMELINE2GRAPHDFT_NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.environ.get("TIMELINE2GRAPHDFT_NEO4J_PASSWORD", "adminkami")

# Only databases with this prefix may be read or written by timeline2graphdft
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
# transaction memory for timeline2graphdft rows and needs 10x fewer transactions.
BATCH_SIZE = 10000


def check_database_name(name: str) -> None:
    """Refuse any database outside this project (prefix 'sigmadft-')."""
    if not name.startswith(DATABASE_PREFIX) or len(name) <= len(DATABASE_PREFIX):
        raise ValueError(
            f"Database '{name}' is not allowed: timeline2graphdft only uses databases "
            f"named '{DATABASE_PREFIX}<dataset>'."
        )
