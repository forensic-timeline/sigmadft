# src/sigmadft/analyses/__main__.py

"""Command line for the analysis plugins (same runs as the web app):

    python -m sigmadft.analyses list
    python -m sigmadft.analyses status <case>
    python -m sigmadft.analyses run <analysis> <case> [--param name=value ...]

<case> is the case name without the "sigmadft-" prefix (database sigmadft-<case>).
Needs the Neo4j driver (neo4j) and the connection of db.json, the
TIMELINE2GRAPHDFT_NEO4J_* environment variables, or --uri/--user/--password.
"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
