# src/sigmadft/graph/writer.py

"""Write sigmadft.graph records and SigmaDFT high-level events to Neo4j.

All queries run on one database whose name must start with 'sigmadft-'
(checked in __init__). Labels and relation types are inserted into Cypher
text only after validation against config / templates.
"""

import json
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from neo4j import GraphDatabase

from sigmadft.analyses.detection.levels import UNRECOGNIZED   # type of a line no rule matched
from sigmadft.graph import schema as graph_schema
from sigmadft.graph.config import BATCH_SIZE, check_database_name
from sigmadft.graph.extractor import GraphRecord



# (HLE, event) pairs per transaction when writing CONTAINS
CONTAINS_BATCH_SIZE = 10000


def _batches(rows: List[Any], size: int = BATCH_SIZE) -> Iterable[List[Any]]:
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


def _cypher_name(name: str) -> str:
    """A property name quoted for Cypher text (backticks doubled inside)."""
    return "`" + str(name).replace("`", "``") + "`"


def _iso_or_none(value: str):
    """Plaso datetime string if parseable (Cypher datetime()), else None."""
    try:
        datetime.fromisoformat(value)
        return value
    except (TypeError, ValueError):
        return None



def _as_dict(value) -> Dict:
    """type_candidate / keys of an output row: a dict, or "-" for an
    unrecognized line (stored as an empty JSON object)."""
    return value if isinstance(value, dict) else {}


def hle_member_ids(grouped_events: List[Dict], sigmadft_events: Optional[List[Dict]]) -> List[List[int]]:
    """Member event ids of each grouped row (SigmaDFT _grouped output), in order.

    The grouped output lists only first_event_id and last_event_id: the members
    are the rows of the SigmaDFT output (per line, in output order) of the same
    type from the first to the last (an event left out of the reconstruction by
    its level has another type, so it is skipped). Older grouped files still
    carry the whole list (ids), used as it is.
    """
    position: Dict[int, int] = {}
    if sigmadft_events is not None:
        position = {int(row["id"]): i for i, row in enumerate(sigmadft_events)}
    members = []
    for ev in grouped_events:
        if ev.get("ids"):
            members.append([int(i) for i in ev["ids"]])
            continue
        first, last = ev.get("first_event_id"), ev.get("last_event_id")
        if first is None or last is None:
            raise ValueError(f"High-level event {ev.get('id')} has no ids nor first_event_id/last_event_id.")
        if sigmadft_events is None:
            raise ValueError("The grouped output lists only first/last event ids: give the SigmaDFT "
                             "output (per line) to find the member events.")
        if int(first) not in position or int(last) not in position:
            raise ValueError(f"High-level event {ev.get('id')}: event {first} or {last} is not in the SigmaDFT output.")
        start, end = position[int(first)], position[int(last)]
        ids = [int(row["id"]) for row in sigmadft_events[start:end + 1] if row.get("type") == ev.get("type")]
        count = ev.get("count")
        if count is not None and len(ids) != int(count):
            raise ValueError(f"High-level event {ev.get('id')}: found {len(ids)} member events, expected {count} "
                             "(is the grouped output from this SigmaDFT output?)")
        members.append(ids)
    return members


class GraphWriter:
    def __init__(self, uri: str, user: str, password: str, database: str):
        check_database_name(database)
        self.database = database
        self.driver = GraphDatabase.driver(uri, auth=(user, password))
        self.driver.verify_connectivity()
        with self.driver.session(database="system") as session:
            found = session.run("SHOW DATABASES YIELD name WHERE name = $name RETURN name",
                                name=database).single()
        if not found:
            self.driver.close()
            raise ValueError(f"Database '{database}' does not exist in Neo4j (create it first).")

    def close(self):
        self.driver.close()

    def _run(self, query: str, **params):
        with self.driver.session(database=self.database) as session:
            return session.run(query, **params).consume()

    def _rows(self, query: str, rows: List[Any], size: int = BATCH_SIZE, **params) -> None:
        """Run query once per batch of rows (one transaction each), in one session."""
        with self.driver.session(database=self.database) as session:
            for batch in _batches(rows, size):
                session.run(query, rows=batch, **params).consume()

    # ------------------------------------------------------------------
    # Database state
    # ------------------------------------------------------------------
    def count_nodes(self) -> int:
        with self.driver.session(database=self.database) as session:
            return session.run("MATCH (n) RETURN count(n) AS c").single()["c"]

    def reset(self) -> None:
        """Delete every node/relation of THIS database (prefix-checked)."""
        self._run("MATCH (n) CALL (n) { DETACH DELETE n } IN TRANSACTIONS OF 10000 ROWS")

    # ------------------------------------------------------------------
    # Case metadata: one :Case node per database (source file, stage, ...)
    # ------------------------------------------------------------------
    def get_case(self) -> Dict[str, Any]:
        with self.driver.session(database=self.database) as session:
            record = session.run("MATCH (c:Case) RETURN properties(c) AS p LIMIT 1").single()
        return dict(record["p"]) if record else {}

    def set_case(self, props: Dict[str, Any]) -> None:
        """Merge props into the :Case node (a None value removes the property)."""
        self._run("MERGE (c:Case) SET c += $props", props=props)

    def clear_hle(self) -> None:
        """Remove the high-level events (event reconstruction). In batches: one HLE
        may hold hundreds of thousands of CONTAINS relationships, and deleting them
        in one transaction exceeds Neo4j's transaction memory (MemoryPoolOutOfMemoryError,
        sigmadft-kyoushi: 406k events in one HLE)."""
        # outgoing only (CONTAINS, FOLLOWED_BY): each relationship is matched once
        self._run("MATCH (:HighLevelEvent)-[r]->() "
                  f"CALL (r) {{ DELETE r }} IN TRANSACTIONS OF {CONTAINS_BATCH_SIZE} ROWS")
        self._run("MATCH (h:HighLevelEvent) "
                  f"CALL (h) {{ DETACH DELETE h }} IN TRANSACTIONS OF {CONTAINS_BATCH_SIZE} ROWS")

    def clear_detection(self) -> None:
        """Remove SigmaDFT results: :Detected labels, sigmadft_* properties, HLEs
        (in batches, as clear_hle)."""
        self.clear_hle()
        self._run("MATCH (e:Event) WHERE e:Detected OR e.sigmadft_type IS NOT NULL "
                  "CALL (e) { REMOVE e:Detected, e.sigmadft_type, e.sigmadft_category, "
                  "e.sigmadft_description, e.sigmadft_type_candidate } "
                  f"IN TRANSACTIONS OF {CONTAINS_BATCH_SIZE} ROWS")

    def ensure_constraints(self) -> None:
        for label, key in graph_schema.current().node_keys.items():
            name = f"timeline2graphdft_{label.lower()}_{key}"
            self._run(f"CREATE CONSTRAINT {name} IF NOT EXISTS "
                      f"FOR (n:{label}) REQUIRE n.{key} IS UNIQUE")

    # ------------------------------------------------------------------
    # Low-level events and entities
    # ------------------------------------------------------------------
    def write_records(self, records: List[GraphRecord]) -> Dict[str, int]:
        """Write events, entities and their relationships into an EMPTY database
        (callers reset it or create it first). Nodes and relationships are made
        unique here, so CREATE gives the same graph as MERGE without Neo4j
        checking for an existing one (costly on dense nodes, e.g. one LogFile with
        440k FROM_FILE relationships)."""
        stats: Dict[str, int] = defaultdict(int)
        node_keys = graph_schema.current().node_keys

        # Event nodes, grouped by label combination. Each row is sent as a LIST of
        # values in a fixed property order, not as a map: Neo4j handles map
        # parameters much more slowly (wheeler: ±35% less time). A property that a
        # row lacks is null, and SET of null stores nothing, as `SET e = map` did.
        by_labels: Dict[tuple, List] = defaultdict(list)
        for rec in records:
            by_labels[tuple(rec.labels)].append(rec)
        for labels, recs in by_labels.items():
            names = sorted({name for rec in recs for name in rec.props})
            sets = ", ".join(f"e.{_cypher_name(name)} = row[{i}]" for i, name in enumerate(names))
            ts = len(names)
            rows = [[rec.props.get(name) for name in names] + [_iso_or_none(rec.props.get("datetime"))]
                    for rec in recs]
            self._rows(
                f"UNWIND $rows AS row CREATE (e:{':'.join(labels)}) SET {sets}, "
                f"e.timestamp = CASE WHEN row[{ts}] IS NULL THEN null ELSE datetime(row[{ts}]) END",
                rows)
            stats[":".join(labels)] += len(rows)

        # Entity nodes
        entities: Dict[str, set] = defaultdict(set)
        for rec in records:
            for start, _, end in rec.relations:
                for label, value in (start, end):
                    if label != "Event":          # an entity end
                        entities[label].add(value)
        for label, values in entities.items():
            key = node_keys[label]
            # values are unique (a set) and the database is empty: CREATE
            self._rows(f"UNWIND $rows AS v CREATE (:{label} {{{key}: v}})", sorted(values, key=str))
            stats[label] = len(values)

        # Relations, grouped by (start label, type, end label). A repeated relation
        # is written once (as MERGE did), so CREATE never makes a duplicate.
        by_rel: Dict[tuple, Dict[tuple, None]] = defaultdict(dict)
        for rec in records:
            for (sl, sv), rel_type, (el, ev) in rec.relations:
                by_rel[(sl, rel_type, el)][(sv, ev)] = None
        for (sl, rel_type, el), pairs in by_rel.items():
            self._rows(
                f"UNWIND $rows AS r MATCH (a:{sl} {{{node_keys[sl]}: r.s}}) "
                f"MATCH (b:{el} {{{node_keys[el]}: r.e}}) CREATE (a)-[:{rel_type}]->(b)",
                [{"s": sv, "e": ev} for sv, ev in pairs])
            stats[f"[:{rel_type}]"] += len(pairs)

        # Temporal order of all events
        ordered = sorted(records, key=lambda r: (r.props.get("datetime") or "", r.event_id))
        pairs = [{"s": a.event_id, "e": b.event_id} for a, b in zip(ordered, ordered[1:])]
        self._rows("UNWIND $rows AS r MATCH (a:Event {event_id: r.s}) "
                   "MATCH (b:Event {event_id: r.e}) CREATE (a)-[:NEXT]->(b)", pairs)
        stats["[:NEXT]"] = len(pairs)
        return dict(stats)

    # ------------------------------------------------------------------
    # SigmaDFT results
    # ------------------------------------------------------------------
    def annotate_events(self, sigmadft_events: List[Dict]) -> int:
        """Copy the per-line SigmaDFT result onto Event nodes. Lines matched by a
        rule also get :Detected; "unrecognized" lines (no rule matched) only get
        sigmadft_type. Returns the number of detected lines."""
        rows = [{
            "id": int(ev["id"]),
            "detected": ev.get("type") != UNRECOGNIZED,
            "type": ev.get("type"),
            "category": ev.get("category"),
            "description": ev.get("description"),
            "type_candidate": json.dumps(_as_dict(ev.get("type_candidate")), ensure_ascii=False),
        } for ev in sigmadft_events]
        self._rows(
            "UNWIND $rows AS r MATCH (e:Event {event_id: r.id}) "
            "FOREACH (_ IN CASE WHEN r.detected THEN [1] ELSE [] END | SET e:Detected) "
            "SET e.sigmadft_type = r.type, e.sigmadft_category = r.category, "
            "e.sigmadft_description = r.description, e.sigmadft_type_candidate = r.type_candidate",
            rows)
        return sum(1 for r in rows if r["detected"])

    def import_hle(self, grouped_events: List[Dict], member_ids: List[List[int]]) -> Dict[str, int]:
        """High-level events from SigmaDFT grouped output (option a: as-is).
        member_ids: the member event ids of each one (hle_member_ids), written as
        CONTAINS only; the node keeps first_event_id / last_event_id, not the list."""
        rows = []
        for seq, (ev, ids) in enumerate(zip(grouped_events, member_ids)):
            keys = _as_dict(ev.get("keys"))
            props = {
                "hle_id": int(ev["id"]),
                "seq": seq,
                "type": ev.get("type"),
                "category": ev.get("category"),
                "description": ev.get("description"),
                "count": ev.get("count", len(ids)),
                "first_event_id": ids[0] if ids else None,
                "last_event_id": ids[-1] if ids else None,
                "date_time_min": ev.get("date_time_min"),
                "date_time_max": ev.get("date_time_max"),
                "evidence_message": ev.get("evidence_message"),
                "plugin": ev.get("plugin"),
                "files": ev.get("files"),
                "keys": json.dumps(keys, ensure_ascii=False),
                "type_candidate": json.dumps(_as_dict(ev.get("type_candidate")), ensure_ascii=False),
            }
            # Flattened keys for querying, e.g. h.key_Source_IP
            for name, value in keys.items():
                if isinstance(value, (str, int, float, bool)) and value != "":
                    props[f"key_{name}"] = value
            rows.append({
                "props": props,
                "ids": ids,
                "ts_min": _iso_or_none(props["date_time_min"]),
                "ts_max": _iso_or_none(props["date_time_max"]),
            })

        self._rows(
            "UNWIND $rows AS row CREATE (h:HighLevelEvent) SET h = row.props, "
            "h.timestamp_min = CASE WHEN row.ts_min IS NULL THEN null ELSE datetime(row.ts_min) END, "
            "h.timestamp_max = CASE WHEN row.ts_max IS NULL THEN null ELSE datetime(row.ts_max) END",
            [{k: v for k, v in row.items() if k != "ids"} for row in rows])
        # One (HLE, event) pair per row, so a batch has a fixed size even when
        # one HLE holds hundreds of thousands of events (a batch of whole HLEs
        # can exceed Neo4j's transaction memory, e.g. ait-v2-wheeler)
        # The HLE nodes were just created, so their relationships are new: CREATE
        # (a member id listed twice is written once, as MERGE did)
        contains_pairs = [{"h": row["props"]["hle_id"], "e": event_id}
                          for row in rows for event_id in dict.fromkeys(row["ids"])]
        self._rows(
            "UNWIND $rows AS r MATCH (h:HighLevelEvent {hle_id: r.h}) "
            "MATCH (e:Event {event_id: r.e}) CREATE (h)-[:CONTAINS]->(e)",
            contains_pairs, CONTAINS_BATCH_SIZE)
        pairs = [{"s": a["props"]["hle_id"], "e": b["props"]["hle_id"]} for a, b in zip(rows, rows[1:])]
        self._rows(
            "UNWIND $rows AS r MATCH (a:HighLevelEvent {hle_id: r.s}) "
            "MATCH (b:HighLevelEvent {hle_id: r.e}) CREATE (a)-[:FOLLOWED_BY]->(b)",
            pairs)
        multi_actor = self.set_actors()

        with self.driver.session(database=self.database) as session:
            contains = session.run("MATCH (:HighLevelEvent)-[r:CONTAINS]->() RETURN count(r) AS c").single()["c"]
        return {"HighLevelEvent": len(rows), "  with >1 actor": multi_actor,
                "[:CONTAINS]": contains, "[:FOLLOWED_BY]": len(pairs)}

    def set_actors(self) -> int:
        """Store the actors of each HLE as properties (no HLE -> entity relation).

        One HLE node may have several actors. Actor = entity that performs a
        member event, as the graph schema says (actor_relations: IPAddress via
        REQUEST / CONNECT, User via PERFORMED; targets such as RUN_AS or
        RELATED_TO users are not actors).
        Properties: actor_<kind>s per actor kind of the schema (actor_ips,
        actor_users; sorted lists), actor_count, and
        actor_details (JSON string: per actor event_count, first_seen, last_seen;
        the events themselves are reached through CONTAINS).
        Returns the number of HLEs with more than one actor.
        """
        schema = graph_schema.current()
        kinds = schema.actor_kinds                      # label -> kind (ip, user)
        keys = schema.entity_keys
        actors: Dict[int, Dict[tuple, Dict]] = defaultdict(dict)
        query = ""
        if kinds:
            rel_types = sorted({t for types in schema.actor_relations.values() for t in types})
            where = " OR ".join(
                f"(a:{label} AND type(r) IN {list(schema.actor_relations[label])!r})"
                for label in kinds)
            kind_of = " ".join(f"WHEN a:{label} THEN '{kind}'" for label, kind in kinds.items())
            value_of = " ".join(f"WHEN a:{label} THEN a.{keys[label]}" for label in kinds)
            query = (f"MATCH (h:HighLevelEvent)-[:CONTAINS]->(e:Event)<-[r:{'|'.join(rel_types)}]-(a) "
                     f"WHERE {where} "
                     f"RETURN h.hle_id AS hle, CASE {kind_of} END AS kind, "
                     f"       CASE {value_of} END AS value, e.event_id AS id, e.datetime AS dt")
        with self.driver.session(database=self.database) as session:
            result = session.run(query) if query else []
            for r in result:
                entry = actors[r["hle"]].setdefault(
                    (r["kind"], r["value"]),
                    {"kind": r["kind"], "value": r["value"], "event_ids": set(), "datetimes": []})
                entry["event_ids"].add(r["id"])
                entry["datetimes"].append(r["dt"])

        with self.driver.session(database=self.database) as session:
            hle_ids = [r["h"] for r in session.run("MATCH (h:HighLevelEvent) RETURN h.hle_id AS h")]
        rows = []
        for hle_id in hle_ids:
            details = []
            for (kind, value), entry in sorted(actors.get(hle_id, {}).items()):
                datetimes = sorted(d for d in entry["datetimes"] if d)
                details.append({
                    "kind": kind, "value": value,
                    "event_count": len(entry["event_ids"]),
                    "first_seen": datetimes[0] if datetimes else None,
                    "last_seen": datetimes[-1] if datetimes else None,
                })
            row = {"hle": hle_id, "details": json.dumps(details, ensure_ascii=False),
                   "count": len(details)}
            for n, kind in enumerate(kinds.values()):
                row[f"a{n}"] = [d["value"] for d in details if d["kind"] == kind]
            rows.append(row)
        props = "".join(f"h.actor_{kind}s = r.a{n}, " for n, kind in enumerate(kinds.values()))
        self._rows(
            "UNWIND $rows AS r MATCH (h:HighLevelEvent {hle_id: r.hle}) "
            f"SET {props}h.actor_count = r.count, h.actor_details = r.details",
            rows)
        return sum(1 for r in rows if r["count"] > 1)
