# src/sigmadft/web/structure.py

"""Compact structure of a whole case graph, for an overview of every node.

/api/graph sends every property of every node (ait-v2-wheeler: 875k nodes,
2.65M relationships, ±1.1 GB of JSON). The overview needs only the shape: per
node its main label and a few flags, per relationship its two ends and type.
That is sent as one little-endian binary (wheeler: ±26 MB), built from Neo4j
once and cached on disk until the case changes.

Binary layout (version 1):
    0   4 bytes   magic b"SDGS"
    4   uint32    format version (1)
    8   uint32    L = length of the metadata JSON in bytes (padded with spaces
                  so that the arrays below start on a 4-byte boundary)
    12  L bytes   metadata JSON (UTF-8): database, nodes (n), edges (m),
                  labels (label names; node_label indexes this list),
                  rel_types (edge_type indexes this list), label_counts,
                  rel_counts, flags (bit meaning), stamp, built_at, build_seconds
    then          uint8  node_label[n]
                  uint8  node_flags[n]   bit 0 :Detected, bit 1 anomaly,
                                         bit 2 unrecognized (sigmadft type)
                  zero padding to a multiple of 4
                  uint32 edge_source[m]  node index (position in the node arrays)
                  uint32 edge_target[m]
                  uint8  edge_type[m]

Node order = the order of the Neo4j node query; the Neo4j internal id of each
node index is kept next to the cache (<file>.ids, int64[n]) so that a later
drill-down can load the selected nodes, but it is not sent to the browser.
Main label = the first label of the graph schema's label_order the node has (as primaryLabel in app.js);
anomaly = same rule as isAnomaly in app.js / pipeline.event_level.

Cache: one file per database in results/.graph-structure/, valid while the
case stamp is unchanged (:Case imported_at, detected_at, reconstructed_at, plus
the node and relationship counts, which also covers databases without :Case).
"""

import json
import os
import struct
import threading
import time
from array import array
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from neo4j import NotificationDisabledClassification, READ_ACCESS

from sigmadft.pipeline import RULE_LEVELS, UNRECOGNIZED, event_level

MAGIC = b"SDGS"
VERSION = 1
# Main label order and node names come from the graph schema
# (rules-graph/_schema.yaml, sigmadft.graph.schema), as in static/app.js
from sigmadft.graph import schema as graph_schema  # noqa: E402

# Fallback order of name properties (nodes of labels the schema does not name)
CAPTION_FALLBACK = ("ip", "username", "path", "value", "name")
FLAG_DETECTED, FLAG_ANOMALY, FLAG_UNRECOGNIZED = 1, 2, 4
_NOT_ANOMALY = ("informational",)

_locks: Dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _lock(db: str) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(db, threading.Lock())


def cache_dir(results_dir: Path) -> Path:
    return results_dir / ".graph-structure"


def cache_path(results_dir: Path, db: str) -> Path:
    return cache_dir(results_dir) / f"{db}.bin"


def remove_cache(results_dir: Path, db: str) -> None:
    from sigmadft.web import search   # the search index belongs to the structure too
    search.remove_files(results_dir, db)
    for path in (cache_path(results_dir, db), Path(str(cache_path(results_dir, db)) + ".ids"),
                 times_path(results_dir, db), attrs_path(results_dir, db)):
        try:
            path.unlink()
        except OSError:          # missing, or still open in another process
            pass


def _session(driver, db: str):
    # id() is deprecated in Cypher 25 but still the cheapest node key to send
    # (an int instead of an elementId string): silence that notification only
    return driver.session(database=db, default_access_mode=READ_ACCESS,
                          notifications_disabled_classifications=[
                              NotificationDisabledClassification.DEPRECATION])


read_session = _session   # public name, used by sigmadft.web.app for id() lookups


_ids_cache: Dict[str, Tuple[float, int, array]] = {}


def node_ids(results_dir: Path, db: str) -> Optional[array]:
    """Neo4j internal id of each node index of the cached structure of `db`
    (None if there is no cache yet). Kept in memory per file mtime + size."""
    path = Path(str(cache_path(results_dir, db)) + ".ids")
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    hit = _ids_cache.get(db)
    if hit and hit[0] == st.st_mtime and hit[1] == st.st_size:
        return hit[2]
    ids = array("q")
    with open(path, "rb") as f:
        ids.frombytes(f.read())
    if array("q", [1]).tobytes()[0] != 1:
        ids.byteswap()
    _ids_cache[db] = (st.st_mtime, st.st_size, ids)
    return ids


class StaleStructure(Exception):
    """The structure the node indexes belong to is no longer the cached one."""


def caption(labels, p) -> str:
    """The node name the page shows (fullCaption in static/app.js)."""
    def text(v):
        return "" if v is None else str(v)
    if "HighLevelEvent" in labels:
        return f"HLE {text(p.get('hle_id'))}: {text(p.get('type'))}"
    if p.get("has_event_id"):
        return f"LLE {text(p.get('event_id'))}: {p.get('sigmadft_type') or p.get('pattern') or p.get('log_type') or ''}"
    key = graph_schema.current().caption_keys.get(_main_label(labels))
    if key and p.get(f"key_{key}") is not None:
        return text(p[f"key_{key}"])
    for k in CAPTION_FALLBACK + ("first",):
        if p.get(k) is not None:
            return text(p[k])
    return ""


def captions(driver, db: str, results_dir: Path, built_at: str, indexes) -> list:
    """Names of nodes by index of the cached structure with this built_at
    (StaleStructure if the cache changed, IndexError for a wrong index)."""
    meta = read_meta(cache_path(results_dir, db))
    ids = node_ids(results_dir, db)
    if not meta or ids is None or meta.get("built_at") != built_at:
        raise StaleStructure("The case changed since it was loaded: load it again.")
    wanted = []
    for i in indexes:
        if not 0 <= i < len(ids):
            raise IndexError(f"Node index out of range: {i}")
        wanted.append(ids[i])
    keys = sorted(set(graph_schema.current().caption_keys.values()))
    with _session(driver, db) as s:
        rows = {r["id"]: r for r in s.run(
            "UNWIND $ids AS id MATCH (n) WHERE id(n) = id "
            "RETURN id(n) AS id, labels(n) AS labels, n.hle_id AS hle_id, n.type AS type, "
            "n.event_id IS NOT NULL AS has_event_id, n.event_id AS event_id, n.sigmadft_type AS sigmadft_type, "
            "n.pattern AS pattern, n.log_type AS log_type, n.ip AS ip, n.username AS username, n.path AS path, "
            "n.value AS value, n.name AS name, n[head(keys(n))] AS first, "
            "[k IN $keys | n[k]] AS key_values", ids=wanted, keys=keys)}

    def props(r):
        p = dict(r)
        p.update({f"key_{k}": v for k, v in zip(keys, r["key_values"])})
        return p
    return [caption(rows[nid]["labels"], props(rows[nid])) if nid in rows else "(not found)" for nid in wanted]


def case_stamp(session) -> Dict[str, Any]:
    case = session.run("MATCH (c:Case) RETURN properties(c) AS p LIMIT 1").single()
    props = dict(case["p"]) if case else {}
    nodes = session.run("MATCH (n) WHERE NOT n:Case RETURN count(n) AS c").single()["c"]
    rels = session.run("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"]
    stamp = {"imported_at": props.get("imported_at"), "detected_at": props.get("detected_at"),
             "reconstructed_at": props.get("reconstructed_at"), "nodes": nodes, "relationships": rels}
    # the main label of each node follows the schema's label order: a changed order
    # builds the structure again (the shipped order keeps the stamp of older caches)
    order = graph_schema.current().label_order
    if order != graph_schema.Schema(graph_schema.DEFAULT).label_order:
        stamp["label_order"] = order
    return stamp


def _main_label(labels) -> str:
    for label in graph_schema.current().label_order:
        if label in labels:
            return label
    return sorted(labels)[0] if labels else "Node"


def _flags(labels, sig_type, sig_cand, hle_type, hle_cand, level_cache: Dict) -> int:
    flags = FLAG_DETECTED if "Detected" in labels else 0
    if "Event" in labels:
        typ, cand = sig_type, sig_cand
    elif "HighLevelEvent" in labels:
        typ, cand = hle_type, hle_cand
    else:
        return flags
    if typ == UNRECOGNIZED:
        flags |= FLAG_UNRECOGNIZED
    if not typ or typ in ("-", UNRECOGNIZED):
        return flags
    key = (typ, cand)
    anomaly = level_cache.get(key)
    if anomaly is None:
        parsed = cand
        if isinstance(parsed, str):
            try:
                parsed = json.loads(parsed)
            except ValueError:
                parsed = None
        level = event_level({"type": typ, "type_candidate": parsed})
        anomaly = level not in _NOT_ANOMALY and level != UNRECOGNIZED
        level_cache[key] = anomaly
    return flags | (FLAG_ANOMALY if anomaly else 0)


def build(driver, db: str, stamp: Dict[str, Any], log=None) -> Tuple[bytes, array]:
    """Read the structure of `db` from Neo4j: (binary, node internal ids).

    Few, large records instead of one per node or relationship: the driver
    spends most time per record (wheeler relationships: 56 s as 2.65M rows,
    8 s as one list per type). Node ids come grouped per label combination,
    the flags per distinct (type, rule candidates, :Detected), which are few."""
    started = time.time()
    labels: list = []
    label_index: Dict[str, int] = {}
    node_label = bytearray()
    node_ids = array("q")
    label_counts: Dict[str, int] = {}
    with _session(driver, db) as s:
        for labs, ids in s.run("MATCH (n) WHERE NOT n:Case RETURN labels(n), collect(id(n))"):
            main = _main_label(labs)
            li = label_index.get(main)
            if li is None:
                li = label_index[main] = len(labels)
                labels.append(main)
            node_ids.extend(ids)
            node_label.extend(bytes([li]) * len(ids))
            label_counts[main] = label_counts.get(main, 0) + len(ids)
        index_of = {nid: i for i, nid in enumerate(node_ids)}
        node_flags = bytearray(len(node_ids))
        level_cache: Dict = {}
        for query in (
                "MATCH (n:Event) RETURN labels(n) AS l, n.sigmadft_type AS st, "
                "n.sigmadft_type_candidate AS sc, null AS ht, null AS hc, collect(id(n)) AS ids",
                "MATCH (n:HighLevelEvent) WHERE NOT n:Event RETURN labels(n) AS l, null AS st, "
                "null AS sc, n.type AS ht, n.type_candidate AS hc, collect(id(n)) AS ids",
                "MATCH (n:Detected) WHERE NOT n:Event AND NOT n:HighLevelEvent RETURN labels(n) AS l, "
                "null AS st, null AS sc, null AS ht, null AS hc, collect(id(n)) AS ids"):
            for labs, sig_type, sig_cand, hle_type, hle_cand, ids in s.run(query):
                flags = _flags(labs, sig_type, sig_cand, hle_type, hle_cand, level_cache)
                if flags:
                    for nid in ids:
                        node_flags[index_of[nid]] = flags
        if log:
            log(f"nodes {len(node_ids)} in {time.time() - started:.1f} s")
        t_rel = time.time()
        rel_types: list = []
        src, dst = array("I"), array("I")
        edge_type = bytearray()
        rel_counts: Dict[str, int] = {}
        types = [r[0] for r in s.run("MATCH ()-[r]->() RETURN DISTINCT type(r) ORDER BY type(r)")]
        for typ in types:
            record = s.run(f"MATCH (a)-[:{_quote(typ)}]->(b) WHERE NOT a:Case AND NOT b:Case "
                           "RETURN collect(id(a)), collect(id(b))").single()
            starts, ends = record[0], record[1]
            if not starts:
                continue
            ti = len(rel_types)
            rel_types.append(typ)
            src.extend(index_of[a] for a in starts)
            dst.extend(index_of[b] for b in ends)
            edge_type.extend(bytes([ti]) * len(starts))
            rel_counts[typ] = len(starts)
        if log:
            log(f"relationships {len(src)} in {time.time() - t_rel:.1f} s")
    if len(labels) > 255 or len(rel_types) > 255:
        raise ValueError("More than 255 node labels or relationship types")
    meta = {
        "version": VERSION, "database": db, "nodes": len(node_ids), "edges": len(src),
        "labels": labels, "rel_types": rel_types,
        "label_counts": label_counts, "rel_counts": rel_counts,
        "flags": {"detected": FLAG_DETECTED, "anomaly": FLAG_ANOMALY, "unrecognized": FLAG_UNRECOGNIZED},
        "stamp": stamp,
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "build_seconds": round(time.time() - started, 1),
    }
    return _pack(meta, node_label, node_flags, src, dst, edge_type), node_ids


def _quote(name: str) -> str:
    return "`" + name.replace("`", "``") + "`"


def _pack(meta, node_label, node_flags, src, dst, edge_type) -> bytes:
    meta_bytes = json.dumps(meta, ensure_ascii=False).encode("utf-8")
    meta_bytes += b" " * (-(12 + len(meta_bytes)) % 4)
    for arr in (src, dst):
        if arr.itemsize != 4:
            raise RuntimeError("uint32 array of unexpected size")
    little = array("I", [1]).tobytes()[0] == 1
    if not little:
        src.byteswap()
        dst.byteswap()
    n = len(node_label)
    parts = [MAGIC, struct.pack("<II", VERSION, len(meta_bytes)), meta_bytes,
             bytes(node_label), bytes(node_flags), b"\0" * (-(2 * n) % 4),
             src.tobytes(), dst.tobytes(), bytes(edge_type)]
    return b"".join(parts)


def read_meta(path: Path) -> Optional[Dict[str, Any]]:
    """Metadata of a cache file (None if missing or unreadable)."""
    try:
        with open(path, "rb") as f:
            head = f.read(12)
            if len(head) < 12 or head[:4] != MAGIC:
                return None
            version, length = struct.unpack("<II", head[4:])
            if version != VERSION:
                return None
            return json.loads(f.read(length).decode("utf-8"))
    except (OSError, ValueError):
        return None


# ----------------------------------------------------------------------
# Times per node (time filter, histogram), a separate cache file
#
# Layout: b"SDGT", uint32 version (1), uint32 L, L bytes metadata JSON
# ({"built_at": <structure built_at>, "events": k, "hles": h}) padded with
# spaces to a multiple of 8, then float64 t_min[n], float64 t_max[n]: seconds
# since 1970 UTC, NaN = no time. Event: t_min = t_max = timestamp; HLE:
# timestamp_min / timestamp_max; other nodes NaN.
# ----------------------------------------------------------------------

TIMES_MAGIC = b"SDGT"
TIMES_VERSION = 3   # 2: + uint32 seq[n] (Event event_id, HLE hle_id, 0 = none)
                    # 3: + uint32 pos[n] (1-based row of the event in the SigmaDFT detection output, 0 = none)


def times_path(results_dir: Path, db: str) -> Path:
    return cache_dir(results_dir) / f"{db}.times"


def _times_meta(path: Path) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "rb") as f:
            head = f.read(12)
            if len(head) < 12 or head[:4] != TIMES_MAGIC:
                return None
            version, length = struct.unpack("<II", head[4:])
            if version != TIMES_VERSION:
                return None
            return json.loads(f.read(length).decode("utf-8"))
    except (OSError, ValueError):
        return None


def get_times(driver, db: str, results_dir: Path, positions=None) -> Tuple[Path, bool]:
    """Path of the times file that belongs to the cached structure of `db`
    (built if missing or made for another structure) and whether it was cached.
    The structure must exist: call get() first."""
    meta = read_meta(cache_path(results_dir, db))
    ids = node_ids(results_dir, db)
    if not meta or ids is None:
        raise FileNotFoundError("No structure for this case yet")
    path = times_path(results_dir, db)
    with _lock(db):
        tm = _times_meta(path)
        if tm and tm.get("built_at") == meta["built_at"]:
            return path, True
        n = len(ids)
        index_of = {nid: i for i, nid in enumerate(ids)}
        t_min = array("d", [float("nan")]) * n
        t_max = array("d", [float("nan")]) * n
        seq = array("I", [0]) * n      # event_id / hle_id: timeline order (time, then id)
        pos = array("I", [0]) * n      # row in the detection output: the timeline order once detected
        events = hles = 0
        order = "time"
        with _session(driver, db) as s:
            rec = s.run("MATCH (n:Event) WHERE n.timestamp IS NOT NULL "
                        "RETURN collect(id(n)) AS ids, collect(n.timestamp.epochMillis) AS t").single()
            for nid, ms in zip(rec["ids"], rec["t"]):
                i = index_of.get(nid)
                if i is not None:
                    t_min[i] = t_max[i] = ms / 1000.0
                    events += 1
            rec = s.run("MATCH (n:Event) WHERE n.event_id IS NOT NULL "
                        "RETURN collect(id(n)) AS ids, collect(n.event_id) AS s").single()
            for nid, v in zip(rec["ids"], rec["s"]):
                i = index_of.get(nid)
                if i is not None and isinstance(v, int) and 0 <= v < 2 ** 32:
                    seq[i] = v
            case = s.run("MATCH (c:Case) RETURN c.stage AS stage, c.detection_output AS out LIMIT 1").single()
            rows = (positions(case["out"]) if positions and case and case["out"]
                    and case["stage"] in ("detected", "reconstructed") else None)
            if rows:
                order = "output"
                for i in range(n):
                    p = rows.get(seq[i]) if seq[i] else None
                    if p is not None:
                        pos[i] = p + 1
            rec = s.run("MATCH (n:HighLevelEvent) WHERE n.timestamp_min IS NOT NULL AND n.timestamp_max IS NOT NULL "
                        "RETURN collect(id(n)) AS ids, collect(n.timestamp_min.epochMillis) AS a, "
                        "collect(n.timestamp_max.epochMillis) AS b, collect(n.hle_id) AS h").single()
            for nid, a, b, h in zip(rec["ids"], rec["a"], rec["b"], rec["h"]):
                i = index_of.get(nid)
                if i is not None:
                    t_min[i], t_max[i] = a / 1000.0, b / 1000.0
                    if isinstance(h, int) and 0 <= h < 2 ** 32:
                        seq[i] = h
                    hles += 1
        head = json.dumps({"built_at": meta["built_at"], "events": events, "hles": hles,
                           "order": order}).encode("utf-8")
        head += b" " * (-(12 + len(head)) % 8)
        if array("d", [1.0]).tobytes() != struct.pack("<d", 1.0):
            t_min.byteswap()
            t_max.byteswap()
            seq.byteswap()
            pos.byteswap()
        tmp = Path(str(path) + ".part")
        with open(tmp, "wb") as f:
            f.write(TIMES_MAGIC + struct.pack("<II", TIMES_VERSION, len(head)) + head)
            f.write(t_min.tobytes())
            f.write(t_max.tobytes())
            f.write(seq.tobytes())
            f.write(pos.tobytes())
        os.replace(tmp, path)
        return path, False


# ---------------------------------------------------------------- event attributes
# What the actor profile needs of each Event besides the structure and the times,
# per node index of the cached structure: SigmaDFT type, highest rule level, user
# agent, service and log file, as indexes into string lists of the metadata.
# Binary "SDGA": magic, uint32 version, uint32 metadata length, metadata JSON
# ({built_at, types, user_agents, services, log_files}, padded to 4 bytes), then
# uint32 type[n], uint32 user_agent[n], uint32 service[n], uint32 log_file[n]
# (list index + 1, 0 = none) and uint8 level[n] (0 = no rule level, then
# informational 1, low 2, medium 3, high 4, critical 5). Nodes other than Event = 0.
ATTRS_MAGIC = b"SDGA"
ATTRS_VERSION = 1


def attrs_path(results_dir: Path, db: str) -> Path:
    return cache_dir(results_dir) / f"{db}.attrs"


def _attrs_meta(path: Path) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "rb") as f:
            head = f.read(12)
            if len(head) < 12 or head[:4] != ATTRS_MAGIC:
                return None
            version, length = struct.unpack("<II", head[4:])
            if version != ATTRS_VERSION:
                return None
            return json.loads(f.read(length).decode("utf-8"))
    except (OSError, ValueError):
        return None


def _rule_level(cand) -> int:
    """Highest rule level among the matched rules (0 = none has a level)."""
    if isinstance(cand, str):
        try:
            cand = json.loads(cand)
        except ValueError:
            return 0
    best = 0
    if isinstance(cand, dict):
        for info in cand.values():
            level = info.get("level") if isinstance(info, dict) else None
            if level in RULE_LEVELS:
                best = max(best, len(RULE_LEVELS) - RULE_LEVELS.index(level))
    return best


def get_attrs(driver, db: str, results_dir: Path) -> Tuple[Path, bool]:
    """Path of the event attributes file of the cached structure of `db` (built
    if missing or made for another structure) and whether it was cached."""
    meta = read_meta(cache_path(results_dir, db))
    ids = node_ids(results_dir, db)
    if not meta or ids is None:
        raise FileNotFoundError("No structure for this case yet")
    path = attrs_path(results_dir, db)
    with _lock(db):
        am = _attrs_meta(path)
        if am and am.get("built_at") == meta["built_at"]:
            return path, True
        n = len(ids)
        index_of = {nid: i for i, nid in enumerate(ids)}
        level = array("B", [0]) * n
        columns: Dict[str, Tuple[array, list]] = {}
        # grouped per value in Cypher: few records, each with the ids of its events
        queries = {
            "types": "MATCH (n:Event) WHERE n.sigmadft_type IS NOT NULL AND n.sigmadft_type <> '-' "
                     "WITH n.sigmadft_type AS v, n.sigmadft_type_candidate AS c, collect(id(n)) AS ids "
                     "RETURN v, c, ids",
            "user_agents": "MATCH (n:Event) WHERE n.user_agent IS NOT NULL "
                           "WITH toString(n.user_agent) AS v, collect(id(n)) AS ids RETURN v, null AS c, ids",
            "services": "MATCH (n:Event) WHERE n.service IS NOT NULL "
                        "WITH toString(n.service) AS v, collect(id(n)) AS ids RETURN v, null AS c, ids",
            "log_files": "MATCH (n:Event) WITH coalesce(n.log_file, n.display_name) AS f, n WHERE f IS NOT NULL "
                         "WITH toString(f) AS v, collect(id(n)) AS ids RETURN v, null AS c, ids",
        }
        with _session(driver, db) as s:
            for name, query in queries.items():
                col = array("I", [0]) * n
                values: list = []
                number: Dict[str, int] = {}
                for rec in s.run(query):
                    v = rec["v"]
                    k = number.get(v)
                    if k is None:
                        values.append(v)
                        k = number[v] = len(values)
                    lv = _rule_level(rec["c"]) if name == "types" else 0
                    for nid in rec["ids"]:
                        i = index_of.get(nid)
                        if i is not None:
                            col[i] = k
                            if lv:
                                level[i] = lv
                columns[name] = (col, values)
        head = json.dumps({"built_at": meta["built_at"], **{k: v[1] for k, v in columns.items()}},
                          ensure_ascii=False).encode("utf-8")
        head += b" " * (-(12 + len(head)) % 4)
        tmp = Path(str(path) + ".part")
        with open(tmp, "wb") as f:
            f.write(ATTRS_MAGIC + struct.pack("<II", ATTRS_VERSION, len(head)) + head)
            for name in ("types", "user_agents", "services", "log_files"):
                col = columns[name][0]
                if array("I", [1]).tobytes() != struct.pack("<I", 1):
                    col.byteswap()
                f.write(col.tobytes())
            f.write(level.tobytes())
        os.replace(tmp, path)
        return path, False


def get(driver, db: str, results_dir: Path, log=None) -> Tuple[Path, Dict[str, Any], bool]:
    """Path of the up-to-date structure file of `db` (built if missing or stale),
    its metadata, and whether it came from the cache."""
    path = cache_path(results_dir, db)
    with _lock(db):
        with _session(driver, db) as s:
            stamp = case_stamp(s)
        meta = read_meta(path)
        if meta and meta.get("stamp") == stamp:
            return path, meta, True
        data, built_ids = build(driver, db, stamp, log)
        path.parent.mkdir(parents=True, exist_ok=True)
        # ids first, then the structure: a new built_at never pairs with old ids
        ids_path = Path(str(path) + ".ids")
        ids_tmp = Path(str(path) + ".ids.part")
        with open(ids_tmp, "wb") as f:
            built_ids.tofile(f)
        os.replace(ids_tmp, ids_path)
        tmp = path.with_suffix(".part")
        tmp.write_bytes(data)
        os.replace(tmp, path)
        return path, read_meta(path), False
