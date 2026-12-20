# src/sigmadft/web/graphexport.py

"""Export of the graph as GraphML or GEXF, written on the server and streamed
(Export graph in the status bar of the web app).

The browser knows what is shown (nodes, relationships, layout positions,
colors, analysis results) but holds no properties; the server holds the
properties (Neo4j) and the structure cache. So the browser sends one binary
request (parse_request) with the exported node and relationship indexes of the
structure plus per-node analysis columns, and the server writes the file in
this layout:

  * node id = Neo4j id(); attributes label (the page's node name), labels
    (:A:B, as apoc), node_type (main label), every Neo4j property (a name the
    export uses itself is written neo4j_<name>), then the analysis columns
    (x, y, size, color + r, g, b, anomaly, detected, community, centrality,
    shown for the whole case);
  * relationship id = e<index in the structure>, attribute label = type
    (relationships of sigmadft.graph have no properties), shown for the
    whole case;
  * GEXF: label as element attribute, x / y / size / color as viz elements
    (y flipped: GEXF y points up), and start times (dynamic graph) for Gephi's
    timeline: events and high-level events from their own time, entities from
    the earliest exported event linked to them (computed by the browser),
    relationships from the later of their two ends.

Attribute types are declared before the nodes, so Neo4j property types come
from db.schema.nodeTypeProperties() (INTEGER = long, FLOAT = double, INTEGER
and FLOAT = double, BOOLEAN = boolean, anything else = string). Properties are
fetched in batches of BATCH nodes while the file streams.

Request layout (little endian): b"SDGX", uint32 version (1), uint32 length of
the JSON header, the header padded with spaces so the arrays start at a
multiple of 8, then the arrays named in header["arrays"], each padded to a
multiple of 8: "nodes" (uint32 node indexes), "edges" (uint32 relationship
indexes), then the columns ({name, of: node | edge, type: u8 | i32 | u32 |
f32 | f64, kind: boolean | long | double | color | start, missing}).
"""

import json
import math
import queue
import re
import struct
import sys
import threading
from array import array
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

MAGIC = b"SDGX"
VERSION = 1
BATCH = 10000
TYPECODES = {"u8": "B", "i32": "i", "u32": "I", "f32": "f", "f64": "d"}
# Main label order and node names: graph schema (rules-graph/_schema.yaml)
# Names used by the export itself (a Neo4j property with one of these names is written neo4j_<name>)
RESERVED = {"label", "labels", "node_type", "shown", "x", "y", "size", "color", "r", "g", "b",
            "anomaly", "detected", "community", "degree", "degree_norm", "betweenness", "betweenness_norm",
            "pagerank", "closeness", "closeness_norm"}
INVALID_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿\ud800-\udfff]")


class ExportError(ValueError):
    pass


# ---------------------------------------------------------------- request

def _typed(buf: memoryview, typ: str, count: int, off: int) -> Tuple[array, int]:
    code = TYPECODES.get(typ)
    if code is None:
        raise ExportError(f"Unknown array type {typ}")
    a = array(code)
    size = a.itemsize * count
    if off + size > len(buf):
        raise ExportError("Request body too short")
    a.frombytes(bytes(buf[off:off + size]))
    if sys.byteorder != "little":
        a.byteswap()
    return a, off + size + (-size % 8)


def parse_request(body: bytes) -> Dict[str, Any]:
    if len(body) < 12 or body[:4] != MAGIC:
        raise ExportError("Not a SigmaDFT graph export request")
    version, length = struct.unpack_from("<II", body, 4)
    if version != VERSION:
        raise ExportError(f"Unsupported export request version {version}")
    head = json.loads(body[12:12 + length].decode("utf-8"))
    buf = memoryview(body)
    off = 12 + length
    off += -off % 8
    nodes, off = _typed(buf, "u32", int(head["node_count"]), off)
    edges, off = _typed(buf, "u32", int(head["edge_count"]), off)
    columns = []
    for c in head.get("columns", []):
        count = len(nodes) if c["of"] == "node" else len(edges)
        values, off = _typed(buf, c["type"], count, off)
        columns.append({**c, "values": values})
    head.update(nodes=nodes, edges=edges, columns=columns)
    return head


# ---------------------------------------------------------------- structure

def read_edges(path: Path) -> Tuple[Dict[str, Any], array, array, bytes]:
    """Relationships of the structure cache: meta, src, dst (uint32 node
    indexes) and type index per relationship."""
    data = path.read_bytes()
    if data[:4] != b"SDGS":
        raise ExportError("Not a SigmaDFT structure file")
    _version, length = struct.unpack_from("<II", data, 4)
    meta = json.loads(data[12:12 + length].decode("utf-8"))
    n, m = meta["nodes"], meta["edges"]
    off = 12 + length + 2 * n
    off += -off % 4
    src, dst = array("I"), array("I")
    src.frombytes(data[off:off + 4 * m])
    dst.frombytes(data[off + 4 * m:off + 8 * m])
    if sys.byteorder != "little":
        src.byteswap()
        dst.byteswap()
    return meta, src, dst, data[off + 8 * m:off + 9 * m]


# ---------------------------------------------------------------- values

# one str.translate per value (C speed): XML entities, characters that XML 1.0
# does not allow as U+FFFD; GEXF writes values as attributes, so also \n and \t
_ESC = {ord("&"): "&amp;", ord("<"): "&lt;", ord(">"): "&gt;", ord('"'): "&quot;", ord("\r"): "&#13;",
        0xFFFE: "\ufffd", 0xFFFF: "\ufffd"}
_ESC.update({c: "\ufffd" for c in range(32) if c not in (9, 10, 13)})
_ESC.update({c: "\ufffd" for c in range(0xD800, 0xE000)})
_ESC_ATTR = {**_ESC, ord("\n"): "&#10;", ord("\t"): "&#9;"}


def _esc(text: str, gexf: bool = False) -> str:
    return str(text).translate(_ESC_ATTR if gexf else _ESC)


def _plain(value: Any) -> Any:
    """Neo4j value -> JSON-able (temporal types as ISO strings)."""
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if hasattr(value, "iso_format"):
        return value.iso_format()
    return value


def _num(v: float) -> str:
    """A number as JavaScript's String() writes it (2.0 -> "2")."""
    if v == int(v) and abs(v) < 1e21:
        return str(int(v))
    return repr(v)


def _text(value: Any) -> str:
    if type(value) is str:
        return value
    value = _plain(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return _num(value)
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return str(value)


def _usable(value: Any) -> bool:
    return value is not None and not (isinstance(value, float) and not math.isfinite(value))


def _kind_of(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "long"
    if isinstance(value, float):
        return "long" if value == int(value) and abs(value) < 2 ** 53 else "double"
    return "string"


def _merge(a: Optional[str], b: str) -> str:
    if not a or a == b:
        return b
    if {a, b} == {"long", "double"}:
        return "double"
    return "string"


def property_types(session) -> Dict[str, str]:
    """GraphML / GEXF type of every node property of the case (not :Case)."""
    out: Dict[str, str] = {}
    for r in session.run("CALL db.schema.nodeTypeProperties() "
                         "YIELD nodeLabels, propertyName, propertyTypes "
                         "WHERE propertyName IS NOT NULL AND NOT 'Case' IN nodeLabels "
                         "RETURN propertyName AS name, propertyTypes AS types"):
        kind = None
        for t in r["types"] or []:
            t = t.replace(" NOT NULL", "").strip().upper()
            k = ("long" if t in ("INTEGER", "LONG") else "double" if t in ("FLOAT", "DOUBLE") else
                 "boolean" if t == "BOOLEAN" else "string")
            kind = _merge(kind, k)
        name = r["name"]
        out[name] = _merge(out.get(name), kind or "string")
    return dict(sorted(out.items()))


def primary_label(labels: List[str]) -> str:
    from sigmadft.graph import schema as graph_schema
    for label in graph_schema.current().label_order:
        if label in labels:
            return label
    return labels[0] if labels else "Node"


def full_caption(labels: List[str], p: Dict[str, Any]) -> str:
    """fullCaption of static/app.js."""
    def s(v):
        return "undefined" if v is None else _text(v)
    if primary_label(labels) == "HighLevelEvent":
        return f"HLE {s(p.get('hle_id'))}: {_text(p.get('type')) if p.get('type') is not None else ''}"
    if "event_id" in p:
        kind = p.get("sigmadft_type") or p.get("pattern") or p.get("log_type") or ""
        return f"LLE {s(p.get('event_id'))}: {_text(kind)}"
    from sigmadft.graph import schema as graph_schema
    key = graph_schema.current().caption_keys.get(primary_label(labels))
    if key and p.get(key) is not None:
        return _text(p[key])
    for k in ("ip", "username", "path", "value", "name"):
        if p.get(k) is not None:
            return _text(p[k])
    for v in p.values():
        return _text(v) if v is not None else ""
    return ""


def _iso(t: float) -> str:
    """Seconds -> ISO 8601 UTC as JavaScript's toISOString (".000" dropped)."""
    ms = round(t * 1000)
    d = datetime.fromtimestamp(ms // 1000, tz=timezone.utc)
    text = d.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{text}.{ms % 1000:03d}Z" if ms % 1000 else f"{text}Z"


# ---------------------------------------------------------------- columns

def _column_value(col: Dict[str, Any], k: int) -> Any:
    v = col["values"][k]
    kind = col["kind"]
    if kind == "boolean":
        return None if v == col.get("missing", -1) else bool(v)
    if col["type"] in ("f32", "f64"):
        if not math.isfinite(v):
            return None
        return round(v, 4) if col["type"] == "f32" else v
    if "missing" in col and v == col["missing"]:
        return None
    return int(v)


def _node_columns(head) -> List[Dict[str, Any]]:
    return [c for c in head["columns"] if c["of"] == "node"]


def _edge_columns(head) -> List[Dict[str, Any]]:
    return [c for c in head["columns"] if c["of"] == "edge"]


def _analysis_data(cols, k) -> List[Tuple[str, Any]]:
    """(name, value) pairs of node k from the columns; a color column gives
    color (hex), r, g, b."""
    out = []
    for c in cols:
        if c["kind"] == "start":
            continue
        v = _column_value(c, k)
        if v is None:
            continue
        if c["kind"] == "color":
            r, g, b = (v >> 16) & 255, (v >> 8) & 255, v & 255
            out += [("color", f"#{r:02x}{g:02x}{b:02x}"), ("r", r), ("g", g), ("b", b)]
        else:
            out.append((c["name"], v))
    return out


def _analysis_keys(cols) -> List[Tuple[str, str]]:
    out = []
    for c in cols:
        if c["kind"] == "start":
            continue
        if c["kind"] == "color":
            out += [("color", "string"), ("r", "long"), ("g", "long"), ("b", "long")]
        else:
            out.append((c["name"], c["kind"]))
    return out


# ---------------------------------------------------------------- writers

def _batches(driver_session, ids: array, node_idx: array) -> Iterator[List[Tuple[int, int, List[str], Dict[str, Any]]]]:
    """(k, neo4j id, labels, properties) of the exported nodes, BATCH at a time, in
    order; the next batch is fetched in a thread while the caller writes this one."""
    q: "queue.Queue" = queue.Queue(maxsize=2)
    stop = threading.Event()

    def work():
        try:
            for b in _fetch(driver_session, ids, node_idx):
                while not stop.is_set():
                    try:
                        q.put(b, timeout=0.5)
                        break
                    except queue.Full:
                        pass
                if stop.is_set():
                    return
            q.put(None)
        except BaseException as e:      # handed to the writer
            q.put(e)

    threading.Thread(target=work, daemon=True, name="graph-export-fetch").start()
    try:
        while True:
            b = q.get()
            if b is None:
                return
            if isinstance(b, BaseException):
                raise b
            yield b
    finally:
        stop.set()                      # download cancelled: let the thread end


def _fetch(driver_session, ids: array, node_idx: array):
    for start in range(0, len(node_idx), BATCH):
        part = [int(ids[node_idx[k]]) for k in range(start, min(len(node_idx), start + BATCH))]
        rows = {r["id"]: r for r in driver_session.run(
            "UNWIND $ids AS id MATCH (n) WHERE id(n) = id "
            "RETURN id(n) AS id, labels(n) AS labels, properties(n) AS props", ids=part)}
        out = []
        for j, nid in enumerate(part):
            r = rows.get(nid)
            out.append((start + j, nid, list(r["labels"]) if r else [], dict(r["props"]) if r else {}))
        yield out


def _node_props(props: Dict[str, Any]) -> List[Tuple[str, Any]]:
    return [((f"neo4j_{k}" if k in RESERVED else k), v) for k, v in props.items() if _usable(v)]


def stream(head: Dict[str, Any], session_factory, results_dir: Path, ids: array, structure_path: Path,
           log=None) -> Iterator[bytes]:
    """The export file, chunk by chunk."""
    fmt = head["format"]
    gexf = fmt == "gexf"
    meta, src, dst, etype = read_edges(structure_path)
    rel_types = meta["rel_types"]
    node_idx, edge_idx = head["nodes"], head["edges"]
    ncols, ecols = _node_columns(head), _edge_columns(head)
    graph = {k: v for k, v in (head.get("graph") or {}).items() if _usable(v)}

    with session_factory() as s:
        prop_types = property_types(s)
        node_keys: List[Tuple[str, str]] = [("label", "string"), ("labels", "string"), ("node_type", "string")]
        node_keys += [((f"neo4j_{k}" if k in RESERVED else k), t) for k, t in prop_types.items()]
        node_keys += _analysis_keys(ncols)
        edge_keys: List[Tuple[str, str]] = [("label", "string")] + [(c["name"], c["kind"]) for c in ecols]

        # exported node index -> position, for relationship ends and start times
        pos_of = {}
        for k, v in enumerate(node_idx):
            pos_of[v] = k
        start_col = next((c for c in ncols if c["kind"] == "start"), None) if gexf else None

        if gexf:
            yield from _gexf(head, s, ids, node_idx, edge_idx, src, dst, etype, rel_types, ncols, ecols,
                             node_keys, edge_keys, graph, pos_of, start_col)
        else:
            yield from _graphml(head, s, ids, node_idx, edge_idx, src, dst, etype, rel_types, ncols, ecols,
                                node_keys, edge_keys, graph)
    if log:
        log(f"graph export {head.get('db')}: {len(node_idx)} nodes, {len(edge_idx)} relationships ({fmt})")


def _graphml(head, s, ids, node_idx, edge_idx, src, dst, etype, rel_types, ncols, ecols,
             node_keys, edge_keys, graph) -> Iterator[bytes]:
    g_keys = {}
    for name, v in graph.items():
        g_keys[name] = (f"g{len(g_keys)}", _kind_of(v))
    n_keys = {name: (f"n{i}", t) for i, (name, t) in enumerate(node_keys)}
    e_keys = {name: (f"e{i}", t) for i, (name, t) in enumerate(edge_keys)}
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<graphml xmlns="http://graphml.graphdrawing.org/xmlns"',
           '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
           '         xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">']
    for domain, keys in (("graph", g_keys), ("node", n_keys), ("edge", e_keys)):
        for name, (kid, t) in keys.items():
            out.append(f'  <key id="{kid}" for="{domain}" attr.name="{_esc(name)}" attr.type="{t}"/>')
    out.append('  <graph id="G" edgedefault="directed">')
    for name, v in graph.items():
        out.append(f'    <data key="{g_keys[name][0]}">{_esc(_text(v))}</data>')
    yield ("\n".join(out) + "\n").encode("utf-8")

    for batch in _batches(s, ids, node_idx):
        out = []
        for k, nid, labels, props in batch:
            data = [("label", full_caption(labels, props)), ("labels", "".join(f":{l}" for l in labels)),
                    ("node_type", primary_label(labels))]
            data += _node_props(props)
            data += _analysis_data(ncols, k)
            out.append(f'    <node id="{nid}">')
            for name, v in data:
                key = n_keys.get(name)
                if key is None or not _usable(v):
                    continue
                text = _text(v) if key[1] == "string" or not isinstance(v, float) else _num(v)
                out.append(f'      <data key="{key[0]}">{_esc(text)}</data>')
            out.append("    </node>")
        yield ("\n".join(out) + "\n").encode("utf-8")

    for start in range(0, len(edge_idx), BATCH):
        out = []
        for j in range(start, min(len(edge_idx), start + BATCH)):
            e = edge_idx[j]
            a, b = int(ids[src[e]]), int(ids[dst[e]])
            out.append(f'    <edge id="e{e}" source="{a}" target="{b}">')
            out.append(f'      <data key="{e_keys["label"][0]}">{_esc(rel_types[etype[e]])}</data>')
            for c in ecols:
                v = _column_value(c, j)
                if v is not None:
                    out.append(f'      <data key="{e_keys[c["name"]][0]}">{_text(v)}</data>')
            out.append("    </edge>")
        yield ("\n".join(out) + "\n").encode("utf-8")
    yield b"  </graph>\n</graphml>\n"


VIZ = {"label", "x", "y", "size", "color", "r", "g", "b"}


def _gexf(head, s, ids, node_idx, edge_idx, src, dst, etype, rel_types, ncols, ecols,
          node_keys, edge_keys, graph, pos_of, start_col) -> Iterator[bytes]:
    n_attrs = {name: (str(i), t) for i, (name, t) in enumerate([nk for nk in node_keys if nk[0] not in VIZ])}
    e_attrs = {name: (str(i), t) for i, (name, t) in enumerate([ek for ek in edge_keys if ek[0] != "label"])}
    starts = start_col["values"] if start_col else None
    dynamic = bool(starts) and any(math.isfinite(v) for v in starts)
    keywords = f"{graph.get('case', '')} {graph.get('view', '')}"
    description = "; ".join(f"{k}: {_text(v)}" for k, v in graph.items())
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<gexf xmlns="http://www.gexf.net/1.2draft" xmlns:viz="http://www.gexf.net/1.2draft/viz"',
           '      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
           '      xsi:schemaLocation="http://www.gexf.net/1.2draft http://www.gexf.net/1.2draft/gexf.xsd" version="1.2">',
           f'  <meta lastmodifieddate="{datetime.now(timezone.utc).strftime("%Y-%m-%d")}">',
           "    <creator>SigmaDFT</creator>",
           f"    <keywords>{_esc(keywords, True)}</keywords>",
           f"    <description>{_esc(description, True)}</description>",
           "  </meta>",
           f'  <graph defaultedgetype="directed" mode="{"dynamic" if dynamic else "static"}"'
           + (' timeformat="dateTime"' if dynamic else "") + ">"]
    for cls, attrs in (("node", n_attrs), ("edge", e_attrs)):
        if not attrs:
            continue
        out.append(f'    <attributes class="{cls}" mode="static">')
        for name, (aid, t) in attrs.items():
            out.append(f'      <attribute id="{aid}" title="{_esc(name, True)}" type="{t}"/>')
        out.append("    </attributes>")
    out.append("    <nodes>")
    yield ("\n".join(out) + "\n").encode("utf-8")

    for batch in _batches(s, ids, node_idx):
        out = []
        for k, nid, labels, props in batch:
            label = full_caption(labels, props)
            data = [("labels", "".join(f":{l}" for l in labels)), ("node_type", primary_label(labels))]
            data += _node_props(props)
            viz = {}
            for name, v in _analysis_data(ncols, k):
                if name in VIZ:
                    viz[name] = v
                else:
                    data.append((name, v))
            st = starts[k] if starts is not None else float("nan")
            start = f' start="{_iso(st)}"' if dynamic and math.isfinite(st) else ""
            out.append(f'      <node id="{nid}" label="{_esc(label, True)}"{start}>')
            vals = [(n_attrs[name], v) for name, v in data if name in n_attrs and _usable(v)]
            if vals:
                out.append("        <attvalues>")
                for (aid, t), v in vals:
                    text = _text(v) if t == "string" or not isinstance(v, float) else _num(v)
                    out.append(f'          <attvalue for="{aid}" value="{_esc(text, True)}"/>')
                out.append("        </attvalues>")
            if all(c in viz for c in ("r", "g", "b")):
                out.append(f'        <viz:color r="{viz["r"]}" g="{viz["g"]}" b="{viz["b"]}"/>')
            if "x" in viz and "y" in viz:
                out.append(f'        <viz:position x="{_num(round(viz["x"], 4))}" y="{_num(round(-viz["y"], 4))}" z="0.0"/>')
            if "size" in viz:
                out.append(f'        <viz:size value="{_num(round(viz["size"], 4))}"/>')
            out.append("      </node>")
        yield ("\n".join(out) + "\n").encode("utf-8")

    yield b"    </nodes>\n    <edges>\n"
    for start in range(0, len(edge_idx), BATCH):
        out = []
        for j in range(start, min(len(edge_idx), start + BATCH)):
            e = edge_idx[j]
            a, b = int(ids[src[e]]), int(ids[dst[e]])
            st = ""
            if dynamic:
                ts = [starts[pos_of[v]] for v in (src[e], dst[e]) if v in pos_of and math.isfinite(starts[pos_of[v]])]
                if ts:
                    st = f' start="{_iso(max(ts))}"'
            vals = []
            for c in ecols:
                v = _column_value(c, j)
                if v is not None:
                    vals.append((e_attrs[c["name"]][0], _text(v)))
            head_tag = f'      <edge id="e{e}" source="{a}" target="{b}" label="{_esc(rel_types[etype[e]], True)}"{st}'
            if vals:
                out.append(head_tag + ">")
                out.append("        <attvalues>")
                for aid, text in vals:
                    out.append(f'          <attvalue for="{aid}" value="{text}"/>')
                out.append("        </attvalues>")
                out.append("      </edge>")
            else:
                out.append(head_tag + "/>")
        yield ("\n".join(out) + "\n").encode("utf-8")
    yield b"    </edges>\n  </graph>\n</gexf>\n"
