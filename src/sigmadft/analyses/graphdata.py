# src/sigmadft/analyses/graphdata.py

"""The whole graph of a case for analysis plugins: ctx.graph() -> GraphData.

It is read from the compact structure file that the web app also draws
(sigmadft/web/structure.py, results/.graph-structure/<db>.bin), so node index i in an
analysis = node i on the page, and a result keyed by node index needs no
translation. The file is built from Neo4j once and kept until the case changes
(its built_at then changes too: results made on an older structure are stale).

    g = ctx.graph()
    g.n, g.m                      nodes, relationships
    g.labels[g.node_label[i]]     main label of node i
    g.edges(exclude={"NEXT"})     (src, dst) numpy arrays of the kept relationships
"""

import json
import struct
from pathlib import Path
from typing import Iterable, Optional, Tuple

import numpy as np

MAGIC = b"SDGS"


class GraphData:
    def __init__(self, meta, node_label, node_flags, src, dst, edge_type):
        self.meta = meta
        self.n = int(meta["nodes"])
        self.m = int(meta["edges"])
        self.labels = list(meta["labels"])
        self.rel_types = list(meta["rel_types"])
        self.built_at = meta.get("built_at")
        self.node_label = node_label      # uint8[n], index into labels
        self.node_flags = node_flags      # uint8[n]: bit 0 :Detected, 1 anomaly, 2 unrecognized
        self.src = src                    # uint32[m]
        self.dst = dst                    # uint32[m]
        self.edge_type = edge_type        # uint8[m], index into rel_types

    def label(self, i: int) -> str:
        return self.labels[self.node_label[i]]

    def edges(self, exclude: Iterable[str] = ()) -> Tuple[np.ndarray, np.ndarray]:
        """Ends of the relationships whose type is not in exclude."""
        drop = [k for k, t in enumerate(self.rel_types) if t in set(exclude)]
        if not drop:
            return self.src, self.dst
        keep = ~np.isin(self.edge_type, np.array(drop, dtype=np.uint8))
        return self.src[keep], self.dst[keep]


def read_structure(path) -> GraphData:
    data = Path(path).read_bytes()
    if data[:4] != MAGIC:
        raise ValueError(f"{path} is not a graph structure file")
    version, length = struct.unpack_from("<II", data, 4)
    if version != 1:
        raise ValueError(f"{path}: unsupported structure version {version}")
    meta = json.loads(data[12:12 + length].decode("utf-8"))
    n, m = int(meta["nodes"]), int(meta["edges"])
    pos = 12 + length
    node_label = np.frombuffer(data, np.uint8, n, pos)
    node_flags = np.frombuffer(data, np.uint8, n, pos + n)
    pos += 2 * n
    pos += -pos % 4
    src = np.frombuffer(data, "<u4", m, pos)
    dst = np.frombuffer(data, "<u4", m, pos + 4 * m)
    edge_type = np.frombuffer(data, np.uint8, m, pos + 8 * m)
    return GraphData(meta, node_label, node_flags, src, dst, edge_type)


class NodeTimes:
    """Times of the nodes (sigmadft/web/structure.py times file, version 3): seconds
    since 1970 UTC, NaN = none. Event: t_min = t_max = timestamp; HLE: its span.
    seq = event_id / hle_id (0 = none), pos = 1-based row in the detection output."""

    def __init__(self, meta, t_min, t_max, seq, pos):
        self.meta, self.t_min, self.t_max, self.seq, self.pos = meta, t_min, t_max, seq, pos
        self.built_at = meta.get("built_at")


def read_times(path, n: int) -> NodeTimes:
    data = Path(path).read_bytes()
    if data[:4] != b"SDGT":
        raise ValueError(f"{path} is not a times file")
    version, length = struct.unpack_from("<II", data, 4)
    if version != 3:
        raise ValueError(f"{path}: unsupported times version {version}")
    meta = json.loads(data[12:12 + length].decode("utf-8"))
    pos = 12 + length
    t_min = np.frombuffer(data, "<f8", n, pos)
    t_max = np.frombuffer(data, "<f8", n, pos + 8 * n)
    seq = np.frombuffer(data, "<u4", n, pos + 16 * n)
    rows = np.frombuffer(data, "<u4", n, pos + 20 * n)
    return NodeTimes(meta, t_min, t_max, seq, rows)


class EventAttrs:
    """What the profile of an actor needs of each event (sigmadft/web/structure.py attrs
    file): indexes + 1 into the name lists (0 = none) and the highest rule level
    (0 none, 1 informational, 2 low, 3 medium, 4 high, 5 critical)."""

    LEVELS = ("", "informational", "low", "medium", "high", "critical")

    def __init__(self, meta, type_, user_agent, service, log_file, level):
        self.meta = meta
        self.built_at = meta.get("built_at")
        self.type, self.user_agent, self.service, self.log_file, self.level = \
            type_, user_agent, service, log_file, level
        self.types = meta["types"]
        self.user_agents = meta["user_agents"]
        self.services = meta["services"]
        self.log_files = meta["log_files"]


def read_attrs(path, n: int) -> EventAttrs:
    data = Path(path).read_bytes()
    if data[:4] != b"SDGA":
        raise ValueError(f"{path} is not an event attributes file")
    version, length = struct.unpack_from("<II", data, 4)
    if version != 1:
        raise ValueError(f"{path}: unsupported attributes version {version}")
    meta = json.loads(data[12:12 + length].decode("utf-8"))
    pos = 12 + length
    cols = [np.frombuffer(data, "<u4", n, pos + 4 * n * k) for k in range(4)]
    level = np.frombuffer(data, np.uint8, n, pos + 16 * n)
    return EventAttrs(meta, *cols, level)
