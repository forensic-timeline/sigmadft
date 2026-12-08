# src/webdft/search.py

"""Keyword search over every node of a case.

A Cypher scan per keyword is too slow on large cases (ait-v2-wheeler: 12-26 s),
so the server keeps a text index on disk, built once per case structure:

    <db>.text      one lowercase line per node (in structure node order):
                   full name ("lle <event_id>: <type>", "hle <hle_id>: <type>")
                   + every property value, as in graph2web's keyword filter
                   (nodeText = fullCaption + caption + property values)
    <db>.text.idx  uint64 offset[n + 1]: node i = text[offset[i]:offset[i+1]]
    <db>.text.json {"built_at": <structure built_at>, "nodes", "bytes", "build_seconds"}
                   written last: the index is valid only when it matches

The text is read through mmap (not loaded into Python memory: wheeler ±500 MB)
and searched with mmap.find, one hit per node (after a hit the search jumps to
the next node). Building runs in a thread; callers get its progress meanwhile.
wheeler: build ±150 s, one keyword ±0.5 s.
"""

import json
import mmap
import os
import threading
import time
from array import array
from bisect import bisect_right
from pathlib import Path
from typing import Any, Dict, List, Optional

from webdft import structure

CHUNK = 50000
MAX_KEYWORDS = 10
MAX_KEYWORD_LEN = 200

# Text of node n, as graph2web's nodeText: full name + every property value
_CAPTION = ("CASE WHEN n:HighLevelEvent THEN 'hle ' + toString(n.hle_id) + ': ' + coalesce(toString(n.type), '') "
            "WHEN n.event_id IS NOT NULL THEN 'lle ' + toString(n.event_id) + ': ' + "
            "CASE WHEN coalesce(toString(n.sigmadft_type), '') <> '' THEN toString(n.sigmadft_type) "
            "WHEN coalesce(toString(n.pattern), '') <> '' THEN toString(n.pattern) "
            "ELSE coalesce(toString(n.log_type), '') END ELSE '' END")
# list values joined with "," as JavaScript's String(array)
_VALUES = ("reduce(s = '', k IN keys(n) | s + ' ' + "
           "CASE WHEN n[k] IS :: LIST<ANY> THEN "
           "CASE WHEN size(n[k]) = 0 THEN '' ELSE reduce(x = toString(n[k][0]), e IN n[k][1..] | x + ',' + toString(e)) END "
           "ELSE toString(n[k]) END)")
_QUERY = f"UNWIND $ids AS i MATCH (n) WHERE id(n) = i RETURN collect(toLower({_CAPTION} + {_VALUES})) AS t"


def _paths(results_dir: Path, db: str):
    base = structure.cache_dir(results_dir) / f"{db}.text"
    return base, Path(str(base) + ".idx"), Path(str(base) + ".json")


class _Index:
    def __init__(self, results_dir: Path, db: str, built_at: str):
        text, idx, _ = _paths(results_dir, db)
        self.built_at = built_at
        self.offsets = array("Q")
        self.offsets.frombytes(idx.read_bytes())
        self.n = len(self.offsets) - 1
        self.file = open(text, "rb")
        size = os.fstat(self.file.fileno()).st_size
        self.mm = mmap.mmap(self.file.fileno(), 0, access=mmap.ACCESS_READ) if size else None

    def close(self):
        if self.mm is not None:
            self.mm.close()
        self.file.close()

    def match(self, keyword: str) -> bytearray:
        """mask[i] = 1 if node i contains keyword (lowercase)."""
        mask = bytearray(self.n)
        if self.mm is None:
            return mask
        kw = keyword.lower().encode("utf-8")
        mm, off, pos, i = self.mm, self.offsets, 0, 0
        while True:
            p = mm.find(kw, pos)
            if p < 0:
                break
            i = bisect_right(off, p, i) - 1
            mask[i] = 1
            pos = off[i + 1]          # next node: one hit per node is enough
        return mask


_lock = threading.Lock()
_indexes: Dict[str, _Index] = {}
_builds: Dict[str, Dict[str, Any]] = {}     # db -> {"built_at", "done", "total", "error"}


def forget(db: str) -> None:
    """Close the open index of db (before its files are removed or replaced)."""
    with _lock:
        idx = _indexes.pop(db, None)
    if idx:
        idx.close()


def remove_files(results_dir: Path, db: str) -> None:
    forget(db)
    for p in _paths(results_dir, db):
        try:
            p.unlink()
        except OSError:
            pass


def _build(driver, db: str, results_dir: Path, built_at: str, ids) -> None:
    text, idx, meta = _paths(results_dir, db)
    started = time.time()
    job = _builds[db]
    try:
        tmp_text, tmp_idx = Path(str(text) + ".part"), Path(str(idx) + ".part")
        offsets = array("Q", [0])
        pos = 0
        with open(tmp_text, "wb") as f, structure.read_session(driver, db) as s:
            for k in range(0, len(ids), CHUNK):
                part = list(ids[k:k + CHUNK])
                rows = s.run(_QUERY, ids=part).single()["t"]
                if len(rows) != len(part):
                    raise RuntimeError("Some nodes are missing: the case changed while indexing")
                for row in rows:
                    data = row.replace("\n", " ").encode("utf-8") + b"\n"
                    f.write(data)
                    pos += len(data)
                    offsets.append(pos)
                job["done"] = min(len(ids), k + CHUNK)
        with open(tmp_idx, "wb") as f:
            offsets.tofile(f)
        forget(db)
        try:
            meta.unlink()
        except FileNotFoundError:
            pass
        os.replace(tmp_text, text)
        os.replace(tmp_idx, idx)
        meta.write_text(json.dumps({"built_at": built_at, "nodes": len(ids), "bytes": pos,
                                    "build_seconds": round(time.time() - started, 1)}), encoding="utf-8")
        with _lock:
            _builds.pop(db, None)
    except Exception as e:  # reported to the browser through status()
        job["error"] = str(e) or type(e).__name__


def index(driver, db: str, results_dir: Path, built_at: str) -> Dict[str, Any]:
    """{"index": _Index} when the index of this structure is ready,
    {"building": {"done", "total"}} while it is built (started if needed), or
    {"error": text} once when the last build failed."""
    with _lock:
        idx = _indexes.get(db)
        if idx and idx.built_at == built_at:
            return {"index": idx}
        job = _builds.get(db)
        if job and job["built_at"] == built_at:
            if job.get("error"):
                _builds.pop(db, None)          # reported once; the next call tries again
                return {"error": job["error"]}
            return {"building": dict(job)}
        _, _, meta_path = _paths(results_dir, db)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = None
        if meta and meta.get("built_at") == built_at and not job:
            if idx:
                idx.close()
            idx = _indexes[db] = _Index(results_dir, db, built_at)
            return {"index": idx}
        ids = structure.node_ids(results_dir, db)
        if ids is None:
            raise FileNotFoundError("No structure for this case yet")
        job = _builds[db] = {"built_at": built_at, "done": 0, "total": len(ids), "error": None}
    threading.Thread(target=_build, args=(driver, db, results_dir, built_at, ids),
                     name=f"search-index-{db}", daemon=True).start()
    return {"building": dict(job)}


def search(idx: _Index, keywords: List[str]) -> array:
    """Node indexes whose text contains every keyword (uint32 array)."""
    mask: Optional[bytearray] = None
    for kw in keywords:
        m = idx.match(kw)
        if mask is None:
            mask = m
        else:
            # AND of two byte masks as big integers (a Python loop: ±0.5 s on wheeler)
            mask = bytearray((int.from_bytes(mask, "little") & int.from_bytes(m, "little"))
                             .to_bytes(len(m), "little"))
    out = array("I")
    if mask is not None:
        i = mask.find(1)
        while i >= 0:
            out.append(i)
            i = mask.find(1, i + 1)
    return out
