# src/graph2web/cases.py

"""Case pipeline for the web app: upload -> graph -> analysis -> export.

Each step runs as a background job (thread) and uses the same code as the
command line tools:
    import         timeline2graphdft (Extractor + GraphWriter), into a new database
    detect         sigmadft.pipeline: rules -> one event per matching log line
    reconstruct    sigmadft.pipeline: adjacent events with the same type -> HLE

Files follow the project layout: an upload is saved as
dataset/uploads/<name>.csv, and results go to the mirrored folder
results/uploads/ with the CLI names (e.g. all_decoded_<name>.json, .csv and
_grouped). The stage of each case is kept in its :Case node.
"""

import csv
import io
import json
import os
import re
import shutil
import threading
import time
import traceback
import uuid
from array import array
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from neo4j import READ_ACCESS

from timeline2graphdft import cases, config
from timeline2graphdft.cli import read_records
from timeline2graphdft.extractor import Extractor
from timeline2graphdft.writer import GraphWriter
from sigmadft import pipeline

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = PROJECT_ROOT / "dataset"
RESULTS_DIR = PROJECT_ROOT / "results"
UPLOAD_DIR = DATASET_DIR / "uploads"
# A copy of every uploaded CSV (the file as the user sent it from their device);
# the case itself reads the one in UPLOAD_DIR
UPLOAD_COPY_DIR = RESULTS_DIR / "uploads"

PLASO_COLUMNS = ["datetime", "timestamp_desc", "source", "source_long", "message",
                 "parser", "display_name", "tag"]
# Neo4j database names: ASCII letters, digits, dots and dashes, at most 63 characters
_NAME_MAX = 63 - len(config.DATABASE_PREFIX)
MAX_LOG_LINES = 300


class CaseError(Exception):
    """A request that cannot be done; status = HTTP status code for the API."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ----------------------------------------------------------------------
# Names, paths and files
# ----------------------------------------------------------------------

def case_slug(name: str) -> str:
    """'My Sample (2).csv' -> 'my-sample-2' (used for the file and the database)."""
    name = re.sub(r"\.csv$", "", name.strip(), flags=re.IGNORECASE).lower()
    name = re.sub(r"[^a-z0-9.]+", "-", name).strip("-.")
    name = re.sub(r"-{2,}", "-", name)[:_NAME_MAX].strip("-.")
    if not name or not name[0].isalnum():
        raise CaseError("The case name needs at least one letter or digit.")
    return name


def database_for(slug: str) -> str:
    return f"{config.DATABASE_PREFIX}{slug}"


def results_dir_for(csv_path: Path) -> Path:
    """results/ mirrors dataset/: dataset/<path>/x.csv -> results/<path>/."""
    try:
        return RESULTS_DIR / csv_path.resolve().parent.relative_to(DATASET_DIR.resolve())
    except ValueError:
        return RESULTS_DIR


def result_files(info: Dict[str, Any]) -> List[Path]:
    """The case's files in results/ (from its :Case facts): detection and
    grouped output of every rule source (json + csv, the case's decode
    setting) and, for an uploaded case, its copy in results/uploads.
    Only existing files inside results/ are returned."""
    src = info.get("source_csv")
    if not src:
        return []
    csv_path = Path(src)
    folder = results_dir_for(csv_path)
    decode = bool(info.get("decode"))
    names = set()
    for source in pipeline.RULE_SOURCES:
        stem = pipeline.output_stem(str(csv_path), source, decode)
        for ext in (".json", ".csv"):
            names.add(folder / f"{stem}{ext}")
            names.add(folder / f"{stem}_grouped{ext}")
    for key in ("detection_output", "grouped_output"):
        if info.get(key):
            p = Path(info[key])
            names.update({p, p.with_suffix(".csv"), p.with_suffix(".json")})
    try:
        if csv_path.resolve().parent == UPLOAD_DIR.resolve():
            names.add(UPLOAD_COPY_DIR / csv_path.name)
    except OSError:
        pass
    root = RESULTS_DIR.resolve()
    out = []
    for p in names:
        try:
            r = p.resolve()
        except OSError:
            continue
        if r.is_file() and r.is_relative_to(root):
            out.append(r)
    return sorted(set(out))


def check_plaso_header(path: Path) -> None:
    with open(path, encoding="utf-8-sig", newline="") as f:
        header = next(csv.reader(f), [])
    if [h.strip() for h in header] != PLASO_COLUMNS:
        raise CaseError("Not a Plaso timeline CSV: the header must be "
                        f"'{','.join(PLASO_COLUMNS)}' (found '{','.join(header)[:200]}').")


def count_rows(path: Path) -> int:
    csv.field_size_limit(1000000)
    with open(path, encoding="utf-8", newline="") as f:
        return max(sum(1 for _ in csv.reader(f)) - 1, 0)


# ----------------------------------------------------------------------
# Jobs
# ----------------------------------------------------------------------

class Job:
    def __init__(self, db: str, kind: str, steps: List[str]):
        self.id = uuid.uuid4().hex[:12]
        self.db = db
        self.kind = kind
        self.steps = steps
        self.step = 0
        self.status = "running"     # running | done | error
        self.text = "Starting…"
        self.progress: Optional[float] = None
        self.log: List[str] = []
        self.error: Optional[str] = None
        self.result: Dict[str, Any] = {}
        self.started = time.time()
        self.finished: Optional[float] = None

    def set_step(self, index: int, text: str, progress: Optional[float] = None) -> None:
        self.step, self.text, self.progress = index, text, progress
        self.write(text)

    def write(self, line: str) -> None:
        self.log.append(line)
        if len(self.log) > MAX_LOG_LINES:
            del self.log[: len(self.log) - MAX_LOG_LINES]

    def to_dict(self) -> Dict[str, Any]:
        end = self.finished or time.time()
        return {"id": self.id, "db": self.db, "kind": self.kind, "steps": self.steps,
                "step": self.step, "status": self.status, "text": self.text,
                "progress": self.progress, "error": self.error, "result": self.result,
                "elapsed": round(end - self.started, 1), "log": self.log[-40:]}


_jobs: Dict[str, Job] = {}
_jobs_lock = threading.Lock()


def get_job(job_id: str) -> Job:
    job = _jobs.get(job_id)
    if job is None:
        raise CaseError("Job not found (the server may have restarted).", 404)
    return job


def active_job(db: str) -> Optional[Job]:
    return next((j for j in _jobs.values() if j.db == db and j.status == "running"), None)


def start_job(db: str, kind: str, steps: List[str], work: Callable[[Job], Dict[str, Any]]) -> Job:
    """Run work(job) in a thread; one running job per case."""
    with _jobs_lock:
        running = active_job(db)
        if running:
            raise CaseError(f"'{db}' is busy with another job ({running.kind}).", 409)
        job = Job(db, kind, steps)
        _jobs[job.id] = job

    def run():
        try:
            job.result = work(job) or {}
            job.status, job.progress = "done", 1.0
            job.text = job.result.get("summary", "Done")
        except CaseError as e:
            job.status, job.error = "error", str(e)
        except Exception as e:  # report anything else to the UI instead of losing it
            job.status, job.error = "error", f"{type(e).__name__}: {e}"
            job.write(traceback.format_exc())
        finally:
            job.finished = time.time()
            if job.error:
                job.write(f"Error: {job.error}")

    threading.Thread(target=run, name=f"job-{kind}-{db}", daemon=True).start()
    return job


# ----------------------------------------------------------------------
# Case steps
# ----------------------------------------------------------------------

class Cases:
    """Case operations on one Neo4j connection (conn: uri, user, password)."""

    def __init__(self, conn: Callable[[], Dict[str, str]], driver: Callable[[], Any]):
        self._conn = conn
        self._driver = driver

    def writer(self, db: str) -> GraphWriter:
        c = self._conn()
        return GraphWriter(c["uri"], c["user"], c["password"], db)

    def all_databases(self) -> List[str]:
        with self._driver().session(database="system") as s:
            return [r["name"] for r in s.run("SHOW DATABASES YIELD name RETURN DISTINCT name")]

    def delete_case(self, db: str, remove_results: bool = False) -> Dict[str, Any]:
        """Drop the case database (DROP DATABASE). The uploaded CSV
        (dataset/uploads) is kept. remove_results: the case's files in
        results/ are deleted too (see result_files); otherwise kept."""
        config.check_database_name(db)
        with _jobs_lock:
            running = active_job(db)
            if running:
                raise CaseError(f"'{db}' is busy with a job ({running.kind}); wait until it has finished.", 409)
        if db not in self.all_databases():
            raise CaseError(f"Case '{db}' does not exist.", 404)
        files: List[Path] = []
        if remove_results:
            writer = self.writer(db)
            try:
                info = writer.get_case() or {}
            finally:
                writer.close()
            files = result_files(info)
        with self._driver().session(database="system") as s:
            s.run(f"DROP DATABASE `{db}` IF EXISTS WAIT 120 SECONDS").consume()
        # the webdft structure cache belongs to the database, not a result file
        from webdft import structure
        structure.remove_cache(RESULTS_DIR, db)
        removed = []
        for f in files:
            try:
                f.unlink()
                removed.append(str(f.relative_to(PROJECT_ROOT)))
            except FileNotFoundError:
                pass
        return {"db": db, "deleted": True, "removed_files": removed}

    def case_info(self, db: str) -> Dict[str, Any]:
        config.check_database_name(db)
        writer = self.writer(db)
        try:
            info = writer.get_case()
        finally:
            writer.close()
        job = active_job(db)
        return {"db": db, "case": info or None, "job": job.to_dict() if job else None}

    def _case(self, writer: GraphWriter) -> Dict[str, Any]:
        info = writer.get_case()
        if not info:
            raise CaseError("This case has no metadata (:Case node). Import it again with timeline2graphdft "
                            "or from New case.", 409)
        return info

    # -- 1. upload + import -------------------------------------------------
    async def upload(self, name: str, decode: bool, body, overwrite: bool = False) -> Job:
        """Save the uploaded CSV (body: async iterator of bytes), create the
        database and start the import job. overwrite: an existing case of that
        name is replaced (its database is dropped and made again)."""
        slug = case_slug(name)
        db = database_for(slug)
        exists = db in self.all_databases()
        if exists and not overwrite:
            raise CaseError(f"Case '{db}' already exists. Choose another name, or overwrite it.", 409)
        running = active_job(db)
        if running:
            raise CaseError(f"'{db}' is busy with a job ({running.kind}); wait until it has finished.", 409)

        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        target = UPLOAD_DIR / f"{slug}.csv"
        part = target.with_suffix(".csv.part")
        size = 0
        try:
            with open(part, "wb") as f:
                async for chunk in body:
                    f.write(chunk)
                    size += len(chunk)
            if size == 0:
                raise CaseError("The uploaded file is empty.")
            check_plaso_header(part)
            part.replace(target)
        finally:
            if part.exists():
                part.unlink()
        UPLOAD_COPY_DIR.mkdir(parents=True, exist_ok=True)
        copy = UPLOAD_COPY_DIR / target.name
        copy_part = copy.with_suffix(".csv.part")
        shutil.copyfile(target, copy_part)
        copy_part.replace(copy)
        return self.start_import(db, target, decode, replace=exists)

    def start_import(self, db: str, csv_path: Path, decode: bool, replace: bool = False) -> Job:
        """replace: drop the existing database first (overwrite); its graph and
        analysis are gone, files in results/ stay."""
        steps = ["Create database", "Read log", "Write graph"]

        def work(job: Job) -> Dict[str, Any]:
            with self._driver().session(database="system") as s:
                if replace:
                    job.set_step(0, f"Replacing database {db}…")
                    s.run(f"DROP DATABASE `{db}` IF EXISTS WAIT 120 SECONDS").consume()
                    from webdft import structure   # its structure cache belongs to the old graph
                    structure.remove_cache(RESULTS_DIR, db)
                    job.write(f"Old database {db} dropped")
                job.set_step(0, f"Creating database {db}…")
                s.run(f"CREATE DATABASE `{db}` IF NOT EXISTS WAIT 120 SECONDS").consume()
            job.set_step(1, f"Reading {csv_path.name}…")
            extractor = Extractor(config.TEMPLATES_DIR, decode=decode)
            records = read_records(str(csv_path), extractor)
            job.write(f"{len(records)} log lines read")
            job.set_step(2, f"Writing {len(records):,} events to the graph…")
            writer = self.writer(db)
            try:
                if writer.count_nodes():
                    writer.reset()
                writer.ensure_constraints()
                stats = writer.write_records(records)
                writer.set_case(cases.import_props(db, str(csv_path), len(records), decode))
            finally:
                writer.close()
            for key, value in stats.items():
                job.write(f"  {key:<28} {value}")
            return {"summary": f"Imported {len(records):,} log lines", "events": len(records)}

        return start_job(db, "import", steps, work)

    # -- 2. anomaly detection -----------------------------------------------
    def start_detect(self, db: str, rule_source: str) -> Job:
        config.check_database_name(db)
        if rule_source not in pipeline.RULE_SOURCES:
            raise CaseError(f"Unknown rule source '{rule_source}'.")
        steps = ["Read log", "Load rules", "Match rules", "Write results"]

        def work(job: Job) -> Dict[str, Any]:
            writer = self.writer(db)
            try:
                info = self._case(writer)
                csv_path = Path(info["source_csv"])
                if not csv_path.exists():
                    raise CaseError(f"The log file of this case is missing: {csv_path}", 409)
                decode = bool(info.get("decode"))

                job.set_step(0, f"Reading {csv_path.name}{' (decoding payloads)' if decode else ''}…")
                low = pipeline.build_low_timeline(str(csv_path), decode=decode)

                job.set_step(1, f"Loading {rule_source} rules…")
                rules = pipeline.load_rules(rule_source)
                if not rules:
                    raise CaseError("No rule could be loaded.")
                job.write(f"{len(rules)} rules loaded")

                def progress(i, n, title):
                    job.step, job.progress = 2, i / n
                    job.text = f"Matching rule {i}/{n}: {title}"

                job.set_step(2, f"Matching {len(rules)} rules…", 0.0)
                merged = pipeline.detect(low, rules, progress=progress)

                job.set_step(3, "Writing results…")
                out_json = None
                rows: Dict[str, Dict] = {}
                if merged is not None:
                    out_dir = results_dir_for(csv_path)
                    out_dir.mkdir(parents=True, exist_ok=True)
                    stem = pipeline.output_stem(str(csv_path), rule_source, decode)
                    out_json = out_dir / f"{stem}.json"
                    pipeline.write_timeline(merged, str(out_json))
                    pipeline.write_timeline(merged, str(out_dir / f"{stem}.csv"))
                    rows = pipeline.timeline_rows(merged)
                    job.write(f"Saved {out_json} and .csv")
                writer.clear_detection()
                detected = writer.annotate_events(list(rows.values()))
                writer.set_case(cases.detection_props(rule_source, detected, str(out_json) if out_json else None))
            finally:
                writer.close()
            return {"summary": f"Detected {detected:,} events with {rule_source} rules "
                               f"({len(rows) - detected:,} {pipeline.UNRECOGNIZED})",
                    "events": detected}

        return start_job(db, "detect", steps, work)

    # -- 3. event reconstruction ---------------------------------------------
    def start_reconstruct(self, db: str, levels: Optional[List[str]] = None) -> Job:
        """levels: event levels to include (pipeline.HLE_LEVELS; None = all)."""
        config.check_database_name(db)
        if levels is not None:
            try:
                levels = pipeline.check_levels(levels)
            except ValueError as err:
                raise CaseError(str(err))
            if len(levels) == len(pipeline.HLE_LEVELS):
                levels = None   # everything included = the plain reconstruction
        steps = ["Group events", "Write high-level events"]

        def work(job: Job) -> Dict[str, Any]:
            writer = self.writer(db)
            try:
                info = self._case(writer)
                if info.get("stage") not in ("detected", "reconstructed"):
                    raise CaseError("Run anomaly detection first.", 409)
                job.set_step(0, "Grouping adjacent events with the same type…")
                out = info.get("detection_output")
                rows = pipeline.read_rows_json(out) if out else {}
                if levels is not None:
                    job.write(f"Including levels: {', '.join(levels)}")
                grouped = pipeline.reconstruct(pipeline.timeline_from_rows(rows), levels)
                grouped_rows = pipeline.timeline_rows(grouped, grouped=True)
                included = sum(row["count"] for row in grouped_rows.values())
                grouped_json = pipeline.grouped_path(out) if out else None

                job.set_step(1, f"Writing {len(grouped_rows):,} high-level events…")
                writer.clear_hle()
                # member ids straight from the grouping (the rows list only first/last)
                stats = writer.import_hle(list(grouped_rows.values()), [ev.ids for ev in grouped.events])
                # files only once the graph has them: a failed write keeps the
                # grouped output of the reconstruction still in the graph
                if grouped_json:
                    for target in (grouped_json, str(Path(grouped_json).with_suffix(".csv"))):
                        try:
                            pipeline.write_timeline(grouped, target, grouped=True)
                        except PermissionError:
                            raise CaseError(f"Cannot write {target}: it is open in another program "
                                            "(e.g. Excel). Close it and build again.", 409)
                    job.write(f"Saved {grouped_json} and .csv")
                writer.set_case(cases.reconstruction_props(len(grouped_rows), grouped_json,
                                                           levels, included))
            finally:
                writer.close()
            for key, value in stats.items():
                job.write(f"  {key:<28} {value}")
            source = (f"{included:,} of {len(rows):,} events" if included != len(rows)
                      else f"{len(rows):,} events")
            return {"summary": f"Built {len(grouped_rows):,} high-level events from {source}",
                    "hle": len(grouped_rows)}

        return start_job(db, "reconstruct", steps, work)

    # -- export -----------------------------------------------------------------
    def export(self, db: str, fmt: str, rows_kind: Optional[str] = None):
        """(filename, text, path) in the CLI output format: path = a result file
        sent as it is (text None), else the text built here. Without rows_kind, the
        case's current stage: detected -> the SigmaDFT output; reconstructed -> the
        grouped output. rows_kind (the web timeline tabs): 'events' -> the SigmaDFT
        output, 'hles' -> the grouped output. A case not detected yet has no export
        (409): its rows would have to be built from the whole CSV in memory."""
        config.check_database_name(db)
        if fmt not in ("json", "csv"):
            raise CaseError("Format must be json or csv.")
        if rows_kind not in (None, "events", "hles"):
            raise CaseError("Rows must be events or hles.")
        if active_job(db):
            raise CaseError("Wait until the running job of this case has finished.", 409)
        writer = self.writer(db)
        try:
            info = self._case(writer)
        finally:
            writer.close()
        stage = info.get("stage")
        if stage not in ("detected", "reconstructed"):
            raise CaseError("Nothing to export yet: run anomaly detection first.", 409)
        if rows_kind == "hles" and stage != "reconstructed":
            raise CaseError("No high-level events yet: run event reconstruction first.", 409)
        if rows_kind == "events" and stage == "reconstructed":
            stage = "detected"
        csv_path = Path(info["source_csv"])
        # After detection / reconstruction the result files exist in results/ (written
        # by the job or the CLI, JSON + CSV with the same stem): sent from disk, not
        # loaded, since the detection output of a large case is hundreds of MB
        # (sigmadft-kyoushi: 609 MB JSON). The same bytes the export used to build.
        source = (info.get("grouped_output") if stage == "reconstructed"
                  else info.get("detection_output") if stage == "detected" else None)
        if source:
            ready = Path(source) if fmt == "json" else Path(source).with_suffix(".csv")
            if ready.is_file():
                return ready.name, None, ready
        grouped = False
        if stage == "reconstructed":
            source = info.get("grouped_output")
            rows = pipeline.read_rows_json(source) if source else {}
            stem = Path(source).stem if source else f"{_stem(info, csv_path)}_grouped"
            grouped = True
        else:   # detected
            source = info.get("detection_output")
            rows = pipeline.read_rows_json(source) if source else {}
            stem = Path(source).stem if source else _stem(info, csv_path)

        buffer = io.StringIO()
        if fmt == "json":
            pipeline.write_rows_json(rows, buffer)
            # Same bytes as the CLI file: a text-mode file uses the OS line ending
            text = buffer.getvalue().replace("\n", os.linesep)
        else:
            pipeline.write_rows_csv(rows, buffer, grouped=grouped)
            text = buffer.getvalue()
        return f"{stem}.{fmt}", text, None


    # -- timeline ---------------------------------------------------------------
    def timeline(self, db: str, event_ids: List[int], hle_ids: List[int]) -> Dict[str, Any]:
        """Rows for the web timeline, in the CLI output format (pipeline.FIELDS), of
        the requested events and high-level events only (the browser asks for the
        nodes of its graph): a case of a few hundred thousand lines does not fit in
        memory as rows. events = the SigmaDFT output row of each line once detected
        (read by offset from the detection JSON), before that the '-' row built from
        the Event node (as pipeline.undetected_rows does from the CSV); hles = rows
        of the grouped output once reconstructed. Each row carries _order, its
        position in the output (a list, compared element by element)."""
        config.check_database_name(db)
        writer = self.writer(db)
        try:
            info = self._case(writer)
        finally:
            writer.close()
        stage = info.get("stage")
        detection = info.get("detection_output")
        events: List[Dict[str, Any]] = []
        if event_ids:
            if stage in ("detected", "reconstructed") and detection:
                events = _rows_by_id(detection, event_ids)
            else:
                events = self._undetected_rows(db, event_ids, bool(info.get("decode")))
        hles: List[Dict[str, Any]] = []
        grouped = info.get("grouped_output")
        if hle_ids and stage == "reconstructed" and grouped:
            hles = [_new_grouped_row(row) for row in _rows_by_id(grouped, hle_ids)]
        return {"stage": stage, "fields": pipeline.FIELDS, "grouped_fields": pipeline.GROUPED_FIELDS,
                "hles_available": stage == "reconstructed", "events": events, "hles": hles}

    def _undetected_rows(self, db: str, event_ids: List[int], decode: bool) -> List[Dict[str, Any]]:
        """'-' rows (pipeline.undetected_rows) of the given lines, from their Event
        nodes (timeline2graphdft keeps the CSV columns and decoded_payload), ordered like
        the output: by date (unparseable = 1970-01-01), then line id."""
        query = ("MATCH (e:Event) WHERE e.event_id IN $ids "
                 "RETURN e.event_id AS id, e.datetime AS dt, e.message AS message, "
                 "e.decoded_payload AS decoded, e.source AS source, e.source_long AS source_long, "
                 "e.parser AS parser, e.display_name AS display_name")
        rows = []
        with self._driver().session(database=db, default_access_mode=READ_ACCESS) as s:
            for r in s.run(query, ids=event_ids):
                evidence = r["message"]
                if decode and r["decoded"]:
                    evidence = f"{evidence} [DECODED: {r['decoded']}]"
                row = {
                    "id": r["id"],
                    "date_time_min": r["dt"],
                    "date_time_max": r["dt"],
                    "evidence_message": evidence,
                    "plugin": f"{r['source']}-{r['source_long']}-{r['parser']}",
                    "files": r["display_name"],
                }
                row.update({field: pipeline.NOT_ANALYZED for field in pipeline.ANALYSIS_FIELDS})
                row = {field: row[field] for field in pipeline.FIELDS}
                row["_order"] = [_epoch(r["dt"]), r["id"]]
                rows.append(row)
        rows.sort(key=lambda row: row["_order"])
        return rows


def _new_grouped_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """A row of an older grouped file (whole ids list) in the current columns
    (first_event_id, last_event_id), as the timeline shows them."""
    ids = row.pop("ids", None)
    if ids and "first_event_id" not in row:
        row["first_event_id"], row["last_event_id"] = ids[0], ids[-1]
    return row


def _epoch(value: Any) -> float:
    """Sort key of a row date as in pipeline.undetected_rows (unparseable = 1970-01-01)."""
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return 0.0
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.timestamp()


# Byte offsets of the records of an output JSON ({"0": {...}, "1": {...}} written by
# pipeline.write_rows_json with indent 4), so single rows are read without loading
# the file: path -> ((mtime, size), {row id: order}, starts, ends). Built on first use.
_row_index: Dict[str, Any] = {}
_row_index_lock = threading.Lock()
_RECORD_START = re.compile(rb'^    "(\d+)": \{\s*$')
_RECORD_ID = re.compile(rb'^        "id": (-?\d+),?\s*$')
_RECORD_END = re.compile(rb"^    \},?\s*$")


def _build_row_index(path: str):
    order: Dict[int, int] = {}
    starts, ends = array("q"), array("q")
    pos = 0
    start = None
    expect_id = False
    with open(path, "rb") as f:
        for line in f:
            # most lines are fields (indented 8+): only the 5th byte is looked at
            if not expect_id and line[4:5] not in (b'"', b"}"):
                pos += len(line)
                continue
            if expect_id:
                m = _RECORD_ID.match(line)
                if not m:
                    return None   # not the expected layout
                order[int(m.group(1))] = len(starts)
                starts.append(start)
                expect_id = False
            elif start is None and _RECORD_START.match(line):
                start = pos + line.index(b"{")
                expect_id = True
            elif start is not None and _RECORD_END.match(line):
                ends.append(pos + line.index(b"}") + 1)
                start = None
            pos += len(line)
    if len(starts) != len(ends):
        return None
    return order, starts, ends


def _row_index_of(path: str):
    """(order, starts, ends) of an output JSON (cached per path + mtime/size), or
    None if its layout is not the indented one."""
    try:
        stat = os.stat(path)
    except OSError:
        raise CaseError(f"The result file of this case is missing: {path}", 409)
    key = (stat.st_mtime_ns, stat.st_size)
    with _row_index_lock:
        cached = _row_index.get(path)
        if not cached or cached[0] != key:
            built = _build_row_index(path)
            cached = (key, built)
            _row_index[path] = cached
    return cached[1]


def row_positions(path: str) -> Optional[Dict[int, int]]:
    """Position (0-based) of each row id in an output JSON, None if unreadable."""
    try:
        built = _row_index_of(path)
    except CaseError:
        return None
    if built is None:
        try:
            return {row.get("id"): i for i, row in enumerate(pipeline.read_rows_json(path).values())}
        except (OSError, ValueError):
            return None
    return built[0]


def _rows_by_id(path: str, ids: List[int]) -> List[Dict[str, Any]]:
    """Rows of an output JSON with the given ids, in output order, each with _order.
    Falls back to reading the whole file if its layout is not the indented one."""
    built = _row_index_of(path)
    wanted = set(ids)
    if built is None:   # unexpected layout: read it all
        rows = [dict(row, _order=[i]) for i, row in enumerate(pipeline.read_rows_json(path).values())]
        return [row for row in rows if row.get("id") in wanted]
    order, starts, ends = built
    picks = sorted(order[i] for i in wanted if i in order)
    rows = []
    with open(path, "rb") as f:
        for i in picks:
            f.seek(starts[i])
            row = json.loads(f.read(ends[i] - starts[i]).decode("utf-8"))
            row["_order"] = [i]
            rows.append(row)
    return rows


def _stem(info: Dict[str, Any], csv_path: Path) -> str:
    return pipeline.output_stem(str(csv_path), info.get("rule_source") or "all", bool(info.get("decode")))
