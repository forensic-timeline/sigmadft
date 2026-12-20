# src/sigmadft/graph/schema.py

"""Graph schema: the labels and relationships of the log graph.

Read from rules-graph/_schema.yaml (next to the graph templates, see
config.templates_dir()); without that file the built-in DEFAULT below is used,
which is the same as the shipped file. Everything that needs to know the labels
reads it from here: the extractor (template checks), the writer (constraints,
HLE actors), the analyses (actors, targets, structural relationships) and the
web app (GET /api/schema: main label order, colours, captions, event labels).

The file has two sections, nodes and relations. Each entry lists in `rules` the
graph rule files (rules-graph/*.yaml) that may create it, a register: a graph
rule that uses a label or relationship it is not registered for is refused when
it is loaded. A node or relationship without rules is created by no graph rule
(databases of older versions).

Core parts of SigmaDFT stay in the code and are not in the file: the labels
Event, HighLevelEvent, Detected and Case, and the relationships NEXT, CONTAINS
and FOLLOWED_BY.
"""

import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

SCHEMA_FILE = "_schema.yaml"
VERSION = 1
# Colour of HighLevelEvent (core label) in the light and dark theme of the web app
HLE_COLOR = {"light": "#6250d6", "dark": "#9085e9"}
CORE_LABELS = ("Event", "HighLevelEvent", "Detected", "Case")
CORE_STRUCTURAL = ("NEXT", "FOLLOWED_BY", "CONTAINS")   # written by SigmaDFT itself
NODE_KEYS_CORE = {"Event": "event_id", "HighLevelEvent": "hle_id"}

_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_REL = re.compile(r"^[A-Z][A-Z0-9_]*$")
_ACTOR = re.compile(r"^[a-z][a-z0-9_]*$")
_HEX = re.compile(r"^#[0-9a-fA-F]{6}$")
_RULE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*\.yaml$")
ROLES = ("actor", "target", "structural")

# Same content as rules-graph/_schema.yaml
DEFAULT = {
    "version": 1,
    "nodes": {
        "HTTPRequest": {"color": "#2a78d6", "color_dark": "#3987e5", "rules": ["web.yaml"]},
        "AuthEvent": {"color": "#eb6834", "color_dark": "#d95926", "rules": ["auth.yaml"]},
        "SystemEvent": {"color": "#1baf7a", "color_dark": "#199e70", "rules": ["auth.yaml", "syslog.yaml"]},
        "IPAddress": {"key": "ip", "color": "#eda100", "color_dark": "#c98500", "actor": "ip",
                      "rules": ["web.yaml", "auth.yaml"]},
        "User": {"key": "username", "color": "#e87ba4", "color_dark": "#d55181", "actor": "user",
                 "rules": ["web.yaml", "auth.yaml"]},
        "Page": {"key": "path", "color": "#008300", "color_dark": "#0ca30c", "rules": ["web.yaml"]},
        "UserAgent": {"key": "value", "color": "#e34948", "color_dark": "#e66767"},
        "Service": {"key": "name"},
        "LogFile": {"key": "path"},
    },
    "relations": {
        "REQUEST": {"role": "actor", "from": "IPAddress", "rules": ["web.yaml"]},
        "CONNECT": {"role": "actor", "from": "IPAddress", "rules": ["auth.yaml"]},
        "PERFORMED": {"role": "actor", "from": "User", "rules": ["auth.yaml"]},
        "RUN_AS": {"role": "target", "rules": ["auth.yaml"]},
        "RELATED_TO": {"role": "target", "rules": ["web.yaml"]},
        "TO_PAGE": {"rules": ["web.yaml"]},
        "FROM_FILE": {"role": "structural"},
    },
}


class SchemaError(ValueError):
    """The schema file is not valid, or a graph rule uses a label or relationship
    the schema does not register for it (the message names the file and the part)."""


class Schema:
    """A checked graph schema (see the module doc and rules-graph/_schema.yaml)."""

    def __init__(self, data: Dict, source: str = "built-in"):
        self.source = source
        self.data = data
        where = source
        if not isinstance(data, dict):
            raise SchemaError(f"{where}: the schema must be a mapping")
        if data.get("version", VERSION) != VERSION:
            raise SchemaError(f"{where}: unsupported version {data.get('version')!r} "
                              f"(expected {VERSION})")
        unknown = set(data) - {"version", "nodes", "relations"}
        if unknown:
            raise SchemaError(f"{where}: unknown section(s) {', '.join(sorted(unknown))}")
        self.nodes: Dict[str, Dict] = self._nodes(data.get("nodes"))
        self.relations: Dict[str, Dict] = self._relations(data.get("relations"))

    # ---------------------------------------------------------------- parsing

    def _rules(self, opts: Dict, where: str) -> Tuple[str, ...]:
        rules = opts.get("rules") or []
        if not isinstance(rules, list) or not all(isinstance(r, str) and _RULE.match(r) for r in rules):
            raise SchemaError(f"{where}.rules must be a list of graph rule files "
                              f"(e.g. [web.yaml, auth.yaml]), not {rules!r}")
        if len(set(rules)) != len(rules):
            raise SchemaError(f"{where}.rules lists a file twice")
        return tuple(rules)

    def _nodes(self, spec) -> Dict[str, Dict]:
        where = f"{self.source}: nodes"
        if not isinstance(spec, dict) or not spec:
            raise SchemaError(f"{where} must map a node label to its settings")
        out: Dict[str, Dict] = {}
        kinds: Dict[str, str] = {}
        for label, opts in spec.items():
            opts = opts or {}
            w = f"{where}.{label}"
            if not isinstance(label, str) or not _NAME.match(label):
                raise SchemaError(f"{where}: invalid label name {label!r}")
            if label in CORE_LABELS:
                raise SchemaError(f"{where}: {label} is a core label of SigmaDFT")
            if not isinstance(opts, dict):
                raise SchemaError(f"{w} must be a mapping")
            extra = set(opts) - {"key", "color", "color_dark", "actor", "rules"}
            if extra:
                raise SchemaError(f"{w}: unknown setting(s) {', '.join(sorted(extra))}")
            for name in ("color", "color_dark"):
                color = opts.get(name)
                if color is not None and (not isinstance(color, str) or not _HEX.match(color)):
                    raise SchemaError(f"{w}.{name} must be a hex colour such as "
                                      f"'#2a78d6' (in quotes), not {color!r}")
            if opts.get("color_dark") is not None and opts.get("color") is None:
                raise SchemaError(f"{w}: color_dark needs color")
            key = opts.get("key")
            if key is not None and (not isinstance(key, str) or not _NAME.match(key)):
                raise SchemaError(f"{w}.key must be a property name, not {key!r}")
            kind = opts.get("actor")
            if kind is not None:
                if key is None:
                    raise SchemaError(f"{w}: only an entity node (with a key) can be an actor")
                if not isinstance(kind, str) or not _ACTOR.match(kind):
                    raise SchemaError(f"{w}.actor must be a short lower-case name "
                                      f"(e.g. ip, user), not {kind!r}")
                if kind in kinds:
                    raise SchemaError(f"{w}.actor: {kind!r} is also the actor of {kinds[kind]}")
                kinds[kind] = label
            out[label] = {**opts, "rules": self._rules(opts, w)}
        return out

    def _relations(self, spec) -> Dict[str, Dict]:
        where = f"{self.source}: relations"
        if not isinstance(spec, dict):
            raise SchemaError(f"{where} must map a relationship type to its settings")
        out: Dict[str, Dict] = {}
        for rel, opts in spec.items():
            opts = opts or {}
            w = f"{where}.{rel}"
            if not isinstance(rel, str) or not _REL.match(rel):
                raise SchemaError(f"{where}: invalid relationship type {rel!r} (use UPPER_CASE)")
            if rel in CORE_STRUCTURAL:
                raise SchemaError(f"{where}: {rel} is a core relationship of SigmaDFT")
            if not isinstance(opts, dict):
                raise SchemaError(f"{w} must be a mapping")
            extra = set(opts) - {"role", "from", "rules"}
            if extra:
                raise SchemaError(f"{w}: unknown setting(s) {', '.join(sorted(extra))}")
            role = opts.get("role")
            if role is not None and role not in ROLES:
                raise SchemaError(f"{w}.role must be one of {', '.join(ROLES)} "
                                  f"(or left out for an ordinary relationship), not {role!r}")
            start = opts.get("from")
            if role == "actor":
                node = self.nodes.get(start)
                if node is None or not node.get("actor"):
                    raise SchemaError(f"{w}.from must name a node with an 'actor' setting, "
                                      f"not {start!r}")
            elif start is not None:
                raise SchemaError(f"{w}.from is only for role: actor")
            out[rel] = {**opts, "rules": self._rules(opts, w)}
        for label, node in self.nodes.items():
            if node.get("actor") and not any(r.get("from") == label for r in out.values()):
                raise SchemaError(f"{self.source}: nodes.{label} is an actor but no relationship "
                                  f"has role: actor, from: {label}")
        return out

    # ---------------------------------------------------------------- register

    def check_node(self, rule: str, label: str, entity: bool) -> str:
        """The key property of an entity label (entity=True) or the label of an
        event (entity=False) that graph rule `rule` may create; SchemaError
        when the label is not registered for it."""
        node = self.nodes.get(label)
        what = "entity" if entity else "event"
        if node is None or bool(node.get("key")) != entity:
            raise SchemaError(f"{rule}: {label!r} is not an {what} node of {SCHEMA_FILE} "
                              f"(nodes)")
        if rule not in node["rules"]:
            raise SchemaError(f"{rule}: node {label} is not registered for this rule: "
                              f"add {rule} to nodes.{label}.rules in {SCHEMA_FILE}")
        return node.get("key") or label

    def check_relation(self, rule: str, rel: str) -> None:
        """SchemaError when graph rule `rule` may not write relationship `rel`."""
        spec = self.relations.get(rel)
        if spec is None:
            raise SchemaError(f"{rule}: relationship {rel} is not in {SCHEMA_FILE} (relations)")
        if rule not in spec["rules"]:
            raise SchemaError(f"{rule}: relationship {rel} is not registered for this rule: "
                              f"add {rule} to relations.{rel}.rules in {SCHEMA_FILE}")

    # ---------------------------------------------------------------- derived

    @property
    def events(self) -> Dict[str, Dict]:
        """Event labels graph rules create (nodes without a key, with rules)."""
        return {l: n for l, n in self.nodes.items() if not n.get("key") and n["rules"]}

    @property
    def entities(self) -> Dict[str, Dict]:
        """Entity labels graph rules create (nodes with a key, with rules)."""
        return {l: n for l, n in self.nodes.items() if n.get("key") and n["rules"]}

    @property
    def legacy(self) -> Dict[str, Dict]:
        """Labels no graph rule creates (databases of older versions)."""
        return {l: n for l, n in self.nodes.items() if not n["rules"]}

    @property
    def actor_kinds(self) -> Dict[str, str]:
        """Actor label -> kind (ip, user): HLE properties actor_<kind>s."""
        return {l: n["actor"] for l, n in self.nodes.items() if n.get("actor")}

    @property
    def actor_relations(self) -> Dict[str, Tuple[str, ...]]:
        """Actor label -> relationship types from it to the events it performs."""
        out: Dict[str, List[str]] = {}
        for rel, spec in self.relations.items():
            if spec.get("role") == "actor":
                out.setdefault(spec["from"], []).append(rel)
        return {l: tuple(out[l]) for l in self.actor_kinds if l in out}

    @property
    def target_relations(self) -> Tuple[str, ...]:
        return tuple(r for r, s in self.relations.items() if s.get("role") == "target")

    @property
    def structural_relations(self) -> Tuple[str, ...]:
        """NEXT, FOLLOWED_BY, CONTAINS plus the relationships with role: structural."""
        return CORE_STRUCTURAL + tuple(
            r for r, s in self.relations.items() if s.get("role") == "structural")

    @property
    def event_labels(self) -> Tuple[str, ...]:
        """Event sub-labels graph rules may give (without the core label Event)."""
        return tuple(self.events)

    @property
    def entity_keys(self) -> Dict[str, str]:
        """Entity label -> unique key property (nodes created by graph rules)."""
        return {label: spec["key"] for label, spec in self.entities.items()}

    @property
    def node_keys(self) -> Dict[str, str]:
        """Label -> key property of every node the writer creates."""
        return {**NODE_KEYS_CORE, **self.entity_keys}

    @property
    def label_order(self) -> List[str]:
        """Main label priority: the first of these a node has is its main label."""
        return (["HighLevelEvent"] + list(self.events) + list(self.entities)
                + list(self.legacy) + ["Event"])

    @property
    def colors(self) -> Dict[str, Dict[str, str]]:
        """Theme (light, dark) -> label -> hex colour. color_dark defaults to
        color; labels without a colour are drawn grey."""
        out = {theme: {"HighLevelEvent": hex_} for theme, hex_ in HLE_COLOR.items()}
        for part in (self.events, self.entities, self.legacy):
            for label, spec in part.items():
                if spec.get("color") is not None:
                    out["light"][label] = spec["color"].lower()
                    out["dark"][label] = (spec.get("color_dark") or spec["color"]).lower()
        return out

    @property
    def caption_keys(self) -> Dict[str, str]:
        """Label -> property holding the node name (entities and legacy labels)."""
        return {label: spec["key"] for part in (self.entities, self.legacy)
                for label, spec in part.items()}

    @property
    def actor_labels(self) -> Tuple[str, ...]:
        """Entity labels that can act on events (IPAddress, User)."""
        return tuple(self.actor_relations)

    @property
    def all_event_labels(self) -> Tuple[str, ...]:
        """Labels that mark a low-level event node (sub-labels + Event)."""
        return self.event_labels + ("Event",)

    def to_json(self) -> Dict:
        """What the web app needs (GET /api/schema)."""
        return {
            "version": VERSION,
            "source": self.source,
            "hash": self.hash,
            "label_order": self.label_order,
            "colors": self.colors,
            "caption_keys": self.caption_keys,
            "event_labels": list(self.all_event_labels),
            "entity_labels": list(self.entities),
            "actor_labels": list(self.actor_labels),
            "actor_kinds": self.actor_kinds,
            "actor_relations": {k: list(v) for k, v in self.actor_relations.items()},
            "target_relations": list(self.target_relations),
            "structural_relations": list(self.structural_relations),
        }

    @property
    def hash(self) -> str:
        """Short hash of the schema content (cache stamps follow it)."""
        text = json.dumps(self.data, sort_keys=True, ensure_ascii=True)
        return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------- loading

_cache: Dict[str, Tuple[Optional[float], Schema]] = {}


def load(folder: Optional[Path] = None) -> Schema:
    """The schema of this rules-graph folder (default: config.templates_dir()).
    Read again when the file changes; built-in DEFAULT when there is no file."""
    if folder is None:
        from sigmadft.graph import config
        folder = config.templates_dir()
    path = Path(folder) / SCHEMA_FILE
    try:
        mtime: Optional[float] = path.stat().st_mtime
    except OSError:
        mtime = None
    cached = _cache.get(str(path))
    if cached and cached[0] == mtime:
        return cached[1]
    if mtime is None:
        schema = Schema(DEFAULT)
    else:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise SchemaError(f"{path}: not valid YAML: {exc}") from exc
        schema = Schema(data, source=str(path))
    _cache[str(path)] = (mtime, schema)
    return schema


def current() -> Schema:
    """The schema in use (the rules-graph folder found by config.templates_dir())."""
    return load()
