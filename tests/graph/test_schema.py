"""Graph schema (rules-graph/_schema.yaml) and its register of graph rules.

Checks that the shipped schema is valid and matches the graph rules in
rules-graph/: every rule loads, every label and relationship a rule uses is
registered for it, and every registration is used by its rule. Run after
changing the schema or adding a graph rule. No Neo4j needed.
"""

import copy
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

from sigmadft.graph import schema as graph_schema
from sigmadft.graph.extractor import Extractor

RULES = Path(__file__).resolve().parents[2] / "rules-graph"


def used_by(template):
    """Node labels and relationship types one loaded graph rule uses."""
    nodes = {template.event_label, template.fallback_label}
    rels = set()
    specs = list(template.relations)
    for p in template.patterns:
        specs += p.relations
    for r in specs:
        rels.add(r.type)
        nodes.update(e.label for e in (r.start, r.end) if e.label)
    for k in template.known:
        rels.add(k.type)
        nodes.add(k.label)
    return nodes, rels


class ShippedSchemaTest(unittest.TestCase):
    """The schema file and the graph rules in rules-graph/."""

    @classmethod
    def setUpClass(cls):
        cls.data = yaml.safe_load((RULES / graph_schema.SCHEMA_FILE).read_text(encoding="utf-8"))
        cls.schema = graph_schema.load(RULES)
        cls.extractor = Extractor(RULES, decode=False)

    def test_file_matches_builtin_copy(self):
        # schema.py DEFAULT is used when the file is missing: keep both the same
        self.assertEqual(self.data, graph_schema.DEFAULT)

    def test_every_rule_loads(self):
        files = sorted(p.name for p in RULES.glob("*.yaml") if not p.name.startswith("_"))
        self.assertEqual(sorted(t.source for t in self.extractor.templates), files)
        self.assertTrue(files)

    def test_registered_rules_exist(self):
        files = {p.name for p in RULES.glob("*.yaml") if not p.name.startswith("_")}
        for part in ("nodes", "relations"):
            for name, spec in getattr(self.schema, part).items():
                for rule in spec["rules"]:
                    self.assertIn(rule, files, f"{part}.{name}.rules: no rules-graph/{rule}")

    def test_registrations_are_used(self):
        # a registration its rule does not use is stale (renamed or removed)
        used_nodes, used_rels = {}, {}
        for t in self.extractor.templates:
            nodes, rels = used_by(t)
            for n in nodes:
                used_nodes.setdefault(n, set()).add(t.source)
            for r in rels:
                used_rels.setdefault(r, set()).add(t.source)
        for label, spec in self.schema.nodes.items():
            for rule in spec["rules"]:
                self.assertIn(rule, used_nodes.get(label, set()),
                              f"nodes.{label}.rules lists {rule}, which does not use {label}")
        for rel, spec in self.schema.relations.items():
            for rule in spec["rules"]:
                self.assertIn(rule, used_rels.get(rel, set()),
                              f"relations.{rel}.rules lists {rule}, which does not use {rel}")

    def test_colours_are_distinct(self):
        for theme, colors in self.schema.colors.items():
            values = list(colors.values())
            self.assertEqual(len(values), len(set(values)), f"two labels share a {theme} colour")

    def test_derived_values(self):
        s = self.schema
        self.assertEqual(s.label_order[0], "HighLevelEvent")
        self.assertEqual(s.label_order[-1], "Event")
        self.assertEqual(s.label_order[1:1 + len(s.events)], list(s.events))
        self.assertEqual(s.structural_relations[:3], graph_schema.CORE_STRUCTURAL)
        for label in s.actor_labels:
            self.assertIn(label, s.entities)
            self.assertTrue(s.actor_relations[label])
        self.assertEqual(set(s.node_keys) - set(s.entity_keys), {"Event", "HighLevelEvent"})
        self.assertEqual(set(s.to_json()["colors"]), {"light", "dark"})


class ValidationTest(unittest.TestCase):
    """Mistakes in the schema file are refused with a message."""

    def refused(self, change, message):
        data = copy.deepcopy(graph_schema.DEFAULT)
        change(data)
        with self.assertRaises(graph_schema.SchemaError) as cm:
            graph_schema.Schema(data)
        self.assertIn(message, str(cm.exception))

    def test_default_is_valid(self):
        graph_schema.Schema(copy.deepcopy(graph_schema.DEFAULT))

    def test_unknown_section(self):
        self.refused(lambda d: d.update(entities={}), "unknown section")

    def test_unknown_setting(self):
        self.refused(lambda d: d["nodes"]["Page"].update(colour="#000000"), "unknown setting")

    def test_colour_must_be_hex(self):
        self.refused(lambda d: d["nodes"]["Page"].update(color=3), "hex colour")
        self.refused(lambda d: d["nodes"]["Page"].update(color="008300"), "hex colour")

    def test_colour_dark_needs_colour(self):
        self.refused(lambda d: d["nodes"]["Service"].update(color_dark="#000000"), "needs color")

    def test_core_label(self):
        self.refused(lambda d: d["nodes"].update(Event={}), "core label")

    def test_core_relationship(self):
        self.refused(lambda d: d["relations"].update(NEXT={}), "core relationship")

    def test_relationship_name(self):
        self.refused(lambda d: d["relations"].update(to_page={}), "UPPER_CASE")

    def test_actor_needs_key(self):
        self.refused(lambda d: d["nodes"]["HTTPRequest"].update(actor="req"), "only an entity")

    def test_actor_kind_once(self):
        self.refused(lambda d: d["nodes"]["Page"].update(actor="ip"), "also the actor")

    def test_actor_needs_relationship(self):
        def change(d):
            d["nodes"]["Page"]["actor"] = "page"
        self.refused(change, "no relationship has role: actor")

    def test_actor_relationship_from_actor(self):
        self.refused(lambda d: d["relations"]["REQUEST"].update({"from": "Page"}), "'actor' setting")

    def test_from_only_for_actor(self):
        self.refused(lambda d: d["relations"]["RUN_AS"].update({"from": "User"}), "only for role: actor")

    def test_unknown_role(self):
        self.refused(lambda d: d["relations"]["TO_PAGE"].update(role="owner"), "role must be")

    def test_rules_are_files(self):
        self.refused(lambda d: d["nodes"]["Page"].update(rules="web.yaml"), "list of graph rule files")
        self.refused(lambda d: d["nodes"]["Page"].update(rules=["web"]), "list of graph rule files")
        self.refused(lambda d: d["nodes"]["Page"].update(rules=["web.yaml", "web.yaml"]), "twice")


class RegisterTest(unittest.TestCase):
    """A graph rule that uses what it is not registered for is refused."""

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        for f in RULES.glob("*.yaml"):
            shutil.copy(f, self.folder / f.name)

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def load_with(self, change):
        data = copy.deepcopy(graph_schema.DEFAULT)
        change(data)
        (self.folder / graph_schema.SCHEMA_FILE).write_text(yaml.safe_dump(data), encoding="utf-8")
        return Extractor(self.folder, decode=False)

    def test_shipped_register_loads(self):
        self.load_with(lambda d: None)

    def test_node_not_registered(self):
        with self.assertRaisesRegex(graph_schema.SchemaError, r"auth\.yaml: node IPAddress is not registered"):
            self.load_with(lambda d: d["nodes"]["IPAddress"]["rules"].remove("auth.yaml"))

    def test_event_not_registered(self):
        with self.assertRaisesRegex(graph_schema.SchemaError, r"syslog\.yaml: node SystemEvent"):
            self.load_with(lambda d: d["nodes"]["SystemEvent"]["rules"].remove("syslog.yaml"))

    def test_relationship_not_registered(self):
        with self.assertRaisesRegex(graph_schema.SchemaError, r"web\.yaml: relationship TO_PAGE is not registered"):
            self.load_with(lambda d: d["relations"]["TO_PAGE"]["rules"].clear())

    def test_known_entity_relationship_checked(self):
        with self.assertRaisesRegex(graph_schema.SchemaError, r"web\.yaml: relationship RELATED_TO"):
            self.load_with(lambda d: d["relations"]["RELATED_TO"]["rules"].clear())

    def test_relationship_not_in_schema(self):
        with self.assertRaisesRegex(graph_schema.SchemaError, r"auth\.yaml: relationship RUN_AS is not in"):
            self.load_with(lambda d: d["relations"].pop("RUN_AS"))

    def test_new_rule_must_register(self):
        (self.folder / "ftp.yaml").write_text(
            "log_type: ftp\norder: 40\nevent_label: SystemEvent\n"
            "detect: {filename_contains: [vsftpd]}\n", encoding="utf-8")
        with self.assertRaisesRegex(graph_schema.SchemaError, r"add ftp\.yaml to nodes\.SystemEvent\.rules"):
            self.load_with(lambda d: None)
        ext = self.load_with(lambda d: d["nodes"]["SystemEvent"]["rules"].append("ftp.yaml"))
        self.assertIn("ftp.yaml", [t.source for t in ext.templates])


if __name__ == "__main__":
    unittest.main()
