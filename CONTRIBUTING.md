# Contributing to SigmaDFT

Thank you for helping. SigmaDFT can be extended in three places, and most
contributions only touch one of them:

| You want to… | Add or change | Code changes? |
|---|---|---|
| support a new kind of log in the graph | a graph rule in `rules-graph/` and its entries in `rules-graph/_schema.yaml` | no |
| add an analysis | a folder in `src/sigmadft/analyses/` | yes, one plugin |
| detect new events | a detection rule (atlas or Sigma) in `rules-anomaly/` | no |

## Setup

```bash
conda create -n sigmadft python=3.12
conda activate sigmadft
pip install -e .
```

Set `PYTHONUTF8=1` (the output uses Unicode characters). Run the unit tests
(no Neo4j needed) from the repository root before you send a change:

```bash
python -m unittest discover -s tests -t . -v
```

## Adding a graph rule (a new kind of log)

The log graph turns each row of a Plaso CSV timeline into an event node, plus
entity nodes (IP address, user, page, …) and the relationships between them. A
**graph rule** is one YAML file in `rules-graph/` per kind of log (`web.yaml`,
`auth.yaml`, `syslog.yaml`). The **graph schema** `rules-graph/_schema.yaml`
lists every node label and relationship type of the graph, and works as a
register: each entry names the graph rules that may create it.

### 1. Write the graph rule

Create `rules-graph/<name>.yaml`. Start the file with a comment that says which
log it reads and shows one or two example messages (the `message` column).

```yaml
# vsftpd log (Plaso parser text/vsftpd)
# Example message:
#   [pid 2131] [ftp] OK LOGIN: Client "10.0.0.5"

log_type: ftp               # short name, stored on every event (log_type)
order: 40                   # rules are tried by order; the first whose detect matches is used
event_label: FTPEvent       # label of rows that match a pattern
fallback_label: SystemEvent # label of the other rows (default: event_label)

detect:                     # any parser OR any file name part (lower case)
  parser_equals: [text/vsftpd]
  filename_contains: [vsftpd]

fields:                     # extracted from every row: name: regex (group 1)
  pid: '\[pid (\d+)\]'

patterns:                   # tried in order, the first match wins
  login:
    regex: '\[(\S+)\] (OK|FAIL) LOGIN: Client "([^"]+)"'
    fields:
      user: 1                                   # regex group
      action: {group: 2, transform: lower}      # group + transform
      source_ip: 3
      service: {value: vsftpd}                  # constant
    relations:
      - {from: {IPAddress: source_ip}, type: CONNECT, to: event}
      - {from: {User: user}, type: PERFORMED, to: event}
```

- A relationship end is `event` (the row's event node) or `{Label: field}`: the
  entity node whose key is the value of that field (one node per value). When
  the field is empty, the relationship is skipped.
- Transforms: `int`, `lower`, `strip_query` (URI without `?…`), `session`.
- `known_entity_relations` links a row to entities that other rows created,
  without making new nodes: `{field: decoded_payload, type: RELATED_TO, to: User}`
  links a web request to every known user named in its decoded payload.
- Fields that are not used by a relationship stay properties of the event node.
- No Cypher goes in a graph rule: the writer builds the queries.

### 2. Register it in the schema

Every label and relationship type your rule uses must list the rule file in
its `rules`. Add the file to the entries that already exist, and add new
entries for new labels or relationships:

```yaml
nodes:
  FTPEvent:  {color: '#7b6cd9', color_dark: '#9a8ef0', rules: [ftp.yaml]}
  IPAddress: {key: ip, color: '#eda100', color_dark: '#c98500', actor: ip, rules: [web.yaml, auth.yaml, ftp.yaml]}
  User:      {key: username, color: '#e87ba4', color_dark: '#d55181', actor: user, rules: [web.yaml, auth.yaml, ftp.yaml]}
  SystemEvent: {color: '#1baf7a', color_dark: '#199e70', rules: [auth.yaml, syslog.yaml, ftp.yaml]}

relations:
  CONNECT:   {role: actor, from: IPAddress, rules: [auth.yaml, ftp.yaml]}
  PERFORMED: {role: actor, from: User,      rules: [auth.yaml, ftp.yaml]}
```

**Nodes**

| Setting | Meaning |
|---|---|
| `key` | Only for entity nodes: the property that identifies the node (one node per value) and names it in the web app. A node without `key` is an event label. |
| `color`, `color_dark` | Hex colour in the web app, in quotes (`'#2a78d6'`); `color_dark` is for the dark theme (default: `color`). Without `color` the label is grey. Pick a colour no other label uses. |
| `actor` | Only for entities that can *perform* events: a short lower-case name (`ip`, `user`). High-level events store their actors as `actor_<name>s`. |
| `rules` | The graph rule files that may create the node. |

The order of `nodes` is the main-label priority: when a node has several labels,
the first listed one gives its colour and name. Keep event labels first.

**Relations**

| `role` | Meaning | Used by |
|---|---|---|
| `actor` | who did the event: `(from)-[TYPE]->(event)`; `from` is a node with `actor` | actor profile, actors of high-level events, community hubs |
| `target` | who the event reached: `(event)-[TYPE]->(entity)` | actor profile (targets) |
| `structural` | orders or groups events rather than says who did what | left out by *Actor network only* (centrality, community, event path) |
| *(none)* | an ordinary relationship | all analyses |

`Event`, `HighLevelEvent`, `Detected`, `Case`, `NEXT`, `FOLLOWED_BY` and
`CONTAINS` belong to SigmaDFT itself and are not listed. Entries without `rules`
are only kept for databases imported by older versions.

A graph rule that uses a label or relationship it is not registered for is
refused when it is loaded, with a message such as
`ftp.yaml: node IPAddress is not registered for this rule: add ftp.yaml to nodes.IPAddress.rules in _schema.yaml`.

### 3. Check it

```bash
python -m unittest -v tests.graph.test_schema
python -m sigmadft.graph -i dataset/<your log>.csv -d sigmadft-test --dry-run
```

The schema tests load every graph rule against the schema and also fail when a
registration is not used by its rule (a stale entry after a rename), or when two
labels share a colour. `--dry-run` reads the CSV with the graph rules and prints,
without Neo4j, which rules were loaded, how many events of each label were
extracted and which patterns matched (`ftp/login`; `ftp/-` = no pattern, so the
row got the `fallback_label`).

Graph rules are data, so the graph writer, the analyses and the web app pick up
a new rule and its schema entries without code changes.

## Adding an analysis

Each analysis is one folder in `src/sigmadft/analyses/` with a `plugin.py` that
holds one subclass of `Analysis`. Copy `src/sigmadft/analyses/_template/`, follow
the checklist at the top of its `plugin.py`, and add the tests in
`tests/analyses/test_<folder>.py`. The plugin is found automatically; the web app
and `python -m sigmadft.analyses` list and run it.

## Adding a detection rule

Detection rules are not part of this repository: `rules-anomaly/atlas/` is a
clone of https://github.com/forensic-timeline/atlas (mostly benign and
informational events) and `rules-anomaly/sigma/` holds Sigma rules (from
https://github.com/SigmaHQ/sigma and our own). `example-rule.yaml.example` in each
folder shows one rule with the place it comes from. Atlas rules go to the atlas
repository with their test data and unit test (see its `run_tests.py`).
