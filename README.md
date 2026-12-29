# SigmaDFT

Digital Forensics Timeline Analysis using Sigma-like rules for event reconstruction.

## Description

SigmaDFT is a Python package that analyzes digital forensics timelines using YAML-based detection rules. It processes CSV files from forensics tools like Plaso and applies custom rules to identify suspicious activities and reconstruct high-level events.

## Features

- **Timeline Analysis**: Process CSV timeline files from forensics tools
- **YAML Rules**: Use Sigma-like YAML rules for event detection  
- **Multiple Rule Sources**: Choose between [Atlas](https://github.com/forensic-timeline/atlas) rules and [SigmaHQ](https://github.com/SigmaHQ/sigma) rules (or both) through pluggable rule adapters
- **Event Reconstruction**: Convert low-level events to meaningful high-level events
- **Log Graph and Web App**: Turn a timeline and its results into a Neo4j graph and explore whole cases in the browser (cosmos.gl)
- **Analysis Plugins**: Every analysis (anomaly detection, event reconstruction, centrality, community detection, actor profile, event path) is a Python plugin, run from the web app or the command line
- **Multiple Rule Types**: Support for web activity, authentication, system changes, and security events
- **JSON / CSV Output**: Export results in structured JSON or CSV format
- **Flexible Matching**: Support regex and keyword-based event matching

## Prerequisites

- Anaconda or Miniconda
- Git
- [Neo4j](https://neo4j.com/download/) 5, only for the log graph (`sigmadft.graph`)
  and the web app (`sigmadft.web`). Each case is stored in its own database, so the
  server must support multiple databases (Enterprise edition, e.g. the local
  instance of Neo4j Desktop).

## Installation

### 1. Create and Activate Environment

```bash
# Create a new conda environment
conda create --name sigmadft python=3.12

# Activate the environment
conda activate sigmadft
```

### 2. Get the Code and the Rules

The detection rules are not part of this repository. They are data, kept in the
folder `rules-anomaly/` at the repository root, with one subfolder per rule
source. Only one example rule per source is in the repository
(`rules-anomaly/atlas/example-rule.yaml.example`,
`rules-anomaly/sigma/example-rule.yaml.example`,
`rules-anomaly/sec/example-rule.conf.example`,
`rules-anomaly/wazuh/v4/example-rule.xml.example`,
`rules-anomaly/wazuh/v5/example-rule.yaml.example`,
`rules-anomaly/coreruleset/example-rule.conf.example`, each naming the source it
comes from). The `.example` extension keeps them out of the detection; everything
else in that folder is ignored by git.

```bash
# Clone the repository
git clone https://github.com/forensic-timeline/sigmadft.git
cd sigmadft
```

The Atlas rules (rule source `atlas`, the default) come from
[forensic-timeline/atlas](https://github.com/forensic-timeline/atlas). Clone it
into `rules-anomaly/atlas`, where SigmaDFT reads them from:

```bash
git clone https://github.com/forensic-timeline/atlas.git rules-anomaly/atlas
```

The Sigma rules (rule source `sigma`, also used by `all`) are read from
`rules-anomaly/sigma/`. Pick the rule folders that fit your timeline from
[SigmaHQ `rules/`](https://github.com/SigmaHQ/sigma/tree/master/rules), for
example `linux` and `web` for Linux servers with web logs. Every `*.yml` file
under `rules-anomaly/sigma/` is loaded, in any subfolder.

Rule source `wazuh` (not part of `all`) reads [Wazuh 4](https://github.com/wazuh/wazuh/tree/v4.14.0/ruleset/rules)
rule files (`*.xml`, GPLv2), unchanged, from `rules-anomaly/wazuh/`. As in Wazuh, a
line gets one rule at most. Rules that need earlier lines (`frequency`,
`if_matched_sid`, `if_fts`) are skipped with a warning.

It also reads [Wazuh 5](https://documentation.wazuh.com/current/user-manual/data-analysis/rules.html)
rules (`*.yaml`, `*.yml`) of your own from the same folder. Fields available:
`message`, `process.name`, and for web logs `url.*`, `http.request.method`,
`http.request.referrer`, `http.response.status_code`, `user_agent.original` and
`source.ip`. A rule that needs another field is skipped with a warning.

Rule source `crs` (not part of `all`) reads the web attack rules of the
[OWASP CRS](https://github.com/coreruleset/coreruleset/tree/v4.32.0/rules) (Apache
License 2.0) from `rules-anomaly/coreruleset/`: the `*.conf` files and, in the same
folder, the `*.data` files they name. Only paranoia level 1 is used, on web access log
lines. There is no anomaly score: every rule that matches marks the line. Rules that
need the request body, cookies, uploaded files or libinjection are skipped or see only
the parts the log has.

```bash
# Download only the chosen folders of the SigmaHQ repository
git clone --depth 1 --filter=blob:none --sparse https://github.com/SigmaHQ/sigma.git sigmahq
git -C sigmahq sparse-checkout set rules/linux rules/web

# Copy them into the Sigma rule folder
mkdir -p rules-anomaly/sigma
cp -r sigmahq/rules/linux sigmahq/rules/web rules-anomaly/sigma/
```

Without this folder only `-s atlas` works.

SigmaDFT looks for the rules folder in this order: the option `-r`/`--rules`,
the environment variable `SIGMADFT_RULES`, `rules-anomaly/` in the current
folder, then `rules-anomaly/` at the repository root. So the rules can also be
kept anywhere else:

```bash
sigmadft -i timeline.csv -o results.json -s all --rules /path/to/my-rules
```

### 3. Install SigmaDFT

```bash
# Editable install (recommended): changes to the code take effect without
# reinstalling
pip install -e .
```

The rules are read from their folder on every run, so adding or changing rules
never needs a reinstall. With a regular `pip install .`, run SigmaDFT from the
repository root, or point to the rules with `--rules` or `SIGMADFT_RULES`.

### 4. Optional: Log Graph and Web App

The log graph `sigmadft.graph` (CSV timeline → Neo4j graph) and the web app
`sigmadft.web` are part of the `sigmadft` package and need extra libraries:

```bash
pip install neo4j fastapi uvicorn
```

Run the web app from the repository root (its `dataset/` and `results/` folders
are used):

```bash
# Linux / macOS / Git Bash
PYTHONUTF8=1 python -m sigmadft.web --port 8766
```

```powershell
# Windows PowerShell
$env:PYTHONUTF8 = "1"
python -m sigmadft.web --port 8766
```

Then open http://127.0.0.1:8766. Only databases named `sigmadft-<name>` are used.
From the web app you can create a case from a CSV timeline (*New case…*), run the
analyses (*Analysis*), and export the results.

#### Neo4j Connection

By default the tools connect to Neo4j with:

| Setting  | Example value           |
|----------|-------------------------|
| URI      | `bolt://127.0.0.1:7687` |
| Username | `neo4j`                 |
| Password | the password of your Neo4j server |

On Windows use `127.0.0.1`, not `localhost`: `localhost` tries IPv6 first and
every new connection waits about 2 seconds.

There are two ways to set the connection.

**In the web app.** Click the gear icon (*Settings*) at the top right, then
*Database*. When Neo4j cannot be reached, the *Choose a case* dialog also shows
a *Change connection…* button that opens the same dialog. Fill in the fields as
in the table above (leave *Password* empty to keep the current one), click
*Test connection* to check it, then *Save and reconnect*: the list of cases is
loaded from the new server. The settings are saved in `db.json` at the
project root (plain text, ignored by git), so they are kept after a restart and
are also used by the `python -m sigmadft.graph` command line. There is no default
password: on a new install the connection dialog opens by itself when Neo4j
cannot be reached.

**With a `db.json` file.** Copy the example at the project root and fill in
your connection:

```bash
cp db.json.example db.json        # Windows: copy db.json.example db.json
```

```json
{
  "uri": "bolt://127.0.0.1:7687",
  "user": "neo4j",
  "password": "your-neo4j-password"
}
```

`db.json` holds the password in plain text and is ignored by git: never
commit it. The web app writes the same file when you click *Save and
reconnect*.

**With environment variables** (also used by the `python -m sigmadft.graph` command
line; they take priority over `db.json`). Set them before starting the
server:

```bash
# Linux / macOS / Git Bash
export TIMELINE2GRAPHDFT_NEO4J_URI=bolt://127.0.0.1:7687
export TIMELINE2GRAPHDFT_NEO4J_USER=neo4j
export TIMELINE2GRAPHDFT_NEO4J_PASSWORD=your-password
```

```powershell
# Windows PowerShell
$env:TIMELINE2GRAPHDFT_NEO4J_URI = "bolt://127.0.0.1:7687"
$env:TIMELINE2GRAPHDFT_NEO4J_USER = "neo4j"
$env:TIMELINE2GRAPHDFT_NEO4J_PASSWORD = "your-password"
```

The settings dialog only works from the computer that runs the web server
(`127.0.0.1`), and the password is never sent to the browser.

### 5. Verify Installation

SigmaDFT prints Unicode characters (such as ✓), so set `PYTHONUTF8=1`,
especially on Windows.

```bash
# Linux / macOS / Git Bash
export PYTHONUTF8=1
```

```powershell
# Windows PowerShell
$env:PYTHONUTF8 = "1"
```

```bash
# Check if the package is installed (works on every OS)
pip show sigmadft

# Test the command
sigmadft -h
```

## Usage

### Command-Line Options

| Option | Required | Description |
|--------|----------|-------------|
| `-i`, `--input_path` | Yes | Path to a Plaso CSV timeline. |
| `-o`, `--output_path` | Yes | Output file. The format follows the extension: `.json` or `.csv`. |
| `-s`, `--rule-source` | No | Rule source: `atlas` (default), `sigma`, `sec`, `wazuh`, `crs`, or `all` (atlas, sigma and sec). See [Rule Sources](#rule-sources). |
| `-d`, `--decode` | No | Decode encoded payloads before matching. See [Payload Decoding](#payload-decoding). |
| `-r`, `--rules` | No | Folder of the detection rules (with `atlas/` and `sigma/`). Default: `SIGMADFT_RULES`, else `rules-anomaly/`. |

### Basic Commands

```bash
# Basic timeline analysis with Atlas rules (default, JSON output)
sigmadft -i timeline.csv -o results.json

# CSV output (format follows the -o extension: .json or .csv)
sigmadft -i timeline.csv -o results.csv

# Choose the rule source
sigmadft -i timeline.csv -o atlas_results.csv -s atlas   # Atlas rules (default)
sigmadft -i timeline.csv -o sigma_results.csv -s sigma   # SigmaHQ rules
sigmadft -i timeline.csv -o all_results.csv   -s all     # Atlas + SigmaHQ rules
```

### Rule Sources

Rules live in `rules-anomaly/`, one folder per source. Each source has a
rule adapter (`src/sigmadft/analyses/detection/adapters/`) that converts its rule format into the
internal SigmaDFT rule model, so the rest of the pipeline is the same for every
source.

| Source (`-s`) | Folder | Format | Output event |
|---------------|--------|--------|--------------|
| `atlas` (default) | `rules/atlas/rules/` | Native SigmaDFT format: `detection.keywords` (modifiers `re`, `all`), or several keyword groups `keywords_group_1`, `keywords_group_2`, ... combined by `condition` (`and`, `or`, `not`, parentheses), plus `high_level_event` (type, description template, extracted keys). | `type`, `description` and `keys` from `high_level_event`. |
| `sigma` | `rules/sigma/` | Standard [Sigma](https://github.com/SigmaHQ/sigma-specification) rules, parsed with [pySigma](https://github.com/SigmaHQ/pySigma): field selections, modifiers (`contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `cased`, ...) and conditions (`and`, `or`, `not`, `1 of`, `all of`). | `type` = rule `title`, `description` = rule `description`, `category` = `logsource` category/service/product, generic `keys` chosen by the kind of log line (see below). |
| `wazuh` | `rules-anomaly/wazuh/` | [Wazuh 4](https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/rules.html) XML and [Wazuh 5](https://documentation.wazuh.com/current/user-manual/data-analysis/rules.html) YAML rules | `type` and `description` from the rule description, `category` from its group, generic `keys` per log type; at most one Wazuh 4 rule per line |
| `crs` | `rules-anomaly/coreruleset/` | [OWASP CRS](https://coreruleset.org/) SecLang rules (`*.conf`), paranoia level 1 | `type` = rule `msg`, `category` = its `attack-...` tag, level `high` (scanner rules `medium`), generic `keys` |
| `all` | both | Atlas and Sigma rules in a single run. | Both of the above, merged into one timeline. |

**How Sigma rules are matched.** A Plaso CSV row has no structured fields
(`Image`, `CommandLine`, `c-useragent`, ...), so in general field names are
ignored and every value is searched in the row text
`"{timestamp_desc}-{source} {message} {source}-{source_long}-{parser}"`
(loose field mapping):

- Matching is case-insensitive, as in Sigma (unless `|cased`).
- Keywords (values without a field) are plain substring searches.
- Exact values and `startswith` / `endswith` may appear anywhere in the row, but
  the anchored side must sit on a token boundary (not next to `[A-Za-z0-9_-]`).
- `field: ''` and `field: null` cannot be checked from free text and never match.
- `?` and `*` are Sigma wildcards; escape them (`\?`, `\*`) to match the literal character.

Two refinements reduce the false positives of loose matching:

- **Log source gating**: rules for `proxy` / `webserver` logs are only matched
  against web access log lines, rules for `sshd`, `syslog`, `auth` or `cron`
  only against syslog lines, and host rules (`process_creation`, `file_event`,
  `network_connection`, `auditd`) against every line except web access log lines.
- **Web log fields**: on Apache access log lines, the known web fields
  (`c-useragent`, `c-uri`, `c-uri-query`, `cs-method`, `sc-status`, `c-ip`,
  `cs-referer`, ...) are matched against that part of the line only, with exact,
  `startswith` and `endswith` working as in Sigma.

The `keys` of a Sigma match are generic, chosen by the kind of log line: web
access lines get `Request_URI`, `HTTP_Method`, `Source_IP`, `Response_Code` and
`User_Agent`; auth / syslog lines get `Target_User`, `Source_IP` and `Service`;
other lines get no keys.

Many Sigma rules (e.g. `process_creation`) need log sources that a Plaso
timeline usually does not contain.

To add another rule source, create an adapter that subclasses
`sigmadft.analyses.detection.adapters.base.RuleAdapter` (set `name`, `rules_subdir`, implement
`load()`) and register it in `ADAPTERS` in `sigmadft/analyses/detection/adapters/__init__.py`; it
then becomes available as a `-s` choice.

### Payload Decoding

With `-d`/`--decode`, encoded payloads are decoded before rule matching
(`src/sigmadft/core/decoder.py`, following the logic of
[reconsgat's `log_decoder.py`](https://github.com/forensic-timeline/reconsgat/blob/main/process/log_decoder.py)):

- `base64_decode("...")` in any message.
- Web log lines (`http_request:` with a query string): the first query value is
  decoded with URL unquoting, hex, base64, base64 + gzip/zlib, ROT13 and
  single-byte XOR.

Each candidate is scored by the number of distinct shell command keywords it
contains (`id`, `cat`, `wget`, `mysql`, ...). The best candidate is kept only
if its score is above 0 and is appended to the message as
`original [DECODED: text]`, so rules match the original and the decoded text and
`evidence_message` shows both. Key extractors still read the original message.

### Example Analysis

```bash
# Reconstruct events from a Plaso timeline with Atlas rules
sigmadft -i plaso_timeline.csv -o plaso_timeline.json

# Compare Atlas and SigmaHQ rules on the same timeline
sigmadft -i plaso_timeline.csv -o atlas_plaso_timeline.csv -s atlas
sigmadft -i plaso_timeline.csv -o sigma_plaso_timeline.csv -s sigma

# Run every available rule (Atlas + SigmaHQ) at once
sigmadft -i plaso_timeline.csv -o all_plaso_timeline.json -s all
```

## Log Graph, Analyses and Tests

The command lines below need Neo4j and the connection of
[Neo4j Connection](#neo4j-connection). Run them from the repository root.

```bash
# 1. Detection and reconstruction (files only, no database)
sigmadft -i dataset/sample.csv -o results/all_decoded_sample.json -s all -d

# 2. Log graph: the timeline and those results into the database sigmadft-sample
#    (the database must exist already; --reset empties it first)
python -m sigmadft.graph -i dataset/sample.csv -d sigmadft-sample -s results/all_decoded_sample.json --reset

# 3. Analysis plugins on a case (the same as the Analysis panel of the web app)
python -m sigmadft.analyses list                       # every analysis and its parameters
python -m sigmadft.analyses status sample              # what has run on the case sigmadft-sample
python -m sigmadft.analyses run community sample --param algorithm=leiden
```

The log graph is built by the graph rules in `rules-graph/` (part of this
repository): one YAML file per kind of log (`web.yaml`, `auth.yaml`,
`syslog.yaml`) that turns its rows into nodes and relationships. To support
another kind of log, add a file there. The folder is found in this order: the
option `--templates`, the environment variable `SIGMADFT_GRAPH_RULES`,
`rules-graph/` in the current folder, then `rules-graph/` at the repository root.

`rules-graph/_schema.yaml` (not a graph rule: files starting with `_` are
skipped) registers every node label and relationship type of the graph. Under
`nodes`, each label has its key (entities), colour (hex, e.g. `color: '#2a78d6'`,
optional `color_dark`), whether it is an actor, and `rules`: the graph rule files
that may create it. Under `relations`, each type has a role (`actor`, `target`,
`structural`, or none) and its `rules`. A graph rule that uses a label or
relationship it is not registered for is refused when it is loaded. The graph
writer, the analyses and the web app read this file, so a new kind of log is a
new graph rule plus its entries in the schema, without code changes.
See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a graph rule, an analysis
or a detection rule.

*New case…* in the web app does steps 1–2 for you (it also creates the database).
Each analysis is one folder in `src/sigmadft/analyses/` with a `plugin.py`; to
add one, copy `src/sigmadft/analyses/_template/`. Results are written to
`results/` (in the folder that mirrors the dataset under `dataset/`).

The unit tests (no Neo4j needed) are in `tests/`: one file per analysis in
`tests/analyses/`, and the graph schema tests in `tests/graph/test_schema.py`:

```bash
python -m unittest discover -s tests -t . -v
```

## Input Format

SigmaDFT expects CSV files in Plaso format with the following columns:

- `datetime`: Timestamp of the event
- `timestamp_desc`: Description of the timestamp
- `source`: Event source
- `source_long`: Detailed source information
- `message`: Event message/evidence
- `parser`: Parser used to extract the event
- `display_name`: Display name/path
- `tag`: Event tags

## Output Format

The output format follows the extension of `-o`:

- `.json`: a dictionary keyed `"0"`, `"1"`, ... with one high-level event per entry.
- `.csv`: one row per high-level event; `type_candidate` and `keys` are stored as JSON strings.

Every input row is in the output: a row that no rule matches gets `type` =
`unrecognized` and `-` in `type_candidate`, `description`, `category` and `keys`.
Each input row produces at most one high-level event, even when several rules match it. All matching rules are listed in `type_candidate`; `type`, `description`, `category` and `keys` come from the matching rule with the highest `level` (critical > high > medium > low > informational), and on a tie from the rule processed first (atlas before sigma, then sorted rule path).

Each high-level event has the following fields:

| Field | Description |
|-------|-------------|
| `id` | Line number of the row in the input CSV |
| `date_time_min`, `date_time_max` | Event timestamp (range) |
| `evidence_message` | `message` of the matching row |
| `type_candidate` | Every rule that matched the row, keyed by rule file (relative to the rules folder, e.g. `atlas/rules/...`, `sigma/...`), each with `type`, `source` (`atlas`/`sigma`) and `level` (`null` if the rule has none) |
| `type` | Event type (Atlas: `high_level_event.type`; Sigma: rule `title`) |
| `description` | Event description (Atlas: filled template; Sigma: rule `description`) |
| `category` | Rule category (Sigma: `logsource` category/service/product) |
| `plugin` | `{source}-{source_long}-{parser}` of the matching row |
| `files` | `display_name` of the matching row |
| `keys` | Values extracted by the Atlas rule's key functions (Sigma rules: generic keys of the log line) |

SigmaDFT also writes `<output name>_grouped.<ext>` (event reconstruction):
adjacent rows of the output with the same `type` become one high-level event,
with the fields above (copied from its first row, `date_time_max` from its last)
plus `count`, `first_event_id` and `last_event_id`; its `id` is its own number
1, 2, 3, ... in output order.

## License

MIT License - see [LICENSE](LICENSE) file for details.

## Acknowledgments

- Inspired by the [pyDFT](https://bitbucket.org/chrishargreaves/pydft-analysers) project
- Uses Sigma-like rule format for digital forensics
- Built for the digital forensics and incident response community

## Support

- Create an issue for bug reports or feature requests
- Check existing issues before creating new ones
- Provide sample data and steps to reproduce for bug reports
