# SigmaDFT

Digital Forensics Timeline Analysis using Sigma-like rules for event reconstruction.

## Description

SigmaDFT is a Python package that analyzes digital forensics timelines using YAML-based detection rules. It processes CSV files from forensics tools like Plaso and applies custom rules to identify suspicious activities and reconstruct high-level events.

## Features

- **Timeline Analysis**: Process CSV timeline files from forensics tools
- **YAML Rules**: Use Sigma-like YAML rules for event detection  
- **Multiple Rule Sources**: Choose between [Atlas](https://github.com/forensic-timeline/atlas) rules and [SigmaHQ](https://github.com/SigmaHQ/sigma) rules (or both) through pluggable rule adapters
- **Event Reconstruction**: Convert low-level events to meaningful high-level events
- **Multiple Rule Types**: Support for web activity, authentication, system changes, and security events
- **JSON / CSV Output**: Export results in structured JSON or CSV format
- **Flexible Matching**: Support regex and keyword-based event matching

## Prerequisites

- Anaconda or Miniconda
- Git
- [Neo4j](https://neo4j.com/download/) 5, only for the log graph (`timeline2graphdft`)
  and the web app (`webdft`). Each case is stored in its own database, so the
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

The rules are not part of this repository: `src/sigmadft/rules/` is ignored by
git, except for the rule model (`Rule.py`, `__init__.py`).

```bash
# Clone the repository
git clone https://github.com/forensic-timeline/sigmadft.git
cd sigmadft
```

The Atlas rules (rule source `atlas`, the default) come from
[forensic-timeline/atlas](https://github.com/forensic-timeline/atlas). Clone it
into `src/sigmadft/rules/atlas`, where SigmaDFT reads them from:

```bash
git clone https://github.com/forensic-timeline/atlas.git src/sigmadft/rules/atlas
```

The Sigma rules (rule source `sigma`, also used by `all`) are read from
`src/sigmadft/rules/sigma/`. Pick the rule folders that fit your timeline from
[SigmaHQ `rules/`](https://github.com/SigmaHQ/sigma/tree/master/rules), for
example `linux` and `web` for Linux servers with web logs. Every `*.yml` file
under `src/sigmadft/rules/sigma/` is loaded, in any subfolder.

```bash
# Download only the chosen folders of the SigmaHQ repository
git clone --depth 1 --filter=blob:none --sparse https://github.com/SigmaHQ/sigma.git sigmahq
git -C sigmahq sparse-checkout set rules/linux rules/web

# Copy them into the Sigma rule folder
mkdir -p src/sigmadft/rules/sigma
cp -r sigmahq/rules/linux sigmahq/rules/web src/sigmadft/rules/sigma/
```

Without this folder only `-s atlas` works.

### 3. Install SigmaDFT

```bash
# Editable install (recommended): changes to the code and to the rules
# take effect without reinstalling
pip install -e .
```

A regular `pip install .` copies only the rules that are in `src/sigmadft/rules/`
at install time, so install again after adding or changing rules.

### 4. Optional: Log Graph and Web App

`timeline2graphdft` (CSV timeline → Neo4j graph) and `webdft` (web app) live in
`src/` next to `sigmadft` but are not installed as packages. They need extra
libraries:

```bash
pip install neo4j fastapi uvicorn
```

Run them from the repository root with `src` on `PYTHONPATH`:

```bash
# Linux / macOS / Git Bash
PYTHONPATH=src PYTHONUTF8=1 python -m webdft --port 8766
```

```powershell
# Windows PowerShell
$env:PYTHONPATH = "src"; $env:PYTHONUTF8 = "1"
python -m webdft --port 8766
```

Then open http://127.0.0.1:8766. Only databases named `sigmadft-<name>` are used.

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
are also used by the `timeline2graphdft` command line. There is no default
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

**With environment variables** (also used by the `timeline2graphdft` command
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
| `-s`, `--rule-source` | No | Rule source: `atlas` (default), `sigma`, or `all` (both). See [Rule Sources](#rule-sources). |
| `-d`, `--decode` | No | Decode encoded payloads before matching. See [Payload Decoding](#payload-decoding). |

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

Rules live in `src/sigmadft/rules/`, one folder per source. Each source has a
rule adapter (`src/sigmadft/adapters/`) that converts its rule format into the
internal SigmaDFT rule model, so the rest of the pipeline is the same for every
source.

| Source (`-s`) | Folder | Format | Output event |
|---------------|--------|--------|--------------|
| `atlas` (default) | `rules/atlas/rules/` | Native SigmaDFT format: `detection.keywords` (modifiers `re`, `all`), or several keyword groups `keywords_group_1`, `keywords_group_2`, ... combined by `condition` (`and`, `or`, `not`, parentheses), plus `high_level_event` (type, description template, extracted keys). | `type`, `description` and `keys` from `high_level_event`. |
| `sigma` | `rules/sigma/` | Standard [Sigma](https://github.com/SigmaHQ/sigma-specification) rules, parsed with [pySigma](https://github.com/SigmaHQ/pySigma): field selections, modifiers (`contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `cased`, ...) and conditions (`and`, `or`, `not`, `1 of`, `all of`). | `type` = rule `title`, `description` = rule `description`, `category` = `logsource` category/service/product, no `keys`. |
| `all` | both | Atlas and Sigma rules in a single run. | Both of the above, merged into one timeline. |

**How Sigma rules are matched (loose field mapping).** A Plaso CSV row has no
structured fields (`Image`, `CommandLine`, `c-useragent`, ...), so field names
are ignored and every value is searched in the row text
`"{timestamp_desc}-{source} {message} {source}-{source_long}-{parser}"`:

- Matching is case-insensitive, as in Sigma (unless `|cased`).
- Keywords (values without a field) are plain substring searches.
- Exact values and `startswith` / `endswith` may appear anywhere in the row, but
  the anchored side must sit on a token boundary (not next to `[A-Za-z0-9_-]`).
- `field: ''` and `field: null` cannot be checked from free text and never match.
- `?` and `*` are Sigma wildcards; escape them (`\?`, `\*`) to match the literal character.

Loose mapping lets every Sigma rule run on a Plaso timeline, but it can give
false positives (e.g. user-agent rules that expect an exact value). Many Sigma
rules (e.g. `process_creation`) also need log sources that a Plaso timeline
usually does not contain.

To add another rule source, create an adapter that subclasses
`sigmadft.adapters.base.RuleAdapter` (set `name`, `rules_subdir`, implement
`load()`) and register it in `ADAPTERS` in `sigmadft/adapters/__init__.py`; it
then becomes available as a `-s` choice.

### Payload Decoding

With `-d`/`--decode`, encoded payloads are decoded before rule matching
(`src/sigmadft/utils/log_decoder.py`, following the logic of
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

Each input row produces at most one high-level event, even when several rules match it. All matching rules are listed in `type_candidate`; `type`, `description`, `category` and `keys` come from the matching rule with the highest `level` (critical > high > medium > low > informational), and on a tie from the rule processed first (atlas before sigma, then sorted rule path).

Each high-level event has the following fields:

| Field | Description |
|-------|-------------|
| `id` | Line number of the matching row in the input CSV |
| `date_time_min`, `date_time_max` | Event timestamp (range) |
| `evidence_message` | `message` of the matching row |
| `type_candidate` | Every rule that matched the row, keyed by rule file (relative to `src/sigmadft/rules/`), each with `type`, `source` (`atlas`/`sigma`) and `level` (`null` if the rule has none) |
| `type` | Event type (Atlas: `high_level_event.type`; Sigma: rule `title`) |
| `description` | Event description (Atlas: filled template; Sigma: rule `description`) |
| `category` | Rule category (Sigma: `logsource` category/service/product) |
| `plugin` | `{source}-{source_long}-{parser}` of the matching row |
| `files` | `display_name` of the matching row |
| `keys` | Values extracted by the Atlas rule's key functions (empty for Sigma rules) |

If no rule matches, no output file is written.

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
