# src/sigmadft/analyses/detection/adapters/base.py

import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Optional, Tuple

from sigmadft.analyses.detection.rule import Rule

# Folder of the detection rules (data, not part of the package): one subfolder
# per rule source (atlas/, sigma/). Found in this order:
#   1. set_rules_root(path)   (the CLI option --rules)
#   2. environment variable SIGMADFT_RULES
#   3. rules-anomaly/ in the current folder
#   4. rules-anomaly/ in the project root (editable install: src/sigmadft/... -> project)
RULES_FOLDER = "rules-anomaly"
RULES_ENV = "SIGMADFT_RULES"
_PROJECT_ROOT = Path(__file__).resolve().parents[5]
_override: Optional[str] = None


def set_rules_root(path: Optional[str]) -> None:
    """Use this folder of rules (None = back to the search order)."""
    global _override
    _override = str(Path(path).resolve()) if path else None


def rules_root() -> str:
    """The folder of the detection rules (see the search order above). When none
    exists, the project root one, so that messages name the expected place."""
    if _override:
        return _override
    env = os.environ.get(RULES_ENV)
    if env:
        return str(Path(env).resolve())
    for candidate in (Path.cwd() / RULES_FOLDER, _PROJECT_ROOT / RULES_FOLDER):
        if candidate.is_dir():
            return str(candidate.resolve())
    return str(_PROJECT_ROOT / RULES_FOLDER)


class RuleAdapter(ABC):
    """Base class: one adapter per rule source (folder under rules_root())."""

    name: str = ""
    # Folder (relative to rules_root()) that holds this source's rules
    rules_subdir: str = ""
    # False: only used when named (-s <name>), not part of -s all
    in_all: bool = True

    @property
    def rules_dir(self) -> str:
        return os.path.join(rules_root(), self.rules_subdir)

    def discover(self) -> List[str]:
        """Return sorted absolute paths of all *.yml / *.yaml rules of this source."""
        path = Path(self.rules_dir)
        if not path.exists():
            return []
        files = list(path.rglob("*.yml")) + list(path.rglob("*.yaml"))
        return sorted(str(f) for f in files)

    @abstractmethod
    def load(self, file_path: str) -> Rule:
        """Read one rule file and convert it into a SigmaDFT Rule."""

    def load_many(self, file_path: str) -> Tuple[List[Rule], List[str]]:
        """Every rule of a file, and warnings about parts that were skipped.
        One rule per file by default; sources with several (SEC) override it."""
        return [self.load(file_path)], []
