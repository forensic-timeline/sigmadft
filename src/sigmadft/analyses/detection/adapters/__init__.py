# src/sigmadft/analyses/detection/adapters/__init__.py

"""Rule adapters: convert rules from different sources into SigmaDFT Rule objects."""

from typing import Dict, Type

from sigmadft.analyses.detection.adapters.base import RuleAdapter
from sigmadft.analyses.detection.adapters.atlas import AtlasAdapter
from sigmadft.analyses.detection.adapters.sigma import SigmaAdapter
from sigmadft.analyses.detection.adapters.sec import SecAdapter
from sigmadft.analyses.detection.adapters.wazuh import WazuhAdapter
from sigmadft.analyses.detection.adapters.crs import CrsAdapter

ADAPTERS: Dict[str, Type[RuleAdapter]] = {
    AtlasAdapter.name: AtlasAdapter,
    SigmaAdapter.name: SigmaAdapter,
    SecAdapter.name: SecAdapter,
    WazuhAdapter.name: WazuhAdapter,
    CrsAdapter.name: CrsAdapter,
}


def get_adapter(name: str) -> RuleAdapter:
    try:
        return ADAPTERS[name]()
    except KeyError:
        raise ValueError(
            f"Unknown rule source '{name}'. Available: {', '.join(ADAPTERS)}"
        )
