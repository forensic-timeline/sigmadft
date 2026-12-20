# src/sigmadft/__init__.py

"""
SigmaDFT - Digital Forensics Timeline Analysis using Sigma-like rules
"""

__version__ = "1.0.0"
__author__ = "Java Kanaya Prada"
__email__ = "javakanaya@gmail.com"

# Import main classes for easy access
from .analyses.detection.low_timeline import LowLevelTimeline
from .analyses.detection.rule import Rule
from .core.events import HighLevelEvent, LowLevelEvent
from .core.timeline import HighLevelTimeline

__all__ = [
    "LowLevelTimeline",
    "HighLevelTimeline", 
    "LowLevelEvent",
    "HighLevelEvent",
    "Rule",
]