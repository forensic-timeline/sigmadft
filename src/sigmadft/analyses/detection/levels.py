# src/sigmadft/analyses/detection/levels.py

"""Type of a log line no rule matched, and the level of a detected event."""

# Type of a log line that no rule matched (after detection); its other analysis
# fields stay NOT_ANALYZED
UNRECOGNIZED = "unrecognized"

# Rule level priority for choosing the primary event (unknown/None = 0)
LEVEL_RANK = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

# Rule levels, highest first; NO_LEVEL = matched only by rules without a level
RULE_LEVELS = ("critical", "high", "medium", "low", "informational")
NO_LEVEL = "none"


def event_level(event) -> str:
    """Level of a detected event (HighLevelEvent or output row): the highest
    rule level in type_candidate, which is the rule its type comes from
    (MergeHighLevelTimeline.merge_by_id); NO_LEVEL if none of its rules has
    a level; UNRECOGNIZED for a line matched by no rule."""
    get = event.get if isinstance(event, dict) else lambda k: getattr(event, k, None)
    if get("type") == UNRECOGNIZED:
        return UNRECOGNIZED
    candidates = get("type_candidate")
    best = None
    if isinstance(candidates, dict):
        for info in candidates.values():
            level = info.get("level") if isinstance(info, dict) else None
            if level in RULE_LEVELS and (best is None or RULE_LEVELS.index(level) < RULE_LEVELS.index(best)):
                best = level
    return best or NO_LEVEL
