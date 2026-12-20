# src/sigmadft/analyses/reconstruction/grouping.py

"""Event reconstruction: adjacent detected events of the same type become one
high-level event; the levels to include can be chosen."""

import copy
from typing import List

from sigmadft.analyses.detection.levels import NO_LEVEL, RULE_LEVELS, UNRECOGNIZED, event_level
from sigmadft.core.timeline import HighLevelTimeline

# Levels an event can have for event reconstruction: the rule levels (highest
# first), NO_LEVEL (matched only by rules without a level) and UNRECOGNIZED.
HLE_LEVELS = RULE_LEVELS + (NO_LEVEL, UNRECOGNIZED)


def group_consecutive_by_type(timeline: HighLevelTimeline) -> HighLevelTimeline:
    """Group adjacent events (in output order) that have the same type.

    Each group becomes one event copied from its first event
    (evidence_message, keys, description, type_candidate, ...), with
    date_time_max taken from the last event, plus ids (all member ids)
    and count. Its id is its own sequence number 1, 2, 3, ... in output
    order, not the first event's id (that one is the first of ids).
    The input timeline is not modified.
    """
    grouped_timeline = HighLevelTimeline()
    current = None
    for event in timeline.events:
        if current is not None and event.type == current.type:
            current.ids.append(event.id)
            current.count += 1
            current.date_time_max = event.date_time_max
            continue
        current = copy.copy(event)
        current.id = len(grouped_timeline.events) + 1
        current.ids = [event.id]
        current.count = 1
        grouped_timeline.add_event(current)
    return grouped_timeline


def check_levels(levels) -> List[str]:
    """Validated, de-duplicated levels in HLE_LEVELS order (ValueError if unknown/empty)."""
    unknown = [level for level in levels if level not in HLE_LEVELS]
    if unknown:
        raise ValueError(f"Unknown level(s): {', '.join(map(str, unknown))}")
    chosen = [level for level in HLE_LEVELS if level in set(levels)]
    if not chosen:
        raise ValueError("Choose at least one level to include.")
    return chosen


def reconstruct(merged: HighLevelTimeline, levels=None) -> HighLevelTimeline:
    """High-level events: adjacent events with the same type become one.

    levels (default None = every level): only events whose event_level() is in
    it take part. Excluded events are left out before grouping, so they are in
    no high-level event and do not split one (events of the same type on both
    sides of an excluded event become one high-level event).
    """
    if levels is not None:
        keep = set(check_levels(levels))
        included = HighLevelTimeline()
        for event in merged.events:
            if event_level(event) in keep:
                included.add_event(event)
        merged = included
    return group_consecutive_by_type(merged)
