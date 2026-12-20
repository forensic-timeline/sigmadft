# src/sigmadft/analyses/detection/merge.py

"""Merging the results of every rule into one timeline with one event per log line."""

from datetime import datetime
from typing import Any, Dict, List

from sigmadft.analyses.detection.levels import LEVEL_RANK, UNRECOGNIZED
from sigmadft.analyses.detection.low_timeline import LowLevelTimeline
from sigmadft.core.events import HighLevelEvent
from sigmadft.core.output import NOT_ANALYZED
from sigmadft.core.timeline import HighLevelTimeline


class MergeHighLevelTimeline:
    """A class to merge multiple HighLevelTimeline objects into a single HighLevelTimeline object"""

    def __init__(self, high_timelines: HighLevelTimeline):
        """Initialize the MergeHighLevelTimeline object with a list of HighLevelTimeline objects"""
        self.high_timelines = high_timelines
    
    def merge(self) -> HighLevelTimeline:
        """Merge the HighLevelTimeline objects into a single HighLevelTimeline object"""

        # Initialize an empty list to combine all lists
        merged_timeline = []
        
        # Use extend method in a for loop to combine lists
        for high_timeline in self.high_timelines:
            merged_timeline.extend(high_timeline.events)

        # One high-level event per log line: events are grouped by id (the
        # input CSV row), all matching rules go to type_candidate
        merged_timeline = self.merge_by_id(merged_timeline)

        # Convert date_time_min to datetime objects for sorting
        # Handle invalid dates (like year 0000) by using a default date
        default_date = datetime.fromisoformat("1970-01-01T00:00:00.000000+00:00")
        
        for event in merged_timeline:
            try:
                # Try to parse the date
                event.date_time_iso = datetime.fromisoformat(event.date_time_min)
            except ValueError as _:
                # If the date is invalid (like year 0000), use the default date
                # print(f"Warning: Invalid date format in event {event.id}: {event.date_time_min}. Using default date.")
                event.date_time_iso = default_date
                # Optionally update the event's date strings to the default
                event.date_time_min = "1970-01-01T00:00:00.000000+00:00"
                if event.date_time_max:
                    event.date_time_max = "1970-01-01T00:00:00.000000+00:00"
        
        # Sort the combined list by the date_time_obj key
        merged_timeline.sort(key=lambda x: x.date_time_iso)
        
        # Create a new HighLevelTimeline object to store the merged timeline
        merged_high_timeline = HighLevelTimeline()
        merged_high_timeline.add_events(merged_timeline)

        return merged_high_timeline

    @staticmethod
    def merge_by_id(events: List[HighLevelEvent]) -> List[HighLevelEvent]:
        """Merge events of the same log line (same id) into one event.

        The primary event (its type, description, category, keys) is the one
        whose rule has the highest level; on a tie, the rule processed first
        (atlas before sigma, then sorted rule path). type_candidate lists every
        matching rule in processing order, keyed by rule file.
        """
        groups: Dict[Any, List[HighLevelEvent]] = {}
        for event in events:
            groups.setdefault(event.id, []).append(event)

        merged = []
        for group in groups.values():
            primary = max(
                enumerate(group),
                key=lambda item: (LEVEL_RANK.get(item[1].rule_level, 0), -item[0]),
            )[1]
            # An "unrecognized" line (no rule, see unrecognized_timeline)
            # keeps its "-" type_candidate
            if primary.rule_file is None:
                merged.append(primary)
                continue
            primary.type_candidate = {
                event.rule_file: {
                    "type": event.rule_type,
                    "source": event.rule_source,
                    "level": event.rule_level,
                }
                for event in group
            }
            merged.append(primary)

        return merged


def unrecognized_timeline(low_timeline: LowLevelTimeline,
                          high_timelines: List[HighLevelTimeline]) -> HighLevelTimeline:
    """An "unrecognized" event for every log line no rule matched (CSV order)."""
    matched = {event.id for timeline in high_timelines for event in timeline.events}
    timeline = HighLevelTimeline()
    for low in low_timeline.events:
        if low.id in matched:
            continue
        event = HighLevelEvent()
        event.id = low.id
        event.evidence_message = low.evidence
        event.plugin = low.plugin
        event.files = low.path
        event.add_time(low.date_time_min)
        event.type = UNRECOGNIZED
        event.type_candidate = NOT_ANALYZED
        event.description = NOT_ANALYZED
        event.category = NOT_ANALYZED
        event.keys = NOT_ANALYZED
        timeline.add_event(event)
    return timeline
