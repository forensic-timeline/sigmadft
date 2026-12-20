# src/sigmadft/core/timeline.py

"""A timeline of high-level events."""

from datetime import datetime
from typing import List

from sigmadft.core.events import HighLevelEvent


class HighLevelTimeline:
    """A class to represent a high-level timeline of events"""
    
    def __init__(self):
        """Initialize the HighLevelTimeline object"""
        self.events: List[HighLevelEvent] = []
    
    def add_event(self, event: HighLevelEvent):
        """Add a HighLevelEvent object to the HighLevelTimeline object"""
        self.events.append(event)
    
    def add_events(self, events: list[HighLevelEvent]):
        """Add a list of HighLevelEvent objects to the HighLevelTimeline object"""
        self.events.extend(events)

    def get_indexes_of_events_between_datetimes(self, start_datetime: datetime, end_datetime: datetime) -> list[int]:
        """Get the indexes of events that fall between the start and end datetimes"""

        # Initialize an empty list to store the indexes of events 
        indexes = []

        # Iterate through the events and check if the date_time_min and date_time_max fall between the start and end datetimes
        for i, event in enumerate(self.events):
            # Compare the date_time_min and date_time_max with the start and end datetimes
            if datetime.fromisoformat(event.date_time_min) >= start_datetime and datetime.fromisoformat(event.date_time_max) <= end_datetime:
                indexes.append(i)
        
        return indexes
    
    def intersect_with(self, index: int, indexes: list[int]) -> bool:
        """Check if the event at the given index intersects with any of the events in the list of indexes"""
        
        # Initialize a flag to indicate if the events have been merged
        merged = False

        for i in indexes:
            # Check if the events match exactly
            if self.exact_match(self.events[index], self.events[i]):
                print("Merging events: ", self.events[index].evidence_message, " and ", self.events[i].evidence_message)
                self.events[index].merge(self.events[i].id)
                merged = True
        
        return merged

    def exact_match(self, event: HighLevelEvent, another_event: HighLevelEvent) -> bool:
        """Tries to match a test event with the current event and returns true if they match exactly. We do not check id, date_time_min, date_time_max, trigger, supporting, merged_id"""
        
        if event.evidence_message != another_event.evidence_message:
            return False
        if event.type != another_event.type:
            return False
        if event.description != another_event.description:
            return False
        if event.category != another_event.category:
            return False
        if event.device != another_event.device:
            return False
        if event.files != another_event.files:
            return False
        if event.keys != another_event.keys:
            return False
        
        return True
