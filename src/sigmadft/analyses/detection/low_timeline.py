# src/sigmadft/analyses/detection/low_timeline.py

import re
from datetime import datetime
from typing import List
from sigmadft.core.events import LowLevelEvent
from sigmadft.core.csv_reader import CSVReader
from sigmadft.analyses.detection.rule import Rule
from sigmadft.core.decoder import decode_payload


num_supporting_events = 5

# Attribute caching a line's match text ("{type} {evidence} {plugin}") on its event
_MATCH_TEXT = "_match_text"
# Its lowercase form for the rule prefilter (None for non-ASCII text)
_MATCH_LOWER = "_match_lower"

def passes_prefilter(prefilter, lowered) -> bool:
    """False when the rule cannot match the line: its lowered ASCII match text
    misses every literal of one clause of the prefilter (sigma.required_literals).
    Lines with non-ASCII text (lowered None) always pass."""
    if lowered is None:
        return True
    return all(any(lit in lowered for lit in clause) for clause in prefilter)


class EventText(str):
    """The per-row match text, carrying its LowLevelEvent so that an adapter
    matcher can use structured fields of the line (e.g. Sigma web fields)."""

    def __new__(cls, text: str, event: LowLevelEvent):
        obj = super().__new__(cls, text)
        obj.event = event
        return obj


class LowLevelTimeline:
    def __init__(self):
        """Initializes the LowLevelTimeline object"""
        self.events: List[LowLevelEvent] = []  # List to store all low-level events
        self.decoded_count = 0                 # Messages changed by -d/--decode
    
    def create_timeline(self, reader: CSVReader, decode: bool = False) -> list:
        """Creates a timeline of low-level events from a CSV file.

        decode=True (-d/--decode) appends decoded payloads to the message as
        ``original [DECODED: text]`` (see utils/log_decoder.py); the original
        message stays in event.raw_evidence for the key extractors.
        """
        # map from plaso CSV columns to LowLevelEvent attributes
        # plaso CSV columns: 
        # [0] datetime,
        # [1] timestamp_desc,
        # [2] source,
        # [3] source_long,
        # [4] message,
        # [5] parser,
        # [6] display_name,
        # [7] tag

        for index, row in reader.read_csv():
            if index > 0:   # Skip the first row, it is the CSV header
                event = LowLevelEvent()
                event.id = index
                event.date_time_min = row[0]                    # [0] datetime
                event.date_time_max = None
                event.type = f"{row[1]}-{row[2]}"               # [1] timestamp_desc, [3] source_long
                event.path = row[6]                             # [6] display_name
                event.raw_evidence = row[4]                     # [4] message
                event.decoded_payload = decode_payload(row[4]) if decode else None
                event.evidence = row[4]
                if event.decoded_payload is not None:
                    event.evidence = f"{row[4]} [DECODED: {event.decoded_payload}]"
                    self.decoded_count += 1
                event.plugin = f"{row[2]}-{row[3]}-{row[5]}"    # [2] source, [3] source_long, [5] parser
                event.provenance = {
                    'line_number': index,
                    'raw_entry': row
                }
                event.keys = None
                self.add_event(event)
        
        return self.events
    
    def add_event(self, event: LowLevelEvent):
        """Adds a low-level event to the timeline"""
        self.events.append(event)

    def find_matching_events_in_id_range(self, start_id: int, end_id: int, test_event: LowLevelEvent) -> list:
        """Finds matching events in a given range of IDs"""
        matching_events = []
        for event in self.events[start_id:end_id]:
            if self.match(event, test_event):
                matching_events.append(event)
        
        return matching_events

    def find_matching_events_in_id_range_with_rule(
        self, start_id: int, end_id: int, rule: Rule
    ) -> List[LowLevelEvent]:
        """Find all events that match the rule's keywords"""
        matching_events = []

        # Determine matching behavior based on modifiers
        use_regex = "re" in rule.detection.modifiers
        require_all = "all" in rule.detection.modifiers

        matcher = rule.detection.matcher
        event_filter = rule.detection.event_filter
        prefilter = rule.detection.prefilter if matcher is not None else None

        for event in self._gated_events(start_id, end_id, event_filter):
            # Match text of the line, built once and reused by every rule
            event_text = event.__dict__.get(_MATCH_TEXT)
            if event_text is None:
                event_text = EventText(f"{event.type} {event.evidence} {event.plugin}", event)
                event.__dict__[_MATCH_TEXT] = event_text
                # Lowered text for the prefilter, only for ASCII text (None otherwise)
                event.__dict__[_MATCH_LOWER] = event_text.lower() if event_text.isascii() else None

            # Prefilter (speed only): the rule cannot match an ASCII line that
            # misses every literal of one of its clauses (sigma.required_literals)
            if prefilter is not None and not passes_prefilter(prefilter, event.__dict__[_MATCH_LOWER]):
                continue

            # Adapter-compiled matcher (e.g. Sigma rules) replaces keyword matching
            if matcher is not None:
                if matcher(event_text):
                    matching_events.append(event)
                continue

            matches = []

            # Check each keyword against the event text
            for keyword in rule.detection.keywords:
                match = self._check_keyword_match(event_text, keyword, use_regex)
                matches.append(match)

            should_include = False
            if require_all:
                should_include = all(matches)
            else:
                should_include = any(matches)

            if should_include:
                matching_events.append(event)

        # Correlation over the matched lines (SEC PairWithWindow rules)
        if rule.detection.correlate is not None:
            matching_events = rule.detection.correlate(matching_events)

        return matching_events

    def _gated_events(self, start_id: int, end_id: int, event_filter) -> List[LowLevelEvent]:
        """Lines of the range that pass the rule's logsource gating (Sigma rules:
        skip lines of another log type). The filter depends on the line only, so
        the list is built once per filter and reused by every rule that has it."""
        if event_filter is None:
            return self.events[start_id:end_id]
        cache = self.__dict__.setdefault("_gated_cache", {})
        key = (event_filter, start_id, end_id, len(self.events))
        events = cache.get(key)
        if events is None:
            events = [e for e in self.events[start_id:end_id] if event_filter(e)]
            cache[key] = events
        return events

    def _apply_regex_matching(self, pattern: str, text: str) -> bool:
        """ "Apply regex pattern matching"""
        try:
            return bool(re.search(pattern, text))
        except re.error as e:
            print(f"Invalid regex atter `{pattern}`: {str(e)}")
            return False

    def _check_keyword_match(
        self, event_text: str, keyword: str, use_regex: bool
    ) -> bool:
        """Check if a keyword matches the event text"""
        if use_regex:
            return self._apply_regex_matching(keyword, event_text)
        return keyword in event_text

    def match(self, event: LowLevelEvent, test_event: LowLevelEvent) -> bool:
        """Tries to match a test event with the current event and returns true if they match"""
        if not re.search(test_event.type, event.type):
            return False
        if not re.search(test_event.evidence, event.evidence):
            return False
        else:
            return True
        
    def get_supporting_events(self, event_id: int, num_before: int=num_supporting_events, num_after: int=num_supporting_events) -> dict:
        """Returns a list of events before and after the event"""
        supporting_events = {}
        before_events = []
        after_events = []

        # Get the events before and after the event
        if event_id == 0:
            num_before = 0

        for event in self.events[event_id-num_before-1:event_id-1]:
            before_events.append(event.to_dict())

        for event in self.events[event_id:event_id+num_after]:
            after_events.append(event.to_dict())
        
        # Add the events to the dictionary
        supporting_events['before'] = before_events
        supporting_events['after'] = after_events
        
        return supporting_events
    
    def get_list_of_matches_in_sub_timeline(self, test_event: LowLevelEvent, start_time: datetime, end_time: datetime) -> list:
        """Returns a list of events that match the test events in a given time frame"""
        results = []
        for event in self.events:  
            if datetime.fromisoformat(event.date_time_min) >= start_time and datetime.fromisoformat(event.date_time_min) <= end_time:
                if self.match(event, test_event):
                    results.append(event)
        
        return results

    def find_matching_events_with_test_event_dict(self, test_event_dict: dict, start_id: int, end_id: int) -> list:
        """Finds matching events with a test event dictionary"""
        matching_events = []
        for test_event in test_event_dict.values():
            matching_event = self.find_matching_events_in_id_range(start_id, end_id, test_event)

            if matching_event:
                matching_events.extend(matching_event)
            else:
                return None
        
        return matching_events
