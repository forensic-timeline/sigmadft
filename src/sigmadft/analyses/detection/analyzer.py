# src/sigmadft/analyses/detection/analyzer.py

"""Runs one rule on the low-level timeline: the matching log lines become
high-level events, with keys from the extractors (KeyProcessor)."""

__author__ = ['Java Kanaya Prada']

import copy
from typing import Any, List
from sigmadft.core.events import BaseEvent, HighLevelEvent, LowLevelEvent, ReasoningArtefact
from sigmadft.core.timeline import HighLevelTimeline
from sigmadft.analyses.detection.low_timeline import LowLevelTimeline
from sigmadft.analyses.detection.rule import KeyDefinition, Rule, RuleLevel
from sigmadft.analyses.detection.extractors import Utils
from sigmadft.analyses.detection.generic_keys import select_atlas_generic_keys
from datetime import datetime



class KeyProcessor:
    """Handles processing of different key types - simplified version"""

    def __init__(self):
        self.utils = Utils()

    def process_key(
        self,
        key_def: KeyDefinition,
        low_level_event: LowLevelEvent,
    ) -> Any:
        """Process a key by calling the specified utility function"""
        try:
            # Check if the utility function exists
            if not hasattr(self.utils, key_def.source):
                raise ValueError(f"Utility method {key_def.source} not found")

            # Get the utility function
            util_method = getattr(self.utils, key_def.source)
            
            # Call the function with the low-level event
            return util_method(low_level_event)
            
        except Exception as e:
            print(f"Error processing key {key_def.name} with source {key_def.source}: {str(e)}")
            return None


def Run(low_level_timeline: LowLevelTimeline, rule: Rule, start_id: int=0, end_id=None) -> HighLevelTimeline:
    """Runs the Google Search analyser"""
    if end_id is None:
        end_id = len(low_level_timeline.events)
    
    return CreateHighTimeline(low_level_timeline, rule, start_id, end_id)

def CreateHighTimeline(low_level_timeline: LowLevelTimeline, rule: Rule, start_id: int=0, end_id: int=None) -> HighLevelTimeline:

    # Find matching events
    matching_events = low_level_timeline.find_matching_events_in_id_range_with_rule(start_id, end_id, rule)
    
    # Create a high level timeline to store the results
    high_level_timeline = HighLevelTimeline()
    # Extract details from matching events
    for low_level_event in matching_events:
        # Create a high level event
        high_event = HighLevelEvent()
        high_event.id = low_level_event.id
        high_event.evidence_message = low_level_event.evidence
        high_event.category = rule.category
        high_event.plugin = low_level_event.plugin
        high_event.files = low_level_event.path
        
        # Set timestamps
        high_event.add_time(low_level_event.date_time_min)
        if hasattr(low_level_event, "date_time_iso"):
            high_event.date_time_iso = datetime.fromisoformat(
                low_level_event.date_time_min
            )

        if (rule.is_sigma_rule): 
            high_event.description = rule.description
            # Rules from the Sigma, SEC, Wazuh and CRS adapters have no high_level_event: use title as type
            if rule.source in ("sigma", "sec", "wazuh", "crs"):
                high_event.type = rule.title
            # Generic keys chosen per event (web / auth-syslog), see adapters/sigma.py
            if rule.key_selector is not None:
                process_keys(high_event, low_level_event, rule.key_selector(low_level_event))
        else:
            high_event.type = rule.high_level_event.type
            # Process each key definition; a rule without keys gets the generic
            # keys of the kind of log line (generic_keys.py)
            keys = rule.high_level_event.keys or select_atlas_generic_keys(low_level_event)
            process_keys(high_event, low_level_event, keys)

            # Set description after key definition
            high_event.description = format_description(
                    rule.high_level_event.description, high_event
                )
                        
            # Create and set trigger
            # Dinonaktifkan: 'trigger' tidak lagi dimasukkan ke output JSON
            # if rule.reasoning:
            #     trigger = create_trigger(rule, low_level_event, high_event)
            #     high_event.trigger = trigger


        # Get supporting events
        # Dinonaktifkan: 'supporting' tidak lagi dimasukkan ke output JSON
        # if hasattr(low_level_event, "id"):
        #     supporting_events = low_level_timeline.get_supporting_events(
        #         low_level_event.id
        #     )
        #     high_event.supporting = supporting_events

        # Rule that produced this event (used to build type_candidate when
        # events of the same log line are merged in MergeHighLevelTimeline)
        level = rule.level.value if isinstance(rule.level, RuleLevel) else rule.level
        high_event.rule_file = rule.rule_file
        high_event.rule_source = rule.source
        high_event.rule_level = level.lower() if isinstance(level, str) else None
        high_event.rule_type = high_event.type or rule.title

        # Add to timeline
        high_level_timeline.add_event(high_event)
                

    return high_level_timeline

def process_keys(
    high_event: HighLevelEvent,
    low_level_event: LowLevelEvent,
    key_definitions: List[KeyDefinition],
) -> None:
    """Process key definitions and set values in high-level event"""
    key_processor = KeyProcessor()

    # Key extractors read the original message, without the [DECODED: ...]
    # annotation added by -d/--decode
    raw_evidence = getattr(low_level_event, "raw_evidence", None)
    if raw_evidence is not None and raw_evidence != low_level_event.evidence:
        low_level_event = copy.copy(low_level_event)
        low_level_event.evidence = raw_evidence

    for key_def in key_definitions:
        try:
            # Process the key using our new processor
            value = key_processor.process_key(
                key_def,
                low_level_event,
            )

            # Set the key
            if value is not None:
                high_event.set_keys(key_def.name, value)

        except Exception as e:
            print(f"Error processing key {key_def.name}: {str(e)}")
            high_event.set_keys(key_def.name, None)

def create_trigger(rule: Rule, low_level_event: LowLevelEvent, high_level_event: HighLevelEvent) -> ReasoningArtefact:
    """Create a reasoning artifact from the rule's reasoning definition"""
    trigger = ReasoningArtefact()
    trigger.id = low_level_event.id
    trigger.description = format_description(
        rule.reasoning.description, low_level_event
    )
    trigger.provenance = low_level_event.provenance
    trigger.references = rule.references
    trigger.test_event = {
        "type": low_level_event.type,
        "evidence": low_level_event.evidence,
    }
    trigger.keys = high_level_event.keys
    return trigger

def format_description(description_template: str, event: BaseEvent) -> str:
    """Format the description template with event data"""
    try:
        # First try to format using any available keys in the low level event
        return description_template.format(**event.to_dict())
    except:  # noqa: E722
        # If that fails, return the template as is
        return description_template
