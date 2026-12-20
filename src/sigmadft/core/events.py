# src/sigmadft/core/events.py

"""Events of a SigmaDFT timeline: a LowLevelEvent per log line, a HighLevelEvent per
detected (or grouped) event."""

import re
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional


class BaseEvent(ABC):
    """Abstract base class for event types"""

    def __init__(self):
        self.id: Optional[Any] = None               
        self.date_time_min: Optional[str] = None    
        self.date_time_max: Optional[str] = None    
        self.type: Optional[str] = None             
        self.keys: Dict[str, Any] = {}              

    @abstractmethod
    def to_dict(self) -> Dict[str, Any]:
        """Convert the event to a dictionary for serialization"""
        pass


class LowLevelEvent(BaseEvent):
    def __init__(self):
        super().__init__()
        self.path: Optional[str] = None           
        self.provenance: Optional[Dict] = None    
        self.evidence: Optional[str] = None       
        self.plugin: Optional[str] = None         
    
    def match(self, test_event):
        """Tries to match a test event with the current event and returns true if they match"""
        if not re.search(test_event.type, self.type):
            return None
        if re.search(test_event.evidence, self.evidence) is None:
            return None
        else:
            return True
    
    def to_dict(self):
        """Converts the event to a dictionary"""
        event_dict = {
            'id': self.id,
            'date_time_min': self.date_time_min,
            'date_time_max': self.date_time_max,
            'type': self.type,
            'path': self.path,
            'evidence': self.evidence,
            'provenance': self.provenance,
            'plugin': self.plugin,
            'keys': self.keys
        }
        
        return event_dict


class HighLevelEvent(BaseEvent):
    """High level event class"""
    
    def __init__(self):
        super().__init__()
        self.evidence_message: Optional[str] = None              
        self.description: Optional[str] = None                  
        self.category: Optional[str] = None                     
        self.device: Optional[str] = None                       
        self.files: Optional[List[str]] = None                  
        self.trigger: Optional[ReasoningArtefact] = None        
        self.supporting: Dict[str, List[Dict[str, Any]]] = {}   # five low level events before and after the event
        self.merged_id: List[int] = []                          
        self.date_time_iso: Optional[datetime] = None
        # All rules that matched this log line: {rule_file: {type, source, level}}
        # Set by reconstruction.grouping.group_consecutive_by_type (grouped output)
        self.ids: Optional[List[Any]] = None
        self.count: Optional[int] = None
        self.type_candidate: Dict[str, Dict[str, Optional[str]]] = {}
        # Rule that produced this event (filled by ReadFromYamlAnalyzer)
        self.rule_file: Optional[str] = None
        self.rule_source: Optional[str] = None
        self.rule_level: Optional[str] = None
        self.rule_type: Optional[str] = None

    def add_time(self, date_time: str) -> None:
        """Sets the time for the event, adjusting min and max if necessary"""
        self.date_time_min = date_time
        self.date_time_max = date_time

    def set_keys(self, key: Any, value: Any) -> None:
        """Adds additional information to the event"""
        self.keys[key] = value

    def merge(self, event_id: int) -> None:
        """Adds an event ID to the list of merged events"""
        self.merged_id.append(event_id)

    def to_dict(self) -> Dict[str, Any]:
        """Convert the event to a dictionary for JSON serialization"""
        return {
            "id": self.id,
            "date_time_min": self.date_time_min,
            "date_time_max": self.date_time_max,
            "evidence_message": self.evidence_message,
            "type_candidate": self.type_candidate,
            "type": self.type,
            "description": self.description,
            "category": self.category,
            "device": self.device,
            "files": self.files,
            "keys": self.keys,
            "trigger": self.trigger.to_dict() if self.trigger else None,
            "supporting": self.supporting,
            "merged_id": self.merged_id,
        }


class ReasoningArtefact:
    """Reasoning artefact class"""
    
    def __init__(self):
        self.id: Optional[str] = None                       # Unique identifier for the reasoning artefact
        self.description: Optional[str] = None              # Human-readable description of the reasoning artefact
        self.test_event: Optional[Dict[str, str]] = None    # The event that triggered the reasoning artefact
        self.provenance: Optional[Dict[str, Any]] = None    # Provenance details for traceability
        self.keys: Dict[str, Any] = {}                      # Additional key-value pairs with extra information
        self.references: Optional[List[str]] = None         # Reference to external sources

    def set_keys(self, key: Any, value: Any):
        # Adds additional information to the reasoning artefact
        self.keys[key] = value
    
    def add_time(self, date_time: str):
        # Sets the time for the event, adjusting min and max if necessary
        self.date_time_min = date_time
        self.date_time_max = date_time
    
    def to_dict(self) -> dict:
        # Converts the reasoning artefact to a dictionary
        if type(self.test_event) is not dict:
            test_event = {
                'type': self.test_event.type,
                'evidence': self.test_event.evidence
            },
        else:
            test_event = self.test_event
        
        reasoning_dict = {
            'id': self.id,
            'description': self.description,
            'test_event': test_event,
            'provenance': self.provenance,
            'keys': self.keys,
            'references': self.references
        }
        
        return reasoning_dict
