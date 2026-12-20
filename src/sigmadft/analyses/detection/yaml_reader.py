# src/sigmadft/analyses/detection/yaml_reader.py

import yaml
from sigmadft.analyses.detection.rule import Rule


class YAMLReader:
    def __init__(self, file_path):
        self.file_path = file_path

    def read(self) -> Rule:
        with open(self.file_path, "r") as file:
            rule_data = yaml.safe_load(file)

        return Rule.from_yaml(rule_data)
