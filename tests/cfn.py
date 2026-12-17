"""Reads template.yaml for the tests: CloudFormation short tags (!Ref, !Sub, !If...) become plain
{"Ref": ...} / {"Fn::Sub": ...} dictionaries, so PyYAML can load the template."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


class _Loader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    name = "Ref" if suffix == "Ref" else "Fn::" + suffix
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
        if suffix == "GetAtt":
            value = value.split(".", 1)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {name: value}


_Loader.add_multi_constructor("!", _tag)


def template():
    return yaml.load((ROOT / "template.yaml").read_text(encoding="utf-8"), Loader=_Loader)


def resources():
    return template()["Resources"]


def fast_robot_code():
    """The inline code of the fast robot, exactly as CloudFormation deploys it (file index.py)."""
    return resources()["FastRobotFunction"]["Properties"]["Code"]["ZipFile"]
