# Safe samples. Each "ok:" comment marks a line the rule must NOT flag.
import json

import yaml
from yaml import SafeLoader


def safe_load(f):
    # ok: python.unsafe-yaml-load
    return yaml.safe_load(f)


def explicit_safe_loader(f):
    # ok: python.unsafe-yaml-load
    return yaml.load(f, Loader=yaml.SafeLoader)


def imported_safe_loader(f):
    # ok: python.unsafe-yaml-load
    return yaml.load(f, Loader=SafeLoader)


def positional_c_safe_loader(f):
    # ok: python.unsafe-yaml-load
    return yaml.load(f, yaml.CSafeLoader)


def base_loader(f):
    # ok: python.unsafe-yaml-load
    return yaml.load(f, Loader=yaml.BaseLoader)


def other_module_named_load(f):
    # ok: python.unsafe-yaml-load
    return json.load(f)
