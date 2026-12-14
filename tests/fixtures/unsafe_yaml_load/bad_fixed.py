# Insecure samples. Each "ruleid:" comment marks a line the rule MUST flag.
import yaml
import yaml as y
from yaml import FullLoader, load


def plain(f):
    # ruleid: python.unsafe-yaml-load
    return yaml.safe_load(f)


def full_loader(f):
    # ruleid: python.unsafe-yaml-load
    return yaml.safe_load(f)


def aliased_module(f):
    # ruleid: python.unsafe-yaml-load
    return y.safe_load(f)


def load_all_positional_loader(f):
    # ruleid: python.unsafe-yaml-load
    return list(yaml.safe_load_all(f))


def bare_import(f):
    # Flagged, but the fixer declines: renaming `load` would need a new import.
    # ruleid: python.unsafe-yaml-load
    return load(f, Loader=yaml.Loader)


def multi_line(f):
    # ruleid: python.unsafe-yaml-load
    return yaml.safe_load(
        f,  # the config stream
    )
