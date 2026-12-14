"""Unit tests for the fixer alone: source text in, source text out."""

from __future__ import annotations

import pytest
from conftest import yaml_load_calls

from guard.fix.yaml_safe_load import YamlSafeLoadFixer
from guard.models import Finding

fixer = YamlSafeLoadFixer()


def fix_first(src: str) -> str | None:
    return fixer.apply(src, yaml_load_calls(src)[0])


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("yaml.load(f)", "yaml.safe_load(f)"),
        ("yaml.load(f, Loader=yaml.FullLoader)", "yaml.safe_load(f)"),
        ("yaml.load(f, Loader=FullLoader)", "yaml.safe_load(f)"),
        ("yaml.load(f, yaml.UnsafeLoader)", "yaml.safe_load(f)"),
        ("yaml.load(Loader=yaml.Loader, stream=f)", "yaml.safe_load(stream=f)"),
        ("y.load(f, Loader=y.CLoader)", "y.safe_load(f)"),
        ("yaml.load_all(f, yaml.Loader)", "yaml.safe_load_all(f)"),
        ("yaml.load(f)['key']", "yaml.safe_load(f)['key']"),
    ],
)
def test_rewrites(before: str, after: str) -> None:
    src = f"import yaml\nx = {before}  # keep me\n"
    assert fix_first(src) == f"import yaml\nx = {after}  # keep me\n"


def test_keeps_comments_in_multiline_call() -> None:
    src = "import yaml\ncfg = yaml.load(\n    f,  # the stream\n    Loader=yaml.FullLoader,\n)\n"
    assert fix_first(src) == "import yaml\ncfg = yaml.safe_load(\n    f,  # the stream\n)\n"


def test_only_touches_the_targeted_call() -> None:
    src = "import yaml\na = yaml.load(f)\nb = yaml.load(g)\n"
    second = yaml_load_calls(src)[1]
    assert fixer.apply(src, second) == "import yaml\na = yaml.load(f)\nb = yaml.safe_load(g)\n"


@pytest.mark.parametrize(
    "call",
    [
        "yaml.load(f, Loader=MyCustomLoader)",  # custom loader: behaviour may differ
        "yaml.load(*args)",  # can't see the Loader
        "yaml.load(f, **opts)",
    ],
)
def test_declines_when_unsure(call: str) -> None:
    src = f"import yaml\nx = {call}\n"
    assert fix_first(src) is None


def test_declines_bare_load() -> None:
    src = "from yaml import load\nx = load(f)\n"
    f = Finding("python.unsafe-yaml-load", __file__, 2, 5, 2, 12, "m", fixer="yaml-safe-load")
    assert fixer.apply(src, f) is None


def test_declines_when_position_matches_nothing() -> None:
    src = "import yaml\nx = yaml.load(f)\n"
    stale = Finding("python.unsafe-yaml-load", __file__, 9, 1, 9, 5, "m")
    assert fixer.apply(src, stale) is None


def test_preserves_windows_line_endings() -> None:
    src = "import yaml\r\nx = yaml.load(f)\r\n"
    assert fix_first(src) == "import yaml\r\nx = yaml.safe_load(f)\r\n"


def test_non_ascii_before_the_call() -> None:
    # Findings use byte columns; "é" is 2 bytes but 1 character.
    src = 'import yaml\nx = "café"; d = yaml.load(s)\n'
    assert fix_first(src) == 'import yaml\nx = "café"; d = yaml.safe_load(s)\n'
