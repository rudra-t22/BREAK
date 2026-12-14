"""Fixers, looked up by the `guard-fixer` name in each rule's metadata."""

from __future__ import annotations

from guard.fix.base import Fixer, Patch
from guard.fix.yaml_safe_load import YamlSafeLoadFixer

FIXERS: dict[str, Fixer] = {f.name: f for f in [YamlSafeLoadFixer()]}


def get_fixer(name: str | None) -> Fixer | None:
    return FIXERS.get(name) if name else None


__all__ = ["FIXERS", "Fixer", "Patch", "get_fixer"]
