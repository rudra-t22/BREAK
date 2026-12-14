"""Detection: find problems, change nothing.

Anything with a `scan(targets) -> ScanResult` method counts as a Detector.
The real one wraps Semgrep; tests can pass in a fake one.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

from guard.models import ScanResult


class Detector(Protocol):
    def scan(self, targets: Sequence[Path]) -> ScanResult: ...
