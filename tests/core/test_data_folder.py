"""The tests must not write into the user's real data folder (see tests/conftest.py)."""

import os
import subprocess
import sys
from pathlib import Path

from breaksec import local_state

SRC = Path(local_state.__file__).parents[1]


def test_tests_use_a_temporary_data_folder(private_data_folder):
    assert local_state.folder().is_relative_to(private_data_folder)

    code = "from breaksec import local_state; print(local_state.folder())"
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    done = subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True
    )
    assert Path(done.stdout.strip()).is_relative_to(private_data_folder)
