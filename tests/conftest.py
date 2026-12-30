"""Keep the tests away from the user's real data folder (see local_state.folder)."""

import os
import shutil
import tempfile
from pathlib import Path

import pytest


@pytest.fixture(autouse=True, scope="session")
def private_data_folder(tmp_path_factory):
    """Point the variable that decides where that folder is at a temporary one.

    A variable, not a replaced function, so that programs which a test starts get it too.
    """
    # Resolved, because BREAK refuses links, and macOS has one on the way to its temp folders.
    if os.name == "nt":
        # A short path: BREAK has Semgrep's temporary files below LOCALAPPDATA, and Semgrep can't
        # work with a long one. pytest's own temporary folders are too long for that.
        temp = Path(tempfile.mkdtemp(prefix="bk-")).resolve()
    else:
        temp = tmp_path_factory.mktemp("home").resolve()
    with pytest.MonkeyPatch.context() as patch:
        if os.name == "nt":
            patch.setenv("LOCALAPPDATA", str(temp))
        else:
            # Docker keeps its settings in the home folder. tests/live still needs the real ones.
            patch.setenv("DOCKER_CONFIG", os.getenv("DOCKER_CONFIG", str(Path.home() / ".docker")))
            patch.setenv("HOME", str(temp))
        yield temp
    if os.name == "nt":
        shutil.rmtree(temp, ignore_errors=True)
