"""Keep the tests away from the user's real data folder (see local_state.folder)."""

import os
from pathlib import Path

import pytest


@pytest.fixture(autouse=True, scope="session")
def private_data_folder(tmp_path_factory):
    """Point the variable that decides where that folder is at a temporary one.

    A variable, not a replaced function, so that programs which a test starts get it too.
    """
    # Resolved, because BREAK refuses links, and macOS has one on the way to its temp folders.
    temp = tmp_path_factory.mktemp("home").resolve()
    with pytest.MonkeyPatch.context() as patch:
        if os.name == "nt":
            patch.setenv("LOCALAPPDATA", str(temp))
        else:
            # Docker keeps its settings in the home folder. tests/live still needs the real ones.
            patch.setenv("DOCKER_CONFIG", os.getenv("DOCKER_CONFIG", str(Path.home() / ".docker")))
            patch.setenv("HOME", str(temp))
        yield temp
