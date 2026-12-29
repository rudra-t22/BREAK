"""What the `breaksec` command runs, also when pip or uvx made that command.

PYTHONPATH can name the current folder, for example with an empty part. In a hostile project that
folder may hold its own argparse.py. So take those folders out before anything else is imported.
Python always loads `sys` and `os` itself when it starts. The commands of install.cmd and install.sh
are stricter: they start Python with -I, which ignores PYTHONPATH completely.
"""

import os
import sys


def main() -> int:
    given = os.environ.pop("PYTHONPATH", None)
    if given is not None and not sys.flags.ignore_environment:
        folders = {os.path.abspath(folder) for folder in given.split(os.pathsep)}
        sys.path[:] = [folder for folder in sys.path if os.path.abspath(folder) not in folders]
    from breaksec.cli import main as run

    return run()
