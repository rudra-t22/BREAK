"""What the `breaksec` command and `python -m breaksec` run.

PYTHONPATH can name the current folder, for example with an empty part. In a hostile project that
folder may hold its own argparse.py. So take those folders out before anything else is imported.
Python always loads `sys` and `os` itself when it starts, and for -m also a few more, such as
`importlib`, `warnings` and `types`: this file can't stop those. So for somebody else's code, use
`python -I -m breaksec`, or the installed command. The commands of install.cmd and install.sh
are stricter: they start Python with -I, which ignores PYTHONPATH completely.
"""

import os
import sys


def main() -> int:
    given = os.environ.pop("PYTHONPATH", None)
    if given is not None and not sys.flags.ignore_environment:
        folders = {os.path.abspath(folder) for folder in given.split(os.pathsep)}
        # But keep BREAK's own folder: with `python -m breaksec` it can come from PYTHONPATH,
        # and the processes that BREAK starts must find it too.
        folders.discard(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        sys.path[:] = [folder for folder in sys.path if os.path.abspath(folder) not in folders]
    from breaksec.cli import main as run

    return run()
