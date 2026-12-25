"""Lets you run BREAK with `python -P -m breaksec`."""

import sys

# Without -P, Python loads modules from the current folder first. If that is the
# scanned repo, its own argparse.py would run. So check before importing anything else.
if not sys.flags.safe_path:
    sys.exit("breaksec: start it with `python -P -m breaksec`")

from breaksec.cli import main  # noqa: E402

sys.exit(main())
