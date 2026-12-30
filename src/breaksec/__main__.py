"""Lets you run BREAK with `python -P -m breaksec`."""

import sys

# Without -P, Python loads modules from the current folder first. If that is the
# scanned repo, its own argparse.py would run. So check before importing anything else.
if not sys.flags.safe_path:
    print("breaksec: start it with `python -P -m breaksec`", file=sys.stderr)
    sys.exit(2)

# -P keeps the current folder out, but PYTHONPATH can name it too. start.py takes that out.
from breaksec.start import main  # noqa: E402

sys.exit(main())
