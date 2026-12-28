#!/bin/sh
# Installs BREAK on macOS and Linux:  ./install.sh
# This file only finds a Python. The work happens in installer/install.py.
set -eu

folder=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

# The newest Python that BREAK supports. On Debian and Ubuntu, ensurepip is a separate package.
check='import ensurepip, sys, venv; sys.exit(not (3, 12) <= sys.version_info[:2] <= (3, 14))'
for python in python3.14 python3.13 python3.12 python3; do
    if command -v "$python" >/dev/null 2>&1 && "$python" -I -c "$check" >/dev/null 2>&1; then
        exec "$python" -I "$folder/installer/install.py" "$@"
    fi
done

echo "BREAK needs Python 3.12, 3.13 or 3.14, and none was found." >&2
echo "macOS: get it from https://www.python.org/downloads/" >&2
echo "Debian and Ubuntu: also install the package python3-venv (sudo apt install python3-venv)." >&2
exit 1
