"""Install BREAK for the current Windows user, so that `breaksec` works in every folder.

    install.cmd                 install, or update to the version in this folder
    install.cmd --here          don't install packages again: use the .venv in this folder
    install.cmd --uninstall     remove it again

What it does:
1. Makes a Python environment of its own in %LOCALAPPDATA%\\breaksec. Other programs and
   projects are not touched, and no administrator rights are needed.
2. Installs the exact packages that BREAK was tested with. pip compares each one with the hash
   in requirements.txt and refuses anything else.
3. Tries it on a small example. Windows' Smart App Control blocks unsigned programs that it
   doesn't know, and can block a part of Semgrep. Then this installer says so and stops.
4. Asks before it adds the `breaksec` command to your PATH.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import venv
import winreg
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]
FOLDER = Path(os.environ["LOCALAPPDATA"]) / "breaksec"
ENVIRONMENT = "Environment"  # where Windows keeps this user's PATH, in the registry
MARKER = "installed-by-breaksec.txt"
# -P stops Python from loading files out of the folder that is being scanned.
HERE = SOURCE / ".venv" / "Scripts" / "python.exe"
HERE_COMMAND = f'@setlocal\r\n@set "PYTHONPATH={SOURCE / "src"}"\r\n@"{HERE}" -P -m breaksec %*\r\n'
COMMAND = '@"%~dp0..\\venv\\Scripts\\python.exe" -P -m breaksec %*\r\n'


def yes(question: str) -> bool:
    try:
        return input(f"{question} [y/N] ").strip().lower() in {"y", "yes"}
    except EOFError:  # nobody is there to answer
        return False


def prepare(folder: Path) -> None:
    if folder.exists() and any(folder.iterdir()) and not (folder / MARKER).exists():
        sys.exit(f"{folder} exists and was not made by this installer, so it is left alone.")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / MARKER).write_text(f"Installed from {SOURCE}\n", encoding="utf-8")
    (folder / "bin").mkdir(exist_ok=True)


def install(folder: Path) -> None:
    prepare(folder)
    print("1/3 Making a Python environment...")
    venv.create(folder / "venv", clear=True, with_pip=True)
    print("2/3 Installing the tested packages. This can take a few minutes...")
    for lock in ("requirements.txt", "requirements-build.txt"):
        _pip(folder, "--require-hashes", "-r", str(SOURCE / lock))
    print("3/3 Installing BREAK...")
    # --no-index: everything it needs is installed now, so nothing else may be downloaded.
    _pip(folder, "--no-index", "--no-deps", "--no-build-isolation", str(SOURCE))
    (folder / "bin" / "breaksec.cmd").write_bytes(COMMAND.encode())


def install_here(folder: Path) -> None:
    if not HERE.exists():
        sys.exit("There is no .venv in this folder. See the README, or run install.cmd alone.")
    prepare(folder)
    (folder / "bin" / "breaksec.cmd").write_bytes(HERE_COMMAND.encode("ascii"))


def try_it(folder: Path) -> None:
    """Scan a small example with a known mistake, and stop if BREAK doesn't report it."""
    print("Trying it on a small example...")
    with tempfile.TemporaryDirectory() as example:
        Path(example, "login.js").write_text("const loginCode = Math.random();\n")
        command = [str(folder / "bin" / "breaksec.cmd"), "scan", example, "--plain"]
        result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace")
    if "breaksec.t09." not in result.stdout:
        print(result.stdout + result.stderr)
        sys.exit("BREAK is copied, but it doesn't work on this PC yet. The reason is above.")


def _pip(folder: Path, *arguments: str) -> None:
    python = folder / "venv" / "Scripts" / "python.exe"
    command = [str(python), "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
    if subprocess.run([*command, *arguments]).returncode:
        sys.exit("pip failed, see the message above.")


def uninstall(folder: Path) -> None:
    if not (folder / MARKER).exists():
        sys.exit(f"BREAK is not installed in {folder}.")
    if yes(f"Delete {folder}?"):
        shutil.rmtree(folder)
        change_path(folder / "bin", add=False)
        print("BREAK is removed.")


def new_path(old: str, folder: Path, add: bool) -> str:
    """The PATH with this folder added at the end, or removed. The rest stays as it is."""
    parts = [part for part in old.split(";") if part.rstrip("\\").lower() != str(folder).lower()]
    if add:
        parts = [part for part in parts if part] + [str(folder)]
    return ";".join(parts)


def change_path(folder: Path, add: bool) -> None:
    """Change this user's PATH in the registry. The PATH of the whole computer is not touched."""
    access = winreg.KEY_READ | winreg.KEY_WRITE
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENVIRONMENT, access=access) as key:
        try:
            old, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            old, kind = "", winreg.REG_EXPAND_SZ
        if new_path(old, folder, add) != old:
            winreg.SetValueEx(key, "Path", 0, kind, new_path(old, folder, add))
    # Tell Windows, so that new terminal windows see the change.
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 2, 5000, None)


def main() -> None:
    parser = argparse.ArgumentParser(prog="install.cmd", description="Install BREAK.")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--here", action="store_true", help="use the .venv in this folder")
    parser.add_argument("--folder", type=Path, default=FOLDER, help=f"instead of {FOLDER}")
    args = parser.parse_args()
    if sys.version_info[:2] != (3, 14):
        sys.exit(f"This is Python {sys.version.split()[0]}. BREAK is tested with Python 3.14 only.")
    folder = args.folder.resolve()
    if args.uninstall:
        uninstall(folder)
        return
    if args.here:
        install_here(folder)
    else:
        install(folder)
    try_it(folder)
    print("\nBREAK is installed.")
    if yes(f"Add {folder / 'bin'} to your PATH, so that `breaksec` works in every folder?"):
        change_path(folder / "bin", add=True)
        print("Done. Open a new terminal window, go to a project and type:  breaksec scan")
    else:
        print(f"Start it with:  {folder / 'bin' / 'breaksec.cmd'} scan")


if __name__ == "__main__":
    main()
