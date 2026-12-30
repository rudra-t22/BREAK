"""Install BREAK for the current user, so that `breaksec` works in every folder.

    install.cmd                 install, or update to the version in this folder
    install.cmd --here          don't install packages again: use the .venv in this folder
    install.cmd --uninstall     remove it again

On macOS and Linux, use ./install.sh instead of install.cmd.

What it does:
1. Makes a Python environment of its own, in %LOCALAPPDATA%\\breaksec on Windows and in
   ~/.local/share/breaksec on macOS and Linux. Other programs and projects are not touched,
   and no administrator rights are needed.
2. Installs the exact packages that BREAK was tested with. pip compares each one with the hash
   in requirements.txt and refuses anything else.
3. Tries it on a small example. Windows' Smart App Control blocks unsigned programs that it
   doesn't know, and can block a part of Semgrep. Then this installer says so and stops.
4. Asks before it adds the `breaksec` command: to your PATH on Windows, and as a small file in
   ~/.local/bin on macOS and Linux. It never changes the settings files of your shell.
"""

from __future__ import annotations

import argparse
import os
import platform
import shlex
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import venv
from contextlib import contextmanager, suppress
from pathlib import Path

WINDOWS = sys.platform == "win32"
if WINDOWS:
    import ctypes
    import winreg

SOURCE = Path(__file__).resolve().parents[1]
ENVIRONMENT = "Environment"  # where Windows keeps this user's PATH, in the registry
MARKER = "installed-by-breaksec.txt"
OLDEST, NEWEST = (3, 12), (3, 14)
OLDEST_GLIBC = (2, 34)  # what Semgrep's files for Linux need
PYTHON = Path("Scripts", "python.exe") if WINDOWS else Path("bin", "python")
LAUNCHER = "breaksec.cmd" if WINDOWS else "breaksec"
# -I stops Python from loading files out of the folder that is being scanned, also if a setting
# such as PYTHONPATH points there. --here needs PYTHONPATH itself: it replaces the user's, and -P
# keeps the current folder out.
HERE = SOURCE / ".venv" / PYTHON
HERE_COMMAND = f'@setlocal\r\n@set "PYTHONPATH={SOURCE / "src"}"\r\n@"{HERE}" -P -m breaksec %*\r\n'
COMMAND = '@"%~dp0..\\venv\\Scripts\\python.exe" -I -m breaksec %*\r\n'
OURS = "# Made by the installer of BREAK."  # so that we never replace somebody else's command


def default_folder() -> Path:
    if WINDOWS:
        return Path(os.environ["LOCALAPPDATA"]) / "breaksec"
    data = Path(os.environ.get("XDG_DATA_HOME", ""))
    # The XDG standard says to ignore a path that isn't absolute.
    return (data if data.is_absolute() else Path.home() / ".local" / "share") / "breaksec"


def why_not(version: tuple[int, int], system: str, machine: str, libc: tuple[str, str]) -> str:
    """Why BREAK can't run on this computer, or "" if it can. Semgrep decides most of this."""
    if not OLDEST <= version <= NEWEST:
        return f"This is Python {version[0]}.{version[1]}. BREAK needs Python 3.12, 3.13 or 3.14."
    if system == "win32":
        if machine != "win-amd64":
            return "BREAK needs the 64-bit Python for Intel and AMD (x86-64), also on ARM PCs."
    elif system == "darwin":
        if machine != "arm64":
            return (
                "BREAK needs a Mac with an Apple chip (M1 or newer), and a Python made for it. "
                "Semgrep, which BREAK uses, has no version for Intel Macs."
            )
    elif system == "linux":
        if machine not in {"x86_64", "aarch64"}:
            return f"Semgrep, which BREAK uses, has no version for this processor ({machine})."
        name, number = libc
        if name == "glibc" and tuple(map(int, number.split(".")[:2])) < OLDEST_GLIBC:
            return (
                f"This Linux is too old: it has glibc {number}, and Semgrep needs 2.34 or newer "
                "(for example Ubuntu 22.04 or Debian 12)."
            )
    else:
        return f"BREAK works on Windows, macOS and Linux, not on {system}."
    return ""


def unix_command(python: Path, source: Path | None = None) -> str:
    """The small shell script that starts BREAK on macOS and Linux."""
    path = f"export PYTHONPATH={shlex.quote(str(source))}\n" if source else ""
    flag = "-P" if source else "-I"
    return f'#!/bin/sh\n{OURS}\n{path}exec {shlex.quote(str(python))} {flag} -m breaksec "$@"\n'


def write_unix_command(file: Path, text: str) -> None:
    file.write_bytes(os.fsencode(text))
    file.chmod(0o755)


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


@contextmanager
def own_temp(folder: Path):
    """Use a temporary folder inside our own folder, on Windows.

    Python and pip unpack programs into the temporary folder and run them from there. Some programs
    set TEMP, TMP or TMPDIR to a folder that everyone on the computer can change, and there
    somebody else could swap those files.
    """
    if not WINDOWS:  # macOS and Linux make each of these folders for one user only
        yield
        return
    temp = folder / "temp"
    temp.mkdir(exist_ok=True)
    before = {name: os.environ.get(name) for name in ("TEMP", "TMP", "TMPDIR")}
    os.environ.update(dict.fromkeys(before, str(temp)))  # for the programs that we start
    try:
        yield
    finally:
        for name, value in before.items():
            os.environ.pop(name)
            if value is not None:
                os.environ[name] = value
        shutil.rmtree(temp, ignore_errors=True)


def install(folder: Path) -> None:
    prepare(folder)
    with own_temp(folder):
        _install_into(folder)


def _install_into(folder: Path) -> None:
    print("1/3 Making a Python environment...")
    # Links to Python on macOS and Linux, as `python -m venv` does. A copy may not start there.
    venv.create(folder / "venv", clear=True, with_pip=True, symlinks=not WINDOWS)
    print("2/3 Installing the tested packages. This can take a few minutes...")
    for lock in ("requirements.txt", "requirements-build.txt"):
        _pip(folder, "--require-hashes", "-r", str(SOURCE / lock))
    print("3/3 Installing BREAK...")
    # --no-index: everything it needs is installed now, so nothing else may be downloaded.
    _pip(folder, "--no-index", "--no-deps", "--no-build-isolation", str(SOURCE))
    if WINDOWS:
        (folder / "bin" / LAUNCHER).write_bytes(COMMAND.encode())
    else:
        write_unix_command(folder / "bin" / LAUNCHER, unix_command(folder / "venv" / PYTHON))


def install_here(folder: Path) -> None:
    if not HERE.exists():
        sys.exit("There is no .venv in this folder. See the README, or leave out --here.")
    prepare(folder)
    if WINDOWS:
        (folder / "bin" / LAUNCHER).write_bytes(HERE_COMMAND.encode("ascii"))
    else:
        write_unix_command(folder / "bin" / LAUNCHER, unix_command(HERE, SOURCE / "src"))


def try_it(folder: Path) -> None:
    """Scan a small example with a known mistake, and stop if BREAK doesn't report it."""
    print("Trying it on a small example...")
    with tempfile.TemporaryDirectory() as example:
        Path(example, "login.js").write_text("const loginCode = Math.random();\n")
        command = [str(folder / "bin" / LAUNCHER), "scan", example, "--plain"]
        result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace")
    if "breaksec.t09." not in result.stdout:
        print(result.stdout + result.stderr)
        sys.exit("BREAK is copied, but it doesn't work on this computer yet. The reason is above.")


def _pip(folder: Path, *arguments: str) -> None:
    python = folder / "venv" / PYTHON
    command = [str(python), "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
    if subprocess.run([*command, *arguments]).returncode:
        sys.exit("pip failed, see the message above.")


def uninstall(folder: Path) -> None:
    if not (folder / MARKER).exists():
        sys.exit(f"BREAK is not installed in {folder}.")
    if yes(f"Delete {folder}?"):
        if WINDOWS:
            change_path(folder / "bin", add=False)
        else:
            remove_unix_command(folder)
        try:
            delete_folder(folder)
        except OSError:
            sys.exit(
                f"Could not delete everything in {folder}. Close BREAK, and the terminals and "
                "editors that use this folder, then uninstall again."
            )
        print("BREAK is removed.")


def delete_folder(folder: Path) -> None:
    """Delete the installer's folder. The marker goes last: without it, an uninstall that was
    interrupted could not be run again, and nor could an install."""
    for part in list(folder.iterdir()):
        if part.name == MARKER:
            continue
        if part.is_junction():
            part.rmdir()  # only the link, never what it points to
        elif part.is_dir() and not part.is_symlink():
            shutil.rmtree(part)
        else:
            part.unlink()
    (folder / MARKER).unlink()
    with suppress(OSError):  # an empty folder that is still open does no harm
        folder.rmdir()


def user_command() -> Path:
    return Path.home() / ".local" / "bin" / LAUNCHER


def is_ours(file: Path) -> bool:
    if file.is_symlink() or not file.is_file():  # pipx, for example, makes a link
        return False
    return OURS.encode() in file.read_bytes()[:200]


def add_unix_command(folder: Path) -> bool:
    """Put the command in ~/.local/bin, unless somebody else's file has that name."""
    file = user_command()
    if os.path.lexists(file) and not is_ours(file):
        print(f"{file} exists and was not made by this installer, so it is left alone.")
        return False
    file.parent.mkdir(parents=True, exist_ok=True)
    write_unix_command(file, os.fsdecode((folder / "bin" / LAUNCHER).read_bytes()))
    return True


def remove_unix_command(folder: Path) -> None:
    """Remove the command, but only if it starts the BREAK in this folder."""
    file, installed = user_command(), folder / "bin" / LAUNCHER
    if is_ours(file) and installed.is_file() and file.read_bytes() == installed.read_bytes():
        file.unlink()


def offer_unix_command(folder: Path) -> None:
    file = user_command()
    if not yes(f"Add {file}, so that `breaksec` works in every folder?") or not (
        add_unix_command(folder)
    ):
        print(f"Start it with:  {shlex.quote(str(folder / 'bin' / LAUNCHER))} scan")
        return
    if str(file.parent) not in os.environ.get("PATH", "").split(os.pathsep):
        settings = "~/.zshrc" if sys.platform == "darwin" else "~/.bashrc"
        print(f"{file.parent} is not on your PATH yet. Add this line to {settings}")
        print("(or to the settings file of your shell, if you use another one):\n")
        print('    export PATH="$HOME/.local/bin:$PATH"\n')
    print("Done. Open a new terminal window, go to a project and type:  breaksec scan")


def offer_windows_command(folder: Path) -> None:
    if yes(f"Add {folder / 'bin'} to your PATH, so that `breaksec` works in every folder?"):
        change_path(folder / "bin", add=True)
        print("Done. Open a new terminal window, go to a project and type:  breaksec scan")
        print("For somebody else's code, use PowerShell, not the old Command Prompt (cmd).")
        print("That one runs programs from the current folder first, also a fake breaksec.")
    else:
        print(f"Start it with:  {folder / 'bin' / LAUNCHER} scan")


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
    standard = default_folder()
    program = "install.cmd" if WINDOWS else "install.sh"
    parser = argparse.ArgumentParser(prog=program, description="Install BREAK.")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--here", action="store_true", help="use the .venv in this folder")
    parser.add_argument("--folder", type=Path, default=standard, help=f"instead of {standard}")
    args = parser.parse_args()
    machine = sysconfig.get_platform() if WINDOWS else platform.machine()
    if reason := why_not(sys.version_info[:2], sys.platform, machine, platform.libc_ver()):
        sys.exit(reason)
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
    if WINDOWS:
        offer_windows_command(folder)
    else:
        offer_unix_command(folder)


if __name__ == "__main__":
    main()
