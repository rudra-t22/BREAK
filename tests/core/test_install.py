"""The installer, the lock files and the GitHub workflows.

The installer must keep the user's PATH, and never touch a file or folder that isn't ours.
"""

import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from importlib import metadata
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from ruamel.yaml import YAML

from breaksec import report
from breaksec.models import ScanResult

ROOT = Path(__file__).parents[2]
spec = importlib.util.spec_from_file_location("install", ROOT / "installer" / "install.py")
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows' registry")
unix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs a Unix shell")
OURS = Path(r"C:\Users\me\AppData\Local\breaksec\bin")


@pytest.mark.parametrize("old", ["", r"C:\a;%USERPROFILE%\b", rf"C:\a;{str(OURS).upper()}\;C:\b"])
def test_path_keeps_everything_else(old):
    new = install.new_path(old, OURS, add=True)
    others = [part for part in old.split(";") if part and "breaksec" not in part.lower()]
    assert new.split(";") == [*others, str(OURS)]
    assert install.new_path(new, OURS, add=True) == new
    assert install.new_path(new, OURS, add=False) == ";".join(others)


@windows_only
def test_the_registry_value_keeps_its_type(monkeypatch):
    import winreg

    key_name = r"Software\breaksec-test"  # our own key, not the real PATH
    monkeypatch.setattr(install, "ENVIRONMENT", key_name)
    old = r"%USERPROFILE%\bin;C:\tools"
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_name) as key:
            winreg.SetValueEx(key, "Path", 0, winreg.REG_EXPAND_SZ, old)
            install.change_path(OURS, add=True)
            assert winreg.QueryValueEx(key, "Path") == (f"{old};{OURS}", winreg.REG_EXPAND_SZ)
            install.change_path(OURS, add=False)
            assert winreg.QueryValueEx(key, "Path") == (old, winreg.REG_EXPAND_SZ)
    finally:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_name)


def test_somebody_elses_folder_is_left_alone(tmp_path):
    (tmp_path / "photo.jpg").write_text("x")
    for action in (install.install, install.uninstall):
        with pytest.raises(SystemExit):
            action(tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["photo.jpg"]


def test_uninstall_asks_first(tmp_path, monkeypatch):
    (tmp_path / install.MARKER).write_text("x")
    monkeypatch.setattr("builtins.input", lambda _: "")
    install.uninstall(tmp_path)
    assert (tmp_path / install.MARKER).exists()


def test_the_command_does_not_load_files_from_the_scanned_folder():
    assert " -I -m breaksec " in install.COMMAND
    assert " -P -m breaksec " in install.HERE_COMMAND  # with a PYTHONPATH of our own
    assert " -I -m breaksec " in install.unix_command(Path("python"))
    assert " -P -m breaksec " in install.unix_command(Path("python"), Path("src"))


def test_the_installed_command_ignores_python_settings(tmp_path):
    """PYTHONPATH may name the scanned folder, for example as an empty entry."""
    marker = tmp_path / "ran"
    (tmp_path / "sitecustomize.py").write_text(f"open({str(marker)!r}, 'w').close()")
    flag = install.COMMAND.split(" -m ")[0].split()[-1]
    for path in (str(tmp_path), ".", f"{os.pathsep}x"):
        subprocess.run(
            [sys.executable, flag, "-c", "import json"],
            cwd=tmp_path,
            env={**os.environ, "PYTHONPATH": path},
            check=True,
        )
    assert not marker.exists()


@pytest.mark.parametrize(("line", "works"), [("breaksec.t09.x", True), ("NOT CHECKED", False)])
def test_the_installer_notices_if_break_does_not_work(tmp_path, line, works):
    (tmp_path / "bin").mkdir()
    command = tmp_path / "bin" / install.LAUNCHER
    command.write_text(f"@echo {line}\n" if install.WINDOWS else f"#!/bin/sh\necho '{line}'\n")
    command.chmod(0o755)
    if works:
        install.try_it(tmp_path)
    else:
        with pytest.raises(SystemExit):
            install.try_it(tmp_path)


def test_the_package_asks_for_the_versions_that_we_tested():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    tested = re.findall(r"^([a-z][\w.-]*==[^\\\n]+?)\s*\\?$", _read("requirements.txt"), re.M)
    asked = {Requirement(line) for line in project["project"]["dependencies"]}
    assert asked == {Requirement(line) for line in tested} and len(asked) > 60
    assert project["build-system"]["requires"][0] in _read("requirements-build.in").splitlines()


GLIBC = ("glibc", "2.39")


@pytest.mark.parametrize(
    ("version", "system", "machine", "libc", "reason"),
    [
        ((3, 12), "win32", "win-amd64", ("", ""), ""),
        ((3, 14), "win32", "win32", ("", ""), "64-bit"),
        ((3, 14), "win32", "win-arm64", ("", ""), "64-bit"),
        ((3, 13), "darwin", "arm64", ("", ""), ""),
        ((3, 13), "darwin", "x86_64", ("", ""), "Intel"),
        ((3, 14), "linux", "x86_64", GLIBC, ""),
        ((3, 14), "linux", "aarch64", ("", ""), ""),  # musl, as in Alpine
        ((3, 14), "linux", "x86_64", ("glibc", "2.31"), "too old"),
        ((3, 14), "linux", "armv7l", GLIBC, "processor"),
        ((3, 11), "linux", "x86_64", GLIBC, "3.12"),
        ((3, 15), "linux", "x86_64", GLIBC, "3.14"),
        ((3, 14), "freebsd14", "amd64", ("", ""), "freebsd"),
    ],
)
def test_it_says_why_a_computer_is_not_supported(version, system, machine, libc, reason):
    answer = install.why_not(version, system, machine, libc)
    assert reason in answer
    assert bool(answer) == bool(reason)


@pytest.fixture
def home(tmp_path, monkeypatch):
    """An empty home folder, with a BREAK installed in it as on macOS and Linux."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("builtins.input", lambda _: "y")
    folder = tmp_path / ".local" / "share" / "breaksec"
    (folder / "bin").mkdir(parents=True)
    (folder / install.MARKER).touch()
    text = install.unix_command(folder / "venv" / "bin" / "python")
    install.write_unix_command(folder / "bin" / install.LAUNCHER, text)
    return folder


def test_the_unix_command_is_added_and_removed(home, monkeypatch, capsys):
    monkeypatch.setattr(install, "WINDOWS", False)
    monkeypatch.setenv("PATH", "/usr/bin")
    install.offer_unix_command(home)
    assert install.is_ours(install.user_command())
    assert 'export PATH="$HOME/.local/bin:$PATH"' in capsys.readouterr().out
    install.offer_unix_command(home)  # an update replaces our own command
    install.uninstall(home)
    assert not install.user_command().exists()
    assert not home.exists()


def test_the_unix_command_needs_a_yes(home, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "")
    install.offer_unix_command(home)
    assert not install.user_command().exists()


def test_somebody_elses_unix_command_is_left_alone(home, monkeypatch, capsys):
    monkeypatch.setattr(install, "WINDOWS", False)
    file = install.user_command()
    file.parent.mkdir(parents=True)
    file.write_text("#!/bin/sh\necho mine\n")
    install.offer_unix_command(home)
    assert "left alone" in capsys.readouterr().out
    install.uninstall(home)
    assert file.read_text() == "#!/bin/sh\necho mine\n"


@unix_only
def test_the_unix_command_works_with_odd_folder_names(tmp_path):
    python = tmp_path / 'it\'s $HOME `x` "y"' / "python"
    python.parent.mkdir()
    python.write_text('#!/bin/sh\nprintf "%s\\n" "$PYTHONPATH" "$@"\n')
    python.chmod(0o755)
    command = tmp_path / "breaksec"
    install.write_unix_command(command, install.unix_command(python, tmp_path / "a b"))
    result = subprocess.run([str(command), "scan", "x y"], capture_output=True, text=True)
    expected = [str(tmp_path / "a b"), "-P", "-m", "breaksec", "scan", "x y"]
    assert result.stdout.splitlines() == expected


@unix_only
@pytest.mark.parametrize(
    ("installed", "chosen"),
    [(["3.12", "3.14"], "3.14"), (["3.12", "3.13"], "3.13"), ([], None)],
)
def test_install_sh_takes_the_newest_python(tmp_path, installed, chosen):
    for version in installed:
        fake = tmp_path / f"python{version}"
        # Says yes to the check (-c), and otherwise prints who it is.
        fake.write_text(f'#!/bin/sh\n[ "$2" = -c ] || echo "{version} $3"\n')
        fake.chmod(0o755)
    (tmp_path / "dirname").symlink_to(shutil.which("dirname"))
    result = subprocess.run(
        ["/bin/sh", str(ROOT / "install.sh"), "--here"],
        capture_output=True,
        text=True,
        env={"PATH": str(tmp_path)},
    )
    assert result.stdout == (f"{chosen} --here\n" if chosen else "")
    assert result.returncode == (0 if chosen else 1)


def _read(name):
    return (ROOT / name).read_text("utf-8")


SYSTEMS = [
    {"sys_platform": "win32", "os_name": "nt", "platform_system": "Windows"},
    {"sys_platform": "darwin", "os_name": "posix", "platform_system": "Darwin"},
    {"sys_platform": "linux", "os_name": "posix", "platform_system": "Linux"},
]
COMPUTERS = [
    {**system, "python_version": f"3.{minor}", "python_full_version": f"3.{minor}.0"}
    for system in SYSTEMS
    for minor in (12, 13, 14)
]


def _needed(roots, pins, computer):
    """The names of all packages that these packages need on this computer."""
    todo = [(root, frozenset({""})) for root in roots]
    done = set()
    while todo:
        wanted, extras = todo.pop()
        if wanted.marker and not any(
            wanted.marker.evaluate({**computer, "extra": extra}) for extra in extras
        ):
            continue
        name = canonicalize_name(wanted.name)
        assert name in pins, f"{name} is missing in the lock file for {computer}"
        version = str(pins[name].specifier).removeprefix("==")
        assert wanted.specifier.contains(version, prereleases=True)
        key = (name, frozenset({"", *wanted.extras}))
        if key in done:
            continue
        done.add(key)
        try:
            requires = metadata.requires(name) or []
        except metadata.PackageNotFoundError:
            assert pins[name].marker  # only a package for another system may be absent here
            continue
        todo += [(Requirement(text), key[1]) for text in requires]
    return {name for name, _ in done}


@pytest.mark.parametrize("name", ["requirements", "requirements-build", "requirements-dev"])
def test_the_lock_files_fit_every_system_and_python(name):
    """pip-compile only looks at the computer it runs on. This checks all of them."""
    if name == "requirements-build" and importlib.util.find_spec("hatchling") is None:
        pytest.skip("install requirements-build.txt first")
    lines = re.findall(r"^(\w\S*==[^\\\n]+) \\$", _read(f"{name}.txt"), re.M)
    pins = {canonicalize_name(pin.name): pin for pin in map(Requirement, lines)}
    roots = [Requirement(x) for x in re.findall(r"^\w.*$", _read(f"{name}.in"), re.M)]
    for computer in COMPUTERS:
        here = {n for n, pin in pins.items() if not pin.marker or pin.marker.evaluate(computer)}
        assert here == _needed(roots, pins, computer), computer


WORKFLOWS = [ROOT / "action.yml", *sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))]


@pytest.mark.parametrize("file", WORKFLOWS, ids=lambda file: file.name)
def test_workflows_are_hardened(file):
    text = file.read_text("utf-8")
    content = YAML(typ="safe").load(text)
    assert "secrets" not in re.sub(r"#.*", "", text)
    assert "pull_request_target" not in text
    jobs = list(content["jobs"].values()) if "jobs" in content else [content["runs"]]
    if "jobs" in content:
        assert content["permissions"] == {}
        # A job that only calls a workflow of this repo can't have steps or a time limit.
        calls = [job for job in jobs if "uses" in job]
        assert all(job["uses"].startswith("./.github/workflows/") for job in calls)
        jobs = [job for job in jobs if "uses" not in job]
        assert all("timeout-minutes" in job for job in jobs)
    for step in (step for job in jobs for step in job["steps"]):
        # Text from outside, put into a script, could add commands to it.
        assert "${{" not in step.get("run", "")
        action = step.get("uses", "./")
        assert action == "./" or re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action)
        if action.startswith("actions/checkout@"):
            assert step["with"]["persist-credentials"] is False


def test_only_the_publish_job_can_prove_who_it_is():
    release = YAML(typ="safe").load(_read(".github/workflows/release.yml"))
    assert list(release["on"]) == ["workflow_dispatch"]
    allowed = [name for name, job in release["jobs"].items() if "id-token" in job["permissions"]]
    assert allowed == ["publish"]
    assert release["jobs"]["publish"]["environment"] == "pypi"


# What a scan that ran to its end prints last, as report.py writes it.
LAST_LINE = report.footer(ScanResult([])).splitlines()[-1]


needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


@needs_bash
@pytest.mark.parametrize(
    ("code", "fail_on", "path", "exit_code", "result"),
    [
        (0, "findings", ".", 0, "clean"),
        (1, "findings", "app", 1, "findings"),
        (2, "findings", ".", 2, "incomplete"),
        (1, "never", ".", 0, "findings"),
        (2, "never", ".", 0, "incomplete"),
        (3, "never", ".", 2, ""),
        (0, "Never", ".", 2, ""),
        (0, "findings", "..", 2, ""),
        (0, "findings", "$(touch hacked)", 2, ""),
    ],
)
def test_the_action(tmp_path, code, fail_on, path, exit_code, result):
    """Run its real script with a fake BREAK, which prints a hostile file name."""
    run_the_action(tmp_path, code, fail_on, path, exit_code, result, LAST_LINE)


@needs_bash
@pytest.mark.parametrize("code", [1, 2])
@pytest.mark.parametrize(
    "printed",
    [
        "breaksec: internal error (MemoryError)",
        # A file of the scanned repo can be called like the last line, but its line goes on.
        f"{LAST_LINE}:3  [auto-fix] breaksec.t09.math-random-code",
        f"warning: {LAST_LINE}",
    ],
)
def test_the_action_fails_if_break_itself_fails(tmp_path, code, printed):
    run_the_action(tmp_path, code, "never", ".", 2, "", printed)


def run_the_action(tmp_path, code, fail_on, path, exit_code, result, last):
    bash = shutil.which("bash")
    if sys.platform == "win32":  # there, bash can also be the one of WSL, a different computer
        folders = Path(shutil.which("git") or "").parents
        bash = next((f / "bin/bash.exe" for f in folders if (f / "bin/bash.exe").is_file()), None)
        if bash is None:
            pytest.skip("needs Git Bash")
    script = YAML(typ="safe").load(_read("action.yml"))["runs"]["steps"][-1]["run"]
    (tmp_path / "work" / "app").mkdir(parents=True)
    fake = tmp_path / "breaksec" / "bin" / "breaksec"
    fake.parent.mkdir(parents=True)
    printed = shlex.quote(last)
    script_text = f"#!/bin/sh\necho '::add-mask::x'\nprintf '%s\\r\\n' {printed}\nexit {code}\n"
    fake.write_text(script_text, newline="\n")
    fake.chmod(0o755)
    output = tmp_path / "output"
    env = {
        **os.environ,
        "GITHUB_ACTION_PATH": str(ROOT),
        "GITHUB_WORKSPACE": str(tmp_path / "work"),
        "GITHUB_OUTPUT": str(output),
        "RUNNER_TEMP": str(tmp_path),
        "RUNNER_OS": "Linux",
        "SCAN_PATH": path,
        "FAIL_ON": fail_on,
    }
    command = [str(bash), "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script]
    done = subprocess.run(command, env=env, capture_output=True, text=True)
    assert done.returncode == exit_code, done.stdout + done.stderr
    assert (output.read_text() if output.exists() else "") == (result and f"result={result}\n")
    assert not list(ROOT.glob("hacked"))
    if "::add-mask::" in done.stdout:
        # GitHub ignores everything between these two lines.
        token = re.search(r"^::stop-commands::([0-9a-f]{32})\n", done.stdout, re.M)[1]
        ignored = done.stdout.split(token)[1]
        assert "::add-mask::x" in ignored


def test_readme_links_also_work_on_pypi():
    """PyPI shows the README without the rest of the repo, so a link needs the full address."""
    links = re.findall(r"\]\(([^)#][^)]*)\)", _read("README.md"))
    assert links and [link for link in links if not link.startswith("https://")] == []
    ours = "https://github.com/rudra-t22/BREAK/blob/main/"
    for link in links:
        if link.startswith(ours):
            assert (ROOT / link.removeprefix(ours).split("#")[0]).exists(), link


def test_version(capsys):
    from breaksec import __version__, cli

    with pytest.raises(SystemExit) as stopped:
        cli.main(["--version"])
    assert stopped.value.code == 0 and __version__ in capsys.readouterr().out


@pytest.mark.parametrize("path", [".", "{x};", ";{x}", "{x};{here}"])
def test_the_command_of_pip_ignores_the_current_folder(tmp_path, path):
    """Finding 6-M1: pip and uvx start us without -I, and PYTHONPATH may name this folder."""
    marker = tmp_path / "ran"
    for name in ("argparse.py", "json.py", "rich.py"):
        (tmp_path / name).write_text(f"open({str(marker)!r}, 'w').close()")
    source = ROOT / "src"
    given = path.format(x=tmp_path / "x", here=tmp_path).replace(";", os.pathsep)
    # As in the script that pip makes: first the package, then its start function.
    code = f"import sys; sys.path.append({str(source)!r}); from breaksec.start import main; main()"
    result = subprocess.run(
        [sys.executable, "-P", "-c", code, "--version"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": given},
        capture_output=True,
        text=True,
    )
    assert "BREAK" in result.stdout and not marker.exists()


def installed(folder):
    """A folder as the installer makes it."""
    for name in (install.MARKER, "bin/breaksec", "venv/held/python"):
        file = folder / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("x")
    return folder


@pytest.mark.parametrize("stopped_by", [PermissionError, KeyboardInterrupt])
def test_an_interrupted_uninstall_can_be_repeated(tmp_path, monkeypatch, stopped_by):
    folder = installed(tmp_path / "breaksec")
    monkeypatch.setattr(install, "yes", lambda question: True)
    # Never touch this computer's PATH or a real `breaksec` command.
    monkeypatch.setattr(install, "change_path", lambda *args, **kwargs: None)
    monkeypatch.setattr(install, "remove_unix_command", lambda folder: None)
    real = os.unlink

    def unlink(path, *args, **kwargs):
        # As when BREAK is still running: this file in venv can't be deleted.
        if Path(path).name == "python":
            raise stopped_by
        real(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", unlink)
    with pytest.raises((SystemExit, stopped_by)):
        install.uninstall(folder)
    assert (folder / install.MARKER).exists()

    monkeypatch.setattr(os, "unlink", real)
    install.uninstall(folder)
    assert not folder.exists()


def test_uninstall_does_not_follow_a_link_out_of_its_folder(tmp_path, monkeypatch):
    outside = tmp_path / "mine"
    outside.mkdir()
    (outside / "photo.jpg").write_text("x")
    folder = installed(tmp_path / "breaksec")
    if sys.platform == "win32":  # junctions, unlike symlinks, need no admin rights
        import _winapi

        _winapi.CreateJunction(str(outside), str(folder / "link"))
    else:
        (folder / "link").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(install, "yes", lambda question: True)
    monkeypatch.setattr(install, "change_path", lambda *args, **kwargs: None)
    monkeypatch.setattr(install, "remove_unix_command", lambda folder: None)
    install.uninstall(folder)
    assert not folder.exists()
    assert (outside / "photo.jpg").exists()


def test_python_m_ignores_the_folders_of_pythonpath_as_the_command_does(tmp_path):
    (tmp_path / "argparse.py").write_text("print('PLANTED')\nraise SystemExit(7)\n")
    env = os.environ | {"PYTHONPATH": os.pathsep.join([".", str(ROOT / "src")])}
    command = [sys.executable, "-P", "-m", "breaksec", "--version"]
    done = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "PLANTED" not in done.stdout
    assert done.stdout.startswith("BREAK ")


def test_publishing_needs_the_tests_of_the_same_commit():
    release = YAML(typ="safe").load(_read(".github/workflows/release.yml"))
    ci = YAML(typ="safe").load(_read(".github/workflows/ci.yml"))
    jobs = release["jobs"]
    # A workflow of this repo, called like this, runs on the commit that is being released.
    assert jobs["test"] == {
        "uses": "./.github/workflows/ci.yml",
        "permissions": {"contents": "read"},
    }
    assert jobs["build"]["needs"] == "test"
    assert jobs["publish"]["needs"] == "build"
    assert all("always()" not in str(job.get("if")) for job in jobs.values())
    assert "workflow_call" in ci["on"]
    # Else a push to main while releasing would cancel the release's tests, or the other way.
    assert "github.workflow" in ci["concurrency"]["group"]


@pytest.mark.skipif(sys.platform != "win32", reason="elsewhere these folders are already private")
def test_programs_are_unpacked_in_a_folder_of_our_own(tmp_path, monkeypatch):
    """ensurepip and pip unpack programs into TEMP and run them from there."""
    shared = str(tmp_path / "shared")
    for name in ("TEMP", "TMP"):
        monkeypatch.setenv(name, shared)
    monkeypatch.delenv("TMPDIR", raising=False)
    folder = tmp_path / "breaksec"
    seen = []

    def note(*args, **kwargs):
        used = {os.environ.get(name) for name in ("TEMP", "TMP", "TMPDIR")}
        seen.append(used == {str(folder / "temp")} and (folder / "temp").is_dir())

    monkeypatch.setattr(install.venv, "create", note)
    monkeypatch.setattr(install, "_pip", note)
    install.install(folder)
    assert seen == [True] * 4  # the environment, the two lock files and BREAK
    assert not (folder / "temp").exists()
    assert (os.environ["TEMP"], os.environ.get("TMPDIR")) == (shared, None)
