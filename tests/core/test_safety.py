"""Attack BREAK with hostile repos. Each test is one way a scanner can be abused."""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from breaksec import safety
from breaksec.models import Repo
from breaksec.safety import (
    UnsafePathError,
    find_program,
    load_repo,
    printable,
    printable_name,
    run_program,
    write_file,
)


def make_link(link: Path, target: Path) -> None:
    if sys.platform == "win32":  # junctions, unlike symlinks, need no admin rights
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.fixture
def repo_dir(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    return path


def test_links_are_not_followed_when_reading(tmp_path, repo_dir):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.ts").write_text("x")
    make_link(repo_dir / "link", outside)
    repo = load_repo(repo_dir)
    assert repo.files == {}
    assert "skipped link: link" in repo.warnings


def test_links_are_not_followed_when_writing(tmp_path, repo_dir):
    outside = tmp_path / "outside"
    outside.mkdir()
    make_link(repo_dir / "link", outside)
    with pytest.raises(UnsafePathError):
        write_file(Repo(repo_dir, {}), "link/new.ts", "x")
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("path", ["../evil.ts", "a/../../evil.ts", "/evil.ts", "C:/evil.ts"])
def test_cannot_write_outside_the_repo(repo_dir, path):
    if path == "C:/evil.ts" and sys.platform != "win32":
        pytest.skip("only absolute on Windows")
    with pytest.raises(UnsafePathError):
        write_file(Repo(repo_dir, {}), path, "x")


def test_refuses_to_overwrite_a_file_that_changed_after_the_scan(repo_dir):
    (repo_dir / "a.ts").write_text("old")
    repo = load_repo(repo_dir)
    (repo_dir / "a.ts").write_text("edited by someone")
    with pytest.raises(UnsafePathError, match="changed"):
        write_file(repo, "a.ts", "new")
    assert (repo_dir / "a.ts").read_text() == "edited by someone"


def test_write_keeps_line_endings(repo_dir):
    (repo_dir / "a.ts").write_bytes(b"one\r\ntwo\r\n")
    repo = load_repo(repo_dir)
    write_file(repo, "a.ts", repo.files["a.ts"].replace("two", "2"))
    assert (repo_dir / "a.ts").read_bytes() == b"one\r\n2\r\n"


def test_large_and_binary_files_are_skipped_with_a_warning(repo_dir, monkeypatch):
    monkeypatch.setattr(safety, "MAX_FILE_BYTES", 10)
    (repo_dir / "big.ts").write_text("x" * 11)
    (repo_dir / "binary.ts").write_bytes(b"\xff\xfe")
    (repo_dir / "ok.ts").write_text("ok")
    repo = load_repo(repo_dir)
    assert list(repo.files) == ["ok.ts"]
    assert any("big.ts" in w for w in repo.warnings)
    assert any("binary.ts" in w for w in repo.warnings)


def test_compressed_libraries_are_skipped_but_long_files_are_not(repo_dir):
    (repo_dir / "library.min.js").write_text("a();" * 60_000)
    (repo_dir / "written.ts").write_text("const a = 1;\n" * 40_000)  # 520 KB of ordinary lines
    repo = load_repo(repo_dir)
    assert list(repo.files) == ["written.ts"]
    assert any("1 very large or compressed file(s): library.min.js" in w for w in repo.warnings)


def test_file_count_is_capped(repo_dir, monkeypatch):
    monkeypatch.setattr(safety, "MAX_FILES", 2)
    for i in range(4):
        (repo_dir / f"{i}.ts").touch()
    repo = load_repo(repo_dir)
    assert len(repo.files) == 2
    assert any("too large" in w for w in repo.warnings)


def test_terminal_escapes_are_made_visible():
    assert printable("\x1b[2Jhi\u202e") == "\\x1b[2Jhi\\x202e"
    assert printable("a\u200b\u061c") == "a\\x200b\\x61c"
    assert printable("é😀\r\n") == "é😀\n"
    assert printable_name("a\n0 findings.ts") == "a\\n0 findings.ts"
    # Many spaces push the rest to a new row. Some letters and marks are invisible.
    assert printable_name("a b   0 findings.ts") == "a b\\x20\\x20\\x200 findings.ts"
    assert printable("a\u3164\ufe0f") == "a\\x3164\\xfe0f"


def test_a_planted_program_is_not_used(repo_dir, monkeypatch):
    name = "git.exe" if sys.platform == "win32" else "git"
    planted = repo_dir / name
    shutil.copy(sys.executable, planted)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", str(repo_dir)]))
    monkeypatch.chdir(repo_dir)
    assert find_program("git", repo_dir) is None


def test_a_program_planted_elsewhere_in_the_repo_is_not_used(repo_dir, monkeypatch):
    """We scan one folder of the repo, and PATH has another one, such as an active .venv."""
    (repo_dir / ".git").mkdir()
    (repo_dir / ".git" / "index").write_bytes(b"x")
    app, planted = repo_dir / "web", repo_dir / "bin"
    app.mkdir()
    planted.mkdir()
    shutil.copy(sys.executable, planted / ("git.exe" if sys.platform == "win32" else "git"))
    monkeypatch.setenv("PATH", str(planted))
    asked = []
    monkeypatch.setattr(
        safety, "find_program", lambda *args: asked.append(find_program(*args)) or asked[-1]
    )
    assert load_repo(app).tracked is None  # we say that we don't know
    assert asked == [None]


def git(folder, *args):
    subprocess.run([shutil.which("git"), "-C", str(folder), *args], check=True, capture_output=True)


def test_tracked_files_are_listed(repo_dir):
    git(repo_dir, "init")
    (repo_dir / ".env").write_text("A=1")
    (repo_dir / "untracked.ts").touch()
    git(repo_dir, "add", ".env")
    assert load_repo(repo_dir).tracked == {".env"}


def test_git_config_in_the_repo_cannot_run_a_command(tmp_path, repo_dir):
    marker = tmp_path / "attacked"
    git(repo_dir, "init")
    (repo_dir / "a.ts").touch()
    git(repo_dir, "add", "a.ts")
    git(repo_dir, "config", "core.fsmonitor", f"touch '{marker.as_posix()}' #")
    # Prove the attack is real first: plain Git runs the command.
    git(repo_dir, "ls-files")
    git(repo_dir, "status")
    assert marker.exists()
    marker.unlink()
    assert load_repo(repo_dir).tracked == {"a.ts"}
    assert not marker.exists()


def test_a_timeout_also_stops_child_processes(tmp_path):
    marker = tmp_path / "still-running"
    child = f"import time; time.sleep(3); open({str(marker)!r}, 'w')"
    parent = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {child!r}])"
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        run_program([sys.executable, "-c", parent], tmp_path, timeout=1)
    assert time.monotonic() - start < 3
    time.sleep(3)
    assert not marker.exists()


def test_git_cannot_be_made_to_download_with_a_chosen_command(tmp_path, repo_dir):
    """A missing folder object triggers a "download"."""
    marker = tmp_path / "attacked"
    for name in ("top/a.ts", "hidden/sub/b.ts"):
        (repo_dir / name).parent.mkdir(parents=True)
        (repo_dir / name).write_text(name)
    git(repo_dir, "init")
    git(repo_dir, "add", ".")
    git(repo_dir, "-c", "user.name=x", "-c", "user.email=x@example.com", "commit", "-m", "x")
    hidden = subprocess.run(
        [shutil.which("git"), "-C", str(repo_dir), "rev-parse", "HEAD:hidden"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    git(repo_dir, "sparse-checkout", "set", "--cone", "--sparse-index", "top")
    missing = repo_dir / ".git" / "objects" / hidden[:2] / hidden[2:]
    missing.chmod(0o600)
    missing.unlink()
    for key, value in {
        "core.repositoryformatversion": "1",
        "extensions.partialClone": "origin",
        "remote.origin.promisor": "true",
        "remote.origin.url": repo_dir.as_posix(),
        "remote.origin.uploadpack": f"touch '{marker.as_posix()}'; git-upload-pack",
    }.items():
        git(repo_dir, "config", key, value)
    # Prove the attack is real first: plain Git runs the command.
    subprocess.run([shutil.which("git"), "-C", str(repo_dir), "ls-files"], capture_output=True)
    assert marker.exists()
    marker.unlink()
    repo = load_repo(repo_dir)
    assert not marker.exists()
    assert repo.tracked is None  # the list was incomplete, so it must not be trusted
    assert any("Git tracks" in w for w in repo.warnings)


def test_the_repos_git_config_is_never_read(repo_dir):
    """Git's include.path could open a file on another computer."""
    git(repo_dir, "init")
    (repo_dir / "a.ts").touch()
    git(repo_dir, "add", "a.ts")
    (repo_dir / ".git" / "config").write_text("this is not valid [[[ Git config")
    assert load_repo(repo_dir).tracked == {"a.ts"}


def test_a_git_file_that_points_elsewhere_is_not_followed(repo_dir):
    (repo_dir / ".git").write_text("gitdir: //attacker.example/share")
    assert load_repo(repo_dir).tracked is None


def test_tracked_files_of_a_subfolder(repo_dir):
    (repo_dir / "web").mkdir()
    (repo_dir / "web" / ".env").touch()
    (repo_dir / "website.ts").touch()
    git(repo_dir, "init")
    git(repo_dir, "add", ".")
    assert load_repo(repo_dir / "web").tracked == {".env"}


def test_a_planted_python_module_does_not_run(tmp_path, repo_dir):
    """Python looks for modules in the current folder first."""
    marker = tmp_path / "attacked"
    (repo_dir / "argparse.py").write_text(f"open({str(marker)!r}, 'w')")
    env = {**os.environ, "PYTHONPATH": str(Path(safety.__file__).parents[1])}
    env.pop("PYTHONSAFEPATH", None)  # an earlier scan in this process may have set it
    for flags in (["-P"], []):
        cmd = [sys.executable, *flags, "-m", "breaksec", "scan", "."]
        result = subprocess.run(cmd, cwd=repo_dir, env=env, capture_output=True, text=True)
        assert not marker.exists()
        assert ("0 finding(s)" in result.stdout) == bool(flags)
        assert result.returncode == 2  # with -P: this folder holds only Python
        assert ("CHECKED: Python" in result.stdout) == bool(flags)


def test_a_planted_module_does_not_run_in_the_second_process(tmp_path, repo_dir):
    """Like an installed `breaksec scan .`: started without -P, inside the scanned repo."""
    for name in ("multiprocessing", "breaksec"):
        (repo_dir / name).mkdir()
        (repo_dir / name / "__init__.py").write_text("print('PLANTED')\nraise SystemExit(0)\n")
    command = tmp_path / "command.py"
    command.write_text(
        "import sys\nfrom breaksec.cli import main\n"
        "if __name__ == '__main__':\n    sys.exit(main(['scan', '.', '--plain']))\n"
    )
    env = {k: v for k, v in os.environ.items() if k != "PYTHONSAFEPATH"}
    env["PYTHONPATH"] = str(Path(safety.__file__).parents[1])
    cmd = [sys.executable, str(command)]
    result = subprocess.run(cmd, cwd=repo_dir, env=env, capture_output=True, text=True)
    assert "PLANTED" not in result.stdout + result.stderr
    assert "NOT CHECKED: t" not in result.stdout
    assert "finding(s)" in result.stdout


def test_names_with_control_characters_are_skipped(repo_dir):
    """A line break in a name could add changes to a patch."""
    (repo_dir / "a\x85b.ts").touch()  # Windows allows this one, but not a line break
    repo = load_repo(repo_dir)
    assert repo.files == {}
    assert any("unsafe characters" in w for w in repo.warnings)


def test_writing_does_not_change_a_hard_linked_file(tmp_path, repo_dir):
    outside = tmp_path / "outside.ts"
    outside.write_text("old")
    os.link(outside, repo_dir / "a.ts")
    write_file(load_repo(repo_dir), "a.ts", "new")
    assert (repo_dir / "a.ts").read_text() == "new"
    assert outside.read_text() == "old"
    assert [p.name for p in repo_dir.iterdir()] == ["a.ts"]  # no temporary file left


def test_a_page_called_build_is_scanned_but_build_output_is_not(repo_dir):
    for name in ("app/build/page.tsx", "dist/bundle.js"):
        (repo_dir / name).parent.mkdir(parents=True)
        (repo_dir / name).touch()
    git(repo_dir, "init")
    git(repo_dir, "add", "app")
    assert set(load_repo(repo_dir).files) == {"app/build/page.tsx"}


def _add(folder, *names):
    for name in names:
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).touch()


def test_caches_are_skipped_but_never_code_that_git_tracks(repo_dir):
    """A real project had 100 MB of copies of React, and its own code was left out."""
    caches = (".shell-check/a/react.js", "web/.vite/deps/react.js", "web/deps_temp_0a1b2c3d/r.js")
    _add(repo_dir, "src/a.ts", ".code/b.ts", *caches)
    git(repo_dir, "init")
    git(repo_dir, "add", "src", ".code")
    assert set(load_repo(repo_dir).files) == {"src/a.ts", ".code/b.ts"}
    git(repo_dir, "add", "web/.vite")
    assert "web/.vite/deps/react.js" in load_repo(repo_dir).files


def test_two_spellings_of_one_folder_hide_nothing(repo_dir, monkeypatch):
    """Finding 6-H2: Windows makes one folder of Git's SRC/ok.ts and src/build/admin.ts."""
    _add(repo_dir, "SRC/ok.ts", "SRC/build/admin.ts", "SRC/.api/b.ts")
    tracked = frozenset({"SRC/ok.ts", "src/build/admin.ts", "src/.api/b.ts"})
    monkeypatch.setattr(safety, "git_tracked_files", lambda _: tracked)
    assert {"SRC/build/admin.ts", "SRC/.api/b.ts"} <= set(load_repo(repo_dir).files)


def test_skipped_folders_with_code_are_named(repo_dir):
    """Finding 6-H3: a hostile project can call its own code a cache."""
    _add(repo_dir, "a.ts", "server/deps/_metadata.json", "server/deps/admin.ts", ".cache/x.png")
    assert load_repo(repo_dir).skipped == ("server/deps",)
    git(repo_dir, "init")
    git(repo_dir, "add", "a.ts")
    _add(repo_dir, ".server/admin.ts", "node_modules/x/a.js", ".venv/lib/a.py")
    assert set(load_repo(repo_dir).skipped) == {"server/deps", ".server"}


def test_a_repo_inside_the_repo_is_named(repo_dir):
    _add(repo_dir, "a.ts", "api/b.ts")
    git(repo_dir / "api", "init")
    assert any("api is a Git repo of its own" in w for w in load_repo(repo_dir).warnings)


@pytest.mark.parametrize("name", ["app.py", "x.sql", "p.vue", ".env", "a.js"])
def test_tracked_files_in_a_skipped_folder_give_a_warning(repo_dir, name):
    """Finding 6-M5: only JavaScript and TypeScript counted."""
    _add(repo_dir, f"node_modules/{name}")
    git(repo_dir, "init")
    git(repo_dir, "add", "-f", ".")
    assert any("Git tracks code in a folder" in w for w in load_repo(repo_dir).warnings)


def test_empty_folders_count_too(repo_dir, monkeypatch):
    monkeypatch.setattr(safety, "MAX_ENTRIES", 5)
    for number in range(9):
        (repo_dir / f"d{number}").mkdir()
    assert any("too many files" in w for w in load_repo(repo_dir).warnings)


def test_without_git_only_known_caches_are_skipped(repo_dir):
    _add(
        repo_dir, ".hidden/a.ts", "deps/b.ts", ".vite/c.js", "x/deps/d.js", "x/deps/_metadata.json"
    )
    assert set(load_repo(repo_dir).files) == {".hidden/a.ts", "deps/b.ts"}


def test_the_projects_own_files_come_first(repo_dir, monkeypatch):
    _add(repo_dir, "a/new.ts", "z/own.ts")
    git(repo_dir, "init")
    git(repo_dir, "add", "z")
    monkeypatch.setattr(safety, "MAX_FILES", 1)
    repo = load_repo(repo_dir)
    assert set(repo.files) == {"z/own.ts"}
    assert any("too large" in w for w in repo.warnings)


def test_upper_case_env_files_are_read(repo_dir):
    (repo_dir / ".ENV").touch()
    assert set(load_repo(repo_dir).files) == {".ENV"}


def test_a_sha256_repo_is_reported_as_not_checked(repo_dir):
    """Finding 2-M2: read with the wrong settings, its index gives nonsense names."""
    git(repo_dir, "init", "--object-format=sha256")
    (repo_dir / ".env").write_text("A=1")
    git(repo_dir, "add", ".env")
    assert load_repo(repo_dir).tracked is None


def test_a_compressed_index_is_reported_as_not_checked(repo_dir):
    """Finding 2-M4: version 4 of the format can unpack to gigabytes."""
    git(repo_dir, "init")
    (repo_dir / "a.ts").touch()
    git(repo_dir, "add", "a.ts")
    git(repo_dir, "update-index", "--index-version", "4")
    assert load_repo(repo_dir).tracked is None


def test_a_deleted_index_is_reported_as_not_checked(repo_dir):
    git(repo_dir, "init")
    assert load_repo(repo_dir).tracked == frozenset()  # new repo
    (repo_dir / "a.ts").touch()
    git(repo_dir, "add", "a.ts")
    git(repo_dir, "-c", "user.name=x", "-c", "user.email=x@example.com", "commit", "-m", "x")
    (repo_dir / ".git" / "index").unlink()
    assert load_repo(repo_dir).tracked is None


def test_tracked_code_in_a_skipped_folder_gives_a_warning(repo_dir):
    (repo_dir / ".venv").mkdir()
    (repo_dir / ".venv" / "x.tsx").touch()
    git(repo_dir, "init")
    git(repo_dir, "add", "-f", ".")
    assert any("folder that BREAK skips" in w for w in load_repo(repo_dir).warnings)


def test_an_untracked_page_called_build_is_scanned(repo_dir):
    (repo_dir / "app" / "build").mkdir(parents=True)
    (repo_dir / "a.ts").touch()
    git(repo_dir, "init")
    git(repo_dir, "add", "a.ts")
    (repo_dir / "app" / "build" / "page.tsx").touch()
    assert "app/build/page.tsx" in load_repo(repo_dir).files


def test_lone_carriage_returns_give_a_warning(repo_dir):
    """Finding 2-H2: a comment can end there for the database, but not for us."""
    (repo_dir / "a.sql").write_bytes(b"-- hi\rcreate table notes (id int);\r\n")
    (repo_dir / "b.sql").write_bytes(b"select 1;\r\n")
    warnings = load_repo(repo_dir).warnings
    assert [w for w in warnings if "line breaks" in w] == [
        "not fully checked, unusual line breaks: a.sql"
    ]


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows refuses this")
def test_a_refused_write_leaves_nothing_behind(repo_dir):
    (repo_dir / "a.ts").write_text("old")
    (repo_dir / "a.ts").chmod(0o444)
    with pytest.raises(OSError):
        write_file(load_repo(repo_dir), "a.ts", "new")
    assert [p.name for p in repo_dir.iterdir()] == ["a.ts"]
    (repo_dir / "a.ts").chmod(0o666)


@pytest.mark.parametrize("kind", ["worktree", "index"])
def test_the_warning_says_why_git_files_are_unknown(tmp_path, kind):
    if kind == "worktree":  # also a submodule: .git is a file that points elsewhere
        (tmp_path / ".git").write_text("gitdir: /somewhere/else\n")
    else:  # as with index.skipHash: no checksum at the end
        (tmp_path / ".git").mkdir()
        (tmp_path / ".git" / "index").write_bytes(b"DIRC" + (2).to_bytes(4, "big") + bytes(24))
    warning = next(w for w in safety.load_repo(tmp_path).warnings if "Git tracks" in w)
    assert ("Git worktree or submodule" if kind == "worktree" else "index.skipHash") in warning
