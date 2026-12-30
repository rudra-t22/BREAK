"""A fast scan must find the same as a slow one, and one bad file must not lose the others."""

import json
import re
import time
from itertools import product
from pathlib import Path

import pytest

from breaksec import check_runner, semgrep_runner
from breaksec.models import Repo, ScanResult
from breaksec.rule_words import NEEDED
from breaksec.semgrep_runner import Part, SemgrepError, run_semgrep

BAD = "el.innerHTML = name;\n"
RULES = {path.name: path for path in semgrep_runner.RULES_DIR.rglob("*.yaml")}


def examples(node) -> list[str]:
    """Every way to satisfy this part of a rule, as a text with the words that it needs.

    `patterns` needs all of its parts and `pattern-either` one of them. What a rule must not
    match is left out.
    """
    if isinstance(node, list):  # all of them together
        return [" ".join(parts) for parts in product(*map(examples, node))]
    texts = [""]
    for key, value in node.items():
        if key in ("pattern", "pattern-inside", "pattern-regex"):
            new = [value] if isinstance(value, str) else examples(value)
        elif key == "patterns":
            new = examples(value)
        elif key == "pattern-either":
            new = [text for choice in value for text in examples(choice)]
        elif key == "metavariable-regex":
            # Its words, written in all the ways that our filters know: <w> "w" .w(
            regex = value["regex"].replace("\\", "").replace("[Ss]", "s")
            words = re.findall(r"[\w./]+", regex)
            new = [" ".join(f"{w} <{w}> \"{w}\" '{w}' .{w}(" for w in words)]
            if value["regex"].endswith("<"):  # a text that starts with a tag
                new = ['"<b>"']
        else:
            continue
        texts = [f"{old} {text}" for old, text in product(texts, new)]
    return texts


def rule_examples(rule) -> list[str]:
    if rule.get("mode") != "taint":
        return examples({k: v for k, v in rule.items() if k.startswith("pattern")})
    # A value goes from any source to any sink.
    sources = [s for s in rule["pattern-sources"] if "requires" not in s]
    starts = [text for source in sources for text in examples(source)]
    return [f"{a} {b}" for s in rule["pattern-sinks"] for a, b in product(starts, examples(s))]


@pytest.mark.parametrize("name", NEEDED)
def test_everything_a_rule_looks_for_passes_its_word_filter(name):
    for rule in json.loads(semgrep_runner._read_rules(RULES[name])[0])["rules"]:
        texts = rule_examples(rule)
        assert texts
        assert [text for text in texts if not NEEDED[name](text)][:3] == [], rule["id"]


# The test above can't see each word of a regular expression on its own. These are such words.
@pytest.mark.parametrize(
    "name, code",
    [
        ("login-codes.yaml", "const pin = nanoid(3)"),
        ("login-codes.yaml", "const otp = Date.now().toString()"),
        ("login-codes.yaml", "const otp = _.random(1, 9)"),
        ("login-codes.yaml", "const otp = randomBytes(2)"),
        ("t05-quantity-schema.yaml", "z.object({ qty: z.int() })"),
        ("t05-quantity-schema.yaml", "z.object({ seats: z.int32() })"),
        ("t05-quantity-schema.yaml", "z.object({ quantity: z.coerce.number().max(9) })"),
        ("t05-quantity-schema.yaml", "Type.Object({ tickets: Type.Integer() })"),
        ("t05-quantity-schema.yaml", "({ guests: { type: 'number' } })"),
        ("t05-quantity-schema.yaml", '({ extra_days: { "type": "integer", maximum: 9 } })'),
        ("t11-xss.yaml", "window.open(user.personal_site)"),
        ("t11-xss.yaml", "<a href={profile.homepageUrl}>me</a>"),
        ("t11-xss.yaml", "window.location.href = router.query.next"),
        ("t11-xss.yaml", "location.assign(new URL(x).searchParams.get('to'))"),
        ("t11-xss.yaml", "res.status(200).send(\n  `<h1>${name}</h1>`)"),
        ("t11-xss.yaml", "$('#list').append('<li>' + name)"),
        ("t11-xss.yaml", "popup.document.writeln(name)"),
        ("t11-xss.yaml", "<Script>{code}</Script>"),
        ("weak-sanitizer.yaml", "new NextResponse(filterXSS(text))"),
    ],
)
def test_single_words_pass_the_word_filter(name, code):
    assert NEEDED[name](code)


def test_a_word_filter_skips_other_files():
    assert not any(needed("export const add = (a, b) => a + b;\n") for needed in NEEDED.values())


def test_the_rule_that_parses_sees_every_file():
    files = {"a.ts": "export {};\n", "b.py": "x = 1\n", "c.tsx": BAD, "d.js": " " * 200_000}
    parts = semgrep_runner._parts(Repo(Path(), files), list(files))
    parser = RULES["parse-every-file.yaml"]
    parsed = [path for part in parts if parser in part.rules for path in part.paths]
    assert sorted(parsed) == sorted(files)
    # and each file is in one part only
    assert sorted(p for part in parts for p in part.paths) == sorted(files)


def test_the_slowest_work_comes_first():
    files = {f"{i}.ts": f"export const a{i} = {i};\n" for i in range(20)}
    files["z.ts"] = "const { price } = await req.json();\n"
    parts = semgrep_runner._parts(Repo(Path(), files), list(files))
    assert parts[0].paths[0] == "z.ts"


@pytest.fixture
def runs(monkeypatch):
    """Record the files of every run of Semgrep, without starting it. A file with the text
    "broken" makes its whole run fail."""
    seen = []

    def run(work, part: Part, deadline):
        seen.append(part.paths)
        texts = [file.read_text() for file in (work / "src").glob("f*")]
        if any("broken" in text for text in texts):
            raise SemgrepError("stopped after 300 seconds")
        return {"results": [], "errors": []}

    monkeypatch.setattr(semgrep_runner, "_run", run)
    return seen


def test_copies_of_a_file_are_scanned_once(monkeypatch):
    seen = []
    run = semgrep_runner._run
    monkeypatch.setattr(
        semgrep_runner, "_run", lambda w, p, d: seen.extend(p.paths) or run(w, p, d)
    )
    broken = "const x = = ((;\n"
    files = {"c/a.js": BAD, "a/a.js": BAD, "b/a.js": BAD, "z.js": broken, "y.js": broken}
    files["b/a.ts"] = BAD  # another language, so this is not a copy
    result = run_semgrep(Repo(Path(), files))
    assert sorted(seen) == ["a/a.js", "b/a.ts", "y.js"]
    assert [f.path for f in result.findings] == ["a/a.js", "b/a.js", "b/a.ts", "c/a.js"]
    assert result.unparsed == {"y.js", "z.js"}
    assert [w[-4:] for w in result.warnings] == ["y.js", "z.js"]


def test_large_files_share_a_few_runs(runs):
    """This was 200 runs. Now the 5 different files and the 60 normal ones are a few parts."""
    unit = "export function add(first, second) {\n  return first + second;\n}\n"
    large = [f"// version {i}\n" + unit * (900_000 // len(unit)) for i in range(5)]
    files = {f"lib{i}/a.js": large[i % 5] for i in range(200)}
    files |= {f"src/{i}.ts": f"export const a{i} = {i};\n" for i in range(60)}
    result = run_semgrep(Repo(Path(), files))
    assert result.warnings == []
    assert len(runs) <= 4
    assert sum(map(len, runs)) == 65


def test_one_bad_file_does_not_lose_the_others(runs):
    files = {f"{i:02}.js": f"export const a{i} = {i};\n" for i in range(16)}
    files["05.js"] = files["copy.js"] = "broken"
    result = run_semgrep(Repo(Path(), files))
    assert result.warnings == [
        "NOT CHECKED: the code rules did not finish for 2 file(s), such as 05.js: "
        "stopped after 300 seconds"
    ]
    assert ["05.js"] in runs  # tried on its own in the end


def test_many_bad_files_do_not_cause_endless_runs(runs):
    files = {f"{i}.js": f"broken({i})" for i in range(500)}
    with pytest.raises(SemgrepError):
        run_semgrep(Repo(Path(), files))
    assert len(runs) < 100


def test_progress_counts_up_to_the_end(runs, monkeypatch):
    monkeypatch.setattr(semgrep_runner, "PART_BYTES", 0)  # every file is its own part
    texts = []
    run_semgrep(Repo(Path(), {f"{i}.js": f"a({i});\n" * 9 for i in range(9)}), texts.append)
    percents = [int(re.fullmatch(r"Scanning 9 files\.\.\. (\d+)%", text)[1]) for text in texts]
    assert percents[0] == 0
    assert percents == sorted(percents)
    assert percents[-1] >= 80


def test_ctrl_c_stops_all_parts(monkeypatch, tmp_path):
    monkeypatch.setattr(semgrep_runner.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))  # where Windows has them
    monkeypatch.setattr(semgrep_runner, "PART_BYTES", 0)
    started = []

    def slow(work, part, deadline):
        started.append(part)
        time.sleep(1)
        return {"results": [], "errors": []}

    def tell(text):
        if started:
            raise KeyboardInterrupt

    monkeypatch.setattr(semgrep_runner, "_run", slow)
    start = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        run_semgrep(Repo(Path(), {f"{i}.js": f"a({i})" for i in range(50)}), tell)
    assert time.monotonic() - start < 5
    assert len(started) <= semgrep_runner._process_count()
    assert not list(tmp_path.rglob("breaksec-scan-*"))  # no copies of the code stay behind


def test_the_number_of_processes_fits_the_computer(monkeypatch):
    def count(cores, gigabytes):
        monkeypatch.setattr(semgrep_runner.os, "cpu_count", lambda: cores)
        monkeypatch.setattr(semgrep_runner.os, "process_cpu_count", lambda: cores, raising=False)
        monkeypatch.setattr(semgrep_runner, "_memory", lambda: gigabytes)
        return semgrep_runner._process_count()

    assert (count(1, 4), count(8, 8), count(8, 32), count(None, 8)) == (1, 2, 4, 1)
    monkeypatch.undo()
    assert semgrep_runner._memory() >= 1


def test_findings_are_the_same_in_every_order():
    files = {f"{i}.js": f"{BAD}// {i}\n" for i in range(12)}
    first = run_semgrep(Repo(Path(), files))
    second = run_semgrep(Repo(Path(), dict(reversed(files.items()))))
    assert isinstance(first, ScanResult) and len(first.findings) == 12
    assert first == second


@pytest.mark.parametrize("cores", [1, 8])
def test_several_check_processes(tmp_path, monkeypatch, cores):
    """Large repos use several. Their answers keep one order, and a crash loses one check."""
    monkeypatch.setattr(check_runner.os, "cpu_count", lambda: cores)
    note = "def not_checked(repo):\n    return [__name__]\n"
    code = {"one": "time.sleep(1)", "two": "os._exit(0)", "three": "pass", "four": "pass"}
    for name, line in code.items():
        text = f"import os, time\ndef check(repo):\n    {line}\n    return []\n{note}"
        (tmp_path / f"speed_{name}.py").write_text(text)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(check_runner, "BYTES_PER_PROCESS", 1)
    names = [f"speed_{name}" for name in code]
    findings, warnings = check_runner.run_checks(Repo(Path(), {"a.js": "x" * 100}), names)
    assert findings == []
    ended = "NOT CHECKED: speed_two: the checks ended too early"
    assert warnings == ["speed_one", ended, "speed_three", "speed_four"]
