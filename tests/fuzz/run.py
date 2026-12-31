"""The fuzz test of BREAK.

    python tests/fuzz/run.py --src src              the whole run
    python tests/fuzz/run.py --src src --quick      about a minute and a half

--src is the folder that holds the breaksec package to test. The inputs don't depend on it.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import platform
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import fz_corpus  # noqa: E402
import fz_inputs  # noqa: E402
import fz_rewrites  # noqa: E402
from fz_judge import judge  # noqa: E402
from fz_limits import MEMORY_LIMIT, Worker, delete_folder, make_folder  # noqa: E402
from fz_selftest import selftest  # noqa: E402
from fz_shrink import shrink  # noqa: E402

WORKERS = 3
CASE_LIST = HERE / "cases.json"  # the findings that the BEFORE version finds: path|tNN
INPUTS = HERE / "inputs.json"  # a fingerprint of each target's inputs in the whole run
# target: (inputs in the whole run, inputs in the quick run)
READERS = {
    "javascript": (3000, 60),
    "pages": (600, 18),
    "python": (3000, 60),
    "sql": (1500, 30),
    "rules": (1000, 24),
    "json": (800, 24),
    "env": (1000, 24),
    "gitignore": (800, 24),
}
COUNTS = {
    **READERS,
    "names": (600, 24),
    "arguments": (1500, 60),
    "damaged": (800, 30),
    "hashseed": (400, 16),
    "growth": (len(fz_inputs.growth()), 9),
    "fix": (600, 8),
    "disguise": (400, 16),
    "real": (180, 6),
}
COMMANDS = [
    ["scan"],
    ["scan", "--format", "json"],
    ["doors"],
    ["scan", "--plain", "--details"],
    ["prompt", "--all"],
]


class OnlyInputs(Exception):
    """Raised by --inputs-only, which makes the inputs and runs nothing."""


class Run:
    inputs_only = False

    def __init__(self, src: Path, sandbox: Path, out: Path, quick: bool) -> None:
        self.src, self.sandbox, self.out, self.quick = src, sandbox, out, quick
        self.local = threading.local()
        self.workers: list[Worker] = []
        self.failures: list[dict] = []
        self.stats: dict[str, dict] = {}
        corpus = fz_corpus.unpack(sandbox)
        self.cases = fz_corpus.cases(corpus)
        repos = [c["files"] for c in self.cases] + [c["safe"] for c in self.cases]
        self.pools = fz_inputs.pools([*repos, fz_corpus.read_repo(corpus / "demo")])

    def worker(self) -> Worker:
        """One child for each thread."""
        if not hasattr(self.local, "worker"):
            self.local.worker = Worker(self.src, self.sandbox)
            self.workers.append(self.local.worker)
        return self.local.worker

    def count(self, target: str) -> int:
        return COUNTS[target][self.quick]

    def each(self, target: str, jobs: list[tuple[str, dict]], threads: int = WORKERS):
        """Run the jobs, note their failures, and give the answers."""
        started = time.monotonic()
        made = json.dumps(jobs, sort_keys=True).encode()
        fingerprint = hashlib.sha256(made).hexdigest()
        self.stats.setdefault(target, {})["inputs_sha256"] = fingerprint
        if not self.quick and INPUTS.exists():
            same = json.loads(INPUTS.read_text("utf-8")).get(target) == fingerprint
            self.stats[target]["same_inputs"] = "as recorded" if same else "DIFFERENT"
        if self.inputs_only:
            raise OnlyInputs

        def one(item: tuple[str, dict]):
            name, job = item
            failures, answer = judge(self.worker(), job)
            return name, job, failures, answer

        answers = {}
        slowest = peak = total = 0
        with ThreadPoolExecutor(threads) as pool:
            for name, job, failures, answer in pool.map(one, jobs):
                answers[name] = answer
                slowest = max(slowest, answer.get("seconds", 0))
                peak = max(peak, answer.get("peak", 0))
                for failure in failures:
                    self.note(target, name, job, failure)
                # An input of a batch job (fix, disguise) is one repo.
                units = len(job["repos"]) if "repos" in job else 1
                total += units
                skipped = answer.get("skipped", [])
                if answer["status"] != "ok" or (
                    skipped and "repos" in job and "found" not in answer and "offered" not in answer
                ):
                    skipped = ["the job did not finish"] * units
                self.count_skips(target, skipped)
                for what, number in answer.get("info", {}).items():
                    info = self.stats[target].setdefault("info", {})
                    info[what] = info.get(what, 0) + number
        self.stats[target].update(
            inputs=total,
            judged=total - sum(self.stats[target].get("not_judged", {}).values()),
            jobs=len(jobs),
            seconds=round(time.monotonic() - started, 1),
            slowest=round(slowest, 2),
            peak_mb=peak // 1_000_000,
        )
        return answers

    def count_skips(self, target: str, reasons: list[str]) -> None:
        for reason in reasons:
            table = self.stats[target].setdefault("not_judged", {})
            table[reason] = table.get(reason, 0) + 1

    def note(self, target: str, name: str, job: dict, failure: dict) -> None:
        record = {"target": target, "input": name, **failure}
        self.failures.append(record)
        # Keep the smallest input for each cause: it is what we shrink later.
        folder = self.out / "inputs"
        folder.mkdir(exist_ok=True)
        path = folder / f"{key(record)}.json"
        text = json.dumps({"record": record, "job": job})
        if not path.exists() or len(text) < path.stat().st_size:
            path.write_text(text, "utf-8")
        with (self.out / "failures.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps(record) + "\n")

    def save(self) -> None:
        causes = Counter((f["oracle"], f["cause"]) for f in self.failures)
        data = {
            "source": str(self.src),
            "quick": self.quick,
            "python": platform.python_version(),
            "system": f"{platform.platform()}, {platform.processor()}",
            "memory_limit": MEMORY_LIMIT,
            "targets": self.stats,
            "causes": [
                {"oracle": o, "cause": c, "inputs": n} for (o, c), n in sorted(causes.items())
            ],
        }
        (self.out / "results.json").write_text(json.dumps(data, indent=2), "utf-8")


def key(record: dict) -> str:
    text = f"{record['oracle']}|{record['cause']}"
    return f"{record['oracle']}-{hashlib.sha256(text.encode()).hexdigest()[:10]}"


def readers(run: Run, target: str) -> None:
    jobs = []
    for number in range(run.count(target)):
        files = fz_inputs.reader_input(run.pools[target], target, number)
        jobs.append((f"{target}-{number}", {"kind": "scan", "files": files}))
    run.each(target, jobs)


def names(run: Run) -> None:
    jobs = [
        (f"names-{n}", {"kind": "scan", "files": fz_inputs.odd_names(n)})
        for n in range(run.count("names"))
    ]
    run.each("names", jobs)


def arguments(run: Run) -> None:
    jobs = [
        (f"arguments-{n}", {"kind": "cli", **fz_inputs.arguments(n)})
        for n in range(run.count("arguments"))
    ]
    run.each("arguments", jobs)


def damaged(run: Run) -> None:
    jobs = [
        (f"damaged-{n}", {"kind": "cli", **fz_inputs.damaged(n)})
        for n in range(run.count("damaged"))
    ]
    run.each("damaged", jobs)


def hashseed(run: Run) -> None:
    """The same inputs under two hash seeds must give the same results."""
    jobs = []
    for number in range(run.count("hashseed")):
        kind = list(READERS)[number % len(READERS)]
        files = fz_inputs.reader_input(run.pools[kind], kind, number)
        jobs.append((f"{kind}-{number}", {"kind": "scan", "files": files}))
    first = run.each("hashseed", jobs)
    other = Worker(run.src, run.sandbox, hash_seed=1)
    for name, job in jobs:
        _, answer = judge(other, job)
        signatures = (answer.get("signature"), first[name].get("signature"))
        if None in signatures:
            run.count_skips("hashseed", ["no result to compare"])
            run.stats["hashseed"]["judged"] -= 1
        elif signatures[0] != signatures[1]:
            failure = {
                "oracle": "determinism",
                "cause": "results depend on Python's hash seed",
                "detail": name,
            }
            run.note("hashseed", name, job, failure)
    other.stop()


def growth(run: Run) -> None:
    shapes = fz_inputs.growth()
    if run.quick:
        shapes = shapes[:: max(len(shapes) // run.count("growth"), 1)]
    jobs = [(f"growth-{n}", {"kind": "growth", **shape}) for n, shape in enumerate(shapes)]
    answers = run.each("growth", jobs)
    run.stats["growth"]["times"] = {
        f"{job['path']} {job['unit']!r}": [round(t, 2) for t in answers[name].get("times", [])]
        for name, job in jobs
    }


def fix(run: Run) -> None:
    """The cases with a threat that has a fixer, then many ways to write the same mistakes."""
    repos = []
    fixable = [
        c for c in run.cases if any(x.split()[-1] in {"t09", "t11", "t13"} for x in c["expected"])
    ]
    for case in fixable:
        repos.append({"id": case["id"], "files": case["files"], "tracked": case["tracked"]})
    repos += [{"id": f"fix-{n}", "files": fz_inputs.fix_input(n)} for n in range(run.count("fix"))]
    if run.quick:
        repos = repos[-run.count("fix") :]
    batches = [repos[i : i + 20] for i in range(0, len(repos), 20)]
    jobs = [(f"fix-batch-{n}", {"kind": "fix", "repos": b}) for n, b in enumerate(batches)]
    answers = run.each("fix", jobs)
    for name in ("offered", "rejected_by_verify", "findings"):
        run.stats["fix"][name] = sum(a.get(name, 0) for a in answers.values())
    run.stats["fix"]["repos"] = len(repos)


def disguise(run: Run, make_list: bool = False) -> None:
    saved = {} if make_list else json.loads(CASE_LIST.read_text("utf-8"))
    cases = run.cases if make_list else [c for c in run.cases if c["id"] in saved]
    if run.quick:
        cases = cases[:: max(len(cases) // run.count("disguise"), 1)]
    rounds = ["original"] if make_list else ["original", *fz_rewrites.REWRITES]
    if run.quick:
        rounds = ["original", "line-after", "rename"]
    jobs = []
    for name in rounds:
        repos = []
        for case in cases:
            files = case["files"]
            if name != "original":
                files = fz_rewrites.rewrite(files, name)
                if files == case["files"]:
                    continue  # nothing to rewrite here
            repos.append({"id": case["id"], "files": files, "tracked": case["tracked"]})
        for i in range(0, len(repos), 100):
            job = {"kind": "disguise", "repos": repos[i : i + 100]}
            jobs.append((f"{name}-{i // 100}", job))
    answers = run.each("disguise", jobs)
    by_id = {c["id"]: c for c in cases}
    if make_list:
        found = {}
        for answer in answers.values():
            for case_id, keys in answer["found"].items():
                expected = Counter(_key(line) for line in by_id[case_id]["expected"])
                both = sorted((expected & Counter(keys)).elements())
                if both:
                    found[case_id] = both
        text = json.dumps(found, indent=0, sort_keys=True) + "\n"
        CASE_LIST.write_text(text, "utf-8", newline="\n")
        print(f"{len(found)} cases with {sum(map(len, found.values()))} findings")
        return
    table: dict[str, Counter] = {name: Counter() for name in rounds}
    # What this version finds in the case as written: only that can get lost by a rewrite.
    written = {}
    for name, answer in answers.items():
        if name.startswith("original-"):
            written.update(answer.get("found", {}))
    skipped = []
    for name, job in jobs:
        rewrite = name.rsplit("-", 1)[0]
        answer = answers[name]
        for repo in job["repos"]:
            wanted = Counter(saved[repo["id"]])
            table[rewrite].update(cases=1, wanted=sum(wanted.values()))
            if "found" not in answer or not answer["complete"] or repo["id"] not in written:
                skipped.append("the scan of the batch did not work")
                continue
            here = wanted if rewrite == "original" else wanted & Counter(written[repo["id"]])
            table[rewrite]["judged"] += sum(here.values())
            if wanted - here:
                table[rewrite]["not_found_as_written"] += sum((wanted - here).values())
                skipped.append("a finding is not there even as written")
            missed = here - Counter(answer["found"][repo["id"]])
            for item, count in missed.items():
                path, threat = item.split("|")
                if path in answer["unparsed"][repo["id"]]:
                    table[rewrite]["not_judged_unparsed"] += count
                    table[rewrite]["judged"] -= count
                    skipped.append("a file did not parse, with a warning")
                    continue
                table[rewrite]["missed"] += count
                case = by_id[repo["id"]]
                reproducer = {
                    "kind": "disguise",
                    "rewrite": rewrite,
                    "missed": item,
                    "repos": [
                        {"id": case["id"], "files": case["files"], "tracked": case["tracked"]}
                    ],
                }
                failure = {
                    "oracle": "missed",
                    "cause": f"{rewrite}: {threat} is no longer found",
                    "detail": f"{repo['id']}: {item}",
                }
                run.note("disguise", repo["id"], reproducer, failure)
    # Counted here, as only here we know what was found as written.
    stats = run.stats["disguise"]
    stats.pop("not_judged", None)
    run.count_skips("disguise", skipped)
    stats["judged"] = stats["inputs"] - len(skipped)
    stats["rewrites"] = {name: dict(row) for name, row in table.items()}


def _key(line: str) -> str:
    place, threat = line.rsplit(" ", 1)
    return f"{place.rsplit(':', 1)[0]}|{threat}"


def real(run: Run) -> None:
    """The whole command, with Semgrep, on broken repos."""
    jobs = []
    kinds = ["javascript", "python", "pages", "sql", "javascript", "python"]
    for number in range(run.count("real")):
        kind = kinds[number % len(kinds)]
        files = fz_inputs.reader_input(run.pools[kind], kind, 10_000 + number)
        argv = COMMANDS[number % len(COMMANDS)]
        job = {"kind": "real", "files": files, "argv": argv, "twice": number % 6 == 0}
        jobs.append((f"real-{number}", job))
    answers = run.each("real", jobs, threads=2)
    run.stats["real"]["exit_codes"] = dict(Counter(str(a.get("code")) for a in answers.values()))


TARGETS = {
    **{name: (lambda run, name=name: readers(run, name)) for name in READERS},
    "names": names,
    "arguments": arguments,
    "damaged": damaged,
    "hashseed": hashseed,
    "growth": growth,
    "fix": fix,
    "disguise": disguise,
    "real": real,
}


def save_found(src: Path, sandbox: Path, out: Path) -> None:
    """Shrink the smallest input of each cause and save it in found/."""
    inputs = sorted((out / "inputs").glob("*.json"))

    def one(path: Path) -> str:
        data = json.loads(path.read_text("utf-8"))
        record, job = data["record"], data["job"]
        worker = Worker(src, sandbox)
        try:
            small = shrink(worker, job, record)
        finally:
            worker.stop()
        if small is None:
            return f"NOT AGAIN   {record['oracle']}: {record['cause']}"
        name = key(record)
        case = {
            "id": name,
            "oracle": record["oracle"],
            "cause": record["cause"],
            "input": record["input"],
            "detail": record["detail"],
            "fails_before": True,
            "job": small,
        }
        text = json.dumps(case, indent=1) + "\n"
        (HERE / "found" / f"{name}.json").write_text(text, "utf-8", newline="\n")
        return f"{len(text):6} bytes {record['oracle']}: {record['cause']}"

    with ThreadPoolExecutor(WORKERS) as pool:
        for line in pool.map(one, inputs):
            print(line, flush=True)


def make_sandbox() -> Path:
    sandbox = make_folder()
    hook = sandbox / "hook"
    hook.mkdir()
    (hook / "sitecustomize.py").write_text(
        f"import sys\n\nsys.path.append({str(HERE)!r})\nimport fz_hook\n", "utf-8"
    )
    return sandbox


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="folder for the results")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--only", help="targets, with commas: " + ",".join(TARGETS))
    parser.add_argument("--make-case-list", action="store_true", help="only for BEFORE")
    parser.add_argument("--shrink", action="store_true", help="shrink the failures in --out")
    parser.add_argument(
        "--inputs-only", action="store_true", help="make the inputs, compare them, run nothing"
    )
    parser.add_argument(
        "--skip-selftest", action="store_true", help="for running one target after another"
    )
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sandbox = make_sandbox()
    if args.shrink:
        save_found(args.src.resolve(strict=True), sandbox, out)
        delete_folder(sandbox)
        return 0
    run = Run(args.src.resolve(strict=True), sandbox, out, args.quick)
    started = time.monotonic()
    if args.inputs_only:
        run.inputs_only = True
        for target in TARGETS.values():
            with contextlib.suppress(OnlyInputs):
                target(run)
        for name, stats in run.stats.items():
            print(name, stats.get("same_inputs", ""), stats["inputs_sha256"])
        run.save()
        delete_folder(sandbox)
        return 0
    try:
        if args.make_case_list:
            disguise(run, make_list=True)
            return 0
        blind = []
        if not (
            args.quick or args.skip_selftest
        ):  # planting the faults takes longer than the whole quick run
            checked = selftest(run.worker())
            run.stats["selftest"] = checked
            blind = [plant for plant, seen in checked.items() if seen == "NOT NOTICED"]
            noticed = len(checked) - len(blind)
            print(f"planted faults noticed: {noticed} of {len(checked)} {blind}")
        empty = []  # targets where nothing was judged: no result at all
        for name in args.only.split(",") if args.only else TARGETS:
            TARGETS[name](run)
            run.save()
            stats = run.stats[name]
            found = sum(f["target"] == name for f in run.failures)
            line = f"{name}: judged {stats['judged']} of {stats['inputs']}, {found} failures"
            if "not_judged" in stats:
                line += f", NOT JUDGED: {stats['not_judged']}"
            rest = {
                k: stats[k]
                for k in ("seconds", "slowest", "peak_mb", "same_inputs", "info")
                if k in stats
            }
            print(f"{line} {rest}", flush=True)
            if not stats["judged"]:
                empty.append(name)
    finally:
        for worker in run.workers:
            worker.stop()
        delete_folder(sandbox)
    run.stats["total_seconds"] = round(time.monotonic() - started)
    run.save()
    causes = json.loads((out / "results.json").read_text("utf-8"))["causes"]
    for cause in causes:
        print(f"{cause['inputs']:6}  {cause['oracle']:12} {cause['cause']}")
    print(f"{len(causes)} causes. Details: {out}")
    if empty:
        print(f"NOTHING WAS JUDGED in: {', '.join(empty)}")
    return 1 if causes or blind or empty else 0


if __name__ == "__main__":
    sys.exit(main())
