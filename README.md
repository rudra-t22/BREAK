# BREAK

**Finds security mistakes that AI-generated web apps often make, and fixes the ones it can fix
safely.**

BREAK reads the code of apps built with Next.js, TypeScript, Supabase and Stripe. It uses fixed
rules, not AI. It never runs your code or sends it anywhere, and it changes a file only after
showing you the exact change and getting a yes.

> **Status: early.** Five kinds of mistakes are covered so far. BREAK looks for specific known
> mistakes, so a clean result does not mean that an app is secure.

## What it finds

| Mistake | What an attacker can do | What BREAK does |
|---|---|---|
| Secret keys in browser code | Copy your key and use it | Explains the fix |
| Guessable login codes | Predict a code and log in as someone else | Offers a fix |
| Unsafe HTML (XSS), for example in usernames | Run code in other visitors' browsers | Offers a fix if it is clearly safe, otherwise explains |
| `.env` files in Git | Read your keys in the repo | Offers a `.gitignore` fix; you replace the keys |
| Supabase tables without row-level security | Read or change everyone's data | Explains the fix |

## Install

You need **Windows**, [Git](https://git-scm.com) and **Python 3.14**. Other Python versions are
untested, and the pinned packages don't install on macOS or Linux yet.

In PowerShell:

```powershell
git clone https://github.com/rudra-t22/zero-slop.git
cd zero-slop
python -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.txt
```

`--require-hashes` makes pip refuse any package that differs from the one we tested.

## Use

Run these in the `zero-slop` folder. The first line is needed once per PowerShell window.

```powershell
$env:PYTHONPATH = "src"

# Report problems. Changes nothing.
.venv\Scripts\python -P -m breaksec scan C:\path\to\your\app

# Show each fix and ask before writing it.
.venv\Scripts\python -P -m breaksec fix C:\path\to\your\app

# Or save all fixes as a patch file, and change nothing else.
.venv\Scripts\python -P -m breaksec fix C:\path\to\your\app --patch-out fixes.patch
```

Add `--format json` to `scan` for output that other programs can read. `-P` stops Python from
loading files out of the folder you are in. After applying fixes, run your app's own tests: BREAK
never runs them.

| Exit code | Meaning |
|---|---|
| 0 | Everything was checked and nothing was found |
| 1 | There are findings |
| 2 | BREAK failed, or could not check everything. The warnings say what was skipped |

## Try it on the demo app

`demo/` is a small app with all five mistakes. Never put it online.

```powershell
.venv\Scripts\python -P -m breaksec scan demo
```

BREAK reports 7 problems. For the login code, this is the main change it offers:

```diff
-  return Math.floor(100000 + Math.random() * 900000).toString();
+  return randomInt(100000, 1000000).toString();
```

## How it works

1. **Read** the repo into memory. Links and very large files are skipped, with a warning.
2. **Detect** with [Semgrep](https://github.com/semgrep/semgrep) and our own rules, plus small
   Python checks for things that aren't code, such as "is this file in Git?".
3. **Fix**, if a fix is clearly safe. BREAK applies it in memory and scans again. If the problem
   isn't gone, or a new one appears, the fix is not offered.
4. **Ask**, then write only what you approved.

BREAK treats the repo it scans as hostile. It loads no settings from it and never runs Git inside
it. Details: [architecture](docs/ARCHITECTURE.md) and
[two security reviews of BREAK itself](docs/REVIEW.md).

## How accurate is it?

Measured on test cases written without seeing the rules. **Precision:** how many reports were
real problems. **Recall:** how many real problems were found.

| Mistake | Precision | Recall |
|---|---|---|
| Secret keys in browser code | 100% (23/23) | 92% (23/25) |
| Guessable login codes | 94% (17/18) | 81% (17/21) |
| Unsafe HTML (XSS) | 86% (19/22) | 86% (19/22) |
| `.env` files in Git | 100% (11/11) | 92% (11/12) |
| Tables without row-level security | 100% (23/23) | 100% (23/23) |

These sets are small and made for this project, so **don't expect the same numbers on real apps**.
For XSS and `.env`, a problem counts as found even if BREAK pointed to another line than the test
expected. Raw numbers, misses and harder tests: [results](docs/RESULTS.md).

## Limitations

- **It misses things.** It mostly looks at one file at a time, and only knows the patterns it was
  written for. XSS is the weakest rule.
- **It raises false alarms,** so read a finding before acting on it.
- **"Verified" does not mean your app still works.** BREAK checks that the problem is gone and that
  the file can still be read as code, but it misses some syntax errors. Run your own tests.
- **It doesn't read Git history.** A key that was ever committed must be replaced. A tool such as
  [gitleaks](https://github.com/gitleaks/gitleaks) searches history and knows more key formats.
- **It only sees the SQL files,** not your real Supabase database. Check the dashboard too.
- **Two packages that Semgrep needs have known vulnerabilities** (as of 2026-12-25): `mcp` 1.29.0
  and `wcmatch` 8.5. BREAK doesn't use the affected parts. See
  [decisions](docs/DECISIONS.md).

## Development

```powershell
.venv\Scripts\python -m pip install --require-hashes -r requirements-dev.txt
.venv\Scripts\python -m pytest
.venv\Scripts\ruff check src tests/core tests/rules tests/live
```

The demo's own tests also need Node.js 24: run `npm ci` in `demo/` first. The tests in
`tests/live` attack a real local database and need Docker.

BREAK was built by AI agents (Claude Code) working under the owner's direction: some wrote rules,
one attacked them, and one audited the tool. The [decisions](docs/DECISIONS.md) and
[agent roles](AGENTS.md) are part of the repo.

## License

[MIT](LICENSE). BREAK runs Semgrep as a separate program, which has its own license (LGPL-2.1).
All detection rules here were written for this project.
