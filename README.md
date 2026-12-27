# BREAK

**Finds security mistakes that AI-generated web apps often make, and fixes the ones it can fix
safely.**

BREAK reads the code of apps built with Next.js, TypeScript, Supabase and Stripe. It uses fixed
rules, not AI. It never runs your code or sends it anywhere, and it changes a file only after
showing you the exact change and getting a yes.

> **Status: early.** BREAK looks for 14 kinds of known mistakes, so a clean result does not mean
> that an app is secure.

## What it finds

| Mistake | What an attacker can do | What BREAK does |
|---|---|---|
| Admin pages and actions without a check | Use your admin tools | Explains the fix |
| Data opened by an id from the request | Change the id and read other people's data | Asks you to check |
| Secret keys in browser code | Copy your key and use it | Explains the fix |
| Prices sent by the browser | Pay whatever they like | Explains the fix |
| Quantities that can be negative | Lower the total, or get money back | Explains the fix |
| Payments that can be faked | Get orders without paying | Explains the fix |
| Codes that can be used twice | Use one coupon many times | Asks you to check |
| Users who can choose their own role | Make themselves an admin | Explains the fix |
| Guessable login codes | Predict a code and log in as someone else | Offers a fix |
| Prompt injection | Make your AI feature follow their instructions | Asks you to check |
| Unsafe HTML (XSS), for example in usernames | Run code in other visitors' browsers | Offers a fix if it is clearly safe, otherwise explains |
| File uploads without limits | Upload harmful or huge files | Explains the fix |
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

# List the problems. Changes nothing.
.venv\Scripts\python -P -m breaksec scan C:\path\to\your\app

# The same, and explain what each problem means and how to fix it.
.venv\Scripts\python -P -m breaksec scan C:\path\to\your\app --details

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

`demo/` is a small app with all 14 mistakes. Never put it online.

```powershell
.venv\Scripts\python -P -m breaksec scan demo
```

BREAK reports 19 problems. For the login code, this is the main change it offers:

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
[four security reviews of BREAK itself](docs/REVIEW.md).

## How accurate is it?

Measured on test cases written without seeing the rules. **Precision:** how many reports were
real problems. **Recall:** how many real problems were found.

| Mistake | Precision | Recall |
|---|---|---|
| Admin pages and actions without a check | 83% (15/18) | 100% (15/15) |
| Data opened by an id from the request | 86% (12/14) | 86% (12/14) |
| Secret keys in browser code | 100% (23/23) | 92% (23/25) |
| Prices sent by the browser | 100% (12/12) | 92% (12/13) |
| Quantities that can be negative | 73% (11/15) | 55% (11/20) |
| Payments that can be faked | 95% (18/19) | 90% (18/20) |
| Codes that can be used twice | 90% (9/10) | 45% (9/20) |
| Users who can choose their own role | 100% (12/12) | 92% (12/13) |
| Guessable login codes | 94% (17/18) | 81% (17/21) |
| Prompt injection | 100% (12/12) | 92% (12/13) |
| Unsafe HTML (XSS) | 73% (11/15) | 85% (11/13) |
| File uploads without limits | 85% (17/20) | 89% (17/19) |
| `.env` files in Git | 100% (11/11) | 92% (11/12) |
| Tables without row-level security | 100% (23/23) | 100% (23/23) |

These sets are small and made for this project, so **don't expect the same numbers on real apps**.
Some rules were improved after their first score, without showing the test cases to the agents that
wrote the rules. For `.env`, a problem counts as found even if BREAK pointed to another line than
the test expected. First scores, misses and harder tests: [results](docs/RESULTS.md).

## Limitations

- **It misses things.** It mostly looks at one file at a time, and only knows the patterns it was
  written for. In our tests it missed about half of the codes that can be used twice and of
  the quantity mistakes.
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
