# BREAK

**BREAK scans a web app's code for 14 security mistakes that AI coding tools often make, and fixes the
ones it can fix safely.**

It uses fixed rules, not AI. It runs on your computer, never runs your code and never sends it anywhere.
It changes a file only after it has shown you the exact change and you said yes.

```
$ breaksec scan demo

Don't ship this yet: 13 problems to fix.

1. A secret key is public
   Someone can copy the key and use the service under your account.
   .env:5  [160d7084]
   app/t03-ai-chat/page.tsx:8  [22f7fdf3]

2. Git can expose your secret files
   Someone can read keys if they have access to the Git repository.
   .env:1  [79d8363d]
   Someone can copy keys if you accidentally commit and share the file.
   .env:1  [fde44cf8]

3. Strangers can use your admin tools
   Someone can open an admin page or run an admin action without permission.
   app/t01-shop/admin/page.tsx:7  [4ec845a0]

And 14 more after these.
```

This is real output from one computer, shortened: the logo, the line about the scan and everything below the
list are left out. The IDs are different on every computer.

- [How it works](https://github.com/rudra-t22/BREAK/blob/main/docs/HOW-IT-WORKS.md): what each problem means, and what BREAK does and can't do
- [Results](https://github.com/rudra-t22/BREAK/blob/main/docs/RESULTS.md): in 35 test apps that it had never seen, it found 64% of 168 mistakes

> **Status: early.** BREAK knows 14 kinds of mistakes and misses some of those too. A clean result does not
> mean that your app is secure.

## Which apps it works for

| Made with | Support |
|---|---|
| Next.js | Partly |
| Vite + React with Supabase | Good |
| TanStack Start with Supabase | Good |
| Firebase | Basic: it misses about half. Needs your rules file (such as `firestore.rules`) in the folder |
| Express, Hono, Fastify | Basic: it reads the common ways to write routes, and can miss others |
| Python: Flask, FastAPI, Django, Streamlit | Basic: it misses about half |
| Vue, Svelte, Astro | The scripts in each page, and unsafe HTML |

BREAK warns about languages and frameworks that it knows it can't judge, and can miss one that it has never
heard of. For Python, Vue, Svelte and Astro apps it always warns that they are only partly checked.

## What it finds

| Mistake | What an attacker can do | What BREAK does |
|---|---|---|
| Admin pages and actions without a check | Use your admin tools | Explains the fix |
| Data opened by an id from the request | Change the id and read other people's data | Asks you to check |
| Secret keys that others can see | Copy your key and use it | Explains the fix |
| Prices sent by the browser | Pay whatever they like | Explains the fix |
| Quantities that can be negative | Lower the total, or get money back | Explains the fix |
| Payments that can be faked | Get orders without paying | Explains the fix |
| Codes that can be used twice | Use one coupon many times | Asks you to check |
| Users who can choose their own role | Make themselves an admin | Explains the fix |
| Guessable login codes | Predict a code and log in as someone else | Offers a fix for simple cases |
| Prompt injection | Make your AI feature follow their instructions | Asks you to check |
| Unsafe HTML (XSS), for example in usernames | Run code in other visitors' browsers | Offers a fix for simple cases |
| File uploads without limits | Upload harmful or huge files | Explains the fix |
| `.env` files in Git | Read your keys in the repo | Offers a `.gitignore` fix; you replace the keys |
| Supabase or Firebase data that is open to everyone | Read or change other people's data | Explains the fix |

If BREAK is less sure than usual, it asks you to check instead.

## Install

You need [Git](https://git-scm.com), [Python](https://www.python.org/downloads/) 3.12, 3.13 or 3.14, and an
internet connection for the installation.

1. Get BREAK: `git clone https://github.com/rudra-t22/BREAK.git`
2. **Windows:** open the `BREAK` folder and double-click `install.cmd`.
   **macOS and Linux:** run `./install.sh` in that folder.
3. Answer `y` when it asks to add the `breaksec` command, and open a new terminal window.

BREAK gets a folder of its own and needs no administrator rights. The installer refuses any package that
differs from the one BREAK was tested with.

**Where it works:** 64-bit Windows, Macs with an Apple chip (M1 or newer), and Linux from about 2022 on (such
as Ubuntu 22.04 or Debian 12). It can't run on Intel Macs, because Semgrep, the scanner inside BREAK, has no
version for them.

**Update:** run `git pull` in the `BREAK` folder, then the installer again.

**Uninstall:** in the `BREAK` folder, run `.\install.cmd --uninstall` (Windows PowerShell) or
`./install.sh --uninstall` (macOS and Linux). The problems you dismissed stay
saved in `%LOCALAPPDATA%\breaksec-data` (Windows) or `~/.local/state/breaksec`. Delete that folder too if you
don't need them.

**"Smart App Control blocked a part of Semgrep"?** This Windows protection stops unsigned programs that it
doesn't know. Try once more first. If it stays blocked, please open an issue. Don't turn the protection off
for this.

## Use

Go to your project's folder and type:

```
breaksec scan      # can I ship this? The three most urgent kinds of problems
breaksec prompt    # a text to paste into your AI coding tool, so that it fixes them
breaksec doors     # every page, action and table of your app, and who can open it
breaksec fix       # the changes that BREAK can make itself; it asks before each one
```

**Look at your doors.** No scanner can know that your "harbour office" is meant for staff only. You do. So
`breaksec doors` shows who can open what, and points at doors that look strange:

```
ANYONE WITH AN ACCOUNT can open these (2)
  POST /api/wardens/reports/<report_id>/close  <- look at this: changes data and never looks at who is asking
  POST /api/reports  changes data
```

It is a list to look through, not a list of mistakes. BREAK can miss a door or misread a check. It ends with exit
code 0 if BREAK noticed nothing that it could not read, and with 2 if it did, or if BREAK failed. Code 0 does
not mean that the list is complete: BREAK can miss a way of writing a route or a check.

After any fix, run your app's own tests. BREAK never runs them.

**Checking somebody else's code on Windows?** Use PowerShell, not the old Command Prompt (cmd). In a folder with a
fake `breaksec` program, the Command Prompt would start that one.

| Also useful | What it does |
|---|---|
| `breaksec scan --all` | Lists every problem. In a terminal it shows at most 5 places for each; `--details` shows every place |
| `breaksec scan --details` | Also explains each problem and how to fix it |
| `breaksec scan --changed` | Shows only what is new since your last scan. Handy after your AI tool changed something |
| `breaksec scan path/to/app` | Scans another folder |
| `breaksec scan --format json` | Output for other programs |
| `breaksec prompt --all` | Puts every problem in the text, not only the most urgent |
| `breaksec fix --patch-out fixes.patch` | Saves the fixes in a patch file and leaves your code alone |

**A false alarm?** Use the ID in brackets:

```
breaksec dismiss 160d7084 --reason "only a test key"
breaksec dismissed          # what you dismissed
breaksec restore 160d7084   # show it again
```

This is saved on your computer, not in your project. The problem comes back by itself when that code changes.
If you move the project, run `breaksec move-project OLD-FOLDER NEW-FOLDER`.

**Exit codes,** the number a program gives back when it ends:

| Code | `breaksec scan` | `breaksec scan --changed` |
|---|---|---|
| 0 | Nothing was found, and BREAK noticed nothing that it could not check | Nothing is new, and BREAK noticed nothing that it could not check |
| 1 | There are problems, also if you dismissed them all | There are new problems |
| 2 | Nothing was found, but not everything was checked, or BREAK failed | Not everything was checked, or BREAK failed |

`breaksec fix` and `breaksec prompt` use the codes of `scan`, counting what is left afterwards. So they also
give 1 if you dismissed every problem. Stopping BREAK with Ctrl+C gives 130.

A Supabase app without its SQL files in the folder is never "checked in full", because its rules are only in the
Supabase dashboard. Code 0 also can't promise that BREAK knew every way your app is written.

### On GitHub, for every change

This repo is also a GitHub Action. Save this as `.github/workflows/breaksec.yml` in your project:

```yaml
name: BREAK
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: rudra-t22/BREAK@COMMIT
        with:
          path: .             # the folder to scan
          fail-on: findings   # or "never", to only report
```

Replace `COMMIT` with the full id of a commit in this repo, so that the code you run can't change later.
With `findings`, the job also fails if BREAK could not check everything. With `never`, the job still fails if
BREAK itself fails, because then nothing was checked.

### In your AI coding tool

An agent skill tells your tool when to run BREAK and what to do with the results. See
[integrations](https://github.com/rudra-t22/BREAK/blob/main/integrations/README.md).

## Try it on the demo app

`demo/` is a small app with all 14 mistakes. Never put it online. In the `BREAK` folder:

```
breaksec scan demo
breaksec fix demo
```

The scan reports 19 problems, and BREAK can fix 3 of them itself. For the login code, this is the main change
it offers:

```diff
-  return Math.floor(100000 + Math.random() * 900000).toString();
+  return randomInt(100000, 1000000).toString();
```

## Limits

- **It misses problems,** about 1 in 3 in our last test, and most often missing admin checks. So also look at `breaksec doors`. It only knows the patterns it was written for. See [Results](https://github.com/rudra-t22/BREAK/blob/main/docs/RESULTS.md).
- **It raises false alarms.** Read the code before you act on a finding.
- **A checked fix can still break something.** BREAK checks that the problem is gone, not that your app works.
- **It doesn't read Git history.** Replace every key that was ever committed. A tool such as
  [gitleaks](https://github.com/gitleaks/gitleaks) can search the history.
- **It only sees files,** not your live database or its settings.
- **Two packages that Semgrep requires have known vulnerabilities:** `mcp` 1.29.0 and `wcmatch` 8.5.2. BREAK
  doesn't use the affected parts. [More about this](https://github.com/rudra-t22/BREAK/blob/main/docs/HOW-IT-WORKS.md#two-packages-with-known-vulnerabilities)

## Development

On Windows. On macOS and Linux, use `.venv/bin/python` and `./install.sh`.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.txt -r requirements-build.txt -r requirements-dev.txt
.venv\Scripts\python -m pytest
.venv\Scripts\python -m ruff check .
.venv\Scripts\python -m ruff format --check .
.\install.cmd --here    # optional: `breaksec` then runs the code in this folder
```

The demo's tests also need Node.js 24: run `npm ci` in `demo/` first. The tests in `tests/live` attack a real
local database and need Docker.

BREAK was built with AI coding agents under the owner's direction.

## License

[MIT](https://github.com/rudra-t22/BREAK/blob/main/LICENSE). BREAK runs Semgrep as a separate program with its own license (LGPL-2.1). All detection rules
here were written for this project.
