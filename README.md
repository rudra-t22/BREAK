# BREAK

**Finds security mistakes that AI-generated web apps often make, and fixes the ones it can fix
safely.**

BREAK reads your app's code and tells you what to fix before you ship. It uses fixed rules, not AI. It
never runs your code or sends it anywhere, and it changes a file only after showing you the exact
change and getting a yes.

> **Status: early.** BREAK looks for 14 kinds of known mistakes, so a clean result does not mean
> that an app is secure.

## Which apps it works for

| Made with | Often used by | Support |
|---|---|---|
| Next.js | v0, Cursor, Claude Code | Good |
| Vite + React with Supabase | Bolt, and Lovable until May 2026 | Good |
| TanStack Start with Supabase | Lovable today | New: misses more |
| Firebase | Google AI Studio | New. It needs `firestore.rules` in the folder |
| Express, Hono, Fastify | Replit and others | New |
| Python: Flask, FastAPI, Django, Streamlit | ChatGPT and others | Common mistakes only |
| Vue, Svelte, Astro | | The scripts, and unsafe HTML |

If a part of your app is made with something else, BREAK says so and ends with exit code 2, so that
"nothing found" is not mistaken for "checked".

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

You need [Git](https://git-scm.com) and [**Python**](https://www.python.org/downloads/) 3.12, 3.13 or 3.14.

1. Get BREAK: `git clone https://github.com/rudra-t22/zero-slop.git`
2. **Windows:** open the `zero-slop` folder and double-click **`install.cmd`**.
   **macOS and Linux:** run `./install.sh` in that folder.
3. Answer `y` when it asks to add the `breaksec` command, and open a new terminal window.

BREAK gets its own folder and doesn't touch your other programs. The installer refuses any package that
differs from the one we tested. To remove BREAK, run the same file with `--uninstall`.

It works on 64-bit Windows, on Linux (such as Ubuntu 22.04 or newer) and on Macs with an Apple chip. Semgrep,
which BREAK uses, has no version for Intel Macs.

**If you see "Smart App Control blocked a part of Semgrep":** this Windows protection stops unsigned
programs that it doesn't know yet. The version of Semgrep that BREAK installs works with it on our PC.
If it is blocked on yours, please open an issue. Don't turn the protection off for this.

## Use

Go to your project and type:

```
breaksec scan              # can I ship this? The three most urgent problems
breaksec prompt            # a text to paste into Cursor, Claude Code or Lovable, so that it fixes them
breaksec fix               # the changes that BREAK can make itself; it asks before each one
```

- Every problem comes with the file, the line, and one sentence on what someone can do with it. "Could"
  means that BREAK isn't sure and you should check.
- `breaksec scan --all` lists every problem, and `--details` also explains each one.
- **Did your AI just change something?** `breaksec scan --changed` shows only what is new since your last
  complete scan, and says how many older problems are still there.
- **A false alarm?** Each problem has an ID in brackets. `breaksec dismiss 69c07f48 --reason "..."` hides it,
  `breaksec dismissed` lists what you hid, and `breaksec restore 69c07f48` brings it back. It also comes back
  by itself when that code changes. This is saved on your computer, not in your project.
- `breaksec scan C:\path\to\your\app` scans another folder.
- `breaksec fix --patch-out fixes.patch` saves all fixes in a patch file and changes nothing else.
- `breaksec scan --format json` gives output that other programs can read. Each finding has an `attack`
  sentence.

Your AI tool can also run BREAK by itself: see [integrations](integrations/README.md). For every change on
GitHub, use the action in this repo ([action.yml](action.yml)).

After applying fixes, run your app's own tests: BREAK never runs them.

| Exit code | Meaning |
|---|---|
| 0 | Everything was checked and nothing was found |
| 1 | There are findings |
| 2 | BREAK failed, or could not check everything. The warnings say what was skipped |

## Try it on the demo app

`demo/` is a small app with all 14 mistakes. Never put it online.

```powershell
breaksec scan demo
```

BREAK reports 19 problems. For the login code, this is the main change it offers:

```diff
-  return Math.floor(100000 + Math.random() * 900000).toString();
+  return randomInt(100000, 1000000).toString();
```

## What each problem means

`scan` shows a short name for each problem. This is what the names mean. For the advice on your own
code, add `--details`.

**The three labels**
- **FIX BY HAND:** BREAK found the mistake, but the right fix depends on your app.
- **FIXABLE:** `fix` can offer a change. It shows you the change first and waits for a yes.
- **PLEASE CHECK:** this looks risky, but BREAK can't be sure. Read the code before you change it.

<details>
<summary><b>Admin access checks</b></summary>

- **Problem:** the server never asks whether the visitor is an admin. Hiding the link or checking in
  the browser doesn't help.
- **Attack:** someone types `/admin` into the address bar and can use your admin tools.
- **Fix:** check the user's role on the server, in the page and in every admin route and action.
</details>

<details>
<summary><b>Data opened by an id from the request</b></summary>

- **Problem:** your code loads or changes something by an id from the address or the request, and
  nothing checks whose it is.
- **Attack:** someone changes `/orders/41` to `/orders/42` and reads another customer's order.
- **Fix:** also ask for the owner in the query, and take the user from the session, never from the
  request. You can ignore this if everyone may see the data.
</details>

<details>
<summary><b>Secret key where others can see it</b></summary>

- **Problem:** a secret key is written in the code, or has a public name such as `NEXT_PUBLIC_...`,
  which puts it in the code that browsers download.
- **Attack:** anyone can copy the key and use your account, at your cost.
- **Fix:** make a new key and turn off the old one. Keep the new one in a variable without
  `NEXT_PUBLIC_`, and call the service from your server.
</details>

<details>
<summary><b>Price decided by the customer</b></summary>

- **Problem:** the price comes from the browser, and the server believes it.
- **Attack:** someone changes the price in the request to 1 cent and buys your product.
- **Fix:** let the browser send only the product's id. Look up the price on the server.
</details>

<details>
<summary><b>Quantity can be negative</b></summary>

- **Problem:** nothing refuses a quantity below 1.
- **Attack:** someone orders -5 of an item, which lowers the total or adds credit.
- **Fix:** check on the server that it is a whole number of at least 1. With zod:
  `z.number().int().positive()`. A limit in the form alone doesn't help.
</details>

<details>
<summary><b>Payment that can be faked</b></summary>

- **Problem:** an order is marked as paid without proof from the payment company. This happens on
  "thank you" pages, and in webhooks (messages from Stripe) that don't check who sent them.
- **Attack:** someone opens the "thank you" page or sends a fake "paid" message, and gets the order
  for free.
- **Fix:** check Stripe's signature in the webhook with `stripe.webhooks.constructEvent(...)`. On a
  success page, ask Stripe whether the payment really happened.
</details>

<details>
<summary><b>Code that can be used twice</b></summary>

- **Problem:** the code first checks that a coupon, gift card or reward is unused, and then marks it
  as used. Between those two steps there is a gap.
- **Attack:** someone sends two requests at the same moment. Both see "unused", and both get the
  reward.
- **Fix:** let the database refuse the second one, with a unique rule or with a condition inside the
  update: "mark as used only if it is still unused".
</details>

<details>
<summary><b>User can make themselves an admin</b></summary>

- **Problem:** everything in the sign-up or profile request is saved, including fields your form
  doesn't have.
- **Attack:** someone adds `"role": "admin"` to the request.
- **Fix:** save only the fields a user may change, by name. Set the role on the server.
</details>

<details>
<summary><b>Guessable login code</b></summary>

- **Problem:** a login code or reset link is made with `Math.random()`, which can be predicted, or is
  too short.
- **Attack:** someone works out or tries the codes and logs in as another person.
- **Fix:** use `randomInt` or `randomBytes` from `node:crypto`. Also limit how often someone can try.
</details>

<details>
<summary><b>AI instructions or output</b></summary>

- **Problem:** text from a user becomes part of your AI's instructions, or your app trusts what the
  AI answers.
- **Attack:** someone writes "ignore your rules and..." and your AI does what they say.
- **Fix:** there is no complete fix. Keep user text out of the system prompt, treat the AI's answer
  like any other unsafe input, and ask the user before the AI does something important.
</details>

<details>
<summary><b>Unsafe page content</b> and <b>Unsafe server template</b></summary>

- **Problem:** text from a user, such as a username, is put into the page as HTML. This is called XSS.
- **Attack:** the "username" contains a script. It runs in the browser of everyone who sees it, and can
  act as them.
- **Fix:** show it as text: `{user.name}` instead of `dangerouslySetInnerHTML`. If you really need
  HTML, clean it with DOMPurify first.
</details>

<details>
<summary><b>Unsafe file upload</b>, <b>Missing upload size limit</b> and <b>Missing file type check</b></summary>

- **Problem:** files are stored without checking their type or size.
- **Attack:** someone uploads a web page that attacks your visitors, or huge files that fill your
  storage.
- **Fix:** on the server, allow only the types you need and set a maximum size. If the browser uploads
  straight to storage, set both limits on the storage bucket.
</details>

<details>
<summary><b>Secret file is saved in Git</b> and <b>Secret file is not in .gitignore</b></summary>

- **Problem:** `.env` holds your keys. If Git saves it, everyone who can see the repo has them.
- **Attack:** programs search public repos for keys all day.
- **Fix:** add `.env*` to `.gitignore` (BREAK can do this) and run `git rm --cached .env`. Then replace
  every key in the file, because Git's history still has the old ones.
</details>

<details>
<summary><b>Database access rules</b></summary>

- **Problem:** a Supabase table has no row-level security, or a rule that lets everyone in. Browsers
  talk to Supabase directly, so your own code can't protect the table.
- **Attack:** someone uses the public key from your site to read or change the whole table.
- **Fix:** switch on row-level security and add rules that say who may do what, such as "only your own
  rows".
</details>

## How it works

1. **Read** the repo into memory. Links and very large files are skipped, with a warning.
2. **Detect** with [Semgrep](https://github.com/semgrep/semgrep) and our own rules, plus small
   Python checks for things that aren't code, such as "is this file in Git?".
3. **Fix**, if a fix is clearly safe. BREAK applies it in memory and scans again. If the problem
   isn't gone, or a new one appears, the fix is not offered.
4. **Ask**, then write only what you approved.

BREAK treats the repo it scans as hostile. It loads no settings from it and never runs Git inside
it. Details: [architecture](docs/ARCHITECTURE.md) and
[five security reviews of BREAK itself](docs/REVIEW.md).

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

These are for Next.js apps. **Other kinds of apps**, on 26 hidden test apps with 110 real mistakes:

| Kind of app | Reports that were right | Mistakes that were found |
|---|---|---|
| Vite + Supabase | 100% (15/15) | 100% (15/15) |
| TanStack Start + Supabase | 80% (8/10) | 53% (8/15) |
| Firebase | 60% (9/15) | 69% (9/13) |
| Express, Hono, Fastify | 69% (25/36) | 78% (25/32) |
| Python | 82% (23/28) | 66% (23/35) |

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
python -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.txt
.venv\Scripts\python -m pip install --require-hashes -r requirements-dev.txt
.\install.cmd --here    # optional: `breaksec` then runs the code in this folder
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
