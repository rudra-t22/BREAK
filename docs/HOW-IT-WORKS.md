# How BREAK works

BREAK reads the code of a web app and looks for 14 kinds of security mistakes. This page explains what
happens during a scan, what each problem means, and what BREAK can't do. To install and use it, see the
[README](../README.md). For measurements, see [Results](RESULTS.md).

- [A scan, step by step](#a-scan-step-by-step)
- [The three labels](#the-three-labels)
- [The 14 problems](#the-14-problems)
- [The doors of your app](#the-doors-of-your-app)
- [How a fix is checked](#how-a-fix-is-checked)
- [How it recognises a problem again](#how-it-recognises-a-problem-again)
- [Why it treats your folder as hostile](#why-it-treats-your-folder-as-hostile)
- [What it never does](#what-it-never-does)
- [What it can't do](#what-it-cant-do)

## A scan, step by step

```mermaid
flowchart TD
    A[Your project folder] -->|read, never run| B[Files in memory]
    B --> C[Semgrep with BREAK's own rules]
    B --> D[Python checks]
    C --> E[Combine and sort the problems]
    D --> E
    E --> F[Hide the ones you dismissed]
    F --> G[Show the problems and what was not checked]
```

1. **Read.** BREAK reads the code, database files and `.env` files into memory. It skips folders with other
   people's code, such as `node_modules`. It also asks Git which files are saved in the repo.
2. **Look for patterns.** [Semgrep](https://github.com/semgrep/semgrep) is an open-source program that
   searches code by its structure, not only by its text. BREAK runs it with rules written for this project.
   One rule, for example, follows a price from the visitor's request to the payment.
3. **Look at the whole app.** Small Python checks answer questions that need more than one file. Is there a
   login check in a file around this admin page? Is `.env` saved in Git? Do the database files switch on the
   protection of each table?
4. **Combine.** If two findings describe the same mistake, some are merged into the clearer one. Test files
   are searched for secret keys only, because visitors never run them.
5. **Show.** The first screen has the three most urgent kinds of problems. The order is fixed: how much harm a
   mistake does and how easy it is to use. Problems that BREAK is sure about come first.

BREAK also lists what it could not check, such as a file it can't read. It warns about languages and
frameworks that it knows it can't judge, and can miss one that it has never heard of. A scan with such a
warning is called **incomplete**. So is a Supabase app without its SQL files in the folder, and an app with
servers that BREAK doesn't read, such as files in Vercel's `api/`, Netlify functions, Cloudflare Workers or a plain
`http` server. That also happens when a `package.json` can't be read, or in a Git
worktree or submodule: BREAK does not follow the file that points to the repo, so it can't tell which files
Git tracks.

## The three labels

- **FIX BY HAND** (`detect-only`): BREAK found the mistake, but the right fix depends on your app.
- **FIXABLE** (`auto-fix`): `breaksec fix` may be able to offer a change. If the code is not simple enough to
  change safely, it only gives advice.
- **PLEASE CHECK** (`manual-check`): this looks risky, but BREAK can't be sure. Read the code before you
  change it.

The words in brackets appear in the plain text and JSON output.

## The 14 problems

`breaksec scan --details` gives the advice for your own code. This is the general idea. Two words come back
often: the **server** is the part of your app that you control, and the **browser** is the part that the
visitor controls. A visitor can change everything that the browser sends.

### Admin access checks
- **Problem:** the server never asks whether the visitor is an admin. Hiding the link doesn't help.
- **Attack:** someone types `/admin` into the address bar and can use your admin tools.
- **Fix:** check the user's role on the server, for the page and for every admin action.

### Data opened by an id from the request
- **Problem:** your code loads or changes something by an id that the visitor sends, and nothing checks whose
  it is.
- **Attack:** someone changes `/orders/41` to `/orders/42` and reads another customer's order.
- **Fix:** also ask for the owner in the database query. Take the user from the login session, never from the
  request. If everyone may see the data, you can ignore this.

### Secret key where others can see it
- **Problem:** a secret key is written in the code, is sent to the visitor, or has a public name.
  Names that start with `NEXT_PUBLIC_` or `VITE_` end up in the code that browsers download.
- **Attack:** someone copies the key and uses your account, at your cost.
- **Fix:** make a new key and turn off the old one. Keep the new one in a variable without a public name, and
  use it only on your server.

### Price decided by the customer
- **Problem:** the price comes from the browser, and the server believes it.
- **Attack:** someone changes the price in the request to 1 cent and buys your product.
- **Fix:** let the browser send only the product's id. Look up the price on the server.

### Quantity can be negative
- **Problem:** nothing refuses a quantity below 1.
- **Attack:** someone orders -5 of an item, which lowers the total or adds credit.
- **Fix:** check on the server that it is a whole number of at least 1. A limit in the form alone doesn't help.

### Payment that can be faked
- **Problem:** an order is marked as paid without proof from the payment company. This happens on "thank you"
  pages, and in webhooks (messages that a service such as Stripe sends to your server) that don't check who
  sent them.
- **Attack:** someone opens the "thank you" page or sends a fake "paid" message, and gets the order for free.
- **Fix:** check the signature of the webhook, for Stripe with `stripe.webhooks.constructEvent(...)`. On a
  success page, ask the payment company whether the payment really happened.

### Code that can be used twice
- **Problem:** the app first checks that a coupon, gift card or reward is unused, and then marks it as used.
  There is a short gap between those two steps.
- **Attack:** someone sends two requests at the same moment. Both see "unused", and both get the reward.
- **Fix:** let the database refuse the second one: "mark as used, but only if it is still unused", in one step.

### User can make themselves an admin
- **Problem:** the app saves everything in a sign-up or profile request, including fields that your form
  doesn't have.
- **Attack:** someone adds `"role": "admin"` to the request.
- **Fix:** save only the fields that a user may change, by name. Set the role on the server.

### Guessable login code
- **Problem:** a login code or reset link is made with `Math.random()` or the clock, which can be predicted, or
  it is too short.
- **Attack:** someone works out or tries the codes and logs in as another person.
- **Fix:** use a random source made for security, such as `randomInt` from `node:crypto`. Also limit how often
  someone can try.

### AI instructions or output
- **Problem:** text from a user becomes part of your AI's instructions, or your app trusts what the AI answers.
  This is called prompt injection.
- **Attack:** someone writes "ignore your rules and..." and your AI does what they say.
- **Fix:** there is no complete fix. Keep user text out of the system prompt, treat the AI's answer like any
  other unsafe input, and ask the user before the AI does something important.

### Unsafe page content
- **Problem:** text from a user, such as a username, is put into the page as HTML, the language of web pages.
  This is called XSS. **Unsafe server template** is a related problem in Python apps, where the user's text
  can run on your server.
- **Attack:** the "username" contains a script. It runs in the browser of everyone who sees it, and can act as
  them.
- **Fix:** show it as text: in React, `{user.name}` instead of `dangerouslySetInnerHTML`. If you really need
  HTML, clean it first with a library such as DOMPurify.

### Unsafe file upload
Also shown as **Missing upload size limit** or **Missing file type check**.
- **Problem:** files are stored without checking their type or size.
- **Attack:** someone uploads a web page that attacks your visitors, or huge files that fill your storage.
- **Fix:** on the server, allow only the types you need and set a maximum size. If the browser uploads straight
  to storage, set both limits on the storage itself.

### Secret file and Git
Shown as **Secret file is saved in Git** or **Secret file is not in .gitignore**.
- **Problem:** a `.env` file holds your keys. If Git saves it, everyone who can see the repo has them.
- **Attack:** someone finds your public repo and copies the keys.
- **Fix:** add the file to `.gitignore`, a list of files that Git leaves out (BREAK can do this). If Git already
  saved it, run `git rm --cached .env` and replace every key, because Git's history still has the old ones.

### Database access rules
- **Problem:** with Supabase and Firebase, browsers can talk to the database directly. Your own server code
  can't protect it then; only the database's rules can. In Supabase these are called row-level security. BREAK
  reports rules that are missing, or that let too many people in.
- **Attack:** someone uses the public key from your site to read or change other people's data.
- **Fix:** switch the rules on, and say who may do what, such as "only your own rows".

## The doors of your app

`breaksec scan` looks for known mistakes. It is weak at one of the worst: a staff page that everyone can open. Every
app has its own name for such a page, and rules only know the usual ones. But you know which page is meant for whom.
So `breaksec doors` lists every way into your app:

- **Doors** are pages, addresses of your server, actions, and, with Supabase or Firebase, the tables that browsers use
  directly.
- **Who can open it:** everyone, anyone with an account, or only certain people. BREAK reads the checks in the code,
  in middleware and in the database rules. It can be wrong: a check that comes from a package is judged by its
  name, and in Next.js a check in a layout counts for the pages below it, although Next.js does not run a layout
  again on every visit.
- **A second way in** gets a warning at the top. Some logins also let people in without an account: guests, or the
  developer while testing. A spare key that is written in the code is one too. BREAK names the place in the code, and
  says how many doors it opens. Those doors stand below headings of their own, such as "ONLY CERTAIN PEOPLE, or
  anyone who can use the second way in". Find out who can use it, and when: in the worst case that is everyone.
- **"An account is needed, and maybe more"**, **"maybe only some people"** and **"not sure"** mean that there is a check that BREAK can't judge,
  or whose code it can't find. In Python and JavaScript code it says why, with the file and line. Doors with the same
  reason stand together, so you look at that code once.
- **"Look at this"** marks two kinds: a door that changes data without a login, and a door that only asks for a login and
  then never uses who is asking. The second one finds a forgotten staff page, whatever its name is: if every customer
  can close every report, something is probably wrong.
- **Members of a team:** a door is only for "certain people" if BREAK sees that the thing behind it belongs to the
  same team as the one in the check. If the visitor may name any team, being a member of one proves nothing about
  the boats of another. Then the door counts as "anyone with an account", with "look at this" if the rest fits.

`breaksec scan` uses this too. It asks you to check a marked door if something else is odd about it: the other doors in
that part of the app are for staff only, or it shows e-mail addresses or phone numbers of other people, or it changes one
thing by its id and nothing asks whose thing that is. Doors that BREAK is not sure about are never a finding. `scan` shows
only some of the marked doors, so look at the whole list too.

It is a list for you to look through. A door without a mark can be wrong too, and a marked one can be fine.
It reads Next.js, Express, Hono, Fastify, TanStack Start, Flask, FastAPI, Django, Streamlit, Supabase and Firebase. It doesn't
know tRPC, GraphQL, Remix, React Router's framework mode, SvelteKit, Nuxt and Astro servers.

**Known gaps:** BREAK does not always warn about a spare key in the code: a spare secret for signing logins, a default key in
a settings class, or a key that is empty if a setting is missing. Look for those yourself.
In JavaScript, a door for a role in a team can look too safe: BREAK says "only certain people", even if the visitor
chooses the team and then changes something that belongs to another one.

The list can be incomplete. Where BREAK notices that, it says so with a warning, and ends with exit code 2:

- files in Vercel's folder `api/`, Netlify functions, Cloudflare Workers, and servers made without a framework
- a route whose address or code it can't find, or an export or server action that it can't read
- a call that looks like a route on something BREAK doesn't know, and a router that nothing visible mounts
- a limit that was reached, in a very large or unusual project
- a folder that looks like a tool's own, such as `.output`, which it doesn't read. `dist`, `build`, `out` and
  `coverage` are not mentioned: they are usually made from files that BREAK does read

No warning doesn't prove that the list is complete: BREAK can miss a way of building an app that it has never heard
of, or an unusual way of writing a route.

## How a fix is checked

Only three kinds of problems can get an automatic fix: simple cases of guessable login codes and of unsafe page
content, and a missing line in `.gitignore`. Each fix is fixed code, not a guess by an AI.

1. BREAK makes the change **in memory**. Your file is not touched.
2. It scans again. It drops the fix if the problem is still there, a new problem appears, or the changed file
   can't be read completely.
   It checks at most 100 fixes in one run.
3. It shows you the exact change and asks. Without a yes, nothing happens.
4. Just before writing, it checks that the file is still the same as the one it scanned.

This shows that the known problem is gone. It does not prove that your app still works, so run your own tests.

## How it recognises a problem again

Each problem gets an ID, such as `160d7084`. BREAK calculates it from the kind of problem, the file name and the
code itself, together with a random key that stays on your computer. The line number is not part of it.

- **Dismissed problems** stay hidden when you add lines above them. They come back when the code itself
  changes, or when the file gets another name. For a function, "the code" includes its whole body. A problem
  with a whole file, such as `.env` being saved in Git, comes back after any change to that file.
  If you dismissed a "please check", it comes back once BREAK is sure that it is a mistake.
  A dismissed problem stays hidden if only the code around the reported part changes, for example your own filter
  function.
- **Exit code:** a dismissed problem is hidden, but `scan`, `prompt` and `fix` still end with 1.
- **New problems:** after each scan, BREAK saves the list of IDs. `breaksec scan --changed` scans the
  whole project again and shows only IDs that are not in that list. So an old problem in a function that you
  edited also counts as new.
- **A fair comparison.** BREAK compares only with a scan that checked at least as much. Otherwise an old problem
  that was missed before would look new. If there is no such scan, `--changed` shows every problem.

BREAK saves IDs, the time of the scan and your reasons, but no code. They are in a private folder outside your
project, so a project that you download can't bring its own list of "dismissed" problems. If this data is
damaged, BREAK shows everything.

## Why it treats your folder as hostile

You may scan code that somebody else wrote. A security tool that can be attacked by the code it reads is a
danger itself. So BREAK assumes that the folder wants to harm you:

| A hostile project could... | What BREAK does |
|---|---|
| bring settings that hide its problems | It loads no settings or rules from the project. Comments that tell Semgrep to skip a line are ignored |
| contain a fake `git.exe` or Python file | It starts programs by their full path, never from the project. The `breaksec` command stops Python from loading files there, and ignores Python settings from outside |
| use Git's settings to run a command | It never runs Git in the project. It copies only Git's list of files to an empty folder and asks Git there |
| use file names to attack Semgrep | Semgrep gets temporary copies with neutral names, such as `f000000.tsx` |
| use links to reach other files on your computer | It doesn't follow links, and refuses to write outside the project |
| contain huge or tricky files that never finish | It limits the size and number of files, and the time for each step |
| use file names with hidden control characters to fake output | It makes those characters visible |
| use file names as instructions for your AI tool | `breaksec prompt` leaves out names that look unusual |

The temporary copies go into a folder that other users of the computer can't open: on Windows below
`%LOCALAPPDATA%`, whatever `TEMP` says, and on macOS and Linux a folder of their own in the system's temporary
folder.

What was skipped because of these limits is listed in the result. BREAK also names folders that it left out
because they look like a tool's cache or build output, such as `.cache` or `dist`.

## What it never does

- **No AI.** Rules and fixes are ordinary code. `breaksec prompt` only writes a text; you decide where to paste
  it.
- **No telemetry.** It sends no usage data, and Semgrep's own reporting is switched off.
- **No internet while scanning.** Only the installation downloads something. It never tries out a key that it
  finds.
- **It never runs your code,** your scripts or your tests.
- **It never shows a secret it found** in a report. A change shown by `breaksec fix` can contain lines close to
  a secret, so look before you share it.
- **It never changes a project file without your yes.** With `--patch-out`, it writes only the patch file.

## What it can't do

- **It can't show that an app is secure.** It knows 14 kinds of mistakes, and only some forms of each.
- **It misses problems,** mostly when code is written in an unusual way or spread over many files.
  Some examples:
  - It can take a function that it can't read, such as `order.isCheckoutOpen()`, as proof of payment.
  - Comparing the type of an uploaded file with any list of words counts as a check.
  - In SQL files, protection inside a condition that is never true can still count.
  - Fastify routes that are loaded by folder (`@fastify/autoload`) may be judged by the wrong address.
  - A router that is mounted through an object, such as `app.use(new Users().router)`, has no known address.
- **It gives false alarms.** It can't know, for example, that some data is meant to be public.
- **It doesn't see your live systems.** It reads the database files in your project, not the settings in the
  Supabase or Firebase dashboard. Check those too.
- **It doesn't read Git history** or the code of the packages that you use.
- **It doesn't know every framework.** With MongoDB, NestJS or Remix, for example, it finds only some mistakes.
  It then tells you that your app is only partly checked. It can miss a framework that it has never heard of.

### Two packages with known vulnerabilities

Semgrep needs two packages for which security problems have been published: `mcp` 1.29.0 and `wcmatch` 8.5.2.
BREAK installs them because Semgrep asks for these versions.

- `mcp` is only for a Semgrep command that BREAK never starts.
- `wcmatch` compares file names with patterns in rules. BREAK's rules have no such patterns, and Semgrep sees
  only the neutral file names.

So BREAK doesn't use the affected parts. Other tools that look at your installed packages may still report them.
