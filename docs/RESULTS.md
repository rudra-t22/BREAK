# Results

How much does BREAK find, and how often is it wrong? We measured it on 35 small apps that it had never seen.
"Before" is the version of 2026-12-31 without the two newest changes, on the same apps.

| | Before | Now |
|---|---|---|
| Mistakes that BREAK found | 104 of 170 (61%) | **110 of 170 (65%)** |
| Reports where BREAK is sure, and was right | 72 of 90 (80%) | **72 of 88 (82%)** |
| Reports that say "please check", and were a real mistake | 32 of 67 (48%) | 38 of 91 (42%) |

So BREAK finds about two out of three mistakes in apps like these. When it says that something is wrong, it is right
about four times out of five. When it asks you to check, it is often nothing: look at the code before you change it.

**What changed:** `scan` now uses what `breaksec doors` knows about who can open what. That found 5 more admin mistakes,
but it also asks more questions for nothing. And when BREAK sees something that may make the code fine, it now asks
you to check, and no longer says that it is sure.

## By kind of mistake

| Mistake | Found |
|---|---|
| `.env` files in Git | 6 of 6 |
| Secret keys that others can see | 11 of 11 |
| Supabase or Firebase data that is open to everyone | 9 of 10 |
| Payments that can be faked | 7 of 8 |
| Prompt injection | 7 of 8 |
| Guessable login codes | 6 of 7 |
| File uploads without limits | 7 of 9 |
| Data opened by an id from the request | 19 of 25 |
| Prices sent by the browser | 6 of 8 |
| Unsafe HTML (XSS) | 7 of 10 |
| Quantities that can be negative | 6 of 10 |
| Codes that can be used twice | 5 of 12 |
| Admin pages and actions without a check | 8 of 25 |
| Users who can choose their own role | 6 of 21 |

**Always check the last three yourself.** Every app has its own words for its staff area and its roles, such as "harbour
office" or "warden", and BREAK often doesn't recognise them. `breaksec doors` shows who can open each address.

## By kind of app

| Made with | Apps | Mistakes found | Right when it is sure |
|---|---|---|---|
| Next.js | 10 | 35 of 49 | 23 of 27 |
| Vite + Supabase | 4 | 12 of 17 | 10 of 10 |
| TanStack Start + Supabase | 4 | 13 of 19 | 8 of 10 |
| Firebase | 3 | 7 of 15 | 6 of 8 |
| Express, Hono, Fastify | 6 | 18 of 31 | 11 of 14 |
| Python | 8 | 25 of 39 | 14 of 19 |

## How we measured

- **Hidden apps.** AI agents wrote the 35 apps in the style of AI coding tools, with 170 real mistakes. They were
  told not to look at BREAK's rules, and nobody adapted the rules to these apps before this score.
- **Two versions of each app:** one with the mistakes, and one where they are fixed. A report about the fixed version
  counts as wrong. So the 16 wrong "sure" reports come from 70 scans.
- **What counts as found:** a report of the same kind of mistake, in the same file, at most 10 lines away.
- **Used once.** After a test, the apps are no longer a secret, so the next score needs new ones.

**Earlier tests,** each with new hidden apps and the version of that time: 110 of 158 found (70%), then 108 of 168 (64%). After
each test we improved the rules with those apps, and BREAK then found many more in the same apps: 151 of the 158, and 118 of
the 168. On new apps it still finds about two thirds. So scores on known examples say little, and we don't use them here.
"Sure" was right 70 of 81 times (86%) in the test before, so 82% is no better than that: the apps are different each time.

You can run the test yourself: `python tests/core/score.py tests/breaker/blind9`. These numbers are from 2026-12-31.

## `breaksec doors`: who can open it?

This is a separate test. AI agents wrote 10 apps with 145 addresses, in the style of real team projects, with the right
answer for each address. BREAK had never seen them. "Before" is the version of 2026-12-29.

| BREAK's answer | Before | On first sight |
|---|---|---|
| Right | 56 (39%) | **78 (54%)** |
| "Not sure", or "an account, and maybe more" | 68 | 41 |
| Says that more people can open it than is true | 14 | 20 |
| **Says that fewer people can open it than is true** | 4 | **6** |
| Not in the list | 3 | 0 |

So `doors` is a list to look through, and no proof. After this test we corrected the 6 dangerous answers: 2 are now right
or "not sure", and 4 have a warning about a second way in. That is why the published version gives slightly different
numbers: `python tests/core/score_doors.py tests/breaker/doors2`. The table keeps the first result, because only
that one was measured on apps that BREAK had never seen.

## What these numbers don't say

- **The apps are small and made for this test.** Expect other numbers for a real app, also worse ones.
- **The groups are small.** With 3 apps or 9 mistakes, one more or less changes the picture a lot.
- **Only 14 kinds of mistakes are counted.** An app can have other security problems that BREAK never looks for.

What each mistake means, and what BREAK can't do: [How BREAK works](HOW-IT-WORKS.md).
