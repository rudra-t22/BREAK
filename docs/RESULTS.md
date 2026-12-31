# Results

How much does BREAK find, and how often is it wrong? We measured it on 35 small apps that it had never seen.

| | Result |
|---|---|
| Mistakes that BREAK found | **108 of 168 (64%)** |
| Reports where BREAK is sure, and was right | **70 of 81 (86%)** |
| Reports that say "please check", and were a real mistake | 38 of 62 (61%) |

So BREAK finds about two out of three mistakes in apps like these. When it says that something is wrong, it usually
is. When it asks you to check, look at the code before you change it.

## By kind of mistake

| Mistake | Found |
|---|---|
| `.env` files in Git | 9 of 9 |
| Prompt injection | 9 of 10 |
| Supabase or Firebase data that is open to everyone | 15 of 17 |
| Codes that can be used twice | 10 of 13 |
| Data opened by an id from the request | 15 of 20 |
| File uploads without limits | 7 of 10 |
| Quantities that can be negative | 6 of 9 |
| Payments that can be faked | 7 of 11 |
| Guessable login codes | 6 of 10 |
| Unsafe HTML (XSS) | 7 of 12 |
| Secret keys that others can see | 6 of 11 |
| Prices sent by the browser | 4 of 9 |
| Users who can choose their own role | 3 of 11 |
| Admin pages and actions without a check | 4 of 16 |

**Always check the last three yourself.** Every app has its own words for its staff area and its roles, such as "harbour
office" or "warden", and BREAK often doesn't recognise them.

## By kind of app

| Made with | Apps | Mistakes found | Right when it is sure |
|---|---|---|---|
| Next.js | 10 | 32 of 47 | 23 of 23 |
| Vite + Supabase | 4 | 15 of 19 | 11 of 13 |
| TanStack Start + Supabase | 4 | 17 of 20 | 10 of 13 |
| Firebase | 3 | 8 of 16 | 6 of 8 |
| Express, Hono, Fastify | 6 | 18 of 28 | 9 of 10 |
| Python | 8 | 18 of 38 | 11 of 14 |

## How we measured

- **Hidden apps.** AI agents wrote the 35 apps in the style of AI coding tools, with 168 real mistakes. They were
  told not to look at BREAK's rules, and nobody adapted the rules to these apps before this score.
- **Two versions of each app:** one with the mistakes, and one where they are fixed. A report about the fixed version
  counts as wrong. So the 11 wrong "sure" reports come from 70 scans.
- **What counts as found:** a report of the same kind of mistake, in the same file, at most 10 lines away.
- **Used once.** After a test, the apps are no longer a secret, so the next score needs new ones.

**The test before this one** had 33 other hidden apps: 110 of 158 found (70%). After that we improved the rules, and BREAK
then found 151 of those 158. On new apps it still finds about two thirds. So scores on known examples say little,
and we don't use them here.

You can run the test yourself: `python tests/core/score.py tests/breaker/blind8`. These numbers are from 2026-12-29.
In the published files, we replaced keys that look real by obviously fake ones. With those, BREAK finds one more: 109.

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
