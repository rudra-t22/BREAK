# Results

How much does BREAK find, and how often is it wrong? We measured it on 33 small apps that it had never seen.

| | Result |
|---|---|
| Mistakes that BREAK found | **110 of 158 (70%)** |
| Reports where BREAK is sure, and was right | **83 of 99 (84%)** |
| Reports that say "please check", and were a real mistake | 27 of 57 (47%) |

So BREAK finds most of the mistakes in these apps, but not all of them. When it says that something is wrong, it
usually is. When it asks you to check, it is about a coin toss: look at the code before you change it.

## By kind of mistake

| Mistake | Found |
|---|---|
| Secret keys that others can see | 11 of 11 |
| `.env` files in Git | 9 of 9 |
| Payments that can be faked | 10 of 11 |
| Supabase or Firebase data that is open to everyone | 12 of 14 |
| Unsafe HTML (XSS) | 8 of 11 |
| Guessable login codes | 7 of 10 |
| File uploads without limits | 7 of 10 |
| Data opened by an id from the request | 11 of 16 |
| Prompt injection | 7 of 11 |
| Prices sent by the browser | 5 of 8 |
| Users who can choose their own role | 7 of 12 |
| Admin pages and actions without a check | 7 of 14 |
| Codes that can be used twice | 6 of 12 |
| Quantities that can be negative | 3 of 9 |

## By kind of app

| Made with | Apps | Mistakes found | Right when it is sure |
|---|---|---|---|
| Next.js | 10 | 31 of 43 | 25 of 33 |
| Vite + Supabase | 4 | 15 of 19 | 12 of 15 |
| TanStack Start + Supabase | 4 | 16 of 19 | 12 of 12 |
| Firebase | 3 | 12 of 17 | 9 of 11 |
| Express, Hono, Fastify | 6 | 23 of 30 | 14 of 16 |
| Python | 6 | 13 of 30 | 11 of 12 |

## How we measured

- **Hidden apps.** AI agents wrote the 33 apps in the style of AI coding tools, with 158 real mistakes. They were
  told not to look at BREAK's rules, and nobody adapted the rules to these apps before this score.
- **Two versions of each app:** one with the mistakes, and one where they are fixed. A report about the fixed version
  counts as wrong. So the 16 wrong "sure" reports come from 66 scans.
- **What counts as found:** a report of the same kind of mistake, in the same file, at most 10 lines away.
- **Used once.** After a test, the apps are no longer a secret, so the next score needs new ones.

You can run the test yourself: `python tests/core/score.py tests/breaker/blind7`. These numbers are from
2026-12-29. Later versions may score better on these apps because we learn from the misses, and that is not a fair
score any more.

## What these numbers don't say

- **The apps are small and made for this test.** Expect other numbers for a real app, also worse ones.
- **The groups are small.** With 3 apps or 9 mistakes, one more or less changes the picture a lot.
- **Only 14 kinds of mistakes are counted.** An app can have other security problems that BREAK never looks for.

What each mistake means, and what BREAK can't do: [How BREAK works](HOW-IT-WORKS.md).
