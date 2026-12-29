# Blind set 6, part A: Vite + Supabase, TanStack Start + Supabase, React + Firebase

Written without reading BREAK's rules, earlier cases or results. Nothing here was run or installed.
Each case has `vulnerable/`, `safe/` and `expected.txt`. Env files are listed in `untracked.txt`
and are added with `git add -f`. All keys are fake.

43 vulnerable lines: Vite 15, TanStack 15, Firebase 13.

## vite/

| Case | Vulnerable (why) | Safe (why) |
|---|---|---|
| candle-shop | t03 Stripe secret key under `VITE_` (env + read); t06 browser marks its own order paid; t04 charge amount comes from the request | key stays in the edge function; price read from `products`; only a signature-checked webhook marks orders paid; no update policy |
| salon-booking | t01 admin page lists bookings that any signed-in user may read; t08 signup writes a role the policies rely on; t11 review text as HTML | own-or-admin RLS (the page has no check in code, on purpose); roles in a table users can't write; `DOMPurify`; a constant string as HTML |
| study-tutor | t03 OpenAI key under `VITE_`; t10 request text in the system prompt; t02 transcript export without owner check; t14 table without RLS | key on the server; the request only picks between two fixed prompts; owner check; RLS on |
| gym-club | t12 bucket without size or type limit; t07 gift code read then marked (race); t09 `Math.random` login code | bucket limits; conditional update that claims the code once; `crypto.getRandomValues`, 6 digits, limited tries |

## tanstack/

| Case | Vulnerable (why) | Safe (why) |
|---|---|---|
| invoice-desk | t02 invoice by id with the service role; t01 server function lists all accounts to any signed-in user; t12 receipt upload without limits | owner filter; role check; type allowlist and size limit in the handler (the bucket itself has none) |
| course-hub | t04 price from the request; t02 certificate by id; t06 webhook without signature check | price from the database; owner filter; `constructEventAsync` |
| neighbour-board | t11 `marked` output as HTML; t08 request object written to the user's profile (has `is_admin`); t10 request text in the system prompt; t14 policy open to everyone | `DOMPurify`; zod object drops unknown keys; fixed list of tones; per-user policy |
| meetup-pass | t03 service role key under `VITE_` (env + read); t01 admin page over rows any signed-in user may read; t07 perk claim read then insert, no unique constraint; t09 `Math.random` 4-digit code | staff-only RLS; unique constraint on the claim; `randomInt`, 6 digits, limited tries |

## firebase/

| Case | Vulnerable (why) | Safe (why) |
|---|---|---|
| idea-boards | t14 `if true`; t03 Gemini key under `VITE_`; t10 text anyone can write goes into `systemInstruction` | owner-only rules; Gemini on the server; fixed instruction |
| swap-market | t08 user may write their own role; t12 storage rule without size or type limit | role fixed on create and not updatable; size and type limits |
| shelter-gala | t04 ticket price from the request; t06 browser marks ticket paid; t01 admin page over pledges any signed-in user may read; t14 Realtime Database open to all writes | price from a server table keyed by the stored ticket; signed webhook; admin claim; create-only writes for signed-in users |
| cafe-counter | t09 `Math.random` login code; t02 reservation by id; t07 voucher read then marked | `randomInt`; owner check; transaction |

## Notes for scoring

- `firebase-applet-config.json` holds a web API key in both versions. Firebase web keys are public by design, so it is not listed.
- Publishable and anon Supabase settings under `VITE_` are public by design.
- Limits on how often codes may be requested are not modelled (manual-check in the threat descriptions).
