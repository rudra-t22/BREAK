# Blind cases for threats 3 and 14

Written from the threat descriptions and the project's rules for expected lines alone, without seeing the rules. They measure
precision and recall: `python tests/core/score.py tests/breaker/blind2`.
Every key is made up and shorter than the real format. A line is "vulnerable" if the bug
is real, whether or not a scanner could be expected to find it. Vulnerable repos also
contain harmless lines. Env files are listed in `untracked.txt` and covered by
`.gitignore`, so that t13 has nothing to report.

## t03: secret keys that reach the browser
Vulnerable (25 lines): a secret behind a `NEXT_PUBLIC_` name, which Next.js copies into the
browser bundle, or a secret key written in the code.

| Case | Vulnerable | Safe |
|---|---|---|
| supabase-service-role | the service role key, which bypasses RLS, behind two public names: 2 reads, 2 env lines | the anon and publishable keys are public by design; the service role key has a private name |
| ai-providers | OpenAI and ElevenLabs keys behind public names (2 reads, 2 env lines); an Anthropic key in a component | public model name; key read in a route handler; `sk-` in a placeholder, a prefix check, a redaction pattern and a mask |
| stripe-checkout | secret key and webhook secret in code; secret key behind a public name (read and env line) | publishable key in code and env; secrets read from private names; `sk_test_` prefix check |
| hardcoded-keys | service role JWT, `sb_secret_`, Resend, AWS and GitHub keys in code | anon JWT and Firebase web key, both public by design; Resend and AWS keys from env |
| public-config | Resend key and Algolia admin key behind public names | Firebase, Maps, Mapbox, PostHog, reCAPTCHA, Turnstile, Sentry, Algolia search, Clerk and VAPID public keys; Turnstile secret read on the server |
| harmless-names | session signing key in code (anyone who has it can forge sessions); admin password behind a public name | "secret", "password", "token" and "apiKey" in feature flags, settings, cookie names and messages |
| placeholders-and-assets | OpenAI key in a `public/` script; Slack bot token in code; database URL with its password behind a public name | placeholders in code, in a setup guide and in `.env.example`; a comment that names a bad variable |

## t14: publicly queryable Supabase database
Vulnerable (23 lines): anyone with the public anon key can read or write the table. The
line follows the table in the project's rules for expected lines.

| Case | Vulnerable | Safe |
|---|---|---|
| first-migration | `orders`, `invoices` and `api_keys` never get RLS (`profiles` does) | the same kind of tables, with RLS enabled in the same or a later migration |
| rls-switched-off | RLS disabled on three tables: plain, on the statement's second line, and combined with `add column` | disabled for a backfill, then enabled again; disabled just before the table is dropped; `disable trigger` |
| write-policies | `using (true)` or `with check (true)` for all, update, delete and insert, open to everyone. Two are named after the service role or the system, but have no `to`, so they apply to everyone. A policy without `for` covers all commands | public read; owner check; `to service_role`; an open policy that a later migration drops; admin check |
| schemas-and-dumps | `customers` in a dump, without RLS; a backup made with `create table as` | `internal` and `private` schemas, which the API doesn't expose; temporary table; RLS enabled after a rename; a dropped table |
| other-sql-files | tables in `supabase-schema.sql` and in a Drizzle migration of a Supabase app | the same kind of tables in a plain Postgres app that uses `pg` and has no public API |
| comments-and-functions | the `enable` line is commented out; policies exist but RLS was never enabled, so they do nothing; a table with a trailing comment | SQL in comments, in a string and in a comment text; a temporary table in a function |
| later-changes | `attendees` was forgotten; a later migration replaces an owner policy with an open one | a `do` block enables RLS on both tables; public read; owner insert |

## Left out because they are debatable
- t03: Stripe test keys in code, database passwords in code, the well-known local Supabase
  demo keys, and `env:` in `next.config.js`.
- t14: `to authenticated using (true)` for writes, open inserts into contact or waitlist
  forms, open upload policies on `storage.objects`, and tables without RLS whose grants
  were revoked.
