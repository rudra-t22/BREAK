# Adversarial cases

Written after reading the rules, to break them. So the score here is low on purpose and
says nothing about real repos: `python tests/core/score.py tests/breaker/adversarial`.
Every value is made up. The case format is described in `tests/core/cases.py`.

- `bad-fixes/`: inputs for which BREAK offered a wrong fix. All are refused since Phase 1 round two. Each `note.md` says why.
  Try one with `python -P -m breaksec fix <folder> --patch-out <new file>`.
- `t09/`, `t11/`, `t13/`: false alarms (in `safe/`) and missed bugs (in `vulnerable/`).

A multi-line `{ __html: ... }` is expected at the line of its opening brace.
`t11/same-name-as-constant` already passes and is kept as a regression test.

One false alarm does not fit the case format. When you scan a subfolder of a Git repo,
such as `apps/web`, BREAK doesn't read the `.gitignore` files above it. It then says that
an ignored `.env` is not ignored.

## Phase 2: `t03/` and `t14/`

Two problems do not fit the case format either:

- One line stops the whole scan with `ValueError`, because `_is_service_role` can't decode
  a letter such as `é`: `const a = "eyJhbGciOiJI.eyJyb2xéIjoiYWJj";`. As a case, it would
  stop `score.py` too.
- The advice for an `insert` policy with `with check (true)` is to write `using (...)`.
  Postgres refuses that: an `insert` policy only accepts `with check (...)`.

## Round of 2026-12-26: threats 1, 2, 4 to 8, 10 and 12

`t01/`, `t02/`, `t04/` to `t08/`, `t10/` and `t12/`: `common-code/` holds ordinary code as AI
tools write it; `t06/edge-function/` checks the advice for Supabase Edge Functions.

Three pieces of advice do not show up in a score:
- t05 tells yup and Joi users to add `.int()`, which only zod has (they use `.integer()`).
- t06 names `constructEvent`, which throws in Deno and edge runtimes (`constructEventAsync`).
- t10 recommends `needsApproval`, which only AI SDK 6 has; on 4 and 5 it silences the finding.
