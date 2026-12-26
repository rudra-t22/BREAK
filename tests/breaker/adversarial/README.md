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
