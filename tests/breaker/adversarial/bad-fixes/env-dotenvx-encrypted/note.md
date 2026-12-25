# env-dotenvx-encrypted

**BREAK writes:** `.env` and `.env.*` in .gitignore

**Why that is wrong:** dotenvx encrypts the values so that the file can be committed. The secret part is `.env.keys`, which is ignored. After the fix, a new project never commits `.env.production`, and `dotenvx run` fails on the server. The finding is a false alarm too.

**It should:** Don't count values that start with `encrypted:` or names that start with `DOTENV_PUBLIC_KEY` as secrets.
