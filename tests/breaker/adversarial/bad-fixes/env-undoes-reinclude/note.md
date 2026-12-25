# env-undoes-reinclude

**BREAK writes:** `.env` and `.env.*` at the end of the root .gitignore

**Why that is wrong:** The last matching line wins, so this cancels the owner's `!/.env.production`. If that file isn't in Git yet, `git add .` now leaves it out without a message, and the build has no site URL. If it is tracked, it stays tracked.

**It should:** Refuse the fix if an env file that a `!` line re-includes would become ignored, or add only the path of the reported file.
