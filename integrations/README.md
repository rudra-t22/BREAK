# Using BREAK with AI coding tools

All of these need the `breaksec` command: see [Install](../README.md#install).

## Claude Code

Copy the folder `integrations/skill/breaksec/` of this repo into your project as
`.claude/skills/breaksec/` (so the file is `.claude/skills/breaksec/SKILL.md`). To have it in
all your projects, use `~/.claude/skills/breaksec/` instead.
See https://code.claude.com/docs/en/skills

## Cursor

Make the file `.cursor/rules/breaksec.mdc` in your project (the ending must be `.mdc`). Copy
the text of `integrations/skill/breaksec/SKILL.md` into it, and replace the block between the `---` lines
at the top with:

```
---
description: Scan for security mistakes with BREAK before shipping, and after changes to login, payments, database, uploads or env files
alwaysApply: false
---
```

See https://cursor.com/docs/rules

## Without any setup

Run `breaksec prompt` and paste the text into Cursor, Claude Code or Lovable. It holds the three most
urgent kinds of problems. Add `--all` for every problem.
