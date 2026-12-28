# Using BREAK with AI coding tools

Both need the `breaksec` command to be installed.

## Claude Code

Copy the folder `integrations/skill/breaksec/` into your project as
`.claude/skills/breaksec/` (so the file is `.claude/skills/breaksec/SKILL.md`). To have it in
all your projects, use `~/.claude/skills/breaksec/` instead.
See https://code.claude.com/docs/en/skills

## Cursor

Make the file `.cursor/rules/breaksec.mdc` in your project (the ending must be `.mdc`). Copy
the text of `skill/breaksec/SKILL.md` into it, and replace the block between the `---` lines
at the top with:

```
---
description: Scan for security mistakes with BREAK before shipping, and after changes to login, payments, database, uploads or env files
alwaysApply: false
---
```

See https://cursor.com/docs/rules

## Without any setup

Run `breaksec prompt` and paste the text into Cursor, Claude Code or Lovable.
