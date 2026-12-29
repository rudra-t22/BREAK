# Blind cases, round 6 (part b): Express, Hono, Fastify and Python

Written from the project's rules for expected lines, the threat descriptions and the case format only. Nothing was run.
All keys are fake. Each folder has `vulnerable/`, `safe/` and `expected.txt`.

Numbers in brackets are vulnerable lines when a threat appears more than once.

| Case | Stack | Vulnerable | Why the safe version is safe |
|---|---|---|---|
| express/merch-shop | Express, Drizzle, Vite (Replit style) | t01 admin list open; t04 client price charged; t05 schema takes any integer | admin check; price from the database; bounded quantity |
| express/habit-coach | Express, Drizzle, Vite (Replit style) | t02 (2) habit by id; t03 key read in browser; t08 body spread into user; t10 goal in system prompt | owner compared; call made by the server; fields listed; text in user message |
| express/notes-pg | one-file Express, pg | t01; t02 update by id; t03 JWT secret; t09 reset code from Math.random; t11 name in HTML | admin check; owner in WHERE; env secret; crypto bytes; escaped |
| express/event-tickets | one-file Express, MongoDB | t05 credit purchase; t06 confirm trusts client; t07 check then write; t12 upload | bounded quantity; session checked with Stripe; unique index written first; type and size limits |
| express/course-market | Express, Prisma | t02 (2); t03 Stripe key; t04; t06 unsigned webhook | owner in query; env key; price from database; signature verified |
| express/club-hono | Hono, Prisma | t01 (2); t08; t09 4-digit code; t10 | admin middleware; fields listed; 8-digit secure code; fixed system prompt |
| express/lunch-fastify | Fastify, pg | t01; t02; t05 schema without minimum; t07; t12 | staff check; owner in WHERE; bounds; one conditional update; limits and type list |
| python/flask-journal | Flask, sqlite3 | t01; t02; t03; t09; t11 template injection | admin decorator; owner in WHERE; env key; secrets; value passed to template |
| python/fastapi-plants | FastAPI, SQLAlchemy | t02; t04; t05 model field; t06 | owner compared; price from database; Field bounds; signature verified |
| python/django-clinic | Django | t01; t02 (2); t03; t08 role from POST; t11 `safe` filter; t12 | staff only; owner filter; env key; fixed role; escaped; type and size check |
| python/streamlit-study | Streamlit | t03; t10; t11; t12 | env key; fixed system prompt; no raw HTML; type, size and new name |
| python/fastapi-team | FastAPI | t01 login only; t03; t08 role in schema; t09; t12 | admin dependency; env key; role set by server; secrets; type and size |
| python/flask-bakery | Flask, Flask-SQLAlchemy | t01; t04; t05; t06; t07 | login and admin check; price from database; bounds; Stripe asked; unique constraint |
| python/django-recipes | Django | t01; t02; t07; t10; t11 | staff decorator; owner filter; conditional update; fixed system prompt; escaped |

Harmless look-alikes that appear in both versions include public product and profile reads,
a bounded donation amount, fixed HTML passed to `mark_safe` or `unsafe_allow_html`,
`random` used for a colour, and role-gated reads by id.
