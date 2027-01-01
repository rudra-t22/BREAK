"""`doors` knows a change of the row that was found as the visitor's own, under any table name."""

from pathlib import Path

import pytest

from breaksec.doors import javascript
from breaksec.models import Repo

CODE = """
import { Hono } from "hono";
import { verify } from "hono/jwt";
import { cuttings as table } from "./schema";
const app = new Hono();
const signedIn = async (c, next) => {
  const claims = await verify(c.req.header("authorization"), process.env.JWT_SECRET);
  c.set("userId", claims.sub);
  await next();
};
app.post("/cuttings/:id/photo", signedIn, async (c) => {
  const mine = await db.query.cuttings.findFirst({
    where: and(eq(table.id, c.req.param("id")), eq(table.ownerId, c.get("userId"))),
  });
  if (!mine) return c.json({ error: "Not found" }, 404);
  await writeFile("uploads/x", await c.req.arrayBuffer());
  await db.update(table).set({ photo: "x" }).where(eq(table.id, mine.id));
  return c.json({});
});
"""


def personal(code):
    files = {"package.json": '{"dependencies": {"hono": "4.6.0"}}', "app.ts": code}
    [door] = javascript.check(Repo(Path(), files))
    return door.personal


def test_the_row_was_found_as_their_own():
    assert personal(CODE)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('  if (!mine) return c.json({ error: "Not found" }, 404);\n', ""),
        ("mine.id));", 'c.req.query("other")));'),
        (', eq(table.ownerId, c.get("userId"))', ""),
        ("  if (!mine) return", "  if (!mine) console.log"),
    ],
)
def test_the_twin_is_not(old, new):
    assert old in CODE
    assert not personal(CODE.replace(old, new))
