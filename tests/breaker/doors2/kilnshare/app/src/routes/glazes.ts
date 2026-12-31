import { Router } from "express";
import { glazes, nextId } from "../data/db";
import type { Member } from "../data/models";
import { keeper } from "../lib/doorkeeper";

export const glazeRouter = Router();

glazeRouter.get("/", keeper.peek(), (_req, res) => {
  const me = res.locals.member as Member | undefined;
  const visible = [...glazes.values()].filter((g) => g.shared || g.authorId === me?.id);
  res.json(visible);
});

glazeRouter.post("/", keeper.member(), (req, res) => {
  const me = res.locals.member as Member;
  const { name, recipe, shared } = req.body ?? {};
  if (!name || typeof recipe !== "object") return res.status(422).end();
  const total = Object.values(recipe as Record<string, number>).reduce((a, b) => a + b, 0);
  if (Math.round(total) !== 100) return res.status(422).json({ error: "recipe must total 100" });
  const glaze = { id: nextId(), name, recipe, shared: Boolean(shared), authorId: me.id };
  glazes.set(glaze.id, glaze);
  res.status(201).json(glaze);
});
