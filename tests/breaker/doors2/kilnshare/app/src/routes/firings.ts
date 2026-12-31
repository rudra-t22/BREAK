import { Router } from "express";
import { credits, firings, kilns, nextId } from "../data/db";
import type { Member } from "../data/models";
import { keeper } from "../lib/doorkeeper";

export const firingRouter = Router();

const FIRING_PRICE = 3;

firingRouter.get("/", keeper.member(), (_req, res) => {
  const me = res.locals.member as Member;
  res.json([...firings.values()].filter((f) => f.ownerId === me.id));
});

firingRouter.post("/", keeper.member(), (req, res) => {
  const me = res.locals.member as Member;
  const { kilnId, cone, day } = req.body ?? {};
  const kiln = kilns.get(kilnId);
  if (!kiln || kiln.lockedOut) return res.status(409).json({ error: "kiln unavailable" });
  const balance = credits.get(me.id) ?? 0;
  if (balance < FIRING_PRICE) return res.status(402).json({ error: "top up first" });
  credits.set(me.id, balance - FIRING_PRICE);
  const firing = { id: nextId(), kilnId, ownerId: me.id, cone, day, state: "booked" as const };
  firings.set(firing.id, firing);
  res.status(201).json(firing);
});

firingRouter.delete("/:id", keeper.member(), (req, res) => {
  const me = res.locals.member as Member;
  const firing = firings.get(Number(req.params.id));
  if (!firing || (firing.ownerId !== me.id && me.rank !== "manager")) {
    return res.status(404).end();
  }
  firings.delete(firing.id);
  res.status(204).end();
});

firingRouter.post("/:id/start", keeper.atLeast("technician"), (req, res) => {
  const firing = firings.get(Number(req.params.id));
  if (!firing || firing.state !== "booked") return res.status(409).end();
  firing.state = "running";
  res.json(firing);
});
