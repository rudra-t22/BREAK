import { Router } from "express";
import { members } from "../data/db";
import type { Rank } from "../data/models";
import { keeper } from "../lib/doorkeeper";

export const memberRouter = Router();

memberRouter.use(keeper.atLeast("manager"));

memberRouter.get("/", (_req, res) => {
  res.json([...members.values()].map(({ passwordHash, ...rest }) => rest));
});

memberRouter.patch("/:id/rank", (req, res) => {
  const target = members.get(Number(req.params.id));
  const rank = req.body?.rank as Rank;
  if (!target || !["potter", "technician", "manager"].includes(rank)) {
    return res.status(422).end();
  }
  target.rank = rank;
  res.json({ id: target.id, rank: target.rank });
});
