import { Router } from "express";
import { z } from "zod";
import { db } from "../db.js";
import { signedIn, staffOnly } from "../middleware/session.js";

export const classRoutes = Router();

const classShape = z.object({
  title: z.string().min(1).max(80),
  coach: z.string().min(1).max(60),
  startsAt: z.coerce.date(),
  capacity: z.number().int().min(1).max(60),
});

classRoutes.get("/", async (_req, res) => {
  const upcoming = await db.gymClass.findMany({
    where: { startsAt: { gt: new Date() } },
    orderBy: { startsAt: "asc" },
  });
  res.json(upcoming);
});

classRoutes.get("/:classId", async (req, res) => {
  const found = await db.gymClass.findUnique({ where: { id: Number(req.params.classId) } });
  if (!found) return res.status(404).json({ error: "No such class" });
  res.json(found);
});

classRoutes.post("/", signedIn, staffOnly, async (req, res) => {
  const parsed = classShape.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid class" });
  const created = await db.gymClass.create({
    data: { ...parsed.data, seatsLeft: parsed.data.capacity },
  });
  res.status(201).json(created);
});

classRoutes.delete("/:classId", signedIn, staffOnly, async (req, res) => {
  await db.gymClass.delete({ where: { id: Number(req.params.classId) } });
  res.status(204).end();
});
