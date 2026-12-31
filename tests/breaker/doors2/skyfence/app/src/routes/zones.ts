import { randomUUID } from "node:crypto";
import { Router } from "express";
import { towerOnly } from "../middleware/clearance";
import { zones } from "../repositories/store";
import { closureBody, zoneBody } from "../validate";

export const zonesRouter = Router();

zonesRouter.get("/", (_req, res) => {
  res.json([...zones.values()]);
});

zonesRouter.get("/:zoneId", (req, res) => {
  const zone = zones.get(req.params.zoneId);
  if (!zone) return res.status(404).json({ error: "no such zone" });
  res.json(zone);
});

zonesRouter.post("/", towerOnly, (req, res) => {
  const parsed = zoneBody.safeParse(req.body);
  if (!parsed.success) return res.status(422).json(parsed.error.flatten());
  const zone = { id: randomUUID(), closedUntil: null, ...parsed.data };
  zones.set(zone.id, zone);
  res.status(201).json(zone);
});

zonesRouter.put("/:zoneId/closure", towerOnly, (req, res) => {
  const zone = zones.get(req.params.zoneId);
  const parsed = closureBody.safeParse(req.body);
  if (!zone || !parsed.success) return res.status(404).json({ error: "cannot close" });
  zone.closedUntil = parsed.data.until;
  res.json(zone);
});
