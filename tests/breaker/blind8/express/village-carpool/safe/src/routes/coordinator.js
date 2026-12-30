import { Router } from "express";
import crypto from "node:crypto";
import { FuelCard, Member, Ride } from "../models.js";
import { coordinatorOnly, signedIn, wrap } from "../middleware.js";

const router = Router();
router.use(signedIn, coordinatorOnly);

router.get("/members", wrap(async (_req, res) => {
  res.json(await Member.find().select("name email role points").lean());
}));

router.post("/fuel-cards", wrap(async (req, res) => {
  const code = crypto.randomBytes(10).toString("hex");
  const card = await FuelCard.create({ code, points: Number(req.body.points) });
  res.status(201).json({ code: card.code, points: card.points });
}));

router.delete("/rides/:id", wrap(async (req, res) => {
  await Ride.findByIdAndDelete(req.params.id);
  res.status(204).end();
}));

export default router;
