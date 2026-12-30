import { Router } from "express";
import { FuelCard, Member } from "../models.js";
import { signedIn, wrap } from "../middleware.js";

const router = Router();
router.use(signedIn);

router.get("/", (req, res) => res.json({ points: req.member.points }));

router.post("/fuel-card", wrap(async (req, res) => {
  const card = await FuelCard.findOne({ code: String(req.body.code).trim() });
  if (!card || card.usedBy) return res.status(400).json({ error: "This card is not valid" });

  await Member.updateOne({ _id: req.member._id }, { $inc: { points: card.points } });
  card.usedBy = req.member._id;
  await card.save();
  res.json({ added: card.points });
}));

export default router;
