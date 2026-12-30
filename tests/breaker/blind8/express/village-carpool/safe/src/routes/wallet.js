import { Router } from "express";
import { FuelCard, Member } from "../models.js";
import { signedIn, wrap } from "../middleware.js";

const router = Router();
router.use(signedIn);

router.get("/", (req, res) => res.json({ points: req.member.points }));

router.post("/fuel-card", wrap(async (req, res) => {
  const card = await FuelCard.findOneAndUpdate(
    { code: String(req.body.code).trim(), usedBy: null },
    { $set: { usedBy: req.member._id } }
  );
  if (!card) return res.status(400).json({ error: "This card is not valid" });

  await Member.updateOne({ _id: req.member._id }, { $inc: { points: card.points } });
  res.json({ added: card.points });
}));

export default router;
