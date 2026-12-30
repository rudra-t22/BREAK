import { Router } from "express";
import { Ride } from "../models.js";
import { signedIn, wrap } from "../middleware.js";

const router = Router();
const avatarColor = () => `hsl(${Math.floor(Math.random() * 360)} 70% 60%)`;

router.get("/", wrap(async (_req, res) => {
  const rides = await Ride.find({ leavesAt: { $gt: new Date() } })
    .select("from to leavesAt seats")
    .sort("leavesAt")
    .limit(100)
    .lean();
  res.json(rides.map((ride) => ({ ...ride, color: avatarColor() })));
}));

router.post("/", signedIn, wrap(async (req, res) => {
  const { from, to, leavesAt, seats, pickupNote } = req.body;
  const ride = await Ride.create({ driver: req.member.id, from, to, leavesAt, seats, pickupNote });
  res.status(201).json(ride);
}));

router.post("/:id/join", signedIn, wrap(async (req, res) => {
  const ride = await Ride.findOneAndUpdate(
    { _id: req.params.id, riders: { $ne: req.member._id }, $expr: { $lt: [{ $size: "$riders" }, "$seats"] } },
    { $push: { riders: req.member._id } },
    { new: true }
  );
  if (!ride) return res.status(409).json({ error: "Ride is full or you already joined" });
  res.json({ pickupNote: ride.pickupNote });
}));

router.patch("/:id", signedIn, wrap(async (req, res) => {
  const { leavesAt, pickupNote } = req.body;
  const ride = await Ride.findById(req.params.id);
  if (!ride || !ride.driver.equals(req.member._id)) return res.status(404).json({ error: "No such ride" });
  ride.set({ leavesAt, pickupNote });
  await ride.save();
  res.json(ride);
}));

export default router;
