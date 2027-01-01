import { Router } from "express";
import { db } from "../db.js";
import { signedIn, type MemberRequest } from "../middleware/session.js";

export const bookingRoutes = Router();
bookingRoutes.use(signedIn);

bookingRoutes.get("/mine", async (req: MemberRequest, res) => {
  const rows = await db.booking.findMany({
    where: { memberId: req.memberId },
    include: { gymClass: true },
  });
  res.json(rows);
});

bookingRoutes.post("/", async (req: MemberRequest, res) => {
  const classId = Number(req.body?.classId);
  if (!Number.isInteger(classId)) return res.status(400).json({ error: "Pick a class" });
  try {
    const booking = await db.$transaction(async (tx) => {
      const seat = await tx.gymClass.updateMany({
        where: { id: classId, seatsLeft: { gt: 0 } },
        data: { seatsLeft: { decrement: 1 } },
      });
      if (seat.count === 0) throw new Error("full");
      const paid = await tx.member.updateMany({
        where: { id: req.memberId, credits: { gt: 0 } },
        data: { credits: { decrement: 1 } },
      });
      if (paid.count === 0) throw new Error("credits");
      return tx.booking.create({ data: { classId, memberId: req.memberId! } });
    });
    res.status(201).json(booking);
  } catch {
    res.status(409).json({ error: "Class is full or you have no credits" });
  }
});

bookingRoutes.patch("/:bookingId/note", async (req: MemberRequest, res) => {
  const note = String(req.body?.note ?? "").slice(0, 200);
  const result = await db.booking.updateMany({
    where: { id: Number(req.params.bookingId), memberId: req.memberId },
    data: { note },
  });
  if (result.count === 0) return res.status(404).json({ error: "Not found" });
  res.json({ ok: true });
});

bookingRoutes.delete("/:bookingId", async (req: MemberRequest, res) => {
  const bookingId = Number(req.params.bookingId);
  const booking = await db.booking.findFirst({ where: { id: bookingId, memberId: req.memberId } });
  if (!booking) return res.status(404).json({ error: "Not found" });
  await db.$transaction([
    db.booking.delete({ where: { id: booking.id } }),
    db.gymClass.update({ where: { id: booking.classId }, data: { seatsLeft: { increment: 1 } } }),
    db.member.update({ where: { id: booking.memberId }, data: { credits: { increment: 1 } } }),
  ]);
  res.status(204).end();
});
