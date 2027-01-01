import { Router } from "express";
import { db } from "../db.js";
import { signedIn, staffOnly, type MemberRequest } from "../middleware/session.js";
import { newPassCode } from "../util/passCodes.js";

export const walletRoutes = Router();
walletRoutes.use(signedIn);

walletRoutes.get("/", async (req: MemberRequest, res) => {
  const me = await db.member.findUnique({ where: { id: req.memberId } });
  res.json({ credits: me?.credits ?? 0 });
});

walletRoutes.post("/passes", staffOnly, async (req, res) => {
  const credits = Number(req.body?.credits);
  if (!Number.isInteger(credits) || credits < 1 || credits > 50) {
    return res.status(400).json({ error: "1 to 50 credits" });
  }
  const pass = await db.passCode.create({ data: { code: newPassCode(), credits } });
  res.status(201).json(pass);
});

walletRoutes.post("/redeem", async (req: MemberRequest, res) => {
  const code = String(req.body?.code ?? "").trim().toUpperCase();
  const claimed = await db.passCode.updateMany({
    where: { code, redeemedBy: null },
    data: { redeemedBy: req.memberId, redeemedAt: new Date() },
  });
  if (claimed.count === 0) return res.status(404).json({ error: "Unknown or used code" });
  const pass = await db.passCode.findUniqueOrThrow({ where: { code } });
  await db.member.update({ where: { id: req.memberId }, data: { credits: { increment: pass.credits } } });
  res.json({ added: pass.credits });
});

walletRoutes.post("/gift", async (req: MemberRequest, res) => {
  const toEmail = String(req.body?.toEmail ?? "");
  const amount = Number(req.body?.amount);
  if (!toEmail || !Number.isInteger(amount) || amount < 1 || amount > 20) {
    return res.status(400).json({ error: "Invalid gift" });
  }
  const friend = await db.member.findUnique({ where: { email: toEmail } });
  if (!friend || friend.id === req.memberId) return res.status(404).json({ error: "No such member" });
  try {
    await db.$transaction(async (tx) => {
      const taken = await tx.member.updateMany({ where: { id: req.memberId, credits: { gte: amount } }, data: { credits: { decrement: amount } } });
      if (taken.count === 0) throw new Error("credits");
      await tx.member.update({ where: { id: friend.id }, data: { credits: { increment: amount } } });
    });
  } catch {
    return res.status(409).json({ error: "Not enough credits" });
  }
  res.json({ ok: true });
});
