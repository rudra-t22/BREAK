import bcrypt from "bcryptjs";
import { Router } from "express";
import { memberByEmail } from "../data/db";
import { drawer } from "../lib/tickets";

export const authRouter = Router();

authRouter.post("/login", async (req, res) => {
  const { email, password } = req.body ?? {};
  const member = typeof email === "string" ? memberByEmail(email) : undefined;
  const ok = member && (await bcrypt.compare(String(password), member.passwordHash));
  if (!member || !ok) return res.status(401).json({ error: "wrong email or password" });
  res.json({ ticket: drawer.issue(member.id) });
});
