import { Router } from "express";
import bcrypt from "bcryptjs";
import { z } from "zod";
import { db } from "../db.js";
import { signToken } from "../middleware/session.js";

export const authRoutes = Router();

const signupShape = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  displayName: z.string().min(1).max(60),
  role: z.string().optional(),
});

authRoutes.post("/signup", async (req, res) => {
  const parsed = signupShape.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Check your details" });
  const { password, ...profile } = parsed.data;
  const passwordHash = await bcrypt.hash(password, 12);
  try {
    const member = await db.member.create({ data: { ...profile, passwordHash } });
    res.status(201).json({ token: signToken(member.id) });
  } catch {
    res.status(409).json({ error: "That email is already registered" });
  }
});

authRoutes.post("/login", async (req, res) => {
  const { email, password } = req.body ?? {};
  const member = await db.member.findUnique({ where: { email: String(email) } });
  if (!member || !(await bcrypt.compare(String(password), member.passwordHash))) {
    return res.status(401).json({ error: "Wrong email or password" });
  }
  res.json({ token: signToken(member.id) });
});
