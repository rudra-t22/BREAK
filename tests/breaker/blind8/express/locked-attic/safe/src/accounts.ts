import { Router } from "express";
import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { handle, prisma } from "./context";

export const accounts = Router();
const Login = z.object({ email: z.string().email(), password: z.string().min(10).max(200) });

function hash(password: string, salt = randomBytes(16).toString("hex")) {
  return `${salt}:${scryptSync(password, salt, 64).toString("hex")}`;
}

function matches(password: string, stored: string) {
  const [salt] = stored.split(":");
  return timingSafeEqual(Buffer.from(hash(password, salt)), Buffer.from(stored));
}

accounts.post("/", handle(async (req, res) => {
  const { email, password } = Login.parse(req.body);
  const me = await prisma.player.create({ data: { email, passHash: hash(password) } });
  req.session!.playerId = me.id;
  res.status(201).json({ id: me.id });
}));

accounts.post("/login", handle(async (req, res) => {
  const { email, password } = Login.parse(req.body);
  const me = await prisma.player.findUnique({ where: { email } });
  if (!me || !matches(password, me.passHash)) return res.status(401).json({ error: "Wrong email or password" });
  req.session!.playerId = me.id;
  res.json({ id: me.id });
}));
