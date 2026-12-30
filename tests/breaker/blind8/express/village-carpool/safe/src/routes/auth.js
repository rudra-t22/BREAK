import { Router } from "express";
import bcrypt from "bcrypt";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import nodemailer from "nodemailer";
import { config } from "../config.js";
import { Member } from "../models.js";
import { signedIn, wrap } from "../middleware.js";

const router = Router();
const mailer = nodemailer.createTransport(config.smtpUrl);
const tokenFor = (member) => jwt.sign({ sub: member.id }, config.jwtSecret, { expiresIn: "7d" });
const sha256 = (text) => crypto.createHash("sha256").update(text).digest("hex");

router.post("/register", wrap(async (req, res) => {
  const { name, email, password } = req.body;
  if (typeof password !== "string" || password.length < 10) {
    return res.status(400).json({ error: "Password needs 10 characters" });
  }
  const member = await Member.create({
    name: String(name),
    email: String(email),
    passwordHash: await bcrypt.hash(password, 12),
  });
  res.status(201).json({ token: tokenFor(member) });
}));

router.post("/login", wrap(async (req, res) => {
  const member = await Member.findOne({ email: String(req.body.email).toLowerCase() });
  const ok = member && (await bcrypt.compare(String(req.body.password), member.passwordHash));
  if (!ok) return res.status(401).json({ error: "Wrong email or password" });
  res.json({ token: tokenFor(member) });
}));

router.post("/forgot", wrap(async (req, res) => {
  const member = await Member.findOne({ email: String(req.body.email).toLowerCase() });
  if (member) {
    const code = crypto.randomBytes(24).toString("base64url");
    member.resetCode = sha256(code);
    member.resetExpires = new Date(Date.now() + 30 * 60 * 1000);
    await member.save();
    await mailer.sendMail({ to: member.email, subject: "Your carpool reset code", text: `Code: ${code}` });
  }
  res.json({ ok: true });
}));

router.post("/reset", wrap(async (req, res) => {
  const { email, code, password } = req.body;
  if (typeof password !== "string" || password.length < 10) {
    return res.status(400).json({ error: "Password needs 10 characters" });
  }
  const member = await Member.findOne({
    email: String(email).toLowerCase(),
    resetCode: sha256(String(code)),
    resetExpires: { $gt: new Date() },
  });
  if (!member) return res.status(400).json({ error: "That code does not work" });
  member.passwordHash = await bcrypt.hash(password, 12);
  member.resetCode = undefined;
  member.resetExpires = undefined;
  await member.save();
  res.json({ ok: true });
}));

router.get("/me", signedIn, (req, res) => {
  const { name, email, role, points } = req.member;
  res.json({ name, email, role, points });
});

export default router;
