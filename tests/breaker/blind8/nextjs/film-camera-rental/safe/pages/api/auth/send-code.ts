import { randomInt } from "crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import nodemailer from "nodemailer";
import { prisma } from "../../../lib/server";

const mailer = nodemailer.createTransport(process.env.SMTP_URL);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const email = String(req.body.email).trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+$/.test(email)) return res.status(400).json({ error: "Check your email address" });

  const last = await prisma.loginCode.findUnique({ where: { email } });
  if (last && Date.now() - last.createdAt.getTime() < 60_000) {
    return res.status(429).json({ error: "Wait a minute before asking again" });
  }

  const code = randomInt(0, 100_000_000).toString().padStart(8, "0");
  const fresh = { code, attempts: 0, createdAt: new Date() };
  await prisma.loginCode.upsert({ where: { email }, create: { email, ...fresh }, update: fresh });
  await mailer.sendMail({
    from: "counter@camera-rental.example",
    to: email,
    subject: "Your login code",
    text: `Type ${code} to log in. The code works for 10 minutes.`,
  });
  res.json({ sent: true });
}
