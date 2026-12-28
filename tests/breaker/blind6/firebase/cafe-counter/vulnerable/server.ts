import express, { NextFunction, Request, Response } from "express";
import nodemailer from "nodemailer";
import { initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { FieldValue, getFirestore } from "firebase-admin/firestore";

initializeApp();
const db = getFirestore();
const app = express();
app.use(express.json());
const mailer = nodemailer.createTransport(process.env.SMTP_URL);

async function requireUser(req: Request, res: Response, next: NextFunction) {
  try {
    const token = req.headers.authorization?.replace("Bearer ", "") ?? "";
    res.locals.uid = (await getAuth().verifyIdToken(token)).uid;
    next();
  } catch {
    res.status(401).json({ error: "Please sign in" });
  }
}

app.post("/api/auth/send-code", async (req, res) => {
  const email = String(req.body.email);
  const code = Math.floor(100000 + Math.random() * 900000).toString();
  await db.collection("loginCodes").doc(email).set({ code, tries: 0, expires: Date.now() + 600_000 });
  await mailer.sendMail({ to: email, from: "cafe@example.com", subject: "Sign-in code", text: code });
  res.json({ ok: true });
});

app.post("/api/auth/verify-code", async (req, res) => {
  const email = String(req.body.email);
  const ref = db.collection("loginCodes").doc(email);
  await ref.update({ tries: FieldValue.increment(1) }).catch(() => {});
  const entry = (await ref.get()).data();
  if (!entry || entry.tries > 5 || entry.expires < Date.now() || entry.code !== req.body.code) {
    return res.status(400).json({ error: "Wrong code" });
  }
  await ref.delete();
  const user = await getAuth().getUserByEmail(email);
  res.json({ token: await getAuth().createCustomToken(user.uid) });
});

app.get("/api/reservations/:id", requireUser, async (req, res) => {
  const snapshot = await db.collection("reservations").doc(req.params.id).get();
  if (!snapshot.exists) return res.status(404).end();
  res.json(snapshot.data());
});

app.post("/api/vouchers/redeem", requireUser, async (req, res) => {
  const ref = db.collection("vouchers").doc(String(req.body.code));
  const voucher = await ref.get();
  if (!voucher.exists || voucher.data()!.used) {
    return res.status(400).json({ error: "Voucher not valid" });
  }
  await ref.update({ used: true, usedBy: res.locals.uid });
  await db.collection("wallets").doc(res.locals.uid).set(
    { coffees: FieldValue.increment(voucher.data()!.coffees) },
    { merge: true },
  );
  res.json({ ok: true });
});

app.listen(3000, "0.0.0.0");
