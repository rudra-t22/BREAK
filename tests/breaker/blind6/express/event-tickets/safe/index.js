const fs = require("fs/promises");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const mongoose = require("mongoose");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);

const { User, Order, Promo, Redemption } = require("./models");

mongoose.connect(process.env.MONGO_URI);

const app = express();
app.use(express.json());
app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { sameSite: "lax" },
  })
);
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

const TICKET_PRICE_CENTS = 2500;

const ALLOWED = { "image/png": ".png", "image/jpeg": ".jpg" };
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => cb(null, Object.hasOwn(ALLOWED, file.mimetype)),
});

const loggedIn = (req, res, next) =>
  req.session.userId ? next() : res.status(401).json({ error: "Log in first" });

app.post("/register", async (req, res) => {
  const { email, password } = req.body;
  if (typeof email !== "string" || typeof password !== "string" || password.length < 8) {
    return res.status(400).json({ error: "Invalid input" });
  }
  const user = await User.create({ email, passwordHash: await bcrypt.hash(password, 10) });
  req.session.userId = user.id;
  res.status(201).json({ id: user.id });
});

app.post("/login", async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  if (!user || !(await bcrypt.compare(String(req.body.password), user.passwordHash))) {
    return res.status(401).json({ error: "Invalid login" });
  }
  req.session.userId = user.id;
  res.json({ id: user.id });
});

app.post("/avatar", loggedIn, upload.single("avatar"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No file" });
  const filename = crypto.randomUUID() + ALLOWED[req.file.mimetype];
  await fs.writeFile(path.join(__dirname, "uploads", filename), req.file.buffer);
  await User.findByIdAndUpdate(req.session.userId, { avatar: filename });
  res.json({ url: `/uploads/${filename}` });
});

app.post("/orders", loggedIn, async (req, res) => {
  const quantity = Number(req.body.quantity);
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 10) {
    return res.status(400).json({ error: "Quantity must be 1 to 10" });
  }
  const order = await Order.create({
    user: req.session.userId,
    quantity,
    totalCents: quantity * TICKET_PRICE_CENTS,
    status: "pending",
  });
  const checkout = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        price_data: {
          currency: "usd",
          product_data: { name: "Ticket" },
          unit_amount: TICKET_PRICE_CENTS,
        },
        quantity,
      },
    ],
    metadata: { orderId: order.id },
    success_url: `${process.env.BASE_URL}/success?order=${order.id}&session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${process.env.BASE_URL}/`,
  });
  res.json({ url: checkout.url });
});

app.post("/orders/:id/confirm", loggedIn, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, user: req.session.userId });
  if (!order) return res.status(404).json({ error: "Not found" });
  const checkout = await stripe.checkout.sessions.retrieve(String(req.body.sessionId));
  if (checkout.payment_status !== "paid" || checkout.metadata.orderId !== order.id) {
    return res.status(402).json({ error: "Payment not completed" });
  }
  await Order.updateOne({ _id: order._id }, { status: "paid" });
  res.json({ ok: true });
});

app.post("/orders/credit", loggedIn, async (req, res) => {
  const quantity = Number(req.body.quantity);
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 10) {
    return res.status(400).json({ error: "Quantity must be 1 to 10" });
  }
  const cost = quantity * TICKET_PRICE_CENTS;
  const charged = await User.updateOne(
    { _id: req.session.userId, creditCents: { $gte: cost } },
    { $inc: { creditCents: -cost } }
  );
  if (!charged.modifiedCount) return res.status(402).json({ error: "Not enough credit" });
  const order = await Order.create({ user: req.session.userId, quantity, totalCents: cost, status: "reserved" });
  res.json({ id: order.id });
});

app.post("/promo/redeem", loggedIn, async (req, res) => {
  const promo = await Promo.findOne({ code: String(req.body.code) });
  if (!promo) return res.status(404).json({ error: "Invalid code" });
  try {
    await Redemption.create({ promo: promo._id, user: req.session.userId });
  } catch (err) {
    if (err.code === 11000) return res.status(400).json({ error: "Already used" });
    throw err;
  }
  await User.updateOne({ _id: req.session.userId }, { $inc: { creditCents: promo.valueCents } });
  res.json({ ok: true, creditCents: promo.valueCents });
});

app.listen(3000);
