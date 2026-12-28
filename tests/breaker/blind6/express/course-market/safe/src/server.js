import express from "express";
import Stripe from "stripe";
import { PrismaClient } from "@prisma/client";
import { requireUser } from "./auth.js";

const prisma = new PrismaClient();
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const app = express();

app.post("/webhook", express.raw({ type: "application/json" }), async (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(
      req.body,
      req.headers["stripe-signature"],
      process.env.STRIPE_WEBHOOK_SECRET,
    );
  } catch (err) {
    return res.status(400).send("Bad signature");
  }
  if (event.type === "checkout.session.completed") {
    await prisma.purchase.update({
      where: { id: Number(event.data.object.metadata.purchaseId) },
      data: { paid: true },
    });
  }
  res.json({ received: true });
});

app.use(express.json());

app.get("/courses", async (req, res) => {
  res.json(await prisma.course.findMany());
});

app.post("/buy", requireUser, async (req, res) => {
  const course = await prisma.course.findUnique({ where: { id: Number(req.body.courseId) } });
  if (!course) return res.status(404).json({ error: "No such course" });
  const purchase = await prisma.purchase.create({ data: { userId: req.userId, courseId: course.id } });
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        price_data: {
          currency: "usd",
          product_data: { name: course.title },
          unit_amount: course.priceCents,
        },
        quantity: 1,
      },
    ],
    metadata: { purchaseId: String(purchase.id) },
    success_url: `${process.env.APP_URL}/thanks`,
    cancel_url: `${process.env.APP_URL}/courses`,
  });
  res.json({ url: session.url });
});

app.get("/purchases/:id", requireUser, async (req, res) => {
  const purchase = await prisma.purchase.findFirst({
    where: { id: Number(req.params.id), userId: req.userId },
  });
  if (!purchase) return res.status(404).json({ error: "Not found" });
  res.json(purchase);
});

app.delete("/reviews/:id", requireUser, async (req, res) => {
  await prisma.review.deleteMany({ where: { id: Number(req.params.id), userId: req.userId } });
  res.status(204).end();
});

app.listen(4000);
