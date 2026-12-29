import Stripe from "stripe";
import { prisma } from "../lib/db";
import { DELIVERY, percentFor } from "../lib/fees";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const { cartId, delivery } = await req.json();
  const cart = await prisma.cart.findUnique({ where: { id: cartId } });
  const order = await prisma.order.create({
    data: { cartId, total: cart.total + DELIVERY[delivery] },
  });
  return Response.json(order);
}

export async function PUT(req: Request) {
  const { planId, coupon } = await req.json();
  const percentOff = await percentFor(coupon);
  const plan = await prisma.plan.findUnique({ where: { id: planId } });
  const intent = await stripe.paymentIntents.create({
    currency: "usd",
    amount: Math.round((plan.cents * (100 - percentOff)) / 100),
  });
  return Response.json({ secret: intent.client_secret });
}
