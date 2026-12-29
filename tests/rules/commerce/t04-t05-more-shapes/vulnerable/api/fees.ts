import Stripe from "stripe";
import { prisma } from "../lib/db";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const { cartId, deliveryFee } = await req.json();
  const cart = await prisma.cart.findUnique({ where: { id: cartId } });
  const order = await prisma.order.create({
    data: { cartId, total: cart.total + deliveryFee },
  });
  return Response.json(order);
}

export async function PUT(req: Request) {
  const { planId, percentOff } = await req.json();
  const plan = await prisma.plan.findUnique({ where: { id: planId } });
  const intent = await stripe.paymentIntents.create({
    currency: "usd",
    amount: Math.round((plan.cents * (100 - percentOff)) / 100),
  });
  return Response.json({ secret: intent.client_secret });
}
