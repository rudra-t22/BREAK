import Stripe from "stripe";
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { requireUser } from "@/lib/auth";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: NextRequest) {
  const user = await requireUser();
  const { basket } = await req.json();
  const products = await prisma.product.findMany({ where: { id: { in: basket.map((b: any) => b.sku) } } });

  const amount = basket.reduce((acc: number, entry: any) => {
    const product = products.find((p) => p.id === entry.sku)!;
    return acc + product.priceCents * entry.count;
  }, 0);

  const paymentIntent = await stripe.paymentIntents.create({
    amount,
    currency: "eur",
    metadata: { userId: user.id },
  });
  return NextResponse.json({ clientSecret: paymentIntent.client_secret });
}
