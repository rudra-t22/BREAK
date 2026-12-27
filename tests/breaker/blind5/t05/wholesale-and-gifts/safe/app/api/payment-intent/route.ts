import Stripe from "stripe";
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { requireUser } from "@/lib/auth";
import { z } from "zod";

const Basket = z.array(z.object({ sku: z.string(), count: z.number().int().min(1) })).min(1);

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: NextRequest) {
  const user = await requireUser();
  const basket = Basket.parse((await req.json()).basket);
  const products = await prisma.product.findMany({ where: { id: { in: basket.map((b) => b.sku) } } });

  const amount = basket.reduce((acc, entry) => {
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
