import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const body = await req.json();
  const [product, promo] = await Promise.all([
    prisma.product.findUniqueOrThrow({ where: { id: body.productId } }),
    prisma.promotion.findFirst({ where: { code: body.promoCode, active: true } }),
  ]);
  const price = promo ? Math.round(product.priceCents * (1 - promo.percentOff / 100)) : product.priceCents;

  const intent = await stripe.paymentIntents.create({ amount: price, currency: "usd" });
  return NextResponse.json({ clientSecret: intent.client_secret });
}
