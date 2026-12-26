import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const body = await req.json();
  const product = await prisma.product.findUniqueOrThrow({ where: { id: body.productId } });

  const intent = await stripe.paymentIntents.create({
    amount: product.priceCents - body.discountCents,
    currency: "usd",
    metadata: { productId: product.id },
  });
  return NextResponse.json({ clientSecret: intent.client_secret });
}
