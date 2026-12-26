import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

type Line = { productId: string; quantity: number };

export async function POST(req: Request) {
  const { lines } = (await req.json()) as { lines: Line[] };
  const products = await prisma.product.findMany({ where: { id: { in: lines.map((l) => l.productId) } } });

  let amount = 0;
  for (const line of lines) {
    const product = products.find((p) => p.id === line.productId);
    if (!product) return NextResponse.json({ error: "Unknown product" }, { status: 400 });
    amount += product.priceCents * line.quantity;
  }

  const intent = await stripe.paymentIntents.create({ amount, currency: "usd" });
  return NextResponse.json({ clientSecret: intent.client_secret });
}
