import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

const SHIPPING_CENTS = { standard: 499, express: 1499 } as const;

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { shippingMethod } = await req.json();
  const cart = await prisma.cart.findUniqueOrThrow({
    where: { userId: session.user.id },
    include: { items: { include: { product: true } } },
  });
  const subtotal = cart.items.reduce((sum, item) => sum + item.product.priceCents * item.quantity, 0);
  const shipping = shippingMethod === "express" ? SHIPPING_CENTS.express : SHIPPING_CENTS.standard;

  await stripe.paymentIntents.update(cart.paymentIntentId, { amount: subtotal + shipping });
  return NextResponse.json({ ok: true });
}
