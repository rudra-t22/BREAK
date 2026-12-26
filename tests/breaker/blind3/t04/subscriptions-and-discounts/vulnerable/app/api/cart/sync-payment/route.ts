import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { subtotal, shipping } = await req.json();
  const cart = await prisma.cart.findUniqueOrThrow({ where: { userId: session.user.id } });
  await stripe.paymentIntents.update(cart.paymentIntentId, {
    amount: Math.round((subtotal + shipping) * 100),
  });
  return NextResponse.json({ ok: true });
}
