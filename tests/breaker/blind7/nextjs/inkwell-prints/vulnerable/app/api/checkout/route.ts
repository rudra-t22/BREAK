import { NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import Stripe from "stripe";
import { auth } from "@/auth";
import { db } from "@/db";
import { cartItems, orders, posters } from "@/db/schema";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { shippingCents } = await req.json();
  const rows = await db
    .select({ price: posters.priceCents, copies: cartItems.copies })
    .from(cartItems)
    .innerJoin(posters, eq(posters.id, cartItems.posterId))
    .where(eq(cartItems.userId, session.userId));
  if (rows.length === 0) return NextResponse.json({ error: "Your cart is empty" }, { status: 400 });

  const subtotal = rows.reduce((sum, r) => sum + r.price * r.copies, 0);

  const [order] = await db.insert(orders).values({ userId: session.userId, totalCents: subtotal + shippingCents }).returning();

  const checkout = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        quantity: 1,
        price_data: { currency: "usd", unit_amount: order.totalCents, product_data: { name: `Order #${order.id}` } },
      },
    ],
    metadata: { orderId: String(order.id) },
    success_url: `${process.env.APP_URL}/?thanks=1`,
    cancel_url: `${process.env.APP_URL}/`,
  });

  await db.delete(cartItems).where(eq(cartItems.userId, session.userId));
  return NextResponse.json({ url: checkout.url });
}
