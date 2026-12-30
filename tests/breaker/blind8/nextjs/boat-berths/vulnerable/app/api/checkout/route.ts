import Stripe from "stripe";
import { z } from "zod";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

const Body = z.object({
  berthId: z.string(),
  arrival: z.coerce.date(),
  nights: z.number().int().min(1).max(30),
  totalCents: z.number().int().positive(),
});

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user?.id) return Response.json({ error: "Sign in first" }, { status: 401 });

  const parsed = Body.safeParse(await req.json());
  if (!parsed.success) return Response.json({ error: "Check the form" }, { status: 400 });
  const { berthId, arrival, nights, totalCents } = parsed.data;

  const berth = await prisma.berth.findUnique({ where: { id: berthId } });
  if (!berth) return Response.json({ error: "Unknown berth" }, { status: 404 });

  const booking = await prisma.booking.create({
    data: { berthId, arrival, nights, userId: session.user.id },
  });

  const price = { currency: "eur", unit_amount: totalCents, product_data: { name: berth.name } };
  const checkout = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ quantity: 1, price_data: price }],
    metadata: { bookingId: booking.id },
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/bookings`,
    cancel_url: `${process.env.NEXT_PUBLIC_APP_URL}/`,
  });
  return Response.json({ url: checkout.url });
}
