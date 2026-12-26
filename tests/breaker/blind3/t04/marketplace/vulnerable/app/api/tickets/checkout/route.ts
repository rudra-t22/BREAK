import { NextResponse } from "next/server";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const { eventId, ticketPrice, email } = await request.json();

  const { data: event } = await supabaseAdmin.from("events").select("title, price").eq("id", eventId).single();
  if (!event) return NextResponse.json({ error: "Event not found" }, { status: 404 });

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    customer_email: email,
    line_items: [
      {
        quantity: 1,
        price_data: {
          currency: "gbp",
          product_data: { name: event.title },
          unit_amount: ticketPrice ?? event.price,
        },
      },
    ],
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/tickets`,
  });
  return NextResponse.json({ url: session.url });
}
