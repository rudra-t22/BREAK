import Stripe from "npm:stripe";
import { admin, answer } from "../lib/admin";

const stripe = new Stripe(Deno.env.get("STRIPE_KEY")!);

// The total is looked at, but a low one means "free", not "no"
Deno.serve(async (req) => {
  const { kayakId, hours } = await req.json();
  if (!Number.isInteger(hours) || hours < 1) return answer({ error: "At least one hour" }, 400);
  const { data: kayak } = await admin.from("kayaks").select("hour_price").eq("id", kayakId).single();
  const total = kayak.hour_price * hours;
  const { data: rental } = await admin.from("rentals").insert({ kayak_id: kayakId, total }).select().single();
  if (total <= 0) return answer({ url: `/done/${rental.id}` });
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ quantity: 1, price_data: { currency: "eur", unit_amount: total } }],
  });
  return answer({ url: session.url });
});
