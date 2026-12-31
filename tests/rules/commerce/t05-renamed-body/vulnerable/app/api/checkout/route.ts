import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const sent = await req.json();
  const { cents = 500 } = sent;
  await stripe.paymentIntents.create({ amount: cents, currency: "usd" });
  return Response.json({ ok: true });
}
