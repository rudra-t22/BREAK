import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const sent = await req.json();
  const plan = await db.plan.findUnique({ where: { id: sent.plan } });
  const { cents = 500 } = plan;
  await stripe.paymentIntents.create({ amount: cents, currency: "usd" });
  return Response.json({ ok: true });
}
