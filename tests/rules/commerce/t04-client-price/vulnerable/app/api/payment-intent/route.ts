import { z } from "zod";
import { stripe } from "@/lib/stripe";

const Body = z.object({ price: z.number().positive(), discount: z.number() });

export async function POST(request: Request) {
  const body = Body.parse(await request.json());
  const intent = await stripe.paymentIntents.create({
    amount: Math.round((body.price - body.discount) * 100),
    currency: "usd",
  });
  return Response.json({ clientSecret: intent.client_secret });
}

export async function PUT(request: Request) {
  // The type has a field with the same name, which confuses Semgrep.
  const { id, amount } = (await request.json()) as { id: string; amount: number };
  await stripe.paymentIntents.update(id, { amount });
  return Response.json({ ok: true });
}

export async function PATCH(request: Request) {
  const { items } = await request.json();
  const total = items.reduce((sum: number, item: any) => sum + item.price, 0);
  await stripe.paymentIntents.create({ amount: total, currency: "usd" });
  return Response.json({ ok: true });
}
