import { NextResponse } from "next/server";
import { z } from "zod";
import { stripe } from "@/lib/stripe";

const donation = z.object({ amount: z.number().int().min(100).max(1_000_000), message: z.string().max(280).optional() });

export async function POST(req: Request) {
  const parsed = donation.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json({ error: "Choose an amount from $1" }, { status: 400 });

  const intent = await stripe.paymentIntents.create({
    amount: parsed.data.amount,
    currency: "usd",
    description: "Donation to the animal shelter",
    metadata: { message: parsed.data.message ?? "" },
  });
  return NextResponse.json({ clientSecret: intent.client_secret });
}
