"use server";

import { redirect } from "next/navigation";
import { z } from "zod";
import { stripe } from "@/lib/stripe";

export async function buyCourse(formData: FormData) {
  const title = formData.get("title") as string;
  const price = Number(formData.get("price"));

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        quantity: 1,
        price_data: { currency: "eur", product_data: { name: title }, unit_amount: price },
      },
    ],
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/courses/thanks`,
  });
  redirect(session.url!);
}

const bundleSchema = z.object({ courseIds: z.array(z.string()).min(1), totalCents: z.number().int().positive() });

export async function buyBundle(input: unknown) {
  const { courseIds, totalCents } = bundleSchema.parse(input);
  const intent = await stripe.paymentIntents.create({
    amount: totalCents,
    currency: "eur",
    metadata: { courseIds: courseIds.join(",") },
  });
  return intent.client_secret;
}
