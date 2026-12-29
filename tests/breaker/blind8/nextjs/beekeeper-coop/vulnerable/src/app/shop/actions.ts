"use server";

import { auth } from "@clerk/nextjs/server";
import { eq } from "drizzle-orm";
import { redirect } from "next/navigation";
import { db, harvests, orders } from "@/db";
import { SITE, stripe } from "@/lib/stripe";

export async function buyJars(form: FormData) {
  const { userId, redirectToSignIn } = await auth();
  if (!userId) return redirectToSignIn();

  const jars = Number(form.get("jars"));
  if (!Number.isInteger(jars) || jars < 1 || jars > 24) throw new Error("1 to 24 jars");

  const [harvest] = await db.select().from(harvests).where(eq(harvests.id, Number(form.get("harvestId"))));
  if (!harvest) throw new Error("This honey is gone");
  const [order] = await db.insert(orders).values({ memberId: userId, harvestId: harvest.id, jars }).returning();

  const product_data = { name: `${harvest.flower} honey` };
  const line = { quantity: jars, price_data: { currency: "eur", unit_amount: Number(form.get("jarCents")), product_data } };
  const checkout = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [line],
    client_reference_id: order.id,
    success_url: `${SITE}/orders/${order.id}/thanks?cs={CHECKOUT_SESSION_ID}`,
    cancel_url: `${SITE}/shop`,
  });
  redirect(checkout.url!);
}
