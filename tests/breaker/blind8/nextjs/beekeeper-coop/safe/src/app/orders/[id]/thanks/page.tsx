import { auth } from "@clerk/nextjs/server";
import { and, eq } from "drizzle-orm";
import { notFound } from "next/navigation";
import { db, orders } from "@/db";
import { stripe } from "@/lib/stripe";

type Props = { params: Promise<{ id: string }>; searchParams: Promise<{ cs?: string }> };

export default async function Thanks({ params, searchParams }: Props) {
  const { userId } = await auth();
  if (!userId) notFound();
  const { id } = await params;
  const mine = and(eq(orders.id, id), eq(orders.memberId, userId));
  const [order] = await db.select().from(orders).where(mine);
  if (!order) notFound();

  if (order.state === "open") {
    const { cs } = await searchParams;
    if (!cs) notFound();
    const checkout = await stripe.checkout.sessions.retrieve(cs);
    if (checkout.client_reference_id !== order.id || checkout.payment_status !== "paid") {
      return <p>We are still waiting for your payment. Refresh this page in a minute.</p>;
    }
    await db.update(orders).set({ state: "paid" }).where(mine);
  }
  return (
    <main>
      <h1>Thank you!</h1>
      <p>{order.jars} jars are waiting for you at the coop.</p>
    </main>
  );
}
