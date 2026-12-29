import { auth } from "@clerk/nextjs/server";
import { and, eq } from "drizzle-orm";
import { notFound } from "next/navigation";
import { db, orders } from "@/db";

type Props = { params: Promise<{ id: string }> };

export default async function Thanks({ params }: Props) {
  const { userId } = await auth();
  if (!userId) notFound();
  const { id } = await params;
  const mine = and(eq(orders.id, id), eq(orders.memberId, userId));
  const [order] = await db.select().from(orders).where(mine);
  if (!order) notFound();

  if (order.state === "open") {
    await db.update(orders).set({ state: "paid" }).where(mine);
  }
  return (
    <main>
      <h1>Thank you!</h1>
      <p>{order.jars} jars are waiting for you at the coop.</p>
    </main>
  );
}
