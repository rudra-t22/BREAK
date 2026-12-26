import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

type Props = { searchParams: Promise<{ session_id?: string }> };

export default async function CompletePage({ searchParams }: Props) {
  const user = (await auth())?.user;
  const { session_id } = await searchParams;
  if (!user || !session_id) redirect("/");

  const checkout = await stripe.checkout.sessions.retrieve(session_id);
  const orderId = checkout.metadata?.orderId;
  if (!orderId) redirect("/orders");
  if (checkout.payment_status !== "paid") redirect("/checkout?error=unpaid");

  await prisma.order.updateMany({
    where: { id: orderId, userId: user.id },
    data: { status: "PAID" },
  });
  return <h1>Payment received</h1>;
}
