import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

export default async function SuccessPage({
  searchParams,
}: {
  searchParams: Promise<{ session_id: string }>;
}) {
  const { session_id } = await searchParams;
  const session = await stripe.checkout.sessions.retrieve(session_id);
  if (session.payment_status !== "paid") return <h1>Not paid yet</h1>;
  await prisma.order.update({
    where: { id: session.metadata.orderId },
    data: { status: "paid" },
  });
  return <h1>Thank you!</h1>;
}
