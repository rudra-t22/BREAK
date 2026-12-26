import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

type Props = { searchParams: Promise<{ order_id?: string }> };

export default async function SuccessPage({ searchParams }: Props) {
  const session = await auth();
  const { order_id: orderId } = await searchParams;
  if (!session || !orderId) redirect("/");

  const order = await prisma.order.findFirst({ where: { id: orderId, userId: session.user.id } });
  if (!order) redirect("/orders");
  return <h1>{order.status === "PAID" ? "Thank you for your order!" : "We're confirming your payment..."}</h1>;
}
