import Link from "next/link";
import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

type Props = { searchParams: Promise<{ order_id?: string }> };

export default async function SuccessPage({ searchParams }: Props) {
  const session = await auth();
  const { order_id: orderId } = await searchParams;
  if (!session || !orderId) redirect("/");

  await prisma.order.update({
    where: { id: orderId, userId: session.user.id },
    data: { status: "PAID", paidAt: new Date() },
  });

  return (
    <main className="text-center">
      <h1>Thank you for your order!</h1>
      <Link href="/orders">View your orders</Link>
    </main>
  );
}
