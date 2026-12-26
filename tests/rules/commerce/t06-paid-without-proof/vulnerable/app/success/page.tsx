import { prisma } from "@/lib/prisma";

export default async function SuccessPage({
  searchParams,
}: {
  searchParams: Promise<{ order: string }>;
}) {
  const { order } = await searchParams;
  await prisma.order.update({
    where: { id: order },
    data: { status: "paid", paidAt: new Date() },
  });
  return <h1>Thank you!</h1>;
}
