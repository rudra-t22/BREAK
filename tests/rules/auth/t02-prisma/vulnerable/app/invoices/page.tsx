import { prisma } from "@/lib/prisma";

export default async function Invoices({
  searchParams,
}: {
  searchParams: Promise<{ userId: string }>;
}) {
  const invoices = await prisma.invoice.findMany({
    where: { userId: (await searchParams).userId },
  });
  return <p>{invoices.length} invoices</p>;
}
