import { notFound } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function loadMyInvoice(id: string) {
  const session = await auth();
  const invoice = await prisma.invoice.findUnique({ where: { id }, include: { lines: true } });
  if (!invoice || invoice.userId !== session?.user.id) notFound();
  return invoice;
}
