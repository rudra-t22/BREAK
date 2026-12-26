"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function recordBankTransfer(orderId: string) {
  const session = await auth();
  if (session?.user.role !== "ADMIN") throw new Error("Forbidden");

  await prisma.order.update({
    where: { id: orderId },
    data: { status: "PAID", paymentMethod: "bank_transfer", paidAt: new Date() },
  });
  revalidatePath("/admin/orders");
}
