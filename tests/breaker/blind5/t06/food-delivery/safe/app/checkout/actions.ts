"use server";

import { redirect } from "next/navigation";
import { processPayment } from "@/lib/payments";
import { prisma } from "@/lib/prisma";
import { currentUser } from "@/lib/session";

export async function payForOrder(formData: FormData) {
  const user = await currentUser();
  if (!user) redirect("/login");

  const orderId = String(formData.get("orderId"));
  const order = await prisma.order.findFirst({ where: { id: orderId, userId: user.id, status: "PENDING" } });
  if (!order) redirect("/orders");

  const result = await processPayment(order.id, order.totalCents, String(formData.get("paymentMethodId")));

  if (result.success) {
    await prisma.order.update({
      where: { id: order.id },
      data: { status: "PAID", paymentReference: result.reference },
    });
  }

  redirect(`/orders/${order.id}`);
}
