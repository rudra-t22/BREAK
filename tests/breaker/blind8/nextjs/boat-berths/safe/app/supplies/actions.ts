"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const PRICES: Record<string, number> = { diesel_can: 3400, rope_10m: 1250, fender: 2900, ice_bag: 300 };

const Order = z.object({
  item: z.enum(["diesel_can", "rope_10m", "fender", "ice_bag"]),
  quantity: z.coerce.number().int().min(1).max(20),
});

// goes on the harbour bill, settled when the boat leaves
export async function orderSupplies(formData: FormData) {
  const session = await auth();
  if (!session?.user?.id) throw new Error("Sign in first");
  const { item, quantity } = Order.parse(Object.fromEntries(formData));

  const amountCents = PRICES[item] * quantity;
  await prisma.supplyOrder.create({ data: { userId: session.user.id, item, quantity, amountCents } });
  revalidatePath("/supplies");
}
