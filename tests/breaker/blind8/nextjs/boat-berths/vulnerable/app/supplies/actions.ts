"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const PRICES: Record<string, number> = { diesel_can: 3400, rope_10m: 1250, fender: 2900, ice_bag: 300 };

// goes on the harbour bill, settled when the boat leaves
export async function orderSupplies(formData: FormData) {
  const session = await auth();
  if (!session?.user?.id) throw new Error("Sign in first");

  const item = String(formData.get("item"));
  const quantity = parseInt(String(formData.get("quantity")), 10);
  if (!Object.hasOwn(PRICES, item) || isNaN(quantity)) throw new Error("Pick something from the list");

  const amountCents = PRICES[item] * quantity;
  await prisma.supplyOrder.create({ data: { userId: session.user.id, item, quantity, amountCents } });
  revalidatePath("/supplies");
}
