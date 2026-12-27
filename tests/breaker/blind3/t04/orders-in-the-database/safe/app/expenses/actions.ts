"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const expenseSchema = z.object({
  description: z.string().min(1).max(200),
  amount: z.coerce.number().positive(),
  category: z.enum(["travel", "food", "software", "other"]),
});

export async function addExpense(formData: FormData) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");

  const { description, amount, category } = expenseSchema.parse(Object.fromEntries(formData));
  await prisma.expense.create({ data: { description, amount, category, userId: session.user.id } });
  revalidatePath("/expenses");
}
