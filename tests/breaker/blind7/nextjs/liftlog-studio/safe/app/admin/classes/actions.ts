"use server";

import { revalidatePath } from "next/cache";
import { db } from "@/lib/db";
import { currentMember } from "@/lib/current-user";

export async function saveClass(formData: FormData) {
  const me = await currentMember();
  if (me.role !== "ADMIN") throw new Error("Admins only");

  const creditCost = Number(formData.get("creditCost"));
  const spotsLeft = Number(formData.get("spotsLeft"));
  if (!(creditCost > 0) || !(spotsLeft > 0)) throw new Error("Cost and spots must be above zero");

  await db.gymClass.create({
    data: {
      title: String(formData.get("title")),
      startsAt: new Date(String(formData.get("startsAt"))),
      creditCost,
      spotsLeft,
    },
  });
  revalidatePath("/admin/classes");
}
