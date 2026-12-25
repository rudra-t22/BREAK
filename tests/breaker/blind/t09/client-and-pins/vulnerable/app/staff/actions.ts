"use server";

import { revalidatePath } from "next/cache";
import { requireManager } from "@/lib/auth";
import { db } from "@/lib/db";

const AVATAR_COLORS = ["#f97316", "#22c55e", "#3b82f6", "#a855f7"];

export async function addStaffMember(formData: FormData) {
  await requireManager();
  const name = String(formData.get("name"));
  const pin = (Math.random() * 1000000).toFixed(0).padStart(6, "0");
  const color = AVATAR_COLORS[Math.floor(Math.random() * AVATAR_COLORS.length)];

  await db.staff.create({ data: { name, pin, color } });
  revalidatePath("/staff");
}
