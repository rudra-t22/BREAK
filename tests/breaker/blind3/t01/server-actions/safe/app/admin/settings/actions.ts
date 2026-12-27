"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { adminAction, requireOwnerEmail } from "@/lib/admin-action";
import { prisma } from "@/lib/prisma";

export async function updateSiteSettings(formData: FormData) {
  const session = await auth();
  if (!session || session.user.role !== "ADMIN") {
    throw new Error("Forbidden");
  }

  await prisma.siteSettings.updateMany({
    data: {
      siteName: String(formData.get("siteName")),
      supportEmail: String(formData.get("supportEmail")),
    },
  });
  revalidatePath("/", "layout");
}

export const removeInactiveUsers = adminAction(async () => {
  const cutoff = new Date(Date.now() - 365 * 24 * 60 * 60 * 1000);
  const { count } = await prisma.user.deleteMany({ where: { lastSeenAt: { lt: cutoff } } });
  return count;
});

export async function setMaintenanceMode(enabled: boolean) {
  await requireOwnerEmail();
  await prisma.siteSettings.updateMany({ data: { maintenance: enabled } });
  revalidatePath("/", "layout");
}
