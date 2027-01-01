"use server";
import { requireOwnerEmail } from "@/lib/owner";
export async function setMaintenance(enabled: boolean) {
  await requireOwnerEmail();
  await prisma.siteSettings.updateMany({ data: { maintenance: enabled } });
}
