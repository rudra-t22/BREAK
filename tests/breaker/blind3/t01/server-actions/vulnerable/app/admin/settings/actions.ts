"use server";

import { revalidatePath } from "next/cache";
import { Resend } from "resend";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const resend = new Resend(process.env.RESEND_API_KEY);

export async function updateSiteSettings(formData: FormData) {
  await prisma.siteSettings.updateMany({
    data: {
      siteName: String(formData.get("siteName")),
      supportEmail: String(formData.get("supportEmail")),
    },
  });
  revalidatePath("/", "layout");
}

export async function sendAnnouncement(formData: FormData) {
  const session = await auth();
  if (!session) throw new Error("Not signed in");

  const users = await prisma.user.findMany({ select: { email: true } });
  await resend.batch.send(
    users.map((user) => ({
      from: "Acme <news@acme.test>",
      to: user.email,
      subject: String(formData.get("subject")),
      text: String(formData.get("message")),
    })),
  );
}

export const removeInactiveUsers = async () => {
  const cutoff = new Date(Date.now() - 365 * 24 * 60 * 60 * 1000);
  const { count } = await prisma.user.deleteMany({ where: { lastSeenAt: { lt: cutoff } } });
  revalidatePath("/admin/users");
  return count;
};
