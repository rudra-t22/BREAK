import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function UpgradeDonePage({ searchParams }: { searchParams: Promise<{ success?: string }> }) {
  const session = await auth();
  if (!session) redirect("/login");

  if ((await searchParams).success === "true") {
    await prisma.subscription.upsert({
      where: { userId: session.user.id },
      create: { userId: session.user.id, plan: "pro", status: "active" },
      update: { plan: "pro", status: "active" },
    });
  }
  redirect("/dashboard");
}
