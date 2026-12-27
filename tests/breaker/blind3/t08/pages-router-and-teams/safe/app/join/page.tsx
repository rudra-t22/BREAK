import { notFound, redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function JoinTeamPage({ searchParams }: { searchParams: Promise<{ team?: string }> }) {
  const session = await auth();
  if (!session) redirect("/login");

  const team = await prisma.team.findUnique({ where: { publicSlug: (await searchParams).team } });
  if (!team) notFound();

  await prisma.teamMember.create({
    data: { teamId: team.id, userId: session.user.id, role: "member" },
  });
  redirect(`/teams/${team.publicSlug}`);
}
