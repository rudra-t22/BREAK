import { notFound, redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

type Props = { searchParams: Promise<{ team?: string; role?: string }> };

export default async function JoinTeamPage({ searchParams }: Props) {
  const session = await auth();
  if (!session) redirect("/login");

  const { team: joinSlug, role } = await searchParams;
  const team = await prisma.team.findUnique({ where: { publicSlug: joinSlug } });
  if (!team) notFound();

  await prisma.teamMember.create({
    data: { teamId: team.id, userId: session.user.id, role: role ?? "member" },
  });
  redirect(`/teams/${team.publicSlug}`);
}
