import { notFound, redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function ProjectPage({ params }: { params: Promise<{ projectId: string }> }) {
  const session = await auth();
  if (!session) redirect("/login");

  const { projectId } = await params;
  const project = await prisma.project.findFirst({
    where: { id: projectId, members: { some: { userId: session.user.id } } },
  });
  if (!project) notFound();
  return <h1>{project.name}</h1>;
}
