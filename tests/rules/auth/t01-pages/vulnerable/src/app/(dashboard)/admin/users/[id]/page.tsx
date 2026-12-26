import { notFound } from "next/navigation";
import { prisma } from "@/lib/prisma";

// The missing user is no check of the visitor.
export default async function UserPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await prisma.user.findUnique({ where: { id }, select: { role: true, email: true } });
  if (!user) notFound();
  return <p>{user.email}</p>;
}
