import { auth } from "@/auth";
export async function GET() {
  const session = await auth();
  if (!session?.user) return Response.json({ admin: false });
  const me = await prisma.user.findUnique({ where: { id: session.user.id }, select: { role: true } });
  return Response.json({ admin: me?.role === "ADMIN" });
}
