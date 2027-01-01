import { auth } from "@/auth";
export async function GET() {
  const session = await auth();
  if (!session?.user) return Response.json({ admin: false });
  const all = await prisma.user.findMany({ select: { role: true, email: true } });
  return Response.json({ admin: all });
}
