import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function GET(request: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (session?.user?.id !== params.id) return new Response("Forbidden", { status: 403 });
  return Response.json(await prisma.user.findUnique({ where: { id: params.id } }));
}
