import { prisma } from "@/lib/prisma";

// The visitor sends both ids, so comparing them proves nothing.
export async function POST(request: Request, { params }: { params: { id: string } }) {
  const { userId } = await request.json();
  if (userId !== params.id) return new Response("Forbidden", { status: 403 });
  return Response.json(await prisma.user.findUnique({ where: { id: params.id } }));
}
