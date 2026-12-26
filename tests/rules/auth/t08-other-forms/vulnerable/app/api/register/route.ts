import { User } from "@/models/user";
import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const body = await request.json();
  return Response.json(await User.create(body));
}

export async function PATCH(request: Request) {
  const session = await auth();
  const body = await request.json();
  const updates: Record<string, unknown> = {};
  if (body.name) updates.name = body.name;
  if (body.role) updates.role = body.role;
  await prisma.user.update({ where: { id: session.user.id }, data: updates });
  return Response.json({ ok: true });
}
