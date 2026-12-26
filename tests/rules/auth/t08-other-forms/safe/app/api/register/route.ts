import { User } from "@/models/user";
import { Message } from "@/models/message";
import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const body = await request.json();
  await Message.create(body);
  return Response.json(await User.create({ name: body.name, role: "user" }));
}

export async function PATCH(request: Request) {
  const session = await auth();
  const body = await request.json();
  const updates: Record<string, unknown> = {};
  updates.name = body.name;
  updates.role = "user";
  await prisma.user.update({ where: { id: session.user.id }, data: updates });
  return Response.json({ ok: true });
}
