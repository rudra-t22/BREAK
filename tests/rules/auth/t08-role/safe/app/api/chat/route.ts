import { db } from "@/lib/db";

// The role of a chat message has nothing to do with rights.
export async function POST(request: Request) {
  const { role, content } = await request.json();
  await db.message.create({ data: { role, content } });
  return Response.json({ ok: true });
}
