import { db } from "~/lib/db";
import { getMember } from "~/lib/auth";

export async function GET() {
  const member = await getMember();
  return member ? Response.json(member) : Response.json({ error: "Log in first" }, { status: 401 });
}

export async function PATCH(request) {
  const member = await getMember();
  if (!member) return Response.json({ error: "Log in first" }, { status: 401 });

  const next = { ...member, ...(await request.json()) };
  await db.execute({
    sql: "UPDATE members SET nickname = ?, region = ?, role = ? WHERE id = ?",
    args: [next.nickname, next.region, next.role, member.id],
  });
  return Response.json({ ok: true });
}
