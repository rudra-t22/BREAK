export async function POST(req: Request) {
  const { id, isAdmin } = await req.json();
  const user = await db.user.findUnique({ where: { id } });
  if (!user) return Response.json({ error: "no user" }, { status: 404 });
  if (user.role === "admin") return Response.json({ error: "already admin" }, { status: 400 });
  await db.user.update({ where: { id }, data: { isAdmin } });
  return Response.json({ ok: true });
}
