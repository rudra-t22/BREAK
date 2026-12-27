export async function POST(req: Request) {
  const supabase = await createClient();
  const { credits } = await req.json();
  if (!(credits > 0)) return bad();
  await db.user.update({ where: { id: u }, data: { credits: { decrement: credits } } });
  return Response.json({ ok: true });
}
