export async function POST(req: Request) {
  const supabase = await createClient();
  const { page, count } = await req.json();
  const rows = await db.order.findMany({ take: count, skip: page * count });
  return Response.json({ ok: true });
}
