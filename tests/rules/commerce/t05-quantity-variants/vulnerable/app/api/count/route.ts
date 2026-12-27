export async function POST(req: Request) {
  const supabase = await createClient();
  const { count } = await req.json();
  const total = count * UNIT_PRICE;
  return Response.json({ ok: true });
}
