export async function POST(req: Request) {
  const supabase = await createClient();
  const { extras } = await req.json();
  let total = 0;
  extras.forEach((e) => { total += PRICES[e.id] * e.count; });
  return Response.json({ ok: true });
}
