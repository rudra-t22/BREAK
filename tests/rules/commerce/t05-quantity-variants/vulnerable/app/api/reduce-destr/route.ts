export async function POST(req: Request) {
  const supabase = await createClient();
  const { items } = await req.json();
  const total = items.reduce((s, { id, quantity }) => s + PRICES[id] * quantity, 0);
  return Response.json({ ok: true });
}
