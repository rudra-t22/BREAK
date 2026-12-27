export async function POST(req: Request) {
  const supabase = await createClient();
  const { cart } = await req.json();
  let total = 0;
  for (const entry of cart) {
    if (!Number.isInteger(entry.qty) || entry.qty < 1) return bad();
    total += product.price * entry.qty;
  }
  return Response.json({ ok: true });
}
