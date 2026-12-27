export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  if (!Number.isInteger(quantity) || quantity < 1) return bad();
  const total = product.price * quantity;
  return Response.json({ ok: true });
}
