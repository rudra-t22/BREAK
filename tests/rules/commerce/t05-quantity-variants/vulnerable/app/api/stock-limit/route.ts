export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  if (quantity > product.stock) return bad();
  if (product.stock <= 0) return bad();
  const total = product.price * quantity;
  return Response.json({ ok: true });
}
