export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  if (!Number.isInteger(quantity) || quantity < 1) return bad();
  if (product.stock - quantity < 0) return bad();
  wallet.points -= quantity;
  return Response.json({ ok: true });
}
