export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  if (quantity < 1 || quantity > product.stock) return bad();
  await supabase.from("products").update({ stock: product.stock - quantity }).eq("id", id);
  return Response.json({ ok: true });
}
