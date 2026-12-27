export async function POST(req: Request) {
  const supabase = await createClient();
  const { productId, quantity } = await req.json();
  await supabase.from("products").update({ stock: product.stock - quantity }).eq("id", productId);
  return Response.json({ ok: true });
}
