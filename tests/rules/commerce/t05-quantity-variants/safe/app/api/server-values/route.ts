export async function POST(req: Request) {
  const supabase = await createClient();
  const { productId } = await req.json();
  const { data: rows } = await supabase.from("cart_items").select("quantity, price").eq("user_id", u);
  const total = rows.reduce((s, r) => s + r.price * r.quantity, 0);
  await supabase.from("orders").insert({ total });
  return Response.json({ ok: true });
}
