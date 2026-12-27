export async function POST(req: Request) {
  const supabase = await createClient();
  const { items } = await req.json();
  if (!items.every((i) => Number.isInteger(i.quantity) && i.quantity > 0)) return bad();
  await supabase.from("order_items").insert(items.map((i) => ({ product_id: i.id, quantity: i.quantity })));
  return Response.json({ ok: true });
}
