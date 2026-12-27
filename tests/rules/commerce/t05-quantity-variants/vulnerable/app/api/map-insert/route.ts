export async function POST(req: Request) {
  const supabase = await createClient();
  const { items } = await req.json();
  await supabase.from("order_items").insert(items.map((item) => ({ product_id: item.id, quantity: item.quantity })));
  return Response.json({ ok: true });
}
