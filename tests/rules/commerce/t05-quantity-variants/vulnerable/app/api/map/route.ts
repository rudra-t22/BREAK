export async function POST(req: Request) {
  const supabase = await createClient();
  const { items } = await req.json();
  const rows = items.map((item) => ({ product_id: item.id, quantity: item.quantity })); 
  await supabase.from("order_items").insert(rows);
  const total = items.reduce((sum, item) => sum + PRICES[item.id] * item.quantity, 0);
  return Response.json({ ok: true });
}
