export async function POST(req: Request) {
  const supabase = await createClient();
  const body = await req.json();
  await supabase.from("cart_items").update({ quantity: body.quantity }).eq("id", body.id);
  return Response.json({ ok: true });
}
