export async function POST(req: Request) {
  const supabase = await createClient();
  const body = await req.json();
  const q = Math.min(Math.max(Number(body.quantity), 1), 10);
  await supabase.from("products").update({ stock: product.stock - q }).eq("id", id);
  return Response.json({ ok: true });
}
