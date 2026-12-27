export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  const q = Math.max(1, Math.floor(Number(quantity) || 1));
  const total = product.price * q;
  await supabase.from("orders").insert({ quantity: q, total });
  return Response.json({ ok: true });
}
