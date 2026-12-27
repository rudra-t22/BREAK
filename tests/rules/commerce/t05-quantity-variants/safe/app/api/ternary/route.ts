export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  const q = quantity > 0 ? Math.floor(quantity) : 1;
  const total = product.price * q;
  return Response.json({ ok: true });
}
