export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  const q = Math.min(quantity, 100);
  const total = product.price * q;
  return Response.json({ ok: true });
}
