export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  const total = (product.price * Math.floor(quantity)).toFixed(2);
  return Response.json({ ok: true });
}
