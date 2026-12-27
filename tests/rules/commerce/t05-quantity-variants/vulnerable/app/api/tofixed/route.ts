export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  const amount = Math.round(product.price * 100) * quantity;
  return Response.json({ ok: true });
}
