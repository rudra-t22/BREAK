export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  const total = calculateTotal(product.price, quantity);
  return Response.json({ ok: true });
}
