export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  if (typeof quantity !== "number" || !Number.isInteger(quantity)) return bad();
  const total = product.price * quantity;
  return Response.json({ ok: true });
}
