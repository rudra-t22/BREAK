export async function POST(req: Request) {
  const supabase = await createClient();
  const body = await req.json();
  if (body.quantity <= 0) return bad();
  const total = product.price * body.quantity;
  return Response.json({ ok: true });
}
