export async function POST(req: Request) {
  const supabase = await createClient();
  const body = await req.json();
  const total = product.price * body.quantity;
  return Response.json({ ok: true });
}
