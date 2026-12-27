export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity: n } = await req.json();
  const total = product.price * n;
  return Response.json({ ok: true });
}
