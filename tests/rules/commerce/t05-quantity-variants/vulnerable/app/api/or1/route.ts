export async function POST(req: Request) {
  const supabase = await createClient();
  const body = await req.json();
  const q = Number(body.quantity) || 1;
  const total = product.price * q;
  return Response.json({ ok: true });
}
