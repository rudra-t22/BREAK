export async function POST(req: Request) {
  const supabase = await createClient();
  const body = await req.json();
  const qty = Number(body.qty);
  if (!qty) return bad();
  const total = qty * product.unitPrice;
  return Response.json({ ok: true });
}
