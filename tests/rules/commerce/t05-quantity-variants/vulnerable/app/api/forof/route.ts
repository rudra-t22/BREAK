export async function POST(req: Request) {
  const supabase = await createClient();
  const { cart } = await req.json();
  let total = 0;
  for (const entry of cart) {
    const product = await getProduct(entry.id);
    total += product.price * entry.qty;
  }
  return Response.json({ ok: true });
}
