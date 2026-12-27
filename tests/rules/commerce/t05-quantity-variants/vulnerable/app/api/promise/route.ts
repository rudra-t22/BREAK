export async function POST(req: Request) {
  const supabase = await createClient();
  const { items } = await req.json();
  const totals = await Promise.all(items.map(async (item) => {
    const p = await getProduct(item.id);
    return p.price * item.quantity;
  }));
  return Response.json({ ok: true });
}
