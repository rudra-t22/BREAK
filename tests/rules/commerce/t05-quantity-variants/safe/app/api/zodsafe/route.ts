export async function POST(req: Request) {
  const supabase = await createClient();
  const parsed = schema.safeParse(await req.json());
  if (!parsed.success) return bad();
  const { quantity } = parsed.data;
  const total = product.price * quantity;
  return Response.json({ ok: true });
}
