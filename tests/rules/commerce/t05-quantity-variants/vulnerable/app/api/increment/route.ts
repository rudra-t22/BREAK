export async function POST(req: Request) {
  const supabase = await createClient();
  const { id, quantity } = await req.json();
  await prisma.product.update({ where: { id }, data: { stock: { decrement: quantity } } });
  return Response.json({ ok: true });
}
