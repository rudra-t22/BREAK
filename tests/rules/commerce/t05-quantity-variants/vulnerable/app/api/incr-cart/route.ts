export async function POST(req: Request) {
  const supabase = await createClient();
  const { id, quantity } = await req.json();
  await prisma.cartItem.update({ where: { id }, data: { quantity: { increment: quantity } } });
  return Response.json({ ok: true });
}
