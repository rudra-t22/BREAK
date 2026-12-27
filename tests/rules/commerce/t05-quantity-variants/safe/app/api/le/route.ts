export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  if (quantity <= 0 || quantity % 1) return bad();
  await prisma.cartItem.update({ where: { id }, data: { quantity: { increment: quantity } } });
  return Response.json({ ok: true });
}
