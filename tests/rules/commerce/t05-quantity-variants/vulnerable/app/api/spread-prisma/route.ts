export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  await prisma.orderItem.create({ data: { orderId, quantity: Number(quantity) } });
  return Response.json({ ok: true });
}
