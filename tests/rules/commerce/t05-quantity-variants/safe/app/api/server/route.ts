export async function POST(req: Request) {
  const supabase = await createClient();
  const { id } = await req.json();
  const row = await getRow(id);
  await supabase.from("products").update({ stock: row.stock - row.quantity }).eq("id", id);
  await prisma.product.update({ where: { id }, data: { stock: { decrement: row.quantity } } });
  return Response.json({ ok: true });
}
