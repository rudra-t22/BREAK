export async function POST(req: Request) {
  const supabase = await createClient();
  const body = await req.json();
  await supabase.from("cart_items").update({ quantity: 1 }).eq("id", body.id);
  await db.post.update({ where: { id: body.id }, data: { views: { increment: 1 } } });
  return Response.json({ ok: true });
}
