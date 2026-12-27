export async function POST(req: Request) {
  const supabase = await createClient();
  const form = await req.formData();
  const quantity = parseInt(form.get("quantity") as string, 10);
  if (isNaN(quantity)) return bad();
  await supabase.from("orders").insert({ product_id: id, quantity });
  return Response.json({ ok: true });
}
