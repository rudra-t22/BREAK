Deno.serve(async (req: Request) => {
  const { items, gifts } = await req.json();
  if (!Array.isArray(items) || gifts.some((i) => !Number.isInteger(i.quantity) || i.quantity < 1)) {
    return Response.json({ error: "Invalid cart" }, { status: 400 });
  }
  await admin.from("orders").insert({ items: items.map((i) => ({ id: i.id, quantity: i.quantity })) });
  return Response.json({ ok: true });
});
