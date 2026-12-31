export async function DELETE(request: Request) {
  const bodyValue = await request.json();
  const { id, quantity = 1 } = bodyValue;
  if (quantity < 1) return new Response("bad quantity", { status: 400 });
  return Response.json({ refund: PRICES[id].price * quantity });
}

// The same names, but the values come from our own database.
export async function PATCH(request: Request) {
  const sent = await request.json();
  const row = await db.order.findUnique({ where: { id: sent.id } });
  const { id, quantity = 1 } = row;
  return Response.json({ total: PRICES[id].price * quantity });
}
