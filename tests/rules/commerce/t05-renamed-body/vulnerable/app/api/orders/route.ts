export async function DELETE(request: Request) {
  const bodyValue = await request.json();
  const { id, quantity = 1 } = bodyValue;
  return Response.json({ refund: PRICES[id].price * quantity });
}
