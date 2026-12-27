export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await sql`UPDATE orders SET status = 'paid' WHERE id = ${orderId}`;
  return Response.json({});
}
