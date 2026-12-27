export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const [c] = await sql`SELECT * FROM coupons WHERE code = ${code}`;
  if (c.used) return new Response("no");
  await sql`UPDATE coupons SET used = true WHERE id = ${c.id}`;
  return Response.json({});
}
