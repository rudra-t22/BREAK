export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const r = await db.insert(couponRedemptions).values({ userId: user.id, code }).onConflictDoNothing().returning();
  if (!r.length) return new Response("no");
  return Response.json({});
}
