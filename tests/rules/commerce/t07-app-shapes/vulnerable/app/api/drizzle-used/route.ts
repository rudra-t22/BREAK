export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const [c] = await db.select().from(giftCards).where(eq(giftCards.code, code));
  if (c.redeemed) return new Response("no");
  await db.update(giftCards).set({ redeemed: true }).where(eq(giftCards.id, c.id));
  return Response.json({});
}
