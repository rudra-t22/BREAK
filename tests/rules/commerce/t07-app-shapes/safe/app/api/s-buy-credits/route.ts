export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const s = await stripe.checkout.sessions.retrieve(sessionId);
  if (s.payment_status !== "paid") return new Response("no");
  await prisma.user.update({ where: { id: user.id }, data: { credits: { increment: 100 } } });
  return Response.json({});
}
