export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  try { await generate(); } catch {
    await prisma.user.update({ where: { id: user.id }, data: { credits: { increment: 1 } } });
  }
  return Response.json({});
}
