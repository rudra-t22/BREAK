export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const u = await prisma.user.findUnique({ where: { id: user.id } });
  if (u.welcomeBonusClaimed) return new Response("no");
  await prisma.user.update({
    where: { id: user.id },
    data: { credits: u.credits + 100, welcomeBonusClaimed: true },
  });
  return Response.json({});
}
