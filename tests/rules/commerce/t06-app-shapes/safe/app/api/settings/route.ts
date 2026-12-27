export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await prisma.user.update({ where: { id: user.id }, data: { name, isProfileComplete: true, plan: undefined } });
  return Response.json({});
}
