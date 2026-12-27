export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await prisma.template.create({ data: { title, isPremium: true, authorId: user.id } });
  return Response.json({});
}
