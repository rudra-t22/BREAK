export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  if (request.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) return new Response("no");
  await prisma.subscription.updateMany({ where: {}, data: { status: "active" } });
  return Response.json({});
}
