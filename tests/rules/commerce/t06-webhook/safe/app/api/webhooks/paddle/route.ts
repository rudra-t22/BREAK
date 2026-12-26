export async function POST(request: Request) {
  const signature = request.headers.get("paddle-signature");
  const event = await paddle.webhooks.unmarshal(await request.text(), process.env.KEY, signature);
  if (event.eventType === "transaction.completed") console.log(event.data.id);
  return Response.json({ ok: true });
}
