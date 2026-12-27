import { Paddle, EventName } from "@paddle/paddle-node-sdk";

const paddle = new Paddle(process.env.PADDLE_API_KEY!);

export async function POST(request: Request) {
  const signature = request.headers.get("paddle-signature") ?? "";
  const body = await request.text();
  const event = await paddle.webhooks.unmarshal(body, process.env.PADDLE_WEBHOOK_SECRET!, signature);
  if (event.eventType === EventName.TransactionCompleted) console.log(event.data.id);
  return Response.json({ ok: true });
}
