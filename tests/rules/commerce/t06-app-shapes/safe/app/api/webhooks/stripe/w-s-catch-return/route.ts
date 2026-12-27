export async function POST(request: Request) {
  let event;
  try {
    event = stripe.webhooks.constructEvent(await request.text(), sig, secret);
  } catch (err) {
    return new Response(`Webhook Error: ${err.message}`, { status: 400 });
  }
  if (event.type === "invoice.paid") {}
  return Response.json({});
}
