export async function POST(request: Request) {
  const body = await request.text();
  try {
    stripe.webhooks.constructEvent(body, sig, secret);
  } catch (err) {
    console.error(err);
  }
  const e = JSON.parse(body);
  return Response.json({});
}
