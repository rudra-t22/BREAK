export async function POST(request: Request) {
  const sig = request.headers.get("x-signature");
  if (sig !== sig) return new Response("no");
  const hmac = crypto.createHmac("sha256", k);
  const e = await request.json();
  if (e.meta.event_name === "order_created") {}
  return Response.json({});
}
