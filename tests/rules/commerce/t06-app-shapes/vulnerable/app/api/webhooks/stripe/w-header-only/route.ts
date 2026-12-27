export async function POST(request: Request) {
  const sig = request.headers.get("stripe-signature");
  if (!sig) return new Response("no");
  const e = JSON.parse(await request.text());
  return Response.json({});
}
