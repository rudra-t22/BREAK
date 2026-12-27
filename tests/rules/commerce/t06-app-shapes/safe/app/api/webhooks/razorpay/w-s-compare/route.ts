export async function POST(request: Request) {
  const raw = await request.text();
  const d = crypto.createHmac("sha256", k).update(raw).digest("hex");
  if (d !== request.headers.get("x-signature")) return new Response("no");
  const e = JSON.parse(raw);
  return Response.json({});
}
