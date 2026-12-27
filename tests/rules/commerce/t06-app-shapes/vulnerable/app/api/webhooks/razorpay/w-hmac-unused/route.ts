export async function POST(request: Request) {
  const raw = await request.text();
  const digest = crypto.createHmac("sha256", k).update(raw).digest("hex");
  console.log(digest);
  const e = JSON.parse(raw);
  return Response.json({});
}
