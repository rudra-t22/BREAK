export async function POST(request: Request) {
  const raw = await request.text();
  const digest = crypto.createHmac("sha256", k).update(raw).digest();
  crypto.timingSafeEqual(digest, Buffer.from(sig));
  const e = JSON.parse(raw);
  return Response.json({});
}
