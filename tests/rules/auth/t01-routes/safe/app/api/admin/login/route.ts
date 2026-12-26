export async function POST(request: Request) {
  const { password } = await request.json();
  return Response.json({ ok: password === process.env.ADMIN_PASSWORD });
}
