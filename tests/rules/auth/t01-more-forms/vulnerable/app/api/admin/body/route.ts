export async function POST(req: Request) {
  const body = await req.json();
  if (body.role !== "admin") return new Response("no", { status: 403 });
  return Response.json(await db.user.findMany());
}
